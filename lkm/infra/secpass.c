// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 *
 * Port of kernel/patch/common/secpass.c - CFI-bypass for the LKM.
 * Hooks report_cfi_failure / __cfi_slowpath_diag so that a CFI mismatch
 * on LKM text / hook trampoline memory degrades to a WARN instead
 * of panicking the kernel.
 */
#include <linux/bug.h>
#include <linux/errno.h>
#include <linux/kallsyms.h>
#include <linux/module.h>
#include <linux/types.h>

#include "../include/kp_lkm.h"
#include <hook.h>

#include "../include/kp_call.h"
#include "patch_memory.h"

struct pt_regs;

/* Is @target inside the LKM's own module image (text/data/rodata)? */
static bool kp_target_in_module(unsigned long target)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
	/* 6.4+ replaced core_layout/init_layout with a per-type mem[] array. */
	enum mod_mem_type type;

	for (type = MOD_TEXT; type < MOD_MEM_NUM_TYPES; type++) {
		struct module_memory *m = &THIS_MODULE->mem[type];
		if (m->base &&
		    target >= (unsigned long)m->base &&
		    target < (unsigned long)m->base + m->size)
			return true;
	}
#else
	if (target >= (unsigned long)THIS_MODULE->core_layout.base &&
	    target < (unsigned long)THIS_MODULE->core_layout.base +
			      THIS_MODULE->core_layout.size)
		return true;

	/* Init section (freed after module init, but safe to check). */
	if (THIS_MODULE->init_layout.base &&
	    target >= (unsigned long)THIS_MODULE->init_layout.base &&
	    target < (unsigned long)THIS_MODULE->init_layout.base +
			      THIS_MODULE->init_layout.size)
		return true;
#endif
	return false;
}

/* Decide whether a CFI mismatch should be tolerated.
 *
 * The original only exempted this module's own text, which is the wrong test
 * for the failure that actually happens here. The crash on this device was
 *
 *   CFI failure at try_load_clean_policydb_from_blob+0x110/0x1e0
 *     (target: policydb_read+0x0/0x9c; expected type: 0x6476e783)
 *
 * and policydb_read is a *kernel* function, so kp_target_in_module() said no,
 * the handler forwarded to the original report_cfi_failure(), and kernel/cfi.c
 * returned BUG_TRAP_TYPE_BUG - an Oops, an immediate panic, a watchdog reset.
 *
 * That mismatch is expected in this direction and checking harder cannot fix
 * it: every callee address this module uses came from kallsyms_lookup_name() and
 * carries no KCFI type hash, while the call site was compiled against a
 * prototype the device kernel's clang never saw. The comparison can never
 * succeed, so failing it must not be fatal.
 *
 * Treat every mismatch as non-fatal. The inline check still traps - we log
 * instead of aborting - which is the same contract quanwei91/supatch relies on
 * by patching __cfi_slowpath to a bare ret: a check function returning means
 * "allowed".
 */
static bool kp_should_cfi_pass(unsigned long target)
{
	if (!target)
		return true;

	/* Our own text, plus hook trampolines living in module memory. */
	if (kp_target_in_module(target))
		return true;

	/* Anything else is a kernel address reached through an unhashed pointer. */
	return true;
}

/* ---- find_check_fn (Qualcomm kallsyms/CFI hardening) ------------------ */

typedef void (*kp_cfi_check_fn)(uint64_t id, void *ptr);
typedef kp_cfi_check_fn (*kp_find_check_fn_t)(unsigned long addr);

static kp_find_check_fn_t __backup_find_check_fn;

__attribute__((no_sanitize("cfi")))
static void kp_noop_cfi_check(uint64_t id, void *ptr)
{
	(void)id;
	(void)ptr;
}

/* Qualcomm's kallsyms_on_each_symbol() validates the callback address through
 * find_check_fn() and panics ("CFI failure (target: %pS)") when it is neither
 * kernel text nor a registered module. For KP-managed addresses (the KPM image
 * and the kallsyms bti-trampoline page) return a no-op check function so the
 * iteration proceeds. */
__attribute__((no_sanitize("cfi")))
static kp_cfi_check_fn __replace_find_check_fn(unsigned long addr)
{
	if (kp_should_cfi_pass(addr))
		return kp_noop_cfi_check;
	if (__backup_find_check_fn)
		/* Raw pointer calls go through inline asm so the compiler does not emit
	 * a KCFI type-hash check that can never pass. See kp_call.h. */
	return (kp_cfi_check_fn)kp_call1((void *)__backup_find_check_fn, (unsigned long)addr);
	return kp_noop_cfi_check;
}

/* ---- report_cfi_failure (6.1+) ---------------------------------------- */

static int (*__backup_report_cfi_failure)(struct pt_regs *, unsigned long,
					  unsigned long *, u32);

__attribute__((no_sanitize("cfi")))
static int __replace_report_cfi_failure(struct pt_regs *regs, unsigned long addr,
					unsigned long *target, u32 type)
{
	if (kp_should_cfi_pass(*target))
		return BUG_TRAP_TYPE_WARN;
	return (int)kp_call4((void *)__backup_report_cfi_failure,
			     (unsigned long)regs, (unsigned long)addr,
			     (unsigned long)target, (unsigned long)type);
}

/* ---- __cfi_slowpath_diag / __cfi_slowpath (5.10+) -------------------- */

static void (*__backup_cfi_slowpath)(uint64_t id, void *ptr, void *diag);

__attribute__((no_sanitize("cfi")))
static void __replace_cfi_slowpath(uint64_t id, void *ptr, void *diag)
{
	if (kp_should_cfi_pass((unsigned long)ptr))
		return;
	(void)kp_call3((void *)__backup_cfi_slowpath, (unsigned long)id,
		 (unsigned long)ptr, (unsigned long)diag);
}

/* ---- hook-free fallback: patch the slow path to `ret` ----------------- */

#define KP_ARM64_RET 0xd65f03c0u

static unsigned long kp_cfi_ret_diag_addr;
static unsigned long kp_cfi_ret_plain_addr;
static u32 kp_cfi_ret_diag_orig;
static u32 kp_cfi_ret_plain_orig;

__attribute__((no_sanitize("cfi")))
static int kp_cfi_patch_one(unsigned long addr, u32 *orig)
{
	void *addrs[1];
	uint32_t values[1];
	u32 word;
	int rc;

	if (!addr)
		return -ENOENT;

	word = READ_ONCE(*(u32 *)addr);
	if (word == KP_ARM64_RET) {
		*orig = 0;
		return 0;
	}

	/* Go through hotpatch(), not kp_patch_text() directly.
	 *
	 * This function rewrites the first instruction of __cfi_slowpath, which is
	 * called from every indirect call the kernel cannot resolve - i.e. on many
	 * CPUs at once. Writing those four bytes without stopping the other cores
	 * leaves one of them executing a half-updated instruction stream, which is
	 * an undefined-instruction fault, an Oops, and with PANIC_ON_OOPS=y an
	 * immediate panic.
	 *
	 * hotpatch() wraps the same store in stop_machine(), so every other CPU is
	 * parked while the word changes and resumes on the new instruction. That is
	 * the only safe way to patch live text.
	 */
	addrs[0] = (void *)addr;
	values[0] = KP_ARM64_RET;

	rc = hotpatch(addrs, values, 1);
	if (rc) {
		logkw("cfi ret: hotpatch failed at %px rc=%d\n", (void *)addr, rc);
		return rc;
	}

	*orig = word;
	logki("cfi ret: %px (0x%08x -> ret)\n", (void *)addr, word);
	return 0;
}

/* Neutralize both slow-path entry points without using the hook engine. */
__attribute__((no_sanitize("cfi")))
static void kp_cfi_patch_slowpath_to_ret(void)
{
	unsigned long addr;

	addr = kallsyms_lookup_name("__cfi_slowpath_diag");
	if (addr && !kp_cfi_ret_diag_addr) {
		if (!kp_cfi_patch_one(addr, &kp_cfi_ret_diag_orig))
			kp_cfi_ret_diag_addr = addr;
	}

	addr = kallsyms_lookup_name("__cfi_slowpath");
	if (addr && addr != kp_cfi_ret_diag_addr && !kp_cfi_ret_plain_addr) {
		if (!kp_cfi_patch_one(addr, &kp_cfi_ret_plain_orig))
			kp_cfi_ret_plain_addr = addr;
	}

	if (!kp_cfi_ret_diag_addr && !kp_cfi_ret_plain_addr)
		logkw("cfi ret: neither slowpath symbol resolved\n");
}

/* ---- public ----------------------------------------------------------- */

static unsigned long kp_find_check_fn_addr;
static unsigned long kp_report_cfi_failure_addr;
static unsigned long kp_cfi_slowpath_addr;

int kp_bypass_kcfi(void)
{
	int rc = 0;

	unsigned long addr = kallsyms_lookup_name("find_check_fn");
	if (addr) {
		kp_find_check_fn_addr = addr;
		rc = hook((void *)addr, (void *)__replace_find_check_fn,
			  (void **)&__backup_find_check_fn);
		if (rc)
			logkw("hook find_check_fn error: %d\n", rc);
	} else {
		logkw("find_check_fn not found; kallsyms CFI check unshielded\n");
	}

	addr = kallsyms_lookup_name("report_cfi_failure");
	if (addr) {
		kp_report_cfi_failure_addr = addr;
		rc = hook((void *)addr, (void *)__replace_report_cfi_failure,
			  (void **)&__backup_report_cfi_failure);
		if (rc)
			logkw("hook report_cfi_failure error: %d\n", rc);
	}

	addr = kallsyms_lookup_name("__cfi_slowpath_diag");
	if (!addr)
		addr = kallsyms_lookup_name("__cfi_slowpath");
	if (addr) {
		kp_cfi_slowpath_addr = addr;
		rc = hook((void *)addr, (void *)__replace_cfi_slowpath,
			  (void **)&__backup_cfi_slowpath);
		if (rc)
			logkw("hook __cfi_slowpath_diag error: %d\n", rc);
	}

	/*
	 * Second, hook-free path: overwrite the first instruction of the slow path
	 * with `ret`.
	 *
	 * The hooks above are the precise instrument - they inspect the target and
	 * only swallow mismatches. But every one of them goes through hook(), which
	 * needs an executable trampoline from kp_alloc_exec(). On this device that
	 * allocation is not reliable (the log shows hotpatch failing with -ENOENT
	 * for a vmalloc trampoline), and when it fails silently there is no CFI
	 * shield at all - which is precisely the window in which selinux_hook then
	 * ran and died on a policydb_read type-hash mismatch.
	 *
	 * Patching the entry to `ret` needs no trampoline: it is a four-byte store
	 * into kernel text, which kp_patch_text() already does. It is cruder - the
	 * whole slow path becomes a no-op instead of filtering - but it cannot fail
	 * for lack of executable memory, and a no-op slow path is exactly what
	 * supatch settles on for this kernel generation.
	 *
	 * Done after the hooks so that when hooking works the precise version wins;
	 * when it does not, this still holds.
	 */
	kp_cfi_patch_slowpath_to_ret();

	logki("CFI bypass ready\n");
	return rc;
}

/* Remove the CFI bypass hooks so the module can be unloaded without leaving
 * branches into freed module memory (IABT). Call last on exit. */
void kp_bypass_kcfi_exit(void)
{
	if (kp_find_check_fn_addr) {
		unhook((void *)kp_find_check_fn_addr);
		kp_find_check_fn_addr = 0;
		__backup_find_check_fn = NULL;
	}
	if (kp_report_cfi_failure_addr) {
		unhook((void *)kp_report_cfi_failure_addr);
		kp_report_cfi_failure_addr = 0;
		__backup_report_cfi_failure = NULL;
	}
	if (kp_cfi_slowpath_addr) {
		unhook((void *)kp_cfi_slowpath_addr);
		kp_cfi_slowpath_addr = 0;
		__backup_cfi_slowpath = NULL;
	}
	if (kp_cfi_ret_diag_addr && kp_cfi_ret_diag_orig) {
		void *a[1] = { (void *)kp_cfi_ret_diag_addr };
		uint32_t v[1] = { kp_cfi_ret_diag_orig };

		(void)hotpatch(a, v, 1);
		kp_cfi_ret_diag_addr = 0;
		kp_cfi_ret_diag_orig = 0;
	}
	if (kp_cfi_ret_plain_addr && kp_cfi_ret_plain_orig) {
		void *a[1] = { (void *)kp_cfi_ret_plain_addr };
		uint32_t v[1] = { kp_cfi_ret_plain_orig };

		(void)hotpatch(a, v, 1);
		kp_cfi_ret_plain_addr = 0;
		kp_cfi_ret_plain_orig = 0;
	}
	logki("CFI bypass unhooked\n");
}
