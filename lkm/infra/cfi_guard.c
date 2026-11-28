/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Keep a KCFI mismatch from becoming a panic.
 *
 * The kernel is built with CONFIG_CFI_CLANG=y and CONFIG_PANIC_ON_OOPS=y and
 * CONFIG_PANIC_TIMEOUT=-1. In kernel/cfi.c, report_cfi_failure() returns
 * BUG_TRAP_TYPE_BUG unless CONFIG_CFI_PERMISSIVE is set (it is not), and an
 * arm64 BRK in kernel context is an Oops - which is an immediate panic and,
 * because nothing then petitions the hypervisor watchdog, a hard reset.
 *
 * Every address this module calls came from kallsyms_lookup_name(): a bare
 * address with no KCFI type hash in front of it. The inline-asm kp_callN()
 * helpers avoid the check the *compiler* would emit, but they cannot stop the
 * kernel's own slow path, which runs when a callback re-enters module code or
 * when a check that was emitted elsewhere fails against us:
 *
 *     CFI failure at try_load_clean_policydb_from_blob+0x110/0x1e0
 *       (target: policydb_read+0x0/0x9c; expected type: 0x6476e783)
 *     Internal error: Oops - CFI: BRK #0x8228
 *     Code: ... (d4304500)
 *
 * Two layers, both lifted from the approach quanwei91/supatch uses on the same
 * kernel generation:
 *
 *   1. Override __ubsan_handle_cfi_check_fail_abort. GKI does not export it,
 *      so each CFI-instrumented module carries its own copy; ours becomes the
 *      -ftrap-function slot for its own mismatches. Log and return instead of
 *      aborting. Direct calls are never CFI-checked, so there is no recursion.
 *
 *   2. Patch __cfi_slowpath and __cfi_slowpath_diag to a bare `ret`. This is
 *      the kernel's unconditional last resort for indirect calls it cannot
 *      resolve to a check function, and with no shadow entry for our text it
 *      calls handle_cfi_failure() -> panic. Returning instead makes every
 *      unresolved slow path a no-op. Classic CFI semantics treat a check
 *      function returning as "allowed", so this is the expected benign path,
 *      not a hole: it only removes the abort, never the inline check.
 *
 * Both are best-effort and fully reversible. If neither symbol resolves, the
 * module still loads; it just carries the original risk.
 */
#include <linux/kernel.h>
#include <linux/version.h>
#include <linux/printk.h>
#include <linux/errno.h>
#include <asm-generic/rwonce.h>
#include "patch_memory.h"

/* arm64: ret (0xd65f03c0). */
#define KP_ARM64_RET 0xd65f03c0u

/*
 * Our own copy of the trap handler.
 *
 * The attribute must be "kcfi", not "cfi": LLVM's sanitizer group
 * "cfi" is {cfi-derived-cast, cfi-icall, cfi-mfcall, cfi-unrelated-cast,
 * cfi-nvcall, cfi-vcall} and does NOT include KCFI, which is a separate
 * sanitizer (-fsanitize=kcfi). <linux/compiler-clang.h> defines
 *      #define __nocfi __attribute__((__no_sanitize__("kcfi")))
 * and that is the spelling that actually suppresses it.
 */
__attribute__((no_sanitize("kcfi")))
void __ubsan_handle_cfi_check_fail_abort(void *data, void *ptr)
{
	(void)data;
	/* pr_warn_ratelimited, not pr_err: a mismatch storm must not turn into a
	 * log storm on a kernel whose console is a slow serial line. */
	pr_warn_ratelimited("kernelpatch-lkm: KCFI mismatch (target: %pS), ignored\n", ptr);
}

static unsigned long kp_cfi_slowpath_diag;
static unsigned long kp_cfi_slowpath_plain;
static u32 kp_cfi_slowpath_diag_orig;
static u32 kp_cfi_slowpath_plain_orig;

/* Replace the first instruction of @addr with `ret`, remembering the original.
 * Returns 0 on success. */
__attribute__((no_sanitize("kcfi")))
static int kp_cfi_patch_ret(unsigned long addr, u32 *orig)
{
	u32 word;
	int rc;

	if (!addr)
		return -ENOENT;

	word = READ_ONCE(*(u32 *)addr);
	rc = kp_patch_text((void *)addr, &(u32){ KP_ARM64_RET }, sizeof(u32),
			   KP_PATCH_TEXT_FLUSH_DCACHE | KP_PATCH_TEXT_FLUSH_ICACHE);
	if (rc) {
		pr_warn("kernelpatch-lkm: cfi neuter failed at %px rc=%d\n",
			(void *)addr, rc);
		return rc;
	}
	*orig = word;
	pr_info("kernelpatch-lkm: cfi slowpath neutered %px (0x%08x -> ret)\n",
		(void *)addr, word);
	return 0;
}

/* Patch both slow-path entries if present. Safe to call more than once. */
__attribute__((no_sanitize("kcfi")))
int kp_cfi_guard_init(void)
{
	unsigned long addr;
	int patched = 0;

	if (!kp_cfi_slowpath_diag) {
		addr = kp_resolve_symbol("__cfi_slowpath_diag");
		if (addr && !kp_cfi_patch_ret(addr, &kp_cfi_slowpath_diag_orig)) {
			kp_cfi_slowpath_diag = addr;
			patched++;
		}
	}

	if (!kp_cfi_slowpath_plain) {
		addr = kp_resolve_symbol("__cfi_slowpath");
		if (addr && addr != kp_cfi_slowpath_diag &&
		    !kp_cfi_patch_ret(addr, &kp_cfi_slowpath_plain_orig)) {
			kp_cfi_slowpath_plain = addr;
			patched++;
		}
	}

	if (!patched && !kp_cfi_slowpath_diag && !kp_cfi_slowpath_plain)
		pr_warn("kernelpatch-lkm: no __cfi_slowpath symbol found; KCFI mismatch will still panic\n");

	return 0;
}

/* Put the original words back. Called from module exit. */
__attribute__((no_sanitize("kcfi")))
void kp_cfi_guard_exit(void)
{
	if (kp_cfi_slowpath_diag && kp_cfi_slowpath_diag_orig) {
		if (!kp_patch_text((void *)kp_cfi_slowpath_diag,
				   &kp_cfi_slowpath_diag_orig, sizeof(u32),
				   KP_PATCH_TEXT_FLUSH_DCACHE | KP_PATCH_TEXT_FLUSH_ICACHE))
			pr_info("kernelpatch-lkm: cfi slowpath restored %px\n",
				(void *)kp_cfi_slowpath_diag);
		kp_cfi_slowpath_diag = 0;
		kp_cfi_slowpath_diag_orig = 0;
	}

	if (kp_cfi_slowpath_plain && kp_cfi_slowpath_plain_orig) {
		if (!kp_patch_text((void *)kp_cfi_slowpath_plain,
				   &kp_cfi_slowpath_plain_orig, sizeof(u32),
				   KP_PATCH_TEXT_FLUSH_DCACHE | KP_PATCH_TEXT_FLUSH_ICACHE))
			pr_info("kernelpatch-lkm: cfi slowpath restored %px\n",
				(void *)kp_cfi_slowpath_plain);
		kp_cfi_slowpath_plain = 0;
		kp_cfi_slowpath_plain_orig = 0;
	}
}
