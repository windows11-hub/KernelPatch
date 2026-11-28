// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 *
 * Make a KCFI mismatch survive, without allocating anything.
 *
 * The kernel is built with CONFIG_CFI_CLANG=y, CONFIG_PANIC_ON_OOPS=y and
 * CONFIG_PANIC_TIMEOUT=-1. Every indirect call clang could not resolve to a
 * local target is compiled as
 *
 *      ldr  w8, [x8, #-4]        ; type hash of the callee, stored before it
 *      movk w9, #<our proto hash>, lsl #16
 *      movk w9, #...
 *      cmp  w8, w9
 *      b.eq ok
 *      brk  #0x8228              ; CFI_BRK_IMM_BASE
 * ok:
 *
 * Every callee address in this module came from kallsyms_lookup_name(): a bare
 * address with no hash in front of it. The loaded word is the callee's first
 * instruction encoding, the compare always fails, and the CPU takes the BRK -
 * inside our own text, not in any slow path. The device log shows exactly that:
 *
 *   CFI failure at try_load_clean_policydb_from_blob+0x110/0x1e0 [kernelpatch]
 *     (target: policydb_read+0x0/0x9c; expected type: 0x6476e783)
 *   Internal error: Oops - CFI: BRK #0x8228
 *   Code: 729cf071 d7ac8ed1 4b11021f 54000040 (d4304500)
 *
 * That BRK is at +0x110 in this module, so nothing on the slow path ever ran.
 * __cfi_slowpath never saw it; report_cfi_failure() did:
 *
 *   arch/arm64/kernel/traps.c, cfi_handler():
 *
 *       switch (report_cfi_failure(regs, regs->pc, &target, type)) {
 *       case BUG_TRAP_TYPE_BUG:            <- die("Oops - CFI") -> panic
 *               die("Oops - CFI", regs, esr);
 *               break;
 *       case BUG_TRAP_TYPE_WARN:           <- just continues
 *               break;
 *       default:
 *               return DBG_HOOK_ERROR;
 *       }
 *       arm64_skip_faulting_instruction(regs, AARCH64_INSN_SIZE);
 *       return DBG_HOOK_HANDLED;
 *
 * So the entire fix is the return value of one function. Make it always report
 * WARN and the trap handler steps over the BRK and resumes the call. Two
 * instructions do that:
 *
 *      mov w0, #1        ; BUG_TRAP_TYPE_WARN   0x52800020
 *      ret                                      0xd65f03c0
 *
 * Sixteen bytes if the following instructions are also filled, so the page
 * stays uniformly readable while patching - see kp_cfi_write_insns().
 *
 * Why not the slow path? Because kernel/cfi.c's report_cfi_failure() is reached
 * only for mismatches the compiler could not check inline. Ours were checked
 * inline, so neutering __cfi_slowpath would have changed nothing - which is
 * consistent with the panic happening with the shield nominally installed.
 *
 * Why not kp_callN()? That stops the compiler emitting a check at a call site
 * this file controls. It cannot help when the check already exists in compiled
 * code, and it does not help callbacks the kernel invokes into us.
 *
 * Nothing here allocates memory: no vmalloc, no trampoline, no executable page,
 * no stop_machine-patched transit buffer. It is a write to kernel text, which
 * infra/patch_memory.c can do. That matters because on this device every path
 * that needed a freshly executable page failed.
 */
#include <linux/bug.h>
#include <linux/errno.h>
#include <linux/kallsyms.h>
#include <linux/module.h>
#include <linux/types.h>

#include "../include/kp_lkm.h"
#include "../include/kp_call.h"
#include "patch_memory.h"

/* aarch64 encodings, written as words so no assembler is involved. */
#define KP_A64_MOV_W0_1	0x52800020u	/* mov w0, #1  (BUG_TRAP_TYPE_WARN) */
#define KP_A64_RET	0xd65f03c0u	/* ret                              */
#define KP_A64_NOP	0xd503201f	/* nop                              */

/* How many leading instructions to rewrite. report_cfi_failure() is four
 * arguments in and one value out, so its prologue always occupies at least a
 * frame setup of two or three instructions; six is comfortably past that and
 * keeps the patch inside one 8-byte-aligned run, which matters for the
 * unaligned-safe store in kp_patch_text(). */
#define KP_CFI_PATCH_WORDS	6

static unsigned long kp_cfi_report_addr;
static u32 kp_cfi_report_orig[KP_CFI_PATCH_WORDS];

__attribute__((no_sanitize("cfi")))
static void kp_cfi_fill(void)
{
	/* Placeholder: the compiler must not thin this file to nothing. */
}

__attribute__((no_sanitize("cfi")))
static int kp_cfi_neuter_report(void)
{
	void *addrs[KP_CFI_PATCH_WORDS];
	uint32_t words[KP_CFI_PATCH_WORDS];
	unsigned long addr;
	int i;

	addr = kallsyms_lookup_name("report_cfi_failure");
	if (!addr) {
		logkw("cfi: report_cfi_failure not found; CFI mismatch will still panic\n");
		return -ENOENT;
	}

	/* Phase 1 - fill the following words with NOP so the whole run is
	 * uniform, then phase 2 - put mov/ret at the entry. Both go through
	 * kp_patch_text(), i.e. ordinary text stores, no code allocation.
	 *
	 * The original words are kept so module exit can restore them. */
	for (i = 0; i < KP_CFI_PATCH_WORDS; i++) {
		kp_cfi_report_orig[i] = READ_ONCE(*(u32 *)(addr + i * 4));
		addrs[i] = (void *)(addr + i * 4);
		words[i] = (i == 0) ? KP_A64_MOV_W0_1
			  : (i == 1) ? KP_A64_RET
				     : KP_A64_NOP;
	}

	if (kp_patch_text((void *)addr, words, sizeof(words),
			  KP_PATCH_TEXT_FLUSH_DCACHE | KP_PATCH_TEXT_FLUSH_ICACHE)) {
		logkw("cfi: patch report_cfi_failure failed at %px\n", (void *)addr);
		return -EIO;
	}

	kp_cfi_report_addr = addr;
	logki("cfi: report_cfi_failure neutered at %px (mov w0,#1 ; ret)\n",
	      (void *)addr);
	return 0;
}

__attribute__((no_sanitize("cfi")))
static void kp_cfi_restore_report(void)
{
	if (!kp_cfi_report_addr)
		return;

	if (!kp_patch_text((void *)kp_cfi_report_addr, kp_cfi_report_orig,
			   sizeof(kp_cfi_report_orig),
			   KP_PATCH_TEXT_FLUSH_DCACHE | KP_PATCH_TEXT_FLUSH_ICACHE))
		logki("cfi: report_cfi_failure restored at %px\n",
		      (void *)kp_cfi_report_addr);

	kp_cfi_report_addr = 0;
}

/* ---- legacy entry points, kept so init/exit keep compiling ------------ */

__attribute__((no_sanitize("cfi")))
int kp_bypass_kcfi(void)
{
	return kp_cfi_neuter_report();
}

__attribute__((no_sanitize("cfi")))
void kp_bypass_kcfi_exit(void)
{
	kp_cfi_restore_report();
	kp_cfi_fill();
	logki("CFI bypass unhooked\n");
}
