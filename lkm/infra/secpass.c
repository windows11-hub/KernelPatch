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
#include <linux/string.h>
#include <linux/types.h>

#include "../include/kp_lkm.h"
#include "../include/kp_call.h"
#include "patch_memory.h"

/* Machine code comes from the compiler, never from hand.
 *
 * Writing "0x52800020 is mov w0,#1" means trusting my recall of the MOVZ
 * immediate encoding. These two stubs let the assembler decide, and the patcher
 * copies their bytes at runtime - so whatever the encoding actually is, it is
 * the right one for the target that will execute it.
 *
 * They are naked so nothing gets prepended: the first instruction of
 * kp_cfi_warn_stub IS the first instruction we want at report_cfi_failure.
 * noinline + used keep them out of the inliner and the dead-code pass; secpass.o
 * is already built with -fno-lto so they survive to the object file.
 */
__attribute__((naked, no_sanitize("cfi"), used, noinline))
static void kp_cfi_warn_stub(void)
{
	__asm__ __volatile__(
		"mov  w0, #1\n\t"	/* BUG_TRAP_TYPE_WARN */
		"ret\n\t");
}

__attribute__((naked, no_sanitize("cfi"), used, noinline))
static void kp_cfi_nop_stub(void)
{
	__asm__ __volatile__("nop\n\t");
}

/* Bytes of the two stubs, read at init. */
static u32 kp_cfi_warn_words[2];
static u32 kp_cfi_nop_word;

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
	int i, rc;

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
	/* Take the instruction bytes from the stubs the compiler emitted. */
	memcpy(kp_cfi_warn_words, (const void *)kp_cfi_warn_stub,
	       sizeof(kp_cfi_warn_words));
	memcpy(&kp_cfi_nop_word, (const void *)kp_cfi_nop_stub,
	       sizeof(kp_cfi_nop_word));

	logki("cfi: stub bytes mov=%08x ret=%08x nop=%08x\n",
	      kp_cfi_warn_words[0], kp_cfi_warn_words[1], kp_cfi_nop_word);

	/* A stub that did not come out as two instructions would mean the
	 * compiler emitted something we did not expect; refuse rather than
	 * write garbage into a kernel function. */
	if (kp_cfi_warn_words[0] == kp_cfi_warn_words[1] ||
	    kp_cfi_warn_words[1] == kp_cfi_nop_word) {
		logke("cfi: stub disassembly unexpected, refusing to patch\n");
		return -EINVAL;
	}

	for (i = 0; i < KP_CFI_PATCH_WORDS; i++) {
		kp_cfi_report_orig[i] = READ_ONCE(*(u32 *)(addr + i * 4));
		addrs[i] = (void *)(addr + i * 4);
		words[i] = (i < 2) ? kp_cfi_warn_words[i] : kp_cfi_nop_word;
	}

	/* hotpatch() is the safe path: it wraps the store in stop_machine(), so no
	 * CPU is executing report_cfi_failure while its first words change.
	 *
	 * It is also the path already proven end-to-end by the smoke test at stage 3
	 * - if hotpatch() works there it works here, whereas kp_patch_text() depends
	 * on the page-table walk, which is exactly the part that has been fragile. */
	rc = hotpatch(addrs, words, KP_CFI_PATCH_WORDS);
	if (rc) {
		logkw("cfi: hotpatch report_cfi_failure failed at %px rc=%d\n",
		      (void *)addr, rc);
		return rc;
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

	{
		void *addrs[KP_CFI_PATCH_WORDS];
		int i;

		for (i = 0; i < KP_CFI_PATCH_WORDS; i++)
			addrs[i] = (void *)(kp_cfi_report_addr + i * 4);

		if (!hotpatch(addrs, kp_cfi_report_orig, KP_CFI_PATCH_WORDS))
			logki("cfi: report_cfi_failure restored at %px\n",
			      (void *)kp_cfi_report_addr);
	}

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
