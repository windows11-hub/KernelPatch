// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 *
 * Make a KCFI mismatch survive. Nothing here allocates executable memory.
 *
 * The kernel is built with CONFIG_CFI_CLANG=y, CONFIG_PANIC_ON_OOPS=y and
 * CONFIG_PANIC_TIMEOUT=-1. Every indirect call whose target clang could not
 * resolve locally is compiled with an inline type check:
 *
 *      ldr  w8, [x8, #-4]        ; type hash stored before the callee
 *      movk w9, #<proto hash hi>, lsl #16
 *      movk w9, #<proto hash lo>
 *      cmp  w8, w9
 *      b.eq ok
 *      brk  #0x8228
 * ok:
 *
 * Every callee here came from kallsyms_lookup_name(): a bare address with no
 * hash in front of it. The loaded word is the callee's first instruction, the
 * comparison cannot succeed, and the CPU takes the BRK. The device log shows it
 * happening inside our own text:
 *
 *   CFI failure at try_load_clean_policydb_from_blob+0x110/0x1e0 [kernelpatch]
 *     (target: policydb_read+0x0/0x9c; expected type: 0x6476e783)
 *   Internal error: Oops - CFI: BRK #0x8228
 *   Code: 729cf071 d7ac8ed1 4b11021f 54000040 (d4304500)
 *
 * +0x110 is in this module, so __cfi_slowpath never ran; there is nothing to
 * gain from neutering it. arch/arm64/kernel/traps.c cfi_handler() is what turns
 * the trap into a panic, and its behaviour depends on one return value:
 *
 *      switch (report_cfi_failure(regs, regs->pc, &target, type)) {
 *      case BUG_TRAP_TYPE_BUG:      die("Oops - CFI", regs, esr); break;
 *      case BUG_TRAP_TYPE_WARN:     break;                    <- survives
 *      default:                     return DBG_HOOK_ERROR;
 *      }
 *      arm64_skip_faulting_instruction(regs, AARCH64_INSN_SIZE);
 *      return DBG_HOOK_HANDLED;
 *
 * Returning WARN makes the handler step over the BRK and resume the call. So
 * report_cfi_failure() is rewritten to return WARN unconditionally:
 *
 *      mov w0, #1        ; BUG_TRAP_TYPE_WARN
 *      ret
 *
 * Where the instructions come from
 * --------------------------------
 * Not from hand-encoded constants. Two naked stubs let the assembler produce
 * them and the patcher copies the bytes, so the encoding is whatever the
 * toolchain emits for the CPU that will execute it. The alternative - trusting
 * a remembered MOVZ immediate - is how a "mov w0,#1" turns into something else
 * entirely.
 *
 * How the text is written
 * -----------------------
 * Through set_memory_rw/set_memory_ro, resolved by name. Neither is exported,
 * which only means the symbol cannot appear in a link-time reference; once
 * kallsyms hands back the address it is an ordinary function. That is the same
 * technique quanwei91/supatch uses for exactly these two helpers, and it avoids
 * patching page tables by hand - the part of this file that kept going wrong.
 *
 * Writes happen one word at a time with the page made writable first, matching
 * what supatch does for the slow path.
 */
#include <linux/bug.h>
#include <linux/errno.h>
#include <linux/kallsyms.h>
#include <linux/module.h>
#include <linux/string.h>
#include <linux/types.h>

#include "../include/kp_lkm.h"
#include "../include/kp_call.h"

/* Instruction bytes, emitted by the assembler into these two stubs. */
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

/* report_cfi_failure() entry is replaced with mov/ret followed by NOPs, so the
 * whole rewritten run is uniform and stays inside one page. */
#define KP_CFI_PATCH_WORDS	4

static unsigned long kp_cfi_report_addr;
static u32 kp_cfi_report_orig[KP_CFI_PATCH_WORDS];

/* set_memory_rw / set_memory_ro, resolved at runtime. */
static int (*kp_cfi_mem_rw)(unsigned long addr, int numpages);
static int (*kp_cfi_mem_ro)(unsigned long addr, int numpages);

__attribute__((no_sanitize("cfi")))
void *memcpy(void *dst, const void *src, __kernel_size_t n);

/* Overwrite @nwords at @addr with @words, making the page writable around it.
 * Returns 0 on success. */
__attribute__((no_sanitize("cfi")))
static int kp_cfi_write_words(unsigned long addr, const u32 *words, int nwords)
{
	unsigned long page = addr & PAGE_MASK;
	int i;

	if (!kp_cfi_mem_rw)
		return -ENOENT;

	/* Keep the whole write on one page: callers never straddle a boundary
	 * because the patch is four words from a function entry, but assert it
	 * anyway rather than corrupting a neighbouring mapping. */
	if ((addr + nwords * 4 - 1) & PAGE_MASK != page)
		return -EINVAL;

	if (kp_cfi_mem_rw(page, 1))
		return -EIO;

	for (i = 0; i < nwords; i++)
		WRITE_ONCE(*(u32 *)(addr + i * 4), words[i]);

	/* Make the new instructions visible to every CPU before the page goes
	 * read-only again. */
	flush_icache_range(addr, addr + nwords * 4);

	if (kp_cfi_mem_ro) {
		/* -ENOTSUP here just means the mapping was not made read-only to
		 * begin with; the instructions are already in place. */
		(void)kp_cfi_mem_ro(page, 1);
	}
	return 0;
}

__attribute__((no_sanitize("cfi")))
static int kp_cfi_neuter_report(void)
{
	u32 words[KP_CFI_PATCH_WORDS];
	u32 warn[2];
	u32 nop;
	unsigned long addr;
	int i, rc;

	addr = kallsyms_lookup_name("report_cfi_failure");
	if (!addr) {
		logkw("cfi: report_cfi_failure not found; mismatch will still panic\n");
		return -ENOENT;
	}

	kp_cfi_mem_rw = (void *)kallsyms_lookup_name("set_memory_rw");
	kp_cfi_mem_ro = (void *)kallsyms_lookup_name("set_memory_ro");
	if (!kp_cfi_mem_rw) {
		logkw("cfi: set_memory_rw not found; cannot patch text\n");
		return -ENOENT;
	}

	/* Bytes from the stubs, not from memory of what the encoding "should" be. */
	memcpy(warn, (const void *)kp_cfi_warn_stub, sizeof(warn));
	memcpy(&nop, (const void *)kp_cfi_nop_stub, sizeof(nop));

	logki("cfi: stub mov=%08x ret=%08x nop=%08x\n", warn[0], warn[1], nop);

	/* Sanity: the two halves must differ (mov vs ret) and the nop must match
	 * neither. If a naked stub picked up extra instrumentation the bytes are
	 * not what we think and patching would write garbage into a live kernel
	 * function. */
	if (warn[0] == warn[1] || warn[0] == nop || warn[1] == nop) {
		logke("cfi: stub bytes unexpected, refusing to patch\n");
		return -EINVAL;
	}

	for (i = 0; i < KP_CFI_PATCH_WORDS; i++) {
		kp_cfi_report_orig[i] = READ_ONCE(*(u32 *)(addr + i * 4));
		words[i] = (i < 2) ? warn[i] : nop;
	}

	rc = kp_cfi_write_words(addr, words, KP_CFI_PATCH_WORDS);
	if (rc) {
		logkw("cfi: patch report_cfi_failure at %px failed rc=%d\n",
		      (void *)addr, rc);
		return rc;
	}

	kp_cfi_report_addr = addr;
	logki("cfi: report_cfi_failure -> BUG_TRAP_TYPE_WARN at %px\n", (void *)addr);
	return 0;
}

__attribute__((no_sanitize("cfi")))
static void kp_cfi_restore_report(void)
{
	if (!kp_cfi_report_addr)
		return;

	if (!kp_cfi_write_words(kp_cfi_report_addr, kp_cfi_report_orig,
				KP_CFI_PATCH_WORDS))
		logki("cfi: report_cfi_failure restored at %px\n",
		      (void *)kp_cfi_report_addr);

	kp_cfi_report_addr = 0;
}

/* ---- entry points used by core/init.c --------------------------------- */

__attribute__((no_sanitize("cfi")))
int kp_bypass_kcfi(void)
{
	return kp_cfi_neuter_report();
}

__attribute__((no_sanitize("cfi")))
void kp_bypass_kcfi_exit(void)
{
	kp_cfi_restore_report();
	logki("CFI bypass removed\n");
}
