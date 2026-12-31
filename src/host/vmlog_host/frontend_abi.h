/* SPDX-License-Identifier: GPL-2.0 */
/*
 * frontend_abi.h -- what the VMLog-E loader (an ordinary guest process) and
 * vmlog_host agree on.  Shared by the host module, the eBPF object and the loader.
 *
 * The verifier admits no VMFUNC, so the eBPF object carries a function whose body
 * is filler, and the host writes the crossing over it once the kernel has loaded
 * and placed it.  No kernel module runs in the guest.
 *
 * The filler carries a 128-bit number the loader draws for each load, followed by
 * VMLOG_E_FILL instructions of a fixed pattern.  The host writes only over exactly
 * that, in executable supervisor memory, and the later calls have to repeat the
 * number.  So a process that did not load the programs can neither have other kernel
 * text written nor take the recorder down.
 *
 * All calls: VMCALL with RAX = number, RSI:RDX = nonce (high:low); RAX = 0/-errno.
 */
#ifndef VMLOG_FRONTEND_ABI_H
#define VMLOG_FRONTEND_ABI_H

/* RBX = address, RCX = length of the filler that will hold the crossing.  Builds
 * the protected view, writes the crossing at a random place inside the filler's
 * whole pages and makes those pages execute-only. */
#define VMCALL_E_SETUP		110
/* RBX = address, RCX = length of another copy of the filler (every program that
 * calls it has its own): it becomes a jump to the crossing. */
#define VMCALL_E_LINK		111
/* RBX = user address of struct vmlog_e_text[RCX]: program text to write-protect,
 * byte exact.  Once. */
#define VMCALL_E_PROTECT	112
/* Drop the protection and the protected view.  -ENOENT: nothing is set up (any more);
 * -VMLOG_E_ENONCE: something is, and the nonce is not its. */
#define VMCALL_E_TEARDOWN	113

#ifndef __ASSEMBLY__
struct vmlog_e_text {
	unsigned long long addr, len;
};
#endif
#define VMLOG_E_MAX_TEXT	64
#define VMLOG_E_MAX_CHUNKS	499	/* VL_MAX_CHUNKS, checked again in the crossing */

/* the finished chunks start here in the scratch the filler is called with */
#define VMLOG_E_OUTPUT_OFF	12800

/* The answer to a caller that names no filler of this load, or not the nonce the
 * recorder was set up with.  One answer whatever was wrong, because any process may ask
 * and the difference would tell it which kernel addresses are mapped.  A number stock
 * KVM never gives: to user mode it says -1 whatever the call. */
#define VMLOG_E_ENONCE		1101

/* The filler after the nonce: "r0 ^= 0x5a5a5a5a + i % 8", which every x86 JIT since
 * 4.x encodes as 48 35 imm32. */
#define VMLOG_E_FILL		2560
#define VMLOG_E_FILL_IMM	0x5a5a5a5a

/* placeholders the loader replaces with the nonce before loading */
#define VMLOG_E_NONCE_LO	0x564d4c4f47454c4fULL
#define VMLOG_E_NONCE_HI	0x564d4c4f47454849ULL
#endif
