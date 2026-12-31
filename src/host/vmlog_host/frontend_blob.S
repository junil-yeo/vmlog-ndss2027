/* SPDX-License-Identifier: GPL-2.0 */
/*
 * What frontend.c writes into the guest: the emit routine an eBPF program calls
 * with (scratch, number of chunks), and the crossing stub it calls per chunk.
 * Both end up on execute-only pages.  Data to this module; never run on the host.
 */
#include <linux/linkage.h>
#include "vmlog_abi.h"
#include "frontend_abi.h"

.section .rodata, "a"
.global fe_emit, fe_emit_call, fe_emit_end, fe_stub, fe_stub_end

/* One interrupt-free region for the whole record, as in VMLog.  The flag is put
 * back the way it was found. */
fe_emit:
	testl	%esi, %esi
	jz	2f
	cmpl	$VMLOG_E_MAX_CHUNKS, %esi
	ja	2f
	pushfq
	cli
	pushq	%rbx
	pushq	%r12
	leaq	VMLOG_E_OUTPUT_OFF(%rdi), %rbx
	movl	%esi, %r12d
1:	movq	0(%rbx), %rdi
	movq	8(%rbx), %rsi
	movq	16(%rbx), %rdx
	movq	24(%rbx), %rcx
	movq	32(%rbx), %r8
fe_emit_call:
	.byte	0xe8
	.long	0			/* the stub, wherever it was put */
	addq	$40, %rbx
	decl	%r12d
	jnz	1b
	popq	%r12
	popq	%rbx
	popfq
2:	xorl	%eax, %eax
	ret
	int3
fe_emit_end:

/* Byte for byte the pocket of src/guest/vmlog/src/vmlog.c (xom_vmfunc). */
fe_stub:
	movq	%cr3, %r10
	movq	%rcx, %r9
	movabsq	$BPT_CR3_PLACEHOLDER, %rax
	movq	%rax, %cr3
	xorl	%eax, %eax
	movl	$1, %ecx
	.byte	0x0f, 0x01, 0xd4	/* vmfunc: to view 1 */
	.if (. - fe_stub) != VMFUNC_STUB_ENTRY_END_OFF
	.error "stub entry drifted"
	.endif
	.fill	(VMFUNC_RETURN_ANCHOR_OFF - VMFUNC_STUB_ENTRY_END_OFF), 1, 0x06
	btsq	$63, %r10
	movq	%r10, %cr3
	ret
	int3
fe_stub_end:
