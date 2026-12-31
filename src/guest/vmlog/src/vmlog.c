// SPDX-License-Identifier: GPL-2.0
/*
 * vmlog.c — XOM log-generation region + crossing stub (one TU).
 *
 * This is the whole vmlog.ko module: the log-generation logic, the naked
 * xom_vmfunc crossing stub, the in-module hook trigger layer (direct_hook
 * ftrace-direct trampolines), and self-protection — module init/exit is the
 * entire pipeline (no separate loader or protection module).
 * Everything is placed in the .vmfunc_critical section so the log-gen pages and
 * the crossing-stub page form ONE contiguous execute-only (XOM) region (see
 * vmlog_abi.h "XOM log-generation region layout"):
 *
 *   [ vfd_xom_start (aligned(4096), offset 0) |
 *     xom_vmfunc crossing pocket (~269 B, not page-aligned) |
 *     page-walk readers | xom_emitter / xom_slicer |
 *     record machinery + per-record builders | xom_dispatcher |
 *     per-hook trampolines + KF shims | vfd_xom_end ]
 *   (link-time order; self_copy may move the stub pocket to a random in-page
 *   offset at run time.)
 *
 * The whole region is bounded by &vfd_xom_start and &vfd_xom_end (naked marker
 * functions emitted first and last in .vmfunc_critical), and the crossing stub
 * is located via &xom_vmfunc (VMCALL 101), so the exact position of any symbol
 * within the section does not matter for correctness.
 *
 * Why these layer boundaries (they are the minimum the constraints allow, not an
 * arbitrary split): the per-hook TRAMPOLINE is naked asm (CALL_DEPTH_ACCOUNT + the
 * self-copy rule: no pc-relative reloc outside the build-time .xom_pcrel table),
 * so it cannot hold C; the DISPATCHER is exactly the per-record-id C logic
 * (regs_ptr arg read, sign-extend, arg pick) the naked trampoline cannot
 * contain, kept as ONE shared function so its ~109-way switch (one case per
 * record id) is not duplicated into every trampoline (XOM page budget); the
 * EMITTER is the sole crossing call-site; the SLICER and the
 * string/data BUILDERS are de-inlined shared bodies for that same page budget. No
 * layer here can be folded away without breaking one of these constraints.
 *
 * Control flow per hook:
 *   fentry -> per-hook naked XOM trampoline (register_ftrace_direct)
 *     [ASM_ENDBR]; push rbp; mov rsp,rbp; CALL_DEPTH_ACCOUNT   (no separate worker)
 *     EN: cli; xom_dispatcher(rid_en, 0, 0, 0, regs_ptr); sti;
 *         leave; addq $8,%rsp; jmp rel32 -> hooked body
 *     EX: call rel32 body; cli; xom_dispatcher(rid_ex, ret, 0, 0, regs_ptr); sti; ret
 *     EE: the EN record, then the body, then the EX record (two cli windows)
 *   xom_dispatcher reads args (nofault) -> builds 40B chunk(s); each chunk ->
 *   xom_slicer -> xom_emitter(c0..c4) -> xom_vmfunc(...)   (crosses to EPT[1])
 *
 * Invariants this file MUST preserve (see vmlog_abi.h):
 *   - CLI is held from the per-hook trampoline/shim across every vmfunc; hence ONE
 *     interrupt-free region.
 *   - EPT denies data reads on these X-only pages, therefore:
 *       * built with -fno-jump-tables (Makefile): no rodata jump table in .text;
 *       * NO data loads from this file's own text (no string literals / const
 *         tables referenced from the hot path);
 *       * every guest-memory dereference uses a *_nofault primitive: cli is
 *         held, so a sleeping fault would BUG; nofault fails closed instead.
 *   - `current` is safe here (fentry runs in process context); the timestamp is
 *     a raw inline rdtsc (no external call, no fault, safe under cli).
 */

#include <linux/kernel.h>
#include <linux/module.h>       /* module_init/exit, MODULE_* (merged crossing stub) */
#include <linux/moduleparam.h>  /* module_param */
#include <linux/gfp.h>          /* __get_free_pages for the manifest page */
#include <linux/vmalloc.h>      /* vmalloc_to_page (stub GVA->GPA) */
/* module_alloc / set_memory_ro / set_memory_x are NOT exported to modules, so
 * the self-copy path resolves them via kallsyms (vfd_kln_fn), same as the hooks. */
#include <linux/mm.h>           /* page_to_pfn */
#include <asm/io.h>             /* virt_to_phys */
#include <linux/types.h>
#include <linux/sched.h>
#include <linux/compiler.h>
#include <linux/objtool.h>
#include <linux/stringify.h>    /* __stringify() in the naked crossing stub */
#include <linux/uaccess.h>
#include <linux/cred.h>
#include <linux/cgroup.h>
#include <linux/mman.h>
#include <linux/uio.h>   /* iov_iter_count for the kernel-write hook */
#include <asm/ptrace.h>
#include <asm/processor.h>   /* task_pt_regs() */
#include <linux/sched/task_stack.h> /* task_stack_page() used by task_pt_regs() —
				    * not pulled in transitively on every
				    * supported kernel, so include it
				    * explicitly. */
#include <linux/pgtable.h>      /* gva_to_gpa page walk (self_protect) */
#include <asm/mem_encrypt.h>    /* __sme_clr (self_protect) */
#include <linux/kprobes.h>      /* kallsyms_lookup_name resolve (direct_hook) */
#include <asm/ibt.h>            /* ASM_ENDBR */
#include <asm/nospec-branch.h>  /* CALL_DEPTH_ACCOUNT (retbleed) */
#include <asm/linkage.h>        /* ASM_RET (return thunk) */
#include <linux/binfmts.h>
#include <linux/openat2.h>

#include "vmlog_abi.h"

/* Place all log-gen code in the crossing-stub section so the whole region is
 * one contiguous XOM blob (single TU; bounded by vfd_xom_start/vfd_xom_end). */
/* noclone: a compiler-made copy of a function lands behind vfd_xom_end, where
 * self_copy may put the stub on top of it. xom_pcrel.py fails the build if any
 * code does. */
#define __xom __attribute__((section(".vmfunc_critical"), no_instrument_function, noclone))
/* Machinery (de-inlined) functions are spelled `noinline __xom` (standard
 * noinline + this file's __xom section attribute) — one shared in-region copy
 * keeps xom_dispatcher small and the XOM within its execute-only page budget.
 * There is no combined custom macro: inline policy is expressed with the standard noinline / __always_inline keywords so
 * the region layout is source-determined (no plain-__xom compiler discretion). */

/* vfd_xom_start — region-START marker.  Forward-declared AHEAD of every other
 * .vmfunc_critical symbol so GCC emits it FIRST = section offset 0 (same ordering
 * trick that used to pin the stub).  It carries the section's aligned(4096) so the
 * region still begins on a page boundary; being an empty naked fn it wastes no
 * page (the next symbol follows immediately).  It replaces &xom_vmfunc as the
 * base anchor for [region start, vfd_xom_end): the stub is now free to sit at a
 * randomized offset (see vmlog_self_copy), so its address can no longer double as
 * the region base.  Definition (naked asm) is below, mirroring vfd_xom_end. */
static __attribute__((naked, no_instrument_function,
		      section(".vmfunc_critical"), aligned(4096)))
void vfd_xom_start(void);

/* Crossing stub — condensed pocket (Phase 2), NOT page-aligned.  Its internal
 * offsets are pocket-relative (CR3 imm @+0x09, vmfunc(0) @+VMFUNC_EXIT_SITE_OFF,
 * return anchor @+VMFUNC_RETURN_ANCHOR_OFF), and the host applies them at
 * stub_gpa + off + ... where off = stub_gva & 0xFFF.  So the stub no longer
 * needs page alignment; ~269 B, free to sit anywhere in the region (a random
 * offset in Phase 3).  The host locates it via &xom_vmfunc (VMCALL 101).
 * Definition (naked asm) below. */
static __attribute__((naked, no_instrument_function,
		      section(".vmfunc_critical")))
void xom_vmfunc(__u64, __u64, __u64, __u64, __u64);

/* rel32 placeholder for xom_emitter's `call xom_vmfunc` (Phase 3).  Same literal
 * as XOM_FBODY_SENTINEL_HEX (defined again near the fbody binder, a benign
 * identical redefinition) — declared here because xom_emitter is emitted far
 * ahead of that binder.  self_copy's xom_patch_sentinel() rebinds it. */
#ifndef XOM_FBODY_SENTINEL_HEX
#define XOM_FBODY_SENTINEL_HEX 0xB0D1B0D1
#endif

/* ── XOM self-contained, fault-free reads ─────────────────────────────────
 * Replaces copy_{from_kernel,from_user}_nofault. Those need an __ex_table entry
 * whose insn address points INTO the XOM region (a layout oracle) AND drag the
 * whole #PF/#DB fixup path into protection's wp+mtf set. Instead we verify the
 * target is mapped by WALKING the active page tables — the walk only reads
 * page-table pages (always present in the direct map), so the walk itself can
 * never fault — then read. Semantics match nofault: a not-present target is
 * skipped (nofault would return -EFAULT the same way). User pages are read through
 * the direct map, so another thread's munmap after the check cannot fault the
 * read (xom_src). Kernel pages are read in place: only kernel code can unmap those.
 *
 * De-inlined to noinline __xom so the page-table walk is ONE shared in-region body
 * instead of ~50 inlined copies (recovers XOM pages). Still call-free: these are
 * internal XOM->XOM calls, not external kernel symbols.
 *
 * DEFINED below. Only the forward declarations sit here, ahead of the
 * copy_from_*_nofault macros (the forward declaration also places them early in
 * .vmfunc_critical; position is irrelevant for correctness). */
static noinline __xom bool xom_va_readable(unsigned long va);
static noinline __xom long xom_probe_read(void *dst, unsigned long va,
				   __kernel_size_t n);

/* Route the former external nofault copies through the in-XOM probe-read so the
 * region makes ZERO external kernel calls (no __ex_table, no #PF-path guard). */
#define copy_from_kernel_nofault(d, s, n) xom_probe_read((d), (unsigned long)(s), (n))
#define copy_from_user_nofault(d, s, n)   xom_probe_read((d), (unsigned long)(s), (n))

/* The naked crossing stub xom_vmfunc is defined below. Its position within
 * .vmfunc_critical is irrelevant: bring-up locates it via &xom_vmfunc and
 * hands the GVA/GPA to the host (VMCALL 101), so no fixed section offset is
 * assumed. STATIC, not a kfunc — only xom_emitter's asm calls it (internal), so it
 * needs no BTF/kfunc annotation and no by-name relocation. */


/* current thread identity, matching bpf_get_current_pid_tgid(): (tgid<<32)|pid */
static noinline __xom __u64 xom_pidtid(void)
{
	struct task_struct *t = current;   /* %gs:current_task, always valid here */

	/* A thread-group leader has tgid == pid: one number, four bytes in the
	 * record instead of eight (the parser reads a zero upper half as both). */
	if (t->tgid == t->pid)
		return (__u32)t->pid;
	return ((__u64)t->tgid << 32) | (__u32)t->pid;
}

/*
 * Read one syscall argument from pt_regs. `r` is the pt_regs pointer the
 * trampoline passes as regs_ptr (the rdi the hooked body itself consumes; see
 * xom_dispatcher), so the record's args are coupled to the executed args. A
 * syscall-wrapper hook passes record_id + the fexit return value; the XOM reads
 * the actual syscall arguments here. For KFILE/KNET records regs_ptr is
 * task_pt_regs(current) and is not dereferenced.
 * x86-64 syscall arg order: di,si,dx,r10,r8,r9.
 * Read via copy_from_kernel_nofault so a bad regs_ptr fails closed to 0 instead
 * of oopsing under cli.
 */
static __always_inline __xom __u64 xom_sys_arg(struct pt_regs *r, int idx)
{
	const unsigned long *slot;
	unsigned long v = 0;

	switch (idx) {              /* -fno-jump-tables => if/else, no rodata table */
	case 0:  slot = &r->di;  break;
	case 1:  slot = &r->si;  break;
	case 2:  slot = &r->dx;  break;
	case 3:  slot = &r->r10; break;
	case 4:  slot = &r->r8;  break;
	default: slot = &r->r9;  break;
	}
	/* The usual case, regs on this task's own kernel stack, is mapped by
	 * construction; only a pointer from somewhere else needs the walk. */
	if (r == task_pt_regs(current))
		return READ_ONCE(*slot);
	if (copy_from_kernel_nofault(&v, slot, sizeof(v)))
		return 0;
	return v;
}

/* -------------------------------------------------------------------------- */
/* Value-transform helpers: pure scalar + task                               */
/* walks). Task fields (current->cred, ->real_parent, cgroup) are always valid */
/* kernel memory for `current`; read directly (no user deref).                 */
/* -------------------------------------------------------------------------- */
/* (ret << 3) | prot_bits, for mmap's A5 and mprotect's A3.  ret is what the
 * kernel returned -- a user address (< 2^57) or -errno -- so the shift loses
 * nothing: ret = (s64)v >> 3, prot = v & 7.  For mprotect (ret is 0 or -errno)
 * the value is at most 2 B, so it always fits the base next to two 8 B args. */
static __always_inline __xom __u64 xom_ret_prot3(long ret, long prot)
{
	__u64 pb = 0;

	if (prot & PROT_READ)  pb |= 4;
	if (prot & PROT_WRITE) pb |= 2;
	if (prot & PROT_EXEC)  pb |= 1;
	return ((__u64)ret << 3) | pb;
}

static __always_inline __xom __u64 xom_fd_ret8(long fd, long ret) /* get_fd_ret8 */
{
	return ((__u64)fd << 8) | (__u8)ret;
}

/* pure scalar pack helpers (get_mode_ret32/ret8/flags32, get_flags_ret8/ret32) */
static __always_inline __xom __u64 xom_mode_ret32(long mode, long ret)
{
	return ((__u64)((__u32)mode) << 32) | (__u32)ret;
}
static __always_inline __xom __u64 xom_mode_ret8(long mode, long ret)
{
	return ((__u64)mode << 8) | (__u8)ret;
}
static __always_inline __xom __u64 xom_mode_flags32(long mode, long flags)
{
	return ((__u64)((__u32)mode) << 32) | (__u32)flags;
}
static __always_inline __xom __u64 xom_flags_ret8(long flags, long ret)
{
	return ((__u64)flags << 8) | (__u8)ret;
}
static __always_inline __xom __u64 xom_flags_ret32(long flags, long ret)
{
	return ((__u64)((__u32)flags) << 32) | (__u32)ret;
}
static __always_inline __xom long xom_pack_fd_pair(int fd0, int fd1) /* pack_fd_pair */
{
	return (long)(((__u64)(__u32)fd1 << 32) | (__u32)fd0);
}

/* (egid << 32) | euid -- VMLog-E's ve_uidgid() packs it the same way. */
static __always_inline __xom __u64 xom_uidgid(void)
{
	/* current->cred is a valid current-field read, but the cred pointer value can
	 * be corrupted by a kernel attacker; dereference it through the probe reader
	 * (copy_from_kernel_nofault -> xom_probe_read) so a bad pointer fails closed
	 * to 0 instead of oopsing under cli. */
	const struct cred *c = current->cred;
	__u32 euid = 0, egid = 0;

	(void)copy_from_kernel_nofault(&euid, &c->euid.val, sizeof(euid));
	(void)copy_from_kernel_nofault(&egid, &c->egid.val, sizeof(egid));
	return ((__u64)egid << 32) | euid;
}

static __always_inline __xom __u64 xom_parent_tid_ret32(long ret)
{
	/* real_parent is read from the (valid) current task_struct, but the pointer
	 * value can be corrupted by a kernel attacker; dereference it through the probe
	 * reader so a bad pointer fails closed to 0 instead of oopsing under cli. */
	struct task_struct *p = current->real_parent;
	__u32 ptid = 0;

	if (p)
		(void)copy_from_kernel_nofault(&ptid, &p->pid, sizeof(ptid));
	return ((__u64)ptid << 32) | (__u32)ret;
}

static __always_inline __xom __u64 xom_cgroup_id(void) /* = bpf_get_current_cgroup_id() */
{
	/* Expand cgroup_id(task_dfl_cgroup(current)) == current->cgroups->dfl_cgrp->kn->id
	 * through the probe reader: task_css_set(current) is a valid current-field read,
	 * but each subsequent hop (css_set->dfl_cgrp->kn->id) dereferences a pointer a
	 * kernel attacker could corrupt, so route them through copy_from_kernel_nofault
	 * (fails closed -> 0 instead of oopsing under cli). */
	struct css_set *cset = task_css_set(current);
	struct cgroup *cgrp = NULL;
	struct kernfs_node *kn = NULL;
	__u64 id = 0;

	if (cset)
		(void)copy_from_kernel_nofault(&cgrp, &cset->dfl_cgrp, sizeof(cgrp));
	if (cgrp)
		(void)copy_from_kernel_nofault(&kn, &cgrp->kn, sizeof(kn));
	if (kn)
		(void)copy_from_kernel_nofault(&id, &kn->id, sizeof(id));
	return id;
}

/* -------------------------------------------------------------------------- */
/* xom_vmfunc — naked VMFUNC EPT[0]->EPT[1] crossing stub (~269 B pocket, NOT */
/* page-aligned). The host applies the CR3-imm offset BPT_STUB_IMM_OFF (0x09) */
/* and the return anchor VMFUNC_RETURN_ANCHOR_OFF (0x103) relative to the     */
/* stub start (stub_gpa + (stub_gva & 0xFFF) + off), so the stub may sit at   */
/* any offset whose pocket does not cross a page (host check in               */
/* vmcall_setup_ept; self_copy redraws straddling offsets). Located by symbol */
/* via VMCALL 101.                                                            */
/*                                                                            */
/* Naked body uses GCC *basic* asm only (no extended asm) to avoid the trailing  */
/* ud2 that extended asm triggers on some GCC versions (see PR target/85927).    */
/* objtool does not run on this TU (OBJECT_FILES_NON_STANDARD_vmlog.o := y in    */
/* the Makefile); STACK_FRAME_NON_STANDARD below is kept as documentation.    */
/* -------------------------------------------------------------------------- */

/*
 * The byte layout of the crossing stub is an ABI: the host patches the
 * bounce-CR3 imm at stub-relative offset 0x09 and returns through the anchor at
 * stub-relative offset 0x103.
 * A CET-enabled build prepends a 4-byte endbr64 and shifts every one of those
 * offsets, which surfaces much later as VMCALL 101 "stub imm sentinel
 * mismatch".  The Makefile appends -fcf-protection=none after KBUILD's own
 * flags so this cannot happen; the check is here because a silent shift is a
 * far worse failure than a refused build.
 *
 * (A per-function nocf_check attribute used to stand in for this.  It was
 * inert -- GCC ignores it unless -fcf-protection is on, which is exactly the
 * case this file rules out -- and it only ever covered endbr64 on the one
 * function it was attached to.)
 */
#ifdef __CET__
#error "build the crossing with -fcf-protection=none (see this module's Makefile)"
#endif

static __attribute__((naked, no_instrument_function, section(".vmfunc_critical")))
void xom_vmfunc(__u64, __u64, __u64, __u64, __u64)
{
#ifdef VMEXIT_CONTROL
	/*
	 * VMexit control baseline: the ONLY change from VMLog. Everything upstream
	 * (hook -> record build -> xom_emitter) is byte-identical; here the VMFUNC
	 * EPT[0]->EPT[1] round trip is replaced by a bare no-op VMCALL 200, so the
	 * guest still pays a VM exit of comparable cost but the 40B record is simply
	 * discarded host-side. No CR3 bounce, no vmfunc, no logger_trampoline, no
	 * return anchor — so this build needs no EPT[1] bring-up (see vmlog_init).
	 */
	asm(
		"movl $200, %eax\n\t"
		".byte 0x0f, 0x01, 0xc1\n\t"   /* vmcall (VMCALL 200: host no-op) */
		"ret\n\t"
		".balign 4096, 0xcc\n\t"
	);
#else
	asm(
		/*
		 * Entry prologue (exactly 0x1E = 30 bytes so the vmfunc(1) RIP lands at
		 * VMFUNC_STUB_ENTRY_END_OFF). cli/sti live at the XOM entry/exit (one
		 * interrupt-free region per record); this stub does pure domain crossing.
		 */
		"movq %cr3, %r10\n\t"
		"movq %rcx, %r9\n\t"
		/*
		 * The bounce CR3 GPA is randomized per-VM by the host. This immediate
		 * (at stub-relative offset 0x09) is a SENTINEL placeholder; the host verifies it
		 * and overwrites it with the real base at VMCALL_SET_EPT, before this
		 * stub ever runs. The guest never learns the real base.
		 */
		"movabs $" __stringify(BPT_CR3_PLACEHOLDER) ", %rax\n\t"
		"movq %rax, %cr3\n\t"
		"xorl %eax, %eax\n\t"
		"movl $1, %ecx\n\t"
		".byte 0x0f, 0x01, 0xd4\n\t"
		/*
		 * logger_trampoline image runs here (under EPT[1]); it ends with
		 * vmfunc(0) at VMFUNC_EXIT_SITE_OFF → next RIP = VMFUNC_RETURN_ANCHOR_OFF.
		 */
		".fill (" __stringify(VMFUNC_RETURN_ANCHOR_OFF - VMFUNC_STUB_ENTRY_END_OFF) "), 1, 0x06\n\t"
		/*
		 * Return anchor at VMFUNC_RETURN_ANCHOR_OFF.  Restore the saved kernel CR3 (r10) with bit63
		 * (NOFLUSH) SET via btsq $63 — the EP4TA_1 excursion never invalidated the
		 * kernel PCID's EPT[0] mappings, so re-flushing them here is redundant, and
		 * this per-record flush was the dominant crossing cost.  Requires guest
		 * CR4.PCIDE=1 (host verifies at VMCALL_SET_EPT; bit63 is reserved-#GP
		 * otherwise).  btsq(5) + movq r10->cr3(4) + ret(1) = 10B <= 11B window.
		 */
		"btsq $63, %r10\n\t"
		".byte 0x41, 0x0f, 0x22, 0xda\n\t"
		"ret\n\t"
		/* Phase 2: no `.balign 4096` — the stub is a ~269 B pocket, not a full
		 * page.  Its end (return anchor + ret) is followed immediately by the
		 * next .vmfunc_critical function; the host only maps [+0x1E, +0x103) into
		 * EPT[1], so nothing past the anchor is ever executed in the crossing. */
	);
#endif /* VMEXIT_CONTROL */
}
STACK_FRAME_NON_STANDARD(xom_vmfunc);

/* -------------------------------------------------------------------------- */
/* xom_emitter — THE single delivery call-site (the only xom_vmfunc callq in  */
/* the whole region). Every record builder funnels its 40B chunk (five LE u64  */
/* words) through here.                                                        */
/*                                                                            */
/* Naked + basic asm (mirrors the crossing stub): the `call xom_vmfunc` is     */
/* the FIRST instruction, so the sink sits at offset 0 of the symbol. The five */
/* args (c0..c4 in rdi,rsi,rdx,rcx,r8) pass straight through, same ABI as      */
/* xom_vmfunc. STATIC + its module kallsyms entry is scrubbed at build, so an  */
/* attacker cannot kallsyms-resolve this sink.                                 */
/* -------------------------------------------------------------------------- */
/* Reached only by direct calls, and `call xom_vmfunc` must stay at offset 0. */
static __attribute__((naked, no_instrument_function, section(".vmfunc_critical")))
void xom_emitter(__u64 c0, __u64 c1, __u64 c2, __u64 c3, __u64 c4)
{
	asm(
#ifdef VMEXIT_CONTROL
		/* VMexit build: the stub is a no-op VMCALL 200, the region is never copied
		 * or relocated, so the compiler's intra-region rel32 stays valid — keep the
		 * plain direct call and no rebind is needed. */
		"call xom_vmfunc\n\t"
		"ret\n\t"
#else
		/* Phase 3: `call xom_vmfunc` shipped as a bare 0xE8 + rel32 PLACEHOLDER,
		 * the same shape xom_bind_fbody() rebinds for trampoline bodies.  Reason:
		 * self_copy relocates the crossing-stub pocket to a random offset, so the
		 * emitter and its target no longer move together — the intra-region rel32
		 * is no longer copy-safe and must be re-derived against the moved stub.
		 * The rebind (xom_patch_sentinel) runs inside xom_bind_fbody, so it covers
		 * BOTH the self-copy and the in-place seal paths.  (Distinct sentinel not
		 * needed: the emitter holds exactly this one placeholder, first-match is it.) */
		".byte 0xE8\n\t"
		".long " __stringify(XOM_FBODY_SENTINEL_HEX) "\n\t"
		"ret\n\t"
#endif
	);
}
STACK_FRAME_NON_STANDARD(xom_emitter);

/* xom_va_readable / xom_probe_read — self-contained fault-free readers (forward
 * declared above, near the copy_from_*_nofault macros, which is also why they
 * are emitted early in the region). noinline __xom keeps each as a single
 * shared in-region body. */
/* Where va's byte lies in the kernel's direct map, or 0 if va is not mapped. */
static noinline __xom unsigned long xom_walk(unsigned long va)
{
	unsigned long cr3, cr4;
	u64 *t, e;
	int lvl, shift;
	/* Load page_offset_base and physical_mask by ABSOLUTE address (movabs ->
	 * R_X86_64_64) rather than the rip-relative (R_X86_64_PC32) access that
	 * __va()/PTE_PFN_MASK emit by default.  A block memcpy of .vmfunc_critical
	 * to a persistent module_alloc block (moduleless survival) preserves absolute
	 * references verbatim but would corrupt any PC32 displacement (its target is
	 * relative to the instruction's ORIGINAL address).  These two are kept
	 * absolute by routing them through a movabs'd pointer + register-indirect
	 * load; any remaining pc-relative sites (e.g. `current` as %gs:disp(%rip)
	 * on >= 6.9 with CONFIG_USE_X86_SEG_SUPPORT) are patched after the copy by
	 * the build-time .xom_pcrel table in vmlog_self_copy. */
	unsigned long *pob_p, *pm_p, pob, pfn_mask;

	asm("movabs $page_offset_base, %0" : "=r"(pob_p));
	asm("movabs $physical_mask, %0"    : "=r"(pm_p));
	pob      = *pob_p;                 /* __va(x) == x + page_offset_base */
	pfn_mask = *pm_p & PAGE_MASK;      /* PTE_PFN_MASK == physical_mask & PAGE_MASK */

	asm volatile("mov %%cr3,%0" : "=r"(cr3));
	asm volatile("mov %%cr4,%0" : "=r"(cr4));
	t = (u64 *)(pob + (cr3 & pfn_mask));           /* __va(cr3 & PTE_PFN_MASK) */
	if (cr4 & (1UL << 12)) { lvl = 5; shift = 48; }   /* CR4.LA57 -> 5-level */
	else                   { lvl = 4; shift = 39; }
	/* The walk looks at the low bits only; a load of va does not. */
	if ((long)(va << (55 - shift)) >> (55 - shift) != (long)va)
		return 0;
	for (; lvl >= 1; lvl--, shift -= 9) {
		e = t[(va >> shift) & 511];
		if (!(e & _PAGE_PRESENT))
			return 0;                     /* not-present -> skip (== nofault fail) */
		if (lvl == 1 || (e & _PAGE_PSE)) {    /* a leaf: 4K, or a huge page */
			unsigned long in = (1UL << shift) - 1;

			return pob + (e & pfn_mask & ~in) + (va & in);
		}
		t = (u64 *)(pob + (e & pfn_mask));    /* __va(e & PTE_PFN_MASK) */
	}
	return 0;
}

static noinline __xom bool xom_va_readable(unsigned long va)
{
	return xom_walk(va) != 0;
}

/* The address to read va's page through. A user page is read through the direct
 * map: another thread can unmap it between the walk and the load, and a load of
 * va itself would then fault with interrupts off. The direct map does not follow
 * munmap, so what is left is a stale byte. The second walk leaves out pages that
 * are not in it (device memory, memfd_secret). No SMAP override is needed. */
static noinline __xom unsigned long xom_src(unsigned long va)
{
	unsigned long d = xom_walk(va);

	if ((long)va < 0)
		return d ? va : 0;
	return d && xom_walk(d) == d ? d : 0;
}

/* n is at most a page. All of it or nothing. */
static noinline __xom long xom_probe_read(void *dst, unsigned long va,
				   __kernel_size_t n)
{
	unsigned long here = PAGE_SIZE - (va & ~PAGE_MASK);
	const volatile char *s = (const volatile char *)xom_src(va), *s2 = NULL;
	volatile char *d = dst;
	__kernel_size_t i;

	if (!s)
		return -1;
	if (n > here) {                                /* page-crossing */
		s2 = (const volatile char *)xom_src(va + here);
		if (!s2)
			return -1;
	}
	/* explicit volatile byte loop: a variable-length __builtin_memcpy can
	 * lower to `call memcpy` — an external call that would reintroduce a
	 * protected kernel range. This keeps the region call-free. */
	for (i = 0; i < n; i++)
		d[i] = i < here ? s[i] : s2[i - here];
	return 0;
}

/* Split a 40B chunk into five LE u64 words and emit.  De-inlined (noinline): one
 * shared in-region body instead of ~39 inlined copies (XOM shrink).  Still funnels
 * through the naked xom_emitter, whose `call xom_vmfunc` at offset 0 stays THE
 * single crossing call-site. */
static noinline __xom void xom_slicer(const __u8 *chunk)
{
	__u64 c0, c1, c2, c3, c4;

	__builtin_memcpy(&c0, chunk + 0,  8);
	__builtin_memcpy(&c1, chunk + 8,  8);
	__builtin_memcpy(&c2, chunk + 16, 8);
	__builtin_memcpy(&c3, chunk + 24, 8);
	__builtin_memcpy(&c4, chunk + 32, 8);
	xom_emitter(c0, c1, c2, c3, c4);
}

/* -------------------------------------------------------------------------- */
/* Chunk-assembly machinery. The 3 context helpers below supply the clock and   */
/* the delivery sink; the machinery proper (raw_record_*, submit_layout,         */
/* variable-width + body-chunk split) builds the 40B record chunks.             */
/* -------------------------------------------------------------------------- */
/* Raw TSC timestamp, read inline via rdtsc — no external call and no fault, so
 * the XOM region stays self-contained for timestamps. The wire ts field carries
 * raw TSC ticks; the host parser converts to ns using the known TSC frequency. */
static __always_inline __xom __u64 xom_rdtsc(void)
{
	__u32 lo, hi;
	asm volatile("rdtsc" : "=a"(lo), "=d"(hi));
	return ((__u64)hi << 32) | lo;
}
#define VMLOG_TSC()           xom_rdtsc()
#define VMLOG_EMIT_CHUNK(c)   xom_slicer(c)
#define VMLOG_TID32()         ((__u32)current->pid)

/* User-memory reads for the S/D/SA (string/data/argv) machinery: fixed lengths
 * use copy_from_user_nofault() (xom_probe_read, see the macros above), strings
 * vmlog_read_ustr_, which looks each page up once and reads until NUL, the size
 * cap or an unmapped page: strlen+1 / size on truncation / negative on fault. */
static noinline __xom int vmlog_read_ustr_(void *d, int sz, const void *s)
{
	char *dst = d;
	unsigned long va = (unsigned long)s, src = 0;
	int i;

	if (sz <= 0)
		return 0;
	for (i = 0; i < sz; i++, va++, src++) {
		if (!i || !(va & ~PAGE_MASK)) {
			src = xom_src(va);
			if (!src) {
				dst[i] = '\0';
				return i ? i + 1 : -14;   /* -EFAULT if nothing read */
			}
		}
		dst[i] = *(const volatile char *)src;
		if (!dst[i])
			return i + 1;                     /* strlen+1 (incl NUL) */
	}
	dst[sz - 1] = '\0';                               /* truncated at cap */
	return sz;
}

/* ===== VMLog chunk-assembly machinery ===== */
/*
 * Builds the 40B VMLog record chunks. Three context helpers are defined above
 * before this point:
 *
 *   VMLOG_TSC()           -> raw TSC timestamp
 *   VMLOG_EMIT_CHUNK(c)   -> deliver one 40B chunk to the delivery sink
 *   VMLOG_TID32()         -> low 32 bits of current pid/tgid (body owner tid)
 *
 * Layouts: numeric (L_A0..L_A5), string (S), binary (D) and exec (C1/SA16).
 */

#define RAW_RECORD_MAX_LONGS 5
#define RAW_RECORD_MAX_STRS  3
#define RAW_RECORD_MAX_DATA  1

struct raw_record {
    __u8  record_id;
    __u64 ts;
    __u64 pidtid;

    __u8 long_ctr;
    long longs[RAW_RECORD_MAX_LONGS];

    __u8 str_ctr;
    const char __user *str_ptrs[RAW_RECORD_MAX_STRS];

    __u8 data_ctr;
    const void __user *data_ptrs[RAW_RECORD_MAX_DATA];
    long data_lens[RAW_RECORD_MAX_DATA];

    __u8 exec_argc;
    __u8 exec_envc;
    const char __user *exec_path_ptr;
    const char __user *const __user *exec_uargv_ptr;
    const char __user *const __user *exec_uenvp_ptr;
    __u8 is_exec;
};

struct body_type_a_plan {
    /* body_needed and val_ctr are kept NON-adjacent (a `long` between the two
     * __u8s) so gcc-12 (Debian 6.1) cannot coalesce their two constant field
     * inits into a single 16-bit store that it then pools into .rodata and loads
     * pc-relative (movzwl .LCxx(%rip)).  Such a rodata load breaks the XOM copy:
     * even if vmlog_self_copy's .xom_pcrel fixup re-aims it, the module .rodata
     * is freed on the moduleless rmmod, so the copy must be self-contained.  STACK-LOCAL plan accessed only by field name +
     * memset-by-sizeof, so reordering is layout-safe; gcc-13 (6.6/6.8) emits
     * immediates regardless (no change there). */
    __u8 body_needed;
    long v1;
    __u8 val_ctr;
    long v2;
};

static noinline __xom void
raw_record_init(struct raw_record *b, __u8 record_id, __u64 pidtid)
{
    /*
     * Caller should declare:
     *   struct raw_record b = {};
     *
     * Do not memset the full struct here. Keeping init narrow avoids touching
     * unnecessary stack bytes and keeps the generated code smaller.
     */
    b->record_id = record_id;
    b->ts = VMLOG_TSC();
    b->pidtid = pidtid;

    b->long_ctr = 0;
    b->str_ctr = 0;
    b->data_ctr = 0;

    /* exec_argc/exec_envc are the struct's only ADJACENT __u8 pair; writing both
     * to 0 here lets gcc-12 (Debian 6.1) coalesce them into one 16-bit zero store
     * that it then pools into .rodata and loads pc-relative (movzwl .LC0(%rip)) —
     * a rodata ref the self-contained XOM copy must not have (breaks vmlog_self_copy
     * + freed on moduleless rmmod).  Every caller already declares `struct
     * raw_record b = {}` (zero-inits the whole struct), so these two are redundant;
     * dropping them removes the merge with no behavior change (gcc-13 was immediate
     * regardless). */
    b->exec_path_ptr = 0;
    b->exec_uargv_ptr = 0;
    b->exec_uenvp_ptr = 0;
    b->is_exec = 0;
}

static noinline __xom int
raw_record_add_long(struct raw_record *b, long v)
{
    if (b->long_ctr >= RAW_RECORD_MAX_LONGS)
        return -1;

    b->longs[b->long_ctr++] = v;
    return 0;
}

static noinline __xom void
build_base_hdr(const struct raw_record *r,
               __u8 *base,
               __u8 body_flag,
               __u32 *idx)
{
    __builtin_memset(base, 0, BPF_CHUNK_SIZE);

    base[BASE_OFF_META] =
        (r->record_id & RECORD_ID_MASK) |
        (body_flag ? BODY_FLAG : 0);

    __builtin_memcpy(base + BASE_OFF_TS,
                     &r->ts,
                     sizeof(r->ts));

    base[BASE_OFF_WIDTH_DESC] = 0;

    *idx = BASE_HDR_SIZE;
}

/* width_desc slot shifts (vmlog_abi.h: pidtid=7..6, A1=5..4, A2=3..2, A3=1..0).
 * add_base_slot below writes the width_desc bits for each slot. */
#define BASE_WIDTH_SHIFT_PIDTID  6
#define BASE_WIDTH_SHIFT_A1      4
#define BASE_WIDTH_SHIFT_A2      2
#define BASE_WIDTH_SHIFT_A3      0

static noinline __xom __u8
add_base_long_raw(__u8 *base, __u32 *idx, long val)
{
    if (*idx >= BPF_CHUNK_SIZE)
        return 0;

    if ((long)(__s8)val == val) {
        if (*idx + 1 > BPF_CHUNK_SIZE)
            return 0;

        base[*idx] = (__u8)val;
        *idx += 1;
        return 0;
    }

    if ((long)(__s16)val == val) {
        if (*idx + 2 > BPF_CHUNK_SIZE)
            return 0;

        base[*idx]     = (__u8)val;
        base[*idx + 1] = (__u8)(val >> 8);
        *idx += 2;
        return 1;
    }

    if ((long)(__s32)val == val) {
        if (*idx + 4 > BPF_CHUNK_SIZE)
            return 0;

        base[*idx]     = (__u8)val;
        base[*idx + 1] = (__u8)(val >> 8);
        base[*idx + 2] = (__u8)(val >> 16);
        base[*idx + 3] = (__u8)(val >> 24);
        *idx += 4;
        return 2;
    }

    if (*idx + 8 > BPF_CHUNK_SIZE)
        return 0;

    __builtin_memcpy(base + *idx, &val, 8);
    *idx += 8;
    return 3;
}

/* Encode one width-described base slot (pidtid or A1..A3): pick the minimal
 * signed width via add_base_long_raw, then OR its 2-bit width code into
 * width_desc at the slot's shift. One slot-parameterized fn handles all four
 * slots (pidtid + A1..A3). */
static noinline __xom int
add_base_slot(__u8 *base, __u32 *idx, long val, __u8 width_shift)
{
    __u32 before = *idx;
    __u8 w;

    w = add_base_long_raw(base, idx, val);

    if (*idx == before)
        return 0;

    base[BASE_OFF_WIDTH_DESC] |= (w << width_shift);
    return 1;
}

static noinline __xom int
add_base_fixed8(__u8 *base, __u32 *idx, long val)
{
    if (*idx + 8 > BPF_CHUNK_SIZE)
        return 0;

    __builtin_memcpy(base + *idx, &val, 8);
    *idx += 8;

    return 1;
}

static noinline __xom __u32
base_remain(__u32 idx)
{
    if (idx >= BPF_CHUNK_SIZE)
        return 0;

    return BPF_CHUNK_SIZE - idx;
}

static noinline __xom void
plan_base_a4_a5(__u8 *base, __u32 *idx,
                 const struct raw_record *r,
                 struct body_type_a_plan *p)
{
    __u32 rbytes = base_remain(*idx);

    p->body_needed = 0;
    p->val_ctr = 0;
    p->v1 = 0;
    p->v2 = 0;

    if (r->long_ctr <= 3)
        return;

    if (r->long_ctr == 4) {
        if (rbytes >= 8) {
            add_base_fixed8(base, idx, r->longs[3]);
            return;
        }

        p->body_needed = 1;
        p->val_ctr = 1;
        p->v1 = r->longs[3];
        return;
    }

    if (r->long_ctr >= 5) {
        if (rbytes >= 16) {
            add_base_fixed8(base, idx, r->longs[3]);
            add_base_fixed8(base, idx, r->longs[4]);
            return;
        }

        if (rbytes >= 8) {
            /*
             * A4 remains in base, A5 spills.
             */
            add_base_fixed8(base, idx, r->longs[3]);

            p->body_needed = 1;
            p->val_ctr = 1;
            p->v1 = r->longs[4];
            return;
        }

        /*
         * A4 and A5 both spill.
         */
        p->body_needed = 1;
        p->val_ctr = 2;
        p->v1 = r->longs[3];
        p->v2 = r->longs[4];
        return;
    }

    return;
}

static noinline __xom void
build_body(__u8 *body,
           __u8 body_type,
           __u16 body_idx,
           __u8 end_flag,
           __u8 trunc_flag,
           const __u8 *payload)
{
    __u8 meta;
    __u32 tid = VMLOG_TID32();

    __builtin_memset(body, 0, BPF_CHUNK_SIZE);

    __builtin_memcpy(body + BODY_OFF_OWNER_TID, &tid, sizeof(tid));

    /* v2 meta: MAGIC | type | trunc | end | body_idx[10:8]  (body_id removed) */
    meta = BODY_MAGIC |
           ((body_type << BODY_TYPE_SHIFT) & BODY_TYPE_MASK) |
           ((__u8)((body_idx >> 8) & BODY_IDX_HI_MASK));

    if (trunc_flag)
        meta |= BODY_TRUNC;
    if (end_flag)
        meta |= BODY_END;

    body[BODY_OFF_META]  = meta;
    body[BODY_OFF_IDXLO] = (__u8)(body_idx & 0xFFU);

    if (payload) {
        __builtin_memcpy(body + BODY_OFF_PAYLOAD,
                         payload,
                         BODY_PAYLOAD_SIZE);
    }
}

/* ------------------------------------------------------------------------- */
/* v2 stream writers: S/SA fields are NUL-terminated and concatenated into ONE */
/* body_type stream ([f0\0][f1\0]...), chunks sequenced by body_idx, END on the */
/* last. Field COUNT comes from the record layout (S) or C1/argc (SA). No       */
/* per-field length prefix, no per-field body_id. Safety cap BODY_STREAM_MAX_   */
/* CHUNKS (~68KB/stream) — real records are never length-truncated.             */
/* ------------------------------------------------------------------------- */
static noinline __xom int
stream_append(__u8 body_type, const char __user *s,
              __u8 *body, __u8 *payload, __u32 *pfill, __u16 *idx)
{
    __u8 win[BODY_PAYLOAD_SIZE + 2] __attribute__((aligned(8)));
    __u32 foff = 0;
    int fdone = 0;

    while (!fdone) {
        int n = s ? vmlog_read_ustr_(win, sizeof(win), s + foff) : 0;
        __u32 nb, i;

        if (n <= 0) {
            win[0] = 0;                 /* empty/fault -> just the NUL sep */
            nb = 1;
            fdone = 1;
        } else if ((__u32)n <= BODY_PAYLOAD_SIZE + 1U) {
            nb = (__u32)n;              /* NUL found in window; append incl NUL */
            fdone = 1;
        } else {
            nb = BODY_PAYLOAD_SIZE;     /* window full, no NUL yet; continue */
            foff += BODY_PAYLOAD_SIZE;
        }

        for (i = 0; i < nb; i++) {
            payload[(*pfill)++] = win[i];
            if (*pfill == BODY_PAYLOAD_SIZE) {
                __u8 last = (*idx >= BODY_IDX_MAX);

                build_body(body, body_type, *idx, last, last, payload);
                VMLOG_EMIT_CHUNK(body);
                if (last)
                    return 1;          /* stream safety cap hit -> truncated */
                (*idx)++;
                __builtin_memset(payload, 0, BODY_PAYLOAD_SIZE);
                *pfill = 0;
            }
        }
    }
    return 0;
}

static noinline __xom void
emit_body_type_s_stream(const char __user *const *fields, __u8 nfields)
{
    __u8 body[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u8 payload[BODY_PAYLOAD_SIZE] __attribute__((aligned(8)));
    __u32 pfill = 0;
    __u16 idx = 0;
    __u8 fi;

    __builtin_memset(payload, 0, sizeof(payload));

    for (fi = 0; fi < nfields; fi++)
        if (stream_append(BODY_TYPE_S, fields[fi], body, payload, &pfill, &idx))
            return;

    build_body(body, BODY_TYPE_S, idx, 1, 0, payload);
    VMLOG_EMIT_CHUNK(body);
}

static noinline __xom void
emit_body_type_a(const struct body_type_a_plan *p)
{
    __u8 body[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u8 payload[BODY_PAYLOAD_SIZE] __attribute__((aligned(8)));

    if (!p->body_needed)
        return;

    __builtin_memset(payload, 0, sizeof(payload));

    if (p->val_ctr >= 1)
        __builtin_memcpy(payload + 0, &p->v1, 8);

    if (p->val_ctr >= 2)
        __builtin_memcpy(payload + 8, &p->v2, 8);

    build_body(body, BODY_TYPE_A, 0 /*idx*/, 1 /*end*/, 0 /*trunc*/, payload);

    VMLOG_EMIT_CHUNK(body);
}

static noinline __xom int
build_base_payload_A2(__u8 *base, __u32 *idx,
                      const struct raw_record *r)
{
    if (r->long_ctr < 2)
        return 0;

    if (!add_base_slot(base, idx, (long)r->pidtid, BASE_WIDTH_SHIFT_PIDTID))
        return 0;

    if (!add_base_slot(base, idx, r->longs[0], BASE_WIDTH_SHIFT_A1))
        return 0;

    if (!add_base_slot(base, idx, r->longs[1], BASE_WIDTH_SHIFT_A2))
        return 0;

    return 1;
}

static noinline __xom int
build_base_payload_A3(__u8 *base, __u32 *idx,
                      const struct raw_record *r)
{
    if (r->long_ctr < 3)
        return 0;

    if (!add_base_slot(base, idx, (long)r->pidtid, BASE_WIDTH_SHIFT_PIDTID))
        return 0;

    if (!add_base_slot(base, idx, r->longs[0], BASE_WIDTH_SHIFT_A1))
        return 0;

    if (!add_base_slot(base, idx, r->longs[1], BASE_WIDTH_SHIFT_A2))
        return 0;

    if (!add_base_slot(base, idx, r->longs[2], BASE_WIDTH_SHIFT_A3))
        return 0;

    return 1;
}


/* -------------------------------------------------------------------------- */
/* Numeric base assembly (direct, no raw_record).                               */
/*                                                                            */
/* The hot path (close/read/write/...) builds its 40B base chunk STRAIGHT from   */
/* scalar args: no 168B raw_record is zeroed, and the A-values are not           */
/* round-tripped through longs[]. pidtid + A1..A3 are width-encoded straight     */
/* into base; A4/A5 spill to one A-body chunk.                                    */
/* String/data/exec layouts use raw_record (they carry str/data/exec fields).    */
/* -------------------------------------------------------------------------- */

/* A4/A5 spill planner — scalar-arg twin of plan_base_a4_a5 (which reads a
 * raw_record). n == number of A-values; a4/a5 = 4th/5th values. Same spill
 * decisions and same emitted bytes. */
static noinline __xom void
plan_a4_a5_direct(__u8 *base, __u32 *idx, __u8 n, long a4, long a5,
                  struct body_type_a_plan *p)
{
    __u32 rbytes = base_remain(*idx);

    p->body_needed = 0;
    p->val_ctr = 0;
    p->v1 = 0;
    p->v2 = 0;

    if (n <= 3)
        return;

    if (n == 4) {
        if (rbytes >= 8) {
            add_base_fixed8(base, idx, a4);
            return;
        }
        p->body_needed = 1;
        p->val_ctr = 1;
        p->v1 = a4;
        return;
    }

    /* n >= 5 */
    if (rbytes >= 16) {
        add_base_fixed8(base, idx, a4);
        add_base_fixed8(base, idx, a5);
        return;
    }
    if (rbytes >= 8) {
        add_base_fixed8(base, idx, a4);
        p->body_needed = 1;
        p->val_ctr = 1;
        p->v1 = a5;
        return;
    }
    p->body_needed = 1;
    p->val_ctr = 2;
    p->v1 = a4;
    p->v2 = a5;
}

/* Direct numeric emitter shared by xom_builder_A0..A5. n = arg count (0..5); the
 * unused trailing args are 0. Header is inlined build_base_hdr (body_flag starts
 * 0, set only after an A4/A5 spill). */
static noinline __xom void
emit_base_numeric(__u8 rid, long a1, long a2, long a3, long a4, long a5, __u8 n)
{
    __u8 base[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u32 idx;
    __u64 pidtid = xom_pidtid();
    __u64 ts = VMLOG_TSC();
    struct body_type_a_plan aplan = {};

    __builtin_memset(base, 0, BPF_CHUNK_SIZE);
    base[BASE_OFF_META] = (rid & RECORD_ID_MASK);
    __builtin_memcpy(base + BASE_OFF_TS, &ts, sizeof(ts));
    base[BASE_OFF_WIDTH_DESC] = 0;
    idx = BASE_HDR_SIZE;

    if (!add_base_slot(base, &idx, (long)pidtid, BASE_WIDTH_SHIFT_PIDTID))
        return;
    if (n >= 1 && !add_base_slot(base, &idx, a1, BASE_WIDTH_SHIFT_A1))
        return;
    if (n >= 2 && !add_base_slot(base, &idx, a2, BASE_WIDTH_SHIFT_A2))
        return;
    if (n >= 3 && !add_base_slot(base, &idx, a3, BASE_WIDTH_SHIFT_A3))
        return;

    if (n >= 4)
        plan_a4_a5_direct(base, &idx, n, a4, a5, &aplan);

    if (aplan.body_needed)
        base[BASE_OFF_META] |= BODY_FLAG;

    VMLOG_EMIT_CHUNK(base);
    emit_body_type_a(&aplan);
}


/* ========================================================================== */
/* S / D / SA (string / data / exec-argv) body machinery                       */
/* Emits chunks via VMLOG_EMIT_CHUNK(); user reads call copy_from_user_nofault  */
/* (fixed length) or vmlog_read_ustr_ (strings) directly.                       */
/* ========================================================================== */

/* ---- adders ---- */
static noinline __xom int
raw_record_add_user_str(struct raw_record *b,
                           const char __user *str_ptr)
{
    if (b->str_ctr == 0) {
        b->str_ptrs[0] = str_ptr;
        b->str_ctr = 1;
        return 0;
    }

    if (b->str_ctr == 1) {
        b->str_ptrs[1] = str_ptr;
        b->str_ctr = 2;
        return 0;
    }

    if (b->str_ctr == 2) {
        b->str_ptrs[2] = str_ptr;
        b->str_ctr = 3;
        return 0;
    }

    return -1;
}

/* -------------------------------------------------------------------------- */
/* Add user binary D-field                                                     */
/* -------------------------------------------------------------------------- */

static noinline __xom int
raw_record_add_user_data(struct raw_record *b,
                            const void __user *data_ptr,
                            long data_len)
{
    if (data_len < 0)
        data_len = 0;

    if (b->data_ctr == 0) {
        b->data_ptrs[0] = data_ptr;
        b->data_lens[0] = data_len;
        b->data_ctr = 1;
        return 0;
    }

    return -1;
}

/* -------------------------------------------------------------------------- */
/* Emit BODY_TYPE_D                                                            */
/*                                                                            */
/* BODY_TYPE_D is binary data. It is emitted as a D stream:                    */
/*   first chunk payload: [len:1B][data bytes up to 33B]                       */
/*   next chunks payload:  [data bytes up to 34B]                              */
/*                                                                            */
/* The len byte appears only once, at the beginning of the D stream.           */
/*                                                                            */
/* Read the (<= MAX_DATA_LEN = 128) user bytes once into a small [len][bytes] */
/* stack scratch (tmp), then slice it into BODY_PAYLOAD_SIZE payloads.        */
/*                                                                            */
/* Semantics:                                                                   */
/*   - no pointer / non-positive length / first read failure emits len=0 body  */
/*   - trunc flag is attached only to the end chunk                             */
/* -------------------------------------------------------------------------- */
static noinline __xom void
emit_body_type_d(const void __user *data_ptr, long data_len)
{
    __u8 body[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u8 payload[BODY_PAYLOAD_SIZE] __attribute__((aligned(8)));
    __u8 tmp[MAX_DATA_LEN + 1U] __attribute__((aligned(8)));   /* [len][bytes] */
    __u32 copy_len, total, off;
    __u16 idx = 0;
    __u8 trunc = 0;

    if (!data_ptr || data_len <= 0)
        copy_len = 0;
    else if (data_len > MAX_DATA_LEN) {
        copy_len = MAX_DATA_LEN;
        trunc = 1;
    } else {
        copy_len = (__u32)data_len;
    }

    __builtin_memset(tmp, 0, sizeof(tmp));
    if (copy_len && copy_from_user_nofault(tmp + 1, data_ptr, copy_len))
        copy_len = 0;               /* fault -> empty sockaddr */
    tmp[0] = (__u8)copy_len;        /* 1-byte length prefix (MAX_DATA_LEN<=255) */
    total = 1U + copy_len;

    off = 0;
    while (off < total) {
        __u32 n = total - off;
        __u8 end;

        if (n > BODY_PAYLOAD_SIZE)
            n = BODY_PAYLOAD_SIZE;
        __builtin_memset(payload, 0, sizeof(payload));
        __builtin_memcpy(payload, tmp + off, n);
        off += n;
        end = (off >= total);
        build_body(body, BODY_TYPE_D, idx, end, end ? trunc : 0, payload);
        VMLOG_EMIT_CHUNK(body);
        idx++;
    }
}


/* -------------------------------------------------------------------------- */
/* Base inline field bytes                                                     */
/*                                                                            */
/* Used only for full-inline S/D attempt.                                      */
/*                                                                            */
/* Inline field format:                                                        */
/*   [field_len:1B][field_bytes...]                                            */
/*                                                                            */
/* Writes the length byte at base[off], then copies the whole remaining base   */
/* width (BPF_CHUNK_SIZE-1-off bytes) from src. src is a zero-padded 40B        */
/* scratch buffer, so copying the full width writes exactly n field bytes       */
/* followed by zeros — identical to encoding just the n bytes.                 */
/* -------------------------------------------------------------------------- */
static noinline __xom int
add_base_field_bytes(__u8 *base, __u32 *idx,
                     const __u8 *src, __u32 len)
{
    __u32 off = *idx;
    __u32 n = len;

    if (off >= BPF_CHUNK_SIZE)
        return 0;

    if (n > BPF_CHUNK_SIZE - 1U - off)
        return 0;

    base[off] = (__u8)n;
    if (off < BPF_CHUNK_SIZE - 1U)
        __builtin_memcpy(base + off + 1, src, BPF_CHUNK_SIZE - 1U - off);
    *idx = off + 1U + n;
    return 1;
}

/* -------------------------------------------------------------------------- */
/* Base inline primitive helpers                                               */
/*                                                                            */
/* These helpers try to encode exactly one S/D field into the base chunk.      */
/* They write nothing on failure (add_base_field_bytes checks fit before any   */
/* write; the S2/S3 wrappers snapshot/restore), so on failure the submitters   */
/* flip BODY_FLAG in place and emit the same base.                            */
/* -------------------------------------------------------------------------- */
static noinline __xom int
try_base_inline_s(__u8 *base, __u32 *idx, const char __user *s)
{
    __u8 tmp[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u32 off;
    __u32 rem;
    __u32 len;
    int n;

    off = *idx;

    if (off >= BPF_CHUNK_SIZE)
        return 0;

    rem = BPF_CHUNK_SIZE - off;

    __builtin_memset(tmp, 0, sizeof(tmp));

    if (!s)
        return add_base_field_bytes(base, idx, tmp, 0);

    /* Lever 2: cap the trial read at the inline budget (rem), not the full 40B —
     * the inline decision only needs whether NUL lands within rem-1; a fitting
     * string is still fully captured, a spilling one is not read to full length. */
    n = vmlog_read_ustr_(tmp, rem, s);

    if (n <= 0)
        return add_base_field_bytes(base, idx, tmp, 0);

    /* vmlog_read_ustr_(tmp, rem, s) can only return 1..rem here. */
    len = (__u32)n;

    if (len > BPF_CHUNK_SIZE)
        return 0;

    if (len > rem - 1)
        return 0;

    return add_base_field_bytes(base, idx, tmp, len);
}

static noinline __xom int
build_base_payload_exec_A3C1(__u8 *base, __u32 *idx,
                             const struct raw_record *r)
{
    if (r->long_ctr < 3)
        return 0;

    if (!add_base_slot(base, idx, (long)r->pidtid, BASE_WIDTH_SHIFT_PIDTID))
        return 0;

    if (!add_base_slot(base, idx, r->longs[0], BASE_WIDTH_SHIFT_A1))
        return 0;

    if (!add_base_slot(base, idx, r->longs[1], BASE_WIDTH_SHIFT_A2))
        return 0;

    if (!add_base_slot(base, idx, r->longs[2], BASE_WIDTH_SHIFT_A3))
        return 0;

    if (*idx >= BPF_CHUNK_SIZE)
        return 0;

    base[*idx] = r->exec_argc;
    *idx += 1;

    if (*idx >= BPF_CHUNK_SIZE)
        return 0;

    base[*idx] = r->exec_envc;
    *idx += 1;

    return 1;
}

/* -------------------------------------------------------------------------- */
/* BODY_TYPE_S / BODY_TYPE_D policy helpers                                    */
/*                                                                            */
/* S fields go out as a v2 NUL-terminated stream (body_idx-sequenced); D as a  */
/* [len:1B][bytes] stream. No per-field body_id.                               */
/* -------------------------------------------------------------------------- */

static noinline __xom void
emit_s1_body_policy(const struct raw_record *r)
{
    emit_body_type_s_stream(r->str_ptrs, 1);
}

static noinline __xom void
emit_d1_body_policy(const struct raw_record *r)
{
    emit_body_type_d(r->data_ptrs[0], r->data_lens[0]);
}

static noinline __xom int
emit_exec_base_A3C1(const struct raw_record *r)
{
    __u8 base[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u32 idx;

    build_base_hdr(r, base, 1, &idx);

    if (!build_base_payload_exec_A3C1(base, &idx, r))
        return 0;

    VMLOG_EMIT_CHUNK(base);
    return 1;
}

/* ---- inline-D base helper ---- */
static noinline __xom int
try_base_inline_d(__u8 *base, __u32 *idx,
                  const void __user *data_ptr, long data_len)
{
    __u8 tmp[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u32 copy_len;
    __u32 rem;

    if (*idx >= BPF_CHUNK_SIZE)
        return 0;

    rem = BPF_CHUNK_SIZE - *idx;

    __builtin_memset(tmp, 0, sizeof(tmp));

    if (!data_ptr || data_len <= 0)
        return add_base_field_bytes(base, idx, tmp, 0);

    if (data_len > MAX_DATA_LEN)
        copy_len = MAX_DATA_LEN;
    else
        copy_len = (__u32)data_len;

    if (copy_len > rem - 1)
        return 0;

    if (copy_from_user_nofault(tmp, data_ptr, copy_len))
        return add_base_field_bytes(base, idx, tmp, 0);

    return add_base_field_bytes(base, idx, tmp, copy_len);
}

/* -------------------------------------------------------------------------- */
/* L_A4S1 / L_A5S1                                                             */
/*                                                                            */
/* A4/A5 placement is tried before S1.                                         */
/* If A4/A5 spills, S1 is not inline-tried under BODY_FLAG=1.                  */
/* -------------------------------------------------------------------------- */

static noinline __xom int
submit_AxS1_a4a5_layout(const struct raw_record *r)
{
    __u8 base[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u32 idx;
    __u32 try_idx;
    struct body_type_a_plan aplan = {};

    if (r->long_ctr < 4 || r->str_ctr < 1)
        return 0;

    build_base_hdr(r, base, 0, &idx);

    if (!build_base_payload_A3(base, &idx, r))
        return 0;

    plan_base_a4_a5(base, &idx, r, &aplan);

    if (!aplan.body_needed) {
        try_idx = idx;

        if (try_base_inline_s(base, &try_idx, r->str_ptrs[0])) {
            VMLOG_EMIT_CHUNK(base);
            return 0;
        }
    }

    /* Lever 2: spill path — reuse the aplan/base from the first plan_base_a4_a5
     * (deterministic → byte-identical to a rebuild) and just flip BODY_FLAG in
     * place. The single-field S trial is clean-on-failure, so base is intact. */
    base[BASE_OFF_META] |= BODY_FLAG;

    VMLOG_EMIT_CHUNK(base);
    emit_body_type_a(&aplan);
    emit_s1_body_policy(r);

    return 0;
}

/* -------------------------------------------------------------------------- */
/* L_A2D1                                                                      */
/* -------------------------------------------------------------------------- */

static noinline __xom int
submit_A2D1_layout(const struct raw_record *r)
{
    __u8 base[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
    __u32 idx;
    __u32 try_idx;

    if (r->long_ctr < 2 || r->data_ctr < 1)
        return 0;

    build_base_hdr(r, base, 0, &idx);

    if (!build_base_payload_A2(base, &idx, r))
        return 0;

    try_idx = idx;

    if (try_base_inline_d(base, &try_idx, r->data_ptrs[0], r->data_lens[0])) {
        VMLOG_EMIT_CHUNK(base);
        return 0;
    }

    base[BASE_OFF_META] |= BODY_FLAG;   /* Lever 2: flip in place (see A1S1) */

    VMLOG_EMIT_CHUNK(base);
    emit_d1_body_policy(r);

    return 0;
}

/* Full layout dispatch (A/S/D/exec). */
#define raw_record_submit_layout(_r, _layout)                                  \
({                                                                             \
    int __ret = 0;                                                             \
                                                                               \
    /* L_A0..L_A5 (numeric) go direct via emit_base_numeric, not this macro. */ \
    switch (_layout) {                                                         \
    case L_A4S1:                                                               \
        __ret = submit_AxS1_a4a5_layout((_r));                                 \
        break;                                                                 \
    case L_A2D1:                                                               \
        __ret = submit_A2D1_layout((_r));                                      \
        break;                                                                 \
    default:                                                                   \
        __ret = 0;                                                             \
        break;                                                                 \
    }                                                                          \
                                                                               \
    __ret;                                                                     \
})


/* ===== end chunk-assembly machinery ===== */
/* ===== fd -> object-id walk ===== */
/*
 * fd -> object-id machinery. Kernel reads go through the xom_read_field macros
 * (over copy_from_kernel_nofault -> xom_probe_read) or, for an object checked
 * once with xom_obj_ok, through xom_ld.
 */

#include <linux/fs.h>
#include <linux/fdtable.h>
#include <linux/stat.h>
#include <linux/socket.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/ipv6.h>
#include <linux/un.h>
#include <net/sock.h>
#include <net/inet_sock.h>
#include <net/af_unix.h>
#include <linux/pipe_fs_i.h>

/* single-level nofault field read; NULL/bad ptr -> 0 (fails closed under cli) */
#define xom_read_field(p, f) ({                                              \
    __typeof__((p)->f) __v_ = (__typeof__((p)->f))0;                        \
    (void)copy_from_kernel_nofault(&__v_, &((p)->f), sizeof(__v_));         \
    __v_;                                                                   \
})
#define xom_read_field_into(dst, p, f)                                       \
    ((void)copy_from_kernel_nofault((dst), &((p)->f), sizeof(*(dst))))
/* Several fields of one object: walk the page tables for the object once, then
 * load its fields. The check fails closed exactly as xom_read_field does. */
static noinline __xom bool xom_mapped(const void *p, unsigned long size)
{
    unsigned long a = (unsigned long)p, z = a + size - 1;

    return p && xom_va_readable(a) &&
           ((a ^ z) >> PAGE_SHIFT == 0 || xom_va_readable(z));
}
#define xom_obj_ok(p)  xom_mapped((p), sizeof(*(p)))
#define xom_ld(p, f)   READ_ONCE((p)->f)
/*
 * Object ids.  A 64-bit name for what a descriptor refers to, so that records
 * about the same file, pipe or connection can be put together.  The low two bits
 * say which of them it is, the rest is a hash of what tells one such object from
 * another.  VMLog-E computes the same values (vmlog_e.bpf.c).
 */
#define OBJ_FILE	1ULL	/* device, inode number, inode generation */
#define OBJ_PIPE	2ULL	/* inode number, the pipe */
#define OBJ_SOCK	3ULL	/* the two ends */
#define OBJ_UNKNOWN	4ULL	/* a descriptor whose object could not be read */
#define obj_id(kind, h)	(((h) << 2) | (kind))

static __always_inline u64 obj_mix(u64 h, u64 v)
{
	h = h * 0x9E3779B97F4A7C15ULL + v;	/* 2^64 / golden ratio */
	return h ^ (h >> 32);
}

/* Two ends in either order: both sides of a connection get the same id. */
static __always_inline u64 obj_pair(u64 a, u64 b)
{
	return a > b ? obj_mix(a, b) : obj_mix(b, a);
}

/* `in` has been checked by the caller (xom_file_obj). */
static noinline __xom u64 obj_file(struct inode *in)
{
	struct super_block *sb = xom_ld(in, i_sb);

	if (!xom_obj_ok(sb))
		return OBJ_UNKNOWN;
	return obj_id(OBJ_FILE, obj_mix(obj_mix(xom_ld(sb, s_dev), xom_ld(in, i_ino)),
					xom_ld(in, i_generation)));
}

static noinline __xom u64 obj_pipe(struct inode *in)
{
	return obj_id(OBJ_PIPE, obj_mix(xom_ld(in, i_ino), (u64)xom_ld(in, i_pipe)));
}

/* An IP socket is named by its two ends, address and port as they are on the wire:
 * an IPv4 end fits one word, an IPv6 end is hashed into one.  Any other socket is
 * named by where it is in memory, a UNIX socket together with its peer.
 * *unbound: an IP socket that has no local port yet. */
static noinline __xom u64 obj_sock(struct file *file, bool *unbound)
{
	struct socket *so = xom_read_field(file, private_data);
	struct sock *sk = so ? xom_read_field(so, sk) : NULL;
	struct inet_sock *is = (struct inet_sock *)sk;
	const u64 *l, *r;
	u64 a, b = 0;
	u16 family;

	if (!xom_obj_ok(sk))
		return OBJ_UNKNOWN;
	family = xom_ld(sk, sk_family);
	if (family == AF_INET || family == AF_INET6) {
		if (!xom_obj_ok(is))
			return OBJ_UNKNOWN;
		*unbound = !xom_ld(is, inet_sport);
	}
	switch (family) {
	case AF_INET:
		a = (u64)xom_ld(is, inet_sport) << 32 | xom_ld(sk, sk_rcv_saddr);
		b = (u64)xom_ld(sk, sk_dport) << 32 | xom_ld(sk, sk_daddr);
		break;
	case AF_INET6:
		l = (const u64 *)&sk->sk_v6_rcv_saddr;
		r = (const u64 *)&sk->sk_v6_daddr;
		a = obj_mix(obj_mix(READ_ONCE(l[0]), READ_ONCE(l[1])), xom_ld(is, inet_sport));
		b = obj_mix(obj_mix(READ_ONCE(r[0]), READ_ONCE(r[1])), xom_ld(sk, sk_dport));
		break;
	case AF_UNIX:
		b = (u64)xom_read_field((struct unix_sock *)sk, peer);
		fallthrough;
	default:
		a = (u64)sk;
	}
	return obj_id(OBJ_SOCK, obj_pair(a, b));
}

/* fd -> struct file, or NULL for an empty slot. Interrupts are off, which makes
 * the walk an RCU read-side section. */
static noinline __xom struct file *xom_fd_file(long fd)
{
	struct files_struct *fst = current->files;
	struct fdtable *fdt;

	if (fd < 0 || !fst)
		return NULL;
	fdt = xom_read_field(fst, fdt);
	if (!xom_obj_ok(fdt) || (unsigned long)fd >= xom_ld(fdt, max_fds))
		return NULL;
	return xom_read_field((struct { struct file *f; } *)(xom_ld(fdt, fd) + fd), f);
}

/* The object id of a file. path_like: a descriptor used as a directory or as an
 * opened path, where a socket is named by its inode. *unbound: a socket that has
 * no local port yet. */
static noinline __xom __u64 xom_file_obj(struct file *file, bool path_like, bool *unbound)
{
	struct inode *in = file ? xom_read_field(file, f_inode) : NULL;
	unsigned int mode;

	if (!xom_obj_ok(in))
		return OBJ_UNKNOWN;
	mode = xom_ld(in, i_mode);
	if (S_ISFIFO(mode))
		return obj_pipe(in);
	if (!path_like && S_ISSOCK(mode))
		return obj_sock(file, unbound);
	return obj_file(in);
}

/* A descriptor argument as it goes into a record: negative values as they are. */
static noinline __xom __u64 xom_fd_obj(long fd, bool path_like)
{
	bool unbound;

	return fd < 0 ? (__u64)fd : xom_file_obj(xom_fd_file(fd), path_like, &unbound);
}

/* FNV-1a over the name the file was found under. The same function
 * over the last component of the recorded path: equal means the object opened is
 * the one named, different means a symbolic link -- or a path rewritten between
 * its copy and its use. A mount point (whose root is named "/"), an O_TMPFILE
 * and the links in /proc also differ. */
static noinline __xom __u64 xom_file_name_hash(struct file *file)
{
	struct dentry *de = file ? xom_read_field(file, f_path.dentry) : NULL;
	const unsigned char *nm = de ? xom_read_field(de, d_name.name) : NULL;
	__u64 h = 0xcbf29ce484222325ULL;
	unsigned int i;

	if (!nm || !xom_va_readable((unsigned long)nm))
		return 0;
	for (i = 0; i < 255; i++) {
		unsigned long a = (unsigned long)(nm + i);
		__u8 c;

		if (i && !(a & ~PAGE_MASK) && !xom_va_readable(a))
			return 0;
		c = READ_ONCE(nm[i]);
		if (!c)
			break;
		h = (h ^ c) * 0x100000001b3ULL;
	}
	return h;
}

/* The object behind descriptor argument `idx`, taken BEFORE the call runs (called
 * from the XOM_TR_EXF trampolines, interrupts off): another thread can point the
 * number elsewhere while the call sleeps, but not change what was read here.
 * *fp gets the file itself for the calls that must look again afterwards, and it
 * is only ever compared: connect, whose object exists once the call is done, and a
 * send on an unbound socket, which gives it the local port its id contains. */
#define XOM_SNAP_FILE_ONLY 0x100
#define XOM_SNAP_PATH_LIKE 0x200
static noinline __used __xom __u64
xom_fd_snap(struct pt_regs *regs, int idx, struct file **fp)
{
	long fd = (long)(__s32)xom_sys_arg(regs, idx & 0xff);
	bool unbound = false;
	struct file *f;
	__u64 id;

	*fp = NULL;
	if (fd < 0)
		return (__u64)fd;
	f = xom_fd_file(fd);
	if (idx & XOM_SNAP_FILE_ONLY) {
		*fp = f;
		return 0;
	}
	id = xom_file_obj(f, idx & XOM_SNAP_PATH_LIKE, &unbound);
	if (unbound)
		*fp = f;
	return id;
}

/* The object again after the call, if the number still names the file it named
 * before; otherwise what was known then. */
static noinline __xom __u64 xom_obj_after(long fd, __u64 before, const struct file *was)
{
	bool unbound;
	struct file *f;

	if (!was)
		return before;
	f = xom_fd_file(fd);
	return f == was ? xom_file_obj(f, false, &unbound) : before;
}

/* socketpair succeeded, but its numbers in user memory were not to be trusted */
#define XOM_PAIR_UNKNOWN ((long)0x8000000080000000UL)

static noinline __xom struct sock *xom_fd_sock(long fd)
{
	struct file *f = xom_fd_file(fd);
	struct inode *in = f ? xom_read_field(f, f_inode) : NULL;
	struct socket *so;

	if (!in || !S_ISSOCK(xom_read_field(in, i_mode)))
		return NULL;
	so = xom_read_field(f, private_data);
	return so ? xom_read_field(so, sk) : NULL;
}

static noinline __xom bool xom_is_sockpair(long a, long b)
{
	struct sock *x = xom_fd_sock(a), *y = xom_fd_sock(b);

	if (!x || !y || x == y)
		return false;
	if (xom_read_field(x, __sk_common.skc_family) != AF_UNIX)
		return xom_read_field(y, __sk_common.skc_family) != AF_UNIX;
	return xom_read_field((struct unix_sock *)x, peer) == y &&
	       xom_read_field((struct unix_sock *)y, peer) == x;
}

/* ===== end object ids ===== */

/* Numeric record emitters — thin shims over emit_base_numeric, which assembles
 * the base chunk DIRECTLY (no raw_record IR). n = arg count; the machinery still
 * picks minimal widths and spills A4/A5 to a body chunk exactly as before.
 * A0–A5 are __always_inline: they are tiny, so inlining them costs no XOM space.
 * The string/data builders that follow are noinline instead — they are large, so
 * one shared in-region body beats N inlined copies (XOM shrink, the same rationale
 * as xom_slicer). */
static __always_inline __xom void xom_builder_A0(__u8 rid)
{
	emit_base_numeric(rid, 0, 0, 0, 0, 0, 0);
}
static __always_inline __xom void xom_builder_A1(__u8 rid, long a1)
{
	emit_base_numeric(rid, a1, 0, 0, 0, 0, 1);
}
static __always_inline __xom void xom_builder_A2(__u8 rid, long a1, long a2)
{
	emit_base_numeric(rid, a1, a2, 0, 0, 0, 2);
}
static __always_inline __xom void xom_builder_A3(__u8 rid, long a1, long a2, long a3)
{
	emit_base_numeric(rid, a1, a2, a3, 0, 0, 3);
}
static __always_inline __xom void xom_builder_A4(__u8 rid, long a1, long a2, long a3, long a4)
{
	emit_base_numeric(rid, a1, a2, a3, a4, 0, 4);
}
static __always_inline __xom void xom_builder_A5(__u8 rid, long a1, long a2, long a3, long a4, long a5)
{
	emit_base_numeric(rid, a1, a2, a3, a4, a5, 5);
}

/* -------------------------------------------------------------------------- */
/* A4S1                                                                        */
/*                                                                            */
/* Payload semantics:                                                          */
/*   pid/tid + A1 + A2 + A3 + A4 + S1                                          */
/* -------------------------------------------------------------------------- */
static noinline __xom int xom_builder_A4S1(__u8 record_id,
    long a1,
    long a2,
    long a3,
    long a4,
    const char __user *s1)
{
    struct raw_record b = {};

    raw_record_init(&b, record_id, xom_pidtid());
    raw_record_add_long(&b, a1);
    raw_record_add_long(&b, a2);
    raw_record_add_long(&b, a3);
    raw_record_add_long(&b, a4);
    raw_record_add_user_str(&b, s1);

    return raw_record_submit_layout(&b, L_A4S1);
}

/* -------------------------------------------------------------------------- */
/* A2D1                                                                        */
/*                                                                            */
/* Payload semantics:                                                          */
/*   pid/tid + A1 + A2 + D1                                                    */
/* -------------------------------------------------------------------------- */
static noinline __xom int xom_builder_A2D1(__u8 record_id,
    long a1,
    long a2,
    const void __user *d1,
    long d1_len)
{
    struct raw_record b = {};

    raw_record_init(&b, record_id, xom_pidtid());
    raw_record_add_long(&b, a1);
    raw_record_add_long(&b, a2);
    raw_record_add_user_data(&b, d1, d1_len);

    return raw_record_submit_layout(&b, L_A2D1);
}

/* -------------------------------------------------------------------------- */
/* Dispatch. switch is safe under -fno-jump-tables (sparse record_ids compile   */
/* to a compare chain, no rodata jump table on the X-only page). Un-ported ids  */
/* fall through to drop (no emit) so a partial build is inert, not corrupt.     */
/* record_id is trusted: a compile-time immediate (.set XR_*) in the            */
/* WP'd/XOM trampolines or a constant in the xom_kf_* workers.                */
/*                                                                            */
/* G1 — scalar L_A1 (arg from regs, or fexit ret):                             */
/*   close/exit/exit_group/clone : A1 = regs arg0                              */
/*   ptrace                       : A1 = ret                                    */
/*   kill/tkill/tgkill            : if signal(arg) > 0 then A1 = ret            */
/* -------------------------------------------------------------------------- */
/* __used: the callers (the per-hook naked trampolines) reach it via a
 * bare `call xom_dispatcher` in basic asm, which the compiler does not see as a C
 * reference — __used keeps it from being dead-code eliminated.
 *
 * Why this stays a shared function and is NOT folded into the trampolines the way
 * the cli/call/sti worker was (see "No separate worker layer" below): (1) the
 * per-record-id arg extraction here (task_pt_regs, sign-extend, xom_sys_arg) is C
 * that a naked-asm trampoline cannot contain — the same reason the KF hooks keep a
 * C helper; (2) duplicating this ~109-way switch (one case per record id) into
 * all the trampolines would blow the XOM execute-only page budget. Only the
 * trivial cli/call/sti wrapper folds. */
/* ARG_IN_path: [base hdr | tid | nr | dir_obj | path...]. `name` is the kernel's
 * own NUL-terminated copy, so it is read directly. `user`: name holds only the
 * first bytes, more than fit the base, and the rest comes from there. */
static noinline __xom void xom_emit_path(long nr, __u64 dir_obj, const char *name,
					 const char __user *user)
{
	__u8 b[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
	__u8 payload[BODY_PAYLOAD_SIZE] __attribute__((aligned(8)));
	__u64 ts = VMLOG_TSC();
	__u32 idx = BASE_HDR_SIZE, n, room;
	__u16 bi = 0;
	__u8 end, trunc = 0;

	__builtin_memset(b, 0, sizeof(b));
	b[BASE_OFF_META] = ARG_IN_path;
	__builtin_memcpy(b + BASE_OFF_TS, &ts, sizeof(ts));
	add_base_slot(b, &idx, (long)xom_pidtid(), BASE_WIDTH_SHIFT_PIDTID);
	add_base_slot(b, &idx, nr, BASE_WIDTH_SHIFT_A1);
	add_base_slot(b, &idx, (long)dir_obj, BASE_WIDTH_SHIFT_A2);

	/* length byte + string if it fits with its NUL, else string to the brim */
	room = BPF_CHUNK_SIZE - idx;
	for (n = 0; n < room; n++)
		if (!READ_ONCE(name[n]))
			break;
	if (n + 2 <= room) {
		__u32 i;

		b[idx] = n + 1;
		for (i = 0; i < n; i++)
			b[idx + 1 + i] = READ_ONCE(name[i]);
		VMLOG_EMIT_CHUNK(b);
		return;
	}
	b[BASE_OFF_META] |= BODY_FLAG;
	for (n = 0; n < room; n++) {
		b[idx + n] = READ_ONCE(name[n]);
		if (!b[idx + n])
			break;
	}
	VMLOG_EMIT_CHUNK(b);
	if (user) {
		user += room;
		emit_body_type_s_stream(&user, 1);
		return;
	}
	end = n < room;                 /* the NUL was the base's last byte or so */
	name += n;
	do {
		__builtin_memset(payload, 0, sizeof(payload));
		for (n = 0; !end && n < BODY_PAYLOAD_SIZE; n++) {
			payload[n] = READ_ONCE(name[n]);
			end = !payload[n];
		}
		name += n;
		if (!end && bi == BODY_IDX_MAX)
			end = trunc = 1;
		build_body(b, BODY_TYPE_S, bi++, end, trunc, payload);
		VMLOG_EMIT_CHUNK(b);
	} while (!end);
}

/* Where the 255th NUL-terminated string of [p, end) ends (C1/C2 are one byte). */
static noinline __xom unsigned long xom_after_255(unsigned long p, unsigned long end)
{
	const unsigned long cap = (unsigned long)BODY_STREAM_MAX_CHUNKS * BODY_PAYLOAD_SIZE;
	__u32 n = 0, i, k;
	char c[64];

	if (p < end && end - p > cap)   /* more than the stream holds anyway */
		end = p + cap;
	while (p < end) {
		k = end - p < sizeof(c) ? end - p : sizeof(c);
		if (copy_from_user_nofault(c, (const void __user *)p, k))
			break;
		for (i = 0; i < k; i++)
			if (!c[i] && ++n == 255)
				return p + i + 1;
		p += k;
	}
	return p;
}

/* Append user bytes [p, end) to a BODY_TYPE_SA stream; 1 = the stream is full. */
static noinline __xom int
xom_stream_range(unsigned long p, unsigned long end,
		 __u8 *body, __u8 *payload, __u32 *pfill, __u16 *idx)
{
	while (p < end) {
		__u32 n = BODY_PAYLOAD_SIZE - *pfill;

		if (n > end - p)
			n = end - p;
		(void)copy_from_user_nofault(payload + *pfill, (const void __user *)p, n);
		p += n;
		*pfill += n;
		if (*pfill == BODY_PAYLOAD_SIZE) {
			__u8 last = (*idx >= BODY_IDX_MAX);

			build_body(body, BODY_TYPE_SA, *idx, last, last, payload);
			VMLOG_EMIT_CHUNK(body);
			if (last)
				return 1;
			(*idx)++;
			__builtin_memset(payload, 0, BODY_PAYLOAD_SIZE);
			*pfill = 0;
		}
	}
	return 0;
}

/* argc and envc in four bytes, so that the base has room for any thread id. */
static __always_inline __xom long xom_counts(__u32 argc, __u32 envc)
{
	return (long)(argc < 0x7fff ? argc : 0x7fff) << 16 | (envc < 0xffff ? envc : 0xffff);
}

/* EXEC_IMAGE, at the return of finalize_exec(bprm). The kernel has built the new
 * image and nothing in it has run: argv and env lie on its stack NUL-terminated
 * and back to back, as the SA stream wants them, and the name, the counts and
 * the file are the kernel's own. */
static noinline __xom void xom_emit_exec_image(const struct linux_binprm *bprm)
{
	__u8 body[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
	__u8 payload[BODY_PAYLOAD_SIZE] __attribute__((aligned(8)));
	const struct mm_struct *mm = current->mm;
	const char __user *fn = (const char __user *)bprm->filename;
	__u32 argc = bprm->argc, envc = bprm->envc, pfill = 0;
	unsigned long a1 = mm->arg_end, e1 = mm->env_end;
	__u16 idx = 0;
	struct raw_record b = {};
	bool unbound;

	raw_record_init(&b, EXEC_IMAGE, xom_pidtid());
	raw_record_add_long(&b, xom_file_obj(bprm->file, true, &unbound));
	raw_record_add_long(&b, xom_file_name_hash(bprm->file));
	raw_record_add_long(&b, xom_counts(argc, envc));
	b.exec_argc = argc > 255 ? 255 : argc;
	b.is_exec = 1;
	b.exec_envc = envc > 255 ? 255 : envc;
	if (argc > 255)
		a1 = xom_after_255(mm->arg_start, a1);
	if (envc > 255)
		e1 = xom_after_255(mm->env_start, e1);
	if (!emit_exec_base_A3C1(&b))
		return;
	emit_body_type_s_stream(&fn, 1);
	__builtin_memset(payload, 0, sizeof(payload));
	if (xom_stream_range(mm->arg_start, a1, body, payload, &pfill, &idx) ||
	    xom_stream_range(mm->env_start, e1, body, payload, &pfill, &idx))
		return;
	build_body(body, BODY_TYPE_SA, idx, 1, 0, payload);
	VMLOG_EMIT_CHUNK(body);
}

/* A pointer the caller made up: never into the kernel half. */
static __always_inline __xom const void __user *xom_uptr(unsigned long p)
{
	return (long)p < 0 ? NULL : (const void __user *)p;
}

/* EXEC_FAILED: what an exec that did not happen was asked to run. The kernel has
 * no copy left by then, so this is the caller's memory as it is now, unlike any
 * other argument: a claim, not evidence. A2 = 1: the kernel gave up only after it
 * had replaced the caller's memory, so there is nothing left to read. */
static noinline __xom void xom_emit_exec_failed(struct pt_regs *regs, int at, long ret)
{
	__u8 body[BPF_CHUNK_SIZE] __attribute__((aligned(8)));
	__u8 payload[BODY_PAYLOAD_SIZE] __attribute__((aligned(8)));
	const bool gone = !current->mm || !current->mm->arg_end;
	const char __user *fn = gone ? NULL : xom_uptr(xom_sys_arg(regs, at)), *p;
	__u32 n[2] = {}, pfill = 0, i, k;
	struct raw_record b = {};
	__u16 idx = 0;

	for (k = 0; k < 2; k++) {
		const char __user *const __user *v = gone ? NULL : xom_uptr(xom_sys_arg(regs, at + 1 + k));

		while (v && n[k] < 255 && !copy_from_user_nofault(&p, v + n[k], sizeof(p)) && p)
			n[k]++;
	}
	raw_record_init(&b, EXEC_FAILED, xom_pidtid());
	raw_record_add_long(&b, ret);
	raw_record_add_long(&b, gone);
	raw_record_add_long(&b, xom_counts(n[0], n[1]));
	b.exec_argc = n[0];
	b.is_exec = 1;
	b.exec_envc = n[1];
	if (!emit_exec_base_A3C1(&b))
		return;
	emit_body_type_s_stream(&fn, 1);
	__builtin_memset(payload, 0, sizeof(payload));
	for (k = 0; k < 2; k++) {
		const char __user *const __user *v = xom_uptr(xom_sys_arg(regs, at + 1 + k));

		for (i = 0; i < n[k]; i++) {
			p = NULL;
			(void)copy_from_user_nofault(&p, v + i, sizeof(p));
			if (stream_append(BODY_TYPE_SA, xom_uptr((unsigned long)p), body, payload, &pfill, &idx))
				return;
		}
	}
	build_body(body, BODY_TYPE_SA, idx, 1, 0, payload);
	VMLOG_EMIT_CHUNK(body);
}

/* The kernel dispatches on the low 32 bits of rax and keeps all 64 in orig_ax. */
static __always_inline long xom_nr(void)
{
	return (int)task_pt_regs(current)->orig_ax;
}
static __always_inline bool xom_compat(void)
{
	return current->thread_info.status & TS_COMPAT;
}

/* Kernel code can call a system-call function itself, with registers of its own,
 * or rewrite the saved call number under a call. The copy-in hooks go by that
 * number and know nothing of such a call, so its paths and addresses are taken here
 * from the registers it does run with (role 7: A1 also has the argument's position;
 * for an address, nr = 0x7000 | the call's record id). */
static noinline __xom void xom_foreign_args(__u64 rid, struct pt_regs *regs, long ret)
{
	char buf[128] __attribute__((aligned(8)));
	__u32 args, i;

	switch (rid) {
	case RMDIR_EX_rmdir: case CHDIR_EX_chdir: case UNLINK_EX_unlink: case TRUNC_EX_truncate:
	case UMOUNT_EX_umount: case MKDIR_EX_mkdir: case CHMOD_EX_chmod: case MKNOD_EX_mknod:
	case OPEN_EX_open: case OPEN_EX_creat: case CHOWN_EX_chown: case CHOWN_EX_lchown:
	case EXECVE_EX_execve:
		args = 1; break;
	case SYMLINK_EX_symlink: case LINK_EX_link: case RENAME_EX_rename:
		args = 3; break;
	case MOUNT_EX_mount:
		args = 7; break;
	case INITMOD_EX_init_module:
		args = 4; break;
	case UNLINK_EX_unlinkat: case MKDIR_EX_mkdirat: case CHMOD_EX_fchmodat:
	case MKNOD_EX_mknodat: case OPEN_EX_openat: case CHOWN_EX_fchownat: case EXECVE_EX_execveat:
	case FINITMOD_EX_finit_module:
		args = 2; break;
	case SYMLINK_EX_symlinkat:
		args = 5; break;
	case LINK_EX_linkat: case RENAME_EX_renameat: case RENAME_EX_renameat2:
		args = 10; break;
	case CONNECT_EX_connect: case BIND_EX_bind:
		xom_builder_A2D1(ARG_IN_addr, rid | 7 << 12, (long)(__s32)xom_sys_arg(regs, 0),
				 (const void __user *)xom_sys_arg(regs, 1), (int)xom_sys_arg(regs, 2));
		return;
	case SENDTO_EX_sendto:
		xom_builder_A2D1(ARG_IN_addr, rid | 7 << 12, (long)(__s32)xom_sys_arg(regs, 0),
				 (const void __user *)xom_sys_arg(regs, 4), (int)xom_sys_arg(regs, 5));
		return;
	case ACCEPT_EX_accept: case ACCEPT_EX_accept4: case GETPEER_EX_getpeername: case RECVFROM_EX_recvfrom:
		i = rid == RECVFROM_EX_recvfrom ? 4 : 1;
		if (ret >= 0 && !copy_from_user_nofault(&args, (const void __user *)xom_sys_arg(regs, i + 1), sizeof(args)) &&
		    args <= sizeof(struct sockaddr_storage))
			xom_builder_A2D1(ARG_IN_addr, rid | 7 << 12, (long)(__s32)xom_sys_arg(regs, 0),
					 (const void __user *)xom_sys_arg(regs, i), args);
		return;
	case CLONE_EX_clone3:
		if (!copy_from_user_nofault(buf, (const void __user *)xom_sys_arg(regs, 0), 8))
			xom_builder_A1(CLONE_EN_clone3, *(const long *)buf);
		return;
	default:
		return;
	}
	for (i = 0; i < 4; i++) {
		const char __user *p = (const char __user *)xom_sys_arg(regs, i);
		int n = args >> i & 1 ? vmlog_read_ustr_(buf, sizeof(buf), (const void *)p) : 0;

		if (n > 0)
			xom_emit_path(rid | 7 << 12 | i << 16,
				      args == 2 && rid != FINITMOD_EX_finit_module && buf[0] != '/' &&
				      (__s32)xom_sys_arg(regs, 0) >= 0 ?
				      xom_fd_obj((long)(__s32)xom_sys_arg(regs, 0), true) : 0,
				      buf, n == sizeof(buf) ? p : NULL);
	}
}

static noinline __used __xom void
xom_dispatcher(__u64 record_id, __u64 a1, __u64 a2, __u64 a3, __u64 regs_ptr)
{
	/* Unified scalar ABI (XOM convention):
	 *  - syscall-wrapper records: `regs_ptr` is the SAME pt_regs the body reads —
	 *    the trampoline passes rdi (entry) or the rdi it saved at entry (exit
	 *    hooks).  Reading args from the pt_regs the body actually consumes, rather
	 *    than re-deriving task_pt_regs(current), COUPLES the record's args to the
	 *    executed args: a direct-caller cannot point the body at one pt_regs while
	 *    the record captures another (decouple / args-level phantom).  In normal
	 *    operation rdi == task_pt_regs(current), so legit records are unchanged.
	 *    a1 = fexit ret (0 for fentry); a2/a3 unused (0 by convention).
	 *  - kernel-function records (KFILE/KNET): no syscall regs; a1/a2/a3 carry the
	 *    record's scalar args (ino/mode/count/ret/family/port/...); regs_ptr is
	 *    task_pt_regs(current), passed only to satisfy the ABI (never dereferenced
	 *    for these record ids). */
	struct pt_regs *regs = (struct pt_regs *)regs_ptr;
	__u64 ret = a1;
	const long nr = record_id >> 16;    /* 0: not from a system call's own hook */
	bool foreign = false;

	/* exec sets the saved number itself, and a tracer may change it while clone3
	 * is stopped: for those only registers of one's own count. */
	record_id &= 0xffff;
	if (nr) {
		foreign = regs != task_pt_regs(current) ||
			  ((xom_nr() != nr || xom_compat()) && nr != 59 && nr != 322 && nr != 435);
		if (foreign)
			xom_foreign_args(record_id, regs, ret);
	}
	switch (record_id) {
	case CLOSE_EN_close:        /* fd (sign-extended int) */
		xom_builder_A1(record_id, (__u64)(long)(__s32)xom_sys_arg(regs, 0));
		return;
	case EXIT_EN_exit:          /* error_code */
	case EXITGRP_EN_exit_group:
	case CLONE_EN_clone:        /* clone_flags */
		xom_builder_A1(record_id, xom_sys_arg(regs, 0));
		return;
	case PTRACE_EX_ptrace:      /* fexit return value */
		xom_builder_A1(record_id, ret);
		return;
	case KILL_EX_kill:          /* only when signal (arg1) > 0 */
	case KILL_EX_tkill:
		if ((int)xom_sys_arg(regs, 1) > 0)
			xom_builder_A1(record_id, ret);
		return;
	case KILL_EX_tgkill:        /* signal is arg2 for tgkill */
		if ((int)xom_sys_arg(regs, 2) > 0)
			xom_builder_A1(record_id, ret);
		return;

	/* G2 — scalar L_A2 (base chunk, minimal-width slots) */
	case SETUID_EX_setuid:      /* uid, ret */
	case SETGID_EX_setgid:      /* gid, ret */
		xom_builder_A2(record_id, (long)(__s32)xom_sys_arg(regs, 0), ret);
		return;
	case PTRACE_EN_ptrace:      /* request, pid */
		xom_builder_A2(record_id, xom_sys_arg(regs, 0), xom_sys_arg(regs, 1));
		return;
	case KILL_EN_kill:          /* target=pid(arg0), sig=arg1; only sig>0 */
		if ((int)xom_sys_arg(regs, 1) > 0)
			xom_builder_A2(record_id, (long)(int)xom_sys_arg(regs, 0),
				     (long)(int)xom_sys_arg(regs, 1));
		return;
	case KILL_EN_tkill:         /* target = (u32)pid(arg0) << 32 */
		if ((int)xom_sys_arg(regs, 1) > 0)
			xom_builder_A2(record_id,
				     (__u64)(__u32)xom_sys_arg(regs, 0) << 32,
				     (long)(int)xom_sys_arg(regs, 1));
		return;
	case KILL_EN_tgkill:        /* target = (pid(arg1)<<32)|tgid(arg0), sig=arg2 */
		if ((int)xom_sys_arg(regs, 2) > 0)
			xom_builder_A2(record_id,
				     ((__u64)(__u32)xom_sys_arg(regs, 1) << 32) |
				     (__u32)xom_sys_arg(regs, 0),
				     (long)(int)xom_sys_arg(regs, 2));
		return;

	/* G2b — scalar L_A3/L_A4 (variable-width; A4 may spill to a body chunk). */
	case SETUID_EX_setreuid:    /* ruid, euid, ret */
	case SETGID_EX_setregid:    /* rgid, egid, ret */
		xom_builder_A3(record_id, (long)(__s32)xom_sys_arg(regs, 0),
			    (long)(__s32)xom_sys_arg(regs, 1), ret);
		return;
	case SETUID_EX_setresuid:   /* ruid, euid, suid, ret */
	case SETGID_EX_setresgid:   /* rgid, egid, sgid, ret */
		xom_builder_A4(record_id, (long)(__s32)xom_sys_arg(regs, 0),
			    (long)(__s32)xom_sys_arg(regs, 1),
			    (long)(__s32)xom_sys_arg(regs, 2), ret);
		return;

	/* G2c — mprotect (pack helper) + process-exit A3 (task-struct walks) */
	case MPROTECT_EX_mprotect: {  /* start, len, ret<<3|prot_bits; PROT_EXEC only */
		long prot = xom_sys_arg(regs, 2);

		if (!(prot & PROT_EXEC))
			return;
		/* start and len can both be 8B, so A3 must stay small: a failed
		 * call with len >= 2^31 (which may still have changed the leading
		 * VMAs) would otherwise overflow the base and be dropped. */
		xom_builder_A3(record_id, xom_sys_arg(regs, 0), xom_sys_arg(regs, 1),
			    xom_ret_prot3(ret, prot));
		return;
	}
	case FORK_EX_fork:
	case FORK_EX_vfork:
	case CLONE_EX_clone:
	case CLONE_EX_clone3:
	case EXECVE_EX_execve:
	case EXECVE_EX_execveat:    /* uidgid, cgroup_id, parent_tid<<32|ret */
		if ((long)ret < 0 && (record_id == EXECVE_EX_execve || record_id == EXECVE_EX_execveat))
			xom_emit_exec_failed(regs, record_id == EXECVE_EX_execveat, ret);
		xom_builder_A3(record_id, xom_uidgid(), xom_cgroup_id(),
			    xom_parent_tid_ret32(ret));
		return;

	/* G3 — fd->object-id (get_proc) records. A3 = (fd, proc(fd), ret),
	 * fd = syscall arg0 (sign-extended). The id was taken before the call ran
	 * (a2, and a3 for a second descriptor: xom_fd_snap). */
	case READ_EX_read:
	case READ_EX_readv:
	case READ_EX_recvmsg:
	case READ_EX_recvmmsg:
	case READ_EX_pread64:
	case READ_EX_preadv:
	case READ_EX_preadv2:
	case WRITE_EX_pwrite64:
	case WRITE_EX_pwritev:
	case WRITE_EX_pwritev2:
	case VMSPLICE_EX_vmsplice:
	case FCHDIR_EX_fchdir: {
		long fd = (long)(__s32)xom_sys_arg(regs, 0);

		xom_builder_A3(record_id, fd, a2, ret);
		return;
	}
	case WRITE_EX_write:
	case WRITE_EX_writev:
	case WRITE_EX_sendmsg:
	case WRITE_EX_sendmmsg: {
		long fd = (long)(__s32)xom_sys_arg(regs, 0);

		xom_builder_A3(record_id, fd, xom_obj_after(fd, a2, (struct file *)a3), ret);
		return;
	}

	/* G3x — transfer syscalls. One record captures BOTH endpoints:
	 * A5 = (in_fd, in_obj, out_fd, out_obj, ret). The in/out fd argument
	 * positions differ per syscall. (Formerly two dual-emit records.) */
	case XFER_EX_sendfile64: {           /* sendfile64(out=arg0, in=arg1) */
		long in_fd  = (long)(__s32)xom_sys_arg(regs, 1);
		long out_fd = (long)(__s32)xom_sys_arg(regs, 0);

		xom_builder_A5(record_id, in_fd, a2, out_fd, a3, ret);
		return;
	}
	case XFER_EX_copy_file_range:        /* copy_file_range(in=arg0, out=arg2) */
	case XFER_EX_splice: {               /* splice(in=arg0, out=arg2) */
		long in_fd  = (long)(__s32)xom_sys_arg(regs, 0);
		long out_fd = (long)(__s32)xom_sys_arg(regs, 2);

		xom_builder_A5(record_id, in_fd, a2, out_fd, a3, ret);
		return;
	}
	case XFER_EX_tee: {                  /* tee(in=arg0, out=arg1) */
		long in_fd  = (long)(__s32)xom_sys_arg(regs, 0);
		long out_fd = (long)(__s32)xom_sys_arg(regs, 1);

		xom_builder_A5(record_id, in_fd, a2, out_fd, a3, ret);
		return;
	}
	case FTRUNC_EX_ftruncate: {  /* A3 = (proc(fd), length, (fd<<1)|(ret&1)) */
		long fd = (long)(__s32)xom_sys_arg(regs, 0);
		long length = xom_sys_arg(regs, 1);

		xom_builder_A3(record_id, a2, length,
			    (long)(((__u64)(__u32)fd << 1) | ((__u64)ret & 1)));
		return;
	}
	case FCHMOD_EX_fchmod: {     /* A3 = (mode, proc(fd), fd_ret8) */
		long fd = (long)(__s32)xom_sys_arg(regs, 0);
		long mode = xom_sys_arg(regs, 1);

		xom_builder_A3(record_id, mode, a2,
			    xom_fd_ret8(fd, ret));
		return;
	}
	case FCHOWN_EX_fchown: {     /* A4 = (user, group, fd_ret8, proc(fd)) */
		long fd = (long)(__s32)xom_sys_arg(regs, 0);
		long user = (long)(__s32)xom_sys_arg(regs, 1);
		long group = (long)(__s32)xom_sys_arg(regs, 2);

		xom_builder_A4(record_id, user, group,
			    xom_fd_ret8(fd, ret), a2);
		return;
	}
	case MMAP_EX_mmap: {         /* A5 = (proc(fd), addr, (s32)flags, len, ret<<3|prot) */
		long addr  = xom_sys_arg(regs, 0);
		long len   = xom_sys_arg(regs, 1);
		long prot  = xom_sys_arg(regs, 2);
		long flags = xom_sys_arg(regs, 3);
		long fd    = (long)(__s32)xom_sys_arg(regs, 4);
		int file_backed = (fd >= 0) && !(flags & MAP_ANONYMOUS);
		int executable  = !!(prot & PROT_EXEC);

		if (!file_backed && !executable)
			return;              /* only file-backed or executable mappings are logged */
		/*
		 * pidtid, obj and addr can each be 8B (24 of the 30 base payload
		 * bytes), so A3 must be <=4B or the record is dropped: A3 is
		 * (s32)flags and prot rides in the low 3 bits of A5. len and
		 * ret<<3|prot go to A4/A5, in the base if room is left, else in
		 * one A-body chunk.
		 */
		xom_builder_A5(record_id, a2, addr, (long)(__s32)flags,
			    len, xom_ret_prot3(ret, prot));
		return;
	}

	/* G4a — calls that take a path. The path itself was recorded where the
	 * kernel copied it in (ARG_IN_path); nothing here reads user memory. An
	 * absent string is a zero length byte in the base, which is what the
	 * numeric builders leave there. */
	case RMDIR_EX_rmdir:
	case CHDIR_EX_chdir:
	case UNLINK_EX_unlink:       /* A1S1 = (ret, -) */
	case INITMOD_EX_init_module:
	case SYMLINK_EX_symlink:     /* A1S2 = (ret, -, -) */
	case LINK_EX_link:
	case RENAME_EX_rename:
		xom_builder_A1(record_id, ret);
		return;
	case TRUNC_EX_truncate:      /* A2S1 = (length=arg1, ret, -) */
	case UMOUNT_EX_umount:       /* A2S1 = (flags=arg1, ret, -) */
	case MKDIR_EX_mkdir:         /* A2S1 = (mode=arg1, ret, -) */
	case CHMOD_EX_chmod:
		xom_builder_A2(record_id, xom_sys_arg(regs, 1), ret);
		return;
	case MKNOD_EX_mknod:         /* A2S1 = (dev=arg2, mode_ret8(mode=arg1,ret), -) */
		xom_builder_A2(record_id, xom_sys_arg(regs, 2),
			       xom_mode_ret8(xom_sys_arg(regs, 1), ret));
		return;
	case UNLINK_EX_unlinkat:     /* A2 = (dirfd, ret) */
		xom_builder_A2(UNLINK_EX_unlinkat_in,
			       (long)(__s32)xom_sys_arg(regs, 0), ret);
		return;
	case MKDIR_EX_mkdirat:       /* A2 = (dirfd, mode_ret32(mode=arg2,ret)) */
		xom_builder_A2(MKDIR_EX_mkdirat_in, (long)(__s32)xom_sys_arg(regs, 0),
			       xom_mode_ret32(xom_sys_arg(regs, 2), ret));
		return;
	case CHMOD_EX_fchmodat:      /* A3 = (dirfd, mode=arg2, ret) */
		xom_builder_A3(CHMOD_EX_fchmodat_in, (long)(__s32)xom_sys_arg(regs, 0),
			       xom_sys_arg(regs, 2), ret);
		return;
	case MKNOD_EX_mknodat:       /* A3 = (dirfd, dev=arg3, mode_ret8(mode=arg2,ret)) */
		xom_builder_A3(MKNOD_EX_mknodat_in, (long)(__s32)xom_sys_arg(regs, 0),
			       xom_sys_arg(regs, 3),
			       xom_mode_ret8(xom_sys_arg(regs, 2), ret));
		return;
	case FINITMOD_EX_finit_module: /* A4S1 = (fd, flags=arg2, ret, proc(fd), -) */
		xom_builder_A4S1(record_id, (long)(__s32)xom_sys_arg(regs, 0),
				 xom_sys_arg(regs, 2), ret, a2, NULL);
		return;
	case OPEN_EX_open:           /* A4 = (mode_flags32(mode=arg2,flags=arg1), ret, opened, hash) */
	case OPEN_EX_creat:          /* A4 = (mode=arg1, ret, opened, hash) */
	case OPEN_EX_openat2_in:     /* A5 = the same, from do_sys_openat2: a1 = mode_flags, a2 = at_fd, a3 = ret */
	case OPEN_EX_openat: {       /* A5 = (mode_flags32(mode=arg3,flags=arg2), at_fd, ret, opened, hash) */
		struct file *f;
		bool unbound;
		__u64 obj, nh;

		if (record_id == OPEN_EX_openat2_in)
			ret = a3;
		f = xom_fd_file((long)ret);
		obj = f ? xom_file_obj(f, true, &unbound) : 0;
		nh = xom_file_name_hash(f);

		if (record_id == OPEN_EX_openat2_in)
			xom_builder_A5(record_id, a1, a2, ret, obj, nh);
		else if (record_id == OPEN_EX_openat)
			xom_builder_A5(OPEN_EX_openat_in,
				       xom_mode_flags32(xom_sys_arg(regs, 3), xom_sys_arg(regs, 2)),
				       (long)(__s32)xom_sys_arg(regs, 0), ret, obj, nh);
		else if (record_id == OPEN_EX_open)
			xom_builder_A4(OPEN_EX_open_in,
				       xom_mode_flags32(xom_sys_arg(regs, 2), xom_sys_arg(regs, 1)),
				       ret, obj, nh);
		else
			xom_builder_A4(OPEN_EX_creat_in, xom_sys_arg(regs, 1), ret, obj, nh);
		return;
	}
	case CHOWN_EX_chown:         /* A3S1 = (user=arg1, group=arg2, ret, -) */
	case CHOWN_EX_lchown:
		xom_builder_A3(record_id, (long)(__s32)xom_sys_arg(regs, 1),
			       (long)(__s32)xom_sys_arg(regs, 2), ret);
		return;
	case CHOWN_EX_fchownat:      /* A4 = (dirfd, user=arg2, group=arg3, flags_ret8(flags=arg4,ret)) */
		xom_builder_A4(CHOWN_EX_fchownat_in, (long)(__s32)xom_sys_arg(regs, 0),
			       (long)(__s32)xom_sys_arg(regs, 2), (long)(__s32)xom_sys_arg(regs, 3),
			       xom_flags_ret8(xom_sys_arg(regs, 4), ret));
		return;
	case SYMLINK_EX_symlinkat:   /* A3 = (new_dirfd=arg1, ret, its object) */
		xom_builder_A3(SYMLINK_EX_symlinkat_in, (long)(__s32)xom_sys_arg(regs, 1), ret, a2);
		return;
	case LINK_EX_linkat:         /* A5 = (old_dirfd=arg0, new_dirfd=arg2, flags_ret32(flags=arg4,ret), their objects) */
	case RENAME_EX_renameat2:
		xom_builder_A5(record_id == LINK_EX_linkat ? LINK_EX_linkat_in : RENAME_EX_renameat2_in,
			       (long)(__s32)xom_sys_arg(regs, 0), (long)(__s32)xom_sys_arg(regs, 2),
			       xom_flags_ret32(xom_sys_arg(regs, 4), ret), a2, a3);
		return;
	case RENAME_EX_renameat:     /* A5 = (old_dirfd=arg0, new_dirfd=arg2, ret, their objects) */
		xom_builder_A5(RENAME_EX_renameat_in, (long)(__s32)xom_sys_arg(regs, 0),
			       (long)(__s32)xom_sys_arg(regs, 2), ret, a2, a3);
		return;
	case MOUNT_EX_mount:         /* A2S3 = (flags=arg3, ret, -, -, -) */
		xom_builder_A2(record_id, xom_sys_arg(regs, 3), ret);
		return;

	/* G4b — calls that take or return a socket address (in ARG_IN_addr). */
	case BIND_EX_bind:           /* A2D1 = (fd, ret, -) */
	case GETPEER_EX_getpeername:
		xom_builder_A2(record_id, (long)(__s32)xom_sys_arg(regs, 0), ret);
		return;
	case CONNECT_EX_connect: {   /* A3D1 = (fd, connected ? proc(fd) : fd, ret, -) */
		long fd = (long)(__s32)xom_sys_arg(regs, 0);
		bool peer = (long)ret >= 0 || (long)ret == -EINPROGRESS;

		/* -EINPROGRESS: a non-blocking connect whose peer is already set. */
		xom_builder_A3(record_id, fd,
			       peer ? xom_obj_after(fd, fd, (struct file *)a3) : fd, ret);
		return;
	}
	case ACCEPT_EX_accept:       /* A3D1 = (fd, ret, opened(ret), -) */
	case ACCEPT_EX_accept4:
		xom_builder_A3(record_id, (long)(__s32)xom_sys_arg(regs, 0), ret,
			       (long)ret >= 0 ? xom_fd_obj((long)ret, false) : 0);
		return;
	case RECVFROM_EX_recvfrom:   /* A3D1 = (fd, proc(fd), ret, -) */
		xom_builder_A3(record_id, (long)(__s32)xom_sys_arg(regs, 0), a2, ret);
		return;
	case SENDTO_EX_sendto: {
		long fd = (long)(__s32)xom_sys_arg(regs, 0);

		xom_builder_A3(record_id, fd, xom_obj_after(fd, a2, (struct file *)a3), ret);
		return;
	}

	/* G5 — exec. A successful one is EXEC_IMAGE, from finalize_exec. */
	case EXECVE_EN_execveat: {   /* A3 = (flags=arg4, fd=arg0, proc_pl(fd)) */
		long fd = (long)(__s32)xom_sys_arg(regs, 0);

		xom_builder_A3(EXECVE_EN_execveat_args, xom_sys_arg(regs, 4), fd,
			       xom_fd_obj(fd, true));
		return;
	}

	/* fork/vfork enter (fentry): A0 = pidtid only. */
	case FORK_EN_fork:
	case FORK_EN_vfork:
		xom_builder_A0(record_id);
		return;
	case CLONE_EN_clone3:        /* A1 = flags, from the kernel's copy (copy_clone_args_from_user) */
		xom_builder_A1(record_id, (long)a1);
		return;

	/* ID_EXT (dup/pipe/socketpair). A2 dup family = (oldfd=arg0, ret). */
	case DUP_EX_ID_EXT_dup:
	case DUP2_EX_ID_EXT_dup2:
	case DUP2_EX_ID_EXT_dup3:
		xom_builder_A2(record_id, (long)(__s32)xom_sys_arg(regs, 0), ret);
		return;
	case DUP_EX_ID_EXT_fcntl: {  /* fcntl(fd,cmd,arg): emit only F_DUPFD(0)/F_DUPFD_CLOEXEC(1030).
				      * cmd from task_pt_regs (ex-KF worker; now a GX syscall hook). */
		unsigned int cmd = (unsigned int)xom_sys_arg(regs, 1);
		if (cmd == 0 || cmd == 1030)
			xom_builder_A2(record_id, (long)(__s32)xom_sys_arg(regs, 0), ret);
		return;
	}
	case PIPE_EX_ID_EXT_pipe:      /* A1 = pair, from __do_pipe_flags (a2 = 1); ret if that failed */
	case PIPE_EX_ID_EXT_pipe2:
		if (a2 == 1 || (long)ret < 0) {
			xom_builder_A1(record_id, ret);
		} else if (foreign) {   /* the copy-in hook did not go by this call */
			int fds[2];

			xom_builder_A1(record_id,
				copy_from_user_nofault(fds, (const void __user *)xom_sys_arg(regs, 0), sizeof(fds)) ?
				XOM_PAIR_UNKNOWN : xom_pack_fd_pair(fds[0], fds[1]));
		}
		return;
	case SOCKPAIR_EX_ID_EXT_socketpair: {  /* A1 = ret<0 ? ret : pack(usockvec=arg3) */
		int fds[2];
		long pair = XOM_PAIR_UNKNOWN;

		/* The kernel hands these numbers over early and keeps no copy: take
		 * them back only if they do name two sockets joined to each other. */
		if ((long)ret < 0)
			pair = ret;
		else if (!copy_from_user_nofault(fds, (const void __user *)xom_sys_arg(regs, 3), sizeof(fds)) &&
			 xom_is_sockpair(fds[0], fds[1]))
			pair = xom_pack_fd_pair(fds[0], fds[1]);
		xom_builder_A1(record_id, pair);
		return;
	}

	case ARG_IN_addr:                   /* A2D1 = (nr, fd=arg0, addr): a2/a3 = kernel copy, length */
		xom_builder_A2D1(record_id, (long)a1, (long)(__s32)xom_sys_arg(regs, 0),
				 (const void __user *)a2, (long)a3);
		return;

	/* Kernel-function hooks (KFILE/KNET): no syscall regs. The per-hook C
	 * workers xom_kf_* read the scalars (ino/mode/count/ret/family/port/...)
	 * from the saved entry args and pass them in a1/a2/a3 via XOM_DISPATCH. */
	case KFILE_EX_filp_open:            /* (flags, mode) */
	case KFILE_EX_vfs_create:           /* (ino, mode) */
	case KFILE_EX_vfs_mkdir:            /* (ino, mode) */
	case KNET_EX_kernel_bind:           /* (family, port) */
	case KNET_EX_kernel_connect:        /* (family, port) */
	case KNET_EX_kernel_sendmsg:        /* (family, size) */
		xom_builder_A2(record_id, (long)a1, (long)a2);
		return;
	case KFILE_EX___kernel_read:        /* (ino, count, ret) */
	case KFILE_EX___kernel_write:       /* (ino, count, ret) */
	case KFILE_EX_pagecache_write:      /* (ino, count, ret) */
	case KFILE_EX_dio_write:            /* (ino, count, ret) */
	case KNET_EX_sock_create_kern:      /* (family, type, protocol) */
		xom_builder_A3(record_id, (long)a1, (long)a2, (long)a3);
		return;
	case KFILE_EX_vfs_rmdir:            /* (ino) */
	case KFILE_EX_vfs_unlink:           /* (ino) */
		xom_builder_A1(record_id, (long)a1);
		return;

	default:
		return;                 /* un-ported: drop silently */
	}
}

/* -------------------------------------------------------------------------- */
/* XOM entry discipline (shared by every per-hook trampoline).                */
/*                                                                            */
/* cli/sti bracket the whole record (raw cli/sti, not local_irq_disable, whose   */
/* tracing/lockdep code is unsafe to execute from an X-only page), so a record —  */
/* even a multi-chunk one — is a single interrupt-free region and the crossing    */
/* stub carries no interrupt discipline of its own.                              */
/* -------------------------------------------------------------------------- */
/* There is no separate cli/dispatch/sti entry wrapper: each per-hook naked
 * trampoline does cli, calls xom_dispatcher and does sti itself.  The trampoline
 * is the XOM entry -- one unit, no wrapper, no exported or kfunc symbol. */

/* ==========================================================================
 * Module registration (the crossing stub xom_vmfunc is defined earlier in
 * .vmfunc_critical, right after the vfd_xom_start region-start marker; with
 * stub_rand=1 the self-copy moves it to a random tail offset).
 * ========================================================================== */

/* ----------------------------------------------------------------------------
 * Self-contained bring-up: EPT setup (VMCALL 101) + protection (VMCALL 102)
 * + symbol hiding — all from the generator's OWN compile-time
 * references (&xom_vmfunc, &xom_emitter), so NO XOM symbol is ever resolved
 * by name by any party.
 * ------------------------------------------------------------------------- */
/* ── self-copy (moduleless survival groundwork) ─────────────────────────────
 * When self_copy=1, vmlog_self_copy() copies the whole .vmfunc_critical region to
 * a persistent module_alloc block and sets xom_copy_base; from then on every
 * .vmfunc_critical address (crossing stub, xom_emitter, per-fn trampolines, region
 * extent) is routed through xom_map() so the hooks, EPT[1] stub and
 * self-protection all point at the COPY, not the module's own text.  The
 * region is made copy-safe by the xom_pcrel fixup table below, which re-aims
 * every rip-relative (PC32) site after the memcpy. */
/* PC-relative fixup table, filled AFTER the link by objcopy --update-section.
 *
 * vmlog_self_copy() is a block memcpy, so any rip-relative operand inside
 * .vmfunc_critical still carries the displacement it was linked with and, once
 * the region moves, aims that many bytes off target.  For a long time the region
 * happened to contain none (the page-walk's absolute loads were the only risk,
 * and they were converted to movabs) so the copy needed no fixup at all.  Linux
 * 6.9 ended that: CONFIG_USE_X86_SEG_SUPPORT makes `current` expand to a
 * __seg_gs access, which gcc emits as `mov %gs:disp(%rip)`, and 27 of those
 * appeared at once.  The first hooked syscall then read a per-CPU slot that was
 * `delta` bytes away from current_task and dereferenced the garbage.
 *
 * Rather than banning rip-relative operands -- a rule the kernel headers can
 * break again at any release -- record WHERE they are and fix them up after the
 * copy.  Build side extracts the R_X86_64_PC32 offsets from .rela.vmfunc_critical
 * (which the module loader consumes and does not keep, hence build time) and
 * objcopy writes them into this array in the already-linked .ko, so extraction
 * and use are the same binary and cannot drift.  0 terminates: a relocation
 * offset points at a displacement field, which always has at least an opcode
 * byte in front of it, so offset 0 never occurs.
 *
 * No range check accompanies this.  The displacement is s32 (+-2GB) and
 * module_alloc allocates strictly inside MODULES_VADDR..MODULES_END, 1.48GB on
 * x86-64, so source and destination are always closer than the field can hold.
 * That is the same mcmodel=kernel assumption the kernel makes for its own calls. */
#define XOM_PCREL_MAX 256
/* Own section so objcopy can address it; `used` keeps it despite being all
 * zeroes at link time.  Not __initconst -- that macro carries its own section
 * attribute and the two conflict.  The table is 1 KB and lives in the module for
 * its lifetime; it names offsets, not addresses, so it discloses nothing about
 * where the copy landed. */
static const u32 xom_pcrel[XOM_PCREL_MAX]
	__attribute__((section(".xom_pcrel"), used, aligned(4))) = { 0 };

static void *xom_copy_base;         /* persistent copy base (NULL = use in-module region) */
static unsigned long xom_orig_base; /* page-aligned region base (&vfd_xom_start, copy source base) */
static unsigned long xom_region_size;

/* The three messages that print the crossing stub's address are a verification
 * oracle: a test needs the address of the host-patched copy, which
 * the guest cannot read, to aim at the real stub rather than at the
 * inert original.  They serve no other purpose and can be removed; a deployment
 * that relies on the stub's location being unknown must remove them. */
#define VMLOG_ORACLE " [verification oracle, removable]"
/* Phase 3: the crossing-stub pocket's final GVA in the copy.  self_copy sets it
 * (either the un-moved location when stub_rand=0, or a random tail offset when 1);
 * VMCALL 101 and the emitter rebind both target this, decoupling the stub's
 * address from the region base (&xom_vmfunc no longer doubles as it). */
static unsigned long xom_stub_copy;
/* Pocket byte length = next-symbol(0x120) − &xom_vmfunc(0x10) at the measured
 * build; the memset that 0xCCs the origin must not spill into the next function. */
#define XOM_POCKET_SIZE 0x110
/* Slack pages appended to the copy purely to widen the pocket's random-placement
 * range (the compiled region has no other pocket-sized hole — measured). Two
 * leave some 7,600 placements: about 0.04% to hit the pocket in three tries. */
#define XOM_SLACK_PAGES 2
/* Draws allowed for a placement that does not straddle a page (see self_copy). */
#define XOM_POCKET_DRAWS 32
static bool stub_rand = true;
module_param(stub_rand, bool, 0444);
MODULE_PARM_DESC(stub_rand,
	"1 = place the crossing-stub pocket at a random offset in region tail slack "
	"(A/B kill switch: 0 keeps it at its compiled location)");

static inline unsigned long xom_map(void *orig)
{
	if (!xom_copy_base)
		return (unsigned long)orig;
	return (unsigned long)xom_copy_base + ((unsigned long)orig - xom_orig_base);
}

/* VMCALL 101 (VMCALL_SET_EPT): host builds EPT[0] mini-PT + per-vCPU EPT[1]
 * + the per-vCPU counter/ingress pages, given the crossing stub GVA + GPA. */
static long __init vmlog_vmcall_setup_ept(unsigned long stub_gva, unsigned long stub_gpa)
{
	long ret;

	asm volatile("mov $101, %%rax\n\t"
		     "mov %1, %%rbx\n\t"
		     "mov %2, %%rcx\n\t"
		     "vmcall\n\t"
		     "mov %%rax, %0\n\t"
		     : "=r"(ret)
		     : "r"(stub_gva), "r"(stub_gpa)
		     : "rax", "rbx", "rcx", "memory");
	return ret;
}

/* NOTE: the VMCALL 104 EPT teardown lives in the separate clean_vmlog module now
 * (decoupled late phase); vmlog.ko's __exit is a plain hooks-off/WP-off unload. */

/* Build EPT[1] for the crossing stub, using the generator's OWN &xom_vmfunc
 * (no kallsyms). */
static int __init vmlog_setup_ept(void)
{
	/* Phase 3: the pocket may have been relocated, so its GVA is xom_stub_copy
	 * (set by self_copy).  Fall back to the identity map for the in-place variant
	 * (self_copy=0), where the stub stays at its compiled location. */
	unsigned long stub_gva = xom_stub_copy ? xom_stub_copy
	                                       : xom_map((void *)&xom_vmfunc);
	struct page *stub_page;
	unsigned long stub_gpa;
	long ret;

	stub_page = vmalloc_to_page((void *)stub_gva);
	if (!stub_page) {
		pr_err("vmlog: vmalloc_to_page failed for stub GVA 0x%lx\n",
		       stub_gva);
		return -EFAULT;
	}
	stub_gpa = page_to_pfn(stub_page) << PAGE_SHIFT;

	ret = vmlog_vmcall_setup_ept(stub_gva, stub_gpa);
	if (ret) {
		pr_err("vmlog: VMCALL 101 (setup_ept) failed: %ld\n", ret);
		return (int)ret;
	}
	pr_info("vmlog: EPT[1] active (stub gva=0x%lx gpa=0x%lx)" VMLOG_ORACLE "\n",
		stub_gva, stub_gpa);

	return 0;
}

/* ==========================================================================
 * Hook coverage mode (hook_mode=).
 *
 * Two configurations only:
 *   all  (DEFAULT) every syscall (86) + every kernel-internal function
 *        (13: vfs_/filp/__kernel_/sock_ + the two write-convergence points)
 *        + the 8 copy-in points = 107 hooks.  The coverage measured here.
 *   sys  the 86 syscall hooks only, no kernel-internal functions.
 *
 * Selection is at REGISTER time: an unselected hook is never
 * register_ftrace_direct'd, so it carries no trampoline and zero overhead.
 * ========================================================================== */
enum vmlog_mode { VMLOG_MODE_ALL = 0, VMLOG_MODE_SYS };
enum vmlog_cls  { VMLOG_CLS_SYS = 0, VMLOG_CLS_KERN };

static char *hook_mode = "all";
module_param(hook_mode, charp, 0444);
MODULE_PARM_DESC(hook_mode, "hook coverage: all (default, 86 sys + 13 kern) | sys (86 sys only)");

static enum vmlog_mode vmlog_mode = VMLOG_MODE_ALL;

static int vmlog_parse_mode(void)
{
	if (!strcmp(hook_mode, "all"))      vmlog_mode = VMLOG_MODE_ALL;
	else if (!strcmp(hook_mode, "sys")) vmlog_mode = VMLOG_MODE_SYS;
	else { pr_err("vmlog: bad hook_mode '%s' (want all|sys)\n", hook_mode); return -EINVAL; }
	return 0;
}

/* which coverage classes the selected mode arms.  sys = the 86 syscall hooks
 * (VMLOG_CLS_SYS), no kernel-internal functions; all = every class. */
static bool vmlog_cls_enabled(enum vmlog_cls c)
{
	if (vmlog_mode == VMLOG_MODE_SYS)
		return c != VMLOG_CLS_KERN;
	return true;   /* VMLOG_MODE_ALL */
}

/* ==========================================================================
 * Direct-call trampoline layer (direct_hook=1) — the fully-protected path.
 *
 * register_ftrace_direct binds each hooked fentry site DIRECTLY to our XOM
 * trampoline: no shared kernel fprobe_handler in the path, so the whole
 * hook->record chain (fentry 5B -> our trampoline -> xom_dispatcher -> crossing)
 * is our own code and can be entirely EPT-WP'd, closing the shared-dispatch gap
 * under the whole-kernel-untrusted threat model. Trampolines follow the
 * validated ftrace-direct ABI (samples/ftrace/ftrace-direct-multi.c): frame +
 * CALL_DEPTH_ACCOUNT (retbleed) + arg preservation, ending in a bare `ret`
 * (XOM_RET, not ASM_RET's return thunk; see below).
 * Exit hooks WRAP the body (call it, capture rax) with a fixed 16B-aligned frame
 * so xom_dispatcher gets a correctly aligned rsp.  The trampolines themselves do
 * cli + xom_dispatcher + sti in the XOM region; the record id is an absolute
 * .set immediate (XR_<nm>_en/_ex) baked into each trampoline (no ip->rid table).
 * ALL hooks are on this path: 86 syscall functions (the dispatcher reads the
 * syscall args from the pt_regs pointer the trampoline passes in r8) + 13
 * KFILE/KNET kernel-internal (saved-arg trampolines that carry the entry
 * struct/scalar args to a per-function xom_kf_<nm> worker).
 * ========================================================================== */
static bool direct_hook;
module_param(direct_hook, bool, 0444);
MODULE_PARM_DESC(direct_hook,
	"1 = register_ftrace_direct XOM trampolines (fully-protected chain); default 0");

/* Per-function XOM trampolines (direct_hook=1) — the fully-protected path.
 * Same shape as BPF (one trampoline per hook) but OUR trampoline lives in OUR
 * execute-only, symbol-less XOM region.  The record id is an absolute immediate
 * (.set XR_<nm>_en/_ex) inside each naked trampoline — no ip->rid data table to
 * tamper with.  The naked trampoline is BASIC asm (so CALL_DEPTH_ACCOUNT works)
 * and calls xom_dispatcher directly (KF hooks call an xom_kf_<nm> C worker).
 * Exit hooks WRAP the body (call it, capture rax) with a fixed 16B-aligned
 * frame.  86 syscall functions here; the 13 KFILE/KNET kernel-internal
 * saved-arg trampolines are defined further below. */

/* No separate worker layer: the per-hook work (cli; xom_dispatcher(rid); sti)
 * is folded directly into the naked trampolines below.  The rid enum value
 * reaches the naked asm as an ABSOLUTE immediate via a .set assembler symbol
 * (XR_<nm>_en / XR_<nm>_ex), emitted by the xom_rid_defs helper from the C enum —
 * no C worker, no relocation (self-copy safe).  (KF hooks keep a C helper below:
 * they do struct-field extraction that cannot be hand-asm.)  What is NOT folded:
 * the dispatcher itself stays one shared C function (see its definition above) —
 * folding its ~109-way switch (one case per record id) into every trampoline
 * would exceed the XOM page budget; only the trivial cli/call/sti wrapper is
 * small enough to fold in. */
/* the system call's number rides above the record id (xom_dispatcher) */
#define __NR_umount     __NR_umount2
#define __NR_sendfile64 __NR_sendfile
#define XRID_EN(nm, sym, en)      asm volatile(".set XR_" #nm "_en, %c0" :: "i"((int)(en) | __NR_##nm << 16));
#define XRID_EX(nm, sym, ex)      asm volatile(".set XR_" #nm "_ex, %c0" :: "i"((int)(ex) | __NR_##nm << 16));
#define XRID_EE(nm, sym, en, ex)  XRID_EN(nm, sym, en) XRID_EX(nm, sym, ex)
#define XRID_F1(nm, sym, ex, i)     XRID_EX(nm, sym, ex)
#define XRID_F2(nm, sym, ex, i, j)  XRID_EX(nm, sym, ex)

/* CALL_DEPTH_ACCOUNT (retbleed call-depth tracking) exists only on >= 6.2; on 6.1
 * the macro is undefined.  With no call-depth tracking there the trampoline
 * needs no accounting prologue, so fall back to empty when the kernel headers did
 * not provide it (>= 6.6 keeps the kernel's own definition unchanged). */
#ifndef CALL_DEPTH_ACCOUNT
#define CALL_DEPTH_ACCOUNT ""
#endif

/* Bare `ret` for the XOM trampolines.  ASM_RET is `jmp __x86_return_thunk` on
 * RETHUNK kernels (Debian 6.1 / Ubuntu 6.8) — an external branch carried by an
 * R_X86_64_PLT32 relocation, which vmlog_self_copy's xom_pcrel[] fixup (PC32
 * only, see xom_pcrel.py) does not re-aim: after the copy the offset misaims into
 * the call-thunk padding (0xcc) and the trampoline wild-jumps -> int3 panic.  The
 * XOM is execute-only + host-patched and already returns via a naked `ret`
 * elsewhere (crossing stub, xom_emitter), so use a bare ret here too, matching
 * -mfunction-return=keep for the C functions (Makefile).
 * On non-RETHUNK builds ASM_RET was already a bare ret, so behavior is unchanged. */
#define XOM_RET "ret\n\t"
/* Leave a trampoline that ran the body itself: drop the fentry call's return
 * address and return to the function's caller. Done with one ret per call that was
 * made. Skipping the slot with `addq $8` leaves the processor's return predictor one
 * entry behind, and every return further out is then mispredicted -- one of them
 * is the body's return into an outer trampoline, which would hold open the
 * moment before that one's cli (W5). rcx is free at a function's return. */
#define XOM_RET_SKIP "leaq 8f(%rip), %rcx\n\t movq %rcx, (%rsp)\n\t ret\n\t 8: ret\n\t"

/* Stack-forge defense: each trampoline reaches the hooked function's body via a
 * DIRECT branch (jmp/call rel32) whose displacement is baked by xom_bind_fbody()
 * — NOT the on-stack [rbp+8] the caller supplies.  The macros ship the branch as
 * an opcode (0xE9 jmp / 0xE8 call) followed by a 4-byte rel32 PLACEHOLDER
 * (XOM_FBODY_SENTINEL).  xom_bind_fbody() runs in the self-copy RW window (before
 * the region is sealed XOM), scans each trampoline for the placeholder (preceded
 * by its 0xE8/0xE9 opcode) and rewrites it to reach `ip + fentry_size` (the real
 * fentry continuation) RELATIVE TO THE COPY's instruction address.  Result: an
 * attacker who calls a trampoline directly can no longer substitute a fake body
 * (EX/EE/KF) or skip it (EN); a record is emitted only alongside a genuine run of
 * the hooked function.
 *
 * Why a direct branch (not the former movabs + `jmp/call *%r11`): a direct rel32
 * is NOT an indirect branch, so it is exempt from CET-IBT (no endbr64 landing pad
 * is needed at the mid-function continuation) and it is 8 bytes smaller.  Copy-
 * safety still holds: intra-region branches keep their rel32 verbatim under the
 * block memcpy (instruction and target move together); this body branch targets
 * OUTSIDE the region, so its displacement is location-dependent and MUST be
 * (re)derived for the copy — which is exactly xom_bind_fbody()'s job.  It is not
 * a loader relocation (the rel32 ships as a sentinel), so the xom_pcrel[] table
 * does not cover it; it is a bind-time computed displacement, resolved once
 * against the final copy.
 *   _HEX is the bare 32-bit literal emitted as the rel32 placeholder; the C
 *   scanner matches the same little-endian 32-bit value.
 *   (HEX is also defined earlier, ahead of xom_emitter; identical value, guarded.) */
#ifndef XOM_FBODY_SENTINEL_HEX
#define XOM_FBODY_SENTINEL_HEX 0xB0D1B0D1
#endif
#define XOM_FBODY_SENTINEL     0xB0D1B0D1U
#define XOM_FENTRY_SIZE       5    /* x86 fentry call site (== MCOUNT_INSN_SIZE) */
#define XOM_TR_SCAN        256  /* per-trampoline sentinel-scan cap (> any trampoline) */

/* naked trampolines (basic asm) in .vmfunc_critical — worker folded in.
 *   entry: frame; cli; save args; rid=XR_<nm>_en, a1..a3=0; call xom_dispatcher;
 *          restore args; sti; then TAIL-JUMP (direct rel32) to the baked fentry
 *          continuation.
 *   The old `leave; ret` returned to the on-stack [rbp+8] (caller-supplied) — a
 *   direct-call attacker got a record with NO body run.  Now we discard that
 *   slot (addq $8) and jmp rel32 to the baked continuation, so the real body
 *   always runs (on the caller's frame, as fentry-continue did) and returns to
 *   the caller.  Legit path is identical: baked target == old [rbp+8] == ip+fentry. */
#define XOM_TR_EN(nm) \
	static __attribute__((naked, no_instrument_function, \
			      section(".vmfunc_critical"))) void xom_trampoline_##nm(void) { \
		asm(ASM_ENDBR "pushq %rbp\n\t movq %rsp,%rbp\n\t" CALL_DEPTH_ACCOUNT \
		"cli\n\t" \
		"pushq %rdi\n\t pushq %rsi\n\t pushq %rdx\n\t pushq %rcx\n\t pushq %r8\n\t pushq %r9\n\t" \
		"movq %rdi, %r8\n\t"    /* r8 = body's pt_regs ptr (5th arg); rdi still original */ \
		"movl $XR_" #nm "_en, %edi\n\t xorl %esi,%esi\n\t xorl %edx,%edx\n\t xorl %ecx,%ecx\n\t" \
		"call xom_dispatcher\n\t" \
		"popq %r9\n\t popq %r8\n\t popq %rcx\n\t popq %rdx\n\t popq %rsi\n\t popq %rdi\n\t" \
		"sti\n\t" \
		"leave\n\t" \
		"addq $8, %rsp\n\t"    /* discard caller-supplied [rbp+8] fbody continuation */ \
		/* direct jmp rel32 to the baked fentry continuation (xom_bind_fbody patches \
		 * the rel32 placeholder). 0xE9 = jmp rel32. */ \
		".byte 0xE9\n\t .long " __stringify(XOM_FBODY_SENTINEL_HEX) "\n\t"); } \
	STACK_FRAME_NON_STANDARD(xom_trampoline_##nm)
/*   exit: frame; call rel32 baked fbody (cli OFF — the fn body may sleep); save
 *         rax; cli; a1=ret, rid=XR_<nm>_ex, a2=a3=0; call xom_dispatcher; sti;
 *         restore rax; ret. */
#define XOM_TR_EX(nm) \
	static __attribute__((naked, no_instrument_function, \
			      section(".vmfunc_critical"))) void xom_trampoline_##nm(void) { \
		asm(ASM_ENDBR "pushq %rbp\n\t movq %rsp,%rbp\n\t" CALL_DEPTH_ACCOUNT \
		"subq $16, %rsp\n\t"                                        /* [8]=pt_regs ptr, [0]=ret */ \
		"movq %rdi, 8(%rsp)\n\t"                                    /* save body's pt_regs ptr (rdi) at entry */ \
		/* direct call rel32 to the baked fentry continuation (xom_bind_fbody patches). */ \
		".byte 0xE8\n\t .long " __stringify(XOM_FBODY_SENTINEL_HEX) "\n\t" \
		"movq %rax, 0(%rsp)\n\t" \
		"cli\n\t" \
		"movq %rax, %rsi\n\t movl $XR_" #nm "_ex, %edi\n\t xorl %edx,%edx\n\t xorl %ecx,%ecx\n\t" \
		"movq 8(%rsp), %r8\n\t"                                     /* r8 = saved pt_regs ptr (5th arg) */ \
		"call xom_dispatcher\n\t" \
		"sti\n\t" \
		"movq 0(%rsp), %rax\n\t addq $16, %rsp\n\t" \
		"movq %rbp,%rsp\n\t popq %rbp\n\t " XOM_RET_SKIP); } \
	STACK_FRAME_NON_STANDARD(xom_trampoline_##nm)
/*   exit, with the object behind one or two descriptor arguments taken at entry
 *   (cli window), kept in the frame and handed to the dispatcher as a2/a3. With
 *   one descriptor a3 is its struct file, with two it is the second id. */
#define XOM_SNAP(idx, off) \
		"movl $(" idx "), %esi\n\t leaq 16(%rsp), %rdx\n\t call xom_fd_snap\n\t" \
		"movq %rax, " off "(%rsp)\n\t movq 8(%rsp), %rdi\n\t"
#define XOM_TR_SNAP(nm, snaps, a3off) \
	static __attribute__((naked, no_instrument_function, \
			      section(".vmfunc_critical"))) void xom_trampoline_##nm(void) { \
		asm(ASM_ENDBR "pushq %rbp\n\t movq %rsp,%rbp\n\t" CALL_DEPTH_ACCOUNT \
		"subq $48, %rsp\n\t"    /* [0]=ret [8]=pt_regs [16]=file [24]=id [32]=2nd id */ \
		"movq %rdi, 8(%rsp)\n\t" \
		"cli\n\t" snaps "sti\n\t" \
		".byte 0xE8\n\t .long " __stringify(XOM_FBODY_SENTINEL_HEX) "\n\t" \
		"movq %rax, 0(%rsp)\n\t" \
		"cli\n\t" \
		"movq %rax, %rsi\n\t movl $XR_" #nm "_ex, %edi\n\t" \
		"movq 24(%rsp), %rdx\n\t movq " a3off "(%rsp), %rcx\n\t movq 8(%rsp), %r8\n\t" \
		"call xom_dispatcher\n\t" \
		"sti\n\t" \
		"movq 0(%rsp), %rax\n\t" \
		"movq %rbp,%rsp\n\t popq %rbp\n\t " XOM_RET_SKIP); } \
	STACK_FRAME_NON_STANDARD(xom_trampoline_##nm)
/*   entry+exit: entry dispatch (cli window, args preserved) → body (cli OFF) →
 *   exit dispatch (cli window). Two separate interrupt-free records, body between. */
#define XOM_TR_EE(nm) \
	static __attribute__((naked, no_instrument_function, \
			      section(".vmfunc_critical"))) void xom_trampoline_##nm(void) { \
		asm(ASM_ENDBR "pushq %rbp\n\t movq %rsp,%rbp\n\t" CALL_DEPTH_ACCOUNT \
		"subq $16, %rsp\n\t"                                        /* [8]=pt_regs ptr, [0]=ret */ \
		"movq %rdi, 8(%rsp)\n\t"                                    /* save body's pt_regs ptr (rdi) at entry */ \
		"cli\n\t" \
		"pushq %rdi\n\t pushq %rsi\n\t pushq %rdx\n\t pushq %rcx\n\t pushq %r8\n\t pushq %r9\n\t" \
		"movq %rdi, %r8\n\t"                                        /* r8 = pt_regs ptr (enter dispatch) */ \
		"movl $XR_" #nm "_en, %edi\n\t xorl %esi,%esi\n\t xorl %edx,%edx\n\t xorl %ecx,%ecx\n\t" \
		"call xom_dispatcher\n\t" \
		"popq %r9\n\t popq %r8\n\t popq %rcx\n\t popq %rdx\n\t popq %rsi\n\t popq %rdi\n\t" \
		"sti\n\t" \
		/* direct call rel32 to the baked fentry continuation (xom_bind_fbody patches). */ \
		".byte 0xE8\n\t .long " __stringify(XOM_FBODY_SENTINEL_HEX) "\n\t" \
		"movq %rax, 0(%rsp)\n\t" \
		"cli\n\t" \
		"movq %rax, %rsi\n\t movl $XR_" #nm "_ex, %edi\n\t xorl %edx,%edx\n\t xorl %ecx,%ecx\n\t" \
		"movq 8(%rsp), %r8\n\t"                                     /* r8 = saved pt_regs ptr (exit dispatch) */ \
		"call xom_dispatcher\n\t" \
		"sti\n\t" \
		"movq 0(%rsp), %rax\n\t addq $16, %rsp\n\t" \
		"movq %rbp,%rsp\n\t popq %rbp\n\t " XOM_RET_SKIP); } \
	STACK_FRAME_NON_STANDARD(xom_trampoline_##nm)

/* per-kind generators: trampoline only (worker folded in; rid via .set symbol). */
#define XOM_GEN_EN(nm, sym, en)      XOM_TR_EN(nm);
#define XOM_GEN_EX(nm, sym, ex)      XOM_TR_EX(nm);
#define XOM_GEN_EE(nm, sym, en, ex)  XOM_TR_EE(nm);
#define XOM_AT(i)  (i + 0x200)          /* XOM_SNAP_PATH_LIKE: a directory descriptor */
#define XOM_GEN_F1(nm, sym, ex, i)     XOM_TR_SNAP(nm, XOM_SNAP(__stringify(i), "24"), "16");
#define XOM_GEN_F2(nm, sym, ex, i, j)  XOM_TR_SNAP(nm, XOM_SNAP(__stringify(i), "24") XOM_SNAP(__stringify(j), "32"), "32");

/* ── The 86 syscall hooks (name, symbol, rid[s]) — incl. fcntl (GX) ──────── */
/* EN, EX, EE: record at entry, exit, both. F1(.., i): exit, with the object behind
 * descriptor argument i taken at entry; F2(.., i, j): two of them; XOM_AT(i): the
 * descriptor is a directory. 256 = the file only, for connect, whose object exists
 * once the call is done. */
#define VMLOG_SYS_HOOKS(EN, EX, EE, F1, F2) \
	EE(fork,        "__do_sys_fork",             FORK_EN_fork,   FORK_EX_fork) \
	EE(vfork,       "__do_sys_vfork",            FORK_EN_vfork,  FORK_EX_vfork) \
	EE(clone,       "__x64_sys_clone",           CLONE_EN_clone, CLONE_EX_clone) \
	EX(clone3,      "__x64_sys_clone3",          CLONE_EX_clone3) \
	EE(kill,        "__x64_sys_kill",            KILL_EN_kill,   KILL_EX_kill) \
	EE(tkill,       "__x64_sys_tkill",           KILL_EN_tkill,  KILL_EX_tkill) \
	EE(tgkill,      "__x64_sys_tgkill",          KILL_EN_tgkill, KILL_EX_tgkill) \
	EE(ptrace,      "__x64_sys_ptrace",          PTRACE_EN_ptrace, PTRACE_EX_ptrace) \
	EX(execve,      "__x64_sys_execve",          EXECVE_EX_execve) \
	EE(execveat,    "__x64_sys_execveat",        EXECVE_EN_execveat, EXECVE_EX_execveat) \
	EN(close,       "__x64_sys_close",           CLOSE_EN_close) \
	EN(exit,        "__x64_sys_exit",            EXIT_EN_exit) \
	EN(exit_group,  "__x64_sys_exit_group",      EXITGRP_EN_exit_group) \
	F1(ftruncate,   "__x64_sys_ftruncate",       FTRUNC_EX_ftruncate, 0) \
	F1(read,        "__x64_sys_read",            READ_EX_read, 0) \
	F1(readv,       "__x64_sys_readv",           READ_EX_readv, 0) \
	F1(recvmsg,     "__x64_sys_recvmsg",         READ_EX_recvmsg, 0) \
	F1(recvmmsg,    "__x64_sys_recvmmsg",        READ_EX_recvmmsg, 0) \
	F1(pread64,     "__x64_sys_pread64",         READ_EX_pread64, 0) \
	F1(preadv,      "__x64_sys_preadv",          READ_EX_preadv, 0) \
	F1(preadv2,     "__x64_sys_preadv2",         READ_EX_preadv2, 0) \
	F1(write,       "__x64_sys_write",           WRITE_EX_write, 0) \
	F1(writev,      "__x64_sys_writev",          WRITE_EX_writev, 0) \
	F1(pwrite64,    "__x64_sys_pwrite64",        WRITE_EX_pwrite64, 0) \
	F1(pwritev,     "__x64_sys_pwritev",         WRITE_EX_pwritev, 0) \
	F1(pwritev2,    "__x64_sys_pwritev2",        WRITE_EX_pwritev2, 0) \
	F1(sendmsg,     "__x64_sys_sendmsg",         WRITE_EX_sendmsg, 0) \
	F1(sendmmsg,    "__x64_sys_sendmmsg",        WRITE_EX_sendmmsg, 0) \
	F1(vmsplice,    "__x64_sys_vmsplice",        VMSPLICE_EX_vmsplice, 0) \
	F1(fchmod,      "__x64_sys_fchmod",          FCHMOD_EX_fchmod, 0) \
	F1(fchdir,      "__x64_sys_fchdir",          FCHDIR_EX_fchdir, 0) \
	EX(mprotect,    "__x64_sys_mprotect",        MPROTECT_EX_mprotect) \
	F2(sendfile64,  "__x64_sys_sendfile64",      XFER_EX_sendfile64, 1, 0) \
	F2(copy_file_range, "__x64_sys_copy_file_range", XFER_EX_copy_file_range, 0, 2) \
	F2(splice,      "__x64_sys_splice",          XFER_EX_splice, 0, 2) \
	F2(tee,         "__x64_sys_tee",             XFER_EX_tee, 0, 1) \
	F1(fchown,      "__x64_sys_fchown",          FCHOWN_EX_fchown, 0) \
	EX(setuid,      "__x64_sys_setuid",          SETUID_EX_setuid) \
	EX(setreuid,    "__x64_sys_setreuid",        SETUID_EX_setreuid) \
	EX(setresuid,   "__x64_sys_setresuid",       SETUID_EX_setresuid) \
	EX(setgid,      "__x64_sys_setgid",          SETGID_EX_setgid) \
	EX(setregid,    "__x64_sys_setregid",        SETGID_EX_setregid) \
	EX(setresgid,   "__x64_sys_setresgid",       SETGID_EX_setresgid) \
	F1(mmap,        "__x64_sys_mmap",            MMAP_EX_mmap, 4) \
	EX(init_module, "__x64_sys_init_module",     INITMOD_EX_init_module) \
	EX(rmdir,       "__x64_sys_rmdir",           RMDIR_EX_rmdir) \
	EX(chdir,       "__x64_sys_chdir",           CHDIR_EX_chdir) \
	EX(truncate,    "__x64_sys_truncate",        TRUNC_EX_truncate) \
	EX(umount,      "__x64_sys_umount",          UMOUNT_EX_umount) \
	EX(unlink,      "__x64_sys_unlink",          UNLINK_EX_unlink) \
	EX(unlinkat,    "__x64_sys_unlinkat",        UNLINK_EX_unlinkat) \
	EX(mkdir,       "__x64_sys_mkdir",           MKDIR_EX_mkdir) \
	EX(mkdirat,     "__x64_sys_mkdirat",         MKDIR_EX_mkdirat) \
	F1(finit_module,"__x64_sys_finit_module",    FINITMOD_EX_finit_module, 0) \
	EX(chmod,       "__x64_sys_chmod",           CHMOD_EX_chmod) \
	EX(fchmodat,    "__x64_sys_fchmodat",        CHMOD_EX_fchmodat) \
	EX(mknod,       "__x64_sys_mknod",           MKNOD_EX_mknod) \
	EX(mknodat,     "__x64_sys_mknodat",         MKNOD_EX_mknodat) \
	EX(open,        "__x64_sys_open",            OPEN_EX_open) \
	EX(openat,      "__x64_sys_openat",          OPEN_EX_openat) \
	EX(creat,       "__x64_sys_creat",           OPEN_EX_creat) \
	EX(chown,       "__x64_sys_chown",           CHOWN_EX_chown) \
	EX(lchown,      "__x64_sys_lchown",          CHOWN_EX_lchown) \
	EX(fchownat,    "__x64_sys_fchownat",        CHOWN_EX_fchownat) \
	EX(symlink,     "__x64_sys_symlink",         SYMLINK_EX_symlink) \
	F1(symlinkat,   "__x64_sys_symlinkat",       SYMLINK_EX_symlinkat, XOM_AT(1)) \
	EX(link,        "__x64_sys_link",            LINK_EX_link) \
	F2(linkat,      "__x64_sys_linkat",          LINK_EX_linkat, XOM_AT(0), XOM_AT(2)) \
	EX(rename,      "__x64_sys_rename",          RENAME_EX_rename) \
	F2(renameat,    "__x64_sys_renameat",        RENAME_EX_renameat, XOM_AT(0), XOM_AT(2)) \
	F2(renameat2,   "__x64_sys_renameat2",       RENAME_EX_renameat2, XOM_AT(0), XOM_AT(2)) \
	EX(mount,       "__x64_sys_mount",           MOUNT_EX_mount) \
	EX(bind,        "__x64_sys_bind",            BIND_EX_bind) \
	F1(sendto,      "__x64_sys_sendto",          SENDTO_EX_sendto, 0) \
	EX(accept,      "__x64_sys_accept",          ACCEPT_EX_accept) \
	EX(accept4,     "__x64_sys_accept4",         ACCEPT_EX_accept4) \
	F1(connect,     "__x64_sys_connect",         CONNECT_EX_connect, 256) \
	EX(getpeername, "__x64_sys_getpeername",     GETPEER_EX_getpeername) \
	F1(recvfrom,    "__x64_sys_recvfrom",        RECVFROM_EX_recvfrom, 0) \
	EX(pipe,        "__x64_sys_pipe",            PIPE_EX_ID_EXT_pipe) \
	EX(pipe2,       "__x64_sys_pipe2",           PIPE_EX_ID_EXT_pipe2) \
	EX(socketpair,  "__x64_sys_socketpair",      SOCKPAIR_EX_ID_EXT_socketpair) \
	EX(dup,         "__x64_sys_dup",             DUP_EX_ID_EXT_dup) \
	EX(dup2,        "__x64_sys_dup2",            DUP2_EX_ID_EXT_dup2) \
	EX(dup3,        "__x64_sys_dup3",            DUP2_EX_ID_EXT_dup3) \
	EX(fcntl,       "__x64_sys_fcntl",           DUP_EX_ID_EXT_fcntl)

/* Emit .set XR_<nm>_en / XR_<nm>_ex assembler symbols (= the C enum rid values) so
 * the folded naked trampolines below load rid as an absolute immediate.  This
 * __used helper never runs; the .set directives take effect at assembly time and
 * MUST precede the trampoline instantiation (source order kept by -fno-toplevel-
 * reorder on >= 6.2; GAS also resolves absolute .set symbols across passes). */
static void __used xom_rid_defs(void)
{
	VMLOG_SYS_HOOKS(XRID_EN, XRID_EX, XRID_EE, XRID_F1, XRID_F2)
}

/* instantiate all 86 trampolines (worker folded in; fcntl = GX syscall hook, ex-KF) */
VMLOG_SYS_HOOKS(XOM_GEN_EN, XOM_GEN_EX, XOM_GEN_EE, XOM_GEN_F1, XOM_GEN_F2)

/* ── KFILE/KNET kernel-internal hooks (13) — saved-arg per-fn trampolines ── */
/* These exit hooks need the ENTRY-time args (struct fields / scalars), which the
 * body clobbers.  The trampoline saves di/si/dx/cx/r8 into a fixed 16B-aligned
 * frame, wraps the body, then hands &saved_args + ret to a per-function worker
 * that extracts what it needs (dir->i_ino, mode, family, port, count) and emits. */
struct xom_kf_args { u64 di, si, dx, cx, r8; };

#define XOM_TR_KF(nm) XOM_TR_KF_GATED(nm, "")
#define XOM_TR_KF_GATED(nm, gate) \
	static __attribute__((naked, no_instrument_function, \
			      section(".vmfunc_critical"))) void xom_trampoline_##nm(void) { \
		asm(ASM_ENDBR gate "pushq %rbp\n\t movq %rsp,%rbp\n\t" CALL_DEPTH_ACCOUNT \
		"subq $48, %rsp\n\t" \
		"movq %rdi,0(%rsp)\n\t movq %rsi,8(%rsp)\n\t movq %rdx,16(%rsp)\n\t movq %rcx,24(%rsp)\n\t movq %r8,32(%rsp)\n\t" \
		/* direct call rel32 to the baked fentry continuation (xom_bind_fbody patches). */ \
		".byte 0xE8\n\t .long " __stringify(XOM_FBODY_SENTINEL_HEX) "\n\t" \
		"movq %rax,40(%rsp)\n\t pushfq\n\t cli\n\t subq $8,%rsp\n\t" \
		"leaq 16(%rsp),%rdi\n\t movq %rax,%rsi\n\t call xom_kf_" #nm "\n\t" \
		"addq $8,%rsp\n\t popq %rax\n\t testl $0x200,%eax\n\t jz 1f\n\t sti\n\t" /* X86_EFLAGS_IF */ \
		"1: movq 40(%rsp),%rax\n\t addq $48,%rsp\n\t" \
		"movq %rbp,%rsp\n\t popq %rbp\n\t " XOM_RET_SKIP); } \
	STACK_FRAME_NON_STANDARD(xom_trampoline_##nm)

/* The workers run with interrupts off, from two instructions after the body
 * returns (movq, pushfq) until their record has crossed: like the system-call
 * trampolines, there is no room in which an interrupt could get between the
 * function and its record. These functions have callers this module does not
 * choose, so interrupts come back on only if they were on. */
#define XOM_DISPATCH(rid, a1, a2, a3) \
	xom_dispatcher((rid), (a1), (a2), (a3), (__u64)task_pt_regs(current))

/* ---- Double-record filter (kev hardening) ---------------------------------
 *
 * Some kernel hooks are also reached from a system call VMLog already records:
 * write(2) ends in generic_perform_write, unlinkat(2) in vfs_unlink, mkdir(2)
 * in vfs_mkdir.  Recording both says the same thing twice.
 *
 * The system-call number alone is not a safe test.  Code that runs inside a
 * write(2) -- a character driver's write handler -- can write a different file,
 * and a number-only filter would drop that write with the user's.  So a record
 * is skipped only when its object IS the system call's own object: the file the
 * call's fd argument names, or the final component of its path argument.
 *
 * Whatever cannot be decided (path longer than the buffer, user memory
 * unreadable, no matching call) is recorded.  The filter fails toward one extra
 * record, never toward a missing one.
 *
 * Both checks run with interrupts off: that makes the fd-table walk an RCU
 * read-side section, and keeps the page tables vmlog_read_ustr_ walks in place. */
#define XOM_NS_UNLINK 0
#define XOM_NS_RMDIR  1
#define XOM_NS_MKDIR  2
#define XOM_NS_CREATE 3

/* The fd argument of the write-carrying system calls VMLog hooks, or -1.
 * tee and vmsplice are absent: they only move data between pipes. */
static __always_inline long xom_kf_write_fd(const struct pt_regs *r)
{
	switch ((int)r->orig_ax) {
	case 1: case 18: case 20: case 296: case 328:  /* write pwrite64 writev pwritev pwritev2 */
	case 40:                                       /* sendfile64(out_fd, in_fd, ..) */
		return (long)(int)r->di;
	case 326: case 275:                            /* copy_file_range / splice (.., fd_out, ..) */
		return (long)(int)r->dx;
	}
	return -1;
}

/* The path argument of the namespace system call this hook serves, or 0. */
static __always_inline unsigned long xom_kf_ns_path(const struct pt_regs *r, int kind)
{
	switch ((int)r->orig_ax) {
	case 87:  return kind == XOM_NS_UNLINK ? r->di : 0;                            /* unlink   */
	case 84:  return kind == XOM_NS_RMDIR  ? r->di : 0;                            /* rmdir    */
	case 263: return (kind == XOM_NS_UNLINK || kind == XOM_NS_RMDIR) ? r->si : 0;  /* unlinkat */
	case 83:  return kind == XOM_NS_MKDIR  ? r->di : 0;                            /* mkdir    */
	case 258: return kind == XOM_NS_MKDIR  ? r->si : 0;                            /* mkdirat  */
	case 133: return kind == XOM_NS_CREATE ? r->di : 0;                            /* mknod    */
	case 259: return kind == XOM_NS_CREATE ? r->si : 0;                            /* mknodat  */
	}
	return 0;
}

/* Is f the file this task's current write system call is writing? */
static noinline __xom bool xom_kf_is_syscall_write(struct file *f)
{
	long fd = xom_kf_write_fd(task_pt_regs(current));
	struct files_struct *fs = current->files;
	struct fdtable *fdt;
	struct file *cur = NULL;

	if (fd < 0 || !f || !fs)
		return false;
	fdt = READ_ONCE(fs->fdt);
	if (fdt && (unsigned long)fd < READ_ONCE(fdt->max_fds))
		cur = READ_ONCE(fdt->fd[fd]);
	return cur == f;        /* compared, never dereferenced */
}

/* Is de the entry this task's current namespace system call names? */
static noinline __xom bool xom_kf_is_syscall_ns(struct dentry *de, int kind)
{
	unsigned long up = xom_kf_ns_path(task_pt_regs(current), kind);
	char buf[256];
	const unsigned char *nm;
	int n, i, beg, end;

	if (!up || !de)
		return false;
	n = vmlog_read_ustr_(buf, sizeof(buf), (const void *)up);  /* strlen+1 | size | <0 */
	if (n <= 1 || n >= (int)sizeof(buf))   /* fault, empty or truncated: undecidable */
		return false;
	end = n - 1;
	while (end > 0 && buf[end - 1] == '/')
		end--;                          /* "dir/" names dir */
	beg = end;
	while (beg > 0 && buf[beg - 1] != '/')
		beg--;
	if ((u32)(end - beg) != de->d_name.len)
		return false;
	nm = de->d_name.name;
	for (i = 0; i < end - beg; i++)
		if (buf[beg + i] != nm[i])
			return false;
	return true;
}

/* vfs_mkdir/vfs_create(idmap, dir, dentry, mode, ...): dentry is the third arg. */
static __used noinline __xom void xom_kf_vfs_mkdir(struct xom_kf_args *a, long ret)
{ struct inode *d = (struct inode *)a->si;
  if (xom_kf_is_syscall_ns((struct dentry *)a->dx, XOM_NS_MKDIR)) return;
  XOM_DISPATCH(KFILE_EX_vfs_mkdir, d ? d->i_ino : 0, a->cx, 0); }
static __used noinline __xom void xom_kf_vfs_create(struct xom_kf_args *a, long ret)
{ struct inode *d = (struct inode *)a->si;
  if (xom_kf_is_syscall_ns((struct dentry *)a->dx, XOM_NS_CREATE)) return;
  XOM_DISPATCH(KFILE_EX_vfs_create, d ? d->i_ino : 0, a->cx, 0); }
static __used noinline __xom void xom_kf_filp_open(struct xom_kf_args *a, long ret)
{ XOM_DISPATCH(KFILE_EX_filp_open, a->si, a->dx, 0); }
/* __kernel_write_iter, not __kernel_write.  The compiler inlines __kernel_write
 * into the exported kernel_write() wrapper, so a hook on __kernel_write records
 * only callers that reach it directly and misses every kernel_write() caller.
 * Both paths converge here, and the system-call path goes through vfs_write
 * instead, so this point cannot double-count a write(2).
 * Args: (struct file *, struct iov_iter *, loff_t *).  The iterator is consumed
 * by the write, so what remains at exit plus what was transferred is what the
 * caller asked for. */
static __used noinline __xom void xom_kf_kernel_write(struct xom_kf_args *a, long ret)
{ struct file *f = (struct file *)a->di;
  struct iov_iter *it = (struct iov_iter *)a->si;
  u64 ino = (f && f->f_inode) ? f->f_inode->i_ino : 0;
  u64 cnt = it ? (u64)iov_iter_count(it) + (ret > 0 ? (u64)ret : 0) : 0;
  XOM_DISPATCH(KFILE_EX___kernel_write, ino, cnt, (u64)ret); }
static __used noinline __xom void xom_kf_kernel_read(struct xom_kf_args *a, long ret)
{ struct file *f = (struct file *)a->di; u64 ino = (f && f->f_inode) ? f->f_inode->i_ino : 0;
  XOM_DISPATCH(KFILE_EX___kernel_read, ino, a->dx, (u64)ret); }
static __used noinline __xom void xom_kf_vfs_unlink(struct xom_kf_args *a, long ret)
{ struct inode *d = (struct inode *)a->si;
  if (xom_kf_is_syscall_ns((struct dentry *)a->dx, XOM_NS_UNLINK)) return;
  XOM_DISPATCH(KFILE_EX_vfs_unlink, d ? d->i_ino : 0, 0, 0); }
static __used noinline __xom void xom_kf_vfs_rmdir(struct xom_kf_args *a, long ret)
{ struct inode *d = (struct inode *)a->si;
  if (xom_kf_is_syscall_ns((struct dentry *)a->dx, XOM_NS_RMDIR)) return;
  XOM_DISPATCH(KFILE_EX_vfs_rmdir, d ? d->i_ino : 0, 0, 0); }
static __used noinline __xom void xom_kf_sock_create_kern(struct xom_kf_args *a, long ret)
/* ints: whatever the caller left in the upper halves would make the record too long */
{ XOM_DISPATCH(KNET_EX_sock_create_kern, (long)(int)a->si, (long)(int)a->dx, (long)(int)a->cx); }
static __used noinline __xom void xom_kf_kernel_bind(struct xom_kf_args *a, long ret)
{ struct sockaddr *ad = (struct sockaddr *)a->si; u64 fam = 0, port = 0;
  if (ad) { fam = ad->sa_family; port = __builtin_bswap16(((struct sockaddr_in *)ad)->sin_port); }
  XOM_DISPATCH(KNET_EX_kernel_bind, fam, port, 0); }
static __used noinline __xom void xom_kf_kernel_connect(struct xom_kf_args *a, long ret)
{ struct sockaddr *ad = (struct sockaddr *)a->si; u64 fam = 0, port = 0;
  if (ad) { fam = ad->sa_family; port = __builtin_bswap16(((struct sockaddr_in *)ad)->sin_port); }
  XOM_DISPATCH(KNET_EX_kernel_connect, fam, port, 0); }
static __used noinline __xom void xom_kf_kernel_sendmsg(struct xom_kf_args *a, long ret)
{ struct socket *s = (struct socket *)a->di; u64 fam = (s && s->sk) ? s->sk->__sk_common.skc_family : 0;
  XOM_DISPATCH(KNET_EX_kernel_sendmsg, fam, a->r8, 0); }

/* Write convergence beneath ->write_iter (kev hardening).
 *
 * The __kernel_write_iter hook sits on one entry of the write path, and the
 * kernel exports siblings that skip it (vfs_iter_write, vfs_iocb_iter_write) as
 * well as the ->write_iter pointer itself.  Below every one of those entries the
 * data lands through one of two generic routines: generic_perform_write for a
 * buffered write (ext4, tmpfs, ...) and iomap_dio_rw for a direct one.  To miss
 * these, code has to re-implement the page-cache write loop against the
 * filesystem's address-space operations.
 *
 * write(2) reaches the same routines; xom_kf_is_syscall_write skips a record
 * only when the file written is the write system call's own fd.  Everything
 * else is recorded: module code under finit_module, kernel threads, io_uring
 * workers, and a driver that writes some other file from inside a write(2). */
/* Args: (struct kiocb *, struct iov_iter *).  At exit the iterator holds what
 * was not written; that plus ret is what was asked, as for __kernel_write_iter. */
static __always_inline void xom_kf_converged_write(struct xom_kf_args *a, long ret, int rid)
{
	struct kiocb *k = (struct kiocb *)a->di;
	struct iov_iter *it = (struct iov_iter *)a->si;
	struct file *f = k ? k->ki_filp : NULL;
	u64 ino, cnt;

	if (xom_kf_is_syscall_write(f))
		return;
	ino = (f && f->f_inode) ? f->f_inode->i_ino : 0;
	cnt = it ? (u64)iov_iter_count(it) + (ret > 0 ? (u64)ret : 0) : 0;
	XOM_DISPATCH(rid, ino, cnt, (u64)ret);
}
static __used noinline __xom void xom_kf_pagecache_write(struct xom_kf_args *a, long ret)
{ xom_kf_converged_write(a, ret, KFILE_EX_pagecache_write); }
/* The direct-I/O side.  Not iomap_dio_rw: it takes seven arguments, the
 * seventh on the stack, and XOM_TR_KF calls the body from inside its own frame,
 * so the body reads that argument from the wrong slot.  iomap_dio_rw adds it to
 * its result -- every O_DIRECT write returned garbage to its caller (measured:
 * 4096 bytes written, wrote=-93783827314728 returned).  A KF hook must take at
 * most six arguments.
 *
 * kiocb_invalidate_pages(iocb, count) takes two, and both direct-write paths
 * call it unconditionally before the I/O: __iomap_dio_rw's WRITE branch and
 * generic_file_direct_write.  It runs before the data moves, so what it gives is
 * the length asked for; its own result (0 = proceeding) goes in the third field. */
static __used noinline __xom void xom_kf_dio_write(struct xom_kf_args *a, long ret)
{ struct kiocb *k = (struct kiocb *)a->di;
  struct file *f = k ? k->ki_filp : NULL;
  if (xom_kf_is_syscall_write(f)) return;
  XOM_DISPATCH(KFILE_EX_dio_write, (f && f->f_inode) ? f->f_inode->i_ino : 0, a->si, (u64)ret); }

/* ── Copy-in hooks (8) ──────────────────────────────────────────────────────
 * Everything a system call takes through a pointer is copied out of user memory
 * once, in one of a few functions, and the kernel works on that copy from then
 * on. Recording the copy at the return of those functions, instead of reading
 * the caller's buffer again from the system call's own hook, leaves nothing to
 * race from user space: whatever another thread does to the buffer, the record
 * holds the bytes the kernel acts on, and they leave the guest before the call
 * goes any further.
 *
 *   getname_flags             every path, and exec's file name
 *   strndup_user              mount's type and device, module parameters
 *   move_addr_to_kernel       connect, bind, sendto
 *   move_addr_to_user         accept, getpeername, recvfrom (before user memory)
 *   copy_clone_args_from_user clone3's flags
 *   __do_pipe_flags           the descriptor pair of pipe and pipe2
 *   finalize_exec             argv, env and file of an image about to run
 *
 * These functions also serve calls VMLog does not record, so the system call
 * number decides. */

/* Which of its call's paths this is (ARG_IN_path's role), and in *dfd the
 * descriptor a relative one starts from. The kernel keeps the user pointer it
 * copied from, which tells the two paths of rename, link and symlink apart. */
static noinline __xom long xom_path_role(long nr, const struct filename *fn, long *dfd)
{
	const struct pt_regs *r = task_pt_regs(current);
	unsigned long p = (unsigned long)fn->uptr, first, second;
	long d1 = -1, d2 = -1;

	*dfd = -1;
	switch (nr) {
	case 257: case 258: case 259: case 260: case 263: case 268: case 322: case 437:
		*dfd = (__s32)r->di;
		return 0;
	case 82: case 86: case 88:              /* (old, new) */
		first = r->di; second = r->si; break;
	case 264: case 265: case 316:           /* (olddir, old, newdir, new) */
		first = r->si; second = r->r10; d1 = (__s32)r->di; d2 = (__s32)r->dx; break;
	case 266:                               /* (target, newdir, linkpath) */
		first = r->di; second = r->dx; d2 = (__s32)r->si; break;
	default:
		return 0;
	}
	if (first == second)
		return 3;
	*dfd = p == first ? d1 : d2;
	return p == first ? 1 : 2;
}

static __used noinline __xom void xom_kf_copyin_path(struct xom_kf_args *a, long ret)
{ const struct filename *fn = (const struct filename *)ret;
  long nr = xom_nr(), role, dfd;
  if (IS_ERR_OR_NULL(fn) || xom_compat()) return;
  role = xom_path_role(nr, fn, &dfd);
  xom_emit_path(nr | role << 12,
		dfd < 0 || fn->name[0] == '/' ? 0 : xom_fd_obj(dfd, true), fn->name, NULL); }

/* mount(165)'s type and device, init_module(175) and finit_module(313) parameters */
static __used noinline __xom void xom_kf_copyin_str(struct xom_kf_args *a, long ret)
{ const struct pt_regs *r = task_pt_regs(current);
  long nr = xom_nr(), role = 4;
  if ((nr != 165 && nr != 175 && nr != 313) || xom_compat() || IS_ERR_OR_NULL((void *)ret)) return;
  if (nr == 165) role = r->di == r->dx ? 3 : a->di == r->di ? 5 : 4;
  xom_emit_path(nr | role << 12, 0, (const char *)ret, NULL); }

/* A pathname socket address is as long as its name; the caller's length only
 * bounds the buffer. */
static noinline __xom long xom_addr_len(const __u8 *k, long len)
{
	long i;

	if (len <= 3 || len > (long)sizeof(struct sockaddr_storage) ||
	    *(const __u16 *)k != AF_UNIX || !k[2])
		return len;
	for (i = 3; i < len; i++)
		if (!k[i])
			return i + 1;
	return len;
}

/* move_addr_to_kernel(uaddr, ulen, kaddr): connect sendto bind */
static __used noinline __xom void xom_kf_copyin_addr(struct xom_kf_args *a, long ret)
{ long nr = xom_nr();
  if ((nr != 42 && nr != 44 && nr != 49) || xom_compat() || (int)ret < 0 || (int)a->si <= 0) return;
  XOM_DISPATCH(ARG_IN_addr, nr, a->dx, xom_addr_len((const __u8 *)a->dx, (int)a->si)); }

/* move_addr_to_user(kaddr, klen, uaddr, ulen): accept recvfrom getpeername accept4 */
static __used noinline __xom void xom_kf_copyout_addr(struct xom_kf_args *a, long ret)
{ long nr = xom_nr();
  if ((nr != 43 && nr != 45 && nr != 52 && nr != 288) || xom_compat() || (int)a->si <= 0) return;
  XOM_DISPATCH(ARG_IN_addr, nr, a->di, xom_addr_len((const __u8 *)a->di, (int)a->si)); }

/* copy_clone_args_from_user(kargs, uargs, size): kargs->flags is its first field */
static __used noinline __xom void xom_kf_copyin_clone(struct xom_kf_args *a, long ret)
{ if ((int)ret || xom_nr() != 435 || xom_compat()) return;
  XOM_DISPATCH(CLONE_EN_clone3, *(const u64 *)a->di, 0, 0); }

/* __do_pipe_flags(fd, files, flags): the two numbers, before user memory has them */
static __used noinline __xom void xom_kf_pipe_fds(struct xom_kf_args *a, long ret)
{ const int *fd = (const int *)a->di;
  long nr = xom_nr();
  if ((int)ret || (nr != 22 && nr != 293) || xom_compat()) return;
  XOM_DISPATCH(nr == 22 ? PIPE_EX_ID_EXT_pipe : PIPE_EX_ID_EXT_pipe2,
	       xom_pack_fd_pair(fd[0], fd[1]), 1, 0); }

static __used noinline __xom void xom_kf_exec_image(struct xom_kf_args *a, long ret)
{ xom_emit_exec_image((const struct linux_binprm *)a->di); }

/* stat, access and readlink pass through getname_flags far more often than the
 * calls recorded here, so this trampoline decides BEFORE wrapping the body: read
 * the saved system-call number off the top of the stack, test it, and on a miss
 * return into the function as if nothing were hooked. Nothing is recorded on that
 * path, so the caller-supplied return address gives nobody anything. Clobbers
 * only rax, r10, r11.
 *   0-63:    open execve
 *   64-127:  truncate chdir rename mkdir rmdir creat link unlink symlink chmod chown lchown
 *   256-319: openat mkdirat mknodat fchownat unlinkat renameat linkat symlinkat fchmodat renameat2
 *   and mknod 133, mount 165, umount2 166, execveat 322, openat2 437 */
static_assert(offsetof(struct pcpu_hot, top_of_stack) == 24);
static_assert(sizeof(struct pt_regs) - offsetof(struct pt_regs, orig_ax) == 48);
#define XOM_PATH_GATE \
	"movq %gs:const_pcpu_hot+24(%rip), %rax\n\t movslq -48(%rax), %rax\n\t" \
	"cmpq $128, %rax\n\t jae 2f\n\t" \
	"movabsq $0x0800000000000004, %r10\n\t movl $0x55fd1000, %r11d\n\t" \
	"testb $64, %al\n\t cmovnzq %r11, %r10\n\t btq %rax, %r10\n\t jc 9f\n\t" XOM_RET \
	"2: subq $256, %rax\n\t cmpq $64, %rax\n\t jae 3f\n\t" \
	"movabsq $0x100000000000179e, %r10\n\t btq %rax, %r10\n\t jc 9f\n\t" XOM_RET \
	"3: cmpq $(322-256), %rax\n\t je 9f\n\t cmpq $(437-256), %rax\n\t je 9f\n\t" \
	"cmpq $(133-256), %rax\n\t je 9f\n\t cmpq $(165-256), %rax\n\t je 9f\n\t" \
	"cmpq $(166-256), %rax\n\t je 9f\n\t" XOM_RET \
	"9:\n\t"
XOM_TR_KF_GATED(copyin_path, XOM_PATH_GATE);

/* do_sys_openat2(dfd, filename, how) also serves open, openat and creat, which
 * have their own records: only openat2 goes on. how is the kernel's copy. */
static __used noinline __xom void xom_kf_openat2(struct xom_kf_args *a, long ret)
{ const struct open_how *how = (const struct open_how *)a->dx;
  if (xom_compat()) return;
  XOM_DISPATCH(OPEN_EX_openat2_in, xom_mode_flags32(how->mode, how->flags), (long)(int)a->di, ret); }
XOM_TR_KF_GATED(openat2,
	"movq %gs:const_pcpu_hot+24(%rip), %rax\n\t cmpl $437, -48(%rax)\n\t je 9f\n\t" XOM_RET "9:\n\t");

#define VMLOG_COPYIN_HOOKS(X) \
	X(copyin_path,      "getname_flags.part.0",      VMLOG_CLS_SYS) \
	X(copyin_str,       "strndup_user",              VMLOG_CLS_SYS) \
	X(copyin_addr,      "move_addr_to_kernel",       VMLOG_CLS_SYS) \
	X(copyout_addr,     "move_addr_to_user",         VMLOG_CLS_SYS) \
	X(copyin_clone,     "copy_clone_args_from_user", VMLOG_CLS_SYS) \
	X(pipe_fds,         "__do_pipe_flags.part.0",    VMLOG_CLS_SYS) \
	X(exec_image,       "finalize_exec",             VMLOG_CLS_SYS) \
	X(openat2,          "do_sys_openat2",            VMLOG_CLS_SYS)

/* the 13 kernel-internal functions (name, symbol, class) — all VMLOG_CLS_KERN.
 * name is a C identifier, symbol is the kallsyms name.  (fcntl moved to
 * VMLOG_SYS_HOOKS as a GX syscall hook; it reads cmd from task_pt_regs.) */
#define VMLOG_KF_HOOKS(X) \
	X(vfs_mkdir,        "vfs_mkdir",        VMLOG_CLS_KERN) \
	X(vfs_create,       "vfs_create",       VMLOG_CLS_KERN) \
	X(filp_open,        "filp_open",        VMLOG_CLS_KERN) \
	X(kernel_write,     "__kernel_write_iter", VMLOG_CLS_KERN) \
	X(kernel_read,      "__kernel_read",    VMLOG_CLS_KERN) \
	X(vfs_unlink,       "vfs_unlink",       VMLOG_CLS_KERN) \
	X(vfs_rmdir,        "vfs_rmdir",        VMLOG_CLS_KERN) \
	X(sock_create_kern, "sock_create_kern", VMLOG_CLS_KERN) \
	X(kernel_bind,      "kernel_bind",      VMLOG_CLS_KERN) \
	X(kernel_connect,   "kernel_connect",   VMLOG_CLS_KERN) \
	X(kernel_sendmsg,   "kernel_sendmsg",   VMLOG_CLS_KERN) \
	X(pagecache_write,  "generic_perform_write", VMLOG_CLS_KERN) \
	X(dio_write,        "kiocb_invalidate_pages", VMLOG_CLS_KERN)

#define XOM_GEN_KF(nm, sym, cls) XOM_TR_KF(nm);
VMLOG_KF_HOOKS(XOM_GEN_KF)
XOM_GEN_KF(copyin_str, , ) XOM_GEN_KF(copyin_addr, , ) XOM_GEN_KF(copyout_addr, , )
XOM_GEN_KF(copyin_clone, , ) XOM_GEN_KF(pipe_fds, , ) XOM_GEN_KF(exec_image, , )


/* registration table: symbol -> its trampoline + coverage class (for hook_mode).
 * All three VMLOG_SYS_HOOKS slots (EN/EX/EE) are SYS, so R_SYS fills all three;
 * only VMLOG_KF_HOOKS carries a per-entry class, and every one of those is KERN. */
#define R_SYS(nm, sym, ...) { sym, xom_trampoline_##nm, VMLOG_CLS_SYS },
#define R_KF(nm, sym, cls)  { sym, xom_trampoline_##nm, cls },
static const struct vmlog_reg { const char *sym; void (*t)(void); enum vmlog_cls cls; } vmlog_regs[] = {
	/* First on, last off (the teardown walks the newest first): at both ends of
	 * a run a call may lack its own record, never its argument. */
	VMLOG_COPYIN_HOOKS(R_KF)
	VMLOG_SYS_HOOKS(R_SYS, R_SYS, R_SYS, R_SYS, R_SYS)
	VMLOG_KF_HOOKS(R_KF)
};
#define VMLOG_NREG  ARRAY_SIZE(vmlog_regs)
#define X_ONE(nm, sym, cls) + 1
#define VMLOG_NCOPYIN  (0 VMLOG_COPYIN_HOOKS(X_ONE))     /* the first ones of vmlog_regs */

/* Resolve kallsyms_lookup_name ONCE (one kprobe), then call it directly for all
 * symbols — avoids a register/unregister_kprobe per function (85x slower init). */
static unsigned long (*vfd_kln_fn)(const char *);

/* Resolve kallsyms_lookup_name once (idempotent).  Shared by vmlog_self_copy (runs
 * first, needs module_alloc/set_memory_*) and vmlog_register_all. */
static int vfd_kln_resolve(void)
{
	struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };

	if (vfd_kln_fn)
		return 0;
	if (register_kprobe(&kp))
		return -ENOENT;
	vfd_kln_fn = (void *)kp.addr;
	unregister_kprobe(&kp);
	return vfd_kln_fn ? 0 : -ENOENT;
}

/* Each ftrace_ops is an INDIVIDUAL persistent kzalloc (deliberately NOT freed by
 * this module) so the hooks survive a normal rmmod: once the module core is
 * freed, ftrace still holds vmlog_ops[i], which must stay valid for the moduleless
 * hooks to keep firing.  clean_vmlog SELF-DISCOVERS each op by walking
 * ftrace_ops_list (no host handoff) and kfree()s it — hence one allocation per
 * op, not a single kcalloc array (whose base clean couldn't recover, and a
 * mid-array kfree would corrupt the heap).  The vmlog_ops[] pointer array itself
 * lives in module memory (freed on unload); only the pointed-to ops persist,
 * which is exactly what ftrace references. */
static struct ftrace_ops *vmlog_ops[VMLOG_NREG];
static bool vmlog_ops_reg[VMLOG_NREG];

/* resolved hook fentry addresses — reused by self_protect to WP each first-5B. */
static unsigned long vmlog_hook_ips[VMLOG_NREG];
static int vmlog_hook_n;

/* ftrace direct-call API portability (one source builds on 6.1 / 6.6 / 6.8).
 * The ops-based helpers were renamed in 6.6 — dropping the _multi suffix — and
 * unregister gained a free_filters arg:
 *   >= 6.6 : register_ftrace_direct(ops, addr) / unregister_ftrace_direct(ops, addr, free)
 *   <  6.6 : register_ftrace_direct_multi(ops, addr) / unregister_ftrace_direct_multi(ops, addr)
 * (On < 6.6 the bare register_ftrace_direct is the OLD ip-based 2-arg call — not
 * what we want.)  6.1 takes the _multi branch; 6.6 and 6.8 the other. */
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
#define VMLOG_REGISTER_DIRECT(ops, addr)    register_ftrace_direct((ops), (addr))
#define VMLOG_UNREGISTER_DIRECT(ops, addr)  unregister_ftrace_direct((ops), (addr), true)
#else
#define VMLOG_REGISTER_DIRECT(ops, addr)    register_ftrace_direct_multi((ops), (addr))
#define VMLOG_UNREGISTER_DIRECT(ops, addr)  unregister_ftrace_direct_multi((ops), (addr))
#endif

static void vmlog_unregister_all(void);
static int vmlog_register_all(void)
{
	unsigned int i, armed = 0;
	int ret;

	ret = vfd_kln_resolve();
	if (ret)
		return ret;

	for (i = 0; i < VMLOG_NREG; i++) {
		unsigned long ip;

		if (!vmlog_cls_enabled(vmlog_regs[i].cls))   /* hook_mode coverage filter */
			continue;
		ip = vfd_kln_fn(vmlog_regs[i].sym);
		if (!ip) { pr_warn("vmlog: direct '%s' not found\n", vmlog_regs[i].sym); continue; }
		/* Individual persistent kzalloc (survives unload; clean kfree()s each). */
		vmlog_ops[i] = kzalloc(sizeof(*vmlog_ops[i]), GFP_KERNEL);
		if (!vmlog_ops[i]) { pr_warn("vmlog: ops alloc '%s' failed\n", vmlog_regs[i].sym); continue; }
		ret = ftrace_set_filter_ip(vmlog_ops[i], ip, 0, 0);
		if (ret) { pr_warn("vmlog: direct filter '%s' %d\n", vmlog_regs[i].sym, ret);
			   kfree(vmlog_ops[i]); vmlog_ops[i] = NULL; continue; }
		ret = VMLOG_REGISTER_DIRECT(vmlog_ops[i], xom_map((void *)vmlog_regs[i].t));
		if (ret) { pr_warn("vmlog: direct reg '%s' %d\n", vmlog_regs[i].sym, ret);
			   kfree(vmlog_ops[i]); vmlog_ops[i] = NULL; continue; }
		vmlog_ops_reg[i] = true;
		vmlog_hook_ips[vmlog_hook_n++] = ip;   /* for self_protect first-5B WP */
		armed++;
	}
	for (i = 0; i < VMLOG_NREG; i++)
		if (vmlog_cls_enabled(vmlog_regs[i].cls) && !vmlog_ops_reg[i]) {
			pr_err("vmlog: hook '%s' could not be placed\n", vmlog_regs[i].sym);
			vmlog_unregister_all();
			return -EBUSY;
		}
	if (!armed) { pr_err("vmlog: direct_hook armed 0\n"); return -ENODEV; }
	pr_info("vmlog: direct_hook armed %u/%zu per-fn XOM trampolines (mode=%s) — fully-protected chain\n",
		armed, VMLOG_NREG, hook_mode);
	return 0;
}

static void vmlog_unregister_all(void)
{
	unsigned int i;

	for (i = 0; i < VMLOG_NREG; i++) {
		if (vmlog_ops_reg[i] && vmlog_ops[i]) {
			VMLOG_UNREGISTER_DIRECT(vmlog_ops[i], xom_map((void *)vmlog_regs[i].t));
			kfree(vmlog_ops[i]);
			vmlog_ops[i] = NULL;
			vmlog_ops_reg[i] = false;
		}
	}
}

/* ── Single-module self-protection (self_protect=1) ──────────────────────── */
/* Protection lives INSIDE this module: after the hooks are registered, WP the
 * hook first-5B (wp+mtf exact ranges) + the XOM region (xom class) in one
 * VMCALL_SET_PROT (102).  Teardown (103, then unregister) is done by clean_vmlog
 * (or by vmlog_exit only in VMEXIT_CONTROL builds).  There is no separate loader
 * or protection module — vmlog.ko is the whole pipeline.  The XOM extent is
 * [&vfd_xom_start (page-aligned), + xom_region_size): the whole copy, slack and
 * relocated stub pocket included. */
/* self_copy=0 disables the moduleless relocation.  It exists to test a design
 * question empirically.  vmlog_self_copy() moves the region with a block memcpy,
 * and it used to rely on a "zero pc-relative reloc" invariant until Linux 6.9
 * with CONFIG_USE_X86_SEG_SUPPORT (needs gcc >= 12.1) emitted `mov %gs:...(%rip)`
 * for current -- after the copy the displacement misaimed and the first hooked
 * syscall faulted.  The xom_pcrel[] fixup table now re-aims those sites.  With the
 * copy skipped, the hooks and the XOM protection stay on the module's own text,
 * so the security question becomes: does rmmod still take the recorder down?
 * If it does not, self-copy buys nothing that WP does not already buy. */
static bool self_copy = true;
module_param(self_copy, bool, 0444);
MODULE_PARM_DESC(self_copy,
	"1 = relocate the XOM region out of the module (moduleless, default); 0 = protect in place");

static bool self_protect;
module_param(self_protect, bool, 0444);
MODULE_PARM_DESC(self_protect,
	"1 = the module self-WPs hook 5B + XOM region (no separate protection module)");

/* First object emitted into .vmfunc_critical (forward-declared at the top) — its
 * address marks the region START, replacing &xom_vmfunc as the base anchor.  Same
 * form as vfd_xom_end (naked fn, "ax" flags, static -> section-relative reloc that
 * survives STRIP-XOM) plus aligned(4096) so the region begins page-aligned. */
static __attribute__((naked, no_instrument_function,
		      section(".vmfunc_critical"), aligned(4096), used)) void vfd_xom_start(void)
{ asm("ret"); }

/* Last object emitted into .vmfunc_critical — its address marks the region end.
 * A tiny naked fn (not data) matches the section's "ax" flags; static -> the
 * &-reference is a section-relative reloc (survives STRIP-XOM's symbol removal). */
static __attribute__((naked, no_instrument_function,
		      section(".vmfunc_critical"), used)) void vfd_xom_end(void)
{ asm("ret"); }

/* ── fbody-target binding (stack-forge defense) ─────────────────────────────
 * Resolve the fentry continuation for a hooked symbol.  `ip` is the ftrace /
 * kallsyms location (the symbol address); the function body resumes after the
 * 5-byte fentry site (call rel32 or its nop5), past an optional endbr64 (IBT). */
static unsigned long xom_fbody_cont(unsigned long ip)
{
	const u8 *p = (const u8 *)ip;

	if (p[0] == 0xf3 && p[1] == 0x0f && p[2] == 0x1e && p[3] == 0xfa)  /* endbr64 (IBT) */
		return ip + 4 + XOM_FENTRY_SIZE;
	return ip + XOM_FENTRY_SIZE;
}

/* Rewrite the first XOM_FBODY_SENTINEL rel32 placeholder in [tramp, tramp+XOM_TR_SCAN)
 * so the preceding 0xE8/0xE9 direct branch reaches `target`.  The rel32 is computed
 * against the placeholder's own (copy) address: disp = target - (&rel32 + 4).  We
 * require the 4-byte sentinel to be immediately preceded by an E8/E9 opcode, so a
 * coincidental data match is skipped, and we reject a displacement that overflows
 * signed 32-bit (out of ±2GB rel32 reach — fail closed).  Each trampoline carries
 * exactly one, ahead of the next trampoline's, so first-match within the cap is
 * this trampoline's own. */
static bool xom_patch_sentinel(u8 *tramp, unsigned long target)
{
	unsigned int i;

	for (i = 1; i + sizeof(u32) <= XOM_TR_SCAN; i++) {
		u32 v;
		long disp;
		s32 rel;

		memcpy(&v, tramp + i, sizeof(v));
		if (v != XOM_FBODY_SENTINEL)
			continue;
		if (tramp[i - 1] != 0xE8 && tramp[i - 1] != 0xE9)
			continue;   /* not a branch placeholder — skip coincidental match */

		disp = (long)target - (long)((unsigned long)(tramp + i) + sizeof(u32));
		if (disp < INT_MIN || disp > INT_MAX)
			return false;   /* rel32 out of ±2GB reach — fail closed */
		rel = (s32)disp;
		memcpy(tramp + i, &rel, sizeof(rel));
		return true;
	}
	return false;
}

/* Seal every trampoline's fbody-call target (the direct branch to the hooked
 * function body) to its fentry continuation.  `base`/`orig` run this against
 * either the writable self-copy (base=copy, orig=region start) or the in-module
 * region in place (base=orig).  Caller guarantees [base, ...) is writable. */
static void xom_bind_fbody(void *base, unsigned long orig)
{
	unsigned int i, bound = 0;

	if (vfd_kln_resolve())
		return;
	for (i = 0; i < VMLOG_NREG; i++) {
		unsigned long ip = vfd_kln_fn(vmlog_regs[i].sym);
		u8 *tramp;

		if (!ip)
			continue;   /* unresolved: never registered either; sentinel = fail-closed */
		tramp = (u8 *)base + ((unsigned long)vmlog_regs[i].t - orig);
		if (xom_patch_sentinel(tramp, xom_fbody_cont(ip)))
			bound++;
		else
			pr_warn("vmlog: fbody-bind '%s': rel32 placeholder not found or out of range\n",
				vmlog_regs[i].sym);
	}
	pr_info("vmlog: fbody-bind %u/%zu trampolines sealed to fixed fentry continuation\n",
		bound, (size_t)VMLOG_NREG);

#ifndef VMEXIT_CONTROL
	/* Phase 3: rebind xom_emitter's `call xom_vmfunc` (0xE8 + sentinel) to the
	 * crossing stub, in the SAME writable window.  Placed here (not in self_copy)
	 * so it covers both paths that call this: self_copy (base=copy) AND the
	 * in-place seal (base=xbase).  Target is the relocated pocket when self_copy
	 * moved it (xom_stub_copy set), else the stub's identity location in `base`.
	 * (VMexit builds keep a plain `call xom_vmfunc`, so there is no sentinel to
	 * rebind — guarded out.) */
	{
		u8 *emitter = (u8 *)base + ((unsigned long)(void *)&xom_emitter - orig);
		unsigned long stub_target = xom_stub_copy
			? xom_stub_copy
			: (unsigned long)base + ((unsigned long)(void *)&xom_vmfunc - orig);
		if (xom_patch_sentinel(emitter, stub_target))
			pr_info("vmlog: emitter->stub rebind ok (stub@%lx)" VMLOG_ORACLE "\n", stub_target);
		else
			pr_warn("vmlog: emitter->stub rebind: sentinel not found\n");
	}
#endif
}

/* Moduleless self-copy (default on; self_copy=0 keeps the region in place): the XOM
 * region is copied to a persistent module_alloc block and every hook/stub/
 * protection is pointed at the COPY (via xom_map()).  The copy + the
 * persistent ops outlive the module, so a normal rmmod leaves the hooks firing
 * from the copy with no module present.  clean_vmlog does the final teardown. */

/* Copy [&vfd_xom_start (page-aligned), vfd_xom_end page-rounded) into a fresh
 * module_alloc block with XOM_SLACK_PAGES of int3-filled slack appended, then
 * re-aim the rip-relative sites listed in xom_pcrel[] by the copy delta.  The
 * other location-dependent bytes are each trampoline's body-branch rel32
 * placeholder and xom_emitter's call into the (possibly relocated) stub pocket,
 * which xom_bind_fbody() re-derives for the copy right after (before RO/XOM).
 * Sets xom_copy_base, which arms xom_map() for every later address computation. */
static int vmlog_self_copy(void)
{
	void *(*p_module_alloc)(unsigned long);
	int (*p_set_memory_ro)(unsigned long, int);
	int (*p_set_memory_x)(unsigned long, int);
	void (*p_svfrp)(void *);
	unsigned long xbase    = (unsigned long)(void *)&vfd_xom_start & PAGE_MASK;
	unsigned long xend     = ((unsigned long)vfd_xom_end + PAGE_SIZE - 1) & PAGE_MASK;
	unsigned long copy_len = xend - xbase;                       /* bytes copied from the module */
	/* Phase 3b: append one slack page.  Condensing the stub (Phase 2) shrank the
	 * region to the point where the only pocket-sized dead space was the ~957 B
	 * last-page tail — 686 placements, a 0.44% 3-try hit, over the 0.1% bar.  The
	 * region has no other >=272 B 0xCC gap (measured), so the tail is the only
	 * home; one extra page lifts placements to ~4.8k (3-try ~0.06%).  The slack is
	 * allocated, not copied (nothing in the module backs it). */
	unsigned long size     = copy_len + (XOM_SLACK_PAGES * PAGE_SIZE);
	unsigned long npg      = size >> PAGE_SHIFT;
	void *dst;

	if (vfd_kln_resolve())
		return -ENOENT;
	/* module_alloc / set_memory_* are not exported to modules — resolve via kallsyms. */
	p_module_alloc  = (void *)vfd_kln_fn("module_alloc");
	p_set_memory_ro = (void *)vfd_kln_fn("set_memory_ro");
	p_set_memory_x  = (void *)vfd_kln_fn("set_memory_x");
	if (!p_module_alloc || !p_set_memory_ro || !p_set_memory_x) {
		pr_err("vmlog: self_copy resolve failed (module_alloc=%d set_memory_ro=%d set_memory_x=%d)\n",
		       !!p_module_alloc, !!p_set_memory_ro, !!p_set_memory_x);
		return -ENOSYS;
	}

	dst = p_module_alloc(size);
	if (!dst) {
		pr_err("vmlog: self_copy module_alloc(%lu) failed\n", size);
		return -ENOMEM;
	}
	memcpy(dst, (void *)xbase, copy_len);
	/* Fill the slack with an invalid opcode.  With int3 whoever runs the bytes one
	 * after the other gets a trap it can swallow at each miss; an invalid opcode is
	 * an exit, and the host stops the VM when one comes from here. */
	if (size > copy_len)
		memset((u8 *)dst + copy_len, 0x06, size - copy_len);
	/* Re-aim every rip-relative displacement at the target it had before the
	 * move.  disp = target - (site + 4); the site just moved by +delta, so the
	 * stored displacement must shrink by the same amount.  Runs before
	 * xom_bind_fbody() and before the region is sealed, i.e. while dst is still
	 * writable. */
	{
		long delta = (long)((unsigned long)dst - xbase);
		unsigned int i, n = 0;

		for (i = 0; i < XOM_PCREL_MAX; i++) {
			/* READ_ONCE, not a plain read.  The table is const and its
			 * initializer is all zeroes, so a plain read lets the compiler
			 * PROVE the loop condition is always false and delete the whole
			 * loop.  That is not hypothetical: it is what happened on the
			 * first attempt -- objcopy filled the table correctly, the
			 * section loaded correctly, and the code that reads it was no
			 * longer in the binary, so the count came out 0 and 6.9 faulted
			 * on an unfixed `current` access.  objcopy runs after the link;
			 * the compiler cannot know that, so the read must be volatile. */
			u32 off = READ_ONCE(xom_pcrel[i]);

			if (!off)
				break;
			*(s32 *)((u8 *)dst + off) -= (s32)delta;
			n++;
		}
		pr_info("vmlog: self_copy pc-rel fixups applied: %u (delta=%ld)\n", n, delta);
	}
	/* Phase 3b: choose the crossing-stub pocket's offset in the copy (random tail
	 * slot if stub_rand, else the origin) and record it in xom_stub_copy.  The
	 * emitter->stub rel32 is not copy-safe once the pocket moves alone, so
	 * xom_bind_fbody() (called below, still in the writable window) re-derives it
	 * against xom_stub_copy with the same sentinel scanner. */
	{
		unsigned long p_orig = (unsigned long)(void *)&xom_vmfunc - xbase; /* pocket at 0x10 */
		unsigned long R      = p_orig;                                     /* default: no move */

		/* Phase 3b: relocate the pocket to a random offset in the region's tail
		 * slack — the dead bytes between the end marker and the page-rounded copy
		 * end.  The stub interior has zero rip-relative sites (measured), so the
		 * move needs no interior fixup; only the emitter->stub rel32 (below) is
		 * re-derived.
		 *
		 * The range runs from the last compiled page's tail through the slack, so
		 * it crosses a page boundary and a draw can straddle it; the pocket must
		 * sit in one page (the host maps exactly one).  A straddling draw is drawn
		 * again, never resolved by keeping the origin: the origin is the one
		 * offset an attacker knows, and ~5.7% of draws straddle, so falling back
		 * would hand over the pocket that often.  A draw fails with p < 0.06, so
		 * the bound below is never reached in practice; if it is, refuse to load
		 * rather than run at the known offset. */
		if (stub_rand) {
			unsigned long tail_lo = (((unsigned long)(void *)&vfd_xom_end - xbase)
			                         + 15UL) & ~15UL;              /* 16-B aligned, past end marker */
			unsigned long tail_hi = size - (VMFUNC_RETURN_ANCHOR_OFF + 16);        /* last placement that fits */

			if (tail_hi > tail_lo) {
				unsigned long span = tail_hi - tail_lo + 1;
				unsigned long cand = 0;
				unsigned int tries;

				for (tries = 0; tries < XOM_POCKET_DRAWS; tries++) {
					cand = tail_lo + (get_random_u32() % span);
					/* The host wants 16 bytes from the return anchor on in the
					 * page, three more than the pocket has; without them one load
					 * in about 1300 was refused. */
					if ((cand & PAGE_MASK) ==
					    ((cand + VMFUNC_RETURN_ANCHOR_OFF + 16 - 1) & PAGE_MASK))
						break;
				}
				if (tries == XOM_POCKET_DRAWS) {
					pr_err("vmlog: self_copy found no single-page pocket placement in %u draws\n",
					       XOM_POCKET_DRAWS);
					{
						void (*p_mf)(void *) = (void *)vfd_kln_fn("module_memfree");
						if (p_mf)
							p_mf(dst);
					}
					return -EAGAIN;
				}
				memmove((u8 *)dst + cand, (u8 *)dst + p_orig, XOM_POCKET_SIZE);
				memset((u8 *)dst + p_orig, 0x06, XOM_POCKET_SIZE);
				R = cand;
			} else {
				pr_warn("vmlog: self_copy tail slack too small (lo=0x%lx hi=0x%lx); keeping origin\n",
					tail_lo, tail_hi);
			}
		}

		xom_stub_copy = (unsigned long)dst + R;   /* emitter rebind happens in xom_bind_fbody */
		pr_info("vmlog: self_copy stub pocket @%lx (R=0x%lx, %s)" VMLOG_ORACLE "\n",
			xom_stub_copy, R, (R == p_orig) ? "origin" : "randomized");
	}
	/* Seal each trampoline's fbody-call target to a fixed fentry continuation
	 * (stack-forge defense) while the copy is still writable, before RO/XOM. */
	xom_bind_fbody(dst, xbase);
	/* Register the copy for automatic W^X-permission reset on vfree, so
	 * clean_vmlog's module_memfree(copy) works without manual set_memory_rw
	 * (best-effort: skip if the symbol is unavailable). */
	p_svfrp = (void *)vfd_kln_fn("set_vm_flush_reset_perms");
	if (p_svfrp)
		p_svfrp(dst);
	/* Make the copy ROX: executable for the trampolines, read-only at the guest
	 * PTE — the EPT XOM (VMCALL 102) adds R=0 on top for execute-only. */
	p_set_memory_ro((unsigned long)dst, npg);
	p_set_memory_x((unsigned long)dst, npg);

	xom_orig_base   = xbase;
	xom_region_size = size;
	xom_copy_base   = dst;   /* arms xom_map() from here on */
	pr_info("vmlog: self_copy XOM region %lu bytes (%lu pg) -> %p (hooks+stub+protection now target the copy)\n",
		size, npg, dst);
	return 0;
}

struct vmlog_range { u64 start, end; };   /* GPA range [start,end) for VMCALL 102 */

static u64 vmlog_gva_to_gpa(unsigned long gva)
{
	unsigned long cr3 = __read_cr3() & ~0xFFFUL;
	pgd_t *pgd = (pgd_t *)__va(cr3) + pgd_index(gva);
	p4d_t *p4d; pud_t *pud; pmd_t *pmd; pte_t *pte; u64 raw;

	if (pgd_none(*pgd) || pgd_bad(*pgd)) return 0;
	p4d = p4d_offset(pgd, gva);
	if (p4d_none(*p4d) || p4d_bad(*p4d)) return 0;
	pud = pud_offset(p4d, gva);
	if (pud_none(*pud)) return 0;
	/* 6.9 removed pud_large()/pmd_large() in favour of pud_leaf()/pmd_leaf(); same
	 * predicate (is this entry a leaf, i.e. a huge mapping).  Older kernels define
	 * pud_leaf/pmd_leaf as aliases of the _large forms, so this spelling builds
	 * there too. */
	if (pud_leaf(*pud)) { raw = PFN_PHYS(pud_pfn(*pud)) | (gva & ~PUD_MASK); goto out; }
	pmd = pmd_offset(pud, gva);
	if (pmd_none(*pmd)) return 0;
	if (pmd_leaf(*pmd)) { raw = PFN_PHYS(pmd_pfn(*pmd)) | (gva & ~PMD_MASK); goto out; }
	pte = pte_offset_kernel(pmd, gva);
	if (!pte_present(*pte)) return 0;
	raw = PFN_PHYS(pte_pfn(*pte)) | (gva & ~PAGE_MASK);
out:
	return (u64)__sme_clr((unsigned long)raw);
}

static long vmlog_vmcall(unsigned int nr, u64 gpa, u32 count)
{
	long ret;
	asm volatile("mov %1, %%rax\n\t mov %2, %%rbx\n\t mov %3, %%rcx\n\t"
		     "vmcall\n\t mov %%rax, %0\n\t"
		     : "=r"(ret)
		     : "r"((unsigned long)nr), "r"(gpa), "r"((unsigned long)count)
		     : "rax", "rbx", "rcx", "memory");
	return ret;
}

/* 4-argument variant for VMCALL 102 SET_PROT: pages array (rbx/rcx) + ranges
 * array (rdx/rsi) in one hypercall. */
static long vmlog_vmcall4(unsigned int nr, u64 rbx, u32 rcx, u64 rdx, u32 rsi)
{
	long ret;
	asm volatile("mov %1, %%rax\n\t mov %2, %%rbx\n\t mov %3, %%rcx\n\t"
		     "mov %4, %%rdx\n\t mov %5, %%rsi\n\t"
		     "vmcall\n\t mov %%rax, %0\n\t"
		     : "=r"(ret)
		     : "r"((unsigned long)nr), "r"(rbx), "r"((unsigned long)rcx),
		       "r"(rdx), "r"((unsigned long)rsi)
		     : "rax", "rbx", "rcx", "rdx", "rsi", "memory");
	return ret;
}

static u64 *vmlog_pglist;   /* scratch page list for VMCALL 102; freed at the end of vmlog_self_protect */
static u32  vmlog_pgn;

/* pt_protect=1: also protect the translation that reaches the protected code.
 * The EPT fixes where a guest-physical page lives, not which guest-physical
 * page a guest-virtual address names; without this, a kernel-level attacker
 * leaves the hook bytes alone and repoints or unmaps the page-table entry in
 * front of them.  Every entry the CPU reads on the walk to a hook site or an
 * XOM page -- below the per-process top level -- is registered as an 8-byte
 * exact range on a VMLOG_PT_FLAG page: a guest store to it is denied, a store
 * to any other entry of the same table is emulated and goes through.
 *
 * On by default, like the protection of the bytes themselves.  It needs
 * kvm-intel with eptad=0, which src/host/load-guest.sh loads it with; a host
 * loaded with eptad=1 refuses the pages and the log says so.  pt_protect=0
 * turns it off.  The top-level entry is per-process: cr3_protect covers it. */
static bool pt_protect = true;
module_param(pt_protect, bool, 0444);
MODULE_PARM_DESC(pt_protect,
	"write-protect the page-table entries mapping the hooks and the XOM region (default 1; host needs eptad=0)");

/* cr3_protect=1: close the level pt_protect cannot reach.  pt_protect locks the
 * entries below the top level; the top-level entry is one per address space, and
 * a kernel-level attacker can build a fresh root whose entry for the kernel
 * image names a private copy of the lower tables.  With this set the module
 * tells the host which tables that entry may name (VMCALL 107), and the host
 * then checks every root loaded into CR3 and refuses the ones that name
 * anything else.  Under PTI there are two such tables -- the kernel's and the
 * user-mode copy -- and the user copy's own entries on the way to the protected
 * code are locked here too, present or not, so it cannot be grown into a second
 * way of reaching (a replacement of) that code.
 *
 * On by default.  Needs pt_protect and, on the host, kvm-intel eptad=0
 * nested=0, as src/host/load-guest.sh loads it.  cr3_protect=0 turns it off. */
static bool cr3_protect = true;
module_param(cr3_protect, bool, 0444);
MODULE_PARM_DESC(cr3_protect,
	"have the host check every CR3 load against the kernel's top-level tables (default 1; needs pt_protect; host eptad=0 nested=0)");

static int  vmlog_cr3g_idx = -1;                 /* top-level index all protected GVAs share */
static u64  vmlog_cr3g_tbl[VMLOG_CR3G_MAX_TABLES];/* [0] kernel table, [1] PTI user table      */
static bool vmlog_cr3g_bad;                      /* something does not fit the model          */

#define VMLOG_PGLIST_MAX  ((u32)(PAGE_SIZE / sizeof(u64)))
#define VMLOG_RL_ORDER    1
#define VMLOG_RL_MAX      ((u32)((PAGE_SIZE << VMLOG_RL_ORDER) / sizeof(struct vmlog_range)))

/* Register one paging-structure entry: its 8 bytes as an exact range, its
 * table page as a PT-class page.  `entry` is a direct-map pointer, which is
 * what the *_offset() helpers return.  Both lists are deduplicated -- sites in
 * the same 2 MB share every entry above the leaf. */
static bool vmlog_prot_add_pt_entry(struct vmlog_range *rl, u32 *rn, void *entry)
{
	u64 gpa = (u64)__sme_clr((unsigned long)virt_to_phys(entry));
	u64 pg = gpa & PAGE_MASK;
	u32 k;

	for (k = 0; k < *rn; k++)
		if (rl[k].start == gpa)
			return true;
	if (*rn >= VMLOG_RL_MAX)
		return false;
	for (k = 0; k < vmlog_pgn; k++)
		if ((vmlog_pglist[k] & PAGE_MASK) == pg)
			break;
	if (k == vmlog_pgn) {
		if (vmlog_pgn >= VMLOG_PGLIST_MAX)
			return false;
		vmlog_pglist[vmlog_pgn++] = pg | VMLOG_PT_FLAG;
	}
	rl[*rn].start = gpa; rl[*rn].end = gpa + sizeof(u64); (*rn)++;
	return true;
}

/* Walk to `gva` the way the CPU does and register each entry below the top
 * level.  The kernel half of every process's top-level table points at the
 * same lower tables, so walking from the current CR3 reaches the shared ones. */
static bool vmlog_prot_add_walk(struct vmlog_range *rl, u32 *rn, unsigned long gva)
{
	unsigned long cr3 = __read_cr3() & ~0xFFFUL;
	pgd_t *pgd = (pgd_t *)__va(cr3) + pgd_index(gva);
	p4d_t *p4d; pud_t *pud; pmd_t *pmd; pte_t *pte;

	if (pgd_none(*pgd) || pgd_bad(*pgd)) return false;
	p4d = p4d_offset(pgd, gva);
	if (p4d_none(*p4d) || p4d_bad(*p4d)) return false;
	/* With 4-level paging the p4d IS the top-level entry: per-process, skipped. */
	if (pgtable_l5_enabled() && !vmlog_prot_add_pt_entry(rl, rn, p4d)) return false;
	pud = pud_offset(p4d, gva);
	if (pud_none(*pud)) return false;
	if (!vmlog_prot_add_pt_entry(rl, rn, pud)) return false;
	if (pud_leaf(*pud)) return true;
	pmd = pmd_offset(pud, gva);
	if (pmd_none(*pmd)) return false;
	if (!vmlog_prot_add_pt_entry(rl, rn, pmd)) return false;
	if (pmd_leaf(*pmd)) return true;
	pte = pte_offset_kernel(pmd, gva);
	if (!pte_present(*pte)) return false;
	return vmlog_prot_add_pt_entry(rl, rn, pte);
}

/* The PTI user-mode top-level table is the page after the kernel one
 * (PTI_PGTABLE_SWITCH_BIT == PAGE_SHIFT); spelled out because the helper's
 * config symbol was renamed between the kernels this module builds on. */
static pgd_t *vmlog_user_pgd(unsigned long gva)
{
	unsigned long cr3 = __read_cr3() & ~0xFFFUL;

	if (!boot_cpu_has(X86_FEATURE_PTI))
		return NULL;
	return (pgd_t *)((unsigned long)__va(cr3) + PAGE_SIZE) + pgd_index(gva);
}

/* Record, for one protected GVA, the top-level index it lives under and the
 * tables that index names in the kernel root and in the PTI user root.  Every
 * protected GVA must agree: the host guards exactly one index. */
static void vmlog_cr3g_note(unsigned long gva)
{
	unsigned long cr3 = __read_cr3() & ~0xFFFUL;
	pgd_t *pgd = (pgd_t *)__va(cr3) + pgd_index(gva);
	pgd_t *upgd = vmlog_user_pgd(gva);
	u64 k, u = 0;

	if (pgtable_l5_enabled() || pgd_none(*pgd) || pgd_bad(*pgd)) {
		vmlog_cr3g_bad = true;
		return;
	}
	k = (u64)__sme_clr(pgd_val(*pgd) & PTE_PFN_MASK);
	if (upgd) {
		if (!pgd_present(*upgd)) {	/* user root would fail the host's check */
			vmlog_cr3g_bad = true;
			return;
		}
		u = (u64)__sme_clr(pgd_val(*upgd) & PTE_PFN_MASK);
	}
	if (vmlog_cr3g_idx < 0) {
		vmlog_cr3g_idx = pgd_index(gva);
		vmlog_cr3g_tbl[0] = k;
		vmlog_cr3g_tbl[1] = u;
	} else if (vmlog_cr3g_idx != pgd_index(gva) ||
		   vmlog_cr3g_tbl[0] != k || vmlog_cr3g_tbl[1] != u) {
		vmlog_cr3g_bad = true;
	}
}

/* The same walk in the PTI user hierarchy.  Unlike the kernel walk it does not
 * expect to arrive: most of the kernel is absent from the user tables, and the
 * entry where the walk stops is registered as it is.  Locking an absent entry
 * is the point -- it keeps it absent. */
static bool vmlog_prot_add_walk_user(struct vmlog_range *rl, u32 *rn, unsigned long gva)
{
	pgd_t *upgd = vmlog_user_pgd(gva);
	p4d_t *p4d; pud_t *pud; pmd_t *pmd; pte_t *pte;

	if (!upgd)
		return true;		/* no PTI: there is no second hierarchy */
	if (!pgd_present(*upgd))
		return false;
	p4d = p4d_offset(upgd, gva);
	pud = pud_offset(p4d, gva);
	if (!vmlog_prot_add_pt_entry(rl, rn, pud)) return false;
	if (!pud_present(*pud) || pud_leaf(*pud)) return true;
	pmd = pmd_offset(pud, gva);
	if (!vmlog_prot_add_pt_entry(rl, rn, pmd)) return false;
	if (!pmd_present(*pmd) || pmd_leaf(*pmd)) return true;
	pte = pte_offset_kernel(pmd, gva);
	return vmlog_prot_add_pt_entry(rl, rn, pte);
}

/* 3-register hypercall with full-width arguments (VMCALL 107). */
static long vmlog_vmcall3(unsigned int nr, u64 rbx, u64 rcx, u64 rdx)
{
	long ret;

	asm volatile("vmcall"
		     : "=a"(ret)
		     : "a"((unsigned long)nr), "b"(rbx), "c"(rcx), "d"(rdx)
		     : "memory");
	return ret;
}

static int vmlog_self_protect(void)
{
	struct vmlog_range *rl;
	unsigned long xbase = xom_map((void *)&vfd_xom_start) & PAGE_MASK;
	/* The region ends where the allocation ends, not where the compiled section
	 * does.  self_copy appends slack past vfd_xom_end and, with stub_rand, moves
	 * the crossing-stub pocket into it -- so an extent taken from the end marker
	 * leaves the page that most often holds the pocket (and the bounce CR3 the
	 * host wrote into it) readable and writable, and the randomisation is undone
	 * by one read.  xom_region_size is the whole block on both the copy and the
	 * in-place path; it is 0 only where there is no copy at all (VM-exit
	 * control), and the end marker is then the right bound. */
	unsigned long xend  = xom_region_size
		? xbase + xom_region_size
		: (xom_map((void *)vfd_xom_end) + PAGE_SIZE - 1) & PAGE_MASK;
	unsigned long a;
	u32 rn = 0, k, code_pgn, code_rn, pt_miss = 0, kern_pgn = 0, kern_rn = 0;
	long taken;
	int i;

	vmlog_pglist = (u64 *)__get_free_page(GFP_KERNEL);
	rl = (struct vmlog_range *)__get_free_pages(GFP_KERNEL, VMLOG_RL_ORDER);
	if (!vmlog_pglist || !rl) { i = -ENOMEM; goto err; }
	vmlog_pgn = 0;

	/* XOM region pages -> xom class (block reads+writes). */
	for (a = xbase; a < xend; a += PAGE_SIZE)
		vmlog_pglist[vmlog_pgn++] = (vmlog_gva_to_gpa(a) & PAGE_MASK) | VMLOG_XOM_FLAG;

	/* hook first-5B -> wp+mtf exact ranges + their (kernel .text) pages. */
	for (i = 0; i < vmlog_hook_n; i++) {
		u64 gpa = vmlog_gva_to_gpa(vmlog_hook_ips[i]);
		u64 pg = gpa & PAGE_MASK;
		bool dup = false;

		rl[rn].start = gpa;	/* with the endbr there may be in front of the call */
		rl[rn].end = gpa + (xom_fbody_cont(vmlog_hook_ips[i]) - vmlog_hook_ips[i]); rn++;
		for (k = 0; k < vmlog_pgn; k++)
			if ((vmlog_pglist[k] & ~VMLOG_XOM_FLAG) == pg) { dup = true; break; }
		if (!dup)
			vmlog_pglist[vmlog_pgn++] = pg;
	}

	code_pgn = vmlog_pgn; code_rn = rn;

	/* The translation in front of all of the above (pt_protect=1).  Added
	 * last, so a list that fills up drops page-table coverage, never code. */
	if (pt_protect) {
		for (a = xbase; a < xend; a += PAGE_SIZE)
			if (!vmlog_prot_add_walk(rl, &rn, a))
				pt_miss++;
		for (i = 0; i < vmlog_hook_n; i++)
			if (!vmlog_prot_add_walk(rl, &rn, vmlog_hook_ips[i]))
				pt_miss++;
		kern_pgn = vmlog_pgn; kern_rn = rn;
	}
	/* cr3_protect=1: note the top-level tables, and lock the PTI user copy's
	 * entries for the same addresses. */
	if (pt_protect && cr3_protect) {
		for (a = xbase; a < xend; a += PAGE_SIZE) {
			vmlog_cr3g_note(a);
			if (!vmlog_prot_add_walk_user(rl, &rn, a))
				pt_miss++;
		}
		for (i = 0; i < vmlog_hook_n; i++) {
			vmlog_cr3g_note(vmlog_hook_ips[i]);
			if (!vmlog_prot_add_walk_user(rl, &rn, vmlog_hook_ips[i]))
				pt_miss++;
		}
	}

	/* ONE-SHOT SET_PROT (102): pages (WP + XOM for XOM_FLAG) + exact ranges
	 * (a WP page that also has a range becomes MTF-eligible = wp+mtf). */
	taken = vmlog_vmcall4(VMCALL_SET_PROT,
		    vmlog_gva_to_gpa((unsigned long)vmlog_pglist), vmlog_pgn,
		    vmlog_gva_to_gpa((unsigned long)rl), rn);
	free_pages((unsigned long)rl, VMLOG_RL_ORDER);
	/* the host takes the list in order, code first */
	if (taken < (long)code_pgn) {
		pr_err("vmlog: self_protect — the host took %ld of %u code pages; NOT protected\n",
		       taken, code_pgn);
		rl = NULL;
		i = -EIO;
		goto err;
	}
	pr_info("vmlog: self_protect armed — %u pages (xom+hook), %u exact ranges\n",
		code_pgn, code_rn);
	if (pt_protect) {
		pr_info("vmlog: pt_protect — %u page-table pages, %u entries (walks not covered: %u)\n",
			vmlog_pgn - code_pgn, rn - code_rn, pt_miss);
		if (taken != (long)vmlog_pgn)
			pr_warn("vmlog: pt_protect — host took %ld of %u pages; page tables are NOT protected (kvm-intel eptad=0?)\n",
				taken, vmlog_pgn);
	}
	/* Stage 2.  Only on top of a complete stage 1: a root check that leads to
	 * unlocked lower tables would claim a protection that is not there. */
	if (cr3_protect) {
		long r = -EINVAL;

		if (pt_protect)
			pr_info("vmlog: cr3_protect — PTI user tables: +%u pages, +%u entries; top-level index %d, tables 0x%llx / 0x%llx\n",
				vmlog_pgn - kern_pgn, rn - kern_rn, vmlog_cr3g_idx,
				vmlog_cr3g_tbl[0], vmlog_cr3g_tbl[1]);
		if (pt_protect && !pt_miss && !vmlog_cr3g_bad && vmlog_cr3g_idx >= 0 &&
		    taken == (long)vmlog_pgn)
			r = vmlog_vmcall3(VMCALL_SET_CR3_PROT, (u64)vmlog_cr3g_idx,
					  vmlog_cr3g_tbl[0], vmlog_cr3g_tbl[1]);
		if (r)
			pr_err("vmlog: cr3_protect — NOT armed (err %ld; pt_protect=%d miss=%u model_ok=%d taken=%ld/%u). Host needs kvm-intel eptad=0 nested=0.\n",
			       r, pt_protect, pt_miss, !vmlog_cr3g_bad, taken, vmlog_pgn);
		else
			pr_info("vmlog: cr3_protect armed — host checks every CR3 load\n");
	}
	/* The host copied the page list into its own wp_gpa_list, so the guest no
	 * longer needs vmlog_pglist: UNSET_PROT (clean or vmexit) is host-tracked and
	 * takes no page list.  Free it now — nothing references it afterward. */
	free_page((unsigned long)vmlog_pglist);
	vmlog_pglist = NULL;
	return 0;
err:
	if (vmlog_pglist) { free_page((unsigned long)vmlog_pglist); vmlog_pglist = NULL; }
	if (rl) free_pages((unsigned long)rl, VMLOG_RL_ORDER);
	return i;
}

static __maybe_unused void vmlog_self_unprotect(void)
{
	/* ONE-SHOT UNSET_PROT (103): host walks its own wp_gpa_list to remove all
	 * WP + XOM + exact ranges — no guest page list needed.  (vmexit control uses
	 * this on unload; vmlog's moduleless teardown is done by clean_vmlog.) */
	vmlog_vmcall(VMCALL_UNSET_PROT, 0, 0);
	pr_info("vmlog: self_protect disarmed\n");
}


/* What must hold before anything is set up. A copy-in hook that cannot be placed
 * would leave records without their argument and nothing to say so. */
static int __init vmlog_preflight(void)
{
	unsigned int i;
	int ret = vfd_kln_resolve();

	if (!ret && direct_hook)
		ret = vmlog_parse_mode();
	if (ret)
		return ret;
#ifdef X86_FEATURE_CALL_DEPTH
	if (boot_cpu_has(X86_FEATURE_CALL_DEPTH)) {
		pr_err("vmlog: retbleed=stuff is on; the trampolines cannot be copied\n");
		return -EOPNOTSUPP;
	}
#endif
#ifdef CONFIG_IA32_EMULATION
	{	/* a switch since 6.7; before that it is simply on */
		bool *on = (bool *)vfd_kln_fn("__ia32_enabled");

		if (!on || READ_ONCE(*on))
			pr_warn("vmlog: 32-bit system calls are possible in this guest and are NOT recorded; boot it with ia32_emulation=0\n");
	}
#endif
	for (i = 0; i < VMLOG_NREG; i++)
		if (vmlog_regs[i].cls == VMLOG_CLS_SYS && !vfd_kln_fn(vmlog_regs[i].sym)) {
			pr_err("vmlog: '%s' not found; not arming\n", vmlog_regs[i].sym);
			return -ENOENT;
		}
	/* Every copy-in hook has to go in, so see that the sites are free before
	 * anything is set up on the host: a nop, behind an endbr if there is one. */
	for (i = 0; direct_hook && i < VMLOG_NCOPYIN; i++) {
		const u8 *site = (const u8 *)vfd_kln_fn(vmlog_regs[i].sym);

		if (!memcmp(site, "\xf3\x0f\x1e\xfa", 4))
			site += 4;
		if (memcmp(site, "\x0f\x1f\x44\x00\x00", 5)) {
			pr_err("vmlog: '%s' is traced by something else; not arming\n", vmlog_regs[i].sym);
			return -EBUSY;
		}
	}
	return 0;
}

static int __init vmlog_init(void)
{
	int ret;

	ret = vmlog_preflight();
	if (ret)
		return ret;

	/* No BTF kfunc registration: the direct_hook trigger layer is in-module, so
	 * nothing in the XOM region is resolved by name — the entire region is
	 * symbol-less. (BPF-hook builds are gone.) */

	/* Bring-up order (XOM addresses from internal &-references; kernel helpers
	 * and hook targets via kallsyms_lookup_name):
	 *   0. relocate the XOM region (self_copy=1) or seal it in place (self_copy=0)
	 *   1. EPT[1] + data pages (VMCALL 101)
	 *   2. hook registration (direct_hook=1)
	 *   3. WP/XOM over hook 5B + XOM region (VMCALL 102, + 107 with cr3_protect)
	 * XOM symbols are hidden at BUILD time — the Makefile strips every
	 * .vmfunc_critical symbol with no exception — so no runtime kallsyms scrub
	 * is needed. */

#ifndef VMEXIT_CONTROL
	/* Moduleless self-copy (default on; self_copy=0 = in place): relocate the
	 * XOM region to a persistent block FIRST, so every subsequent address (EPT[1]
	 * stub, hook trampolines, self-protection extent) is computed against the
	 * copy via xom_map().  Must run before setup_ept so VMCALL 101 patches the
	 * COPY's stub.  (VMexit control has no EPT / no moduleless goal — never copies.) */
	if (self_copy) {
		ret = vmlog_self_copy();
		if (ret)
			return ret;
	} else {
		/* In-place variant.  vmlog_self_copy() does three things, and skipping
		 * it silently skipped all three: it copies, it seals each trampoline's
		 * fbody target while the destination is still writable, and it sets the
		 * region extent that self-protection and the EPT stub are computed
		 * from.  Only the copy is optional -- do the other two here.
		 *   - extent: without it, xom_orig_base/xom_region_size stay 0 and the
		 *     protection is applied from address 0, which faulted the kernel's
		 *     own text (observed on BOTH 6.6 and 6.9).
		 *   - fbody seal: the trampolines must still be bound to a fixed fentry
		 *     continuation or the stack-forge defence is absent.  In place, the
		 *     module text is still writable at this point (set_memory_ro has
		 *     not run yet), and src == dst so the binding is identity-mapped. */
		unsigned long xbase = (unsigned long)(void *)&vfd_xom_start & PAGE_MASK;
		unsigned long xend  = ((unsigned long)vfd_xom_end + PAGE_SIZE - 1) & PAGE_MASK;

		int (*p_set_memory_rw)(unsigned long, int);
		int (*p_set_memory_ro)(unsigned long, int);
		unsigned long npg_ip;

		if (vfd_kln_resolve())
			return -ENOENT;
		npg_ip = (xend - xbase) >> PAGE_SHIFT;
		p_set_memory_rw = (void *)vfd_kln_fn("set_memory_rw");
		p_set_memory_ro = (void *)vfd_kln_fn("set_memory_ro");
		if (!p_set_memory_rw || !p_set_memory_ro) {
			pr_err("vmlog: in-place seal needs set_memory_rw/ro\n");
			return -ENOSYS;
		}
		/* The copy path gets its writable window for free: module_alloc returns
		 * fresh RW memory, so xom_bind_fbody() can stamp each trampoline's
		 * fbody rel32 before anything is sealed.  In place there is no such
		 * window -- module text is already RO under STRICT_MODULE_RWX, and
		 * writing the sentinel faults in xom_patch_sentinel().  Open one
		 * explicitly, seal, then close it again. */
		p_set_memory_rw(xbase, npg_ip);
		xom_bind_fbody((void *)xbase, xbase);   /* src == dst: in-place seal */
		p_set_memory_ro(xbase, npg_ip);
		/* set_memory_rw() CLEARS the X bit (W^X), and set_memory_ro() does not
		 * put it back -- the page ends RO+NX and the very first call into a
		 * trampoline takes an instruction-fetch fault ("PTE 0").  The copy path
		 * calls both ro and x for exactly this reason; the in-place path must
		 * too.  Missing this cost three misdiagnoses. */
		{
			int (*p_set_memory_x)(unsigned long, int) =
				(void *)vfd_kln_fn("set_memory_x");
			if (!p_set_memory_x) {
				pr_err("vmlog: in-place needs set_memory_x\n");
				return -ENOSYS;
			}
			p_set_memory_x(xbase, npg_ip);
		}
		xom_orig_base   = xbase;
		xom_region_size = xend - xbase;
		xom_copy_base   = NULL;                 /* xom_map() stays identity */
		pr_info("vmlog: self_copy=0 — XOM in place at %p, %lu bytes (%lu pg)\n",
			(void *)xbase, xom_region_size, xom_region_size >> PAGE_SHIFT);
	}

	ret = vmlog_setup_ept();
	if (ret)
		return ret;
	/* setup_ept was the stub address's last reader (the emitter rebind ran in
	 * self_copy).  This variable sits in the module's readable .bss for as long
	 * as the module is loaded, so clear it rather than leave the randomized
	 * stub location there. */
	xom_stub_copy = 0;
#else
	/* VMexit control: delivery is a no-op VMCALL 200 (see xom_vmfunc), so
	 * there is no EPT[1]/bounce-CR3 to bring up. Reference the (now unused)
	 * bring-up helpers so -Wunused-function / CONFIG_WERROR stays quiet; they
	 * never run in this build. */
	(void)vmlog_setup_ept;
	(void)vmlog_self_copy;   /* VMexit never self-copies */
#endif

	/* Direct-call XOM trampolines: fully-protected chain (no shared dispatch).
	 * hook_mode picks the coverage (all=default 107 | sys=94 no-kern); unselected is
	 * never armed. Loader/BPF-independent: no eBPF program or loader can detach them. */
	if (direct_hook) {
		ret = vmlog_register_all();
		if (ret) {
			/* The copy stays, since a task may be inside it, and the host has
			 * written the bounce root into its stub: close it all the same. */
			vmlog_hook_n = 0;
			if (self_protect && xom_copy_base)
				vmlog_self_protect();
			pr_err("vmlog: not armed; restart the VM before trying again\n");
			return ret;
		}
		/* Single-module self-protection: WP the hook 5B + XOM region now that
		 * the hooks are registered.  Must be AFTER register (the 5B is the
		 * fentry-patched call site) and BEFORE we return. No loader needed. */
		if (self_protect) {
			ret = vmlog_self_protect();
			if (ret) {
				vmlog_unregister_all();
				pr_err("vmlog: not armed; restart the VM before trying again\n");
				return ret;
			}
		}
	}

#ifdef VMEXIT_CONTROL
	pr_info("vmexit: bring-up complete (VMCALL-200 delivery, no EPT%s; XOM symbols build-stripped)\n",
		direct_hook ? (self_protect ? " + direct_hook + self_protect" : " + direct_hook") : "");
#else
	pr_info("vmlog: bring-up complete (EPT%s; XOM symbols build-stripped)\n",
		direct_hook ? (self_protect ? " + direct_hook + self_protect" : " + direct_hook") : "");
#endif
	return 0;
}

static void __exit vmlog_exit(void)
{
#ifdef VMEXIT_CONTROL
	/* VMexit control unloads CLEANLY (no moduleless survival, no persistent copy):
	 * unprotect (WP off first so the fentry text-poke in unregister does not #GP)
	 * then unregister the hooks — rmmod vmexit is a full stop. */
	if (direct_hook) {
		if (self_protect)
			vmlog_self_unprotect();
		vmlog_unregister_all();   /* unregisters + kfree()s each individual ops */
	}
	pr_info("vmexit: unloaded (hooks off)\n");
#else
	/* Moduleless unload: leave EVERYTHING active — the individually kzalloc'd
	 * vmlog_ops[i], the module_alloc'd XOM copy, the WP+XOM self-protection, and
	 * EPT[1].  All of it lives OUTSIDE this module's freed memory, so the hooks
	 * keep firing from the copy with no module present.  The full teardown
	 * (unprotect -> unregister -> free copy -> EPT teardown) is done later by
	 * clean_vmlog, which self-discovers the hooks and the copy via ftrace_ops_list
	 * (protection and EPT[1] are host-tracked: VMCALL 103/104 need no state).
	 * Doing any of it here would both defeat moduleless survival AND race an
	 * in-flight crossing (EPT[1]/bounce-CR3) — the original teardown triple-fault. */
	pr_info("vmlog: unloaded — hooks/XOM/EPT[1] left active (moduleless; load clean_vmlog to tear down)\n");
#endif
}

module_init(vmlog_init);
module_exit(vmlog_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("VMLog: single-module XOM log-gen region + xom_vmfunc crossing stub + in-module hooks + self-protection");
