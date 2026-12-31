// SPDX-License-Identifier: GPL-2.0
/*
 * debug.c -- the ways a guest could stop the recorder in the middle or have the
 * CPU report an address inside it.
 *
 *   NMI     held while the vCPU is in the protected view, on the crossing's CR3,
 *           or in execute-only code with IF clear; delivered at the interrupt
 *           window the recorder's STI opens
 *   #DB     raised inside the recorder: not given to the guest
 *   SMI     likewise: it saves every register to guest memory
 *   INIT    likewise: it would drop the record being made
 *   #GP #SS raised inside the recorder, which has no way to raise one by itself:
 *           the VM stops, because the fault would name the stub and, in RAX, the
 *           hidden base.  Everywhere else they go to the guest as they came
 *   #UD     the unused space around the stub is filled with an invalid opcode, so whoever
 *           looks for the stub by running bytes ends here.  Each is a probe like any
 *           other, and the third stops the VM
 *   #PF     the same, with vmlog_pf_watch=1
 *   LBR     not available to a protected guest (vmlog_guest_lbr=0), or with
 *           vmlog_guest_lbr=1 available with entries inside the recorder zeroed
 *
 * NMIs and the recorder (defence).
 *
 * The recorder runs with interrupts off from its first instruction to its
 * last, and part of that time in the protected view, where the guest's IDT and
 * NMI stack are not mapped.  An NMI is not maskable.  Delivered there it would
 * fault in the protected view, and anywhere in the recorder it would hand the
 * guest's handler an address inside the execute-only region.
 *
 * Every guest NMI is injected by the host, and injection happens at VM entry,
 * with the vCPU stopped and its state readable; so there is nothing to time.
 * An NMI is held back while the vCPU is in the protected view, or executing an
 * execute-only page with RFLAGS.IF clear.  The recorder ends by setting IF, so
 * the wait is for exactly that: interrupt-window exiting is armed, the guest
 * runs on undisturbed, and the one exit it takes -- after the recorder's STI --
 * is where the NMI goes in.  Inside the recorder an NMI is thus held to the
 * same point a maskable interrupt is.
 *
 * Execute-only code with IF set is only the few instructions of a hook's
 * trampoline before its CLI and after its STI, whose address the hook site
 * itself gives away; an NMI there is let through, which also keeps the wait
 * from never ending.
 */
#include "vh.h"
#include <asm/msr.h>
#include <asm/debugreg.h>

#define CNT(name, mode) static unsigned long name; module_param(name, ulong, mode)
CNT(vmlog_nmi_deferred, 0444);
CNT(vmlog_run_probe, 0444);
CNT(vmlog_db_hidden, 0444);
CNT(vmlog_lbr_hidden, 0444);
bool vmlog_db_hide = true;
module_param(vmlog_db_hide, bool, 0644);
/* Page faults of the recorder itself: it reads guest memory a guest kernel can unmap
 * under it, and the fault handler then has the recorder in its hands.  Off by default,
 * because it makes every fault of kernel code on data an exit, and the kernel takes them
 * in copy_to_user() all the time. */
bool vmlog_pf_watch;
module_param(vmlog_pf_watch, bool, 0444);
bool vmlog_guest_lbr;
module_param(vmlog_guest_lbr, bool, 0444);
static bool vmlog_lbr_censor = true;
module_param(vmlog_lbr_censor, bool, 0644);

/* The page behind gva as an instruction fetch finds it.  A data walk would ask SMAP and
 * the protection keys, which do not apply to fetches, and a guest could then run the
 * recorder's bytes through an alias the walk says no to. */
static bool gva_xom(struct vh_vcpu *st, u64 gva, bool user)
{
	struct kvm_vcpu *vcpu = st->vcpu;
	u32 acc = PFERR_FETCH_MASK | (user ? PFERR_USER_MASK : 0);
	struct x86_exc e;
	gpa_t gpa;

#if VER(5, 17)
	gpa = vcpu->arch.walk_mmu->gva_to_gpa(vcpu, vcpu->arch.walk_mmu, gva, acc, (void *)&e);
#else
	gpa = vcpu->arch.walk_mmu->gva_to_gpa(vcpu, gva, acc, (void *)&e);
#endif
	return gpa != ~(gpa_t)0 && (vh_cls(st->vm, gpa_to_gfn(gpa)) & VH_XOM);
}

/* Not through the bounce tables: a walk made there resolves nothing but the
 * stub, and the CR3 value already says where the vCPU is. */
bool vh_in_recorder(struct vh_vcpu *st)
{
	if (st->on && rd(EPT_POINTER) == st->armed)
		return true;
	if (vh_is_bounce(st->vm, vh_guest_cr3(st->vcpu)))
		return true;
	return st->vm->npages && gva_xom(st, stock(kvm_get_linear_rip)(st->vcpu),
					 ((rd(GUEST_SS_AR_BYTES) >> 5) & 3) == 3);
}

static bool nmi_must_wait(struct vh_vcpu *st)
{
	return READ_ONCE(st->vm->ready) &&
	       !(stock(vmx_get_rflags)(st->vcpu) & X86_EFLAGS_IF) && vh_in_recorder(st);
}

void vh_enable_nmi_window(struct kvm_vcpu *vcpu)
{
	struct vh_vcpu *st = vh_st(vcpu);

	if (nmi_must_wait(st)) {
		vmlog_nmi_deferred++;
		stock(vmx_enable_irq_window)(vcpu);
		return;
	}
	pass_to(st, P_NMIW);
	stock(vmx_enable_nmi_window)(vcpu);
}

int vh_nmi_allowed(struct kvm_vcpu *vcpu, bool inj)
{
	struct vh_vcpu *st = vh_st(vcpu);

	if (inj && nmi_must_wait(st))
		return 0;
	pass_to(st, P_NMIA);
	return stock(vmx_nmi_allowed)(vcpu, inj);
}

/* The same for the other two events that do not ask for IF.  Neither has a window KVM
 * could ask for, so the interrupt window, which the recorder's STI opens, does it: KVM
 * looks at pending events again there. */
/* A SIPI that arrives while an INIT is held back is dropped, as KVM does for a CPU in VMX
 * operation; the sender repeats it. */
#if !VER(6, 2) || defined(CONFIG_KVM_SMM)
int vh_smi_allowed(struct kvm_vcpu *vcpu, bool inj)
{
	struct vh_vcpu *st = vh_st(vcpu);

	if (nmi_must_wait(st)) {
		vmlog_nmi_deferred++;
		stock(vmx_enable_irq_window)(vcpu);
		return 0;
	}
	pass_to(st, P_SMI);
	return stock(vmx_smi_allowed)(vcpu, inj);
}
#endif

bool vh_init_blocked(struct kvm_vcpu *vcpu)
{
	struct vh_vcpu *st = vh_st(vcpu);

	if (nmi_must_wait(st)) {
		vmlog_nmi_deferred++;
		stock(vmx_enable_irq_window)(vcpu);
		return true;
	}
	pass_to(st, P_INIT);
	return stock(vmx_apic_init_signal_blocked)(vcpu);
}

/* Whatever RIP was made to look like, this does not go to a guest handler. */
static bool base_in_regs(struct vh_vcpu *st)
{
	int i, n = ((rd(GUEST_SS_AR_BYTES) >> 5) & 3) == 3 ? 1 : 16;

	/* of user code only RAX, where the stub has it: with fifteen at a time any
	 * process could guess its way to a stopped VM much sooner */
	BUILD_BUG_ON(VCPU_REGS_RAX != 0);
	for (i = 0; i < n; i++)
		if (i != VCPU_REGS_RSP && vh_is_bounce(st->vm, st->vcpu->arch.regs[i]))
			return true;
	return false;
}

/* handle_exception_nmi() for a #DB that is the guest's own business, a #GP, #SS, #UD or #PF */
int vh_exception(struct kvm_vcpu *vcpu)
{
	struct vh_vcpu *st = vh_st(vcpu);
	u32 info = rd(VM_EXIT_INTR_INFO), vec = info & INTR_INFO_VECTOR_MASK;

	if (vec == X86_TRAP_PF && vcpu->arch.apf.host_apf_flags) {
		pass_to(st, P_EXC);		/* the host's own business */
		return stock(handle_exception_nmi)(vcpu);
	}
	if (vec != X86_TRAP_DB) {
		bool in = st->vm->npages && vh_in_recorder(st);

		if (READ_ONCE(vmlog_probe_pause)) {
			if (in && vec != X86_TRAP_UD)
				return vh_stop(vcpu, "a fault inside the recorder");
			if (base_in_regs(st))
				return vh_stop(vcpu, "an exception with the hidden base in a register");
		}
		if (in && vec == X86_TRAP_UD) {
			vmlog_run_probe++;
			pr_warn_ratelimited("[VMLOG-XOM] run_probe count=%lu rip=0x%llx (free space of the recorder)\n",
					    vmlog_run_probe, rd(GUEST_RIP));
			vh_probe_detected(st->vm, vcpu, "search for the stub by running bytes");
			stock(kvm_queue_exception)(vcpu, X86_TRAP_UD);
			return 1;
		}
		if (vec == X86_TRAP_PF && !(st->exc_stock & BIT(vec)))
			vcpu->arch.cr2 = rd(EXIT_QUALIFICATION);
		if (vec == X86_TRAP_UD || st->exc_stock & BIT(vec)) {
			pass_to(st, P_EXC);
			return stock(handle_exception_nmi)(vcpu);
		}
		if (info & INTR_INFO_DELIVER_CODE_MASK)
			stock(kvm_queue_exception_e)(vcpu, vec, rd(VM_EXIT_INTR_ERROR_CODE));
		else
			stock(kvm_queue_exception)(vcpu, vec);
		return 1;
	}
	if (!READ_ONCE(vmlog_db_hide) || !st->vm->npages || !vh_in_recorder(st)) {
		if (READ_ONCE(vmlog_probe_pause) && READ_ONCE(vmlog_db_hide) && base_in_regs(st))
			return vh_stop(vcpu, "a debug exception with the hidden base in a register");
		pass_to(st, P_EXC);
		return stock(handle_exception_nmi)(vcpu);
	}
	vmlog_db_hidden++;
	pr_warn_ratelimited("[VMLOG-DB] debug exception inside the recorder withheld (vcpu %d, %lu so far)\n",
			    vcpu->vcpu_id, vmlog_db_hidden);
	/* RF: an instruction breakpoint would hit again.  STI/MOV-SS blocking goes,
	 * because VM entry with TF set would demand the #DB being withheld. */
	stock(vmx_set_rflags)(vcpu, stock(vmx_get_rflags)(vcpu) | X86_EFLAGS_RF);
	wr(GUEST_INTERRUPTIBILITY_INFO, rd(GUEST_INTERRUPTIBILITY_INFO) &
	   ~(u64)(GUEST_INTR_STATE_STI | GUEST_INTR_STATE_MOV_SS));
	return 1;
}

/* KVM completed an instruction for the guest with TF set and is about to queue the
 * single-step #DB itself, past handle_exception_nmi().  The crossing's CR3 loads end
 * here; RIP and CR3 are the new ones by now, and the second load has left both the view
 * and the tables. */
int vh_singlestep(struct kvm_vcpu *vcpu)
{
	struct vh_vcpu *st = vh_st(vcpu);

	if (vh_in_recorder(st)) {
		vmlog_db_hidden++;
		return 1;
	}
	pass_to(st, P_STEP);
	return stock(kvm_vcpu_do_singlestep)(vcpu);
}

/* At kvm_entry: intercept #SS and #GP while pages are listed, and not after: without the
 * hooks KVM would not know what to do with them.  KVM recomputes the bitmap now and then;
 * the hook on that function sets exc_dirty. */
void vh_exc_enter(struct vh_vcpu *st)
{
	u32 want = BIT(X86_TRAP_SS) | BIT(X86_TRAP_GP) | BIT(VH_TRAP_CP), x;

	if (!READ_ONCE(st->vm->npages)) {
		if (st->exc_on)
			stock(vmx_update_exception_bitmap)(st->vcpu);
		st->exc_dirty = false;
		WRITE_ONCE(st->exc_on, false);
		return;
	}
	st->exc_dirty = false;
	if (!st->exc_on) {
		st->pass = 0;		/* see vh_arm_vcpu() */
		/* recording of branches that was on already names the recorder's too */
		if (!vmlog_guest_lbr && (rd(GUEST_IA32_DEBUGCTL) & DEBUGCTLMSR_LBR))
			wr(GUEST_IA32_DEBUGCTL, rd(GUEST_IA32_DEBUGCTL) & ~(u64)DEBUGCTLMSR_LBR);
	}
	x = rd(EXCEPTION_BITMAP);
	if (vmlog_pf_watch) {
		want |= BIT(X86_TRAP_PF);
		if (!(x & BIT(X86_TRAP_PF))) {	/* supervisor data accesses only */
			wr(PAGE_FAULT_ERROR_CODE_MASK, PFERR_USER_MASK | PFERR_FETCH_MASK);
			wr(PAGE_FAULT_ERROR_CODE_MATCH, 0);
		}
	}
	if (!st->exc_on || (x & want) != want)
		st->exc_stock = x & want;
	st->exc_on = true;
	wr(EXCEPTION_BITMAP, x | want);
}

/*
 * Paravirtual MSRs that hand KVM an address to write its own data to.  Those writes
 * pass neither the EPT nor the emulator, so a protected page may not be the target,
 * nor may a target become protected (cr3g.c asks vh_pv_target_in()).
 */
static const struct { u32 msr; u8 len, align; bool en; } pv_area[] = {
	{ MSR_KVM_SYSTEM_TIME_NEW, 32, 2, true },
	{ MSR_KVM_STEAL_TIME, 64, 64, true },
	{ MSR_KVM_PV_EOI_EN, 4, 4, true },
	{ MSR_KVM_ASYNC_PF_EN, 64, 64, true },
};

void vh_pv_seed(struct vh_vcpu *st)
{
	struct kvm_vcpu_arch *a = &st->vcpu->arch;

	st->pv[0] = READ_ONCE(a->time) & ~1ULL;
	st->pv[1] = READ_ONCE(a->st.msr_val) & ~63ULL;
	st->pv[2] = READ_ONCE(a->pv_eoi.msr_val) & ~3ULL;
	st->pv[3] = READ_ONCE(a->apf.msr_en_val) & ~63ULL;
}

bool vh_pv_target_in(struct vh_vm *vm, gfn_t gfn)
{
	struct vh_vcpu now;
	int i, k;

	smp_mb();
	for (i = 0; i < vm->nv; i++)
		for (k = 0; k < 2 * ARRAY_SIZE(pv_area); k++) {
			gpa_t a;

			/* what is being set, and then what KVM really uses: a write KVM
			 * refuses changes the first and not the second */
			if (k == ARRAY_SIZE(pv_area)) {
				now.vcpu = READ_ONCE(vm->v[i].vcpu);
				vh_pv_seed(&now);
			}
			a = k < ARRAY_SIZE(pv_area) ? smp_load_acquire(&vm->v[i].pv[k]) :
						      now.pv[k - ARRAY_SIZE(pv_area)];
			if (a && gpa_to_gfn(a) <= gfn &&
			    gpa_to_gfn(a + pv_area[k % ARRAY_SIZE(pv_area)].len - 1) >= gfn)
				return true;
		}
	return false;
}

/* KVM says whether there is memory at such an address, so asking about the watched
 * window counts as looking there. */
static bool pv_refused(struct vh_vcpu *st, gpa_t a, u32 len)
{
	if (vh_window(st->vm, a, len)) {
		vh_window_probe(st, a);
		return true;
	}
	return vh_area_cls(st->vm, a, len);
}

#if !VER(6, 8) || defined(CONFIG_KVM_HYPERV)
static bool vcpu_hyperv(struct vh_vcpu *st) { return st->vcpu->arch.hyperv_enabled; }
#endif

/* wrmsr by the guest, before KVM sees it.  True refuses it (#GP). */
bool vh_set_msr_deny(struct vh_vcpu *st, struct msr_data *m)
{
	struct vh_vm *vm = st->vm;
	u32 i = m->index;
	int k;

	if (m->host_initiated)
		return false;
	switch (i) {
	case MSR_IA32_DEBUGCTLMSR:	/* branch records name every address branched from */
		if (!vmlog_guest_lbr)
			m->data &= ~(u64)DEBUGCTLMSR_LBR;
		return false;
	case MSR_IA32_PEBS_ENABLE:	/* and these are written to memory with no exit, */
		if (READ_ONCE(vm->npages) && m->data) {	/* registers and all */
			pr_info_once("[KVM-WP]   the guest may not use PEBS while pages are protected\n");
			m->data = 0;
		}
		return false;
#if !VER(6, 8) || defined(CONFIG_KVM_HYPERV)
	case 0x40000000 ... 0x400001ff:		/* Hyper-V's, see vh_setup_ok() */
		return m->data && vcpu_hyperv(st) && READ_ONCE(vm->ready);
#endif
	case MSR_KVM_WALL_CLOCK:
	case MSR_KVM_WALL_CLOCK_NEW:
		return m->data && pv_refused(st, m->data, 12);
	case MSR_KVM_SYSTEM_TIME:
		i = MSR_KVM_SYSTEM_TIME_NEW;
	}
	for (k = 0; k < ARRAY_SIZE(pv_area); k++)
		if (pv_area[k].msr == i) {
			gpa_t a = m->data & 1 ? m->data & ~(u64)(pv_area[k].align - 1) : 0;

			WRITE_ONCE(st->pv[k], a);
			smp_mb();	/* pairs with vh_pv_target_in() */
			return a && pv_refused(st, a, pv_area[k].len);
		}
	return false;
}

/* vmlog_guest_lbr=1: a read of one FROM/TO/INFO register.  Take the pair through
 * the same stock path and give zero if either end is in the recorder. */
int vh_get_msr(struct kvm_vcpu *vcpu, struct msr_data *m)
{
	struct vh_vcpu *st = vh_st(vcpu);
	struct msr_data f = { .index = 0x680 | (m->index & 31) }, t = { .index = 0x6c0 | (m->index & 31) };
	int r;

	pass_to(st, P_GETMSR);
	r = stock(vmx_get_msr)(vcpu, m);
	if (r || !vmlog_lbr_censor || !st->vm->npages)
		return r;
	pass_to(st, P_GETMSR);
	r = stock(vmx_get_msr)(vcpu, &f);
	pass_to(st, P_GETMSR);
	r |= stock(vmx_get_msr)(vcpu, &t);
	/* drop the flag bits and keep it canonical */
	f.data = (u64)((s64)(f.data << 16) >> 16);
	t.data = (u64)((s64)(t.data << 16) >> 16);
	if (r || gva_xom(st, f.data, false) || gva_xom(st, t.data, false)) {
		vmlog_lbr_hidden++;
		m->data = 0;
	}
	return 0;
}

/* Reads of the records must exit for the above to see them.  KVM opens the registers
 * once, when the guest's records become active, and it does so after kvm_entry: have
 * it done with first, then close the reads again. */
void vh_lbr_enter(struct vh_vcpu *st)
{
	static const u32 base[] = { 0x680, 0x6c0, 0xdc0 };
	u32 *bm;
	int i;

	if (!vmlog_lbr_censor)
		return;
	if (rd(GUEST_IA32_DEBUGCTL) & DEBUGCTLMSR_LBR)
		stock(vmx_passthrough_lbr_msrs)(st->vcpu);
	bm = phys_to_virt(rd(MSR_BITMAP));
	for (i = 0; i < 3; i++)
		WRITE_ONCE(bm[base[i] / 32], ~0U);	/* read bits, MSRs 0..0x1fff */
}
