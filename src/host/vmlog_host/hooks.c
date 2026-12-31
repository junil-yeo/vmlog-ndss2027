// SPDX-License-Identifier: GPL-2.0
/*
 * hooks.c -- where this module meets KVM.
 *
 * One hook per KVM function, on the ftrace call at its first instruction: the way
 * live patches work.  A hook runs with preemption off, so it only decides: either the
 * stock function runs, or the call goes to a function of ours with the same prototype.
 * Ours may call the stock one through; pass_to() lets that one call by.
 *
 * Not kprobes.  Those can be switched off for the whole host (kernel.ftrace_enabled,
 * debugfs kprobes/enabled), and one that shares a function with a tracer's is not always
 * taken down in one piece.  Our own ftrace_ops is marked permanent, as live patches' are:
 * while it is registered the kernel refuses kernel.ftrace_enabled=0, and tracers on the
 * same functions come and go beside it.
 *
 * What an unprotected VM pays: nothing until a guest on this host sets a recorder up;
 * only the hypercall and a few rare functions are hooked then, and again once no VM has
 * a recorder any more.  What a protected VM pays per record: nothing, a record takes no
 * exit.  Per exit: the kvm_entry tracepoint (one VMREAD, two with the CR3 guard on).
 *
 * The host is trusted.  Nothing here defends against its administrator.
 */
#include "vh.h"
#include "frontend_abi.h"
#include <linux/kvm_para.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/ftrace.h>
#include <linux/hash.h>
#include <linux/workqueue.h>

int vh_cr3_targets;
bool vh_nested;

/* ----------------------------------------------------- stock functions ---- */
#define X(mod, name, ret, ...) DEFINE_STATIC_CALL_NULL(vh_s_##name, vh_t_##name);
VH_STOCK(X)
#undef X

/* The address of a KVM function.  kprobes is the interface that gives it out; the probe is
 * registered switched off and never placed.  On kernels built for IBT it answers with the
 * address past the ENDBR.  *site: where the function's ftrace call is. */
static unsigned long addr_of(const char *mod, const char *name, unsigned long *site)
{
	char full[96], sym[KSYM_SYMBOL_LEN], *o;
	struct kprobe k = { .symbol_name = full, .flags = KPROBE_FLAG_DISABLED };
	unsigned long a, off = 0;
	int r;

	snprintf(full, sizeof(full), "%s:%s", mod, name);
	r = register_kprobe(&k);
	if (r) {		/* KVM built in: no module to name */
		memset(&k, 0, sizeof(k));
		k.symbol_name = name;
		k.flags = KPROBE_FLAG_DISABLED;
		r = register_kprobe(&k);
	}
	if (r) {
		pr_err("vmlog_host: this KVM has no %s (%d)\n", name, r);
		return 0;
	}
	a = (unsigned long)k.addr;
	unregister_kprobe(&k);
	if (site)
		*site = a;
	snprintf(sym, sizeof(sym), "%pS", (void *)a);
	o = strchr(sym, '+');
	if (o && sscanf(o, "+0x%lx", &off) == 1 && off <= 8)
		a -= off;
	return a;
}

static int resolve(void)
{
	unsigned long a;

#define X(mod, name, ret, ...)							\
	a = addr_of(#mod, #name, NULL);					\
	if (!a)									\
		return -ENOENT;							\
	static_call_update(vh_s_##name, (vh_t_##name *)a);
	VH_STOCK(X)
#undef X
	return 0;
}

/* ------------------------------------------------------------ VMs ---- */
static DEFINE_HASHTABLE(vmtab, 6);
static DEFINE_MUTEX(vmtab_lock);
static int nvms;
static bool hooked;		/* the table of hooks is in place */

struct vh_vm *vh_find(struct kvm *kvm)
{
	struct vh_vm *vm, *hit = NULL;

	/* The caller's own VM is kept by the vCPU it is on; a neighbour in the same
	 * bucket is not, and synchronize_rcu() waits for sections like this one. */
	preempt_disable_notrace();
	hash_for_each_possible_rcu_notrace(vmtab, vm, node, (unsigned long)kvm)
		if (vm->kvm == kvm) {
			hit = vm;
			break;
		}
	preempt_enable_notrace();
	return hit;
}

static int hooks_on(void);
static void hooks_off(void);
static void idle_fn(struct work_struct *w);
static DECLARE_DELAYED_WORK(idle_work, idle_fn);

/* vmtab_lock held */
static void add_vcpu(struct vh_vm *vm, struct kvm_vcpu *v)
{
	struct vh_vcpu *st;

	if (v->vcpu_idx >= VH_VCPUS || vm->v[v->vcpu_idx].vcpu)
		return;
	st = &vm->v[v->vcpu_idx];
	WRITE_ONCE(st->vcpu, v);
	vh_pv_seed(st);
	if (vm->nv <= v->vcpu_idx)
		smp_store_release(&vm->nv, v->vcpu_idx + 1);
}

/* kvm_arch_vcpu_postcreate(): a vCPU plugged into a protected VM gets what the others
 * have, before it runs for the first time. */
static void vh_vcpu_added(struct kvm_vcpu *vcpu)
{
	struct vh_vm *vm = vh_find(vcpu->kvm);
	struct vh_vcpu *st = vh_st(vcpu);
	struct kvm_vcpu *v;
	unsigned long i;

	mutex_lock(&vmtab_lock);
	kvm_for_each_vcpu(i, v, vcpu->kvm)	/* all, so that none below nv is missing */
		add_vcpu(vm, v);
	mutex_unlock(&vmtab_lock);
	mutex_lock(&vm->lock);
	if (!st && vm->ready)
		pr_err("vmlog_host: vCPU %d is beyond the %d a protected VM can have: it has no protected view\n",
		       vcpu->vcpu_id, VH_VCPUS);
	if (st && vm->ready && !st->eptp1 && build_vcpu(vm, st))
		pr_err("vmlog_host: no protected view for the new vCPU %d\n", vcpu->vcpu_id);
	if (st && READ_ONCE(vm->cr3_armed)) {
		WRITE_ONCE(st->want_sync, true);
		kvm_make_request(KVM_REQ_GET_NESTED_STATE_PAGES, vcpu);
	}
	mutex_unlock(&vm->lock);
	if (st)
		pass_to(st, P_CREATED);
	stock(kvm_arch_vcpu_postcreate)(vcpu);
}

/* The VM's state, made at its first call, and the hooks in place.  On a vCPU thread.  The
 * caller says vh_done() when what it set up shows in the state, or did not work. */
struct vh_vm *vh_create(struct kvm_vcpu *vcpu)
{
	struct kvm *kvm = vcpu->kvm;
	struct vh_vm *vm;
	struct kvm_vcpu *v;
	unsigned long i;

	mutex_lock(&vmtab_lock);
	vm = vh_find(kvm);
	if (!vm) {
		vm = kzalloc(sizeof(*vm), GFP_KERNEL_ACCOUNT);
		if (vm)
			vm->v = kvcalloc(VH_VCPUS, sizeof(*vm->v), GFP_KERNEL_ACCOUNT);
		if (!vm || !vm->v) {
			kfree(vm);
			vm = NULL;
			goto out;
		}
		nvms++;
		__module_get(THIS_MODULE);
		refcount_set(&vm->ref, 1);
		vm->kvm = kvm;
		vm->slot = -1;
		INIT_LIST_HEAD(&vm->link);
		mutex_init(&vm->lock);
		mutex_init(&vm->cr3_mutex);
		mutex_init(&vm->drop_mutex);
		spin_lock_init(&vm->plock);
		spin_lock_init(&vm->cr3_lock);
		hash_init(vm->pages);
		hash_init(vm->roots);
		for (i = 0; i < VH_VCPUS; i++)
			vm->v[i].vm = vm;
		hash_add_rcu(vmtab, &vm->node, (unsigned long)kvm);
	}
	kvm_for_each_vcpu(i, v, kvm)
		add_vcpu(vm, v);
	if (!hooked) {
		struct vh_vm *o;
		int b, k;

		if (hooks_on()) {
			vm = NULL;
			goto out;
		}
		hash_for_each(vmtab, b, o, node)	/* what they set while nobody looked */
			for (k = 0; k < o->nv; k++)
				vh_pv_seed(&o->v[k]);
	}
	vm->users++;
out:
	mutex_unlock(&vmtab_lock);
	return vm;
}

void vh_done(struct vh_vm *vm)
{
	mutex_lock(&vmtab_lock);
	vm->users--;
	mutex_unlock(&vmtab_lock);
	vh_idle();
}

/* Something was taken down.  Once no VM has anything left, the hooks go too. */
void vh_idle(void)
{
	mod_delayed_work(system_wq, &idle_work, 2 * HZ);	/* not on every reload */
}

static bool vm_in_use(struct vh_vm *vm)
{
	return vm->users || READ_ONCE(vm->ready) || READ_ONCE(vm->npages) || READ_ONCE(vm->cr3_armed);
}

/* Off only when every vCPU has been through on_entry() since and undone what it had in its
 * VMCS: stock KVM does not expect the exits that asks for. */
static void idle_fn(struct work_struct *w)
{
	struct vh_vm *vm;
	bool busy = false;
	int b, i;

	mutex_lock(&vmtab_lock);
	if (!hooked)
		goto out;
	hash_for_each(vmtab, b, vm, node)
		if (vm_in_use(vm))
			goto out;
	hash_for_each(vmtab, b, vm, node) {
		bool left = false;

		for (i = 0; i < vm->nv; i++)
			left |= READ_ONCE(vm->v[i].on) || READ_ONCE(vm->v[i].cr3_on) || READ_ONCE(vm->v[i].exc_on);
		if (left)
			stock(kvm_make_all_cpus_request)(vm->kvm, KVM_REQ_OUTSIDE_GUEST_MODE);
		busy |= left;
	}
	if (busy)		/* a halted vCPU takes until it next wakes */
		schedule_delayed_work(&idle_work, HZ);
	else
		hooks_off();
out:
	mutex_unlock(&vmtab_lock);
}

/* kvm_arch_destroy_vm(): no vCPU runs any more, KVM's structures still stand. */
static void vh_destroy(struct kvm *kvm)
{
	struct vh_vm *vm = vh_find(kvm);

	vh_unset_prot(vm, true);
	vh_teardown(vm, TD_DYING);
	mutex_lock(&vmtab_lock);
	hash_del_rcu(&vm->node);
	if (!--nvms && hooked)
		hooks_off();
	mutex_unlock(&vmtab_lock);
	vh_idle();
	synchronize_rcu();
	vh_put(vm);
	stock(kvm_arch_destroy_vm)(kvm);
	module_put(THIS_MODULE);
}

/*
 * Userspace puts the boot CPU back into real mode.  That is a reboot, but also the way out
 * of suspend-to-RAM and the first step of going back to a snapshot, and there the same
 * kernel goes on with the recorder in its memory.  Which one it is shows a little later:
 *
 *   the same kernel	loads its own system-call entry (LSTAR) again, on page tables that
 *			have the stub where it was and that the CR3 guard approves of:
 *			everything stays
 *   another one	does not, or before that uses a protected page for something else, or
 *			gets to user code: everything is dropped, and an access goes ahead
 *
 * The address alone would not do: a kernel without KASLR has the same at every boot, and
 * a reboot leaves the memory as it was.  Tables it cannot inherit.
 *
 * In between nothing is unlocked; vm->pending only means that a refusal becomes a drop.
 */
static u64 lstar_of(struct kvm_vcpu *vcpu)
{
	struct msr_data m = { .index = MSR_LSTAR, .host_initiated = true };

	return stock(vmx_get_msr)(vcpu, &m) ? 0 : m.data;
}

static void cpu_reset(struct vh_vcpu *st)
{
	struct vh_vm *vm = st->vm;
	u64 l = lstar_of(st->vcpu);
	int i;

	if (!vm->ready && !vm->npages)
		return;
	if (l)
		vm->lstar = l;
	for (i = 0; i < vm->nv; i++)
		WRITE_ONCE(vm->v[i].moved, true);
	if (!vm->pending)
		pr_info("vmlog_host: slot %d: the guest was reset, is resuming, or goes back to a snapshot\n", vm->slot);
	smp_store_release(&vm->pending, true);
}

/* Not the kernel the recorder was in. */
void vh_drop(struct vh_vm *vm)
{
	int idx;

	if (!READ_ONCE(vm->pending))
		return;
	mutex_lock(&vm->drop_mutex);	/* others wait, and find it done */
	if (!vm->pending)
		goto out;
	idx = srcu_read_lock(&vm->kvm->srcu);
	pr_warn("vmlog_host: slot %d: the guest was reset; protection dropped\n", vm->slot);
	vh_unset_prot(vm, false);
	vh_teardown(vm, TD_RESET);
	vm->nonce[0] = 0;
	srcu_read_unlock(&vm->kvm->srcu, idx);
	smp_store_release(&vm->pending, false);
	vh_idle();
out:
	mutex_unlock(&vm->drop_mutex);
}

/* vmx_set_msr() while that is open: LSTAR, or an area KVM was refused to write to */
static int vh_set_msr_pending(struct kvm_vcpu *vcpu, struct msr_data *m)
{
	struct vh_vm *vm = vh_find(vcpu->kvm);
	bool same;
	u64 gpa;
	int idx;

	idx = srcu_read_lock(&vm->kvm->srcu);
	same = m->index == MSR_LSTAR && m->data == vm->lstar && vm->ready && vh_stub_there(vm);
	/* From userspace it is a snapshot, which brought its memory with it; the vCPU may be
	 * anywhere, and vh_cr3_recheck() looks at the root of each. */
	if (same && !m->host_initiated)
		same = !vh_kwalk(vcpu, vm->stub_gva, &gpa) && (gpa & PAGE_MASK) == vm->stub_gpa &&
		       vh_cr3_good(vh_st(vcpu));
	srcu_read_unlock(&vm->kvm->srcu, idx);
	if (!same)
		vh_drop(vm);
	mutex_lock(&vm->drop_mutex);	/* another vCPU may have found otherwise */
	same = same && vm->pending && vm->ready;
	if (same)
		WRITE_ONCE(vm->pending, false);
	mutex_unlock(&vm->drop_mutex);
	if (same) {
		pr_info("vmlog_host: slot %d: the same kernel goes on; protection kept\n", vm->slot);
		vh_cr3_recheck(vm);
	}
	return stock(vmx_set_msr)(vcpu, m);
}

/* Only from userspace, and only the boot CPU leaving protected mode by it.  Any other may
 * be unplugged and plugged in again, and one that was in real mode anyway -- one just plugged in, or one whose registers userspace read and
 * wrote back -- says nothing about the VM. */
static bool leaves_pe(struct kvm_vcpu *vcpu, u64 cr0)
{
	return vcpu->vcpu_id == vcpu->kvm->arch.bsp_vcpu_id &&
	       (vcpu->arch.cr0 & X86_CR0_PE) && !(cr0 & X86_CR0_PE);
}

static int vh_set_sregs(struct kvm_vcpu *vcpu, struct kvm_sregs *s)
{
	cpu_reset(vh_st(vcpu));
	return stock(kvm_arch_vcpu_ioctl_set_sregs)(vcpu, s);
}

static long vh_vcpu_ioctl(struct file *f, unsigned int cmd, unsigned long arg)
{
	struct kvm_vcpu *vcpu = f->private_data;
	struct vh_vcpu *st = vh_st(vcpu);
	u64 cr0;

	if (!get_user(cr0, &((struct kvm_sregs2 __user *)arg)->cr0) && leaves_pe(vcpu, cr0))
		cpu_reset(st);
	pass_to(st, P_IOCTL);
	return stock(kvm_arch_vcpu_ioctl)(f, cmd, arg);
}

/* ---------------------------------------------------------- hypercalls ---- */
static int dispatch(struct kvm_vcpu *vcpu)
{
	struct vh_vm *vm = vh_find(vcpu->kvm);
	unsigned long nr = reg(vcpu, RAX);
	long n = 0;

	if (vm)
		vh_drop(vm);		/* if a reset is still open: what it had is gone */
	if (nr <= VMCALL_SET_CR3_PROT) {
		/* from a kernel module, as KVM's own calls; and not on a VM VMLog-E set
		 * up, whose loader proves itself */
		if ((rd(GUEST_SS_AR_BYTES) >> 5) & 3 || (vm && vm->nonce[0]))
			return vh_ret(vcpu, -EPERM);
	}
	switch (nr) {
	case VMCALL_SET_EPT:
		return vmcall_setup_ept(vcpu);
	case VMCALL_SET_PROT:
		return vmcall_set_prot(vcpu);
	case VMCALL_SET_CR3_PROT:
		return vmcall_set_cr3_prot(vcpu);
	case VMCALL_UNSET_PROT:
		if (vm) {
			n = vm->npages;
			pr_warn_ratelimited("[KVM-WP] VMCALL 103 UNSET_PROT: releasing %ld pages\n", n);
			vh_unset_prot(vm, false);
			pr_warn_ratelimited("[KVM-WP] UNSET_PROT done: %ld/%ld pages released\n", n, n);
			vh_idle();
		}
		return vh_ret(vcpu, n);
	case VMCALL_UNSET_EPT:
		n = vm ? vh_teardown(vm, TD_LIVE) : 0;
		if (vm && !n)
			vh_quiesce(vcpu, vm);
		return vh_ret(vcpu, n);
	case VMCALL_E_SETUP:
		return vmcall_e_setup(vcpu);
	case VMCALL_E_LINK:
	case VMCALL_E_PROTECT:
		return vmcall_e_protect(vcpu);
	case VMCALL_E_TEARDOWN:
		return vmcall_e_teardown(vcpu);
	}
	return vh_ret(vcpu, 0);		/* 105, 106 retired */
}

static int vh_hypercall(struct kvm_vcpu *vcpu)
{
	int r;

	if (!try_module_get(THIS_MODULE))	/* being unloaded */
		return vh_ret(vcpu, -ENODEV);
	r = dispatch(vcpu);
	module_put(THIS_MODULE);
	return r;
}

/* --------------------------------------------------------------- hooks ---- */
/* regs holds the arguments, which a hook may change, and ip; nothing else is filled in */
#define GO(fn) do { regs->ip = (unsigned long)(fn); return 1; } while (0)
#define PROBE(name) static int pre_##name(struct pt_regs *regs)
#define VCPU ((struct kvm_vcpu *)regs->di)

/* A Windows or Xen guest has its own numbering, and leaves in RAX what it likes. */
bool vh_foreign_abi(struct kvm_vcpu *vcpu)
{
#if !VER(6, 8) || defined(CONFIG_KVM_HYPERV)
	if (vcpu->arch.hyperv_enabled && vcpu->kvm->arch.hyperv.hv_guest_os_id)
		return true;
#endif
#ifdef CONFIG_KVM_XEN
#if VER(6, 15)
	if (vcpu->kvm->arch.xen.hvm_config.flags & KVM_XEN_HVM_CONFIG_INTERCEPT_HCALL)
#else
	if (vcpu->kvm->arch.xen_hvm_config.flags & KVM_XEN_HVM_CONFIG_INTERCEPT_HCALL)
#endif
		return true;
#endif
	return false;
}

PROBE(kvm_emulate_hypercall)
{
	unsigned long nr = reg(VCPU, RAX);

	if ((nr >= VMCALL_SET_EPT && nr <= VMCALL_SET_CR3_PROT) ||
	    (nr >= VMCALL_E_SETUP && nr <= VMCALL_E_TEARDOWN)) {
		if (vh_foreign_abi(VCPU))
			return 0;
		GO(vh_hypercall);
	}
	return 0;
}

/* make_spte(vcpu, sp, slot, pte_access, gfn, ...), before 5.16 (vcpu, pte_access,
 * level, gfn, ...), and in between (vcpu, sp, pte_access, gfn, ...).  The access is a
 * small number where the others have a pointer, so the layout is read off the call and
 * not off a version a distribution may have moved on from.
 * ACC_EXEC 1, ACC_WRITE 2, ACC_USER (EPT: read) 4. */
PROBE(make_spte)
{
	struct vh_vm *vm = vh_find(VCPU->kvm);
	unsigned long *acc;
	gfn_t gfn;
	u32 cls;

	if (!vm)
		return 0;
	if (regs->si <= 15) {
		acc = &regs->si;
		gfn = regs->cx;
	} else if (regs->dx <= 15) {
		acc = &regs->dx;
		gfn = regs->cx;
	} else {
		acc = &regs->cx;
		gfn = regs->r8;
	}
	cls = vh_cls(vm, gfn);
	if (!cls)
		return 0;
	*acc &= ~2UL;
	if (cls & VH_XOM) {
		*acc &= ~4UL;
		/* KVM's own sanity table calls execute-only reserved for a guest
		 * that is not nested, and warns */
		VCPU->arch.mmu->shadow_zero_check.bad_mt_xwr &= ~0x1010101010101010ULL;
	}
	return 0;
}

PROBE(handle_ept_violation)
{
	struct vh_vcpu *st = vh_st(VCPU);

	if (!st || !st->vcpu || passing(st, P_VIOL) || vh_guest_mode(VCPU) || !vh_viol_ours(st))
		return 0;
	GO(vh_ept_violation);
}

PROBE(handle_cr)
{
	struct vh_vcpu *st = vh_st(VCPU);

	/* MOV to CR3; exits only while the guard is on */
	if (!st || !st->vcpu || vh_guest_mode(VCPU) || (rd(EXIT_QUALIFICATION) & 0x3f) != 3)
		return 0;
	GO(vh_mov_cr3);
}

PROBE(kvm_set_cr3)
{
	struct vh_vcpu *st = vh_st(VCPU);

	if (!st || !st->vcpu || passing(st, P_CR3) || !READ_ONCE(st->vm->cr3_armed) || vh_guest_mode(VCPU))
		return 0;
	GO(vh_set_cr3);
}

PROBE(kvm_set_cr0)
{
	struct vh_vcpu *st = vh_st(VCPU);

	if (!st || !st->vcpu || passing(st, P_CR0) || !READ_ONCE(st->vm->cr3_armed) || vh_guest_mode(VCPU))
		return 0;
	GO(vh_set_cr0);
}

PROBE(kvm_set_cr4)
{
	struct vh_vcpu *st = vh_st(VCPU);

	if (!st || !st->vcpu || passing(st, P_CR4) || vh_guest_mode(VCPU) ||
	    !(READ_ONCE(st->vm->cr3_armed) || READ_ONCE(st->vm->ready)))
		return 0;
	GO(vh_set_cr4);
}

PROBE(vmx_update_exception_bitmap)
{
	struct vh_vcpu *st = vh_st(VCPU);

	if (st)
		st->exc_dirty = true;
	return 0;
}

/* VMFUNC with a number or an index that is not ours.  With nested=1 stock KVM warns
 * about it, and any process in the guest can do it. */
static int vh_vmfunc_ud(struct kvm_vcpu *vcpu)
{
	stock(kvm_queue_exception)(vcpu, X86_TRAP_UD);
	return 1;
}
PROBE(handle_vmfunc)
{
	struct vh_vcpu *st = vh_st(VCPU);

	if (!st || !st->on || vh_guest_mode(VCPU))
		return 0;
	GO(vh_vmfunc_ud);
}

PROBE(kvm_arch_vcpu_postcreate)
{
	struct vh_vcpu *st = vh_st(VCPU);

	if (!st || passing(st, P_CREATED))
		return 0;
	GO(vh_vcpu_added);
}

PROBE(kvm_arch_prepare_memory_region)
{
	struct vh_vm *vm = vh_find((struct kvm *)regs->di);

	if (!vm || vm->pass_mem || ((u32)regs->cx != KVM_MR_CREATE && (u32)regs->cx != KVM_MR_MOVE))
		return 0;
	GO(vh_prepare_region);
}

PROBE(vmx_get_nested_state_pages)
{
	struct vh_vcpu *st = vh_st(VCPU);

	if (!st || !READ_ONCE(st->want_sync))
		return 0;
	GO(vh_vcpu_sync);
}

/* KVM loads a root: list[0] has to follow, and a vCPU that was in view 1 has to
 * be put back there.  Both are done at kvm_entry. */
PROBE(vmx_load_mmu_pgd)
{
	struct vh_vcpu *st = vh_st(VCPU);

	if (st && st->on && !vh_guest_mode(VCPU)) {
		if (rd(EPT_POINTER) == st->armed)
			st->in_v1 = true;
		st->root_dirty = true;
	}
	return 0;
}

PROBE(vmx_enable_nmi_window)
{
	struct vh_vcpu *st = vh_st(VCPU);

	if (!st || !st->on || passing(st, P_NMIW) || vh_guest_mode(VCPU))
		return 0;
	GO(vh_enable_nmi_window);
}

PROBE(vmx_nmi_allowed)
{
	struct vh_vcpu *st = vh_st(VCPU);

	if (!st || !st->on || passing(st, P_NMIA) || !(regs->si & 1) || vh_guest_mode(VCPU))
		return 0;
	GO(vh_nmi_allowed);
}

PROBE(handle_exception_nmi)
{
	struct vh_vcpu *st = vh_st(VCPU);
	u32 i;

	if (!st || !st->vcpu || passing(st, P_EXC) || vh_guest_mode(VCPU))
		return 0;
	i = rd(VM_EXIT_INTR_INFO);
	if ((i & (INTR_INFO_INTR_TYPE_MASK | INTR_INFO_VALID_MASK)) !=
	    (INTR_TYPE_HARD_EXCEPTION | INTR_INFO_VALID_MASK))
		return 0;	/* includes INT1, which is the guest's own instruction */
	i &= INTR_INFO_VECTOR_MASK;
	/* KVM always takes #UD; there is one wherever the recorder's pages have filler */
	if (i == X86_TRAP_UD ? st->on :
	    st->exc_on && (i == X86_TRAP_GP || i == X86_TRAP_SS || i == VH_TRAP_CP || (i == X86_TRAP_PF && vmlog_pf_watch)))
		GO(vh_exception);
	if (i != X86_TRAP_DB)
		return 0;
	if (VCPU->guest_debug & (KVM_GUESTDBG_SINGLESTEP | KVM_GUESTDBG_USE_HW_BP))
		return 0;
	GO(vh_exception);
}

PROBE(kvm_vcpu_do_singlestep)
{
	struct vh_vcpu *st = vh_st(VCPU);

	if (!st || !st->on || passing(st, P_STEP) || vh_guest_mode(VCPU) || !READ_ONCE(vmlog_db_hide))
		return 0;
	GO(vh_singlestep);
}

#define CTXT_VCPU (*(struct kvm_vcpu **)regs->di)	/* x86_emulate_ctxt.vcpu, first member */
#define EMUL(bit) ({ struct vh_vcpu *_s = vh_st(CTXT_VCPU);			\
	!_s || !_s->vcpu || passing(_s, bit) || _s->emul ||			\
	!(_s->vm->npages || READ_ONCE(_s->vm->cr3_armed)); })
PROBE(emulator_write_emulated)   { if (EMUL(P_WEMU)) return 0; GO(vh_write_emulated); }
PROBE(emulator_cmpxchg_emulated) { if (EMUL(P_CMPX)) return 0; GO(vh_cmpxchg_emulated); }
PROBE(emulator_write_std)        { if (EMUL(P_WSTD)) return 0; GO(vh_write_std); }

PROBE(kvm_write_guest_virt_system)
{
	struct vh_vcpu *st = vh_st(VCPU);

	if (!st || !st->vcpu || passing(st, P_WSYS) || !(st->vm->npages || READ_ONCE(st->vm->cr3_armed)))
		return 0;
	GO(vh_write_sys);
}

PROBE(kvm_vcpu_write_guest)
{
	struct vh_vcpu *st = vh_st(VCPU);

	if (!st || !st->vcpu || passing(st, P_WGUEST))
		return 0;
	if (vh_window(st->vm, regs->si, regs->cx)) {
		vh_window_probe(st, regs->si);
		GO(vh_window_refuse);
	}
	if (!st->emul && !vh_area_cls(st->vm, regs->si, regs->cx ?: 1))
		return 0;
	GO(vh_write_guest);
}

/* (vcpu, gfn, data, offset, len): with nested VMX, KVM writes its copy of the guest's
 * VMCS back this way, to a page the guest named earlier */
PROBE(kvm_vcpu_write_guest_page)
{
	struct vh_vcpu *st = vh_st(VCPU);

	/* checked: kvm_vcpu_write_guest() may be built to come through here */
	if (!st || !st->vcpu || st->checked || !vh_cls(st->vm, regs->si))
		return 0;
	GO(vh_write_guest_page);
}

/* KVM's own walk through the guest's page tables, for the emulator: it reads each
 * entry, and sets accessed and dirty bits in it, through the host's mapping.  Only a
 * walk asks whether the page is writable. */
static bool walk_ours(struct vh_vcpu *st, gfn_t gfn)
{
	u32 c;

	if (!st || !st->vcpu)
		return false;
	if (vh_window(st->vm, gfn_to_gpa(gfn), PAGE_SIZE)) {
		vh_window_probe(st, gfn_to_gpa(gfn));
		return true;
	}
	c = vh_cls(st->vm, gfn);
	if (!c || vh_is_pt(c))
		return false;
	if (c & VH_XOM)
		vmlog_xom_emul_read++;
	return true;
}
PROBE(gfn_to_hva_memslot_prot)		/* (slot, gfn, writable) */
{
	struct kvm_vcpu *v = regs->dx ? stock(kvm_get_running_vcpu)() : NULL;

	if (!v || !walk_ours(vh_st(v), regs->si))
		return 0;
	GO(vh_walk_refuse);
}
PROBE(kvm_vcpu_gfn_to_hva_prot)		/* (vcpu, gfn, writable) */
{
	if (!regs->dx || !walk_ours(vh_st(VCPU), regs->si))
		return 0;
	GO(vh_walk_refuse);
}

PROBE(kvm_vcpu_read_guest)
{
	struct vh_vcpu *st = vh_st(VCPU);

	if (!st || !st->vcpu || passing(st, P_RGUEST))
		return 0;
	if (vh_window(st->vm, regs->si, regs->cx)) {
		vh_window_probe(st, regs->si);
		GO(vh_window_refuse);
	}
	if (!(vh_area_cls(st->vm, regs->si, regs->cx ?: 1) & VH_XOM))
		return 0;
	GO(vh_read_hidden);
}

/* (vcpu, gfn, data, offset, len): the operands of VMX instructions, segment and task
 * state, and the emulator's instruction fetch, come this way */
PROBE(kvm_vcpu_read_guest_page)
{
	struct vh_vcpu *st = vh_st(VCPU);

	if (!st || !st->vcpu)
		return 0;
	if (vh_window(st->vm, gfn_to_gpa(regs->si), PAGE_SIZE)) {
		vh_window_probe(st, gfn_to_gpa(regs->si));
		GO(vh_window_refuse);
	}
	if (!(vh_cls(st->vm, regs->si) & VH_XOM))
		return 0;
	GO(vh_read_hidden_page);
}

PROBE(kvm_vcpu_gfn_to_hva)
{
	struct vh_vcpu *st = vh_st(VCPU);

	if (!st || st->emul != 2)
		return 0;
	GO(vh_cmpxchg_hva);
}
int vh_cmpxchg_map(struct kvm_vcpu *vcpu, gfn_t gfn, void *map)
{
	return -EINVAL;
}
/* 5.15.0 to .57 map the page for an emulated exchange; it is then emulated as a write,
 * which is checked.  Every version maps pages a nested VMCS names, for KVM or the CPU
 * to write: none of ours. */
PROBE(kvm_vcpu_map)
{
	struct vh_vcpu *st = vh_st(VCPU);

	if (!st || !st->vcpu)
		return 0;
	if (vh_window(st->vm, gfn_to_gpa(regs->si), PAGE_SIZE)) {
		vh_window_probe(st, gfn_to_gpa(regs->si));
		GO(vh_cmpxchg_map);
	}
	if (st->emul != 2 && !vh_cls(st->vm, regs->si))
		return 0;
	GO(vh_cmpxchg_map);
}

/* KVM writing for the VM and not through a vCPU: the clock pairing call, PV EOI and the
 * other cached areas, the logs of a guest that is a hypervisor itself. */
static bool vm_write(struct kvm *kvm, gpa_t gpa, unsigned long n)
{
	struct vh_vm *vm = vh_find(kvm);
	struct kvm_vcpu *v;
	struct vh_vcpu *st;

	if (!vm || !(READ_ONCE(vm->npages) || READ_ONCE(vm->ready)))
		return false;
	v = stock(kvm_get_running_vcpu)();
	st = v && v->kvm == kvm ? vh_st(v) : NULL;
	if (!st)		/* a worker thread: refused here or not at all */
		return vh_vm_denied(vm, gpa, n);
	if (st->checked)
		return false;
	return READ_ONCE(vm->cr3_armed) || vh_window(vm, gpa, n) || vh_area_cls(vm, gpa, n ?: 1);
}
PROBE(kvm_write_guest)			/* (kvm, gpa, data, len) */
{
	if (!vm_write((struct kvm *)regs->di, regs->si, regs->cx))
		return 0;
	GO(vh_vm_write);
}
PROBE(kvm_write_guest_page)		/* (kvm, gfn, data, offset, len) */
{
	if (!vm_write((struct kvm *)regs->di, gfn_to_gpa(regs->si) + (int)regs->cx, (int)regs->r8))
		return 0;
	GO(vh_vm_write_page);
}
PROBE(kvm_write_guest_cached)		/* (kvm, cache, data, len) */
{
	if (!vm_write((struct kvm *)regs->di, ((struct gfn_to_hva_cache *)regs->si)->gpa, regs->cx))
		return 0;
	GO(vh_vm_write_cached);
}
PROBE(kvm_write_guest_offset_cached)	/* (kvm, cache, data, offset, len) */
{
	if (!vm_write((struct kvm *)regs->di,
		      ((struct gfn_to_hva_cache *)regs->si)->gpa + (u32)regs->cx, regs->r8))
		return 0;
	GO(vh_vm_write_offset);
}

/* Where a guest died, for whoever has to find out why. */
PROBE(handle_triple_fault)
{
	struct vh_vcpu *st = vh_st(VCPU);

	if (st && st->vcpu && !vh_guest_mode(VCPU))
		pr_warn_ratelimited("[KVM-VAC-TF] triple fault: vcpu %d rip 0x%llx cr3 0x%llx rsp 0x%llx view %d\n",
				    VCPU->vcpu_id, rd(GUEST_RIP), rd(GUEST_CR3), rd(GUEST_RSP),
				    st->on && rd(EPT_POINTER) == st->armed);
	return 0;
}

/* A guest that is a hypervisor itself can have KVM write to pages it names in ways that
 * pass none of the gates here (its page-modification log, its shadow VMCS).  While a
 * recorder is up it cannot become one.  VMXON has a fault handler in Linux, so loading
 * kvm_intel in the guest fails and nothing else happens. */
static int vh_vmxon_refused(struct kvm_vcpu *vcpu)
{
	pr_warn_ratelimited("vmlog_host: VMXON refused: a recorder is up in this guest\n");
	return vh_gp(vcpu);
}
PROBE(handle_vmxon)
{
	struct vh_vcpu *st = vh_st(VCPU);

	if (!st || !(READ_ONCE(st->vm->ready) || READ_ONCE(st->vm->npages)))
		return 0;
	GO(vh_vmxon_refused);
}

/* SMI and INIT do not ask for IF.  An SMI saves every register to guest memory, an INIT
 * drops the record that was being made. */
#if !VER(6, 2) || defined(CONFIG_KVM_SMM)
PROBE(vmx_smi_allowed)
{
	struct vh_vcpu *st = vh_st(VCPU);

	if (!st || !st->on || passing(st, P_SMI) || !(regs->si & 1) || vh_guest_mode(VCPU))
		return 0;
	GO(vh_smi_allowed);
}
#endif
PROBE(vmx_apic_init_signal_blocked)
{
	struct vh_vcpu *st = vh_st(VCPU);

	/* also asked from outside the run loop, where the VMCS may not be loaded */
	if (!st || !st->on || passing(st, P_INIT) || stock(kvm_get_running_vcpu)() != VCPU ||
	    vh_guest_mode(VCPU))
		return 0;
	GO(vh_init_blocked);
}

static int vh_set_msr_refuse(struct kvm_vcpu *vcpu, struct msr_data *m) { return 1; }
PROBE(vmx_set_msr)
{
	struct vh_vcpu *st = vh_st(VCPU);
	struct msr_data *m = (struct msr_data *)regs->si;
	bool deny;

	if (!st || !st->vcpu)
		return 0;
	deny = vh_set_msr_deny(st, m);
	if (unlikely(READ_ONCE(st->vm->pending)) && (deny || (m->index == MSR_LSTAR && m->data)))
		GO(vh_set_msr_pending);
	if (!deny)
		return 0;
	GO(vh_set_msr_refuse);
}

PROBE(vmx_get_msr)
{
	struct vh_vcpu *st = vh_st(VCPU);
	struct msr_data *m = (struct msr_data *)regs->si;

	if (!vmlog_guest_lbr || !st || !st->vcpu || !vh_is_lbr_msr(m->index) || m->host_initiated ||
	    passing(st, P_GETMSR))
		return 0;
	GO(vh_get_msr);
}

PROBE(kvm_arch_destroy_vm)
{
	if (!vh_find((struct kvm *)regs->di))
		return 0;
	GO(vh_destroy);
}

PROBE(kvm_arch_vcpu_ioctl_set_sregs)
{
	struct vh_vm *vm = vh_find(VCPU->kvm);

	if (!vm || !(vm->ready || vm->npages) || !leaves_pe(VCPU, ((struct kvm_sregs *)regs->si)->cr0))
		return 0;
	GO(vh_set_sregs);
}

PROBE(kvm_arch_vcpu_ioctl)
{
	struct vh_vcpu *st;

	if ((unsigned int)regs->si != KVM_SET_SREGS2)
		return 0;
	st = vh_st(((struct file *)regs->di)->private_data);
	if (!st || passing(st, P_IOCTL) || !(st->vm->ready || st->vm->npages))
		return 0;
	GO(vh_vcpu_ioctl);
}

struct hook {
	const char *mod, *name;
	int (*pre)(struct pt_regs *);
	unsigned long ip;
};
#define HOOK(mod, name) { #mod, #name, pre_##name }
/* in place as long as the module is: the calls, and what keeps the list of VMs right */
static struct hook always[] = {
	HOOK(kvm, kvm_emulate_hypercall),
	HOOK(kvm, kvm_arch_vcpu_postcreate),
	HOOK(kvm, kvm_arch_prepare_memory_region),
	HOOK(kvm, kvm_arch_destroy_vm),
};
/* in place while a VM has a recorder or a protected page */
static struct hook hooks[] = {
	HOOK(kvm, make_spte),
	HOOK(kvm, kvm_set_cr3),
	HOOK(kvm, kvm_vcpu_do_singlestep),
	HOOK(kvm, emulator_write_emulated),
	HOOK(kvm, emulator_cmpxchg_emulated),
	HOOK(kvm, emulator_write_std),
	HOOK(kvm, kvm_write_guest_virt_system),
	HOOK(kvm, kvm_vcpu_write_guest),
	HOOK(kvm, kvm_vcpu_read_guest),
	HOOK(kvm, kvm_vcpu_read_guest_page),
	HOOK(kvm, kvm_vcpu_gfn_to_hva),
#if VER(6, 12)
	{ "kvm", "__kvm_vcpu_map", pre_kvm_vcpu_map },
#else
	HOOK(kvm, kvm_vcpu_map),
#endif
	HOOK(kvm, kvm_vcpu_write_guest_page),
	HOOK(kvm, gfn_to_hva_memslot_prot),
	HOOK(kvm, kvm_vcpu_gfn_to_hva_prot),
#if !VER(6, 2) || defined(CONFIG_KVM_SMM)
	HOOK(kvm_intel, vmx_smi_allowed),
#endif
	HOOK(kvm_intel, vmx_apic_init_signal_blocked),
	{ "kvm_intel", VER(6, 1) ? "handle_vmxon" : "handle_vmon", pre_handle_vmxon },
	HOOK(kvm, kvm_set_cr0),
	HOOK(kvm, kvm_set_cr4),
	HOOK(kvm_intel, vmx_update_exception_bitmap),
	HOOK(kvm_intel, handle_vmfunc),
	HOOK(kvm, kvm_arch_vcpu_ioctl_set_sregs),
	HOOK(kvm, kvm_arch_vcpu_ioctl),
	HOOK(kvm_intel, handle_ept_violation),
	HOOK(kvm_intel, handle_cr),
	HOOK(kvm_intel, handle_exception_nmi),
	HOOK(kvm_intel, vmx_get_nested_state_pages),
	HOOK(kvm_intel, vmx_load_mmu_pgd),
	HOOK(kvm_intel, vmx_enable_nmi_window),
	HOOK(kvm_intel, vmx_nmi_allowed),
	HOOK(kvm_intel, vmx_set_msr),
	HOOK(kvm_intel, vmx_get_msr),
	HOOK(kvm, kvm_write_guest),
	HOOK(kvm, kvm_write_guest_page),
	HOOK(kvm, kvm_write_guest_cached),
	HOOK(kvm, kvm_write_guest_offset_cached),
	HOOK(kvm_intel, handle_triple_fault),
};

/* address of the ftrace call -> hook; open addressing, filled at load */
#define TAB_BITS 7
static struct { unsigned long ip; int (*pre)(struct pt_regs *); } tab[1 << TAB_BITS] __ro_after_init;

#ifndef CONFIG_DYNAMIC_FTRACE_WITH_ARGS
#error "needs a kernel with CONFIG_DYNAMIC_FTRACE_WITH_ARGS (any that can be live-patched)"
#endif
/* Registers as ftrace saves them for every x86 callback since 5.11: the six arguments, rax
 * and ip.  What we change is loaded back. */
static void notrace on_call(unsigned long ip, unsigned long parent, struct ftrace_ops *ops,
			    struct ftrace_regs *fregs)
{
	u32 i = hash_long(ip, TAB_BITS);

	while (tab[i].ip != ip) {
		if (!tab[i].ip)
			return;
		i = (i + 1) & ((1 << TAB_BITS) - 1);
	}
	preempt_disable_notrace();
	tab[i].pre((struct pt_regs *)fregs);
	preempt_enable_notrace();
}

#define OPS_FLAGS (FTRACE_OPS_FL_IPMODIFY | FTRACE_OPS_FL_PERMANENT)
static struct ftrace_ops ops_always = { .func = on_call, .flags = OPS_FLAGS };
static struct ftrace_ops ops_hooks = { .func = on_call, .flags = OPS_FLAGS };

static int __init find_hooks(struct ftrace_ops *ops, struct hook *h, int n)
{
	int r;
	u32 i;

	BUILD_BUG_ON((ARRAY_SIZE(always) + ARRAY_SIZE(hooks)) * 2 > ARRAY_SIZE(tab));
	for (; n--; h++) {
		if (!addr_of(h->mod, h->name, &h->ip))
			return -ENOENT;
		r = ftrace_set_filter_ip(ops, h->ip, 0, 0);
		if (r) {
			pr_err("vmlog_host: cannot hook %s: %d\n", h->name, r);
			return r;
		}
		for (i = hash_long(h->ip, TAB_BITS); tab[i].ip; )
			i = (i + 1) & ((1 << TAB_BITS) - 1);
		tab[i].pre = h->pre;
		tab[i].ip = h->ip;
	}
	return 0;
}

static int hook(struct ftrace_ops *ops)
{
	int r = register_ftrace_function(ops);

	if (r)
		pr_err("vmlog_host: the hooks were refused (%d): %s\n", r,
		       r == -EBUSY ? "kernel.ftrace_enabled is 0, or a live patch has one of these functions" :
				     "see the kernel log");
	return r;
}

/* --------------------------------------------------------- tracepoints ---- */
static struct tracepoint *tp_entry, *tp_exit;

/* "EPT-violation #VE", which a KVM built with KVM_INTEL_PROVE_VE (Ubuntu 6.11) turns on to
 * test itself.  With eptad=0 some CPUs raise it where they should not, and KVM warns. */
#define EXEC_EPT_VE	BIT(18)

/* Interrupts off, VMCS loaded, after everything KVM does to it on the way in. */
static void on_entry(void *d, struct kvm_vcpu *vcpu)
{
	struct vh_vcpu *st = vh_st(vcpu);
	u64 p, c;

	if (!st || !st->vcpu || vh_guest_mode(vcpu))
		return;
	if (smp_load_acquire(&st->vm->ready) && st->eptp1) {
		c = rd(SECONDARY_VM_EXEC_CONTROL);
		if (unlikely(!st->on || st->gen != READ_ONCE(st->vm->gen)))
			vh_arm_vcpu(st);
		if (unlikely((c & (SECONDARY_EXEC_ENABLE_VMFUNC | EXEC_EPT_VE)) != SECONDARY_EXEC_ENABLE_VMFUNC))
			wr(SECONDARY_VM_EXEC_CONTROL, (c | SECONDARY_EXEC_ENABLE_VMFUNC) & ~(u64)EXEC_EPT_VE);
		if (unlikely(st->moved)) {
			/* reset, or registers from a snapshot: the view follows from them */
			p = rd(EPT_POINTER);
			if (p != st->armed)
				WRITE_ONCE(st->list[0], p);
			wr(EPT_POINTER, vh_is_bounce(st->vm, rd(GUEST_CR3)) &&
			   stock(kvm_get_linear_rip)(vcpu) - st->vm->stub_gva - VMFUNC_STUB_ENTRY_END_OFF <
			   VMFUNC_RETURN_ANCHOR_OFF - VMFUNC_STUB_ENTRY_END_OFF ? st->armed : st->list[0]);
			st->moved = st->root_dirty = st->in_v1 = false;
		} else if (unlikely(st->root_dirty)) {
			p = rd(EPT_POINTER);
			if (p != st->armed) {
				WRITE_ONCE(st->list[0], p);
				if (st->in_v1)
					wr(EPT_POINTER, st->armed);
			}
			st->root_dirty = st->in_v1 = false;
		}
	} else if (unlikely(st->on)) {
		vh_disarm_vcpu(st);
	}
	/* No kernel gets to 64-bit user code before it has set LSTAR: this one never will, and
	 * until it is dropped its CR3 loads are not checked.  Where sleeping is allowed. */
	if (unlikely(READ_ONCE(st->vm->pending)) && !st->late &&
	    ((rd(GUEST_SS_AR_BYTES) >> 5) & 3) == 3 && (vcpu->arch.efer & EFER_LMA)) {
		st->late = true;
		WRITE_ONCE(st->want_sync, true);
		kvm_make_request(KVM_REQ_GET_NESTED_STATE_PAGES, vcpu);
	}
	if (unlikely(READ_ONCE(st->vm->closing)))
		WRITE_ONCE(st->cross, st->on && (rd(EPT_POINTER) == st->armed ||
					 vh_is_bounce(st->vm, rd(GUEST_CR3)) ||
					 /* or past the stub's first byte, not there yet */
					 stock(kvm_get_linear_rip)(vcpu) - st->vm->stub_gva - 1 <
					 VMFUNC_RETURN_ANCHOR_OFF + 15) ? 2 : 3);
	vh_cr3_enter(st);
	if (unlikely(st->exc_dirty || st->exc_on != !!READ_ONCE(st->vm->npages)))
		vh_exc_enter(st);
	if (unlikely(vmlog_guest_lbr))
		vh_lbr_enter(st);
}

/* A load that hit a target slot never exited, so this is where the root a vCPU is
 * on becomes known; it has to be written before the vCPU counts as out of guest
 * mode, which is what a release waits for. */
static void on_exit(void *d, unsigned long a, unsigned long b, unsigned long c)
{
	/* (vcpu, isa), before 5.16 (reason, vcpu, isa): the one that is a pointer */
	struct kvm_vcpu *vcpu = (void *)((long)a < 0 ? a : b);
	struct vh_vcpu *st = vh_st(vcpu);
	unsigned long cr3;

	if (!st || !READ_ONCE(st->vm->cr3_armed) || vh_guest_mode(vcpu))
		return;
	cr3 = rd(GUEST_CR3);
	WRITE_ONCE(st->pub, cr3);
	WRITE_ONCE(st->pub_prev, cr3);
}

static void tp_look(struct tracepoint *t, void *d)
{
	if (!strcmp(t->name, "kvm_entry"))
		tp_entry = t;
	if (!strcmp(t->name, "kvm_exit"))
		tp_exit = t;
}
static int tp_mod(struct notifier_block *n, unsigned long act, void *d)
{
	struct tp_module *m = d;
	int i;

	for (i = 0; act == MODULE_STATE_COMING && i < m->mod->num_tracepoints; i++)
		tp_look(tracepoint_ptr_deref(&m->mod->tracepoints_ptrs[i]), NULL);
	return 0;
}
static struct notifier_block tp_nb = { .notifier_call = tp_mod };

/* first VM with a recorder, none any more; vmtab_lock held */
static int hooks_on(void)
{
	int r;

	r = tracepoint_probe_register(tp_entry, on_entry, NULL);
	if (r)
		return r;
	r = tracepoint_probe_register(tp_exit, on_exit, NULL);
	if (r)
		goto e_entry;
	r = hook(&ops_hooks);
	if (r)
		goto e_exit;
	hooked = true;
	return 0;
e_exit:
	tracepoint_probe_unregister(tp_exit, on_exit, NULL);
e_entry:
	tracepoint_probe_unregister(tp_entry, on_entry, NULL);
	tracepoint_synchronize_unregister();
	return r;
}

static void hooks_off(void)
{
	if (unregister_ftrace_function(&ops_hooks)) {
		/* ftrace has shut itself down after an error of its own.  The hooks go on
		 * working, but they cannot be taken out: neither can this module, then. */
		pr_err_once("vmlog_host: ftrace is out of order on this host; the hooks stay until it reboots\n");
		return;
	}
	tracepoint_probe_unregister(tp_exit, on_exit, NULL);
	tracepoint_probe_unregister(tp_entry, on_entry, NULL);
	tracepoint_synchronize_unregister();
	hooked = false;
}

/* ------------------------------------------------------ load and unload ---- */
static bool param_on(const char *path)
{
	struct file *f = filp_open(path, O_RDONLY, 0);
	loff_t pos = 0;
	char c = 'N';

	if (IS_ERR(f))
		return false;
	kernel_read(f, &c, 1, &pos);
	fput(f);
	return c == 'Y' || c == '1';
}

static bool vmexit_calls;	/* VMCALL 200 is answered */

static int show(struct seq_file *m, void *v)
{
	struct vh_vm *vm;
	int b;

	mutex_lock(&vmtab_lock);
	seq_printf(m, "vms %d, cr3 target slots %d, nested %d, hooks %s, vm-exit baseline %s\n",
		   nvms, vh_cr3_targets, vh_nested, hooked ? "in place" : "idle", vmexit_calls ? "yes" : "no");
	hash_for_each(vmtab, b, vm, node)
		seq_printf(m, "slot %d ready %d vcpus %d pages %d cr3_guard %d roots %u front_end %s%s\n",
			   vm->slot, vm->ready, vm->nv, vm->npages, vm->cr3_armed, vm->cr3_nroots,
			   vm->nonce[0] ? "ebpf" : "module", vm->pending ? " (reset under way)" : "");
	mutex_unlock(&vmtab_lock);
	return 0;
}

/* the distributions' defaults for kvm_intel, which VMLog-E is content with */
static bool allow_weak_kvm;
module_param(allow_weak_kvm, bool, 0444);

static struct file *pin;	/* /dev/kvm open: neither KVM module can go away */

static int msr(u32 i, u64 *v)
{
	u32 lo, hi;		/* the one spelling every version has */
	int r = rdmsr_safe(i, &lo, &hi);

	*v = ((u64)hi << 32) | lo;
	return r;
}

static int __init vh_init(void)
{
	u64 misc, c2, ept;
	int r;

	if (!boot_cpu_has(X86_FEATURE_VMX) || msr(MSR_IA32_VMX_PROCBASED_CTLS2, &c2) ||
	    msr(MSR_IA32_VMX_EPT_VPID_CAP, &ept) || msr(MSR_IA32_VMX_MISC, &misc))
		return -ENODEV;
	if (!(c2 & ((u64)SECONDARY_EXEC_ENABLE_VMFUNC << 32)) || !(ept & VMX_EPT_EXECUTE_ONLY_BIT)) {
		pr_err("vmlog_host: this CPU has no VMFUNC or no execute-only EPT\n");
		return -ENODEV;
	}
	vh_cr3_targets = (misc >> 16) & 0x1ff;
	pin = filp_open("/dev/kvm", O_RDWR, 0);
	if (IS_ERR(pin)) {
		pr_err("vmlog_host: load kvm_intel first\n");
		return PTR_ERR(pin);
	}
	vh_nested = param_on("/sys/module/kvm_intel/parameters/nested");
	if (vh_nested || param_on("/sys/module/kvm_intel/parameters/eptad")) {
		if (!allow_weak_kvm) {
			pr_err("vmlog_host: kvm_intel has eptad=1 or nested=1, and VMLog would run without its page-table protection.  Load it with eptad=0 nested=0 (src/host/README.md), or this module with allow_weak_kvm=1 if only VMLog-E is used\n");
			fput(pin);
			return -EINVAL;
		}
		pr_warn("vmlog_host: kvm_intel has eptad=1 or nested=1: enough for VMLog-E, not for VMLog's page-table protection\n");
	}
	if (param_on("/sys/module/kvm_intel/parameters/pt_mode")) {
		pr_err("vmlog_host: kvm_intel pt_mode=1 lets a guest trace every branch into its own memory, the hidden ones included\n");
		fput(pin);
		return -EOPNOTSUPP;
	}
	r = resolve();
	if (r)
		goto e_pin;
	for_each_kernel_tracepoint(tp_look, NULL);
	register_tracepoint_module_notifier(&tp_nb);
	unregister_tracepoint_module_notifier(&tp_nb);
	r = -ENOENT;
	if (!tp_entry || !tp_exit)
		goto e_pin;
	r = vh_isolate_init();
	if (r)
		goto e_pin;
	r = find_hooks(&ops_always, always, ARRAY_SIZE(always)) ?:
	    find_hooks(&ops_hooks, hooks, ARRAY_SIZE(hooks)) ?: hook(&ops_always);
	if (r)
		goto e_iso;
	vmexit_calls = vh_vmexit_init();
	proc_create_single("vmlog_host", 0400, NULL, show);
	pr_info("vmlog_host: ready beside the stock KVM (%zu hooks, %zu more once a VM asks)\n",
		ARRAY_SIZE(always), ARRAY_SIZE(hooks));
	return 0;
e_iso:
	ftrace_set_filter(&ops_always, NULL, 0, 1);	/* frees the lists */
	ftrace_set_filter(&ops_hooks, NULL, 0, 1);
	vh_isolate_exit();
e_pin:
	fput(pin);
	return r;
}

static void __exit vh_exit(void)
{
	/* no VM is known any more: each holds a reference on this module */
	remove_proc_entry("vmlog_host", NULL);
	vh_vmexit_exit();
	cancel_delayed_work_sync(&idle_work);
	mutex_lock(&vmtab_lock);
	if (hooked)
		hooks_off();
	mutex_unlock(&vmtab_lock);
	while (hooked || unregister_ftrace_function(&ops_always)) {
		/* see hooks_off(): going on would leave KVM calling into freed memory */
		pr_err_once("vmlog_host: cannot be unloaded before a reboot\n");
		schedule_timeout_uninterruptible(MAX_SCHEDULE_TIMEOUT);
	}
	synchronize_rcu_tasks();
	rcu_barrier();
	ftrace_set_filter(&ops_always, NULL, 0, 1);
	ftrace_set_filter(&ops_hooks, NULL, 0, 1);
	vh_isolate_exit();
	fput(pin);
}

module_init(vh_init);
module_exit(vh_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("VMLog host side beside an unmodified KVM");
MODULE_SOFTDEP("pre: kvm_intel");
