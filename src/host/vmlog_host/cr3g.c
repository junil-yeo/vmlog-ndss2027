// SPDX-License-Identifier: GPL-2.0
/*
 * cr3g.c -- the CR3 guard.
 *
 * Stage 2 of the page-table defence.  Defensive only: it refuses
 * guest instructions, it never changes what the guest's tables say.
 *
 * Stage 1 (VMLOG_PT_FLAG) locks the entries below the top level on the walk to
 * every hook site and XOM page.  The top-level entry cannot be locked the same
 * way -- there is one per address space, and a kernel-level attacker can simply
 * build a new root -- so without this a root whose entry for the kernel image
 * names a private copy of the lower tables sidesteps stage 1 entirely.
 *
 * Rule enforced here, for the one top-level index the guest registered
 * (cr3_idx; 511 covers the kernel image and the module area):
 *
 *     every root a vCPU runs on has, at that index, a present entry naming one
 *     of the registered tables (the kernel's, or the PTI user copy), and that
 *     entry cannot be written while the root can be in use.
 *
 * Mechanism.  CR3-load exiting is on; a load exits unless its value is in the
 * vCPU's CR3-target list (at most four values).
 *
 *   load of an unknown root   lock the root page (write-track), then read the
 *                             entry, then decide.  In that order: a store that
 *                             lands after the read is one the lock already sees.
 *   root passes               state VERIFIED; its 8-byte entry is an exact range
 *                             on a PT-class page (other stores to the page are
 *                             emulated, the walker's A/D updates are serviced);
 *                             the value goes into a target slot.
 *   root fails                the load is refused with #GP and counted.
 *   the crossing's bounce CR3 exempt by exact value.  The exemption is only as
 *                             good as the bounce tables, so those four pages are
 *                             locked whole while the guard is armed.
 *
 * Release.  A top-level page is freed and reused by the guest without telling
 * anyone, so a locked root has to be let go when the guest writes to it for
 * some other purpose -- and letting go is the dangerous step.  A value sitting
 * in any vCPU's target list is loaded with no exit and hence no check, so:
 *
 *   1. mark the root REVOKING           new loads of it wait for the outcome
 *   2. bump cr3_epoch, force every     each vCPU empties its target list
 *      vCPU out of guest mode           before it executes another instruction
 *   3. if any vCPU is running on it     refuse: the store is denied, the root
 *                                       stays locked
 *   4. otherwise delete it from the     only now is the page writable; the
 *      table, then drop the lock        next load of it is checked from scratch
 *
 * "Running on it" is answered from pub, which each vCPU publishes at every
 * VM exit (exact: nothing changes CR3 outside the guest except the load path
 * below, which publishes under cr3_lock before it lets the value through).
 *
 * Not covered: 5-level paging and a guest that can use VMX, both refused at
 * arming, and CR3 set from userspace (KVM_SET_SREGS), the host's own doing.
 *
 * How it is done from outside KVM:
 *   - The control bit is written into the VMCS at the kvm_entry tracepoint and
 *     never into KVM's software copy of the controls.  KVM drops it whenever it
 *     rewrites the field, always before that tracepoint.  Leaving the copy alone
 *     also makes stock vmx_cache_reg() read CR3 back from the VMCS by itself.
 *   - Once a load is approved and its value is in the target list, the
 *     instruction simply runs again and is not exited on.  KVM's own CR3
 *     emulation is used only where the CPU offers no target slots.
 *   - A vCPU that is already on some root when the guard is armed is checked
 *     from the request KVM handles first on the way into the guest
 *     (vmx_get_nested_state_pages), which is sleepable.
 */
#include "vh.h"

#define ADDR		0x000ffffffffff000ULL
#define RSVD		0x7ff0000000000000ULL
#define MAX_ROOTS	2048
#define NOFLUSH		BIT_ULL(63)

enum { PENDING, VERIFIED, REVOKING };

struct root {
	struct hlist_node node;
	struct list_head reap;
	gpa_t gpa;
	u8 state;
	bool fixed;		/* bounce table page: locked whole, never released */
};

static bool vmlog_cr3_protect = true;
module_param(vmlog_cr3_protect, bool, 0644);
static bool vmlog_cr3_reexec = true;
module_param(vmlog_cr3_reexec, bool, 0644);
#define CNT(name, mode) static unsigned long name; module_param(name, ulong, mode)
CNT(vmlog_cr3g_roots, 0444);
CNT(vmlog_cr3g_verified, 0644);
CNT(vmlog_cr3g_denied, 0644);
CNT(vmlog_cr3g_write_denied, 0644);
CNT(vmlog_cr3g_released, 0644);
CNT(vmlog_cr3g_release_refused, 0644);
CNT(vmlog_cr3g_cur_invalid, 0644);
/* counted at every such exit of every vCPU: one per CPU.  Writable: 0 resets it. */
static DEFINE_PER_CPU(unsigned long, cr3_exits);
static int cr3_exits_get(char *buf, const struct kernel_param *kp)
{
	unsigned long n = 0;
	int c;

	for_each_possible_cpu(c)
		n += per_cpu(cr3_exits, c);
	return sprintf(buf, "%lu\n", n);
}
static int cr3_exits_set(const char *val, const struct kernel_param *kp)
{
	unsigned long n;
	int c, r = kstrtoul(val, 0, &n);

	for_each_possible_cpu(c)
		if (!r)
			per_cpu(cr3_exits, c) = 0;
	return r;
}
static const struct kernel_param_ops cr3_exits_ops = { .get = cr3_exits_get, .set = cr3_exits_set };
module_param_cb(vmlog_cr3_exits, &cr3_exits_ops, NULL, 0644);

static struct root *find(struct vh_vm *vm, gpa_t page)
{
	struct root *r;

	hash_for_each_possible(vm->roots, r, node, page >> PAGE_SHIFT)
		if (r->gpa == page)
			return r;
	return NULL;
}

static bool entry_allowed(struct vh_vm *vm, u64 e)
{
	int i;

	if (!(e & _PAGE_PRESENT) || (e & _PAGE_PSE))
		return false;
	for (i = 0; i < vm->cr3_nallowed; i++)
		if ((e & ADDR) == vm->cr3_allowed[i])
			return true;
	return false;
}

static bool vcpu_on(struct vh_vcpu *x, gpa_t page)
{
	return (READ_ONCE(x->pub) & ADDR) == page || (READ_ONCE(x->pub_prev) & ADDR) == page;
}

static void publish(struct vh_vcpu *st, unsigned long val)
{
	st->pub_prev = st->pub;
	WRITE_ONCE(st->pub, val);
}

/* A vCPU nobody runs, and that has yet to look at its root: it does so before its next
 * guest instruction, and waits for cr3_mutex there.  QEMU keeps the vCPU of a CPU that was
 * unplugged like that for good, so waiting for it would never end. */
static bool parked(struct vh_vcpu *x)
{
	return READ_ONCE(x->want_sync) && !mutex_is_locked(&x->vcpu->mutex);
}

/* Let go of one locked root, or (page == 0) of every root nobody is on.
 * cr3_mutex held.  The order of the steps is the point; see Release above. */
static int revoke(struct vh_vm *vm, gpa_t page, bool *busy)
{
	struct root *r, *t;
	LIST_HEAD(reap);
	int i, bkt, n = 0, gen = vm->cr3_gen;

	if (busy)
		*busy = false;
	for (i = 0; i < vm->nv; i++)
		if (READ_ONCE(vm->v[i].gen_seen) != gen &&
		    READ_ONCE(vm->v[i].vcpu->arch.mp_state) != KVM_MP_STATE_UNINITIALIZED &&
		    !parked(&vm->v[i])) {
			/* halted since before it was asked, by a snapshot: see check_all() */
			if (READ_ONCE(vm->v[i].vcpu->arch.mp_state) == KVM_MP_STATE_HALTED) {
				vm->v[i].vcpu->arch.pv.pv_unhalted = true;
				stock(kvm_vcpu_wake_up)(vm->v[i].vcpu);
			}
			if (busy)
				*busy = true;
			return 0;
		}

	/* 1. no new approvals */
	spin_lock(&vm->cr3_lock);
	if (page) {
		r = find(vm, page);
		if (r && !r->fixed && r->state == VERIFIED) {
			r->state = REVOKING;
			list_add(&r->reap, &reap);
		}
	} else {
		hash_for_each(vm->roots, bkt, r, node)
			if (!r->fixed && r->state == VERIFIED) {
				r->state = REVOKING;
				list_add(&r->reap, &reap);
			}
	}
	spin_unlock(&vm->cr3_lock);
	if (list_empty(&reap))
		return 0;

	/* 2. every vCPU drops its target slots before its next instruction */
	atomic_inc(&vm->cr3_epoch);
	stock(kvm_make_all_cpus_request)(vm->kvm, KVM_REQ_OUTSIDE_GUEST_MODE);

	/* 3. keep what is in use, delete the rest */
	spin_lock(&vm->cr3_lock);
	list_for_each_entry_safe(r, t, &reap, reap) {
		bool cur = false;

		for (i = 0; i < vm->nv && !cur; i++)
			cur = vcpu_on(&vm->v[i], r->gpa);
		if (cur) {
			r->state = VERIFIED;
			list_del(&r->reap);
			vmlog_cr3g_release_refused++;
		} else {
			hash_del(&r->node);
			vm->cr3_nroots--;
			vmlog_cr3g_roots--;
		}
	}
	spin_unlock(&vm->cr3_lock);

	/* 4. only then make the pages writable again */
	list_for_each_entry_safe(r, t, &reap, reap) {
		vh_page_del(vm, gpa_to_gfn(r->gpa), VH_ROOT);
		kfree(r);
		vmlog_cr3g_released++;
		n++;
	}
	return n;
}

static bool wait_emulated_stores(struct vh_vcpu *st)
{
	unsigned long deadline = jiffies + msecs_to_jiffies(200);
	struct vh_vm *vm = st->vm;
	int i;

	for (i = 0; i < vm->nv; i++) {
		if (&vm->v[i] == st)
			continue;
		while (READ_ONCE(vm->v[i].emul_wr)) {
			if (time_after(jiffies, deadline))
				return false;
			cond_resched();
			cpu_relax();
		}
	}
	return true;
}

/* Check the root in val and lock it if it passes.  May sleep. */
static bool validate(struct vh_vcpu *st, unsigned long val)
{
	struct vh_vm *vm = st->vm;
	gpa_t root = val & ADDR;
	struct root *r, *nr;
	bool ok = false;
	u64 e;

	nr = kzalloc(sizeof(*nr), GFP_KERNEL_ACCOUNT);
	if (!nr)
		return false;
	mutex_lock(&vm->cr3_mutex);
	if (!vm->cr3_armed) {
		ok = true;
		goto out_free;
	}
	spin_lock(&vm->cr3_lock);
	r = find(vm, root);
	if (r) {
		ok = r->state == VERIFIED && !r->fixed;
		if (ok)
			publish(st, val);
		spin_unlock(&vm->cr3_lock);
		goto out_free;
	}
	if (vm->cr3_nroots >= MAX_ROOTS) {
		spin_unlock(&vm->cr3_lock);
		revoke(vm, 0, NULL);
		spin_lock(&vm->cr3_lock);
		if (vm->cr3_nroots >= MAX_ROOTS) {
			spin_unlock(&vm->cr3_lock);
			pr_warn_ratelimited("[VMLOG-CR3] root table full (%u); root 0x%llx not approved\n",
					    vm->cr3_nroots, root);
			goto out_free;
		}
	}
	nr->gpa = root;
	nr->state = PENDING;
	hash_add(vm->roots, &nr->node, root >> PAGE_SHIFT);
	vm->cr3_nroots++;
	vmlog_cr3g_roots++;
	spin_unlock(&vm->cr3_lock);
	smp_mb();	/* pairs with the gate: entry visible before emul_wr is read */

	/* Lock first, then read, then decide. */
	if (vh_page_add(vm, gpa_to_gfn(root), VH_ROOT))
		goto drop;
	/* Hidden bytes are no page table; and reading them would, while a reset is open,
	 * drop everything, which needs cr3_mutex. */
	if (vh_cls(vm, gpa_to_gfn(root)) & VH_XOM)
		goto untrack;
	if (!wait_emulated_stores(st))
		goto untrack;
	if (stock(kvm_vcpu_read_guest)(st->vcpu, root + vm->cr3_idx * sizeof(u64), &e, sizeof(e)) ||
	    !entry_allowed(vm, e))
		goto untrack;
	/* KVM writes some areas for the guest past every lock.  The class set above and
	 * the areas vh_set_msr_deny() publishes are each written before the other is
	 * read, so one of the two sides sees a clash. */
	if (vh_pv_target_in(vm, gpa_to_gfn(root)))
		goto untrack;

	spin_lock(&vm->cr3_lock);
	nr->state = VERIFIED;
	publish(st, val);
	spin_unlock(&vm->cr3_lock);
	vmlog_cr3g_verified++;
	mutex_unlock(&vm->cr3_mutex);
	return true;

untrack:
	vh_page_del(vm, gpa_to_gfn(root), VH_ROOT);
drop:
	spin_lock(&vm->cr3_lock);
	hash_del(&nr->node);
	vm->cr3_nroots--;
	vmlog_cr3g_roots--;
	spin_unlock(&vm->cr3_lock);
out_free:
	mutex_unlock(&vm->cr3_mutex);
	kfree(nr);
	return ok;
}

/* CR3_TARGET_COUNT is the number of slots filled since the last purge, never a
 * constant: a purge zeroes the count and leaves the values in the VMCS, and one
 * of them may be the root whose release caused the purge. */
static void slot_install(struct vh_vcpu *st, unsigned long val, bool bounce)
{
	unsigned int slot, lo, max = min(vh_cr3_targets, 4);

	if (!st->cr3_on || !max)
		return;
	if (bounce) {
		st->bounce_seen = true;
		slot = 0;
		if (!st->nslots)
			st->nslots = 1;
	} else if (st->nslots < max) {
		slot = st->nslots++;
	} else {
		lo = st->bounce_seen && max > 1;
		slot = lo + (st->next_slot++ % (max - lo));
	}
	wr(CR3_TARGET_VALUE0 + 2 * slot, val);
	wr(CR3_TARGET_COUNT, st->nslots);
}

/* Before any guest-initiated CR3 load takes effect.  Returns 1 to refuse. */
int vh_cr3_load(struct vh_vcpu *st, unsigned long val)
{
	struct vh_vm *vm = st->vm;
	struct root *r;
	bool ok = false;

	st->loose = false;
	if (!READ_ONCE(vm->cr3_armed))
		return 0;
	if (vh_is_bounce(vm, val)) {
		spin_lock(&vm->cr3_lock);
		publish(st, val);
		spin_unlock(&vm->cr3_lock);
		slot_install(st, val, true);
		return 0;
	}
	/* No kernel has tables in the watched window: looking there counts, and what is there
	 * makes no difference.
	 * Bits no legal CR3 has: KVM would refuse the value further down, after it
	 * had been published as this vCPU's root. */
	if (vh_window(vm, val & ADDR, PAGE_SIZE) && !READ_ONCE(vm->pending)) {
		vh_window_probe(st, val & ADDR);
	} else if (!(val & RSVD) && (!(val & NOFLUSH) || (rd(GUEST_CR4) & X86_CR4_PCIDE))) {
		spin_lock(&vm->cr3_lock);
		r = find(vm, val & ADDR);
		if (r && r->state == VERIFIED && !r->fixed) {
			publish(st, val);
			ok = true;
		}
		spin_unlock(&vm->cr3_lock);
		if (!ok)
			ok = validate(st, val);
	}
	if (ok) {
		slot_install(st, val, false);
		return 0;
	}
	/* After a reset the firmware's or another kernel's own tables.  Nobody calls it the
	 * same kernel while a vCPU is on such a root: vh_cr3_good(), vh_vcpu_sync(). */
	if (READ_ONCE(vm->pending)) {
		spin_lock(&vm->cr3_lock);
		publish(st, val);
		spin_unlock(&vm->cr3_lock);
		st->loose = true;
		return 0;
	}
	vmlog_cr3g_denied++;
	pr_warn_ratelimited("[VMLOG-CR3] load REFUSED cr3=0x%lx rip=0x%llx vcpu=%d (root not approved: reserved bits, entry %u not an allowed table, or check incomplete; GP injected)\n",
			    val, rd(GUEST_RIP), st->vcpu->vcpu_id, vm->cr3_idx);
	return 1;
}

/* MOV to CR3 that exited.  Stock handle_cr() warns here, because with
 * unrestricted guest KVM never asks for this exit. */
int vh_mov_cr3(struct kvm_vcpu *vcpu)
{
	struct vh_vcpu *st = vh_st(vcpu);
	int r = (rd(EXIT_QUALIFICATION) >> 8) & 15;
	unsigned long val = r == 4 ? rd(GUEST_RSP) : vcpu->arch.regs[r];

	this_cpu_inc(cr3_exits);
	/* the crossing's own load, on a vCPU that lost PCID: natively a #GP inside the
	 * stub with the hidden base in a register */
	if (READ_ONCE(vmlog_probe_pause) && vh_is_bounce(st->vm, val) && !(rd(GUEST_CR4) & X86_CR4_PCIDE))
		return vh_stop(vcpu, "crossing without PCID");
	if (vh_cr3_load(st, val)) {
		if (READ_ONCE(vmlog_probe_pause) && st->vm->npages && vh_in_recorder(st))
			return vh_stop(vcpu, "a CR3 load refused inside the recorder");
		return stock(kvm_complete_insn_gp)(vcpu, 1);
	}
	/* approved and in the target list: run the instruction again, natively */
	if (vmlog_cr3_reexec && st->cr3_on && st->nslots && !st->loose)
		return 1;
	pass_to(st, P_CR3);
	r = stock(kvm_set_cr3)(vcpu, val);
	clear_bit(P_CR3, &st->pass);
	return stock(kvm_complete_insn_gp)(vcpu, r);
}

/* The other ways into kvm_set_cr3(): the emulator, RSM, task switches. */
int vh_set_cr3(struct kvm_vcpu *vcpu, unsigned long val)
{
	struct vh_vcpu *st = vh_st(vcpu);
	int r;

	if (vh_cr3_load(st, val))
		return 1;
	pass_to(st, P_CR3);
	r = stock(kvm_set_cr3)(vcpu, val);
	clear_bit(P_CR3, &st->pass);
	return r;
}

/* Paging can also be turned on over a CR3 that was never loaded: INIT leaves 0 there,
 * and page 0 is ordinary memory.  The root is checked at that point too. */
int vh_set_cr0(struct kvm_vcpu *vcpu, unsigned long val)
{
	struct vh_vcpu *st = vh_st(vcpu);
	unsigned long cr3;
	int r;

	if (READ_ONCE(st->vm->cr3_armed) && (val & X86_CR0_PG) && !(rd(GUEST_CR0) & X86_CR0_PG)) {
		cr3 = vh_guest_cr3(vcpu);
		if (vh_cr3_load(st, cr3))
			return 1;
	}
	pass_to(st, P_CR0);
	r = stock(kvm_set_cr0)(vcpu, val);
	clear_bit(P_CR0, &st->pass);
	return r;
}

/* Without PCID the crossing's CR3 write faults inside the stub.  Once pages are listed
 * that stops the VM (vh_mov_cr3(), vh_exception()), so a kernel on its way out -- kexec,
 * a crash dump -- may clear it; before, it is refused.  A fifth level would shift what
 * the guarded entry means. */
int vh_set_cr4(struct kvm_vcpu *vcpu, unsigned long val)
{
	struct vh_vcpu *st = vh_st(vcpu);
	unsigned long old = rd(GUEST_CR4);
	int r;

	if (!READ_ONCE(st->vm->pending) &&
	    ((READ_ONCE(st->vm->ready) && !READ_ONCE(st->vm->npages) && (old & ~val & X86_CR4_PCIDE)) ||
	     (READ_ONCE(st->vm->cr3_armed) && (val & ~old & X86_CR4_LA57)))) {
		pr_warn_ratelimited("[VMLOG-CR3] CR4 change refused: 0x%lx -> 0x%lx (vcpu %d)\n",
				    old, val, vcpu->vcpu_id);
		return 1;
	}
	pass_to(st, P_CR4);
	r = stock(kvm_set_cr4)(vcpu, val);
	clear_bit(P_CR4, &st->pass);
	return r;
}

/*
 * A guest store [gpa, gpa+len) aimed at a page under the guard's lock.
 *
 *   emul = false  from the EPT-violation handler (the store has not happened;
 *                 gpa is the faulting address, len 1)
 *   emul = true   from the emulated-write gate, for the exact bytes about to be
 *                 written
 *
 * A store that misses the guarded entry is an ordinary top-level update and is
 * allowed (emulated, the page stays locked) when it comes from the address
 * space itself.  Anything else -- a store to the guarded entry, or a store from
 * some other address space -- means the page is most likely no longer a
 * top-level table, so the root is released if no vCPU is on it.  If one is, the
 * guarded entry stays denied.
 */
int vh_cr3_guest_write(struct vh_vcpu *st, gpa_t gpa, unsigned int len, bool emul)
{
	struct vh_vm *vm = st->vm;
	gpa_t page = gpa & PAGE_MASK, slot = page + vm->cr3_idx * sizeof(u64);
	bool released = false, hit = true, self, fixed = false, busy;
	struct root *r;
	int tries, state, n;

	if (!READ_ONCE(vm->cr3_armed))
		return CR3G_W_NOT_OURS;
	for (tries = 0; tries < 8; tries++) {
		if (emul) {
			WRITE_ONCE(st->emul_wr, 1);
			smp_mb();	/* pairs with validate() */
		}
		spin_lock(&vm->cr3_lock);
		r = find(vm, page);
		state = r ? r->state : -1;
		fixed = r && r->fixed;
		spin_unlock(&vm->cr3_lock);

		if (!r)
			return released ? CR3G_W_RELEASED : CR3G_W_NOT_OURS;
		if (fixed)
			break;
		hit = gpa < slot + sizeof(u64) && gpa + len > slot;
		self = ((rd(GUEST_CR3) & ADDR) | PAGE_SIZE) == (page | PAGE_SIZE);
		if (state == VERIFIED && !hit && self)
			return CR3G_W_ALLOW;

		/* below may sleep; we are not "about to commit" */
		if (emul)
			WRITE_ONCE(st->emul_wr, 0);
		mutex_lock(&vm->cr3_mutex);
		n = revoke(vm, page, &busy);
		mutex_unlock(&vm->cr3_mutex);
		if (n) {
			released = true;
			continue;
		}
		if (state != VERIFIED)
			continue;
		if (!hit)
			return CR3G_W_ALLOW;
		if (busy && !emul)
			return CR3G_W_RETRY;
		break;
	}
	if (emul)
		WRITE_ONCE(st->emul_wr, 0);
	if (!fixed && !hit)
		return CR3G_W_ALLOW;
	vmlog_cr3g_write_denied++;
	pr_warn_ratelimited("[VMLOG-CR3] store REFUSED gpa=0x%llx rip=0x%llx vcpu=%d (%s; GP injected)\n",
			    gpa, rd(GUEST_RIP), st->vcpu->vcpu_id,
			    fixed ? "bounce page table" : "guarded entry of a root in use");
	return CR3G_W_DENY;
}

/* On the vCPU's own thread, before it next enters the guest: check the root it
 * is already on.  There is no instruction to refuse, so a failure is counted. */
bool vh_vcpu_sync(struct kvm_vcpu *vcpu)
{
	struct vh_vcpu *st = vh_st(vcpu);
	struct vh_vm *vm = st->vm;
	unsigned long cr3;
	int gen;

	WRITE_ONCE(st->want_sync, false);
	if (st->late) {			/* on_entry() */
		st->late = false;
		vh_drop(vm);
	}
	if (!READ_ONCE(vm->cr3_armed))
		return true;
	gen = READ_ONCE(vm->cr3_gen);
	if (st->gen_seen == gen)
		return true;
	cr3 = vh_guest_cr3(vcpu);
	if (vh_is_bounce(vm, cr3) || !(rd(GUEST_CR0) & X86_CR0_PG)) {	/* vh_set_cr0() looks */
		st->pub_prev = cr3;
		WRITE_ONCE(st->pub, cr3);
	} else if ((vm->strict && (rd(GUEST_CR4) & X86_CR4_LA57)) || !validate(st, cr3)) {
		vmlog_cr3g_cur_invalid++;
		if (vm->strict) {
			WRITE_ONCE(vm->pending, true);
			vh_drop(vm);
			return true;
		}
		pr_err_ratelimited("[VMLOG-CR3] vcpu %d is already on a root that fails the check: cr3=0x%lx\n",
				   vcpu->vcpu_id, cr3);
		st->pub_prev = cr3;
		WRITE_ONCE(st->pub, cr3);
	}
	WRITE_ONCE(st->gen_seen, gen);
	return true;
}

/* At kvm_entry: interrupts off, VMCS loaded, after every stock writer of the
 * primary controls.  A pending purge is applied here, which is what makes "out
 * of guest mode" mean "target list empty". */
void vh_cr3_enter(struct vh_vcpu *st)
{
	struct vh_vm *vm = st->vm;
	int ep = atomic_read(&vm->cr3_epoch);
	u64 x;

	if (unlikely(st->epoch_seen != ep)) {
		st->emul_wr = 0;
		wr(CR3_TARGET_COUNT, 0);
		st->nslots = st->next_slot = 0;
		st->bounce_seen = false;
		if (READ_ONCE(vm->cr3_armed)) {
			st->cr3_on = true;
		} else if (st->cr3_on) {
			st->cr3_on = false;
			wr(CPU_BASED_VM_EXEC_CONTROL,
			   rd(CPU_BASED_VM_EXEC_CONTROL) & ~(u64)CPU_BASED_CR3_LOAD_EXITING);
		}
		st->epoch_seen = ep;
	}
	if (st->cr3_on) {
		x = rd(CPU_BASED_VM_EXEC_CONTROL);
		if (!(x & CPU_BASED_CR3_LOAD_EXITING))
			wr(CPU_BASED_VM_EXEC_CONTROL, x | CPU_BASED_CR3_LOAD_EXITING);
	}
}

static int add_fixed(struct vh_vm *vm, gpa_t page)
{
	struct root *nr = kzalloc(sizeof(*nr), GFP_KERNEL_ACCOUNT);
	int ret;

	if (!nr)
		return -ENOMEM;
	nr->gpa = page;
	nr->state = VERIFIED;
	nr->fixed = true;
	ret = vh_page_add(vm, gpa_to_gfn(page), VH_ROOT);
	if (ret) {
		kfree(nr);
		return ret;
	}
	spin_lock(&vm->cr3_lock);
	hash_add(vm->roots, &nr->node, page >> PAGE_SHIFT);
	vm->cr3_nroots++;
	spin_unlock(&vm->cr3_lock);
	return 0;
}

/* Forget the approved roots, of which every vCPU's own is checked again before it runs on,
 * and with all set the bounce tables too.  cr3_mutex held. */
static void forget_roots(struct vh_vm *vm, bool all, bool dying)
{
	struct root *r, *t;
	struct hlist_node *tmp;
	LIST_HEAD(reap);
	int bkt;

	spin_lock(&vm->cr3_lock);
	hash_for_each_safe(vm->roots, bkt, tmp, r, node) {
		if (r->fixed && !all)
			continue;
		hash_del(&r->node);
		list_add(&r->reap, &reap);
		vm->cr3_nroots--;
		if (!r->fixed)
			vmlog_cr3g_roots--;
	}
	spin_unlock(&vm->cr3_lock);
	list_for_each_entry_safe(r, t, &reap, reap) {
		if (!dying)
			vh_page_del(vm, gpa_to_gfn(r->gpa), VH_ROOT);
		kfree(r);
	}
}

void vh_cr3_disarm(struct vh_vm *vm, bool dying)
{
	mutex_lock(&vm->cr3_mutex);
	if (vm->cr3_armed)
		pr_warn("[VMLOG-CR3] guard disarmed (%u pages unlocked)\n", vm->cr3_nroots);
	WRITE_ONCE(vm->cr3_armed, false);
	atomic_inc(&vm->cr3_epoch);
	if (!dying)
		stock(kvm_make_all_cpus_request)(vm->kvm, KVM_REQ_OUTSIDE_GUEST_MODE);
	forget_roots(vm, true, dying);
	mutex_unlock(&vm->cr3_mutex);
}

/* Every vCPU checks its own root before its next guest instruction.  A halted one is woken
 * for it; to the guest that is a spurious wake-up.  cr3_mutex held. */
static void check_all(struct vh_vm *vm)
{
	int i, s;

	WRITE_ONCE(vm->cr3_gen, vm->cr3_gen + 1);
	smp_wmb();
	WRITE_ONCE(vm->cr3_armed, true);
	atomic_inc(&vm->cr3_epoch);
	for (i = 0; i < vm->nv; i++) {
		WRITE_ONCE(vm->v[i].want_sync, true);
		/* also one that is only just going to halt */
		s = READ_ONCE(vm->v[i].vcpu->arch.mp_state);
		if (s == KVM_MP_STATE_HALTED || s == KVM_MP_STATE_RUNNABLE)
			vm->v[i].vcpu->arch.pv.pv_unhalted = true;
	}
	smp_wmb();
	stock(kvm_make_all_cpus_request)(vm->kvm, KVM_REQ_GET_NESTED_STATE_PAGES);
	stock(kvm_make_all_cpus_request)(vm->kvm, KVM_REQ_OUTSIDE_GUEST_MODE);
	for (i = 0; i < vm->nv; i++)
		stock(kvm_vcpu_wake_up)(vm->v[i].vcpu);
}

/* The same kernel goes on after a suspend or on a snapshot (hooks.c).  A snapshot brings
 * other memory, so what was approved before says nothing. */
void vh_cr3_recheck(struct vh_vm *vm)
{
	mutex_lock(&vm->cr3_mutex);
	if (vm->cr3_armed) {
		forget_roots(vm, false, false);
		vm->strict = true;
		check_all(vm);
		/* and nothing translated by tables that were let through meanwhile */
		stock(kvm_make_all_cpus_request)(vm->kvm, KVM_REQ_TLB_FLUSH_GUEST);
	}
	mutex_unlock(&vm->cr3_mutex);
}

/* Is this vCPU on tables the guard approves of?  On its own thread. */
bool vh_cr3_good(struct vh_vcpu *st)
{
	return !READ_ONCE(st->vm->cr3_armed) ||
	       ((rd(GUEST_CR0) & X86_CR0_PG) && !(rd(GUEST_CR4) & X86_CR4_LA57) &&
		validate(st, vh_guest_cr3(st->vcpu)));
}

/* Could this VM become a hypervisor?  Not with nested=0, and not without the feature. */
static bool may_use_vmx(struct kvm *kvm)
{
	struct kvm_vcpu *v;
	unsigned long i;
	int k;

	if (!vh_nested)
		return false;
	kvm_for_each_vcpu(i, v, kvm)
		for (k = 0; k < v->arch.cpuid_nent; k++)
			if (v->arch.cpuid_entries[k].function == 1 &&
			    (v->arch.cpuid_entries[k].ecx & BIT(5)))
				return true;
	return false;
}

/* VMCALL 107 SET_CR3_PROT.  See vmlog_abi.h for the arguments. */
int vmcall_set_cr3_prot(struct kvm_vcpu *vcpu)
{
	unsigned long idx = reg(vcpu, RBX);
	u64 tbl[VMLOG_CR3G_MAX_TABLES] = { reg(vcpu, RCX), reg(vcpu, RDX) };
	struct vh_vm *vm = vh_find(vcpu->kvm);
	const char *why = NULL;
	int i, ret = 0;

	if (!vm || !(READ_ONCE(vm->ready) || READ_ONCE(vm->npages)))
		why = "nothing is protected yet";
	else if (!READ_ONCE(vmlog_cr3_protect))
		why = "vmlog_cr3_protect=0 on the host";
	else if (vh_eptp_ad())
		why = "kvm-intel must be loaded with eptad=0";
	else if (rd(GUEST_CR4) & X86_CR4_LA57)
		why = "needs 4-level paging";
	else if (may_use_vmx(vcpu->kvm))
		why = "the guest can use VMX (load kvm-intel with nested=0)";
	else if (idx > 511 || !tbl[0] || (tbl[0] & ~ADDR) || (tbl[1] & ~ADDR))
		why = "bad arguments";
	if (why) {
		pr_warn_ratelimited("[VMLOG-CR3] VMCALL 107 refused: %s\n", why);
		return vh_ret(vcpu, -EOPNOTSUPP);
	}

	mutex_lock(&vm->cr3_mutex);
	if (vm->cr3_armed) {
		mutex_unlock(&vm->cr3_mutex);
		return vh_ret(vcpu, -EBUSY);
	}
	vm->cr3_idx = idx;
	vm->cr3_nallowed = 0;
	for (i = 0; i < VMLOG_CR3G_MAX_TABLES; i++)
		if (tbl[i])
			vm->cr3_allowed[vm->cr3_nallowed++] = tbl[i];
	/* The bounce CR3 is let through by value, so its tables must not be the
	 * guest's to write. */
	if (vm->base && vm->ready)
		for (i = 0; i < vm->nlev && !ret; i++)
			ret = add_fixed(vm, vm->base + i * PAGE_SIZE);
	if (ret) {
		mutex_unlock(&vm->cr3_mutex);
		vh_cr3_disarm(vm, false);
		pr_warn("[VMLOG-CR3] VMCALL 107: could not lock the bounce tables (%d)\n", ret);
		return vh_ret(vcpu, ret);
	}
	vm->strict = false;
	check_all(vm);
	pr_warn("[VMLOG-CR3] guard armed: index %lu, tables 0x%llx 0x%llx\n", idx, tbl[0], tbl[1]);
	mutex_unlock(&vm->cr3_mutex);
	return vh_ret(vcpu, 0);
}
