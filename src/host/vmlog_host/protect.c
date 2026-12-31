// SPDX-License-Identifier: GPL-2.0
/*
 * protect.c -- execute-only and write-protected guest pages.
 *
 * KVM computes the rights of every 4 KB mapping in one function, make_spte().
 * The hook on it takes write (and, for execute-only pages, read) out of the
 * rights it is called with, so a protected page stays protected through every
 * rebuild of the mapping.  That is the whole mechanism; KVM's own write-tracking
 * API is not used, because it changed three times between 5.15 and 7.x and from
 * 6.12 kills a VM whose tracker is not registered.
 *
 * What happens on a fault:
 *   read of an execute-only page     #PF, counted
 *   write to an execute-only page    #GP
 *   write inside an exact range      #GP
 *   write elsewhere on the page      emulated, page stays protected
 *   the CPU's walker setting A/D     done on its behalf, on page-table pages only
 *   a root under the CR3 guard       cr3g.c decides
 *
 * An emulated store does not pass the EPT, so it is checked again where the
 * bytes are about to land, with the address KVM really uses.
 */
#include "vh.h"

#define CNT(name, mode) static unsigned long name; module_param(name, ulong, mode)
CNT(vmlog_pt_walker_ad, 0444);
CNT(vmlog_pt_ad_user, 0644);
CNT(vmlog_pt_ad_on_root, 0644);
CNT(vmlog_xom_read_block, 0444);
CNT(vmlog_wp_write_block, 0444);
CNT(vmlog_wp_emulated, 0444);
CNT(vmlog_wp_emulated_blocked, 0444);
CNT(vmlog_wp_emulate_failed, 0444);
CNT(vmlog_probe_paused, 0444);
unsigned long vmlog_xom_emul_read;
module_param(vmlog_xom_emul_read, ulong, 0444);
static unsigned long vmlog_pt_ad_need[7];
module_param_array(vmlog_pt_ad_need, ulong, NULL, 0644);
unsigned int vmlog_probe_pause = 3;
module_param(vmlog_probe_pause, uint, 0644);

#define LOG_FULL 1000
#define warn_n(count, fmt, ...) do {					\
	if ((count) <= LOG_FULL) pr_warn(fmt, ##__VA_ARGS__);		\
	else pr_warn_ratelimited(fmt, ##__VA_ARGS__); } while (0)

#define Q_READ		BIT(0)
#define Q_WRITE		BIT(1)
#define Q_INSTR		BIT(2)
#define Q_RWX		(7UL << 3)
#define Q_GVA_VALID	BIT(7)
#define Q_TRANSLATED	BIT(8)
#define Q_UNBLOCK_NMI	BIT(12)

/* ------------------------------------------------------------ page table ---- */
u32 vh_cls(struct vh_vm *vm, gfn_t gfn)
{
	struct vh_page *p;
	u32 c = 0;

	rcu_read_lock();
	hash_for_each_possible_rcu(vm->pages, p, n, gfn)
		if (p->gfn == gfn) {
			c = READ_ONCE(p->cls);
			break;
		}
	rcu_read_unlock();
	return c;
}

u32 vh_area_cls(struct vh_vm *vm, gpa_t gpa, unsigned long len)
{
	gfn_t g;
	u32 c = 0;

	for (g = gpa_to_gfn(gpa); g <= gpa_to_gfn(gpa + len - 1); g++)
		c |= vh_cls(vm, g);
	return c;
}

/* May the CPU's page walker set bits in this page?  A page the guest listed as text
 * stays text, even while it is loaded, or being tried, as a CR3 root. */
bool vh_is_pt(u32 cls)
{
	return (cls & VH_PT) || ((cls & VH_ROOT) && !(cls & VH_WP));
}

/* The page's slot in each address space; system management mode has its own. */
#ifdef KVM_ADDRESS_SPACE_NUM
#define NR_AS(kvm) KVM_ADDRESS_SPACE_NUM
#else
#define NR_AS(kvm) kvm_arch_nr_memslot_as_ids(kvm)
#endif
static struct kvm_memory_slot *slot_of(struct kvm *kvm, int as, gfn_t gfn)
{
	return __gfn_to_memslot(__kvm_memslots(kvm, as), gfn);
}

int vh_page_add(struct vh_vm *vm, gfn_t gfn, u32 cls)
{
	struct kvm_memory_slot *s;
	struct vh_page *p, *np;
	bool fresh = false, flush = false;
	int as;

	if (!slot_of(vm->kvm, 0, gfn))
		return -EINVAL;
	np = kzalloc(sizeof(*np), GFP_KERNEL_ACCOUNT);
	if (!np)
		return -ENOMEM;
	np->gfn = gfn;
	np->cls = cls;
	spin_lock(&vm->plock);
	hash_for_each_possible(vm->pages, p, n, gfn)
		if (p->gfn == gfn)
			break;
	if (p) {
		WRITE_ONCE(p->cls, p->cls | cls);
	} else {
		hash_add_rcu(vm->pages, &np->n, gfn);
		fresh = true;
	}
	spin_unlock(&vm->plock);
	if (!fresh)
		kfree(np);
	smp_mb();	/* the hook sees the page before the mapping is changed */

	/* as kvm_write_track_add_gfn(): split, clear W, flush */
	if (fresh) {
		write_lock(&vm->kvm->mmu_lock);
		for (as = 0; as < NR_AS(vm->kvm); as++) {
			s = slot_of(vm->kvm, as, gfn);
			if (!s)
				continue;
			stock(kvm_mmu_gfn_disallow_lpage)(s, gfn);
			flush |= stock(kvm_mmu_slot_gfn_write_protect)(vm->kvm, s, gfn, PG_LEVEL_4K);
		}
		if (flush)
			stock(kvm_flush_remote_tlbs)(vm->kvm);
		write_unlock(&vm->kvm->mmu_lock);
	}
	if (cls & VH_XOM)	/* drop the readable mapping; the next one has no R */
		stock(kvm_zap_gfn_range)(vm->kvm, gfn, gfn + 1);
	return 0;
}

void vh_page_del(struct vh_vm *vm, gfn_t gfn, u32 cls)
{
	struct kvm_memory_slot *s;
	struct vh_page *p;
	u32 left = 0, had = 0;
	int as;

	spin_lock(&vm->plock);
	hash_for_each_possible(vm->pages, p, n, gfn)
		if (p->gfn == gfn)
			break;
	if (p) {
		had = p->cls;
		left = had & ~cls;
		WRITE_ONCE(p->cls, left);
		if (!left)
			hash_del_rcu(&p->n);
	}
	spin_unlock(&vm->plock);
	if (!p)
		return;
	if (!left) {
		kfree_rcu(p, rcu);
		write_lock(&vm->kvm->mmu_lock);
		for (as = 0; as < NR_AS(vm->kvm); as++) {
			s = slot_of(vm->kvm, as, gfn);
			if (s)
				stock(kvm_mmu_gfn_allow_lpage)(s, gfn);
		}
		write_unlock(&vm->kvm->mmu_lock);
	}
	if (had & cls & VH_XOM)
		stock(kvm_zap_gfn_range)(vm->kvm, gfn, gfn + 1);
}

/*
 * kvm_arch_prepare_memory_region(): a slot is being created or moved.  The ban on
 * huge pages lives in the slot, so a new one starts without it, and one 2 MB mapping
 * would then cover protected pages with full rights.  A guest can bring that about:
 * reprogramming the chipset's shadow-RAM registers makes QEMU rebuild the slot of low
 * memory.  The slot is not visible yet, so nothing can be mapped through it before.
 */
int vh_prepare_region(struct kvm *kvm, unsigned long a, unsigned long b, unsigned long change)
{
	struct vh_vm *vm = vh_find(kvm);
	/* (kvm, old, new, change) since 5.17, and in some 5.15 of distributions; before
	 * that (kvm, new, mem, change).  The header says which. */
	typedef int new_form(struct kvm *, const struct kvm_memory_slot *, struct kvm_memory_slot *,
			     enum kvm_mr_change);
	struct kvm_memory_slot *s = (void *)
		(__builtin_types_compatible_p(typeof(kvm_arch_prepare_memory_region), new_form) ? b : a);
	struct vh_page *p;
	int bkt, r;

	vm->pass_mem = true;		/* slots_lock is held */
	r = stock(kvm_arch_prepare_memory_region)(kvm, a, b, change);
	vm->pass_mem = false;
	if (r)
		return r;
	/* memory plugged in where we watch: watch less */
	if (vh_window(vm, gfn_to_gpa(s->base_gfn), gfn_to_gpa(s->npages)) && gfn_to_gpa(s->base_gfn) != vm->base) {
		if (gfn_to_gpa(s->base_gfn) > vm->base)
			WRITE_ONCE(vm->win_end, gfn_to_gpa(s->base_gfn));
		else
			WRITE_ONCE(vm->win, gfn_to_gpa(s->base_gfn + s->npages));
	}
	spin_lock(&vm->plock);
	hash_for_each(vm->pages, bkt, p, n)
		if (p->gfn >= s->base_gfn && p->gfn < s->base_gfn + s->npages)
			stock(kvm_mmu_gfn_disallow_lpage)(s, p->gfn);
	spin_unlock(&vm->plock);
	return 0;
}

static bool ranges_hit(struct vh_vm *vm, gpa_t gpa, unsigned int len)
{
	struct vh_ranges *r;
	bool hit = false;
	u32 i;

	rcu_read_lock();
	r = rcu_dereference(vm->ranges);
	for (i = 0; r && i < r->n && !hit; i++)
		hit = r->r[i].s < gpa + len && r->r[i].e > gpa;
	rcu_read_unlock();
	return hit;
}

static bool has_exact(struct vh_vm *vm, gpa_t page, u32 cls)
{
	/* an execute-only page is one whole range, also while it is tried as a root */
	return ((cls & VH_ROOT) && !(cls & (VH_XOM | VH_TAB))) || ranges_hit(vm, page, PAGE_SIZE);
}

/* ------------------------------------------------------- VMCALL 102, 103 ---- */
#define MAX_PAGES  1024
#define MAX_RANGES 2048
#define MAX_TOTAL  (8 * MAX_PAGES)	/* of one VM; the recorder has under a hundred */

/* pages: guest-physical page | VMLOG_XOM_FLAG | VMLOG_PT_FLAG; ranges: start,end
 * pairs, replacing the current ones.  Returns the pages newly protected.  On the thread of
 * the vCPU that asks. */
int vh_add_prot(struct vh_vm *vm, const u64 *pages, u32 np, const u64 *ranges, u32 nr)
{
	struct vh_ranges *nrg, *old;
	u32 i, ok = 0, bad = 0;
	int err = 0;

	if (vm->npages + np > MAX_TOTAL)
		return -ENOSPC;
	/* whether there is memory is not to be learned here either */
	for (i = 0; i < np; i++)
		if (vh_window(vm, pages[i] & PAGE_MASK, PAGE_SIZE)) {
			vh_window_probe(vh_st(stock(kvm_get_running_vcpu)()), pages[i] & PAGE_MASK);
			return -EFAULT;
		}
	nrg = kvzalloc(struct_size(nrg, r, nr), GFP_KERNEL_ACCOUNT);
	if (!nrg)
		return -ENOMEM;
	for (i = 0; i < nr; i++) {
		if (ranges[2 * i] >= ranges[2 * i + 1])
			continue;
		nrg->r[nrg->n].s = ranges[2 * i];
		nrg->r[nrg->n++].e = ranges[2 * i + 1];
	}
	/* ranges first: a page may never be write-protected without its ranges */
	old = rcu_dereference_protected(vm->ranges, lockdep_is_held(&vm->lock));
	rcu_assign_pointer(vm->ranges, nrg);
	if (old) {
		synchronize_rcu();
		kvfree(old);
	}
	for (i = 0; i < vm->nv; i++) {
		vm->v[i].exc_dirty = true;	/* debug.c: intercept #SS and #GP from now on */
#if VER(6, 0)
		/* records of what was sampled go to guest memory with no exit */
		if (READ_ONCE(vm->v[i].vcpu->arch.pmu.pebs_enable))
			pr_info_once("[KVM-WP]   PEBS switched off in the guest: its records hold registers\n");
		WRITE_ONCE(vm->v[i].vcpu->arch.pmu.pebs_enable, 0);
#endif
	}
	for (i = 0; i < np; i++) {
		bool xom = pages[i] & VMLOG_XOM_FLAG, pt = pages[i] & VMLOG_PT_FLAG;
		gfn_t gfn = pages[i] >> PAGE_SHIFT;
		int ret;

		/* With EPT A/D on, every walk through a page-table page counts as a
		 * write to it. */
		if (pt && (xom || vh_eptp_ad())) {
			pr_warn_once("[KVM-WP]   page-table pages refused: %s\n",
				     xom ? "PT and XOM are exclusive" :
					   "kvm-intel must be loaded with eptad=0");
			continue;
		}
		if (vh_cls(vm, gfn) & VH_WP)
			continue;
		ret = vh_page_add(vm, gfn, VH_WP | (xom ? VH_XOM : 0) | (pt ? VH_PT : 0));
		/* KVM's clock and steal-time areas are written past every gate: one that is
		 * there already leaves nothing to protect */
		if (!ret && vh_pv_target_in(vm, gfn)) {
			vh_page_del(vm, gfn, VH_WP | VH_XOM | VH_PT);
			ret = -EBUSY;
		}
		if (ret) {
			bad++;
			err = ret;
			continue;
		}
		WRITE_ONCE(vm->npages, vm->npages + 1);
		ok++;
	}
	if (bad)
		pr_warn_ratelimited("[KVM-WP]   %u pages not protected (the last: %d)\n", bad, err);
	/* pass on_entry() once with that count: debug.c intercepts from now on */
	stock(kvm_make_all_cpus_request)(vm->kvm, KVM_REQ_OUTSIDE_GUEST_MODE);
	return ok;
}

int vmcall_set_prot(struct kvm_vcpu *vcpu)
{
	u32 np = reg(vcpu, RCX), nr = reg(vcpu, RSI);
	u64 *pages = NULL, *ranges = NULL;
	struct vh_vm *vm;
	long ret = -ENOMEM;

	if (np > MAX_PAGES || nr > MAX_RANGES) {
		pr_err_ratelimited("[KVM-WP] SET_PROT: too many (pages=%u ranges=%u)\n", np, nr);
		return vh_ret(vcpu, -EINVAL);
	}
	vm = np ? vh_create(vcpu) : vh_find(vcpu->kvm);
	if (!vm)
		return vh_ret(vcpu, np ? -ENOMEM : 0);
	pr_warn_ratelimited("[KVM-WP] VMCALL 102 SET_PROT: %u pages + %u ranges\n", np, nr);
	pages = kvcalloc(np + 1, 8, GFP_KERNEL);
	ranges = kvcalloc(nr + 1, 16, GFP_KERNEL);
	if (!pages || !ranges)
		goto out;	/* -ENOMEM */
	ret = -EFAULT;
	if (stock(kvm_vcpu_read_guest)(vcpu, reg(vcpu, RBX), pages, np * 8UL) ||
	    stock(kvm_vcpu_read_guest)(vcpu, reg(vcpu, RDX), ranges, nr * 16UL))
		goto out;
	mutex_lock(&vm->lock);
	ret = vh_add_prot(vm, pages, np, ranges, nr);
	mutex_unlock(&vm->lock);
	pr_warn_ratelimited("[KVM-WP] SET_PROT done: pages=%ld/%u ranges=%u (tracked=%u)\n",
		ret, np, nr, vm->npages);
out:
	if (np)
		vh_done(vm);
	kvfree(pages);
	kvfree(ranges);
	return vh_ret(vcpu, ret);
}

void vh_unset_prot(struct vh_vm *vm, bool dying)
{
	struct vh_ranges *old;
	struct hlist_node *tmp;
	struct vh_page *p;
	int bkt;

	/* the guard rests on the page-table pages about to be released */
	vh_cr3_disarm(vm, dying);
	mutex_lock(&vm->lock);
	if (dying) {
		hash_for_each_safe(vm->pages, bkt, tmp, p, n) {
			hash_del_rcu(&p->n);
			kfree_rcu(p, rcu);
		}
	} else {
		gfn_t *g = kvcalloc(vm->npages + 1, sizeof(*g), GFP_KERNEL | __GFP_NOFAIL);
		int i, n = 0;

		spin_lock(&vm->plock);
		hash_for_each(vm->pages, bkt, p, n)
			if (p->cls & VH_WP && n < vm->npages)
				g[n++] = p->gfn;
		spin_unlock(&vm->plock);
		for (i = 0; i < n; i++)
			vh_page_del(vm, g[i], VH_WP | VH_XOM | VH_PT);
		kvfree(g);
	}
	vm->npages = 0;
	old = rcu_dereference_protected(vm->ranges, 1);
	RCU_INIT_POINTER(vm->ranges, NULL);
	mutex_unlock(&vm->lock);
	if (old) {
		synchronize_rcu();
		kvfree(old);
	}
}

/* ---------------------------------------------------------- probe policy ---- */
void vh_probe_detected(struct vh_vm *vm, struct kvm_vcpu *vcpu, const char *what)
{
	unsigned int limit = READ_ONCE(vmlog_probe_pause);
	int n = atomic_inc_return(&vm->probes);

	if (!limit || n < limit)
		return;
	vmlog_probe_paused++;
	pr_warn("[VMLOG-POLICY] detection %d (%s) on vcpu %d reached the limit of %u: stopping the VM\n",
		n, what, vcpu->vcpu_id, limit);
	/* consumed before the next guest entry, after the access has completed as
	 * it always does; QEMU -action panic=pause keeps the VM for inspection */
#if VER(6, 8) && !defined(CONFIG_KVM_HYPERV)
	kvm_make_request(KVM_REQ_TRIPLE_FAULT, vcpu);
#else
	kvm_make_request(KVM_REQ_HV_CRASH, vcpu);
#endif
}

/* The recorder faulted in a way it never does by itself, with its address in RIP and
 * maybe the hidden base in RAX.  There is no harmless way to tell the guest about it:
 * stop the VM before its handler runs. */
int vh_stop(struct kvm_vcpu *vcpu, const char *why)
{
	vmlog_probe_paused++;
	pr_warn("[VMLOG-POLICY] %s (vcpu %d, rip 0x%llx): stopping the VM\n",
		why, vcpu->vcpu_id, rd(GUEST_RIP));
	vcpu->run->exit_reason = KVM_EXIT_SYSTEM_EVENT;
	memset(&vcpu->run->system_event, 0, sizeof(vcpu->run->system_event));
	vcpu->run->system_event.type = KVM_SYSTEM_EVENT_CRASH;
	return 0;
}

static void data_inc(struct vh_vcpu *st, unsigned int off)
{
	if (st->data)
		(*(u64 *)(page_address(st->data) + off))++;
}

/* ------------------------------------- the CPU's walker on a locked table ---- */
/* 0 swapped, 1 the value had changed, <0 fault */
static int user_cmpxchg(u64 __user *u, u64 old, u64 new)
{
#if VER(5, 19)
	return __try_cmpxchg_user(u, &old, new, fault);
#else
	int z = 1;

	if (!user_access_begin(u, 8))
		return -EFAULT;
	asm volatile("1: lock cmpxchgq %[n], %[m]\n   setnz %b[z]\n2:\n"
		     ".pushsection .fixup, \"ax\"\n3: movl $-14, %[z]\n   jmp 2b\n.popsection\n"
		     _ASM_EXTABLE_UA(1b, 3b)
		     : [z] "+q"(z), [m] "+m"(*(u64 __force *)u), "+a"(old)
		     : [n] "r"(new) : "cc", "memory");
	user_access_end();
	return z;
#endif
}

static bool set_ad(struct kvm_vcpu *vcpu, gpa_t gpa)
{
	gpa_t ent = gpa & ~7ULL;
	unsigned long hva = stock(kvm_vcpu_gfn_to_hva)(vcpu, gpa_to_gfn(ent));
	u64 __user *u = (u64 __user *)(hva + offset_in_page(ent));
	u64 old, new;
	int tries, ret;

	if (kvm_is_error_hva(hva))
		return false;
	for (tries = 0; tries < 8; tries++) {
		if (get_user(old, u))
			return false;
		if (!(old & _PAGE_PRESENT))
			return false;
		new = old | _PAGE_ACCESSED | (old & _PAGE_RW ? _PAGE_DIRTY : 0);
		if (new == old)
			return true;
		ret = user_cmpxchg(u, old, new);
		if (ret < 0)
			return false;
		if (!ret) {	/* 0 = swapped, 1 = lost a race: read again */
			stock(kvm_vcpu_mark_page_dirty)(vcpu, gpa_to_gfn(ent));
			return true;
		}
	}
	return false;
}

/* Set A/D down the whole walk, as the CPU would have.  When any entry on a walk needs
 * Accessed or Dirty set, the CPU takes write access to the entry at every level, also
 * where the flags are set already, so the faulting entry alone never lets it through.
 * An entry is written only if its page is ordinary guest memory or a page table: a walk
 * into any other protected page is a guest pointing a paging structure at code, to have
 * the walker flip bits in it. */
static int walk_set_ad(struct vh_vcpu *st, unsigned long gla)
{
	struct kvm_vcpu *vcpu = st->vcpu;
	gpa_t table = rd(GUEST_CR3) & 0x000ffffffffff000ULL;
	bool need = false, leaf;
	int level;

	if (rd(GUEST_CR4) & X86_CR4_LA57)
		return -EOPNOTSUPP;
	for (level = 4; level >= 1; level--) {
		gpa_t ent = table + (((gla >> (12 + 9 * (level - 1))) & 0x1ff) << 3);
		u32 cls = vh_cls(st->vm, gpa_to_gfn(ent));
		u64 e;

		if (cls && !vh_is_pt(cls))
			return -EPERM;	/* a paging structure pointed at code */
		if (stock(kvm_vcpu_read_guest)(vcpu, ent, &e, sizeof(e)))
			return -EFAULT;
		if (!(e & _PAGE_PRESENT))
			break;
		leaf = level == 1 || (level < 4 && (e & _PAGE_PSE));
		if (!(e & _PAGE_ACCESSED)) {
			vmlog_pt_ad_need[level]++;
			need = true;
		} else if (leaf && (e & _PAGE_RW) && !(e & _PAGE_DIRTY)) {
			vmlog_pt_ad_need[5]++;
			need = true;
		}
		if (!set_ad(vcpu, ent))
			return -EAGAIN;
		if (leaf) {
			if (level > 1)
				vmlog_pt_ad_need[6]++;
			break;
		}
		table = e & 0x000ffffffffff000ULL;
	}
	if (!need)
		vmlog_pt_ad_need[0]++;
	return 0;
}

/* --------------------------------------------------------- EPT violation ---- */
/* In the hook: is this fault one of ours at all? */
bool vh_viol_ours(struct vh_vcpu *st)
{
	struct vh_vm *vm = st->vm;
	u64 gpa;

	if (st->on && rd(EPT_POINTER) == st->armed)
		return true;
	gpa = rd(GUEST_PHYSICAL_ADDRESS);
	if (vh_window(vm, gpa, 1))
		return true;
	return vh_cls(vm, gpa_to_gfn(gpa)) && (rd(EXIT_QUALIFICATION) & Q_RWX);
}

static int stock_violation(struct vh_vcpu *st)
{
	pass_to(st, P_VIOL);
	return stock(handle_ept_violation)(st->vcpu);
}

static int inject_pf(struct kvm_vcpu *vcpu, unsigned long q)
{
	struct x86_exc f = {
		.vector = X86_TRAP_PF, .error_code_valid = true,
		.error_code = 1,	/* present: a protection fault */
		.address = q & Q_GVA_VALID ? rd(GUEST_LINEAR_ADDRESS) : 0,
	};

	stock(kvm_inject_page_fault)(vcpu, &f, false);
	return 1;
}

void vh_window_probe(struct vh_vcpu *st, gpa_t gpa)
{
	data_inc(st, DATA_BOUNCE_PT_PROBE_OFF);
	pr_warn_ratelimited("[VMLOG-BPT] probe gpa=0x%llx rip=0x%llx vcpu=%d\n",
			    gpa, rd(GUEST_RIP), st->vcpu->vcpu_id);
	vh_probe_detected(st->vm, st->vcpu, "bounce-PT probe");
}

/* KVM reading or writing there for the guest: as if nothing were there */
int vh_window_refuse(struct kvm_vcpu *vcpu)
{
	return -EFAULT;
}

unsigned long vh_walk_refuse(void *slot_or_vcpu, gfn_t gfn, bool *writable)
{
	*writable = false;
	return PAGE_OFFSET;	/* KVM_HVA_ERR_BAD: a page fault, as for no memory */
}

/* Something is to be refused while a reset is open: it is not the kernel the recorder was
 * in that asks.  Let go of everything, and the access goes ahead. */
static bool stale(struct vh_vm *vm)
{
	if (likely(!READ_ONCE(vm->pending)))
		return false;
	vh_drop(vm);
	return true;
}

int vh_ept_violation(struct kvm_vcpu *vcpu)
{
	struct vh_vcpu *st = vh_st(vcpu);
	struct vh_vm *vm = st->vm;
	unsigned long q = rd(EXIT_QUALIFICATION), rip = rd(GUEST_RIP);
	gpa_t gpa = rd(GUEST_PHYSICAL_ADDRESS), page = gpa & PAGE_MASK;
	u32 cls;
	int r;

	if (st->on && rd(EPT_POINTER) == st->armed) {
		pr_warn_ratelimited("[KVM-VAC] EPT[1] violation at GPA 0x%llx cr3=0x%llx RIP=0x%lx exit_qual=0x%lx rsp=0x%llx vectoring=0x%llx\n",
				    gpa, rd(GUEST_CR3), rip, q, rd(GUEST_RSP), rd(IDT_VECTORING_INFO_FIELD));
		wr(EPT_POINTER, st->list[0]);
		kvm_make_request(KVM_REQ_TLB_FLUSH, vcpu);
		vh_probe_detected(vm, vcpu, "protected-view violation");
		return 1;
	}

	/* The watch window around the bounce tables.  Count, then do exactly what
	 * any other unmapped address gets: a difference would be an oracle. */
	if (vh_window(vm, gpa, 1) && gpa - vm->base >= vm->nlev * PAGE_SIZE) {
		vh_window_probe(st, gpa);
		return stock_violation(st);
	}

	cls = vh_cls(vm, gpa_to_gfn(gpa));
	if (!cls || !(q & Q_RWX))
		return stock_violation(st);

	/* The stock handler does this first: an EPT violation during an IRET from
	 * NMI has to set "blocked by NMI" again before the next entry. */
	if ((q & Q_UNBLOCK_NMI) && !(rd(IDT_VECTORING_INFO_FIELD) & VECTORING_INFO_VALID_MASK) &&
	    (rd(PIN_BASED_VM_EXEC_CONTROL) & PIN_BASED_VIRTUAL_NMIS))
		wr(GUEST_INTERRUPTIBILITY_INFO,
		   rd(GUEST_INTERRUPTIBILITY_INFO) | GUEST_INTR_STATE_NMI);

	if ((q & Q_READ) && !(q & Q_INSTR) && !(q & Q_WRITE) && (cls & VH_XOM)) {
		if (stale(vm))
			return 1;
		vmlog_xom_read_block++;
		data_inc(st, DATA_XOM_READ_PROBE_OFF);
		warn_n(vmlog_xom_read_block,
		       "[VMLOG-XOM] read_block count=%lu gpa=0x%llx rip=0x%lx (PF injected)\n",
		       vmlog_xom_read_block, page, rip);
		/* the recorder reading itself: somebody bent its page tables */
		if (READ_ONCE(vmlog_probe_pause) && vh_in_recorder(st))
			return vh_stop(vcpu, "the recorder was made to read its own code");
		return inject_pf(vcpu, q);
	}
	if (!(q & Q_WRITE))
		return stock_violation(st);

	/* the page walker's own write, on a page-table page */
	if (!(q & Q_TRANSLATED) && vh_is_pt(cls)) {
		unsigned long gla = rd(GUEST_LINEAR_ADDRESS), cr3 = rd(GUEST_CR3);

		vmlog_pt_walker_ad++;
		if (!(gla >> 63))
			vmlog_pt_ad_user++;
		if (!(cls & VH_PT))
			vmlog_pt_ad_on_root++;
		if (gla == st->walk_gla && gpa == st->walk_gpa && cr3 == st->walk_cr3) {
			st->walk_rep++;
		} else {
			st->walk_gla = gla;
			st->walk_gpa = gpa;
			st->walk_cr3 = cr3;
			st->walk_rep = 0;
		}
		r = q & Q_GVA_VALID ? walk_set_ad(st, gla) : -EINVAL;
		if ((r == 0 || r == -EAGAIN) && st->walk_rep < 1024)
			return 1;
		st->walk_rep = 0;
		if (stale(vm))
			return 1;
		pr_warn_ratelimited("[VMLOG-PT] walker update refused gla=0x%lx gpa=0x%llx rip=0x%lx err=%d (GP injected)\n",
				    gla, gpa, rip, r);
		return vh_gp(vcpu);
	}

	if (cls & VH_ROOT) {
		switch (vh_cr3_guest_write(st, gpa, 1, false)) {
		case CR3G_W_DENY:
			return stale(vm) ? 1 : vh_gp(vcpu);
		case CR3G_W_ALLOW:
			break;
		default:	/* released, gone, or try again */
			return 1;
		}
	}
	if (!has_exact(vm, page, cls) || ranges_hit(vm, gpa, 1)) {
		if (stale(vm))
			return 1;
		vmlog_wp_write_block++;
		warn_n(vmlog_wp_write_block,
		       "[VMLOG-WP] write_block count=%lu gpa=0x%llx rip=0x%lx (GP injected: %s)\n",
		       vmlog_wp_write_block, page, rip, cls & VH_XOM ? "xom-write" : "exact");
		return vh_gp(vcpu);
	}

	/* outside the exact range: emulate with the page kept protected */
	st->hid = false;
	r = stock(x86_decode_emulated_instruction)(vcpu, 0, NULL, 0);
	if (st->hid)		/* decoded from the zeroes given for hidden bytes */
		return vh_stop(vcpu, "recorder code used to store into a protected page");
	if (r) {
		if (stale(vm))
			return 1;
		vmlog_wp_emulate_failed++;
		warn_n(vmlog_wp_emulate_failed,
		       "[VMLOG-EMU] emulate_failed count=%lu gpa=0x%llx rip=0x%lx (GP injected)\n",
		       vmlog_wp_emulate_failed, page, rip);
		return vh_gp(vcpu);
	}
	vmlog_wp_emulated++;
	return stock(kvm_emulate_instruction)(vcpu, EMULTYPE_NO_DECODE);
}

/* ------------------------------------------------------- emulated stores ----
 *
 * Two layers.  The outer functions (emulator_write_emulated and friends) mark
 * the vCPU as emulating a store and turn a refusal into a #GP at the storing
 * instruction.  The refusal itself is decided in the inner ones, at the address
 * KVM is about to write -- deciding it outside, from a translation of our own,
 * would leave room to change the mapping in between.
 */
#define PROPAGATE_FAULT 2	/* X86EMUL_PROPAGATE_FAULT */

static bool blocked(struct vh_vcpu *st, gpa_t gpa, unsigned int len)
{
	struct vh_vm *vm = st->vm;
	u32 cls;

	if (vh_cr3_guest_write(st, gpa, len, true) == CR3G_W_DENY)
		return !stale(vm);
	cls = vh_cls(vm, gpa_to_gfn(gpa));
	if (!cls)
		return false;
	if (has_exact(vm, gpa & PAGE_MASK, cls) && !ranges_hit(vm, gpa, len))
		return false;
	if (stale(vm))
		return false;
	vmlog_wp_emulated_blocked++;
	WRITE_ONCE(st->emul_wr, 0);
	pr_warn_ratelimited("[VMLOG-EMU] write_block count=%lu gpa=0x%llx bytes=%u (GP injected)\n",
			    vmlog_wp_emulated_blocked, gpa, len);
	return true;
}

static int store_done(struct vh_vcpu *st, int r, struct x86_exc *e)
{
	st->emul = 0;
	WRITE_ONCE(st->emul_wr, 0);
	if (!st->denied)
		return r;
	st->denied = false;
	e->vector = X86_TRAP_GP;
	e->error_code_valid = true;
	e->error_code = 0;
	e->nested_page_fault = false;
	return PROPAGATE_FAULT;
}

static struct vh_vcpu *store_begin(struct kvm_vcpu *vcpu, int how, int bit)
{
	struct vh_vcpu *st = vh_st(vcpu);

	st->emul = how;
	st->denied = false;
	pass_to(st, bit);
	return st;
}

int vh_write_emulated(void *ctxt, unsigned long a, const void *val, unsigned int n, struct x86_exc *e)
{
	struct vh_vcpu *st = store_begin(*(struct kvm_vcpu **)ctxt, 1, P_WEMU);

	return store_done(st, stock(emulator_write_emulated)(ctxt, a, val, n, e), e);
}

int vh_write_std(void *ctxt, unsigned long a, void *val, unsigned int n, struct x86_exc *e, bool sys)
{
	struct vh_vcpu *st = store_begin(*(struct kvm_vcpu **)ctxt, 1, P_WSTD);

	return store_done(st, stock(emulator_write_std)(ctxt, a, val, n, e, sys), e);
}

int vh_write_sys(struct kvm_vcpu *vcpu, gva_t a, void *val, unsigned int n, struct x86_exc *e)
{
	struct vh_vcpu *st = store_begin(vcpu, 1, P_WSYS);

	return store_done(st, stock(kvm_write_guest_virt_system)(vcpu, a, val, n, e), e);
}

int vh_cmpxchg_emulated(void *ctxt, unsigned long a, const void *old, const void *new,
			unsigned int n, struct x86_exc *e)
{
	struct vh_vcpu *st = store_begin(*(struct kvm_vcpu **)ctxt, 2, P_CMPX);

	st->cx_off = a & ~PAGE_MASK;
	st->cx_len = n;
	return store_done(st, stock(emulator_cmpxchg_emulated)(ctxt, a, old, new, n, e), e);
}

/* kvm_vcpu_write_guest(): the bytes are about to land. */
int vh_write_guest(struct kvm_vcpu *vcpu, gpa_t gpa, const void *d, unsigned long n)
{
	struct vh_vcpu *st = vh_st(vcpu);
	unsigned long at, len;
	bool alone = !st->emul;		/* not inside one of the three above */
	int r = 0;

	/* usually one piece; a state save or a clock area can span two pages, and is
	 * written whole or not at all */
	for (at = 0; !st->denied && at < n; at += len) {
		len = min(n - at, PAGE_SIZE - ((gpa + at) & ~PAGE_MASK));
		if (blocked(st, gpa + at, len))
			st->denied = true;
	}
	if (!st->denied) {	/* else: an error would be retried as MMIO, by QEMU */
		pass_to(st, P_WGUEST);
		st->checked = true;
		r = stock(kvm_vcpu_write_guest)(vcpu, gpa, d, n);
		st->checked = false;
	}
	if (alone) {
		st->denied = false;
		WRITE_ONCE(st->emul_wr, 0);
	}
	return r;
}

int vh_write_guest_page(struct kvm_vcpu *vcpu, gfn_t gfn, const void *d, int off, int n)
{
	return vh_write_guest(vcpu, gfn_to_gpa(gfn) + off, d, n);
}

/* KVM writing for the VM as a whole (hooks.c: vm_write()).  Refused as if there were no
 * memory, which is what a guest that named such an address is told. */
bool vh_vm_denied(struct vh_vm *vm, gpa_t gpa, unsigned long n)
{
	unsigned long at, len;
	u32 cls;

	for (at = 0; at < n; at += len) {
		len = min(n - at, PAGE_SIZE - ((gpa + at) & ~PAGE_MASK));
		cls = vh_cls(vm, gpa_to_gfn(gpa + at));
		if (cls && (!has_exact(vm, (gpa + at) & PAGE_MASK, cls) || (cls & VH_ROOT) ||
			    ranges_hit(vm, gpa + at, len)))
			return true;
	}
	return false;
}

static struct vh_vcpu *vm_write_begin(struct kvm *kvm, gpa_t gpa, unsigned long n)
{
	struct vh_vm *vm = vh_find(kvm);
	struct kvm_vcpu *v = stock(kvm_get_running_vcpu)();
	struct vh_vcpu *st = v && v->kvm == kvm ? vh_st(v) : NULL;
	unsigned long at, len;

	if (!st)
		return NULL;
	if (vh_window(vm, gpa, n)) {
		vh_window_probe(st, gpa);
		return NULL;
	}
	for (at = 0; at < n; at += len) {
		len = min(n - at, PAGE_SIZE - ((gpa + at) & ~PAGE_MASK));
		if (blocked(st, gpa + at, len))
			return NULL;
	}
	st->checked = true;
	return st;
}
static int vm_write_end(struct vh_vcpu *st, int r)
{
	st->checked = false;
	WRITE_ONCE(st->emul_wr, 0);
	return r;
}

int vh_vm_write(struct kvm *kvm, gpa_t gpa, const void *d, unsigned long n)
{
	struct vh_vcpu *st = vm_write_begin(kvm, gpa, n);

	return st ? vm_write_end(st, stock(kvm_write_guest)(kvm, gpa, d, n)) : -EFAULT;
}

int vh_vm_write_page(struct kvm *kvm, gfn_t gfn, const void *d, int off, int n)
{
	struct vh_vcpu *st = vm_write_begin(kvm, gfn_to_gpa(gfn) + off, n);

	return st ? vm_write_end(st, stock(kvm_write_guest_page)(kvm, gfn, d, off, n)) : -EFAULT;
}

int vh_vm_write_cached(struct kvm *kvm, struct gfn_to_hva_cache *c, void *d, unsigned long n)
{
	struct vh_vcpu *st = vm_write_begin(kvm, c->gpa, n);

	return st ? vm_write_end(st, stock(kvm_write_guest_cached)(kvm, c, d, n)) : -EFAULT;
}

int vh_vm_write_offset(struct kvm *kvm, struct gfn_to_hva_cache *c, void *d, unsigned int off, unsigned long n)
{
	struct vh_vcpu *st = vm_write_begin(kvm, c->gpa + off, n);

	return st ? vm_write_end(st, stock(kvm_write_guest_offset_cached)(kvm, c, d, off, n)) : -EFAULT;
}

/* emulator_cmpxchg_emulated() resolving the page it will exchange in.  Refusing
 * sends it to its "write instead" path, which vh_write_guest() then drops. */
unsigned long vh_cmpxchg_hva(struct kvm_vcpu *vcpu, gfn_t gfn)
{
	struct vh_vcpu *st = vh_st(vcpu);

	st->emul = 1;
	if (blocked(st, gfn_to_gpa(gfn) | st->cx_off, st->cx_len)) {
		st->denied = true;
		return PAGE_OFFSET;	/* KVM_HVA_ERR_BAD */
	}
	return stock(kvm_vcpu_gfn_to_hva)(vcpu, gfn);
}

/* An execute-only page read by KVM on the guest's behalf -- the emulator, a VMX
 * instruction's operand, a task switch: the guest gets zeroes. */
int vh_read_hidden_page(struct kvm_vcpu *vcpu, gfn_t gfn, void *d, int off, int n)
{
	struct vh_vcpu *st = vh_st(vcpu);

	if (stale(st->vm))
		return stock(kvm_vcpu_read_guest_page)(vcpu, gfn, d, off, n);
	vmlog_xom_emul_read++;
	st->hid = true;
	data_inc(st, DATA_XOM_READ_PROBE_OFF);
	memset(d, 0, n);
	return 0;
}

int vh_read_hidden(struct kvm_vcpu *vcpu, gpa_t gpa, void *d, unsigned long n)
{
	struct vh_vcpu *st = vh_st(vcpu);
	unsigned long at, len;
	int r;

	stale(st->vm);
	for (at = 0; at < n; at += len) {
		len = min(n - at, PAGE_SIZE - ((gpa + at) & ~PAGE_MASK));
		if (vh_cls(st->vm, gpa_to_gfn(gpa + at)) & VH_XOM) {
			vh_read_hidden_page(vcpu, 0, d + at, 0, len);
			continue;
		}
		pass_to(st, P_RGUEST);
		r = stock(kvm_vcpu_read_guest)(vcpu, gpa + at, d + at, len);
		if (r)
			return r;
	}
	return 0;
}
