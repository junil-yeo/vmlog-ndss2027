// SPDX-License-Identifier: GPL-2.0
/*
 * isolate.c -- the protected view (EPT[1]), the crossing into it, and the
 * registry the flusher finds a VM's rings through.
 *
 * Layout, offsets and the crossing's register contract are vmlog_abi.h and
 * logger_trampoline.S.
 *
 * How it is done beside an unmodified KVM:
 *   - The four hidden pages of the view-0 bounce tables live in a private
 *     memory slot KVM reserves for the real-mode identity map and leaves unused
 *     on every CPU with unrestricted guest.  It is created here at VMCALL 101,
 *     with kvm->srcu dropped around the call as KVM's own APIC-page code does.
 *   - Nothing is allocated for a VM that never asks for it.
 *   - View 1 maps its tables read-only, its code read+execute and its data
 *     without execute; accessed and dirty are preset so the walker never writes.
 *   - Teardown forces every vCPU out of the view before the view is freed.
 *   - 5-level guests (LA57) get a 5-level bounce table.
 */
#include "vh.h"
#include <linux/delay.h>
#include <linux/debugfs.h>
#include <linux/random.h>
#include <linux/vmalloc.h>

#define VCPUS_PER_VM	VH_VCPUS
#define RING_PAGES	(INGRESS_BUF_SIZE / PAGE_SIZE)

extern const char logger_trampoline_image[PAGE_SIZE];
extern const char logger_trampoline_cap_patch[];

/* Hidden base: random in [lo, hi - 1 GB).  Outside guest RAM and below the guest's
 * physical address width; an overlap with any memory slot is detected and redrawn. */
static unsigned long long vmlog_bounce_lo = 0x1000000000ULL;
static unsigned long long vmlog_bounce_hi = 0x4000000000ULL;
module_param(vmlog_bounce_lo, ullong, 0444);
module_param(vmlog_bounce_hi, ullong, 0444);

static LIST_HEAD(vms);
static DEFINE_SPINLOCK(vms_lock);
static u64 epoch_ctr;

/* ------------------------------------------------- live ingress ring size ---- */
static unsigned int ingress_ring_size_kb = 1024;
static DEFINE_SPINLOCK(resize_lock);

static u32 ring_cap(unsigned int kb)
{
	return (kb * 1024U - INGRESS_BUF_HDR_SIZE) / SLOT_SIZE;
}

static u32 *cap_imm(struct vh_vm *vm)
{
	return page_address(vm->tramp) + (vm->stub_gva & ~PAGE_MASK) +
	       (logger_trampoline_cap_patch - logger_trampoline_image) + 3;
}

static int ring_kb_set(const char *val, const struct kernel_param *kp)
{
	struct vh_vm *vm;
	unsigned int kb;
	int i, rc = kstrtouint(val, 0, &kb);

	if (rc)
		return rc;
	if (kb < 4 || kb > 1024 || (kb & (kb - 1)))
		return -EINVAL;
	spin_lock(&vms_lock);
	spin_lock(&resize_lock);
	list_for_each_entry(vm, &vms, link)
		if (vm->ready && !IS_ALIGNED((unsigned long)cap_imm(vm), 4)) {
			/* the store would not be atomic for a running vCPU */
			pr_warn("[KVM-EPT] ingress_ring_size_kb: slot %d cannot be resized live; nothing changed\n",
				vm->slot);
			rc = -EBUSY;
		}
	if (rc)
		goto out;
	ingress_ring_size_kb = kb;
	list_for_each_entry(vm, &vms, link) {
		if (!vm->ready)
			continue;
		WRITE_ONCE(*cap_imm(vm), ring_cap(kb));
		for (i = 0; i < vm->nv; i++) {
			u32 *h;

			if (!vm->v[i].ring)
				continue;
			h = vm->v[i].ring;
			vm->v[i].cap = ring_cap(kb);

			WRITE_ONCE(h[0], 0);
			WRITE_ONCE(h[1], 0);
		}
		pr_warn("[KVM-EPT] ingress_ring_size_kb live-resized to %u (eff_cap=%u)\n", kb, ring_cap(kb));
	}
out:
	spin_unlock(&resize_lock);
	spin_unlock(&vms_lock);
	return rc;
}
static const struct kernel_param_ops ring_kb_ops = { .set = ring_kb_set, .get = param_get_uint };
module_param_cb(ingress_ring_size_kb, &ring_kb_ops, &ingress_ring_size_kb, 0644);

/* --------------------------------------------------------------- registry ----
 * A VM is named by (slot, epoch); accessors return NULL once it is gone. */
int vmlog_vm_active(int *slots, u64 *epochs, int max)
{
	struct vh_vm *vm;
	int n = 0;

	spin_lock(&vms_lock);
	list_for_each_entry(vm, &vms, link) {
		if (!vm->active)
			continue;
		if (n < max) {
			slots[n] = vm->slot;
			epochs[n] = vm->epoch;
		}
		n++;
	}
	spin_unlock(&vms_lock);
	return n;
}
EXPORT_SYMBOL_GPL(vmlog_vm_active);

static void *page_of(int slot, u64 epoch, int id, bool data)
{
	struct vh_vm *vm;
	void *va = NULL;
	int i;

	spin_lock(&vms_lock);
	list_for_each_entry(vm, &vms, link)
		if (vm->slot == slot && vm->epoch == epoch && vm->active)
			for (i = 0; i < vm->nv; i++)
				if (i == id && vm->v[i].ring)
					va = data ? page_address(vm->v[i].data) : vm->v[i].ring;
	spin_unlock(&vms_lock);
	return va;
}
void *vmlog_vm_ingress_va(int slot, u64 epoch, int vcpu) { return page_of(slot, epoch, vcpu, false); }
void *vmlog_vm_data_va(int slot, u64 epoch, int vcpu) { return page_of(slot, epoch, vcpu, true); }
int vmlog_vm_vcpus_per_vm(void) { return VCPUS_PER_VM; }
EXPORT_SYMBOL_GPL(vmlog_vm_ingress_va);
EXPORT_SYMBOL_GPL(vmlog_vm_data_va);
EXPORT_SYMBOL_GPL(vmlog_vm_vcpus_per_vm);

/* The flusher holds a VM for as long as its threads look at the rings, so a VM
 * that is killed under it leaves the memory valid until the threads are gone. */
bool vmlog_vm_hold(int slot, u64 epoch)
{
	struct vh_vm *vm;
	bool ok = false;

	spin_lock(&vms_lock);
	list_for_each_entry(vm, &vms, link)
		if (vm->slot == slot && vm->epoch == epoch && vm->active) {
			refcount_inc(&vm->ref);
			ok = true;
			break;
		}
	spin_unlock(&vms_lock);
	return ok;
}
EXPORT_SYMBOL_GPL(vmlog_vm_hold);

/* The exit handlers run with kvm->srcu held, and changing memory slots waits for it. */
static void srcu_off(struct kvm_vcpu *vcpu)
{
#if VER(5, 19)
	kvm_vcpu_srcu_read_unlock(vcpu);
#else
	srcu_read_unlock(&vcpu->kvm->srcu, vcpu->srcu_idx);
#endif
}
static void srcu_on(struct kvm_vcpu *vcpu)
{
#if VER(5, 19)
	kvm_vcpu_srcu_read_lock(vcpu);
#else
	vcpu->srcu_idx = srcu_read_lock(&vcpu->kvm->srcu);
#endif
}

static DECLARE_WAIT_QUEUE_HEAD(put_wq);

void vh_put(struct vh_vm *vm)
{
	int i;

	/* under the lock, so that the count and the waiter are done with vm before the
	 * last holder frees it */
	spin_lock(&vms_lock);
	i = refcount_dec_and_test(&vm->ref);
	wake_up_all(&put_wq);
	spin_unlock(&vms_lock);
	if (!i)
		return;
	if (vm->slot >= 0) {
		/* while the VM is on the list its slot number is taken */
		vmlog_staging_slot_free(vm->slot);
		spin_lock(&vms_lock);
		list_del(&vm->link);
		spin_unlock(&vms_lock);
		pr_info("[VMLOG] VM released: slot=%d\n", vm->slot);
	}
	for (i = 0; i < VH_VCPUS; i++) {
		struct vh_vcpu *st = &vm->v[i];

		free_page((unsigned long)st->list);
		if (st->data)
			__free_page(st->data);
		vfree(st->ring);
	}
	kvfree(vm->v);
	synchronize_rcu();
	kfree(vm);
}

void vmlog_vm_put(int slot, u64 epoch)
{
	struct vh_vm *vm, *hit = NULL;

	spin_lock(&vms_lock);
	list_for_each_entry(vm, &vms, link)
		if (vm->slot == slot && vm->epoch == epoch)
			hit = vm;
	spin_unlock(&vms_lock);
	if (hit)
		vh_put(hit);
}
EXPORT_SYMBOL_GPL(vmlog_vm_put);

/* After a teardown the guest asked for: until the flusher has written out what the rings
 * hold and let go, so that the log is whole when the call returns and what is recorded
 * next goes to a new file.  Returns at once without a flusher.  A disk that does not keep up
 * must not hold up the VM: not its memory slots, not QEMU when it wants the vCPU, and not
 * the guest for so long that it reports a lockup. */
void vh_quiesce(struct kvm_vcpu *vcpu, struct vh_vm *vm)
{
	if (refcount_read(&vm->ref) == 1)
		return;
	srcu_off(vcpu);
	if (wait_event_interruptible_timeout(put_wq, refcount_read(&vm->ref) == 1, 8 * HZ) <= 0)
		pr_info("[VMLOG] slot %d: the flusher is still writing the log out; not waiting on\n", vm->slot);
	srcu_on(vcpu);
}

static int vm_register(struct vh_vm *vm)
{
	struct vh_vm *o;
	bool used;
	int s;

	spin_lock(&vms_lock);
	if (vm->slot < 0) {
		for (s = 0, used = true; used; s += used) {
			used = false;
			list_for_each_entry(o, &vms, link)
				used |= o->slot == s;
		}
		vm->slot = s;
		vm->epoch = ++epoch_ctr;
		list_add_tail(&vm->link, &vms);
	}
	spin_unlock(&vms_lock);
	s = vmlog_staging_slot_alloc(vm->slot);
	if (s)
		return s;
	spin_lock(&vms_lock);
	vm->active = true;
	spin_unlock(&vms_lock);
	pr_info("[VMLOG] VM registered: slot=%d\n", vm->slot);
	return 0;
}

/* per-vCPU data page of slot 0, where the parser reads it */
static struct dentry *dbg[VCPUS_PER_VM];
static ssize_t dbg_read(struct file *f, char __user *b, size_t n, loff_t *o)
{
	long id = (long)f->private_data;
	struct vh_vm *vm;
	ssize_t r = 0;
	void *copy = (void *)__get_free_page(GFP_KERNEL);
	bool ok = false;
	int i;

	if (!copy)
		return -ENOMEM;
	spin_lock(&vms_lock);
	list_for_each_entry(vm, &vms, link)
		if (vm->slot == 0 && vm->active)
			for (i = 0; i < vm->nv; i++)
				if (i == id && vm->v[i].data) {
					memcpy(copy, page_address(vm->v[i].data), PAGE_SIZE);
					ok = true;
				}
	spin_unlock(&vms_lock);
	if (ok)
		r = simple_read_from_buffer(b, n, o, copy, PAGE_SIZE);
	free_page((unsigned long)copy);
	return r;
}
static const struct file_operations dbg_fops = { .owner = THIS_MODULE, .open = simple_open, .read = dbg_read };

int vh_isolate_init(void)
{
	struct dentry *d = debugfs_lookup("kvm", NULL);
	char name[48];
	long i;

	for (i = 0; d && i < VCPUS_PER_VM; i++) {
		snprintf(name, sizeof(name), "vmlog_per_vcpu_data_page_%ld", i);
		dbg[i] = debugfs_create_file(name, 0444, d, (void *)i, &dbg_fops);
	}
	dput(d);
	return vmlog_staging_init();
}

void vh_isolate_exit(void)
{
	int i;

	for (i = 0; i < VCPUS_PER_VM; i++)
		debugfs_remove(dbg[i]);
	vmlog_staging_exit();
}

/* --------------------------------------------------------- the hidden slot ---- */
#define SLOT_ID (KVM_USER_MEM_SLOTS + 2)	/* IDENTITY_PAGETABLE_PRIVATE_MEMSLOT */

static bool memory_in(struct kvm *kvm, u64 s, u64 e)
{
	struct kvm_memory_slot *m;
	int bkt;

#if VER(5, 17)
	kvm_for_each_memslot(m, bkt, kvm_memslots(kvm))
		if (m->base_gfn < gpa_to_gfn(e) && m->base_gfn + m->npages > gpa_to_gfn(s))
			return true;
#else
	bkt = 0;
	kvm_for_each_memslot(m, kvm_memslots(kvm))
		if (m->base_gfn < gpa_to_gfn(e) && m->base_gfn + m->npages > gpa_to_gfn(s))
			return true;
	(void)bkt;
#endif
	return false;
}

/* Is the guest a hypervisor already?  VMXE is never left to the guest. */
bool vh_vmx_on(struct kvm *kvm)
{
	struct kvm_vcpu *v;
	unsigned long i;

	kvm_for_each_vcpu(i, v, kvm)
		if (READ_ONCE(v->arch.cr4) & X86_CR4_VMXE)
			return true;
	return false;
}

/* Before vm->lock is taken, never under it: creating a slot waits for every reader of
 * kvm->srcu, and each vCPU handling an exit is one -- also one that waits for the lock. */
int hidden_slot(struct kvm_vcpu *vcpu, struct vh_vm *vm)
{
	u64 lo = round_up((u64)vmlog_bounce_lo, PAGE_SIZE), hi = vmlog_bounce_hi, base = 0, win = 0, in;
	void __user *u = ERR_PTR(-EEXIST);
	int tries, ret = 0;

	if (smp_load_acquire(&vm->base))
		return 0;
	if (!(rd(SECONDARY_VM_EXEC_CONTROL) & SECONDARY_EXEC_UNRESTRICTED_GUEST))
		return -EOPNOTSUPP;	/* KVM uses the slot itself then */
	hi = min(hi, 1ULL << min_t(int, vcpu->arch.maxphyaddr, 46));
	if (hi <= lo + BPT_WATCH_WINDOW_SIZE)
		return -ERANGE;
	hi -= BPT_WATCH_WINDOW_SIZE;

	srcu_off(vcpu);
	mutex_lock(&vcpu->kvm->slots_lock);
	for (tries = 0; tries < 64 && !vm->base; tries++) {
		/* The window anywhere, the tables anywhere in it (and a little below its
		 * end), so that a search from either side is noticed before it arrives. */
		get_random_bytes(&win, sizeof(win));
		get_random_bytes(&in, sizeof(in));
		win = lo + (win % ((hi - lo) >> PAGE_SHIFT)) * PAGE_SIZE;
		if (memory_in(vcpu->kvm, win, win + BPT_WATCH_WINDOW_SIZE))
			continue;	/* a big guest's own memory is not to be watched */
		base = win + (in % ((BPT_WATCH_WINDOW_SIZE - SZ_4M) >> PAGE_SHIFT)) * PAGE_SIZE;
		u = stock(__x86_set_memory_region)(vcpu->kvm, SLOT_ID, base, BOUNCE_GUEST_PT_MAX * PAGE_SIZE);
		if (!IS_ERR(u) || PTR_ERR(u) != -EEXIST)
			break;
	}
	if (!IS_ERR_OR_NULL(u)) {
		vm->base_u = u;
		vm->win = win;
		vm->win_end = win + BPT_WATCH_WINDOW_SIZE;
		smp_store_release(&vm->base, base);
		pr_warn("[KVM-EPT] bounce-PT memslot reserved @GPA 0x%llx (randomized)\n", base);
	}
	mutex_unlock(&vcpu->kvm->slots_lock);
	srcu_on(vcpu);
	if (!vm->base) {
		ret = IS_ERR(u) ? PTR_ERR(u) : -ENOMEM;
		pr_err("[KVM-EPT] bounce-PT: no hidden slot (%d)\n", ret);
	}
	return ret;
}

/* ----------------------------------------------------------- building view 1 ---- */
#define NO_VE	BIT_ULL(63)	/* suppress #VE, for kernels that turn it on */
#define E_R	(1ULL | 0x70 | NO_VE)	/* write-back, ignore PAT */
#define E_RX	(5ULL | 0x70 | NO_VE)
#define E_RW	(3ULL | 0x70 | NO_VE)
#define PG_TAB	0x67ULL		/* present, write, user, accessed, dirty */
#define PG_CODE	0x61ULL
#define PG_DATA	(0x63ULL | BIT_ULL(63))
/* labels for view-1 pages, at offsets no view-0 page has */
#define G2(vm, i)	((vm)->base + 0x8000 + (i) * PAGE_SIZE)
#define GDATA(vm)	((vm)->base + (DATA_GPA - BPT_BASE_DEFAULT))
#define GRING(vm)	((vm)->base + (INGRESS_BUF_GPA - BPT_BASE_DEFAULT))

static u64 *newpg(struct vh_vm *vm, u64 fill)
{
	struct page *p;
	u64 *t;
	int i;

	if (!(vm->n1 % 512)) {
		struct page **n = kvcalloc(vm->n1 + 512, sizeof(*n), GFP_KERNEL_ACCOUNT);

		if (!n)
			return NULL;
		if (vm->n1)
			memcpy(n, vm->pages1, vm->n1 * sizeof(*n));
		kvfree(vm->pages1);
		vm->pages1 = n;
	}
	p = alloc_page(GFP_KERNEL_ACCOUNT | __GFP_ZERO);
	if (!p)
		return NULL;
	vm->pages1[vm->n1++] = p;
	t = page_address(p);
	for (i = 0; fill && i < 512; i++)
		t[i] = fill;
	return t;
}

static int map1(struct vh_vm *vm, u64 *root, u64 gpa, void *va, u64 prot)
{
	u64 *t = root, *n;
	int l;

	for (l = 3; l; l--) {
		u64 *e = &t[(gpa >> (12 + 9 * l)) & 511];

		if (!(*e & 7)) {
			n = newpg(vm, NO_VE);
			if (!n)
				return -ENOMEM;
			*e = virt_to_phys(n) | 7;
		}
		t = phys_to_virt(*e & 0x000ffffffffff000ULL);
	}
	t[(gpa >> 12) & 511] = virt_to_phys(va) | prot;
	return 0;
}

#define IDX(va, lvl) (((va) >> (12 + 9 * (lvl))) & 511)	/* lvl 0 = PTE */

/* one path through nlev tables t[], named to the guest by g(i) */
#define CHAIN(vm, t, g, va, leaf) do { int _i; for (_i = 0; _i < (vm)->nlev; _i++)	\
	(t)[_i][IDX(va, (vm)->nlev - 1 - _i)] =					\
		_i == (vm)->nlev - 1 ? (leaf) : (g(vm, _i + 1) | PG_TAB); } while (0)
#define G1(vm, i)	((vm)->base + (i) * PAGE_SIZE)

int build_vcpu(struct vh_vm *vm, struct vh_vcpu *st)
{
	u64 *root, *a[5], *b[5], leaf = vm->stub_gpa | PG_CODE;
	int i, r = 0;

	if (!st->list)
		st->list = (u64 *)get_zeroed_page(GFP_KERNEL_ACCOUNT);
	/* Mapped page by page below, so it need not be one piece: a host that has been up
	 * for long may have no free megabyte in a row.  Not charged to the VM's cgroup,
	 * whose limit knows nothing of it. */
	if (!st->ring)
		st->ring = vzalloc(INGRESS_BUF_SIZE);
	if (!st->data) {
		st->data = alloc_page(GFP_KERNEL_ACCOUNT | __GFP_ZERO);
		/* here and not further down: a setup that fails after this is tried again */
		if (st->data) {
			*(u64 *)(page_address(st->data) + DATA_MAGIC_OFF) = DATA_PAGE_MAGIC;
			*(u64 *)(page_address(st->data) + DATA_TRANS_HEADER_OFF) =
				(u64)st->vcpu->vcpu_idx << 56;
		}
	}
	root = newpg(vm, NO_VE);
	if (!st->list || !st->ring || !st->data || !root)
		return -ENOMEM;
	/* A ring and a counter used before go on where they were: what is still in the
	 * ring belongs to the log, and the flusher may be reading it right now. */
	if (st->cap != ring_cap(ingress_ring_size_kb))
		memset(st->ring, 0, INGRESS_BUF_HDR_SIZE);
	st->cap = ring_cap(ingress_ring_size_kb);

	for (i = 0; i < vm->nlev; i++) {
		a[i] = newpg(vm, 0);
		b[i] = i ? newpg(vm, 0) : a[0];
		if (!a[i] || !b[i])
			return -ENOMEM;
		r |= map1(vm, root, G1(vm, i), a[i], E_R);
		if (i)
			r |= map1(vm, root, G2(vm, i), b[i], E_R);
	}
	CHAIN(vm, a, G1, vm->stub_gva, leaf);
	CHAIN(vm, b, G2, DATA_GVA, GDATA(vm) | PG_DATA);
	for (i = 0; i < RING_PAGES; i++) {
		b[vm->nlev - 1][IDX(INGRESS_BUF_GVA, 0) + i] = (GRING(vm) + i * PAGE_SIZE) | PG_DATA;
		r |= map1(vm, root, GRING(vm) + i * PAGE_SIZE,
			  page_address(vmalloc_to_page(st->ring + i * PAGE_SIZE)), E_RW);
	}
	r |= map1(vm, root, GDATA(vm), page_address(st->data), E_RW);
	r |= map1(vm, root, vm->stub_gpa, page_address(vm->tramp), E_RX);
	if (r)
		return -ENOMEM;
	smp_store_release(&st->eptp1, virt_to_phys(root) | 0x1e);	/* write-back, 4 levels, no A/D */
	return 0;
}

/* What can be refused without keeping anything. */
int vh_setup_ok(struct kvm_vcpu *vcpu, u64 stub_gva)
{
	/* the crossing's CR3 writes set the no-flush bit, reserved without PCID */
	if (!(rd(GUEST_CR4) & X86_CR4_PCIDE)) {
		pr_err_ratelimited("[KVM-EPT]   guest CR4.PCIDE=0 - the crossing needs PCID; aborting\n");
		return -EOPNOTSUPP;
	}
#if !VER(6, 8) || defined(CONFIG_KVM_HYPERV)
	/* Hyper-V's MSRs and calls name pages for KVM to read and write, past every gate.  A
	 * Linux guest that is offered them (hv-*) and KVM's own takes KVM's; they stay
	 * closed from here on (vh_set_msr_deny()). */
	if (vcpu->arch.hyperv_enabled && vcpu->kvm->arch.hyperv.hv_guest_os_id) {
		pr_err_ratelimited("[KVM-EPT]   the guest uses Hyper-V enlightenments; aborting\n");
		return -EOPNOTSUPP;
	}
#endif
	/* With the interrupt controller in userspace an INIT looks like a reset */
	if (!vcpu->arch.apic) {
		pr_err_ratelimited("[KVM-EPT]   kernel_irqchip=off is not supported; aborting\n");
		return -EOPNOTSUPP;
	}
	if ((stub_gva & ~PAGE_MASK) + VMFUNC_RETURN_ANCHOR_OFF + 16 > PAGE_SIZE ||
	    vcpu->kvm->created_vcpus > VCPUS_PER_VM)
		return -EINVAL;
	return 0;
}

/* Called with vm->lock held, the hidden slot made, the stub in place and not yet
 * reachable. */
int vh_setup(struct kvm_vcpu *vcpu, struct vh_vm *vm, u64 stub_gva, u64 stub_gpa)
{
	u64 cr4 = rd(GUEST_CR4), off = stub_gva & ~PAGE_MASK, imm, was = 0;
	u64 *z, *t[5];
	u8 *tr;
	int i, ret;

	if (vm->ready)
		return -EBUSY;
	if (!vm->base)
		return -ENXIO;
	/* the stub's CR3 immediate must be the placeholder */
	if (stock(kvm_vcpu_read_guest)(vcpu, (stub_gpa & PAGE_MASK) + off + BPT_STUB_IMM_OFF, &was, 8) ||
	    was != BPT_CR3_PLACEHOLDER) {
		pr_err_ratelimited("[KVM-EPT]   stub imm sentinel mismatch: got 0x%llx\n", was);
		return -EINVAL;
	}
	vm->nlev = cr4 & X86_CR4_LA57 ? 5 : 4;
	vm->stub_gva = stub_gva;
	vm->stub_gpa = stub_gpa & PAGE_MASK;
	/* view 1's code page: the committer at the stub's own address, int3 around */
	ret = -ENOMEM;
	tr = (u8 *)newpg(vm, 0);
	if (!tr)
		goto err;
	vm->tramp = virt_to_page(tr);
	memset(tr, 0xcc, PAGE_SIZE);
	memcpy(tr + off + VMFUNC_STUB_ENTRY_END_OFF, logger_trampoline_image + VMFUNC_STUB_ENTRY_END_OFF,
	       VMFUNC_RETURN_ANCHOR_OFF - VMFUNC_STUB_ENTRY_END_OFF);
	*cap_imm(vm) = ring_cap(ingress_ring_size_kb);

	/* view 0's bounce tables, in the hidden slot: they map the stub and nothing else */
	z = kzalloc(BOUNCE_GUEST_PT_MAX * PAGE_SIZE, GFP_KERNEL);
	if (!z)
		goto err;
	for (i = 0; i < 5; i++)
		t[i] = z + i * 512;
	CHAIN(vm, t, G1, stub_gva, vm->stub_gpa | PG_CODE);
	ret = copy_to_user(vm->base_u, z, BOUNCE_GUEST_PT_MAX * PAGE_SIZE) ? -EFAULT : 0;
	kfree(z);
	if (ret)
		goto err;

	for (i = 0; i < vm->nv; i++) {
		ret = build_vcpu(vm, &vm->v[i]);
		if (ret)
			goto err;
	}

	imm = vm->base | 0xFFF | BIT_ULL(63);
	ret = -EFAULT;
	if (stock(kvm_vcpu_write_guest)(vcpu, vm->stub_gpa + off + BPT_STUB_IMM_OFF, &imm, 8))
		goto err;
	ret = vm_register(vm);
	if (ret)
		goto err;
	/* Nothing in the guest writes the bounce tables; accessed and dirty are preset,
	 * so the walker does not either -- unless EPT A/D is on, when each of its reads
	 * counts as a write and they can only be hidden, not locked. */
	for (i = 0; !vh_eptp_ad() && i < vm->nlev; i++)
		if (vh_page_add(vm, gpa_to_gfn(vm->base) + i, VH_TAB))
			pr_warn("[KVM-EPT]   bounce table %d not locked\n", i);

	/* publish; when this returns no vCPU can run guest code again without
	 * passing kvm_entry, where vh_arm_vcpu() sets up its VMCS */
	vm->gen++;
	smp_store_release(&vm->ready, true);
	stock(kvm_make_all_cpus_request)(vm->kvm, KVM_REQ_TLB_FLUSH);
	stock(kvm_make_all_cpus_request)(vm->kvm, KVM_REQ_OUTSIDE_GUEST_MODE);
	pr_warn("[KVM-EPT] VMCALL 101 complete: slot %d, %d vCPUs, %d-level guest\n",
		vm->slot, vm->nv, vm->nlev);
	return 0;
err:
	vh_isolate_free(vm);
	return ret;
}

int vmcall_setup_ept(struct kvm_vcpu *vcpu)
{
	struct vh_vm *vm;
	int r = vh_setup_ok(vcpu, reg(vcpu, RBX));

	if (r)
		return vh_ret(vcpu, r);
	vm = vh_create(vcpu);
	r = vm ? hidden_slot(vcpu, vm) : -ENOMEM;
	if (!r) {
		mutex_lock(&vm->lock);
		r = vh_setup(vcpu, vm, reg(vcpu, RBX), reg(vcpu, RCX));
		mutex_unlock(&vm->lock);
	}
	if (vm)
		vh_done(vm);
	if (r)
		pr_err("[KVM-EPT] VMCALL 101 failed: %d\n", r);
	return vh_ret(vcpu, r);
}

/* At kvm_entry, interrupts off, this vCPU's VMCS loaded.  Also for a vCPU that slept
 * through a teardown and a new setup: what it was armed with is gone. */
void vh_arm_vcpu(struct vh_vcpu *st)
{
	if (st->on && rd(EPT_POINTER) == st->armed)
		wr(EPT_POINTER, st->list[0]);
	if (!st->on)
		st->pass = 0;	/* left by a wrapper that was under way when the hooks went */
	st->gen = READ_ONCE(st->vm->gen);
	st->armed = st->eptp1;
	st->list[0] = rd(EPT_POINTER);
	WRITE_ONCE(st->list[1], st->armed);
	wr(EPTP_LIST_ADDRESS, virt_to_phys(st->list));
	wr(VM_FUNCTION_CONTROL, VMX_VMFUNC_EPTP_SWITCHING);
	st->root_dirty = st->in_v1 = st->moved = false;
	st->on = true;
}

void vh_disarm_vcpu(struct vh_vcpu *st)
{
	if (rd(EPT_POINTER) == st->armed)
		wr(EPT_POINTER, st->list[0]);
	wr(VM_FUNCTION_CONTROL, 0);
	wr(EPTP_LIST_ADDRESS, 0);
	wr(SECONDARY_VM_EXEC_CONTROL,
	   rd(SECONDARY_VM_EXEC_CONTROL) & ~(u64)SECONDARY_EXEC_ENABLE_VMFUNC);
	st->on = false;
}

static void invept_all(void *u)
{
	struct { u64 eptp, gpa; } d = { 0, 0 };

	if (__read_cr4() & X86_CR4_VMXE)
		asm volatile("invept %0, %1" : : "m"(d), "r"(2UL) : "cc");
}

/* The pages view 1 is made of, once nothing can be using them.  Rings and data
 * pages stay until the VM goes: the flusher may still be reading them. */
void vh_isolate_free(struct vh_vm *vm)
{
	int i;

	on_each_cpu(invept_all, NULL, 1);
	spin_lock(&resize_lock);
	vm->tramp = NULL;
	spin_unlock(&resize_lock);
	for (i = 0; i < vm->n1; i++)
		__free_page(vm->pages1[i]);
	kvfree(vm->pages1);
	vm->pages1 = NULL;
	vm->n1 = 0;
}

/* Where the stub is in the host's mapping, if the guest still has it there.  kvm->srcu is
 * held. */
static u8 __user *stub_at(struct vh_vm *vm)
{
	gfn_t gfn = gpa_to_gfn(vm->stub_gpa);
	struct kvm_memory_slot *s = stock(gfn_to_memslot)(vm->kvm, gfn);
	u64 imm = vm->base | 0xFFF | BIT_ULL(63), was = 0;
	u8 __user *u;

	if (!s || (s->flags & (KVM_MEMSLOT_INVALID | KVM_MEM_READONLY)))
		return NULL;
	u = (u8 __user *)(__gfn_to_hva_memslot(s, gfn) + (vm->stub_gva & ~PAGE_MASK));
	return get_user(was, (u64 __user *)(u + BPT_STUB_IMM_OFF)) || was != imm ? NULL : u;
}

bool vh_stub_there(struct vh_vm *vm)
{
	return stub_at(vm);
}

/* A program or a hook still attached would load an emptied table and take the guest
 * down.  Make the stub a plain return first. */
static void stub_off(struct vh_vm *vm)
{
	u8 __user *u = stub_at(vm);

	if (u && put_user(0xc3, u))
		pr_warn("[KVM-EPT] teardown: the stub was not neutralised\n");
}

/* A vCPU past the stub's first byte needs view and tables for a few microseconds more,
 * longer if its ring is full or the host does not run it.  Wait until every vCPU has
 * been seen elsewhere on its way into the guest (vm->closing, on_entry()). */
static int stub_drain(struct vh_vm *vm)
{
	int i, left = 1, tries;

	for (i = 0; i < vm->nv; i++)
		WRITE_ONCE(vm->v[i].cross, 1);
	smp_store_release(&vm->closing, true);
	for (tries = 0; left && tries < 200; tries++) {
		stock(kvm_make_all_cpus_request)(vm->kvm, KVM_REQ_OUTSIDE_GUEST_MODE);
		msleep(5);
		for (left = i = 0; i < vm->nv; i++) {
			struct kvm_vcpu *v = vm->v[i].vcpu;

			/* halted, or the one that asks: not in the crossing */
			left += READ_ONCE(vm->v[i].cross) != 3 &&
				v != stock(kvm_get_running_vcpu)() &&
				READ_ONCE(v->arch.mp_state) == KVM_MP_STATE_RUNNABLE;
		}
	}
	WRITE_ONCE(vm->closing, false);
	if (left)
		pr_warn("[KVM-EPT] teardown refused: %d vCPUs may still be in the crossing (is the flusher running?)\n", left);
	return left;
}

/* VMCALL 104, or the VM going away. */
int vh_teardown(struct vh_vm *vm, int how)
{
	bool dying = how == TD_DYING;
	int i;

	mutex_lock(&vm->lock);
	if (vm->ready) {
		if (how != TD_DYING)
			stub_off(vm);
		if (how == TD_LIVE && stub_drain(vm)) {
			mutex_unlock(&vm->lock);
			return -EBUSY;	/* nothing new enters any more; ask again */
		}
		spin_lock(&vms_lock);
		vm->active = false;
		WRITE_ONCE(vm->ready, false);
		spin_unlock(&vms_lock);
		/* A vCPU that is halted or in userspace is not reached by the request
		 * below; its list must not name the view any more. */
		for (i = 0; i < vm->nv; i++)
			if (vm->v[i].list)
				WRITE_ONCE(vm->v[i].list[1], 0);
		if (!dying) {
			/* every vCPU leaves the guest, and passes vh_disarm_vcpu()
			 * before it runs guest code again */
			stock(kvm_make_all_cpus_request)(vm->kvm, KVM_REQ_OUTSIDE_GUEST_MODE);
			for (i = 0; i < vm->nlev; i++)
				vh_page_del(vm, gpa_to_gfn(vm->base) + i, VH_TAB);
			if (clear_user(vm->base_u, BOUNCE_GUEST_PT_MAX * PAGE_SIZE))
				pr_warn("[KVM-EPT] teardown: bounce tables not cleared\n");
		}
		vh_isolate_free(vm);
		pr_warn("[KVM-EPT] VMCALL 104 teardown complete\n");
	}
	mutex_unlock(&vm->lock);
	if (!dying)
		vh_idle();
	return 0;
}
