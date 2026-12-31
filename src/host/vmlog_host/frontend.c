// SPDX-License-Identifier: GPL-2.0
/*
 * frontend.c -- VMLog-E without a guest kernel module.
 *
 * See frontend_abi.h for the contract.  What the guest ends up with is what
 * VMLog has: a crossing stub at a random offset inside execute-only pages that
 * hold nothing else, reached through one entry.  What it cannot have
 * comes from being eBPF: the kernel publishes where eBPF programs are, the entry
 * takes finished chunks from memory, and the attachment is the kernel's to undo.
 */
#include "vh.h"
#include "frontend_abi.h"
#include <linux/random.h>
#include <linux/vmalloc.h>

extern const u8 fe_emit[], fe_emit_call[], fe_emit_end[], fe_stub[], fe_stub_end[];

/* guest linear -> physical through the tables at cr3, 4 or 5 levels.  *kx: every level
 * lets it execute and some level keeps user mode out. */
static int walk(struct kvm_vcpu *vcpu, u64 cr3, u64 gva, u64 *gpa, bool *kx)
{
	int l = rd(GUEST_CR4) & X86_CR4_LA57 ? 5 : 4;
	u64 t = cr3 & 0x000ffffffffff000ULL, e, m, all = ~0ULL, any = 0;

	for (; l; l--) {
		int sh = 12 + 9 * (l - 1);

		if (stock(kvm_vcpu_read_guest)(vcpu, t + ((gva >> sh) & 511) * 8, &e, 8) || !(e & 1))
			return -EFAULT;
		all &= e;
		any |= e;
		if (l == 1 || ((e & 0x80) && l <= 3)) {
			m = (1ULL << sh) - 1;
			*gpa = (e & 0x000ffffffffff000ULL & ~m) | (gva & m);
			if (kx)
				*kx = !(all & _PAGE_USER) && !(any & _PAGE_NX);
			return 0;
		}
		t = e & 0x000ffffffffff000ULL;
	}
	return -EFAULT;
}

/* The caller is a process.  With page-table isolation its CR3 has no kernel text;
 * the kernel's root is the other page of the pair. */
int vh_kwalk(struct kvm_vcpu *vcpu, u64 gva, u64 *gpa)
{
	u64 cr3 = rd(GUEST_CR3);
	bool kx;
	int r;

	if (!(gva >> 63))
		return -EINVAL;
	r = walk(vcpu, cr3, gva, gpa, &kx) ? walk(vcpu, cr3 & ~0x1000ULL, gva, gpa, &kx) : 0;
	return r ?: kx ? 0 : -EACCES;	/* kernel text, not a page it is also mapped by */
}

static int krw(struct kvm_vcpu *vcpu, u64 gva, void *buf, u32 n, bool write)
{
	u64 gpa;
	int r;

	if ((gva & ~PAGE_MASK) + n > PAGE_SIZE)
		return -EINVAL;
	r = vh_kwalk(vcpu, gva, &gpa);
	if (r)
		return r;
	return write ? stock(kvm_vcpu_write_guest)(vcpu, gpa, buf, n) :
		       stock(kvm_vcpu_read_guest)(vcpu, gpa, buf, n);
}

/* Is [gva, gva+len) this load's filler, and nothing else?  "movabs $lo, %rax; movabs
 * $hi, %rax" behind whatever prologue the JIT made, then the pattern, whole.  *body is
 * the part made of the pattern alone. */
static int look_filler(struct kvm_vcpu *vcpu, u64 gva, u64 len, u64 *body)
{
	u64 want[2] = { reg(vcpu, RDX), reg(vcpu, RSI) };
	u32 at, i, need = 20 + VMLOG_E_FILL * 6;
	int r = -VMLOG_E_ENONCE;
	u8 *b;

	if (len < need || len > need + 512 || !want[0] || !want[1])
		return -EINVAL;
	b = kvmalloc(len, GFP_KERNEL);
	if (!b)
		return -ENOMEM;
	for (at = 0; at < len; at += i) {
		i = min_t(u64, len - at, PAGE_SIZE - ((gva + at) & ~PAGE_MASK));
		if (krw(vcpu, gva + at, b + at, i, false))
			goto out;
	}
	for (at = 0; at < 96 && at + need <= len; at++)
		if (b[at] == 0x48 && b[at + 1] == 0xb8 && !memcmp(b + at + 2, &want[0], 8) &&
		    b[at + 10] == 0x48 && b[at + 11] == 0xb8 && !memcmp(b + at + 12, &want[1], 8))
			break;
	if (at == 96 || at + need > len)
		goto out;
	at += 20;
	for (i = 0; i < VMLOG_E_FILL; i++) {
		u32 imm = VMLOG_E_FILL_IMM + i % 8;

		if (b[at + 6 * i] != 0x48 || b[at + 6 * i + 1] != 0x35 || memcmp(b + at + 6 * i + 2, &imm, 4))
			goto out;
	}
	*body = gva + at;
	r = 0;
out:
	kvfree(b);
	return r;
}

/* Any process may ask, about any address.  "Not mapped" and "something else" get the
 * same answer after the same time. */
static int check_filler(struct kvm_vcpu *vcpu, u64 gva, u64 len, u64 *body)
{
	ktime_t t = ktime_add_us(ktime_get(), 1000);
	int r = look_filler(vcpu, gva, len, body);

	if (r) {
		set_current_state(TASK_UNINTERRUPTIBLE);
		schedule_hrtimeout(&t, HRTIMER_MODE_ABS);
	}
	return r;
}

static int write_jump(struct kvm_vcpu *vcpu, u64 from, u64 to)
{
	s64 d = (s64)(to - (from + 5));
	u8 j[5] = { 0xe9 };
	s32 rel = d;

	if (rel != d)
		return -ERANGE;
	memcpy(j + 1, &rel, 4);
	if ((from & ~PAGE_MASK) + 5 <= PAGE_SIZE)
		return krw(vcpu, from, j, 5, true);
	/* split over two pages: tail first, the program is not attached yet */
	rel = PAGE_SIZE - (from & ~PAGE_MASK);
	return krw(vcpu, from + rel, j + rel, 5 - rel, true) ?: krw(vcpu, from, j, rel, true);
}

int vmcall_e_setup(struct kvm_vcpu *vcpu)
{
	u64 gva = reg(vcpu, RBX), len = reg(vcpu, RCX), body, first, end, a, stub, gpa, pages[16];
	u32 elen = fe_emit_end - fe_emit, slen = VMFUNC_RETURN_ANCHOR_OFF + 16, r32, n = 0;
	struct vh_vm *vm;
	u8 *pg = NULL;
	s32 rel;
	int r;

	/* everything that can be refused is, before anything is kept or written */
	r = check_filler(vcpu, gva, len, &body);
	if (!r)
		r = vh_setup_ok(vcpu, 0);
	if (r)
		return vh_ret(vcpu, r);
	first = round_up(body, PAGE_SIZE);	/* the pages that are filler and nothing else */
	end = round_down(body + VMLOG_E_FILL * 6, PAGE_SIZE);
	if (end <= first || (end - first) / PAGE_SIZE > ARRAY_SIZE(pages))
		return vh_ret(vcpu, -ENOSPC);
	vm = vh_create(vcpu);
	if (!vm)
		return vh_ret(vcpu, -ENOMEM);
	r = hidden_slot(vcpu, vm);
	if (r) {
		vh_done(vm);
		return vh_ret(vcpu, r);
	}

	mutex_lock(&vm->lock);
	r = -EBUSY;
	if (vm->ready || vm->npages)
		goto out;
	/* A random place for the stub, not across a page and not on the emit routine.  On
	 * a multiple of four, which keeps the ring's size adjustable while it runs. */
	do {
		get_random_bytes(&r32, sizeof(r32));
		stub = round_up(first + elen + r32 % (end - first - elen), 4);
	} while (stub >= end || (stub & ~PAGE_MASK) + slen > PAGE_SIZE);

	r = -ENOMEM;
	pg = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!pg)
		goto out;
	for (a = first; a < end; a += PAGE_SIZE) {
		memset(pg, 0x06, PAGE_SIZE);	/* an invalid opcode: see debug.c */
		if (a == first) {
			memcpy(pg, fe_emit, elen);
			rel = stub - (first + (fe_emit_call - fe_emit) + 5);
			memcpy(pg + (fe_emit_call - fe_emit) + 1, &rel, 4);
		}
		if ((stub & PAGE_MASK) == a)
			memcpy(pg + (stub - a), fe_stub, fe_stub_end - fe_stub);
		r = krw(vcpu, a, pg, PAGE_SIZE, true) ?: vh_kwalk(vcpu, a, &gpa);
		if (r)
			goto out;
		pages[n++] = gpa | VMLOG_XOM_FLAG;
	}
	r = vh_kwalk(vcpu, stub, &gpa);
	if (r)
		goto out;
	/* before the view is up: from here on calls 101 to 107 are refused */
	vm->nonce[1] = reg(vcpu, RSI);
	WRITE_ONCE(vm->nonce[0], reg(vcpu, RDX));
	vm->emit = first;
	r = vh_setup(vcpu, vm, stub, gpa);
	if (!r)
		r = vh_add_prot(vm, pages, n, NULL, 0) == n ? 0 : -EIO;
	if (!r)
		r = write_jump(vcpu, gva, first);
	pr_info("vmlog_host: VMLog-E crossing in place (%u execute-only pages): %d\n", n, r);
out:
	mutex_unlock(&vm->lock);
	kfree(pg);
	if (r && r != -EBUSY) {
		vh_unset_prot(vm, false);
		vh_teardown(vm, TD_LIVE);
		vm->nonce[0] = vm->nonce[1] = 0;
	}
	vh_done(vm);
	/* 1: done, but a hypervisor is active in the guest, which has ways around the locks */
	return vh_ret(vcpu, r ?: vh_vmx_on(vcpu->kvm));
}

/* the VM, if the caller knows the nonce of what is set up there */
static struct vh_vm *owner(struct kvm_vcpu *vcpu)
{
	struct vh_vm *vm = vh_find(vcpu->kvm);

	return vm && vm->ready && vm->nonce[0] && vm->nonce[0] == reg(vcpu, RDX) &&
	       vm->nonce[1] == reg(vcpu, RSI) ? vm : NULL;
}

/* VMCALL_E_PROTECT and VMCALL_E_LINK */
int vmcall_e_protect(struct kvm_vcpu *vcpu)
{
	struct vh_vm *vm = owner(vcpu);
	u32 n = reg(vcpu, RCX), np = 0, nr = 0, i;
	struct vmlog_e_text *t = NULL;
	u64 *pages = NULL, *rg = NULL, a, gpa, uva = reg(vcpu, RBX);
	int r = -ENOMEM;
	u64 body;

	if (!vm)
		return vh_ret(vcpu, -VMLOG_E_ENONCE);
	if (reg(vcpu, RAX) == VMCALL_E_LINK) {
		/* link: a jump from another copy of the filler to the emit routine */
		r = check_filler(vcpu, uva, n, &body);
		if (!r)
			r = write_jump(vcpu, uva, vm->emit);
		return vh_ret(vcpu, r);
	}
	if (!n || n > VMLOG_E_MAX_TEXT)
		return vh_ret(vcpu, -EINVAL);
	t = kcalloc(n, sizeof(*t), GFP_KERNEL);
	pages = kcalloc(512, 8, GFP_KERNEL);
	rg = kcalloc(512, 16, GFP_KERNEL);
	if (!t || !pages || !rg)
		goto out;
	for (i = 0; i < n; i++) {
		r = walk(vcpu, rd(GUEST_CR3), uva + i * sizeof(*t), &gpa, NULL);
		if (r || (gpa & ~PAGE_MASK) + sizeof(*t) > PAGE_SIZE ||
		    stock(kvm_vcpu_read_guest)(vcpu, gpa, &t[i], sizeof(*t))) {
			r = -EFAULT;
			goto out;
		}
		for (a = t[i].addr & PAGE_MASK; a < t[i].addr + t[i].len; a += PAGE_SIZE) {
			u64 lo = max(a, (u64)t[i].addr), hi = min(a + PAGE_SIZE, (u64)(t[i].addr + t[i].len));

			r = nr < 512 ? vh_kwalk(vcpu, a, &gpa) : -E2BIG;
			if (r)
				goto out;
			if (vh_cls(vm, gpa_to_gfn(gpa)) & VH_XOM)
				continue;
			pages[np++] = gpa;
			rg[2 * nr] = gpa + (lo - a);
			rg[2 * nr++ + 1] = gpa + (hi - a);
		}
	}
	mutex_lock(&vm->lock);
	r = vm->ready ? vh_add_prot(vm, pages, np, rg, nr) : -ENOENT;
	mutex_unlock(&vm->lock);
	pr_info("vmlog_host: VMLog-E program text locked: %d pages, %u ranges\n", r, nr);
	r = r < 0 ? r : 0;
out:
	kfree(t);
	kfree(pages);
	kfree(rg);
	return vh_ret(vcpu, r);
}

int vmcall_e_teardown(struct kvm_vcpu *vcpu)
{
	int r;
	struct vh_vm *vm = vh_find(vcpu->kvm);

	if (!vm || (!vm->ready && !vm->npages))
		return vh_ret(vcpu, -ENOENT);
	vm = owner(vcpu);
	if (!vm)
		return vh_ret(vcpu, -VMLOG_E_ENONCE);
	r = vh_teardown(vm, TD_LIVE);	/* first: a refusal leaves everything locked */
	if (r)
		return vh_ret(vcpu, r);
	vh_unset_prot(vm, false);
	vm->nonce[0] = vm->nonce[1] = 0;
	vh_idle();
	vh_quiesce(vcpu, vm);
	return vh_ret(vcpu, 0);
}
