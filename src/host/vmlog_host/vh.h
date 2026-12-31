/* SPDX-License-Identifier: GPL-2.0 */
/*
 * vmlog_host -- VMLog's host side as one module beside an unmodified KVM.
 *
 * Everything VMLog needs of a hypervisor is done here, from outside KVM.  Stock KVM functions are resolved by address at load
 * and called directly; the few places KVM's behaviour has to change have an ftrace
 * hook that either lets the stock function run or sends the call to a function of
 * ours, which runs in the caller's ordinary, sleepable context.
 *
 *   hooks.c     resolving, the hooks, the two tracepoints, load and unload
 *   isolate.c   the protected view, the crossing, the VM registry
 *   protect.c   execute-only and write-protected pages, the emulator's gates
 *   cr3g.c      the CR3 guard
 *   debug.c     NMI deferral, #DB hiding, branch records
 *   frontend.c  VMLog-E: the crossing written into a loaded eBPF function
 *   vmlog_staging_buffer.c  the per-VM buffer between the rings and the flusher
 *   logger_trampoline.S     the code of the protected view: registers to ring
 *   frontend_blob.S         the crossing written into VMLog-E
 *   vmexit.c    VMCALL 200, for the VM-exit baseline: measurements only
 */
#ifndef VH_H
#define VH_H

#include <linux/version.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kvm_host.h>
#include <linux/kprobes.h>
#include <linux/tracepoint.h>
#include <linux/static_call.h>
#include <linux/hashtable.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/uaccess.h>
#include <asm/vmx.h>
#include <asm/trapnr.h>
#include "vmlog_abi.h"
#include "vmlog_host_api.h"

#define VH_TRAP_CP 21	/* control protection; has no name in older headers */

#define VER(a, b) (LINUX_VERSION_CODE >= KERNEL_VERSION(a, b, 0))

#ifndef KVM_REQ_OUTSIDE_GUEST_MODE	/* before 5.17: any request that waits does */
#define KVM_REQ_OUTSIDE_GUEST_MODE KVM_REQ_TLB_FLUSH
#endif

/* ---- stock KVM functions, called directly (no indirect branch, no IBT check,
 * no link-time dependency on kvm.ko, whose exports are closed from 6.18).  check-kvm-abi
 * compares them with the loaded KVM.  kvm_inject_page_fault() got its last argument
 * (from_hardware) in 7.1, and in Ubuntu's 7.0; before that it is ignored. ---- */
#if !VER(6, 2) || defined(CONFIG_KVM_SMM)
#define VH_SMI(X) X(kvm_intel, vmx_smi_allowed, int, struct kvm_vcpu *, bool)
#else
#define VH_SMI(X)
#endif
#define VH_STOCK(X)								\
	X(vmlinux, kallsyms_lookup_name, unsigned long, const char *)		\
	X(kvm, kvm_skip_emulated_instruction, int, struct kvm_vcpu *)		\
	X(kvm, kvm_complete_insn_gp, int, struct kvm_vcpu *, int)		\
	X(kvm, kvm_queue_exception_e, void, struct kvm_vcpu *, unsigned, u32)	\
	X(kvm, kvm_queue_exception, void, struct kvm_vcpu *, unsigned)		\
	X(kvm, kvm_inject_page_fault, void, struct kvm_vcpu *, void *, bool)	\
	X(kvm, kvm_vcpu_read_guest, int, struct kvm_vcpu *, gpa_t, void *, unsigned long) \
	X(kvm, kvm_vcpu_write_guest, int, struct kvm_vcpu *, gpa_t, const void *, unsigned long) \
	X(kvm, kvm_vcpu_gfn_to_hva, unsigned long, struct kvm_vcpu *, gfn_t)	\
	X(kvm, kvm_get_running_vcpu, struct kvm_vcpu *, void)			\
	X(kvm, kvm_vcpu_do_singlestep, int, struct kvm_vcpu *)			\
	X(kvm_intel, vmx_apic_init_signal_blocked, bool, struct kvm_vcpu *)	\
	VH_SMI(X)								\
	X(kvm, kvm_vcpu_mark_page_dirty, void, struct kvm_vcpu *, gfn_t)	\
	X(kvm, gfn_to_memslot, struct kvm_memory_slot *, struct kvm *, gfn_t)	\
	X(kvm, kvm_mmu_gfn_disallow_lpage, void, const struct kvm_memory_slot *, gfn_t) \
	X(kvm, kvm_mmu_gfn_allow_lpage, void, const struct kvm_memory_slot *, gfn_t) \
	X(kvm, kvm_mmu_slot_gfn_write_protect, bool, struct kvm *, struct kvm_memory_slot *, u64, int) \
	X(kvm, kvm_flush_remote_tlbs, void, struct kvm *)			\
	X(kvm, kvm_zap_gfn_range, void, struct kvm *, gfn_t, gfn_t)		\
	X(kvm, kvm_make_all_cpus_request, bool, struct kvm *, unsigned int)	\
	X(kvm, kvm_vcpu_wake_up, bool, struct kvm_vcpu *)			\
	X(kvm, kvm_mmu_gva_to_gpa_read, gpa_t, struct kvm_vcpu *, gva_t, void *) \
	X(kvm, kvm_get_linear_rip, unsigned long, struct kvm_vcpu *)		\
	X(kvm, x86_decode_emulated_instruction, int, struct kvm_vcpu *, int, void *, int) \
	X(kvm, kvm_emulate_instruction, int, struct kvm_vcpu *, int)		\
	X(kvm, __x86_set_memory_region, void __user *, struct kvm *, int, gpa_t, u32) \
	X(kvm, kvm_set_cr3, int, struct kvm_vcpu *, unsigned long)		\
	X(kvm, kvm_set_cr0, int, struct kvm_vcpu *, unsigned long)		\
	X(kvm, kvm_set_cr4, int, struct kvm_vcpu *, unsigned long)		\
	X(kvm, kvm_arch_prepare_memory_region, int, struct kvm *, unsigned long, unsigned long, unsigned long) \
	X(kvm_intel, vmx_passthrough_lbr_msrs, void, struct kvm_vcpu *)		\
	X(kvm, emulator_write_emulated, int, void *, unsigned long, const void *, unsigned int, struct x86_exc *) \
	X(kvm, emulator_cmpxchg_emulated, int, void *, unsigned long, const void *, const void *, unsigned int, struct x86_exc *) \
	X(kvm, emulator_write_std, int, void *, unsigned long, void *, unsigned int, struct x86_exc *, bool) \
	X(kvm, kvm_write_guest_virt_system, int, struct kvm_vcpu *, gva_t, void *, unsigned int, struct x86_exc *) \
	X(kvm, kvm_arch_destroy_vm, void, struct kvm *)				\
	X(kvm, kvm_arch_vcpu_postcreate, void, struct kvm_vcpu *)		\
	X(kvm, kvm_arch_vcpu_ioctl_set_sregs, int, struct kvm_vcpu *, struct kvm_sregs *) \
	X(kvm, kvm_arch_vcpu_ioctl, long, struct file *, unsigned int, unsigned long)	\
	X(kvm_intel, vmx_enable_irq_window, void, struct kvm_vcpu *)		\
	X(kvm_intel, vmx_enable_nmi_window, void, struct kvm_vcpu *)		\
	X(kvm_intel, vmx_nmi_allowed, int, struct kvm_vcpu *, bool)		\
	X(kvm_intel, vmx_get_rflags, unsigned long, struct kvm_vcpu *)		\
	X(kvm_intel, vmx_set_rflags, void, struct kvm_vcpu *, unsigned long)	\
	X(kvm_intel, handle_ept_violation, int, struct kvm_vcpu *)		\
	X(kvm_intel, handle_exception_nmi, int, struct kvm_vcpu *)		\
	X(kvm_intel, vmx_get_msr, int, struct kvm_vcpu *, struct msr_data *)	\
	X(kvm_intel, vmx_set_msr, int, struct kvm_vcpu *, struct msr_data *)	\
	X(kvm_intel, vmx_update_exception_bitmap, void, struct kvm_vcpu *)	\
	X(kvm, kvm_vcpu_read_guest_page, int, struct kvm_vcpu *, gfn_t, void *, int, int) \
	X(kvm, kvm_write_guest, int, struct kvm *, gpa_t, const void *, unsigned long) \
	X(kvm, kvm_write_guest_page, int, struct kvm *, gfn_t, const void *, int, int) \
	X(kvm, kvm_write_guest_cached, int, struct kvm *, struct gfn_to_hva_cache *, void *, unsigned long) \
	X(kvm, kvm_write_guest_offset_cached, int, struct kvm *, struct gfn_to_hva_cache *, \
	  void *, unsigned int, unsigned long)

#if VER(7, 2)
#error "KVM changed under this module in 7.2 (access bits, x86_exception, single-step): port it first"
#endif
/* kvm_emulate.h's struct x86_exception, which is private to KVM; same on 5.15..7.1 */
struct x86_exc {
	u8 vector;
	bool error_code_valid;
	u16 error_code;
	bool nested_page_fault;
	u64 address;
	u8 async_page_fault;
	unsigned long exit_qualification;
	unsigned long spare[2];
};

#define X(mod, name, ret, ...)							\
	typedef ret vh_t_##name(__VA_ARGS__);					\
	DECLARE_STATIC_CALL(vh_s_##name, vh_t_##name);
VH_STOCK(X)
#undef X
#define stock(name) static_call(vh_s_##name)

/* ---- VMCS access.  Only on the vCPU's own thread, with its VMCS loaded.
 * A host that reboots with VMs running turns VMX off under them, and the
 * instructions then fault; KVM has the same fixup. ---- */
static __always_inline u64 rd(unsigned long f)
{
	unsigned long v = 0;

	asm volatile("1: vmread %1, %0\n2:\n" _ASM_EXTABLE(1b, 2b) : "+r"(v) : "r"(f) : "cc");
	return v;
}
static __always_inline void wr(unsigned long f, u64 v)
{
	asm volatile("1: vmwrite %1, %0\n2:\n" _ASM_EXTABLE(1b, 2b)
		     : : "r"(f), "rm"((unsigned long)v) : "cc");
}

/* ---- state ---- */
#define VH_XOM		1U	/* execute-only */
#define VH_WP		2U	/* listed by VMCALL 102: written only outside the exact ranges */
#define VH_PT		4U	/* a guest page-table page: the CPU's walker may set A/D */
#define VH_ROOT		8U	/* locked by the CR3 guard */
#define VH_TAB		16U	/* a bounce table: locked whole while the view stands */

struct vh_page {
	struct hlist_node n;
	gfn_t gfn;
	u32 cls;
	struct rcu_head rcu;
};

struct vh_ranges {
	struct rcu_head rcu;
	u32 n;
	struct { gpa_t s, e; } r[];
};

/* hooks a wrapper of ours is about to call through: the hook lets that one call pass */
enum {
	P_VIOL, P_EXC, P_NMIW, P_NMIA, P_WEMU, P_CMPX, P_WSTD, P_WSYS, P_WGUEST,
	P_CR3, P_GETMSR, P_IOCTL, P_RGUEST, P_CR0, P_CR4,
	P_STEP, P_SMI, P_INIT, P_CREATED,
};

struct vh_vcpu {
	struct kvm_vcpu *vcpu;
	struct vh_vm *vm;
	unsigned long pass;
	u64 *list;			/* the VMFUNC EPTP list: [0] KVM's root, [1] ours */
	u64 eptp1;			/* this vCPU's view 1 as it stands */
	u64 armed;			/* ... and as this VMCS was last told, with */
	int gen;			/* the generation of the view it came from */
	bool on;			/* this VMCS has VMFUNC set up */
	bool in_v1;			/* KVM changed the root while the vCPU was in view 1 */
	bool root_dirty;		/* KVM loaded a root since the last entry */
	bool want_sync;
	bool late;			/* in user mode with a reset still open */
	bool moved;			/* reset, or given registers from a snapshot */
	void *ring;			/* ingress ring of view 1, vmalloc()ed */
	struct page *data;		/* data page of view 1 */
	u32 cap;			/* what the ring was last filled with */
	bool exc_dirty, exc_on;		/* #SS, #GP and maybe #PF intercepted (debug.c) */
	u32 exc_stock;			/* which of them KVM wanted itself */
	bool hid;			/* KVM read execute-only bytes for the guest */
	u8 cross;			/* teardown: 1 not seen since, 2 seen in the crossing, 3 not in it */
	gpa_t pv[4];			/* where KVM writes for the guest: see debug.c */
	/* emulated stores */
	u8 emul;			/* 1 store, 2 cmpxchg */
	bool denied, checked;
	u32 cx_off, cx_len;
	/* page-table walker service, livelock breaker */
	unsigned long walk_gla, walk_cr3;
	gpa_t walk_gpa;
	u32 walk_rep;
	/* CR3 guard */
	unsigned long pub, pub_prev;
	int epoch_seen, gen_seen, emul_wr;
	bool cr3_on, bounce_seen;
	bool loose;			/* the last load passed only because a reset is open */
	u8 nslots, next_slot;
} ____cacheline_aligned_in_smp;

#define VH_VCPUS	256	/* the transport header has eight bits for the vCPU */

struct vh_vm {
	struct hlist_node node;
	refcount_t ref;			/* the VM itself, and the flusher's pipeline */
	struct list_head link;		/* registry (slot order) */
	struct kvm *kvm;
	struct mutex lock;		/* setup, teardown, protection lists */
	int nv;
	int users;			/* calls that are setting something up */
	bool pending;			/* reset, resumed or reverted: see hooks.c */
	struct mutex drop_mutex;
	bool strict;			/* a root that fails now is not the kernel's */
	u64 lstar;			/* the kernel's own system-call entry */
	struct vh_vcpu *v;		/* VH_VCPUS of them, by vcpu_idx; nv in use */
	/* protected view */
	bool ready;
	int gen;
	int slot, nlev;
	u64 epoch;
	bool active;
	u64 base;			/* bounce tables: random guest-physical base, somewhere */
	u64 win, win_end;		/* in this watched window */
	bool closing;
	void __user *base_u;
	u64 stub_gva, stub_gpa;
	struct page *tramp;
	struct page **pages1;		/* every page view 1 is built from */
	int n1;
	atomic_t probes;
	/* page protection */
	DECLARE_HASHTABLE(pages, 10);
	spinlock_t plock;
	int npages;			/* listed by 102 */
	struct vh_ranges __rcu *ranges;
	/* CR3 guard */
	struct mutex cr3_mutex;
	spinlock_t cr3_lock;
	bool cr3_armed;
	u16 cr3_idx;
	u8 cr3_nallowed;
	u64 cr3_allowed[VMLOG_CR3G_MAX_TABLES];
	u32 cr3_nroots;
	int cr3_gen;
	atomic_t cr3_epoch;
	DECLARE_HASHTABLE(roots, 8);
	/* VMLog-E */
	u64 nonce[2], emit;
	bool pass_mem;
	struct file *kvmfd;
};

/* hooks.c */
struct vh_vm *vh_find(struct kvm *kvm);
struct vh_vm *vh_create(struct kvm_vcpu *vcpu);
void vh_done(struct vh_vm *vm);
bool vh_foreign_abi(struct kvm_vcpu *vcpu);
void vh_idle(void);
void vh_drop(struct vh_vm *vm);
extern int vh_cr3_targets;
extern bool vh_nested;
/* EPT accessed/dirty in use?  Page-table pages cannot be locked then.  Read from
 * the vCPU's own EPTP; from a hypercall, so in view 0. */
#define vh_eptp_ad() (rd(EPT_POINTER) & BIT(6))

static __always_inline struct vh_vcpu *vh_st(struct kvm_vcpu *vcpu)
{
	struct vh_vm *vm = vh_find(vcpu->kvm);

	return vm && vcpu->vcpu_idx < VH_VCPUS ? &vm->v[vcpu->vcpu_idx] : NULL;
}
#define pass_to(st, bit) set_bit(bit, &(st)->pass)
static __always_inline bool passing(struct vh_vcpu *st, int bit)
{
	return test_bit(bit, &st->pass) && test_and_clear_bit(bit, &st->pass);
}
static inline bool vh_guest_mode(struct kvm_vcpu *vcpu)
{
#ifdef HF_GUEST_MASK
	return vcpu->arch.hflags & HF_GUEST_MASK;
#else
	return vh_nested && (rd(SECONDARY_VM_EXEC_CONTROL) & SECONDARY_EXEC_SHADOW_VMCS);
#endif
}
#define reg(v, r) ((v)->arch.regs[VCPU_REGS_##r])
static inline int vh_ret(struct kvm_vcpu *vcpu, long r)
{
	reg(vcpu, RAX) = r;
	return stock(kvm_skip_emulated_instruction)(vcpu);
}
static inline int vh_gp(struct kvm_vcpu *vcpu)
{
	stock(kvm_queue_exception_e)(vcpu, X86_TRAP_GP, 0);
	return 1;
}

/* isolate.c */
int vh_setup(struct kvm_vcpu *vcpu, struct vh_vm *vm, u64 stub_gva, u64 stub_gpa);
bool vh_vmx_on(struct kvm *kvm);
int vh_setup_ok(struct kvm_vcpu *vcpu, u64 stub_gva);
int hidden_slot(struct kvm_vcpu *vcpu, struct vh_vm *vm);
int build_vcpu(struct vh_vm *vm, struct vh_vcpu *st);
int vmcall_setup_ept(struct kvm_vcpu *vcpu);
enum { TD_LIVE, TD_RESET, TD_DYING };	/* the guest runs on, was reset, is gone */
int vh_teardown(struct vh_vm *vm, int how);	/* TD_LIVE: -EBUSY if a vCPU will not leave */
void vh_isolate_free(struct vh_vm *vm);
void vh_put(struct vh_vm *vm);
void vh_quiesce(struct kvm_vcpu *vcpu, struct vh_vm *vm);
bool vh_stub_there(struct vh_vm *vm);
void vh_arm_vcpu(struct vh_vcpu *st);
void vh_disarm_vcpu(struct vh_vcpu *st);
int vh_isolate_init(void);
void vh_isolate_exit(void);
int vmlog_staging_slot_alloc(int slot);
void vmlog_staging_slot_free(int slot);
int vmlog_staging_init(void);
void vmlog_staging_exit(void);
static inline bool vh_is_bounce(struct vh_vm *vm, unsigned long cr3)
{
	return vm->base && (cr3 & ~BIT_ULL(63)) == (vm->base | 0xFFFULL);
}
#define BOUNCE_GUEST_PT_MAX 5
/* Does [gpa, gpa+len) touch the watched window?  Nothing of the guest's is there. */
static inline bool vh_window(struct vh_vm *vm, gpa_t gpa, unsigned long len)
{
	return vm->base && gpa + len > READ_ONCE(vm->win) && gpa < READ_ONCE(vm->win_end);
}

/* protect.c */
extern unsigned int vmlog_probe_pause;
u32 vh_cls(struct vh_vm *vm, gfn_t gfn);
u32 vh_area_cls(struct vh_vm *vm, gpa_t gpa, unsigned long len);
bool vh_is_pt(u32 cls);
void vh_window_probe(struct vh_vcpu *st, gpa_t gpa);
int vh_window_refuse(struct kvm_vcpu *vcpu);
int vh_write_guest_page(struct kvm_vcpu *vcpu, gfn_t gfn, const void *d, int off, int n);
unsigned long vh_walk_refuse(void *slot_or_vcpu, gfn_t gfn, bool *writable);
int vh_prepare_region(struct kvm *kvm, unsigned long a, unsigned long b, unsigned long change);
int vh_read_hidden_page(struct kvm_vcpu *vcpu, gfn_t gfn, void *d, int off, int n);
int vh_stop(struct kvm_vcpu *vcpu, const char *why);
int vh_page_add(struct vh_vm *vm, gfn_t gfn, u32 cls);
void vh_page_del(struct vh_vm *vm, gfn_t gfn, u32 cls);
int vmcall_set_prot(struct kvm_vcpu *vcpu);
int vh_add_prot(struct vh_vm *vm, const u64 *pages, u32 np, const u64 *ranges, u32 nr);
void vh_unset_prot(struct vh_vm *vm, bool dying);
void vh_probe_detected(struct vh_vm *vm, struct kvm_vcpu *vcpu, const char *what);
int vh_ept_violation(struct kvm_vcpu *vcpu);
bool vh_viol_ours(struct vh_vcpu *st);
int vh_write_emulated(void *ctxt, unsigned long a, const void *val, unsigned int n, struct x86_exc *e);
int vh_cmpxchg_emulated(void *ctxt, unsigned long a, const void *old, const void *new, unsigned int n, struct x86_exc *e);
int vh_write_std(void *ctxt, unsigned long a, void *val, unsigned int n, struct x86_exc *e, bool sys);
int vh_write_sys(struct kvm_vcpu *vcpu, gva_t a, void *val, unsigned int n, struct x86_exc *e);
int vh_write_guest(struct kvm_vcpu *vcpu, gpa_t gpa, const void *d, unsigned long n);
bool vh_vm_denied(struct vh_vm *vm, gpa_t gpa, unsigned long n);
int vh_vm_write(struct kvm *kvm, gpa_t gpa, const void *d, unsigned long n);
int vh_vm_write_page(struct kvm *kvm, gfn_t gfn, const void *d, int off, int n);
int vh_vm_write_cached(struct kvm *kvm, struct gfn_to_hva_cache *c, void *d, unsigned long n);
int vh_vm_write_offset(struct kvm *kvm, struct gfn_to_hva_cache *c, void *d, unsigned int off, unsigned long n);
int vh_read_hidden(struct kvm_vcpu *vcpu, gpa_t gpa, void *d, unsigned long n);
unsigned long vh_cmpxchg_hva(struct kvm_vcpu *vcpu, gfn_t gfn);
int vh_cmpxchg_map(struct kvm_vcpu *vcpu, gfn_t gfn, void *map);
extern unsigned long vmlog_xom_emul_read;

/* cr3g.c */
int vmcall_set_cr3_prot(struct kvm_vcpu *vcpu);
void vh_cr3_disarm(struct vh_vm *vm, bool dying);
int vh_cr3_load(struct vh_vcpu *st, unsigned long val);
int vh_mov_cr3(struct kvm_vcpu *vcpu);
int vh_set_cr3(struct kvm_vcpu *vcpu, unsigned long val);
int vh_set_cr0(struct kvm_vcpu *vcpu, unsigned long val);
int vh_set_cr4(struct kvm_vcpu *vcpu, unsigned long val);
void vh_cr3_enter(struct vh_vcpu *st);
void vh_cr3_recheck(struct vh_vm *vm);
bool vh_cr3_good(struct vh_vcpu *st);
bool vh_vcpu_sync(struct kvm_vcpu *vcpu);
enum { CR3G_W_NOT_OURS, CR3G_W_ALLOW, CR3G_W_DENY, CR3G_W_RELEASED, CR3G_W_RETRY };
int vh_cr3_guest_write(struct vh_vcpu *st, gpa_t gpa, unsigned int len, bool emul);

/* debug.c */
bool vh_in_recorder(struct vh_vcpu *st);
void vh_enable_nmi_window(struct kvm_vcpu *vcpu);
int vh_nmi_allowed(struct kvm_vcpu *vcpu, bool inj);
int vh_exception(struct kvm_vcpu *vcpu);
int vh_singlestep(struct kvm_vcpu *vcpu);
int vh_smi_allowed(struct kvm_vcpu *vcpu, bool inj);
bool vh_init_blocked(struct kvm_vcpu *vcpu);
extern bool vmlog_pf_watch;
int vh_get_msr(struct kvm_vcpu *vcpu, struct msr_data *m);
bool vh_set_msr_deny(struct vh_vcpu *st, struct msr_data *m);
void vh_lbr_enter(struct vh_vcpu *st);
void vh_exc_enter(struct vh_vcpu *st);
/* CR3 as the guest last loaded it; KVM writes the VMCS field only on the next entry.  Not
 * "dirty": 5.15 marks a new value as available and no more. */
static inline u64 vh_guest_cr3(struct kvm_vcpu *vcpu)
{
	return test_bit(VCPU_EXREG_CR3, (unsigned long *)&vcpu->arch.regs_avail) ?
		vcpu->arch.cr3 : rd(GUEST_CR3);
}
bool vh_pv_target_in(struct vh_vm *vm, gfn_t gfn);
void vh_pv_seed(struct vh_vcpu *st);
extern bool vmlog_guest_lbr;
extern bool vmlog_db_hide;
static inline bool vh_is_lbr_msr(u32 i)
{
	return (i & ~31U) == 0x680 || (i & ~31U) == 0x6c0 || (i & ~31U) == 0xdc0;
}

/* vmexit.c */
bool vh_vmexit_init(void);
void vh_vmexit_exit(void);

/* frontend.c */
int vh_kwalk(struct kvm_vcpu *vcpu, u64 gva, u64 *gpa);
int vmcall_e_setup(struct kvm_vcpu *vcpu);
int vmcall_e_protect(struct kvm_vcpu *vcpu);
int vmcall_e_teardown(struct kvm_vcpu *vcpu);
#endif
