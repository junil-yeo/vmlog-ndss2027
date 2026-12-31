// SPDX-License-Identifier: GPL-2.0
/*
 * vmlog_e.bpf.c — the recorder.
 *
 * Two programs cover all 86 system calls, because sys_enter and sys_exit are
 * tracepoints over the whole set rather than per-function hooks.  That is the
 * trade this front end makes: no call site is patched and attachment is a
 * runtime operation, at the cost of seeing nothing below the system-call
 * boundary.
 *
 * Delivery.  The verifier admits no VMFUNC, so ve_cross() below is filler.  Once
 * the kernel has placed the programs, the loader asks the host to write the
 * crossing over it (src/host/vmlog_host/frontend.c).  No guest kernel module is
 * involved.
 *
 * The record is assembled in a per-CPU scratch map because a BPF program's stack
 * is capped at 512 bytes, which does not hold one path.  The scratch is split so
 * that the module never has to tell working state from finished output: raw
 * reads land in STAGING, finished chunks go to OUTPUT, and the module is told
 * only how many chunks to take from OUTPUT.
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "vmlog_e.h"
#include "ve_table.h"
#include "frontend_abi.h"

/*
 * Only the registers this program reads, named as the kernel names them.
 * preserve_access_index makes libbpf relocate each field against the running
 * kernel's BTF, so the offsets come from the kernel rather than from a table
 * here that would be wrong on the first kernel that reorders the struct.  A
 * partial declaration is fine: CO-RE matches fields by name, not by position.
 */
struct pt_regs {
	unsigned long r10;  /* arg4 */
	unsigned long r9;   /* arg6 */
	unsigned long r8;   /* arg5 */
	unsigned long dx;   /* arg3 */
	unsigned long si;   /* arg2 */
	unsigned long di;   /* arg1 */
	unsigned long sp;
	unsigned long orig_ax;  /* syscall number, still valid at the exit tracepoint */
} __attribute__((preserve_access_index));

/*
 * The structures fd-to-object resolution walks.  Only the fields that walk is
 * made of are declared; CO-RE matches by name, so a partial declaration is
 * enough and the offsets come from the running kernel.
 */
struct super_block { unsigned int s_dev; } __attribute__((preserve_access_index));
struct inode {
	unsigned short i_mode;
	unsigned long  i_ino;
	unsigned int   i_generation;
	struct super_block *i_sb;
	void          *i_pipe;
} __attribute__((preserve_access_index));
struct qstr { const unsigned char *name; } __attribute__((preserve_access_index));
struct dentry { struct qstr d_name; } __attribute__((preserve_access_index));
struct path { struct dentry *dentry; } __attribute__((preserve_access_index));
struct file { struct inode *f_inode; void *private_data; struct path f_path; } __attribute__((preserve_access_index));
struct linux_binprm {
	struct file *file;
	const char  *filename;
	int          argc, envc;
} __attribute__((preserve_access_index));
struct mm_struct {
	unsigned long arg_start, arg_end, env_start, env_end;
	struct file *exe_file;
} __attribute__((preserve_access_index));
struct fdtable { unsigned int max_fds; struct file **fd; } __attribute__((preserve_access_index));
struct files_struct { struct fdtable *fdt; } __attribute__((preserve_access_index));
struct kuid_t_ { unsigned int val; };
struct cred {
	struct kuid_t_ euid;
	struct kuid_t_ egid;
} __attribute__((preserve_access_index));
/* The socket structures the identity walk reads, CO-RE matched by name so the
 * offsets come from the running kernel.  Only the fields that walk touches. */
struct ve_in6 { __u64 w[2]; };
struct sock_common {
	unsigned int   skc_daddr;
	unsigned int   skc_rcv_saddr;
	unsigned short skc_family;
	unsigned short skc_dport;
	struct ve_in6  skc_v6_daddr;        /* absent from a kernel without IPv6 */
	struct ve_in6  skc_v6_rcv_saddr;
} __attribute__((preserve_access_index));
struct sock { struct sock_common __sk_common; } __attribute__((preserve_access_index));
struct socket { struct sock *sk; } __attribute__((preserve_access_index));
struct inet_sock {
	struct sock    sk;
	unsigned short inet_sport;
} __attribute__((preserve_access_index));
struct unix_sock {
	struct sock          sk;
	struct sock         *peer;
} __attribute__((preserve_access_index));

struct thread_info { unsigned long flags; unsigned int status; } __attribute__((preserve_access_index));
struct task_struct {
	struct thread_info   thread_info;
	struct files_struct *files;
	const struct cred   *cred;
	struct task_struct  *real_parent;
	struct mm_struct    *mm;
	int                  pid;
} __attribute__((preserve_access_index));

/* Object ids, computed as vmlog.c computes them: a value computed differently would
 * decode under the right field name and mean something else. */
#define VE_OBJ_FILE    1ULL
#define VE_OBJ_PIPE    2ULL
#define VE_OBJ_SOCK    3ULL
#define VE_OBJ_UNKNOWN 4ULL
#define ve_obj_id(kind, h) (((__u64)(h) << 2) | (kind))
#define VL_S_IFMT  0170000u
#define VL_S_IFREG 0100000u
#define VL_S_IFSOCK 0140000u
#define VL_S_IFIFO 0010000u

char LICENSE[] SEC("license") = "GPL";

/*
 * One entry, one scratch per CPU, shared by both programs.
 * Sharing is safe: a BPF program runs to completion with preemption disabled,
 * and these tracepoints fire only from user-mode system calls, so an interrupt
 * handler cannot start another one and clobber the workbench.
 */
/* Named so the value has a BTF type; declaring the size alone makes libbpf fail
 * the typed map creation and retry untyped, which works but reports an error the
 * reader then has to dismiss. */
struct ve_scratch {
	__u8 b[VL_SCRATCH_SIZE];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct ve_scratch);
} scratch SEC(".maps");


/*
 * Which exec it was, carried from entry to exit.
 *
 * execve and execveat are the only syscalls whose exit runs in a different
 * program image, and by then regs->orig_ax no longer says which one entered:
 * an execveat exit reads back as execve, and the record lands on the wrong
 * record id.  The entry program knows — the tracepoint hands it the number —
 * so it leaves a mark the exit program can find.
 *
 * The mark is keyed by the task itself rather than by tid in a hash.  The
 * kernel frees the value when the task dies, so there is no eviction policy to
 * get wrong and nothing to leak if an entry is never matched by an exit — which
 * is exactly what happens when an exec fails and the task exits.
 */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u8);
} exec_nr SEC(".maps");

/*
 * Where an exec record is up to, carried from one program run to the next.
 *
 * A string vector cannot be read in one program: the verifier bounds how many
 * times a loop that calls two helpers may go round, and that bound — 32 here —
 * is far below the 255 the wire format allows.  So the vectors are read in
 * batches, one program run each: on_sys_enter builds everything
 * except the vectors, leaves the position here, and hands over to ve_sa_tail,
 * which repeats until both vectors are done and only then delivers.
 *
 * Per-CPU and unlocked for the same reason the scratch is: a tail call does not
 * end the program run, so the whole chain executes inside one preemption-
 * disabled tracepoint call on one CPU.  Nothing else can be between two rounds.
 */
struct ve_sa_cont {
	__u64 argv;         /* user address of the argument vector */
	__u64 envp;         /* user address of the environment vector */
	__u32 vec_i;        /* next entry to read, within the current vector */
	__u32 used;         /* bytes staged into the SA half so far */
	__u32 argc;
	__u32 envc;
	__u32 phase;        /* 0 = reading argv, 1 = reading envp */
	__u32 sa_off;       /* byte offset in OUTPUT where the SA chunks start */
	__u32 argc_off;     /* byte offset in the base chunk of the argc byte */
	__u32 pre_chunks;   /* chunks already laid: base, any A body, the filename */
	__u32 tid;
	__u32 trunc;        /* a vector was cut short, as opposed to simply ending */
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct ve_sa_cont);
} sa_cont SEC(".maps");

/*
 * The tail-call table, one entry, holding ve_sa_tail.
 *
 * The loader fills it before it attaches anything.  That ordering is what makes
 * the fallback in ve_emit unreachable in practice: a tail call fails only on an
 * empty slot or past MAX_TAIL_CALL_CNT (33), and eight rounds cover 255 + 255
 * entries.  It is still written, because a record that quietly loses its
 * arguments is worse than one that says it did.
 *
 * Both programs are tp_btf/sys_enter and that is not incidental: for a TRACING
 * program the kernel requires every entry in the table to have the same attach
 * target as the owner (bpf_prog_map_compatible checks attach_func_proto).  Exec
 * records exist only at entry — ve_tab_exit has no isexec — so one table is
 * enough.
 */
struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} sa_tail SEC(".maps");

/* Counters for the paths that should never run.  Silence would make a degraded
 * record indistinguishable from a correct one. */
enum {
	VL_C_TAIL_FAIL = 0,     /* the tail call could not be made */
	VL_C_CONT_LOST = 1,     /* the continuation found no state */
	VL_C_NR,
};

/* Not named `vlctr`: the loader reads a map by that name into one __u64, and a
 * per-CPU map would have the kernel write nr_cpus * 8 bytes there instead. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, VL_C_NR);
	__type(key, __u32);
	__type(value, __u64);
} ve_fail SEC(".maps");

static __always_inline void ve_bump(__u32 which)
{
	__u64 *c = bpf_map_lookup_elem(&ve_fail, &which);

	if (c)
		(*c)++;
}

/*
 * Delivery: the first n chunks of this scratch's OUTPUT zone, to the host.
 *
 * What is written here is never what runs.  The body only has to be long enough to
 * contain whole pages (the crossing gets pages of its own, so that they can be made
 * execute-only) and to carry the loader's nonce at its start, by which the host
 * knows the code is this load's.  A global function, so the verifier walks it once
 * and not once per path that calls it.
 */
_Static_assert(VL_OUTPUT_OFF == VMLOG_E_OUTPUT_OFF, "the crossing reads from a fixed offset");
_Static_assert(VL_MAX_CHUNKS == VMLOG_E_MAX_CHUNKS, "and enforces the same ceiling");
#define FILL8 "r0 ^= 0x5a5a5a5a; r0 ^= 0x5a5a5a5b; r0 ^= 0x5a5a5a5c; r0 ^= 0x5a5a5a5d;" \
	      "r0 ^= 0x5a5a5a5e; r0 ^= 0x5a5a5a5f; r0 ^= 0x5a5a5a60; r0 ^= 0x5a5a5a61;"
#define FILL64 FILL8 FILL8 FILL8 FILL8 FILL8 FILL8 FILL8 FILL8
#define FILL512 FILL64 FILL64 FILL64 FILL64 FILL64 FILL64 FILL64 FILL64
__noinline int ve_cross(struct ve_scratch *s, __u32 n)
{
	register long r0 asm("r0");

	asm volatile("r0 = %[lo] ll; r0 = %[hi] ll;"
		     FILL512 FILL512 FILL512 FILL512 FILL512
		     : "=r"(r0)
		     : [lo] "i"(VMLOG_E_NONCE_LO), [hi] "i"(VMLOG_E_NONCE_HI), "r"(s), "r"(n));
	return (int)r0;
}

static __always_inline void bpf_vmlog_emit(__u32 n)
{
	__u32 zero = 0;
	struct ve_scratch *s = bpf_map_lookup_elem(&scratch, &zero);

	if (s)
		ve_cross(s, n);
}

/*
 * The masked index, with the mask guaranteed to survive.
 *
 * The bounds checks below already prove the index is in range, so an optimising
 * compiler folds a plain `(x) & 63` away — harmless while this code is inlined,
 * because the verifier proves the same range from the same checks.  Out of line
 * it is fatal: the range does not cross the call boundary, the mask is gone
 * anyway, and the store reads back as "R4 unbounded memory access".
 *
 * Making x opaque *before* the mask forces the AND to be emitted, and the
 * verifier derives umax=63 from the AND itself rather than from a range it can
 * no longer see.  The barrier has to sit here, not at the top of the caller:
 * anywhere earlier and the compiler re-proves the range and folds the mask
 * again.
 */
static __always_inline __u32 ve_i(__u32 x)
{
	barrier_var(x);
	return x & 63u;
}

/*
 * Minimal-signed-width encoder, ported from vmlog.c's add_base_long_raw.
 *
 * The width is chosen per value, so a small argument costs one byte instead of
 * eight.  That is not a micro-optimisation: the base payload holds 30 bytes, and
 * at a fixed 8 bytes per slot a three-argument call spills into a second chunk
 * and crosses twice.  The crossing dominates the per-record cost, so the packing
 * is what keeps most records to a single one.
 *
 * Stores are byte at a time, exactly as the production encoder does them.  That
 * is also the easier thing to prove: each store needs only `idx + k` in range for
 * a small constant k, and no alignment question arises.
 *
 * Returns the 2-bit width code, or -1 if the value did not fit.
 */
static __always_inline int ve_add_long(__u8 *base, __u32 *idx, long val)
{
	__u32 i = *idx;


	/* VL_I hands the verifier a range it can see directly.  The bounds checks
	 * below are what actually establish it, so the mask is a no-op on every
	 * value this code can produce; anything that works only because of it is a
	 * bug. */
#define VL_I(x) ve_i(x)

	if ((long)(__s8)val == val) {
		if (i + 1 > VL_CHUNK_SIZE)
			return -1;
		base[VL_I(i)] = (__u8)val;
		*idx = i + 1;
		return 0;
	}
	if ((long)(__s16)val == val) {
		if (i + 2 > VL_CHUNK_SIZE)
			return -1;
		base[VL_I(i)]     = (__u8)val;
		base[VL_I(i + 1)] = (__u8)(val >> 8);
		*idx = i + 2;
		return 1;
	}
	if ((long)(__s32)val == val) {
		if (i + 4 > VL_CHUNK_SIZE)
			return -1;
		base[VL_I(i)]     = (__u8)val;
		base[VL_I(i + 1)] = (__u8)(val >> 8);
		base[VL_I(i + 2)] = (__u8)(val >> 16);
		base[VL_I(i + 3)] = (__u8)(val >> 24);
		*idx = i + 4;
		return 2;
	}
	if (i + 8 > VL_CHUNK_SIZE)
		return -1;
	base[VL_I(i)]     = (__u8)val;
	base[VL_I(i + 1)] = (__u8)(val >> 8);
	base[VL_I(i + 2)] = (__u8)(val >> 16);
	base[VL_I(i + 3)] = (__u8)(val >> 24);
	base[VL_I(i + 4)] = (__u8)(val >> 32);
	base[VL_I(i + 5)] = (__u8)(val >> 40);
	base[VL_I(i + 6)] = (__u8)(val >> 48);
	base[VL_I(i + 7)] = (__u8)(val >> 56);
	*idx = i + 8;
	return 3;
}

/* A4 and A5 are not described by width_desc; if they stay in the base chunk they
 * are fixed 8-byte little-endian values.  Mirrors add_base_fixed8 in vmlog.c. */
static __always_inline int ve_add_fixed8(__u8 *base, __u32 *idx, long val)
{
	__u32 i = *idx;

	if (i + 8 > VL_CHUNK_SIZE)
		return 0;
	base[VL_I(i)]     = (__u8)val;
	base[VL_I(i + 1)] = (__u8)(val >> 8);
	base[VL_I(i + 2)] = (__u8)(val >> 16);
	base[VL_I(i + 3)] = (__u8)(val >> 24);
	base[VL_I(i + 4)] = (__u8)(val >> 32);
	base[VL_I(i + 5)] = (__u8)(val >> 40);
	base[VL_I(i + 6)] = (__u8)(val >> 48);
	base[VL_I(i + 7)] = (__u8)(val >> 56);
	*idx = i + 8;
	return 1;
}

/*
 * A length for a probe_read, bounded where every verifier sees it.
 *
 * Written in C, "n & 63" is dropped by the compiler wherever it can prove n is
 * smaller already, and the proof does not reach the verifiers before 6.9 once the
 * value has been to the stack.  As an instruction it stays.
 */
#define ve_len(x, m) ({ __u64 _x = (x); asm volatile("%0 &= %1" : "+r"(_x) : "i"(m)); _x; })

static __always_inline void *ve_scratch(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&scratch, &zero);
}

/*
 * One width-described slot: pack it, then OR its code into width_desc.
 *
 * __noinline, because inlining it once for pidtid and once per A-slot puts four
 * copies of ve_add_long's four-way width branch in front of the verifier, and
 * the state count multiplies with them — 1,000,001 instructions processed
 * against a 1,000,000 budget.  As a subprogram: 21,973.
 *
 * It looks the scratch up itself rather than taking the base as an argument.  A
 * map-value pointer passed across the call loses the bound the verifier needs
 * ("R4 unbounded memory access"); a lookup inside the subprogram gives it back,
 * and the base of the record is always this same address.
 */
static __noinline int ve_add_slot(__u8 *unused, __u32 *idx, long val, __u8 shift)
{
	void *s = ve_scratch();
	__u8 *base;
	__u32 i;
	int w;

	if (!s)
		return 0;
	base = (__u8 *)s + VL_OUTPUT_OFF;

	/* State the bound on a value that arrived through a pointer.  Across the
	 * call the verifier no longer knows what the caller's idx can be, and the
	 * byte store reads back as "R4 unbounded memory access".  The caller never
	 * lets idx past the chunk, so this cannot fire; it says so out loud.
	 * Returning the index instead of taking a pointer also fixes the bound, but
	 * then the returned scalar branches through the rest of the record and the
	 * state count goes back over budget: 1,000,001 instructions against
	 * 22,130 this way. */
	i = *idx;
	if (i > VL_CHUNK_SIZE)
		return 0;

	/* &i is a slot in this frame, so the range established just above survives
	 * into the stores.  Handing ve_add_long the caller's pointer instead means
	 * it re-loads through it and the bound is lost again. */
	w = ve_add_long(base, &i, val);
	if (w < 0)
		return 0;
	base[VL_OFF_WIDTH_DESC] |= (__u8)(w << shift);
	*idx = i;
	return 1;
}


static __always_inline __u64 ve_obj_mix(__u64 h, __u64 v)
{
	h = h * 0x9E3779B97F4A7C15ULL + v;
	return h ^ (h >> 32);
}

static __always_inline __u64 ve_obj_pair(__u64 a, __u64 b)
{
	return a > b ? ve_obj_mix(a, b) : ve_obj_mix(b, a);
}

static __always_inline __u64 ve_obj_file(struct inode *in)
{
	struct super_block *sb = BPF_CORE_READ(in, i_sb);

	if (!sb)
		return VE_OBJ_UNKNOWN;
	return ve_obj_id(VE_OBJ_FILE,
			 ve_obj_mix(ve_obj_mix(BPF_CORE_READ(sb, s_dev), BPF_CORE_READ(in, i_ino)),
				    BPF_CORE_READ(in, i_generation)));
}

static __always_inline __u64 ve_obj_pipe(struct inode *in)
{
	return ve_obj_id(VE_OBJ_PIPE,
			 ve_obj_mix(BPF_CORE_READ(in, i_ino), (__u64)BPF_CORE_READ(in, i_pipe)));
}

/* An IP socket is named by its two ends, address and port as they are on the wire:
 * an IPv4 end fits one word, an IPv6 end is hashed into one.  Any other socket is
 * named by where it is in memory, a UNIX socket together with its peer. */
static __noinline __u64 ve_obj_sock(struct file *file)
{
	struct socket *sock = BPF_CORE_READ(file, private_data);
	struct sock *sk;
	struct inet_sock *is;
	struct ve_in6 l, r;
	unsigned short family;
	__u64 a, b = 0;

	if (!sock)
		return VE_OBJ_UNKNOWN;
	sk = BPF_CORE_READ(sock, sk);
	if (!sk)
		return VE_OBJ_UNKNOWN;
	family = BPF_CORE_READ(sk, __sk_common.skc_family);
	is = (struct inet_sock *)sk;
	if (family == 10) {                   /* AF_INET6 */
		if (!bpf_core_field_exists(sk->__sk_common.skc_v6_daddr) ||
		    bpf_core_read(&l, sizeof(l), &sk->__sk_common.skc_v6_rcv_saddr) ||
		    bpf_core_read(&r, sizeof(r), &sk->__sk_common.skc_v6_daddr))
			return VE_OBJ_UNKNOWN;
		a = ve_obj_mix(ve_obj_mix(l.w[0], l.w[1]), BPF_CORE_READ(is, inet_sport));
		b = ve_obj_mix(ve_obj_mix(r.w[0], r.w[1]),
			       BPF_CORE_READ(sk, __sk_common.skc_dport));
	} else if (family == 2) {             /* AF_INET */
		a = (__u64)BPF_CORE_READ(is, inet_sport) << 32 |
		    BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
		b = (__u64)BPF_CORE_READ(sk, __sk_common.skc_dport) << 32 |
		    BPF_CORE_READ(sk, __sk_common.skc_daddr);
	} else {
		a = (__u64)sk;
		if (family == 1)              /* AF_UNIX */
			b = (__u64)BPF_CORE_READ((struct unix_sock *)sk, peer);
	}
	return ve_obj_id(VE_OBJ_SOCK, ve_obj_pair(a, b));
}

/*
 * Resolve a file descriptor to the log's object id, walking
 * current -> files -> fdt -> fd[] -> file -> f_inode as vmlog.c does.
 * Every failure returns the value vmlog.c returns for it.
 */
static __always_inline __u64 ve_fd_to_obj(long fd)
{
	struct task_struct *t;
	struct files_struct *fs;
	struct fdtable *fdt;
	struct file **fds, *file = 0;
	struct inode *in;
	unsigned int max_fds;
	unsigned short mode;

	/* A negative value here is not a descriptor at all — AT_FDCWD is -100 —
	 * and production keeps it as it is rather than turning it into an object
	 * (vmlog.c, get_proc: "Negative fd-like syscall arguments are not real file
	 * descriptors, so preserve them as-is").  Returning the unresolved sentinel
	 * instead made every AT_FDCWD openat claim its directory could not be
	 * identified, when in fact there was no directory descriptor to identify. */
	if (fd < 0)
		return (__u64)fd;
	t = (struct task_struct *)bpf_get_current_task();
	if (!t)
		return VE_OBJ_UNKNOWN;
	fs = BPF_CORE_READ(t, files);
	if (!fs)
		return VE_OBJ_UNKNOWN;
	fdt = BPF_CORE_READ(fs, fdt);
	if (!fdt)
		return VE_OBJ_UNKNOWN;
	max_fds = BPF_CORE_READ(fdt, max_fds);
	if ((unsigned int)fd >= max_fds)
		return VE_OBJ_UNKNOWN;
	fds = BPF_CORE_READ(fdt, fd);
	if (!fds)
		return VE_OBJ_UNKNOWN;
	if (bpf_probe_read_kernel(&file, sizeof(file), fds + fd) || !file)
		return VE_OBJ_UNKNOWN;
	in = BPF_CORE_READ(file, f_inode);
	if (!in)
		return VE_OBJ_UNKNOWN;

	mode = BPF_CORE_READ(in, i_mode);
	if ((mode & VL_S_IFMT) == VL_S_IFSOCK)
		return ve_obj_sock(file);
	if ((mode & VL_S_IFMT) == VL_S_IFIFO)
		return ve_obj_pipe(in);
	return ve_obj_file(in);
}

/* Effective uid and gid packed as one value: (egid << 32) | euid, the same
 * packing VMLog uses in xom_uidgid() so both decode under one parser rule. */
static __always_inline __u64 ve_uidgid(void)
{
	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	const struct cred *c;
	__u32 euid = 0, egid = 0;

	if (t) {
		c = BPF_CORE_READ(t, cred);
		if (c) {
			euid = BPF_CORE_READ(c, euid.val);
			egid = BPF_CORE_READ(c, egid.val);
		}
	}
	return ((__u64)egid << 32) | euid;
}

/* Parent thread id above the truncated return value, matching
 * xom_parent_tid_ret32(). */
static __always_inline __u64 ve_parent_tid_ret32(long ret)
{
	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	__u32 ptid = 0;

	if (t) {
		struct task_struct *p = BPF_CORE_READ(t, real_parent);

		if (p)
			ptid = (__u32)BPF_CORE_READ(p, pid);
	}
	return ((__u64)ptid << 32) | (__u32)ret;
}

/* Read one syscall argument.  CO-RE relocates each field against the running
 * kernel's BTF, so the register offsets are the kernel's, not a table here. */
static __always_inline long ve_arg(struct pt_regs *r, __u32 i)
{
	switch (i) {
	case 0: return (long)BPF_CORE_READ(r, di);
	case 1: return (long)BPF_CORE_READ(r, si);
	case 2: return (long)BPF_CORE_READ(r, dx);
	case 3: return (long)BPF_CORE_READ(r, r10);
	case 4: return (long)BPF_CORE_READ(r, r8);
	case 5: return (long)BPF_CORE_READ(r, r9);
	}
	return 0;
}

/*
 * Copy a staged stream into body chunks after the base.  The stream type is the
 * only thing that varies between a path, a socket address and an argument
 * vector, so the chunk framing lives here once.
 */
/* Deliberately not inlined.  Three call sites in one program means three copies
 * of an unrolled sixteen-iteration loop, and the compiler then folds each copy's
 * destination into constants that the verifier walks as one enormous offset
 * range.  As a subprogram it is checked once against a bounded pointer argument. */
/* A subprogram gets five registers, so the stream type and the truncation flag
 * ride in one word rather than costing an argument each. */
#define VL_LB(type, trunc)  ((__u32)(type) | ((trunc) ? 0x100u : 0u))
static __noinline __u32 ve_lay_body(__u8 *dst, void *staging,
				    __u32 chunks, __u32 tt, __u32 tid)
{
	__u8 type = (__u8)(tt & 0xFFu);
	int trunc = (tt & 0x100u) != 0;
	__u32 i;

	/* body_idx restarts at zero for each stream: an exec record's filename and
	 * its argument vector are two sequences, not one interleaved run. */
	/* Left as a bounded loop rather than #pragma unroll.  Measured: removing the
	 * pragma changed neither the verifier ceiling (S=240 fails either way) nor
	 * the compiled size (tp_btf/sys_exit stays 0x2380), so clang was already
	 * treating it as one.  Kept unrolled-free because one copy is what runs. */
	for (i = 0; i < VL_MAX_BODY_CHUNKS; i++) {
		__u8 *b, meta;

		if (i >= chunks)
			break;
		/* The caller passes where this stream starts, already a pointer.  A
		 * start index instead would put a variable into the offset multiply,
		 * and the verifier loses that value's range across the spill the
		 * unrolled loop generates.  Here the stride is a constant and `i` is a
		 * loop counter it can follow. */
		b = dst + i * VL_CHUNK_SIZE;
		/* No memset.  The chunk is tiled with no gap -- tid 0..3, meta 4,
		 * idxlo 5, payload 6..39 -- so every one of the 40 bytes is written
		 * below, and bpf_probe_read_kernel() zero-fills its destination when
		 * it fails, so even the error path leaves no stale byte.
		 *
		 * It was not free.  Clearing 40 bytes through a variable-offset map
		 * pointer, 376 times, is what the 6.9 verifier spent its budget on:
		 * this line alone accounted for 10,335 of the visits in the range that
		 * hit the 1,000,000-instruction ceiling.  The same program verifies in
		 * ~22,000 instructions on 6.6, so the redundancy was always there and
		 * only 6.9's weaker pruning made it fatal. */
		__builtin_memcpy(b + VL_BODY_OFF_TID, &tid, sizeof(tid));

		meta = (__u8)(VL_BODY_MAGIC | (type << VL_BODY_TYPE_SHIFT));
		if (i + 1 == chunks) {
			meta |= VL_BODY_END;
			if (trunc)
				meta |= VL_BODY_TRUNC;
		}
		/* The index is eleven bits, not eight: meta bits[2:0] carry idx[10:8]
		 * (vmlog_abi.h, BODY_IDX_HI_MASK).  They used to be left at zero with a
		 * comment saying they had to be, which held while no stream reached 256
		 * chunks and stopped holding the moment one could — the 256th chunk came
		 * back numbered 0, the parser stopped there, and the end and truncation
		 * flags on the real last chunk were never seen.  An 80 KB argument
		 * decoded as 8703 bytes and claimed not to be truncated. */
		b[VL_BODY_OFF_META]  = (__u8)(meta | ((i >> 8) & VL_BODY_IDX_HI_MASK));
		b[VL_BODY_OFF_IDXLO] = (__u8)i;

		bpf_probe_read_kernel(b + VL_BODY_OFF_PAYLOAD, VL_BODY_PAYLOAD,
				      (char *)staging + ((i * VL_BODY_PAYLOAD) & VL_STAGE_MASK));
	}
	return chunks;
}

/*
 * A socket address, length-prefixed as the D stream wants it.
 *
 * The length is a value for bind and connect and a pointer for accept and
 * getpeername, where the kernel writes it back; the table says which, because
 * guessing would silently record whatever was on the stack.
 */
static __always_inline __u32 ve_put_data(__u8 *dst, void *staging,
					 const void *uaddr, __u32 len, __u32 tid)
{
	__u8 *st = (__u8 *)staging;
	__u32 chunks, copy = 0;

	/* An absent or unreadable address is a fact about the call, not a reason to
	 * drop the stream: production sets copy_len = 0 and emits the body anyway
	 * (vmlog.c, emit_body_type_d).  Skipping it here made a connected sendto
	 * decode as a record with no data stream at all, which is a different claim
	 * from "sent with no destination address". */
	if (uaddr && len)
		copy = (len > VL_MAX_DATA_LEN) ? VL_MAX_DATA_LEN : len;

	/* One chunk: the length byte and the address fit inside a single payload, so
	 * write them there and skip STAGING.  Same reasoning as the inline path —
	 * the length is known before the read, so nothing has to be undone.  An
	 * AF_INET address is 16 bytes and takes this path; AF_UNIX is 110 and does
	 * not. */
	if (1 + copy <= VL_BODY_PAYLOAD) {
		__builtin_memset(dst, 0, VL_CHUNK_SIZE);
		__builtin_memcpy(dst + VL_BODY_OFF_TID, &tid, sizeof(tid));
		dst[VL_BODY_OFF_META]  = (__u8)(VL_BODY_MAGIC |
					(VL_BODY_TYPE_D << VL_BODY_TYPE_SHIFT) |
					VL_BODY_END);
		dst[VL_BODY_OFF_IDXLO] = 0;
		if (copy && uaddr &&
		    bpf_probe_read_user(dst + VL_BODY_OFF_PAYLOAD + 1, ve_len(copy, 63), uaddr))
			copy = 0;
		dst[VL_BODY_OFF_PAYLOAD] = (__u8)copy;
		return 1;
	}

	/* The mask is for the verifier, not for the length: copy already tops out at
	 * VL_MAX_DATA_LEN.  It has to stay above that ceiling, because a mask that
	 * sits exactly on it stages nothing while the length byte still says 128 --
	 * and the body then carries whatever the previous record left in STAGING.
	 * connect(fd, &ss, sizeof(struct sockaddr_storage)) is the common way in. */
	if (copy && bpf_probe_read_user(st + 1, ve_len(copy, 255), uaddr))
		copy = 0;
	st[0] = (__u8)copy;

	chunks = (1 + copy + VL_BODY_PAYLOAD - 1) / VL_BODY_PAYLOAD;
	if (chunks > VL_MAX_BODY_CHUNKS)
		chunks = VL_MAX_BODY_CHUNKS;
	/* Same truncation rule as production (vmlog.c, emit_body_type_d): the flag
	 * reports the address the caller passed, not the bytes that fit. */
	return ve_lay_body(dst, staging, chunks,
			   VL_LB(VL_BODY_TYPE_D, len > VL_MAX_DATA_LEN), tid);
}

/*
 * Lay one or more NUL-terminated strings into the S body stream.
 *
 * The format concatenates the fields — [s\0][s\0]... — so a record with two
 * paths is one stream, not two.  Staging first and copying second is what keeps
 * the copy a shape the verifier can bound: a fixed number of iterations each
 * moving a fixed 34 bytes.  Reading straight into the chunks would tie the trip
 * count to the string length, which is hard for the verifier
 * to bound.
 *
 * Returns the number of body chunks written, or 0 if nothing could be read.
 */
/* `cap` rather than VL_STR_MAX throughout: an exec's filename is held to
 * PATH_MAX so the vector that follows it has somewhere to start.  See
 * VL_EXEC_PATH_CHUNKS. */
static __always_inline __u32 ve_put_strings(__u8 *dst, void *staging,
					    const char *p0, const char *p1,
					    const char *p2, __u32 nstr, __u32 tid,
					    __u32 cap)
{
	__u32 chunks, used = 0, i;
	long len;
	__u32 room;

	/* One string that fits one chunk: read it straight into the chunk's payload
	 * and skip STAGING entirely.
	 *
	 * The staging round-trip exists because a body chunk puts a 6-byte header
	 * every 34 bytes, so a string spanning chunks cannot be produced by one
	 * read — and bpf_probe_read_user_str would plant a NUL at each chunk
	 * boundary if it were called per chunk.  Neither problem exists when the
	 * whole string fits in one payload, which is every body in the capture.
	 *
	 * The helper says how to tell: "If the string length is larger than size,
	 * just size-1 bytes are copied and the last byte is set to NUL", returning
	 * size.  So a return of VL_BODY_PAYLOAD means it did not fit, and the slow
	 * path below rebuilds it properly — the bytes written here are simply
	 * overwritten.
	 */
	if (nstr == 1 && p0) {
		long r = bpf_probe_read_user_str(dst + VL_BODY_OFF_PAYLOAD,
						 VL_BODY_PAYLOAD, p0);

		if (r > 0 && r < VL_BODY_PAYLOAD) {
			__builtin_memset(dst, 0, VL_BODY_OFF_PAYLOAD);
			__builtin_memcpy(dst + VL_BODY_OFF_TID, &tid, sizeof(tid));
			dst[VL_BODY_OFF_META]  = (__u8)(VL_BODY_MAGIC |
						(VL_BODY_TYPE_S << VL_BODY_TYPE_SHIFT) |
						VL_BODY_END);
			dst[VL_BODY_OFF_IDXLO] = 0;
			return 1;
		}
	}

	/* Fields land back to back, each keeping its terminator. */
#pragma unroll
	for (i = 0; i < 3; i++) {
		const char *up = (i == 0) ? p0 : (i == 1) ? p1 : p2;

		if (i >= nstr || used >= cap)
			break;
		/* Each field gets what is left of the stream, not one chunk's worth:
		 * a field spans as many chunks as it needs.  Capping it at the chunk
		 * payload truncates every path past 33 characters, which then reads as
		 * a short path rather than as a truncation.
		 *
		 * `room` is computed rather than subtracted in place because the
		 * verifier cannot see that `used < VL_STR_MAX` here, and a subtraction
		 * it thinks can go negative is a bound it will not accept.  Clamping
		 * first makes the range explicit instead of arguing about it. */
		room = cap - used;
		len = bpf_probe_read_user_str((char *)staging + (used & VL_STAGE_MASK), room, up);
		/* An unreadable field is an empty field, not a lost record.  Production
		 * emits the base chunk before it touches the strings, so a field it
		 * cannot read comes out as "" — which is exactly what init_module's
		 * record looks like under VMLog.  Returning instead dropped the whole
		 * record and the log then claimed the call never happened.
		 *
		 * Written as an assignment rather than a `continue`: the loop is
		 * unrolled, and one more branch through its tail costs more than the
		 * verifier's whole remaining budget. */
		if (len <= 0) {
			((char *)staging)[used & VL_STAGE_MASK] = 0;
			len = 1;
		}
		used += (__u32)len;
		/* State the invariant the loop already relies on.  Without it the
		 * verifier cannot bound `used`, so the next iteration's
		 * VL_STR_MAX - used looks like it could go negative and the read size
		 * is rejected.  The clamp cannot fire: the helper never writes more
		 * than the room it was given. */
		if (used > cap)
			used = cap;
	}
	if (!used)
		return 0;
	if (used > cap)
		used = cap;
	chunks = (used + VL_BODY_PAYLOAD - 1) / VL_BODY_PAYLOAD;
	if (chunks > VL_MAX_BODY_CHUNKS)
		chunks = VL_MAX_BODY_CHUNKS;

	return ve_lay_body(dst, staging, chunks,
			   VL_LB(VL_BODY_TYPE_S, used == cap), tid);
}

/*
 * The A body: where A4 and A5 go when the base chunk has no room left for them.
 *
 * From vmlog.c's plan_a4_a5_direct / emit_body_type_a.  A base chunk is 40 bytes
 * and the header plus a width-encoded pidtid and A1..A3 can consume all of it,
 * so a record with four or five arguments is not always expressible in one
 * chunk.  Production spills the overflow into a single body chunk rather than
 * dropping the record, and this is that chunk: one or two fixed 8-byte values,
 * type A, always the whole stream so always END.
 */
static __always_inline __u32 ve_put_a_body(__u8 *dst, __u32 nvals,
					   long v1, long v2, __u32 tid)
{
	if (!nvals)
		return 0;

	__builtin_memset(dst, 0, VL_CHUNK_SIZE);
	__builtin_memcpy(dst + VL_BODY_OFF_TID, &tid, sizeof(tid));
	dst[VL_BODY_OFF_META]  = (__u8)(VL_BODY_MAGIC |
				       (VL_BODY_TYPE_A << VL_BODY_TYPE_SHIFT) |
				       VL_BODY_END);
	dst[VL_BODY_OFF_IDXLO] = 0;

	__builtin_memcpy(dst + VL_BODY_OFF_PAYLOAD, &v1, 8);
	if (nvals >= 2)
		__builtin_memcpy(dst + VL_BODY_OFF_PAYLOAD + 8, &v2, 8);
	return 1;
}

/*
 * One program's worth of a string vector, staged into the SA half.
 *
 * The wire format is argv[argc] ++ env[envc] with the two counts in the base
 * chunk — one stream, not two — so both vectors are staged back to back and laid
 * out together.  vmlog_abi.h: "execve/execveat SA stream = argv[argc] ++
 * env[envc]; base carries both counts."
 *
 * One call reads at most VL_SA_BATCH entries, because that is what the verifier
 * accepts in one program run.  That is not where the vector stops: the caller
 * tail-calls itself until this reports the vector finished.
 *
 * Returns 1 when the vector is finished — its NULL arrived, or there is no room
 * left — and 0 when the batch was merely used up and there is more to read.
 *
 * Which of the two it was is deliberately not reported.  Three exits instead of
 * two multiplied the states of this loop, which is fully unrolled, and the
 * verifier gave up at 1,000,001 instructions.  The caller works it out with one
 * read afterwards instead, at the cost of a single state.
 */
static __always_inline int ve_sa_batch(void *staging, __u64 uvec, __u32 cap,
				       __u32 *vec_i, __u32 *used, __u32 *n)
{
	const char *const *vec = (const char *const *)uvec;
	__u32 i, room, at = *vec_i, u = *used, cnt = *n;
	const char *p = 0;
	long len;
	int ended = 0;

	if (!uvec)
		return 1;

	/* Re-state the bounds the caller already holds to.  Both came out of a map,
	 * so the verifier knows nothing about them — `u` reads back as 0 ..
	 * 4294967295, `VL_SA_MAX - u` therefore "can go negative", and that is a read
	 * size it will not accept.  When one loop owned the counter this was free;
	 * carrying it across a tail call is what makes it necessary. */
	if (u > VL_SA_MAX)
		u = VL_SA_MAX;
	if (cnt > cap)
		cnt = cap;

	for (i = 0; i < VL_SA_BATCH; i++) {
		/* Out of stream, or out of slots.  Either way this vector is finished
		 * as far as the record is concerned, and the truncation flag the
		 * caller derives from the same two conditions is what says so. */
		if (u >= VL_SA_MAX || cnt >= cap) {
			ended = 1;            /* no room; whether more existed is the
					       * caller's one extra read to find out */
			break;
		}
		if (bpf_probe_read_user(&p, sizeof(p), &vec[at]) || !p) {
			ended = 1;            /* end of vector, or unreadable */
			break;
		}
		room = VL_SA_MAX - u;
		len = bpf_probe_read_user_str((char *)staging + (u & VL_STAGE_MASK),
					      room, p);
		/* A vector entry whose string cannot be read is an empty argument, not
		 * the end of the vector.  Only a NULL pointer ends it.  The strings an
		 * exec passes often sit on pages the process has never touched — string
		 * literals in a freshly forked child, say — and a nofault read simply
		 * cannot fetch them.  VMLog counts those entries and stores "";
		 * breaking here reported argc=0 for a two-argument exec.
		 *
		 * An assignment rather than a `continue`: one more branch through the
		 * loop tail costs more verifier budget than it saves. */
		if (len <= 0) {
			((char *)staging)[u & VL_STAGE_MASK] = 0;
			len = 1;
		}
		u += (__u32)len;
		if (u > VL_SA_MAX)            /* states the bound the loop relies on */
			u = VL_SA_MAX;
		at++;
		cnt++;
	}

	*vec_i = at;
	*used = u;
	*n = cnt;
	return ended;
}

/*
 * Build one base-only record and hand it to the module.
 *
 * The A-slot sources come from the generated table rather than from a rule
 * applied here, because they are not uniform: some slots carry an argument and
 * some carry the return value, and which is which is a property of the record
 * id that the parser already defines.
 */
/*
 * Resolve one A-slot's value.
 *
 * __noinline on purpose.  The caller's loop is unrolled five times, so inlining
 * this chain puts five copies of it in front of the verifier and the state count
 * multiplies with it: with the chain inlined, adding a single branch here took
 * the program from passing to "too large. Processed 1000001 insn".  As a
 * subprogram it is verified once.
 */
/* prot as the log encodes it, which is not how the kernel encodes it:
 * READ->4, WRITE->2, EXEC->1.  From vmlog.c's xom_ret_prot3.  A record
 * that copied the kernel's bits straight through would decode to the wrong
 * protection, which is why this cannot be a plain argument reference. */
static __always_inline __u64 ve_prot_bits(long prot)
{
	__u64 pb = 0;

	if (prot & 0x1) pb |= 4;      /* PROT_READ  */
	if (prot & 0x2) pb |= 2;      /* PROT_WRITE */
	if (prot & 0x4) pb |= 1;      /* PROT_EXEC  */
	return pb;
}

static __noinline long ve_resolve(struct pt_regs *regs, __u32 src, long ret)
{
	/* Checked before everything else: this is the one source built from two
	 * arguments, and its encoding is wider than the single-argument ones. */
	if (VL_SRC_IS_MF(src))
		return (long)(((__u64)(__u32)ve_arg(regs, VL_SRC_MF_M(src)) << 32) |
		   (__u32)ve_arg(regs, VL_SRC_MF_F(src)));
	/* pipe/pipe2/socketpair report what the kernel wrote into the caller's
	 * two-int array, not the return value.  From vmlog.c: on failure the return
	 * stands in, and the pair packs as (fd1 << 32) | fd0. */
	/* A pointer argument whose first eight bytes are the value the record
	 * wants.  clone3 is the only one: its flags live at offset 0 of the
	 * clone_args struct, and reading the argument itself records the address
	 * the caller passed.  vmlog.c's CLONE_EN_clone3 does the same read with
	 * copy_from_user_nofault. */
	else if (VL_SRC_IS_UDEREF(src)) {
		__u64 v = 0;

		if (bpf_probe_read_user(&v, sizeof(v),
					(void *)ve_arg(regs, VL_SRC_UDEREF_N(src))))
			return 0;
		return (long)v;
	}
	/* openat2's third argument */
	else if (VL_SRC_IS_HOW(src)) {
		__u64 how[2] = {};

		if (bpf_probe_read_user(how, sizeof(how), (void *)ve_arg(regs, src & 7u)))
			return 0;
		return (long)(how[1] << 32 | (__u32)how[0]);
	}
	else if (VL_SRC_IS_FDPAIR(src)) {
		int fds[2] = {};

		if (ret < 0)
			return ret;
		if (bpf_probe_read_user(fds, sizeof(fds),
					(void *)ve_arg(regs, VL_SRC_FDPAIR_N(src))))
			return ret;
		return (long)(((__u64)(__u32)fds[1] << 32) | (__u32)fds[0]);
	}
	/* mmap's and mprotect's ret|prot, from vmlog.c's xom_ret_prot3.  prot is
	 * re-encoded rather than copied, so it cannot be a plain argument
	 * reference; ret << 3 keeps the slot small enough that the record never
	 * overflows the base (mmap's flags are a plain VL_SRC_S32 slot). */
	else if (VL_SRC_IS_RP(src))
		return (long)(((__u64)ret << 3) |
			   ve_prot_bits(ve_arg(regs, VL_SRC_RP_P(src))));
	else if (src == VL_SRC_RET)
		return ret;
	else if (src == VL_SRC_NONE)
		return 0;
	else if (VL_SRC_IS_OBJ(src))
		/* Narrow to __s32 first.  A descriptor arrives in a 64-bit register but
		 * is an int, and without this AT_FDCWD reads as 4294967196 rather than
		 * -100 — a positive number that then fails to resolve and comes out as
		 * the unresolved sentinel.  vmlog.c says the same thing in get_proc:
		 * "Callers must pass hook-level (__s32)-normalized fds." */
		return (long)ve_fd_to_obj((long)(__s32)ve_arg(regs, src & 7u));
	/* Two records pack a descriptor together with a narrowed return value,
	 * so the pair survives in one slot.  From vmlog.c: get_fd_ret8 and the
	 * ftruncate builder. */
	else if (VL_SRC_IS_FD8(src))
		return (long)(((__u64)ve_arg(regs, src & 7u) << 8) | (__u8)ret);
	/* Slots that pack two values, from vmlog.c's xom_* helpers.  The pair
	 * is (argument, return) except for mode_flags, which is two arguments. */
	else if (VL_SRC_IS_HI32R(src))
		return (long)(((__u64)(__u32)ve_arg(regs, src & 7u) << 32) | (__u32)ret);
	else if (VL_SRC_IS_HI8R(src))
		return (long)(((__u64)ve_arg(regs, src & 7u) << 8) | (__u8)ret);
	else if (VL_SRC_IS_OBJRET(src)) {
		/* The identity of what the call *returned*, and nothing was returned
		 * when it failed: vmlog.c's get_opened_object_identity opens with
		 * `if (ret_fd >= 0)` and returns 0 otherwise.  Routing a negative
		 * return through ve_fd_to_obj instead applies the rule for negative
		 * *argument* descriptors — preserve the value — and an accept that
		 * came back EAGAIN recorded opened_obj=-11 where production records
		 * zero. */
		if ((long)(__s32)ret < 0)
			return 0;
		return (long)ve_fd_to_obj((long)(__s32)ret);
	}
	else if (src == VL_SRC_UIDGID)
		return (long)ve_uidgid();
	else if (src == VL_SRC_CGROUP)
		return (long)bpf_get_current_cgroup_id();
	else if (src == VL_SRC_PTIDRET)
		return (long)ve_parent_tid_ret32(ret);
	else if (VL_SRC_IS_FDBIT(src))
		return (long)(((__u64)(__u32)ve_arg(regs, src & 7u) << 1) |
		   ((__u64)ret & 1));
	/* A descriptor arrives in a 64-bit register but is a 32-bit int: without
	 * the narrowing cast AT_FDCWD reads as four billion instead of -100. */
	else if (src & VL_SRC_S32)
		return (long)(__s32)ve_arg(regs, src & 7u);
	else
		return ve_arg(regs, src);
}

/*
 * A short single string, written into the base chunk instead of a body.
 *
 * From vmlog.c's try_base_inline_s + add_base_field_bytes: one length byte
 * followed by the string, and only when it fits in what is left of the 40-byte
 * base — len must be <= rem - 1.  When it fits, BODY_FLAG stays clear and the
 * record costs one crossing instead of two.  That is not a micro-optimisation:
 * the crossing is the dominant per-record cost, and a path record is the common
 * case.
 *
 * The trial read goes to staging, not to the base, so a string that turns out
 * not to fit leaves the base untouched and the body path can proceed.
 *
 * Returns 1 if the string was inlined.
 */
static __noinline int ve_try_inline_s(__u32 *idx, const char *up)
{
	void *sc = ve_scratch();
	__u8 *base;
	__u32 off, rem, n;
	long r;

	if (!sc)
		return 0;
	base = (__u8 *)sc + VL_OUTPUT_OFF;

	off = *idx;
	if (off > VL_CHUNK_SIZE)
		return 0;
	rem = VL_CHUNK_SIZE - off;
	if (rem < 2)
		return 0;                     /* no room for a length byte and a NUL */

	/* Read up to rem, not rem-1.  The decision is whether the terminator lands
	 * inside rem-1, and a string longer than that must come back *longer* than
	 * the budget so the test below catches it.  Reading rem-1 makes an
	 * over-long string return exactly rem-1, which passes the test and inlines
	 * a silently truncated path: "/tmp/vmlog_exact_1234" went into the log as
	 * "/tmp/vmlog_exact_". */
	/* No pointer, or nothing readable through it, is an empty field inlined —
	 * production's try_base_inline_s calls add_base_field_bytes(.., 0) in both
	 * cases rather than falling back to a body.  init_module's record is the
	 * one that shows it: VMLog writes S1.uargs="" with no body at all. */
	if (!up)
		goto inline_empty;
	r = bpf_probe_read_user_str((char *)sc + VL_STAGE_STR_OFF, rem, up);
	if (r <= 0) {
inline_empty:
		base[ve_i(off)] = 0;
		*idx = off + 1;
		return 1;
	}
	n = (__u32)r;
	if (n > rem - 1)
		return 0;
	if (n > VL_CHUNK_SIZE - 1)
		return 0;                     /* invariant, stated for the verifier */

	base[ve_i(off)] = (__u8)n;
	if (bpf_probe_read_kernel(base + ve_i(off) + 1, ve_len(n, 63),
				  (char *)sc + VL_STAGE_STR_OFF))
		return 0;
	*idx = off + 1 + n;
	return 1;
}

/*
 * A short socket address, written into the base chunk instead of a body.
 *
 * The D-stream twin of ve_try_inline_s, from vmlog.c's try_base_inline_d: one
 * length byte then the bytes, and only if they fit in what is left of the base.
 * An absent address inlines as a length of zero, which is the common case —
 * accept4 returning EAGAIN has no address to report — and saves that record its
 * second crossing.
 *
 * Returns 1 if the address was inlined.
 */
static __noinline int ve_try_inline_d(__u32 *idx, const void *uaddr, __u32 len)
{
	void *sc = ve_scratch();
	__u8 *base;
	__u32 off, rem, copy = 0;

	if (!sc)
		return 0;
	base = (__u8 *)sc + VL_OUTPUT_OFF;

	off = *idx;
	if (off > VL_CHUNK_SIZE)
		return 0;
	rem = VL_CHUNK_SIZE - off;
	if (rem < 1)
		return 0;

	/* Read straight into the base chunk, no staging.
	 *
	 * This is the easy case: the address has a length known up front, so whether
	 * it fits is decided *before* anything is written, and there is no
	 * terminator to plant.  The string path cannot do this — it only learns the
	 * length by reading — which is why it still stages. */
	if (uaddr && len) {
		copy = (len > VL_MAX_DATA_LEN) ? VL_MAX_DATA_LEN : len;
		if (copy > rem - 1)
			return 0;               /* does not fit: the caller uses a body */
		if (bpf_probe_read_user(base + ve_i(off) + 1, ve_len(copy, 63), uaddr))
			copy = 0;               /* unreadable is an empty address */
	}

	base[ve_i(off)] = (__u8)copy;
	*idx = off + 1 + copy;
	return 1;
}

/*
 * Two strings inlined into the base chunk, or neither.
 *
 * Production does this — submit_A3S2_layout builds into a scratch index and
 * calls try_base_inline_s2, committing only if both fit — and without it a
 * symlinkat("t", -1, "x") came out carrying a body chunk where VMLog carried
 * none.  The decode is the same either way; the record is not.
 *
 * Both are staged before either is written, which is what makes "or neither"
 * true.  Chaining two ve_try_inline_s calls would leave the first string in the
 * base when the second did not fit.  The two staging offsets are a full page
 * apart so neither read can reach the other.
 */
static __noinline int ve_try_inline_s2(__u32 *idx, const char *p0, const char *p1)
{
	void *sc = ve_scratch();
	__u8 *base;
	__u32 off, rem, n0 = 0, n1 = 0;
	long r;

	if (!sc)
		return 0;
	base = (__u8 *)sc + VL_OUTPUT_OFF;

	off = *idx;
	if (off > VL_CHUNK_SIZE)
		return 0;
	rem = VL_CHUNK_SIZE - off;
	if (rem < 4)
		return 0;             /* two length bytes and two terminators at least */

	/* An unreadable field is an empty one, the same rule the single-string path
	 * follows: production inlines a zero length rather than falling back. */
	if (p0) {
		r = bpf_probe_read_user_str((char *)sc + VL_STAGE_STR_OFF, rem, p0);
		if (r > 0)
			n0 = (__u32)r;
	}
	if (p1) {
		r = bpf_probe_read_user_str((char *)sc + VL_STAGE_S2_OFF, rem, p1);
		if (r > 0)
			n1 = (__u32)r;
	}
	/* Both lengths and both prefixes, against what is left of the base. */
	if (n0 + n1 + 2u > rem)
		return 0;
	if (n0 > VL_CHUNK_SIZE - 1 || n1 > VL_CHUNK_SIZE - 1)
		return 0;             /* invariants, stated for the verifier */

	base[ve_i(off)] = (__u8)n0;
	if (n0 && bpf_probe_read_kernel(base + ve_i(off) + 1, ve_len(n0, 63),
					(char *)sc + VL_STAGE_STR_OFF))
		return 0;
	off += 1 + n0;
	if (off > VL_CHUNK_SIZE)
		return 0;
	base[ve_i(off)] = (__u8)n1;
	if (n1 && bpf_probe_read_kernel(base + ve_i(off) + 1, ve_len(n1, 63),
					(char *)sc + VL_STAGE_S2_OFF))
		return 0;
	*idx = off + 1 + n1;
	return 1;
}

static __always_inline int ve_emit(void *ctx, struct pt_regs *regs, __u64 nr,
				   long ret, __u8 when)
{
	const struct ve_spec *sp;
	__u8 *base, *out, *bdst;
	__u32 idx, k, nchunks = 1;
	__u64 ts;
	void *s;
	/* A4 and A5 are held back until A1..A3 are encoded, because whether they
	 * fit in the base chunk depends on how wide those turned out to be. */
	long a4 = 0, a5 = 0;
	__u32 aspill = 0;

	if (nr >= VL_NR_MAX)
		return 0;
	/* Separate tables per tracepoint: a call can carry both an entry and an
	 * exit record, and one table indexed by number would keep only whichever
	 * initialiser came last. */
	sp = (when == VL_WHEN_ENTER) ? &ve_tab_enter[nr] : &ve_tab_exit[nr];
	/* Emptiness is `present`, not `rid == 0`: record id 0 is FORK_EN_fork, and
	 * testing the id dropped every fork entry record silently. */
	if (!sp->present)
		return 0;
	/* A 32-bit system call has numbers of its own: int 0x80 with 105 is getitimer
	 * and not setuid.  No record is better than one that names the wrong call. */
	if (BPF_CORE_READ((struct task_struct *)bpf_get_current_task_btf(), thread_info.status) & 2)
		return 0;		/* TS_COMPAT */

	/* Production decides not to build these at all unless the call is
	 * interesting, and the decision is part of the record's semantics: without
	 * it VMLog-E logs every anonymous mapping and every relro mprotect that
	 * VMLog deliberately does not.  From vmlog.c's MMAP_EX_mmap and
	 * MPROTECT_EX_mprotect cases. */
	if (sp->trig == VL_TRIG_MPROTECT) {
		if (!(ve_arg(regs, 2) & 0x4))                     /* PROT_EXEC */
			return 0;
	} else if (sp->trig == VL_TRIG_FORKPARENT) {
		/* ret == 0 is the child coming back from clone.  A hook on the
		 * function's exit never sees that return — the child resumes through
		 * ret_from_fork — so VMLog records the parent only. */
		if (ret == 0)
			return 0;
	} else if (sp->trig == VL_TRIG_FCNTLDUP) {
		long cmd = ve_arg(regs, 1);

		if (cmd != 0 && cmd != 1030)      /* F_DUPFD, F_DUPFD_CLOEXEC */
			return 0;
	} else if (sp->trig == VL_TRIG_SIGPOS1 || sp->trig == VL_TRIG_SIGPOS2) {
		/* A signal record exists only for a real signal.  kill(pid, 0) is the
		 * existence check and makes no record in vmlog.c, which guards all six
		 * of these on the signal argument; the argument is arg2 for tgkill and
		 * arg1 for the other two. */
		if ((long)ve_arg(regs, sp->trig == VL_TRIG_SIGPOS2 ? 2 : 1) <= 0)
			return 0;
	} else if (sp->trig == VL_TRIG_MMAP) {
		long prot = ve_arg(regs, 2), flags = ve_arg(regs, 3);
		int fd = (int)ve_arg(regs, 4);
		int file_backed = (fd >= 0) && !(flags & 0x20);   /* MAP_ANONYMOUS */

		if (!file_backed && !(prot & 0x4))
			return 0;
	}

	s = ve_scratch();
	if (!s)
		return 0;

	out  = (__u8 *)s + VL_OUTPUT_OFF;
	base = out;
	__builtin_memset(base, 0, VL_CHUNK_SIZE);
	/* BODY_FLAG is set where a body is actually emitted, not here: a short
	 * single string goes inline and then there is no body at all. */
	base[VL_OFF_META] = (__u8)(sp->rid & VL_RECORD_ID_MASK);

	ts = bpf_ktime_get_ns();
	__builtin_memcpy(base + VL_OFF_TS, &ts, sizeof(ts));

	idx = VL_BASE_HDR_SIZE;
	if (!ve_add_slot(base, &idx, (long)bpf_get_current_pid_tgid(), VL_W_PIDTID))
		return 0;

	/* A1..A3 are width-described; A4 and A5, when present, are fixed 8B. */
#pragma unroll
	for (k = 0; k < 5; k++) {
		__u16 src;
		long v;

		if (k >= sp->nargs)
			break;
		src = sp->src[k];
		v = ve_resolve(regs, src, ret);
		if (k < 3) {
			if (!ve_add_slot(base, &idx, v,
					 k == 0 ? VL_W_A1 : k == 1 ? VL_W_A2 : VL_W_A3))
				return 0;
		} else if (k == 3) {
			a4 = v;
		} else {
			a5 = v;
		}
	}

	/* The A4/A5 placement rule, from vmlog.c's plan_a4_a5_direct.  Both are
	 * fixed 8-byte values, and what is left of the base decides how many of
	 * them stay: two if there is room for two, one if there is room for one,
	 * neither otherwise.  Whatever does not fit spills to an A body chunk.
	 * Dropping the record instead — which is what this did before — silently
	 * lost every five-argument call, openat and mmap among them. */
	if (sp->nargs >= 4) {
		__u32 rem = (idx < VL_CHUNK_SIZE) ? VL_CHUNK_SIZE - idx : 0;

		if (sp->nargs == 4) {
			if (rem >= 8)
				ve_add_fixed8(base, &idx, a4);
			else
				aspill = 1;      /* a4 spills */
		} else if (rem >= 16) {
			ve_add_fixed8(base, &idx, a4);
			ve_add_fixed8(base, &idx, a5);
		} else if (rem >= 8) {
			ve_add_fixed8(base, &idx, a4);
			a4 = a5;                 /* a5 spills, alone */
			aspill = 1;
		} else {
			aspill = 2;              /* both spill */
		}

		if (aspill) {
			base[VL_OFF_META] |= VL_BODY_FLAG;
			nchunks += ve_put_a_body(out + VL_CHUNK_SIZE, aspill, a4, a5,
						 (__u32)bpf_get_current_pid_tgid());
		}
	}

	/* Any later stream starts after the A body, when there is one. */
	bdst = aspill ? out + 2 * VL_CHUNK_SIZE : out + VL_CHUNK_SIZE;

	/* The string, if this record carries one, goes into body chunks that follow
	 * the base.  They are laid out here and delivered together: the module's
	 * emit already walks n chunks, so one call moves the whole record inside a
	 * single interrupt-free region. */
	/* An exec record is the one that carries two streams.  Its base holds argc
	 * and envc after pidtid, then the filename and the argument vector follow as
	 * separate sequences.
	 *
	 * Only the filename is built here.  The vectors are the one part that does
	 * not fit in a program run, so this leaves off where they start and hands
	 * over to ve_sa_tail, which reads them a batch at a time and delivers.  See
	 * struct ve_sa_cont for why that is the shape. */
	if (sp->isexec) {
		__u32 tid = (__u32)bpf_get_current_pid_tgid();
		struct ve_sa_cont *st;
		__u32 ns, k0 = 0;

		base[VL_OFF_META] |= VL_BODY_FLAG;
		ns = ve_put_strings(bdst, s, (const char *)ve_arg(regs, sp->patharg),
				    0, 0, 1, tid, VL_EXEC_PATH_MAX);
		if (!ns)
			return 0;
		if (ns > VL_MAX_S_CHUNKS)
			return 0;
		/* argc and envc sit right after the packed pidtid.  They are written by
		 * the continuation, which is the only thing that knows them; zero them
		 * now so the fallback below cannot ship whatever the last exec left. */
		if (idx + 2 > VL_CHUNK_SIZE)
			return 0;
		base[VL_I(idx)]     = 0;
		base[VL_I(idx + 1)] = 0;

		st = bpf_map_lookup_elem(&sa_cont, &k0);
		if (st) {
			st->argv       = (__u64)ve_arg(regs, sp->argvarg);
			st->envp       = (__u64)ve_arg(regs, sp->envarg);
			st->vec_i      = 0;
			st->used       = 0;
			st->argc       = 0;
			st->envc       = 0;
			st->phase      = 0;
			/* The vector starts after the filename's chunks.  ns is bounded by
			 * the VL_EXEC_PATH_MAX cap passed above: ceil(4114/34) = 121
			 * chunks, so the 255-mask cannot fire.  (A 31-mask could: a
			 * filename past 1054 bytes wrapped back onto its own chunks.) */
			st->sa_off     = (__u32)(bdst - out) + (ns & 255u) * VL_CHUNK_SIZE;
			st->argc_off   = idx;
			st->pre_chunks = nchunks + ns;
			st->tid        = tid;
			st->trunc      = 0;
			bpf_tail_call(ctx, &sa_tail, 0);
		}

		/* Only reached when the tail call could not be made: an empty table, or
		 * MAX_TAIL_CALL_CNT.  The loader fills the table before it attaches and
		 * eight rounds cover 255 + 255, so neither should happen — but a record
		 * that quietly loses its arguments would be indistinguishable from an
		 * exec that had none, so ship what exists and count it. */
		ve_bump(VL_C_TAIL_FAIL);
		bpf_vmlog_emit(nchunks + ns);
		return 0;
	}

	/* A socket address, when the record carries one. */
	if (sp->ndata && sp->dataarg <= 5) {
		__u32 alen = 0;

		if (sp->datalenptr) {
			/* accept and getpeername hand back the length through a
			 * pointer the kernel filled in.  A caller that wants no
			 * address passes NULL for both — accept4(fd, NULL, NULL, f)
			 * is the common case in a server loop — and that is a fact
			 * about the call, not a failure: the event still happened
			 * and still belongs in the log, just without an address. */
			void *lp = (void *)ve_arg(regs, sp->datalen & 7u);

			/* Only when the call succeeded.  The length pointer is an
			 * *output*: on failure the kernel writes nothing and what is
			 * there is whatever the caller left, so a failed
			 * getpeername recorded sixteen bytes of stack as an address
			 * where VMLog recorded none.  vmlog.c's
			 * xom_read_output_sockaddr_len opens with `if (ret < 0)
			 * return 0`. */
			if (ret < 0 || !lp ||
			    bpf_probe_read_user(&alen, sizeof(alen), lp))
				alen = 0;
		} else {
			alen = (__u32)ve_arg(regs, sp->datalen & 7u);
		}
		/* Inline it when it fits and nothing already claimed a body, exactly
		 * as production does; otherwise it travels as a D body. */
		if (!aspill &&
		    ve_try_inline_d(&idx, (const void *)ve_arg(regs, sp->dataarg), alen)) {
			bpf_vmlog_emit(nchunks);
			return 0;
		}
		base[VL_OFF_META] |= VL_BODY_FLAG;
		nchunks += ve_put_data(bdst, s, (const void *)ve_arg(regs, sp->dataarg),
				       alen, (__u32)bpf_get_current_pid_tgid());
	}

	/* One string, no A spill, no data body: the shape production inlines. */
	if (sp->nstr == 1 && sp->patharg <= 5 && !aspill && !sp->ndata &&
	    ve_try_inline_s(&idx, (const char *)ve_arg(regs, sp->patharg))) {
		bpf_vmlog_emit(nchunks);
		return 0;
	}
	/* Two strings, same conditions.  production's submit_A1S2/A3S2 try both
	 * before falling back, so a rename or a symlinkat with short names carries
	 * no body at all. */
	if (sp->nstr == 2 && sp->patharg <= 5 && sp->patharg2 <= 5 &&
	    !aspill && !sp->ndata &&
	    ve_try_inline_s2(&idx, (const char *)ve_arg(regs, sp->patharg),
			     (const char *)ve_arg(regs, sp->patharg2))) {
		bpf_vmlog_emit(nchunks);
		return 0;
	}

	if (sp->nstr && sp->patharg <= 5) {
		base[VL_OFF_META] |= VL_BODY_FLAG;

		__u32 nb = ve_put_strings(bdst, s,
					  (const char *)ve_arg(regs, sp->patharg),
					  (const char *)ve_arg(regs, sp->patharg2 & 7u),
					  (const char *)ve_arg(regs, sp->patharg3 & 7u),
					  sp->nstr,
					  (__u32)bpf_get_current_pid_tgid(),
					  VL_STR_MAX);
		if (!nb)
			return 0;           /* unreadable path: no half record */
		nchunks += nb;
	}

	bpf_vmlog_emit(nchunks);
	return 0;
}

SEC("tp_btf/sys_enter")
int on_sys_enter(unsigned long long *ctx)
{
	__u64 nr = (__u64)ctx[1];

	/* Mark only execveat.  execve needs no mark: it is what an unmarked exec
	 * exit already decodes as. */
	if (nr == 322) {
		struct task_struct *t = (void *)bpf_get_current_task_btf();
		__u8 *m = bpf_task_storage_get(&exec_nr, t, 0,
					       BPF_LOCAL_STORAGE_GET_F_CREATE);

		if (m)
			*m = 1;
	}
	/* ctx[0] = struct pt_regs *, ctx[1] = long syscall_nr */
	return ve_emit(ctx, (struct pt_regs *)ctx[0], nr, 0, VL_WHEN_ENTER);
}

/*
 * The rest of an exec record: the argument and environment vectors.
 *
 * Reached only by tail call from on_sys_enter, never by the tracepoint — the
 * loader leaves this one unattached.  It reads one batch, and either hands over
 * to itself again or lays the stream out and delivers.  Each round is a fresh
 * program run with a fresh verifier budget, which is the whole point: 255 + 255
 * entries in eight rounds where one run manages 32.
 *
 * A tail call does not return, so everything after bpf_tail_call is the failure
 * path.
 */
SEC("tp_btf/sys_enter")
int ve_sa_tail(unsigned long long *ctx)
{
	struct ve_sa_cont *st;
	__u32 k0 = 0, used, n, vec_i, cap, phase;
	__u64 uvec;
	__u8 *out;
	void *s;
	int ended;

	st = bpf_map_lookup_elem(&sa_cont, &k0);
	s = ve_scratch();
	if (!st || !s) {
		ve_bump(VL_C_CONT_LOST);
		return 0;
	}
	out = (__u8 *)s + VL_OUTPUT_OFF;

	/* One vector at a time, argv then env, because the stream is their
	 * concatenation and the counts are recorded separately. */
	phase = st->phase;
	if (phase == 0) {
		uvec = st->argv;
		cap  = VL_MAX_ARGV;
		n    = st->argc;
	} else {
		uvec = st->envp;
		cap  = VL_MAX_ENVP;
		n    = st->envc;
	}
	used  = st->used;
	vec_i = st->vec_i;

	ended = ve_sa_batch((char *)s + VL_STAGE_SA_OFF, uvec, cap,
			    &vec_i, &used, &n);

	st->used = used;
	/* Whether the record actually lost anything.  Two budgets can run out and
	 * they need different answers.
	 *
	 * The byte budget answers itself.  Each read is given exactly the room that
	 * is left, and bpf_probe_read_user_str returns the size it was given when
	 * the string did not fit — so `used` reaching VL_SA_MAX means the last field
	 * filled the room, which means it was cut.  (A string whose terminator lands
	 * on the last byte reads the same way; the helper cannot tell either, and
	 * over-reporting by one byte is the safe direction.)
	 *
	 * The entry budget does not.  The batch stops on the count *before* reading
	 * the entry that would say whether there was one, so a vector of exactly 255
	 * arguments — which the record holds perfectly well — looks from the inside
	 * exactly like one that was cut, and deriving it from `argc == 255` flagged
	 * the first.  One read settles it, and out here that costs a single verifier
	 * state rather than one per unrolled iteration. */
	if (used >= VL_SA_MAX) {
		st->trunc = 1;
	} else if (n >= cap) {
		const char *more = 0;

		if (!bpf_probe_read_user(&more, sizeof(more),
					 (void *)(uvec + (__u64)vec_i * 8)) && more)
			st->trunc = 1;
	}
	if (phase == 0) {
		st->argc = n;
		/* The environment starts its own count and its own index, but keeps
		 * writing into the same stream. */
		st->vec_i = ended ? 0 : vec_i;
		st->phase = ended ? 1 : 0;
	} else {
		st->envc  = n;
		st->vec_i = vec_i;
	}

	/* Done only when the *environment* is done.  Tested against the phase this
	 * round ran, not against st->phase, which the line above may just have
	 * advanced: an argv vector that ends in its first round leaves st->phase at
	 * 1 with ended set, and reading it back here finished the record before the
	 * environment had been looked at even once.  Every exec came out envc=0. */
	if (phase == 0 || !ended) {
		bpf_tail_call(ctx, &sa_tail, 0);
		ve_bump(VL_C_TAIL_FAIL);
		/* Fall through and deliver what has been read.  The record is short
		 * rather than absent, and the truncation flag below says so. */
	}

	{
		__u32 chunks, nsa = 0, argc = st->argc, envc = st->envc;
		__u32 sa_off = st->sa_off;
		int trunc = st->trunc != 0;

		/* Clamped, not masked.  This came out of a map so the verifier has no
		 * range for it, and it is the start of 376 chunks of writing: rounding
		 * the true maximum of 4920 up to a mask of 8191 would have cost the
		 * vector eighty chunks of ceiling for nothing. */
		if (sa_off > VL_SA_OFF_MAX)
			sa_off = VL_SA_OFF_MAX;

		if (used) {
			chunks = (used + VL_BODY_PAYLOAD - 1) / VL_BODY_PAYLOAD;
			if (chunks > VL_MAX_SA_CHUNKS)
				chunks = VL_MAX_SA_CHUNKS;
			nsa = ve_lay_body(out + sa_off,
					  (char *)s + VL_STAGE_SA_OFF, chunks,
					  VL_LB(VL_BODY_TYPE_SA, trunc), st->tid);
		}
		out[st->argc_off & 63u]       = (__u8)argc;
		out[(st->argc_off + 1) & 63u] = (__u8)envc;
		bpf_vmlog_emit(st->pre_chunks + nsa);
	}
	return 0;
}

/* FNV-1a over the name the file was found under, as VMLog's record has it. */
static __noinline __u64 ve_name_hash(struct file *file)
{
	__u64 h = 0xcbf29ce484222325ULL;
	const unsigned char *nm = BPF_CORE_READ(file, f_path.dentry, d_name.name);
	__u8 *s = ve_scratch();
	__u32 i;

	if (!s || bpf_probe_read_kernel_str(s, 256, nm) <= 0)
		return 0;
	for (i = 0; i < 255; i++) {
		if (!s[i])
			break;
		h = (h ^ s[i]) * 0x100000001b3ULL;
	}
	return h;
}

/*
 * The image an exec really started (EXEC_IMAGE, as VMLog records it).
 *
 * The record made at sys_enter holds what the caller asked for, read from the
 * caller's memory, and another thread can change that before the kernel copies it.
 * Here the kernel has built the new image and nothing in it has run: the name and
 * the counts are the kernel's own, and the strings are on the new stack, which no
 * thread of the old image can reach any more.  They lie back to back, as the SA
 * stream wants them, so one read takes them all.
 *
 * A tracepoint with the same arguments since 2012, unlike the functions the other
 * arguments are copied in.
 */
static __always_inline int exec_image(struct task_struct *t, struct file *file, const void *name,
				      __u32 argc, __u32 envc)
{
	__u64 ts, from = BPF_CORE_READ(t, mm, arg_start), to = BPF_CORE_READ(t, mm, env_end), len = to - from;
	__u32 idx, ns, nsa = 0;
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	__u64 hash = ve_name_hash(file);
	__u8 *s = ve_scratch(), *base;
	int trunc = argc > 255 || envc > 255;
	long n;

	if (!s)
		return 0;
	base = s + VL_OUTPUT_OFF;
	__builtin_memset(base, 0, VL_CHUNK_SIZE);
	base[VL_OFF_META] = VL_RID_EXEC_IMAGE | VL_BODY_FLAG;
	ts = bpf_ktime_get_ns();
	__builtin_memcpy(base + VL_OFF_TS, &ts, sizeof(ts));
	idx = VL_BASE_HDR_SIZE;
	if (!ve_add_slot(base, &idx, (long)bpf_get_current_pid_tgid(), VL_W_PIDTID) ||
	    !ve_add_slot(base, &idx, (long)ve_obj_file(BPF_CORE_READ(file, f_inode)), VL_W_A1) ||
	    !ve_add_slot(base, &idx, (long)hash, VL_W_A2) ||
	    !ve_add_slot(base, &idx, (long)((argc < 0x7fff ? argc : 0x7fff) << 16 |
					    (envc < 0xffff ? envc : 0xffff)), VL_W_A3))
		return 0;
	if (idx + 2 > VL_CHUNK_SIZE)
		return 0;
	base[VL_I(idx)] = argc > 255 ? 255 : argc;
	base[VL_I(idx + 1)] = envc > 255 ? 255 : envc;

	/* the name, from the kernel's copy */
	n = bpf_probe_read_kernel_str(s, VL_EXEC_PATH_MAX, name);
	if (n <= 0) {
		s[0] = 0;
		n = 1;
	}
	ns = ((__u32)n + VL_BODY_PAYLOAD - 1) / VL_BODY_PAYLOAD;
	if (ns > VL_EXEC_PATH_CHUNKS)
		ns = VL_EXEC_PATH_CHUNKS;
	ve_lay_body(base + VL_CHUNK_SIZE, s, ns, VL_LB(VL_BODY_TYPE_S, n >= VL_EXEC_PATH_MAX), tid);

	if (len > VL_SA_MAX) {
		len = VL_SA_MAX;
		trunc = 1;
	}
	if (len && !bpf_probe_read_user(s, len, (void *)from)) {
		nsa = ((__u32)len + VL_BODY_PAYLOAD - 1) / VL_BODY_PAYLOAD;
		if (nsa > VL_MAX_SA_CHUNKS)
			nsa = VL_MAX_SA_CHUNKS;
		ve_lay_body(base + VL_CHUNK_SIZE + ns * VL_CHUNK_SIZE, s, nsa,
			    VL_LB(VL_BODY_TYPE_SA, trunc), tid);
	}
	bpf_vmlog_emit(1 + ns + nsa);
	return 0;
}

SEC("tp_btf/sched_process_exec")
int on_exec(unsigned long long *ctx)
{
	struct linux_binprm *bprm = (void *)ctx[2];

	return exec_image((void *)ctx[0], BPF_CORE_READ(bprm, file), BPF_CORE_READ(bprm, filename),
			  BPF_CORE_READ(bprm, argc), BPF_CORE_READ(bprm, envc));
}

/*
 * The same from 7.0 on; the loader picks one.  A program attached as above can be
 * preempted there, and while it is, the kernel skips it for every other task on that
 * CPU: a process that lets itself be preempted at the right moment would hide the
 * execs of others.  Attached through the event, it still runs with preemption off.
 * The event does not carry the bprm, so the counts come from where the kernel has
 * just written them, the top of the new stack: argc, argv[], NULL, envp[], NULL.
 */
struct exec_event { __u64 common; __u32 filename; __s32 pid, old_pid; };

/* How many pointers of width w lie at p before the NULL; 256 for "more".  Global, so
 * that the verifier forgets on return which of the 257 ways out was taken. */
__noinline int ve_count_ptrs(__u64 p, __u64 end, __u32 w)
{
	__u8 *s = ve_scratch();
	__u64 len;
	__u32 i;

	/* the stack may end before 256 of them; the strings, which end at end, are above */
	len = end - p;
	if (len > 257 * 8)
		len = 257 * 8;
	if (!s || !len || bpf_probe_read_user(s, len, (void *)p))
		return 256;
	if (w == 4) {
		for (i = 0; i < 256; i++)
			if (!((__u32 *)s)[i])
				return i;
	} else {
		for (i = 0; i < 256; i++)
			if (!((__u64 *)s)[i])
				return i;
	}
	return 256;
}

SEC("tp/sched/sched_process_exec")
int on_exec_event(struct exec_event *ctx)
{
	struct task_struct *t = (void *)bpf_get_current_task_btf();
	struct pt_regs *regs = (void *)bpf_task_pt_regs((void *)t);
	__u64 sp = BPF_CORE_READ(regs, sp);
	__u32 w = 8, argc = 0;

	if (BPF_CORE_READ(t, thread_info.flags) & (1u << 29))	/* TIF_ADDR32 */
		w = 4;
	if (bpf_probe_read_user(&argc, sizeof(argc), (void *)sp))
		return 0;
	return exec_image(t, BPF_CORE_READ(t, mm, exe_file), (void *)ctx + (ctx->filename & 0xffff),
			  argc, ve_count_ptrs(sp + w * (2ull + argc), BPF_CORE_READ(t, mm, env_end), w));
}

SEC("tp_btf/sys_exit")
int on_sys_exit(unsigned long long *ctx)
{
	/* ctx[0] = struct pt_regs *, ctx[1] = long ret.  The argument registers are
	 * still in pt_regs here, which is what lets an exit record carry both. */
	struct pt_regs *regs = (struct pt_regs *)ctx[0];
	__u64 nr = (__u64)BPF_CORE_READ(regs, orig_ax);

	/* An exec that succeeded comes back saying it was execve whichever it was.
	 * The entry left a mark if it was execveat; take it and clear it, so a
	 * later execve on the same task is not misread in the other direction. */
	if (nr == 59) {
		struct task_struct *t = (void *)bpf_get_current_task_btf();
		__u8 *m = bpf_task_storage_get(&exec_nr, t, 0, 0);

		if (m && *m) {
			nr = 322;
			bpf_task_storage_delete(&exec_nr, t);
		}
	}
	return ve_emit(ctx, regs, nr, (long)ctx[1], VL_WHEN_EXIT);
}
