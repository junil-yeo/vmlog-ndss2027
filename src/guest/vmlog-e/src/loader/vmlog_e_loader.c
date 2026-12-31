// SPDX-License-Identifier: GPL-2.0
/*
 * vmlog_e_loader.c -- starts and stops VMLog-E in this guest.
 *
 *   vmlog_e_loader start [--no-protect] [object]
 *   vmlog_e_loader stop
 *   vmlog_e_loader status
 *   vmlog_e_loader check [object]      load and verify, attach nothing
 *
 * Nothing stays running and no kernel module is loaded.  start does, in the one
 * order that works:
 *
 *   1. load the programs, with a fresh nonce in their filler
 *   2. claim the token file, keep the nonce in it, pin the programs
 *   3. have the host write the crossing over the filler   VMCALL 110, 111
 *   4. fill the tail-call table, have the host lock the text   VMCALL 112
 *   5. attach, pin the attachments
 *
 * Attaching earlier would run the filler: a record silently lost.  stop is the
 * reverse, and its order matters more: the programs' text is written when they are
 * freed, and a write to text the host still denies is a fatal #GP.  So it detaches
 * first, keeps the programs, has the host let go (VMCALL 113), and frees last.
 *
 * From step 2 on, a start that is killed leaves enough behind for stop to undo it.
 * The token also decides between two starts: whoever did not create it touches nothing.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <cpuid.h>
#include <sys/mount.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/statfs.h>
#include <sys/mman.h>
#include <sys/utsname.h>
#include <linux/magic.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "vmlog_e.h"
#include "frontend_abi.h"

#define RUN_DIR   "/run/vmlog-e"
#define TOKEN     RUN_DIR "/token"		/* the nonce, root only: stop needs it */
#define FILLER    8192u				/* only the filler is longer than this */

/* the first three are attached; the last is reached by tail call */
static const char *PROGS[] = { "on_sys_enter", "on_sys_exit", "on_exec", VL_TAIL_PROG };
#define EXEC_EVENT "on_exec_event"		/* takes on_exec's place from 7.0 on */
#define NPROG 4
#define NLINK 3

static unsigned long long nonce[2];

/* What stop needs to know, whatever became of the pins. */
static struct token {
	unsigned long long nonce[2];
	__u32 link[NLINK];		/* the attachments' ids */
	__u32 armed;			/* tracefs events this loader has switched on */
} tok;

static long hcall(long nr, unsigned long b, unsigned long c)
{
	long r;

	asm volatile("vmcall" : "=a"(r) : "a"(nr), "b"(b), "c"(c), "d"(nonce[0]), "S"(nonce[1]) : "memory");
	return r;
}

static int fail(const char *what)
{
	fprintf(stderr, "vmlog-e: %s: %s\n", what, strerror(errno));
	return -1;
}

/* VMCALL outside a KVM guest is an illegal instruction */
static bool under_kvm(void)
{
	unsigned a, b, c, d;
	char id[13] = { 0 };

	__cpuid(1, a, b, c, d);
	if (!(c & (1u << 31)))
		return false;
	__cpuid(0x40000000, a, b, c, d);
	memcpy(id, &b, 4); memcpy(id + 4, &c, 4); memcpy(id + 8, &d, 4);
	return !memcmp(id, "KVMKVMKVM", 9);
}

static const char *host_says(long r)
{
	switch (r) {
	case -1000:
	case -38:
	case -1: return "the host does not offer VMLog (vmlog_host.ko not loaded)";
	case -16: return "a recorder is already set up for this VM, or a CPU did not leave it; try again";
	case -95: return "not possible here: the guest runs without PCID or with Hyper-V enlightenments, "
		  "or the host CPU lacks unrestricted guest";
	case -34: return "no room for the hidden tables below the guest's physical address width";
	case -VMLOG_E_ENONCE:
		  return "the host did not find this load's nonce (is net.core.bpf_jit_harden 2?)";
	case -12: return "the host is out of memory";
	default:  return "the host refused; its kernel log says why";
	}
}

/* The object with its placeholder nonce replaced.  In the file the placeholders are
 * the immediates of "lddw": low half at +4, high half at +12 of a 16-byte pair. */
static void *read_object(const char *path, size_t *len)
{
	static const unsigned long long ph[2] = { VMLOG_E_NONCE_LO, VMLOG_E_NONCE_HI };
	struct stat st;
	int fd = open(path, O_RDONLY), hits[2] = { 0, 0 }, k;
	unsigned char *p;
	size_t i;

	if (fd < 0 || fstat(fd, &st)) { fail(path); return NULL; }
	p = malloc(st.st_size);
	if (!p || read(fd, p, st.st_size) != st.st_size) { fail(path); return NULL; }
	close(fd);
	for (i = 0; i + 16 <= (size_t)st.st_size; i += 8)
		for (k = 0; k < 2; k++)
			if (p[i] == 0x18 && !memcmp(p + i + 4, &ph[k], 4) &&
			    !memcmp(p + i + 12, (const char *)&ph[k] + 4, 4)) {
				memcpy(p + i + 4, &nonce[k], 4);
				memcpy(p + i + 12, (char *)&nonce[k] + 4, 4);
				hits[k]++;
			}
	if (hits[0] != 1 || hits[1] != 1) {
		fprintf(stderr, "vmlog-e: %s does not carry the filler this loader expects\n", path);
		return NULL;
	}
	*len = st.st_size;
	return p;
}

/* Kernel addresses of everything the JIT made of one program. */
#define MAXF 32
struct text { __u64 addr[MAXF]; __u32 len[MAXF]; __u32 n; };
static int text_of(int fd, struct text *t)
{
	struct bpf_prog_info in = { 0 };
	__u32 il = sizeof(in);

	in.nr_jited_ksyms = in.nr_jited_func_lens = MAXF;
	in.jited_ksyms = (__u64)(unsigned long)t->addr;
	in.jited_func_lens = (__u64)(unsigned long)t->len;
	if (bpf_prog_get_info_by_fd(fd, &in, &il))
		return fail("program info");
	t->n = in.nr_jited_ksyms < in.nr_jited_func_lens ? in.nr_jited_ksyms : in.nr_jited_func_lens;
	if (!t->n || t->n > MAXF || !t->addr[0]) {
		fprintf(stderr, "vmlog-e: the kernel does not say where the programs are "
				"(kernel.kptr_restrict=2, or the BPF JIT is off)\n");
		return -1;
	}
	return 0;
}

/*
 * Arming the syscall tracepoints.
 *
 * The syscall tracepoints are gated per task by SYSCALL_WORK_SYSCALL_TRACEPOINT,
 * and something has to set that bit on every task and keep setting it on tasks
 * forked later.  Registering through tracefs does exactly that; attaching a BPF
 * program with bpf_raw_tracepoint_open does not.
 *
 * Measured at the time against a per-task count of the arming bit:
 *
 *   nothing attached                     armed   0 / 115
 *   BPF programs attached (tp_btf+perf)  armed   0 / 115   <- 177 events in 12 s
 *   raw_syscalls/sys_enter enabled here  armed 115 / 115   <- 21,306 events in 1 s
 *
 * and with it enabled a freshly started process is armed too, so fork
 * propagation was never the problem.
 *
 * This is a real deployment dependency of the eBPF front end: tracefs mounted,
 * and privilege to write it.
 *
 * The enable is turned back off as soon as the programs are attached — see the
 * call site.  The arming survives it; ftrace's own ring-buffer probe, which is
 * what the enable also registers and which nothing reads, does not.
 */
static const char *tracefs_dir(void)
{
	static const char *dirs[] = { "/sys/kernel/tracing", "/sys/kernel/debug/tracing" };
	size_t k;

	for (k = 0; k < sizeof(dirs) / sizeof(dirs[0]); k++) {
		char probe[256];
		int fd;

		snprintf(probe, sizeof(probe), "%s/events/raw_syscalls/sys_enter/enable", dirs[k]);
		fd = open(probe, O_RDONLY);
		if (fd >= 0) { close(fd); return dirs[k]; }
	}
	return NULL;
}

static int arm_one(const char *dir, const char *ev, char *prev)
{
	char path[256], buf[8];
	int fd, n;

	snprintf(path, sizeof(path), "%s/events/raw_syscalls/%s/enable", dir, ev);

	/* Read and write with separate opens, the way `echo 1 >` does it.  A single
	 * O_RDWR descriptor with a seek back to zero reports a successful write here
	 * and leaves the file reading 0. */
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	n = read(fd, buf, sizeof(buf) - 1);
	*prev = (n > 0 && buf[0] == '1') ? '1' : '0';
	close(fd);

	fd = open(path, O_WRONLY | O_TRUNC);
	if (fd < 0)
		return -1;
	if (write(fd, "1\n", 2) != 2) { close(fd); return -1; }
	close(fd);

	/* Confirm rather than assume: this is the difference between recording and
	 * silently recording nothing. */
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	return (n > 0 && buf[0] == '1') ? 0 : -1;
}

static void restore_one(const char *dir, const char *ev, char prev)
{
	char path[256];
	int fd;

	if (prev == '1')
		return;                    /* someone else wanted it on; leave it on */
	snprintf(path, sizeof(path), "%s/events/raw_syscalls/%s/enable", dir, ev);
	fd = open(path, O_WRONLY | O_TRUNC);
	if (fd < 0)
		return;
	if (write(fd, "0\n", 2) < 0) { /* nothing useful to do */ }
	close(fd);
}


static int bpffs(void)
{
	struct statfs f;

	if (!statfs("/sys/fs/bpf", &f) && f.f_type == BPF_FS_MAGIC)
		return 0;
	return mount("bpf", "/sys/fs/bpf", "bpf", 0, "mode=0700") ? fail("mounting /sys/fs/bpf") : 0;
}

static void pin_path(char *b, size_t n, const char *kind, const char *name)
{
	snprintf(b, n, "%s/%s_%s", VL_PIN_DIR, kind, name);
}

/* Whole or not at all: the file gets its name once its content is there. */
static int claim_token(void)
{
	char tmp[64];
	int fd, r;

	mkdir(RUN_DIR, 0700);
	snprintf(tmp, sizeof(tmp), TOKEN ".%d", getpid());
	unlink(tmp);
	memcpy(tok.nonce, nonce, sizeof(nonce));
	fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
	if (fd < 0 || write(fd, &tok, sizeof(tok)) != sizeof(tok)) {
		fail(tmp);
		unlink(tmp);
		return -1;
	}
	close(fd);
	r = link(tmp, TOKEN);
	if (r && errno == EEXIST)
		fprintf(stderr, "vmlog-e: already started, or a start was cut short (vmlog_e_loader stop)\n");
	else if (r)
		fail(TOKEN);
	unlink(tmp);
	return r;
}

static int update_token(void)
{
	int fd = open(TOKEN, O_WRONLY), r;

	r = fd < 0 || pwrite(fd, &tok, sizeof(tok), 0) != sizeof(tok) ? fail(TOKEN) : 0;
	if (fd >= 0)
		close(fd);
	return r;
}

static int load_token(void)
{
	int fd = open(TOKEN, O_RDONLY);

	if (fd < 0 || read(fd, &tok, sizeof(tok)) != sizeof(tok))
		return -1;
	close(fd);
	memcpy(nonce, tok.nonce, sizeof(nonce));
	return 0;
}

static void unpin_all(void)
{
	char p[160];
	int i;

	for (i = 0; i < NPROG; i++) {
		pin_path(p, sizeof(p), "link", PROGS[i]); unlink(p);
		pin_path(p, sizeof(p), "prog", PROGS[i]); unlink(p);
	}
	unlink(VL_PIN_DIR "/map_tail");
	rmdir(VL_PIN_DIR);
}

/* The attachments' ids, and then: are they gone?  An attachment lives as long as
 * anybody holds it, and the kernel takes it down from a work queue.  Ids are never
 * used twice, and a stop that was refused finds them in the token again. */
static void link_ids(__u32 *id)
{
	char p[160];
	int i, fd;

	for (i = 0; i < NLINK; i++) {
		struct bpf_link_info in = { 0 };
		__u32 il = sizeof(in);

		pin_path(p, sizeof(p), "link", PROGS[i]);
		fd = bpf_obj_get(p);
		if (fd < 0)
			continue;
		if (!bpf_obj_get_info_by_fd(fd, &in, &il))
			id[i] = in.id;
		close(fd);
	}
}

static int detached(const __u32 *id)
{
	int i, fd, ms;

	for (i = 0; i < NLINK; i++)
		for (ms = 0; id[i] && (fd = bpf_link_get_fd_by_id(id[i])) >= 0; ms += 50) {
			close(fd);
			if (ms >= 5000) {
				fprintf(stderr, "vmlog-e: something else still holds the attachment "
						"of %s (link %u)\n", PROGS[i], id[i]);
				return -1;
			}
			usleep(50000);
		}
	usleep(200000);			/* and any program that was still running is done */
	return 0;
}

/* Switch off what this loader switched on, each event on its own. */
static void disarm(void)
{
	const char *tfs = tracefs_dir();

	if (tfs && tok.armed & 1)
		restore_one(tfs, "sys_enter", '0');
	if (tfs && tok.armed & 2)
		restore_one(tfs, "sys_exit", '0');
	tok.armed = 0;
}

static bool event_on(const char *dir, const char *ev)
{
	char path[256], c = '1';
	int fd;

	snprintf(path, sizeof(path), "%s/events/raw_syscalls/%s/enable", dir, ev);
	fd = open(path, O_RDONLY);
	if (fd >= 0) {
		if (read(fd, &c, 1) != 1)
			c = '1';
		close(fd);
	}
	return c != '0';
}

/* 7.0 runs this one with preemption on; see on_exec_event in the object */
static bool from_7_0(void)
{
	struct utsname u;

	return !uname(&u) && atoi(u.release) >= 7;
}

static void unlink_links(void)
{
	char p[160];
	int i;

	for (i = 0; i < NLINK; i++) {
		pin_path(p, sizeof(p), "link", PROGS[i]);
		unlink(p);
	}
}

/* 32-bit system calls are not recorded.  Can a process here make one? */
static bool compat_calls(void)
{
	int st;
	pid_t p = fork();

	if (!p) {
		long r;

		asm volatile("int $0x80" : "=a"(r) : "a"(20L) : "r8", "r9", "r10", "r11", "memory");
		_exit(r <= 0);
	}
	return p > 0 && waitpid(p, &st, 0) == p && WIFEXITED(st) && !WEXITSTATUS(st);
}

static int start(const char *path, bool protect, bool check_only)
{
	LIBBPF_OPTS(bpf_object_open_opts, oo, .object_name = "vmlog_e");
	struct bpf_program *prog[NPROG];
	struct vmlog_e_text list[VMLOG_E_MAX_TEXT];
	struct bpf_object *obj;
	struct bpf_map *tail;
	char prev, p[160];
	unsigned nlist = 0, i, j;
	const char *tfs;
	size_t len;
	void *img;
	long r;
	struct bpf_link *link[NLINK] = { 0 };
	bool set = false;

	if (!check_only && !under_kvm()) {
		fprintf(stderr, "vmlog-e: this is not a KVM guest\n");
		return 1;
	}
	if (!check_only && !access(TOKEN, F_OK)) {	/* the early answer; claim_token() decides */
		fprintf(stderr, "vmlog-e: already started (vmlog_e_loader stop)\n");
		return 1;
	}
	tfs = tracefs_dir();
	if (!check_only && !tfs) {
		fprintf(stderr, "vmlog-e: tracefs is not mounted; most tasks would not be recorded\n");
		return 1;
	}
	if (getrandom(nonce, sizeof(nonce), 0) != sizeof(nonce))
		return -fail("getrandom");
	/* neither half may look like a small or sign-extended constant to the JIT, which
	 * would then encode it shorter than the host looks for */
	nonce[0] |= 1ULL << 62; nonce[1] |= 1ULL << 62;
	nonce[0] &= ~(1ULL << 63); nonce[1] &= ~(1ULL << 63);

	img = read_object(path, &len);
	if (!img)
		return 1;
	obj = bpf_object__open_mem(img, len, &oo);
	if (!obj)
		return -fail("opening the object");
	for (i = 0; i < NPROG; i++) {
		bool exec = i == NLINK - 1, ev = from_7_0();
		struct bpf_program *other;

		prog[i] = bpf_object__find_program_by_name(obj, exec && ev ? EXEC_EVENT : PROGS[i]);
		other = exec ? bpf_object__find_program_by_name(obj, ev ? PROGS[i] : EXEC_EVENT) : NULL;
		if (!prog[i] || (exec && !other))
			return -fail(PROGS[i]);
		if (other)
			bpf_program__set_autoload(other, false);
	}
	if (bpf_object__load(obj))
		return -fail("the kernel did not take the programs");
	if (check_only) {
		printf("loaded and verified: %s\n", path);
		bpf_object__close(obj);
		return 0;
	}

	if (bpffs() || claim_token())
		return 1;
	/* A new nonce opens nothing, so this only asks: is anything set up?  If it is, the
	 * pins lying there are holding text the host has locked. */
	r = hcall(VMCALL_E_TEARDOWN, 0, 0);
	if (r != -ENOENT) {
		if (r == -VMLOG_E_ENONCE)
			fprintf(stderr, "vmlog-e: a recorder is set up for this VM, and not by a start "
					"whose %s is still there: restart the VM\n", TOKEN);
		else
			fprintf(stderr, "vmlog-e: %s (%ld)\n", host_says(r), r);
		unlink(TOKEN);
		return 1;
	}
	/* Own the programs through bpffs before the host locks any of their text: freeing
	 * a program writes to it, and this process may die at any point. */
	unpin_all();
	mkdir(VL_PIN_DIR, 0700);
	for (i = 0; i < NPROG; i++) {
		pin_path(p, sizeof(p), "prog", PROGS[i]);
		if (bpf_program__pin(prog[i], p)) {
			fail(p);
			goto undo;
		}
	}

	/* the crossing goes over the first copy of the filler, jumps over the others */
	for (i = 0; i < NPROG; i++) {
		struct text t;
		bool found = false;

		if (text_of(bpf_program__fd(prog[i]), &t))
			goto undo;
		for (j = 0; j < t.n; j++) {
			if (t.len[j] < FILLER) {
				if (nlist < VMLOG_E_MAX_TEXT) {
					list[nlist].addr = t.addr[j];
					list[nlist++].len = t.len[j];
				}
				continue;
			}
			r = hcall(set ? VMCALL_E_LINK : VMCALL_E_SETUP, t.addr[j], t.len[j]);
			if (r < 0) {
				fprintf(stderr, "vmlog-e: %s (%ld)\n", host_says(r), r);
				goto undo;
			}
			if (r == 1)
				fprintf(stderr, "vmlog-e: note: a hypervisor is active in this guest (kvm_intel "
						"loaded?) and can write past the locks; unload it, or load "
						"kvm_intel on the host with nested=0\n");
			set = found = true;
			/* the jump at its start is part of the path; the rest is dead */
			if (nlist < VMLOG_E_MAX_TEXT) {
				list[nlist].addr = t.addr[j];
				list[nlist++].len = 16;
			}
		}
		if (!found) {
			fprintf(stderr, "vmlog-e: no filler in %s\n", PROGS[i]);
			goto undo;
		}
	}
	/* Before the attach: a program that ran first would find an empty table and its
	 * record would lose the arguments.  Before the lock: filling the table patches
	 * the call site in the caller's text. */
	tail = bpf_object__find_map_by_name(obj, "sa_tail");
	{
		__u32 k = 0, v = bpf_program__fd(prog[NLINK]);

		if (!tail || bpf_map_update_elem(bpf_map__fd(tail), &k, &v, BPF_ANY)) {
			fail("the tail-call table");
			goto undo;
		}
		/* The kernel empties a program array when the last user reference to it
		 * goes, and patches the callers' text to say so.  The pin is one. */
		if (bpf_map__pin(tail, VL_PIN_DIR "/map_tail")) {
			fail("pinning the tail-call table");
			goto undo;
		}
	}
	if (protect) {
		mlock(list, sizeof(list));
		r = hcall(VMCALL_E_PROTECT, (unsigned long)list, nlist);
		if (r) {
			fprintf(stderr, "vmlog-e: program text not locked: %s (%ld)\n", host_says(r), r);
			goto undo;
		}
	}
	for (i = 0; i < NLINK; i++) {
		link[i] = bpf_program__attach(prog[i]);
		pin_path(p, sizeof(p), "link", PROGS[i]);
		if (!link[i] || bpf_link__pin(link[i], p)) {
			fail(link[i] ? p : PROGS[i]);
			goto undo;
		}
	}

	link_ids(tok.link);
	tok.armed = (event_on(tfs, "sys_enter") ? 0 : 1) | (event_on(tfs, "sys_exit") ? 0 : 2);
	if (update_token())
		goto undo;
	if (arm_one(tfs, "sys_enter", &prev) || arm_one(tfs, "sys_exit", &prev)) {
		fprintf(stderr, "vmlog-e: could not arm the syscall tracepoints (is tracefs writable?): "
				"most tasks would not be recorded\n");
		goto undo;
	}
	/*
	 * And immediately given back, which is not a contradiction.
	 *
	 * What the arming is for is SYSCALL_WORK_SYSCALL_TRACEPOINT on every
	 * task; `raw_syscalls:sys_enter` is declared
	 * TRACE_EVENT_FN(..., syscall_regfunc, syscall_unregfunc) and that
	 * regfunc is what sets it.  What comes with it is the generated
	 * `trace_event_raw_event_sys_enter`, which writes {id, args[6]} into
	 * the ftrace ring buffer for every syscall on the system — a buffer
	 * nothing here or anywhere else reads.  Measured, it was 23% of this
	 * front end's per-event cost: 2.579 us against 2.100 for a read with
	 * the same programs attached.
	 *
	 * Turning it off does not undo the arming.  tracepoint_add_func calls
	 * regfunc only when the probe list was empty and tracepoint_remove_func
	 * calls unregfunc only when it becomes empty; the programs attached
	 * above are still on the list, so removing ftrace's probe leaves the
	 * bit set.  Verified rather than assumed: a directory created before
	 * this point and another created after it both decode to four records.
	 *
	 * Only what this process turned on is turned off.  A tracepoint that
	 * was already enabled belongs to somebody else, and taking their probe
	 * away to save ourselves 0.4 us is not ours to do.
	 */
	disarm();
	update_token();
	if (compat_calls())
		fprintf(stderr, "vmlog-e: note: 32-bit system calls are possible in this guest and are not "
				"recorded; boot it with ia32_emulation=0\n");
	printf("vmlog-e: recording (%s)\n", protect ? "crossing execute-only, program text locked" :
						     "crossing execute-only, program text NOT locked");
	return 0;
undo:
	/* Everything here is this process's own: the token was claimed.  The host lets go
	 * only once nothing is attached, and the programs are freed only after that. */
	disarm();
	link_ids(tok.link);
	update_token();
	unlink_links();
	for (i = 0; i < NLINK; i++)
		bpf_link__destroy(link[i]);
	if (set) {
		r = detached(tok.link) ? -EBUSY : hcall(VMCALL_E_TEARDOWN, 0, 0);
		if (r && r != -ENOENT) {
			fprintf(stderr, "vmlog-e: not undone (%ld); run vmlog_e_loader stop\n", r);
			return 1;
		}
	}
	unpin_all();
	unlink(TOKEN);
	return 1;
}

static int stop_it(void)
{
	int fd[NPROG], map, i;
	char p[160];
	long r;

	if (load_token()) {
		fprintf(stderr, "vmlog-e: not started here (no %s)\n", TOKEN);
		return 1;
	}
	for (i = 0; i < NPROG; i++) {		/* keep the programs over the detach */
		pin_path(p, sizeof(p), "prog", PROGS[i]);
		fd[i] = bpf_obj_get(p);
	}
	map = bpf_obj_get(VL_PIN_DIR "/map_tail");
	disarm();
	link_ids(tok.link);
	if (update_token())
		return 1;
	unlink_links();
	/* The host is told only when nothing is attached any more.  (It also turns the
	 * stub into a plain return first, so a straggler loses a record, not the VM.) */
	if (detached(tok.link))
		return 1;
	r = hcall(VMCALL_E_TEARDOWN, 0, 0);
	/* -ENOENT: an earlier stop, or start, got this far and no further.  The other two:
	 * no module on the host, so nothing is locked either. */
	if (r && r != -ENOENT && r != -1 && r != -1000) {
		fprintf(stderr, "vmlog-e: %s (%ld); the programs are kept\n", host_says(r), r);
		return 1;
	}
	unpin_all();
	for (i = 0; i < NPROG; i++)
		if (fd[i] >= 0)
			close(fd[i]);
	if (map >= 0)
		close(map);
	unlink(TOKEN);
	printf("vmlog-e: stopped\n");
	return 0;
}

static int status(void)
{
	char p[160];
	int i, n = 0;

	for (i = 0; i < NLINK; i++) {
		pin_path(p, sizeof(p), "link", PROGS[i]);
		n += !access(p, F_OK);
	}
	printf("vmlog-e: %s\n", n == NLINK ? "recording" : n ? "damaged: an attachment is gone" : "not running");
	return n == NLINK ? 0 : 1;
}

int main(int argc, char **argv)
{
	const char *cmd = argc > 1 ? argv[1] : "", *obj = NULL;
	bool protect = true;
	static char beside[4096];
	int i;

	for (i = 2; i < argc; i++) {
		if (!strcmp(argv[i], "--no-protect")) protect = false;
		else obj = argv[i];
	}
	if (!obj) {		/* vmlog_e.bpf.o next to this program */
		ssize_t n = readlink("/proc/self/exe", beside, sizeof(beside) - 32);

		if (n > 0) {
			beside[n] = 0;
			strcpy(strrchr(beside, '/') + 1, "vmlog_e.bpf.o");
			obj = beside;
		}
	}
	if (!strcmp(cmd, "start"))  return start(obj, protect, false);
	if (!strcmp(cmd, "check"))  return start(obj, protect, true);
	if (!strcmp(cmd, "stop"))   return stop_it();
	if (!strcmp(cmd, "status")) return status();
	fprintf(stderr, "usage: %s start [--no-protect] [object] | stop | status | check [object]\n", argv[0]);
	return 2;
}
