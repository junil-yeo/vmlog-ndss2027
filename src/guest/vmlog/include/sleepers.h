/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sleepers.h -- take a recorder's trampolines away from under the tasks asleep in
 * them.  Used by clean_vmlog.ko, for the copy VMLog leaves behind, and by vmexit.ko,
 * for its own text, once every hook is off and before that memory is freed.
 * Set cvm_lo, cvm_hi (the region), cvm_text_lo, cvm_text_hi (the kernel's text) and
 * cvm_stub first.
 */
#ifndef VMLOG_SLEEPERS_H
#define VMLOG_SLEEPERS_H

#include <linux/sched/signal.h>
#include <linux/sched/task_stack.h>

#define CVM_MAX_RETS        256

/* Returns into the region from tasks asleep in a hooked body.
 * Every wrapping trampoline (exit, entry+exit, kernel-internal) sets up
 *     push %rbp; mov %rsp,%rbp; ... call <body continuation>
 * and, once the body returns, records and unwinds with
 *     mov %rbp,%rsp; pop %rbp; add $8,%rsp; ret
 * (the add discards fentry's own return slot).  The stub is that unwind and
 * nothing else; %rax still holds the body's return value.  It lives in a page of
 * its own that is never freed, since a redirected task may wake at any time. */
static const u8 cvm_stub_code[] = {
	0x48, 0x89, 0xec,               /* mov %rbp,%rsp */
	0x5d,                           /* pop %rbp      */
	0x48, 0x83, 0xc4, 0x08,         /* add $8,%rsp   */
	0xc3,                           /* ret           */
};
#define CVM_TRAMP_SCAN 256              /* bytes of each trampoline searched for its body call */

static unsigned long cvm_rets[CVM_MAX_RETS];  /* the address after each body call */
static int cvm_nrets;
static unsigned long cvm_lo, cvm_hi, cvm_stub, cvm_text_lo, cvm_text_hi;
static unsigned long cvm_redirected, cvm_tasks_redirected;

/* The body call: E8 rel32 whose target is kernel text outside the copy (the
 * calls to the dispatcher land inside it).  The copy is readable again once
 * VMCALL 103 has released the execute-only mapping.  The search stops where the
 * next trampoline begins (end), so an entry trampoline -- which jumps to its
 * body instead of calling it -- does not pick up its neighbour's call. */
static void cvm_find_rets(unsigned long tramp, unsigned long end)
{
	unsigned long p, tgt;
	int i;

	if (end > tramp + CVM_TRAMP_SCAN)
		end = tramp + CVM_TRAMP_SCAN;
	if (end > cvm_hi)
		end = cvm_hi;
	for (p = tramp; p + 5 <= end; p++) {
		if (*(u8 *)p != 0xe8)
			continue;
		tgt = p + 5 + (long)*(s32 *)(p + 1);
		if (tgt >= cvm_lo && tgt < cvm_hi)
			continue;
		if (tgt < cvm_text_lo || tgt >= cvm_text_hi)
			continue;
		for (i = 0; i < cvm_nrets; i++)
			if (cvm_rets[i] == p + 5)
				return;
		if (cvm_nrets < CVM_MAX_RETS)
			cvm_rets[cvm_nrets++] = p + 5;
		return;
	}
}

static bool cvm_is_ret(unsigned long v)
{
	int i;

	if (v < cvm_lo || v >= cvm_hi)
		return false;
	for (i = 0; i < cvm_nrets; i++)
		if (cvm_rets[i] == v)
			return true;
	return false;
}

/* Runs with every CPU stopped, so no stack moves under it. */
static int cvm_redirect(void *arg)
{
	struct task_struct *g, *t;

	rcu_read_lock();
	for_each_process_thread(g, t) {
		unsigned long *s = t->stack, i, n = 0;

		if (!s)
			continue;
		for (i = 0; i < THREAD_SIZE / sizeof(*s); i++)
			if (cvm_is_ret(s[i])) {
				s[i] = cvm_stub;
				n++;
			}
		if (n) {
			cvm_redirected += n;
			cvm_tasks_redirected++;
		}
	}
	rcu_read_unlock();
	return 0;
}

#endif
