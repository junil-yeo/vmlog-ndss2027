// SPDX-License-Identifier: GPL-2.0
/*
 * vmexit.c -- VMCALL 200: an exit that does nothing and returns.  For measurements only:
 * src/guest/vmexit records with it in place of the crossing, "VMLog (VM-exit)".
 *
 * Not through a hook, whose cost would count as part of the exit: it is answered from
 * KVM's table of exit handlers.  Every other
 * hypercall goes on to KVM, and there to the hook for VMLog's own.
 */
#include "vh.h"

typedef int handler_t(struct kvm_vcpu *vcpu);
static handler_t **slot, *kvms;		/* the entry of VMCALL, and what KVM has there */

/* RAX is never cached lazily by VMX: it is in the array after every exit. */
static int on_vmcall(struct kvm_vcpu *vcpu)
{
	int r;

	if (reg(vcpu, RAX) == VMCALL_VMEXIT_DUMMY && !vh_foreign_abi(vcpu))
		return vh_ret(vcpu, 0);
	/* KVM's may sleep, and comes back here.  Being unloaded: the guest does its VMCALL
	 * again, and KVM's own handler is back in the table by then. */
	if (!try_module_get(THIS_MODULE))
		return 1;
	r = kvms(vcpu);
	module_put(THIS_MODULE);
	return r;
}

static bool put(handler_t *h)
{
	__put_kernel_nofault(slot, &h, handler_t *, fault);
	return true;
fault:
	return false;
}

/* VMLog does without: where the table is not found or not writable, only the baseline
 * is missing. */
bool __init vh_vmexit_init(void)
{
	handler_t **t = (void *)stock(kallsyms_lookup_name)("kvm_vmx_exit_handlers");

	kvms = (void *)stock(kallsyms_lookup_name)("kvm_emulate_hypercall");
	if (t && kvms && t[EXIT_REASON_VMCALL] == kvms) {
		slot = &t[EXIT_REASON_VMCALL];
		if (put(on_vmcall))
			return true;
		slot = NULL;
	}
	pr_warn("vmlog_host: KVM's exit handlers are not where expected: no VM-exit baseline (VMCALL 200)\n");
	return false;
}

/* the caller waits for a vCPU still in on_vmcall() */
void vh_vmexit_exit(void)
{
	if (slot)
		put(kvms);
}
