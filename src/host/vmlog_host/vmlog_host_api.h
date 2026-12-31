/* SPDX-License-Identifier: GPL-2.0 */
/* What vmlog_host.ko offers the flusher.  A VM is named by (slot, epoch). */
#ifndef VMLOG_HOST_API_H
#define VMLOG_HOST_API_H
#include <linux/types.h>
#include <linux/atomic.h>

int vmlog_vm_active(int *slots, u64 *epochs, int max);
int vmlog_vm_vcpus_per_vm(void);
/* The addresses stay valid between a successful hold and its put, whatever
 * happens to the VM meanwhile. */
bool vmlog_vm_hold(int slot, u64 epoch);
void vmlog_vm_put(int slot, u64 epoch);
void *vmlog_vm_ingress_va(int slot, u64 epoch, int vcpu);
void *vmlog_vm_data_va(int slot, u64 epoch, int vcpu);
unsigned int vmlog_staging_push(int slot, const void *slots, unsigned int n);
unsigned int vmlog_staging_drain(int slot, void *out, unsigned int n);
unsigned int vmlog_staging_avail(int slot);
extern atomic64_t vmlog_staging_full_count;
#endif
