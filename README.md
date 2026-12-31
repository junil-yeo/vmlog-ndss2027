# VMLog

Source code of **VMLog: Exit-Free Hypervisor-Enforced Protection for Audit Logging
under a Compromised Kernel** (Junil Yeo and Kyu Hyung Lee, NDSS 2027).

## Overview

VMLog is a hypervisor-enforced architecture for secure and efficient audit
logging. It protects both the mechanism that records events and the records it
produces from an attacker who controls the kernel, by keeping them outside the
kernel's reach. Hypervisor-based isolation usually costs a VM exit per event,
which audit workloads cannot sustain. VMLog avoids it by building on Intel
VMFUNC to move each record into a protected execution context without a VM
exit.

**VMLog-E** is the same design with an eBPF recorder: easier to deploy, with weaker
protection.

## Requirements

| | |
|---|---|
| CPU | Intel, Haswell or later, with VT-x on |
| Host | Linux 5.15 to 7.1, bare metal, Secure Boot off |
| Guest, VMLog | Linux 6.9.x (`prebuilt/` is for 6.9.12) |
| Guest, VMLog-E | any with BTF |

## Quick start

**1. Host:** load the host side and boot the guest. The first run downloads Ubuntu and
Linux 6.9.12 (about 0.8 GB) and makes the guest disk from them.

```bash
git clone https://github.com/junil-yeo/vmlog-ndss2027 && cd vmlog-ndss2027
sudo src/host/load-guest.sh
ssh -i guest-disk/guest_key -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null vmlog@127.0.0.1
```

**2. Guest:** arm VMLog.

```bash
sudo ~/vmlog/load-vmlog.sh
```

**3. Host, in another terminal:** read the records.

```bash
sudo apt-get install -y libzstd-dev && make -C src/host/parser
src/host/parser/vmlog_parser -summary
src/host/parser/vmlog_parser -all | less
```

**4. Stop.** Anything saved in the guest is gone after this.

```bash
sudo ~/vmlog/unload.sh                # guest
sudo src/host/load-guest.sh stop      # host
```

## How it works

1. **Record.** Hooks in the guest kernel build each record in execute-only memory,
   which the guest can run but neither read nor change.
2. **Cross.** VMFUNC switches to a protected memory view without a VM exit, and the
   record goes into a ring that the guest cannot reach.
3. **Drain.** The host empties the rings into a log file. If a ring is full, the
   vCPU waits, so no record is dropped.

## Repository

| | |
|---|---|
| [`src/`](src/README.md) | the parts, and building them |
| [`src/host/`](src/host/README.md) | the host side: options and problems |
| [`src/host/parser/`](src/host/parser/README.md) | reading the records |
| [`src/guest/`](src/guest/README.md) | the guest side: arming and measuring |
| [`prebuilt/`](prebuilt/README.md) | the guest side, built |

## Measuring

[`src/guest/README.md`](src/guest/README.md) compares VMLog, VMLog-E and a VM-exit
version on twelve system calls.

## Citation

```bibtex
@inproceedings{yeo2027vmlog,
  title     = {{VMLog}: Exit-Free Hypervisor-Enforced Protection for Audit Logging under a Compromised Kernel},
  author    = {Yeo, Junil and Lee, Kyu Hyung},
  booktitle = {Network and Distributed System Security Symposium (NDSS)},
  year      = {2027}
}
```

## License

GPL-2.0 (`LICENSE`), including the modules built from this source in
`prebuilt/`.
