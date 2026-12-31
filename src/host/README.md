# Host side

```bash
sudo src/host/load-guest.sh [options]    # load the host side, boot the guest
sudo src/host/load-guest.sh stop         # shut down, put the host's KVM back
```

| Option | Default | |
|---|---|---|
| `--disk FILE` | `guest-disk/guest.qcow2` | the guest disk. The default one is made on the first run |
| `--key FILE` | `guest-disk/guest_key` | its ssh key |
| `--user NAME` | `vmlog` | its account, with `sudo` that asks for no password |
| `--ssh-port N` | `2222` | host port for the guest's ssh |
| `--poll-us N` | `3500` | how often the rings are emptied, in microseconds. Lower it if `sudo src/host/parser/vmlog_parser -meta` shows stalls |
| `--persist` | off | keep changes to the guest disk |

Records are written to `/var/tmp/vmlog/`.

## Problems

| Message | What to do |
|---|---|
| `could not reload kvm_intel` | shut down the other virtual machines it lists |
| `kernel lockdown is on` | turn Secure Boot off |
| `no headers for the running kernel` | install the kernel's headers package |
| `vmlog_host.ko did not build`, `this KVM is not the one ...` | use a host kernel from 5.15 to 7.1. The log is `build/<kernel>/build.log` |
| `a guest from an earlier run is still up` | `sudo src/host/load-guest.sh stop` |

## Without the script

```bash
make -C src/host/vmlog_host && make -C src/host/flusher
sudo modprobe -r kvm_intel && sudo modprobe kvm_intel eptad=0 nested=0 enable_apicv=0
sudo insmod src/host/vmlog_host/vmlog_host.ko
sudo modprobe zstd_compress && src/host/flusher/load_flusher 1024
```

Start the guest with `-cpu host`. To undo it:

```bash
src/host/flusher/unload_flusher && sudo rmmod vmlog_host
sudo modprobe -r kvm_intel && sudo modprobe kvm_intel
```

Optional, for VMLog-E alone: it also works without reloading `kvm_intel`, for example
while other virtual machines are running. Leave out the second line and load the module
with `allow_weak_kvm=1`.
