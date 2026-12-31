# Source

| | |
|---|---|
| `guest/vmlog/` | VMLog, the guest module. `src/vmlog.c` records, `cleanup/` removes it |
| `guest/vmlog-e/` | VMLog-E, the eBPF version. `src/bpf/` records, `src/loader/` starts and stops it |
| `guest/vmexit/` | VMExit, for comparison: VMLog with VMFUNC replaced by a VM exit, and without the protection |
| `host/vmlog_host/` | the host module: the protected memory view and the page protection |
| `host/flusher/` | the host module that writes the records to disk |
| `host/parser/` | decodes them |
| `sclat/` | the benchmark |

## Building

`src/host/load-guest.sh` builds the host side. The guest side comes built in
`prebuilt/`.

**VMLog and VMExit for another 6.9.x guest.** Build in that guest, with its kernel
headers, compiler, `make` and `python3`, and copy the modules to `prebuilt/guest/`:

```bash
make -C src/guest/vmlog       # src/vmlog.ko, cleanup/clean_vmlog.ko
make -C src/guest/vmexit      # src/vmexit.ko
```

**VMLog-E.** The build in `prebuilt/` runs on any guest kernel with BTF. To build
it again, with `clang` and `libbpf-dev`:

```bash
make -C src/guest/vmlog-e/src
```
