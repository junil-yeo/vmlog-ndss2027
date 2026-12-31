# Prebuilt

The guest side, built from `src/guest/`. `load-guest.sh` copies it into the guest.

| | Guest kernel |
|---|---|
| `guest/vmlog/`, `guest/vmexit/` | `6.9.12-060912-generic` only |
| `guest/vmlog-e/` | any with BTF |

`src/README.md` says how to build them for another kernel.
