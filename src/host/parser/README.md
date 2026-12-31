# Parser

```bash
sudo apt-get install -y libzstd-dev
make -C src/host/parser
```

| | |
|---|---|
| `vmlog_parser -summary [file]` | counts, and whether the log is complete |
| `vmlog_parser -all [file]` | every record |
| `vmlog_parser -all -pid PID [file]` | one process |
| `sudo vmlog_parser -meta` | stalls and probes so far, while a recorder is armed |

Without a file it reads the newest log in `/var/tmp/vmlog/`. Each time a recorder
is armed a new one starts: `vm0_s0.log`, `vm0_s1.log`, ...

A complete log says `valid: 100.00%` and `gaps 0`.

## Reading records

```
[2382] exec_image  +11.414515 pid=1478 ... S1.path="/usr/bin/cat" argc=2 argv[0]="cat" argv[1]="/etc/hostname"
[2384] arg_path    +11.414626 pid=1478 ... A1.nr=257 role=path S1.path="/etc/ld.so.cache"
[2385] openat      +11.414632 pid=1478 ... A2.dirfd=-100 A3.ret_fd=3
```

Number, event, seconds since the first record, process, arguments. Under VMLog a
path or socket address has a record of its own (`arg_path`, `arg_addr`) just before
the system call it belongs to.
