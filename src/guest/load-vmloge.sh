#!/bin/bash
# load-vmloge.sh -- arm VMLog-E (the eBPF recorder) in this guest.
#
#   sudo ~/vmlog/load-vmloge.sh
#
# Loads the eBPF programs, has the host write the crossing into them and lock their
# text, and attaches them.  No kernel module is loaded and no process stays: the
# programs are pinned under /sys/fs/bpf/vmlog_e until unload.sh.
set -u
. "$(dirname "$0")/common.sh"
need_root; refuse_if_armed
"$HERE/vmlog-e/vmlog_e_loader" start || die "VMLog-E did not start"
"$HERE/vmlog-e/vmlog_e_loader" status >/dev/null || die "VMLog-E is not attached"
ok "VMLog-E armed"
