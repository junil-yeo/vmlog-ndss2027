#!/bin/bash
# load-guest.sh -- put VMLog's host side in place and boot the guest.
#
#   sudo src/host/load-guest.sh [options]    check, build, load VMLog's
#                                            host module and flusher, boot the
#                                            guest, copy the guest side in
#   sudo src/host/load-guest.sh stop         power the guest off, unload both,
#                                            put KVM's own parameters back
#
# Options
#   --disk FILE      guest disk            (default: guest-disk/guest.qcow2,
#                    which make-disk.sh makes the first time)
#   --key FILE       its ssh private key   (default: guest-disk/guest_key)
#   --user NAME      guest account         (default: vmlog)
#   --ssh-port N     host port for the guest's ssh (default: 2222)
#   --poll-us N      the flusher's copy-poll interval in microseconds (default: 3500)
#   --persist        write changes to the disk itself; by default the guest
#                    runs on a throwaway overlay and the disk stays as it was
#
# See src/host/README.md.
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DISK="$ROOT/guest-disk/guest.qcow2"
KEY="$ROOT/guest-disk/guest_key"
GUSER=vmlog
PORT=2222
POLL_US=3500
PERSIST=0
ACTION=start

# Geometry shared by vmlog_host and the flusher; the two must agree.
RING_KB=1024 STAGING_MB=32 THRESHOLD_PCT=80
BOUNCE_LO=0x1000000000 BOUNCE_HI=0x4000000000
LOGDIR=/var/tmp/vmlog                   # where the flusher writes the guest's records
STATE=/run/vmlog-guest                  # qemu pid file, overlay disk, how the guest was started
CHANGED=/run/vmlog-kvm-changed          # there while kvm_intel has VMLog's parameters
GUEST_KREL=6.9.12-060912-generic        # the kernel prebuilt/guest is built for

say()  { printf '\n== %s\n' "$*"; }
ok()   { printf '   ok    %s\n' "$*"; }
warn() { printf '   warn  %s\n' "$*"; }
die()  { printf '\n!! %s\n' "$*" >&2; exit 1; }

while (( $# )); do
  case "$1" in
    stop)       ACTION=stop ;;
    --disk)     DISK="$(realpath -m "${2:?}")"; shift ;;
    --key)      KEY="$(realpath -m "${2:?}")"; shift ;;
    --user)     GUSER="${2:?}"; shift ;;
    --ssh-port) PORT="${2:?}"; shift ;;
    --poll-us)  POLL_US="${2:?}"; shift ;;
    --persist)  PERSIST=1 ;;
    -h|--help)  awk 'NR > 1 { if (!/^#/) exit; sub(/^# ?/, ""); print }' "$0"; exit 0 ;;
    *)          die "unknown argument: $1 (see --help)" ;;
  esac
  shift
done
[[ $EUID == 0 ]] || die "run as root: sudo $0"
[[ "$POLL_US" =~ ^[1-9][0-9]*$ ]] || die "--poll-us takes a positive number of microseconds"

KREL=$(uname -r)
BUILD="$ROOT/build/$KREL"
FL="$BUILD/src/host/flusher"
HM="$BUILD/src/host/vmlog_host"
ssh_setup() {
SSH=(ssh -i "$KEY" -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=5
     -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
     -p "$PORT" "$GUSER@127.0.0.1")
SCP=(scp -q -r -i "$KEY" -o BatchMode=yes -o IdentitiesOnly=yes
     -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -P "$PORT"); }
ssh_setup
g() { "${SSH[@]}" "$@"; }
qemu_alive() { kill -0 "$(cat $STATE/qemu.pid 2>/dev/null)" 2>/dev/null; }
# Build as the user who called sudo, so build/ does not end up owned by root.
as_user() { if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then sudo -u "$SUDO_USER" "$@"; else "$@"; fi; }

par() { cat "/sys/module/kvm_intel/parameters/$1" 2>/dev/null; }
unload() {   # <module>: refused for the moment a guest's hypercall takes, or for good while a VM needs it
  [[ -d /sys/module/$1 ]] || return 0
  for _ in 1 2 3 4 5; do rmmod "$1" 2>/dev/null && return 0; sleep 1; done
  return 1; }
kvm_back() {   # this host's own kvm_intel, with the parameters it has without VMLog
  modprobe -r kvm_intel 2>/dev/null && modprobe kvm_intel && rm -f $CHANGED; }
give_up() {    # after kvm_intel was changed: put it back first
  kvm_back && die "$1
   kvm_intel has been loaded again with this host's own parameters."
  die "$1
   kvm_intel could not be put back: eptad=$(par eptad) nested=$(par nested) enable_apicv=$(par enable_apicv)"; }
kvm_users() {
  echo "   KVM is in use. Processes holding /dev/kvm:" >&2
  for d in /proc/[0-9]*; do
    ls -l "$d/fd" 2>/dev/null | grep -q '/dev/kvm$' \
      && printf '     %s %s (user %s)\n' "${d#/proc/}" "$(tr '\0' ' ' <"$d/cmdline" | cut -c1-80)" "$(stat -c %U "$d")" >&2
  done
  true; }

# --------------------------------------------------------------------- stop ---
if [[ $ACTION == stop ]]; then
  say "stop"
  if qemu_alive; then
    # how the guest was started: stop takes no options
    { read -r KEY; read -r GUSER; read -r PORT; read -r PERSIST; } <$STATE/guest
    ssh_setup
    g 'sudo -n systemctl poweroff' >/dev/null 2>&1
    for _ in $(seq 1 60); do qemu_alive || break; sleep 1; done
    if ! qemu_alive; then
      ok "guest powered off"
    elif (( PERSIST )); then
      die "the guest did not shut down when asked over ssh, and it runs on the disk itself (--persist).
   Shut it down from inside, then run stop again."
    else
      kill "$(cat $STATE/qemu.pid)"
      for _ in $(seq 1 10); do qemu_alive || break; sleep 1; done
      qemu_alive && die "the guest (pid $(cat $STATE/qemu.pid)) did not stop"
      warn "the guest did not shut down when asked over ssh, so it was switched off. Its disk was a throwaway overlay"
    fi
  else
    ok "no guest running"
  fi
  rm -rf "$STATE"
  if [[ -d /sys/module/vmlog_flusher ]]; then
    unload vmlog_flusher || die "the flusher did not unload"
    ok "flusher unloaded (records stay in $LOGDIR)"
  fi
  if [[ -d /sys/module/vmlog_host ]]; then
    unload vmlog_host || die "vmlog_host.ko did not unload: another virtual machine is recording; shut it down and run stop again"
    ok "vmlog_host unloaded"
  else
    ok "vmlog_host not loaded"
  fi
  if [[ -e $CHANGED ]]; then
    if kvm_back; then
      ok "kvm_intel loaded again with this host's own parameters"
    else
      warn "KVM could not be reloaded (another virtual machine uses it?) and keeps eptad=$(par eptad) nested=$(par nested) enable_apicv=$(par enable_apicv) until it is reloaded"
    fi
  fi
  exit 0
fi

# ------------------------------------------------------------------ 1 check ---
say "1 check: this host"
grep -qw vmx /proc/cpuinfo || die "no Intel VMX on this CPU (VMLog needs Intel VT-x; AMD is not supported)"
modprobe msr 2>/dev/null
msr_byte() {   # <msr> <byte>
  dd if=/dev/cpu/0/msr bs=8 count=1 skip="$(( $1 ))" iflag=skip_bytes status=none 2>/dev/null \
    | od -An -t u1 | awk -v b="$2" '{print $(b + 1)}'; }
p2=$(msr_byte 0x48b 5); ept=$(msr_byte 0x48c 0)
[[ -n "$p2" && -n "$ept" ]] || die "cannot read the VMX capability MSRs (is VT-x on in the firmware?)"
(( (p2 >> 5) & 1 )) || die "this CPU has no VMFUNC"
(( ept & 1 ))       || die "this CPU has no execute-only EPT"
ok "$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ *//'): VMFUNC, execute-only EPT"
kv=$(( $(cut -d. -f1 <<<"$KREL") * 100 + $(cut -d. -f2 <<<"$KREL" | sed 's/[^0-9].*//') ))
(( kv >= 515 && kv <= 701 )) && ok "host kernel $KREL" \
  || warn "host kernel $KREL is outside 5.15 to 7.1, which vmlog_host.ko is written for, and it may not build"
if [[ -r /sys/kernel/security/lockdown ]] && ! grep -q '\[none\]' /sys/kernel/security/lockdown; then
  die "kernel lockdown is on (usually Secure Boot); the unsigned modules will not load. Turn Secure Boot off."
fi
ok "no kernel lockdown"
qemu_alive && die "a guest from an earlier run is still up (pid $(cat $STATE/qemu.pid)); run: sudo $0 stop"
OWN_DISK="$ROOT/guest-disk/guest.qcow2"
[[ -f "$DISK" || "$DISK" == "$OWN_DISK" ]] || die "no guest disk at $DISK"
[[ -f "$KEY" || ( "$DISK" == "$OWN_DISK" && ! -f "$DISK" ) ]] || die "no ssh key at $KEY (pass --key)"

# ------------------------------------------------------- 2 build materials ---
say "2 build materials"
HDR=/lib/modules/$KREL/build
need_pkgs=()
# The compiler the running kernel was built with: kbuild calls it by name.
CCNAME=""
if [[ -r $HDR/include/config/auto.conf ]]; then
  CCNAME=$(sed -n 's/^CONFIG_CC_VERSION_TEXT="\{0,1\}\([^ "]*\).*/\1/p' $HDR/include/config/auto.conf)
fi
have_apt=0; command -v apt-get >/dev/null && have_apt=1
if [[ ! -d $HDR ]]; then
  if (( have_apt )) && apt-cache show "linux-headers-$KREL" >/dev/null 2>&1; then
    need_pkgs+=("linux-headers-$KREL")
  else
    die "no headers for the running kernel ($HDR is missing), and they are not in this host's package sources.
   Install the headers package that came with this kernel; for an Ubuntu mainline kernel
   it is linux-headers-<version>_all.deb and linux-headers-<version>-generic_*.deb
   from https://kernel.ubuntu.com/mainline/v<version>/amd64/."
  fi
fi
missing=()
chk() { command -v "$1" >/dev/null || { missing+=("$1"); need_pkgs+=("$2"); }; }
chk make make
[[ -n "$CCNAME" ]] && chk "$CCNAME" "${CCNAME##*-linux-gnu-}"
chk gcc gcc
chk qemu-system-x86_64 qemu-system-x86
chk qemu-img qemu-utils
chk ssh openssh-client
chk curl curl
chk insmod kmod
chk python3 python3
[[ -f /usr/lib/x86_64-linux-gnu/libc.a || -f /usr/lib64/libc.a || -f /usr/lib/libc.a ]] \
  || { missing+=("libc.a"); need_pkgs+=(libc6-dev); }
if (( ${#need_pkgs[@]} )); then
  (( have_apt )) || die "missing: ${missing[*]}; install them with this host's package manager and run again"
  printf '   installing: %s\n' "${need_pkgs[*]}"
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "${need_pkgs[@]}" >/dev/null \
    || { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "${need_pkgs[@]}" >/dev/null; } \
    || die "apt-get could not install: ${need_pkgs[*]}"
fi
[[ -d $HDR ]] || die "the headers for $KREL are still missing"
ok "headers $HDR, compiler ${CCNAME:-gcc}, make, qemu, ssh"

# ------------------------------------------------------------- 3 guest disk ---
say "3 guest disk"
[[ -f "$DISK" ]] || "$ROOT/src/host/make-disk.sh" "$PORT" || exit 1
chmod 600 "$KEY" || die "no ssh key at $KEY (pass --key)"
ok "$DISK"

# ------------------------------------------------------------------ 4 build ---
say "4 build: vmlog_host, the flusher and sclat for $KREL"
as_user mkdir -p "$BUILD/src/host" "$BUILD/sclat"
as_user cp -a --update "$ROOT/src/host/vmlog_host" "$ROOT/src/host/flusher" "$BUILD/src/host/"
as_user make -s -C "$HM" >"$BUILD/build.log" 2>&1 \
  || { tail -20 "$BUILD/build.log" | sed 's/^/   /'; die "vmlog_host.ko did not build against $KREL (full log: $BUILD/build.log)
   It builds on Linux 5.15 to 7.1 with that kernel's headers and the compiler it was built with."; }
as_user make -s -C "$FL" >>"$BUILD/build.log" 2>&1 \
  || { tail -20 "$BUILD/build.log" | sed 's/^/   /'; die "the flusher did not build (full log: $BUILD/build.log)"; }
as_user gcc -O2 -static -o "$BUILD/sclat/sclat" "$ROOT/src/sclat/sclat.c" \
  && as_user gcc -O2 -static -nostdlib -fno-stack-protector -fno-pie -no-pie \
       -o "$BUILD/sclat/sclat_exectgt" "$ROOT/src/sclat/sclat_exectgt.c" \
  || die "sclat did not build"
ok "$BUILD"

# ------------------------------------------------------------ 5 host module ---
say "5 vmlog_host: beside this host's own KVM"
unload vmlog_flusher && unload vmlog_host \
  || die "an earlier vmlog_host.ko is in use: another virtual machine is recording. Shut it down and run again."
# The page-table protection needs EPT accessed/dirty bits and nested virtualization off.
# APICv is off because everything was measured that way.  They are parameters of the
# stock module, which has to be reloaded to change them.
if [[ "$(par eptad)$(par nested)$(par enable_apicv)" != NNN || -e /sys/module/kvm_intel/parameters/staging_mb ]]; then
  lsmod | grep -q '^kvm_intel ' || [[ ! -d /sys/module/kvm_intel ]] \
    || die "kvm_intel is built into this kernel, so its parameters cannot be changed. Use a kernel that has KVM as a module."
  if [[ -d /sys/module/kvm_intel ]] && ! modprobe -r kvm_intel 2>/dev/null; then
    kvm_users
    die "could not reload kvm_intel with VMLog's parameters: another virtual machine (or a process holding /dev/kvm) is using it.
   Shut it down and run again."
  fi
  touch $CHANGED
  modprobe kvm_intel eptad=0 nested=0 enable_apicv=0 || die "kvm_intel did not load (dmesg)"
fi
[[ "$(par eptad)$(par nested)$(par enable_apicv)" == NNN ]] \
  || give_up "kvm_intel did not take eptad=0 nested=0 enable_apicv=0"
ok "kvm_intel: this host's own, with APICv, EPT A/D bits and nested off"
abi=$("$HM/check-kvm-abi" 2>&1) || { sed 's/^/   /' <<<"$abi"; give_up "this KVM is not the one vmlog_host.ko was written for"; }
ok "$(tail -1 <<<"$abi")"
if ! insmod "$HM/vmlog_host.ko" vmlog_bounce_lo=$BOUNCE_LO vmlog_bounce_hi=$BOUNCE_HI staging_mb=$STAGING_MB 2>/dev/null; then
  dmesg | tail -5 | sed 's/^/   dmesg: /' >&2
  give_up "vmlog_host.ko did not load; the kernel's reason is above."
fi
P=/sys/module/vmlog_host/parameters
[[ $(cat $P/ingress_ring_size_kb) == $RING_KB && $(cat $P/staging_mb) == $STAGING_MB ]] \
  || die "vmlog_host's ring geometry is not ${RING_KB} KB / ${STAGING_MB} MB; run stop, then run again"
ok "vmlog_host loaded (state: sudo cat /proc/vmlog_host)"

# ---------------------------------------------------------------- 6 flusher ---
say "6 flusher: copy-poll ${POLL_US} us, records to $LOGDIR"
mountpoint -q /sys/kernel/debug || mount -t debugfs none /sys/kernel/debug
mkdir -p "$LOGDIR"
modprobe zstd_compress 2>/dev/null     # a module on some distributions, built in on others
"$FL/load_flusher" $RING_KB "$POLL_US" $STAGING_MB $THRESHOLD_PCT "$LOGDIR" >/dev/null \
  || die "the flusher did not load (dmesg)"
ok "loaded"

# ------------------------------------------------------------------ 7 guest ---
say "7 guest: boot"
mkdir -p $STATE
if (( PERSIST )); then
  RUNDISK="$DISK"
else
  RUNDISK=$STATE/overlay.qcow2
  qemu-img create -q -f qcow2 -b "$DISK" -F qcow2 "$RUNDISK" || die "cannot create the overlay disk"
fi
qemu-system-x86_64 -enable-kvm -machine q35,accel=kvm \
  -cpu host,host-phys-bits=on,+invpcid -smp 4,sockets=1,cores=2,threads=2 -m 3G \
  -drive file="$RUNDISK",if=virtio,format=qcow2,discard=unmap \
  -netdev user,id=n,hostfwd=tcp:127.0.0.1:$PORT-:22 -device virtio-net-pci,netdev=n \
  -action panic=pause -display none -daemonize -pidfile $STATE/qemu.pid \
  || die "qemu did not start (is port $PORT free?)"
printf '%s\n' "$KEY" "$GUSER" "$PORT" "$PERSIST" >$STATE/guest
for _ in $(seq 1 120); do
  g true 2>/dev/null && break
  qemu_alive || die "qemu exited while the guest was booting"
  sleep 5
done
g true 2>/dev/null || die "the guest did not come up on ssh port $PORT"
GK=$(g uname -r)
if [[ "$GK" == "$GUEST_KREL" ]]; then
  ok "guest up: Linux $GK"
else
  warn "guest runs Linux $GK; vmlog.ko and vmexit.ko in prebuilt/guest are for $GUEST_KREL and will not load (src/README.md). VMLog-E does not depend on it"
fi

# ----------------------------------------------------------------- 8 deploy ---
say "8 deploy: the guest side to ~/vmlog"
g 'rm -rf ~/vmlog && mkdir -p ~/vmlog/sclat' \
  && "${SCP[@]}" "$ROOT/prebuilt/guest/vmlog" "$ROOT/prebuilt/guest/vmlog-e" "$ROOT/prebuilt/guest/vmexit" \
       "$ROOT"/src/guest/*.sh "$ROOT/src/sclat/run-sclat.sh" "$GUSER@127.0.0.1:vmlog/" \
  && "${SCP[@]}" "$BUILD/sclat/sclat" "$BUILD/sclat/sclat_exectgt" "$GUSER@127.0.0.1:vmlog/sclat/" \
  && g 'chmod +x ~/vmlog/*.sh ~/vmlog/sclat/* ~/vmlog/vmlog-e/vmlog_e_loader' \
  || die "could not copy the guest side in"
ok "$(g 'cd ~/vmlog && ls -d *.sh */ | tr "\n" " "')"

cat <<EOF

The guest is up.  Log in with
   ssh -i $KEY -p $PORT -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null $GUSER@127.0.0.1
and arm VMLog with
   sudo ~/vmlog/load-vmlog.sh
Its records land in $LOGDIR on this host (src/host/parser/README.md reads them).
When done:
   sudo $0 stop
EOF
