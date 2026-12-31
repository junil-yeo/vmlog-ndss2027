#!/bin/bash
# make-disk.sh -- make the guest disk.  load-guest.sh runs it when there is none.
#
#   sudo src/host/make-disk.sh [ssh port]
#
# Downloads two files from this repository's release into guest-disk/, both as their
# makers publish them: the Ubuntu 24.04 cloud image and the Linux 6.9.12 packages of
# the Ubuntu mainline archive, the kernel prebuilt/guest is built for.  Boots the image
# once to install that kernel and an account "vmlog", which a new ssh key logs in to.
# Leaves guest-disk/guest.qcow2 and guest-disk/guest_key.
set -u
D="$(cd "$(dirname "$0")/../.." && pwd)/guest-disk"
PORT="${1:-2222}"
RELEASE="${RELEASE:-https://github.com/junil-yeo/vmlog-ndss2027/releases/latest/download}"
IMG=ubuntu-24.04-server-cloudimg-amd64.img
IMG_SHA=ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2
DEBS=linux-6.9.12-060912-generic_amd64_debs.tar
DEBS_SHA=06fccfc7f6a36c18d6e12fe47ff73327b4e9b241141cfb84498bf4942bd4ed6e
GUEST_KREL=6.9.12-060912-generic

ok()  { printf '   ok    %s\n' "$*"; }
die() { printf '\n!! %s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 ]] || die "run as root: sudo $0"
as_user() { if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then sudo -u "$SUDO_USER" "$@"; else "$@"; fi; }
[[ ! -e "$D/guest.qcow2" ]] || die "$D/guest.qcow2 is there already; remove it to make a new one"
as_user mkdir -p "$D" || die "cannot write $D"

fetch() {   # <file> <sha256>
  if ! sha256sum --status -c - <<<"$2  $D/$1" 2>/dev/null; then
    echo "   downloading $1"
    as_user curl -fL --progress-bar -o "$D/$1" "$RELEASE/$1" || die "could not download $RELEASE/$1"
    sha256sum --status -c - <<<"$2  $D/$1" || die "$D/$1 is not the file this script expects (sha256 differs); remove it and run again"
  fi
  ok "$1"
}
fetch $IMG $IMG_SHA
fetch $DEBS $DEBS_SHA

# --------------------------------------------------- first boot: kernel, account ---
W=$(mktemp -d) || die "no temporary directory"
QPID=
trap '[[ -z "$QPID" ]] || kill "$QPID" 2>/dev/null; rm -rf "$W" "$D/new.qcow2"' EXIT
as_user rm -f "$D/guest_key" "$D/guest_key.pub"
as_user ssh-keygen -q -t ed25519 -N '' -C vmlog-guest -f "$D/guest_key" || die "ssh-keygen failed"
mkdir "$W/seed"
printf 'instance-id: vmlog-guest\nlocal-hostname: vmlog-guest\n' >"$W/seed/meta-data"
cat >"$W/seed/user-data" <<YAML
#cloud-config
users:
  - name: vmlog
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys: ["$(cat "$D/guest_key.pub")"]
ssh_pwauth: false
YAML
as_user qemu-img convert -O qcow2 "$D/$IMG" "$D/new.qcow2" && as_user qemu-img resize -q "$D/new.qcow2" 20G \
  || die "qemu-img could not make the disk"
modprobe kvm_intel 2>/dev/null
qemu-system-x86_64 -enable-kvm -machine q35,accel=kvm -cpu host -smp 4 -m 3G \
  -drive file="$D/new.qcow2",if=none,id=disk,format=qcow2,discard=unmap -device virtio-blk-pci,drive=disk,bootindex=0 \
  -netdev user,id=n,hostfwd=tcp:127.0.0.1:$PORT-:22 -device virtio-net-pci,netdev=n \
  -blockdev driver=vvfat,node-name=seed,dir="$W/seed",label=cidata,read-only=on -device virtio-blk-pci,drive=seed \
  -display none -daemonize -pidfile "$W/pid" -serial file:"$W/console" \
  || die "qemu did not start (is port $PORT free?)"
QPID=$(cat "$W/pid")
g() { ssh -i "$D/guest_key" -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no \
          -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -p "$PORT" vmlog@127.0.0.1 "$@"; }
alive() { kill -0 "$QPID" 2>/dev/null; }
echo "   first boot: installing Linux $GUEST_KREL (a few minutes)"
for _ in $(seq 1 120); do g true 2>/dev/null && break; alive || die "qemu exited while the image was booting"; sleep 3; done
g 'cloud-init status --wait >/dev/null; mkdir debs && tar -C debs -xf -' <"$D/$DEBS" || die "could not log in to the new guest"
g "sudo dpkg -i debs/*.deb >dpkg.log 2>&1" || { g 'tail -5 dpkg.log' >&2; die "the kernel packages did not install"; }
# pti=on: also where the CPU does not need it, so that every host measures the same guest.
# cloud-init has done its work, and would only look for its settings again at each boot.
g 'echo '\''GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT pti=on"'\'' | sudo tee /etc/default/grub.d/99-vmlog-pti.cfg >/dev/null \
   && sudo update-grub 2>/dev/null && sudo touch /etc/cloud/cloud-init.disabled && rm -rf debs dpkg.log' \
  || die "the guest's boot settings could not be written"
g 'sudo systemctl poweroff' >/dev/null 2>&1
for _ in $(seq 1 60); do alive || break; sleep 1; done
alive && die "the new guest did not shut down"
QPID=
mv "$D/new.qcow2" "$D/guest.qcow2" || die "cannot write $D/guest.qcow2"
ok "guest-disk/guest.qcow2 and guest-disk/guest_key"
