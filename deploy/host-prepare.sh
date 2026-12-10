#!/usr/bin/env bash
# Prepares an Ubuntu 24.04 server to run Ortam. Safe to run again: every step first looks at
# what is there and changes only what is missing. What each requirement is for, and how to check
# it by hand: docs/operations/host-requirements.md.
set -euo pipefail
shopt -s inherit_errexit

# What a server needs (the pinned Cloud Hypervisor, the volume group's name and rules, the minimum
# kernel, the VM users) and every check of it are in doctor.sh, which ortam-doctor runs too.
# shellcheck source=deploy/doctor.sh
. "$(dirname "$0")/doctor.sh"
# A node has VM_SLOTS_PER_NODE slots (doctor.sh) from its --tap-base-idx on, 170 by default.
VM_SLOTS=$DEFAULT_TAP_BASE-$((DEFAULT_TAP_BASE + VM_SLOTS_PER_NODE - 1))
# The slots of the three nodes the harness runs on one host, one after the other from 170.
LAB_VM_SLOTS=$DEFAULT_TAP_BASE-$((DEFAULT_TAP_BASE + 3 * VM_SLOTS_PER_NODE - 1))
# --lab only.
RUSTUP_VERSION=1.29.3
RUSTUP_SHA256=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55
RUST_TOOLCHAIN=1.100.1
# What ortam-guest is built for (ADR 0023).
GUEST_TARGET=x86_64-unknown-linux-musl
RUSTFS_VERSION=1.0.7
RUSTFS_ZIP_SHA256=c90a40ba8cdc1468c71029a4d65fdd13449720183d3a8e00bc61ab09fcd448a5
RUSTFS_SHA256=8943cca5bea1735dc924b52b3cdb5f4f62499dba092f0b74f43e80f5c395fba3
LAB_DIR=/srv/ortam-spike
MEMINFO=/proc/meminfo

NODE_PACKAGES=(lvm2 nftables conntrack iptables iproute2 e2fsprogs kmod curl ca-certificates jq openssl openssh-client)
LAB_PACKAGES=(
    "postgresql-$PG_VERSION" pgbackrest
    build-essential pkg-config debootstrap zstd unzip rsync fio
    python3 python3-boto3 openssh-client netcat-openbsd iputils-ping
    docker.io ufw
)

usage() {
    cat <<EOF
usage: $0 [--pool-device <device>]... | --pool-file <path> --pool-size <size>] [--vg <name>] [--force]
       $0 [--lab] [--vm-slots <first>-<last>] ...
       $0 --check [--lab]

Prepares this server to run Ortam, then checks the result. Run as root on Ubuntu 24.04 x86-64.

Every server (it will run ortam-node and ortam-ssh):
  packages, kernel modules, KSM off, swap off (now, and at boot: swap.target is masked; undo
  with systemctl unmask swap.target), Cloud Hypervisor $CH_VERSION at $CH_BIN,
  the users Ortam's processes run as, the directories /run/ortam, /run/ortam-ssh,
  /var/lib/ortam and /var/lib/ortam-ssh, the LVM volume group the node keeps its Sandboxes'
  disks in, and the udev rule that keeps udev off them.

Users (ADR 0020): ortam-ssh for the SSH endpoint, and one per Sandbox VM slot, so that no two
VMs run as the same user. They are system users without a login or a home directory.
  --vm-slots <first>-<last>  The slots to create VM users for: the node's (1.5 per online CPU)
                          from its --tap-base-idx on. Default $VM_SLOTS, which fits the node's default.

The volume group holds every Sandbox disk, each a volume of its own (ADR 0025). It is the
node's alone: the node takes it when it first starts and wipes all of it. This script never
picks a disk; name one or more:
  --pool-device <device>  A whole disk or a partition (no md, device-mapper or loop) given to Ortam alone, for
                          example /dev/nvme1n1. Give it once per drive; no RAID is needed (a
                          lost drive loses its Sandboxes back to their restore points). A device
                          with a filesystem, a partition table or any other signature is refused.
  --force                 Wipe a filesystem or partition table on each --pool-device first. A
                          device that is mounted, used as swap, or that belongs to a RAID array or
                          a volume group (it, or a partition on it) is refused regardless.
  --pool-file <path>      LABS ONLY. Back the group with a sparse file attached as a loop device.
                          Every Sandbox write then also goes through the file's filesystem, the
                          measured numbers do not apply, and a full filesystem loses data.
                          Needs --pool-size.
  --pool-size <size>      Size of the file, for example 480G.
  --vg <name>             The group's name (lower-case letters, digits and _). Default $VG; a
                          node with another one is started with --vg.
  When the group exists, the device options are not needed and nothing of it is changed.

A lab host:
  --lab       This server also runs the test harness (spike/exp14, spike/exp16): VM users for
              the slots $LAB_VM_SLOTS (three nodes on one host), PostgreSQL $PG_VERSION, pgBackRest
              and the user ortam-control, the Rust toolchain $RUST_TOOLCHAIN for root, the image build
              tools, RustFS $RUSTFS_VERSION and Docker (installed, switched off), and a second
              PostgreSQL cluster "$PG_VERSION/drill" on port 5433 that pgBackRest archives to a
              local, test-only repository in /var/lib/pgbackrest. An
              /etc/pgbackrest.conf that somebody edited is left as it is. The harness makes the
              groups of its nodes itself.

  --check     Change nothing; only check. Exit status 1 when a check fails.
  -h, --help  This text.
EOF
}

POOL_DEVICES=() POOL_FILE="" POOL_SIZE="" FORCE=0 LAB=0 CHECK_ONLY=0 SLOTS_GIVEN=0
while [ $# -gt 0 ]; do
    case "$1" in
        --pool-device) POOL_DEVICES+=("${2:?--pool-device needs a device}"); shift 2 ;;
        --pool-file) POOL_FILE=${2:?--pool-file needs a path}; shift 2 ;;
        --pool-size) POOL_SIZE=${2:?--pool-size needs a size}; shift 2 ;;
        --vg) VG=${2:?--vg needs a name}; shift 2 ;;
        --force) FORCE=1; shift ;;
        --lab) LAB=1; shift ;;
        --vm-slots) VM_SLOTS=${2:?--vm-slots needs a range like 170-229} SLOTS_GIVEN=1; shift 2 ;;
        --check) CHECK_ONLY=1; shift ;;
        -h | --help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done

die() { echo "host-prepare: $*" >&2; exit 1; }
# An interrupted run ends through `exit`, so that what it set up for the moment is taken down.
trap 'exit 130' INT TERM
step() { echo "== $*"; }
# Everything the run changed, repeated at the end.
CHANGES=()
changed() { CHANGES+=("$*"); echo "   $*"; }

[ "$(id -u)" = 0 ] || die "run as root"
[[ "$VG" =~ ^[a-z0-9_]+$ ]] || die "--vg $VG: lower-case letters, digits and _"
[ ${#POOL_DEVICES[@]} = 0 ] || [ -z "$POOL_FILE" ] || die "give --pool-device or --pool-file, not both"
[ -z "$POOL_FILE" ] || [ -n "$POOL_SIZE" ] || die "--pool-file needs --pool-size"
[ "$FORCE" = 0 ] || [ ${#POOL_DEVICES[@]} -gt 0 ] || die "--force applies to --pool-device"
[ "$LAB" = 0 ] || [ "$SLOTS_GIVEN" = 1 ] || VM_SLOTS=$LAB_VM_SLOTS
[[ "$VM_SLOTS" =~ ^([0-9]+)-([0-9]+)$ ]] || die "--vm-slots $VM_SLOTS is not a range like 170-229"
FIRST_SLOT=${BASH_REMATCH[1]} LAST_SLOT=${BASH_REMATCH[2]}
# 16384 slots is all the Sandbox address pool holds (crates/node/src/net.rs).
[ "$FIRST_SLOT" -le "$LAST_SLOT" ] && [ "$LAST_SLOT" -lt 16384 ] || die "--vm-slots $VM_SLOTS: the slots are 0 to 16383, first before last"
# The file's size in MiB; 0 when --pool-size was not given.
POOL_MIB=0
if [ -n "$POOL_SIZE" ]; then
    POOL_MIB=$(numfmt --from=iec --to-unit=Mi "$POOL_SIZE" 2>/dev/null) || die "--pool-size $POOL_SIZE is not a size like 480G"
    [ "$POOL_MIB" -ge 1024 ] || die "--pool-size must be at least 1G"
fi

vg_exists() { vgs "$1" >/dev/null 2>&1; }
kvm_module() {
    case "$(grep -m1 '^vendor_id' /proc/cpuinfo)" in
        *AuthenticAMD*) echo kvm_amd ;;
        *GenuineIntel*) echo kvm_intel ;;
        *) die "neither an AMD nor an Intel CPU" ;;
    esac
}

# --- The server itself: nothing below can fix these. ---
preflight() {
    step "server"
    # shellcheck disable=SC1091
    . /etc/os-release
    [ "$ID" = ubuntu ] && [ "$VERSION_ID" = 24.04 ] || die "Ubuntu 24.04 is required (found $PRETTY_NAME)"
    [ "$(uname -m)" = x86_64 ] || die "x86-64 is required (found $(uname -m))"
    grep -qE '\b(svm|vmx)\b' /proc/cpuinfo || die "the CPU does not offer hardware virtualization (no svm or vmx flag): enable it in the firmware, or use a server or VM type with nested KVM"
    local kernel
    kernel=$(uname -r)
    at_least "$kernel" "$MIN_KERNEL" || die "kernel $kernel is older than $MIN_KERNEL"
    # The per-user quota on the tmpfs that holds the VMs' run directories.
    grep -q "^CONFIG_TMPFS_QUOTA=y" "/boot/config-$kernel" || die "kernel $kernel lacks built-in CONFIG_TMPFS_QUOTA: use Ubuntu's generic kernel"
    if ! at_least "$kernel" "$XFS_SAFE_KERNEL" && [ -n "$(findmnt -n -t xfs -o TARGET)" ]; then
        die "kernel $kernel is older than $XFS_SAFE_KERNEL and this server mounts XFS (CVE-2026-64600, ADR 0002): install the current kernel, reboot, and run this again"
    fi
    echo "   Ubuntu $VERSION_ID, kernel $kernel, $(getconf _NPROCESSORS_ONLN) CPUs, $(awk '/MemTotal/ {printf "%d GiB RAM", $2 / 1048576}' /proc/meminfo)"
}

install_packages() {
    local missing=() p
    for p in "$@"; do
        dpkg-query -W -f '${Status}' "$p" 2>/dev/null | grep -q '^install ok installed$' || missing+=("$p")
    done
    [ ${#missing[@]} -gt 0 ] || return 0
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
    apt-get update -qq
    # Docker would start with its package and add its firewall chains; the harness starts it
    # itself and needs a host without them. No service of a new package starts by itself here.
    local policy=/usr/sbin/policy-rc.d status=0
    [ ! -e "$policy" ] || die "$policy exists and would be overwritten: remove it, or install these packages yourself: ${missing[*]}"
    trap 'rm -f /usr/sbin/policy-rc.d' EXIT
    printf '#!/bin/sh\nexit 101\n' >"$policy"
    chmod 755 "$policy"
    apt-get install -y -qq --no-install-recommends "${missing[@]}" >/dev/null || status=$?
    rm -f "$policy"
    trap - EXIT
    [ "$status" = 0 ] || die "apt-get install failed for: ${missing[*]}"
    changed "installed packages: ${missing[*]}"
}

packages() {
    step "packages"
    local wanted=("${NODE_PACKAGES[@]}")
    [ "$LAB" = 0 ] || wanted+=("${LAB_PACKAGES[@]}")
    install_packages "${wanted[@]}"
}

# Writes stdin to the file when its content differs. Returns 1 when nothing changed. The new
# content goes to a temporary file next to it, flushed to disk, and is renamed over it: a reader,
# a run that is killed, or a power cut sees the old file or the new one, never part of one. A
# temporary a killed run left is removed first.
write_file() {
    local path=$1 mode=$2 new dir tmp
    new=$(cat) || die "cannot read the content for $path"
    if [ -f "$path" ] && [ "$(cat "$path")" = "$new" ]; then return 1; fi
    # Callers test the return value, which switches `set -e` off in here.
    dir=$(dirname "$path")
    # An existing directory keeps its mode (install -d would set it to 0755).
    [ -d "$dir" ] || install -d "$dir" || die "cannot create $dir"
    rm -f -- "$path".ortam-prepare.??????
    tmp=$(mktemp "$path.ortam-prepare.XXXXXX") || die "cannot create a file next to $path"
    if ! { printf '%s\n' "$new" >"$tmp" && chmod "$mode" "$tmp" && sync "$tmp" && mv -f "$tmp" "$path" && sync "$dir"; }; then
        rm -f -- "$tmp"
        die "cannot write $path"
    fi
    changed "wrote $path"
}

kernel_settings() {
    step "kernel modules and settings"
    # kvm: the VMs. dm_mod: the Sandbox disks. nf_tables and nf_conntrack: the node's
    # firewall table, and nf_conntrack_max, from which it derives each Sandbox's connection cap.
    write_file /etc/modules-load.d/ortam.conf 644 <<EOF || true
# Written by ortam-bm deploy/host-prepare.sh.
$(kvm_module)
dm_mod
nf_tables
nf_conntrack
EOF
    local module
    for module in "$(kvm_module)" dm_mod nf_tables nf_conntrack; do
        [ -d "/sys/module/$module" ] || { modprobe "$module"; changed "loaded kernel module $module"; }
    done
    [ -c /dev/kvm ] || die "/dev/kvm is missing although $(kvm_module) is loaded: virtualization is switched off in the firmware"
    # KSM merges identical memory pages of different VMs, which lets one tenant learn about
    # another's memory; ortam-node refuses to start while it is on.
    write_file /etc/tmpfiles.d/ortam-ksm.conf 644 <<EOF || true
# Written by ortam-bm deploy/host-prepare.sh.
w /sys/kernel/mm/ksm/run - - - - 0
EOF
    systemd-tmpfiles --create /etc/tmpfiles.d/ortam-ksm.conf
}

# A save holds a running disk while it reads memory that only the absence of swap keeps in RAM
# (ADR 0025, point 10; `pin_thread` in crates/capture/src/pinned.rs). Swap goes off now, and
# swap.target is masked so that no swap is switched on at boot: the swap lines of /etc/fstab
# become units that swap.target pulls in, and the file is left as it is. Undo: systemctl unmask
# swap.target. Swap that something else switches on itself (zram-config, cloud-init, a script)
# is not chased here: ortam-doctor reports it once it is in use.
swap_off() {
    step "swap"
    if [ "$(systemctl is-enabled swap.target 2>/dev/null)" != masked ]; then
        systemctl mask -q swap.target ||
            die "cannot mask swap.target: if /etc/systemd/system/swap.target is a file of its own, move it away and run this again"
        changed "masked swap.target: no swap is switched on at boot (undo: systemctl unmask swap.target)"
    fi
    if ! no_swap; then
        # In KiB. What comes back into RAM must leave 1 GiB of it available.
        local used available
        used=$(awk '/^SwapTotal:/ { t = $2 } /^SwapFree:/ { f = $2 } END { printf "%.0f\n", t - f }' "$MEMINFO")
        available=$(awk '/^MemAvailable:/ { printf "%.0f\n", $2 }' "$MEMINFO")
        [ "$((used + 1048576))" -le "$available" ] ||
            die "the swap in use ($((used / 1024)) MiB) and 1 GiB more do not fit in the memory available ($((available / 1024)) MiB): free memory, then run this again"
        swapoff -a || die "swapoff -a failed: free memory and run this again"
        changed "switched swap off"
    fi
}

# Who Ortam's processes run as, and the directories each of them may use (ADR 0020).
users_and_directories() {
    step "users and directories"
    local user
    for user in ortam-ssh $([ "$LAB" = 0 ] || echo ortam-control); do
        getent passwd "$user" >/dev/null && continue
        useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$user"
        changed "created the user $user"
    done
    # Every VM process is in the group kvm, the one that may open /dev/kvm. systemd starts
    # nothing as a user the host does not know, so each slot's user is created here.
    getent group kvm >/dev/null || { groupadd --system kvm; changed "created the group kvm"; }
    local slot
    # Not in a pipe: write_file's `changed` must reach this shell's CHANGES.
    write_file /etc/sysusers.d/ortam-vm.conf 644 < <(
        for ((slot = FIRST_SLOT; slot <= LAST_SLOT; slot++)); do
            echo "u ortam-vm$slot $((VM_UID_BASE + slot)):kvm \"Ortam Sandbox VM, slot $slot\" - -"
        done
    ) || true
    if ! vm_users_exist "$FIRST_SLOT" "$LAST_SLOT"; then
        systemd-sysusers /etc/sysusers.d/ortam-vm.conf
        changed "created the users ortam-vm$FIRST_SLOT to ortam-vm$LAST_SLOT"
    fi
    vm_users_exist "$FIRST_SLOT" "$LAST_SLOT" || die "the users of the VM slots $VM_SLOTS could not be created: another user has one of the uids $((VM_UID_BASE + FIRST_SLOT)) to $((VM_UID_BASE + LAST_SLOT)), or one of the names"
    # A device node keeps the group it was created with. One created before the group kvm
    # had its present id belongs to another group; the system's own rule sets it right.
    if ! kvm_is_for_group_kvm; then
        udevadm trigger --action=add /dev/kvm
        udevadm settle
        changed "gave /dev/kvm to the group kvm"
    fi
    # /run/ortam: the node's socket for ortam-ssh, and what the node keeps while the server is
    # up. /run/ortam-ssh: ortam-ssh's own socket. /var/lib/ortam: the node's state, root's
    # alone. /var/lib/ortam-ssh: the SSH host key (ortam-ssh's own file) and its certificate,
    # which the node writes.
    write_file /etc/tmpfiles.d/ortam.conf 644 <<EOF || true
# Written by ortam-bm deploy/host-prepare.sh.
d /run/ortam 0755 root root -
d /run/ortam-ssh 0750 ortam-ssh ortam-ssh -
EOF
    systemd-tmpfiles --create /etc/tmpfiles.d/ortam.conf
    install -d -m 0700 /var/lib/ortam
    install -d -m 0750 -g ortam-ssh /var/lib/ortam-ssh
}

# Downloads $1 to the new file $2 and fails unless its SHA-256 is $3.
download() {
    curl -fsSL --retry 3 -o "$2" "$1"
    [ "$(sha256_of "$2")" = "$3" ] || die "$1 does not have the pinned SHA-256 $3"
}

cloud_hypervisor() {
    step "Cloud Hypervisor $CH_VERSION"
    [ -f "$CH_BIN" ] && [ "$(sha256_of "$CH_BIN")" = "$CH_SHA256" ] && return 0
    local tmp
    tmp=$(mktemp "$CH_BIN.XXXXXX")
    download "https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/$CH_VERSION/cloud-hypervisor-static" "$tmp" "$CH_SHA256"
    chmod 755 "$tmp"
    mv "$tmp" "$CH_BIN"
    changed "installed $CH_BIN ($CH_VERSION)"
}

# What backs the group, set by group_backing.
# Not locals: the cleanup below can run after volume_group is left.
BACKING=()

# Why a device cannot become a part of the group even with --force; empty when it can. Each fact
# is read in full before it is looked at: a probe that fails stops the script instead of passing.
device_in_use() {
    local mounts types members
    # lsblk answers from udev's records, which lag behind a change made a moment ago.
    udevadm settle
    mounts=$(lsblk -n -o MOUNTPOINTS "$1")
    types=$(lsblk -n -o TYPE "$1" | tail -n +2)
    members=$(lsblk -n -o FSTYPE "$1")
    if grep -q . <<<"$mounts"; then echo "it, or a partition on it, is mounted or used as swap"; fi
    if grep -qv -e '^part$' -e '^$' <<<"$types"; then echo "a RAID array, volume group or other device is built on it"; fi
    if grep -qE '^(LVM2_member|linux_raid_member)$' <<<"$members"; then
        echo "it, or a partition on it, belongs to a volume group or a RAID array (remove that by hand first: pvremove, mdadm --zero-superblock)"
    fi
}

# Refuses a group request that cannot be met, before anything on the server is changed.
group_request() {
    command -v vgs >/dev/null && vg_exists "$VG" && return 0
    # A lab host's harness makes the groups of its nodes itself.
    [ "$LAB" = 0 ] || [ ${#POOL_DEVICES[@]} -gt 0 ] || [ -n "$POOL_FILE" ] || return 0
    [ ${#POOL_DEVICES[@]} -gt 0 ] || [ -n "$POOL_FILE" ] || die "there is no volume group $VG yet: name what backs it with --pool-device (or --pool-file on a lab host); see --help"
    if [ -n "$POOL_FILE" ]; then
        [ ! -e "$POOL_FILE" ] || die "$POOL_FILE exists; remove it or name another file"
        return 0
    fi
    local device dev in_use signatures layer
    for device in "${POOL_DEVICES[@]}"; do
        dev=$(realpath "$device")
        [ -b "$dev" ] || die "$device is not a block device"
        layer=$(device_layer "$dev")
        [ -z "$layer" ] || die "$device is $layer, no plain disk or partition: ortam-node refuses a group on md, device-mapper or loop devices (ADR 0025)"
        in_use=$(device_in_use "$dev")
        [ -z "$in_use" ] || die "$dev cannot be used: $in_use"
        signatures=$(wipefs -n "$dev")
        [ -z "$signatures" ] || [ "$FORCE" = 1 ] || die "$dev is not empty; --force wipes it:
$signatures"
    done
}

group_backing() {
    local device dev
    for device in "${POOL_DEVICES[@]}"; do
        dev=$(realpath "$device")
        if [ "$FORCE" = 1 ] && [ -n "$(wipefs -n "$dev")" ]; then
            wipefs -a -q "$dev"
            blockdev --rereadpt "$dev" 2>/dev/null || true
            changed "wiped the signatures on $dev (--force)"
        fi
        BACKING+=("$dev")
    done
    [ -z "$POOL_FILE" ] || group_backing_file
}

# Labs only: a sparse file as a loop device, attached again at every boot.
group_backing_file() {
    local unit=/etc/systemd/system/ortam-group-loop-$VG.service
    POOL_FILE=$(realpath -m "$POOL_FILE")
    mkdir -p "$(dirname "$POOL_FILE")"
    truncate -s "${POOL_MIB}M" "$POOL_FILE"
    chmod 600 "$POOL_FILE"
    write_file "$unit" 644 <<EOF || true
# Written by ortam-bm deploy/host-prepare.sh. LABS ONLY: the volume group $VG is a file.
[Unit]
Description=Loop device behind the Ortam volume group (lab hosts only)
DefaultDependencies=no
After=systemd-remount-fs.service
Before=local-fs.target
RequiresMountsFor=$POOL_FILE

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'losetup -j "$POOL_FILE" | grep -q . || losetup --find --direct-io=on "$POOL_FILE"'

[Install]
WantedBy=local-fs.target
EOF
    systemctl daemon-reload
    systemctl enable --now -q "ortam-group-loop-$VG.service"
    changed "created $POOL_FILE and attached it as a loop device (labs only)"
    BACKING+=("$(losetup -j "$POOL_FILE" -n -O NAME)")
}

# The group, with nothing in it: the node takes it when it first starts, and wipes it whole
# before it uses any of it (ADR 0025, point 3).
volume_group() {
    step "volume group $VG"
    if vg_exists "$VG"; then
        local pvs_now device
        pvs_now=$(pvs --noheadings -o pv_name -S "vg_name=$VG" | xargs)
        for device in "${POOL_DEVICES[@]}"; do
            grep -qw "$(realpath "$device")" <<<"$pvs_now" || die "$VG exists on $pvs_now, without $device: add it with vgextend by hand; the node wipes it before it uses it"
        done
        echo "   exists on $pvs_now"
        return 0
    fi
    group_request
    [ "$LAB" = 0 ] || [ ${#POOL_DEVICES[@]} -gt 0 ] || [ -n "$POOL_FILE" ] || { echo "   none: the harness makes its nodes' groups"; return 0; }
    # Whatever stops the run before the group is made, the devices are left as empty as they
    # were taken. Only what this run made is removed: a group it could not create is somebody
    # else's.
    undo() {
        pvremove -q "${BACKING[@]}" >/dev/null 2>&1 || true
        # A file made for the group goes with it, and so do its loop device and unit.
        if [ -n "$POOL_FILE" ]; then
            systemctl disable --now -q "ortam-group-loop-$VG.service" 2>/dev/null || true
            losetup -j "$POOL_FILE" -n -O NAME | xargs -r -n1 losetup -d 2>/dev/null || true
            rm -f "/etc/systemd/system/ortam-group-loop-$VG.service" "$POOL_FILE"
            systemctl daemon-reload || true
        fi
    }
    trap undo EXIT
    group_backing
    pvcreate -q "${BACKING[@]}" >/dev/null
    # A group on a file is a lab group: the node takes loop devices only in one.
    local lab_tag=()
    [ -z "$POOL_FILE" ] || lab_tag=(--addtag ortam.lab)
    vgcreate -q -s 4m "${lab_tag[@]}" "$VG" "${BACKING[@]}" >/dev/null
    trap - EXIT
    changed "created the volume group $VG on ${BACKING[*]}"
}

udev_rules() {
    step "udev rule for $VG"
    local rule
    rule=$(udev_rule "$VG")
    # Not in a pipe: write_file's `changed` must reach this shell's CHANGES.
    write_file "$(udev_rule_file)" 644 <<<"$rule" || true
    udev_rule_apply
}

rust_toolchain() {
    step "lab: Rust $RUST_TOOLCHAIN for root"
    local cargo_bin=/root/.cargo/bin
    if [ ! -x "$cargo_bin/rustup" ]; then
        local tmp
        tmp=$(mktemp -d)
        # The installer refuses to run under any other file name.
        download "https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/x86_64-unknown-linux-gnu/rustup-init" "$tmp/rustup-init" "$RUSTUP_SHA256"
        chmod 700 "$tmp/rustup-init"
        HOME=/root "$tmp/rustup-init" -y -q --profile minimal --default-toolchain "$RUST_TOOLCHAIN" >"$tmp/log" 2>&1 \
            || { cat "$tmp/log" >&2; die "rustup-init failed"; }
        rm -rf "${tmp:?}"
        changed "installed rustup $RUSTUP_VERSION and Rust $RUST_TOOLCHAIN in /root/.cargo"
    elif ! rust_is_pinned 2>/dev/null; then
        HOME=/root "$cargo_bin/rustup" -q default "$RUST_TOOLCHAIN" >/dev/null
        changed "made Rust $RUST_TOOLCHAIN root's default toolchain"
    fi
    if ! builds_static_programs; then
        HOME=/root "$cargo_bin/rustup" -q target add --toolchain "$RUST_TOOLCHAIN" "$GUEST_TARGET" >/dev/null
        changed "installed the target $GUEST_TARGET"
    fi
}

lab_files() {
    step "lab: RustFS $RUSTFS_VERSION, harness directories, Docker off"
    install -d /srv/ortam-bm-slice "$LAB_DIR/bin" "$LAB_DIR/evidence" /var/cache/ortam-images
    # The harness starts the node with --ch-bin $LAB_DIR/bin/cloud-hypervisor.
    [ "$(readlink "$LAB_DIR/bin/cloud-hypervisor" || true)" = "$CH_BIN" ] || ln -sfn "$CH_BIN" "$LAB_DIR/bin/cloud-hypervisor"
    local rustfs=$LAB_DIR/bin/rustfs
    if [ ! -f "$rustfs" ] || [ "$(sha256_of "$rustfs")" != "$RUSTFS_SHA256" ]; then
        local tmp
        tmp=$(mktemp -d)
        download "https://github.com/rustfs/rustfs/releases/download/$RUSTFS_VERSION/rustfs-linux-x86_64-musl-v$RUSTFS_VERSION.zip" "$tmp/rustfs.zip" "$RUSTFS_ZIP_SHA256"
        unzip -q "$tmp/rustfs.zip" rustfs -d "$tmp"
        [ "$(sha256_of "$tmp/rustfs")" = "$RUSTFS_SHA256" ] || die "the rustfs binary in the release archive does not have the pinned SHA-256"
        install -m 755 "$tmp/rustfs" "$rustfs"
        rm -rf "${tmp:?}"
        changed "installed $rustfs ($RUSTFS_VERSION)"
    fi
    # Gate 14J of exp14 starts Docker and UFW itself and needs to find both off.
    local unit
    for unit in docker.socket docker.service containerd.service; do
        if systemctl is-enabled -q "$unit" 2>/dev/null || systemctl is-active -q "$unit"; then
            systemctl disable --now -q "$unit"
            changed "switched off $unit"
        fi
    done
}

# The RFC 5737 networks the harness aims its test traffic at: the egress interfaces drop every packet
# to them, so that none of that traffic leaves the host (spike/lab_responder.py).
LAB_TEST_NETS=(192.0.2.0/24 198.51.100.0/24 203.0.113.0/24)
LAB_GUARD=/usr/local/sbin/ortam-lab-egress-guard
LAB_GUARD_PREF=3000

lab_egress_guard() {
    step "lab: the egress interfaces drop packets to ${LAB_TEST_NETS[*]}"
    write_file "$LAB_GUARD" 755 <<EOF || true
#!/bin/sh
# Written by ortam-bm deploy/host-prepare.sh --lab. LABS ONLY. Every interface of an IPv4 default
# route drops packets to the RFC 5737 networks, which the harness's test traffic is aimed at.
set -e
devs() { ip -4 route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | sort -u; }
tries=0
while [ -z "\$(devs)" ]; do
    tries=\$((tries + 1))
    [ \$tries -le 120 ] || { echo "no IPv4 default route after 120 s: nothing guarded" >&2; exit 1; }
    sleep 1
done
for dev in \$(devs); do
    tc qdisc replace dev "\$dev" clsact
    pref=$LAB_GUARD_PREF
    for net in ${LAB_TEST_NETS[*]}; do
        tc filter replace dev "\$dev" egress pref \$pref handle 1 protocol ip flower dst_ip \$net action drop
        pref=\$((pref + 1))
    done
done
EOF
    write_file /etc/systemd/system/ortam-lab-egress-guard.service 644 <<EOF || true
# Written by ortam-bm deploy/host-prepare.sh --lab. LABS ONLY.
[Unit]
Description=No harness test traffic to the RFC 5737 networks leaves this host (lab hosts only)
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$LAB_GUARD

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable -q ortam-lab-egress-guard.service
    # Run now too: a filter put in place by hand or lost since is set again.
    systemctl restart ortam-lab-egress-guard.service || die "ortam-lab-egress-guard.service failed: journalctl -u ortam-lab-egress-guard.service"
}

# Each interface of a default route drops what is sent to each test network, and no other filter
# decides ahead of those drops: the harness's own check (spike/lab_responder.py), from this tree.
egress_guarded() {
    local devs
    mapfile -t devs < <(ip -4 route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | sort -u)
    [ ${#devs[@]} -gt 0 ] || return 1
    python3 - "$(dirname "$0")/../spike" "${devs[@]}" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import lab_responder
for dev in sys.argv[2:]:
    lab_responder.check_guard(dev)
PY
}

# The database exp16 destroys and restores, with WAL archiving as deploy/pgbackrest/ describes.
drill_cluster() {
    step "lab: PostgreSQL cluster $PG_VERSION/drill with a local pgBackRest repository"
    local conf=/etc/pgbackrest.conf restart=0 packaged
    # The file the package installs names no repository of anyone's and no stanza.
    packaged=$(dpkg-query -W -f '${Conffiles}' pgbackrest | awk -v f="$conf" '$1 == f { print $2 }')
    if [ ! -e "$conf" ] || [ "$(md5sum <"$conf" | cut -d' ' -f1)" = "$packaged" ]; then
        # Like deploy/pgbackrest/pgbackrest.conf.example, but the repository is a local
        # directory: a backup that dies with the server. The passphrase is random and stays here.
        local new
        new=$(mktemp)
        cat >"$new" <<EOF
# Written by ortam-bm deploy/host-prepare.sh --lab. TEST ONLY: the repository is on this server.
[global]
repo1-type=posix
repo1-path=/var/lib/pgbackrest
repo1-cipher-type=aes-256-cbc
repo1-cipher-pass=$(openssl rand -hex 32)
repo1-retention-full=2
compress-type=zst
process-max=4
start-fast=y
archive-async=n
log-level-console=warn

[drill]
pg1-path=/var/lib/postgresql/$PG_VERSION/drill
pg1-port=5433
EOF
        install -o postgres -g postgres -m 0640 "$new" "$conf"
        rm -f "$new"
        changed "wrote $conf with a local, test-only repository"
    fi
    # The harness's own database is in the main cluster. No service of a new package starts by
    # itself here.
    systemctl is-active -q "postgresql@$PG_VERSION-main" || {
        systemctl enable --now -q "postgresql@$PG_VERSION-main"
        changed "started the PostgreSQL cluster $PG_VERSION/main"
    }
    local clusters
    clusters=$(pg_lsclusters -h)
    if ! grep -q "^$PG_VERSION  *drill " <<<"$clusters"; then
        pg_createcluster -q "$PG_VERSION" drill --port 5433 >/dev/null
        changed "created the PostgreSQL cluster $PG_VERSION/drill on port 5433"
        restart=1
    fi
    write_file "/etc/postgresql/$PG_VERSION/drill/conf.d/ortam-drill.conf" 644 <<EOF && restart=1
# Written by ortam-bm deploy/host-prepare.sh --lab; see deploy/pgbackrest/postgresql.conf.snippet.
wal_level = replica
archive_mode = on
archive_command = 'pgbackrest --stanza=drill archive-push %p'
archive_timeout = 10
EOF
    if [ "$restart" = 1 ] || ! systemctl is-active -q "postgresql@$PG_VERSION-drill"; then
        systemctl enable -q "postgresql@$PG_VERSION-drill"
        systemctl restart "postgresql@$PG_VERSION-drill"
    fi
    if ! drill_stanza_exists; then
        grep -q '^\[drill\]' "$conf" || die "$conf is not this script's and has no [drill] stanza: add one for the cluster on port 5433, or remove the file"
        runuser -u postgres -- pgbackrest --stanza=drill stanza-create
        changed "created the pgBackRest stanza drill"
    fi
    drill_archives >/dev/null || die "pgBackRest cannot archive the drill cluster: sudo -u postgres pgbackrest --stanza=drill check"
}

# --- Lab checks. The checks of every server are doctor.sh's `host_checks`. ---
# From /, where no rust-toolchain file can make rustup pick, or fetch, another toolchain.
rust_is_pinned() { (cd / && HOME=/root /root/.cargo/bin/rustc --version) | grep -q "^rustc $RUST_TOOLCHAIN "; }
builds_static_programs() { (cd / && HOME=/root /root/.cargo/bin/rustup target list --installed --toolchain "$RUST_TOOLCHAIN") | grep -qx "$GUEST_TARGET"; }
harness_tools_present() { tools_present ssh sftp ssh-keygen nc ping docker ufw debootstrap zstd gcc make rsync fio && python3 -c "import boto3"; }
# Only DOCKER-USER is read: iptables cannot print every rule other programs put into its table
# (tailscaled in nftables mode adds such rules), and `iptables -S` of the whole table then fails.
docker_is_off() {
    local chains rules=""
    chains=$(nft -j list chains ip) || return 1
    if grep -q '"table": "filter", "name": "DOCKER-USER"' <<<"$chains"; then
        rules=$(iptables -w -S DOCKER-USER) || return 1
    fi
    ! systemctl is-active -q docker && ! grep -q '^-A DOCKER-USER' <<<"$rules"
}
ufw_is_off() { ufw status | grep -q '^Status: inactive'; }
drill_archives() { runuser -u postgres -- pgbackrest --stanza=drill check; }
# The same without writing anything: `pgbackrest check` switches to a new WAL segment.
drill_stanza_exists() {
    local info
    info=$(runuser -u postgres -- pgbackrest --stanza=drill info --output=json 2>/dev/null) || return 1
    # 0: backups exist. 2: the stanza exists and has no backup yet.
    grep -qE '"status":\{"code":(0|2),' <<<"$info"
}
drill_is_set_up() {
    local settings
    drill_stanza_exists || return 1
    settings=$(runuser -u postgres -- psql -p 5433 -AtXc 'show archive_mode' -c 'show archive_command') || return 1
    [ "$settings" = "on
pgbackrest --stanza=drill archive-push %p" ]
}

checks() {
    step "checks"
    # --check of a server is what an upgrade's step 2 runs (docs/operations/upgrade.md); a lab
    # host is upgraded by this script.
    local old_rule_warns=0
    if [ "$CHECK_ONLY" = 1 ] && [ "$LAB" = 0 ]; then old_rule_warns=1; fi
    OLD_UDEV_RULE_WARNS=$old_rule_warns host_checks "$FIRST_SLOT" "$LAST_SLOT"
    if [ "$LAB" = 1 ]; then
        local fix="sudo deploy/host-prepare.sh --lab"
        check "lab: PostgreSQL $PG_VERSION answers on port 5432" "$fix" runuser -u postgres -- psql -p 5432 -AtXc 'select 1'
        check "lab: pgBackRest is installed" "$fix" tools_present pgbackrest
        check "lab: the user ortam-control exists" "$fix" getent passwd ortam-control
        check "lab: root's Rust is $RUST_TOOLCHAIN" "$fix" rust_is_pinned
        check "lab: root's Rust builds for $GUEST_TARGET" "$fix" builds_static_programs
        check "lab: $LAB_DIR/bin/rustfs is RustFS $RUSTFS_VERSION (SHA-256)" "$fix" test -x "$LAB_DIR/bin/rustfs" -a "$(sha256_of "$LAB_DIR/bin/rustfs" 2>/dev/null)" = "$RUSTFS_SHA256"
        check "lab: $LAB_DIR/bin/cloud-hypervisor runs" "$fix" "$LAB_DIR/bin/cloud-hypervisor" --version
        check "lab: harness tools: python3 with boto3, ssh, sftp, nc, ping, docker, ufw, debootstrap, zstd, gcc, make" "$fix" \
            harness_tools_present
        check "lab: Docker is off and left no rules" "$fix" docker_is_off
        check "lab: UFW is off" "sudo ufw disable" ufw_is_off
        check "lab: the egress interfaces drop packets to ${LAB_TEST_NETS[*]}" "$fix" egress_guarded
        check "lab: PostgreSQL $PG_VERSION/drill answers on port 5433" "$fix" runuser -u postgres -- psql -p 5433 -AtXc 'select 1'
        check "lab: the pgBackRest stanza drill exists and PostgreSQL archives to it" "$fix" drill_is_set_up
    fi
}

summary() {
    echo
    if [ "$CHECK_ONLY" = 1 ]; then
        :
    elif [ ${#CHANGES[@]} = 0 ]; then
        echo "Nothing had to change."
    else
        echo "Changed in this run:"
        printf '  - %s\n' "${CHANGES[@]}"
    fi
    if [ "$FAILED" -gt 0 ]; then
        echo "$FAILED check(s) failed."
        exit 1
    fi
    if [ "$WARNED" -gt 0 ]; then
        echo "No check failed; $WARNED warning(s)."
    else
        echo "Every check passed."
    fi
    [ "$CHECK_ONLY" = 0 ] || return 0
    local kernel
    kernel=$(uname -r)
    cat <<EOF

Next: set this server up with deploy/setup.sh (docs/operations/install.md).
Keep Ubuntu's kernel updates coming and reboot into them (now $kernel): the host's kernel is
what separates Sandboxes from each other. Sandboxes boot the kernel registered with Control,
which a host update does not change.
EOF
}

# Sourced by its tests; run otherwise.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    preflight
    if [ "$CHECK_ONLY" = 0 ]; then
        group_request
        packages
        kernel_settings
        swap_off
        users_and_directories
        cloud_hypervisor
        volume_group
        udev_rules
        if [ "$LAB" = 1 ]; then
            rust_toolchain
            lab_files
            lab_egress_guard
            drill_cluster
        fi
    fi
    checks
    summary
fi
