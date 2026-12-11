#!/usr/bin/env bash
# ortam-doctor: checks everything this machine needs to run its part of Ortam, and says how to
# fix what fails. One line per check; exit status 1 when any check fails. A warning is something
# for the operator to do that keeps nothing from running, and does not fail.
#
#   sudo ortam-doctor [--json]
#
# It checks what this machine was set up as: a node (/etc/ortam/node.env), Control
# (/etc/ortam/control.env), or both. It looks only at this machine. Setup installs it as
# /usr/local/sbin/ortam-doctor. deploy/host-prepare.sh sources this file for the host checks,
# so each requirement is checked by one function. What each requirement is for:
# docs/operations/host-requirements.md.

# --- What a server needs (deploy/host-prepare.sh installs it from these values). ---
# The VMM (ADR 0001). `ortam-node --ch-bin` defaults to this path.
CH_VERSION=v55.0
CH_SHA256=ce7133bf535ed5a4e2a63ea1f26025445a5b1241f73ddfb81ff2fbcb2e803a59
CH_BIN=/usr/local/bin/cloud-hypervisor
# The volume group `ortam-node` uses by default (`--vg`): the node's alone (ADR 0025).
VG=${ORTAM_VG:-ortam_vg}
# Its extents: the node refuses any other size (`EXTENT` in crates/node/src/volumes/group.rs).
EXTENT_KIB=4096
# The udev rule that keeps udev from probing and watching the node's volumes: blkid waits for a
# suspended one, and would link a guest's filesystem UUID into the host's /dev.
# The udev rule of the group $VG (groups named $VG* on a lab host): one file per group. Its number
# puts it after 56-lvm.rules, which names a volume's group and volume (DM_VG_NAME, DM_LV_NAME),
# and before 60-persistent-storage-dm.rules, which probes the volume unless
# DM_UDEV_DISABLE_DISK_RULES_FLAG is set (Ubuntu 24.04). ortam-node checks the same file and text
# (crates/node/src/udev.rs).
UDEV_RULES_DIR=/etc/udev/rules.d
udev_rule_file() { echo "$UDEV_RULES_DIR/59-ortam-$VG.rules"; }
# After host-prepare.sh or setup.sh upgrade put the rule of $VG in place, on every run (one that
# stopped half way left this undone): the file of release 0.1.0 goes (12-ortam-$VG.rules: before
# 56-lvm.rules, it never matched), udev reads the rules, and looks at the volumes there are
# already again, under the rule.
udev_rule_apply() {
    rm -f "$UDEV_RULES_DIR/12-ortam-$VG.rules"
    udevadm control --reload
    udevadm trigger --action=change --subsystem-match=block --property-match="DM_VG_NAME=$VG*"
}
# The host's kernel runs KVM, the device-mapper and the node's firewall; Sandboxes boot a
# registered kernel of their own (ADR 0017). Ubuntu 24.04's first kernel is 6.8; the lab hosts
# behind docs/evidence ran 6.8.0-146 and 6.8.0-151.
MIN_KERNEL=6.8
# ADR 0002: Ubuntu kernels before this one corrupt reflinked XFS files under concurrent O_DIRECT
# writes (CVE-2026-64600). The Sandboxes' volumes are not affected; a host that mounts XFS is.
XFS_SAFE_KERNEL=6.8.0-147
# The kernels a G4 run qualified for the write marker (ADR 0025, open question 9), as
# "<machine>:<start of the release>"; the node's self-test takes the same
# (crates/capture/src/selftest.rs). On any other, no running disk is saved.
QUALIFIED_KERNELS=("x86_64:6.8.0-" "x86_64:6.11.0-" "x86_64:6.14.0-" "x86_64:6.17.0-" "x86_64:7.0.0-")
# ADR 0020: the VM in network slot n runs as the user ortam-vm<n>, uid VM_UID_BASE + n
# (`VM_UID_BASE` in crates/node/src/jail.rs). A node has a slot for every VM vCPU admission can
# place on the host: online CPUs x 3 vCPUs per thread at most / 2 vCPUs of the smallest size
# (`vm_slots_for` in crates/proto/src/sizing.rs), from its --tap-base-idx on.
VM_UID_BASE=70000
VM_SLOTS_PER_NODE=$(( $(getconf _NPROCESSORS_ONLN) * 3 / 2 ))
DEFAULT_TAP_BASE=170
# The programs ortam-node runs.
NODE_TOOLS=(lvm lvs lvcreate dmsetup udevadm nft conntrack iptables ip debugfs mke2fs systemd-run)

# --- What setup lays down. ---
BIN=/usr/local/bin
PROC=/proc
ETC=/etc/ortam
UNIT_DIR=/etc/systemd/system
RUNTIME_UNIT_DIR=/run/systemd/system
# This machine's record of its release (setup.sh's write_record): release=, version=, parts=, the
# SHA-256 of every file of the release as installed, as `sha256sum` prints them, `end` last.
INSTALLED=$ETC/installed
NODE_ENV=$ETC/node.env
CONTROL_ENV=$ETC/control.env
CONTROL_SECRETS=$ETC/control
API_CERT=$ETC/api.crt
KEY_COPY_MARK=$ETC/key-copy.confirmed
PGBACKREST_CONF=/etc/pgbackrest.conf
STANZA=ortam
PG_VERSION=16
IDENTITY_DIR=/var/lib/ortam/identity
SSH_HOST_KEY=/var/lib/ortam-ssh/ssh_host_ed25519
# A certificate with less time left than this fails: node certificates renew by themselves 30
# days before they end, so one this close to its end is not being renewed.
CERT_MIN_SECS=$((7 * 24 * 3600))
# The SSH host certificate lasts a day and is renewed after twelve hours.
SSH_CERT_MIN_SECS=$((6 * 3600))
# The age of the newest backup in the repository that still passes: two days, as
# `ortam-control --backup-max-age-secs` pauses garbage collection after.
BACKUP_MAX_AGE_SECS=$((2 * 24 * 3600))

# --- Recording results. ---
FAILED=0
WARNED=0
JSON_LINES=()
OUTPUT=human

# Records one result: record <ok 0|1> <what> <detail> <fix>.
record() {
    local ok=$1 what=$2 detail=$3 fix=$4
    if [ "$ok" = 1 ]; then
        [ "$OUTPUT" = json ] || printf '   ok    %s\n' "$what"
    else
        FAILED=$((FAILED + 1))
        if [ "$OUTPUT" != json ]; then
            printf '   FAIL  %s\n' "$what"
            [ -z "$detail" ] || printf '         %s\n' "$detail"
            [ -z "$fix" ] || printf '         fix: %s\n' "$fix"
        fi
    fi
    if [ "$OUTPUT" = json ]; then
        JSON_LINES+=("$(jq -cn --arg check "$what" --argjson ok "$([ "$ok" = 1 ] && echo true || echo false)" \
            --arg detail "$detail" --arg fix "$fix" \
            '{check: $check, ok: $ok} + (if $detail == "" then {} else {detail: $detail} end)
             + (if $ok or $fix == "" then {} else {fix: $fix} end)')")
    fi
}

# warn_unless <what> <fix> <command...>: like check, but a command that fails is a warning.
warn_unless() {
    local what=$1 fix=$2
    shift 2
    if "$@" >/dev/null 2>&1; then
        record 1 "$what" "" ""
        return
    fi
    record_warning "$what" "" "$fix"
}

# Records a warning: record_warning <what> <detail> <fix>. It does not fail.
record_warning() {
    local what=$1 detail=$2 fix=$3
    WARNED=$((WARNED + 1))
    if [ "$OUTPUT" = json ]; then
        JSON_LINES+=("$(jq -cn --arg check "$what" --arg detail "$detail" --arg fix "$fix" \
            '{check: $check, ok: false, warning: true} + (if $detail == "" then {} else {detail: $detail} end) + {fix: $fix}')")
    else
        printf '   warn  not so: %s\n' "$what"
        [ -z "$detail" ] || printf '         %s\n' "$detail"
        printf '         fix: %s\n' "$fix"
    fi
}

# check <what> <fix> <command...>: passes when the command succeeds. The command's output is
# not shown.
check() {
    local what=$1 fix=$2
    shift 2
    if "$@" >/dev/null 2>&1; then record 1 "$what" "" ""; else record 0 "$what" "" "$fix"; fi
}

section() { [ "$OUTPUT" = json ] || echo "== $*"; }

# --- Facts. Each returns non-zero when the requirement is not met. ---
at_least() { [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)" = "$2" ]; }
sha256_of() { sha256sum "$1" | cut -d' ' -f1; }
owner_and_mode() { stat -c %U:%G:%a "$1"; }
is() { [ "$(owner_and_mode "$1" 2>/dev/null)" = "$2" ]; }
tools_present() { local t; for t in "$@"; do command -v "$t" >/dev/null || return 1; done; }
kernel_qualified() {
    local machine release k
    machine=$(uname -m)
    release=$(uname -r)
    for k in "${QUALIFIED_KERNELS[@]}"; do
        [ "$machine" = "${k%%:*}" ] && [[ "$release" == "${k#*:}"* ]] && return 0
    done
    return 1
}
ksm_is_off() { [ ! -e /sys/kernel/mm/ksm/run ] || [ "$(cat /sys/kernel/mm/ksm/run)" = 0 ]; }
# The write marker attaches to tp_btf/block_bio_remap with the kernel's own BTF (ADR 0025, point 5).
KERNEL_BTF=/sys/kernel/btf/vmlinux
kernel_has_btf() { [ -s "$KERNEL_BTF" ]; }
# A save holds a disk while it reads memory only the host's having no swap keeps in RAM
# (`pin_thread` in crates/capture/src/pinned.rs; ADR 0025, point 10). The file: a header line,
# then one line per swap in use.
SWAPS=/proc/swaps
no_swap() {
    local swaps
    swaps=$(sed 1d "$SWAPS") && [ -z "$swaps" ]
}
kvm_is_for_group_kvm() { [ "$(stat -c %U:%G:%a /dev/kvm)" = root:kvm:660 ]; }
modules_loaded() { local m; for m in "$@"; do [ -d "/sys/module/$m" ] || return 1; done; }
tmpfs_quota_built_in() { grep -q '^CONFIG_TMPFS_QUOTA=y' "/boot/config-$(uname -r)"; }
no_xfs_on_old_kernel() { at_least "$(uname -r)" "$XFS_SAFE_KERNEL" || [ -z "$(findmnt -n -t xfs -o TARGET)" ]; }
cloud_hypervisor_pinned() { [ -x "$CH_BIN" ] && [ "$(sha256_of "$CH_BIN")" = "$CH_SHA256" ]; }
# vm_users_exist <first slot> <last slot>
vm_users_exist() {
    local slot entry
    for ((slot = $1; slot <= $2; slot++)); do
        entry=$(getent passwd "$((VM_UID_BASE + slot))") || return 1
        [ "${entry%%:*}" = "ortam-vm$slot" ] || return 1
    done
}
# The udev rule for the groups whose name begins with $1 (a lab host's nodes have one each), as
# host-prepare.sh writes it.
udev_rule() {
    cat <<EOF
# Written by ortam-bm deploy/host-prepare.sh. udev neither probes nor watches the volumes of
# ortam-node's groups $1*: blkid waits for a suspended one, and would link what a guest wrote.
SUBSYSTEM=="block", ACTION!="remove", ENV{DM_VG_NAME}=="$1*", ENV{DM_LV_NAME}=="sbx_*|quar_*|trash_*|lane_*|base_*|probe", ENV{DM_UDEV_DISABLE_DISK_RULES_FLAG}="1", ENV{DM_UDEV_DISABLE_OTHER_RULES_FLAG}="1", OPTIONS:="nowatch"
EOF
}
group_field() { vgs --noheadings --units k --nosuffix -o "$1" "$VG" | xargs; }
group_exists() { vgs "$VG" >/dev/null 2>&1; }
group_extents_are_4m() { [ "$(group_field vg_extent_size | xargs printf '%.0f')" = "$EXTENT_KIB" ]; }
# The group's tags, one a line. The checks below read what a command printed, never a negated
# pipe: a command that fails is a check that fails.
group_tags() { group_field vg_tags | tr ',' '\n'; }
group_is_whole() {
    local attr missing
    attr=$(group_field vg_attr) && missing=$(pvs --noheadings -o pv_missing -S "vg_name=$VG") || return 1
    [[ $attr != ???p* ]] && [[ $missing != *missing* ]]
}
group_is_bound() { group_tags | grep -q '^ortam\.binding='; }
# The group's binding and UUID are the ones the node's state directory recorded: a node started
# with another state directory refuses the group.
group_is_this_nodes() {
    local recorded=$NODE_STATE_DIR/volumes.json binding group
    binding=$(grep -oP '"binding":\s*"\K[^"]+' "$recorded") || return 1
    group=$(grep -oP '"group":\s*"\K[^"]+' "$recorded") || return 1
    # Exactly one binding tag, and it is this one.
    [ "$(group_tags | grep '^ortam\.binding=')" = "ortam.binding=$binding" ] &&
        [ "$(group_field vg_uuid | tr -d -)" = "$group" ]
}
# What a block device is when it is no plain disk or partition of one (md, device-mapper,
# loop and the like): nothing for a plain one. As ortam-node tells it (`drive_of` in
# crates/node/src/volumes/lvm.rs): by its name, by the devices below it, by its controller.
device_layer() {
    local sys disk name
    sys=$(readlink -f "/sys/class/block/$(basename "$(realpath "$1")")") || { echo "unknown"; return; }
    disk=$sys
    [ ! -e "$sys/partition" ] || disk=$(dirname "$sys")
    name=$(basename "$disk")
    case $name in
        md* | dm-* | loop* | nbd* | zram* | rbd* | drbd* | bcache*) echo "$name" ;;
        *) if [ -n "$(ls -A "$disk/slaves" 2>/dev/null)" ]; then
               echo "$name, a device on others"
           elif [ ! -e "$disk/device" ]; then
               echo "$name, a device of no controller"
           fi ;;
    esac
}
group_is_lab() {
    local tags
    tags=$(group_tags) || return 1
    grep -qx 'ortam\.lab' <<<"$tags"
}
group_is_not_lab() {
    local tags
    tags=$(group_tags) || return 1
    ! grep -qx 'ortam\.lab' <<<"$tags"
}
# ADR 0025: a node's group is on plain disks or their partitions; a lab group may be on loop
# files.
group_on_plain_disks() {
    local pv layer pvs
    pvs=$(pvs --noheadings -o pv_name -S "vg_name=$VG") && [ -n "$pvs" ] || return 1
    for pv in $pvs; do
        layer=$(device_layer "$pv")
        [ -z "$layer" ] || { group_is_lab && [[ $layer == loop* ]]; } || return 1
    done
}
lvm_scans_no_volumes() { [ "$(lvmconfig --type full devices/scan_lvs)" = scan_lvs=0 ]; }
udev_rule_in_place() { [ "$(cat "$(udev_rule_file)" 2>/dev/null)" = "$(udev_rule "$VG")" ]; }
# Volumes of the group that are not the node's: their extents stay out of its use until a start
# of the node after they are gone (`Kind::Foreign` in crates/node/src/volumes.rs).
no_foreign_volume() {
    local names
    names=$(lvs -a --noheadings -o lv_name "$VG") || return 1
    [ -z "${names//[[:space:]]/}" ] ||
        ! grep -vqE '^ *(base_[A-Za-z0-9._-]+|sbx_[0-9a-f]{32}|quar_[0-9a-f]{32}|lane_(0|[1-9][0-9]?|1[0-9][0-9]|2[0-4][0-9]|25[0-5])|probe|trash_[0-9a-f]{16}) *$' <<<"$names"
}
# What the node still wipes: room to come.
nothing_to_wipe() {
    local names
    names=$(lvs --noheadings -o lv_name "$VG") || return 1
    ! grep -qE '^ *trash_[0-9a-f]{16} *$' <<<"$names"
}
# The node tells by the kernel's count of writes that nothing wrote to a volume it saves or wipes.
# A volume the node removes while this looks (a wipe ends so) is gone, not uncounted: one that
# cannot be read is a fault only while it is still there.
SYS_BLOCK=/sys/block
volumes_count_io() {
    local name names minor
    names=$(dmsetup ls) || return 1
    for name in $(awk -v vg="$VG-" 'index($1, vg) == 1 { print $1 }' <<<"$names"); do
        minor=$(dmsetup info -c --noheadings -o minor "$name" 2>/dev/null) &&
            [ "$(cat "$SYS_BLOCK/dm-${minor//[[:space:]]/}/queue/iostats" 2>/dev/null)" = 1 ] && continue
        volume_gone "$name" || return 1
    done
}
# <name> is not in a new listing of the device-mapper: removed, which a failed question about it
# does not prove by itself.
volume_gone() {
    local names
    names=$(dmsetup ls) || return 1
    # awk alone reads the whole listing: it fails, or says whether the name is in it.
    NAME=$1 awk '$1 == ENVIRON["NAME"] { listed = 1 } END { exit listed }' <<<"$names"
}
no_suspended_device() {
    local info
    info=$(dmsetup info -c --noheadings -o name,suspended) || return 1
    ! grep -qE "^$VG-.*Suspended" <<<"$info"
}
newest_kernel_runs() {
    local newest
    newest=$(find /boot -maxdepth 1 -name 'vmlinuz-*' -printf '%f\n' | sed 's/^vmlinuz-//' | sort -V | tail -n1)
    [ "$newest" = "$(uname -r)" ]
}
clock_synchronized() { [ "$(timedatectl show -p NTPSynchronized --value)" = yes ]; }
unit_runs() { systemctl is-enabled -q "$1" && systemctl is-active -q "$1"; }
# cert_lasts <PEM file>: the first certificate in it is valid for at least CERT_MIN_SECS more.
cert_lasts() { openssl x509 -noout -checkend "$CERT_MIN_SECS" -in "$1"; }
secret_file_ok() { is "$1" "$2:$2:400"; }

# The node settings setup wrote: sets NODE_TAP_BASE and NODE_GUEST_BIN.
read_node_env() {
    local args
    args=$(sed -n 's/^ORTAM_NODE_ARGS="\(.*\)"$/\1/p' "$NODE_ENV")
    NODE_TAP_BASE=$(grep -oP '(?<=--tap-base-idx[ =])[0-9]+' <<<"$args" || echo "$DEFAULT_TAP_BASE")
    NODE_GUEST_BIN=$(grep -oP -- '(?:^|\s)--guest-bin(=|\s+)\K\S+' <<<"$args" || echo /usr/local/bin/ortam-guest)
    VG=$(grep -oP -- '(?:^|\s)--vg(=|\s+)\K\S+' <<<"$args" || echo "$VG")
    NODE_STATE_DIR=$(grep -oP -- '(?:^|\s)--state-dir(=|\s+)\K\S+' <<<"$args" || echo /var/lib/ortam/node)
}

# A program: the node reads it at its next start and refuses to start without it (ADR 0022).
is_program() {
    [ "$(head -c 4 "$1" 2>/dev/null | od -An -c | tr -d ' ')" = '177ELF' ]
}

# --- Every server that runs a node. host-prepare.sh runs these after preparing a server. ---
# host_checks <first VM slot> <last VM slot>
host_checks() {
    local kernel kvm_fix="enable virtualization (SVM or VT-x) in the firmware; on a cloud VM, use a type with nested KVM"
    kernel=$(uname -r)
    # ADR 0001: on EC2, nested KVM is a setting of the instance.
    if [ "$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null)" = "Amazon EC2" ]; then
        kvm_fix="this is EC2: stop the instance, set NestedVirtualization=enabled in its CPU options, and start it (ADR 0001)"
    fi
    check "kernel $kernel is at least $MIN_KERNEL" "install Ubuntu 24.04's generic kernel and reboot" at_least "$kernel" "$MIN_KERNEL"
    check "kernel $kernel has CONFIG_TMPFS_QUOTA built in" "use Ubuntu's generic kernel" tmpfs_quota_built_in
    check "kernel $(uname -m) $kernel is one the write marker was qualified on (${QUALIFIED_KERNELS[*]})" \
        "install one of those Ubuntu kernels and reboot: on another, no running disk is saved" kernel_qualified
    check "kernel $kernel has BTF type information ($KERNEL_BTF)" \
        "use Ubuntu's generic kernel: without BTF the write marker does not load, and no running disk is saved" kernel_has_btf
    check "no XFS mount on a kernel before $XFS_SAFE_KERNEL (CVE-2026-64600)" "install the current kernel and reboot" no_xfs_on_old_kernel
    check "/dev/kvm is there, for the group kvm alone (root:kvm 0660)" \
        "$kvm_fix; if it exists with another group: sudo udevadm trigger --action=add /dev/kvm" kvm_is_for_group_kvm
    check "kernel modules loaded: dm_mod nf_tables nf_conntrack" "sudo deploy/host-prepare.sh" \
        modules_loaded dm_mod nf_tables nf_conntrack
    check "KSM is off" "echo 0 | sudo tee /sys/kernel/mm/ksm/run; deploy/host-prepare.sh makes it stay off" ksm_is_off
    check "no swap is in use (swapon --show prints nothing)" \
        "sudo deploy/host-prepare.sh switches it off and masks swap.target, so that none is switched on at boot (undo: sudo systemctl unmask swap.target); swap something else switches on (zram-config, cloud-init, a script, a .swap unit enabled under another target: systemctl list-units --type swap) must be stopped there: a save holds a running disk while it reads memory that must stay in RAM" no_swap
    check "node tools: ${NODE_TOOLS[*]}" "sudo deploy/host-prepare.sh" tools_present "${NODE_TOOLS[@]}"
    check "$CH_BIN is Cloud Hypervisor $CH_VERSION (SHA-256)" "sudo deploy/host-prepare.sh" cloud_hypervisor_pinned
    # A lab host's harness makes the groups of its nodes itself.
    if [ "${LAB:-0}" = 0 ] || group_exists; then
        check "the volume group $VG exists" "sudo deploy/host-prepare.sh --pool-device <device>" group_exists
        check "$VG has extents of 4 MiB" "the group was made by hand: make it again with deploy/host-prepare.sh" group_extents_are_4m
        check "$VG is on plain disks or their partitions (no md, device-mapper or loop)" \
            "ortam-node refuses such a group (md's halves can differ under a guest's writes): make it again on plain disks with deploy/host-prepare.sh --pool-device" group_on_plain_disks
        check "$VG has every drive it had (no physical volume missing)" \
            "replace the drive; until then whole volumes are served and nothing is made" group_is_whole
    fi
    check "LVM scans no logical volumes (devices/scan_lvs = 0)" "set scan_lvs = 0 in /etc/lvm/lvm.conf" lvm_scans_no_volumes
    # Before an upgrade (host-prepare.sh --check, setup.sh upgrade: OLD_UDEV_RULE_WARNS=1), a server
    # of release 0.1.0 has its file instead, and the upgrade writes this one. Anywhere else the node
    # reports a storage fault without this one.
    if [ "${OLD_UDEV_RULE_WARNS:-0}" = 1 ] && ! udev_rule_in_place && [ -e "$UDEV_RULES_DIR/12-ortam-$VG.rules" ]; then
        record_warning "$(udev_rule_file) keeps udev off the node's volumes" \
            "release 0.1.0's $UDEV_RULES_DIR/12-ortam-$VG.rules is there instead" \
            "the upgrade writes the new rule (sudo deploy/setup.sh upgrade), as does sudo deploy/host-prepare.sh"
    else
        check "$(udev_rule_file) keeps udev off the node's volumes" "sudo deploy/host-prepare.sh" udev_rule_in_place
    fi
    check "the user ortam-ssh exists" "sudo deploy/host-prepare.sh" getent passwd ortam-ssh
    check "the VM slots $1-$2 have their users (ortam-vm<slot>, uid $VM_UID_BASE + slot)" \
        "sudo deploy/host-prepare.sh --vm-slots $1-$2" vm_users_exist "$1" "$2"
    check "/run/ortam is root's and open to read (root:root 0755)" "sudo deploy/host-prepare.sh" is /run/ortam root:root:755
    check "/run/ortam-ssh is ortam-ssh's alone (ortam-ssh:ortam-ssh 0750)" "sudo deploy/host-prepare.sh" \
        is /run/ortam-ssh ortam-ssh:ortam-ssh:750
    check "/var/lib/ortam is root's alone (root:root 0700)" "sudo deploy/host-prepare.sh" is /var/lib/ortam root:root:700
    check "/var/lib/ortam-ssh is root's, readable by ortam-ssh (root:ortam-ssh 0750)" "sudo deploy/host-prepare.sh" \
        is /var/lib/ortam-ssh root:ortam-ssh:750
}

# --- A node as set up and running. ---
node_checks() {
    read_node_env
    # A running node keeps the slots it started with, also when the host's CPUs changed since.
    local slots
    slots=$(cat "/run/ortam/slots/$NODE_TAP_BASE" 2>/dev/null || echo "$VM_SLOTS_PER_NODE")
    [[ "$slots" =~ ^[1-9][0-9]*$ ]] || slots=$VM_SLOTS_PER_NODE
    host_checks "$NODE_TAP_BASE" "$((NODE_TAP_BASE + slots - 1))"
    warn_unless "$VG is no lab group" "a lab group (tag ortam.lab, on loop files) is not for production: make the group on plain disks" \
        group_is_not_lab
    check "$VG is ortam-node's (tagged ortam.binding=)" "start ortam-node: it takes an empty group as it starts (journalctl -u ortam-node)" group_is_bound
    check "$VG is the group of the node's state directory ($NODE_STATE_DIR/volumes.json)" \
        "the node refuses a group its state directory does not name: give it the state directory it ran with, or take the group over (docs/operations/add-a-server.md)" group_is_this_nodes
    check "no device of $VG is suspended" "journalctl -u ortam-node; a node that starts puts right what a dead one left" no_suspended_device
    check "the kernel counts the I/O of $VG's volumes (queue/iostats = 1)" \
        "a udev rule or tuning tool turned it off: undo that (the node refuses to save or wipe a volume it cannot count writes of)" volumes_count_io
    warn_unless "no volume of $VG is somebody else's" \
        "the node keeps such volumes and does not use their room; remove them, and their room is the node's after its next start (lvremove by hand on $VG is not supported otherwise)" no_foreign_volume
    warn_unless "$VG has nothing left to wipe" "the node wipes in the background; a Start that needs the room waits for it" nothing_to_wipe
    # An upgrade installs a kernel the host runs only after a reboot, which ends every VM: when
    # is the operator's choice. What a kernel must have to run Sandboxes is in host_checks.
    warn_unless "the newest installed kernel is the one running" \
        "reboot into it when it suits (docs/operations/reboot-a-server.md): until then the host runs without its fixes" newest_kernel_runs
    check "the clock is synchronized (NTP)" "sudo timedatectl set-ntp true; check systemd-timesyncd" clock_synchronized
    check "ortam-node is enabled and running" "journalctl -u ortam-node" unit_runs ortam-node.service
    # Without it no running disk is saved (the node's cuts wait for its clock) and a node that dies
    # with a disk suspended leaves it so (ADR 0025, point 6).
    check "ortam-resume@$VG is enabled and running" "sudo systemctl enable --now ortam-resume@$VG.service; journalctl -u ortam-resume@$VG" \
        unit_runs "ortam-resume@$VG.service"
    check "the ortam-guest the node delivers to its VMs ($NODE_GUEST_BIN) is a program" \
        "install the ortam-guest of the node's release there" is_program "$NODE_GUEST_BIN"
    check "ortam-ssh is enabled and running" "journalctl -u ortam-ssh" unit_runs ortam-ssh.service
    check "the node's nftables table inet ortam_$NODE_TAP_BASE is loaded" "journalctl -u ortam-node" \
        nft list table inet "ortam_$NODE_TAP_BASE"
    check "the node's key and certificate are root's alone (0400)" "enroll again: docs/operations/add-a-server.md" \
        secret_file_ok "$IDENTITY_DIR/identity.pem" root
    check "the cluster CA certificate the node trusts is root's alone (0400)" "enroll again: docs/operations/add-a-server.md" \
        secret_file_ok "$IDENTITY_DIR/ca.pem" root
    check "the node's certificate is valid for 7 days more" \
        "it renews through Control; if it expired, enroll again: docs/operations/add-a-server.md" \
        cert_lasts "$IDENTITY_DIR/identity.pem"
    check "the SSH host key is ortam-ssh's alone (0400)" "sudo chown ortam-ssh:ortam-ssh $SSH_HOST_KEY; sudo chmod 0400 $SSH_HOST_KEY" \
        secret_file_ok "$SSH_HOST_KEY" ortam-ssh
    check "the SSH host certificate is valid for 6 hours more" "it comes with the node's heartbeat: journalctl -u ortam-node" \
        ssh_host_cert_lasts
}

ssh_host_cert_lasts() {
    local until
    until=$(ssh-keygen -L -f "$SSH_HOST_KEY-cert.pub" | sed -n 's/.*Valid: from [^ ]* to \(.*\)$/\1/p') || return 1
    [ -n "$until" ] && [ "$(date -d "$until" +%s)" -gt $(($(date +%s) + SSH_CERT_MIN_SECS)) ]
}

# --- This machine's release: its record ($INSTALLED, which setup.sh writes), the files of the set
# as installed, and each part that is set up. ---
# The record is whole: `end` last, and its release, version and parts lines there.
record_whole() {
    [ -f "$INSTALLED" ] && [ "$(tail -n 1 "$INSTALLED")" = end ] &&
        grep -qE '^release=.+$' "$INSTALLED" && grep -qE '^version=.+$' "$INSTALLED" &&
        grep -qE '^parts=((control|node)( (control|node))?)?$' "$INSTALLED"
}
record_value() { sed -n "s/^$1=//p" "$INSTALLED"; }
# The parts whose setup finished, by a whole record; none without one.
recorded_parts() { if record_whole; then record_value parts; fi; }
recorded_part() { [[ " $(recorded_parts) " == *" $1 "* ]]; }

# A part is on this machine once its settings file is written.
part_present() {
    case "$1" in
        control) [ -f "$CONTROL_ENV" ] ;;
        node) [ -f "$NODE_ENV" ] ;;
    esac
}
# What a part leaves, without its settings, that runs or belongs to a cluster: its services
# enabled or running, and for a node its identity.
part_traces() {
    local unit units template
    case "$1" in
        control) units=(ortam-control.service ortam-backup-full.timer) template=ortam-backup ;;
        node)
            [ ! -e "$IDENTITY_DIR/identity.pem" ] || return 0
            units=(ortam-node.service ortam-ssh.service) template=ortam-resume
            ;;
    esac
    for unit in "${units[@]}"; do
        if unit_enabled "$unit" || unit_live "$unit"; then return 0; fi
    done
    # An instance of its template (a backup, the resume of a group): enabled (a link in a .wants
    # or .requires directory, also one of `enable --runtime`), or loaded and not stopped.
    compgen -G "$UNIT_DIR/*/$template@*.service" >/dev/null ||
        compgen -G "$RUNTIME_UNIT_DIR/*/$template@*.service" >/dev/null ||
        [ -n "$(systemctl list-units --plain --no-legend --all --state=active,activating,deactivating,reloading "$template@*.service" 2>/dev/null)" ]
}
# Enabled, for good or until the next boot. Not "static" (a unit without an [Install] section,
# which is enabled by nothing), for which `systemctl is-enabled` succeeds too.
unit_enabled() {
    case "$(systemctl is-enabled "$1" 2>/dev/null)" in
        enabled | enabled-runtime) return 0 ;;
    esac
    return 1
}
# <unit> runs, or starts, stops or reloads (a service restarting after a crash is activating).
unit_live() {
    case "$(systemctl show -p ActiveState --value "$1" 2>/dev/null)" in
        active | activating | deactivating | reloading) return 0 ;;
    esac
    return 1
}

# The release the record is of, as its directory names it, and the version of its programs.
installed_release() { echo "$(record_value release) (version $(record_value version))"; }
# The installed SHA-256 of <path>, from the record.
installed_sha256() { awk -v path="$1" '$2 == path { print $1 }' "$INSTALLED"; }
# Each line of the record that names a file: <sha256> <path>.
installed_files() { grep -E '^[0-9a-f]{64}  /' "$INSTALLED"; }
# Sets DIFFER and MISSING to the recorded files that changed since, and those that are gone.
compare_with_record() {
    local sha path
    DIFFER=() MISSING=()
    while read -r sha path; do
        if [ ! -e "$path" ]; then
            MISSING+=("$path")
        elif [ "$(sha256_of "$path")" != "$sha" ]; then
            DIFFER+=("$path")
        fi
    done < <(installed_files)
}

# Systemd runs each unit as its file is now: no daemon-reload is due. Setup and upgrade reload
# and restart every unit they install; a unit changed and loaded by hand while it runs is not seen.
units_loaded() {
    local unit
    for unit in "$@"; do
        [ "$(systemctl show -p NeedDaemonReload --value "$unit")" = no ] || return 1
    done
}

# <unit> runs <program> as setup installed it, when it runs at all (whether it runs is a check
# of its own): its process's executable has the recorded SHA-256, also when the file was
# replaced since it started.
runs_as_installed() {
    local pid recorded running
    systemctl is-active -q "$1" || return 0
    pid=$(systemctl show -p MainPID --value "$1") && [ "${pid:-0}" != 0 ] || return 1
    recorded=$(installed_sha256 "$2") && [ -n "$recorded" ] || return 1
    running=$(sha256sum <"$PROC/$pid/exe") || return 1
    [ "${running%% *}" = "$recorded" ]
}

# Any program of Ortam is installed here.
ortam_files_here() {
    local program
    for program in ortam ortam-control ortam-node ortam-resume ortam-guest ortam-ssh; do
        [ ! -e "$BIN/$program" ] || return 0
    done
    return 1
}

# The release checks: the record is there and whole, every file of the set as it records them,
# and for each part: set up and finished, its units loaded and its programs the recorded builds;
# set up and not finished; finished without its settings; or traces of it (services, the node's
# identity) without its settings. What differs is said; what to do is in one place.
release_checks() {
    local fix="see docs/operations/upgrade.md, When ortam-doctor finds a release that does not match"
    local version detail="" part units programs
    if [ ! -e "$INSTALLED" ]; then
        record 0 "this machine's record of its release ($INSTALLED) exists" "" "$fix"
        return
    fi
    if ! record_whole; then
        record 0 "this machine's record of its release ($INSTALLED) is whole" "its release, version or parts line is missing, or its last line is not end" "$fix"
        return
    fi
    version=$(installed_release)
    compare_with_record
    [ ${#DIFFER[@]} = 0 ] || detail="changed since: ${DIFFER[*]}"
    [ ${#MISSING[@]} = 0 ] || detail="${detail:+$detail; }missing: ${MISSING[*]}"
    record "$([ -z "$detail" ] && echo 1 || echo 0)" "every file of release $version is as installed ($INSTALLED)" "$detail" "$fix"
    [ -n "$(record_value parts)" ] || part_present control || part_present node ||
        record 0 "the setup of a part finished on this machine (its files are release $version)" "" "$fix"
    for part in control node; do
        if part_present "$part" && recorded_part "$part"; then
            if [ "$part" = control ]; then
                units="ortam-control.service ortam-backup-full.timer ortam-backup@full.service"
                programs=(ortam-control.service "$BIN/ortam-control")
            else
                units="ortam-resume@$VG.service ortam-node.service ortam-ssh.service ortam-vm.slice"
                programs=("ortam-resume@$VG.service" "$BIN/ortam-resume" ortam-node.service "$BIN/ortam-node" ortam-ssh.service "$BIN/ortam-ssh")
            fi
            # shellcheck disable=SC2086 # a list of unit names
            check "systemd runs $units as their files are (no daemon-reload is due)" "$fix" units_loaded $units
            set -- "${programs[@]}"
            while [ $# -gt 0 ]; do
                check "$1 runs $2 of release $version, as installed" "$fix" runs_as_installed "$1" "$2"
                shift 2
            done
        elif part_present "$part"; then
            record 0 "the setup of $part finished (the record's parts: $(record_value parts))" "" "$fix"
        elif recorded_part "$part"; then
            record 0 "the settings of $part exist, as its setup finished" "" "$fix"
        elif part_traces "$part"; then
            record 0 "nothing of $part is enabled, running or enrolled without its settings" "" "$fix"
        fi
    done
}

# --- Control as set up and running. ---
# The settings setup recorded, in the environment of the commands below.
# shellcheck source=/dev/null
control_env() { set -a && . "$CONTROL_ENV" && set +a; }
key_copy_confirmed() {
    local recorded
    recorded=$(sed -n 's/^sha256=//p' "$KEY_COPY_MARK") || return 1
    [ -n "$recorded" ] && [ "$recorded" = "$(key_copy_fingerprint)" ]
}
# What the confirmation is recorded against: the Master Key and the backup passphrase together.
key_copy_fingerprint() {
    { cat "$CONTROL_SECRETS/master.key" && pgbackrest_passphrase; } | sha256sum | cut -d' ' -f1
}
# The value pgBackRest takes for <option> of the stanza, as it reads its configuration (the
# stanza's section over [global], its include files, an option's older names); empty when it is
# not set. Secret options it does not show.
# Asked as postgres, with nothing of the caller's environment (a PGBACKREST_* variable would
# count), for `backup` or, given as the second argument, another command.
pgbackrest_setting() {
    { runuser -u postgres -- env -i "PATH=$PATH" pgbackrest --stanza="$STANZA" help "${2:-backup}" "$1" 2>/dev/null || true; } |
        sed -n 's/^current: //p'
}
pgbackrest_passphrase() { sed -n 's/^repo1-cipher-pass=//p' "$PGBACKREST_CONF"; }
repository_off_server() { [ "$(pgbackrest_setting repo1-type)" = s3 ]; }
# The repository is in a bucket of its own: not the Sandboxes' bucket (the same name at the same
# endpoint), which would stop the backups and the WAL archive when it is full.
# Either side that cannot be read fails. Names are compared, not stores: another name of the same
# store (an alias, another spelling of its address) is not seen.
# Both for backups and for the WAL archive (archive-push), which a section of its own could send
# elsewhere.
repository_in_own_bucket() {
    repository_in_own_bucket_for backup && repository_in_own_bucket_for archive-push
}
repository_in_own_bucket_for() {
    local bucket endpoint port
    bucket=$(pgbackrest_setting repo1-s3-bucket "$1")
    # pgBackRest connects to repo1-storage-host when it is set.
    endpoint=$(pgbackrest_setting repo1-storage-host "$1")
    [ -n "$endpoint" ] || endpoint=$(pgbackrest_setting repo1-s3-endpoint "$1")
    port=$(pgbackrest_setting repo1-storage-port "$1")
    [ -n "$bucket" ] && [ -n "$endpoint" ] || return 1
    (
        # Control's file alone, as its service reads it: nothing of the caller's environment.
        unset ORTAM_S3_BUCKET ORTAM_S3_ENDPOINT ORTAM_CONTROL_ARGS
        control_env || exit 1
        local sandboxes sandboxes_endpoint
        sandboxes=$(control_setting --s3-bucket "${ORTAM_S3_BUCKET:-}")
        sandboxes_endpoint=$(control_setting --s3-endpoint "${ORTAM_S3_ENDPOINT:-}")
        [ -n "$sandboxes" ] && [ -n "$sandboxes_endpoint" ] || exit 1
        [ "${bucket,,}" != "${sandboxes,,}" ] ||
            [ "$(endpoint_host "$endpoint" "$port")" != "$(endpoint_host "$sandboxes_endpoint")" ]
    )
}
# The value Control takes for <option>: given in ORTAM_CONTROL_ARGS, which comes first, or <value>
# from its environment.
control_setting() {
    local option=$1 value=$2 word next=0 words
    # All of it, also lines after the first.
    read -ra words -d '' <<<"${ORTAM_CONTROL_ARGS:-}" || true
    for word in "${words[@]}"; do
        if [ "$next" = 1 ]; then
            value=$word next=0
        elif [ "$word" = "$option" ]; then
            next=1
        elif [[ "$word" == "$option="* ]]; then
            value=${word#*=}
        fi
    done
    echo "$value"
}
# This machine's IPv4 addresses that other machines may reach, one a line: loopback's, and those
# of Sandboxes' interfaces (otap<n>), which go with their VMs, left out.
machine_addresses() { ip -4 -o addr show scope global | awk '$2 != "lo" && $2 !~ /^otap/ { sub("/.*", "", $4); print $4 }'; }
# Control's internal listener is on one address; or on every address of a machine that has one
# (the same); or on every address as setup was told (--internal-address 0.0.0.0, recorded as
# ORTAM_INTERNAL_ADDRESS: servers that reach Control through NAT).
internal_listener_bound() {
    (
        unset ORTAM_CONTROL_ARGS ORTAM_INTERNAL_ADDRESS
        control_env || exit 1
        local listen addresses
        listen=$(control_setting --internal-listen "127.0.0.1:8081")
        # Quotes systemd takes off the word.
        listen=${listen//[\"\']/}
        if [ "${listen%:*}" != 0.0.0.0 ] || [ "${ORTAM_INTERNAL_ADDRESS:-}" = 0.0.0.0 ]; then exit 0; fi
        addresses=$(machine_addresses) || exit 1
        [[ "$addresses" != *$'\n'* ]]
    )
}
# pgBackRest keeps a week of daily full backups, as setup configures it, or more.
repository_keeps_a_week() {
    local kept
    kept=$(pgbackrest_setting repo1-retention-full)
    [[ "$kept" =~ ^[0-9]+$ ]] && [ "$kept" -ge 7 ]
}
# An endpoint as host[:port], without scheme, path, case or port 443; endpoint_host <endpoint>
# [<port>], a port given apart taking the place of one in the endpoint.
endpoint_host() {
    local host=${1#*://}
    host=${host%%/*}
    # An IPv6 address, in brackets as in a URL.
    case "$host" in *:*:* ) [[ "$host" == \[* ]] || host="[$host]" ;; esac
    if [ -n "${2:-}" ]; then
        case "$host" in
            \[*\]*) host=${host%%]*}]:$2 ;;
            *) host=${host%%:*}:$2 ;;
        esac
    fi
    host=${host%:443}
    echo "${host,,}"
}
# The newest backup in the repository is younger than BACKUP_MAX_AGE_SECS.
repository_backup_recent() {
    local newest
    newest=$(runuser -u postgres -- pgbackrest --stanza="$STANZA" --output=json info |
        jq -e '[.[0].backup[] | select(.error != true) | .timestamp.stop] | max') || return 1
    [ $(($(date +%s) - newest)) -lt "$BACKUP_MAX_AGE_SECS" ]
}
# The API on this machine, at its own address and with the name in its certificate: trusted
# through setup's authority while that signed the certificate, through the system's otherwise.
api_answers() {
    (
        control_env
        local authority=() hostport=${ORTAM_API_URL#https://}
        # -untrusted: the issuers' certificates that follow the first one in the file.
        if openssl verify -no-CApath -no-CAstore -CAfile "$ETC/api-ca.crt" -untrusted "$API_CERT" "$API_CERT" >/dev/null 2>&1; then authority=(--cacert "$ETC/api-ca.crt"); fi
        curl -fsS --max-time 10 "${authority[@]}" --resolve "$hostport:127.0.0.1" "$ORTAM_API_URL/health"
    )
}

control_checks() {
    check "PostgreSQL $PG_VERSION/main is running" "journalctl -u postgresql@$PG_VERSION-main" \
        systemctl is-active -q "postgresql@$PG_VERSION-main"
    check "ortam-control is enabled and running" "journalctl -u ortam-control" unit_runs ortam-control.service
    check "the daily full backup timer is enabled and waiting" "sudo systemctl enable --now ortam-backup-full.timer" \
        unit_runs ortam-backup-full.timer
    check "$CONTROL_SECRETS is ortam-control's alone (0700)" "sudo chmod 0700 $CONTROL_SECRETS" \
        is "$CONTROL_SECRETS" ortam-control:ortam-control:700
    check "$PGBACKREST_CONF, with the storage keys and the backup passphrase, is postgres's (0640)" \
        "sudo chown postgres:postgres $PGBACKREST_CONF; sudo chmod 0640 $PGBACKREST_CONF" \
        is "$PGBACKREST_CONF" postgres:postgres:640
    local name
    for name in database.url master.key s3.credentials api.key; do
        check "$CONTROL_SECRETS/$name is ortam-control's alone (0400)" \
            "sudo chown ortam-control:ortam-control $CONTROL_SECRETS/$name; sudo chmod 0400 $CONTROL_SECRETS/$name" \
            secret_file_ok "$CONTROL_SECRETS/$name" ortam-control
    done
    check "the API certificate $API_CERT is valid for 7 days more" \
        "put a new certificate and key in place (docs/operations/expose-control.md) and restart ortam-control" \
        cert_lasts "$API_CERT"
    check "the API answers on its address with that certificate" "journalctl -u ortam-control" api_answers
    check "the database backups go to object storage (repo1-type=s3)" "see docs/operations/disaster-recovery.md" repository_off_server
    check "the database backups go to a bucket of their own, not the Sandboxes' bucket" \
        "move the repository to another bucket: docs/operations/disaster-recovery.md, A bucket of their own" repository_in_own_bucket
    warn_unless "Control's internal listener is on the one address the servers reach it at (--internal-listen in $CONTROL_ENV)" \
        "docs/operations/expose-control.md, The internal listeners on one address" internal_listener_bound
    warn_unless "pgBackRest keeps seven full backups or more (repo1-retention-full in $PGBACKREST_CONF)" \
        "set repo1-retention-full=7: fewer leave fewer days to restore from" repository_keeps_a_week
    check "the newest backup in the repository is less than 2 days old" \
        "sudo systemctl start ortam-backup@full.service; journalctl -u 'ortam-backup@*'" repository_backup_recent
    check "an off-server copy of the Master Key and the backup passphrase was confirmed" \
        "sudo deploy/setup.sh control (it asks for the copy)" key_copy_confirmed
    control_self_check
}

# The checks only Control's own code can make, with its own settings, as its user.
control_self_check() {
    local report line
    # With the service's own options, such as --backup-max-age-secs.
    # shellcheck disable=SC2086
    report=$(control_env && runuser -u ortam-control -- /usr/local/bin/ortam-control ${ORTAM_CONTROL_ARGS:-} check 2>/dev/null)
    if ! jq -e '.checks | length > 0' <<<"$report" >/dev/null 2>&1; then
        record 0 "ortam-control check ran" "it printed no report" \
            "run it to see why: sudo -u ortam-control sh -ac '. $CONTROL_ENV; exec ortam-control \$ORTAM_CONTROL_ARGS check'"
        return
    fi
    while IFS= read -r line; do
        if jq -e '.warning == true' <<<"$line" >/dev/null; then
            record_warning "$(jq -r '"Control: " + .name' <<<"$line")" "$(jq -r '.detail' <<<"$line")" "$(jq -r '.fix // ""' <<<"$line")"
            continue
        fi
        record "$(jq -r 'if .ok then 1 else 0 end' <<<"$line")" "$(jq -r '"Control: " + .name' <<<"$line")" \
            "$(jq -r '.detail' <<<"$line")" "$(jq -r '.fix // ""' <<<"$line")"
    done < <(jq -c '.checks[]' <<<"$report")
}

doctor_main() {
    case "${1:-}" in
        --json) OUTPUT=json ;;
        "") ;;
        *) echo "usage: ortam-doctor [--json]" >&2; exit 2 ;;
    esac
    [ "$(id -u)" = 0 ] || { echo "ortam-doctor: run as root" >&2; exit 2; }
    local roles=()
    if part_present node; then roles+=(node); fi
    if part_present control; then roles+=(control); fi
    if [ ${#roles[@]} = 0 ]; then
        record 0 "this machine is set up" "neither $NODE_ENV nor $CONTROL_ENV exists" "see docs/operations/install.md"
    fi
    [ "$OUTPUT" = json ] || echo "Ortam doctor on $(hostname): ${roles[*]:-nothing set up}"
    if [ -f "$NODE_ENV" ]; then section "node"; node_checks; fi
    if [ -f "$CONTROL_ENV" ]; then section "control"; control_checks; fi
    # Whenever anything of Ortam is on this machine: a part, its record, its files, or traces.
    if [ ${#roles[@]} -gt 0 ] || [ -e "$INSTALLED" ] || ortam_files_here || part_traces control || part_traces node; then
        section "release"
        release_checks
    fi
    if [ "$OUTPUT" = json ]; then
        printf '%s\n' "${JSON_LINES[@]}" | jq -s --argjson failed "$FAILED" '{ok: ($failed == 0), checks: .}'
    elif [ "$FAILED" -gt 0 ]; then
        echo "$FAILED check(s) failed."
    elif [ "$WARNED" -gt 0 ]; then
        echo "No check failed; $WARNED warning(s)."
    else
        echo "Every check passed."
    fi
    [ "$FAILED" = 0 ]
}

# Sourced by host-prepare.sh for its checks; run as ortam-doctor otherwise.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    set -uo pipefail
    doctor_main "$@"
fi
