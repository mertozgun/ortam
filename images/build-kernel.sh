#!/usr/bin/env bash
# Builds the kernel artifact every Sandbox boots: one stock Ubuntu kernel with its modules, as a
# read-only ext4 image (zstd-compressed) plus its manifest. The image holds `/vmlinuz` and
# `/<kernel release>/`, the modules directory; the guest mounts it at /lib/modules.
# The same inputs give the same image bytes; the artifact's version is their SHA-256.
# Usage and what is inside: README.md next to this file.
set -euo pipefail
shopt -s inherit_errexit

# --- Pinned inputs, with those in common.sh. Changing any of them changes the version. ---
# The kernel's ABI name: the packages linux-image-<abi>-generic, linux-modules-<abi>-generic and
# linux-modules-extra-<abi>-generic of the snapshot.
KERNEL_ABI=6.8.0-151
FS_UUID=6f727461-6d2d-626d-2d6b-65726e656c31
# A kernel without these built in cannot boot a Sandbox: there is no initrd to load them from, and
# the base image mounts the disk with ortam-guest before it has any module (ADR 0023).
REQUIRED_BUILTIN=(CONFIG_VIRTIO_PCI CONFIG_VIRTIO_BLK CONFIG_VIRTIO_NET CONFIG_EXT4_FS CONFIG_EXT4_USE_FOR_EXT2
    CONFIG_PROC_FS CONFIG_SYSFS CONFIG_DEVTMPFS CONFIG_TMPFS CONFIG_CGROUPS)

usage() {
    echo "usage: $0 --out <directory> [--abi <for example 6.8.0-149>] [--rebuild]" >&2
    exit 2
}

OUT="" REBUILD=0
while [ $# -gt 0 ]; do
    case "$1" in
        --out) OUT=${2:-}; shift 2 ;;
        --abi) KERNEL_ABI=${2:-}; shift 2 ;;
        --rebuild) REBUILD=1; shift ;;
        *) usage ;;
    esac
done
[ -n "$OUT" ] && [ -n "$KERNEL_ABI" ] || usage
[ "$(id -u)" = 0 ] || { echo "run as root: the image keeps the owners of the packaged files" >&2; exit 1; }
for tool in apt-get dpkg-deb depmod zstd curl gcc make python3 sha256sum sha512sum; do
    command -v "$tool" >/dev/null || { echo "missing build tool: $tool" >&2; exit 1; }
done

HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=images/common.sh
. "$HERE/common.sh"
mkdir -p "$CACHE" "$OUT"
OUT=$(realpath "$OUT")
RELEASE=$KERNEL_ABI-generic
PACKAGES=("linux-image-$RELEASE" "linux-modules-$RELEASE" "linux-modules-extra-$RELEASE")

# depmod writes the module index that goes into the image, so its version is an input too.
INPUTS_SHA256=$( (cd "$HERE" && cat build-kernel.sh common.sh clamp-times.py mke2fs.conf && echo "$KERNEL_ABI" && depmod --version) | sha256sum | cut -d' ' -f1)
if [ "$REBUILD" = 0 ]; then
    for manifest in "$OUT"/linux-*.json; do
        if [ -f "$manifest" ] && grep -q "\"inputs_sha256\": \"$INPUTS_SHA256\"" "$manifest" && [ -f "${manifest%.json}.img.zst" ]; then
            echo "== reusing $(basename "$manifest" .json), built from the same inputs"
            echo "$manifest"
            exit 0
        fi
    done
fi

pinned_mke2fs

WORK=$(mktemp -d "$CACHE/kernel.XXXXXX")
trap 'rm -rf "${WORK:?}"' EXIT

# apt downloads the packages and checks each against the snapshot's signed index. It reads
# nothing of this host's package configuration or state.
DEBS=$CACHE/debs-$APT_SNAPSHOT
mkdir -p "$DEBS" "$WORK/apt/state/lists/partial" "$WORK/apt/cache/archives/partial" "$WORK/apt/none"
for pocket in "$UBUNTU_SUITE" "$UBUNTU_SUITE-updates" "$UBUNTU_SUITE-security"; do
    echo "deb [arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] $MIRROR $pocket main"
done >"$WORK/sources.list"
APT=(apt-get -qq
    -o Dir::Etc::sourcelist="$WORK/sources.list" -o Dir::Etc::sourceparts="$WORK/apt/none" -o Dir::Etc::preferencesparts="$WORK/apt/none"
    -o Dir::State="$WORK/apt/state" -o Dir::State::status=/dev/null -o Dir::Cache="$WORK/apt/cache"
    -o Acquire::Check-Valid-Until=false -o Acquire::Languages=none -o APT::Sandbox::User=root)
echo "== downloading ${PACKAGES[*]} from $MIRROR"
"${APT[@]}" update
: >"$WORK/packages"
for package in "${PACKAGES[@]}"; do
    deb=$(find "$DEBS" -maxdepth 1 -name "${package}_*_amd64.deb" | head -n 1)
    if [ -z "$deb" ]; then
        (cd "$DEBS" && "${APT[@]}" download "$package")
        deb=$(find "$DEBS" -maxdepth 1 -name "${package}_*_amd64.deb" | head -n 1)
    fi
    # Also for a package from the cache: it must be the one the signed index names.
    want=$("${APT[@]}" download --print-uris "$package" | sed -n "s/.* SHA512:\([0-9a-f]\{128\}\)$/\1/p")
    [ -n "$want" ] || { echo "the snapshot's index names no SHA-512 for $package" >&2; exit 1; }
    echo "$want  $deb" | sha512sum -c --quiet
    echo "$package $(dpkg-deb -f "$deb" Version) $(sha256sum "$deb" | cut -d' ' -f1)" >>"$WORK/packages"
    dpkg-deb -x "$deb" "$WORK/root"
done

CONFIG=$WORK/root/boot/config-$RELEASE
for option in "${REQUIRED_BUILTIN[@]}"; do
    grep -qx "$option=y" "$CONFIG" || { echo "$RELEASE has no built-in $option: it cannot boot a Sandbox without an initrd" >&2; exit 1; }
done

echo "== making the modules tree"
TREE=$WORK/tree
mkdir -m 0755 "$TREE"
mv "$WORK/root/lib/modules/$RELEASE" "$TREE/$RELEASE"
install -o 0 -g 0 -m 0644 "$WORK/root/boot/vmlinuz-$RELEASE" "$TREE/vmlinuz"
# The packages carry no module index; the guest's modprobe needs one. depmod looks for the
# modules under lib/modules of the directory it is given.
# It reads no configuration of this host (-C names an empty directory); its version goes into
# the manifest.
mkdir -p "$WORK/depmod/lib/modules" "$WORK/depmod.d"
ln -s "$TREE/$RELEASE" "$WORK/depmod/lib/modules/$RELEASE"
depmod -C "$WORK/depmod.d" -b "$WORK/depmod" -F "$WORK/root/boot/System.map-$RELEASE" "$RELEASE"
[ -s "$TREE/$RELEASE/modules.dep" ] || { echo "depmod wrote no module index" >&2; exit 1; }
python3 "$HERE/clamp-times.py" "$TREE" "$SOURCE_DATE_EPOCH"

echo "== making the filesystem"
IMG=$WORK/kernel.img
# The bytes of the files, 4 KiB per entry (a file's last block, a directory, a link), and room
# for the inodes and group tables. Nothing here comes from the build host's filesystem.
SIZE_MIB=$(( ($(find "$TREE" -type f -printf '%s\n' | awk '{ bytes += $1 } END { print bytes }') + $(find "$TREE" | wc -l) * 4096) / 1048576 * 108 / 100 + 16 ))
MKE2FS_CONFIG=$HERE/mke2fs.conf "$MKE2FS" -q -F -t ext4 -T ext4 -O ^has_journal -m 0 -L ortam-kernel -U "$FS_UUID" \
    -E "hash_seed=$FS_UUID,lazy_itable_init=0" -d "$TREE" "$IMG" "${SIZE_MIB}M"

SHA256=$(sha256sum "$IMG" | cut -d' ' -f1)
VERSION=linux-$RELEASE-${SHA256:0:12}
ARCHIVE=$VERSION.img.zst
zstd -q -f -10 -T0 "$IMG" -o "$OUT/$ARCHIVE"
cp "$WORK/packages" "$OUT/$VERSION.packages"
cat >"$OUT/$VERSION.json" <<EOF
{
  "kind": "kernel",
  "version": "$VERSION",
  "sha256": "$SHA256",
  "size_bytes": $(stat -c %s "$IMG"),
  "archive": "$ARCHIVE",
  "archive_bytes": $(stat -c %s "$OUT/$ARCHIVE"),
  "archive_sha256": "$(sha256sum "$OUT/$ARCHIVE" | cut -d' ' -f1)",
  "kernel_release": "$RELEASE",
  "vmlinuz_sha256": "$(sha256sum "$TREE/vmlinuz" | cut -d' ' -f1)",
  "ubuntu_release": "$UBUNTU_RELEASE",
  "apt_snapshot": "$APT_SNAPSHOT",
  "packages_sha256": "$(sha256sum "$WORK/packages" | cut -d' ' -f1)",
  "depmod": "$(depmod --version | head -n 1)",
  "inputs_sha256": "$INPUTS_SHA256"
}
EOF
echo "== built $VERSION"
echo "$OUT/$VERSION.json"
