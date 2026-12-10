#!/usr/bin/env bash
# Builds the Sandbox base image: a 4 GiB ext4 root filesystem, zstd-compressed, plus its manifest.
# The same inputs give the same image bytes; the image's version is their SHA-256.
# Usage and what is inside: README.md next to this file.
set -euo pipefail
shopt -s inherit_errexit

# --- Pinned inputs, with those in common.sh. Changing any of them changes the image version. ---
IMAGE_GIB=4
FS_UUID=6f727461-6d2d-626d-2d62-6173652d3031
BOOTSTRAP_PACKAGES=systemd,systemd-sysv,dbus,udev,kmod,ca-certificates,apt-utils,gnupg
PACKAGES=(
    sudo locales less nano file jq procps util-linux e2fsprogs
    git curl wget rsync python3 build-essential
    openssh-client openssh-sftp-server
    iproute2 iputils-ping iptables nftables dnsutils netcat-openbsd
    docker.io docker-compose-v2
    bubblewrap strace tmux
)

usage() {
    echo "usage: $0 --out <directory> [--rebuild] [--keep-work]" >&2
    exit 2
}

OUT="" REBUILD=0 KEEP_WORK=0
while [ $# -gt 0 ]; do
    case "$1" in
        --out) OUT=${2:-}; shift 2 ;;
        --rebuild) REBUILD=1; shift ;;
        --keep-work) KEEP_WORK=1; shift ;;
        *) usage ;;
    esac
done
[ -n "$OUT" ] || usage
[ "$(id -u)" = 0 ] || { echo "run as root: the build uses debootstrap and chroot" >&2; exit 1; }
for tool in debootstrap zstd curl gcc make python3 sha256sum; do
    command -v "$tool" >/dev/null || { echo "missing build tool: $tool" >&2; exit 1; }
done

HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=images/common.sh
. "$HERE/common.sh"
mkdir -p "$CACHE" "$OUT"
OUT=$(realpath "$OUT")

# Everything the image is made from that lives outside the Ubuntu archive. An image already in
# the output directory that was built from the same inputs is reused unless --rebuild is given.
INPUTS_SHA256=$( (
    cd "$HERE"
    cat build-base.sh common.sh check_base.py clamp-times.py mke2fs.conf | sha256sum
    find rootfs -type f | sort | xargs sha256sum
    find rootfs -type f -perm -u+x | sort
) | sha256sum | cut -d' ' -f1)
if [ "$REBUILD" = 0 ]; then
    for manifest in "$OUT"/*.json; do
        if [ -f "$manifest" ] && grep -q "\"inputs_sha256\": \"$INPUTS_SHA256\"" "$manifest" && [ -f "${manifest%.json}.img.zst" ]; then
            echo "== reusing $(basename "$manifest" .json), built from the same inputs"
            echo "$manifest"
            exit 0
        fi
    done
fi

pinned_mke2fs

# Downloaded packages are kept per snapshot, so only the first build of a snapshot depends on
# the speed of snapshot.ubuntu.com. apt checks every package against the signed index.
DEBS=$CACHE/debs-$APT_SNAPSHOT
mkdir -p "$DEBS"

WORK=$(mktemp -d "$CACHE/build.XXXXXX")
ROOT=$WORK/rootfs
cleanup() {
    set +e
    for m in var/cache/apt/archives dev/pts dev proc sys run; do
        mountpoint -q "$ROOT/$m" && umount -lf "$ROOT/$m"
    done
    [ "$KEEP_WORK" = 1 ] || rm -rf "${WORK:?}"
}
trap cleanup EXIT

echo "== debootstrap $UBUNTU_SUITE from $MIRROR"
debootstrap --variant=minbase --cache-dir="$DEBS" --include="$BOOTSTRAP_PACKAGES" "$UBUNTU_SUITE" "$ROOT" "$MIRROR" >"$WORK/debootstrap.log" 2>&1 \
    || { tail -n 40 "$WORK/debootstrap.log" >&2; exit 1; }

# A /dev of the build's own, with the few devices package scripts use. The host's /dev is not
# bound in: a package's post-install would otherwise change the owners of the host's devices.
mount -t tmpfs -o mode=0755,nosuid tmpfs "$ROOT/dev"
mknod -m 666 "$ROOT/dev/null" c 1 3
mknod -m 666 "$ROOT/dev/zero" c 1 5
mknod -m 666 "$ROOT/dev/full" c 1 7
mknod -m 666 "$ROOT/dev/random" c 1 8
mknod -m 666 "$ROOT/dev/urandom" c 1 9
mknod -m 666 "$ROOT/dev/tty" c 5 0
ln -s /proc/self/fd "$ROOT/dev/fd"
ln -s /proc/self/fd/0 "$ROOT/dev/stdin"
ln -s /proc/self/fd/1 "$ROOT/dev/stdout"
ln -s /proc/self/fd/2 "$ROOT/dev/stderr"
mkdir "$ROOT/dev/pts" "$ROOT/dev/shm"
mount -t devpts -o newinstance,ptmxmode=0666,mode=0620 devpts "$ROOT/dev/pts"
ln -s pts/ptmx "$ROOT/dev/ptmx"
mount -t proc proc "$ROOT/proc"
mount -t sysfs sysfs "$ROOT/sys"
mount -t tmpfs tmpfs "$ROOT/run"
mount --bind "$DEBS" "$ROOT/var/cache/apt/archives"

# During the build apt sees only the snapshot; the finished image points at the live archive.
rm -f "$ROOT/etc/apt/sources.list"
cat >"$ROOT/etc/apt/sources.list.d/build.list" <<EOF
deb $MIRROR $UBUNTU_SUITE main universe
deb $MIRROR $UBUNTU_SUITE-updates main universe
deb $MIRROR $UBUNTU_SUITE-security main universe
EOF
cp /etc/resolv.conf "$ROOT/etc/resolv.conf"
# No service starts inside the chroot.
printf '#!/bin/sh\nexit 101\n' >"$ROOT/usr/sbin/policy-rc.d"
chmod 755 "$ROOT/usr/sbin/policy-rc.d"

echo "== installing packages"
chroot "$ROOT" /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin DEBIAN_FRONTEND=noninteractive \
    LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" PYTHONHASHSEED=0 \
    /bin/bash -euo pipefail -c '
apt-get -o Acquire::Check-Valid-Until=false update -qq
apt-get -y -qq dist-upgrade
apt-get -y -qq install --no-install-recommends "$@"
echo "en_US.UTF-8 UTF-8" >/etc/locale.gen
locale-gen >/dev/null
useradd -m -u 1000 -s /bin/bash developer
usermod -aG sudo,docker developer
systemctl disable apt-daily.timer apt-daily-upgrade.timer e2scrub_all.timer fstrim.timer
systemctl mask systemd-networkd-wait-online.service
systemctl enable docker.socket docker.service
' build "${PACKAGES[@]}" >"$WORK/install.log" 2>&1 || { tail -n 60 "$WORK/install.log" >&2; exit 1; }

for m in var/cache/apt/archives dev/pts dev proc sys run; do umount "$ROOT/$m"; done

echo "== adding Ortam files"
(cd "$HERE/rootfs" && find . -type f | sort) | while read -r f; do
    mode=0644
    [ -x "$HERE/rootfs/$f" ] && mode=0755
    install -D -o 0 -g 0 -m "$mode" "$HERE/rootfs/$f" "$ROOT/$f"
done
chmod 0440 "$ROOT/etc/sudoers.d/developer"
# Started from /usr/lib and not from /etc, which is the user's: `systemctl disable` removes no
# link there.
UNITS=$ROOT/usr/lib/systemd/system
for wanted in sysinit.target.wants/ortam-early multi-user.target.wants/ortam-network multi-user.target.wants/ortam-guest; do
    mkdir -p "$UNITS/${wanted%/*}"
    ln -s "../${wanted#*/}.service" "$UNITS/$wanted.service"
done
# Kernel modules come with the kernel on a separate read-only disk, never from the image.
rm -rf "$ROOT/lib/modules"
mkdir -m 0755 "$ROOT/lib/modules"

echo "== removing build leftovers and host identity"
rm -f "$ROOT/usr/sbin/policy-rc.d" "$ROOT/etc/apt/sources.list.d/build.list" "$ROOT/etc/resolv.conf"
rm -f "$ROOT"/etc/ssh/ssh_host_* "$ROOT/var/lib/dbus/machine-id" "$ROOT/var/lib/systemd/random-seed"
rm -f "$ROOT"/etc/{passwd,group,shadow,gshadow,subuid,subgid}- "$ROOT/etc/.pwd.lock"
rm -f "$ROOT/var/cache/ldconfig/aux-cache" "$ROOT"/var/cache/debconf/*-old "$ROOT"/var/lib/dpkg/*-old
rm -rf "$ROOT"/var/lib/apt/lists/* "$ROOT"/var/cache/apt/* "$ROOT"/tmp/* "$ROOT"/run/*
find "$ROOT/var/log" -type f -delete
# An empty machine-id: each boot gives systemd the Sandbox's id (systemd.machine_id=).
: >"$ROOT/etc/machine-id"
# ortam-guest writes the resolvers there at each boot; a file the user puts here instead stays.
ln -s /run/ortam/resolv.conf "$ROOT/etc/resolv.conf"
# The password-change day is the build day unless pinned.
sed -i -E "s/^([^:]*:[^:]*):[0-9]*:/\1:$((SOURCE_DATE_EPOCH / 86400)):/" "$ROOT/etc/shadow"

chroot "$ROOT" dpkg-query -W -f '${Package} ${Version} ${Architecture}\n' | sort >"$WORK/packages"

echo "== checking the base image contract"
python3 "$HERE/check_base.py" "$ROOT"

# Files the build wrote carry the build time; clamp every timestamp to the snapshot's.
python3 "$HERE/clamp-times.py" "$ROOT" "$SOURCE_DATE_EPOCH"

echo "== making the filesystem"
IMG=$WORK/base.img
MKE2FS_CONFIG=$HERE/mke2fs.conf "$MKE2FS" -q -F -t ext4 -L ortam-root -U "$FS_UUID" \
    -E "hash_seed=$FS_UUID,lazy_itable_init=0,lazy_journal_init=0" -d "$ROOT" "$IMG" "${IMAGE_GIB}G"

SHA256=$(sha256sum "$IMG" | cut -d' ' -f1)
VERSION=ubuntu-$UBUNTU_RELEASE-${SHA256:0:12}
SIZE=$(stat -c %s "$IMG")
ARCHIVE=$VERSION.img.zst
zstd -q -f -10 -T0 "$IMG" -o "$OUT/$ARCHIVE"
cp "$WORK/packages" "$OUT/$VERSION.packages"
cat >"$OUT/$VERSION.json" <<EOF
{
  "kind": "base",
  "contract": 1,
  "version": "$VERSION",
  "sha256": "$SHA256",
  "size_bytes": $SIZE,
  "archive": "$ARCHIVE",
  "archive_bytes": $(stat -c %s "$OUT/$ARCHIVE"),
  "archive_sha256": "$(sha256sum "$OUT/$ARCHIVE" | cut -d' ' -f1)",
  "ubuntu_release": "$UBUNTU_RELEASE",
  "apt_snapshot": "$APT_SNAPSHOT",
  "packages_sha256": "$(sha256sum "$WORK/packages" | cut -d' ' -f1)",
  "inputs_sha256": "$INPUTS_SHA256"
}
EOF
echo "== built $VERSION"
echo "$OUT/$VERSION.json"
