# shellcheck shell=bash
# What build-base.sh and build-kernel.sh share: the pinned Ubuntu archive snapshot and the pinned
# mke2fs. Sourced, not run. Changing a value here changes the version of both artifacts.

UBUNTU_RELEASE=24.04
UBUNTU_SUITE=noble
# Every package, the kernel's included, comes from this snapshot of the Ubuntu archive.
APT_SNAPSHOT=20261201T000000Z
# Ubuntu 24.04 ships e2fsprogs 1.47.0, which copies each file's change time from the build host.
# 1.47.1 and later take every timestamp and the directory order from the inputs alone.
E2FSPROGS_VERSION=1.47.2
E2FSPROGS_SHA256=08242e64ca0e8194d9c1caad49762b19209a06318199b63ce74ae4ef2d74e63c

CACHE=${ORTAM_IMAGE_CACHE:-/var/cache/ortam-images}
MIRROR=https://snapshot.ubuntu.com/ubuntu/$APT_SNAPSHOT
SOURCE_DATE_EPOCH=$(date -u -d "$(echo "$APT_SNAPSHOT" | sed -E 's/^(....)(..)(..)T(..)(..)(..)Z$/\1-\2-\3 \4:\5:\6/')" +%s)
export SOURCE_DATE_EPOCH LC_ALL=C TZ=UTC
umask 022

# Builds the pinned mke2fs once per host and sets MKE2FS to it.
pinned_mke2fs() {
    MKE2FS=$CACHE/e2fsprogs-$E2FSPROGS_VERSION/misc/mke2fs
    [ -x "$MKE2FS" ] && return
    echo "== building e2fsprogs $E2FSPROGS_VERSION"
    local tarball=$CACHE/e2fsprogs-$E2FSPROGS_VERSION.tar.xz
    curl -fsSL -o "$tarball" \
        "https://mirrors.edge.kernel.org/pub/linux/kernel/people/tytso/e2fsprogs/v$E2FSPROGS_VERSION/e2fsprogs-$E2FSPROGS_VERSION.tar.xz"
    echo "$E2FSPROGS_SHA256  $tarball" | sha256sum -c --quiet
    tar -C "$CACHE" -xf "$tarball"
    (cd "$CACHE/e2fsprogs-$E2FSPROGS_VERSION" && ./configure --quiet >/dev/null && make -j"$(nproc)" >/dev/null 2>&1)
}
