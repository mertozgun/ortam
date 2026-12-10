#!/usr/bin/env bash
# Builds a release: target/ortam-<commit>-x86_64-linux.tar.gz, which holds the binaries, the
# setup and doctor scripts, the unit files, the image build and the documentation their
# messages point to (without the receipts of docs/evidence). Copy it to each server and run setup from it (docs/operations/install.md).
#
#   deploy/build-release.sh
#
# Run as a normal user on Ubuntu 24.04 x86-64 with rustup, build-essential and pkg-config, in
# a checkout without uncommitted changes. It builds with the pinned Rust toolchain, the one
# the bare-metal runs use, and Cargo.lock as committed.
set -euo pipefail
shopt -s inherit_errexit

ROOT=$(cd "$(dirname "$0")/.." && pwd -P)
cd "$ROOT"
die() { echo "build-release: $*" >&2; exit 1; }

# The toolchain is pinned once, in host-prepare.sh, for the lab hosts and for releases.
RUST_TOOLCHAIN=$(sed -n 's/^RUST_TOOLCHAIN=//p' deploy/host-prepare.sh)
[ -n "$RUST_TOOLCHAIN" ] || die "no RUST_TOOLCHAIN in deploy/host-prepare.sh"
[ "$(uname -sm)" = "Linux x86_64" ] || die "build on Linux x86-64: the binaries run on the servers"
command -v rustup >/dev/null || die "rustup is missing: install it from https://rustup.rs, then run this again"
[ -z "$(git status --porcelain)" ] || die "the checkout has uncommitted changes: a release is built from a commit"

COMMIT=$(git rev-parse HEAD)
NAME=ortam-${COMMIT:0:12}-x86_64-linux
STAGE=target/$NAME
BINARIES=(ortam-control ortam-node ortam-ssh ortam)

# ortam-guest runs in Sandboxes of every base image, so it is statically linked (ADR 0023).
GUEST_TARGET=$(sed -n 's/^GUEST_TARGET=//p' deploy/host-prepare.sh)
[ -n "$GUEST_TARGET" ] || die "no GUEST_TARGET in deploy/host-prepare.sh"
rustup toolchain install --profile minimal "$RUST_TOOLCHAIN" >/dev/null
rustup target add --toolchain "$RUST_TOOLCHAIN" "$GUEST_TARGET" >/dev/null
# The paths of this checkout and of Cargo's downloads are written into the binaries as fixed
# names, so the same commit gives the same binaries wherever it is checked out.
CARGO_DIR=$(realpath "${CARGO_HOME:-$HOME/.cargo}")
# RUSTFLAGS and CFLAGS are split at spaces.
case "$ROOT$CARGO_DIR" in *[[:space:]]*) die "build from a path without spaces (here: $ROOT, $CARGO_DIR)" ;; esac
# Cargo reads its downloads under this path, so the prefix below matches; nothing replaces
# RUSTFLAGS.
export CARGO_HOME=$CARGO_DIR CARGO_TARGET_DIR=$ROOT/target
unset CARGO_ENCODED_RUSTFLAGS
export RUSTFLAGS="--remap-path-prefix=$ROOT=/ortam --remap-path-prefix=$CARGO_DIR=/cargo" \
    CFLAGS="-ffile-prefix-map=$ROOT=/ortam -ffile-prefix-map=$CARGO_DIR=/cargo"
cargo "+$RUST_TOOLCHAIN" build --release --locked --workspace --exclude ortam-guest
cargo "+$RUST_TOOLCHAIN" build --release --locked -p ortam-guest --target "$GUEST_TARGET"
# ortam-resume must not depend on the host's C library either: it runs when nothing else does.
cargo "+$RUST_TOOLCHAIN" build --release --locked -p ortam-capture --bin ortam-resume --target "$GUEST_TARGET"

# The tarball too is the same for the same commit: fixed modes, order and times.
umask 022
export LC_ALL=C
rm -rf "${STAGE:?}" "$STAGE.tar.gz"
mkdir -p "$STAGE/bin"
git -c tar.umask=0022 archive HEAD deploy docs ':(exclude)docs/evidence' images LICENSE NOTICE README.md | tar -x --no-same-permissions -C "$STAGE"
for binary in "${BINARIES[@]}"; do install -m 0755 "target/release/$binary" "$STAGE/bin/$binary"; done
install -m 0755 "target/$GUEST_TARGET/release/ortam-guest" "$STAGE/bin/ortam-guest"
install -m 0755 "target/$GUEST_TARGET/release/ortam-resume" "$STAGE/bin/ortam-resume"
echo "$COMMIT" >"$STAGE/VERSION"
(cd "$STAGE" && find bin deploy images -type f -print0 | sort -z | xargs -0 sha256sum >SHA256SUMS)
COMMIT_TIME=$(git log -1 --format=%ct)
tar -C target -c --owner=0 --group=0 --numeric-owner --mode=u+rwX,go=rX,a-s --sort=name --mtime="@$COMMIT_TIME" "$NAME" |
    gzip -n -9 >"$STAGE.tar.gz"
rm -rf "${STAGE:?}"
echo "$ROOT/$STAGE.tar.gz"
sha256sum "$STAGE.tar.gz"
