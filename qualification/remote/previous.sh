#!/usr/bin/env bash
# Turns a checkout of the release commit into "the previous build" for item D
# (docs/qualification.md): the workspace version gets the suffix -previous (0.1.0 becomes
# 0.1.0-previous, which sorts before it), Cargo.lock to match, committed on this checkout only.
# The protocol stays: the first release has none before it. Run in the checkout, with cargo on
# PATH: bash previous.sh
set -euo pipefail

[ -z "$(git status --porcelain)" ] || { echo "previous: the checkout has changes" >&2; exit 1; }
cur=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\([0-9.]*\)"$/\1/p' Cargo.toml)
[ -n "$cur" ] || { echo "previous: no plain workspace version in Cargo.toml" >&2; exit 1; }
prev="$cur-previous"
sed "/^\[workspace.package\]/,/^\[/s/^version = \"$cur\"$/version = \"$prev\"/" Cargo.toml >Cargo.toml.prev
mv Cargo.toml.prev Cargo.toml
# The release's toolchain, which build-release.sh installed for the release built before this.
cargo "+$(sed -n 's/^RUST_TOOLCHAIN=//p' deploy/host-prepare.sh)" update --workspace --offline --quiet
# grep without -q reads to the end, so no stage of the pipeline is cut short.
if git diff -U0 Cargo.lock | grep '^[-+][^-+]' | grep -v "^[-+]version = \"\($cur\|$prev\)\"$" >/dev/null; then
    echo "previous: Cargo.lock changed more than the workspace's versions" >&2
    exit 1
fi
[ "$(git diff --name-only | sort | tr '\n' ' ')" = "Cargo.lock Cargo.toml " ] ||
    { echo "previous: unexpected changes: $(git diff --name-only | tr '\n' ' ')" >&2; exit 1; }
git -c user.name=qualification -c user.email=qualification@localhost commit -qam "The previous build for the upgrade qualification: $prev"
echo "$prev"
