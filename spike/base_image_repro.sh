#!/usr/bin/env bash
# Builds the base image twice from scratch (--rebuild, separate output directories) and prints a
# JSON receipt saying whether the two images, archives and package lists are identical.
# Run as root on the bare-metal server:
#   spike/base_image_repro.sh <git commit> > docs/evidence/base-image-repro-<sha7>.json
set -euo pipefail
COMMIT=${1:?usage: base_image_repro.sh <git commit>}
REPO=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d /var/cache/ortam-images/repro.XXXXXX)
trap 'rm -rf "${WORK:?}"' EXIT

build() {
    local start=$SECONDS
    "$REPO/images/build-base.sh" --out "$WORK/$1" --rebuild >"$WORK/$1.log"
    echo $((SECONDS - start)) >"$WORK/$1.seconds"
}
build first
build second

sum() { sha256sum "$1" | cut -d' ' -f1; }
manifest=$(ls "$WORK"/first/*.json)
name=$(basename "$manifest" .json)
same() { [ "$(sum "$WORK/first/$name.$1")" = "$(sum "$WORK/second/$name.$1")" ] && echo true || echo false; }
cat <<EOF
{
  "experiment": "base_image_repro",
  "git_commit": "$COMMIT",
  "host_kernel": "$(uname -r)",
  "first_build_s": $(cat "$WORK/first.seconds"),
  "second_build_s": $(cat "$WORK/second.seconds"),
  "manifests_identical": $(same json),
  "archives_identical": $(same img.zst),
  "package_lists_identical": $(same packages),
  "archive_sha256": "$(sum "$WORK/first/$name.img.zst")",
  "manifest": $(cat "$manifest")
}
EOF
