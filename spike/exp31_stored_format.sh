#!/usr/bin/env bash
# exp31 (exp29 in its first receipt): what the stored format (ADR 0024) costs on real disk content. For a lab host, as root.
#
#   exp31_stored_format.sh content <dir>           build <dir>/{base,apt,node,docker,rust,mixed}.img
#   exp31_stored_format.sh chunks <dir>            ratio and CPU time per GiB at levels 0, 1 and 3
#   exp31_stored_format.sh save-restore <dir> <label> <binary>
#       2 and 10 GiB of mixed.img against a local RustFS on this host; the restore goes to a thin
#       volume. <binary> is the example exp31_stored_format, or one with the same arguments built
#       from another commit, to compare.
#
# Each measurement appends JSON lines to <dir>/results.jsonl. Downloads packages, container image
# layers (without a Docker daemon) and node modules. Uses the thin pool ortam_vg/thinpool for one
# volume, sf_target, which it removes. Run it from the repository, after
#   cargo build --release -p ortam-storage --example exp31_stored_format
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CMD="${1:?content, chunks or save-restore}"
DIR="${2:?directory}"
mkdir -p "$DIR"
DIR="$(cd "$DIR" && pwd)"

fill() { # <name> <GiB> <source directories...>
  local name="$1" size="$2" mnt="$DIR/mnt"
  shift 2
  truncate -s "${size}G" "$DIR/$name.img"
  mkfs.ext4 -q -F -O ^has_journal "$DIR/$name.img"
  mkdir -p "$mnt"
  mount -o loop "$DIR/$name.img" "$mnt"
  for src in "$@"; do
    mkdir -p "$mnt/$(basename "$src")"
    cp -a "$src/." "$mnt/$(basename "$src")/"
  done
  umount "$mnt"
}

in_root() { # <upper> <lower> <command>: runs a command in an overlay of an Ubuntu root
  local upper="$1" lower="$2" mnt="$DIR/mnt"
  mkdir -p "$upper" "$upper.work" "$mnt"
  mount -t overlay overlay -o "lowerdir=$lower,upperdir=$upper,workdir=$upper.work" "$mnt"
  mount -t proc proc "$mnt/proc"
  cp /etc/resolv.conf "$mnt/etc/resolv.conf"
  chroot "$mnt" sh -c "$3" >"$upper.log" 2>&1
  umount "$mnt/proc" "$mnt"
}

pull() { # <image> <tag> <dir>: unpacks the layers of a Docker Hub image
  python3 -I - "$@" <<'EOF'
import json, os, subprocess, sys, urllib.request
image, tag, out = sys.argv[1:]
repo = f"library/{image}"
auth = f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull"
token = json.load(urllib.request.urlopen(auth))["token"]
base = f"https://registry-1.docker.io/v2/{repo}"
# The blobs are redirected to a store that refuses the registry's token.
class Plain(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return urllib.request.Request(newurl)
opener = urllib.request.build_opener(Plain)
def get(path, accept="*/*"):
    return opener.open(urllib.request.Request(f"{base}/{path}", headers={"Authorization": f"Bearer {token}", "Accept": accept}))
index = json.load(get(f"manifests/{tag}", "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json"))
digest = next(m["digest"] for m in index["manifests"] if m["platform"]["architecture"] == "amd64")
manifest = json.load(get(f"manifests/{digest}", "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"))
for i, layer in enumerate(manifest["layers"]):
    target = os.path.join(out, f"layer{i}")
    os.makedirs(target, exist_ok=True)
    tar = subprocess.Popen(["tar", "-xz", "-C", target], stdin=subprocess.PIPE)
    with get(f"blobs/{layer['digest']}") as blob:
        while data := blob.read(1 << 20):
            tar.stdin.write(data)
    tar.stdin.close()
    tar.wait()
EOF
}

content() {
  debootstrap --variant=minbase noble "$DIR/base" http://archive.ubuntu.com/ubuntu >/dev/null
  in_root "$DIR/apt" "$DIR/base" "echo 'deb http://archive.ubuntu.com/ubuntu noble main universe' > /etc/apt/sources.list &&
    apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -yq --no-install-recommends build-essential \
    git python3 python3-pip curl ca-certificates nodejs npm postgresql postgresql-contrib golang clang"
  in_root "$DIR/node" "$DIR/apt:$DIR/base" "mkdir -p /home/app && cd /home/app && npm init -y >/dev/null &&
    npm install --no-audit --no-fund next react react-dom typescript eslint webpack vite jest @babel/core @mui/material \
    tailwindcss playwright-core aws-sdk"
  for image in node:22 python:3.12 postgres:17 redis:7; do
    pull "${image%%:*}" "${image##*:}" "$DIR/docker/${image%%:*}"
  done
  mkdir -p "$DIR/rust"
  cp -a "$REPO/." "$DIR/rust/"
  (cd "$DIR/rust" && cargo build --workspace)
  for name in base apt node docker rust; do
    fill "$name" 12 "$DIR/$name"
  done
  fill mixed 20 "$DIR/base" "$DIR/apt" "$DIR/node" "$DIR/docker" "$DIR/rust"
}

chunks() {
  for name in base apt node docker rust mixed; do
    "$REPO/target/release/examples/exp31_stored_format" chunks "$DIR/$name.img" 0,1,3 | tee -a "$DIR/results.jsonl"
  done
}

save_restore() { # <label> <binary>
  local label="$1" binary="$2" port=9100 rustfs_pid
  export CTRL_ENDPOINT="http://127.0.0.1:$port" CTRL_REGION=us-east-1
  CTRL_ACCESS_KEY="sf$(openssl rand -hex 8)"
  CTRL_SECRET_KEY="$(openssl rand -hex 24)"
  export CTRL_ACCESS_KEY CTRL_SECRET_KEY
  local store
  store="$(mktemp -d "$DIR/rustfs.XXXXXX")"
  RUSTFS_ACCESS_KEY="$CTRL_ACCESS_KEY" RUSTFS_SECRET_KEY="$CTRL_SECRET_KEY" RUSTFS_ADDRESS="127.0.0.1:$port" \
    /srv/ortam-spike/bin/rustfs "$store" >"$DIR/rustfs.log" 2>&1 &
  rustfs_pid=$!
  # shellcheck disable=SC2064
  trap "kill $rustfs_pid; wait $rustfs_pid 2>/dev/null || true" EXIT
  for _ in $(seq 1 100); do
    curl -s -o /dev/null "$CTRL_ENDPOINT/" && break
    sleep 0.2
  done
  python3 -I - <<'EOF'
import os, boto3
from botocore.config import Config
boto3.client("s3", endpoint_url=os.environ["CTRL_ENDPOINT"], region_name="us-east-1",
             aws_access_key_id=os.environ["CTRL_ACCESS_KEY"], aws_secret_access_key=os.environ["CTRL_SECRET_KEY"],
             config=Config(signature_version="s3v4", s3={"addressing_style": "path"})).create_bucket(Bucket="bench")
EOF
  for mib in 2048 10240; do
    for run in 1 2; do
      lvcreate -qq -V 20G -T ortam_vg/thinpool -n sf_target
      echo 3 >/proc/sys/vm/drop_caches
      "$binary" save-restore bench "$DIR/mixed.img" "$mib" /dev/ortam_vg/sf_target |
        sed "s/^{/{\"build\":\"$label\",\"run\":$run,/" | tee -a "$DIR/results.jsonl"
      lvremove -fq ortam_vg/sf_target
    done
  done
}

case "$CMD" in
  content) content ;;
  chunks) chunks ;;
  save-restore) save_restore "${3:?label}" "${4:?binary}" ;;
  *) echo "unknown: $CMD" >&2; exit 2 ;;
esac
