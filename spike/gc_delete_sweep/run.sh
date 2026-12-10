#!/usr/bin/env bash
# Times SigV4S3Store::delete_batch (DeleteObjects of 250 keys) against one store, with 1, 2 and 4
# requests in flight, then sends the first 250 keys again once gone. As root on a lab host, after
# `cargo build --release` in this directory (with the repository's Cargo.lock):
#   flock -o /root/lab.lock run.sh <rustfs|seaweed|hetzner> <keys per round> <rounds per setting>
# RustFS and SeaweedFS (binaries in /srv/exp47-bin) run on loopback with throwaway keys and data
# under /srv/gc, removed after; Hetzner's keys come from /etc/ortam-qual/s3.env and are
# never printed. A bucket named $GC_BUCKET_PREFIX plus random hex is made, removed after and checked
# gone; GC_BUCKET_PREFIX (no default) names the throwaway buckets of the store's account.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
store="$1"; keys="$2"; reps="$3"
export GC_BUCKET_PREFIX="${GC_BUCKET_PREFIX:?set GC_BUCKET_PREFIX, the prefix of throwaway bucket names}"
bin="$here/target/release/gcsweep"
bucket="$GC_BUCKET_PREFIX$(head -c 4 /dev/urandom | od -An -tx1 | tr -d ' \n')"
key="gc$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"; secret="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
case "$store" in
  rustfs)
    mkdir -p /srv/gc/rustfs/data
    RUSTFS_ACCESS_KEY=$key RUSTFS_SECRET_KEY=$secret RUSTFS_ADDRESS=127.0.0.1:9061 RUSTFS_CONSOLE_ENABLE=false \
      /srv/exp47-bin/rustfs /srv/gc/rustfs/data > /srv/gc/rustfs/rustfs.log 2>&1 &
    pid=$!
    export ORTAM_S3_ENDPOINT=http://127.0.0.1:9061 ORTAM_S3_REGION=us-east-1 ORTAM_S3_ACCESS_KEY=$key ORTAM_S3_SECRET_KEY=$secret ;;
  seaweed)
    mkdir -p /srv/gc/seaweed/data
    (umask 077; printf '{"identities":[{"name":"gc","credentials":[{"accessKey":"%s","secretKey":"%s"}],"actions":["Admin","Read","Write","List","Tagging"]}]}' "$key" "$secret" > /srv/gc/seaweed/s3.json)
    /srv/exp47-bin/weed server -dir=/srv/gc/seaweed/data -ip=127.0.0.1 -ip.bind=127.0.0.1 -master.port=19361 \
      -volume.port=19161 -filer.port=19861 -s3 -s3.port=19061 -s3.config=/srv/gc/seaweed/s3.json > /srv/gc/seaweed/weed.log 2>&1 &
    pid=$!
    export ORTAM_S3_ENDPOINT=http://127.0.0.1:19061 ORTAM_S3_REGION=us-east-1 ORTAM_S3_ACCESS_KEY=$key ORTAM_S3_SECRET_KEY=$secret ;;
  hetzner)
    pid=""
    set -a; . /etc/ortam-qual/s3.env; set +a ;;
esac
# Nothing started here outlives the run: the local store is stopped and its data removed on exit.
cleanup() {
  if [ -n "$pid" ]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    case "$store" in
      rustfs) rm -rf /srv/gc/rustfs ;;
      seaweed) rm -rf /srv/gc/seaweed ;;
    esac
  fi
}
trap cleanup EXIT
for _ in $(seq 60); do python3 "$here/bucket.py" create "$bucket" >/dev/null 2>&1 && break; sleep 1; done
echo "bucket $bucket"
"$bin" "$bucket" "$keys" "$reps" "$store" || echo "sweep failed rc=$?"
python3 "$here/bucket.py" delete "$bucket"
