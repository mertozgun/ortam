"""exp47 item 1: how fast a store deletes pack objects of realistic sizes, one request at a time
and with DeleteObjects of 100, 250, 500 and 1,000 keys.

Garbage collection deletes the objects of unused packs. Today it sends one DELETE at a time; the
design replaces that by DeleteObjects. Its batch size must stay well inside Control's 60 s
request timeout on every qualified store, and its rate decides how many heavy writers GC keeps
up with. exp47_list_probe.py measured DeleteObjects only on small objects (17 B and 4 KiB) and
once with 1,000 keys; this measures it on objects of the sizes real packs have.

Object sizes: a pack object holds 8 sealed chunks of 1 MiB slots; real disk content compresses
2.5 to 3.8 to 1 (ADR 0024), so most objects are 2 to 3.5 MB, the largest (data that does not
compress) 8 MiB + 128 B, the smallest a few chunks of zeros. Sizes are drawn from that mix, the
bytes random (the store does not compress).

Each round uploads its objects (16 at a time, create-only), then deletes them: one round deletes
50 objects one DELETE at a time in sequence, the others one DeleteObjects each of 100, 250, 500
and 1,000 keys, each repeated --repeats times. A listing after each delete must show none of the
deleted keys, and every key sent must come back as deleted. Every SDK request's retries are
counted, bucket creation and cleanup apart.

  sudo bash -c 'set -a; . <the env file of the test keys>; set +a; \\
      python3 spike/exp47_delete_sweep.py --bucket-prefix <bucket prefix> --out sweep.json'

The endpoint, region and keys come from the environment only (ORTAM_S3_ENDPOINT,
ORTAM_S3_REGION, ORTAM_S3_ACCESS_KEY, ORTAM_S3_SECRET_KEY), never from the command line, and are
never printed. With --bucket-prefix a fresh bucket <prefix>-<random6> is made at the start and,
with everything in it, removed at the end; the receipt has when, and how long until the bucket is
gone. With --bucket an existing bucket is used and kept: every key of the run is under
exp47-sweep/<random run id>/, and only that prefix is deleted and listed again to show nothing is
left. A cleanup that leaves keys fails the run after the receipt is written.
"""

import argparse
import concurrent.futures
import json
import os
import random
import statistics
import sys
import time
import traceback
import uuid

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

MIB = 1024 * 1024
# (size in bytes, weight): mostly compressed real content, some raw, a few nearly empty.
SIZE_MIX = [(int(2.0 * MIB), 3), (int(2.8 * MIB), 4), (int(3.5 * MIB), 2), (8 * MIB + 128, 1), (4096, 1)]
BATCHES = [100, 250, 500, 1000]


def client(parallel):
    return boto3.client(
        "s3", endpoint_url=os.environ["ORTAM_S3_ENDPOINT"], region_name=os.environ.get("ORTAM_S3_REGION", "us-east-1"),
        aws_access_key_id=os.environ["ORTAM_S3_ACCESS_KEY"], aws_secret_access_key=os.environ["ORTAM_S3_SECRET_KEY"],
        config=Config(signature_version="s3v4", s3={"addressing_style": "path"},
                      max_pool_connections=parallel, retries={"max_attempts": 3}),
    )


def create_only(request, **_):
    request.headers["If-None-Match"] = "*"


def retries(response):
    return response.get("ResponseMetadata", {}).get("RetryAttempts", 0)


def upload(cli, bucket, prefix, count, parallel):
    sizes = random.choices([s for s, _ in SIZE_MIX], weights=[w for _, w in SIZE_MIX], k=count)
    keys = [f"{prefix}{i:06d}" for i in range(count)]
    block = os.urandom(8 * MIB + 128)

    def put(i):
        # Random bytes per object: a random offset into one random block, then a unique tail.
        off = random.randrange(0, len(block) - sizes[i] + 1)
        body = block[off:off + sizes[i] - 16] + os.urandom(16)
        return retries(cli.put_object(Bucket=bucket, Key=keys[i], Body=body))

    with concurrent.futures.ThreadPoolExecutor(parallel) as pool:
        tried = sum(pool.map(put, range(count)))
    return keys, sum(sizes), tried


def listed_keys(cli, bucket, prefix):
    found, token, tried = set(), None, 0
    while True:
        kw = {"Bucket": bucket, "Prefix": prefix}
        if token:
            kw["ContinuationToken"] = token
        page = cli.list_objects_v2(**kw)
        tried += retries(page)
        found |= {o["Key"] for o in page.get("Contents", [])}
        if not page.get("IsTruncated"):
            return found, tried
        token = page["NextContinuationToken"]


def delete_serially(cli, bucket, keys):
    secs, tried = [], 0
    for k in keys:
        began = time.monotonic()
        tried += retries(cli.delete_object(Bucket=bucket, Key=k))
        secs.append(time.monotonic() - began)
    return {"keys": len(keys), "total_secs": round(sum(secs), 4), "mean_secs": round(statistics.mean(secs), 4),
            "max_secs": round(max(secs), 4), "per_sec": round(len(keys) / sum(secs), 1), "retries": tried}


def delete_one_request(cli, bucket, keys):
    began = time.monotonic()
    r = cli.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in keys], "Quiet": False})
    secs = time.monotonic() - began
    deleted = {d["Key"] for d in r.get("Deleted", [])}
    codes = sorted({e.get("Code", "") for e in r.get("Errors", [])})
    return {"keys": len(keys), "secs": round(secs, 4), "keys_per_sec": round(len(keys) / secs, 1),
            "keys_not_reported": len(set(keys) - deleted), "errors": len(r.get("Errors", [])), "error_codes": codes,
            "retries": retries(r)}


def round_(cli, args, name, count, how):
    prefix = f"{args.run}{name}/"
    keys, total_bytes, put_retries = upload(cli, args.bucket, prefix, count, args.parallel)
    result = how(cli, args.bucket, keys)
    left, list_retries = listed_keys(cli, args.bucket, prefix)
    result.update({"object_bytes": total_bytes, "put_retries": put_retries, "list_retries": list_retries,
                   "listed_after": len(left & set(keys))})
    return result


def bucket_gone(cli, bucket):
    if any(b["Name"] == bucket for b in cli.list_buckets().get("Buckets", [])):
        return False
    try:
        cli.head_bucket(Bucket=bucket)
        return False
    except ClientError as e:
        if e.response.get("ResponseMetadata", {}).get("HTTPStatusCode") == 404:
            return True
        raise


def clean_prefix(cli, bucket, prefix):
    # Deletes every key under prefix and lists it again until a listing shows none, for up to a
    # minute (a store whose listing lags its deletes). Every batch is sent; then a key an answer
    # names as not deleted, or one still listed, fails the cleanup.
    errors, passes, deadline = {}, 0, time.monotonic() + 60
    while True:
        if passes > 1:
            time.sleep(2)
        left = sorted(listed_keys(cli, bucket, prefix)[0])
        if not left and not errors:
            return
        if errors or time.monotonic() > deadline:
            raise RuntimeError(f"cleanup of {bucket}/{prefix}: {len(left)} keys still listed; DeleteObjects failed on "
                               f"{len(errors)} keys, codes {sorted(set(errors.values()))}, e.g. {sorted(errors)[:3]}")
        for i in range(0, len(left), 500):
            r = cli.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in left[i:i + 500]], "Quiet": True})
            errors.update({e.get("Key", ""): e.get("Code", "") for e in r.get("Errors", [])})
        passes += 1


def empty_and_delete(cli, bucket):
    deadline = time.monotonic() + 60
    while True:
        clean_prefix(cli, bucket, "")
        try:
            cli.delete_bucket(Bucket=bucket)
            return
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") != "BucketNotEmpty" or time.monotonic() > deadline:
                raise
            time.sleep(2)


def main():
    ap = argparse.ArgumentParser()
    where = ap.add_mutually_exclusive_group(required=True)
    where.add_argument("--bucket-prefix", help="make a fresh bucket <prefix>-<random6>, deleted at the end")
    where.add_argument("--bucket", help="use this existing bucket and leave it; only this run's keys are deleted")
    ap.add_argument("--repeats", type=int, default=2)
    ap.add_argument("--parallel", type=int, default=16)
    ap.add_argument("--label", default="")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    if args.repeats < 1 or args.parallel < 1:
        ap.error("--repeats and --parallel must be at least 1")
    own_bucket = args.bucket is None
    if own_bucket:
        args.bucket = f"{args.bucket_prefix}-{os.urandom(3).hex()}"
    args.run = f"exp47-sweep/{uuid.uuid4().hex}/"
    cli = client(args.parallel)
    cli.meta.events.register("before-sign.s3.PutObject", create_only)
    stamp = lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    created_at = None
    try:
        if own_bucket:
            created_at = stamp()
            try:
                cli.create_bucket(Bucket=args.bucket)
            except ClientError:
                created_at = None  # refused: there is no bucket to delete
                raise
            # A new bucket can answer NoSuchBucket for a moment (seen on Hetzner): wait until it is there.
            for _ in range(60):
                try:
                    cli.head_bucket(Bucket=args.bucket)
                    break
                except ClientError:
                    time.sleep(1)
        serial = [round_(cli, args, f"serial-{r}", 50, delete_serially) for r in range(args.repeats)]
        batched = {str(n): [round_(cli, args, f"batch{n}-{r}", n, delete_one_request) for r in range(args.repeats)]
                   for n in BATCHES}
        report = {
            "experiment": "exp47-delete-sweep", "label": args.label, "bucket": args.bucket, "run_prefix": args.run,
            "boto3": boto3.__version__,
            "endpoint_host": os.environ["ORTAM_S3_ENDPOINT"].split("//")[-1].split("/")[0],
            "size_mix_bytes_weights": SIZE_MIX, "serial": serial, "batched": batched,
            "summary": {
                "serial_per_sec": round(sum(r["keys"] for r in serial) / sum(r["total_secs"] for r in serial), 1),
                "batched_keys_per_sec": {n: round(sum(r["keys"] for r in rs) / sum(r["secs"] for r in rs), 1)
                                         for n, rs in batched.items()},
                "batched_max_secs": {n: max(r["secs"] for r in rs) for n, rs in batched.items()},
                "keys_not_reported": sum(r["keys_not_reported"] for rs in batched.values() for r in rs),
                "errors": sum(r["errors"] for rs in batched.values() for r in rs),
                "listed_after": sum(r["listed_after"] for r in serial + [r for rs in batched.values() for r in rs]),
                "retries": sum(r["retries"] + r["put_retries"] + r["list_retries"]
                               for r in serial + [r for rs in batched.values() for r in rs]),
            },
        }
    except BaseException:
        traceback.print_exc()
        raise
    finally:
        deleted_at, gone_after, cleanup_error = None, None, None
        try:
            if own_bucket and created_at:
                empty_and_delete(cli, args.bucket)
                deleted_at = stamp()
                began = time.monotonic()
                while time.monotonic() - began < 60:
                    if bucket_gone(cli, args.bucket):
                        gone_after = round(time.monotonic() - began, 1)
                        break
                    time.sleep(1)
            elif not own_bucket:
                clean_prefix(cli, args.bucket, args.run)
        except Exception as e:
            traceback.print_exc()
            cleanup_error = f"{type(e).__name__}: {e}"
    report.update({"bucket_created_at": created_at, "bucket_deleted_at": deleted_at, "bucket_gone_secs_after_delete": gone_after,
                   "cleanup_error": cleanup_error})
    if own_bucket and created_at and gone_after is None and not cleanup_error:
        cleanup_error = report["cleanup_error"] = "the bucket was not seen gone within 60 s of its deletion"
    json.dump(report, open(args.out, "w"), indent=2)
    print(json.dumps(report["summary"]),
          "bucket kept" if not own_bucket else f"gone after {gone_after} s" if gone_after is not None else "STILL THERE after 60 s")
    if cleanup_error:
        sys.exit(f"CLEANUP FAILED: {cleanup_error}")


if __name__ == "__main__":
    main()
