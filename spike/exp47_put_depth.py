"""exp47 item 4: how fast one upload moves its bytes when its objects are larger and fewer of them
are on their way at once.

A save uploads a pack's objects with a fixed number of PUTs at a time. Objects of 32 chunks hold
four times the bytes of objects of 8; holding as many of them in memory costs four times the
memory, holding a quarter as many keeps the bytes in flight but uses fewer connections. This
measures the time to upload the same bytes as objects of 8 MiB with 8 at once (today), and as
objects of 32 MiB with 2, 4 and 8 at once, against one store, each layout --repeats times in
turn. Bodies are random (the store does not compress); create-only PUTs as a node sends them.

  sudo bash -c 'set -a; . <the env file of the test keys>; set +a; \\
      python3 spike/exp47_put_depth.py --bucket-prefix <bucket prefix> --out depth.json'

Keys from the environment only (ORTAM_S3_*), never printed. With --bucket-prefix a fresh bucket
<prefix>-<random6> is made and, with everything in it, deleted at the end; the receipt has when,
and how long until it is gone. With --bucket an existing bucket is used and kept: every key of
the run is under exp47-depth/<random run id>/, and only that prefix is deleted and listed again
to show nothing is left. A cleanup that leaves keys fails the run after the receipt is written.
"""

import argparse
import concurrent.futures
import json
import os
import statistics
import sys
import time
import traceback
import uuid

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

MIB = 1024 * 1024


def client(parallel):
    return boto3.client(
        "s3", endpoint_url=os.environ["ORTAM_S3_ENDPOINT"], region_name=os.environ.get("ORTAM_S3_REGION", "us-east-1"),
        aws_access_key_id=os.environ["ORTAM_S3_ACCESS_KEY"], aws_secret_access_key=os.environ["ORTAM_S3_SECRET_KEY"],
        config=Config(signature_version="s3v4", s3={"addressing_style": "path"},
                      max_pool_connections=parallel, retries={"max_attempts": 3}),
    )


def create_only(request, **_):
    request.headers["If-None-Match"] = "*"


def peak_rss_reset():
    # Linux: writing 5 to clear_refs resets the process's peak resident size (VmHWM).
    try:
        with open("/proc/self/clear_refs", "w") as f:
            f.write("5")
    except OSError:
        pass


def peak_rss_mib():
    try:
        for line in open("/proc/self/status"):
            if line.startswith("VmHWM:"):
                return round(int(line.split()[1]) / 1024, 1)
    except OSError:
        pass
    return None


def one_upload(cli, bucket, prefix, total_mib, object_mib, at_once, block):
    count = total_mib // object_mib
    size = object_mib * MIB

    def put(i):
        body = block[:size - 16] + os.urandom(16)
        began = time.monotonic()
        r = cli.put_object(Bucket=bucket, Key=f"{prefix}{i:06d}", Body=body)
        done = time.monotonic()
        return done - began, done, r.get("ResponseMetadata", {}).get("RetryAttempts", 0)

    peak_rss_reset()
    began = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(at_once) as pool:
        puts = list(pool.map(put, range(count)))
    secs = time.monotonic() - began
    took = sorted(t for t, _, _ in puts)
    ends = sorted(d for _, d, _ in puts)
    # The tail: from the end of the PUT that let the last one start (all `at_once` still busy) to
    # the end of the last one.
    tail = ends[-1] - ends[max(0, count - at_once - 1)] if count > at_once else ends[-1] - began
    q = lambda p: round(took[min(len(took) - 1, int(p * len(took)))], 3)
    return {"objects": count, "mib": count * object_mib, "secs": round(secs, 3),
            "mib_per_sec": round(count * object_mib / secs, 1),
            "put_secs": {"p50": q(0.5), "p90": q(0.9), "p99": q(0.99), "max": round(took[-1], 3)},
            "mib_per_sec_per_stream_p50": round(object_mib / q(0.5), 1), "tail_secs": round(tail, 3),
            "peak_rss_mib": peak_rss_mib(), "retries": sum(r for _, _, r in puts)}


def clean_prefix(cli, bucket, prefix):
    # Deletes every key under prefix and lists it again until a listing shows none, for up to a
    # minute (a store whose listing lags its deletes). Every batch is sent; then a key an answer
    # names as not deleted, or one still listed, fails the cleanup.
    errors, passes, deadline = {}, 0, time.monotonic() + 60
    while True:
        if passes > 1:
            time.sleep(2)
        left = sorted(o["Key"] for p in cli.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
                      for o in p.get("Contents", []))
        if not left and not errors:
            return
        if errors or time.monotonic() > deadline:
            raise RuntimeError(f"cleanup of {bucket}/{prefix}: {len(left)} keys still listed; DeleteObjects failed on "
                               f"{len(errors)} keys, codes {sorted(set(errors.values()))}, e.g. {sorted(errors)[:3]}")
        for i in range(0, len(left), 200):
            r = cli.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in left[i:i + 200]], "Quiet": True})
            errors.update({e.get("Key", ""): e.get("Code", "") for e in r.get("Errors", [])})
        passes += 1


def layouts_of(ap, args):
    # Each layout is <object MiB>x<PUTs at once>; its upload must be a whole number of objects, at
    # least one, so that the bytes timed are the bytes asked for.
    layouts = []
    for l in args.layouts.split(","):
        try:
            m, n = (int(x) for x in l.split("x"))
        except ValueError:
            ap.error(f"layout {l!r} is not <object MiB>x<PUTs at once>")
        if m < 1 or n < 1:
            ap.error(f"layout {l!r}: object MiB and PUTs at once must be at least 1")
        # At least --total-mib, and at least --objects-per-stream objects for each PUT at once.
        total = max(args.total_mib, args.objects_per_stream * n * m)
        if total < m or total % m:
            ap.error(f"layout {l!r}: {total} MiB is not a whole number of {m} MiB objects, at least one")
        layouts.append((m, n, total))
    return layouts


def main():
    ap = argparse.ArgumentParser()
    where = ap.add_mutually_exclusive_group(required=True)
    where.add_argument("--bucket-prefix", help="make a fresh bucket <prefix>-<random6>, deleted at the end")
    where.add_argument("--bucket", help="use this existing bucket and leave it; only this run's keys are deleted")
    ap.add_argument("--total-mib", type=int, default=512)
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--objects-per-stream", type=int, default=64)
    ap.add_argument("--layouts", default="8x8,32x2,32x4,32x8", help="object MiB x PUTs at once, comma-separated")
    ap.add_argument("--label", default="")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    if args.repeats < 1 or args.total_mib < 1 or args.objects_per_stream < 0:
        ap.error("--repeats and --total-mib must be at least 1, --objects-per-stream at least 0")
    layouts = layouts_of(ap, args)
    own_bucket = args.bucket is None
    bucket = f"{args.bucket_prefix}-{os.urandom(3).hex()}" if own_bucket else args.bucket
    run = f"exp47-depth/{uuid.uuid4().hex}/"
    cli = client(max(n for _, n, _ in layouts))
    cli.meta.events.register("before-sign.s3.PutObject", create_only)
    stamp = lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    created, cleanup_errors = None, []
    block = os.urandom(max(m for m, _, _ in layouts) * MIB)
    runs = {f"{m} MiB x {n} at once": [] for m, n, _ in layouts}
    try:
        if own_bucket:
            created = stamp()
            try:
                cli.create_bucket(Bucket=bucket)
            except ClientError:
                created = None  # refused: there is no bucket to delete
                raise
            found = 0
            for _ in range(120):
                try:
                    cli.head_bucket(Bucket=bucket)
                    found += 1
                    if found == 3:
                        break
                except ClientError:
                    found = 0
                time.sleep(1)
        for r in range(args.repeats):
            for m, n, total in layouts:
                prefix = f"{run}{r}-{m}-{n}/"
                runs[f"{m} MiB x {n} at once"].append(one_upload(cli, bucket, prefix, total, m, n, block))
                # Keys this leaves are under their own prefix; the cleanup at the end tries them again.
                try:
                    clean_prefix(cli, bucket, prefix)
                except Exception as e:
                    traceback.print_exc()
                    cleanup_errors.append(f"{type(e).__name__}: {e}")
    except BaseException:
        traceback.print_exc()
        raise
    finally:
        deleted, gone = None, None
        try:
            deadline = time.monotonic() + 60
            while own_bucket and created:
                try:
                    clean_prefix(cli, bucket, "")
                    cli.delete_bucket(Bucket=bucket)
                    deleted = stamp()
                    break
                except ClientError as e:
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(2)
            if not own_bucket:
                clean_prefix(cli, bucket, run)
            began = time.monotonic()
            while deleted and time.monotonic() - began < 60:
                listed = any(b["Name"] == bucket for b in cli.list_buckets().get("Buckets", []))
                try:
                    cli.head_bucket(Bucket=bucket)
                    head = 200
                except ClientError as e:
                    head = e.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
                if not listed and head == 404:
                    gone = round(time.monotonic() - began, 1)
                    break
                time.sleep(1)
        except Exception as e:
            traceback.print_exc()
            cleanup_errors.append(f"{type(e).__name__}: {e}")
    cleanup_error = "; ".join(cleanup_errors) or None
    summary = {k: {"mib_per_sec_median": statistics.median(x["mib_per_sec"] for x in v),
                   "mib_per_sec_mean": round(statistics.mean(x["mib_per_sec"] for x in v), 1),
                   "mib_per_sec_all": [x["mib_per_sec"] for x in v],
                   "per_stream_mib_per_sec_p50": [x["mib_per_sec_per_stream_p50"] for x in v],
                   "tail_secs": [x["tail_secs"] for x in v], "peak_rss_mib": [x["peak_rss_mib"] for x in v],
                   "retries": sum(x["retries"] for x in v)}
               for k, v in runs.items()}
    report = {"experiment": "exp47-put-depth", "label": args.label, "total_mib_per_upload": args.total_mib,
              "objects_per_stream_at_least": args.objects_per_stream, "run_prefix": run,
              "boto3": boto3.__version__, "runs": runs, "summary": summary, "bucket_created_at": created,
              "bucket_deleted_at": deleted, "bucket_gone_secs_after_delete": gone, "cleanup_error": cleanup_error}
    if own_bucket and created and gone is None and not cleanup_error:
        cleanup_error = report["cleanup_error"] = "the bucket was not seen gone within 60 s of its deletion"
    json.dump(report, open(args.out, "w"), indent=2)
    print(json.dumps(summary), "bucket kept" if not own_bucket else "gone" if gone is not None else "NOT GONE")
    if cleanup_error:
        sys.exit(f"CLEANUP FAILED: {cleanup_error}")


if __name__ == "__main__":
    main()
