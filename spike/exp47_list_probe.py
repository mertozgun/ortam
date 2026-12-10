"""exp47 part 2: can one ListObjectsV2 of a pack's prefix stand in for Control's HEAD per object?

Control checks a save's pack today with one LIST of the prefix (no key missing, none extra) and
one HEAD per object (size, and an ETag equal to the MD5 the node reported; else it downloads the
object and compares its SHA-256). A listing returns each object's Size and ETag too. This probe
asks a store, round after round, what that change relies on:

- list-after-write: right after the last create-only PUT of a round returns, does one listing
  show every object (the check already relies on this for missing and extra keys)?
- do the listed Size and ETag equal the HEAD's, and is the ETag the MD5 of the bytes?
- a multipart object's ETag (MD5-N), the case Control falls back to a download for.
- how long a PUT takes by object size, and a listing of the pack against its HEADs.
- how fast objects are deleted one request at a time, in sequence, as garbage collection does
  today, and with DeleteObjects (up to 1,000 keys a request); whether a listing right after each
  still shows a deleted key; what DeleteObjects answers for keys already gone.

Half the objects of a round go up through presigned create-only links with no signed payload, as
a node's do (the headers the links sign are recorded); the listing is made by a second client
with connections of its own. After the HEADs, a few keys are put again with other bytes, by the
SDK and by link: each must be refused (412) and a second listing must still show the first
bytes' Size and ETag. Every SDK request's retries are counted (botocore's RetryAttempts), bucket
creation and cleanup apart; a link PUT is sent again after a transit failure, 429 or 5xx, up to twice, and counted. Keys a listing returns twice are
counted. The TCP connect time to the endpoint is measured first.

  sudo bash -c 'set -a; . <the env file of the test keys>; set +a; \\
      python3 spike/exp47_list_probe.py --bucket-prefix <bucket prefix> --out probe.json'

The endpoint, region and keys come from the environment only (ORTAM_S3_ENDPOINT,
ORTAM_S3_REGION, ORTAM_S3_ACCESS_KEY, ORTAM_S3_SECRET_KEY), never from the command line, and are
never printed. With --bucket-prefix a fresh bucket <prefix>-<random6> is made at the start and,
with everything in it (unfinished multipart uploads too), removed at the end; the receipt has
when, and how long until a listing of buckets and a HEAD of the bucket no longer show it. With
--bucket an existing bucket is used and kept: every key of the run is under exp47-probe/<random
run id>/, and only that prefix is cleaned (its unfinished multipart uploads aborted, its keys
deleted and listed again to show nothing is left). A cleanup that leaves keys fails the run after
the receipt is written.
"""

import argparse
import concurrent.futures
import hashlib
import http.client
import json
import os
import random
import socket
import statistics
import sys
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import uuid

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

# Sizes of a pack object: one sealed chunk compresses to tens of bytes when it is zeros, up to
# 8 x 1 MiB (8,388,736 bytes) for data that does not compress.
SIZES = [17, 4096, 65536, 122880, 1048576, 8388736]


def client(args):
    return boto3.client(
        "s3", endpoint_url=os.environ["ORTAM_S3_ENDPOINT"], region_name=os.environ.get("ORTAM_S3_REGION", "us-east-1"),
        aws_access_key_id=os.environ["ORTAM_S3_ACCESS_KEY"], aws_secret_access_key=os.environ["ORTAM_S3_SECRET_KEY"],
        config=Config(signature_version="s3v4", s3={"addressing_style": "path"},
                      max_pool_connections=args.parallel, retries={"max_attempts": 3}),
    )


def tcp_connect_ms():
    u = urllib.parse.urlparse(os.environ["ORTAM_S3_ENDPOINT"])
    port = u.port or (443 if u.scheme == "https" else 80)
    addr = socket.getaddrinfo(u.hostname, port, proto=socket.IPPROTO_TCP)[0][4]
    ms = []
    for _ in range(20):
        began = time.monotonic()
        socket.create_connection(addr[:2], timeout=5).close()
        ms.append((time.monotonic() - began) * 1000)
        time.sleep(0.2)
    return {"median": round(statistics.median(ms), 2), "min": round(min(ms), 2), "max": round(max(ms), 2),
            "samples": len(ms), "note": "connect only, the address resolved once before"}


def create_only(request, **_):
    # As the node's links do: the PUT may only create (older botocore has no IfNoneMatch).
    request.headers["If-None-Match"] = "*"


def retries(response):
    return response.get("ResponseMetadata", {}).get("RetryAttempts", 0)


def put(cli, bucket, key, body):
    # Returns how long the PUT took, when it returned (monotonic, taken in the worker) and its retries.
    began = time.monotonic()
    r = cli.put_object(Bucket=bucket, Key=key, Body=body)
    done = time.monotonic()
    return done - began, done, retries(r)


def link(cli, bucket, key, size):
    # A presigned PUT link (query-string SigV4, payload not signed) for exactly this length.
    return cli.generate_presigned_url("put_object", Params={"Bucket": bucket, "Key": key, "ContentLength": size}, ExpiresIn=600)


def signed_headers(url):
    return urllib.parse.parse_qs(urllib.parse.urlparse(url).query).get("X-Amz-SignedHeaders", [""])[0]


def link_put(url, body):
    # Sent with If-None-Match: * and the body's length, as a node sends it. Returns the status.
    req = urllib.request.Request(url, data=body, method="PUT", headers={"If-None-Match": "*", "Content-Length": str(len(body))})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def put_by_link(cli, bucket, key, body):
    # A PUT lost in transit or answered 429 or 5xx is sent again, up to two more times, as a node
    # does; 412 on a repeat means an earlier one landed (Control's check decides what is stored).
    url = link(cli, bucket, key, len(body))
    began, tries = time.monotonic(), 0
    while True:
        try:
            status = link_put(url, body)
        except (urllib.error.URLError, http.client.HTTPException, OSError):
            status = None
        if status is not None and (status // 100 == 2 or (status == 412 and tries > 0)):
            break
        if status is not None and status != 429 and status < 500:
            raise RuntimeError(f"link PUT answered {status}")
        if tries == 2:
            raise RuntimeError(f"link PUT failed three times, last {status}")
        tries += 1
        time.sleep(0.5 * tries)
    done = time.monotonic()
    return done - began, done, tries


def replay_status(cli, bucket, key, body, by_link):
    # A second PUT of a key that exists, with other bytes: the status the store answers, and the
    # SDK's retries (a link is sent once).
    if by_link:
        return link_put(link(cli, bucket, key, len(body)), body), 0
    try:
        return 200, retries(cli.put_object(Bucket=bucket, Key=key, Body=body))
    except ClientError as e:
        return e.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0), retries(e.response)


def list_prefix(cli, bucket, prefix):
    found, token, requests, retried, twice = {}, None, 0, 0, 0
    while True:
        kw = {"Bucket": bucket, "Prefix": prefix}
        if token:
            kw["ContinuationToken"] = token
        page = cli.list_objects_v2(**kw)
        requests += 1
        retried += retries(page)
        for o in page.get("Contents", []):
            twice += o["Key"] in found
            found[o["Key"]] = (o["Size"], o["ETag"].strip('"'))
        if not page.get("IsTruncated"):
            return found, {"requests": requests, "retries": retried, "keys_listed_twice": twice}
        token = page["NextContinuationToken"]


def delete_serially(cli, bucket, keys):
    # As gc_pass does: one DELETE at a time, each waiting for the one before.
    secs, retried = [], 0
    for k in keys:
        began = time.monotonic()
        retried += retries(cli.delete_object(Bucket=bucket, Key=k))
        secs.append(time.monotonic() - began)
    return {"keys": len(keys), "total_secs": round(sum(secs), 4), "median_secs": round(statistics.median(secs), 4),
            "mean_secs": round(statistics.mean(secs), 4), "max_secs": round(max(secs), 4),
            "per_sec": round(len(keys) / sum(secs), 1), "retries": retried}


def delete_batched(cli, bucket, keys):
    # DeleteObjects, 1,000 keys a request; every key the answer names as deleted or failed is counted.
    began, requests, errors, deleted, retried = time.monotonic(), 0, [], set(), 0
    for i in range(0, len(keys), 1000):
        r = cli.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in keys[i:i + 1000]], "Quiet": False})
        requests += 1
        retried += retries(r)
        deleted |= {d["Key"] for d in r.get("Deleted", [])}
        errors += [e.get("Code", "") for e in r.get("Errors", [])]
    secs = time.monotonic() - began
    return {"keys": len(keys), "requests": requests, "deleted_reported": len(deleted), "keys_not_reported": len(set(keys) - deleted),
            "errors": len(errors), "error_codes": sorted(set(errors)), "total_secs": round(secs, 4), "retries": retried}


def round_(cli, lister, args, n, count, sizes, serial_count):
    prefix = f"{args.run}{n}/"
    objects = {}
    for i in range(count):
        size = random.choice(sizes)
        body = os.urandom(size)
        objects[f"{prefix}{i:06d}"] = (body, hashlib.md5(body).hexdigest())
    by_link = set(list(objects)[1::2])
    upload = lambda k: (put_by_link if k in by_link else put)(cli, args.bucket, k, objects[k][0])
    with concurrent.futures.ThreadPoolExecutor(args.parallel) as pool:
        puts = dict(zip(objects, pool.map(upload, objects)))
    # The listing starts as soon as the pool has handed back the last PUT; the gap from when that
    # PUT returned in its worker is recorded.
    began = time.monotonic()
    last_put_done = max(done for _, done, _ in puts.values())
    listed, first_list = list_prefix(lister, args.bucket, prefix)
    list_started_ms_after_last_put = (began - last_put_done) * 1000
    list_secs = time.monotonic() - began
    began = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(args.parallel) as pool:
        heads = dict(zip(objects, pool.map(lambda k: cli.head_object(Bucket=args.bucket, Key=k), objects)))
    head_secs = time.monotonic() - began
    missing = [k for k in objects if k not in listed]
    extra = [k for k in listed if k not in objects]
    list_size_wrong = [k for k in objects if k in listed and listed[k][0] != len(objects[k][0])]
    list_etag_not_md5 = [k for k in objects if k in listed and listed[k][1] != objects[k][1]]
    head_etag_not_list = [k for k in objects if k in listed and heads[k]["ETag"].strip('"') != listed[k][1]]
    head_size_not_list = [k for k in objects if k in listed and heads[k]["ContentLength"] != listed[k][0]]
    link_etag_not_md5 = [k for k in by_link if k in listed and listed[k][1] != objects[k][1]]
    replayed = list(objects)[:4]
    replayed_with = [replay_status(cli, args.bucket, k, os.urandom(len(objects[k][0]) + 1), i % 2 == 1) for i, k in enumerate(replayed)]
    replays = [status for status, _ in replayed_with]
    again, second_list = list_prefix(lister, args.bucket, prefix)
    replay_changed_listing = [k for k in replayed if again.get(k) != listed.get(k)]
    keys = list(objects)
    serial = delete_serially(cli, args.bucket, keys[:serial_count])
    after_serial, third_list = list_prefix(lister, args.bucket, prefix)
    batched = delete_batched(cli, args.bucket, keys[serial_count:])
    after_batch, fourth_list = list_prefix(lister, args.bucket, prefix)
    # DeleteObjects of keys already gone, as a GC pass that is repeated sends them.
    gone_again = delete_batched(cli, args.bucket, keys[:10])
    by_size = {}
    for k, (secs, _, _) in puts.items():
        if k not in by_link:
            by_size.setdefault(len(objects[k][0]), []).append(secs)
    lists = [first_list, second_list, third_list, fourth_list]
    return {
        "objects": len(objects), "missing_from_list": len(missing), "extra_in_list": len(extra),
        "list_size_wrong": len(list_size_wrong), "list_etag_not_md5": len(list_etag_not_md5),
        "head_etag_not_list": len(head_etag_not_list), "head_size_not_list": len(head_size_not_list),
        "put_by_link": len(by_link), "link_etag_not_md5": len(link_etag_not_md5),
        "replay_statuses": replays, "replay_changed_listing": len(replay_changed_listing),
        "list_requests": first_list["requests"], "list_secs": round(list_secs, 4), "heads_secs": round(head_secs, 4),
        "list_started_ms_after_last_put": round(list_started_ms_after_last_put, 3),
        "keys_listed_twice": sum(x["keys_listed_twice"] for x in lists),
        "retries": {"puts": sum(r for _, _, r in puts.values()), "lists": sum(x["retries"] for x in lists),
                    "heads": sum(retries(h) for h in heads.values()), "replays": sum(r for _, r in replayed_with),
                    "deletes": serial["retries"] + batched["retries"] + gone_again["retries"]},
        # Medians of the SDK's PUTs only (16 at once, on kept-alive connections); a link PUT
        # opens a connection of its own.
        "put_secs_by_size": {str(s): round(statistics.median(v), 4) for s, v in sorted(by_size.items())},
        "delete_serial": serial, "listed_right_after_serial_deletes": sum(k in after_serial for k in keys[:serial_count]),
        "delete_batched": batched, "listed_right_after_batched_deletes": len(after_batch),
        "delete_batched_keys_already_gone": gone_again,
    }


def multipart(cli, lister, args):
    key = f"{args.run}multipart"
    part = os.urandom(5 * 1024 * 1024)
    tried = 0
    up = cli.create_multipart_upload(Bucket=args.bucket, Key=key)
    tried += retries(up)
    args.unfinished = (key, up["UploadId"])  # aborted by the cleanup unless completed or aborted here
    try:
        parts = []
        for n in (1, 2):
            r = cli.upload_part(Bucket=args.bucket, Key=key, PartNumber=n, UploadId=up["UploadId"], Body=part)
            tried += retries(r)
            parts.append({"PartNumber": n, "ETag": r["ETag"]})
        tried += retries(cli.complete_multipart_upload(Bucket=args.bucket, Key=key, UploadId=up["UploadId"],
                                                       MultipartUpload={"Parts": parts}))
        args.unfinished = None
    except BaseException:
        try:
            cli.abort_multipart_upload(Bucket=args.bucket, Key=key, UploadId=up["UploadId"])
            args.unfinished = None
        except Exception:
            traceback.print_exc()  # the cleanup aborts it again
        raise
    listed, stats = list_prefix(lister, args.bucket, key)
    size, etag = listed[key]
    head = cli.head_object(Bucket=args.bucket, Key=key)
    tried += stats["retries"] + retries(head) + retries(cli.delete_object(Bucket=args.bucket, Key=key))
    return {"listed_etag_is_32_hex": len(etag) == 32 and all(c in "0123456789abcdef" for c in etag.lower()),
            "listed_etag_has_part_count": "-" in etag, "md5_of_bytes_matches": etag == hashlib.md5(part + part).hexdigest(),
            "listed_size_is_bytes": size == 2 * len(part), "head_etag_equals_listed": head["ETag"].strip('"') == etag,
            "head_size_equals_listed": head["ContentLength"] == size, "retries": tried}


def bucket_gone(cli, bucket):
    # Gone only when the listing of buckets leaves it out and its HEAD answers 404; any other
    # answer is not taken as gone.
    if any(b["Name"] == bucket for b in cli.list_buckets().get("Buckets", [])):
        return False
    try:
        cli.head_bucket(Bucket=bucket)
        return False
    except ClientError as e:
        if e.response.get("ResponseMetadata", {}).get("HTTPStatusCode") == 404:
            return True
        raise


def abort_unfinished(cli, args):
    # The run's own multipart upload, if its step neither completed nor aborted it: aborted by its
    # id, so a store that cannot list uploads does not hide it.
    if args.unfinished:
        key, upload_id = args.unfinished
        try:
            cli.abort_multipart_upload(Bucket=args.bucket, Key=key, UploadId=upload_id)
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") != "NoSuchUpload":
                raise
        args.unfinished = None


def abort_uploads(cli, bucket, prefix):
    # Aborts the unfinished multipart uploads under prefix (the key is checked too, in case a store
    # ignores the Prefix of the listing).
    try:
        uploads = [u for p in cli.get_paginator("list_multipart_uploads").paginate(Bucket=bucket, Prefix=prefix)
                   for u in p.get("Uploads", []) if u["Key"].startswith(prefix)]
    except ClientError as e:
        # Only a store that cannot list them at all is passed over (the multipart step aborts its
        # own upload by id); any other refusal fails the cleanup.
        if e.response.get("ResponseMetadata", {}).get("HTTPStatusCode") != 501 and \
                e.response.get("Error", {}).get("Code") != "NotImplemented":
            raise
        uploads = []
    for u in uploads:
        try:
            cli.abort_multipart_upload(Bucket=bucket, Key=u["Key"], UploadId=u["UploadId"])
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") != "NoSuchUpload":
                raise


def clean_prefix(cli, bucket, prefix):
    # Deletes every key under prefix and lists it again until a listing shows none, for up to a
    # minute (a store whose listing lags its deletes). Every batch is sent; then a key an answer
    # names as not deleted, or one still listed, fails the cleanup.
    errors, passes, deadline = {}, 0, time.monotonic() + 60
    while True:
        if passes > 1:
            time.sleep(2)
        left = sorted(list_prefix(cli, bucket, prefix)[0])
        if not left and not errors:
            return
        if errors or time.monotonic() > deadline:
            raise RuntimeError(f"cleanup of {bucket}/{prefix}: {len(left)} keys still listed; DeleteObjects failed on "
                               f"{len(errors)} keys, codes {sorted(set(errors.values()))}, e.g. {sorted(errors)[:3]}")
        for i in range(0, len(left), 1000):
            r = cli.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in left[i:i + 1000]], "Quiet": True})
            errors.update({e.get("Key", ""): e.get("Code", "") for e in r.get("Errors", [])})
        passes += 1


def empty_and_delete(cli, bucket):
    abort_uploads(cli, bucket, "")
    # A store whose listing lags its deletes answers BucketNotEmpty for a while: list and delete
    # again, for up to a minute after the first sweep.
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
    ap.add_argument("--rounds", type=int, default=10)
    ap.add_argument("--objects", type=int, default=150)
    ap.add_argument("--parallel", type=int, default=16)
    ap.add_argument("--label", default="")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    if args.rounds < 1 or args.objects < 2 or args.parallel < 1:
        ap.error("--rounds and --parallel must be at least 1, --objects at least 2")
    own_bucket = args.bucket is None
    if own_bucket:
        args.bucket = f"{args.bucket_prefix}-{os.urandom(3).hex()}"
    args.unfinished = None
    args.run = f"exp47-probe/{uuid.uuid4().hex}/"
    connect = tcp_connect_ms()
    cli = client(args)
    cli.meta.events.register("before-sign.s3.PutObject", create_only)
    lister = client(args)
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
        link_headers = signed_headers(link(cli, args.bucket, f"{args.run}any", 17))
        rounds = [round_(cli, lister, args, n, args.objects, SIZES, args.objects // 2) for n in range(args.rounds)]
        # More keys than one page of a listing holds (1,000): the rest comes by continuation; the
        # last 1,000 go in one DeleteObjects.
        paged = round_(cli, lister, args, args.rounds, 1100, [17, 4096], 100)
        everything = rounds + [paged]
        report = {
            "experiment": "exp47-list-probe", "label": args.label, "bucket": args.bucket, "run_prefix": args.run,
            "boto3": boto3.__version__, "tcp_connect_ms_to_endpoint": connect, "link_signed_headers": link_headers,
            "endpoint_host": os.environ["ORTAM_S3_ENDPOINT"].split("//")[-1].split("/")[0],
            "rounds": rounds, "page_boundary_round": paged, "multipart": multipart(cli, lister, args),
            "totals": {k: sum(r[k] for r in everything) for k in (
                "objects", "missing_from_list", "extra_in_list", "list_size_wrong", "list_etag_not_md5", "head_etag_not_list",
                "head_size_not_list", "list_requests", "put_by_link", "link_etag_not_md5", "replay_changed_listing",
                "keys_listed_twice", "listed_right_after_serial_deletes", "listed_right_after_batched_deletes")},
            "replay_statuses": sorted({st for r in everything for st in r["replay_statuses"]}),
            "retries": {k: sum(r["retries"][k] for r in everything) for k in ("puts", "lists", "heads", "replays", "deletes")},
            "max_list_started_ms_after_last_put": max(r["list_started_ms_after_last_put"] for r in everything),
            "delete_serial": {"keys": sum(r["delete_serial"]["keys"] for r in everything),
                              "total_secs": round(sum(r["delete_serial"]["total_secs"] for r in everything), 4),
                              "per_sec_overall": round(sum(r["delete_serial"]["keys"] for r in everything)
                                                       / sum(r["delete_serial"]["total_secs"] for r in everything), 1),
                              "median_secs_median_of_rounds": statistics.median(r["delete_serial"]["median_secs"] for r in everything),
                              "retries": sum(r["delete_serial"]["retries"] for r in everything)},
            "delete_batched": {**{k: sum(r["delete_batched"][k] for r in everything)
                                  for k in ("keys", "requests", "deleted_reported", "keys_not_reported", "errors", "retries")},
                               "keys_per_sec_requests_of_75": round(sum(r["delete_batched"]["keys"] for r in rounds)
                                                                    / sum(r["delete_batched"]["total_secs"] for r in rounds), 1),
                               "secs_request_of_1000_small_keys": paged["delete_batched"]["total_secs"]},
            "delete_batched_keys_already_gone": {
                "keys": sum(r["delete_batched_keys_already_gone"]["keys"] for r in everything),
                "deleted_reported": sum(r["delete_batched_keys_already_gone"]["deleted_reported"] for r in everything),
                "keys_not_reported": sum(r["delete_batched_keys_already_gone"]["keys_not_reported"] for r in everything),
                "errors": sum(r["delete_batched_keys_already_gone"]["errors"] for r in everything),
                "error_codes": sorted({c for r in everything for c in r["delete_batched_keys_already_gone"]["error_codes"]})},
        }
    except BaseException:
        traceback.print_exc()  # shown even if the cleanup below fails too
        raise
    finally:
        deleted_at, gone_after, cleanup_error = None, None, None
        try:
            if own_bucket and created_at:
                abort_unfinished(cli, args)
                empty_and_delete(cli, args.bucket)
                deleted_at = stamp()
                began = time.monotonic()
                while time.monotonic() - began < 60:
                    if bucket_gone(cli, args.bucket):
                        gone_after = round(time.monotonic() - began, 1)
                        break
                    time.sleep(1)
            elif not own_bucket:
                # Every step is tried; then any that failed fails the cleanup.
                problems = []
                for step in (lambda: abort_unfinished(cli, args), lambda: abort_uploads(cli, args.bucket, args.run),
                             lambda: clean_prefix(cli, args.bucket, args.run)):
                    try:
                        step()
                    except Exception as e:
                        traceback.print_exc()
                        problems.append(f"{type(e).__name__}: {e}")
                if problems:
                    raise RuntimeError("; ".join(problems))
        except Exception as e:
            traceback.print_exc()
            cleanup_error = f"{type(e).__name__}: {e}"
    report.update({"bucket_created_at": created_at, "bucket_deleted_at": deleted_at,
                   "bucket_gone_secs_after_delete": gone_after, "cleanup_error": cleanup_error})
    if own_bucket and created_at and gone_after is None and not cleanup_error:
        cleanup_error = report["cleanup_error"] = "the bucket was not seen gone within 60 s of its deletion"
    json.dump(report, open(args.out, "w"), indent=2)
    print(json.dumps(report["totals"]), json.dumps(report["multipart"]), json.dumps(report["delete_batched_keys_already_gone"]),
          "bucket kept" if not own_bucket else f"gone after {gone_after} s" if gone_after is not None else "STILL THERE after 60 s")
    if cleanup_error:
        sys.exit(f"CLEANUP FAILED: {cleanup_error}")


if __name__ == "__main__":
    main()
