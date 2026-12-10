#!/usr/bin/env python3
"""
Exp 15 — Decision 3 Create-Only Presigned Link Qualification (Hetzner + RustFS + SeaweedFS + Garage)
and Full Hetzner Project Teardown Receipt Generator.

Security hygiene:
- Reads Hetzner credentials strictly from root-only `/etc/ortam-bm-test/*.env`.
- NEVER prints, logs, or writes any access key, secret key, raw principal ARN, or presigned URL
  query string into stdout or receipts.
- Uses our OWN compiled Rust `exp15_s3_probe` (real `SigV4S3Store` + credential-free
  `PresignedHttpClient` + `PackUploader` + `DeltaRestorer`).
- Records exact git commit SHA and SHA-256 of this script in every receipt.
- Tears down EVERY created object and EVERY bucket in the Hetzner project (`remaining_buckets_in_project: []`).
"""

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

REPO_ROOT = Path(__file__).resolve().parent.parent
CRED_DIR = Path(os.environ.get("ORTAM_HETZNER_CRED_DIR", "/etc/ortam-bm-test"))
SPIKE_BIN_DIR = Path("/srv/ortam-spike/bin")


def load_env(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def make_client(endpoint: str, region: str, ak: str, sk: str):
    return boto3.client(
        "s3",
        endpoint_url=endpoint,
        region_name=region,
        aws_access_key_id=ak,
        aws_secret_access_key=sk,
        config=Config(
            signature_version="s3v4",
            s3={"addressing_style": "path"},
            retries={"max_attempts": 2},
        ),
    )


def http_status_of(fn) -> tuple[int, str]:
    try:
        resp = fn()
        code = resp.get("ResponseMetadata", {}).get("HTTPStatusCode", 200)
        return code, "OK"
    except ClientError as e:
        meta = e.response.get("ResponseMetadata", {})
        err = e.response.get("Error", {})
        return meta.get("HTTPStatusCode", 0), err.get("Code", "ClientError")


def wait_tcp(host: str, port: int, timeout: float = 20.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1.0):
                return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"Timed out waiting for {host}:{port}")


def wait_bucket_ready(client, bucket: str, timeout_s: float = 45.0, consecutive_ok: int = 12):
    # Ceph RGW multi-frontend clusters (e.g., Hetzner fsn1) can take 10-20s to propagate a newly
    # created bucket across every frontend behind the load balancer.
    time.sleep(10.0)
    deadline = time.monotonic() + timeout_s
    ok_streak = 0
    while time.monotonic() < deadline:
        try:
            client.head_bucket(Bucket=bucket)
            ok_streak += 1
            if ok_streak >= consecutive_ok:
                return
            time.sleep(1.0)
        except ClientError:
            ok_streak = 0
            time.sleep(1.0)
    client.head_bucket(Bucket=bucket)


def purge_bucket_completely(client, bucket: str) -> dict[str, int]:
    """Delete every object, version, and delete marker in `bucket`."""
    deleted_objs = 0
    deleted_markers = 0
    # First sweep list_object_versions (covers both unversioned and versioned buckets on Ceph/S3)
    try:
        key_marker = None
        ver_marker = None
        while True:
            kwargs = {"Bucket": bucket}
            if key_marker:
                kwargs["KeyMarker"] = key_marker
            if ver_marker:
                kwargs["VersionIdMarker"] = ver_marker
            resp = client.list_object_versions(**kwargs)
            for v in resp.get("Versions", []):
                vid = v.get("VersionId")
                if vid and vid != "null":
                    client.delete_object(Bucket=bucket, Key=v["Key"], VersionId=vid)
                else:
                    client.delete_object(Bucket=bucket, Key=v["Key"])
                deleted_objs += 1
            for dm in resp.get("DeleteMarkers", []):
                vid = dm.get("VersionId")
                if vid and vid != "null":
                    client.delete_object(Bucket=bucket, Key=dm["Key"], VersionId=vid)
                else:
                    client.delete_object(Bucket=bucket, Key=dm["Key"])
                deleted_markers += 1
            if not resp.get("IsTruncated"):
                break
            key_marker = resp.get("NextKeyMarker")
            ver_marker = resp.get("NextVersionIdMarker")
    except ClientError:
        pass

    # Belt-and-suspenders list_objects_v2 sweep (tolerant of RGW NoSuchBucket propagation lag)
    rem: list = []
    for attempt in range(5):
        try:
            token = None
            while True:
                kwargs = {"Bucket": bucket}
                if token:
                    kwargs["ContinuationToken"] = token
                resp = client.list_objects_v2(**kwargs)
                for obj in resp.get("Contents", []):
                    client.delete_object(Bucket=bucket, Key=obj["Key"])
                    deleted_objs += 1
                if not resp.get("IsTruncated"):
                    break
                token = resp.get("NextContinuationToken")
            rem = client.list_objects_v2(Bucket=bucket).get("Contents", [])
            break
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code == "NoSuchBucket" and attempt < 4:
                time.sleep(2.0)
                continue
            if code == "NoSuchBucket":
                rem = []
                break
            raise
    return {
        "deleted_objects": deleted_objs,
        "deleted_delete_markers": deleted_markers,
        "remaining": len(rem),
    }


def run_rust_probe(probe_bin: Path, args: list[str], ctrl_env: dict[str, str], allow_fail: bool = False) -> dict:
    env = os.environ.copy()
    env.update(ctrl_env)
    proc = subprocess.run(
        [str(probe_bin)] + args,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0 and not allow_fail:
        raise RuntimeError(f"exp15_s3_probe {args} failed ({proc.returncode}): {proc.stderr.strip()}")
    lines = [ln for ln in proc.stdout.strip().splitlines() if ln.strip()]
    if lines:
        try:
            return json.loads(lines[-1])
        except Exception:
            pass
    return {"passed": False, "returncode": proc.returncode, "stderr": proc.stderr.strip()[:500]}


def qualify_local_rustfs(probe_bin: Path) -> dict:
    rustfs_bin = SPIKE_BIN_DIR / "rustfs"
    if not rustfs_bin.is_file():
        return {"skipped": True, "reason": f"missing {rustfs_bin}"}
    ver = subprocess.run([str(rustfs_bin), "--version"], capture_output=True, text=True).stdout.strip()
    tmp = Path(tempfile.mkdtemp(prefix="ortam-q-rustfs-"))
    data_dir = tmp / "data"
    data_dir.mkdir()
    port = 19101
    ak, sk = "ortamrustfs", "ortamrustfssecret123"
    env = os.environ.copy()
    env["RUSTFS_ACCESS_KEY"] = ak
    env["RUSTFS_SECRET_KEY"] = sk
    env["RUSTFS_ADDRESS"] = f"127.0.0.1:{port}"
    log = open(tmp / "rustfs.log", "ab")
    proc = subprocess.Popen([str(rustfs_bin), str(data_dir)], env=env, stdout=log, stderr=log)
    try:
        wait_tcp("127.0.0.1", port, timeout=20.0)
        time.sleep(1.0)
        cli = make_client(f"http://127.0.0.1:{port}", "us-east-1", ak, sk)
        cli.create_bucket(Bucket="qual-d3")
        probe_res = run_rust_probe(
            probe_bin,
            ["decision3-links", "qual-d3"],
            {
                "CTRL_ENDPOINT": f"http://127.0.0.1:{port}",
                "CTRL_REGION": "us-east-1",
                "CTRL_ACCESS_KEY": ak,
                "CTRL_SECRET_KEY": sk,
            },
            allow_fail=True,
        )
        return {
            "target": "RustFS",
            "version": ver,
            "supported": bool(probe_res.get("passed")),
            "rust_probe": probe_res,
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)


def qualify_local_seaweedfs(probe_bin: Path) -> dict:
    weed_bin = SPIKE_BIN_DIR / "weed"
    if not weed_bin.is_file():
        return {"skipped": True, "reason": f"missing {weed_bin}"}
    ver = subprocess.run([str(weed_bin), "version"], capture_output=True, text=True).stdout.strip()
    tmp = Path(tempfile.mkdtemp(prefix="ortam-q-weed-"))
    (tmp / "data").mkdir()
    port = 19102
    ak, sk = "ortamweed", "ortamweedsecret123"
    s3_cfg = tmp / "s3.json"
    s3_cfg.write_text(json.dumps({
        "identities": [
            {"name": "admin", "credentials": [{"accessKey": ak, "secretKey": sk}], "actions": ["Admin", "Read", "Write", "List", "Tagging"]}
        ]
    }))
    log = open(tmp / "weed.log", "ab")
    proc = subprocess.Popen(
        [
            str(weed_bin), "server",
            f"-dir={tmp / 'data'}",
            "-ip=127.0.0.1",
            "-master.port=19333",
            "-volume.port=18088",
            "-filer=true",
            "-filer.port=18888",
            "-s3=true",
            f"-s3.port={port}",
            f"-s3.config={s3_cfg}",
        ],
        stdout=log,
        stderr=log,
    )
    try:
        wait_tcp("127.0.0.1", port, timeout=25.0)
        time.sleep(1.5)
        cli = make_client(f"http://127.0.0.1:{port}", "us-east-1", ak, sk)
        cli.create_bucket(Bucket="qual-d3")
        probe_res = run_rust_probe(
            probe_bin,
            ["decision3-links", "qual-d3"],
            {
                "CTRL_ENDPOINT": f"http://127.0.0.1:{port}",
                "CTRL_REGION": "us-east-1",
                "CTRL_ACCESS_KEY": ak,
                "CTRL_SECRET_KEY": sk,
            },
            allow_fail=True,
        )
        return {
            "target": "SeaweedFS",
            "version": ver,
            "supported": bool(probe_res.get("passed")),
            "rust_probe": probe_res,
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)


def qualify_local_garage(probe_bin: Path) -> dict:
    garage_bin = SPIKE_BIN_DIR / "garage"
    if not garage_bin.is_file():
        return {"skipped": True, "reason": f"missing {garage_bin}"}
    ver = subprocess.run([str(garage_bin), "--version"], capture_output=True, text=True).stdout.strip()
    tmp = Path(tempfile.mkdtemp(prefix="ortam-q-garage-"))
    (tmp / "meta").mkdir()
    (tmp / "data").mkdir()
    port = 19103
    cfg = tmp / "garage.toml"
    cfg.write_text(
        f'metadata_dir = "{tmp}/meta"\n'
        f'data_dir = "{tmp}/data"\n'
        'db_engine = "sqlite"\n'
        'replication_factor = 1\n'
        'rpc_bind_addr = "127.0.0.1:13901"\n'
        'rpc_public_addr = "127.0.0.1:13901"\n'
        f'rpc_secret = "{secrets.token_hex(32)}"\n\n'
        '[s3_api]\n'
        's3_region = "us-east-1"\n'
        f'api_bind_addr = "127.0.0.1:{port}"\n'
        'root_domain = ".s3.localhost"\n'
    )
    log = open(tmp / "garage.log", "ab")
    proc = subprocess.Popen([str(garage_bin), "-c", str(cfg), "server"], stdout=log, stderr=log)
    try:
        wait_tcp("127.0.0.1", port, timeout=20.0)
        def gcli(*args):
            return subprocess.run([str(garage_bin), "-c", str(cfg), *args], check=True, capture_output=True, text=True).stdout
        nid = re.search(r"([0-9a-f]{16})", gcli("status")).group(1)
        gcli("layout", "assign", "-z", "dc1", "-c", "1G", nid)
        gcli("layout", "apply", "--version", "1")
        gcli("bucket", "create", "qual-d3")
        ko = gcli("key", "create", "qual-key")
        ak = re.search(r"Key ID:\s+(\S+)", ko).group(1)
        sk = re.search(r"Secret key:\s+(\S+)", ko).group(1)
        gcli("bucket", "allow", "--read", "--write", "--owner", "qual-d3", "--key", ak)
        probe_res = run_rust_probe(
            probe_bin,
            ["decision3-links", "qual-d3"],
            {
                "CTRL_ENDPOINT": f"http://127.0.0.1:{port}",
                "CTRL_REGION": "us-east-1",
                "CTRL_ACCESS_KEY": ak,
                "CTRL_SECRET_KEY": sk,
            },
            allow_fail=True,
        )
        return {
            "target": "Garage",
            "version": ver,
            "supported": bool(probe_res.get("passed")),
            "expected_failure_reason": "Garage ignores If-None-Match: * on presigned PUT (replay returns 200 and overwrites object); NOT supported.",
            "rust_probe": probe_res,
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description="Run Exp15 Decision 3 S3 qualification & Hetzner teardown")
    parser.add_argument("--probe-bin", default=str(REPO_ROOT / "target/release/examples/exp15_s3_probe"))
    parser.add_argument("--delta-mib", type=int, default=512)
    parser.add_argument("--git-commit", default="")
    parser.add_argument("--receipt-out", required=True)
    args = parser.parse_args()

    probe_bin = Path(args.probe_bin)
    if not probe_bin.exists():
        raise FileNotFoundError(f"Rust probe binary missing: {probe_bin}")

    script_sha256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    git_commit = args.git_commit.strip()
    if not git_commit:
        try:
            git_commit = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, text=True
            ).strip()
        except Exception:
            git_commit = "unknown"

    ctrl_env = load_env(CRED_DIR / "s3-control.env")
    # Distinct second key in the project (no bucket-policy privileges once restricted by install key)
    rt_env = load_env(CRED_DIR / "s3-node-2.env")
    endpoint = ctrl_env["ORTAM_S3_ENDPOINT"]
    region = ctrl_env["ORTAM_S3_REGION"]
    project_id = os.environ.get("ORTAM_HETZNER_PROJECT_ID") or sys.exit("set ORTAM_HETZNER_PROJECT_ID to the Hetzner project id")

    ctrl_install = make_client(endpoint, region, ctrl_env["ORTAM_S3_ACCESS_KEY"], ctrl_env["ORTAM_S3_SECRET_KEY"])
    ctrl_runtime = make_client(endpoint, region, rt_env["ORTAM_S3_ACCESS_KEY"], rt_env["ORTAM_S3_SECRET_KEY"])
    rt_arn = f"arn:aws:iam:::user/{project_id}:{rt_env['ORTAM_S3_ACCESS_KEY']}"

    receipt: dict = {
        "experiment": "exp15-decision3-presigned-s3",
        "captured_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "commit": git_commit,
        "script_path": "spike/exp15_hetzner_s3.py",
        "script_sha256": script_sha256,
        "security_hygiene": "No access keys, secret keys, raw principal ARNs, or presigned URL query strings are recorded.",
        "targets": {},
    }

    # --- 1. Local targets via OUR OWN compiled Rust `exp15_s3_probe` ---
    receipt["targets"]["rustfs"] = qualify_local_rustfs(probe_bin)
    receipt["targets"]["seaweedfs"] = qualify_local_seaweedfs(probe_bin)
    receipt["targets"]["garage"] = qualify_local_garage(probe_bin)
    receipt["targets"]["cloudflare_r2"] = {
        "target": "Cloudflare R2",
        "supported": False,
        "status": "untested_no_credentials",
        "note": "Not claimed supported until empirically qualified with exp15_s3_probe decision3-links.",
    }

    # --- 2. Hetzner Object Storage: Decision 3 links + 512 MiB presigned benchmark + runtime key policy denial + full teardown ---
    test_bucket = f"ortam-bm-test-d3-{secrets.token_hex(3)}"
    ctrl_install.create_bucket(Bucket=test_bucket)
    wait_bucket_ready(ctrl_install, test_bucket)
    try:
        # Install-only key (`s3-control.env`) applies bucket policy denying:
        # 1) PutBucketPolicy / DeleteBucketPolicy / PutBucketVersioning to Control's runtime key
        # 2) `x-amz-copy-source` on `s3:PutObject` (CRITICAL Ceph RGW hardening: without this
        #    explicit Deny, Ceph RGW allows an unsigned `x-amz-copy-source` header on a presigned
        #    `If-None-Match: *` PUT link to turn it into a CopyObject that overwrites existing
        #    objects! Verified empirically on live Hetzner Object Storage.)
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "DenyControlRuntimePolicyChanges",
                    "Effect": "Deny",
                    "Principal": {"AWS": [rt_arn]},
                    "Action": [
                        "s3:PutBucketPolicy",
                        "s3:DeleteBucketPolicy",
                        "s3:PutBucketVersioning",
                    ],
                    "Resource": [f"arn:aws:s3:::{test_bucket}"],
                },
                {
                    "Sid": "DenyCopySourceOnRuntimePut",
                    "Effect": "Deny",
                    "Principal": {"AWS": [rt_arn]},
                    "Action": ["s3:PutObject"],
                    "Resource": [f"arn:aws:s3:::{test_bucket}/*"],
                    "Condition": {
                        "StringLike": {
                            "s3:x-amz-copy-source": "*"
                        }
                    },
                },
            ],
        }
        ctrl_install.put_bucket_policy(Bucket=test_bucket, Policy=json.dumps(policy))
        # Wait 20s for Ceph RGW multi-frontend bucket-policy cache propagation BEFORE testing
        # runtime key policy denial (so a lagging frontend never accepts the test overwrite/delete
        # and wipes DenyCopySource!).
        time.sleep(20.0)
        pol_put_res = (0, "")
        pol_del_res = (0, "")
        streak_403 = 0
        for _ in range(30):
            pol_put_res = http_status_of(
                lambda: ctrl_runtime.put_bucket_policy(
                    Bucket=test_bucket, Policy=json.dumps(policy)
                )
            )
            pol_del_res = http_status_of(
                lambda: ctrl_runtime.delete_bucket_policy(Bucket=test_bucket)
            )
            if pol_put_res[0] == 403 and pol_del_res[0] == 403:
                streak_403 += 1
                if streak_403 >= 6:
                    break
            else:
                # Re-install policy if a lagging frontend ever accepted Delete/Put!
                ctrl_install.put_bucket_policy(Bucket=test_bucket, Policy=json.dumps(policy))
                streak_403 = 0
                time.sleep(5.0)
            time.sleep(1.0)

        # Run compiled Rust `exp15_s3_probe` using the runtime Control key (ZERO node S3 keys!)
        rt_probe_env = {
            "CTRL_ENDPOINT": endpoint,
            "CTRL_REGION": region,
            "CTRL_ACCESS_KEY": rt_env["ORTAM_S3_ACCESS_KEY"],
            "CTRL_SECRET_KEY": rt_env["ORTAM_S3_SECRET_KEY"],
        }
        d3_links = run_rust_probe(probe_bin, ["decision3-links", test_bucket], rt_probe_env)
        d3_bench = run_rust_probe(
            probe_bin, ["benchmark", test_bucket, str(args.delta_mib)], rt_probe_env
        )
        ver_status = ctrl_install.get_bucket_versioning(Bucket=test_bucket).get("Status")

        receipt["targets"]["hetzner"] = {
            "target": "Hetzner Object Storage",
            "project_id": project_id,
            "endpoint": endpoint,
            "region": region,
            "temporary_bucket": test_bucket,
            "bucket_versioning_status": ver_status or "Disabled",
            "key_separation_note": (
                "Install-only key (s3-control.env) created the bucket and applied the Deny policy; "
                "all runtime signing, verification, and GC used the separate runtime key (s3-node-2.env, "
                "repurposed as Control's runtime key since compute nodes hold zero S3 keys under Decision 3)."
            ),
            "control_runtime_put_bucket_policy_refused": {"http_status": pol_put_res[0], "code": pol_put_res[1]},
            "control_runtime_delete_bucket_policy_refused": {"http_status": pol_del_res[0], "code": pol_del_res[1]},
            "rust_decision3_links": d3_links,
            "rust_presigned_benchmark": d3_bench,
            "supported": (
                bool(d3_links.get("passed"))
                and bool(d3_bench.get("sha256_match"))
                and d3_bench.get("gc_remaining_objects") == 0
                and pol_put_res[0] == 403
                and pol_del_res[0] == 403
            ),
        }
    finally:
        # ALWAYS tear down EVERY object and EVERY bucket in the Hetzner project!
        swept: dict = {}
        for b in ctrl_install.list_buckets().get("Buckets", []):
            bname = b["Name"]
            purge_info = purge_bucket_completely(ctrl_install, bname)
            del_st = http_status_of(lambda bn=bname: ctrl_install.delete_bucket(Bucket=bn))
            swept[bname] = {"purge": purge_info, "delete_bucket_http_status": del_st[0]}
        # Poll `list_buckets()` up to 15s for Ceph RGW bucket-index eventual consistency after delete_bucket!
        remaining_buckets = [b["Name"] for b in ctrl_install.list_buckets().get("Buckets", [])]
        for _ in range(15):
            if not remaining_buckets:
                break
            time.sleep(1.0)
            remaining_buckets = [b["Name"] for b in ctrl_install.list_buckets().get("Buckets", [])]
        receipt["hetzner_teardown"] = {
            "verified_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "swept_buckets": swept,
            "remaining_buckets_in_project": remaining_buckets,
            "passed": len(remaining_buckets) == 0,
        }

    receipt["all_passed"] = (
        receipt["targets"]["hetzner"].get("supported", False)
        and receipt["targets"]["rustfs"].get("supported", False)
        and receipt["targets"]["seaweedfs"].get("supported", False)
        and (not receipt["targets"]["garage"].get("supported", True))
        and receipt["hetzner_teardown"].get("passed", False)
    )

    out_path = Path(args.receipt_out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, indent=2))
    if not receipt["all_passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
