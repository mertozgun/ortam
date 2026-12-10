#!/usr/bin/env python3
"""Upload links sign their body's length: runs `exp15_s3_probe decision3-links` and `benchmark 13`
against RustFS and SeaweedFS (started here, on loopback) and one Hetzner Object Storage bucket,
sends each a request with the signed Content-Length plus `Transfer-Encoding: chunked` and a longer
body (and, as a control of the signing, one with the signed length alone), and writes one receipt. Every object goes under `probe/` and is deleted.

Run as root on lab-1, from the repository, after `cargo build --release --example exp15_s3_probe`:
    python3 spike/exp15_upload_length.py <probe binary> <commit> <receipt path> <hetzner bucket>
The Hetzner keys are read from /etc/ortam-bm-test/s3-control.env and never written anywhere."""
import datetime as dt, hashlib, hmac, http.client, json, os, secrets, subprocess, sys, tempfile, time, urllib.parse, uuid
from datetime import datetime, timezone

import boto3
from botocore.config import Config

PROBE, COMMIT, OUT, BUCKET = sys.argv[1:5]
BIN = "/srv/ortam-spike/bin"


def client(endpoint, region, ak, sk):
    return boto3.client("s3", endpoint_url=endpoint, region_name=region, aws_access_key_id=ak,
                        aws_secret_access_key=sk,
                        config=Config(signature_version="s3v4", s3={"addressing_style": "path"}))


def signed_put(endpoint, region, ak, sk, bucket, chunked):
    """One PUT through a link signed (here, by hand) for Content-Length 1024. With `chunked`, the
    request also carries Transfer-Encoding: chunked and 4096 bytes; without, it is the 1024 bytes
    the link was signed for, the control that the signing is right. Returns the status and the
    size stored under the key: None when the store answers 404, the error when it fails."""
    u = urllib.parse.urlparse(endpoint)
    key = f"probe/signed-put-{uuid.uuid4()}"
    now = dt.datetime.now(dt.timezone.utc)
    amz, ds = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    scope = f"{ds}/{region}/s3/aws4_request"
    hdrs = sorted([("content-length", "1024"), ("host", u.netloc), ("if-none-match", "*")])
    signed = ";".join(k for k, _ in hdrs)
    q = sorted({"X-Amz-Algorithm": "AWS4-HMAC-SHA256", "X-Amz-Credential": f"{ak}/{scope}", "X-Amz-Date": amz,
                "X-Amz-Expires": "120", "X-Amz-SignedHeaders": signed}.items())
    cq = "&".join(f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}" for k, v in q)
    uri = f"/{bucket}/{key}"
    creq = "\n".join(["PUT", uri, cq, "".join(f"{k}:{v}\n" for k, v in hdrs), signed, "UNSIGNED-PAYLOAD"])
    sts = "\n".join(["AWS4-HMAC-SHA256", amz, scope, hashlib.sha256(creq.encode()).hexdigest()])
    kk = ("AWS4" + sk).encode()
    for part in (ds, region, "s3", "aws4_request"):
        kk = hmac.new(kk, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(kk, sts.encode(), hashlib.sha256).hexdigest()
    conn = (http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection)(u.netloc, timeout=30)
    try:
        conn.putrequest("PUT", f"{uri}?{cq}&X-Amz-Signature={sig}", skip_accept_encoding=True)
        conn.putheader("If-None-Match", "*")
        conn.putheader("Content-Length", "1024")
        if chunked:
            conn.putheader("Transfer-Encoding", "chunked")
        conn.endheaders()
        if chunked:
            body = b"a" * 4096
            conn.send(b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body))
        else:
            conn.send(b"a" * 1024)
        status = conn.getresponse().status
    except Exception as e:
        status = type(e).__name__
    c = client(endpoint, region, ak, sk)
    try:
        stored = c.head_object(Bucket=bucket, Key=key)["ContentLength"]
    except Exception as e:
        code = getattr(e, "response", {}).get("Error", {}).get("Code", "")
        stored = None if code in ("404", "NoSuchKey", "NotFound") else f"{type(e).__name__}: {code}"
    if isinstance(stored, int):
        c.delete_object(Bucket=bucket, Key=key)
    return {"status": status, "stored_bytes": stored}

def probe(endpoint, region, ak, sk, bucket):
    env = dict(os.environ, CTRL_ENDPOINT=endpoint, CTRL_REGION=region, CTRL_ACCESS_KEY=ak,
               CTRL_SECRET_KEY=sk)
    out = {}
    for name, args in [("decision3_links", ["decision3-links", bucket]),
                       ("benchmark_13_mib", ["benchmark", bucket, "13"])]:
        p = subprocess.run([PROBE, *args], env=env, capture_output=True, text=True)
        out[name] = json.loads(p.stdout) if p.returncode == 0 else {"exit": p.returncode,
                                                                     "stderr": p.stderr[-400:]}
    out["signed_length_exact_control"] = signed_put(endpoint, region, ak, sk, bucket, chunked=False)
    out["signed_length_plus_chunked_4x"] = signed_put(endpoint, region, ak, sk, bucket, chunked=True)
    c = client(endpoint, region, ak, sk)
    out["objects_left_under_probe"] = c.list_objects_v2(Bucket=bucket, Prefix="probe/").get("KeyCount", 0)
    return out, [ak, sk]


def wait_http(url):
    for _ in range(40):
        if subprocess.run(["curl", "-s", "-o", "/dev/null", url]).returncode == 0:
            return
        time.sleep(1)


receipt = {
    "experiment": "exp15-upload-length",
    "captured_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "commit": COMMIT,
    "host": "lab-1",
    "probe": "crates/storage/examples/exp15_s3_probe.rs (cargo build --release --example exp15_s3_probe)",
    "probe_sha256": hashlib.sha256(open(PROBE, "rb").read()).hexdigest(),
    "script_path": "spike/exp15_upload_length.py",
    "script_sha256": hashlib.sha256(open(__file__, "rb").read()).hexdigest(),
    "what": "Upload links sign content-length: decision3-links checks that a body longer or shorter "
            "than the signed length is refused and creates nothing (other_length_*), besides the "
            "create-only checks; benchmark 13 uploads one full and one 5-chunk object.",
    "security_hygiene": "No access key, secret key or presigned URL query string is recorded.",
    "targets": {},
}
secrets_seen = []
work = tempfile.mkdtemp(prefix="exp15len.")
sk_local = secrets.token_hex(20)

procs = []
try:
    # RustFS
    os.makedirs(f"{work}/rustfs")
    procs.append(subprocess.Popen([f"{BIN}/rustfs", f"{work}/rustfs"], stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL,
                                  env=dict(os.environ, RUSTFS_ACCESS_KEY="probekey", RUSTFS_SECRET_KEY=sk_local,
                                           RUSTFS_ADDRESS="127.0.0.1:19000")))
    wait_http("http://127.0.0.1:19000")
    time.sleep(1)
    client("http://127.0.0.1:19000", "us-east-1", "probekey", sk_local).create_bucket(Bucket="probe")
    res, s = probe("http://127.0.0.1:19000", "us-east-1", "probekey", sk_local, "probe")
    res["version"] = subprocess.run([f"{BIN}/rustfs", "--version"], capture_output=True, text=True).stdout.split("\n")[0]
    receipt["targets"]["rustfs"] = res

    # SeaweedFS
    os.makedirs(f"{work}/weed")
    with open(f"{work}/s3.json", "w") as f:
        json.dump({"identities": [{"name": "probe", "credentials": [{"accessKey": "probekey", "secretKey": sk_local}],
                                   "actions": ["Admin", "Read", "Write", "List", "Tagging"]}]}, f)
    procs.append(subprocess.Popen([f"{BIN}/weed", "server", f"-dir={work}/weed", "-ip=127.0.0.1", "-master.port=19333",
                                   "-volume.port=19080", "-filer.port=19888", "-s3", "-s3.port=19001",
                                   f"-s3.config={work}/s3.json"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    wait_http("http://127.0.0.1:19001")
    time.sleep(3)
    client("http://127.0.0.1:19001", "us-east-1", "probekey", sk_local).create_bucket(Bucket="probe")
    res, s = probe("http://127.0.0.1:19001", "us-east-1", "probekey", sk_local, "probe")
    res["version"] = subprocess.run([f"{BIN}/weed", "version"], capture_output=True, text=True).stdout.split("\n")[0]
    receipt["targets"]["seaweedfs"] = res
finally:
    # The local stores and their data go whatever happened.
    for proc in procs:
        proc.kill()
        proc.wait()
    subprocess.run(["rm", "-rf", "--", work])

# Hetzner Object Storage
env = {}
for line in open("/etc/ortam-bm-test/s3-control.env"):
    line = line.strip()
    if "=" in line and not line.startswith("#"):
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip().strip('"').strip("'")
c = client(env["ORTAM_S3_ENDPOINT"], env["ORTAM_S3_REGION"], env["ORTAM_S3_ACCESS_KEY"], env["ORTAM_S3_SECRET_KEY"])
try:
    c.get_bucket_policy(Bucket=BUCKET)
    policy = "present"
except Exception as e:
    policy = type(e).__name__ + ": " + getattr(e, "response", {}).get("Error", {}).get("Code", "")
res, s = probe(env["ORTAM_S3_ENDPOINT"], env["ORTAM_S3_REGION"], env["ORTAM_S3_ACCESS_KEY"],
               env["ORTAM_S3_SECRET_KEY"], BUCKET)
secrets_seen += s
res.update({"endpoint": env["ORTAM_S3_ENDPOINT"], "region": env["ORTAM_S3_REGION"], "bucket": BUCKET,
            "bucket_policy": policy})
receipt["targets"]["hetzner"] = res

text = json.dumps(receipt, indent=2) + "\n"
for secret in secrets_seen + [sk_local]:
    assert secret not in text, "a key would be written to the receipt"
open(OUT, "w").write(text)
print("wrote", OUT)
