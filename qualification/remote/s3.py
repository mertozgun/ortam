#!/usr/bin/env python3
"""The qualification's buckets in the qualification's object storage project, run as root on one of its
servers with the keys reinstall.py put there (/etc/ortam-qual/s3.env), which it reads
itself and never prints. Python's standard library only (AWS Signature Version 4, path-style).

    s3.py create <bucket>                      a new, empty bucket
    s3.py policy <bucket>                      install.md's bucket policy, Control's key being these keys
    s3.py put-public <bucket> <key> <file>     an object anyone can read who knows its address
    s3.py empty-delete <bucket>                every object and unfinished upload deleted, then the bucket
    s3.py gone <bucket>                        exit 0 when the bucket does not exist
    s3.py empty <bucket>                       exit 0 when the bucket holds no object and no unfinished upload
    s3.py owner                                the shape of the account's owner id (no value)

Errors name the request and the HTTP status, never a key, a signature or a response body.
"""

import concurrent.futures
import datetime
import hashlib
import hmac
import http.client
import json
import os
import re
import sys
import urllib.parse
import xml.etree.ElementTree as ET

ENV = "/etc/ortam-qual/s3.env"
NS = "{http://s3.amazonaws.com/doc/2006-03-01/}"


def settings():
    values = {}
    with open(ENV) as f:
        for line in f:
            name, _, value = line.rstrip("\n").partition("=")
            values[name] = value
    endpoint = values["ORTAM_S3_ENDPOINT"]
    host = urllib.parse.urlparse(endpoint if "://" in endpoint else "https://" + endpoint).hostname
    return host, values["ORTAM_S3_REGION"], values["ORTAM_S3_ACCESS_KEY"], values["ORTAM_S3_SECRET_KEY"]


HOST, REGION, ACCESS, SECRET = settings()


def _hmac(key, text):
    return hmac.new(key, text.encode(), hashlib.sha256).digest()


def request(method, bucket="", key="", query=None, body=b"", headers=None, body_file=None, length=None):
    """(status, response body); `body_file` streams a file with UNSIGNED-PAYLOAD."""
    query = query or {}
    path = "/" + urllib.parse.quote(bucket, safe="-_.~") if bucket else "/"
    if key:  # every segment kept: a key may end in / or hold //
        path += "/" + "/".join(urllib.parse.quote(p, safe="-_.~") for p in key.split("/"))
    now = datetime.datetime.now(datetime.timezone.utc)
    amz_date, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    payload = "UNSIGNED-PAYLOAD" if body_file is not None else hashlib.sha256(body).hexdigest()
    head = {"host": HOST, "x-amz-date": amz_date, "x-amz-content-sha256": payload}
    head.update({k.lower(): v for k, v in (headers or {}).items()})
    canonical_query = "&".join(f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(str(v), safe='-_.~')}"
                               for k, v in sorted(query.items()))
    signed = ";".join(sorted(head))
    canonical = "\n".join([method, path or "/", canonical_query,
                           "".join(f"{k}:{head[k].strip()}\n" for k in sorted(head)), signed, payload])
    scope = f"{day}/{REGION}/s3/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    k = _hmac(_hmac(_hmac(_hmac(("AWS4" + SECRET).encode(), day), REGION), "s3"), "aws4_request")
    signature = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    head["authorization"] = f"AWS4-HMAC-SHA256 Credential={ACCESS}/{scope}, SignedHeaders={signed}, Signature={signature}"
    connection = http.client.HTTPSConnection(HOST, timeout=600)
    url = (path or "/") + (f"?{canonical_query}" if canonical_query else "")
    if body_file is not None:
        head["content-length"] = str(length)
        connection.request(method, url, body=body_file, headers=head)
    else:
        connection.request(method, url, body=body or None, headers=head)
    answer = connection.getresponse()
    data = answer.read()
    connection.close()
    return answer.status, data


def must(what, status, ok=(200, 204)):
    if status not in ok:
        sys.exit(f"s3: {what}: HTTP {status}")


def owner_id():
    status, data = request("GET")
    must("list buckets", status)
    node = ET.fromstring(data).find(f"{NS}Owner/{NS}ID")
    return node.text if node is not None else ""


def project():
    """The project of the account: its owner id (`p` and digits; RGW may add `$<user>`)."""
    found = re.match(r"^(p[0-9]+)(\$|$)", owner_id())
    if not found:
        sys.exit("s3: the owner id does not name a project the policy could use")
    return found.group(1)


def create(bucket):
    status, _ = request("PUT", bucket)
    must(f"create {bucket}", status)


def policy(bucket):
    """install.md, the Sandboxes' bucket: Control's key may not copy over an object or change the policy."""
    principal = {"AWS": [f"arn:aws:iam:::user/{project()}:{ACCESS}"]}
    document = {"Version": "2012-10-17", "Statement": [
        {"Sid": "DenyControlPolicyChanges", "Effect": "Deny", "Principal": principal,
         "Action": ["s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:PutBucketVersioning"],
         "Resource": [f"arn:aws:s3:::{bucket}"]},
        {"Sid": "DenyCopySourceOnControlPut", "Effect": "Deny", "Principal": principal,
         "Action": ["s3:PutObject"], "Resource": [f"arn:aws:s3:::{bucket}/*"],
         "Condition": {"StringLike": {"s3:x-amz-copy-source": "*"}}}]}
    status, _ = request("PUT", bucket, query={"policy": ""}, body=json.dumps(document).encode(),
                        headers={"content-type": "application/json"})
    must(f"policy of {bucket}", status)


def put_public(bucket, key, path):
    with open(path, "rb") as f:
        status, _ = request("PUT", bucket, key, headers={"x-amz-acl": "public-read"}, body_file=f,
                            length=os.path.getsize(path))
    must(f"put {bucket}/{key}", status)


def listing(bucket):
    keys, token = [], None
    while True:
        query = {"list-type": "2"} | ({"continuation-token": token} if token else {})
        status, data = request("GET", bucket, query=query)
        must(f"list {bucket}", status)
        root = ET.fromstring(data)
        keys += [c.find(f"{NS}Key").text for c in root.findall(f"{NS}Contents")]
        token = root.findtext(f"{NS}NextContinuationToken")
        if not token:
            return keys


def empty_delete(bucket):
    status, data = request("GET", bucket, query={"uploads": ""})
    must(f"list uploads of {bucket}", status)
    for upload in ET.fromstring(data).findall(f"{NS}Upload"):
        status, _ = request("DELETE", bucket, upload.findtext(f"{NS}Key"), query={"uploadId": upload.findtext(f"{NS}UploadId")})
        must(f"abort an upload in {bucket}", status)
    while True:
        keys = listing(bucket)
        if not keys:
            break
        with concurrent.futures.ThreadPoolExecutor(16) as pool:
            for status, _ in pool.map(lambda k: request("DELETE", bucket, k), keys):
                must(f"delete an object of {bucket}", status)
    status, _ = request("DELETE", bucket)
    must(f"delete {bucket}", status)


def empty(bucket):
    status, data = request("GET", bucket, query={"uploads": ""})
    must(f"list uploads of {bucket}", status)
    return not ET.fromstring(data).findall(f"{NS}Upload") and not listing(bucket)


def gone(bucket):
    status, _ = request("HEAD", bucket)
    return status == 404


def main(argv):
    command, args = argv[0], argv[1:]
    if command == "create":
        create(*args)
    elif command == "policy":
        policy(*args)
    elif command == "put-public":
        put_public(*args)
    elif command == "empty-delete":
        empty_delete(*args)
    elif command == "empty":
        sys.exit(0 if empty(*args) else 1)
    elif command == "gone":
        sys.exit(0 if gone(*args) else 1)
    elif command == "owner":
        shape = re.sub(r"[0-9]", "9", owner_id())
        print(shape)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
