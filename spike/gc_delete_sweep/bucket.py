"""bucket.py create|delete <name>: makes or empties and removes one bucket; delete checks it is gone
with a listing of the account's buckets. Endpoint and keys from ORTAM_S3_* only, never printed. The
name must start with GC_BUCKET_PREFIX (no default): only throwaway buckets are touched."""
import os
import sys
import time

import boto3
from botocore.config import Config

cli = boto3.client(
    "s3", endpoint_url=os.environ["ORTAM_S3_ENDPOINT"], region_name=os.environ.get("ORTAM_S3_REGION") or "us-east-1",
    aws_access_key_id=os.environ["ORTAM_S3_ACCESS_KEY"], aws_secret_access_key=os.environ["ORTAM_S3_SECRET_KEY"],
    config=Config(signature_version="s3v4", s3={"addressing_style": "path"}, retries={"max_attempts": 5}),
)
what, name = sys.argv[1], sys.argv[2]
prefix = os.environ.get("GC_BUCKET_PREFIX") or sys.exit("set GC_BUCKET_PREFIX, the prefix of throwaway bucket names")
if not name.startswith(prefix) or name == prefix:
    sys.exit(f"{name} does not start with GC_BUCKET_PREFIX")
if what == "create":
    cli.create_bucket(Bucket=name)
    print("created", name)
else:
    deadline = time.time() + 120
    while True:
        keys = [o["Key"] for page in cli.get_paginator("list_objects_v2").paginate(Bucket=name) for o in page.get("Contents", [])]
        for i in range(0, len(keys), 500):
            cli.delete_objects(Bucket=name, Delete={"Objects": [{"Key": k} for k in keys[i:i + 500]]})
        try:
            cli.delete_bucket(Bucket=name)
            break
        except cli.exceptions.ClientError as e:
            if time.time() > deadline:
                raise
            print("delete_bucket:", e.response["Error"]["Code"], "- retrying")
            time.sleep(5)
    for _ in range(30):
        if name not in [b["Name"] for b in cli.list_buckets()["Buckets"]]:
            print("gone", name)
            break
        time.sleep(2)
    else:
        print("STILL LISTED", name)
        sys.exit(1)
