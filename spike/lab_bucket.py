"""The bucket of one lab run on a remote object store: made with a new name, and deleted by that
name only, never by a pattern, so that a run's cleanup cannot touch another run's bucket."""

import os
import time


def make(cli, prefix):
    """A new bucket named `prefix` and 8 random hex digits; its name, the only one `delete` takes."""
    name = prefix + os.urandom(4).hex()
    cli.create_bucket(Bucket=name)
    print("this run's bucket:", name, flush=True)
    return name


def delete(cli, name, tries=30, wait_secs=10):
    """Deletes the bucket `name` and everything in it; True once it is gone. The store may say it is
    not empty for a while after its objects are gone: asked again, `tries` times."""
    for _ in range(tries):
        keys = [{"Key": o["Key"]} for o in cli.list_objects_v2(Bucket=name).get("Contents", [])]
        if keys:
            cli.delete_objects(Bucket=name, Delete={"Objects": keys})
            continue
        try:
            cli.delete_bucket(Bucket=name)
            return True
        except Exception as e:  # BucketNotEmpty from a store that has not caught up
            print("the bucket is not deleted yet:", e, flush=True)
            time.sleep(wait_secs)
    return False
