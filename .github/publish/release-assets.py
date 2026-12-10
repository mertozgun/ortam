#!/usr/bin/env python3
"""Checks a release's GitHub assets against the pins in deploy/artifacts/ and lists them.

    release-assets.py BASE_ARCHIVE KERNEL_ARCHIVE
    release-assets.py --download [URL]

BASE_ARCHIVE and KERNEL_ARCHIVE are the .img.zst files images/build-*.sh wrote; they are the
release's two assets. Each must have the file name, size and SHA-256 that this checkout's
deploy/artifacts/base.json and kernel.json pin, and decompress (zstd) to the pinned raw size and
SHA-256. On success prints them as SHA256SUMS lines; otherwise prints what differs and exits 1.

--download fetches both archives from URL (by default the one deploy/artifacts/url names: run it
in the published repository) without credentials, as deploy/setup.sh does, and checks each
against its pins. Run it once the release is published.
"""
import hashlib
import http.client
import json
import os
import subprocess
import sys
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ARTIFACTS = os.path.join(ROOT, "deploy", "artifacts")
CHUNK = 1 << 20


class Failed(Exception):
    pass


def sha256_of_stream(stream):
    digest, size = hashlib.sha256(), 0
    for chunk in iter(lambda: stream.read(CHUNK), b""):
        digest.update(chunk)
        size += len(chunk)
    return digest.hexdigest(), size


def manifest(kind):
    with open(os.path.join(ARTIFACTS, f"{kind}.json"), "rb") as f:
        pinned = json.load(f)
    if pinned.get("kind") != kind:
        raise Failed(f"{kind}.json: kind is {pinned.get('kind')!r}")
    return pinned


def raw_of_archive(path):
    try:
        zstd = subprocess.Popen(["zstd", "-dc", "--", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except FileNotFoundError:
        raise Failed("zstd is not installed; it is needed to check the raw images")
    result = sha256_of_stream(zstd.stdout)
    return result if zstd.wait() == 0 else (None, None)


def check_archive(kind, path, problems):
    pinned = manifest(kind)
    name = os.path.basename(path)
    if name != pinned["archive"]:
        problems.append(f"{path}: {kind}.json names the archive {pinned['archive']}")
    with open(path, "rb") as f:
        digest, size = sha256_of_stream(f)
    if size != pinned["archive_bytes"]:
        problems.append(f"{name}: {size} bytes, {kind}.json pins {pinned['archive_bytes']}")
    if digest != pinned["archive_sha256"]:
        problems.append(f"{name}: SHA-256 {digest}, {kind}.json pins {pinned['archive_sha256']}")
    raw_digest, raw_size = raw_of_archive(path)
    if raw_digest is None:
        problems.append(f"{name}: zstd could not decompress it")
    elif raw_size != pinned["size_bytes"] or raw_digest != pinned["sha256"]:
        problems.append(f"{name}: decompresses to {raw_size} bytes with SHA-256 {raw_digest}, "
                        f"{kind}.json pins {pinned['size_bytes']} bytes with {pinned['sha256']}")
    return digest, name


def url_line():
    """The URL deploy/setup.sh reads: the first line that is not a comment, less one final /."""
    with open(os.path.join(ARTIFACTS, "url"), encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                return line[:-1] if line.endswith("/") else line
    return None


def download(url):
    """Fetches each pinned archive from url without credentials and checks it."""
    if url is not None:
        if not url:
            raise Failed("the URL given is empty")
        # As deploy/setup.sh reads it: one final / dropped, no more.
        url = url[:-1] if url.endswith("/") else url
    else:
        url = url_line()
        if not url:
            raise Failed("deploy/artifacts/url names no URL; give one, or run this in the published repository")
    problems = []
    for kind in ("base", "kernel"):
        pinned = manifest(kind)
        where = f"{url}/{pinned['archive']}"
        try:
            with urllib.request.urlopen(urllib.request.Request(where), timeout=60) as response:
                digest, size = hashlib.sha256(), 0
                for chunk in iter(lambda: response.read(CHUNK), b""):
                    digest.update(chunk)
                    size += len(chunk)
                    if size > pinned["archive_bytes"]:
                        break
        except (OSError, http.client.HTTPException) as e:
            problems.append(f"{where}: {e}")
            continue
        if size != pinned["archive_bytes"] or digest.hexdigest() != pinned["archive_sha256"]:
            problems.append(f"{where}: {size} bytes with SHA-256 {digest.hexdigest()}, {kind}.json pins "
                            f"{pinned['archive_bytes']} bytes with {pinned['archive_sha256']}")
        else:
            print(f"{where}: downloaded without credentials, {size} bytes, SHA-256 as pinned")
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    return 1 if problems else 0


def main(argv):
    try:
        if argv[1:2] == ["--download"]:
            if len(argv) > 3:
                print("usage: release-assets.py --download [URL]", file=sys.stderr)
                return 2
            return download(argv[2] if len(argv) == 3 else None)
        if len(argv) != 3 or argv[1].startswith("-"):
            print("usage: release-assets.py BASE_ARCHIVE KERNEL_ARCHIVE | release-assets.py --download [URL]",
                  file=sys.stderr)
            return 2
        problems = []
        assets = [check_archive("base", argv[1], problems), check_archive("kernel", argv[2], problems)]
    except Failed as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError) as e:
        print(f"error: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    if problems:
        for problem in problems:
            print(f"error: {problem}", file=sys.stderr)
        return 1
    print("the assets match deploy/artifacts/ (SHA256SUMS):")
    for digest, name in assets:
        print(f"{digest}  {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
