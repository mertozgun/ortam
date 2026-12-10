"""The base image and kernels the harness registers: the pinned archives, not a new build.

A pin is a manifest of `images/build-*.sh`: `deploy/artifacts/base.json` and `kernel.json`,
which an installation downloads, and `lab-artifacts/*.json` next to this file, kernels only the
harness boots. The archive a pin names is taken from the image cache, or fetched into it from
`--artifacts` (a directory or a URL; by default the URL in `deploy/artifacts/url`, if there is
one), and is used only when its SHA-256 is the pinned one: any other archive stops the run.

The build scripts download from snapshot.ubuntu.com, so they run only when the run asks for it
(`--rebuild-images`), when the tree's inputs of the build are not the pin's (the tree would
build something else), or when the pinned archive is nowhere. The reason is printed and goes
into the receipt with how each artifact was obtained (`record()`).
"""

import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

SLICE_DIR = Path("/srv/ortam-bm-slice")
# Where images/build-*.sh write their artifacts and where deploy/setup.sh keeps the downloaded ones.
IMAGE_OUT = Path("/var/cache/ortam-images/out")


class Refused(Exception):
    """An archive is there under the pinned name, or came from the source, with other bytes.
    Its message names no source path or URL: it can end up in a receipt."""


class Unfetched(Exception):
    """The source could not give the archive (missing, unreachable, cut off). The message says
    what went wrong without the source's path or URL."""


class Settings:
    def __init__(self, repo=SLICE_DIR, out=IMAGE_OUT, rebuild=False, source=None):
        self.repo, self.out, self.rebuild, self.source = Path(repo), Path(out), rebuild, source


settings = Settings()
_record = []


def add_arguments(ap):
    ap.add_argument("--rebuild-images", action="store_true",
        help="build the base image and kernels with images/build-*.sh (from snapshot.ubuntu.com) instead of taking the pinned archives")
    ap.add_argument("--artifacts", metavar="DIR_OR_URL",
        help="where to fetch a pinned archive the image cache lacks (default: the URL in deploy/artifacts/url, if any)")


def configure(args):
    """Takes the flags; a directory is made absolute here, before a script changes directory."""
    source = args.artifacts
    if source and not _is_url(source):
        source = str(Path(source).resolve())
    settings.rebuild, settings.source = args.rebuild_images, source


def _is_url(source):
    return re.match(r"https?://", source, re.I) is not None


def record():
    """How each artifact of this run was obtained, for the receipt."""
    return [dict(entry) for entry in _record]


def base_image():
    """`(manifest, manifest_path, image_path)` of the base image."""
    return _obtain("build-base.sh", _pin_of("base", None), [], "base")


def kernel_image(abi=None):
    """`(manifest, manifest_path, image_path)` of the kernel with this ABI name (for example
    6.8.0-149), by default the one `images/build-kernel.sh` pins."""
    abi = abi or _default_abi()
    return _obtain("build-kernel.sh", _pin_of("kernel", f"{abi}-generic"), ["--abi", abi], f"kernel {abi}")


def _default_abi():
    found = re.search(r"^KERNEL_ABI=([0-9.-]+)$", (settings.repo / "images/build-kernel.sh").read_text(), re.M)
    if not found:
        raise RuntimeError("images/build-kernel.sh pins its kernel in a way this harness does not know")
    return found.group(1)


def _pins():
    return [settings.repo / "deploy/artifacts/base.json", settings.repo / "deploy/artifacts/kernel.json",
        *sorted((settings.repo / "spike/lab-artifacts").glob("*.json"))]


def _pin_of(kind, kernel_release):
    for path in _pins():
        pin = json.loads(path.read_text())
        if pin["kind"] == kind and (kernel_release is None or pin["kernel_release"] == kernel_release):
            return path
    return None


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def tree_inputs(script, abi=None):
    """The `inputs_sha256` the build script computes for this tree: its own expression, run after
    `common.sh` as in the script (which sets the locale `sort` uses)."""
    images = (settings.repo / "images").resolve()
    text = (images / script).read_text()
    found = re.search(r"^INPUTS_SHA256=\$\(.*?\| sha256sum \| cut -d' ' -f1\)$", text, re.S | re.M)
    if not found:
        raise RuntimeError(f"images/{script} computes its inputs in a way this harness does not know")
    done = subprocess.run(
        ["bash", "-c", f'set -euo pipefail; shopt -s inherit_errexit; HERE=$1 KERNEL_ABI=$2; . "$HERE/common.sh"; {found.group(0)}; echo "$INPUTS_SHA256"',
            "inputs", str(images), abi or ""],
        capture_output=True, text=True, timeout=60)
    if done.returncode != 0 or not re.fullmatch(r"[0-9a-f]{64}\n", done.stdout):
        raise RuntimeError(f"could not compute the inputs of images/{script}: {done.stderr.strip()}")
    return done.stdout.strip()


def _obtain(script, pin_path, extra, what):
    t0 = time.monotonic()
    pin = json.loads(pin_path.read_text()) if pin_path else None
    abi = extra[1] if extra else None
    if settings.rebuild:
        reason = "--rebuild-images"
    elif pin is None:
        reason = f"no pin names the {what}"
    else:
        _check_pin(pin, pin_path)
        tree = tree_inputs(script, abi)
        reason = None if tree == pin["inputs_sha256"] else \
            f"this tree's inputs of images/{script} ({tree[:12]}) are not the pin's ({pin['inputs_sha256'][:12]}): it builds another {what}"
    entry = {"what": what, "pin": str(pin_path.relative_to(settings.repo)) if pin_path else None}
    if reason is None:
        image_path, how, why = _pinned_archive(pin)
        if image_path:
            entry.update(how=how, version=pin["version"], sha256=pin["sha256"], archive_sha256=pin["archive_sha256"], matches_pin=True,
                seconds=round(time.monotonic() - t0, 1))
            _record.append(entry)
            print(f"== {what}: {pin['version']}, pinned archive {how}", flush=True)
            return pin, pin_path, image_path
        reason = why
    print(f"== {what}: building with images/{script}, because {reason}", flush=True)
    manifest, manifest_path, image_path, reused = _build(script, extra)
    archive_sha = sha256_of(image_path)
    if archive_sha != manifest["archive_sha256"]:
        raise Refused(f"{image_path} is not the archive its manifest names (SHA-256 {archive_sha}, manifest {manifest['archive_sha256']})")
    entry.update(how="reused_build" if reused else "built", reason=reason, version=manifest["version"], sha256=manifest["sha256"],
        archive_sha256=archive_sha, matches_pin=pin is not None and (manifest["version"], archive_sha) == (pin["version"], pin["archive_sha256"]),
        seconds=round(time.monotonic() - t0, 1))
    _record.append(entry)
    return manifest, manifest_path, image_path


def _check_pin(pin, pin_path):
    ok = re.fullmatch(r"[A-Za-z0-9._-]+\.img\.zst", pin["archive"]) and re.fullmatch(r"[0-9a-f]{64}", pin["archive_sha256"]) \
        and isinstance(pin["archive_bytes"], int) and pin["archive_bytes"] > 0
    if not ok:
        raise RuntimeError(f"{pin_path} is not a pinned manifest")


def _pinned_archive(pin):
    """`(path, how, None)` of the pinned archive in the image cache, fetched there if it was
    not; `(None, None, why)` when it is nowhere. Raises `Refused` for other bytes."""
    path = settings.out / pin["archive"]
    if path.exists():
        got = sha256_of(path)
        if got != pin["archive_sha256"]:
            raise Refused(f"{path} is not the pinned archive (SHA-256 {got}, pinned {pin['archive_sha256']}): remove it, and it is fetched or built again")
        return path, "reused", None
    source, named_by = (settings.source, "--artifacts") if settings.source else (_release_url(), "deploy/artifacts/url")
    if not source:
        return None, None, f"{pin['archive']} is not in {settings.out} and no --artifacts is given"
    try:
        fetch(source, pin, path, named_by)
    except Unfetched as e:
        return None, None, f"{pin['archive']} is not in {settings.out} and could not be fetched from {named_by}: {e}"
    return path, f"fetched from {named_by}", None


def _release_url():
    url_file = settings.repo / "deploy/artifacts/url"
    lines = [l.strip() for l in url_file.read_text().splitlines() if l.strip() and not l.strip().startswith("#")] if url_file.exists() else []
    return lines[0] if lines else None


def fetch(source, pin, dest, named_by="the source"):
    """Copies or downloads the pinned archive from a directory or a URL to `dest`, and keeps it
    only when its bytes hash to the pinned SHA-256. No more than the pinned size is written.
    A source that cannot give it raises `Unfetched`; other bytes raise `Refused`; an error of
    the image cache itself (a full disk) propagates as it is."""
    name, limit = pin["archive"], pin["archive_bytes"]
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{name}.{os.getpid()}.part")
    try:
        with _open_source(source, name) as src, open(tmp, "wb") as out:
            h, written = hashlib.sha256(), 0
            while chunk := _read(src):
                written += len(chunk)
                if written > limit:
                    raise Refused(f"{name} from {named_by} is larger than the pinned {limit} bytes: refused")
                h.update(chunk)
                out.write(chunk)
            if getattr(src, "length", None):
                # The download ended before its Content-Length: cut off, not other bytes.
                raise Unfetched(f"the download ended after {written} bytes")
        if h.hexdigest() != pin["archive_sha256"]:
            raise Refused(f"{name} from {named_by} is not the pinned archive (SHA-256 {h.hexdigest()}, pinned {pin['archive_sha256']}): refused")
        os.chmod(tmp, 0o644)
        os.replace(tmp, dest)
    finally:
        tmp.unlink(missing_ok=True)


def _open_source(source, name):
    try:
        if _is_url(source):
            return urllib.request.urlopen(f"{source.rstrip('/')}/{name}", timeout=60)
        return open(Path(source) / name, "rb")
    except (OSError, http.client.HTTPException) as e:
        if isinstance(e, urllib.error.HTTPError):
            e.close()
        raise Unfetched(_what_went_wrong(e)) from None


def _read(src):
    try:
        return src.read(1 << 20)
    except (OSError, http.client.HTTPException) as e:
        raise Unfetched(_what_went_wrong(e)) from None


def _what_went_wrong(e):
    """The error without the path or URL it may name."""
    if isinstance(e, urllib.error.HTTPError):
        return f"HTTP {e.code}"
    if isinstance(e, urllib.error.URLError) and isinstance(e.reason, BaseException):
        e = e.reason
    # Never an exception's own text: a TLS error's names the host it reached.
    if isinstance(e, ssl.SSLError):
        return f"{type(e).__name__} {getattr(e, 'reason', None) or ''}".strip()
    if isinstance(e, OSError) and isinstance(e.errno, int) and not isinstance(e, socket.gaierror):
        return os.strerror(e.errno)
    return type(e).__name__


def _build(script, extra):
    """Runs the build script, which reuses an earlier build of the same inputs unless
    --rebuild-images. Returns `(manifest, manifest_path, image_path, reused)`."""
    argv = [str(settings.repo / "images" / script), "--out", str(settings.out), *extra, *(["--rebuild"] if settings.rebuild else [])]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=1800)
    if done.returncode != 0:
        print(done.stdout[-4000:], done.stderr[-4000:], sep="\n", file=sys.stderr, flush=True)
        raise RuntimeError(f"images/{script} {' '.join(extra)} failed (exit {done.returncode})")
    manifest_path = Path(done.stdout.strip().splitlines()[-1])
    manifest = json.loads(manifest_path.read_text())
    return manifest, manifest_path, manifest_path.with_name(manifest["archive"]), "== reusing" in done.stdout
