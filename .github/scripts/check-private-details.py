#!/usr/bin/env python3
"""Fails when the tree names a lab machine, a hosting account, a person or a private repository.

    check-private-details.py [DIR]

DIR is the tree to check: by default the git checkout this script is in (its tracked files);
any other directory, such as an exported tree, is checked file by file. Every path, symlink
target and file is read, docs/evidence/ and vendor/ included. A binary file (a NUL byte in its
first 8 KiB) is refused unless it is the upstream russh archive, byte for byte the one
vendor/russh/PROVENANCE.json pins (by SHA-256), which vendor/russh/verify.py checks too, or the
marker's BPF object, which CI compiles again from its source and compares byte for byte: its
printable strings are read like text.

docs/evidence/ holds JSON receipts (.json) and its README.md, nothing else. A receipt must be
UTF-8 without a byte order mark, parse, and repeat no key in an object; in a receipt and in the
README, a backslash may come only before " \\ n r t b f | or u, and a backslash-u escape may not
stand for a printable ASCII character. So the plain scan reads a receipt's text as a JSON decoder
would. The check guards against private details that land in receipts by accident, written as
tools write them; it is not built to find one hidden on purpose, which reading the diff does.

A private repository's receipts name lab machines until .github/publish/scrub.py replaces
them, so there run `.github/publish/export.sh --check`, which also refuses every value the
private labels list, anywhere. A finding is printed as its place and kind, never its text; a
path that holds a finding is printed with that part masked, so that a log does not carry it.

What is refused:
- an IPv4 address outside the special-purpose ranges (private, loopback, link-local, CGNAT,
  documentation, multicast), except those in PUBLIC_ALLOWED, written with dots
  (static.d.c.b.a.clients, ns1.a.b.c.d) or with dashes (ip-a-b-c-d, ec2-a-b-c-d-443);
- a global unicast IPv6 address;
- the name of a lab machine, of a test bucket or of a hosting project;
- a home directory on macOS (/Users/<name>);
- an e-mail address outside the domains in EMAIL_DOMAINS_ALLOWED;
- the name of the private predecessor repository.
"""
import fnmatch
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys

SPECIAL = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
    "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
)]
PUBLIC_ALLOWED = {
    "1.1.1.1": "Cloudflare's public resolver, a probe target",
    "8.8.8.8": "Google's public resolver, a probe target",
    "104.20.23.154": "a public web server the exp10 egress allowlist test allowed",
    "172.0.0.0": "a network around 172.16.0.0/12 in a firewall test",
    "1.2.3.4": "an example address in russh's examples",
    "37.120.161.53": "pijul.org in russh's known_hosts test",
    "2606:4700:4700::1111": "Cloudflare's public resolver, an IPv6 probe target",
}
EMAIL_DOMAINS_ALLOWED = ("openssh.com", "libssh.org", "pijul.org", "matt.ucc.asn.au", "example.com")
EMAIL_SUFFIXES_ALLOWED = (".example", ".invalid", ".test", ".localhost",
                          ".service", ".timer", ".socket", ".slice", ".target", ".mount", ".path")
PROVENANCE = "vendor/russh/PROVENANCE.json"
# Where the pinned archive may be; PROVENANCE.json alone could name any path.
BINARY_ALLOWED = "vendor/russh/upstream/russh-*.crate"
MARKER_OBJECT = "crates/capture/bpf/mark.bpf.o"
GLOBAL_UNICAST_V6 = ipaddress.ip_network((0x2000 << 112, 3))
NOT_GLOBAL_V6 = [ipaddress.ip_network(n) for n in ("fc00::/7", "2001:db8::/32")]

# A name of labels joined by one kind of separator: www.a.b.c.d.example, ip-a-b-c-d-443.
DOTTED = re.compile(r"[0-9A-Za-z]+(?:\.[0-9A-Za-z]+)+")
DASHED = re.compile(r"[0-9A-Za-z]+(?:-[0-9A-Za-z]+)+")
OCTET = re.compile(r"25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9]")
# An escape is a separator, not part of the next word, at any depth of nesting: a run of
# backslashes with the escape after it (n r t b f ", or u and four hex digits) is blanked, so a
# JSON body or repr() kept inside a JSON string (\\n, \\\\n) reads like plain text. The cost: a
# letter that only looks like an escape (the n of C:\new) is lost, never anything found wrongly.
# A slash is left alone, so \\/Users still shows /Users.
ESCAPE = re.compile(r'\\+(?:[nrtbf"]|u[0-9A-Fa-f]{4})?')
# A \u escape of a printable ASCII character, after an even run of backslashes (so a real one).
ASCII_ESCAPE = re.compile(rb"(?<!\\)(?:\\\\)*\\u00(?:[2-6][0-9A-Fa-f]|7[0-9A-Ea-e])")
RECEIPTS = "docs/evidence/"
README = "docs/evidence/README.md"
# A real escape (after an even run of backslashes) of a printable character other than these.
OTHER_ESCAPE = re.compile(rb'(?<!\\)(?:\\\\)*\\[^"\\nrtbfu|\x00-\x20\x7f-\xff]')
HEX_RUN = re.compile(r"[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:]*")
EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?![A-Za-z0-9-])")
# The bracket keeps this file from matching itself.
NAMED = [
    ("lab machine", re.compile(r"ortam-bm-(?:spike|lab-[0-9]+|fresh-[0-9]+|ctl-[0-9]+|dev-[0-9]+)(?![A-Za-z0-9])", re.I)),
    # Not the generated prefix in spike code, which is followed by "-{".
    ("test bucket", re.compile(r"ortam-bm-(?:test|inst)-[a-z0-9]+(?:-[a-z0-9]+)*(?![A-Za-z0-9])(?!-\{)", re.I)),
    ("hosting project id", re.compile(r"(?<![A-Za-z0-9])p[0-9]{7,}(?![A-Za-z0-9])", re.I)),
    ("home directory", re.compile(r"/Users/(?!Shared(?![A-Za-z0-9._-]))[A-Za-z0-9._-]{2,}", re.I)),
    ("private repository", re.compile(r"ortam-le[a]n", re.I)),
]


def public_ipv4(octets):
    address = ".".join(octets)
    ip = ipaddress.ip_address(address)
    return not any(ip in n for n in SPECIAL) and address not in PUBLIC_ALLOWED


def ipv4_spans(text):
    """(start, end) of each public IPv4 address in the text.

    Every name of dotted or dashed labels is split, and its runs of consecutive labels that are
    each an octet are read. A dashed run is read four at a time, since host names put an address
    between other numbers (ec2-a-b-c-d-443). A dotted run is an address only when it is exactly
    four long: longer ones are versions and OIDs."""
    for pattern, sep in ((DOTTED, "."), (DASHED, "-")):
        for name in pattern.finditer(text):
            labels, at = [], name.start()
            for label in name.group(0).split(sep):
                labels.append((label, at))
                at += len(label) + 1
            run = []
            for label, start in labels + [("", -1)]:
                if OCTET.fullmatch(label):
                    run.append((label, start))
                    continue
                windows = ([run] if len(run) == 4 else []) if sep == "." else \
                    [run[i:i + 4] for i in range(len(run) - 3)]
                for window in windows:
                    if public_ipv4([o for o, _ in window]):
                        yield window[0][1], window[-1][1] + len(window[-1][0])
                run = []


def ipv6_spans(text):
    """(start, end) of each global IPv6 address. In each run of hex digits and colons, the
    longest stretch of whole groups that is an address decides: a documentation or unique-local
    address is not read again from its tail (2001:db8:2123::1 stays a documentation address)."""
    for run in HEX_RUN.finditer(text):
        groups, at = [], run.start()
        for group in run.group(0).split(":"):
            groups.append((group, at))
            at += len(group) + 1
        parses = []
        for i in range(len(groups)):
            for j in range(len(groups), i, -1):
                start = groups[i][1]
                end = groups[j - 1][1] + len(groups[j - 1][0])
                candidate = text[start:end]
                if candidate.count(":") < 2:
                    continue
                try:
                    parses.append((start, end, ipaddress.IPv6Address(candidate)))
                except ValueError:
                    pass
        # Every address in the run, not only the first; a stretch inside one already found is not
        # read again.
        found = []
        for start, end, ip in parses:
            if any(s <= start and end <= e for s, e in found):
                continue
            if ip not in GLOBAL_UNICAST_V6 or not ip.is_global or text[start:end].lower() in PUBLIC_ALLOWED:
                continue
            inside = [p for p in parses if p[0] <= start and end <= p[1] and (p[0], p[1]) != (start, end)]
            if any(any(q in n for n in NOT_GLOBAL_V6) or q not in GLOBAL_UNICAST_V6 and q.is_private
                   for _, _, q in inside):
                continue
            found.append((start, end))
            yield start, end


def email_allowed(domain):
    domain = domain.lower()
    return domain in EMAIL_DOMAINS_ALLOWED or domain.endswith(EMAIL_SUFFIXES_ALLOWED)


def findings(text):
    """(start, end, kind) of every private detail in one line of text."""
    # The same length, so that columns stay right.
    text = ESCAPE.sub(lambda m: " " * len(m.group(0)), text)
    for start, end in ipv4_spans(text):
        yield start, end, "public address"
    for start, end in ipv6_spans(text):
        yield start, end, "public address"
    for match in EMAIL.finditer(text):
        if not email_allowed(match.group(1)):
            yield match.start(), match.end(), "e-mail address"
    for kind, pattern in NAMED:
        for match in pattern.finditer(text):
            yield match.start(), match.end(), kind


def masked(text, spans=None):
    """The text with every finding (or the given spans) replaced by <private>."""
    spans = sorted((s, e) for s, e, _ in findings(text)) if spans is None else sorted(spans)
    out, at = [], 0
    for start, end in spans:
        if start >= at:
            out.append(text[at:start])
            out.append("<private>")
            at = end
        elif end > at:
            at = end
    return "".join(out) + text[at:]


def receipt_form(relative, data):
    """Why a file under docs/evidence/ could hide text from a plain reading, or None."""
    if relative != README and not relative.endswith(".json"):
        return "a file in docs/evidence/ that is neither a .json receipt nor README.md"
    if OTHER_ESCAPE.search(data):
        return "escapes a printable character other than \" \\ n r t b f | u"
    if ASCII_ESCAPE.search(data):
        return "writes a printable character as a \\u escape"
    if relative == README:
        return None
    if data.startswith(b"\xef\xbb\xbf"):
        return "a JSON receipt with a byte order mark"

    def unique(pairs):
        if len({key for key, _ in pairs}) != len(pairs):
            raise ValueError("repeated key")
        return dict(pairs)

    try:
        json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    except ValueError:
        return "a JSON receipt that is not UTF-8, does not parse, or repeats a key"
    return None


def files_of(tree):
    if os.path.exists(os.path.join(tree, ".git")):
        # This checkout only: no repository or index chosen by the caller's environment.
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        listed = subprocess.run(["git", "-C", tree, "ls-files", "-z"], check=True, capture_output=True, env=env).stdout
        return sorted(os.fsdecode(p) for p in listed.split(b"\0") if p)
    out = []
    for directory, dirs, names in os.walk(tree):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        out += [os.path.relpath(os.path.join(directory, n), tree) for n in sorted(names)]
        # A symlink to a directory is not walked into; it is checked as a symlink.
        out += [os.path.relpath(os.path.join(directory, d), tree) for d in dirs if os.path.islink(os.path.join(directory, d))]
    return sorted(out)


def pinned_binary(tree, relative, data):
    """Whether this is the russh archive PROVENANCE.json pins, with the pinned bytes."""
    try:
        with open(os.path.join(tree, PROVENANCE), encoding="utf-8") as f:
            provenance = json.load(f)
        pinned = os.path.join(os.path.dirname(PROVENANCE), provenance["archive"])
        return (fnmatch.fnmatchcase(relative, BINARY_ALLOWED) and relative == os.path.normpath(pinned)
                and hashlib.sha256(data).hexdigest() == provenance["sha256"])
    except (OSError, ValueError, KeyError, TypeError):
        return False


def check_file(tree, relative):
    """Yields (place, kind) for one path; the place never holds a finding's text."""
    shown = masked(relative)
    for start, _, kind in findings(relative):
        yield f"{shown}: path, column {start + 1}", kind
    path = os.path.join(tree, relative)
    if os.path.islink(path):
        # A receipt is a regular file: a link would let one be read only by its target's rules.
        if relative in ("docs", RECEIPTS.rstrip("/")) or relative.startswith(RECEIPTS):
            yield shown, "a symlink in or on docs/evidence/"
        for start, _, kind in findings(os.readlink(path)):
            yield f"{shown}: symlink target, column {start + 1}", kind
        return
    if not os.path.isfile(path):
        return
    with open(path, "rb") as f:
        data = f.read()
    if relative.startswith(RECEIPTS):
        problem = receipt_form(relative, data)
        if problem:
            yield shown, problem
    if b"\0" in data[:8192]:
        if relative != MARKER_OBJECT:
            if not pinned_binary(tree, relative, data):
                yield shown, "binary file (it cannot be read for private details)"
            return
        data = b"\n".join(re.findall(rb"[\x20-\x7e]{4,}", data))
    text = data.decode("utf-8", "replace")
    for number, line in enumerate(text.splitlines(), 1):
        for start, _, kind in findings(line):
            yield f"{shown}:{number}:{start + 1}", kind


def main(argv):
    args = argv[1:]
    if len(args) > 1 or args and args[0].startswith("-"):
        print("usage: check-private-details.py [DIR]", file=sys.stderr)
        return 2
    if args:
        tree = args[0]
    else:
        here = os.path.dirname(os.path.abspath(__file__))
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        tree = subprocess.run(["git", "-C", here, "rev-parse", "--show-toplevel"], check=True,
                              capture_output=True, text=True, env=env).stdout.strip()
    if not os.path.isdir(tree):
        print(f"check-private-details: {tree} is not a directory", file=sys.stderr)
        return 2
    places = set()
    for relative in files_of(tree):
        for place, kind in check_file(tree, relative):
            places.add((place, kind))
    for place, kind in sorted(places):
        print(f"{place}: {kind}")
    if places:
        print(f"error: {len(places)} private details above; remove them, or, in the private repository, "
              "list the lab's names in .github/publish/labels.tsv", file=sys.stderr)
        return 1
    print("no private details found")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
