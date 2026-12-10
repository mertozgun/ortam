#!/usr/bin/env python3
"""Replaces lab addresses, host names and account names in the receipts of an exported tree.

    scrub.py LABELS TREE
    scrub.py --verify LABELS TREE
    scrub.py --filter LABELS < IN > OUT

LABELS has one "<literal><TAB><label>" per line (# starts a comment). Every file under
TREE/docs/evidence/ is rewritten in place with each literal replaced by its label, in any case
and next to any letter or sign, but not inside a longer number: 203.0.113.1 never matches
inside 203.0.113.15, nor host-2 inside host-20; it does in 203.0.113.1.22, an address and its
port as tcpdump writes them. Nothing else in a file
changes, and nothing outside docs/evidence/ is touched. A JSON receipt must parse to the same
structure before and after, with only its strings changed by the same replacements; otherwise
the run fails and writes nothing.

Prints one line per changed file and label, "<path>\t<label>\t<count>", sorted, then a total.
The same LABELS and TREE give the same output and the same bytes; a second run changes nothing.

--verify fails when a literal stands anywhere in TREE, in any path or file, code included,
wherever no digit touches it: stricter than the scrub, so what the scrub left is refused. --filter scrubs standard
input to standard output, so the export can check a published file byte for byte.

No message names a literal, a key or a path as it is: paths are shown with labels put in and
with what check-private-details.py finds masked.
"""
import importlib.util
import json
import os
import re
import sys

SCOPE = os.path.join("docs", "evidence")
# Not inside a longer number, nor after one and a dot; anything else may stand next to it, a
# port after a dot included (a.b.c.d.22).
TOKEN_BEFORE = rb"(?<![0-9])(?<![0-9]\.)"
TOKEN_AFTER = rb"(?![0-9])"
LABEL = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
CHECKER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts", "check-private-details.py")
# No __pycache__ next to the checker: the export refuses a changed tooling directory.
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("check_private_details", CHECKER)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


def die(message):
    print(f"scrub: {message}", file=sys.stderr)
    sys.exit(1)


def read_labels(path):
    labels = {}
    with open(path, encoding="utf-8") as f:
        for number, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) != 2 or not parts[0] or not LABEL.match(parts[1]):
                die(f"{path}:{number}: expected <literal><TAB><label>, the label in a-z, 0-9 and -")
            literal, label = parts
            if literal.lower() in (k.lower() for k in labels):
                die(f"{path}:{number}: this literal is listed twice")
            labels[literal] = label
    if not labels:
        die(f"{path} lists nothing")
    return labels


class Scrubber:
    def __init__(self, labels):
        self.labels = {k.lower().encode(): v.encode() for k, v in labels.items()}
        # Longest first, so a literal that contains another wins.
        alternatives = b"|".join(re.escape(k) for k in sorted(self.labels, key=lambda k: (-len(k), k)))
        self.pattern = re.compile(TOKEN_BEFORE + b"(" + alternatives + b")" + TOKEN_AFTER, re.I)
        # What --verify refuses: a literal wherever no digit touches it.
        self.anywhere = re.compile(rb"(?<![0-9])(" + alternatives + rb")(?![0-9])", re.I)

    def bytes(self, data, counts=None):
        def replace(match):
            label = self.labels[match.group(1).lower()]
            if counts is not None:
                counts[label.decode()] = counts.get(label.decode(), 0) + 1
            return label

        return self.pattern.sub(replace, data)

    def text(self, value):
        return self.bytes(value.encode("utf-8")).decode("utf-8")

    def spans(self, value):
        """Where --verify finds a literal in a text, by character."""
        return [(m.start(), m.end()) for m in re.finditer(self.anywhere.pattern.decode(), value, re.I)]

    def show(self, path):
        """A path fit to print: labels put in, and the rest of what is private masked."""
        path = self.text(path)
        return checker.masked(path, self.spans(path) + [(s, e) for s, e, _ in checker.findings(path)])


def same_but_scrubbed(before, after, scrubber, where="$"):
    """The JSON value after the scrub is the one before with only its strings scrubbed."""
    if isinstance(before, dict):
        if not isinstance(after, dict) or len(before) != len(after):
            return f"{where}: an object lost or gained a key (two keys now have one name?)"
        for n, ((bk, bv), (ak, av)) in enumerate(zip(before.items(), after.items())):
            if scrubber.text(bk) != ak:
                return f"{where}: key {n} changed other than by a label"
            problem = same_but_scrubbed(bv, av, scrubber, f"{where}{{key {n}}}")
            if problem:
                return problem
        return None
    if isinstance(before, list):
        if not isinstance(after, list) or len(before) != len(after):
            return f"{where}: a list changed length"
        for i, (b, a) in enumerate(zip(before, after)):
            problem = same_but_scrubbed(b, a, scrubber, f"{where}[{i}]")
            if problem:
                return problem
        return None
    if isinstance(before, str):
        return None if scrubber.text(before) == after else f"{where}: a string changed other than by a label"
    if type(before) is not type(after) or before != after:
        return f"{where}: a number, boolean or null changed"
    return None


def check_json(path, before, after, scrubber):
    try:
        old = json.loads(before)
    except ValueError:
        return  # Not JSON before either: the byte replacement is all that happened.
    try:
        new = json.loads(after)
    except ValueError as e:
        die(f"{scrubber.show(path)}: no longer parses as JSON after the scrub (line {e.lineno})")
    problem = same_but_scrubbed(old, new, scrubber)
    if problem:
        die(f"{scrubber.show(path)}: {problem}")


def verify(scrubber, tree):
    """Every place in the tree where a literal still stands, shown without it."""
    places = []
    for directory, dirs, files in os.walk(tree):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for name in sorted(files) + [d for d in dirs if os.path.islink(os.path.join(directory, d))]:
            path = os.path.join(directory, name)
            relative = os.path.relpath(path, tree)
            shown = checker.masked(relative, scrubber.spans(relative) +
                                   [(s, e) for s, e, _ in checker.findings(relative)])
            if scrubber.spans(relative):
                places.append(f"{shown}: path")
            if os.path.islink(path):
                if scrubber.spans(os.readlink(path)):
                    places.append(f"{shown}: symlink target")
                continue
            with open(path, "rb") as f:
                data = f.read()
            for number, line in enumerate(data.split(b"\n"), 1):
                if scrubber.anywhere.search(line):
                    places.append(f"{shown}:{number}")
    return places


def main(argv):
    if len(argv) == 3 and argv[1] == "--filter":
        sys.stdout.buffer.write(Scrubber(read_labels(argv[2])).bytes(sys.stdin.buffer.read()))
        return
    if len(argv) == 4 and argv[1] == "--verify":
        places = verify(Scrubber(read_labels(argv[2])), argv[3])
        for place in places:
            print(f"{place}: listed private value")
        if places:
            die(f"{len(places)} places above still hold a value the labels list")
        print("scrub: no listed value is left")
        return
    if len(argv) != 3:
        die("usage: scrub.py LABELS TREE | scrub.py --verify LABELS TREE | scrub.py --filter LABELS")
    labels_path, tree = argv[1], argv[2]
    scrubber = Scrubber(read_labels(labels_path))
    root = os.path.join(tree, SCOPE)
    # Only real directories: a symlink here would send the writes outside the tree.
    for part in (os.path.join(tree, "docs"), root):
        if os.path.islink(part) or not os.path.isdir(part):
            die(f"{part} is not a directory")
    paths = []
    for directory, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(files):
            paths.append(os.path.join(directory, name))
    changes = {}
    for path in paths:
        if os.path.islink(path):
            continue
        with open(path, "rb") as f:
            before = f.read()
        counts = {}
        after = scrubber.bytes(before, counts)
        if after == before:
            continue
        # A label next to other text can make a literal again: a second run would change it.
        if scrubber.bytes(after) != after:
            die(f"{scrubber.show(path)}: scrubbing it twice gives another result; change the labels")
        if path.endswith(".json"):
            check_json(path, before, after, scrubber)
        changes[path] = (after, counts)
    # Written only once every file has passed its checks.
    report = []
    for path, (after, counts) in changes.items():
        with open(path, "r+b") as f:
            f.write(after)
            f.truncate()
        relative = scrubber.show(os.path.relpath(path, tree))
        report += [(relative, label, count) for label, count in counts.items()]
    for relative, label, count in sorted(report):
        print(f"{relative}\t{label}\t{count}")
    print(f"scrub: {sum(c for _, _, c in report)} replacements in {len(changes)} of {len(paths)} files under {SCOPE}")


if __name__ == "__main__":
    main(sys.argv)
