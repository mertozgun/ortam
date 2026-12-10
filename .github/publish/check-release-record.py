#!/usr/bin/env python3
"""Checks a release's record, docs/releases/<tag>.md, in the tree of the current directory.

    check-release-record.py <tag>

The record names the qualified commit, and each earlier candidate whose receipts count with what
differs from the qualified commit, each with its full object name:

    Qualified commit: <commit>
    Earlier candidate: <commit>: <what differs>

and copies every item under "## Bare metal" in docs/release-checklist.md. Each of its items is
ticked (`- [x] `) and starts with the checklist item's text (a link compared by its text alone,
since the record's links start from docs/releases/). Then either it names at least one receipt,
as `docs/evidence/<receipt>.json` or a link to `../evidence/<receipt>.json`, each of which exists
and was made at the qualified commit or a candidate (its `provenance.git_commit`, else the release
a qualification item ran, `facts.fixed_commit`, else `git_commit` or `commit`), or it is waived:
`waived: <reason>; approved by <name> <YYYY-MM-DD>`. Receipts and waivers go on the item's own line.
A receipt that says it failed (`all_passed` not true, `passed` or `heavy_gate.passed` false, or an
`outcome` other than "completed") is refused, except an exp14 receipt on exp14's item; what else a receipt says is for the person who writes
the record to read. A gate the item names in backticks must have passed in at least one of its
receipts: `g1_gate` true; `heavy_gate` passed at the ADR's scale (`adr_scale`) with the sandwich's
latency judged "no worse". On the item that names exp14's script, each receipt counts for the
gates that passed in it (`gates`, with `gates_requested`), so a run of some gates and a rerun of
others add up: together they must pass every gate of exp14's `GATES`, and none may have left a
volume group behind. The item that names `--gc-interval-secs` needs a passed receipt of exp16 run
with the GC loop on: `provenance.control_flags.gc_interval_secs` above 0 and `all_passed` true;
the item that names exp16 without it, one with the loop off, whose checks are the stricter.

Prints every problem and exits 1 if there is one; otherwise prints each waiver, one per line,
starting with "waived: ".
"""
import datetime
import json
import os
import re
import sys

ITEM = re.compile(r"- \[( |x|X)\] (.*)")
RECEIPT = re.compile(r"(?:docs|\.\.)/evidence/([^\s`()\[\]<>,;#/]+\.json)")
LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")
WAIVER = re.compile(r"waived: (.+); approved by (.+) (\d{4}-\d{2}-\d{2})\.?$")
QUALIFIED = re.compile(r"Qualified commit: ([0-9a-f]{40})")
CANDIDATE = re.compile(r"Earlier candidate: ([0-9a-f]{40}): (\S.*)")
SHORT = re.compile(r"[0-9a-f]{7,40}")
EXP14 = "spike/exp14_vertical_slice_2node.py"
# The gates of exp40 that a checklist item can name, and how a receipt shows each passed.
GATES = {
    "g1_gate": lambda receipt: receipt.get("g1_gate") is True,
    "heavy_gate": lambda receipt: isinstance(gate := receipt.get("heavy_gate"), dict) and gate.get("passed") is True
    and gate.get("adr_scale") is True and gate.get("latency") == "no worse",
}


def text(item):
    return LINK.sub(r"\1", item)


def bare_metal_items(checklist):
    items, inside = [], False
    for line in checklist.splitlines():
        if line.startswith("## "):
            inside = line == "## Bare metal"
        elif inside and (item := ITEM.fullmatch(line)):
            items.append(text(item.group(2)))
    return items


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            receipt = json.load(f)
    except (OSError, ValueError):
        return None
    return receipt if isinstance(receipt, dict) else None


def exp14_passed(receipt):
    """The gates an exp14 receipt shows passed, as 14A, 14B...; None for another kind of receipt."""
    if not isinstance(receipt.get("gates"), dict) or "gates_requested" not in receipt:
        return None
    return {key[:3].upper() for key, gate in receipt["gates"].items() if isinstance(gate, dict) and gate.get("passed") is True}


EXP16 = "spike/exp16_restore_drill.py"


def gc_loop_off(receipt):
    """Whether a receipt is of exp16 run with Control's GC loop off, as every run was before the
    receipt recorded it."""
    flags = (receipt.get("provenance") or {}).get("control_flags") if isinstance(receipt.get("provenance"), dict) else None
    interval = flags.get("gc_interval_secs", 0) if isinstance(flags, dict) else 0
    return (receipt.get("experiment") == "exp16-restore-drill" and type(interval) is int and interval == 0
            and receipt.get("all_passed") is True)


def gc_loop_on(receipt):
    """Whether a receipt is of exp16 run with Control's GC loop on."""
    flags = (receipt.get("provenance") or {}).get("control_flags") if isinstance(receipt.get("provenance"), dict) else None
    interval = flags.get("gc_interval_secs") if isinstance(flags, dict) else None
    return (receipt.get("experiment") == "exp16-restore-drill" and type(interval) is int and interval > 0
            and receipt.get("all_passed") is True)


def exp14_gates():
    """Every gate of exp14 in this tree, as 14A, 14B..., or None."""
    try:
        with open(EXP14, encoding="utf-8") as f:
            found = re.search(r'^GATES = "([A-Z]+)"$', f.read(), re.M)
    except OSError:
        return None
    return {f"14{letter}" for letter in found.group(1)} if found else None


def failed(receipt, exp14_item):
    """Why a receipt says it failed, or None."""
    if exp14_item and exp14_passed(receipt) is not None:
        left = receipt.get("volume_groups_left")
        if isinstance(left, dict) and any(left.values()):
            return "it left volume groups behind"
        return None
    if "all_passed" in receipt and receipt["all_passed"] is not True:
        return f"all_passed is {json.dumps(receipt['all_passed'])}"
    if "outcome" in receipt and receipt["outcome"] != "completed":
        return f"outcome is {json.dumps(receipt['outcome'])}"
    if receipt.get("passed") is False:
        return "passed is false"
    if isinstance(receipt.get("heavy_gate"), dict) and receipt["heavy_gate"].get("passed") is False:
        return "heavy_gate.passed is false"
    return None


def receipt_commit(receipt):
    """The commit a receipt says it was made at, or None."""
    if receipt is None:
        return None
    provenance, facts = receipt.get("provenance"), receipt.get("facts")
    for value in (provenance.get("git_commit") if isinstance(provenance, dict) else None,
                  facts.get("fixed_commit") if isinstance(facts, dict) else None,
                  receipt.get("git_commit"), receipt.get("commit")):
        if isinstance(value, str) and SHORT.fullmatch(value):
            return value
    return None


def real_date(text):
    try:
        datetime.date.fromisoformat(text)
    except ValueError:
        return False
    return True


def check(tag):
    """(problems, waivers)"""
    record_path = f"docs/releases/{tag}.md"
    if not os.path.isfile(record_path):
        return [f"{record_path} does not exist: copy the Bare metal items of docs/release-checklist.md into it"], []
    with open("docs/release-checklist.md", encoding="utf-8") as f:
        wanted = bare_metal_items(f.read())
    if not wanted:
        return ["docs/release-checklist.md has no items under \"## Bare metal\""], []
    with open(record_path, encoding="utf-8") as f:
        lines = f.read().splitlines()
    qualified = [m.group(1) for line in lines if (m := QUALIFIED.fullmatch(line))]
    candidates = [m.group(1) for line in lines if (m := CANDIDATE.fullmatch(line))]
    found, items, waivers = [], [], []
    if len(qualified) != 1:
        found.append(f"{record_path} names no single qualified commit (a line `Qualified commit: <full commit>`)")
    commits = qualified + candidates
    for number, line in enumerate(lines, 1):
        item = ITEM.fullmatch(line)
        if not item:
            continue
        item_text = text(item.group(2))
        items.append(item_text)
        where = f"{record_path}:{number}"
        if item.group(1) == " ":
            found.append(f"{where}: not ticked")
        if (waiver := WAIVER.search(item_text)) and not real_date(waiver.group(3)):
            found.append(f"{where}: the waiver's date {waiver.group(3)} is not a date")
        if waiver:
            waivers.append(f"waived: {item_text[:waiver.start()].strip()} ({waiver.group(1)}; "
                           f"approved by {waiver.group(2)} {waiver.group(3)})")
            continue
        receipts = [f"docs/evidence/{name}" for name in RECEIPT.findall(line)]
        loaded = [receipt for path in receipts if (receipt := load(path)) is not None]
        # The rules an item gets come from the checklist's text of it, not from what the record
        # adds after it (a note that names a flag changes nothing).
        checklist_text = max((want for want in wanted if item_text.startswith(want)), key=len, default="")
        for gate in sorted(set(re.findall(r"`(" + "|".join(GATES) + r")\b", checklist_text))):
            if receipts and not any(GATES[gate](receipt) for receipt in loaded):
                found.append(f"{where}: no receipt shows that {gate} passed")
        if "--gc-interval-secs" in checklist_text:
            if receipts and not any(gc_loop_on(receipt) for receipt in loaded):
                found.append(f"{where}: no receipt is of the restore drill with the GC loop on "
                             "(provenance.control_flags.gc_interval_secs above 0)")
        elif f"`{EXP16}`" in checklist_text:
            if receipts and not any(gc_loop_off(receipt) for receipt in loaded):
                found.append(f"{where}: no receipt is of the restore drill with the GC loop off "
                             "(provenance.control_flags.gc_interval_secs 0 or absent)")
        exp14_item = f"`{EXP14}`" in checklist_text
        if exp14_item and receipts:
            shown = [passed for receipt in loaded if (passed := exp14_passed(receipt)) is not None]
            every = exp14_gates()
            if every is None:
                found.append(f"{where}: cannot read the gates of exp14 from {EXP14}")
            elif missing := every - set().union(set(), *shown):
                found.append(f"{where}: no receipt shows that exp14's {', '.join(sorted(missing))} passed")
        if not receipts:
            found.append(f"{where}: names no receipt (docs/evidence/<receipt>.json) and is not waived "
                         "(waived: <reason>; approved by <name> <YYYY-MM-DD>)")
        for receipt in receipts:
            if not os.path.isfile(receipt):
                found.append(f"{where}: {receipt} does not exist")
            elif not (commit := receipt_commit(load(receipt))):
                found.append(f"{where}: {receipt} names no commit it was made at")
            elif why := failed(load(receipt), exp14_item):
                found.append(f"{where}: {receipt} says it failed: {why}")
            elif commits and not any(full.startswith(commit) for full in commits):
                found.append(f"{where}: {receipt} was made at {commit}, neither the qualified commit nor an earlier candidate")
    found += [f"{record_path} leaves out the checklist item: {want}"
              for want in wanted if not any(item.startswith(want) for item in items)]
    return found, waivers


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: check-release-record.py <tag>")
    found, waivers = check(sys.argv[1])
    for line in found or waivers:
        print(line)
    sys.exit(1 if found else 0)


if __name__ == "__main__":
    main()
