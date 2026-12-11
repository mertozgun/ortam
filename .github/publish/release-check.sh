#!/usr/bin/env bash
# Our side of a release, after export.sh: checks the release commit, the release notes and the
# two image archives, stages what the owner uploads, and prints the one command that creates the
# release; after the owner ran it, checks what GitHub holds.
#
#   .github/publish/release-check.sh --notes NOTES --record RECORD --stage STAGE COMMIT BASE_ARCHIVE KERNEL_ARCHIVE
#   .github/publish/release-check.sh --verify-published RECORD
#
# RECORD is the export-record.txt that `export.sh --repository OWNER/REPOSITORY --tag vX.Y.Z
# COMMIT OUT` wrote: its source_commit must be COMMIT, and its release_url and published_commit
# give the repository, the tag and the target of the release.
#
# COMMIT's tree, checked out in a temporary directory (never the working tree) and compared with
# its blobs byte for byte, passes what docs/release-checklist.md runs by script: no pending marker
# in COMMIT (its git grep), every `git clone` of README.md and docs/operations/install.md naming
# the record's tag (`--branch` or `-b`), check-links.py, `export.sh --check COMMIT`, the unit tests of
# .github/publish, deploy and images, vendor/russh/verify.py, .github/scripts/cargo-audit.sh
# (cargo audit on the advisories of today), and check-release-record.py: the release's record,
# docs/releases/TAG.md, has every bare-metal item of the checklist ticked, each with receipts made
# at the qualified commit or an earlier candidate it names, or waived with a reason, a name and a
# date. The summary lists every waiver. The record's qualified commit and earlier candidates are
# COMMIT or before it, and COMMIT differs from the qualified commit only where the checklist allows
# (docs/, README.md, .github/publish/, qualification/, spike/).
# Then the archives (below) and, last, CI must have passed on the published commit, pushed to main
# of the record's repository: `gh run list` shows that the newest push run of ci.yml succeeded. CI runs
# what this script does not: Cargo build, test and clippy, shellcheck and its other checks.
#
# NOTES, the release notes, holds no placeholder (anything between < and > on one line but a
# URL, a pending marker included, or vX.Y.Z), and no private detail: check-private-details.py finds
# nothing in it, and no value that COMMIT's .github/publish/labels.tsv lists stands in it
# (scrub.py --verify).
#
# BASE_ARCHIVE and KERNEL_ARCHIVE are copied into STAGE, a new directory outside the checkout,
# and the copies must pass COMMIT's release-assets.py against COMMIT's deploy/artifacts/ pins.
# STAGE gets them, release-notes.md (the copy of NOTES that was checked) and SHA256SUMS, written
# last; it is made once every check passed, and refused if anything stands at its path then. The
# command printed last names the files in STAGE and the tag, repository and target from RECORD.
#
# --verify-published reads the release with `gh release view` and the tag with `gh api`, and
# checks that the tag is a plain tag on RECORD's published commit, that the release is RECORD's
# tag and target and not a draft, and that its assets are exactly the two pinned archives, by
# name, size and, where gh gives it, SHA-256. Run it in the private checkout or in the export's
# ortam repository.
set -euo pipefail

die() { echo "release-check: $*" >&2; exit 1; }
say() { echo "release-check: $*"; }
# Only this script's settings: no repository chosen by the caller's environment, and none of
# the user's or the system's git configuration, attributes or hooks.
while read -r variable; do unset "$variable"; done < <(git rev-parse --local-env-vars)
# The script's own text matching in the C locale, as export.sh; the test suites it runs get the
# caller's locale back, as CI runs them.
CALLER_LC_ALL=${LC_ALL-} CALLER_LC_ALL_SET=${LC_ALL+1}
export LC_ALL=C
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_ATTR_NOSYSTEM=1 GIT_NO_REPLACE_OBJECTS=1 \
    GIT_CONFIG_COUNT=3 GIT_CONFIG_KEY_0=core.quotePath GIT_CONFIG_VALUE_0=false \
    GIT_CONFIG_KEY_1=core.hooksPath GIT_CONFIG_VALUE_1=/dev/null \
    GIT_CONFIG_KEY_2=core.attributesFile GIT_CONFIG_VALUE_2=/dev/null PYTHONDONTWRITEBYTECODE=1
umask 022
# cd prints the directory it found through CDPATH, which $(...) would capture.
unset CDPATH
HERE=$(dirname -- "$0")
case "$HERE" in /*) ;; *) HERE=./$HERE ;; esac
HERE=$(cd -- "$HERE" && pwd -P)
SRC=$(git -C "$HERE" rev-parse --show-toplevel)
# The same forms export.sh writes.
OWNER_FORM='^[A-Za-z0-9][A-Za-z0-9-]*$'
NAME_FORM='^[A-Za-z0-9._-]+$'
TAG_FORM='^v[0-9]+\.[0-9]+\.[0-9]+$'
OBJECT_FORM='^[0-9a-f]{40}([0-9a-f]{24})?$'
# Written in two parts, so that this file does not hold the marker it looks for.
MARKER='<!-- pending'':'
USAGE="usage: release-check.sh --notes NOTES --record RECORD --stage STAGE COMMIT BASE_ARCHIVE KERNEL_ARCHIVE | release-check.sh --verify-published RECORD"

verify=0 NOTES="" RECORD="" STAGE=""
if [ "${1:-}" = --verify-published ]; then
    [ $# -eq 2 ] || die "$USAGE"
    verify=1 RECORD=$2
else
    while [ $# -gt 3 ]; do
        case "$1" in
            --notes) NOTES=${2:?a file}; shift 2 ;;
            --record) RECORD=${2:?a file}; shift 2 ;;
            --stage) STAGE=${2:?a new directory}; shift 2 ;;
            *) break ;;
        esac
    done
    [ $# -eq 3 ] && [ -n "$NOTES" ] && [ -n "$RECORD" ] && [ -n "$STAGE" ] || die "$USAGE"
    COMMIT=$1 BASE=$2 KERNEL=$3
    [ -f "$NOTES" ] || die "$NOTES is not a file"
    for archive in "$BASE" "$KERNEL"; do [ -f "$archive" ] || die "$archive is not a file"; done
    STAGE_NAME=$(basename -- "$STAGE")
    case "$STAGE_NAME" in ""|.|..|/) die "STAGE must name a new directory" ;; esac
    PARENT=$(dirname -- "$STAGE")
    case "$PARENT" in /*) ;; *) PARENT=./$PARENT ;; esac
    PARENT=$(cd -- "$PARENT" && pwd -P) || die "the directory STAGE goes in does not exist"
    STAGE=$PARENT/$STAGE_NAME
    [ ! -e "$STAGE" ] && [ ! -L "$STAGE" ] || die "$STAGE exists: give a new directory"
    [ -w "$PARENT" ] || die "$PARENT is not writable"
    case "$STAGE/" in "$SRC"/*) die "stage outside the checkout ($SRC)" ;; esac
    # gh release create reads FILE#LABEL as an asset with a label.
    case "$STAGE" in *"#"*) die "STAGE's path has a #, which gh release create reads as a label: give another" ;; esac
fi

# The record's first part, "key value" lines up to the first empty line.
[ -f "$RECORD" ] || die "$RECORD is not a file"
[ "$(head -n 1 <"$RECORD")" = "# Private record of an export. Do not publish." ] ||
    die "$RECORD is not an export record (export-record.txt)"
RECORD_DIR=$(dirname -- "$RECORD")
case "$RECORD_DIR" in /*) ;; *) RECORD_DIR=./$RECORD_DIR ;; esac
RECORD=$(cd -- "$RECORD_DIR" && pwd -P)/$(basename -- "$RECORD")
record_value() {
    sed '/^$/q' <"$RECORD" | awk -v key="$1" '$1 == key { n++; value = $2; fields = NF }
        END { if (n == 1 && fields == 2) print value; exit !(n == 1 && fields == 2) }'
}
SOURCE_COMMIT=$(record_value source_commit) || die "the record has no single source_commit line"
PUBLISHED_COMMIT=$(record_value published_commit) || die "the record has no single published_commit line"
RELEASE_URL=$(record_value release_url) || die "the record has no single release_url line"
[[ "$SOURCE_COMMIT" =~ $OBJECT_FORM ]] && [[ "$PUBLISHED_COMMIT" =~ $OBJECT_FORM ]] ||
    die "the record's source_commit or published_commit is not a full object name"
[[ "$RELEASE_URL" =~ ^https://github\.com/([^/]+)/([^/]+)/releases/download/([^/]+)$ ]] ||
    die "the record's release_url is not https://github.com/OWNER/REPOSITORY/releases/download/TAG"
OWNER=${BASH_REMATCH[1]} NAME=${BASH_REMATCH[2]} TAG=${BASH_REMATCH[3]}
[[ "$OWNER" =~ $OWNER_FORM ]] && [[ "$NAME" =~ $NAME_FORM ]] && [ "$NAME" != . ] && [ "$NAME" != .. ] &&
    [[ "$TAG" =~ $TAG_FORM ]] || die "the record's release_url has a repository or tag of another form than export.sh writes"
# With the host, so that a GH_HOST of the caller's cannot send gh elsewhere.
REPOSITORY=github.com/$OWNER/$NAME

# Named with TMPDIR, which mktemp -d alone ignores on macOS; absolute, for the checks run elsewhere.
# "./" before a relative one: cd would read "-" as OLDPWD.
case "${TMPDIR:-/tmp}" in /*) TMPDIR=${TMPDIR:-/tmp} ;; *) TMPDIR=./$TMPDIR ;; esac
TMPDIR=$(cd -- "$TMPDIR" && pwd -P) || die "TMPDIR is not a directory"
export TMPDIR
WORK=$(mktemp -d "$TMPDIR/release-check.XXXXXX")
TREE="" STAGING=""
cleanup() {
    # TREE is set before git worktree add runs, so an interrupted add is cleaned up too.
    if [ -n "$TREE" ] && ! git -C "$SRC" worktree remove --force "$TREE" >/dev/null 2>&1 &&
        git -C "$SRC" worktree list --porcelain | grep -xF "worktree $TREE" >/dev/null; then
        echo "release-check: could not remove the temporary checkout $TREE; once it is gone, git worktree prune drops its record" >&2
    fi
    rm -rf "${WORK:?}" || true
    if [ -n "$STAGING" ]; then rm -rf "${STAGING:?}" || true; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

if [ "$verify" = 1 ]; then
    # The pins are the same in both commits: the export changes only receipts and the url file.
    PINS_COMMIT=""
    for commit in "$SOURCE_COMMIT" "$PUBLISHED_COMMIT"; do
        if git -C "$SRC" cat-file -e "$commit^{commit}" 2>/dev/null; then PINS_COMMIT=$commit; break; fi
    done
    [ -n "$PINS_COMMIT" ] ||
        die "neither the record's source commit nor its published commit is here: run this in the private checkout or in the export's ortam"
    for kind in base kernel; do
        git -C "$SRC" show "$PINS_COMMIT:deploy/artifacts/$kind.json" >"$WORK/$kind.json" ||
            die "$PINS_COMMIT has no deploy/artifacts/$kind.json"
    done
    command -v gh >/dev/null || die "gh is not installed"
    gh release view "$TAG" --repo "$REPOSITORY" --json tagName,targetCommitish,isDraft,assets >"$WORK/release.json" ||
        die "gh release view $TAG --repo $REPOSITORY failed (above)"
    gh api --hostname github.com "repos/$OWNER/$NAME/git/ref/tags/$TAG" >"$WORK/tag.json" ||
        die "gh api could not read the tag $TAG of $REPOSITORY (above)"
    python3 -I -c 'import json, os, sys
release, ref = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
tag, target = sys.argv[3], sys.argv[4]
pins = []
for path in sys.argv[5:]:
    pin = json.load(open(path))
    name, size, digest = pin.get("archive"), pin.get("archive_bytes"), pin.get("archive_sha256")
    if not isinstance(name, str) or type(size) is not int or not isinstance(digest, str):
        sys.exit(f"release-check: {os.path.basename(path)} does not pin an archive name, size and SHA-256")
    pins.append((name, size, "sha256:" + digest))
problems = []
obj = ref.get("object") or {}
kind, sha = obj.get("type"), obj.get("sha")
if ref.get("ref") != "refs/tags/" + tag or kind != "commit" or sha != target:
    problems.append(f"the tag points at a {kind!r} {sha!r}, not at the record published_commit {target!r} as a plain tag")
got_tag, got_target = release.get("tagName"), release.get("targetCommitish")
if got_tag != tag:
    problems.append(f"the release tag is {got_tag!r}, the record {tag!r}")
if got_target != target:
    problems.append(f"the target is {got_target!r}, the record published_commit {target!r}")
if release.get("isDraft") is not False:
    problems.append("the release is a draft: publish it")
assets = release.get("assets") or []
got, want = sorted((a.get("name"), a.get("size")) for a in assets), sorted((n, s) for n, s, _ in pins)
if got != want:
    problems.append(f"the assets are {got}, the pins {want} (name, bytes)")
else:
    pinned = {n: d for n, _, d in pins}
    for asset in assets:
        name, digest = asset["name"], asset.get("digest")
        if digest and digest != pinned[name]:
            problems.append(f"{name}: digest {digest}, the pin {pinned[name]}")
for problem in problems:
    print(f"release-check: {problem}", file=sys.stderr)
if problems:
    sys.exit(1)
unchecked = ", ".join(sorted(a["name"] for a in assets if not a.get("digest")))
if unchecked:
    print(f"release-check: the assets are the two pinned archives by name and size; gh gives no digest for "
          f"{unchecked}, so their bytes are not checked here: release-assets.py --download (step 9) checks them")
else:
    print("release-check: the assets are the two pinned archives, by name, size and SHA-256")' "$WORK/release.json" "$WORK/tag.json" "$TAG" "$PUBLISHED_COMMIT" "$WORK/base.json" "$WORK/kernel.json" ||
        die "the release $TAG on $REPOSITORY is not the one the record and the pins describe"
    say "the release $TAG on $REPOSITORY is a plain tag on $PUBLISHED_COMMIT, not a draft"
    say "next: in the published repository, .github/publish/release-assets.py --download"
    exit 0
fi

COMMIT=$(git -C "$SRC" rev-parse --verify --quiet "$COMMIT^{commit}") || die "$COMMIT is not a commit here"
[ "$COMMIT" = "$SOURCE_COMMIT" ] ||
    die "the record is of an export of $SOURCE_COMMIT, not of $COMMIT: export this commit again"

# The commit's tree, in a checkout of its own that shares this repository's objects; every file
# byte for byte its blob, so that no filter or line-ending setting of this repository changed it.
TREE=$WORK/tree
git -C "$SRC" worktree add --quiet --detach "$TREE" "$COMMIT" >"$WORK/worktree.log" 2>&1 ||
    { cat "$WORK/worktree.log"; die "could not check out $COMMIT in a temporary directory"; }
git -C "$TREE" ls-files -s >"$WORK/ls-files"
{ grep -v '^120000 ' "$WORK/ls-files" || [ $? = 1 ]; } >"$WORK/index"
cut -f2 "$WORK/index" | (cd "$TREE" && git hash-object --no-filters --stdin-paths) >"$WORK/hashes"
cut -d' ' -f2 "$WORK/index" | cmp -s - "$WORK/hashes" ||
    die "the checkout of $COMMIT is not byte for byte its blobs: a filter or line-ending setting of this repository changed it"

# The notes as they will be uploaded, checked as the export checks a tree; a finding is printed
# masked. Placeholders are shown only once nothing private was found.
mkdir "$WORK/notes"
cp -- "$NOTES" "$WORK/notes/release-notes.md"
python3 -I "$TREE/.github/scripts/check-private-details.py" "$WORK/notes" >"$WORK/notes-check.txt" 2>&1 ||
    { cat "$WORK/notes-check.txt"; die "private details in the release notes (above)"; }
if git -C "$SRC" cat-file -e "$COMMIT:.github/publish/labels.tsv" 2>/dev/null; then
    git -C "$SRC" show "$COMMIT:.github/publish/labels.tsv" >"$WORK/labels.tsv"
    python3 -I "$TREE/.github/publish/scrub.py" --verify "$WORK/labels.tsv" "$WORK/notes" >"$WORK/notes-verify.txt" 2>&1 ||
        { cat "$WORK/notes-verify.txt"; die "values the labels list are in the release notes (above)"; }
fi
status=0
python3 -I -c 'import re, sys
url = re.compile(r"<[A-Za-z][A-Za-z0-9+.-]*://[^<>\s]+>")
marker = sys.argv[2]
found = False
for number, line in enumerate(open(sys.argv[1], encoding="utf-8", errors="replace"), 1):
    # The marker wherever it stands, closed on its line or not.
    if marker in line:
        print(f"release-notes.md:{number}:{marker}")
        found = True
    for match in re.finditer(r"<[^<>\n]*>|vX\.Y\.Z", line):
        if marker in match.group(0) or url.fullmatch(match.group(0)) and "vX.Y.Z" not in match.group(0):
            continue
        print(f"release-notes.md:{number}:{match.group(0)}")
        found = True
sys.exit(3 if found else 0)' "$WORK/notes/release-notes.md" "$MARKER" || status=$?
case "$status" in
    0) ;;
    3) die "placeholders are left in the release notes (above, by line)" ;;
    *) die "could not read the release notes for placeholders" ;;
esac
say "ok: the release notes hold no placeholder and no private detail"

failed=0
caller_locale() {
    if [ -n "$CALLER_LC_ALL_SET" ]; then export LC_ALL=$CALLER_LC_ALL; else unset LC_ALL; fi
}
check() {
    local label=$1
    shift
    # Their temporary files go into WORK, so the cleanup removes them however the script ends.
    mkdir -p "$WORK/tmp"
    if (cd "$TREE" && caller_locale && TMPDIR=$WORK/tmp "$@") >"$WORK/check.log" 2>&1 </dev/null; then
        say "ok: $label"
    else
        cat "$WORK/check.log"
        echo "release-check: FAILED: $label" >&2
        failed=$((failed + 1))
    fi
}
# The record's commits are of this history, and the release is the qualified product.
the_product_is_the_qualified_commit() {
    local record="docs/releases/$TAG.md" qualified commit
    qualified=$(sed -n 's/^Qualified commit: \([0-9a-f]\{40\}\)$/\1/p' "$record" 2>/dev/null)
    [ "$(printf '%s' "$qualified" | grep -c .)" = 1 ] || { echo "$record names no single qualified commit"; return 1; }
    for commit in $qualified $(sed -n 's/^Earlier candidate: \([0-9a-f]\{40\}\): .*/\1/p' "$record"); do
        git merge-base --is-ancestor "$commit" "$COMMIT" 2>/dev/null ||
            { echo "$record names $commit, which is not $COMMIT or a commit before it"; return 1; }
    done
    local product=(-- . ':!docs' ':!README.md' ':!.github/publish' ':!qualification' ':!spike')
    # By the exit status, which a change of mode alone sets too.
    git diff --quiet "$qualified" "$COMMIT" "${product[@]}" || {
        git diff --stat --summary "$qualified" "$COMMIT" "${product[@]}"
        echo "$COMMIT differs from the qualified commit $qualified beyond the docs and the tooling"
        return 1
    }
}
no_pending_marker() {
    local status=0
    git grep -n -e "$MARKER" "$COMMIT" -- . ':!docs/release-checklist.md' || status=$?
    [ "$status" = 1 ]
}
# A migration the release ships is released: CI then refuses any later change to it.
# RELEASED is read line by line as CI reads it (.github/scripts/check-released-migrations.sh),
# so a last line without a newline, which CI would not protect, is not counted either.
every_migration_is_released() {
    local missing
    missing=$(comm -23 <(git ls-tree -z "$COMMIT" migrations/ | tr '\0' '\n' |
                             sed -n 's|^[0-9]* blob [0-9a-f]*\tmigrations/\([^/]*\.sql\)$|\1|p' | sort) \
                       <(git show "$COMMIT:migrations/RELEASED" 2>/dev/null | while IFS= read -r name; do
                             printf '%s\n' "$name"; done | sort))
    [ -z "$missing" ] || { printf 'not in migrations/RELEASED: %s\n' "$missing"; return 1; }
}
# The pages a person installs from clone the release's own tag: each has a `git clone`, and every
# `git clone` line in them names TAG with `--branch` or `-b` (quoted or not, `-b` joined or not), in
# every such option on the line, nothing else.
the_pages_clone_the_release() {
    python3 -I -c 'import re, subprocess, sys
commit, tag = sys.argv[1], sys.argv[2]
branch = re.compile(r"(?:--branch[= ]+|(?<![\w-])-b *)[\"\x27]?([^\s\"\x27]+)")
bad = False
for page in ("README.md", "docs/operations/install.md"):
    shown = subprocess.run(["git", "show", f"{commit}:{page}"], capture_output=True, text=True)
    if shown.returncode != 0:
        print(f"{page}: not in the release commit")
        bad = True
        continue
    # A command continued with a backslash is read whole, by the number of its first line.
    commands, start, held = [], 0, ""
    for number, line in enumerate(shown.stdout.splitlines(), 1):
        start = start or number
        held += line
        if line.endswith("\\"):
            held = held[:-1] + " "
            continue
        commands.append((start, held))
        start, held = 0, ""
    if held:
        commands.append((start, held))
    clones = [(number, line) for number, line in commands if "git clone" in line]
    if not clones:
        print(f"{page}: no git clone")
        bad = True
    for number, line in clones:
        named = branch.findall(line)
        if not named or any(name != tag for name in named):
            print(f"{page}:{number}: {line.strip()}")
            bad = True
sys.exit(1 if bad else 0)' "$COMMIT" "$TAG"
}
check "no pending marker" no_pending_marker
check "README.md and install.md clone $TAG" the_pages_clone_the_release
check "every migration is in migrations/RELEASED" every_migration_is_released
check "check-links.py" python3 .github/scripts/check-links.py
check "export.sh --check $COMMIT" .github/publish/export.sh --check "$COMMIT"
check "the tests of .github/publish" python3 -m unittest discover -s .github/publish
check "the tests of deploy" python3 -m unittest discover -s deploy
check "the tests of images" python3 -m unittest discover -s images
check "vendor/russh/verify.py" python3 -I vendor/russh/verify.py
check "cargo audit" .github/scripts/cargo-audit.sh
check "docs/releases/$TAG.md: every bare-metal item ticked, with its receipts or waived" python3 -I .github/publish/check-release-record.py "$TAG"
# When it passes, the record check prints the waived items: the summary shows them.
{ grep '^waived: ' "$WORK/check.log" || [ $? = 1 ]; } >"$WORK/waivers.txt"
check "the release commit is the qualified product" the_product_is_the_qualified_commit
[ "$failed" = 0 ] || die "$failed checks of $COMMIT failed (above)"


# The copies are what is checked and what the owner uploads, staged whole next to STAGE, on its
# filesystem, then one rename: STAGE is complete or absent.
STAGING=$(mktemp -d "$PARENT/.ortam-release.XXXXXX")
mkdir "$STAGING/stage"
cp -- "$BASE" "$KERNEL" "$WORK/notes/release-notes.md" "$STAGING/stage/"
BASE_NAME=$(basename -- "$BASE") KERNEL_NAME=$(basename -- "$KERNEL")
python3 -I "$TREE/.github/publish/release-assets.py" "$STAGING/stage/$BASE_NAME" "$STAGING/stage/$KERNEL_NAME" \
    >"$WORK/assets.txt" 2>&1 || { cat "$WORK/assets.txt"; die "the archives are not the ones $COMMIT pins (above)"; }
{ grep -E '^[0-9a-f]{64}  ' "$WORK/assets.txt" || [ $? = 1 ]; } >"$STAGING/stage/SHA256SUMS"
[ "$(wc -l <"$STAGING/stage/SHA256SUMS" | tr -d ' ')" = 2 ] || die "release-assets.py did not list two archives"
say "ok: the archives are the ones deploy/artifacts/ pins"
if [ -s "$WORK/waivers.txt" ]; then
    say "WAIVED, shown by no receipt (docs/releases/$TAG.md):"
    while IFS= read -r waiver; do say "  $waiver"; done <"$WORK/waivers.txt"
else
    say "no bare-metal item is waived"
fi
# Last, as it can pass only once the export is pushed: CI ran what this script does not (Cargo
# build, test and clippy, shellcheck, the other checks), and the newest run of ci.yml on the
# published commit, pushed to main of the record's repository, passed. A pull request's run tests
# another tree, its merge with the base: it does not count.
command -v gh >/dev/null || die "gh is not installed: it checks that CI passed on the commit"
gh run list --repo "$REPOSITORY" --workflow ci.yml --commit "$PUBLISHED_COMMIT" --event push --branch main \
    --limit 20 --json status,conclusion,headSha,event,url >"$WORK/runs.json" ||
    die "gh run list --repo $REPOSITORY --workflow ci.yml --commit $PUBLISHED_COMMIT failed (above); every other check passed: if the exported commit is not pushed yet, push it, wait until its CI run passes, then run this again"
CI_RUN=$(python3 -I -c 'import json, sys
runs = [run for run in json.load(open(sys.argv[1])) if run.get("headSha") == sys.argv[2] and run.get("event") == "push"]
newest = runs[0] if runs else {}
if newest.get("status") != "completed" or newest.get("conclusion") != "success":
    sys.exit(1)
print(newest.get("url", ""))' "$WORK/runs.json" "$PUBLISHED_COMMIT") ||
    die "CI has not passed on $PUBLISHED_COMMIT in $REPOSITORY; every other check passed: push the exported commit, wait until its CI run passes, then run this again"
say "ok: CI passed on $PUBLISHED_COMMIT in $REPOSITORY: $CI_RUN"
[ ! -e "$STAGE" ] && [ ! -L "$STAGE" ] || die "$STAGE appeared while the checks ran"
python3 -I -c 'import os, sys; os.rename(sys.argv[1], sys.argv[2])' "$STAGING/stage" "$STAGE" 2>"$WORK/move.log" ||
    { cat "$WORK/move.log"; die "could not move the stage to $STAGE"; }

say "$STAGE holds the two archives, SHA256SUMS and release-notes.md"
say "CI ran cargo build, test and clippy, shellcheck and its other checks: $CI_RUN"
say "the owner creates the release with:"
printf '  gh release create %q --repo %q --target %q --title %q --notes-file %q %q %q\n' \
    "$TAG" "$REPOSITORY" "$PUBLISHED_COMMIT" "$TAG" "$STAGE/release-notes.md" "$STAGE/$BASE_NAME" "$STAGE/$KERNEL_NAME"
say "then checks it with: .github/publish/release-check.sh --verify-published $(printf '%q' "$RECORD")"
