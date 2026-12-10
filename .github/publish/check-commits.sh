#!/usr/bin/env bash
# Checks each commit a push or pull request brings to the published repository, not only the
# last one: a commit that adds a private detail and a later one that removes it are both kept.
#
#   .github/publish/check-commits.sh [--no-labels] REV-LIST-ARGUMENTS...   commits in a range
#   .github/publish/check-commits.sh [--no-labels] --github    what one GitHub event brings, from
#       the environment: EVENT, BEFORE, SHA, REF, DEFAULT_BRANCH, PR_BASE, PR_HEAD (CI runs this)
#
# Every commit must pass `export.sh --check`.
# --no-labels: no commit may hold .github/publish/labels.tsv (the published repository never
#   does; with it, the receipts would be checked scrubbed while they are published raw).
set -euo pipefail

die() { echo "check-commits: $*" >&2; exit 1; }
# cd prints the directory it found through CDPATH, which $(...) would capture.
unset CDPATH
HERE=$(dirname -- "$0")
case "$HERE" in /*) ;; *) HERE=./$HERE ;; esac
HERE=$(cd -- "$HERE" && pwd -P)
ZERO=0000000000000000000000000000000000000000
no_labels=0
if [ "${1:-}" = --no-labels ]; then no_labels=1; shift; fi
[ $# -gt 0 ] || die "usage: check-commits.sh [--no-labels] (REV-LIST-ARGUMENTS... | --github)"

if [ "$1" = --github ]; then
    [ $# -eq 1 ] || die "--github takes no arguments"
    : "${EVENT:?}" "${SHA:?}" "${REF:?}" "${DEFAULT_BRANCH:?}"
    if [ "$EVENT" = pull_request ]; then
        range=("${PR_BASE:?}..${PR_HEAD:?}")
    elif [ -n "${BEFORE:-}" ] && [ "$BEFORE" != "$ZERO" ] && git cat-file -e "$BEFORE^{commit}" 2>/dev/null; then
        range=("$BEFORE..$SHA")
    elif [ "$REF" = "refs/heads/$DEFAULT_BRANCH" ]; then
        range=("$SHA")
    else
        # A new branch or tag: what the default branch does not hold, each commit of which its
        # own push checked. Not other branches: they may be new in this same push.
        git rev-parse --verify --quiet "refs/remotes/origin/$DEFAULT_BRANCH" >/dev/null ||
            die "no refs/remotes/origin/$DEFAULT_BRANCH to compare a new ref with"
        range=("$SHA" --not "refs/remotes/origin/$DEFAULT_BRANCH")
    fi
else
    range=("$@")
fi

# Absolute, and named with TMPDIR, which mktemp -d alone ignores on macOS.
# "./" before a relative one: cd would read "-" as OLDPWD.
case "${TMPDIR:-/tmp}" in /*) TMPDIR=${TMPDIR:-/tmp} ;; *) TMPDIR=./$TMPDIR ;; esac
TMPDIR=$(cd -- "$TMPDIR" && pwd -P) || die "TMPDIR is not a directory"
export TMPDIR
WORK=$(mktemp -d "$TMPDIR/check-commits.XXXXXX")
trap 'rm -rf "${WORK:?}"' EXIT
# Listed first: a failure inside a for list would be ignored, and nothing checked.
git rev-list --reverse "${range[@]}" >"$WORK/commits" || die "git rev-list ${range[*]} failed"
failed=0 count=0
while IFS= read -r commit; do
    count=$((count + 1))
    if [ "$no_labels" = 1 ] && git cat-file -e "$commit:.github/publish/labels.tsv" 2>/dev/null; then
        echo "check-commits: $commit holds .github/publish/labels.tsv, which is never published" >&2
        failed=1
        continue
    fi
    if ! "$HERE/export.sh" --check "$commit" >"$WORK/out" 2>&1 </dev/null; then
        cat "$WORK/out"
        echo "check-commits: $commit does not pass" >&2
        failed=1
    fi
done <"$WORK/commits"
[ "$failed" = 0 ] || exit 1
echo "check-commits: $count commits pass"
