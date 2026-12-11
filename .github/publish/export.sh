#!/usr/bin/env bash
# Makes the public repository's next commit from a commit of the private one: its tree, with the
# receipts' lab addresses, host names and account names replaced by labels and
# deploy/artifacts/url naming the release. The first release is one commit with no history; a
# later one (--parent) is a child of the public main's tip, so that pushing it fast-forwards main.
#
#   .github/publish/export.sh --repository OWNER/REPOSITORY --tag vX.Y.Z [--parent PUBLIC_MAIN
#       [--remote URL] [--docs]] [--author "NAME <EMAIL>"] COMMIT OUT
#       OUT/ortam: a new repository whose main is the one new commit
#       OUT/export-record.txt: private, never published
#   .github/publish/export.sh --check [COMMIT]   every step and check but the URL and the last
#                                                rename, nothing kept; CI runs it on new commits
#
# The repository and the tag the release is published under make the URL its assets are
# downloaded from, https://github.com/OWNER/REPOSITORY/releases/download/vX.Y.Z; it becomes the
# only line of deploy/artifacts/url that is not a comment, so that setup downloads from there by
# default. Each part must have one fixed form, and an error never repeats what was given.
#
# The tree is `git archive` of COMMIT^{tree}, which leaves out .github/publish/labels.tsv
# (export-ignore) and nothing else. scrub.py replaces what that file lists, in docs/evidence/
# only; then no listed value may be left anywhere (scrub.py --verify), and
# check-private-details.py must find nothing in the whole tree. The commit is checked against
# the source: the same paths and modes, every file byte for byte the source's, and each scrubbed
# receipt byte for byte the source's with the labels put in, and deploy/artifacts/url exactly
# the file this script writes. Its message is "Initial commit", or with --parent "Release vX.Y.Z",
# or with --docs "Docs and tools for vX.Y.Z", and nothing else; its author is a placeholder that names no person unless --author gives one.
#
# --docs publishes documentation and tooling after release vX.Y.Z, between releases: the commit
# may change only docs/, README.md, AGENTS.md, CONTRIBUTING.md, SECURITY.md, .github/, qualification/
# and spike/ from the public main,
# the paths no release ships as product, and is refused otherwise.
#
# --parent names the public main's tip, as a full object name. The export fetches main from
# --remote (default https://github.com/OWNER/REPOSITORY) and refuses unless main is that commit.
#
# Nothing is printed from the tree until those checks pass, and a finding is printed masked.
# OUT must not exist; it appears complete, by one rename, or not at all. Nothing is pushed and
# no remote is added. Run it in a checkout of the private repository.
set -euo pipefail

die() { echo "export: $*" >&2; exit 1; }
# Only this script's settings: no repository chosen by the caller's environment, and none of
# the user's or the system's git configuration or attributes (hooks, templates, signing, eol).
while read -r variable; do unset "$variable"; done < <(git rev-parse --local-env-vars)
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_ATTR_NOSYSTEM=1 GIT_NO_REPLACE_OBJECTS=1 LC_ALL=C \
    GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=core.quotePath GIT_CONFIG_VALUE_0=false \
    GIT_CONFIG_KEY_1=core.attributesFile GIT_CONFIG_VALUE_1=/dev/null
umask 022
# cd prints the directory it found through CDPATH, which $(...) would capture.
unset CDPATH
HERE=$(dirname -- "$0")
case "$HERE" in /*) ;; *) HERE=./$HERE ;; esac
HERE=$(cd -- "$HERE" && pwd -P)
SRC=$(git -C "$HERE" rev-parse --show-toplevel)
LABELS_PATH=.github/publish/labels.tsv
AUTHOR_NAME="The Ortam Authors"
PLACEHOLDER_EMAIL="authors@ortam.invalid"
AUTHOR_EMAIL=$PLACEHOLDER_EMAIL
MESSAGE="Initial commit"
REPOSITORY="" TAG="" PARENT_COMMIT="" REMOTE="" AUTHOR="" DOCS=0
# The forms GitHub and git allow, and nothing a URL client would fold away (no . or .. part).
OWNER_FORM='^[A-Za-z0-9][A-Za-z0-9-]*$'
NAME_FORM='^[A-Za-z0-9._-]+$'
TAG_FORM='^v[0-9]+\.[0-9]+\.[0-9]+$'
AUTHOR_FORM="^([A-Za-z0-9][A-Za-z0-9 .'-]*[A-Za-z0-9.]) <([^<> ]+)>\$"

check=0
case "${1:-}" in
    --check) check=1; shift; COMMIT=${1:-HEAD}; [ $# -le 1 ] || die "usage: export.sh --check [COMMIT]" ;;
    *)
        while [ $# -gt 2 ]; do
            case "$1" in
                --author) AUTHOR=${2:?NAME <EMAIL>}; shift 2 ;;
                --parent) PARENT_COMMIT=${2:?the commit of the public main}; shift 2 ;;
                --remote) REMOTE=${2:?a URL}; shift 2 ;;
                --repository) REPOSITORY=${2:?OWNER/REPOSITORY}; shift 2 ;;
                --tag) TAG=${2:?a tag}; shift 2 ;;
                --docs) DOCS=1; shift ;;
                *) break ;;
            esac
        done
        [ $# -eq 2 ] || die "usage: export.sh --repository OWNER/REPOSITORY --tag vX.Y.Z [--parent PUBLIC_MAIN [--remote URL] [--docs]] [--author \"NAME <EMAIL>\"] COMMIT OUT | export.sh --check [COMMIT]"
        [ -n "$REPOSITORY" ] && [ -n "$TAG" ] ||
            die "--repository and --tag are required: the published tree names the release's download location"
        owner=${REPOSITORY%%/*} name=${REPOSITORY#*/}
        [[ "$REPOSITORY" == */* ]] && [[ "$owner" =~ $OWNER_FORM ]] && [[ "$name" =~ $NAME_FORM ]] &&
            [ "$name" != . ] && [ "$name" != .. ] ||
            die "--repository: not OWNER/REPOSITORY (letters, digits and -, then letters, digits, ., _ and -)"
        [[ "$TAG" =~ $TAG_FORM ]] || die "--tag: not vX.Y.Z with numbers for X, Y and Z"
        RELEASE_URL="https://github.com/$owner/$name/releases/download/$TAG"
        if [ -n "$AUTHOR" ]; then
            [[ "$AUTHOR" =~ $AUTHOR_FORM ]] ||
                die "--author: not \"NAME <EMAIL>\" (a name of letters, digits, spaces, . ' and -)"
            AUTHOR_NAME=${BASH_REMATCH[1]} AUTHOR_EMAIL=${BASH_REMATCH[2]}
        fi
        [[ "$AUTHOR_EMAIL" =~ ^[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+\.)+[A-Za-z]{2,}$ ]] || die "--author: not an e-mail address with a dotted domain"
        if [ -n "$PARENT_COMMIT" ]; then
            [[ "$PARENT_COMMIT" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]] || die "--parent: not a full object name"
            MESSAGE="Release $TAG"
            [ "$DOCS" = 0 ] || MESSAGE="Docs and tools for $TAG"
            REMOTE=${REMOTE:-https://github.com/$owner/$name}
        else
            [ -z "$REMOTE" ] || die "--remote goes with --parent"
            [ "$DOCS" = 0 ] || die "--docs goes with --parent"
        fi
        COMMIT=$1 OUT=$2 ;;
esac
# Absolute, and named with TMPDIR, which mktemp -d alone ignores on macOS.
# "./" before a relative one: cd would read "-" as OLDPWD.
case "${TMPDIR:-/tmp}" in /*) TMPDIR=${TMPDIR:-/tmp} ;; *) TMPDIR=./$TMPDIR ;; esac
TMPDIR=$(cd -- "$TMPDIR" && pwd -P) || die "TMPDIR is not a directory"
export TMPDIR
# The author goes public with the commit, and nothing checks it later: check it here. GitHub's
# no-reply address (<id>+<login>@users.noreply.github.com) is made to be published and names no
# mailbox, so only its form is checked.
if [[ "$AUTHOR_EMAIL" =~ ^[0-9]+\+[A-Za-z0-9-]+@users\.noreply\.github\.com$ ]]; then
    :
elif [ "$AUTHOR_EMAIL" != "$PLACEHOLDER_EMAIL" ] || [ "$AUTHOR_NAME" != "The Ortam Authors" ]; then
    email_dir=$(mktemp -d "$TMPDIR/export-email.XXXXXX")
    printf '%s <%s>\n' "$AUTHOR_NAME" "$AUTHOR_EMAIL" >"$email_dir/author"
    python3 -I "$HERE/../scripts/check-private-details.py" "$email_dir" >/dev/null 2>&1 || {
        rm -rf "${email_dir:?}"
        die "--author: an author check-private-details.py refuses (a personal address?); it would be published"
    }
    rm -rf "${email_dir:?}"
fi

COMMIT=$(git -C "$SRC" rev-parse --verify --quiet "$COMMIT^{commit}") || die "$COMMIT is not a commit here"
SOURCE_TREE=$(git -C "$SRC" rev-parse "$COMMIT^{tree}")
# The verdict is this checkout's tooling as committed, not an edit in progress.
[ -z "$(git -C "$SRC" status --porcelain -- .github/publish .github/scripts/check-private-details.py)" ] ||
    die "commit or undo the changes to .github/publish and the checker first"

STAGE=""
if [ "$check" = 0 ]; then
    NAME=$(basename -- "$OUT")
    case "$NAME" in ""|.|..|/) die "OUT must name a new directory" ;; esac
    PARENT=$(dirname -- "$OUT")
    case "$PARENT" in /*) ;; *) PARENT=./$PARENT ;; esac
    PARENT=$(cd -- "$PARENT" && pwd -P) || die "the directory OUT goes in does not exist"
    [ -w "$PARENT" ] || die "$PARENT is not writable"
    OUT=$PARENT/$NAME
    [ ! -e "$OUT" ] && [ ! -L "$OUT" ] || die "$OUT exists: give a new directory"
    case "$OUT/" in "$SRC"/*) die "write the export outside the source checkout ($SRC)" ;; esac
fi
# The unscrubbed tree and the labels stay in the system's temporary directory.
WORK=$(mktemp -d "$TMPDIR/export.XXXXXX")
cleanup() { rm -rf "${WORK:?}"; if [ -n "$STAGE" ]; then rm -rf "${STAGE:?}"; fi; }
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
REPO=$WORK/out/ortam
mkdir -p "$REPO"

# Paths the checks below cannot compare: a name git must quote, or two (files or directories)
# that differ only in case. Counted, not printed: a path may hold what must not be shown.
quoted=$(git -C "$SRC" ls-tree -r --name-only "$SOURCE_TREE" | grep -c '^"' || true)
[ "$quoted" = 0 ] || die "$quoted paths with a tab, newline, quote or backslash; rename them"
git -C "$SRC" archive --format=tar "$SOURCE_TREE" >"$WORK/tree.tar"
# Python lists the names as they are; tar would print other than ASCII escaped.
python3 -I -c 'import sys, tarfile
for m in tarfile.open(sys.argv[1]):
    if not m.isdir(): print(m.name)' "$WORK/tree.tar" | sort >"$WORK/archived"
same_case=$(python3 -I -c 'import sys
seen, clashes = {}, set()
for path in open(sys.argv[1]).read().splitlines():
    parts = path.split("/")
    for n in range(1, len(parts) + 1):
        prefix = "/".join(parts[:n])
        if seen.setdefault(prefix.lower(), prefix) != prefix:
            clashes.add(prefix.lower())
print(len(clashes))' "$WORK/archived")
[ "$same_case" = 0 ] || die "$same_case paths differ from another only in case; rename them"
tar -x -f "$WORK/tree.tar" -C "$REPO"

# The archive leaves out the labels and nothing else.
git -C "$SRC" ls-tree -r --name-only "$SOURCE_TREE" | sort >"$WORK/source-paths"
comm -23 "$WORK/source-paths" "$WORK/archived" >"$WORK/left-out"
expected_left_out=""
if git -C "$SRC" cat-file -e "$COMMIT:$LABELS_PATH" 2>/dev/null; then expected_left_out=$LABELS_PATH; fi
[ "$(cat "$WORK/left-out")" = "$expected_left_out" ] ||
    die "the archive left out $(grep -c . "$WORK/left-out" || true) files; only the labels may be left out"

# The release's download location, written before any check reads the tree, into a real file:
# a symlink on the way would send the write outside the tree.
for part in deploy deploy/artifacts deploy/artifacts/url; do
    [ ! -L "$REPO/$part" ] || die "$COMMIT has a symlink at $part"
done
[ -f "$REPO/deploy/artifacts/url" ] || die "$COMMIT has no deploy/artifacts/url"
if [ "$check" = 0 ]; then
    {
        echo "# Where setup downloads the base image and kernel archives that base.json and kernel.json pin:"
        echo "# the release's assets on GitHub."
        echo "$RELEASE_URL"
    } >"$WORK/url"
    cp "$WORK/url" "$REPO/deploy/artifacts/url"
fi

# The labels of the exported commit. A public repository has none: its receipts are scrubbed.
if [ -n "$expected_left_out" ]; then
    git -C "$SRC" show "$COMMIT:$LABELS_PATH" >"$WORK/labels.tsv"
    python3 -I "$HERE/scrub.py" "$WORK/labels.tsv" "$REPO" >"$WORK/scrub.txt"
    python3 -I "$HERE/scrub.py" --verify "$WORK/labels.tsv" "$REPO" >"$WORK/verify.txt" ||
        { cat "$WORK/verify.txt"; die "values the labels list remain in the exported tree (above)"; }
else
    echo "export: no $LABELS_PATH at $COMMIT: the receipts are checked as they are" >"$WORK/scrub.txt"
    : >"$WORK/verify.txt"
fi
python3 -I "$HERE/../scripts/check-private-details.py" "$REPO" >"$WORK/check.txt" ||
    { cat "$WORK/check.txt"; die "private details remain in the exported tree (above)"; }
cat "$WORK/scrub.txt" "$WORK/verify.txt" "$WORK/check.txt"

pub() { git -C "$REPO" "$@"; }
pub init -q -b main --template=
pub add --force -- .
PUBLISHED_TREE=$(pub write-tree)
TIME=$(git -C "$SRC" log -1 --format=%ct "$COMMIT")
parents=()
if [ -n "$PARENT_COMMIT" ]; then
    # The public main's tip, and only it: a push of the new commit then fast-forwards main.
    pub fetch --quiet --no-tags --depth 1 "$REMOTE" refs/heads/main >"$WORK/fetch.log" 2>&1 ||
        { cat "$WORK/fetch.log"; die "could not fetch main from $REMOTE (above)"; }
    tip=$(pub rev-parse --verify 'FETCH_HEAD^{commit}')
    [ "$tip" = "$PARENT_COMMIT" ] || die "main at $REMOTE is $tip, not --parent $PARENT_COMMIT: give its tip"
    parents=(-p "$PARENT_COMMIT")
fi
PUBLISHED_COMMIT=$(GIT_AUTHOR_NAME=$AUTHOR_NAME GIT_AUTHOR_EMAIL=$AUTHOR_EMAIL GIT_AUTHOR_DATE="@$TIME +0000" \
    GIT_COMMITTER_NAME=$AUTHOR_NAME GIT_COMMITTER_EMAIL=$AUTHOR_EMAIL GIT_COMMITTER_DATE="@$TIME +0000" \
    pub commit-tree --no-gpg-sign ${parents[@]+"${parents[@]}"} -m "$MESSAGE" "$PUBLISHED_TREE")
pub update-ref refs/heads/main "$PUBLISHED_COMMIT"
[ -z "$(pub status --porcelain)" ] || die "the new repository has changes not in its commit"

# Same paths and modes as the source, less the labels.
git -C "$SRC" ls-tree -r "$SOURCE_TREE" | awk -F'\t' -v skip="$expected_left_out" '$2 != skip' | sort >"$WORK/source-entries"
pub ls-tree -r "$PUBLISHED_TREE" | sort >"$WORK/published-entries"
without_blob() { awk -F'\t' '{ split($1, f, " "); print f[1] " " f[2] "\t" $2 }' "$1" | sort; }
without_blob "$WORK/source-entries" >"$WORK/source-modes"
without_blob "$WORK/published-entries" >"$WORK/published-modes"
cmp -s "$WORK/source-modes" "$WORK/published-modes" ||
    die "the commit's paths or modes differ from the source's: $(diff "$WORK/source-modes" "$WORK/published-modes" | head -5)"
# Same bytes, except the receipts the scrub reports, and those exactly as the scrub makes them,
# and the url file, exactly as written above.
comm -3 "$WORK/source-entries" "$WORK/published-entries" | awk -F'\t' '{ print $NF }' | sort -u >"$WORK/changed"
cut -f1 "$WORK/scrub.txt" | sed -n '/^docs\/evidence\//p' | sort -u >"$WORK/scrubbed"
cp "$WORK/scrubbed" "$WORK/expected-changes"
if [ "$check" = 0 ]; then
    [ "$(pub hash-object -- "$WORK/url")" = "$(pub rev-parse "$PUBLISHED_TREE:deploy/artifacts/url")" ] ||
        die "deploy/artifacts/url is not the file this export writes"
    [ "$(pub hash-object -- "$WORK/url")" = "$(git -C "$SRC" rev-parse "$SOURCE_TREE:deploy/artifacts/url")" ] ||
        echo "deploy/artifacts/url" >>"$WORK/expected-changes"
fi
sort -u -o "$WORK/expected-changes" "$WORK/expected-changes"
cmp -s "$WORK/changed" "$WORK/expected-changes" ||
    die "files differ from the source other than the scrubbed receipts and the url: $(comm -3 "$WORK/changed" "$WORK/expected-changes" | head -5 | tr '\n' ' ')"
while IFS= read -r path; do
    want=$(git -C "$SRC" cat-file blob "$SOURCE_TREE:$path" | python3 -I "$HERE/scrub.py" --filter "$WORK/labels.tsv" |
        pub hash-object --stdin)
    [ "$want" = "$(pub rev-parse "$PUBLISHED_TREE:$path")" ] || die "$path is not the source's with labels put in"
done <"$WORK/scrubbed"
[ "$(pub cat-file commit main | sed '1,/^$/d')" = "$MESSAGE" ] || die "the commit message is not exactly \"$MESSAGE\""
[ "$(pub show -s --format=%P main)" = "$PARENT_COMMIT" ] || die "the commit's parents are not ${PARENT_COMMIT:-none}"
if [ "$DOCS" = 1 ]; then
    # grep finds no line when nothing a release ships changed: that is the answer, not a failure.
    product=$(pub diff --no-renames --name-only "$PARENT_COMMIT" main | { grep -Ev '^(docs/|(README|AGENTS|CONTRIBUTING|SECURITY)\.md$|\.github/|qualification/|spike/)' || true; } | head -5 | tr '\n' ' ')
    [ -z "$product" ] || die "--docs: the commit changes what a release ships: $product"
fi

if [ "$check" = 1 ]; then
    echo "export: $COMMIT can be published"
    exit 0
fi

{
    echo "# Private record of an export. Do not publish."
    echo "source_commit $COMMIT"
    echo "source_tree $SOURCE_TREE"
    echo "published_commit $PUBLISHED_COMMIT"
    echo "published_tree $PUBLISHED_TREE"
    echo "parent_commit ${PARENT_COMMIT:-none}"
    echo "author $AUTHOR_NAME <$AUTHOR_EMAIL>"
    echo "release_url $RELEASE_URL"
    echo "date @$TIME +0000"
    echo "left_out $(tr '\n' ' ' <"$WORK/left-out")"
    echo "files_scrubbed $(wc -l <"$WORK/scrubbed" | tr -d ' ')"
    echo "files_identical $(($(wc -l <"$WORK/published-entries") - $(wc -l <"$WORK/expected-changes")))"
    echo
    cat "$WORK/scrub.txt" "$WORK/check.txt"
} >"$WORK/out/export-record.txt"
# Staged next to OUT, on its filesystem, then one rename: OUT is whole or absent.
STAGE=$(mktemp -d "$PARENT/.ortam-export.XXXXXX")
mv "$WORK/out" "$STAGE/out"
python3 -I -c 'import os, sys; os.rename(sys.argv[1], sys.argv[2])' "$STAGE/out" "$OUT" 2>/dev/null ||
    die "$OUT appeared while the export ran"

if [ -n "$PARENT_COMMIT" ]; then
    echo "export: $OUT/ortam holds $PUBLISHED_COMMIT (tree $PUBLISHED_TREE), of $COMMIT, a child of main at $REMOTE, $PARENT_COMMIT"
else
    echo "export: $OUT/ortam holds one commit, $PUBLISHED_COMMIT (tree $PUBLISHED_TREE), of $COMMIT"
fi
if [ "$AUTHOR_EMAIL" = "$PLACEHOLDER_EMAIL" ]; then
    echo "export: author \"$AUTHOR_NAME <$AUTHOR_EMAIL>\", a placeholder; --author changes it"
fi
echo "export: record in $OUT/export-record.txt (private)"
