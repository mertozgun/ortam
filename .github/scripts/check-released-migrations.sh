#!/usr/bin/env bash
# A released migration is never edited: a database that already ran it would differ from one
# that runs the edited file.
#
# migrations/RELEASED lists one released migration file name per line. This check fails when
# the range <base>..HEAD changes or deletes a listed file, or removes a line from RELEASED.
# Until the first release there is no RELEASED file and the check passes.
#
# usage: check-released-migrations.sh <base commit>
set -euo pipefail
base=${1:?usage: check-released-migrations.sh <base commit>}
cd "$(git rev-parse --show-toplevel)"

if ! git cat-file -e "$base:migrations/RELEASED" 2>/dev/null; then
    echo "migrations/RELEASED does not exist at $base: nothing is released yet"
    exit 0
fi

failed=0
while IFS= read -r name; do
    [ -n "$name" ] || continue
    case "$name" in \#*) continue ;; esac
    if ! git diff --quiet "$base" HEAD -- "migrations/$name"; then
        echo "migrations/$name is released and was changed; add a new migration instead"
        failed=1
    fi
    if ! grep -qxF "$name" migrations/RELEASED 2>/dev/null; then
        echo "migrations/RELEASED no longer lists $name"
        failed=1
    fi
done < <(git show "$base:migrations/RELEASED")
exit "$failed"
