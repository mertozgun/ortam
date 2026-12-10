#!/bin/sh
# Runs `cargo audit` with the advisories listed in .github/audit-ignore accepted.
# Extra arguments go to `cargo audit` (for example `--db <dir>`).
set -eu
cd "$(git rev-parse --show-toplevel)"

ignores=$(awk '!/^[[:space:]]*(#|$)/ { printf " --ignore %s", $1 }' .github/audit-ignore)

# shellcheck disable=SC2086  # one word per option is intended
exec cargo audit "$@" $ignores
