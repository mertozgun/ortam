#!/usr/bin/env bash
# exp25 (run as exp24 before it was renamed; receipt docs/evidence/exp24-slot-count-daf7b28.json): what the node's network costs at a given number of VM slots per node.
#
# It builds the node's tests once. For each slot count (EXP25_SLOTS) it fills the host's
# connection tracking table as that many Sandboxes at their connection limits fill it (the
# open half as ESTABLISHED entries, the closed part as TIME_WAIT, inserted with `conntrack -I`),
# and runs two ignored tests of crates/node/src/net.rs: `measure_one_sweep` on the full table, then
# `measure_the_network_at_this_slot_count` (tables loaded, every slot's interface created, the
# periodic check, then on a table filled again: forgetting each slot's connections one slot at a
# time, as replacing the caps table did before, and replacing the caps table, which forgets the
# node's whole address range); then `measure_the_caps_chain_per_new_connection`, the time per
# packet that starts a connection from the first and from the last slot.
#
# Run as root on a lab host with no Ortam node running, from the repository root:
#   spike/exp25_slot_count.sh <out.json> 60 150 240
set -euo pipefail

out=${1:?usage: exp25_slot_count.sh <out.json> <slots>...}
shift
[ "$#" -gt 0 ] || { echo "name at least one slot count" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
if pgrep -x ortam-node >/dev/null; then echo "an ortam-node runs here" >&2; exit 2; fi

repo=$(pwd)
cargo=${CARGO:-/root/.cargo/bin/cargo}
max=$(cat /proc/sys/net/netfilter/nf_conntrack_max)
work=/srv/exp25-slots
mkdir -p "$work"

# The guest address of slot `idx`: 10.200.0.0/16, four addresses per slot, the VM's is the third.
guest_ip() {
    local n=$(( (10 << 24) + (200 << 16) + $1 * 4 + 2 ))
    echo "$(( n >> 24 & 255 )).$(( n >> 16 & 255 )).$(( n >> 8 & 255 )).$(( n & 255 ))"
}

# conntrack -I lines for `slots` Sandboxes at their limits: share S, open C = S/2, burst B = S/8,
# rate R = (S - C - B) / 20, closed B + 20 R (crates/node/src/net.rs, ConnectionLimits).
fill() {
    local slots=$1 share open burst rate closed idx ip port
    share=$(( max / 2 / slots )); (( share < 64 )) && share=64; (( share > 4096 )) && share=4096
    open=$(( share / 2 )); burst=$(( share / 8 )); rate=$(( (share - open - burst) / 20 )); closed=$(( burst + 20 * rate ))
    for (( idx = 170; idx < 170 + slots; idx++ )); do
        ip=$(guest_ip "$idx")
        for (( port = 10000; port < 10000 + open + closed; port++ )); do
            local state=ESTABLISHED
            (( port >= 10000 + open )) && state=TIME_WAIT
            echo "-I -p tcp -s $ip -d 203.0.113.1 --sport $port --dport 443 -r 203.0.113.1 -q $ip --reply-port-src 443 --reply-port-dst $port --state $state --timeout 3600 -u ASSURED"
        done
    done > "$work/fill.txt"
    xargs -P 32 -L 1 conntrack < "$work/fill.txt" >/dev/null 2>&1 || true
    conntrack -C
}

(cd "$repo" && CARGO_TARGET_DIR="$work/target" CARGO_PROFILE_DEV_DEBUG=0 "$cargo" test -q -p ortam-node --bins --no-run)
run_test() {
    (cd "$repo" && CARGO_TARGET_DIR="$work/target" CARGO_PROFILE_DEV_DEBUG=0 "$cargo" test -q -p ortam-node --bins -- \
        --ignored --exact --nocapture --test-threads 1 "$1" 2>/dev/null | grep '^{')
}

# net::tests::measure_the_caps_chain_per_new_connection sends datagrams to 203.0.113.1: they must
# not leave this host (deploy/host-prepare.sh --lab, spike/lab_responder.py).
python3 -c "import sys; sys.path.insert(0, '$(dirname "$0")'); import lab_responder; lab_responder.check_guard()" || exit 1
results=()
for slots in "$@"; do
    export EXP25_SLOTS=$slots
    conntrack -D -s 10.200.0.0/16 >/dev/null 2>&1 || true
    t0=$(date +%s); entries=$(fill "$slots"); fill_s=$(( $(date +%s) - t0 ))
    sweep=$(run_test net::tests::measure_one_sweep)
    after_sweep=$(conntrack -C)
    conntrack -D -s 10.200.0.0/16 >/dev/null 2>&1 || true
    entries2=$(fill "$slots")
    network=$(EXP25_REFILL="xargs -P 32 -L 1 conntrack < $work/fill.txt >/dev/null 2>&1; true" run_test net::tests::measure_the_network_at_this_slot_count)
    conntrack -D -s 10.200.0.0/16 >/dev/null 2>&1 || true
    packets=$(run_test net::tests::measure_the_caps_chain_per_new_connection)
    conntrack -D -s 10.200.0.0/16 >/dev/null 2>&1 || true
    results+=("$(jq -n --argjson s "$sweep" --argjson n "$network" --argjson p "$packets" --arg e "$entries" --arg a "$after_sweep" --arg e2 "$entries2" --arg f "$fill_s" \
        '$n + $s + {new_connection: $p} + {table_entries_filled: ($e|tonumber), table_entries_after_sweep: ($a|tonumber), table_entries_for_network_test: ($e2|tonumber), fill_secs: ($f|tonumber)}')")
    echo "${results[-1]}"
done

printf '%s\n' "${results[@]}" | jq -s --arg host "$(hostname)" --arg kernel "$(uname -r)"  --arg threads "$(getconf _NPROCESSORS_ONLN)" \
    --arg nft "$(nft --version)" --arg conntrack "$(conntrack --version)" --arg commit "${COMMIT:-unknown}" \
    '{experiment: "exp25 slot count", host: $host, kernel: $kernel, threads: ($threads|tonumber), nft: $nft, conntrack: $conntrack, commit: $commit, runs: .}' > "$out"
echo "wrote $out"
