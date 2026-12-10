#!/usr/bin/env bash
# A tailnet on one lab host, for exp20: a self-hosted headscale on 127.0.0.1 as the coordination
# server, the host's own tailscaled (TUN, in the firewall mode given), and a second tailscaled in
# userspace-networking mode as a peer. Nothing talks to Tailscale's servers: the login server is
# headscale, the DERP map is empty and both daemons run with --no-logs-no-support.
#
#   tailnet_lab.sh up [iptables|nftables]   install (checksums checked), start, join
#   tailnet_lab.sh routes <cidr|none>       the peer advertises <cidr>, the host accepts it
#   tailnet_lab.sh mode <iptables|nftables> restart the host's tailscaled in another firewall mode
#   tailnet_lab.sh down                     stop everything, remove binaries and state
#
# Run as root. Everything lives in /srv/ortam-spike/tailnet and in transient units tailnet-lab-*,
# not ortam-lab-*: the harnesses stop every ortam-lab-* unit when they start.
set -euo pipefail

TS_VERSION=1.104.7
HS_VERSION=0.29.8
DIR=/srv/ortam-spike/tailnet
BIN=$DIR/bin
HS_URL=http://127.0.0.1:8085
HOST_SOCK=$DIR/host/tailscaled.sock
PEER_SOCK=$DIR/peer/tailscaled.sock
ts() { "$BIN/tailscale" --socket "$1" "${@:2}"; }

install_binaries() {
    mkdir -p "$BIN" "$DIR/dl"
    if [ ! -x "$BIN/tailscaled" ]; then
        local tgz="tailscale_${TS_VERSION}_amd64.tgz"
        curl -fsSL -o "$DIR/dl/$tgz" "https://pkgs.tailscale.com/stable/$tgz"
        curl -fsSL -o "$DIR/dl/$tgz.sha256" "https://pkgs.tailscale.com/stable/$tgz.sha256"
        echo "$(cat "$DIR/dl/$tgz.sha256")  $DIR/dl/$tgz" | sha256sum -c -
        tar -xzf "$DIR/dl/$tgz" -C "$DIR/dl"
        install -m 0755 "$DIR/dl/tailscale_${TS_VERSION}_amd64/tailscale" "$DIR/dl/tailscale_${TS_VERSION}_amd64/tailscaled" "$BIN/"
    fi
    if [ ! -x "$BIN/headscale" ]; then
        local name="headscale_${HS_VERSION}_linux_amd64"
        local base="https://github.com/juanfont/headscale/releases/download/v${HS_VERSION}"
        curl -fsSL -o "$DIR/dl/$name" "$base/$name"
        curl -fsSL -o "$DIR/dl/checksums.txt" "$base/checksums.txt"
        (cd "$DIR/dl" && grep " $name\$" checksums.txt | sha256sum -c -)
        install -m 0755 "$DIR/dl/$name" "$BIN/headscale"
    fi
}

start_headscale() {
    mkdir -p "$DIR/headscale"
    # headscale wants one DERP region. This one points at a closed local port: the two daemons
    # on this host reach each other directly, and nothing tries Tailscale's relays.
    cat >"$DIR/headscale/derp.yaml" <<EOF
regions:
  900:
    regionid: 900
    regioncode: lab
    regionname: lab
    nodes:
      - name: 900a
        regionid: 900
        hostname: 127.0.0.1
        ipv4: 127.0.0.1
        stunport: -1
        derpport: 1
EOF
    cat >"$DIR/headscale/config.yaml" <<EOF
server_url: $HS_URL
listen_addr: 127.0.0.1:8085
metrics_listen_addr: 127.0.0.1:9095
grpc_listen_addr: 127.0.0.1:50443
grpc_allow_insecure: false
noise:
  private_key_path: $DIR/headscale/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
  allocation: sequential
derp:
  server:
    enabled: false
  urls: []
  paths:
    - $DIR/headscale/derp.yaml
  auto_update_enabled: false
disable_check_updates: true
database:
  type: sqlite
  sqlite:
    path: $DIR/headscale/db.sqlite
unix_socket: $DIR/headscale/headscale.sock
unix_socket_permission: "0770"
log:
  level: warn
dns:
  magic_dns: false
  override_local_dns: false
  nameservers:
    global: []
policy:
  mode: file
  path: ""
EOF
    systemd-run --quiet --unit tailnet-lab-headscale "$BIN/headscale" serve -c "$DIR/headscale/config.yaml"
    for _ in $(seq 50); do curl -fs "$HS_URL/health" >/dev/null && return; sleep 0.2; done
    echo "headscale did not come up" >&2; journalctl -u tailnet-lab-headscale --no-pager | tail -20 >&2; exit 1
}

hs() { "$BIN/headscale" -c "$DIR/headscale/config.yaml" "$@"; }

start_host_tailscaled() {
    local mode=$1
    mkdir -p "$DIR/host"
    systemd-run --quiet --unit tailnet-lab-tailscaled --setenv "TS_DEBUG_FIREWALL_MODE=$mode" \
        -p "ExecStopPost=$BIN/tailscaled --cleanup --socket $HOST_SOCK --statedir $DIR/host" \
        "$BIN/tailscaled" --no-logs-no-support --statedir "$DIR/host" --socket "$HOST_SOCK" --port 41641
    for _ in $(seq 50); do [ -S "$HOST_SOCK" ] && return; sleep 0.2; done
    echo "tailscaled did not come up" >&2; exit 1
}

start_peer_tailscaled() {
    mkdir -p "$DIR/peer"
    systemd-run --quiet --unit tailnet-lab-tailscaled-peer \
        "$BIN/tailscaled" --no-logs-no-support --tun=userspace-networking --statedir "$DIR/peer" --socket "$PEER_SOCK" --port 41642
    for _ in $(seq 50); do [ -S "$PEER_SOCK" ] && return; sleep 0.2; done
    echo "the peer tailscaled did not come up" >&2; exit 1
}

join() {
    local sock=$1 name=$2 key
    key=$(hs preauthkeys create --user "$(hs users list -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["id"])')" --expiration 1h -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)["key"])')
    ts "$sock" up --login-server "$HS_URL" --authkey "$key" --hostname "$name" --accept-dns=false --timeout 60s >/dev/null
}

case "${1:-}" in
up)
    mode=${2:-nftables}
    install_binaries
    start_headscale
    hs users create lab >/dev/null
    start_host_tailscaled "$mode"
    start_peer_tailscaled
    join "$HOST_SOCK" lab-host
    join "$PEER_SOCK" lab-peer
    ts "$HOST_SOCK" status
    ;;
routes)
    cidr=$2
    if [ "$cidr" = none ]; then
        ts "$HOST_SOCK" set --accept-routes=false
        ts "$PEER_SOCK" set --advertise-routes=
    else
        ts "$PEER_SOCK" set --advertise-routes="$cidr"
        peer=$(hs nodes list -o json | python3 -c 'import json,sys; print([n["id"] for n in json.load(sys.stdin) if n["given_name"] == "lab-peer"][0])')
        hs nodes approve-routes --identifier "$peer" --routes "$cidr" >/dev/null
        ts "$HOST_SOCK" set --accept-routes=true
        for _ in $(seq 150); do ip route show table 52 | grep -q "^$cidr " && break; sleep 0.2; done
        ip route show table 52 | grep -q "^$cidr " || { echo "the accepted route $cidr is not in table 52" >&2; exit 1; }
    fi
    ip route show table 52
    ;;
mode)
    systemctl stop tailnet-lab-tailscaled
    start_host_tailscaled "$2"
    for _ in $(seq 100); do ts "$HOST_SOCK" status >/dev/null 2>&1 && break; sleep 0.2; done
    ts "$HOST_SOCK" status
    ;;
down)
    for unit in tailnet-lab-tailscaled tailnet-lab-tailscaled-peer tailnet-lab-headscale; do
        systemctl stop "$unit" 2>/dev/null || true
        systemctl reset-failed "$unit" 2>/dev/null || true
    done
    rm -rf /srv/ortam-spike/tailnet
    # tailscaled's cleanup leaves the mangle tables it created, empty.
    for family in ip ip6; do
        if nft list table "$family" mangle >/dev/null 2>&1 && ! nft -j list table "$family" mangle | grep -q '"rule"'; then
            nft delete table "$family" mangle
        fi
    done
    ;;
*)
    sed -n '2,12p' "$0"; exit 2
    ;;
esac
