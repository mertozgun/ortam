#!/usr/bin/env bash
# The root that the VS Code browser runs in: Ubuntu with Playwright's Chromium, below <dir>. It is
# only ever entered by systemd units with RootDirectory=, so nothing is mounted on the host.
set -euo pipefail
ROOT="${1:?directory}"
rm -rf "${ROOT:?}"
mkdir -p "$ROOT"
debootstrap --variant=minbase --include=ca-certificates noble "$ROOT" http://archive.ubuntu.com/ubuntu >"$ROOT.log" 2>&1
printf 'deb http://archive.ubuntu.com/ubuntu %s main universe\n' noble noble-updates noble-security >"$ROOT/etc/apt/sources.list"
systemd-run --quiet --wait --collect --pipe -p RootDirectory="$ROOT" -p MountAPIVFS=yes \
    -p BindReadOnlyPaths=/etc/resolv.conf --setenv=DEBIAN_FRONTEND=noninteractive --setenv=PLAYWRIGHT_BROWSERS_PATH=/opt/pw/browsers \
    bash -euc 'apt-get update -q
        apt-get install -qy --no-install-recommends python3-venv python3-pip openssh-client
        python3 -m venv /opt/pw
        /opt/pw/bin/pip install -q playwright==1.56.0
        /opt/pw/bin/playwright install --with-deps chromium
        useradd -m driver'
