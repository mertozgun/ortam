#!/bin/bash
# exp38 G4: everything that qualifies the running kernel, one after the other, into /var/tmp/exp38out/<kernel>/. Run as root on the lab host,
# from a directory with the spike files; EXP42_BIN holds rustfs, exp42_save. Usage: exp38_run.sh <saves> [<raw NVMe namespace> <nsid>]
cd "$(dirname "$0")" || exit 1
SAVES=${1:-300}
NS=${2:-/dev/nvme1n1}
NSID=${3:-1}
K=$(uname -r)
O=/var/tmp/exp38out/$K
mkdir -p "$O"
v=${K%-generic}
export EXP42_VMLINUZ=/boot/vmlinuz-$K
export EXP41_VG=${EXP42_VG:-x27vg}
[ -e "$EXP42_VMLINUZ" ] || export EXP42_VMLINUZ=/root/exp38/vmlinuz-$v
step() { # name, seconds, command...
    local n=$1 t=$2
    shift 2
    [ -s "$O/$n.json" ] && return
    timeout -s INT "$t" "$@" >"$O/$n.json.tmp" 2>"$O/$n.err"
    local rc=$?
    echo "$(date +%T) $K $n rc=$rc" | tee -a "$O/log"
    if [ "$rc" = 0 ]; then mv "$O/$n.json.tmp" "$O/$n.json"; else mv "$O/$n.json.tmp" "$O/$n.json.failed"; fi
}
export EXP38_BIN=${EXP38_BIN:-/var/tmp/exp38_pass}
gcc -O2 -static -o "$EXP38_BIN" exp38_pass.c || exit 1
{ uname -a; ls /sys/kernel/btf/vmlinux; cat /proc/cmdline; cat /sys/block/nvme1n1/queue/write_zeroes_max_bytes; cat /proc/sys/kernel/unprivileged_bpf_disabled; } >"$O/host.txt" 2>&1
step selftest 600 python3 exp38_selftest.py
step misses 1800 python3 exp38_misses.py 1000
step pass 300 python3 exp38_pass.py "$NS" "$NSID"
step resume_c 1800 python3 exp41_g2.py run C idle 3 kill wedged_D copyD drain_stuck good late
step saves 18000 python3 exp42_g1.py run "{\"disks\":1,\"gib\":2,\"file_mib\":512,\"win_mib\":256,\"iops\":300,\"ram_mib\":512,\"mode\":\"verify\",\"saves\":$SAVES}"
python3 exp42_g1.py clean >/dev/null 2>&1
echo "$(date +%T) $K DONE" | tee -a "$O/log"
