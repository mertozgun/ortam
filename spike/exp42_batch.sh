#!/bin/bash
# exp42: all cells of gate G1, one after the other. Run as root on the lab host: exp42_batch.sh <out dir> [cell...]
cd "$(dirname "$0")" || exit 1
OUT=$1
shift
mkdir -p "$OUT"
cell() { # name, seconds, config
    local n=$1 t=$2 c=$3
    [ ${#ONLY[@]} -gt 0 ] && [[ " ${ONLY[*]} " != *" $n "* ]] && return
    [ -s "$OUT/$n.json" ] && return
    timeout -s INT "$t" python3 exp42_g1.py run "$c" >"$OUT/$n.json.tmp" 2>"$OUT/$n.err"
    local rc=$?
    mv "$OUT/$n.json.tmp" "$OUT/$n.json"
    echo "$(date +%T) $n rc=$rc" | tee -a "$OUT/log"
    [ $rc -ne 0 ] && python3 exp42_g1.py clean >/dev/null 2>&1
}
ONLY=("$@")
S='"gib":2,"file_mib":512,"win_mib":256,"iops":300,"ram_mib":512'
cell verify_1d 3000 "{$S,\"disks\":1,\"mode\":\"verify\",\"saves\":60}"
cell verify_4d2s 3000 "{$S,\"disks\":4,\"savers\":2,\"mode\":\"verify\",\"saves\":40}"
cell faults_4d2s 5400 "{$S,\"disks\":4,\"savers\":2,\"mode\":\"faults\",\"saves\":60}"
for h in 1 2 3 4; do cell mut$h 1500 "{$S,\"disks\":1,\"mode\":\"verify\",\"saves\":10,\"every\":40,\"how\":$h}"; done
cell fold 3000 "{\"disks\":1,\"gib\":2,\"file_mib\":512,\"win_mib\":256,\"iops\":20,\"ram_mib\":512,\"mode\":\"perf\",\"saves\":260,\"gap_s\":0}"
B='"disks":1,"gib":20,"file_mib":12288,"win_mib":12288,"ram_mib":2048,"vcpus":2,"mode":"perf"'
cell one_300 3600 "{$B,\"iops\":300,\"saves\":60}"
cell one_3000 3600 "{$B,\"iops\":3000,\"saves\":60}"
cell one_mix 3600 "{$B,\"mix\":1,\"mibs\":150,\"limit\":1,\"saves\":20,\"iops\":300}"
cell gap_300 5400 "{$B,\"iops\":300,\"saves\":10,\"gap_s\":300}"
cell gap_3000 5400 "{$B,\"iops\":3000,\"saves\":10,\"gap_s\":300}"
M='"disks":48,"gib":8,"file_mib":4096,"win_mib":1024,"ram_mib":512,"vcpus":1,"mode":"perf","due_s":300,"secs":1200'
for i in 300 3000; do for s in 2 1; do cell d48_${i}_s$s 5400 "{$M,\"iops\":$i,\"savers\":$s}"; done; done
W='"disks":48,"gib":8,"file_mib":4096,"win_mib":4096,"ram_mib":512,"vcpus":1,"mode":"perf","due_s":300,"secs":1200'
cell d48_300_s2_win4g 5400 "{$W,\"iops\":300,\"savers\":2}"
cell d48_300_s2_slow 7200 "{$M,\"iops\":300,\"savers\":2,\"upload_mibs\":25}"
echo BATCH_DONE | tee -a "$OUT/log"
