#!/bin/bash
# exp28: the correctness runs of pre-copy saves, one after the other. Run as root.
# usage: exp28_correct.sh <saves> <mutation saves> [configs...]
cd /var/tmp/exp28 || exit 1
saves=$1 muts=$2
shift 2
[ $# -gt 0 ] || set -- mix_64k_ram mix_1m_ram mix_64k_nvme fs_64k_ram delay_64k_ram mut_nodrain mut_nodrain_nodelay mut_norefresh
for c in "$@"; do
    n=$saves
    case $c in mut_*) n=$muts ;; esac
    timeout 5400 python3 src/exp28_pre.py correct $c $n 7 >out/correct_$c.json 2>out/correct_$c.err
    echo "host $c rc=$? $(python3 src/exp28_sum.py out/correct_$c.json)"
done
echo BATCH_DONE
