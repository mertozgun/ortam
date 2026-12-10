#!/bin/bash
# exp28: correctness and fault-injection runs of the final marker (with the sector conservation check) one after the
# other, then the quiet-drive measurements that were still missing. Run as root. usage: exp28_tail.sh <saves>
cd /var/tmp/exp28 || exit 1
export X28P=x28b X28BASE=400
for c in bpf_mix_64k bpf_mix_1m bpf_fs_64k bpf_delay_64k bpf_trim_64k; do
    timeout -s INT 2400 python3 src/exp28_pre.py correct $c "$1" 11 >out/final_$c.json 2>out/final_$c.err
    echo "host final_$c rc=$? $(python3 src/exp28_sum.py out/final_$c.json | cut -c1-260)"
done
for c in "omitted" "refuse" "steps" "late" "kills 100"; do
    timeout -s INT 900 python3 src/exp28_inject.py $c >out/inject_${c%% *}.json 2>out/inject_${c%% *}.err
    echo "host inject_${c%% *} rc=$?"
done
for c in mut_bpf_nodrain mut_bpf_norefresh mut_bpf_skip; do
    timeout -s INT 900 python3 src/exp28_pre.py correct $c 30 11 >out/final_$c.json 2>out/final_$c.err
    echo "host final_$c rc=$? $(python3 src/exp28_sum.py out/final_$c.json | cut -c1-260)"
done
unset X28P X28BASE
python3 src/exp28_pre.py cost >out/cost.json 2>out/cost.err
echo "host cost rc=$?"
python3 src/exp28_quiet.py tight | grep -v BATCH_DONE
for s in lvm e2e used wipe; do
    timeout -s INT 2400 python3 src/exp28_start.py $s >out/start_$s.json 2>out/start_$s.err
    echo "host start_$s rc=$?"
done
echo BATCH_DONE
