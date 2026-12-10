#!/bin/bash
# exp28: the runs added after review round 5, one after the other. Run as root.
cd /var/tmp/exp28 || exit 1
export X28P=x28b X28BASE=400
for c in omitted refuse steps late "kills 100"; do
    timeout -s INT 900 python3 src/exp28_inject.py $c >out/inject_${c%% *}.json 2>out/inject_${c%% *}.err
    echo "host inject_${c%% *} rc=$?"
done
for c in bpf_mix_64k bpf_mix_1m bpf_fs_64k bpf_delay_64k bpf_trim_64k; do
    timeout -s INT 2400 python3 src/exp28_pre.py correct $c 60 21 >out/final_$c.json 2>out/final_$c.err
    echo "host final_$c rc=$? $(python3 src/exp28_sum.py out/final_$c.json | cut -c1-330)"
done
for c in mut_bpf_nodrain mut_bpf_norefresh mut_bpf_skip; do
    timeout -s INT 900 python3 src/exp28_pre.py correct $c 30 21 >out/final_$c.json 2>out/final_$c.err
    echo "host final_$c rc=$? $(python3 src/exp28_sum.py out/final_$c.json | cut -c1-330)"
done
unset X28P X28BASE
timeout -s INT 300 python3 src/exp28_extra.py wedged >out/wedged.json 2>out/wedged.err
echo "host wedged rc=$?"
timeout -s INT 600 python3 src/exp28_extra.py press >out/press.json 2>out/press.err
echo "host press rc=$?"
timeout -s INT 900 python3 src/exp28_extra.py cost_lv >out/cost_lv.json 2>out/cost_lv.err
echo "host cost_lv rc=$?"
python3 src/exp28_quiet.py live | grep -v BATCH_DONE
timeout -s INT 2400 python3 src/exp28_extra.py wipe2 >out/wipe2.json 2>out/wipe2.err
echo "host wipe2 rc=$?"
echo BATCH_DONE
