#!/bin/bash
# exp28: dm-era alone over a linear volume under memory pressure, inside the VM (the kill test of pre-copy saves).
# Run as root. Results: /var/tmp/exp28/out/vm_era_*.log, vmbatch2.txt
set -u
cd /var/tmp/exp28 || exit 1
V="bash src/exp28_vm.sh run"
L=/dev/ortam_vg/exp28_vm
B="x.disks=4 x.gib=8 x.caps=3 x.warm=4 x.secs=${SECS:-120} x.recover=20 x.hogs=2 x.threads=64 x.mix=abcs x.pace=5"
one() { local n=$1; shift; timeout 600 $V "$n" $L "${VMMEM:-1024}" 400 $B "$@"; }
for hog in "osc" "steady x.target=4000"; do
    h=${hog%% *}
    one era_linear_$h x.stack=linear x.mode=none x.hog=$hog
    one era_nvme64_$h x.stack=era x.mode=roll x.gran=128 x.hog=$hog
    one era_ram64_$h x.stack=era x.mode=roll x.gran=128 x.ram=1 x.hog=$hog
    one era_nvme1m_$h x.stack=era x.mode=roll x.hog=$hog
    one era_ram1m_$h x.stack=era x.mode=roll x.ram=1 x.hog=$hog
done
one era_nvme64_none x.stack=era x.mode=roll x.gran=128 x.hog=none
one era_ram64_none x.stack=era x.mode=roll x.gran=128 x.ram=1 x.hog=none
echo BATCH_DONE
