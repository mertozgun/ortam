#!/bin/bash
# exp28: the memory-pressure matrix inside the VM. Run as root. Results: /var/tmp/exp28/out/vm_*.log, vmbatch.txt
set -u
cd /var/tmp/exp28 || exit 1
V="bash src/exp28_vm.sh run"
L=/dev/ortam_vg/exp28_vm
B="x.disks=4 x.gib=2 x.caps=2 x.store=1024 x.hold=3 x.warm=4 x.secs=${SECS:-40} x.recover=15 x.hogs=2"
one() { local n=$1; shift; timeout 400 $V "$n" $L 1024 300 $B "$@"; }
case ${1:-all} in
osc | all)
    one none_osc x.mode=none x.hog=osc
    one thin_osc x.mode=thin x.hog=osc
    for c in 8 32 128; do one classic_osc_$c x.mode=classic x.hog=osc x.chunk=$c; done
    one classic_osc_ev x.mode=classic x.hog=osc x.chunk=8 x.poll=1
    ;;&
steady | all)
    for t in 8000 4000; do
        one none_steady_$t x.mode=none x.hog=steady x.target=$t
        one thin_steady_$t x.mode=thin x.hog=steady x.target=$t
        for c in 8 32 128; do one classic_steady_${t}_$c x.mode=classic x.hog=steady x.target=$t x.chunk=$c; done
    done
    ;;&
probe | all)
    for h in none osc steady; do
        for c in 8 128; do one probe_${h}_$c x.mode=classic x.hog=$h x.target=4000 x.chunk=$c x.probe=10 x.recover=40; done
    done
    ;;
esac
echo BATCH_DONE
