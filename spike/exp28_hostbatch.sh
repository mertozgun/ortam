#!/bin/bash
# exp28: the memory-pressure runs on the host itself (bounded cgroup first, then host-wide). Run as root.
cd /var/tmp/exp28 || exit 1
H="bash src/exp28_host.sh"
C="disks=8 gib=2 caps=4 threads=32 secs=40 warm=4 recover=10 hogs=2 hog=osc stack=linear"
MEM=3G $H cgroup cg_linear $C mode=none
MEM=3G $H cgroup cg_bpf $C mode=bpf bpf=1 words=512 mix=abfs
W="disks=16 gib=2 caps=8 threads=32 secs=${SECS:-60} warm=4 recover=15 hogs=8 stack=linear"
WD=220 $H wide wide_linear 100 $W mode=none hog=osc
WD=220 $H wide wide_bpf_osc 100 $W mode=bpf bpf=1 words=512 hog=osc
WD=220 $H wide wide_bpf_steady 100 $W mode=bpf bpf=1 words=512 hog=steady target=70000
WD=220 $H wide wide_linear_steady 100 $W mode=none hog=steady target=70000
echo BATCH_DONE
