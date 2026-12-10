#!/bin/bash
# exp28: why a guest sees I/O errors when Cloud Hypervisor's cgroup has io.max on the volume. Run as root.
# usage: exp28_iomax_vm.sh <name> <disk options> [strace]
set -u
W=/var/tmp/exp28 CG=/sys/fs/cgroup/exp28io L=/dev/ortam_vg/exp28_vm
mkdir -p $CG
echo +io >/sys/fs/cgroup/cgroup.subtree_control
dev=$(lsblk -dno MAJ:MIN $L | tr -d ' ')
echo "$dev rbps=157286400 wbps=157286400 riops=3000 wiops=3000" >$CG/io.max
log=$W/out/vm_iomaxdbg_$1.log
rm -f "$log"
pre=()
# shellcheck disable=SC2054 # the commas are strace's list syntax, one argument
[ "${3:-}" = strace ] && pre=(strace -f -qq -o "$W/out/iomax_strace_$1.txt" -e trace=io_submit,io_getevents,pwritev,pwritev2,io_uring_enter)
bash -c 'echo $$ > '$CG'/cgroup.procs; exec "$@"' x "${pre[@]}" timeout -k 5 120 cloud-hypervisor --kernel /boot/vmlinuz-"$(uname -r)" --initramfs $W/vm/initrd.gz \
    --cmdline "console=ttyS0 loglevel=4 rdinit=/init panic=1 x.disks=1 x.gib=1 x.caps=1 x.stack=linear x.mode=none x.warm=3 x.secs=10 x.recover=1 x.rate=1000000 x.iops=100000000 x.threads=32 x.mix=a" \
    --cpus boot=4 --memory size=1024M --disk "path=$L,direct=on,image_type=raw$2" --serial file="$log" --console off >$W/out/iomaxdbg_$1.out 2>&1
grep -oE '"p50_us.*max_ms": [0-9.]*|"fatal.*' "$log" | head -2
tail -n 3 $W/out/iomaxdbg_$1.out
echo "$dev rbps=max wbps=max riops=max wiops=max" >$CG/io.max
rmdir $CG
