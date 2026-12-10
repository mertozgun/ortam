#!/bin/bash
# exp28: the memory-pressure test inside a small VM (the host's own kernel image and modules, a real NVMe LV as its
# disk), in a systemd scope with MemoryMax, so a hang is confined to the VM. Run as root on the lab host.
# usage: exp28_vm.sh build | exp28_vm.sh run <name> <raw LV> <VM MiB> <timeout s> x.key=value...
set -u
W=/var/tmp/exp28/vm
KV=$(uname -r)
case $1 in
build)
    mkdir -p $W/root/mod $W/root/proc $W/root/sys $W/root/dev
    for m in libcrc32c dm-bufio dm-persistent-data dm-bio-prison dm-thin-pool dm-snapshot dm-era brd; do
        zstd -dqf "$(modinfo -n $m)" -o $W/root/mod/$m.ko
    done
    cp /var/tmp/exp28/x28 $W/root/init
    (cd $W/root && find . | cpio -o -H newc 2>/dev/null | gzip -1 >$W/initrd.gz)
    ls -la $W
    ;;
run)
    n=$2 lv=$3 mem=$4 to=$5
    shift 5
    out=/var/tmp/exp28/out/vm_$n.log
    systemd-run --scope -q -p MemoryMax=$((mem + 1024))M -p MemorySwapMax=0 timeout -k 5 "$to" \
        cloud-hypervisor --kernel /boot/vmlinuz-"$KV" --initramfs $W/initrd.gz \
        --cmdline "console=ttyS0 loglevel=8 rdinit=/init panic=1 $*" --cpus boot=4 --memory size="${mem}"M \
        --disk path="$lv",direct=on,image_type=raw --serial file="$out" --console off
    echo "vm $n rc=$? args: $*"
    grep -c "blocked for more than" "$out"
    grep -oE '\{"result.*' "$out" | cut -c1-1400
    ;;
esac
