#!/bin/bash
# exp28: puts the lab host back: ends this experiment's processes, removes its dm devices, pins, cgroups, RAM disk,
# sysctls. LVs are left to the caller. Run as root.
pkill -f '^sh -c until grep -q BATCH_DONE'
pkill -f '^bash src/exp28_(tail|correct|vm|host)'
pkill -INT -f '^python3 (/var/tmp/exp28/)?src/exp28_'
sleep 3
pkill -KILL -f '^python3 (/var/tmp/exp28/)?src/exp28_'
pkill -KILL -f '^fio .*(x28|/dev/dm-|/dev/ortam_vg/exp28)'
pkill -KILL -f '^/var/tmp/exp28/exp28_w '
pkill -f '^cloud-hypervisor --kernel /boot/vmlinuz.*exp28'
sleep 1
mountpoint -q /var/tmp/exp28/mnt && umount /var/tmp/exp28/mnt
for pre in G E D L M S I; do
    for d in $(dmsetup ls | awk '$1 ~ /^x28[a-z]'$pre'[0-9]+$/ {print $1}'); do
        dmsetup resume "$d"
        dmsetup remove --retry "$d"
    done
done
for d in $(dmsetup ls | awk '$1 ~ /^(x28t_|x28life|x28es|x28crypt|exp28twin)/ {print $1}' | sort -r); do dmsetup remove --retry "$d"; done
for p in /sys/fs/bpf/exp28*; do
    [ -d "$p" ] || continue
    for x in link devs ctls bits; do [ -e "$p/$x" ] && rm -f "$p/$x"; done
    rmdir "$p"
done
for c in exp28hog exp28io; do [ -d /sys/fs/cgroup/$c ] && rmdir /sys/fs/cgroup/$c; done
lsmod | grep -q '^brd ' && rmmod brd
echo 0 >/proc/sys/vm/nr_hugepages
sysctl -q kernel.bpf_stats_enabled=0
echo "left dm: $(dmsetup ls | grep -c -E '^(x28|exp28)') pins: $(find /sys/fs/bpf -maxdepth 1 -name '*exp28*' | wc -l) progs: $(bpftool prog show name mark 2>/dev/null | grep -c tracing)"
