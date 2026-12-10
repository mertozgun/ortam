#!/bin/bash
# Thin-pool behaviour near full METADATA, on a throwaway loop-device pool: 12 GiB data, 2 MiB metadata.
set -u
IMG=/var/tmp/capexp2.img
VG=capexp2_vg
cleanup() {
  umount /mnt/capexp2 2>/dev/null
  vgchange -an $VG >/dev/null 2>&1
  vgremove -ff $VG >/dev/null 2>&1
  [ -n "${LOOP:-}" ] && { pvremove -ff $LOOP >/dev/null 2>&1; losetup -d $LOOP; }
  rm -f $IMG
}
trap cleanup EXIT
truncate -s 18G $IMG
LOOP=$(losetup --show -f $IMG)
vgcreate $VG $LOOP >/dev/null
lvcreate -L 16G -c 64k --poolmetadatasize 4M -T $VG/pool -Zn >/dev/null 2>&1
lvs -a -o lv_name,lv_size,data_percent,metadata_percent,chunk_size $VG
st() { lvs --noheadings -o data_percent,metadata_percent,lv_attr,lv_health_status $VG/pool | tr -s ' '; }
dst() { dmsetup status ${VG}-pool-tpool 2>/dev/null || dmsetup status ${VG}-pool; }
lvcreate -V 1G -T $VG/pool -n fs >/dev/null 2>&1
mkfs.ext4 -q /dev/$VG/fs; mkdir -p /mnt/capexp2; mount /dev/$VG/fs /mnt/capexp2
lvcreate -V 1G -T $VG/pool -n cache1 >/dev/null 2>&1
dd if=/dev/zero of=/dev/$VG/cache1 bs=1M count=900 oflag=direct status=none
lvcreate -V 15G -T $VG/pool -n hog >/dev/null 2>&1
echo "start: $(st)"
i=0
while [ $i -lt 150 ]; do
  timeout 100 dd if=/dev/zero of=/dev/$VG/hog bs=1M count=100 seek=$((i*100)) oflag=direct status=none 2>/dev/null
  rc=$?
  s=$(st)
  if [ $((i % 8)) -eq 0 ] || [ $rc -ne 0 ]; then echo "after $(((i+1)*100)) MiB: $s rc=$rc"; fi
  if [ $rc -ne 0 ]; then break; fi
  # try a snapshot at each step once metadata is high, to find where LVM starts refusing
  m=$(echo "$s" | awk '{print int($2)}')
  if [ "$m" -ge 60 ] && [ -z "${REFUSED:-}" ]; then
    out=$(lvcreate -s -kn -n probe$i $VG/fs 2>&1) || { REFUSED=1; echo "lvcreate snapshot refused at meta=$m%: $(echo "$out" | tail -1)"; }
    lvremove -fy $VG/probe$i >/dev/null 2>&1
  fi
  i=$((i+1))
done
echo "-- state when writes stopped:"; st; dst
echo "-- write to the mounted fs:"
timeout 30 dd if=/dev/zero of=/mnt/capexp2/f bs=1M count=20 oflag=direct 2>&1 | tail -1
grep capexp2 /proc/mounts
echo "-- evict cache1 (lvremove):"
T0=$(date +%s.%N); lvremove -fy $VG/cache1 2>&1 | tail -2; T1=$(date +%s.%N)
echo "lvremove took $(echo "$T1-$T0"|bc)s"; st; dst
echo "-- write to the mounted fs after eviction:"
timeout 30 dd if=/dev/zero of=/mnt/capexp2/g bs=1M count=20 oflag=direct 2>&1 | tail -1
echo "-- lvremove hog:"; lvremove -fy $VG/hog 2>&1 | tail -2; st; dst
lvs -a -o lv_name,lv_attr,lv_health_status,data_percent,metadata_percent $VG
dmesg | tail -40 | grep -i -E 'thin|metadata' | grep -v 'metadata snap' | tail -12
