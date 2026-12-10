#!/bin/bash
# Thin-pool behaviour near full data and metadata, on a throwaway loop-device pool.
set -u
IMG=/var/tmp/capexp.img
VG=capexp_vg
cleanup() {
  umount /mnt/capexp 2>/dev/null
  vgchange -an $VG >/dev/null 2>&1
  vgremove -ff $VG >/dev/null 2>&1
  [ -n "${LOOP:-}" ] && { pvremove -ff $LOOP >/dev/null 2>&1; losetup -d $LOOP; }
  rm -f $IMG
}
trap cleanup EXIT
truncate -s 4G $IMG
LOOP=$(losetup --show -f $IMG)
vgcreate $VG $LOOP >/dev/null
lvcreate -L 2G --poolmetadatasize 4M -T $VG/pool -Zn >/dev/null
echo "== pool"; lvs -a -o lv_name,lv_size,data_percent,metadata_percent,lv_when_full,chunk_size $VG
dmsetup table ${VG}-pool-tpool
st() { lvs --noheadings -o data_percent,metadata_percent,lv_attr,lv_health_status $VG/pool; dmsetup status ${VG}-pool-tpool; }

echo "== A: lvremove frees space synchronously?"
lvcreate -V 1G -T $VG/pool -n a >/dev/null
dd if=/dev/urandom of=/dev/$VG/a bs=1M count=1000 oflag=direct status=none
echo "after write 1000M: $(st | head -1)"
T0=$(date +%s.%N); lvremove -fy $VG/a >/dev/null; T1=$(date +%s.%N)
echo "lvremove took $(echo "$T1-$T0"|bc)s; right after: $(st | head -1)"
sleep 2; echo "2s later: $(st | head -1)"

echo "== B: data full. victim=ext4 fs on thin LV 'fs' with a writer; hog fills pool"
lvcreate -V 1G -T $VG/pool -n fs >/dev/null
mkfs.ext4 -q /dev/$VG/fs; mkdir -p /mnt/capexp; mount /dev/$VG/fs /mnt/capexp
lvcreate -V 3G -T $VG/pool -n hog >/dev/null 2>&1
lvcreate -V 1G -T $VG/pool -n cache1 >/dev/null 2>&1
dd if=/dev/urandom of=/dev/$VG/cache1 bs=1M count=300 oflag=direct status=none
echo "before fill: $(st|head -1)"
T0=$(date +%s.%N)
timeout 150 dd if=/dev/urandom of=/dev/$VG/hog bs=1M count=3000 oflag=direct 2>&1 | tail -2
T1=$(date +%s.%N)
echo "hog dd ended after $(echo "$T1-$T0"|bc)s"
st
echo "-- write to the mounted fs while full (direct, 20M), time-limited 90s"
T0=$(date +%s.%N)
timeout 90 dd if=/dev/urandom of=/mnt/capexp/f bs=1M count=20 oflag=direct 2>&1 | tail -1; echo "rc=$?"
T1=$(date +%s.%N); echo "fs write took $(echo "$T1-$T0"|bc)s"
st
grep capexp /proc/mounts
echo "-- lvcreate snapshot while full:"; lvcreate -s -kn -n snapfull $VG/fs 2>&1 | tail -2
echo "-- evict cache1 (lvremove) while full:"
T0=$(date +%s.%N); lvremove -fy $VG/cache1 2>&1 | tail -1; T1=$(date +%s.%N)
echo "lvremove took $(echo "$T1-$T0"|bc)s"; st
echo "-- write to fs again after eviction"
timeout 90 dd if=/dev/urandom of=/mnt/capexp/g bs=1M count=20 oflag=direct 2>&1 | tail -1; echo "rc=$?"
touch /mnt/capexp/x; echo "touch rc=$?"; grep capexp /proc/mounts
dmesg | tail -25 | grep -i -E 'thin|ext4|capexp|dm-' | tail -15
umount /mnt/capexp
lvremove -fy $VG/hog $VG/fs $VG/snapfull >/dev/null 2>&1
echo "after cleanup: $(st|head -1)"

echo "== C: metadata full. 4M tmeta; many snapshots + scattered writes"
lvcreate -V 1500M -T $VG/pool -n m0 >/dev/null
i=0
while [ $i -lt 400 ]; do
  dd if=/dev/urandom of=/dev/$VG/m0 bs=64k count=1500 seek=$((RANDOM % 20000)) oflag=direct status=none 2>/dev/null || { echo "write failed at iter $i"; break; }
  out=$(lvcreate -s -kn -n ms$i $VG/m0 2>&1) || { echo "lvcreate snapshot failed at iter $i: $(echo "$out" | tail -1)"; break; }
  if [ $((i % 10)) -eq 0 ]; then echo "iter $i: $(st|head -1)"; fi
  i=$((i+1))
done
st
echo "-- keep writing after snapshots refused"
j=0
while [ $j -lt 200 ]; do
  dd if=/dev/urandom of=/dev/$VG/m0 bs=64k count=2000 seek=$((RANDOM % 20000)) oflag=direct status=none 2>/dev/null || { echo "write failed at j=$j"; break; }
  j=$((j+1))
done
echo "after $j more write rounds:"; st
echo "-- lvremove a snapshot at/near metadata full:"; lvremove -fy $VG/ms0 2>&1 | tail -2; st
echo "-- lvs health:"; lvs -a -o lv_name,lv_attr,lv_health_status,data_percent,metadata_percent $VG | head -5
dmesg | tail -30 | grep -i -E 'thin|metadata|capexp' | tail -12
