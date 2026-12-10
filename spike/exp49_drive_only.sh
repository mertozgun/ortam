#!/bin/bash
set -u
# Does the drive slow down for tens of minutes after a large discard? Host only, no VMs. The load
# is shaped like the diagnostic's: 47 writers of 4 KiB at 300 IOPS each on regions of 1 GiB, one
# write at a time (the guests: their writers have 8 threads each), reads of 1 MiB at 1 GB/s and writes of 1 MiB at 0.55 GB/s (the saves' copies and
# lanes). Three phases, mean write latency of the 47 writers and the drive's await per minute:
#   A: the whole partition discarded (as a group's take does), 40 minutes;
#   B: only the writers' 47 GiB discarded, 25 minutes (first writes to deallocated blocks, no
#      large discard);
#   C: nothing discarded, 10 minutes.
DEV=/dev/nvme1n1p3
NAME=nvme1n1p3
OUT=/tmp/discard-check
mkdir -p $OUT
for vg in $(sudo pvs --noheadings -o vg_name $DEV 2>/dev/null); do echo "a volume group is on the device: $vg"; exit 1; done

sampler() {
  # One line per 60 s: the time, and the device's diskstats.
  while :; do echo "$(date +%s) $(grep -w $NAME /proc/diskstats)"; sleep 60; done
}

jobfile() {
  local secs=$1 name=$2
  printf '[global]\nfilename=%s\ndirect=1\ntime_based\nruntime=%s\n' "$DEV" "$secs"
  for i in $(seq 0 46); do
    printf '[w%s]\nioengine=psync\nrw=randwrite\nbs=4k\nrate_iops=300\noffset=%sg\nsize=1g\nwrite_lat_log=%s/%s-w%s\nlog_avg_msec=60000\n' "$i" "$i" "$OUT" "$name" "$i"
  done
  printf '[reads]\nioengine=libaio\niodepth=8\nrw=randread\nbs=1m\nrate=1000m\noffset=50g\nsize=60g\n'
  printf '[lanes]\nioengine=libaio\niodepth=8\nrw=randwrite\nbs=1m\nrate=550m\noffset=120g\nsize=60g\n'
}

phase() {
  local name=$1 secs=$2
  jobfile "$secs" "$name" > $OUT/$name.fio
  sampler > $OUT/$name-diskstats.txt &
  local s=$!
  sudo sh -c 'fio --output-format=json "$1" > "$2" 2>&1' _ "$OUT/$name.fio" "$OUT/$name.json"
  echo "$name END $? $(date -u +%T)"
  kill $s
}

fill_reads() {
  # The area the reads read is written first: the saves read written blocks, not deallocated ones.
  sudo fio --name=fill --filename=$DEV --direct=1 --ioengine=libaio --iodepth=16 --rw=write --bs=1m --offset=50g --size=60g > /dev/null 2>&1
}

echo "A discard $(date -u +%T)"; sudo blkdiscard $DEV; echo "A discarded $(date -u +%T)"
fill_reads; echo "A filled $(date -u +%T)"
phase A 2400
echo "B discard $(date -u +%T)"; sudo blkdiscard --offset 0 --length $((47 << 30)) $DEV; echo "B discarded $(date -u +%T)"
phase B 1500
phase C 600
sudo blkdiscard $DEV
echo DISCARD-CHECK-END
