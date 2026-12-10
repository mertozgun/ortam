#!/bin/bash
# exp28: the memory-pressure test on the host itself. Run as root on the lab host.
#   exp28_host.sh cgroup <name> key=value...  writers, captures and hog inside one cgroup with memory.max (bounded)
#   exp28_host.sh wide <name> <huge GiB> key=value...  host-wide: hugepages take most of the RAM so that the rest
#     behaves like a small host; the hog is in its own cgroup; a watchdog (SCHED_FIFO, mlocked, fds open) kills
#     the hog and releases the hugepages after WD seconds, whatever else happens. The hogs end themselves (alarm) and
#     their manager stops starting new ones 15 s after the pressure phase should have ended.
set -u
cd /var/tmp/exp28 || exit 1
RAW=/dev/ortam_vg/exp28_raw
CG=/sys/fs/cgroup/exp28hog
kind=$1 name=$2
shift 2
out=out/host_$name.log
journalctl -k -n 0 --show-cursor -q | sed -n 's/^-- cursor: //p' >out/cursor_$name
old_hung=$(cat /proc/sys/kernel/hung_task_timeout_secs)
ram=0 hold=
case " $* " in *" bpf=1 "*)
    for f in link devs ctls bits; do [ -e /sys/fs/bpf/exp28/$f ] && rm -f /sys/fs/bpf/exp28/$f; done
    words=$(printf '%s\n' "$@" | sed -n 's/^words=//p')
    python3 src/exp28_hold.py "$words" >out/hold_$name.log 2>&1 &
    hold=$!
    for _ in 1 2 3 4 5 6 7 8 9 10; do grep -q ready out/hold_$name.log && break; sleep 0.5; done
    echo -1000 >/proc/$hold/oom_score_adj
    ;;
esac
case " $* " in *" ram=1 "*)
    modprobe brd rd_nr=1 rd_size=$((1024 * 1024)) && ram=1
    udevadm settle
    ;;
esac
case $kind in
cgroup)
    M=${MEM:-1600M}
    systemd-run --scope -q -p MemoryMax="$M" -p MemorySwapMax=0 -p OOMPolicy=continue ./x28 run $RAW "$@" >"$out" 2>&1
    ;;
wide)
    huge=$1
    shift
    mkdir -p $CG
    sync
    echo 3 >/proc/sys/vm/drop_caches
    echo 10 >/proc/sys/kernel/hung_task_timeout_secs
    ./x28 wd "${WD:-200}" $CG >out/wd_$name.log 2>&1 &
    wd=$!
    sleep 1
    if ! grep -q armed out/wd_$name.log; then
        echo "watchdog not armed"
        rmdir $CG
        exit 1
    fi
    echo $((huge * 512)) >/proc/sys/vm/nr_hugepages
    got=$(cat /proc/sys/vm/nr_hugepages)
    if [ "$got" != $((huge * 512)) ]; then
        echo "hugepages: only $got"
    else
        ./x28 run $RAW cg=$CG "$@" >"$out" 2>&1
    fi
    echo 0 >/proc/sys/vm/nr_hugepages
    echo 1 >$CG/cgroup.kill
    kill $wd
    sleep 1
    rmdir $CG
    grep -a fired out/wd_$name.log
    ;;
esac
[ $ram = 1 ] && rmmod brd
if [ -n "$hold" ]; then
    kill $hold
    wait $hold
    cat out/hold_$name.log
fi
echo "$old_hung" >/proc/sys/kernel/hung_task_timeout_secs
journalctl -k -q --after-cursor="$(cat out/cursor_$name)" -o cat >out/klog_$name.log
echo "host $name hung lines: $(grep -c 'blocked for more than' out/klog_$name.log) oom: $(grep -c 'Killed process' out/klog_$name.log) args: $*"
grep -oE '\{"(result|fatal|leftover|stuck).*' "$out" | cut -c1-1500
for d in $(dmsetup ls | awk '$1 ~ /^x28t/ {print $1}' | sort -r); do echo "leftover $d"; dmsetup remove --retry "$d"; done
true
