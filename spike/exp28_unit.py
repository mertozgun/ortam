#!/usr/bin/env python3
"""exp28: how long a guest's write hangs when the node dies or stalls with the guest's LV suspended, with nothing but the
node's own systemd unit (Restart, WatchdogSec + WatchdogSignal=SIGKILL, ExecStopPost that resumes suspended own LVs).
The simulated node pings the watchdog from its main loop and suspends in a separate thread (the node's blocking pool).
Lab host only, as root: a transient unit exp28-node in /run, LV ortam_vg/exp28_life."""
import json
import os
import signal
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
VG, DM, DEV = "ortam_vg", "ortam_vg-exp28_life", "/dev/ortam_vg/exp28_life"
LVOPT = ["--devices", "/dev/nvme1n1p3", "--config", "backup { backup = 0 archive = 0 } activation { monitoring = 0 }"]
UNIT = "/run/systemd/system/exp28-node.service"
NODE = "/var/tmp/exp28/node_sim.py"

open(NODE, "w").write(f'''
import ctypes,os,socket,sys,threading,time
lib=ctypes.CDLL('/var/tmp/exp28/libx28.so')
def notify(m):
    s=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM); a=os.environ['NOTIFY_SOCKET']
    s.sendto(m.encode(), '\\0'+a[1:] if a[0]=='@' else a)
# node start: resume whatever an earlier node left suspended
lib.dmx_resume(b'{DM}')
notify('READY=1')
def cut(mode):
    lib.dmx_suspend(b'{DM}',0)
    if mode=='deadline':            # the suspend is held by one blocking thread with its own deadline
        t=time.monotonic()
        while time.monotonic()-t<1.0: time.sleep(0.01)
        lib.dmx_resume(b'{DM}')
    else:
        while True: time.sleep(1)
starve=False
while True:
    if os.path.exists('/run/exp28_cmd'):
        c=open('/run/exp28_cmd').read().strip(); os.unlink('/run/exp28_cmd')
        threading.Thread(target=cut,args=(c,),daemon=True).start()
        if c in ('starve',): starve=True
        if c=='starve_deadline': pass
    if not starve: notify('WATCHDOG=1')
    time.sleep(0.2)
''')
STOP = "/var/tmp/exp28/resume_all.sh"
open(STOP, "w").write(f"""#!/bin/sh
for d in $(dmsetup info -c --noheadings -o name,suspended --separator ' ' | awk '$2 == "Suspended" && $1 ~ /^ortam_vg-exp28_life/ {{print $1}}'); do dmsetup resume --noudevsync "$d"; done
""")
os.chmod(STOP, 0o755)


def unit(watchdog):
    open(UNIT, "w").write(f"""[Service]
Type=notify
ExecStart={sys.executable} {NODE}
ExecStopPost={STOP}
Restart=always
RestartSec=200ms
WatchdogSec={watchdog}
WatchdogSignal=SIGKILL
TimeoutStopSec=5
""")
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "start", "exp28-node"], check=True)


def pid():
    return int(subprocess.check_output(["systemctl", "show", "-p", "MainPID", "--value", "exp28-node"]).decode())


def main():
    from exp28_life_pulse import Pulse
    out = {}
    subprocess.run(["lvcreate", "-q", "-y", "-Wn", "-Zn", *LVOPT, "-L", "1g", "-n", "exp28_life", VG], check=True, capture_output=True)
    try:
        for wd in ("2s", "5s"):
            unit(wd)
            for case in ("SIGKILL", "SIGSTOP", "starved_hold", "deadline_ok", "SIGKILL_and_stop_unit"):
                r = []
                for _ in range(3):
                    pu = Pulse()
                    pu.start()
                    time.sleep(0.5)
                    p = pid()
                    cmd = {"starved_hold": "starve", "deadline_ok": "deadline"}.get(case, "hold")
                    open("/run/exp28_cmd.tmp", "w").write(cmd)
                    os.rename("/run/exp28_cmd.tmp", "/run/exp28_cmd")
                    t = time.monotonic()
                    while subprocess.check_output(["dmsetup", "info", "-c", "--noheadings", "-o", "suspended", DM], text=True).strip() != "Suspended" and time.monotonic() - t < 3:
                        time.sleep(0.005)
                    if case.startswith("SIGKILL"):
                        os.kill(p, signal.SIGKILL)
                    if case == "SIGKILL_and_stop_unit":
                        subprocess.run(["systemctl", "stop", "exp28-node"], capture_output=True)
                    if case == "SIGSTOP":
                        os.kill(p, signal.SIGSTOP)
                    time.sleep(9 if wd == "5s" else 5)
                    st = subprocess.check_output(["dmsetup", "info", "-c", "--noheadings", "-o", "suspended", DM], text=True).strip()
                    if st == "Suspended":
                        subprocess.run([STOP])
                    time.sleep(0.3)
                    pu.stop = True
                    pu.join()
                    r.append({"longest_write_s": round(pu.worst, 2), "still_suspended": st == "Suspended", "errors": pu.err})
                    subprocess.run(["systemctl", "reset-failed", "exp28-node"], capture_output=True)
                    subprocess.run(["systemctl", "restart", "exp28-node"], check=True)
                    time.sleep(0.3)
                out[f"watchdog_{wd}_{case}"] = r
            subprocess.run(["systemctl", "stop", "exp28-node"])
    finally:
        subprocess.run(["systemctl", "stop", "exp28-node"], capture_output=True)
        subprocess.run([STOP])
        if os.path.exists(UNIT):
            os.unlink(UNIT)
        subprocess.run(["systemctl", "daemon-reload"])
        subprocess.run(["systemctl", "reset-failed", "exp28-node"], capture_output=True)
        subprocess.run(["lvremove", "-q", "-f", *LVOPT, f"{VG}/exp28_life"], capture_output=True)
    print(json.dumps(out, indent=1))


main()
