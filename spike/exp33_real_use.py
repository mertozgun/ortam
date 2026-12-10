"""exp33: what realistic Sandboxes use on disk, in memory and in saves.

Each run is one Sandbox that does one workload (`exp33_workloads/work.sh`) with autosave on at 300 s,
then is left alone (`idle_s`), stopped, started warm, and started cold from its Snapshot. Up to
`--busy` runs work at the same time; a run that only idles does not count.

What is recorded, per run, below `--out/<run>/`:
  host.jsonl      every 10 s: CPU time and memory of the VM's unit, its disk and interface counters
  control.jsonl   every minute: what Control believes (last use, open SSH, the last autosave)
  guest.jsonl     every 10 s from inside: memory, swap, OOM kills, filesystem (sampler.py)
  steps.tsv       what the workload did and when
  saves.jsonl     every autosave the product made: changed_bytes, uploaded_bytes, times
  ticks.jsonl     for every autosave: the blocks written between its capture and the one before at
                  three granularities, and what saving them would store, read from a clone of the
                  snapshot the node keeps of that capture (never from a snapshot of the running disk,
                  which the node would remove); the trace's drop counter, the tracer's CPU time
  trace.bin.zst   every write of the VM to its disk (`blktrace -a queue`)
  result.json     the rest: times of Create, Stop and Starts, the whole disk's content, rates

  python3 spike/exp33_real_use.py --git-commit <sha> --vg <vg> --out <dir> [--only name,name] [--busy 6]
"""

import argparse
import concurrent.futures
import contextlib
import datetime
import json
import os
import re
import shutil
import subprocess
import threading
import time
import traceback
from pathlib import Path

import exp14_vertical_slice_2node as slice
import lab_stack
from exp14_vertical_slice_2node import http_json, run_cmd
from lab_stack import API, SSH_PORT, STATE_ROOT, Stack

HERE = Path(__file__).resolve().parent
BLOCKS = slice.BIN_DIR / "examples/exp33_blocks"
DRIVER_ROOT = Path("/srv/exp33/driver")
VSCODE = {"version": "1.149.0", "commit": "fd90a6deb021003d28f232fd2199a70348aa3d28",
          "sha256": "189fa59b447fdea26f9764fb6511ef173ce512046eb15d38f3651f1c5715c306"}
EXTENSIONS = ["rust-lang.rust-analyzer", "ms-python.python", "dbaeumer.vscode-eslint", "eamodio.gitlens"]

S = (2, 2048, 20)
M = (2, 4096, 20)
L = (2, 4096, 32)
# name: workload, size, seconds of work, seconds left alone after it, how many runs. The second
# run of a workload is left alone with idle auto-stop on at 30 minutes.
PLAN = {
    "agent-s": ("agent", S, 5400, 3600, 2),
    "vscode-s": ("vscode", S, 2400, 3600, 2),
    "docker-s": ("docker", S, 2400, 3600, 2),
    "docker-l": ("docker", L, 2400, 0, 1),
    "kernel-s": ("kernel", S, 5400, 0, 2),
    "llvm-l": ("llvm", L, 6000, 0, 2),
    "agent-l": ("agent", L, 5400, 0, 2),
    "both-s": ("both", S, 3600, 0, 2),
    "both-l": ("both", L, 3600, 0, 2),
    "vscode-m": ("vscode", M, 2400, 0, 2),
    "browser-s": ("browser", S, 1500, 0, 3),
    "apt-s": ("apt", S, 1800, 0, 3),
    "idle-s": ("idle", S, 1800, 0, 3),
}
PLACES = {
    "ripgrep": ("/home/developer/src/ripgrep", "crates/core/main.rs", "HiArgs"),
    "django": ("/home/developer/src/django", "django/db/models/query.py", "NotSupportedError"),
    "typescript": ("/home/developer/src/TypeScript", "src/compiler/program.ts", "combinePaths"),
}

lvm_lock = threading.Lock()


class Log:
    def __init__(self, path):
        self.file = open(path, "a", buffering=1)
        self.lock = threading.Lock()

    def add(self, **line):
        with self.lock:
            self.file.write(json.dumps(line, separators=(",", ":")) + "\n")


def psql(query):
    return run_cmd(["su", "-", "postgres", "-c", f'psql -qAt ortam_slice -c "{query}"']).stdout.strip()


def read(path):
    return Path(path).read_text()


class Run:
    def __init__(self, stack, name, plan, rep, out, busy):
        self.stack, self.name, self.rep, self.busy = stack, f"{name}-{rep}", rep, busy
        self.workload, self.size, self.work_s, self.idle_s, _ = plan
        self.dir = out / self.name
        shutil.rmtree(self.dir, ignore_errors=True)
        self.dir.mkdir(parents=True)
        self.result = {"run": self.name, "workload": self.workload, "size": dict(zip(("vcpus", "ram_mib", "disk_gib"), self.size)), "events": []}
        # `over`: the run is over; `quiet`: what samples it must stop.
        self.over, self.quiet = threading.Event(), threading.Event()
        self.threads, self.procs = [], []

    def event(self, what, **more):
        self.result["events"].append({"t": round(time.time(), 1), "ns": time.monotonic_ns(), "what": what, **more})
        print(f"{time.strftime('%H:%M:%S')} {self.name}: {what} {more or ''}", flush=True)

    def spawn(self, body):
        def guarded():
            try:
                body()
            except Exception:
                self.event("sampling failed", error=traceback.format_exc()[-800:])
        thread = threading.Thread(target=guarded, daemon=True)
        thread.start()
        self.threads.append(thread)

    # --- in the Sandbox ---
    def sh(self, script, timeout=120):
        info, out = self.stack.sh(self.id, script, timeout_secs=timeout)
        assert info["exit_code"] == 0, (self.name, info, out[-500:])
        return out

    def ssh(self, *options):
        return ["ssh", "-p", str(SSH_PORT), "-i", str(STATE_ROOT / "exp33_key"), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                "-o", "LogLevel=ERROR", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", *options, f"{self.id}@127.0.0.1"]

    def put(self, local, remote):
        with open(local, "rb") as f:
            subprocess.run([*self.ssh(), f"cat > {remote}"], stdin=f, check=True, timeout=60)

    def fetch(self, remote, local):
        with open(self.dir / local, "wb") as f:
            subprocess.run([*self.ssh(), f"cat {remote}"], stdout=f, timeout=120, check=False)

    # --- the life of a run ---
    def go(self):
        try:
            self.live()
        except Exception:
            self.event("run failed", error=traceback.format_exc()[-1500:])
        finally:
            self.over.set()
            self.quiet.set()
            for p in self.procs:
                p.terminate()
            (self.dir / "result.json").write_text(json.dumps(self.result, indent=1) + "\n")
            self.drop()
        return self.result

    def drop(self):
        for sandbox in (self.id, self.result.get("cold_sandbox")):
            if not sandbox:
                continue
            try:
                http_json("POST", f"{API}/v1/sandboxes/{sandbox}/stop", {}, timeout=900)
                http_json("DELETE", f"{API}/v1/sandboxes/{sandbox}", timeout=300)
            except Exception as e:
                self.event("delete failed", error=str(e)[:200])

    id = None

    def live(self):
        with self.busy if self.workload != "idle" else contextlib.nullcontext():
            self.prepare()
            self.work()
        if self.idle_s:
            self.leave_alone()
        self.stop_and_wake()

    def set_size(self, sandbox):
        """Control reads a Sandbox's size from its row at every Start."""
        vcpus, ram, disk = self.size
        psql(f"UPDATE sandboxes SET vcpus={vcpus}, ram_mib={ram}, disk_gib={disk}, size_name='exp33' WHERE id='{sandbox}'")

    def prepare(self):
        vcpus, ram, disk = self.size
        self.id = self.stack.create(self.name, size="large")
        self.set_size(self.id)
        st, _ = http_json("PUT", f"{API}/v1/sandboxes/{self.id}/ssh-access",
                          {"keys": [{"user_id": "exp33", "public_key": read(STATE_ROOT / "exp33_key.pub").strip()}]})
        assert st == 200
        began = time.monotonic()
        started = self.stack.start(self.id)
        self.event("started", boot_ms=started["boot_ms"], s=round(time.monotonic() - began, 2))
        self.after_start()
        got = self.sh("nproc; awk '/MemTotal/{print $2}' /proc/meminfo; lsblk -bdno SIZE /dev/vda; df -B1 --output=size,used / | tail -1; systemctl is-enabled docker; swapon --noheadings | wc -l").split()
        ceiling = read(f"/sys/fs/cgroup{self.cgroup}/memory.max").strip()
        self.result["size_seen"] = {"nproc": int(got[0]), "mem_total_kib": int(got[1]), "disk_bytes": int(got[2]), "fs_size": int(got[3]), "fs_used_fresh": int(got[4]),
                                    "docker": got[5], "swap_devices": int(got[6]), "unit_memory_max": ceiling}
        assert int(got[0]) == vcpus and int(got[2]) == disk << 30 and ram * 1024 * 0.95 < int(got[1]) <= ram * 1024, (self.name, got)
        for name in ("work.sh", "sampler.py"):
            self.put(HERE / "exp33_workloads" / name, f"/home/developer/.x33-{name}")
        self.sh("sudo mkdir -p /run/x33 && sudo chown developer /run/x33 && sudo systemd-run -q --unit x33-sampler -p OOMScoreAdjust=-900 python3 /home/developer/.x33-sampler.py")
        self.start_trace()
        self.spawn(self.sample_host)
        self.spawn(self.sample_control)

    def after_start(self):
        sidecar = json.loads((self.stack.node_dir / "vms" / f"{self.id}.json").read_text())
        self.tap = sidecar["tap_name"]
        unit = lab_stack.unit_of(self.id)
        self.cgroup = run_cmd(["systemctl", "show", "--property=ControlGroup", "--value", unit]).stdout.strip()
        self.lv = lab_stack.lv_of(self.id)
        self.dm = Path(f"/dev/{self.stack.vg}/{self.lv}").resolve().name

    def work(self):
        self.event("work")
        # A unit of its own, not an Execution: an agent's process that nobody is connected to.
        self.sh(f"sudo systemd-run -q --unit x33-work --uid 1000 -p WorkingDirectory=/home/developer -p Environment=HOME=/home/developer -p Environment=USER=developer "
                f"-p KillMode=process -p RemainAfterExit=yes bash /home/developer/.x33-work.sh {self.workload} {self.work_s} {self.rep}")
        if self.workload in ("vscode", "both"):
            self.vscode()
        elif self.workload == "apt":
            while self.sh("test -e /run/x33/done && echo done || true").strip() != "done" and time.time() - self.result["events"][-1]["t"] < self.work_s:
                time.sleep(30)
        else:
            self.over.wait(self.work_s)
        limit = time.monotonic() + (2700 if self.workload in ("kernel", "llvm", "agent", "both") else 1200)
        while time.monotonic() < limit and self.sh("test -e /run/x33/done && echo done || true").strip() != "done":
            time.sleep(30)
        finished = self.sh("test -e /run/x33/done && echo done || true").strip() == "done"
        if not finished:
            self.sh("sudo systemctl kill -s KILL --kill-whom=all x33-work; sleep 2; systemctl is-active x33-work || true")
        self.event("work over", finished=finished)
        # What an SSH session reads counts as use: before the wait only when the Sandbox will stop itself.
        if not self.idle_s or self.rep == 2:
            self.save_guest_files()

    def save_guest_files(self):
        self.fetch("/run/x33/samples.jsonl", "guest.jsonl")
        self.fetch("/run/x33/steps.tsv", "steps.tsv")
        self.fetch("/home/developer/.x33-logs/*.log | tail -c 4000000", "logs.txt")

    # --- VS Code ---
    def vscode(self):
        for _ in range(80):
            if self.sh("test -e /run/x33/ready && echo ready || true").strip() == "ready":
                break
            time.sleep(15)
        self.event("vscode setup done")
        commit, sha = VSCODE["commit"], VSCODE["sha256"]
        server = "/home/developer/.vscode-server/bin"
        extensions = " ".join(f"--install-extension {e}" for e in EXTENSIONS)
        install = (f"set -e; mkdir -p {server}; curl -fsSLo /tmp/vs.tgz https://update.code.visualstudio.com/commit:{commit}/server-linux-x64-web/stable; "
                   f"echo '{sha}  /tmp/vs.tgz' | sha256sum -c >/dev/null; tar -xzf /tmp/vs.tgz -C {server} --strip-components 1; rm /tmp/vs.tgz; "
                   f"mkdir -p ~/.vscode-server/data/Machine; echo '{{\"python.defaultInterpreterPath\":\"/home/developer/venv/bin/python\",\"security.workspace.trust.enabled\":false}}' > ~/.vscode-server/data/Machine/settings.json; "
                   f"{server}/bin/code-server --accept-server-license-terms --server-data-dir ~/.vscode-server {extensions}; "
                   f"{server}/bin/code-server --server-data-dir ~/.vscode-server --list-extensions --show-versions")
        done = subprocess.run([*self.ssh(), install], capture_output=True, text=True, timeout=900)
        self.event("vscode installed", rc=done.returncode, out=done.stdout[-900:], err=done.stderr[-300:])
        assert done.returncode == 0
        port = 18000 + int(self.tap[-3:]) if self.tap[-3:].isdigit() else 18000 + (hash(self.id) % 900)
        self.start_vscode_server(server)
        tunnel = subprocess.Popen([*self.ssh("-N", "-L", f"127.0.0.1:{port}:127.0.0.1:8123", "-o", "ServerAliveInterval=15", "-o", "ExitOnForwardFailure=yes")])
        self.procs.append(tunnel)
        time.sleep(5)
        shots = DRIVER_ROOT / "home/driver" / self.name
        shots.mkdir(parents=True, exist_ok=True)
        shutil.chown(shots, 1000, 1000)
        places = [word for p in (("ripgrep", "django", "typescript") if self.workload == "vscode" else ("typescript", "django")) for word in PLACES[p]]
        looking = 600 if self.workload == "vscode" else 60
        self.event("vscode opens", port=port)
        with open(self.dir / "vscode.jsonl", "wb") as out:
            ended = subprocess.run(["systemd-run", "--quiet", "--wait", "--collect", "--pipe", "-p", f"RootDirectory={DRIVER_ROOT}", "-p", "MountAPIVFS=yes", "-p", "User=1000",
                            "-p", "BindReadOnlyPaths=/etc/resolv.conf", "--setenv=HOME=/home/driver", "--setenv=PLAYWRIGHT_BROWSERS_PATH=/opt/pw/browsers",
                            "/opt/pw/bin/python", "-I", "/home/driver/vscode_driver.py", f"http://127.0.0.1:{port}", "x33", f"/home/driver/{self.name}",
                            str(self.work_s), str(looking), *places], stdout=out, stderr=subprocess.STDOUT, timeout=self.work_s + looking + 900)
        tunnel.kill()
        self.event("vscode closed", rc=ended.returncode)

    def start_vscode_server(self, server):
        # As Remote-SSH starts it: detached, and it ends by itself when no window has been connected for a while.
        start = (f"setsid nohup {server}/bin/code-server --start-server --accept-server-license-terms --enable-remote-auto-shutdown --server-data-dir ~/.vscode-server "
                 "--host 127.0.0.1 --port 8123 --connection-token x33 >~/.vscode-server/log 2>&1 </dev/null & sleep 3; tail -3 ~/.vscode-server/log")
        self.event("vscode server", log=subprocess.run([*self.ssh(), start], capture_output=True, text=True, timeout=60).stdout[-300:])

    # --- left alone ---
    def leave_alone(self):
        stops_itself = self.rep == 2
        if stops_itself:
            st, _ = http_json("PATCH", f"{API}/v1/sandboxes/{self.id}", {"idle_stop_secs": 1800})
            assert st == 200
        self.event("left alone", idle_stop_secs=1800 if stops_itself else None)
        until = time.monotonic() + self.idle_s
        while time.monotonic() < until:
            time.sleep(10)
            now = self.stack.get(self.id) if stops_itself else {"state": "Running"}
            if now["state"] == "Stopped":
                self.event("stopped by idle auto-stop", reason=now.get("stop_reason"))
                return
            assert now["state"] in ("Running", "Stopping"), now
        self.event("idle over")
        self.save_guest_files()

    # --- sampling on the host ---
    def counters(self):
        cpu = dict(line.split() for line in read(f"/sys/fs/cgroup{self.cgroup}/cpu.stat").splitlines())
        disk = read(f"/sys/block/{self.dm}/stat").split()
        net = {k: int(read(f"/sys/class/net/{self.tap}/statistics/{k}")) for k in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets")}
        memory = {k: int(read(f"/sys/fs/cgroup{self.cgroup}/memory.{k}")) for k in ("current", "peak")}
        return {"cpu_usec": int(cpu["usage_usec"]), "disk_read_bytes": int(disk[2]) * 512, "disk_written_bytes": int(disk[6]) * 512, "disk_writes": int(disk[4]),
                **net, "mem_current": memory["current"], "mem_peak": memory["peak"]}

    def sample_host(self):
        log, began, n = Log(self.dir / "host.jsonl"), time.monotonic(), 0
        while not self.quiet.is_set():
            try:
                log.add(t=round(time.time(), 1), **self.counters())
            except OSError:
                return
            n += 1
            self.quiet.wait(max(0.1, began + n * 10 - time.monotonic()))

    def sample_control(self):
        log, saves, ticks = Log(self.dir / "control.jsonl"), Log(self.dir / "saves.jsonl"), Log(self.dir / "ticks.jsonl")
        seen = None
        # Of the trace: the capture before the last one, and where reading begins (one capture back, its records are only nearly in order).
        self.before, self.offsets, self.drops = self.trace_from, (0, 0), 0
        n = 0
        while not self.quiet.is_set():
            try:
                st, sandbox = http_json("GET", f"{API}/v1/sandboxes/{self.id}")
            except OSError:
                st, sandbox = 0, {}
            if st == 200 and sandbox.get("autosave") and sandbox["autosave"].get("at") != seen:
                seen = sandbox["autosave"]["at"]
                saves.add(t=round(time.time(), 1), **sandbox["autosave"])
                if sandbox["autosave"]["outcome"] == "saved":
                    self.tick(ticks, sandbox["autosave"])
            if n % 6 == 0:
                row = psql("SELECT EXTRACT(EPOCH FROM now() - last_active_at)::int, ssh_connected FROM activations "
                           f"WHERE sandbox_id='{self.id}' AND ended_at IS NULL")
                if row:
                    log.add(t=round(time.time(), 1), since_use_s=int(row.split("|")[0]), ssh=row.split("|")[1] == "t",
                            save_behind=sandbox.get("save_behind"), state=sandbox.get("state"))
            n += 1
            self.quiet.wait(10)

    def start_trace(self):
        self.trace = self.dir / "trace.bin"
        self.trace_at_start = int(read(f"/sys/block/{self.dm}/stat").split()[6]) * 512
        self.tracer = subprocess.Popen(["blktrace", "-a", "queue", "-b", "1024", "-n", "8", "-o", "-", "-d", f"/dev/{self.dm}"],
                                       stdout=open(self.trace, "wb"), stderr=open(self.dir / "blktrace.err", "wb"))
        self.procs.append(self.tracer)
        time.sleep(1)
        self.trace_from = time.monotonic_ns()

    def dropped(self):
        return int(re.sub(r"\D", "", read(f"/sys/kernel/debug/block/{self.dm}/dropped")) or 0)

    def tick(self, log, save):
        """What one autosave saved, at three granularities."""
        captured = datetime.datetime.fromisoformat(save["captured_at"].split(".")[0] + "+00:00").timestamp() + float("0." + save["captured_at"].split(".")[1].rstrip("Z"))
        # The node takes the time just before it pauses the VM; the snapshot exists `pause_ms` later at the most.
        at = int(captured * 1e9) - time.time_ns() + time.monotonic_ns()
        drops = self.dropped()
        clone = f"x33_{lab_stack.short(self.id)}"
        with lvm_lock:
            made = run_cmd(["lvcreate", "-qq", "-s", "-kn", "-pr", "-n", clone, f"{self.stack.vg}/n1_pend_{lab_stack.short(self.id)}"], check=False)
        if made.returncode != 0:
            log.add(t=round(time.time(), 1), failed=made.stderr[-200:], captured_at=save["captured_at"])
            self.before = at
            return
        try:
            found = json.loads(run_cmd(["nice", "-n", "19", str(BLOCKS), "tick", str(self.trace), str(self.offsets[0]), str(self.before), str(at), f"/dev/{self.stack.vg}/{clone}"], timeout=900).stdout)
            mapped = float(run_cmd(["lvs", "--noheadings", "-o", "data_percent", f"{self.stack.vg}/{clone}"]).stdout)
        finally:
            with lvm_lock:
                run_cmd(["lvremove", "-qqfy", f"{self.stack.vg}/{clone}"], check=False)
        cpu = read(f"/proc/{self.tracer.pid}/stat").rsplit(")", 1)[1].split()
        log.add(t=round(time.time(), 1), from_ns=self.before, at_ns=at, pause_ms=save["pause_ms"], dropped=drops - self.drops, tracer_cpu_s=(int(cpu[11]) + int(cpu[12])) / 100,
                product_changed_bytes=save["changed_bytes"], product_uploaded_bytes=save["uploaded_bytes"], incremental=save["incremental"], mapped_percent=mapped, **found)
        self.before, self.offsets, self.drops = at, (self.offsets[1], found["next_offset"]), drops

    # --- the disk as a whole, and its ways back ---
    def whole_disk(self):
        """Of the stopped disk."""
        snap = f"x33_w_{lab_stack.short(self.id)}"
        with lvm_lock:
            run_cmd(["lvcreate", "-qq", "-s", "-kn", "-n", snap, f"{self.stack.vg}/{self.lv}"])
        dev = f"/dev/{self.stack.vg}/{snap}"
        try:
            mapped = float(run_cmd(["lvs", "--noheadings", "-o", "data_percent", f"{self.stack.vg}/{snap}"]).stdout)
            # Replays the journal, so that the free list is the newest one.
            fsck = run_cmd(["e2fsck", "-fy", dev], check=False, timeout=600)
            ranges = []
            for line in run_cmd(["dumpe2fs", dev], timeout=600).stdout.splitlines():
                got = re.match(r"\s+Free blocks: (.*)", line)
                for part in got.group(1).split(", ") if got and got.group(1).strip() else []:
                    first, _, last = part.partition("-")
                    ranges.append(f"{first} {last or first}")
            free = self.dir / "free.txt"
            free.write_text("\n".join(ranges) + "\n")
            base = next(name for name in run_cmd(["lvs", "--noheadings", "-o", "lv_name", self.stack.vg]).stdout.split() if name.startswith("n1_base_"))
            run_cmd(["lvchange", "-ay", "-K", f"{self.stack.vg}/{base}"], check=False)
            got = json.loads(run_cmd(["nice", "-n", "10", str(BLOCKS), "disk", dev, f"/dev/{self.stack.vg}/{base}", str(free)], timeout=1200).stdout)
            free.unlink()
            self.result["disk"] = {"fsck_rc": fsck.returncode, "mapped_percent": mapped, **got}
        finally:
            with lvm_lock:
                run_cmd(["lvremove", "-qqfy", f"{self.stack.vg}/{snap}"], check=False)

    def stop_and_wake(self):
        # The whole trace against what the disk counted, read while the VM is still there; after an idle Stop the last sample has it.
        self.quiet.set()
        for thread in self.threads:
            thread.join(timeout=1000)
        host = [json.loads(line) for line in read(self.dir / "host.jsonl").splitlines()]
        counted = self.counters()["disk_written_bytes"] if self.stack.get(self.id)["state"] == "Running" else host[-1]["disk_written_bytes"]
        time.sleep(4)
        trace_end = time.monotonic_ns()
        self.tracer.terminate()
        self.tracer.wait(timeout=30)
        self.result["blktrace"] = (self.dir / "blktrace.err").read_text()[-400:]
        self.result["rates"] = json.loads(run_cmd([str(BLOCKS), "rates", str(self.trace)], timeout=900).stdout)
        self.result["disk_counter_written_bytes"] = counted - self.trace_at_start
        ticks = [json.loads(line) for line in read(self.dir / "ticks.jsonl").splitlines()]
        work_over = next(e["ns"] for e in self.result["events"] if e["what"] == "work over")
        windows = [f"{t['from_ns']}:{t['at_ns']}" for t in ticks if t.get("dropped") == 0 and t["at_ns"] <= work_over]
        self.result["precopy"] = [json.loads(run_cmd([str(BLOCKS), "precopy", str(self.trace), str(trace_end), str(rate), "15", *windows], timeout=900).stdout)
                                  for rate in (500, 1000, 2000)] if windows else []
        self.result["trace_bytes"] = self.trace.stat().st_size
        run_cmd(["zstd", "-q", "--rm", str(self.trace)], timeout=600)
        took = self.result["took"] = {}

        def timed(name, call):
            began = time.monotonic()
            answer = call()
            took[name] = {"s": round(time.monotonic() - began, 2), **{k: answer[k] for k in ("boot_ms", "restored_from_s3", "final_uploaded") if k in answer}}
            return answer

        if self.stack.get(self.id)["state"] == "Running":
            timed("stop", lambda: self.stack.stop(self.id))
        self.whole_disk()
        timed("warm_start", lambda: self.stack.start(self.id))
        self.result["du_mib"] = self.sh("sudo du -xm --max-depth=2 / 2>/dev/null | sort -rn | head -14; sudo du -xm --max-depth=2 /home/developer 2>/dev/null | sort -rn | head -14; docker system df || true", timeout=300)
        st, snapshot = http_json("POST", f"{API}/v1/sandboxes/{self.id}/snapshots", timeout=900)
        assert st in (200, 201), snapshot
        self.result["packs"] = dict(zip(("count", "chunks", "bytes"), (int(x) for x in psql(
            "SELECT count(*), coalesce(sum(p.chunk_count),0), coalesce(sum(p.packed_bytes),0) FROM packs p JOIN pack_references r ON r.pack_id = p.id "
            f"WHERE r.owner_kind = 'sandbox' AND r.owner_id = '{self.id}'").split("|"))))
        timed("stop_again", lambda: self.stack.stop(self.id))
        st, clone = http_json("POST", f"{API}/v1/sandboxes", {"name": f"{self.name}-cold", "size": "large", "snapshot_id": snapshot["id"]})
        assert st == 201, clone
        self.result["cold_sandbox"] = clone["id"]
        self.set_size(clone["id"])
        timed("cold_start", lambda: self.stack.start(clone["id"]))
        self.event("done", took=took)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--git-commit", required=True)
    ap.add_argument("--vg", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--only", default="", help="names of PLAN, or of single runs (name-1), comma-separated")
    ap.add_argument("--busy", type=int, default=6)
    ap.add_argument("--shorten", type=float, default=1.0, help="multiplies every time of the plan (a rehearsal)")
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    only = [name for name in args.only.split(",") if name]
    # First runs of everything before any second run.
    todo = [(name, plan, rep) for rep in (1, 2, 3) for name, plan in PLAN.items() if rep <= plan[4] and (not only or name in only or f"{name}-{rep}" in only)]
    with Stack(args.git_commit, vg=args.vg, control_args=["--idle-stop-default-secs", "0", "--autosave-interval-secs", "300"]) as stack:
        run_cmd(["ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-f", str(STATE_ROOT / "exp33_key")])
        shutil.copy(HERE / "exp33_workloads/vscode_driver.py", DRIVER_ROOT / "home/driver/vscode_driver.py")
        busy = threading.Semaphore(args.busy)
        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=14) as pool:
            futures = []
            for name, (workload, size, work_s, idle_s, reps), rep in todo:
                plan = (workload, size, int(work_s * args.shorten), int(idle_s * args.shorten), reps)
                futures.append(pool.submit(Run(stack, name, plan, rep, out, busy).go))
                time.sleep(20)
            for f in futures:
                results.append(f.result())
        meta = {
            "git_commit": args.git_commit, "base": stack.base_version, "kernel": stack.kernel["version"], "images": slice.lab_images.record(), "busy": args.busy,
            "host_kernel": os.uname().release, "vscode": VSCODE, "extensions": EXTENSIONS, "plan": PLAN, "shorten": args.shorten, "runs": [r["run"] for r in results],
        }
        (out / "meta.json").write_text(json.dumps(meta, indent=1) + "\n")
        for name in ("node.log",):
            shutil.copy(stack.node_dir / name, out / name)
        shutil.copy(STATE_ROOT / "control.log", out / "control.log")
    print("ALL RUNS OVER", flush=True)


if __name__ == "__main__":
    main()
