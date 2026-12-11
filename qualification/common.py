"""What the qualification commands share: the inventory, SSH to the machines, and the `ortam`
CLI and API of one cluster. Everything runs on the operator's computer.

Secrets: the bucket's keys and the Master Key are typed by the person at setup's terminal and
never pass through this code. The join token and the operator key go from one machine to the
other through this computer's memory, as install.md has a person copy them; they are never
logged. Everything else a command prints goes to the run's log in the state directory, which is
outside the repository and never published.
"""

import http.client
import json
import os
import re
import shlex
import ssl
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HERE = Path(__file__).resolve().parent
MACHINES = ("fresh-1", "fresh-2", "dr-1", "l3-control")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
SSH_TARGET = re.compile(r"^[a-z_][a-z0-9_-]*@[A-Za-z0-9.-]+$")
DEVICE = re.compile(r"^/dev/[A-Za-z0-9/_.:-]+$")
BUCKET = re.compile(r"^[a-z0-9][a-z0-9.-]{2,62}$")
GUEST_DIR = "/home/developer/qual"


class Stop(Exception):
    """A step did not do what the plan says; the item ends here. `kind` goes to the receipt,
    the message only to this terminal."""

    def __init__(self, message, kind="unexpected_answer"):
        super().__init__(message)
        self.kind = kind


class Blocked(Exception):
    """The run cannot begin as things stand; nothing was changed."""


class Void(Exception):
    """The item cannot be carried out as planned and writes nothing."""


# The programs whose bytes a receipt records (each item's own build or the release it ran).
RECORDED_PROGRAMS = ("ortam-control", "ortam-node", "ortam-ssh", "ortam-guest", "ortam-resume", "ortam")


def record_installed(ctx, machine, tag=None):
    """The SHA-256 of the programs installed on `machine` (an item that runs a release it did not
    build), as p-<tag>-<program>; the tag is the machine's label unless two installs on it go
    into one receipt."""
    out = machine.run("sha256sum " + " ".join(f"/usr/local/bin/{p}" for p in RECORDED_PROGRAMS) + " 2>/dev/null",
                      check=False)[1]  # what is installed there; a missing program is left out
    for line in out.splitlines():
        digest, path = line.split(None, 1)
        ctx.fact("program_sha256", digest, of=f"p-{tag or machine.label}-{Path(path.strip()).name}")


def q(value):
    return shlex.quote(str(value))


def say(message):
    print(f"[{time.strftime('%H:%M:%S')}] {message}", file=sys.stderr, flush=True)


def wait_until(what, check, timeout, interval=3.0):
    """Calls `check` until it returns something true and returns that."""
    deadline = time.monotonic() + timeout
    while True:
        found = check()
        if found:
            return found
        if time.monotonic() >= deadline:
            raise Stop(f"timed out after {timeout} s waiting for {what}", "timed_out")
        time.sleep(interval)


class Machine:
    def __init__(self, inv, label, spec):
        self.inv, self.label = inv, label
        self.ssh = spec["ssh"]
        if not SSH_TARGET.match(self.ssh):
            raise ValueError(f"{label}: ssh must be user@host")
        self.address = self.ssh.split("@", 1)[1]
        self.pool_devices = spec.get("pool_devices", [])
        self.raid = spec.get("raid")
        if not all(isinstance(d, str) and DEVICE.match(d) for d in self.pool_devices):
            raise ValueError(f"{label}: pool_devices must be /dev paths")
        if self.raid is not None and (set(self.raid) != {"array", "member"} or not all(DEVICE.match(v) for v in self.raid.values())):
            raise ValueError(f"{label}: raid needs array and member, both /dev paths")
        if self.raid is not None and self.raid["member"] not in self.pool_devices:
            raise ValueError(f"{label}: raid.member must be one of pool_devices: nothing else is written to")

    def ssh_command(self, tty=False, accept_new=False, connect_timeout=20):
        """Host keys are learned only by `qual.py reinstalled`, which prints the fingerprint."""
        return ["ssh", "-F", "/dev/null", "-i", str(self.inv.identity), "-o", "IdentitiesOnly=yes",
                "-o", "ForwardAgent=no", "-o", f"UserKnownHostsFile={self.inv.known_hosts}",
                "-o", f"StrictHostKeyChecking={'accept-new' if accept_new else 'yes'}", "-o", f"ConnectTimeout={connect_timeout}",
                "-o", "ServerAliveInterval=15", "-o", f"BatchMode={'no' if tty else 'yes'}",
                *(["-t"] if tty else []), self.ssh]

    def run(self, script, *, sudo=False, stdin=None, timeout=3600, check=True, secret=False, connect_timeout=20):
        """Runs `script` with bash on the machine; returns stdout. With `secret`, neither what it
        prints nor its input is logged. Without `stdin` the command reads an empty input, never
        this terminal."""
        remote = ("sudo " if sudo else "") + "bash -euo pipefail -c " + q(script)
        self.inv.log(f"$ {self.label}: {script}")
        feed = ({"input": stdin.encode() if isinstance(stdin, str) else stdin} if stdin is not None
                else {"stdin": subprocess.DEVNULL})
        # Bytes, decoded here: a program's output need not be UTF-8 (setup's terminal once was not).
        done = subprocess.run(self.ssh_command(connect_timeout=connect_timeout) + [remote], capture_output=True,
                              timeout=timeout, **feed)
        out, err = done.stdout.decode(errors="replace"), done.stderr.decode(errors="replace")
        self.inv.log("(not logged)" if secret else out + err + f"(exit {done.returncode})")
        if check and done.returncode != 0:
            raise Stop(f"{self.label}: exit {done.returncode}: {script[:120]}\n{'' if secret else err[-800:]}", "command_failed")
        return out if check else (done.returncode, out)

    def terminal(self, script):
        """Runs `script` at a terminal of its own, for a person to answer; nothing is logged.
        Returns the exit status."""
        self.inv.log(f"$ {self.label} (at the terminal, not logged): {script}")
        return subprocess.run(self.ssh_command(tty=True) + ["bash -euo pipefail -c " + q(script)]).returncode

    def put(self, data, path, mode="0600"):
        """Writes `data` (bytes) into `path` on the machine, owned by the login user."""
        self.run(f"umask 077; cat > {q(path)}; chmod {mode} {q(path)}", stdin=data, secret=True)

    def doctor(self):
        """`sudo ortam-doctor --json`: (ok, the names of the checks that failed)."""
        code, out = self.run("ortam-doctor --json", sudo=True, check=False)
        try:
            report = json.loads(out)
        except json.JSONDecodeError:
            return False, ["doctor printed no report"]
        failed = [c.get("check", "?") for c in report.get("checks", []) if not c.get("ok") and not c.get("warning")]
        return report.get("ok") is True and code == 0, failed

    def describe(self):
        """Kernel, CPU model, threads and memory, for the receipt."""
        out = self.run("uname -r; lscpu | awk -F: '/^Model name:/ && !n {sub(/^ +/, \"\", $2); print $2; n=1} END {if (!n) print \"\"}'; "
                       "nproc; awk '/MemTotal/ {print int($2/1048576 + 0.5)}' /proc/meminfo")
        kernel, cpu, threads, mem = (out.splitlines() + ["", "", "0", "0"])[:4]
        return {"machine_kernel": kernel, "machine_cpu": cpu.strip(), "machine_threads": int(threads or 0),
                "machine_memory_gib": int(mem or 0)}


def pipe(src, read_cmd, dst, write_cmd):
    """`read_cmd` on `src` into `write_cmd` on `dst`, through this computer's memory. Not logged."""
    src.inv.log(f"$ {src.label} -> {dst.label}: {read_cmd} | {write_cmd}")
    reader = subprocess.Popen(src.ssh_command() + ["bash -euo pipefail -c " + q(read_cmd)], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE)
    try:
        writer = subprocess.run(dst.ssh_command() + ["bash -euo pipefail -c " + q(write_cmd)], stdin=reader.stdout,
                                capture_output=True)
    except BaseException:
        reader.kill()
        reader.wait()
        raise
    finally:
        reader.stdout.close()
    if reader.wait() != 0 or writer.returncode != 0:
        raise Stop(f"{src.label} -> {dst.label}: exit {reader.returncode}/{writer.returncode}", "command_failed")


class Inventory:
    """The machines and settings of a run, from a JSON file outside the repository
    (docs/qualification.md shows it)."""

    def __init__(self, path):
        data = json.loads(Path(path).expanduser().read_text())
        self.state = Path(data["state_dir"]).expanduser().resolve()
        inventory = Path(path).expanduser().resolve()
        for p in (self.state, inventory):
            if p == REPO or REPO in p.parents:
                raise ValueError("keep the inventory and the state directory outside the repository")
        self.commit = data["release_commit"]
        if not COMMIT.match(self.commit):
            raise ValueError("release_commit: a full 40-character commit")
        self.attempt = data["attempt"]
        if not isinstance(self.attempt, int) or isinstance(self.attempt, bool) or not 1 <= self.attempt <= 99:
            raise ValueError("attempt: a number from 1 to 99")
        self.cli = Path(data["ortam_cli"]).expanduser().resolve()
        self.identity = Path(data.get("ssh_identity", "~/.ssh/id_ed25519")).expanduser().resolve()
        self.artifacts_url = data["artifacts_url"]
        if not re.match(r"^https://[^\s\"']+$", self.artifacts_url):
            raise ValueError("artifacts_url: an https:// address")
        s3 = data["s3"]
        self.s3_endpoint, self.s3_region = s3["endpoint"], s3["region"]
        if not re.match(r"^https://[A-Za-z0-9.-]+$", self.s3_endpoint) or not re.match(r"^[a-z0-9-]+$", self.s3_region):
            raise ValueError("s3.endpoint must be https://<host>, s3.region letters, digits and -")
        # Per install, the Sandboxes' bucket and the backup bucket (setup.sh control --backup-bucket).
        self.buckets = {"layout3": s3["bucket_layout3"], "layout1": s3["bucket_layout1"]}
        self.backup_buckets = {"layout3": s3["backup_layout3"], "layout1": s3["backup_layout1"]}
        for name in ("fresh", "post"):  # a-fresh-fixed's and post-publish's installs, once their buckets exist
            if f"bucket_{name}" in s3 or f"backup_{name}" in s3:
                self.buckets[name], self.backup_buckets[name] = s3[f"bucket_{name}"], s3[f"backup_{name}"]
        names = [*self.buckets.values(), *self.backup_buckets.values()]
        if not all(BUCKET.match(b) for b in names) or len(set(names)) != len(names):
            raise ValueError("s3.bucket_layout3, bucket_layout1, backup_layout3, backup_layout1 (and bucket_fresh, "
                             "backup_fresh, bucket_post, backup_post): different bucket names")
        if set(data["machines"]) != set(MACHINES):
            raise ValueError(f"machines: exactly {', '.join(MACHINES)} (not {sorted(data['machines'])})")
        self.machines = {label: Machine(self, label, spec) for label, spec in data["machines"].items()}
        # Item E's browser runs with Playwright: a Python that has it (docs/qualification.md).
        self.playwright_python = Path(data.get("playwright_python", sys.executable)).expanduser()
        # The fixed release: the release shipped, which D upgrades layout 2 to and C restores.
        self.fixed_commit = data.get("fixed_commit")
        if self.fixed_commit is not None and not COMMIT.match(self.fixed_commit):
            raise ValueError("fixed_commit: a full 40-character commit")
        # Layout 3, installed after C, builds the release commit: it must be the release shipped.
        if self.fixed_commit is not None and self.fixed_commit != self.commit:
            raise ValueError("fixed_commit: the release commit (layout 3 and F run it after C)")
        # The previous release (a-layout1 installs it, D upgrades from it): the public repository,
        # the release's tag there, and the commit that tag names.
        self.previous = public_release(data["previous_release"], "previous_release")
        # The release once published (post-publish installs it): the public repository, the tag
        # the release is published under, and the commit the tag names there (export-record.txt's
        # published_commit). release_commit stays the private commit it was exported from.
        self.published = (public_release(data["published_release"], "published_release")
                          if data.get("published_release") is not None else None)
        self.known_hosts = self.state / "known_hosts"
        self.run_dir = self.state / f"attempt-{self.attempt}"

    def prepare(self):
        """Creates the state directory; called only when a command really runs."""
        self.run_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.state, 0o700)

    def log(self, text):
        if self.run_dir.exists():
            with open(self.run_dir / "run.log", "a") as f:
                f.write(f"[{time.strftime('%Y-%m-%dT%H:%M:%S')}] {text.rstrip()}\n")

    def machine(self, label):
        if label not in self.machines:
            raise Blocked(f"the inventory names no {label}")
        return self.machines[label]

    def private_values(self):
        """What a receipt must never hold, whatever else it passes."""
        values = [self.artifacts_url, self.s3_endpoint, *self.buckets.values(), *self.backup_buckets.values(), str(self.state), str(Path.home()), str(REPO),
                  str(self.cli), str(self.identity), self.artifacts_url.split("/")[2], self.s3_endpoint.split("/")[2],
                  self.previous["repository"], *([self.published["repository"]] if self.published else [])]
        for m in self.machines.values():
            values += [m.ssh, m.address]
        return values


def public_release(value, key):
    """A release as a person gets it: {repository: https://..., tag: vX.Y.Z, commit: the tag's}."""
    # The repository as export.sh names it in deploy/artifacts/url: no trailing / or .git.
    if not (isinstance(value, dict) and re.fullmatch(r"https://[^\s\"']+(?<![/])(?<!\.git)", str(value.get("repository", "")))
            and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", str(value.get("tag", "")))
            and re.fullmatch(r"[0-9a-f]{40}", str(value.get("commit", "")))):
        raise ValueError(f"{key}: {{repository: https://... (no trailing / or .git), tag: vX.Y.Z, commit: 40 characters}}")
    return value


class Cluster:
    """The `ortam` CLI of this computer for one install, with a configuration of its own
    (`XDG_CONFIG_HOME` in the run's directory), and the API with the same key."""

    def __init__(self, inv, name):
        self.inv, self.name = inv, name
        self.dir = inv.run_dir / name
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("ORTAM_")}
        self.env["XDG_CONFIG_HOME"] = str(self.dir / "config")
        self.ssh_key = self.dir / "id_ed25519"

    def login(self, control, key_file=None):
        """install.md step 5: the API's CA certificate and the operator key from the Control
        machine; then the key is removed there. With `key_file`, the key this run already holds
        (after a restore, Control is at a new address with a new certificate)."""
        (self.dir / "config").mkdir(parents=True, exist_ok=True, mode=0o700)
        ca = self.dir / f"api-ca-{control.label}.crt"
        ca.write_text(control.run("cat /etc/ortam/api-ca.crt"))
        url = f"https://{control.address}:8443"
        if key_file is None:
            key = control.run("cat /etc/ortam/operator.key", sudo=True, secret=True)
            done = subprocess.run([str(self.inv.cli), "login", "--url", url, "--ca-cert", str(ca)], input=key,
                                  env=self.env, capture_output=True, encoding="utf-8", errors="replace")
        else:
            done = subprocess.run([str(self.inv.cli), "login", "--url", url, "--ca-cert", str(ca), "--key-file", str(key_file)],
                                  env=self.env, capture_output=True, encoding="utf-8", errors="replace")
        self.inv.log(f"ortam login: exit {done.returncode}")
        if done.returncode != 0:
            raise Stop(f"ortam login: {done.stderr[-400:]}", "refused")
        if key_file is None:
            control.run("rm /etc/ortam/operator.key", sudo=True)
        if not self.ssh_key.exists():
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "ortam-qualification", "-f", str(self.ssh_key)],
                           check=True)

    def settings(self):
        return tomllib.loads((self.dir / "config" / "ortam" / "config.toml").read_text())

    def cli(self, *args, stdin=None, timeout=900):
        feed = {"input": stdin} if stdin is not None else {"stdin": subprocess.DEVNULL}
        done = subprocess.run([str(self.inv.cli), *map(str, args)], env=self.env, capture_output=True, encoding="utf-8", errors="replace",
                              timeout=timeout, **feed)
        self.inv.log(f"ortam {' '.join(map(str, args))[:200]}: exit {done.returncode}\n{done.stdout[-2000:]}{done.stderr[-2000:]}")
        return done

    def api(self, method, path, body=None, timeout=120):
        """A /v1 request with this run's operator key: (status, parsed body or None)."""
        cfg = self.settings()
        ctx = ssl.create_default_context(cafile=cfg.get("ca_cert"))
        key = Path(cfg["key_file"]).read_text().strip()
        req = urllib.request.Request(cfg["api_url"].rstrip("/") + path, method=method,
                                     data=None if body is None else json.dumps(body).encode(),
                                     headers={"Authorization": f"Bearer {key}",
                                              **({"Content-Type": "application/json"} if body is not None else {})})
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
                raw, status = resp.read(), resp.status
        except urllib.error.HTTPError as e:
            status = e.code
            try:
                raw = e.read()
            except (OSError, http.client.HTTPException):
                raw = b""  # the status stands; its body was cut short
        except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
            self.inv.log(f"{method} {path}: {type(e).__name__}")
            return None, None
        self.inv.log(f"{method} {path}: {status}")
        try:
            return status, json.loads(raw) if raw else None
        except json.JSONDecodeError:
            return status, None

    def health(self):
        status, _ = self.api("GET", "/health", timeout=5)
        return status

    def status(self):
        status, body = self.api("GET", "/v1/cluster/status")
        if status != 200:
            raise Stop(f"cluster status: {status}")
        return body

    def show(self, name):
        done = self.cli("--json", "show", name)
        if done.returncode != 0:
            raise Stop(f"ortam show {name}: exit {done.returncode}")
        return json.loads(done.stdout)

    def node_status(self, node_id):
        return next((n for n in self.status()["nodes"] if n["node_id"] == node_id), None)

    def create(self, name, node=None, size="medium"):
        """A new Sandbox, running: on `node` by name, or wherever Control places it, with plain
        `ortam create` as a user runs it."""
        if self.cli("--json", "create", name, "--size", size, *(["--no-start"] if node else []), timeout=900).returncode != 0:
            raise Stop(f"ortam create {name}", "refused")
        if node:
            self.start(name, node)
        else:
            wait_until(f"{name} to run", lambda: self.show(name)["state"] == "Running", timeout=600)

    def start(self, name, node=None, recover=False, check=True, timeout=600):
        """POST .../start, on `node` if named; returns (HTTP status, seconds to Running, the
        answer). A refusal stops the item unless `check` is false."""
        began = time.monotonic()
        body = {"preferred_node_id": node} if node else {}
        if recover:
            body["recover"] = True
        status, started = self.api("POST", f"/v1/sandboxes/{self.show(name)['id']}/start", body, timeout=timeout)
        if status != 200:
            if check:
                raise Stop(f"the start of {name} was answered {status}", "refused")
            return status, None, started or {}
        wait_until(f"{name} to run", lambda: self.show(name)["state"] == "Running", timeout=timeout)
        return status, round(time.monotonic() - began, 1), started or {}

    def snapshot(self, name):
        """POST .../snapshots: a save of the running disk; returns (HTTP status, the answer)."""
        status, taken = self.api("POST", f"/v1/sandboxes/{self.show(name)['id']}/snapshots", timeout=900)
        return status, taken or {}

    def stop(self, name):
        if self.cli("--json", "stop", name, timeout=900).returncode != 0:
            raise Stop(f"ortam stop {name}", "refused")
        return wait_until(f"{name} to stop", lambda: (lambda s: s if s["state"] == "Stopped" else None)(self.show(name)),
                          timeout=900)

    def sh(self, name, script, timeout=1800):
        """`ortam exec` of `bash -c script` in a Sandbox that runs; returns stdout. A Sandbox
        that does not run is not started by this: exec would start it."""
        if self.show(name)["state"] != "Running":
            raise Stop(f"{name} does not run; not starting it by an exec")
        done = self.cli("--json", "exec", name, "--timeout", str(timeout), "--", "bash", "-c", "set -euo pipefail; " + script,
                        timeout=timeout + 120)
        try:
            out = json.loads(done.stdout)
        except json.JSONDecodeError:
            raise Stop(f"ortam exec {name}: exit {done.returncode}, no answer", "command_failed") from None
        if out.get("exit_code") != 0 or out.get("outcome") != "exited":
            raise Stop(f"in {name}: {out.get('outcome')}, exit {out.get('exit_code')}: {script[:120]}", "command_failed")
        if out.get("output_error") or out.get("stdout_truncated"):
            raise Stop(f"in {name}: the output is not whole: {script[:120]}", "command_failed")
        return out.get("stdout", "")

    def ssh(self, name, command, timeout=300):
        """`ortam ssh <name> -- <command>` with this run's key; returns the exit status. Like
        `sh`, only into a Sandbox that runs."""
        if self.show(name)["state"] != "Running":
            raise Stop(f"{name} does not run; not starting it by an ssh")
        return self.cli("ssh", name, "--identity", self.ssh_key, "--", command, timeout=timeout).returncode

    def write_data(self, name, mib, tag):
        """Random data in the Sandbox (one file of `mib` MiB and 100 small ones), synced."""
        self.sh(name, f"mkdir -p {GUEST_DIR}/{tag} && cd {GUEST_DIR}/{tag} && head -c {int(mib)}M /dev/urandom > big && "
                      "for i in $(seq 1 100); do head -c $((RANDOM * 3 + 1)) /dev/urandom > small-$i; done && sync")

    def digest(self, name):
        """One SHA-256 over the SHA-256 of every file under the qualification's directory."""
        return self.sh(name, f"cd {GUEST_DIR} && find . -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -c1-64").strip()

    def boot_id(self, name):
        return self.sh(name, "cat /proc/sys/kernel/random/boot_id").strip()

    def delete(self, name):
        if self.cli("--json", "rm", name).returncode != 0:
            raise Stop(f"ortam rm {name}", "refused")

    def settled_status(self, timeout=900):
        """Cluster status once no server has room left to wipe (a deleted or moved disk is
        wiped and read back first: monitoring.md alerts on wipe debt that stays)."""
        return wait_until("the servers to finish wiping", lambda: (lambda st: st if not any(
            (n.get("wipe_debt_mib") or 0) > 0 for n in st["nodes"] if n["status"] == "online") else None)(self.status()),
            timeout=timeout, interval=10)


def status_problems(st, fenced=()):
    """What docs/operations/monitoring.md says to alert on, as short names; [] is clean."""
    found = []
    for n in st["nodes"]:
        nid = n["node_id"] if re.match(r"^node-[0-9]+$", n["node_id"]) else "node-other"
        if n["status"] != "online" and not (n["status"] == "fenced" and n["node_id"] in fenced):
            found.append(f"node_{n['status']}:{nid}")
        if n["status"] == "online":
            if n.get("protocol_supported") is not True:
                found.append(f"protocol_not_supported:{nid}")
            for field in ("network_fault", "storage_fault", "wipe_fault"):
                if n.get(field) is not None:
                    found.append(f"{field}:{nid}")
            for field in ("wipe_debt_mib", "foreign_disk_mib"):
                if (n.get(field) or 0) > 0:
                    found.append(f"{field.removesuffix('_mib')}:{nid}")
    if st["saves"]["attention"]:
        found.append("saves_attention")
    if st["wal_archive"]["failing"]:
        found.append("wal_archive_failing")
    if st["backup_late"]:
        found.append("backup_late")
    if st["oldest_backup_too_old"]:
        found.append("oldest_backup_too_old")
    if st["bucket"]["level"] != "ok":
        found.append(f"bucket_{st['bucket']['level']}")
    if st["gc_paused_reason"] is not None:
        found.append("gc_paused")
    if st["restore_barrier_active"]:
        found.append("restore_barrier")
    if any(d.get("status") == "quarantined" for d in st["quarantined_disks"]):
        found.append("quarantined_disks")
    return found
