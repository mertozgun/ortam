"""One Control, one node and its `ortam-ssh` on a lab host, for the measurement scripts
(`exp18_*`, `exp19_*`). The pieces are the ones `exp14_vertical_slice_2node.py`
uses; this file only starts them without running its gates. The node has a volume group of its
own on a loop file (`lab_groups.py`), made at the start and removed at the end; a fresh group is
wiped before the node uses it, which takes a few minutes.

Run as root on a host prepared with `deploy/host-prepare.sh --lab`, binaries built in
`/srv/ortam-bm-slice/target/release`.
"""

import ipaddress
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import exp14_vertical_slice_2node as slice  # noqa: E402
import lab_groups  # noqa: E402
import lab_units  # noqa: E402
from exp14_vertical_slice_2node import BIN_DIR, GROUP_ROOT, INTERNAL_ADDR, SPIKE_DIR, STATE_ROOT, http_json, run_cmd  # noqa: E402

API = "http://127.0.0.1:8080"
NODE_ID, NODE_PORT, SSH_PORT, TAP_BASE = "node-1", 9101, 2221, 170
# The node's own volume group (ADR 0025), on a loop file like exp14's.
VG = slice.vg_of("node1")


def short(sandbox_id):
    return sandbox_id.replace("-", "")[:12]


def unit_of(sandbox_id):
    return lab_groups.unit(VG, sandbox_id)


def lv_of(sandbox_id):
    return lab_groups.disk(sandbox_id)


def group_gib(most_running):
    """A group for `most_running` `small` Sandboxes at once: their 20 GiB disks, two save lanes
    as large, 1 GiB, the 4 GiB base image, and 7 GiB to spare."""
    return 20 * most_running + 2 * 20 + 1 + 4 + 7


def cleanup_host():
    lab_units.stop_all()
    lab_units.kill_nodes()
    run_cmd(["bash", "-c", "pkill -9 -x ortam-control; pkill -9 -x rustfs; true"], check=False)
    # A killed RustFS may hold its port a moment longer: the next one would find it in use.
    for _ in range(100):
        if run_cmd(["bash", "-c", "ss -ltnH 'sport = :9000' | grep -q ."], check=False).returncode != 0:
            break
        time.sleep(0.1)
    for left in (*Path("/var/lib/ortam-ssh").iterdir(), *Path("/run/ortam-ssh").iterdir()):
        shutil.rmtree(left) if left.is_dir() else left.unlink()
    run_cmd(["bash", "-c", "systemctl list-units --all --plain --no-legend 'ortam-vm-*' | awk '{print $1}' | xargs -r systemctl stop"], check=False)
    run_cmd(["bash", "-c", "systemctl reset-failed 'ortam-vm-*'"], check=False)
    run_cmd(["bash", "-c", "ip -o link show | awk -F': ' '/otap/{print $2}' | xargs -r -n1 ip link del"], check=False)
    left = lab_groups.remove_all(GROUP_ROOT, [VG])
    for family, table in (("inet", f"ortam_{TAP_BASE}"), ("arp", f"ortam_{TAP_BASE}"), ("inet", f"ortam_{TAP_BASE}_caps")):
        run_cmd(["nft", "delete", "table", family, table], check=False)
    # The node's routing rules: priority 500, lookup main, protocol 200, which marks them as the
    # node's. Those of the node's base only.
    first, last = 0x0AC80000 + TAP_BASE * 4, 0x0AC80000 + (TAP_BASE + slice.VM_SLOTS) * 4 - 1
    for rule in json.loads(run_cmd(["ip", "-j", "-4", "rule", "show"]).stdout):
        if (rule["priority"], rule.get("table"), rule.get("protocol")) != (500, "main", "200") or "dst" not in rule:
            continue
        net = ipaddress.ip_network(f"{rule['dst']}/{rule.get('dstlen', 32)}")
        if first <= int(net.network_address) and int(net.broadcast_address) <= last:
            run_cmd(["ip", "rule", "del", "priority", "500", "to", str(net), "lookup", "main", "proto", "200"], check=False)
    lab_units.unmount_below(STATE_ROOT)
    shutil.rmtree("/run/ortam/slots", ignore_errors=True)
    shutil.rmtree("/run/ortam/network", ignore_errors=True)
    # Where Docker's chains exist, a node adds two allowances for its interfaces to DOCKER-USER,
    # and exp14 refuses to start while they are there.
    run_cmd(["bash", "-c", "iptables -w -S DOCKER-USER 2>/dev/null | grep 'otap+' | sed 's/^-A/-D/' | while read -r rule; do iptables -w $rule; done"], check=False)
    return left


class Stack:
    """`with Stack(git_commit) as stack:` leaves the host as it found it."""

    def __init__(self, git_commit, most_running=5, control_args=(), node_args=(), kernel_abi=None, s3_endpoint="http://127.0.0.1:9000", pool_devices=(), group_size_gib=None, before_group=None, s3=None):
        """`most_running`: the most `small` Sandboxes the script runs at once, which the node's
        volume group is made large enough for (`group_gib`); `group_size_gib` sets its size
        instead, for disks of other sizes. `before_group`: called once an earlier run's group is
        gone, right before the group is made. `s3`: object storage elsewhere instead of the local
        RustFS, as a dict of endpoint, region, bucket, access_key and secret_key (the bucket exists)."""
        self.before_group = before_group
        self.git_commit, self.vg, self.group_gib = git_commit, VG, group_size_gib or group_gib(most_running)
        self.control_args, self.node_args = list(control_args), list(node_args)
        # Where Control and its links send S3 requests: the S3 server, or a proxy in front of it.
        self.s3_endpoint = s3["endpoint"] if s3 else s3_endpoint
        self.s3 = s3
        # The node's group on these empty devices instead of a loop file (`lab_groups.make`).
        self.pool_devices = list(pool_devices)
        # The kernel Sandboxes boot: the pinned one of `images/build-kernel.sh`, or this one.
        self.kernel_abi = kernel_abi
        self.procs = {}
        self.node_dir = STATE_ROOT / "node1"
        # Where `spawn_control` and `spawn_node` take the binaries from.
        self.bin_dir = BIN_DIR

    def __enter__(self):
        left = cleanup_host()
        assert left == lab_groups.NOTHING_LEFT, f"an earlier run's volume group could not be removed: {left}"
        try:
            return self._bring_up()
        except BaseException:
            # `with` calls `__exit__` only once `__enter__` returned.
            self.__exit__()
            raise

    def _bring_up(self):
        Path("/sys/kernel/mm/ksm/run").write_text("0\n")
        base, manifest_path, image_path = slice.lab_images.base_image()
        self.base_version = base["version"]
        run_cmd(["systemctl", "start", "postgresql"])
        run_cmd(["su", "-", "postgres", "-c", "psql -c \"ALTER USER postgres WITH PASSWORD 'ortamslice';\""])
        run_cmd(["su", "-", "postgres", "-c", "dropdb --if-exists ortam_slice"], check=False)
        run_cmd(["su", "-", "postgres", "-c", "createdb ortam_slice"])
        # STATE_ROOT may be a filesystem mounted there (object storage larger than the host's root
        # holds): it stays, emptied.
        shutil.rmtree(STATE_ROOT, ignore_errors=True)
        STATE_ROOT.mkdir(parents=True, exist_ok=True)
        assert not any(STATE_ROOT.iterdir()), f"{STATE_ROOT} could not be emptied"
        if not self.pool_devices:
            lab_groups.check_host_room(GROUP_ROOT, self.group_gib)
        if self.before_group:
            self.before_group()
        lab_groups.make(GROUP_ROOT, VG, self.group_gib, devices=self.pool_devices)
        if self.s3:
            s3_ak, s3_sk, bucket, region = self.s3["access_key"], self.s3["secret_key"], self.s3["bucket"], ["--s3-region", self.s3["region"]]
        else:
            self.procs["rustfs"], s3_ak, s3_sk, _ = slice.start_real_rustfs_s3(STATE_ROOT, port=9000)
            bucket, region = "ortam-slice", []
        master_key = STATE_ROOT / "master.key"
        master_key.write_text("11" * 32 + "\n")
        os.chmod(master_key, 0o400)
        db_url = slice.write_secret_file(STATE_ROOT / "database.url", "postgres://postgres:ortamslice@127.0.0.1:5432/ortam_slice\n")
        s3_credentials = slice.write_s3_credentials_file(STATE_ROOT / "s3.credentials", s3_ak, s3_sk)
        self.control_cli = [
            str(BIN_DIR / "ortam-control"),
            "--database-url-file", str(db_url),
            "--master-key-file", str(master_key),
            "--s3-endpoint", self.s3_endpoint,
            "--s3-bucket", bucket,
            *region,
            "--s3-credentials-file", str(s3_credentials),
        ]
        slice.bootstrap_control(self.control_cli)
        run_cmd(self.control_cli + ["base", "add", str(manifest_path), str(image_path)], timeout=600)
        self.kernel, kernel_manifest, kernel_image = slice.lab_images.kernel_image(self.kernel_abi)
        slice.register_kernel(self.control_cli, kernel_manifest, kernel_image)
        self.spawn_control()
        slice.enroll_node(self.control_cli, NODE_ID, self.node_dir, NODE_PORT, SSH_PORT)
        self.spawn_node()
        # The node takes its empty group and wipes all of it before it allocates from it.
        lab_groups.wait_wiped(lambda: http_json("GET", f"{API}/v1/nodes")[1]["nodes"], {NODE_ID: VG}, timeout=2 * 3600)
        return self

    def __exit__(self, *exc):
        for p in self.procs.values():
            p.kill()
        left = cleanup_host()
        if left != lab_groups.NOTHING_LEFT:
            print(f"the node's volume group could not be removed: {left}", file=sys.stderr, flush=True)
        return False

    def spawn_control(self):
        log = open(STATE_ROOT / "control.log", "ab")
        self.procs["control"] = subprocess.Popen(
            [str(self.bin_dir / "ortam-control"), *self.control_cli[1:],
                "--listen", "127.0.0.1:8080",
                "--internal-listen", INTERNAL_ADDR,
                "--gc-interval-secs", "0",
                *self.control_args,
            ],
            stdout=log, stderr=log,
        )
        slice.wait_http(f"{API}/health", timeout=20.0)

    def spawn_node(self):
        ndir = self.node_dir
        hkey = slice.ssh_host_key(ndir.name)
        hcert = Path(f"{hkey}-cert.pub")
        # The node cuts no running disk without the ortam-resume of its group.
        if not lab_units.Unit.active(f"resume-{ndir.name}"):
            self.procs["resume"] = lab_units.Unit(
                f"resume-{ndir.name}",
                [self.bin_dir / "ortam-resume", self.vg, f"/run/ortam/resume-{self.vg}.table"],
                "ortam-resume@.service",
                ndir / "resume.log",
            )
        self.procs["node"] = lab_units.Unit(
            ndir.name,
            [
                self.bin_dir / "ortam-node",
                "--node-id", NODE_ID,
                "--listen", f"127.0.0.1:{NODE_PORT}",
                *slice.node_identity_args(ndir),
                "--ssh-host-pubkey-path", f"{hkey}.pub",
                "--ssh-host-cert-path", hcert,
                "--vg", self.vg,
                "--tap-base-idx", TAP_BASE,
                "--state-dir", ndir,
                "--ch-bin", SPIKE_DIR / "bin/cloud-hypervisor",
                "--guest-bin", self.bin_dir.parent / slice.GUEST_BIN.relative_to(BIN_DIR.parent),
                *self.node_args,
            ],
            "ortam-node.service",
            ndir / "node.log",
        )
        slice.wait_tcp("127.0.0.1", NODE_PORT, timeout=20.0)
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline and not hcert.exists():
            time.sleep(0.2)
        assert hcert.exists(), "the node did not get its SSH host certificate"
        self.procs["ssh"] = lab_units.Unit(
            f"ssh-{ndir.name}",
            [
                self.bin_dir / "ortam-ssh",
                "--listen", f"127.0.0.1:{SSH_PORT}",
                "--node-socket", ndir / "node.sock",
                "--admin-socket", slice.ssh_admin_socket(ndir.name),
                "--host-key-path", hkey,
                "--host-cert-path", hcert,
            ],
            "ortam-ssh.service",
            ndir / "ssh.log",
        )
        slice.wait_tcp("127.0.0.1", SSH_PORT, timeout=10.0)

    def create(self, name, size="small", **body):
        st, sbx = http_json("POST", f"{API}/v1/sandboxes", {"name": name, "size": size, **body})
        assert st == 201, sbx
        return sbx["id"]

    def start(self, sandbox_id, expect=200):
        # A Start that needs room the node still wipes (`space_being_cleared`, 503) is asked
        # again, as its answer says, while the wiping goes on (exp36's lost disks are wiped).
        until = time.monotonic() + 1200
        while True:
            st, body = http_json("POST", f"{API}/v1/sandboxes/{sandbox_id}/start", {}, timeout=300)
            cleared = st == 503 and "space_being_cleared" in json.dumps(body)
            if expect == 503 or not cleared or time.monotonic() > until:
                break
            time.sleep(5)
        assert st == expect, (st, body)
        return body

    def stop(self, sandbox_id):
        st, body = http_json("POST", f"{API}/v1/sandboxes/{sandbox_id}/stop", {}, timeout=900)
        assert st == 200, (st, body)
        return body

    def get(self, sandbox_id):
        st, body = http_json("GET", f"{API}/v1/sandboxes/{sandbox_id}")
        assert st == 200, body
        return body

    def sh(self, sandbox_id, script, timeout_secs=60):
        info, out = slice.run_exec_and_wait(sandbox_id, ["bash", "-c", script], timeout_secs=timeout_secs)
        return info, out

    def node_log(self):
        return (self.node_dir / "node.log").read_text(errors="replace")


def write_receipt(name, git_commit, report):
    out = slice.SLICE_DIR / "docs/evidence" / f"{name}-{git_commit[:7]}.json"
    report.setdefault("images", slice.lab_images.record())
    out.write_text(json.dumps(report, indent=2) + "\n")
    print(f"RECEIPT_PATH={out}", flush=True)
