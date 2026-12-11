#!/usr/bin/env python3
"""Experiment 14 (Hardened): 2-Node Vertical Slice Qualification on Real Bare Metal + Real RustFS S3!

ZERO mocks, ZERO shortcuts — tests every Decision 1–7 invariant end-to-end:
- Real PostgreSQL 16 (single initial schema + real `ortam-control mark-restored` post-restore step)
- Real authenticated RustFS 1.0.7 S3 server (full AWS SigV4 + create-only `If-None-Match: *` presigned links;
  compute nodes hold ZERO S3 credentials!)
- Real LVM: each node a volume group of its own (ADR 0025), on a sparse file under the state
  directory attached as a loop device (`lab_groups.py`), each Sandbox disk a linear volume of it
  + Cloud Hypervisor v55.0 (kernel artifacts from `images/build-kernel.sh`, ro `/lib/modules`, ZERO guest `sshd`)
- The real base image of `images/build-base.sh`, registered with `ortam-control base add`, and
  fetched and verified by each node. The base image and kernels are the pinned archives, built
  only when `lab_images.py` says why (`--rebuild-images`, other inputs, or nowhere to be had)
- Real `ortam-control`, `ortam-node` x2 (zero S3 keys), `ortam-ssh` x2, `ortam-guest`

Gates (`--gates A,B,G,H,K,M,O` runs only those, refusing a choice that leaves out a gate one of
them works on, `GATE_NEEDS`):
  14A: Node 1 Create (`small` 20G LV resize) + Start + Split-Brain Start Rejection (`409` on Node 2 while Running)
       + Async Execution (`202` + live byte-offset streaming BEFORE exit) + 512 MiB write
       + Stock OpenSSH (`@cert-authority` + `StrictHostKeyChecking=yes`, 0 guest sshd, `kill -9` non-zero exit,
         real `sftp`, PTY `-tt`, `-L` forward, 32 genuinely concurrent `ControlMaster` channels)
       + Cluster CA and node enrollment (ADR 0014): both nodes enroll with `ortam-control node-token`
         + `ortam-node join` and every Control <-> node call runs over mutual TLS; a used join token is
         refused; the internal routes are absent from the public listener (`404`), refuse plain HTTP,
         refuse a caller without a certificate (`401`); node-2's certificate cannot complete an
         Execution that runs on node-1, and node-1's certificate cannot call node-2's RPC listener (`403`)
       + `ortam-control bootstrap` (Control refuses to serve before it; operator key in a new `0600` file)
         and `/v1` rejection without the API key (`401`).
  14B: Control restart survival (open SSH survives, new login fails closed)
       + Node 1 restart survival (`sbx_1` survives + exec works AND starting a 2nd VM `sbx_extra` on Node 1
         proves ZERO TAP/CID slot collision!).
  14C: Live Snapshot `snp_1` (uploads 512 MiB `pack_1` via Control-signed create-only PUT links to RustFS)
       + write un-`fsync`'d file -> `Stop` (`2s sync()` + incremental `thin_delta` uploading ONLY small `pack_2`,
         genuinely sharing `pack_1` with `snp_1`!)
       + Node 2 cold delta-restore via Control-signed presigned GET links -> exact SHA-256 of BOTH files
       + same Cluster Host CA SSH on Node 2 -> spawn background guest process -> revoke SOLELY via
         `PUT /v1/sandboxes/{id}/ssh-access`
       + Delete `sbx_1` + GC -> deletes ONLY `pack_2`, retains shared `pack_1`
       + Clone `snp_1` -> `sbx_2` on Node 2 -> 512 MiB SHA-256 matches bit-for-bit!
  14D: Real heartbeat-expiry exclusion (SIGKILL `node-1` -> auto sweeper -> `409` refusal on Node 2 ->
       stop old VM unit + `fence-confirm` -> `200` recovery on Node 2 from RustFS S3!).
  14E: Stop Control + `ortam-control mark-restored` (the Ortam step after a PostgreSQL restore; the restore
       itself is the separate pgBackRest drill)
       + Cold-start Control + surviving `node-2` automatically stops running VM on restore fence & clears barrier
       + Restart `sbx_2` -> exact 512 MiB SHA-256 match + exact same Cluster Host CA SSH verification!
  14F: Periodic autosave (ADR 0013) with a 10 s interval on a fresh Sandbox on `node-2`:
       first save, idle checks (disk not written -> no pause, no node call, no allocation rows), an
       8 MiB write and a 512 MiB write, each with pause / delta / upload / total times read from
       `GET /v1/sandboxes/{id}`
       + Control killed while a save is in flight (the node finishes it, nobody commits it) -> after
         Control restarts the next autosave is still incremental
       + `node-2` restarted while it holds a pending snapshot -> the next autosave is still incremental
       + Stop while an autosave is uploading (Stop wins, Final diff commits, data intact after Start)
       + disaster restore (`mark-restored`): data from the last autosave is back, only the tail
         written after it is lost.
  14G (runs after 14H, while both nodes are in service: gate 14D fences node-1 for the rest of
       the run): Work nobody has to remember (ADR 0015), on a fresh Sandbox:
       Execute on a Stopped Sandbox starts it and runs (no Start call); two Executes at once on a
       Stopped Sandbox share one Start
       + cancel of a running command: outcome `cancelled`, a second cancel changes nothing, and the
         whole process tree is gone from the guest
       + storage outage at Stop (RustFS stopped): the Sandbox ends `Stopped` / `failed` /
         `local_ahead_of_s3`, the retry loop fails while storage is down and shows it, RustFS comes
         back and the Sandbox becomes `current` with no request from outside, then a cold start on
         the OTHER node returns the exact SHA-256.
  14J (runs after 14G, while both nodes are in service): Sandbox networking, owned by `ortam-node`
       and measured from inside real guests. The harness sets `net.ipv4.ip_forward=0` and loads no
       rule of its own. Two Sandboxes on node-1, one on node-2, one `isolated` on node-1:
       a Sandbox reaches the internet (HTTPS, DNS over UDP, ICMP) and does not reach the host (its
       TAP address and its public address: sshd, a listener on every address, the Control, node,
       SSH, PostgreSQL and storage ports, ICMP), `169.254.169.254`, private and carrier-grade NAT
       ranges, the host's LAN, a sibling Sandbox on the same node or on the other node (both
       directions), nor anything with a sibling's source address or another MAC; IPv6 it sends is
       dropped; nothing the host starts reaches a Sandbox
       + the `isolated` Sandbox has no network interface and no egress while Executions and SSH work
       + node-1 restarts under a 50 packets/s ping and a rate-limited HTTPS download from a guest
         (lost packets and the longest gap between replies are in the receipt)
       + the table is the one the node loaded before the restart, and is back within a second after
         `nft delete table`, `nft flush table` and `nft flush chain` (milliseconds in the receipt)
       + host NAT rules of the administrator's own (a REDIRECT to a local port, a DNAT to a LAN host)
         do not get a Sandbox's packets to the host or the LAN; the host does not answer ARP for its
         other addresses on a VM's interface
       + a Sandbox started in a slot does not inherit the tracked connections of the slot's last Sandbox
       + a Sandbox does not reach the cluster's endpoints: once a join token names the responder's
         port 443 as its RPC address, the node drops a Sandbox's TCP to it and its port 80 still
         answers; revoking the token takes the endpoint out again
       + a packet from outside addressed elsewhere is not routed by the host: not before a node
         runs, and not once a node has turned forwarding on for the egress interface
       + the node's `nft` fails and its table is deleted: the VMs' interfaces go down (milliseconds
         in the receipt), the fault shows in `GET /v1/nodes`, Starts are refused, Executions and
         SSH work; all back once `nft` works
       + the node's `nft` hangs on the caps table while both tables are deleted: the interfaces go
         down and the fault shows once the 10 s deadline for a command has passed; all back once
         `nft` answers
       + a guest opening connections in a loop stops at its cap; a sibling and the host are unaffected
       + the caps table is deleted while a guest is at its cap: the node ends the guest's
         connections before it loads the table again, and the guest stops at its cap again
       + a guest opening and closing 3000 TCP connections in a loop never occupies more of the
         host's connection table than its share; its closed connections are gone 25 s later,
         deleted by the node's sweep and not by their timeout (120 s)
       + the node's sweep hangs: the interfaces go down and the fault says why; all back once
         `conntrack` answers
       + the node's `iptables` hangs: the fault shows in `GET /v1/nodes` and names it, the
         interfaces stay up and the guest keeps its network; no fault once `iptables` answers
       + at the end `ortam-node network remove` takes both nodes' tables away and sets forwarding
         on the egress interface back to what the run found
       + refused at start: a node whose slots overlap a running node's, a node on the base of a
         stopped node whose VM still runs, and a node moved to another base while its VM runs
       + the same reachability checks with UFW enabled, with UFW and host Docker, and with host
         Docker alone (forward policy `DROP`); a host container keeps its own egress and no
         Sandbox reaches it. UFW, Docker, the forward policy and `ip_forward` are put back as found.
  14K (runs last, on a third node with a 90 GiB volume group of its own on a loop file and one
       save lane): Capacity, by ADR 0025's rule (a Start needs its disk, each lane as large as the
       largest disk, and 1 GiB free; room being wiped counts as room to come). The group is filled
       with saved stopped `small` Sandboxes until another no longer fits; the last one fills its
       disk with a pattern and is then the one stopped longest ago. The next Start evicts it, and
       only it, and succeeds (at once, or after `503` `space_being_cleared` while its room is
       wiped); status shows `next_start` `cold` for it and `warm` for the others; the new disk lies
       over the evicted one's extents, and the guest reads all of it without finding the pattern
       + the evicted Sandbox starts cold from object storage with the same SHA-256, and after a
         Stop starts warm from its local disk (no restore) with the same SHA-256
       + object storage is stopped and a Sandbox is stopped: its disk is the only copy of its
         newest data, it is not evicted, and a `medium` Start that needs its room is refused
         (`507`); a `small` saved disk beside it, which alone would not make the room, is not
         evicted for nothing; storage comes back, the retry saves the disk, the same Start evicts
         both and succeeds, and a cold start of the saved Sandbox has every byte
       + a Start whose room is being wiped (a deleted disk): it waits and succeeds or is answered
         `503` `space_being_cleared`, never `507`, and the saved disk beside it is not evicted
       + with a free-space target the group is below, Control evicts the least recently used saved
         disk in the background, with no Start asking, and stops once the group is at the target
       + idle auto-stop on a node with a large group: of three Sandboxes with `idle_stop_secs` 60, the
         unused one is stopped after a minute with `stop_reason` `idle`, the one with an open SSH
         session and the one with a running command keep running; a minute after the session
         closed and the command was cancelled they are stopped too; Execute wakes the first.
         Two more work with nobody connected, one on the CPU and one on its disk (under 3 s of
         CPU a minute, measured on the host): both keep running until their work ends
       + disk limits, measured by `fio` in a guest: sequential write and read at the 150 MiB/s
         limit, 4 KiB random read and write at the 3,000 IOPS limit, at most twice the rate in the
         first second after a quiet time; a neighbour's write latency under a noisy Sandbox is
         lower with the limit than (node restarted with the limits off) without it.
  14L (runs after 14H, while both nodes are in service): what the guest, `ortam-ssh` and the
       storage client report, checked against what happened.
       - Revoking a key with an SSH session open: `revocation_delivered` and `processes_ended`
         are true, the session's processes are gone in the guest, and the time is recorded.
       - The same with `cgroup.kill` of the session made ineffective by root in the guest:
         `processes_ended` is false, the revocation is still delivered and the client is cut
         off within 5 s, and the process is still there.
       - Cancel of a running Execution, of one that has ended, and of 30 that are just ending:
         never a 5xx; the guest answers a cancel of an ended Execution with Ok.
       - Credentials delivered to the guest (driven over the VM's vsock socket: no host
         component calls this yet) are on tmpfs, `0700`/`0600`, owned by the developer and
         readable by it; a withdraw removes them and can be repeated.
       - A second `ortam-ssh` started with a certificate path that has no file yet accepts no
         connection, serves once the certificate is there, and exits with an error for a
         file that is not a certificate.
       - Every page of a paged `ListObjectsV2` from the store carries `IsTruncated` and a
         `Key` in every entry, which the storage client now requires.
       - Two Live Snapshots in a row, the second with nearly nothing changed, both commit.
       - A presigned link with an altered signature: the client's error names the code and
         contains neither the signature nor the access key.

  14N (checked inside 14H, on its Sandbox): the kernel artifact (ADR 0017). The guest runs the
       registered kernel, of another release than the host's, with WireGuard, TUN and netfilter
       modules loadable from its read-only /lib/modules; it keeps that kernel after `kernel move`
       until its next Start and boots the new one then, files intact.
  14M (runs after 14L, while both nodes are in service): who runs as what on the host (ADR 0020).
       The nodes and `ortam-ssh` of the whole run are started in systemd units with the settings
       of `deploy/systemd/` (`lab_units.py`); every VM of every gate is jailed.
       - Each VM process: the user of its slot (70000 + slot), group `kvm` alone, no capability
         in any set, `NoNewPrivs`, seccomp, its own network and mount namespace, exactly its
         slot's interface open, in `ortam-vm.slice`; two VMs have two users.
       - The same list of probes three times: in a unit with one VM's own settings (plus
         read-only tools), as that VM's user with no jail, and as root. In the jail only the
         VM's own disk and run directory can be used: no other Sandbox's disk, API socket or
         run directory, no other device (not the node group's physical volumes, its `probe`
         volume or a save lane), not the node's identity or state, not the master key,
         no write anywhere else, no interface, no IP socket, not the host's abstract Unix
         sockets. As root every probe succeeds, so none fails for a wrong reason.
       - `ortam-ssh`: its process has its own user and no capability; in its unit and as its
         bare user it reads its host key and not the node's identity, the master key, a
         Sandbox disk or a VM's sockets, gets no answer from the node's RPC listener, an error
         for a request the node's socket does not know, and no answer from its own admin
         socket (which listens to the node's user). Another user is refused by the node
         socket's mode and, with the mode opened, by the node's look at who calls.
       - Memory: for a small, a medium and a large VM whose guest holds nearly all its RAM,
         what the unit uses beyond the guest's RAM (the limit is RAM + 128 MiB + RAM/64); a unit put
         over its limit is killed by the kernel alone, its neighbours go on, its Sandbox is
         `Lost`.
       - CPU: a 4-vCPU VM with 8 busy loops uses 400% and no more, and 100% with its quota
         lowered to that; with all VMs held to two CPUs, a VM of weight 400 and one of weight
         200 share them two to one.
       - A node started with KSM on refuses to run.
       - `scp` of 1 GiB each way through the unprivileged `ortam-ssh`, and five warm starts.
       - After a Stop the VM's user owns no device.
       - A second `ortam-control`, as the user `ortam-control` with the settings of its unit
         file and a database of its own, serves its operator.

  14O (runs after 14A, while both nodes are in service): what an operator sees.
       `/health` answers `{"ok": true}` without a key; cluster status (refused without a key) shows
       Control's release, protocol and PostgreSQL version, and for each node its heartbeat,
       release, protocol, running Sandboxes (equal to the VM units on the host), its volume group
       (size, room free for Sandboxes, each save lane, what is being wiped, what volumes that are
       not the node's hold: equal to what `vgs` and `lvs` give by ADR 0025's rule) with no storage
       fault, and certificate end (equal to the one in its identity file), and the WAL archiver
       as `pg_stat_archiver` has it
       + a heartbeat naming the next protocol is refused (`412`) with both numbers in the message
       + while the database refuses new connections (Control keeps its instance-lock
         connection), `/health` answers `503` without a reason, and `200` again once it takes them.

  14H (runs after 14A): Base image. `base add` twice (second uploads nothing), both nodes fetch and
       verify the default base and the default kernel; the guest runs the registered kernel, not
       the host's, keeps it after `kernel move` until its next Start and boots the new one then
       with its files intact; the guest grows its
       filesystem to the Sandbox's disk size; each node's copy is a volume `base_<version>` tagged
       `ortam.sha256=<hash>`
       + a Snapshot of a running Sandbox completes (a save of its running disk, ADR 0025); a
         second Sandbox has its own machine id, keeps the guest program it booted while its node
         is upgraded, and keeps its identity across a warm and a cold start
       + node-2's base volume is wiped -> a Sandbox saved on node-1 cold-starts on node-2: the base is
         fetched and verified again and the Sandbox's data SHA-256 matches
       + a local base volume tagged with another hash refuses Start
       + an archive whose bytes do not hash to the registered SHA-256 refuses Start and leaves no volume
       + GC deletes the archive of the unused base and keeps the default one.
"""

import argparse
import atexit
import base64
import concurrent.futures
import datetime
import hashlib
import json
import math
import os
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import http.client
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lab_groups  # noqa: E402
import lab_images  # noqa: E402
import lab_responder  # noqa: E402
import lab_units  # noqa: E402

SLICE_DIR = Path("/srv/ortam-bm-slice")
BIN_DIR = SLICE_DIR / "target/release"
SPIKE_DIR = Path("/srv/ortam-spike")
STATE_ROOT = Path("/var/lib/ortam-slice")
# The gates, in the order they run (`--gates` picks some), and those that work on what an earlier
# gate left.
GATES = "AOHNLMGJBCDEFIK"
GATE_NEEDS = {"B": "A", "C": "A", "D": "C", "E": "CD", "F": "CD", "H": "A", "I": "CD", "N": "H"}
GATE_NEEDS_WHY = {
    "B": "it restarts Control and node-1 under gate 14A's Sandbox and its open SSH connection",
    "H": "GC must keep the first kernel while gate 14A's Sandbox still runs on it",
    "C": "it snapshots, stops and moves gate 14A's Sandbox and its 512 MiB file",
    "D": "it kills node-1 under gate 14C's clone",
    "E": "it restores the database with node-1 fenced by gate 14D and gate 14C's clone on node-2",
    "F": "it stops gate 14C's clone, and its restore expects node-1 fenced by gate 14D",
    "I": "node-1 returns from the fence of gate 14D",
    "N": "its checks run inside gate 14H",
}
# Save lanes of node-1 and node-2: the node's default.
DEFAULT_LANES = 2
# The files of the nodes' volume groups (`lab_groups.py`).
GROUP_ROOT = STATE_ROOT / "groups"
# Each node's own volume group, by the node's state directory: its name and GiB. A group holds
# every disk of its node in full, and keeps room for the save lanes (ADR 0025, point 9: the disks
# that run, each lane as large as the largest of them, and 1 GiB), and a 4 GiB base image.
# node-1 runs at most a `small`, a `medium`, a `large` and the `small` of gate 14A at once (gate
# 14M): 140 + 2 x 60 + 1 + 4 = 265 GiB. node-2 runs five `small` at once (gate 14K's idle part):
# 100 + 2 x 20 + 1 + 4 = 145 GiB. Gate 14K's node has the 90 GiB of ADR 0025's gate and one lane.
GROUPS = {
    "node1": ("ortam_vg_n1", 272),
    "node2": ("ortam_vg_n2", 152),
    "node3": ("ortam_vg_n3", 90),
    # Nodes that refuse to start (gates 14J and 14M) take a group of their own first.
    "node-refused": ("ortam_vg_x", 1),
    "ksm-refused": ("ortam_vg_ksm", 1),
}
# The statically linked `ortam-guest`, which a node takes no other of (ADR 0023): built with
# `cargo build --release -p ortam-guest --target x86_64-unknown-linux-musl`.
GUEST_BIN = BIN_DIR.parent / "x86_64-unknown-linux-musl/release/ortam-guest"
# A node's VM slots on this host: 1.5 per online CPU (`vm_slots_for`, crates/proto/src/sizing.rs).
# The harness's nodes sit one after the other from 170, as deploy/host-prepare.sh --lab expects.
VM_SLOTS = os.sysconf("SC_NPROCESSORS_ONLN") * 3 // 2
BASE1, BASE2, BASE3 = 170, 170 + VM_SLOTS, 170 + 2 * VM_SLOTS


def guest_ip(slot):
    """The VM's address of a slot: the third of its four in 10.200.0.0/16."""
    n = (10 << 24) + (200 << 16) + slot * 4 + 2
    return ".".join(str(n >> shift & 255) for shift in (24, 16, 8, 0))


# Control's internal listener: nodes reach it over mutual TLS with the cluster CA's certificates.
INTERNAL_ADDR = "127.0.0.1:8081"
INTERNAL_URL = f"https://{INTERNAL_ADDR}"


def run_cmd(cmd, check=True, timeout=180, env=None):
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    if check and done.returncode != 0:
        print(done.stderr, file=sys.stderr, flush=True)
        done.check_returncode()
    return done


# The operator API key `ortam-control bootstrap` wrote (ADR 0014). Set once by `bootstrap_control`.
API_KEY = None


def bootstrap_control(control_cli):
    """Checks that Control refuses to serve an un-bootstrapped database, then bootstraps it and
    keeps the operator key for `http_json`. The key is never printed."""
    global API_KEY
    refused = subprocess.run(control_cli + ["--listen", "127.0.0.1:18080"], capture_output=True, text=True, timeout=20)
    assert refused.returncode != 0 and "ortam-control bootstrap" in refused.stderr, refused.stderr
    key_file = STATE_ROOT / "operator.key"
    key_file.unlink(missing_ok=True)  # left by an earlier run; the database is new
    out = run_cmd(control_cli + ["bootstrap", "--key-file", str(key_file)]).stdout
    assert key_file.stat().st_mode & 0o7777 == 0o600, oct(key_file.stat().st_mode)
    API_KEY = key_file.read_text().strip()
    assert API_KEY.startswith("ortam_") and API_KEY not in out
    again = run_cmd(control_cli + ["bootstrap", "--key-file", str(STATE_ROOT / "second.key")], check=False)
    assert again.returncode != 0 and not (STATE_ROOT / "second.key").exists(), again.stderr


def write_secret_file(path, text):
    """Writes a secret the way every binary requires it (ADR 0014): a new regular file, owned
    by the service user, mode 0400."""
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    os.write(fd, text.encode())
    os.close(fd)
    return path


def write_s3_credentials_file(path, access_key, secret_key):
    """The file `ortam-control --s3-credentials-file` reads."""
    return write_secret_file(path, f"access_key={access_key}\nsecret_key={secret_key}\n")


def enroll_node(control_cli, nid, ndir, rpc_port, ssh_port):
    """Enrolls a node the way an operator does: a one-time token from `ortam-control node-token`,
    created with the node's addresses, in a 0400 file, then `ortam-node join`. Control must be
    serving. Returns the used token file, which the caller may try again to see it refused."""
    ndir.mkdir(parents=True, exist_ok=True)
    token = run_cmd(control_cli + [
        "node-token", nid,
        "--rpc-addr", f"127.0.0.1:{rpc_port}",
        "--ssh-addr", f"127.0.0.1:{ssh_port}",
    ]).stdout.strip()
    assert token.startswith("ortamjoin.") and "\n" not in token, "node-token must print the token alone"
    token_file = write_secret_file(ndir / "join.token", token + "\n")
    run_cmd(join_cmd(token_file, ndir))
    for name in ("identity.pem", "ca.pem"):
        mode = (ndir / "identity" / name).stat().st_mode & 0o7777
        assert mode == 0o400, f"{name} has mode {oct(mode)}"
    return token_file


def join_cmd(token_file, ndir):
    return [
        str(BIN_DIR / "ortam-node"), "join",
        "--control-url", INTERNAL_URL,
        "--token-file", str(token_file),
        "--identity-dir", str(ndir / "identity"),
    ]


def node_identity_args(ndir):
    """The serving flags that replace the old shared token: the enrolled identity and the two
    Unix sockets between `ortam-node` and `ortam-ssh`."""
    return [
        "--identity-dir", str(ndir / "identity"),
        "--node-socket", str(ndir / "node.sock"),
        "--ssh-socket", str(ssh_admin_socket(ndir.name)),
        "--control-url", INTERNAL_URL,
    ]


def ssh_admin_socket(sub):
    """`ortam-ssh`'s own socket: in the directory that is its user's (`deploy/host-prepare.sh`)."""
    return Path("/run/ortam-ssh") / f"{sub}.sock"


def ssh_host_key(sub):
    """A node's SSH host key in the directory `ortam-ssh` may read (root:ortam-ssh 0750): the
    key is `ortam-ssh`'s own file, mode 0400; the node writes the certificate next to it."""
    key_dir = Path("/var/lib/ortam-ssh") / sub
    key = key_dir / "ssh_host_ed25519"
    if not key.exists():
        key_dir.mkdir(exist_ok=True)
        shutil.chown(key_dir, "root", lab_units.SSH_USER)
        os.chmod(key_dir, 0o750)
        run_cmd(["ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-f", str(key)])
        shutil.chown(key, lab_units.SSH_USER, lab_units.SSH_USER)
        os.chmod(key, 0o400)  # the one rule for every secret file a binary reads
    return key


# The protocol between Control and nodes this tree speaks (`ortam_proto::protocol::PROTOCOL`),
# which every request between them names in the `ortam-protocol` header.
PROTOCOL = int(re.search(r"pub const PROTOCOL: u32 = (\d+);", (Path(__file__).resolve().parent.parent / "crates/proto/src/protocol.rs").read_text()).group(1))


def internal_request(addr, path, body, ca_dir, cert_dir=None, method="POST", protocol=PROTOCOL):
    """A request to an mTLS listener (`addr` is host:port), trusting the cluster CA stored in
    `ca_dir` and presenting the node certificate stored in `cert_dir`, if given, and naming
    `protocol` as a node does. The peer's name is not checked here: these are negative tests of
    what the *server* accepts. Returns `(status, body)`, or `(None, error text)` when no HTTP
    exchange happened."""
    ctx = ssl.create_default_context(cafile=str(ca_dir / "identity" / "ca.pem"))
    ctx.check_hostname = False
    if cert_dir is not None:
        ctx.load_cert_chain(str(cert_dir / "identity" / "identity.pem"))
    req = urllib.request.Request(
        f"https://{addr}{path}", data=json.dumps(body).encode(), method=method,
        headers={"Content-Type": "application/json", "ortam-protocol": str(protocol)},
    )
    try:
        with urllib.request.urlopen(req, timeout=20, context=ctx) as r:
            raw = r.read().decode()
            return r.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw}
    except (OSError, urllib.error.URLError) as e:
        return None, str(e)


def http_json(method, url, body=None, timeout=120, headers=None, api_key=True):
    data = json.dumps(body).encode() if body is not None else None
    req_hdrs = {"Content-Type": "application/json"}
    if api_key and API_KEY and "/v1/" in url and "/internal/" not in url:
        req_hdrs["Authorization"] = f"Bearer {API_KEY}"
    if headers:
        req_hdrs.update(headers)
    req = urllib.request.Request(url, data=data, method=method, headers=req_hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode()
            return r.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"raw": raw}
        return e.code, parsed


def wait_http(url: str, timeout=30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            st, _ = http_json("GET", url, timeout=2)
            if st == 200:
                return
        except Exception:
            pass
        time.sleep(0.2)
    raise RuntimeError(f"Timed out waiting for {url}")


def answers_on(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=1.0):
            return True
    except OSError:
        return False


def wait_tcp(host: str, port: int, timeout=20.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1.0):
                return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"Timed out waiting for {host}:{port}")


def collect_garbage(control_cli):
    """One GC pass that deletes what nothing references now. GC deletes only what an earlier
    run saw unreferenced before the oldest retained backup started: so a first run sees, the
    backup job reports a backup that started after it, and a second run deletes. Returns the
    second run's answer."""
    http_json("POST", "http://127.0.0.1:8080/v1/gc/run")
    time.sleep(1.1)  # the report is in whole seconds and may not lie in the future
    run_cmd(control_cli + ["report-backup-ok", "--oldest-backup-start", str(int(time.time()))])
    return http_json("POST", "http://127.0.0.1:8080/v1/gc/run")


def restore_dev_kvm():
    """The image build installs packages in a root that has the host's /dev, and one of them gives
    /dev/kvm to that root's group id for kvm, which is another group on the host. The host's own
    rule puts it back; a node refuses to start while Sandbox VMs could not open /dev/kvm."""
    run_cmd(["udevadm", "trigger", "--action=add", "/dev/kvm"])
    run_cmd(["udevadm", "settle"])


def register_base(control_cli, manifest_path: Path, image_path: Path):
    """`ortam-control base add`, twice: the second run must find the archive and change nothing."""
    add = control_cli + ["base", "add", str(manifest_path), str(image_path)]
    first = json.loads(run_cmd(add, timeout=600).stdout)
    again = json.loads(run_cmd(add, timeout=600).stdout)
    assert first["uploaded"] and first["default"], first
    assert not again["uploaded"] and again["default"], again
    return first


def register_kernel(control_cli, manifest_path: Path, image_path: Path):
    """`ortam-control kernel add`."""
    return json.loads(run_cmd(control_cli + ["kernel", "add", str(manifest_path), str(image_path)], timeout=600).stdout)


def kernel_other_than_the_hosts():
    """A kernel artifact of another release than the host's running kernel: a guest that
    reports this release did not boot the host's kernel. 6.8.0-149 is pinned for the harness
    (`lab-artifacts/`); 6.8.0-147, for a host that runs 6.8.0-149, is built."""
    host = run_cmd(["uname", "-r"]).stdout.strip()
    abi = "6.8.0-149" if host != "6.8.0-149-generic" else "6.8.0-147"
    built = lab_images.kernel_image(abi)
    assert built[0]["kernel_release"] != host, (built[0], host)
    return built


def vg_of(sub: str):
    """The volume group of the node whose state directory is `STATE_ROOT / sub`."""
    return GROUPS[sub][0]


def base_lv_tags(sub: str, version: str):
    """The LVM tags of a node's base volume, or `None` when the node holds no such volume."""
    found = lab_groups.volumes(vg_of(sub)).get(f"base_{version}")
    return None if found is None else sorted(found[1])


def lvs_named(fragment: str):
    """`(group, volume, tags)` of every volume of the nodes' groups whose name holds `fragment`."""
    out = run_cmd(["lvs", "--noheadings", "--separator", "|", "-o", "vg_name,lv_name,lv_tags"]).stdout
    rows = [line.strip().split("|") for line in out.splitlines() if line.strip()]
    return [(vg, lv, tags) for vg, lv, tags in rows if vg.startswith("ortam_vg_") and fragment in lv]


def spawn_rustfs(root_dir: Path, port: int, access_key: str, secret_key: str):
    """Starts RustFS on its data directory under `root_dir`; also used to bring it back after an outage."""
    rustfs_bin = SPIKE_DIR / "bin/rustfs"
    assert rustfs_bin.is_file(), f"Missing real RustFS binary at {rustfs_bin}"
    rdir = root_dir / "rustfs"
    data_dir = rdir / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["RUSTFS_ACCESS_KEY"] = access_key
    env["RUSTFS_SECRET_KEY"] = secret_key
    env["RUSTFS_ADDRESS"] = f"127.0.0.1:{port}"
    log = open(rdir / "rustfs.log", "ab")
    proc = subprocess.Popen([str(rustfs_bin), str(data_dir)], env=env, stdout=log, stderr=log)
    wait_tcp("127.0.0.1", port, timeout=20.0)
    time.sleep(1.0)
    return proc


def start_real_rustfs_s3(root_dir: Path, port: int = 9000):
    """Start a REAL authenticated RustFS 1.0.7 S3 server (full SigV4 + create-only If-None-Match: *)."""
    import boto3
    from botocore.config import Config

    rustfs_bin = SPIKE_DIR / "bin/rustfs"
    access_key = "ortamslicekey"
    secret_key = secrets.token_hex(20)
    proc = spawn_rustfs(root_dir, port, access_key, secret_key)

    cli = boto3.client(
        "s3",
        endpoint_url=f"http://127.0.0.1:{port}",
        region_name="us-east-1",
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        config=Config(signature_version="s3v4", s3={"addressing_style": "path"}),
    )
    cli.create_bucket(Bucket="ortam-slice")
    ver = run_cmd([str(rustfs_bin), "--version"]).stdout.strip()
    return proc, access_key, secret_key, ver


# A guest's writer: `w <iops> <seconds> <file> [threads]`: 4 KiB at random 4 KiB-aligned places of
# the file, O_DIRECT, paced to <iops> over [threads] writing threads (8 by default: one write at a
# time is bound by the drive's latency, not its rate; on dev-1's loop-file group 4 threads made
# 2,500 of 3,000 IOPS). Every second it appends a line to
# /tmp/w.log, in one write: seconds since it began, writes so far, the longest wait of one
# thread in that second in milliseconds (between two writes, or of a write still under way), and
# that second's write latencies: their sum and count, and the longest, in microseconds
# (`WRITER_SUM`). /tmp/w.start holds when it began on the guest's wall clock: two bounds, since
# the two clocks are read one after the other (`writer_clock`).
WRITER_C = r"""
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static double iops, secs, start;
static int fd, threads;
static off_t blocks;
static atomic_ullong n;
static atomic_ullong gap_us;
// A write's latency is added to the sum and the count together, and the logger takes both at once.
static pthread_mutex_t lat_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned long long lat_sum_us, lat_count, lat_max_us;
static atomic_ullong since_us[64];
static unsigned long long us(double t) { return (unsigned long long)(t * 1e6); }
static void note_gap(unsigned long long g) {
    unsigned long long seen = atomic_load(&gap_us);
    while (g > seen && !atomic_compare_exchange_weak(&gap_us, &seen, g)) {}
}
static void *writer(void *arg) {
    int me = (int)(uintptr_t)arg - 1;
    uint64_t x = 88172645463325252ull ^ ((uint64_t)(uintptr_t)arg * 0x9E3779B97F4A7C15ull), mine = 0;
    void *buf;
    if (posix_memalign(&buf, 4096, 4096)) exit(1);
    double last = now(), rate = iops / threads;
    while (now() - start < secs) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        memset(buf, (int)(x & 0xff), 4096);
        atomic_store(&since_us[me], us(last));
        double issued = now();
        if (pwrite(fd, buf, 4096, (off_t)(x % (uint64_t)blocks) * 4096) != 4096) { perror("pwrite"); exit(1); }
        double t = now();
        unsigned long long lat = us(t - issued);
        pthread_mutex_lock(&lat_lock);
        lat_sum_us += lat;
        lat_count++;
        if (lat > lat_max_us) lat_max_us = lat;
        pthread_mutex_unlock(&lat_lock);
        atomic_store(&since_us[me], 0);
        mine++;
        atomic_fetch_add(&n, 1);
        note_gap(us(t - last));
        last = t;
        double ahead = mine / rate - (t - start);
        if (ahead > 0) { struct timespec w = { (time_t)ahead, (long)((ahead - (time_t)ahead) * 1e9) }; nanosleep(&w, 0); }
    }
    return 0;
}
int main(int argc, char **argv) {
    iops = atof(argv[1]); secs = atof(argv[2]); threads = argc > 4 ? atoi(argv[4]) : 8;
    fd = open(argv[3], O_RDWR | O_DIRECT);
    if (fd < 0) { perror("open"); return 1; }
    blocks = lseek(fd, 0, SEEK_END) / 4096;
    int log = open("/tmp/w.log", O_WRONLY | O_CREAT | O_TRUNC | O_APPEND, 0644);
    if (log < 0) { perror("log"); return 1; }
    start = now();
    struct timespec wall1, wall2;
    clock_gettime(CLOCK_REALTIME, &wall1);
    double mono = now();
    clock_gettime(CLOCK_REALTIME, &wall2);
    FILE *began = fopen("/tmp/w.start", "w");
    if (!began) { perror("start"); return 1; }
    fprintf(began, "%.6f %.6f\n", wall1.tv_sec + wall1.tv_nsec / 1e9 - (mono - start), wall2.tv_sec + wall2.tv_nsec / 1e9 - (mono - start));
    fclose(began);
    pthread_t t[64];
    if (threads > 64) threads = 64;
    for (int i = 0; i < threads; i++) pthread_create(&t[i], 0, writer, (void *)(uintptr_t)(i + 1));
    for (int second = 1; now() - start < secs; second++) {
        double wake = start + second - now();
        if (wake > 0) { struct timespec w = { (time_t)wake, (long)((wake - (time_t)wake) * 1e9) }; nanosleep(&w, 0); }
        // A write still under way waits too.
        double t = now();
        for (int i = 0; i < threads; i++) {
            unsigned long long since = atomic_load(&since_us[i]);
            if (since && since < us(t)) note_gap(us(t) - since);
        }
        pthread_mutex_lock(&lat_lock);
        unsigned long long sum = lat_sum_us, count = lat_count, top = lat_max_us;
        lat_sum_us = lat_count = lat_max_us = 0;
        pthread_mutex_unlock(&lat_lock);
        char line[160];
        int len = snprintf(line, sizeof line, "%.0f %llu %llu %llu %llu %llu\n", t - start, (unsigned long long)atomic_load(&n),
                           (unsigned long long)atomic_exchange(&gap_us, 0) / 1000, sum, count, top);
        if (write(log, line, len) != len) return 1;
    }
    for (int i = 0; i < threads; i++) pthread_join(t[i], 0);
    return 0;
}
"""


# The writer's lines from its second FIRST to its second LAST, summed up in the guest: the first
# and last seconds and counts, and the longest wait after the first (`writer_summed`).
WRITER_SUM = "awk -v a=FIRST -v b=LAST '$1>=a && $1<=b {if (!s) {s=$1; n=$2} else {if ($3>g) g=$3; ls+=$4; lc+=$5; if ($6>lm) lm=$6}; e=$1; m=$2} END {printf \"%.0f %.0f %.0f %.0f %.0f %.0f %.0f %.0f\\n\", s, n, e, m, g, ls, lc, lm}' /tmp/w.log"


def writer_summed(text):
    """`WRITER_SUM`'s answer: the writer's seconds covered, its writes, its longest wait, and its
    writes' mean and longest latency."""
    parts = text.split()
    if len(parts) != 8 or not all(p.isdigit() for p in parts):
        return {"secs": 0, "writes": 0, "longest_gap_ms": None}
    s0, n0, s1, n1, gap, lat_sum, lat_count, lat_max = (int(p) for p in parts)
    return {
        "secs": s1 - s0,
        "writes": n1 - n0,
        "longest_gap_ms": gap if s1 > s0 else None,
        "mean_latency_us": lat_sum / lat_count if lat_count else None,
        "longest_latency_us": lat_max if lat_count else None,
    }


def lane_events(node_log, sandbox):
    """The node's "a save took its lane" and "a save let go of its lane" lines of the Sandbox, in
    order: (host time, "took" or "let go", fields)."""
    events = []
    for line in node_log.splitlines():
        text = re.sub(r"\x1b\[[0-9;]*m", "", line)
        if f"sandbox_id={sandbox}" not in text:
            continue
        kind = "took" if "a save took its lane" in text else "let go" if "a save let go of its lane" in text else None
        if kind:
            fields = dict(re.findall(r"(\w+)=(\S+)", text))
            events.append((epoch(text.split()[0]), kind, fields))
    return events


def writer_clock(run):
    """Where the writer's second 0 lies on the host's clock, as (low, high): the guest's wall
    clock read between `asked` and `answered`, and the writer's start on it. `run(command)` runs a
    shell command in the guest and gives its output."""
    asked = time.time()
    said = run("date +%s.%N; cat /tmp/w.start").split()
    answered = time.time()
    try:
        guest_now, began_low, began_high = (float(x) for x in said[:3])
    except ValueError:
        return None
    return (asked - guest_now + began_low, answered - guest_now + began_high)


def writer_within(run, clock, start, end):
    """What the writer did in its seconds surely inside [start, end] of the host's clock, summed
    in the guest (`WRITER_SUM`), with how unsure its clock was."""
    if clock is None or clock[1] - clock[0] > 6:
        return {"secs": 0, "writes": 0, "longest_gap_ms": None, "clock_unsure": True}
    low, high = clock
    if high > start:
        # It may have begun after `start`: its seconds cannot cover all of [start, end].
        return {"secs": 0, "writes": 0, "longest_gap_ms": None, "started_late": True}
    first, last = math.ceil(start - low), math.floor(end - high)
    return {**writer_summed(run(WRITER_SUM.replace("FIRST", str(first)).replace("LAST", str(last)))), "unsure_secs": round(high - low, 1)}


def epoch(at):
    """An RFC 3339 time in UTC with any number of fraction digits, in seconds."""
    whole, _, rest = at.rstrip("Z").partition(".")
    seconds = datetime.datetime.strptime(whole, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp()
    return seconds + (float("0." + rest) if rest else 0.0)


def autosaves_logged(log):
    """Every autosave attempt Control logged (`ortam_control::autosave`, one line each), by
    Sandbox, in order: the Sandbox's own record keeps only the last one."""
    line = re.compile(r"autosave sandbox_id=([0-9a-f-]{36}) report=(\{.*\})\s*$")
    found = {}
    for text in Path(log).read_text(errors="replace").splitlines():
        m = line.search(re.sub(r"\x1b\[[0-9;]*m", "", text))
        if m:
            found.setdefault(m.group(1), []).append(json.loads(m.group(2)))
    return found


def run_exec_and_wait(sandbox_id: str, argv, cwd="/home/developer", timeout_secs=60):
    st, created = http_json(
        "POST",
        f"http://127.0.0.1:8080/v1/sandboxes/{sandbox_id}/executions",
        {"argv": argv, "cwd": cwd, "timeout_secs": timeout_secs},
    )
    assert st == 202, f"expected 202 Accepted for async exec, got {st}: {created}"
    exec_id = created["id"]
    deadline = time.monotonic() + timeout_secs + 15
    while time.monotonic() < deadline:
        st_g, info = http_json("GET", f"http://127.0.0.1:8080/v1/executions/{exec_id}")
        assert st_g == 200, info
        if info.get("finished"):
            return info, exec_stdout(exec_id)
        time.sleep(0.1)
    raise RuntimeError(f"Execution {exec_id} timed out waiting for completion")


def exec_stdout(exec_id, offset=0, limit=65536):
    """An Execution's standard output from `offset`, as text."""
    st, out = http_json("GET", f"http://127.0.0.1:8080/v1/executions/{exec_id}/output?stdout_offset={offset}&limit={limit}")
    assert st == 200, out
    return base64.b64decode(out["stdout_b64"]).decode("utf-8", "replace")


# A host NAT rule that sends a Sandbox's packets for port 8099 anywhere to the host's own sshd.
REDIRECT_TO_HOST = ["PREROUTING", "-i", "otap+", "-p", "tcp", "--dport", "8099", "-j", "REDIRECT", "--to-ports", "22"]
GUEST_PROBE = 'p() { n=$1; shift; if timeout 6 "$@" >/dev/null 2>&1; then echo "$n=reached"; else echo "$n=blocked"; fi; }\n'
# Sends IPv4 packets a guest's own stack would not, below its firewall: `python3 raw.py <interface>
# <own address> <gateway MAC> <kind> <to> [...]`. Kinds: `rst` and `fin` (TCP of no connection),
# `icmp_orphan` (a port unreachable about no connection), `icmp_about <address> <port>` (a port
# unreachable about that address's UDP connection from <port> to <to>:4444), and `frags <count>
# <bytes>` (fragments of UDP datagrams, each its own and never complete, half of them first ones).
GUEST_RAW_SENDER = r'''
import errno, socket, struct, sys, time
def csum(b):
    b += b"\0" * (len(b) % 2)
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
def ip(src, dst, proto, payload, ident=0x1234, frag=0):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, frag, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return h[:10] + struct.pack("!H", csum(h)) + h[12:] + payload
def tcp(src, dst, flags):
    h = struct.pack("!HHIIBBHHH", 40001, 80, 1000, 0, 5 << 4, flags, 65535, 0, 0)
    return h[:16] + struct.pack("!H", csum(socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, len(h)) + h)) + h[18:]
def udp(sport, dport, data):
    return struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
def unreachable(about_src, about_dst, sport, dport):
    h = struct.pack("!BBHI", 3, 3, 0, 0) + ip(about_src, about_dst, 17, udp(sport, dport, b""))
    return h[:2] + struct.pack("!H", csum(h)) + h[4:]
dev, src, gw_mac, kind, dst, *rest = sys.argv[1:]
own_mac = open(f"/sys/class/net/{dev}/address").read().strip()
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((dev, 0))
eth = bytes.fromhex(gw_mac.replace(":", "")) + bytes.fromhex(own_mac.replace(":", "")) + b"\x08\x00"
if kind in ("rst", "fin"):
    s.send(eth + ip(src, dst, 6, tcp(src, dst, {"rst": 0x04, "fin": 0x01}[kind])))
elif kind == "icmp_orphan":
    s.send(eth + ip(src, dst, 1, unreachable(dst, src, 4444, 40003)))
elif kind == "icmp_about":
    s.send(eth + ip(src, dst, 1, unreachable(dst, rest[0], 4444, int(rest[1]))))
elif kind == "frags":
    # Even ones are first fragments, odd ones later ones (offset 2000 bytes, no more to come).
    body, sent = udp(40005, 4444, b"f" * int(rest[1])), 0
    for i in range(int(rest[0])):
        frame = eth + ip(src, dst, 17, body, ident=i % 65535 + 1, frag=0x2000 if i % 2 == 0 else 250)
        while True:
            try:
                s.send(frame)
                break
            except OSError as e:
                if e.errno != errno.ENOBUFS:
                    raise
                time.sleep(0.001)
        sent += 1
    print("sent", sent)
'''


def guest_sh(sandbox_id: str, script: str, timeout_secs=60):
    info, out = run_exec_and_wait(sandbox_id, ["bash", "-c", script], timeout_secs=timeout_secs)
    return out


def probes_from_guest(sandbox_id: str, probes: dict):
    """Runs every probe at once inside the guest; a probe is reached when its command exits 0."""
    script = GUEST_PROBE + "".join(f"p {name} {cmd} &\n" for name, cmd in probes.items()) + "wait\n"
    got = dict(line.split("=", 1) for line in guest_sh(sandbox_id, script).split())
    assert set(got) == set(probes), (got, probes)
    return got


def probes_from_host(probes: dict):
    def one(cmd):
        return "reached" if subprocess.run(["timeout", "6", "bash", "-c", cmd], capture_output=True).returncode == 0 else "blocked"
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        return dict(zip(probes, pool.map(one, probes.values())))


def nft_drop_counters(table: str, family="inet"):
    """The packet count of every counted rule of a node's table, by the rule's comment."""
    listing = run_cmd(["nft", "list", "table", family, table]).stdout
    return {m.group(2): int(m.group(1)) for m in re.finditer(r'counter packets (\d+) bytes \d+ drop comment "([^"]+)"', listing)}


# The harness reads and changes iptables' tables with nft. `iptables -S` and `iptables-save` of a
# whole table fail when another program (tailscaled in nftables mode) put a rule there that
# iptables cannot print. UFW's chains are ufw-* in `ip filter` and ufw6-* in `ip6 filter`.
UFW_PREFIXES = ("ufw-", "ufw6-")


def ufw_chains(family="ip"):
    listing = json.loads(run_cmd(["nft", "-j", "list", "chains", family]).stdout)["nftables"]
    return [c["chain"]["name"] for c in listing if "chain" in c and c["chain"]["table"] == "filter" and c["chain"]["name"].startswith(UFW_PREFIXES)]


def drop_ufw_chains():
    """Removes the empty chains `ufw disable` leaves, and the jumps to them."""
    for family in ("ip", "ip6"):
        chains = ufw_chains(family)
        if not chains:
            continue
        table = json.loads(run_cmd(["nft", "-j", "-a", "list", "table", family, "filter"]).stdout)["nftables"]
        for item in table:
            rule = item.get("rule")
            if rule and not rule["chain"].startswith(UFW_PREFIXES) and any(e.get("jump", {}).get("target", "").startswith(UFW_PREFIXES) for e in rule["expr"]):
                run_cmd(["nft", "delete", "rule", family, "filter", rule["chain"], "handle", str(rule["handle"])])
        for chain in chains:
            run_cmd(["nft", "flush", "chain", family, "filter", chain])
        for chain in chains:
            run_cmd(["nft", "delete", "chain", family, "filter", chain])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--git-commit", required=True)
    ap.add_argument("--mux-rounds", type=int, default=1, help="repeat gate 14A's 32-channel check this often, report the failures and stop")
    ap.add_argument("--gates", default=",".join(GATES), help=f"the gates to run, by letter, for example A,B,G,H,K,M,O (default: all, {','.join(GATES)}); "
                    "the receipt names them, and `all_passed` means that each of them passed")
    ap.add_argument("--host-label", default="", help="which lab host this run is on, for the receipt (for example lab2)")
    lab_images.add_arguments(ap)
    args = ap.parse_args()
    gates = set(args.gates.upper().replace(" ", "").split(","))
    assert gates <= set(GATES), f"--gates: no gate {sorted(gates - set(GATES))}; there are {','.join(GATES)}"
    for gate in sorted(gates):
        missing = [needed for needed in GATE_NEEDS.get(gate, "") if needed not in gates]
        assert not missing, f"--gates: gate 14{gate} needs gate 14{','.join(missing)} ({GATE_NEEDS_WHY[gate]})"
    lab_images.configure(args)

    lab_units.stop_all()
    # Unattended upgrades wait until the run is over (`lab_units.hold_apt`), however it ends.
    apt_held = lab_units.hold_apt()
    atexit.register(lab_units.release_apt, apt_held)
    # A run stopped from outside gives the timers back at once (atexit may wait for threads).
    def stopped(*_):
        lab_units.release_apt(apt_held)
        sys.exit(143)

    signal.signal(signal.SIGTERM, stopped)
    # The host keys and sockets of an earlier run.
    for left in (*Path("/var/lib/ortam-ssh").iterdir(), *Path("/run/ortam-ssh").iterdir()):
        shutil.rmtree(left) if left.is_dir() else left.unlink()
    # The node turns on forwarding for the interfaces it needs; the host-wide switch stays off
    # until gate 14J starts Docker, which turns it on itself.
    host_found = {
        "ip_forward": run_cmd(["sysctl", "-n", "net.ipv4.ip_forward"]).stdout.strip(),
        "forward_policy": run_cmd(["iptables", "-S", "FORWARD"]).stdout.splitlines()[0],
        "ufw_status": run_cmd(["ufw", "status"]).stdout.splitlines()[0],
        "ufw_added": run_cmd(["ufw", "show", "added"]).stdout,
        "docker": run_cmd(["systemctl", "is-active", "docker"], check=False).stdout.strip(),
        "containerd": run_cmd(["systemctl", "is-active", "containerd"], check=False).stdout.strip(),
        "nft_tables": run_cmd(["nft", "list", "tables"]).stdout.splitlines(),
        "ufw_chains": str(len(ufw_chains())),
        "docker_user_rules": [l for l in run_cmd(["iptables", "-w", "-S", "DOCKER-USER"], check=False).stdout.splitlines() if l.startswith("-A")],
    }
    # Gate 14J turns UFW and Docker on and off and removes Docker's chains in between. It puts
    # back what it found, and it runs only on a host where both are off and nobody keeps rules
    # in DOCKER-USER.
    assert host_found["docker"] != "active" and host_found["ufw_status"] == "Status: inactive" and not host_found["docker_user_rules"], \
        f"gate 14J needs a lab host with UFW and Docker off and an empty DOCKER-USER chain: {host_found}"
    egress_if = json.loads(run_cmd(["ip", "-j", "-4", "route", "show", "default"]).stdout)[0]["dev"]
    # The test traffic aimed at the RFC 5737 networks (the connection cap's datagrams, the on-host
    # responder's address) must not leave this host.
    lab_responder.check_guard(egress_if)
    responder = None
    egress_addr = json.loads(run_cmd(["ip", "-j", "-4", "addr", "show", "dev", egress_if]).stdout)[0]["addr_info"][0]
    host_public_ip = egress_addr["local"]
    lan_gateway = json.loads(run_cmd(["ip", "-j", "-4", "route", "show", "default"]).stdout)[0]["gateway"]
    # A host NAT rule that sends a Sandbox's packets for port 8098 anywhere to a host on the LAN.
    DNAT_TO_LAN = ["PREROUTING", "-i", "otap+", "-p", "tcp", "--dport", "8098", "-j", "DNAT", "--to-destination", f"{lan_gateway}:22"]

    kver = run_cmd(["uname", "-r"]).stdout.strip()
    # Sandboxes boot `kernel` until gate 14H moves them to `kernel_2`, the pinned default of
    # `images/build-kernel.sh`.
    kernel, kernel_manifest_path, kernel_image_path = kernel_other_than_the_hosts()
    kernel_2, kernel_2_manifest_path, kernel_2_image_path = lab_images.kernel_image()
    assert kernel_2["version"] != kernel["version"]
    base, base_manifest_path, base_image_path = lab_images.base_image()
    restore_dev_kvm()

    run_cmd(["systemctl", "start", "postgresql"])
    run_cmd(["su", "-", "postgres", "-c", "psql -c \"ALTER USER postgres WITH PASSWORD 'ortamslice';\""])
    run_cmd(["su", "-", "postgres", "-c", "dropdb --if-exists ortam_slice"], check=False)
    run_cmd(["su", "-", "postgres", "-c", "createdb ortam_slice"])
    db_url = "postgres://postgres:ortamslice@127.0.0.1:5432/ortam_slice"

    # The volume groups of an earlier run go before their files do: its nodes and VMs first.
    lab_units.kill_nodes()
    run_cmd(["bash", "-c", "systemctl list-units --all --plain --no-legend 'ortam-vm-*' | awk '{print $1}' | xargs -r systemctl stop"], check=False)
    left = lab_groups.remove_all(GROUP_ROOT, [vg for vg, _ in GROUPS.values()])
    assert left == lab_groups.NOTHING_LEFT, f"an earlier run's volume groups could not be removed: {left}"
    lab_units.unmount_below(STATE_ROOT)
    if STATE_ROOT.exists():
        shutil.rmtree(STATE_ROOT, ignore_errors=True)
    STATE_ROOT.mkdir(parents=True, exist_ok=True)
    lab_groups.check_host_room(GROUP_ROOT, sum(gib for _, gib in GROUPS.values()))
    # The rule the nodes check (crates/node/src/udev.rs): without it each reports a storage fault.
    udev_rule = Path("/etc/udev/rules.d/59-ortam-ortam_vg.rules")
    wanted = run_cmd(["bash", "-c", '. "$1"; udev_rule ortam_vg', "-", str(Path(__file__).resolve().parent.parent / "deploy/doctor.sh")]).stdout
    assert (udev_rule.read_text() if udev_rule.exists() else "") == wanted, \
        f"{udev_rule} is not the rule for the groups ortam_vg*: run deploy/host-prepare.sh --lab"

    rustfs_proc, s3_ak, s3_sk, rustfs_ver = start_real_rustfs_s3(STATE_ROOT, port=9000)

    # Decision 3: Master key file ONLY (0400, 64 ASCII hex chars + '\n'); 0600 refusal is checked after bootstrap.
    master_key_file = STATE_ROOT / "master.key"
    master_key_file.write_text("11" * 32 + "\n")
    os.chmod(master_key_file, 0o400)

    # The database URL and the storage credentials reach Control in 0400 files, never on its
    # command line or in its environment.
    db_url_file = write_secret_file(STATE_ROOT / "database.url", db_url + "\n")
    s3_credentials_file = write_s3_credentials_file(STATE_ROOT / "s3.credentials", s3_ak, s3_sk)

    procs = {"rustfs": rustfs_proc}

    control_cli = [
        str(BIN_DIR / "ortam-control"),
        "--database-url-file", str(db_url_file),
        "--master-key-file", str(master_key_file),
        "--s3-endpoint", "http://127.0.0.1:9000",
        "--s3-bucket", "ortam-slice",
        "--s3-credentials-file", str(s3_credentials_file),
    ]

    bootstrap_control(control_cli)
    register_base(control_cli, base_manifest_path, base_image_path)
    kernel_added = register_kernel(control_cli, kernel_manifest_path, kernel_image_path)
    assert kernel_added["uploaded"] and kernel_added["default"], kernel_added

    bad_mode_key_file = STATE_ROOT / "master_bad_0600.key"
    bad_mode_key_file.write_text("22" * 32 + "\n")
    os.chmod(bad_mode_key_file, 0o600)
    bad_key_check = subprocess.run(
        [
            str(BIN_DIR / "ortam-control"),
            "--listen", "127.0.0.1:18080",
            "--database-url-file", str(db_url_file),
            "--master-key-file", str(bad_mode_key_file),
            "--s3-endpoint", "http://127.0.0.1:9000",
            "--s3-bucket", "ortam-slice",
            "--s3-credentials-file", str(s3_credentials_file),
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert bad_key_check.returncode != 0 and "master key" in bad_key_check.stderr, f"ortam-control accepted 0600 master key file! {bad_key_check.stderr}"

    def spawn_control(autosave_interval_secs=0, save_retry_base_secs=0, disk_free_target_pct=10):
        # Autosave is off outside gate 14F, and Final upload retries outside gates 14G and 14K,
        # so the other gates see exactly the saves they ask for. The GC loop is off throughout:
        # the gates call `POST /v1/gc/run` where they check what GC deletes. No Sandbox is
        # stopped for being idle unless it asks for it (gate 14K): the gates leave Sandboxes
        # unused for minutes.
        log = open(STATE_ROOT / "control.log", "ab")
        p = subprocess.Popen(
            [
                str(BIN_DIR / "ortam-control"),
                "--listen", "127.0.0.1:8080",
                "--internal-listen", INTERNAL_ADDR,
                "--database-url-file", str(db_url_file),
                "--master-key-file", str(master_key_file),
                "--s3-endpoint", "http://127.0.0.1:9000",
                "--s3-bucket", "ortam-slice",
                "--s3-credentials-file", str(s3_credentials_file),
                "--node-timeout-secs", "6",
                "--gc-grace-secs", "0",
                "--autosave-interval-secs", str(autosave_interval_secs),
                "--save-retry-base-secs", str(save_retry_base_secs),
                "--gc-interval-secs", "0",
                "--idle-stop-default-secs", "0",
                "--disk-free-target-pct", str(disk_free_target_pct),
            ],
            stdout=log,
            stderr=log,
        )
        wait_http("http://127.0.0.1:8080/health", timeout=20.0)
        return p

    def spawn_node(nid: str, port: int, ssh_port: int, tap_base: int, sub: str, extra=()):
        """Starts an enrolled node (see `enroll_node`) on its own volume group (`GROUPS`), after
        the `ortam-resume` of that group (`deploy/systemd/ortam-resume@.service`): without it the
        node cuts no running disk."""
        ndir = STATE_ROOT / sub
        vg = vg_of(sub)
        if not lab_units.Unit.active(f"resume-{sub}"):
            lab_units.Unit(f"resume-{sub}", [BIN_DIR / "ortam-resume", vg, f"/run/ortam/resume-{vg}.table"],
                           "ortam-resume@.service", ndir / "resume.log")
        hkey = ssh_host_key(sub)
        hpub = Path(f"{hkey}.pub")
        hcert = Path(f"{hkey}-cert.pub")
        # The node's `nft` fails while the file `nft-broken` is in its directory, and hangs on
        # every call that names a caps table while the file `nft-hang-caps` is (gate 14J).
        shim = ndir / "shim"
        shim.mkdir(exist_ok=True)
        (shim / "nft").write_text(
            f'#!/bin/sh\n[ -e "{ndir}/nft-broken" ] && {{ echo "nft: broken for the test" >&2; exit 1; }}\n'
            f'case "$*" in *_caps*) [ -e "{ndir}/nft-hang-caps" ] && exec sleep 600;; esac\n'
            'exec /usr/sbin/nft "$@"\n'
        )
        # The node's `iptables` hangs while the file `iptables-hang` is in its directory.
        (shim / "iptables").write_text(f'#!/bin/sh\n[ -e "{ndir}/iptables-hang" ] && exec sleep 600\nexec {shutil.which("iptables")} "$@"\n')
        os.chmod(shim / "iptables", 0o755)
        # The node's sweep (`conntrack ... --state ...`) hangs while the file `conntrack-hang` is there.
        (shim / "conntrack").write_text(f'#!/bin/sh\ncase "$*" in *--state*) [ -e "{ndir}/conntrack-hang" ] && exec sleep 600;; esac\nexec {shutil.which("conntrack")} "$@"\n')
        os.chmod(shim / "conntrack", 0o755)
        os.chmod(shim / "nft", 0o755)
        p = lab_units.Unit(
            sub,
            [
                BIN_DIR / "ortam-node",
                "--node-id", nid,
                "--listen", f"127.0.0.1:{port}",
                *node_identity_args(ndir),
                "--ssh-host-pubkey-path", hpub,
                "--ssh-host-cert-path", hcert,
                "--vg", vg_of(sub),
                "--tap-base-idx", tap_base,
                "--state-dir", ndir,
                "--ch-bin", SPIKE_DIR / "bin/cloud-hypervisor",
                *(() if "--guest-bin" in extra else ("--guest-bin", GUEST_BIN)),
                *extra,
            ],
            "ortam-node.service",
            ndir / "node.log",
            env={"PATH": f"{shim}:{os.environ['PATH']}"},
        )
        # The node's listener answers only Control's certificate; the SSH host certificate
        # arriving with its first heartbeat shows it is up and talking to Control over mTLS. A
        # node that exits instead is reported at once, with what it said.
        deadline = time.monotonic() + 20.0
        while not answers_on("127.0.0.1", port):
            if p.poll() is not None:
                said = (ndir / "node.log").read_text(errors="replace").splitlines()[-15:]
                raise RuntimeError(f"{nid} exited with {p.returncode} before it listened on {port}: " + "\n".join(said))
            if time.monotonic() > deadline:
                raise RuntimeError(f"Timed out waiting for 127.0.0.1:{port}")
            time.sleep(0.2)
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline and not hcert.exists():
            time.sleep(0.2)
        assert hcert.exists(), f"{nid} did not receive Cluster Host CA signed cert"
        return p, hkey, hcert

    def spawn_ssh(ssh_port: int, hkey: Path, hcert: Path, sub: str):
        """`ortam-ssh` runs as its own user with the settings of its unit file. It holds no
        network credential: it reaches Control and the Sandboxes only through its node's Unix
        socket, and the node reaches it through its admin socket."""
        ndir = STATE_ROOT / sub
        p = lab_units.Unit(
            f"ssh-{sub}",
            [
                BIN_DIR / "ortam-ssh",
                "--listen", f"127.0.0.1:{ssh_port}",
                "--node-socket", ndir / "node.sock",
                "--admin-socket", ssh_admin_socket(sub),
                "--host-key-path", hkey,
                "--host-cert-path", hcert,
                "--partition-grace-secs", "30",
            ],
            "ortam-ssh.service",
            ndir / "ssh.log",
        )
        wait_tcp("127.0.0.1", ssh_port, timeout=10.0)
        return p

    def outside_packet_forwarded():
        """Does the host route a packet that arrives on the egress interface for someone else?
        A UDP datagram from 203.0.113.9 to 192.0.2.2 is put into the egress interface's receive
        path (tc redirect from a veth); 192.0.2.0/24 is routed into a namespace that listens."""
        sh = lambda c: run_cmd(["bash", "-c", c])
        cleanup = "ip netns del ortam-out 2>/dev/null; ip netns del ortam-in 2>/dev/null; ip link del vxo0 2>/dev/null; ip link del vxi0 2>/dev/null; true"
        sh(cleanup)
        try:
            sh("ip netns add ortam-out && ip netns add ortam-in"
               " && ip link add vxo0 type veth peer name vxo1 netns ortam-out && ip link set vxo0 up && ip -n ortam-out link set vxo1 up"
               f" && tc qdisc add dev vxo0 handle ffff: ingress && tc filter add dev vxo0 parent ffff: matchall action mirred ingress redirect dev {egress_if}"
               " && ip link add vxi0 type veth peer name vxi1 netns ortam-in && ip addr add 169.254.77.1/30 dev vxi0 && ip link set vxi0 up"
               " && ip -n ortam-in addr add 169.254.77.2/30 dev vxi1 && ip -n ortam-in link set vxi1 up && ip -n ortam-in link set lo up"
               " && ip -n ortam-in addr add 192.0.2.2/32 dev lo && ip -n ortam-in route add default via 169.254.77.1"
               " && ip route add 192.0.2.0/24 via 169.254.77.2 dev vxi0")
            # The frame is addressed to the veth's own MAC, so the kernel takes it as "for this
            # host" before the redirect hands it to the egress interface's receive path.
            veth_mac = Path("/sys/class/net/vxo0/address").read_text().strip()
            listener = subprocess.Popen(
                ["ip", "netns", "exec", "ortam-in", sys.executable, "-c",
                 "import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('192.0.2.2',7777)); s.settimeout(2.5)\ntry:\n    s.recvfrom(64); print('got')\nexcept OSError:\n    print('nothing')"],
                stdout=subprocess.PIPE, text=True)
            time.sleep(0.5)
            send = (
                "import socket,struct\n"
                f"dst=bytes.fromhex('{veth_mac.replace(':', '')}'); src=bytes([2,0,0,0,7,7])\n"
                "ip=struct.pack('!BBHHHBBH4s4s',0x45,0,33,1,0,64,17,0,socket.inet_aton('203.0.113.9'),socket.inet_aton('192.0.2.2'))\n"
                "c=sum(struct.unpack('!10H',ip)); c=(c&0xffff)+(c>>16); c=~((c&0xffff)+(c>>16))&0xffff\n"
                "ip=ip[:10]+struct.pack('!H',c)+ip[12:]\n"
                "udp=struct.pack('!HHHH',7000,7777,13,0)+b'hello'\n"
                "s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW); s.bind(('vxo1',0))\n"
                "for _ in range(3): s.send(dst+src+b'\\x08\\x00'+ip+udp)\n"
            )
            run_cmd(["ip", "netns", "exec", "ortam-out", sys.executable, "-c", send])
            return listener.communicate(timeout=10)[0].strip() == "got"
        finally:
            sh(cleanup)

    def restore_host_firewalls():
        """Puts UFW, Docker, the forward policy and `ip_forward` back as the run found them."""
        quiet = lambda *cmd: run_cmd(list(cmd), check=False, timeout=120)
        quiet("docker", "rm", "-f", "ortam-canary")
        quiet("docker", "network", "rm", "ortam-canary")
        if host_found["docker"] != "active":
            quiet("systemctl", "stop", "docker.socket", "docker")
        if host_found["containerd"] != "active":
            quiet("systemctl", "stop", "containerd")
        # Docker creates raw tables for its published ports and leaves them, empty, when it stops.
        for table in ("ip raw", "ip6 raw"):
            if host_found["docker"] != "active" and f"table {table}" not in host_found["nft_tables"]:
                quiet("nft", "delete", "table", *table.split())
        for rule in (["-i", "otap+", "-o", egress_if, "-j", "ACCEPT"], ["-i", egress_if, "-o", "otap+", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"]):
            while quiet("iptables", "-w", "-D", "DOCKER-USER", *rule).returncode == 0:
                pass
        quiet("iptables", "-w", "-t", "nat", "-D", *REDIRECT_TO_HOST)
        quiet("iptables", "-w", "-t", "nat", "-D", *DNAT_TO_LAN)
        quiet("ufw", "--force", "disable")
        if "otap+" not in host_found["ufw_added"]:
            quiet("ufw", "route", "delete", "allow", "in", "on", "otap+", "out", "on", egress_if)
        if "22/tcp" not in host_found["ufw_added"]:
            quiet("ufw", "delete", "allow", "22/tcp")
        quiet("systemctl", "stop", "ortam-ufw-deadman.timer")
        # `ufw disable` leaves its empty chains and the jumps to them.
        if host_found["ufw_chains"] == "0":
            try:
                drop_ufw_chains()
            except subprocess.SubprocessError as e:
                print("could not remove UFW's chains:", e, flush=True)
        quiet("iptables", "-w", "-P", "FORWARD", host_found["forward_policy"].split()[-1])
        quiet("sysctl", "-w", f"net.ipv4.ip_forward={host_found['ip_forward']}")

    report = {
        "experiment": "exp14_vertical_slice_2node_hardened",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "setup": "2-node loopback on single bare-metal host + real authenticated RustFS 1.0.7 S3 (zero S3 keys on compute nodes!) + real PostgreSQL 16 + real LVM (a volume group of its own per node, on a loop file) + Cloud Hypervisor v55.0",
        "provenance": {
            "host_uname": run_cmd(["uname", "-a"]).stdout.strip(),
            "host_kernel": kver,
            "host_label": args.host_label,
            "guest_kernel": {k: kernel[k] for k in ("version", "kernel_release", "vmlinuz_sha256", "apt_snapshot")},
            "cloud_hypervisor_version": run_cmd([str(SPIKE_DIR / "bin/cloud-hypervisor"), "--version"]).stdout.strip(),
            "lvm_version": run_cmd(["lvs", "--version"]).stdout.splitlines()[0].strip(),
            "volume_groups_gib": {vg: gib for vg, gib in GROUPS.values()},
            "s3_server_version": rustfs_ver,
            "compute_nodes_have_zero_s3_keys": True,
            "git_commit": args.git_commit,
            "master_key_0600_rejected": bad_key_check.returncode != 0,
            "harness_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "unattended_upgrade_timers_held_for_the_run": list(apt_held),
            "images": lab_images.record(),
        },
        "gates_requested": [f"14{gate}" for gate in GATES if gate in gates],
        "gates": {},
    }
    egress_forwarding_before = None

    try:
        for sub in ("node1", "node2"):
            lab_groups.make(GROUP_ROOT, *GROUPS[sub])
        run_cmd(["sysctl", "-w", "net.ipv4.ip_forward=0"])
        # Before any node runs: the host does not route for others. Turning forwarding on for
        # the egress interface alone, which is what a node does, would make it do so.
        egress_forwarding = Path(f"/proc/sys/net/ipv4/conf/{egress_if}/forwarding")
        # `ip_forward=0` resets the interfaces only when it was 1 before. On a host that keeps
        # it at 0, the node of a run that stopped half-way has left this one on.
        egress_forwarding.write_text("0")
        egress_forwarding_before = egress_forwarding.read_text().strip()
        assert egress_forwarding_before == "0"
        outside_before_node = outside_packet_forwarded()
        egress_forwarding.write_text("1")
        outside_with_bare_sysctl = outside_packet_forwarded()
        egress_forwarding.write_text("0")
        assert (outside_before_node, outside_with_bare_sysctl) == (False, True), (outside_before_node, outside_with_bare_sysctl)
        procs["control"] = spawn_control()
        n1_dir, n2_dir = STATE_ROOT / "node1", STATE_ROOT / "node2"
        used_token = enroll_node(control_cli, "node-1", n1_dir, 9101, 2221)
        enroll_node(control_cli, "node-2", n2_dir, 9102, 2222)
        # A join token works once: the same token with a new key is refused.
        reuse = run_cmd(join_cmd(used_token, STATE_ROOT / "reuse"), check=False)
        join_token_reuse_refused = reuse.returncode != 0 and "refused the join" in reuse.stderr
        assert join_token_reuse_refused, reuse.stderr
        used_token.unlink()
        p_n1, k_n1, c_n1 = spawn_node("node-1", 9101, 2221, 170, "node1")
        procs["node1"] = p_n1
        p_n2, k_n2, c_n2 = spawn_node("node-2", 9102, 2222, BASE2, "node2")
        procs["node2"] = p_n2
        procs["ssh1"] = spawn_ssh(2221, k_n1, c_n1, "node1")
        procs["ssh2"] = spawn_ssh(2222, k_n2, c_n2, "node2")
        api = "http://127.0.0.1:8080"

        def listed_nodes():
            return http_json("GET", f"{api}/v1/nodes")[1]["nodes"]

        def wait_online(nid, timeout=90):
            """Until Control lists the node online again: a node that was stopped for a while is
            `unreachable` until its first heartbeat after its start."""
            deadline = time.monotonic() + timeout
            while not any(n["id"] == nid and n["status"] == "online" for n in listed_nodes()):
                assert time.monotonic() < deadline, f"{nid} is not online again: {listed_nodes()}"
                time.sleep(0.5)

        # Each node takes its empty group and wipes all of it before it allocates from it.
        report["provenance"]["volume_groups_wiped_s"] = lab_groups.wait_wiped(listed_nodes, {"node-1": vg_of("node1"), "node-2": vg_of("node2")}, timeout=2 * 3600)

        st, ca = http_json("GET", "http://127.0.0.1:8080/v1/cluster/ssh-host-ca")
        assert st == 200 and "public_key" in ca, ca
        # Each node's host certificate names the host of the address it enrolled with, and an
        # operator key is given those addresses as known_hosts patterns.
        assert ca["ssh_hosts"] == ["[127.0.0.1]:2221", "[127.0.0.1]:2222"], ca
        known_hosts = STATE_ROOT / "known_hosts"
        known_hosts.write_text(f"@cert-authority {','.join(ca['ssh_hosts'])} {ca['public_key']}\n")

        client_key = STATE_ROOT / "id_client"
        run_cmd(["ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-f", str(client_key)])
        client_pub = Path(f"{client_key}.pub").read_text().strip()

        def ssh_base(port: int):
            return [
                "ssh", "-p", str(port),
                "-i", str(client_key),
                "-o", "StrictHostKeyChecking=yes",
                "-o", f"UserKnownHostsFile={known_hosts}",
                "-o", "BatchMode=yes",
                "-o", "IdentitiesOnly=yes",
            ]

        def gate_14k():
            print(">>> Gate 14K: capacity. A 90 GiB group filled with saved stopped disks: Start evicts the oldest, whose wiped disk the next one cannot read; cold and warm restart; an unsaved disk is kept and the Start refused; a Start waits for room being wiped; background eviction; idle auto-stop; disk limits under fio...", flush=True)
            C = "http://127.0.0.1:8080"
            MIB = 1024 * 1024
            SMALL_DISK_MIB, MEDIUM_DISK_MIB = 20 * 1024, 40 * 1024

            def k_wait(what, cond, secs):
                deadline = time.monotonic() + secs
                while time.monotonic() < deadline:
                    got = cond()
                    if got:
                        return got
                    time.sleep(0.5)
                raise AssertionError(f"14K: timed out waiting for {what}")

            def k_get(sid):
                return http_json("GET", f"{C}/v1/sandboxes/{sid}")[1]

            def k_create(name, size="small", **settings):
                st, created = http_json("POST", f"{C}/v1/sandboxes", {"name": name, "size": size, "idle_stop_secs": None, **settings})
                assert st == 201, created
                return created["id"]

            def k_start(sid, node, timeout=300):
                t0 = time.monotonic()
                st, body = http_json("POST", f"{C}/v1/sandboxes/{sid}/start", {"preferred_node_id": node}, timeout=timeout)
                return st, body, int((time.monotonic() - t0) * 1000)

            def k_stop(sid):
                """Stops and saves a Sandbox, and waits for the node's next report: from then on
                Control knows the stopped disk as the saved one. Returns the Stop's milliseconds."""
                t0 = time.monotonic()
                st, body = http_json("POST", f"{C}/v1/sandboxes/{sid}/stop", timeout=600)
                assert st == 200 and body["final_uploaded"] is True, body
                stop_ms = int((time.monotonic() - t0) * 1000)
                k_wait("the stopped Sandbox to show as warm", lambda: k_get(sid)["next_start"] == "warm", 30)
                return stop_ms

            def k_delete(sid):
                st, body = http_json("DELETE", f"{C}/v1/sandboxes/{sid}", timeout=300)
                assert st == 200, body

            def k_node(nid):
                return next(n for n in http_json("GET", f"{C}/v1/nodes")[1]["nodes"] if n["id"] == nid)

            def k_restart_control(**flags):
                procs["control"].terminate()
                procs["control"].wait(timeout=10)
                procs["control"] = spawn_control(**flags)

            # Final upload retries are on for this gate: part 4 waits for one to save a disk. The
            # background eviction is off until part 6 turns it on: parts 1 to 5 count on the
            # evictions their Starts ask for and no others.
            K_RETRY_SECS = 5
            k_restart_control(save_retry_base_secs=K_RETRY_SECS, disk_free_target_pct=0)
            online = [n["id"] for n in http_json("GET", f"{C}/v1/nodes")[1]["nodes"] if n["status"] == "online"]
            # The node with the large group that the idle and disk-limit parts run on.
            big = "node-2" if "node-2" in online else "node-1"
            assert big in online, online
            big_ssh_port = {"node-1": 2221, "node-2": 2222}[big]
            # The idle part runs five `small` there at once, as many as its group holds (`GROUPS`):
            # what earlier gates deleted is wiped first.
            lab_groups.wait_wiped(listed_nodes, {big: vg_of(big.replace("-", ""))}, timeout=3600)

            # ---- VM slots: each node reports its VM_SLOTS, and a node without a free one is refused
            # a Start before any work. A trigger holds `big` at 0 slots against its heartbeats. ----
            def k_sql(sql):
                return run_cmd(["runuser", "-u", "postgres", "--", "psql", "-d", "ortam_slice", "-v", "ON_ERROR_STOP=1", "-tAc", sql]).stdout.strip()

            reported_slots = dict(line.split("|") for line in k_sql("SELECT id, vm_slots FROM nodes ORDER BY id").splitlines())
            k_sql("CREATE OR REPLACE FUNCTION exp14_no_slots() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN NEW.vm_slots := 0; RETURN NEW; END $f$")
            try:
                k_sql(f"CREATE TRIGGER exp14_no_slots BEFORE UPDATE ON nodes FOR EACH ROW WHEN (NEW.id = '{big}') EXECUTE FUNCTION exp14_no_slots()")
                k_sql(f"UPDATE nodes SET vm_slots = 0 WHERE id = '{big}'")
                slot_sid = k_create("k-slots")
                slot_st, slot_body, slot_ms = k_start(slot_sid, big)
            finally:
                k_sql("DROP TRIGGER IF EXISTS exp14_no_slots ON nodes; DROP FUNCTION IF EXISTS exp14_no_slots()")
            k_wait("the next heartbeat to report the slots again", lambda: k_sql(f"SELECT vm_slots FROM nodes WHERE id = '{big}'") == str(VM_SLOTS), 60)
            slot_after = k_get(slot_sid)
            k_delete(slot_sid)
            slots = {
                "reported": reported_slots,
                "refused_status": slot_st,
                "refused_error": slot_body.get("error"),
                "refused_ms": slot_ms,
                "state_after": slot_after["state"],
                "passed": all(v == str(VM_SLOTS) for v in reported_slots.values())
                and len(reported_slots) >= 2
                and slot_st == 503
                and str(slot_body.get("error", "")).startswith("insufficient_vm_slots")
                and slot_after["state"] == "Stopped",
            }
            print("14K slots:", json.dumps(slots), flush=True)

            # ---- Idle auto-stop, started first: its minutes pass while the capacity parts run. ----
            IDLE_SECS = 60
            # The session and the command held open last longer than the capacity parts take.
            HELD_SECS = 4 * 3600
            idle_ids, idle_started = {}, {}
            for name in ("idle", "ssh", "exec", "work", "disk"):
                sid = k_create(f"k-{name}", idle_stop_secs=IDLE_SECS)
                st, _ = http_json("PUT", f"{C}/v1/sandboxes/{sid}/ssh-access", {"keys": [{"user_id": "alice", "public_key": client_pub}]})
                assert st == 200
                st, body, _ = k_start(sid, big)
                assert st == 200, body
                idle_ids[name], idle_started[name] = sid, time.monotonic()
            ssh_hold = subprocess.Popen(ssh_base(big_ssh_port) + [f"{idle_ids['ssh']}@127.0.0.1", f"sleep {HELD_SECS}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            st, held_exec = http_json("POST", f"{C}/v1/sandboxes/{idle_ids['exec']}/executions", {"argv": ["sleep", str(HELD_SECS)], "timeout_secs": HELD_SECS + 600})
            assert st == 202, held_exec
            # The fourth one works with nobody connected: a loop in a unit of its own, started
            # by a command that has ended.
            work_started, _ = run_exec_and_wait(idle_ids["work"], ["sudo", "systemd-run", "-q", "--unit", "work", "bash", "-c", "while :; do :; done"])
            assert work_started["exit_code"] == 0, work_started
            # The fifth works on its disk with little CPU and no network: 8 MiB written and read
            # back past the page cache every 5 s.
            disk_loop = "while :; do dd if=/dev/zero of=/home/developer/d bs=1M count=8 oflag=direct status=none; dd if=/home/developer/d of=/dev/null bs=1M iflag=direct status=none; sleep 5; done"
            disk_started, _ = run_exec_and_wait(idle_ids["disk"], ["sudo", "systemd-run", "-q", "--unit", "work", "bash", "-c", disk_loop])
            assert disk_started["exit_code"] == 0, disk_started
            idle_t0 = time.monotonic()
            stopped_at = {}

            def watch_idle():
                """Notes when each of the five is first seen Stopped. Control restarts meanwhile."""
                while len(stopped_at) < 5 and time.monotonic() - idle_t0 < HELD_SECS:
                    for name, sid in idle_ids.items():
                        try:
                            if name not in stopped_at and k_get(sid).get("state") == "Stopped":
                                stopped_at[name] = time.monotonic()
                        except OSError:
                            pass
                    time.sleep(1)

            # A daemon thread: a run that fails does not wait hours for it at exit.
            watching = concurrent.futures.Future()

            def watch():
                try:
                    watching.set_result(watch_idle())
                except BaseException as exc:
                    watching.set_exception(exc)

            threading.Thread(target=watch, daemon=True).start()

            # ---- A node of its own on the 90 GiB group of ADR 0025's gate, with one save lane.
            #      With its 4 GiB base image, a `small` Sandbox (20 GiB) that starts there needs
            #      41 GiB of free room (its disk, a lane as large, and 1 GiB): three stopped `small`
            #      disks leave less than that, and two leave less than a `medium` (81 GiB) needs.
            #      With two lanes a `medium` would need 121 GiB, more than the group.
            n3_vg, n3_dir, K_LANES = vg_of("node3"), STATE_ROOT / "node3", 1
            lab_groups.make(GROUP_ROOT, *GROUPS["node3"])
            enroll_node(control_cli, "node-3", n3_dir, 9103, 2223).unlink()
            procs["node3"], _, _ = spawn_node("node-3", 9103, 2223, BASE3, "node3", extra=("--lanes", str(K_LANES)))
            k_group_wiped_s = lab_groups.wait_wiped(listed_nodes, {"node-3": vg_of("node3")}, timeout=3600)
            k_wait("node-3 to hold the base image", lambda: (base["version"], base["sha256"]) in [(b["version"], b["sha256"]) for b in k_node("node-3")["bases"]], 300)

            def k_figures():
                """node-3's group from `vgs` and `lvs`, as the node counts it (ADR 0025, point 9)."""
                return lab_groups.figures(n3_vg, lab_groups.in_use(n3_dir), K_LANES)

            def k_disks():
                return {n for n in lab_groups.volumes(n3_vg) if lab_groups.kind(n) == "sbx"}

            def k_disk(sid):
                return lab_groups.disk(sid)

            def k_need(disk_mib):
                """What node-3's group must have free for a Start of a disk of `disk_mib`, by
                Control's and the node's rule, with what runs there now."""
                found = lab_groups.volumes(n3_vg)
                running = [found[k_disk(sid)][0] for sid in lab_groups.in_use(n3_dir)]
                return lab_groups.room_needed_mib(sum(running) + disk_mib, max(running + [disk_mib]), k_figures()["lane_mib"])

            def control_sees_group():
                """Waits until node-3 wipes nothing and a heartbeat reported its group as `vgs` and
                `lvs` show it."""
                def same():
                    host, shown = k_figures(), k_node("node-3")
                    return host["wipe_debt_mib"] == 0 and (shown["free_disk_mib"], shown["wipe_debt_mib"]) == (host["free_disk_mib"], 0)
                k_wait("node-3's report of its group", same, 900)

            def k_start_cleared(sid, node="node-3"):
                """A Start that may need room that is being wiped: it is answered `200`, or `503`
                `space_being_cleared` once the node has waited for the wipes long enough; then it
                is asked again once they are done. Returns `(status, body, ms, first answer)`."""
                st, body, ms = k_start(sid, node, timeout=600)
                first = [st, str(body.get("error", ""))[:200]]
                if st == 503 and first[1].startswith("space_being_cleared"):
                    control_sees_group()
                    st, body, again_ms = k_start(sid, node, timeout=600)
                    ms += again_ms
                return st, body, ms, first

            def k_sha(sid, path):
                return guest_sh(sid, f"sha256sum {path} | cut -d' ' -f1", timeout_secs=300).strip()

            def segments(name):
                """`[(physical volume, first extent, last extent)]` of a volume of node-3's group."""
                out = run_cmd(["lvs", "--noheadings", "--segments", "--separator", "|", "-o", "lv_name,seg_pe_ranges", n3_vg]).stdout
                found = []
                for line in out.splitlines():
                    lv, ranges = line.strip().split("|")
                    for one in ranges.split() if lv == name else ():
                        pv, span = one.rsplit(":", 1)
                        first, last = span.split("-")
                        found.append((pv, int(first), int(last)))
                return found

            def overlap_mib(a, b):
                return lab_groups.EXTENT_MIB * sum(
                    max(0, min(a_last, b_last) - max(a_first, b_first) + 1)
                    for a_pv, a_first, a_last in a for b_pv, b_first, b_last in b if a_pv == b_pv)

            # 64 random bytes, written over the free space of one Sandbox's disk; once that disk
            # is evicted, the next disk made over its extents must not hold them anywhere.
            PATTERN = secrets.token_bytes(64)

            def write_pattern(sid):
                """Fills the guest's filesystem with `PATTERN` but for 512 MiB, beside a 64 MiB
                `marker.bin` of random bytes. Returns the marker's SHA-256."""
                script = (
                    "set -e; cd /home/developer; dd if=/dev/urandom of=marker.bin bs=1M count=64 status=none\n"
                    f"python3 -c 'import os, shutil; p = bytes.fromhex(\"{PATTERN.hex()}\") * 16384; f = open(\"pattern.bin\", \"wb\"); "
                    "[f.write(p) for _ in range(shutil.disk_usage(\".\").free // len(p) - 512)]; f.flush(); os.fsync(f.fileno())'\n"
                    "sync; sha256sum marker.bin | cut -d' ' -f1\n"
                )
                return guest_sh(sid, script, timeout_secs=1800).strip()

            def pattern_hits(sid):
                """Reads all of the guest's disk, the device of its root filesystem, from inside the
                guest. Returns `(4 MiB pieces holding PATTERN, bytes read)`."""
                script = (
                    "cat > /tmp/search.py <<'PY'\n"
                    "import sys\n"
                    "pattern, hits, total, tail = bytes.fromhex(sys.argv[2]), 0, 0, b''\n"
                    "with open(sys.argv[1], 'rb', buffering=0) as disk:\n"
                    "    while piece := disk.read(4 << 20):\n"
                    "        total += len(piece)\n"
                    "        hits += pattern in tail + piece\n"
                    "        tail = piece[-(len(pattern) - 1):]\n"
                    "print(hits, total)\n"
                    "PY\n"
                    'src=$(findmnt -no SOURCE /); parent=$(lsblk -no PKNAME "$src" | head -1)\n'
                    f'sudo python3 /tmp/search.py "/dev/${{parent:-${{src#/dev/}}}}" {PATTERN.hex()}\n'
                )
                hits, total = guest_sh(sid, script, timeout_secs=1800).split()
                return int(hits), int(total)

            # 1. The group is filled with saved stopped Sandboxes until a `small` no longer fits by
            #    Control's rule. The last one lies next to the group's free extents and fills its
            #    disk with PATTERN; the others are started and stopped again after it, so it is the
            #    one stopped longest ago.
            fill, fill_log, pattern_sid = [], [], None
            while k_figures()["free_disk_mib"] >= k_need(SMALL_DISK_MIB):
                assert len(fill) < 8, fill_log
                last = k_figures()["free_disk_mib"] - SMALL_DISK_MIB < k_need(SMALL_DISK_MIB)
                sid = k_create(f"k-fill-{len(fill)}")
                control_sees_group()
                st, body, start_ms = k_start(sid, "node-3")
                assert st == 200, body
                t0 = time.monotonic()
                if last:
                    pattern_sid, sha = sid, write_pattern(sid)
                else:
                    sha = guest_sh(sid, "dd if=/dev/urandom of=/home/developer/marker.bin bs=1M count=1536 oflag=direct status=none && sha256sum /home/developer/marker.bin | cut -d' ' -f1", timeout_secs=600).strip()
                write_s = time.monotonic() - t0
                assert len(sha) == 64, sha
                stop_ms = k_stop(sid)
                fill.append((sid, sha))
                fill_log.append({"pattern": last, "start_ms": start_ms, "write_and_hash_s": round(write_s, 1), "stop_ms": stop_ms, "free_disk_mib_after": k_figures()["free_disk_mib"]})
            fill_ids = [sid for sid, _ in fill]
            assert pattern_sid == fill_ids[-1], fill_log
            # The search finds the pattern where it is: on the disk before it is evicted. Before
            # the others are started and stopped again, so that this one stays the oldest.
            st, body, _ = k_start(pattern_sid, "node-3")
            assert st == 200 and body["restored_from_s3"] is False, body
            pattern_seen_before, _ = pattern_hits(pattern_sid)
            k_stop(pattern_sid)
            for sid in fill_ids[:-1]:
                st, body, _ = k_start(sid, "node-3")
                assert st == 200 and body["restored_from_s3"] is False, body
                k_stop(sid)
            pattern_extents = segments(k_disk(pattern_sid))
            control_sees_group()
            free_before, need_before = k_figures()["free_disk_mib"], k_need(SMALL_DISK_MIB)
            all_cached_before = all(k_disk(sid) in k_disks() for sid in fill_ids)
            warm_before = [k_get(sid)["next_start"] for sid in fill_ids]

            # 2. The next Start lacks room: the Sandbox stopped longest ago, the one with the
            #    pattern, is evicted, and only it; the Start succeeds, at once or after `503` while
            #    its room is wiped. The new disk lies over the evicted one's extents, and nowhere
            #    in it is the pattern.
            newcomer = k_create("k-newcomer")
            st, started_new, newcomer_start_ms, newcomer_first = k_start_cleared(newcomer)
            assert st == 200, started_new
            disks_after = k_disks()
            evicted = [sid for sid in fill_ids if k_disk(sid) not in disks_after]
            evicted_views = [k_get(sid) for sid in evicted]
            kept_views = [k_get(sid) for sid in fill_ids if sid not in evicted]
            newcomer_overlap_mib = overlap_mib(segments(k_disk(newcomer)), pattern_extents)
            hits, read_bytes = pattern_hits(newcomer)
            evict_ok = (
                len(fill) >= 2
                and free_before < need_before
                and all_cached_before
                and warm_before == ["warm"] * len(fill)
                and newcomer_first[0] in (200, 503)
                and evicted == [pattern_sid]
                and all(v["state"] == "Stopped" and v["save_status"] == "current" and v["next_start"] == "cold" for v in evicted_views)
                and all(v["next_start"] == "warm" for v in kept_views)
            )
            # The base image fills the first 4 GiB of both disks: the new one lies over at least
            #    8 GiB of the evicted one more than that, where the pattern was.
            pattern_ok = pattern_seen_before > 0 and newcomer_overlap_mib >= 12 * 1024 and hits == 0 and read_bytes == SMALL_DISK_MIB * MIB
            print("14K evict on start:", json.dumps({"fill": fill_log, "free_before_mib": free_before, "need_mib": need_before, "evicted": len(evicted), "first_answer": newcomer_first, "start_ms": newcomer_start_ms, "ok": evict_ok}), flush=True)
            print("14K evicted disk's pattern:", json.dumps({"pieces_with_the_pattern_before": pattern_seen_before, "overlap_mib": newcomer_overlap_mib, "pieces_with_the_pattern": hits, "bytes_read": read_bytes, "ok": pattern_ok}), flush=True)

            # 3. The evicted Sandbox starts cold from object storage with the same bytes, then warm from its local disk.
            k_stop(newcomer)
            control_sees_group()
            first, first_sha = pattern_sid, fill[-1][1]
            st, cold, cold_ms, cold_first = k_start_cleared(first)
            assert st == 200, cold
            cold_sha = k_sha(first, "/home/developer/marker.bin")
            k_stop(first)
            control_sees_group()
            st, warm, warm_ms = k_start(first, "node-3")
            assert st == 200, warm
            warm_sha = k_sha(first, "/home/developer/marker.bin")
            #    A Start the node refuses before any VM exists leaves the saved disk as it is:
            #    the node's copy of the base image is recorded under a wrong hash, the Start is
            #    refused, the record is put right, and the next Start is warm again.
            k_stop(first)
            control_sees_group()
            n3_base = f"{n3_vg}/base_{base['version']}"
            run_cmd(["lvchange", "--deltag", f"ortam.sha256={base['sha256']}", "--addtag", "ortam.sha256=" + "0" * 64, n3_base])
            st_refused_warm, refused_warm, _ = k_start(first, "node-3")
            run_cmd(["lvchange", "--deltag", "ortam.sha256=" + "0" * 64, "--addtag", f"ortam.sha256={base['sha256']}", n3_base])
            k_wait("the kept disk to show as warm", lambda: k_get(first)["next_start"] == "warm", 30)
            control_sees_group()
            st, warm_again, _ = k_start(first, "node-3")
            assert st == 200, warm_again
            restart_ok = (
                cold["restored_from_s3"] is True
                and cold_first[0] in (200, 503)
                and cold_sha == first_sha
                and warm["restored_from_s3"] is False
                and warm_sha == first_sha
                and warm["node_id"] == "node-3"
                and st_refused_warm != 200
                and "was verified as SHA-256" in json.dumps(refused_warm)
                and warm_again["restored_from_s3"] is False
                and k_sha(first, "/home/developer/marker.bin") == first_sha
            )
            print("14K cold then warm:", json.dumps({"cold_ms": cold_ms, "cold_first_answer": cold_first, "cold_restore_ms": cold["restore_ms"], "cold_boot_ms": cold["boot_ms"], "warm_ms": warm_ms, "warm_boot_ms": warm["boot_ms"], "refused_start": st_refused_warm, "warm_after_refused_start": warm_again["restored_from_s3"] is False, "ok": restart_ok}), flush=True)

            # 4. A disk whose save failed is never evicted. Left on the node are `first` and
            #    `tiny`, a `small` saved stopped Sandbox. Storage goes down, the Stop of `first`
            #    cannot upload, and a `medium` Start is refused: it would fit only if both disks
            #    went, so `tiny` is not evicted for nothing.
            for sid in fill_ids[:-1] + [newcomer]:
                k_delete(sid)
            k_wait("the deleted Sandboxes' disks to be gone", lambda: k_disks() == {k_disk(first)}, 120)
            k_stop(first)
            control_sees_group()
            tiny = k_create("k-tiny")
            st, body, _ = k_start(tiny, "node-3")
            assert st == 200, body
            k_stop(tiny)
            control_sees_group()
            st, body, _ = k_start(first, "node-3")
            assert st == 200 and body["restored_from_s3"] is False and k_disk(tiny) in k_disks(), body
            #    The pattern has done its part (step 2) and leaves the filesystem nearly full: it goes.
            outage_sha = guest_sh(first, "rm /home/developer/pattern.bin && dd if=/dev/urandom of=/home/developer/outage.bin bs=1M count=1024 oflag=direct status=none && sha256sum /home/developer/outage.bin | cut -d' ' -f1", timeout_secs=900).strip()
            assert len(outage_sha) == 64, outage_sha
            procs["rustfs"].terminate()
            procs["rustfs"].wait(timeout=20)
            st, failed_stop = http_json("POST", f"{C}/v1/sandboxes/{first}/stop", timeout=600)
            unsaved = k_get(first)
            control_sees_group()
            free_with_unsaved, medium_need = k_figures()["free_disk_mib"], k_need(MEDIUM_DISK_MIB)
            wanted = k_create("k-wanted", size="medium", disk_gib=MEDIUM_DISK_MIB // 1024)
            st_refused, refused, _ = k_start(wanted, "node-3")
            unsaved_after = k_get(first)
            unsaved_disk_kept = k_disk(first) in k_disks()
            saved_disk_not_evicted_in_vain = k_disk(tiny) in k_disks() and k_get(tiny)["next_start"] == "warm"
            unsaved_ok = (
                st == 200
                and failed_stop["final_uploaded"] is False
                and unsaved["state"] == "Stopped"
                and unsaved["save_status"] == "failed"
                and unsaved["local_ahead_of_s3"] is True
                and unsaved["next_start"] == "warm"
                # Without `tiny` the `medium` still does not fit; without both it would.
                and free_with_unsaved + SMALL_DISK_MIB < medium_need <= free_with_unsaved + 2 * SMALL_DISK_MIB
                and st_refused == 507
                and "insufficient_disk_capacity" in refused.get("error", "")
                and unsaved_disk_kept
                and saved_disk_not_evicted_in_vain
                and unsaved_after["save_status"] == "failed"
                and k_get(wanted)["state"] == "Stopped"
            )
            #    Storage is back: the retry saves the stopped disk with no request from outside.
            #    Now it is a cache like any other, and the same Start evicts both and succeeds.
            procs["rustfs"] = spawn_rustfs(STATE_ROOT, 9000, s3_ak, s3_sk)
            k_wait("the retry to save the stopped disk", lambda: k_get(first)["save_status"] == "current" and not k_get(first)["local_ahead_of_s3"], K_RETRY_SECS * 64 + 120)
            k_wait("the saved disk to show as warm", lambda: k_get(first)["next_start"] == "warm", 30)
            st_now, started_wanted, _, wanted_first = k_start_cleared(wanted)
            evicted_once_saved = st_now == 200 and wanted_first[0] in (200, 503) and not any(k_disk(sid) in k_disks() for sid in (first, tiny))
            #    What the retry saved is everything: a cold start has both files.
            k_stop(wanted)
            control_sees_group()
            st, recovered, _ = k_start(first, "node-3")
            assert st == 200, recovered
            recovered_ok = (
                recovered["restored_from_s3"] is True
                and k_sha(first, "/home/developer/outage.bin") == outage_sha
                and k_sha(first, "/home/developer/marker.bin") == first_sha
            )
            unsaved_ok = unsaved_ok and evicted_once_saved and recovered_ok
            print("14K unsaved disk:", json.dumps({"free_with_unsaved_mib": free_with_unsaved, "medium_needs_mib": medium_need, "refused": [st_refused, refused.get("error", "")[:160]], "evicted_once_saved": evicted_once_saved, "first_answer_once_saved": wanted_first, "recovered": recovered_ok, "ok": unsaved_ok}), flush=True)

            # 5. A Start whose room is still being wiped. `wanted` is deleted beside the saved
            #    stopped `first`: what is free and what is being wiped are room enough, what is
            #    free alone is not. The Start waits for the wipe and succeeds, or is answered `503`
            #    `space_being_cleared`; never `507`, and `first` is not evicted for it.
            k_stop(first)
            control_sees_group()
            k_delete(wanted)
            k_wait("Control to count the deleted disk as being wiped", lambda: k_node("node-3")["wipe_debt_mib"] >= MEDIUM_DISK_MIB, 60)
            seen_while_wiping = {k: k_node("node-3")[k] for k in ("free_disk_mib", "wipe_debt_mib")}
            while_wiping = k_create("k-while-wiping")
            need_while_wiping = k_need(SMALL_DISK_MIB)
            st_wiping, body_wiping, wiping_ms = k_start(while_wiping, "node-3", timeout=600)
            first_kept_while_wiping = k_disk(first) in k_disks() and k_get(first)["next_start"] == "warm"
            st_after_wipe, _, _, _ = k_start_cleared(while_wiping) if st_wiping != 200 else (200, None, 0, None)
            wiping_ok = (
                seen_while_wiping["free_disk_mib"] < need_while_wiping <= seen_while_wiping["free_disk_mib"] + seen_while_wiping["wipe_debt_mib"]
                and (st_wiping == 200 or (st_wiping == 503 and str(body_wiping.get("error", "")).startswith("space_being_cleared")))
                and first_kept_while_wiping
                and st_after_wipe == 200
                and k_disk(first) in k_disks()
            )
            print("14K start while wiping:", json.dumps({"seen": seen_while_wiping, "need_mib": need_while_wiping, "status": st_wiping, "error": str(body_wiping.get("error", ""))[:160], "ms": wiping_ms, "ok": wiping_ok}), flush=True)

            # 6. Background eviction, with no Start asking. Two saved stopped Sandboxes are on
            #    the node: `older`, then `newer`. With a free-space target between what the group
            #    has and what it has without `older`, Control evicts `older` and stops there.
            for sid in (first, while_wiping):
                k_delete(sid)
            k_wait("the deleted Sandboxes' disks to be gone", lambda: not k_disks(), 120)
            older, newer = k_create("k-older"), k_create("k-newer")
            for sid in (older, newer):
                control_sees_group()
                st, body, _ = k_start(sid, "node-3")
                assert st == 200, body
                k_stop(sid)
            control_sees_group()
            k_total, free_low_before = k_figures()["total_disk_mib"], k_figures()["free_disk_mib"]
            # With nothing running Control keeps `1 GiB + target % of the group` free
            # (`low_water_want_mib`); room for a `large` it cannot make here.
            nothing_running = lab_groups.room_needed_mib(0, 0, k_figures()["lane_mib"])
            target_pct = math.ceil((free_low_before + SMALL_DISK_MIB // 2 - nothing_running) * 100 / k_total)
            low_want = nothing_running + k_total * target_pct // 100
            assert free_low_before < low_want <= free_low_before + SMALL_DISK_MIB, (free_low_before, low_want)
            k_restart_control(save_retry_base_secs=K_RETRY_SECS, disk_free_target_pct=target_pct)
            t0 = time.monotonic()
            k_wait("the background eviction", lambda: k_disk(older) not in k_disks(), 90)
            low_water_s = round(time.monotonic() - t0, 1)
            time.sleep(45)  # two more passes of the loop
            control_sees_group()
            free_low_after = k_figures()["free_disk_mib"]
            newer_kept = k_disk(newer) in k_disks()
            k_restart_control(save_retry_base_secs=K_RETRY_SECS, disk_free_target_pct=0)
            low_water_ok = (
                free_low_before < low_want <= free_low_after
                and newer_kept
                and k_get(older)["next_start"] == "cold"
                and k_get(newer)["next_start"] == "warm"
            )
            print("14K low water:", json.dumps({"target_pct": target_pct, "want_free_mib": low_want, "free_before_mib": free_low_before, "free_after_mib": free_low_after, "evicted_after_s": low_water_s, "newer_kept": newer_kept, "ok": low_water_ok}), flush=True)
            k_delete(older)
            k_delete(newer)

            # ---- Idle auto-stop: the idle Sandbox stopped on its own; the four in use did not. ----
            #      The idle time counts from the last minute in which the VM did something, and
            #      booting is something: the minute after the Start is not known to the node,
            #      and the one after that still holds the end of the boot.
            # What the disk worker's VM costs in CPU, read on the host: under the CPU limit, so only
            # its disk keeps it running.
            disk_unit = run_cmd(["bash", "-c", f"systemctl list-units --plain --no-legend 'ortam-vm-*-{idle_ids['disk'].replace('-', '')[:12]}.service' | awk '{{print $1}}'"]).stdout.strip()
            disk_cgroup = run_cmd(["systemctl", "show", "--property=ControlGroup", "--value", disk_unit]).stdout.strip() if disk_unit else ""

            def disk_cpu():
                try:
                    return int(dict(line.split() for line in Path(f"/sys/fs/cgroup{disk_cgroup}/cpu.stat").read_text().splitlines())["usage_usec"])
                except (OSError, KeyError, ValueError):
                    return None  # the VM is gone: stopped although it worked

            cpu_before = disk_cpu() if disk_cgroup else None
            time.sleep(60)
            cpu_after = disk_cpu() if cpu_before is not None else None
            disk_worker_cpu_ms_per_min = (cpu_after - cpu_before) // 1000 if cpu_after is not None else 10**9
            k_wait("the idle Sandbox to stop", lambda: "idle" in stopped_at, max(1, IDLE_SECS * 4 - (time.monotonic() - idle_t0)))
            in_use_for_s = round(time.monotonic() - idle_t0, 1)
            idle_view = k_get(idle_ids["idle"])
            ssh_view, exec_view, work_view = k_get(idle_ids["ssh"]), k_get(idle_ids["exec"]), k_get(idle_ids["work"])
            disk_view = k_get(idle_ids["disk"])
            idle_after_s = round(stopped_at["idle"] - idle_started["idle"], 1)
            first_ok = (
                IDLE_SECS + 50 <= idle_after_s <= IDLE_SECS + 130
                and work_view["state"] == "Running"
                and work_view["ssh_connected"] is False
                and disk_view["state"] == "Running"
                and disk_worker_cpu_ms_per_min < 3000
                and idle_view["state"] == "Stopped"
                and idle_view["stop_reason"] == "idle"
                and idle_view["save_status"] == "current"
                and in_use_for_s > IDLE_SECS + 30
                and ssh_view["state"] == "Running"
                and ssh_view["ssh_connected"] is True
                and exec_view["state"] == "Running"
                and set(stopped_at) == {"idle"}
                and ssh_hold.poll() is None
            )
            #    The session ends and the command is cancelled: an idle time later both are stopped.
            ssh_hold.terminate()
            ssh_hold.wait(timeout=10)
            http_json("POST", f"{C}/v1/executions/{held_exec['id']}/cancel")
            released_at = time.monotonic()
            k_wait("the Sandboxes that were in use to stop", lambda: {"ssh", "exec"} <= set(stopped_at), IDLE_SECS * 2 + 30)
            after_release_s = {name: round(stopped_at[name] - released_at, 1) for name in ("ssh", "exec")}
            #    The two that work are still running, long after the others stopped. Their loops
            #    are ended (by a command, which is use for a moment); an idle time after their
            #    last busy minute they stop too.
            working_for_s = round(time.monotonic() - idle_started["work"], 1)
            still_working = all(k_get(idle_ids[name])["state"] == "Running" and name not in stopped_at for name in ("work", "disk"))
            for name in ("work", "disk"):
                run_exec_and_wait(idle_ids[name], ["sudo", "systemctl", "stop", "work"])
            work_ended_at = time.monotonic()
            k_wait("the Sandboxes whose work ended to stop", lambda: {"work", "disk"} <= set(stopped_at), IDLE_SECS * 3 + 30)
            work_stopped_after_s = [round(stopped_at[name] - work_ended_at, 1) for name in ("work", "disk")]
            watching.result(timeout=30)
            #    An idle-stopped Sandbox wakes like any other.
            woken, woken_out = run_exec_and_wait(idle_ids["idle"], ["/bin/echo", "AWAKE"])
            idle_ok = (
                first_ok
                and all(IDLE_SECS - 5 <= s <= IDLE_SECS + 40 for s in after_release_s.values())
                and all(k_get(idle_ids[name])["stop_reason"] == "idle" for name in ("ssh", "exec", "work", "disk"))
                and still_working
                and all(IDLE_SECS <= s <= IDLE_SECS + 130 for s in work_stopped_after_s)
                and woken_out == "AWAKE\n"
                and k_get(idle_ids["idle"])["state"] == "Running"
            )
            print("14K idle:", json.dumps({"idle_stop_secs": IDLE_SECS, "idle_stopped_after_s": idle_after_s, "in_use_still_running_after_s": in_use_for_s, "stopped_after_release_s": after_release_s, "working_with_nobody_connected_still_running_after_s": working_for_s, "disk_worker_cpu_ms_per_min": disk_worker_cpu_ms_per_min, "stopped_after_its_work_ended_s": work_stopped_after_s, "ok": idle_ok}), flush=True)
            for sid in idle_ids.values():
                k_delete(sid)
            # The disk limits are measured with nothing being wiped on the node, and their
            # Starts need the room.
            lab_groups.wait_wiped(listed_nodes, {big: vg_of(big.replace("-", ""))}, timeout=3600)

            # ---- Disk limits, measured with fio inside guests on the large group. ----
            def fio(sid, job, runtime):
                out = guest_sh(sid, f"cd /home/developer && fio --output-format=json --time_based --runtime={runtime} --direct=1 --ioengine=libaio {job}", timeout_secs=runtime + 120)
                parsed = json.loads(out[out.index("{"):])["jobs"][0]
                read, write = parsed["read"], parsed["write"]
                side = write if write["io_bytes"] else read
                return {
                    "mib_per_s": round((read["bw_bytes"] + write["bw_bytes"]) / MIB, 1),
                    "iops": round(read["iops"] + write["iops"]),
                    "lat_ms_p50": round(side["clat_ns"]["percentile"]["50.000000"] / 1e6, 2),
                    "lat_ms_p99": round(side["clat_ns"]["percentile"]["99.000000"] / 1e6, 2),
                }

            SEQ_WRITE = "--name=seqw --filename=noisy.bin --size=2G --bs=1M --rw=write --iodepth=16"
            SEQ_READ = "--name=seqr --filename=noisy.bin --size=2G --bs=1M --rw=read --iodepth=16"
            RAND_READ = "--name=randr --filename=noisy.bin --size=2G --bs=4k --rw=randread --iodepth=64"
            RAND_WRITE = "--name=randw --filename=noisy.bin --size=2G --bs=4k --rw=randwrite --iodepth=64"
            NOISE = "--name=noise --filename=noisy.bin --size=2G --bs=64k --rw=randrw --iodepth=64"
            # The neighbour: 200 small synchronous-style writes a second, one at a time.
            NEIGHBOUR = "--name=nb --filename=nb.bin --size=256M --bs=4k --rw=randwrite --iodepth=1 --rate_iops=200"

            noisy, neighbour = k_create("k-noisy"), k_create("k-neighbour")
            first_boot_ms = {"with_limit": [], "without_limit": []}
            for sid in (noisy, neighbour):
                st, body, _ = k_start(sid, big)
                assert st == 200, body
                first_boot_ms["with_limit"].append(body["boot_ms"])
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                installs = list(pool.map(lambda sid: guest_sh(sid, "sudo apt-get update -qq >/dev/null 2>&1; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fio >/dev/null 2>&1; fio --version", timeout_secs=600), (noisy, neighbour)))
            assert all(v.startswith("fio-") for v in installs), installs
            guest_sh(neighbour, "dd if=/dev/zero of=/home/developer/nb.bin bs=1M count=256 oflag=direct status=none", timeout_secs=120)

            def neighbour_under_noise(runtime=20):
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    noise = pool.submit(fio, noisy, NOISE, runtime + 6)
                    time.sleep(3)
                    seen = fio(neighbour, NEIGHBOUR, runtime)
                    return seen, noise.result()

            def restart_big_node(*extra):
                key = "node1" if big == "node-1" else "node2"
                procs[key].terminate()
                procs[key].wait(timeout=10)
                port, tap = {"node-1": (9101, BASE1), "node-2": (9102, BASE2)}[big]
                procs[key], _, _ = spawn_node(big, port, big_ssh_port, tap, key, extra=extra)

            def fresh_start():
                """Stops and starts both, so that in either phase every block they write is
                written for the first time since the last save, and the VMs get their disks
                anew. Returns the two warm Starts' milliseconds."""
                took = []
                for sid in (noisy, neighbour):
                    k_stop(sid)
                    st, body, start_ms = k_start(sid, big)
                    assert st == 200 and body["restored_from_s3"] is False, body
                    took.append(start_ms)
                return took

            warm_start_ms_with_limit = fresh_start()
            limited = {
                "seq_write": fio(noisy, SEQ_WRITE, 15),
                "seq_read": fio(noisy, SEQ_READ, 15),
                "rand_read_4k": fio(noisy, RAND_READ, 15),
                "rand_write_4k": fio(noisy, RAND_WRITE, 15),
                "neighbour_alone": fio(neighbour, NEIGHBOUR, 15),
            }
            # The burst: after a few quiet seconds, how much one second of writing gets through.
            time.sleep(4)
            limited["seq_write_first_second_after_quiet"] = fio(noisy, SEQ_WRITE, 1)
            limited["neighbour_under_noise"], limited["noise"] = neighbour_under_noise()
            # The same two Sandboxes without the limit: the node runs with both limits off.
            restart_big_node("--disk-mib-per-sec", "0", "--disk-iops", "0")
            warm_start_ms_without_limit = fresh_start()
            # A first boot grows the filesystem to the disk's size: the same without the limit.
            for n in range(2):
                fresh = k_create(f"k-first-boot-{n}")
                st, body, _ = k_start(fresh, big)
                assert st == 200, body
                first_boot_ms["without_limit"].append(body["boot_ms"])
                k_delete(fresh)
            unlimited = {
                "seq_write": fio(noisy, SEQ_WRITE, 10),
                "rand_read_4k": fio(noisy, RAND_READ, 10),
                "neighbour_alone": fio(neighbour, NEIGHBOUR, 15),
            }
            unlimited["neighbour_under_noise"], unlimited["noise"] = neighbour_under_noise()
            restart_big_node()
            for sid in (noisy, neighbour):
                k_delete(sid)
            within = lambda got, limit: 0.8 * limit <= got <= 1.1 * limit
            limits_ok = (
                within(limited["seq_write"]["mib_per_s"], 150)
                and within(limited["seq_read"]["mib_per_s"], 150)
                and within(limited["rand_read_4k"]["iops"], 3000)
                and within(limited["rand_write_4k"]["iops"], 3000)
                and limited["noise"]["mib_per_s"] <= 1.1 * 150
                and limited["noise"]["iops"] <= 1.1 * 3000
                and unlimited["seq_write"]["mib_per_s"] > 2 * 150
                and unlimited["rand_read_4k"]["iops"] > 2 * 3000
                # The burst: after quiet seconds one second of writing gets more than the rate
                # through, and no more than twice the rate.
                and 1.2 * 150 <= limited["seq_write_first_second_after_quiet"]["mib_per_s"] <= 2.1 * 150
                # What the limit is for: the neighbour of a noisy Sandbox.
                and limited["neighbour_under_noise"]["lat_ms_p99"] < unlimited["neighbour_under_noise"]["lat_ms_p99"]
            )
            print("14K disk limits:", json.dumps({"limited": limited, "unlimited": unlimited, "ok": limits_ok}), flush=True)

            # The gate's node leaves: its Sandboxes are deleted, its group is removed in `finally`.
            procs["node3"].terminate()
            procs["node3"].wait(timeout=10)
            del procs["node3"]
            k_restart_control()
            report["gates"]["14k_capacity"] = {
                "group": {"vg": n3_vg, "gib": GROUPS["node3"][1], "lanes": K_LANES, "on": "loop file", "wiped_after_s": k_group_wiped_s},
                "evict_on_start": {
                    "fill": fill_log,
                    "free_disk_mib_before_start": free_before,
                    "small_start_needs_mib": need_before,
                    "stopped_sandboxes": len(fill),
                    "evicted_oldest_first": len(evicted),
                    "first_answer": newcomer_first,
                    "start_ms_including_eviction": newcomer_start_ms,
                    "passed": evict_ok,
                },
                "evicted_disk_not_readable_by_the_next": {
                    "next_disk_over_the_evicted_extents_mib": newcomer_overlap_mib,
                    "pieces_of_4_mib_with_the_pattern": hits,
                    "bytes_read_in_the_guest": read_bytes,
                    "passed": pattern_ok,
                },
                "evicted_sandbox_restart": {
                    "cold_first_answer": cold_first,
                    "cold_start_ms": cold_ms,
                    "cold_restore_ms": cold["restore_ms"],
                    "cold_boot_ms": cold["boot_ms"],
                    "cold_sha256_matches": cold_sha == first_sha,
                    "warm_start_ms": warm_ms,
                    "warm_boot_ms": warm["boot_ms"],
                    "warm_restored_from_s3": warm["restored_from_s3"],
                    "warm_sha256_matches": warm_sha == first_sha,
                    "start_refused_before_boot": st_refused_warm,
                    "warm_again_after_refused_start": warm_again["restored_from_s3"] is False,
                    "passed": restart_ok,
                },
                "unsaved_disk": {
                    "free_disk_mib": free_with_unsaved,
                    "medium_start_needs_mib": medium_need,
                    "start_refused": [st_refused, refused.get("error")],
                    "disk_kept_while_unsaved": unsaved_disk_kept,
                    "small_saved_disk_not_evicted_in_vain": saved_disk_not_evicted_in_vain,
                    "evicted_once_the_retry_saved_it": evicted_once_saved,
                    "first_answer_once_saved": wanted_first,
                    "cold_start_has_everything": recovered_ok,
                    "passed": unsaved_ok,
                },
                "start_while_room_is_wiped": {
                    "control_saw": seen_while_wiping,
                    "small_start_needs_mib": need_while_wiping,
                    "answer": [st_wiping, body_wiping.get("error")],
                    "ms": wiping_ms,
                    "saved_disk_beside_it_kept": first_kept_while_wiping,
                    "started_once_wiped": st_after_wipe == 200,
                    "passed": wiping_ok,
                },
                "background_low_water": {
                    "free_target_pct": target_pct,
                    "want_free_mib": low_want,
                    "free_mib_before": free_low_before,
                    "free_mib_after": free_low_after,
                    "least_recently_used_disk_evicted_after_s": low_water_s,
                    "other_saved_disk_kept": newer_kept,
                    "passed": low_water_ok,
                },
                "idle_auto_stop": {
                    "idle_stop_secs": IDLE_SECS,
                    "idle_stopped_after_s": idle_after_s,
                    "with_ssh_session_and_with_running_command_still_running_after_s": in_use_for_s,
                    "stopped_after_session_closed_and_command_cancelled_s": after_release_s,
                    "working_with_nobody_connected_still_running_after_s": working_for_s, "disk_worker_cpu_ms_per_min": disk_worker_cpu_ms_per_min,
                    "stopped_after_its_work_ended_s": work_stopped_after_s,
                    "stop_reason": idle_view["stop_reason"],
                    "woken_by_execute": woken_out == "AWAKE\n",
                    "passed": idle_ok,
                },
                "disk_limits": {
                    "node": big,
                    "limit": {"mib_per_s": 150, "iops": 3000},
                    "warm_start_ms": {"with_limit": warm_start_ms_with_limit, "without_limit": warm_start_ms_without_limit},
                    "first_boot_ms": first_boot_ms,
                    "limited": limited,
                    "unlimited": unlimited,
                    "passed": limits_ok,
                },
                "vm_slots": slots,
                "passed": evict_ok and pattern_ok and restart_ok and unsaved_ok and wiping_ok and low_water_ok and idle_ok and limits_ok and slots["passed"],
            }
            print("14K:", json.dumps(report["gates"]["14k_capacity"]), flush=True)

        def gate_14l():
            print(">>> Gate 14L: revocation and cancel report facts, credentials in the guest, ortam-ssh waits for its certificate, listings, signature errors...", flush=True)
            import glob
            import struct
            import urllib.parse

            api = "http://127.0.0.1:8080"
            st, sbx = http_json("POST", f"{api}/v1/sandboxes", {"name": "slice-facts", "size": "small"})
            assert st == 201, sbx
            sid = sbx["id"]
            url = f"{api}/v1/sandboxes/{sid}"
            grant = {"keys": [{"user_id": "alice", "public_key": client_pub}]}
            st, _ = http_json("PUT", f"{url}/ssh-access", grant)
            assert st == 200
            st, started = http_json("POST", f"{url}/start", {"preferred_node_id": "node-1"}, timeout=300)
            assert st == 200 and started["node_id"] == "node-1", started

            def sh(script, timeout_secs=60):
                return guest_sh(sid, script, timeout_secs=timeout_secs)

            # --- the guest's own protocol, over the VM's vsock socket on the host ---
            def vsock_path():
                found = glob.glob(str(n1_dir / "runs" / sid.replace("-", "")[:12] / "vsock.e*.sock"))
                assert found, "14L: no vsock socket for the Sandbox on node-1"
                return max(found, key=os.path.getmtime)

            def guest_call(req, until_exit=False, timeout=30):
                # Frames: payload length (u32 BE), kind (u8), stream id (u32 BE), payload.
                conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                conn.settimeout(timeout)
                conn.connect(vsock_path())
                conn.sendall(b"CONNECT 500\n")
                line = b""
                while not line.endswith(b"\n"):
                    line += conn.recv(1)
                assert line.startswith(b"OK "), line

                def read_exact(n):
                    data = b""
                    while len(data) < n:
                        chunk = conn.recv(n - len(data))
                        assert chunk, "14L: the guest closed the connection"
                        data += chunk
                    return data

                payload = json.dumps(req).encode()
                conn.sendall(struct.pack(">IBI", len(payload), 1, 1) + payload)
                first, out = None, b""
                try:
                    while True:
                        length, kind, _stream = struct.unpack(">IBI", read_exact(9))
                        body = read_exact(length)
                        if kind == 3:
                            out += body
                        if kind != 1:
                            continue
                        reply = json.loads(body)
                        first = first or reply
                        if not until_exit or reply.get("ev") in ("stream_exit", "error"):
                            return first, reply, out.decode("utf-8", "replace")
                finally:
                    conn.close()

            def root_sh(script, timeout_ms=30000):
                req = {"op": "exec_start", "exec_id": f"gate14l-{time.monotonic_ns()}", "argv": ["/bin/bash", "-c", script],
                       "cwd": "/", "env": {}, "as_root": True, "timeout_ms": timeout_ms}
                _, last, out = guest_call(req, until_exit=True, timeout=timeout_ms / 1000 + 10)
                return last, out

            def marked(marker):
                # The bracket keeps the counting command from counting itself.
                return int(sh(f"pgrep -f 'slee[p] {marker}' | wc -l").strip())

            def escaped(marker):
                # Processes named exactly `sleep` with that argument that lead a session of
                # their own: the one `setsid` started, not the shell whose command names it.
                return int(sh(f"ps -eo pid=,sid=,args= | awk '$1 == $2 && $3 == \"sleep\" && $4 == \"{marker}\"' | wc -l").strip())

            def open_session(marker):
                # The marked sleep runs in a session of its own (`setsid`), so killing the SSH
                # channel's process group does not reach it; only the cgroup does. The second
                # sleep keeps the channel open.
                command = f"setsid sleep {marker} & sleep 600"
                proc = subprocess.Popen(ssh_base(2221) + [f"{sid}@127.0.0.1", command], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline and escaped(marker) < 1:
                    time.sleep(0.2)
                assert escaped(marker) == 1, f"14L: the SSH session with sleep {marker} did not start"
                return proc

            def revoke(proc):
                t0 = time.monotonic()
                st, answer = http_json("PUT", f"{url}/ssh-access", {"keys": []})
                answered_ms = int((time.monotonic() - t0) * 1000)
                assert st == 200, answer
                try:
                    # Five seconds from the request, not from its answer.
                    proc.wait(timeout=max(0.1, 5.0 - (time.monotonic() - t0)))
                    client_cut_ms = int((time.monotonic() - t0) * 1000)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    client_cut_ms = None
                return answer, answered_ms, client_cut_ms

            # 1. Revocation of a key with a session open.
            session = open_session(31401)
            answer, answered_ms, client_cut_ms = revoke(session)
            left = escaped(31401)
            revoke_plain = {
                "revocation_delivered": answer.get("revocation_delivered"),
                "processes_ended": answer.get("processes_ended"),
                "answered_ms": answered_ms,
                "client_cut_off_ms": client_cut_ms,
                "session_processes_left": left,
            }
            revoke_plain["passed"] = (
                answer.get("revocation_delivered") is True and answer.get("processes_ended") is True
                and client_cut_ms is not None and client_cut_ms < 5000 and answered_ms < 5000 and left == 0
            )
            print("14L revoke:", json.dumps(revoke_plain), flush=True)

            # 2. The same, with the session's `cgroup.kill` made ineffective by root in the
            #    guest: a write to it goes to /dev/null, so the processes live on.
            st, _ = http_json("PUT", f"{url}/ssh-access", grant)
            assert st == 200
            session = open_session(31402)
            try:
                hidden, hide_out = root_sh("n=0; for d in /sys/fs/cgroup/ortam-ssh/conn-*; do mount --bind /dev/null $d/cgroup.kill && n=$((n+1)); done; echo $n")
                answer, answered_ms, client_cut_ms = revoke(session)
                left = escaped(31402)
            finally:
                root_sh("for d in /sys/fs/cgroup/ortam-ssh/conn-*; do umount $d/cgroup.kill; done; pkill -f 'slee[p] 31402'; true")
                if session.poll() is None:
                    session.kill()
            revoke_resisted = {
                "kill_files_hidden": hide_out.strip(),
                "revocation_delivered": answer.get("revocation_delivered"),
                "processes_ended": answer.get("processes_ended"),
                "answered_ms": answered_ms,
                "client_cut_off_ms": client_cut_ms,
                "session_processes_left": left,
            }
            revoke_resisted["passed"] = (
                hide_out.strip() not in ("", "0") and hidden.get("exit_code") == 0
                and answer.get("revocation_delivered") is True and answer.get("processes_ended") is False
                and client_cut_ms is not None and client_cut_ms < 5000 and answered_ms < 5000 and left == 1
            )
            print("14L revoke resisted:", json.dumps(revoke_resisted), flush=True)

            # 2b. How long a cgroup takes to empty after `cgroup.kill`, measured in the guest:
            #     the time the guest's bounded wait (one second) has to cover.
            def empty_after_kill_us(processes):
                script = (
                    "cg=/sys/fs/cgroup/ortam-exec/gate14l-kill-$$; mkdir $cg || exit 1\n"
                    f"for i in $(seq {processes}); do (echo $BASHPID > $cg/cgroup.procs; exec sleep 600) & done\n"
                    f"while [ $(wc -l < $cg/cgroup.procs) -lt {processes} ]; do sleep 0.05; done\n"
                    "t0=$(date +%s%N); echo 1 > $cg/cgroup.kill\n"
                    "while ! grep -q 'populated 0' $cg/cgroup.events; do :; done\n"
                    "t1=$(date +%s%N); wait 2>/dev/null; rmdir $cg; echo $(( (t1 - t0) / 1000 ))\n"
                )
                last, out = root_sh(script, timeout_ms=60000)
                assert last.get("exit_code") == 0 and out.strip().isdigit(), (last, out)
                return int(out.strip())

            empty_us = {str(n): [empty_after_kill_us(n) for _ in range(5)] for n in (1, 50, 500)}
            slowest_us = max(max(times) for times in empty_us.values())
            kill_timing = {"cgroup_empty_after_kill_us": empty_us, "slowest_us": slowest_us, "guest_wait_us": 1_000_000}
            kill_timing["passed"] = slowest_us < 1_000_000
            print("14L cgroup.kill timing:", json.dumps(kill_timing), flush=True)

            # 3. Cancel: running, ended, and just ending.
            st, running = http_json("POST", f"{url}/executions", {"argv": ["/bin/bash", "-c", "sleep 31403"]})
            assert st == 202, running
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and marked(31403) < 1:
                time.sleep(0.2)
            st_running, cancelled = http_json("POST", f"{api}/v1/executions/{running['id']}/cancel")
            left_running = marked(31403)
            ended_info, _ = run_exec_and_wait(sid, ["/bin/true"])
            st_ended, cancel_ended = http_json("POST", f"{api}/v1/executions/{ended_info['id']}/cancel")
            guest_ended, _, _ = guest_call({"op": "exec_cancel", "exec_id": ended_info["id"]})
            racing = []
            for _ in range(30):
                st, quick = http_json("POST", f"{url}/executions", {"argv": ["/bin/true"]})
                assert st == 202, quick
                racing.append(http_json("POST", f"{api}/v1/executions/{quick['id']}/cancel")[0])
            cancel = {
                "running": {"status": st_running, "outcome": cancelled.get("outcome"), "processes_left": left_running},
                "ended": {"status": st_ended, "outcome": cancel_ended.get("outcome"), "guest_answer": guest_ended},
                "racing_statuses": sorted(set(racing)),
            }
            cancel["passed"] = (
                st_running == 200 and cancelled.get("outcome") == "cancelled" and left_running == 0
                and st_ended == 200 and cancel_ended.get("outcome") == "exited"
                and guest_ended.get("ev") == "ok"
                and all(status < 500 for status in racing)
            )
            print("14L cancel:", json.dumps(cancel), flush=True)

            # 4. Credentials, delivered and withdrawn over the guest's protocol.
            secret = f"gate14l-{os.urandom(8).hex()}"
            delivered, _, _ = guest_call({"op": "cred_deliver", "client": "gate14l", "files": {"auth.json": secret, "nested/token": secret}})
            _, cred_stat = root_sh("stat -f -c %T /run/ortam/gate14l; stat -c '%u:%g %a' /run/ortam/gate14l /run/ortam/gate14l/nested /run/ortam/gate14l/auth.json /run/ortam/gate14l/nested/token")
            read_as_developer = sh("cat /run/ortam/gate14l/auth.json /run/ortam/gate14l/nested/token")
            withdrawn, _, _ = guest_call({"op": "cred_withdraw", "client": "gate14l"})
            withdrawn_again, _, _ = guest_call({"op": "cred_withdraw", "client": "gate14l"})
            _, after_withdraw = root_sh("test -e /run/ortam/gate14l && echo there || echo gone")
            credentials = {
                "deliver": delivered,
                "filesystem_owner_mode": cred_stat.split(),
                "developer_reads_them": read_as_developer == secret * 2,
                "withdraw": withdrawn,
                "withdraw_again": withdrawn_again,
                "after_withdraw": after_withdraw.strip(),
            }
            credentials["passed"] = (
                delivered.get("ev") == "ok"
                and cred_stat.split() == ["tmpfs", "1000:1000", "700", "1000:1000", "700", "1000:1000", "600", "1000:1000", "600"]
                and read_as_developer == secret * 2
                and withdrawn.get("ev") == "ok" and withdrawn_again.get("ev") == "ok"
                and after_withdraw.strip() == "gone"
            )
            print("14L credentials:", json.dumps(credentials), flush=True)

            # 5. A second ortam-ssh with node-1's host key and a certificate path of its own.
            ssh_dir = STATE_ROOT / "gate14l-ssh"
            shutil.rmtree(ssh_dir, ignore_errors=True)
            ssh_dir.mkdir()
            cert_path = ssh_dir / "host-cert.pub"
            second_admin_socket = ssh_admin_socket("gate14l")
            second_admin_socket.unlink(missing_ok=True)
            second_log = ssh_dir / "ssh.log"

            def start_ssh():
                return lab_units.Unit(
                    "ssh-gate14l",
                    [BIN_DIR / "ortam-ssh", "--listen", "127.0.0.1:2229",
                     "--node-socket", ssh_dir / "node.sock", "--admin-socket", second_admin_socket,
                     "--host-key-path", k_n1, "--host-cert-path", cert_path],
                    "ortam-ssh.service",
                    second_log,
                )

            def port_open():
                try:
                    socket.create_connection(("127.0.0.1", 2229), timeout=0.5).close()
                    return True
                except OSError:
                    return False

            waiting = start_ssh()
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and not second_admin_socket.exists():
                time.sleep(0.1)
            admin_socket_first = second_admin_socket.exists()
            closed_while_waiting = True
            until = time.monotonic() + 3
            while time.monotonic() < until:
                closed_while_waiting = closed_while_waiting and not port_open() and waiting.poll() is None
                time.sleep(0.2)
            staged = ssh_dir / "cert.tmp"
            shutil.copyfile(c_n1, staged)
            os.rename(staged, cert_path)
            t_cert = time.monotonic()
            while time.monotonic() < t_cert + 10 and not port_open():
                time.sleep(0.1)
            served_after_ms = int((time.monotonic() - t_cert) * 1000) if port_open() else None
            waiting.terminate()
            waiting.wait(timeout=5)
            cert_path.write_text("not a certificate\n")
            second_admin_socket.unlink(missing_ok=True)
            second_log.write_text("")
            refusing = start_ssh()
            try:
                refused_code = refusing.wait(timeout=10)
            except subprocess.TimeoutExpired:
                refusing.kill()
                refused_code = None
            refused_said = second_log.read_text(errors="replace")[-400:]
            certificate = {
                "admin_socket_served_while_waiting": admin_socket_first,
                "no_connection_while_waiting": closed_while_waiting,
                "served_after_certificate_ms": served_after_ms,
                "exit_code_for_a_file_that_is_no_certificate": refused_code,
                "it_said": refused_said.strip().splitlines()[-1:] if refused_said.strip() else [],
            }
            certificate["passed"] = (
                admin_socket_first and closed_while_waiting and served_after_ms is not None
                and refused_code not in (None, 0) and "is not an SSH certificate" in refused_said
            )
            print("14L certificate:", json.dumps(certificate), flush=True)

            # 6. Two Live Snapshots in a row; the first has 40 MiB of new data to store, so
            #    the listing below has several objects to page through.
            sh("dd if=/dev/urandom of=/home/developer/gate14l.bin bs=1M count=40 status=none && sync")
            st_a, snap_a = http_json("POST", f"{url}/snapshots", timeout=600)
            st_b, snap_b = http_json("POST", f"{url}/snapshots", timeout=600)
            snapshots = {"first": st_a, "second": st_b}
            snapshots["passed"] = st_a in (200, 201) and st_b in (200, 201)
            print("14L snapshots:", json.dumps(snapshots), flush=True)

            # 7. Paged listings as the store really answers them, read raw.
            from botocore.auth import SigV4Auth
            from botocore.awsrequest import AWSRequest
            from botocore.credentials import Credentials

            def list_page(token):
                query = "list-type=2&max-keys=2&prefix=packs%2F" + (f"&continuation-token={urllib.parse.quote(token, safe='')}" if token else "")
                request = AWSRequest(method="GET", url=f"http://127.0.0.1:9000/ortam-slice?{query}",
                                     headers={"x-amz-content-sha256": hashlib.sha256(b"").hexdigest()})
                SigV4Auth(Credentials(s3_ak, s3_sk), "s3", "us-east-1").add_auth(request)
                with urllib.request.urlopen(urllib.request.Request(request.url, headers=dict(request.headers)), timeout=30) as resp:
                    return resp.read().decode()

            pages, keys, token, bad_pages, seen_tokens, reached_the_end = 0, 0, None, [], set(), False
            while pages < 500:
                xml = list_page(token)
                pages += 1
                entries = re.findall(r"<Contents>(.*?)</Contents>", xml, re.S)
                keys += len(entries)
                truncated = re.findall(r"<IsTruncated>\s*(true|false)\s*</IsTruncated>", xml)
                more = re.search(r"<NextContinuationToken>(.*?)</NextContinuationToken>", xml, re.S)
                token = more.group(1).strip() if more else ""
                # A page must say whether it is the last, name a key in every entry, and, when
                # it is not the last, give a token that was not given before.
                if len(truncated) != 1 or any("<Key>" not in entry for entry in entries) or (
                    truncated == ["true"] and (not token or token in seen_tokens)
                ):
                    bad_pages.append(xml[:300])
                    break
                if truncated == ["false"]:
                    reached_the_end = True
                    break
                seen_tokens.add(token)
            listing = {"pages": pages, "keys": keys, "reached_the_last_page": reached_the_end, "bad_pages": bad_pages}
            listing["passed"] = reached_the_end and pages >= 2 and keys >= 3 and not bad_pages
            print("14L listing:", json.dumps(listing), flush=True)

            # 8. A presigned link with an altered signature, through the storage client.
            # Built from this checkout every time: a binary left by an earlier run would test
            # an older storage client.
            probe = BIN_DIR / "examples/exp15_s3_probe"
            # The harness runs under sudo, whose PATH does not have root's toolchain.
            cargo = shutil.which("cargo") or "/root/.cargo/bin/cargo"
            built = subprocess.run(
                [cargo, "build", "--release", "--locked", "-p", "ortam-storage", "--example", "exp15_s3_probe"],
                cwd=SLICE_DIR, capture_output=True, text=True, timeout=1800,
            )
            assert built.returncode == 0, built.stderr[-2000:]
            probed = subprocess.run(
                [str(probe), "signature-error", "ortam-slice"], cwd=SLICE_DIR, capture_output=True, text=True, timeout=120,
                env={**os.environ, "CTRL_ENDPOINT": "http://127.0.0.1:9000", "CTRL_REGION": "us-east-1", "CTRL_ACCESS_KEY": s3_ak, "CTRL_SECRET_KEY": s3_sk},
            )
            assert probed.returncode == 0, probed.stderr
            signature_error = json.loads(probed.stdout.strip().splitlines()[-1])
            print("14L signature error:", json.dumps(signature_error), flush=True)

            for snap in (snap_a, snap_b):
                if isinstance(snap, dict) and snap.get("id"):
                    http_json("DELETE", f"{api}/v1/snapshots/{snap['id']}")
            http_json("DELETE", url)
            http_json("POST", f"{api}/v1/gc/run")
            parts = {
                "revoke": revoke_plain,
                "revoke_resisted": revoke_resisted,
                "cgroup_kill_timing": kill_timing,
                "cancel": cancel,
                "credentials": credentials,
                "ssh_host_certificate": certificate,
                "snapshots_in_a_row": snapshots,
                "paged_listing": listing,
                "signature_error": signature_error,
            }
            report["gates"]["14l_reported_facts"] = {**parts, "passed": all(part["passed"] for part in parts.values())}
            print("14L:", json.dumps(report["gates"]["14l_reported_facts"]), flush=True)

        def gate_14m():
            print(">>> Gate 14M: host privileges. Each VM is jailed and capped, ortam-ssh and ortam-control run without privilege, the node refuses KSM...", flush=True)
            import grp
            import pwd

            # node-1 runs as much here as its group holds (`GROUPS`): what earlier gates deleted
            # is wiped first, so that no Start waits for it.
            lab_groups.wait_wiped(listed_nodes, {"node-1": vg_of("node1")}, timeout=3600)

            api = "http://127.0.0.1:8080"
            MIB = 1024 * 1024

            def running(name, size):
                st, sbx = http_json("POST", f"{api}/v1/sandboxes", {"name": name, "size": size})
                assert st == 201, sbx
                st, started = http_json("POST", f"{api}/v1/sandboxes/{sbx['id']}/start", {"preferred_node_id": "node-1"}, timeout=300)
                assert st == 200 and started["node_id"] == "node-1", started
                return sbx["id"]

            def vm(sid):
                """The node's record of a running VM, with what systemd and the kernel say about it."""
                rec = json.loads((n1_dir / "vms" / f"{sid}.json").read_text())
                shown = run_cmd(["systemctl", "show", rec["unit_name"], "-p", "MainPID", "-p", "ControlGroup", "-p", "Slice",
                                 "-p", "MemoryMax", "-p", "MemorySwapMax", "-p", "CPUQuotaPerSecUSec", "-p", "CPUWeight",
                                 "-p", "TasksMax", "-p", "OOMPolicy"]).stdout
                show = dict(line.split("=", 1) for line in shown.splitlines())
                status = dict((k, v.strip()) for k, v in (line.split(":", 1) for line in Path(f"/proc/{show['MainPID']}/status").read_text().splitlines()))
                return {**rec, "pid": int(show["MainPID"]), "show": show, "status": status,
                        "lv": f"/dev/{vg_of('node1')}/{lab_groups.disk(sid)}", "run_dir": str(Path(rec["api_socket"]).parent),
                        "cgroup": Path("/sys/fs/cgroup") / show["ControlGroup"].lstrip("/")}

            def answers(text):
                return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)

            def in_unit(settings, script):
                """Runs `script` in a new unit with `settings`, and returns what it printed."""
                done = subprocess.run(
                    ["systemd-run", "--wait", "--pipe", "--collect", "--quiet", *[f"--property={s}" for s in settings], "--", "/bin/sh", "-c", script],
                    capture_output=True, text=True, timeout=120)
                return done.stdout

            def jail_of(v):
                """The settings of a VM's unit as the node gave them to systemd, plus read-only
                tools to look around with: the jail itself holds no program but Cloud Hypervisor."""
                unit_text = Path(f"/run/systemd/transient/{v['unit_name']}").read_text()
                service = unit_text.split("[Service]", 1)[1]
                settings = [line for line in service.splitlines() if "=" in line and not line.startswith(("ExecStart", "#"))]
                return settings + ["BindReadOnlyPaths=/usr /bin /lib /lib64 /sbin"]

            def as_uid(uid, gid, script):
                """Runs `script` as a user with no capability and no jail: what file ownership alone allows."""
                done = subprocess.run(
                    ["setpriv", f"--reuid={uid}", f"--regid={gid}", "--clear-groups", "--inh-caps=-all", "--bounding-set=-all", "--", "/bin/sh", "-c", script],
                    capture_output=True, text=True, timeout=60)
                return done.stdout

            def can(name, command):
                return f'echo "{name}=$({command} >/dev/null 2>&1 && echo yes || echo no)"\n'

            a, b = running("jail-a", "medium"), running("jail-b", "small")
            va, vb = vm(a), vm(b)
            kvm_gid = grp.getgrnam("kvm").gr_gid
            identity = n1_dir / "identity" / "identity.pem"
            # Any disk of the host that is not a Sandbox's (and not a loop device).
            host_disk = "/dev/" + run_cmd(["lsblk", "-dn", "-e", "7", "-o", "NAME"]).stdout.split()[0]
            # The node's group: its physical volumes, its probe volume and its save lanes, if any
            # is made yet. No VM opens any of them.
            group_devices = {f"physical_volume_{n}": pv for n, pv in enumerate(lab_groups.physical_volumes(vg_of("node1")))}
            group_devices |= {name: f"/dev/{vg_of('node1')}/{name}" for name in lab_groups.volumes(vg_of("node1")) if lab_groups.kind(name) in ("probe", "lane")}
            WRITE_PROBES = ("/", "/tmp", "/dev", "/var/tmp", "/run", "/dev/shm", "/dev/mqueue", str(n1_dir))

            # ---- 1. What the VM process is ----
            def process(v):
                s = v["status"]
                taps = sorted({line.split()[-1] for fd in Path(f"/proc/{v['pid']}/fdinfo").iterdir() for line in fd.read_text().splitlines() if line.startswith("iff:")})
                return {
                    "uid": s["Uid"].split(), "gid": s["Gid"].split(), "groups": s["Groups"].split(),
                    "caps": {c: s[c] for c in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")},
                    "no_new_privs": s["NoNewPrivs"], "seccomp": s["Seccomp"],
                    "own_network_namespace": os.readlink(f"/proc/{v['pid']}/ns/net") != os.readlink("/proc/1/ns/net"),
                    "own_mount_namespace": os.readlink(f"/proc/{v['pid']}/ns/mnt") != os.readlink("/proc/1/ns/mnt"),
                    "interfaces_held": taps,
                    "slice": v["show"]["Slice"],
                }

            def process_ok(v, p):
                return (
                    p["uid"] == [str(70000 + v["tap_idx"])] * 4 and v["uid"] == 70000 + v["tap_idx"] and int(p["uid"][0]) != 0
                    and p["gid"] == [str(kvm_gid)] * 4 and p["groups"] == [str(kvm_gid)]
                    and all(int(value, 16) == 0 for value in p["caps"].values())
                    and p["no_new_privs"] == "1" and p["seccomp"] == "2"
                    and p["own_network_namespace"] and p["own_mount_namespace"]
                    and p["interfaces_held"] == [v["tap_name"]] and p["slice"] == "ortam-vm.slice"
                )

            pa, pb = process(va), process(vb)
            processes = {"a": pa, "b": pb, "different_users": pa["uid"] != pb["uid"]}
            processes["passed"] = process_ok(va, pa) and process_ok(vb, pb) and processes["different_users"]
            print("14M processes:", json.dumps(processes), flush=True)

            # ---- 2. What a VM's user can do inside the jail, and what file ownership alone
            #         leaves it outside one. A's user looks at B, the node and Control. ----
            abstract = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            abstract.bind("\0ortam-gate14m")
            abstract.listen(4)
            connect_abstract = "python3 -c \"import socket; socket.socket(socket.AF_UNIX).connect('\\0ortam-gate14m')\""
            connect_b_api = f"python3 -c \"import socket; socket.socket(socket.AF_UNIX).connect('{vb['api_socket']}')\""
            look = (
                'echo "uid=$(id -u)"\n'
                'echo "cap_eff=$(grep CapEff /proc/self/status | cut -f2)"\n'
                + can("reads_own_disk", f"head -c 512 {va['lv']}")
                + can("reads_other_disk", f"head -c 512 {vb['lv']}")
                + can("reads_any_other_device", f"head -c 512 {host_disk}")
                + "".join(can(f"reads_group_{name}", f"head -c 512 {path}") for name, path in group_devices.items())
                + can("reads_node_identity", f"cat {identity}")
                + can("reads_master_key", f"cat {master_key_file}")
                + can("lists_node_state", f"ls {n1_dir}/journals")
                + can("lists_other_run_dir", f"ls {vb['run_dir']}")
                + can("connects_other_api_socket", connect_b_api)
                + can("writes_own_run_dir", f"touch {va['run_dir']}/probe && rm {va['run_dir']}/probe")
                + "".join(can(f"writes_{d.strip('/').replace('/', '_') or 'root'}", f"touch {d}/ortam-jail-probe") for d in WRITE_PROBES)
                + can("creates_interface", "ip link add jailprobe0 type dummy")
                + can("opens_tun", "head -c 0 /dev/net/tun")
                + can("opens_inet_socket", "python3 -c 'import socket; socket.socket(socket.AF_INET)'")
                + can("connects_host_abstract_socket", connect_abstract)
            )
            fill = (
                f'echo "files_it_can_add_to_its_run_dir=$(i=0; while touch {va["run_dir"]}/fill$i 2>/dev/null; do i=$((i+1)); done; echo $i)"\n'
                + can("writes_a_megabyte_to_its_run_dir", f"head -c 1048576 /dev/zero > {va['run_dir']}/big")
            )
            inside = answers(in_unit(jail_of(va), look + fill + 'echo "interfaces=$(ip -o link | wc -l)"\necho "root_holds=$(ls / | tr "\\n" " ")"\necho "dev_holds=$(ls /dev | tr "\\n" " ")"\n'))
            for left in Path(va["run_dir"]).glob("fill*"):
                left.unlink()
            Path(va["run_dir"], "big").unlink(missing_ok=True)
            # The top of the jail: tools for these probes, the kernel's own file systems, and
            # the first directory of each path that is bound into it.
            jail_top = {"bin", "sbin", "lib", "lib64", "usr", "dev", "proc", "sys", "run"} | {
                Path(p).parts[1] for p in (va["run_dir"], str(SPIKE_DIR), os.path.realpath(SPIKE_DIR / "bin/cloud-hypervisor"))}
            outside = answers(as_uid(va["uid"], kvm_gid, look))
            as_root = answers(subprocess.run(["/bin/sh", "-c", look], capture_output=True, text=True).stdout)
            run_cmd(["ip", "link", "del", "jailprobe0"], check=False)
            for d in WRITE_PROBES:
                Path(d, "ortam-jail-probe").unlink(missing_ok=True)
            abstract.close()
            allowed_inside = {"reads_own_disk", "writes_own_run_dir"}
            # Ownership alone already keeps the VM's user from everything of Ortam's but its
            # disk; not even its run directory can be reached from outside the jail, below the
            # node's own directories. What ownership leaves open is what any user of the host
            # may do; the jail closes that too.
            open_to_any_user = {"writes_tmp", "writes_var_tmp", "writes_dev_shm", "writes_dev_mqueue", "opens_tun", "opens_inet_socket", "connects_host_abstract_socket"}
            probes = [k for k in as_root if k not in ("uid", "cap_eff")]
            run_dirs_mount = [line.split() for line in Path("/proc/mounts").read_text().splitlines() if line.split()[1] == str(n1_dir / "runs")]
            jail = {
                "run_directories_are_on": run_dirs_mount,
                "inside_the_jail": inside,
                "as_the_vm_user_without_the_jail": outside,
                "as_root_every_probe_works": as_root,
            }
            jail["passed"] = (
                inside.get("uid") == str(va["uid"]) and int(inside.get("cap_eff", "1"), 16) == 0
                and all(inside.get(k) == ("yes" if k in allowed_inside else "no") for k in probes)
                # Not even a list of interfaces: the jail has no netlink socket to ask with.
                and inside.get("interfaces") == "0"
                and set(inside.get("root_holds", "").split()) <= jail_top
                # Its run directory holds the VM's two sockets and their lock file; the user
                # may have 16 files in all and 64 KiB.
                and inside.get("files_it_can_add_to_its_run_dir", "").isdigit() and int(inside["files_it_can_add_to_its_run_dir"]) <= 12
                and inside.get("writes_a_megabyte_to_its_run_dir") == "no"
                and len(run_dirs_mount) == 1 and run_dirs_mount[0][2] == "tmpfs"
                and all(outside.get(k) == ("yes" if k in {"reads_own_disk"} | open_to_any_user else "no") for k in probes)
                and all(as_root.get(k) == "yes" for k in probes)
                and set(inside.get("dev_holds", "").split()) >= {"kvm", "null", "urandom"} and Path(host_disk).name not in inside.get("dev_holds", "").split()
            )
            print("14M jail:", json.dumps(jail), flush=True)

            # ---- 3. ortam-ssh: its user in its unit, and its user alone ----
            ssh_uid = pwd.getpwnam(lab_units.SSH_USER).pw_uid
            ssh_gid = grp.getgrnam(lab_units.SSH_USER).gr_gid
            ssh_pid = procs["ssh1"].pid
            ssh_status = dict((k, v.strip()) for k, v in (line.split(":", 1) for line in Path(f"/proc/{ssh_pid}/status").read_text().splitlines()))
            node_socket = n1_dir / "node.sock"
            admin_socket = ssh_admin_socket("node1")
            ask_node = (
                "python3 -c \"import socket; s=socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect('%s'); "
                "s.sendall(b'{\\\"start_sandbox\\\":{}}\\n'); print(s.recv(200).decode().strip() or 'closed without an answer')\"" % node_socket
            )
            revoke_as_self = (
                "python3 -c \"import socket; s=socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect('%s'); "
                "s.sendall(b'GET /active HTTP/1.1\\r\\nHost: local\\r\\n\\r\\n'); print(s.recv(200).decode().strip() or 'closed without an answer')\"" % admin_socket
            )
            ssh_look = (
                'echo "uid=$(id -u)"\n'
                + can("reads_own_host_key", f"cat {k_n1}")
                + can("reads_node_identity", f"cat {identity}")
                + can("reads_master_key", f"cat {master_key_file}")
                + can("lists_node_state", f"ls {n1_dir}/journals")
                + can("reads_a_sandbox_disk", f"head -c 512 {va['lv']}")
                + can("lists_a_run_dir", f"ls {va['run_dir']}")
                + can("connects_a_vm_vsock_socket", f"python3 -c \"import socket; socket.socket(socket.AF_UNIX).connect('{va['vsock_socket']}')\"")
                + can("connects_a_vm_api_socket", f"python3 -c \"import socket; socket.socket(socket.AF_UNIX).connect('{va['api_socket']}')\"")
                + can("calls_the_node_rpc_listener", "curl -sk --max-time 5 https://127.0.0.1:9101/health")
                + f'echo "node_socket_says=$({ask_node} 2>&1 | tail -1)"\n'
                + f'echo "own_admin_socket_says=$({revoke_as_self} 2>&1 | tail -1)"\n'
            )
            ssh_inside = answers(in_unit(lab_units.unit_settings("ortam-ssh.service"), ssh_look))
            ssh_outside = answers(as_uid(ssh_uid, ssh_gid, ssh_look))
            # A connection the other side drops without an answer.
            dropped = lambda said: "closed without an answer" in said or "Connection reset by peer" in said
            # Somebody who is neither root nor ortam-ssh: refused by the socket file's mode, and,
            # with the mode opened for the moment, by the node's look at who is calling.
            nobody = pwd.getpwnam("nobody")
            by_mode = answers(as_uid(nobody.pw_uid, nobody.pw_gid, f'echo "node_socket_says=$({ask_node} 2>&1 | tail -1)"\n'))
            os.chmod(node_socket, 0o666)
            try:
                by_peer_check = answers(as_uid(nobody.pw_uid, nobody.pw_gid, f'echo "node_socket_says=$({ask_node} 2>&1 | tail -1)"\n'))
            finally:
                os.chmod(node_socket, 0o660)
            root_asks_admin = subprocess.run(["curl", "-s", "--max-time", "5", "--unix-socket", str(admin_socket), "http://local/active"], capture_output=True, text=True).stdout
            node_socket_stat = os.stat(node_socket)
            ssh_user = {
                "process": {"uid": ssh_status["Uid"].split(), "cap_eff": ssh_status["CapEff"], "cap_bnd": ssh_status["CapBnd"], "no_new_privs": ssh_status["NoNewPrivs"], "seccomp": ssh_status["Seccomp"]},
                "in_its_unit": ssh_inside,
                "as_its_user_without_the_unit": ssh_outside,
                "node_socket": {"owner": [node_socket_stat.st_uid, node_socket_stat.st_gid], "mode": oct(node_socket_stat.st_mode & 0o777)},
                "nobody_at_the_node_socket": by_mode,
                "nobody_with_the_socket_mode_opened": by_peer_check,
                "root_at_the_admin_socket": root_asks_admin,
            }
            denied = ("reads_node_identity", "reads_master_key", "lists_node_state", "reads_a_sandbox_disk", "lists_a_run_dir",
                      "connects_a_vm_vsock_socket", "connects_a_vm_api_socket", "calls_the_node_rpc_listener")
            ssh_user["passed"] = (
                ssh_status["Uid"].split() == [str(ssh_uid)] * 4 and ssh_uid != 0
                and int(ssh_status["CapEff"], 16) == 0 and int(ssh_status["CapBnd"], 16) == 0 and ssh_status["NoNewPrivs"] == "1" and ssh_status["Seccomp"] == "2"
                and all(look_at.get("uid") == str(ssh_uid) and look_at.get("reads_own_host_key") == "yes" and all(look_at.get(k) == "no" for k in denied)
                        and look_at.get("node_socket_says", "").startswith('{"error":"not a request')
                        and dropped(look_at.get("own_admin_socket_says", ""))
                        for look_at in (ssh_inside, ssh_outside))
                and (node_socket_stat.st_uid, node_socket_stat.st_gid, node_socket_stat.st_mode & 0o777) == (0, ssh_gid, 0o660)
                and "Permission denied" in by_mode.get("node_socket_says", "")
                and dropped(by_peer_check.get("node_socket_says", ""))
                and root_asks_admin.startswith('{"connected_sandboxes"')
            )
            print("14M ortam-ssh:", json.dumps(ssh_user), flush=True)

            # ---- 4. Memory: what a VM's unit uses with the guest's RAM in full use, and
            #         that a unit over its limit dies alone ----
            c = running("jail-c", "large")
            vc = vm(c)
            # The fill keeps all but 96 MiB of the guest's memory for 3 s, which ortam-guest's
            # memory watch may end if the guest stalls or reads files back then (ADR 0028): it opts
            # out, as a user can, with oom_score_adj -1000 set as root on the shell, which python3
            # inherits.
            fill = (
                "echo -1000 | sudo tee /proc/$$/oom_score_adj > /dev/null\n"
                "python3 -c \"\n"
                "avail = int([l.split()[1] for l in open('/proc/meminfo') if l.startswith('MemAvailable')][0]) * 1024\n"
                "held = b'\\x01' * (avail - 96 * 1024 * 1024)\n"
                "import time; time.sleep(3); print(len(held) >> 20)\"\n"
                # The rest of the guest's RAM fills with page cache.
                "dd if=/dev/zero of=/home/developer/fill bs=1M count=1024 status=none; cat /home/developer/fill > /dev/null; rm /home/developer/fill\n"
            )
            def guest_ram_in_use_mib(v):
                """How much of the guest's RAM the host has given out: the resident part of
                Cloud Hypervisor's mappings of a GiB or more, which are the guest's memory."""
                kib, size = 0, 0
                for line in Path(f"/proc/{v['pid']}/smaps").read_text().splitlines():
                    if line.startswith("Size:"):
                        size = int(line.split()[1])
                    elif line.startswith("Rss:") and size >= 1024 * 1024:
                        kib += int(line.split()[1])
                return kib / 1024

            memory = {"sizes": {}}
            for name, v, sid in (("small", vb, b), ("medium", va, a), ("large", vc, c)):
                held_mib = guest_sh(sid, fill, timeout_secs=180).strip()
                unit_mib = int((v["cgroup"] / "memory.current").read_text()) / MIB
                guest_mib = guest_ram_in_use_mib(v)
                stat = dict(line.split() for line in (v["cgroup"] / "memory.stat").read_text().splitlines())
                memory["sizes"][name] = {
                    "ram_mib": v["ram_mib"], "guest_held_mib": held_mib, "memory_max_mib": int((v["cgroup"] / "memory.max").read_text()) // MIB,
                    "unit_uses_mib": round(unit_mib, 1), "of_that_guest_ram_mib": round(guest_mib, 1),
                    "beyond_guest_ram_mib": round(unit_mib - guest_mib, 1),
                    "peak_mib": round(int((v["cgroup"] / "memory.peak").read_text()) / MIB, 1),
                    "file_cache_mib": round(int(stat["file"]) / MIB, 1), "kernel_mib": round(int(stat["kernel"]) / MIB, 1),
                    "swap_max": (v["cgroup"] / "memory.swap.max").read_text().strip(),
                    "oom_group": (v["cgroup"] / "memory.oom.group").read_text().strip(),
                    "threads": int(Path(f"/proc/{v['pid']}/status").read_text().split("Threads:")[1].split()[0]), "tasks_max": v["show"]["TasksMax"],
                }
            sizes_ok = all(
                s["memory_max_mib"] == s["ram_mib"] + 128 + s["ram_mib"] // 64 and s["swap_max"] == "0" and s["oom_group"] == "1"
                and s["guest_held_mib"].isdigit() and int(s["guest_held_mib"]) > s["ram_mib"] * 0.7
                # Nearly all of the guest's RAM was in use, and what the unit used beyond it
                # is at most a third of the smallest allowance.
                and s["of_that_guest_ram_mib"] > s["ram_mib"] * 0.9 and 0 < s["beyond_guest_ram_mib"] <= 50
                and s["threads"] < 512 and s["tasks_max"] == "1024"
                for s in memory["sizes"].values()
            )
            # A's unit is put over its limit from outside (a guest cannot get there: its RAM
            # and the measured rest fit). The kernel kills A's VM; B and C go on.
            since = time.strftime("%Y-%m-%d %H:%M:%S")
            run_cmd(["systemctl", "set-property", "--runtime", va["unit_name"], "MemoryMax=1G"])
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline and Path(f"/proc/{va['pid']}").exists():
                time.sleep(0.2)
            a_gone = not Path(f"/proc/{va['pid']}").exists()
            a_log = run_cmd(["journalctl", "-u", va["unit_name"], "--since", since, "-o", "cat", "--no-pager"], check=False).stdout
            time.sleep(8)  # the node's next heartbeats
            _, a_after = http_json("GET", f"{api}/v1/sandboxes/{a}")
            neighbours = {name: guest_sh(sid, "echo alive").strip() for name, sid in (("b", b), ("c", c))}
            memory["over_the_limit"] = {
                "vm_process_gone": a_gone,
                "killed_by_the_oom_killer": "OOM killer" in a_log or "oom-kill" in a_log,
                "sandbox_state_after": a_after.get("state"),
                "neighbours": neighbours,
                "neighbour_processes_alive": Path(f"/proc/{vb['pid']}").exists() and Path(f"/proc/{vc['pid']}").exists(),
            }
            memory["passed"] = (
                sizes_ok and a_gone and memory["over_the_limit"]["killed_by_the_oom_killer"]
                and neighbours == {"b": "alive", "c": "alive"} and memory["over_the_limit"]["neighbour_processes_alive"]
                and a_after.get("state") != "Running"
            )
            print("14M memory:", json.dumps(memory), flush=True)
            http_json("DELETE", f"{api}/v1/sandboxes/{a}")

            # ---- 5. CPU: the ceiling of one VM, and a neighbour's share under contention ----
            def cpu_rates(vms, seconds):
                """The CPU each VM's unit used over `seconds`, in percent of one CPU."""
                used = lambda v: int(dict(line.split() for line in (v["cgroup"] / "cpu.stat").read_text().splitlines())["usage_usec"])
                before, t0 = [used(v) for v in vms], time.monotonic()
                time.sleep(seconds)
                elapsed = time.monotonic() - t0
                return [round((used(v) - was) / elapsed / 10000, 1) for v, was in zip(vms, before)]

            def burn(sid, loops, seconds):
                return guest_sh(sid, f"for i in $(seq {loops}); do timeout {seconds} sh -c 'while :; do :; done' & done; wait; echo done", timeout_secs=seconds + 30)

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                # C has 4 vCPUs and its guest runs 8 busy loops.
                burning = pool.submit(burn, c, 8, 40)
                time.sleep(3)
                (at_ceiling,) = cpu_rates([vc], 10)
                run_cmd(["systemctl", "set-property", "--runtime", vc["unit_name"], "CPUQuota=100%"])
                time.sleep(1)
                (at_lowered_ceiling,) = cpu_rates([vc], 10)
                run_cmd(["systemctl", "set-property", "--runtime", vc["unit_name"], "CPUQuota=400%"])
                burning.result()
                # All VMs on two CPUs: C (4 vCPUs, weight 400) and B (2 vCPUs, weight 200) both
                # want more than there is. B keeps a third.
                run_cmd(["systemctl", "set-property", "--runtime", "ortam-vm.slice", "AllowedCPUs=0-1"])
                try:
                    both = [pool.submit(burn, c, 8, 30), pool.submit(burn, b, 4, 30)]
                    time.sleep(5)
                    c_share, b_share = cpu_rates([vc, vb], 15)
                    for burner in both:
                        burner.result()
                finally:
                    run_cmd(["systemctl", "set-property", "--runtime", "ortam-vm.slice", "AllowedCPUs="])
            cpu = {
                "quota": {"large": vc["show"]["CPUQuotaPerSecUSec"], "small": vb["show"]["CPUQuotaPerSecUSec"]},
                "weight": {"large": vc["show"]["CPUWeight"], "small": vb["show"]["CPUWeight"]},
                "four_vcpus_eight_busy_loops_pct": at_ceiling,
                "the_same_with_the_quota_lowered_to_100_pct": at_lowered_ceiling,
                "on_two_cpus_pct": {"large_weight_400": c_share, "small_weight_200": b_share},
            }
            cpu["passed"] = (
                cpu["quota"] == {"large": "4s", "small": "2s"} and cpu["weight"] == {"large": "400", "small": "200"}
                and 360 <= at_ceiling <= 404 and 80 <= at_lowered_ceiling <= 104
                and 185 <= c_share + b_share <= 204 and 0.28 <= b_share / (c_share + b_share) <= 0.39
            )
            print("14M cpu:", json.dumps(cpu), flush=True)

            # ---- 6. The node does not start while KSM is on ----
            # It takes a group of its own: node-1's is locked by node-1, and a second process waits.
            lab_groups.make(GROUP_ROOT, *GROUPS["ksm-refused"])
            ksm = Path("/sys/kernel/mm/ksm/run")
            ksm.write_text("1\n")
            try:
                with_ksm = subprocess.run(
                    [str(BIN_DIR / "ortam-node"), "--node-id", "node-1", *node_identity_args(n1_dir), "--state-dir", str(STATE_ROOT / "ksm-refused"),
                     "--tap-base-idx", str(BASE3), "--listen", "127.0.0.1:9109", "--vg", vg_of("ksm-refused")],
                    capture_output=True, text=True, timeout=30)
            finally:
                ksm.write_text("0\n")
            ksm_refusal = {"exit": with_ksm.returncode, "said": with_ksm.stderr.strip().splitlines()[-1:] }
            ksm_refusal["passed"] = with_ksm.returncode != 0 and "KSM is on" in with_ksm.stderr and ksm.read_text().strip() == "0"
            print("14M ksm:", json.dumps(ksm_refusal), flush=True)

            # ---- 7. SSH through the unprivileged ortam-ssh: 1 GiB each way, and warm starts ----
            st, _ = http_json("PUT", f"{api}/v1/sandboxes/{b}/ssh-access", {"keys": [{"user_id": "alice", "public_key": client_pub}]})
            assert st == 200
            big, back = STATE_ROOT / "upload-1g.bin", STATE_ROOT / "download-1g.bin"
            run_cmd(["bash", "-c", f"head -c 1073741824 /dev/urandom > {big}"])
            scp = ["scp", "-q", "-P", "2221", "-i", str(client_key), "-o", "StrictHostKeyChecking=yes",
                   "-o", f"UserKnownHostsFile={known_hosts}", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes"]
            vb = vm(b)

            def throttled_ms():
                return int(dict(line.split() for line in (vb["cgroup"] / "cpu.stat").read_text().splitlines())["throttled_usec"]) // 1000

            def download():
                t0, was = time.monotonic(), throttled_ms()
                run_cmd(scp + [f"{b}@127.0.0.1:/home/developer/upload-1g.bin", str(back)], timeout=600)
                return round(1024 / (time.monotonic() - t0), 1), throttled_ms() - was

            rounds = []
            for _ in range(3):
                t0, was = time.monotonic(), throttled_ms()
                run_cmd(scp + [str(big), f"{b}@127.0.0.1:/home/developer/upload-1g.bin"], timeout=600)
                up, up_throttled = time.monotonic() - t0, throttled_ms() - was
                down, down_throttled = download()
                rounds.append({"upload_mib_s": round(1024 / up, 1), "download_mib_s": down,
                               "vm_held_back_by_its_quota_ms": {"upload": up_throttled, "download": down_throttled}})
            same_bytes = run_cmd(["cmp", str(big), str(back)], check=False).returncode == 0
            # The same download with the VM's CPU ceiling lifted: what the ceiling costs a
            # 2-vCPU guest whose disk, vsock and SSH work all run at once.
            run_cmd(["systemctl", "set-property", "--runtime", vb["unit_name"], "CPUQuota="])
            try:
                without_ceiling = [download()[0] for _ in range(2)]
            finally:
                run_cmd(["systemctl", "set-property", "--runtime", vb["unit_name"], "CPUQuota=200%"])
            big.unlink()
            back.unlink()
            warm_start_ms = []
            for _ in range(5):
                st, _ = http_json("POST", f"{api}/v1/sandboxes/{b}/stop", timeout=300)
                assert st == 200
                t0 = time.monotonic()
                st, _ = http_json("POST", f"{api}/v1/sandboxes/{b}/start", {"preferred_node_id": "node-1"}, timeout=300)
                assert st == 200
                warm_start_ms.append(round((time.monotonic() - t0) * 1000))
            speed = {"scp_1_gib": rounds, "download_mib_s_without_the_cpu_ceiling": without_ceiling, "same_bytes": same_bytes, "warm_start_ms": warm_start_ms}
            speed["passed"] = same_bytes and all(r["upload_mib_s"] > 20 and r["download_mib_s"] > 100 for r in rounds) and max(warm_start_ms) < 5000
            print("14M speed:", json.dumps(speed), flush=True)

            # ---- 8. A stopped VM's user owns no device ----
            vb2 = vm(b)
            st, _ = http_json("POST", f"{api}/v1/sandboxes/{b}/stop", timeout=300)
            assert st == 200
            owners = {os.path.basename(p): os.stat(p).st_uid for p in map(str, Path("/dev").glob("dm-*"))}
            owned_now = sorted(name for name, uid in owners.items() if uid == vb2["uid"])
            running_uids = {v["uid"] for v in (json.loads(p.read_text()) for p in [*(n1_dir / "vms").glob("*.json"), *(n2_dir / "vms").glob("*.json")])}
            strays = sorted(name for name, uid in owners.items() if uid >= 70000 and uid not in running_uids)
            devices = {"stopped_vm_uid": vb2["uid"], "devices_it_still_owns": owned_now, "devices_of_users_without_a_vm": strays}
            devices["passed"] = owned_now == [] and strays == []
            print("14M devices:", json.dumps(devices), flush=True)
            for sid in (b, c):
                http_json("DELETE", f"{api}/v1/sandboxes/{sid}")

            # ---- 9. ortam-control as its own user with the settings of its unit file, on a
            #         database of its own ----
            control_user = pwd.getpwnam(lab_units.CONTROL_USER)
            unit_dir = STATE_ROOT / "control-unit"
            shutil.rmtree(unit_dir, ignore_errors=True)
            unit_dir.mkdir(mode=0o700)
            run_cmd(["su", "-", "postgres", "-c", "dropdb --if-exists ortam_unit_check"], check=False)
            run_cmd(["su", "-", "postgres", "-c", "createdb ortam_unit_check"])
            write_secret_file(unit_dir / "database.url", "postgres://postgres:ortamslice@127.0.0.1:5432/ortam_unit_check\n")
            write_secret_file(unit_dir / "master.key", "33" * 32 + "\n")
            write_s3_credentials_file(unit_dir / "s3.credentials", s3_ak, s3_sk)
            for path in (unit_dir, *unit_dir.iterdir()):
                os.chown(path, control_user.pw_uid, control_user.pw_gid)
            unit_cli = [str(BIN_DIR / "ortam-control"), "--database-url-file", str(unit_dir / "database.url"),
                        "--master-key-file", str(unit_dir / "master.key"), "--s3-endpoint", "http://127.0.0.1:9000",
                        "--s3-bucket", "ortam-slice", "--s3-credentials-file", str(unit_dir / "s3.credentials")]
            run_cmd(lab_units.as_user(lab_units.CONTROL_USER) + unit_cli + ["bootstrap", "--key-file", str(unit_dir / "operator.key")])
            unit_control = lab_units.Unit(
                "control-unit",
                unit_cli + ["--listen", "127.0.0.1:18080", "--internal-listen", "127.0.0.1:18081",
                            "--autosave-interval-secs", "0", "--gc-interval-secs", "0", "--idle-stop-default-secs", "0"],
                "ortam-control.service", unit_dir / "control.log")
            try:
                wait_http("http://127.0.0.1:18080/health", timeout=20.0)
                control_status = dict((k, v.strip()) for k, v in (line.split(":", 1) for line in Path(f"/proc/{unit_control.pid}/status").read_text().splitlines()))
                unit_key = (unit_dir / "operator.key").read_text().strip()
                st_nodes, nodes = http_json("GET", "http://127.0.0.1:18080/v1/nodes", headers={"Authorization": f"Bearer {unit_key}"}, api_key=False)
            finally:
                unit_control.terminate()
                unit_control.wait(timeout=10)
                run_cmd(["su", "-", "postgres", "-c", "dropdb --if-exists ortam_unit_check"], check=False)
            control_look = answers(in_unit(lab_units.unit_settings("ortam-control.service"),
                'echo "uid=$(id -u)"\n' + can("reads_node_identity", f"cat {identity}") + can("reads_a_sandbox_disk", f"head -c 512 {group_devices['physical_volume_0']}")
                + can("writes_var_lib", "touch /var/lib/ortam-jail-probe") + can("reads_its_master_key", f"cat {unit_dir}/master.key")))
            control_unit = {
                "process": {"uid": control_status["Uid"].split(), "cap_eff": control_status["CapEff"], "cap_bnd": control_status["CapBnd"], "no_new_privs": control_status["NoNewPrivs"]},
                "answers_its_operator": [st_nodes, nodes],
                "in_its_unit": control_look,
            }
            control_unit["passed"] = (
                control_status["Uid"].split() == [str(control_user.pw_uid)] * 4 and control_user.pw_uid != 0
                and int(control_status["CapEff"], 16) == 0 and int(control_status["CapBnd"], 16) == 0 and control_status["NoNewPrivs"] == "1"
                and st_nodes == 200
                and control_look == {"uid": str(control_user.pw_uid), "reads_node_identity": "no", "reads_a_sandbox_disk": "no", "writes_var_lib": "no", "reads_its_master_key": "yes"}
            )
            print("14M ortam-control:", json.dumps(control_unit), flush=True)

            parts = {
                "vm_processes": processes,
                "vm_jail": jail,
                "ortam_ssh": ssh_user,
                "memory": memory,
                "cpu": cpu,
                "ksm": ksm_refusal,
                "speed": speed,
                "devices": devices,
                "ortam_control_unit": control_unit,
            }
            report["gates"]["14m_host_privileges"] = {**parts, "passed": all(part["passed"] for part in parts.values())}
            print("14M:", json.dumps(report["gates"]["14m_host_privileges"]), flush=True)

        # ================= GATE 14A =================
        if "A" in gates:
            print(">>> Gate 14A: Node 1 Start (20G small LV) + Split-Brain 409 + Async Live Output + 32 Concurrent ControlMaster + SFTP + SIGKILL...", flush=True)
            # The internal routes are not on the public listener at all (404)...
            st_internal_public, _ = http_json("POST", "http://127.0.0.1:8080/internal/v1/nodes/heartbeat", {})
            assert st_internal_public == 404, f"expected 404 for an internal route on the public listener, got {st_internal_public}"
            # ...the internal listener speaks TLS only...
            try:
                http_json("POST", f"http://{INTERNAL_ADDR}/internal/v1/nodes/heartbeat", {}, timeout=5)
                plain_http_internal_refused = False
            except Exception:
                plain_http_internal_refused = True
            assert plain_http_internal_refused, "the internal listener answered plain HTTP"
            # ...and refuses a caller without a node certificate (401).
            st_unauth, _ = internal_request(INTERNAL_ADDR, "/internal/v1/nodes/heartbeat", {}, n1_dir)
            assert st_unauth == 401, f"expected 401 on an internal heartbeat without a certificate, got {st_unauth}"
            # node-2's RPC listener answers only Control: node-1's certificate gets 403, and a
            # caller without a certificate does not get through the TLS handshake.
            st_node_as_node, _ = internal_request("127.0.0.1:9102", "/internal/v1/sandboxes/start", {}, n1_dir, cert_dir=n1_dir)
            assert st_node_as_node == 403, f"expected 403 calling node-2 with node-1's certificate, got {st_node_as_node}"
            st_node_no_cert, _ = internal_request("127.0.0.1:9102", "/internal/v1/sandboxes/start", {}, n1_dir)
            assert st_node_no_cert is None, f"node-2 answered a caller without a certificate: {st_node_no_cert}"
            # Verify /v1 rejects a request without the API key (401)!
            st_nokey, _ = http_json("POST", "http://127.0.0.1:8080/v1/sandboxes", {"name": "nokey", "size": "small"}, api_key=False)
            assert st_nokey == 401, f"expected 401 on /v1 without an API key, got {st_nokey}"

            # Verify unknown size rejected (400)!
            st_bad_sz, _ = http_json("POST", "http://127.0.0.1:8080/v1/sandboxes", {"name": "bad", "size": "giant"})
            assert st_bad_sz == 400, st_bad_sz

            st, sbx1 = http_json("POST", "http://127.0.0.1:8080/v1/sandboxes", {"name": "slice-1", "size": "small"})
            assert st == 201, sbx1
            sbx1_id = sbx1["id"]

            st, _ = http_json("PUT", f"http://127.0.0.1:8080/v1/sandboxes/{sbx1_id}/ssh-access", {
                "keys": [{"user_id": "alice", "public_key": client_pub}]
            })
            assert st == 200

            st, started1 = http_json("POST", f"http://127.0.0.1:8080/v1/sandboxes/{sbx1_id}/start", {"preferred_node_id": "node-1"})
            assert st == 200 and started1["state"] == "Running", started1

            # Split-brain check: trying to Start the Running sandbox on node-2 MUST fail with 409!
            st_sb, _ = http_json("POST", f"http://127.0.0.1:8080/v1/sandboxes/{sbx1_id}/start", {"preferred_node_id": "node-2"})
            assert st_sb == 409, f"expected 409 on split-brain Start, got {st_sb}"

            # The disk is a volume of its own in node-1's group, of the size's full 20 GiB.
            lv_gib = lab_groups.volumes(vg_of("node1"))[lab_groups.disk(sbx1_id)][0] // 1024
            assert lv_gib == 20, f"expected 20 GiB LV for small, got {lv_gib}"

            # Async Execution + LIVE byte-offset streaming BEFORE exit!
            st_a, ex_async = http_json("POST", f"http://127.0.0.1:8080/v1/sandboxes/{sbx1_id}/executions", {
                "argv": ["/bin/bash", "-c", "echo LIVE_LINE_1; sleep 1.2; echo LIVE_LINE_2"],
                "cwd": "/home/developer",
                "timeout_secs": 30,
            })
            assert st_a == 202 and not ex_async["finished"], ex_async
            ex_id = ex_async["id"]
            # This Execution runs on node-1: node-2's certificate cannot complete it (403).
            done = {"exec_id": ex_id, "finished": True, "outcome": "exited", "exit_code": 0, "stdout_bytes": 0, "stderr_bytes": 0, "stdout_truncated": False, "stderr_truncated": False}
            st_other_exec, _ = internal_request(INTERNAL_ADDR, f"/internal/v1/executions/{ex_id}/complete", done, n2_dir, cert_dir=n2_dir)
            assert st_other_exec == 403, f"expected 403 completing node-1's Execution with node-2's certificate, got {st_other_exec}"
            saw_live = False
            for _ in range(30):
                o1 = exec_stdout(ex_id, limit=1024)
                _, gi = http_json("GET", f"http://127.0.0.1:8080/v1/executions/{ex_id}")
                if "LIVE_LINE_1" in o1 and not gi.get("finished"):
                    saw_live = True
                    break
                time.sleep(0.1)
            assert saw_live, "did not observe LIVE_LINE_1 while execution was still running"
            for _ in range(40):
                _, gi = http_json("GET", f"http://127.0.0.1:8080/v1/executions/{ex_id}")
                if gi.get("finished"):
                    break
                time.sleep(0.1)
            assert gi["outcome"] == "exited" and gi["exit_code"] == 0, gi
            o2 = exec_stdout(ex_id, offset=len("LIVE_LINE_1\n"), limit=1024)
            assert o2 == "LIVE_LINE_2\n", o2

            # Write 512 MiB file inside Sandbox + get SHA-256
            info_w, out_w = run_exec_and_wait(
                sbx1_id,
                ["/bin/bash", "-c", "dd if=/dev/urandom of=/home/developer/big.bin bs=1M count=512 status=none && sync && sha256sum /home/developer/big.bin | awk '{print $1}'"],
                timeout_secs=60,
            )
            assert info_w["outcome"] == "exited" and info_w["exit_code"] == 0, info_w
            big_sha = out_w.strip()
            assert len(big_sha) == 64, big_sha

            # Stock OpenSSH checks: 0 guest sshd, SIGKILL non-zero exit, PTY, SFTP, -L forward, 32 CONCURRENT ControlMaster channels!
            r_sshd = run_cmd(ssh_base(2221) + [f"{sbx1_id}@127.0.0.1", "pgrep -x sshd | wc -l"])
            guest_sshd_cnt = int(r_sshd.stdout.strip())
            assert guest_sshd_cnt == 0, f"expected 0 guest sshd, got {guest_sshd_cnt}"

            r_sig = run_cmd(ssh_base(2221) + [f"{sbx1_id}@127.0.0.1", "kill -9 $$"], check=False)
            sigkill_nonzero_ok = r_sig.returncode != 0
            assert sigkill_nonzero_ok, "SIGKILL command reported exit code 0!"

            r_pty = run_cmd(ssh_base(2221) + ["-tt", f"{sbx1_id}@127.0.0.1", "test -t 0 && echo PTY_OK"])
            assert "PTY_OK" in r_pty.stdout

            # Real SFTP put + verify inside guest
            sftp_local = STATE_ROOT / "sftp_test.txt"
            sftp_batch = STATE_ROOT / "sftp.batch"
            sftp_local.write_text("ORTAM_SFTP_BM_OK\n")
            sftp_batch.write_text(f"put {sftp_local} /home/developer/sftp_rx.txt\n")
            r_sftp = run_cmd([
                "sftp", "-P", "2221", "-i", str(client_key),
                "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known_hosts}",
                "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                "-b", str(sftp_batch), f"{sbx1_id}@127.0.0.1",
            ])
            r_sftp_chk = run_cmd(ssh_base(2221) + [f"{sbx1_id}@127.0.0.1", "cat /home/developer/sftp_rx.txt"])
            sftp_ok = r_sftp.returncode == 0 and r_sftp_chk.stdout.strip() == "ORTAM_SFTP_BM_OK"
            assert sftp_ok, (r_sftp.stderr, r_sftp_chk.stdout)

            # -L local port forward
            run_cmd(ssh_base(2221) + [f"{sbx1_id}@127.0.0.1", "nohup python3 -m http.server 18080 --bind 127.0.0.1 >/dev/null 2>&1 & sleep 0.4"])
            fwd_proc = subprocess.Popen(ssh_base(2221) + ["-N", "-L", "127.0.0.1:28080:127.0.0.1:18080", f"{sbx1_id}@127.0.0.1"])
            fwd_ok = False
            try:
                for _ in range(30):
                    try:
                        with urllib.request.urlopen("http://127.0.0.1:28080/", timeout=1) as resp:
                            if resp.status == 200:
                                fwd_ok = True
                                break
                    except Exception:
                        time.sleep(0.1)
            finally:
                fwd_proc.terminate()
                fwd_proc.wait(timeout=5)
            assert fwd_ok, "-L direct-tcpip forward failed"

            # 32 GENUINELY CONCURRENT channels over 1 ControlMaster!
            cm_sock = STATE_ROOT / "cm1.sock"
            cm_proc = subprocess.Popen(ssh_base(2221) + ["-M", "-N", "-S", str(cm_sock), f"{sbx1_id}@127.0.0.1"])
            for _ in range(50):
                if cm_sock.exists():
                    break
                time.sleep(0.1)
            assert cm_sock.exists()

            def run_mux(idx: int):
                r = run_cmd(["ssh", "-S", str(cm_sock), "-p", "2221", f"{sbx1_id}@127.0.0.1", f"sleep 0.2; echo CH_{idx}"], check=False)
                assert r.returncode == 0, f"channel {idx}: exit {r.returncode}: {r.stderr.strip()}"
                return r.stdout.strip() == f"CH_{idx}"

            with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
                mux_results = list(pool.map(run_mux, range(32)))
            assert all(mux_results), f"32 concurrent channels failed: {sum(mux_results)}/32"
            if args.mux_rounds > 1:
                def soak_channel(idx):
                    r = run_cmd(["ssh", "-S", str(cm_sock), "-p", "2221", f"{sbx1_id}@127.0.0.1", f"sleep 0.2; echo CH_{idx}"], check=False)
                    return None if (r.returncode == 0 and r.stdout.strip() == f"CH_{idx}") else f"channel {idx}: exit {r.returncode}: {r.stdout.strip()!r} {r.stderr.strip()!r}"
                failed_rounds = []
                for round_no in range(args.mux_rounds):
                    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
                        bad = [b for b in pool.map(soak_channel, range(32)) if b]
                    if bad:
                        failed_rounds.append({"round": round_no, "failures": bad})
                report["mux_soak"] = {"rounds": args.mux_rounds, "channels_per_round": 32, "failed_rounds": len(failed_rounds), "detail": failed_rounds[:10]}
                print("MUX_SOAK:", json.dumps(report["mux_soak"]), flush=True)
                raise SystemExit("mux soak done")

            report["gates"]["14a_node1_ssh_exec_output"] = {
                "boot_ms": started1["boot_ms"],
                "small_lv_gib": lv_gib,
                "internal_route_on_public_listener_status": st_internal_public,
                "internal_plain_http_refused": plain_http_internal_refused,
                "internal_without_certificate_status": st_unauth,
                "other_nodes_execution_completion_status": st_other_exec,
                "node_rpc_with_another_nodes_certificate_status": st_node_as_node,
                "node_rpc_without_certificate_refused": st_node_no_cert is None,
                "join_token_reuse_refused": join_token_reuse_refused,
                "split_brain_start_status": st_sb,
                "async_live_streaming_before_exit_ok": saw_live,
                "guest_sshd_count": guest_sshd_cnt,
                "sigkill_nonzero_exit_ok": sigkill_nonzero_ok,
                "pty_ok": True,
                "sftp_ok": sftp_ok,
                "direct_tcpip_forward_ok": fwd_ok,
                "controlmaster_32_concurrent_ok": all(mux_results),
                "passed": True,
            }
            print("14A:", json.dumps(report["gates"]["14a_node1_ssh_exec_output"]), flush=True)

        # ================= GATE 14O =================
        if "O" in gates:
            print(">>> Gate 14O: health, cluster status checked against the host, protocol refusal...", flush=True)
            api = "http://127.0.0.1:8080"
            st_health, health = http_json("GET", f"{api}/health", api_key=False)
            assert (st_health, health) == (200, {"ok": True}), (st_health, health)
            st_cs, cs = http_json("GET", f"{api}/v1/cluster/status")
            assert st_cs == 200, cs
            st_org_cs, _ = http_json("GET", f"{api}/v1/cluster/status", api_key=False)
            assert st_org_cs == 401, st_org_cs
            workspace_version = re.search(r'^version = "([^"]+)"', (SLICE_DIR / "Cargo.toml").read_text(), re.M).group(1)
            assert cs["control"] == {"version": workspace_version, "protocol": PROTOCOL, "database_version": cs["control"]["database_version"]}, cs["control"]
            assert cs["control"]["database_version"] == run_cmd(["runuser", "-u", "postgres", "--", "psql", "-tAc", "SHOW server_version"]).stdout.strip()

            def group_seen_by_control(nid, sub):
                """A node's figures of its group in cluster status, and the same from `vgs` and `lvs`
            (`lab_groups.figures`), once a heartbeat (every 3 s) reported the group as it is."""
                deadline = time.monotonic() + 30
                while True:
                    shown = next(x for x in http_json("GET", f"{api}/v1/cluster/status")[1]["nodes"] if x["node_id"] == nid)
                    host = lab_groups.figures(vg_of(sub), lab_groups.in_use(STATE_ROOT / sub), DEFAULT_LANES)
                    reported = {k: shown[k] for k in host}
                    if reported == host or time.monotonic() > deadline:
                        return reported, host, shown["storage_fault"]
                    time.sleep(1)

            # A volume of somebody else's in node-2's group: counted as such, not as free. It is
            # removed after the check; its 4 MiB are node-2's again after its next start.
            run_cmd(["lvcreate", "-q", "-y", "-L", "4m", "-n", "operator_volume", vg_of("node2")])
            o_nodes = {}
            for n in cs["nodes"]:
                sub = {"node-1": "node1", "node-2": "node2"}[n["node_id"]]
                ndir = STATE_ROOT / sub
                cert_end = run_cmd(["openssl", "x509", "-noout", "-enddate", "-in", str(ndir / "identity" / "identity.pem")]).stdout.strip().split("=", 1)[1]
                cert_end_unix = int(datetime.datetime.strptime(cert_end, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc).timestamp())
                vm_units = int(run_cmd(["bash", "-c", f"systemctl list-units --plain --no-legend --state=active 'ortam-vm-{vg_of(sub)}-*' | wc -l"]).stdout.strip())
                group_reported, group_on_host, storage_fault = group_seen_by_control(n["node_id"], sub)
                reported_end = int(datetime.datetime.fromisoformat(n["certificate_expires_at"].replace("Z", "+00:00")).timestamp())
                o_nodes[n["node_id"]] = {
                    "status": n["status"], "heartbeat_age_secs": n["heartbeat_age_secs"], "version": n["version"],
                    "protocol": n["protocol"], "protocol_supported": n["protocol_supported"],
                    "running_sandboxes": n["running_sandboxes"], "vm_units_on_host": vm_units,
                    "group": {"vg": vg_of(sub), "in_cluster_status": group_reported, "from_vgs_and_lvs": group_on_host, "storage_fault": storage_fault},
                    "certificate_expires_at": n["certificate_expires_at"], "certificate_end_on_disk": cert_end,
                }
                assert n["status"] == "online" and n["heartbeat_age_secs"] <= 10, n
                assert (n["version"], n["protocol"], n["protocol_supported"]) == (workspace_version, PROTOCOL, True), n
                assert n["running_sandboxes"] == vm_units, (n, vm_units)
                # The group as the node counts it (ADR 0025, point 9): its size; what is free for its
                # Sandboxes (free extents, lanes, and the disks of its running VMs); each lane; what is
                # being wiped; and what volumes that are not the node's hold.
                assert group_reported == group_on_host and storage_fault is None, (n["node_id"], group_reported, group_on_host, storage_fault)
                assert group_reported["foreign_disk_mib"] == (4 if n["node_id"] == "node-2" else 0), group_reported
                # Every harness group is on a loop file: a lab group, which status says.
                lab_shown = next(x for x in http_json("GET", f"{api}/v1/cluster/status")[1]["nodes"] if x["node_id"] == n["node_id"])["lab_group"]
                o_nodes[n["node_id"]]["lab_group"] = lab_shown
                assert lab_shown is True, n["node_id"]
                assert abs(reported_end - cert_end_unix) <= 1, (n, cert_end)
            run_cmd(["lvremove", "-q", "-y", f"{vg_of('node2')}/operator_volume"])
            ca_end = run_cmd(["openssl", "x509", "-noout", "-enddate", "-in", str(n1_dir / "identity" / "ca.pem")]).stdout.strip().split("=", 1)[1]
            archiver = run_cmd(["runuser", "-u", "postgres", "--", "psql", "-d", "ortam_slice", "-tAc", "SELECT current_setting('archive_mode'), archived_count, failed_count FROM pg_stat_archiver"]).stdout.strip().split("|")
            assert cs["wal_archive"]["archive_mode"] == archiver[0] and cs["wal_archive"]["failed_count"] == int(archiver[2]), (cs["wal_archive"], archiver)
            assert cs["certificates"]["api_expires_at"] is None and cs["certificates"]["control_expires_at"] and cs["certificates"]["cluster_ca_expires_at"], cs["certificates"]

            # A node naming a protocol this Control does not serve is refused, with both numbers.
            st_ahead, ahead = internal_request(INTERNAL_ADDR, "/internal/v1/nodes/heartbeat", {}, n1_dir, cert_dir=n1_dir, protocol=PROTOCOL + 1)
            assert st_ahead == 412 and f"the node speaks protocol {PROTOCOL + 1} and Control speaks protocol {PROTOCOL}" in ahead.get("error", ""), (st_ahead, ahead)
            assert "node_protocol_refused" in (STATE_ROOT / "control.log").read_text(errors="replace")
            assert all("protocol_refused" not in (d / "node.log").read_text(errors="replace") for d in (n1_dir, n2_dir))

            # The database refuses new connections while Control keeps its own (the instance lock):
            # /health says so, and recovers once the database takes connections again.
            instance_lock = 7_959_099_722_222_223
            psql = lambda sql: run_cmd(["runuser", "-u", "postgres", "--", "psql", "-tAc", sql]).stdout.strip()
            psql("ALTER DATABASE ortam_slice ALLOW_CONNECTIONS false")
            try:
                dropped = psql(
                    "SELECT count(pg_terminate_backend(a.pid)) FROM pg_stat_activity a WHERE a.datname = 'ortam_slice' AND a.pid NOT IN "
                    f"(SELECT l.pid FROM pg_locks l WHERE l.locktype = 'advisory' AND l.classid = {instance_lock >> 32} AND l.objid = {instance_lock & 0xffffffff} AND l.objsubid = 1)"
                )
                st_down, down = http_json("GET", f"{api}/health", api_key=False, timeout=10)
            finally:
                psql("ALTER DATABASE ortam_slice ALLOW_CONNECTIONS true")
            assert (st_down, down) == (503, {"ok": False, "error": "Control cannot reach its database"}), (st_down, down)
            t_back = time.monotonic()
            while http_json("GET", f"{api}/health", api_key=False, timeout=10)[0] != 200:
                assert time.monotonic() - t_back < 30, "health did not recover"
                time.sleep(0.2)
            assert procs["control"].poll() is None, "Control stopped while the database refused connections"
            report["gates"]["14o_operability"] = {
                "health": health,
                "control": cs["control"],
                "nodes": o_nodes,
                "certificates": cs["certificates"],
                "cluster_ca_end_on_disk": ca_end,
                "wal_archive": cs["wal_archive"],
                "saves_needing_attention": len(cs["saves"]["attention"]),
                "node_ahead_refused": {"status": st_ahead, "error": ahead.get("error")},
                "health_while_database_refuses": {"status": st_down, "body": down, "connections_dropped": int(dropped)},
                "health_back_after_s": round(time.monotonic() - t_back, 2),
                "passed": True,
            }
            print("14O:", json.dumps(report["gates"]["14o_operability"]), flush=True)

        # ================= GATE 14H =================
        if "H" in gates:
            print(">>> Gate 14H: Base image fetch + verify on both nodes, wiped base re-fetched on cold start, wrong hashes refused, unused base collected...", flush=True)
            api = "http://127.0.0.1:8080"
            base_ver, base_sha = base["version"], base["sha256"]

            # Both nodes got the default base and the default kernel through fetch + verify
            # (neither existed there when they started).
            def wait_held(wanted, what):
                deadline = time.monotonic() + 300
                while True:
                    _, listed = http_json("GET", f"{api}/v1/nodes")
                    held = {n["id"]: [{"version": b["version"], "sha256": b["sha256"]} for b in n["bases"]] for n in listed["nodes"]}
                    if all(w in held.get(nid, []) for nid in ("node-1", "node-2") for w in wanted):
                        return
                    assert time.monotonic() < deadline, f"nodes did not fetch {what}: {held}"
                    time.sleep(1)
            k1_ver, k2_ver = kernel["version"], kernel_2["version"]
            wait_held([{"version": base_ver, "sha256": base_sha}, {"version": k1_ver, "sha256": kernel["sha256"]}], "the base image and the kernel")
            # Each node's copy is a volume `base_<version>` of its group, tagged with the hash it
            # was verified as, and complete (no `ortam.incomplete`).
            for sub in ("node1", "node2"):
                assert base_lv_tags(sub, base_ver) == [f"ortam.sha256={base_sha}"], base_lv_tags(sub, base_ver)
            def kernel_files(sub, version):
                return sorted(p.name[len(version) + 1:] for p in (STATE_ROOT / sub / "kernels").glob(f"{version}.*"))
            nodes_hold_kernel = all(kernel_files(sub, k1_ver) == ["img", "sha256", "vmlinuz"] for sub in ("node1", "node2"))
            assert nodes_hold_kernel, [kernel_files(sub, k1_ver) for sub in ("node1", "node2")]
            node_vmlinuz_sha = hashlib.sha256((STATE_ROOT / "node1" / "kernels" / f"{k1_ver}.vmlinuz").read_bytes()).hexdigest()
            assert node_vmlinuz_sha == kernel["vmlinuz_sha256"], node_vmlinuz_sha

            st, sbx_g = http_json("POST", f"{api}/v1/sandboxes", {"name": "base-gate", "size": "small"})
            assert st == 201 and sbx_g["base_version"] == base_ver, sbx_g
            g_id = sbx_g["id"]
            g_url = f"{api}/v1/sandboxes/{g_id}"
            st, _ = http_json("POST", f"{g_url}/start", {"preferred_node_id": "node-1"})
            assert st == 200
            # The image is 4 GiB; the guest grows the filesystem to the Sandbox's 20 GiB disk on boot.
            _, df_out = run_exec_and_wait(g_id, ["df", "-B1", "--output=size", "/"])
            root_fs_gib = round(int(df_out.split()[-1]) / 1024 ** 3, 1)
            assert root_fs_gib > 19, df_out
            _, pkgs = run_exec_and_wait(g_id, ["bash", "-c", "dpkg -l | grep -cE '^ii +(openssh-server|postgresql)' ; ls /lib/modules | head -1; cat /etc/machine-id | wc -c"])
            _, g_sha = run_exec_and_wait(g_id, ["bash", "-c", "dd if=/dev/urandom of=/home/developer/base_gate.bin bs=1M count=64 status=none && sync && sha256sum /home/developer/base_gate.bin | cut -d' ' -f1"])
            g_sha = g_sha.strip()
            assert len(g_sha) == 64, g_sha

            # The guest runs the registered kernel, which is not the host's, with that kernel's
            # modules read-only at /lib/modules.
            def guest_kernel():
                probe = "uname -r; ls /lib/modules | grep -v -e vmlinuz -e lost+found; sudo modprobe -a wireguard tun nf_tables xt_MASQUERADE br_netfilter && lsmod | grep -c '^wireguard'; touch /lib/modules/x 2>&1 | grep -c 'Read-only'"
                return run_exec_and_wait(g_id, ["bash", "-c", probe])[1].split()
            on_k1 = guest_kernel()
            assert on_k1 == [kernel["kernel_release"], kernel["kernel_release"], "1", "1"] and kernel["kernel_release"] != kver, (on_k1, kver)

            # The guest program comes from the node (ADR 0022): the running guest is the node's
            # `ortam-guest`, started from the read-only disk the node attached; the Sandbox's disk
            # has none, and root in the guest can neither write to that disk nor remount it.
            host_guest_sha = hashlib.sha256(GUEST_BIN.read_bytes()).hexdigest()
            def guest_program(sbx_id):
                probe = (
                    "sha256sum /run/ortam-guest/ortam-guest | cut -d' ' -f1; "
                    "sudo readlink /proc/$(systemctl show -p MainPID --value ortam-guest)/exe; "
                    "findmnt -no SOURCE,FSTYPE,OPTIONS /run/ortam-guest | cut -d, -f1; "
                    "test -e /usr/local/sbin/ortam-guest && echo on-disk || echo not-on-disk; "
                    "dev=$(findmnt -no SOURCE /run/ortam-guest); "
                    "sudo cat /sys/block/${dev#/dev/}/serial; echo; "
                    "sudo blockdev --getro $dev; "
                    "sudo touch /run/ortam-guest/x 2>&1 | grep -c 'Read-only'; "
                    "sudo mount -o remount,rw /run/ortam-guest >/dev/null 2>&1; echo remount_rw_rc=$?; "
                    "sudo dd if=/dev/zero of=$dev bs=4096 count=1 conv=notrunc,fsync status=none 2>&1 | grep -c -i -e 'not permitted' -e 'read-only' -e 'denied'"
                )
                return run_exec_and_wait(sbx_id, ["bash", "-c", probe])[1].split()
            def guest_program_ok(got, sha):
                # The disk is the one with the serial, whatever its letter is (ADR 0023).
                return got[:2] == [sha, "/run/ortam-guest/ortam-guest"] and got[3:9] == ["ext2", "ro", "not-on-disk", "ortam-guest", "1", "1"] and got[9] != "remount_rw_rc=0" and got[10] == "1"
            guest_on_g = guest_program(g_id)
            assert guest_program_ok(guest_on_g, host_guest_sha), (guest_on_g, host_guest_sha)

            # Every Sandbox's machine id is its own id: a second Sandbox of the same base image has its
            # own from its first boot on and keeps it; the original keeps its own. Hostname, the D-Bus machine id (a link to
            # /etc/machine-id) and SSH host keys (there are none) are read alongside.
            def identity(sbx_id):
                probe = ("cat /etc/machine-id; readlink -f /var/lib/dbus/machine-id; ls /etc/ssh | grep -c '^ssh_host_'; hostname; "
                         "echo networkd=$(systemctl is-active systemd-networkd); echo dhcp_clients=$(ls /usr/sbin/dhclient /usr/sbin/dhcpcd 2>/dev/null | wc -l)")
                return run_exec_and_wait(sbx_id, ["bash", "-c", probe])[1].split()
            id_g = identity(g_id)
            assert id_g[0] == g_id.replace("-", "") and id_g[1:4] == ["/etc/machine-id", "0", "ortam"] and id_g[5] == "dhcp_clients=0", id_g
            # A Snapshot of the running Sandbox is a save of its running disk (ADR 0025, unit C); it
            # is deleted again, so that what this gate collects is as before. The second Sandbox of
            # this gate is a Sandbox of its own; its machine id, guest program and kernel are
            # checked the same way.
            st_snap_g, snap_g = http_json("POST", f"{g_url}/snapshots", timeout=600)
            snapshot_of_running_saved = st_snap_g == 201 and snap_g.get("state") == "Completed"
            assert snapshot_of_running_saved, (st_snap_g, snap_g)
            st_del_snap_g, _ = http_json("DELETE", f"{api}/v1/snapshots/{snap_g['id']}")
            assert st_del_snap_g == 200, st_del_snap_g
            st, sbx_c = http_json("POST", f"{api}/v1/sandboxes", {"name": "second-gate", "size": "small"})
            assert st == 201, sbx_c
            c_url = f"{api}/v1/sandboxes/{sbx_c['id']}"
            st, c_first = http_json("POST", f"{c_url}/start", {"preferred_node_id": "node-2"}, timeout=300)
            assert st == 200, c_first
            id_c = identity(sbx_c["id"])
            # Docker's engine id and the random seed are files of the base image (recorded, not asserted).
            engine_ids = [run_exec_and_wait(s, ["bash", "-c", "sudo cat /var/lib/docker/engine-id 2>/dev/null || echo none"])[1].strip() for s in (g_id, sbx_c["id"])]
            # Whether systemd may credit the random seed: only with SYSTEMD_RANDOM_SEED_CREDIT set.
            random_seed_env = run_exec_and_wait(sbx_c["id"], ["bash", "-c", "systemctl show -p Environment systemd-random-seed.service"])[1].strip()
            _, c_data = run_exec_and_wait(sbx_c["id"], ["bash", "-c", "sha256sum /home/developer/base_gate.bin 2>/dev/null | cut -d' ' -f1"])
            # The second Sandbox's machine id is its own Sandbox id, and the first one's file is not on its disk.
            assert id_c[0] == sbx_c["id"].replace("-", "") != id_g[0] and id_c[1:] == id_g[1:] and c_data.strip() == "", (id_c, id_g, c_data)
            assert guest_program_ok(guest_program(sbx_c["id"]), host_guest_sha)
            http_json("POST", f"{c_url}/stop")
            st, c_warm = http_json("POST", f"{c_url}/start", {"preferred_node_id": "node-2"}, timeout=300)
            assert st == 200 and not c_warm["restored_from_s3"], c_warm
            id_c_warm = identity(sbx_c["id"])
            assert id_c_warm == id_c, (id_c_warm, id_c)
            # A second kernel becomes the default and every Sandbox is moved to it. A running
            # Sandbox keeps the kernel it booted.
            kernel_2_added = register_kernel(control_cli, kernel_2_manifest_path, kernel_2_image_path)
            assert kernel_2_added["uploaded"] and not kernel_2_added["default"], kernel_2_added
            run_cmd(control_cli + ["kernel", "default", k2_ver])
            kernel_moved = json.loads(run_cmd(control_cli + ["kernel", "move", k1_ver, k2_ver]).stdout)
            _, g_now = http_json("GET", g_url)
            still_on_k1 = guest_kernel()[0]
            assert (g_now["kernel_version"], g_now["running_kernel_version"], still_on_k1) == (k2_ver, k1_ver, kernel["kernel_release"]), (g_now, still_on_k1)
            assert kernel_moved["sandboxes_moved"] >= 1 and kernel_moved["still_running_on_from"] >= 1, kernel_moved
            st, stopped_g = http_json("POST", f"{g_url}/stop")
            assert st == 200 and stopped_g["final_uploaded"], stopped_g

            # node-2 is upgraded to another `ortam-guest` (the same program with bytes appended,
            # which the loader ignores) while the second Sandbox runs there. It keeps the guest it
            # booted; its next Start, on node-1, is a cold start from its own save: its machine id
            # stays. The original's next Start, on node-2 below, runs the upgraded guest.
            upgraded_guest = STATE_ROOT / "ortam-guest-upgraded"
            upgraded_guest.write_bytes(GUEST_BIN.read_bytes() + b"\0exp14: an upgraded ortam-guest\0")
            upgraded_guest.chmod(0o755)
            upgraded_sha = hashlib.sha256(upgraded_guest.read_bytes()).hexdigest()
            procs["node2"].terminate()
            procs["node2"].wait(timeout=5)
            procs["node2"], _, _ = spawn_node("node-2", 9102, 2222, BASE2, "node2", extra=("--guest-bin", upgraded_guest))
            wait_online("node-2")
            guest_on_c_after_upgrade = guest_program(sbx_c["id"])
            assert guest_program_ok(guest_on_c_after_upgrade, host_guest_sha), guest_on_c_after_upgrade
            http_json("POST", f"{c_url}/stop")
            st, c_cold = http_json("POST", f"{c_url}/start", {"preferred_node_id": "node-1"}, timeout=300)
            assert st == 200 and c_cold["restored_from_s3"], c_cold
            id_c_cold = identity(sbx_c["id"])
            assert id_c_cold == id_c, (id_c_cold, id_c)
            http_json("POST", f"{c_url}/stop")
            st, c_deleted = http_json("DELETE", c_url)
            assert st == 200 and c_deleted["node_cleanup_confirmed"], c_deleted

            # Create refuses a field it does not know, and names it.
            st, unknown = http_json("POST", f"{api}/v1/sandboxes", {"name": "typo", "size": "small", "sizee": "large"})
            st_unknown_create = st
            unknown_field_refused = st == 400 and "sizee" in unknown.get("error", "")
            assert unknown_field_refused, (st, unknown)

            # Wipe node-2's base volume: the next cold start there must fetch and verify it again.
            # It goes as the node gives up a volume, so that the extents it frees read zero (ADR
            # 0025, point 4): node-2 stopped, the volume zeroed and removed, its digests deleted.
            n2_base = f"{vg_of('node2')}/base_{base_ver}"
            procs["node2"].terminate()
            procs["node2"].wait(timeout=5)
            n2_base_mib = lab_groups.volumes(vg_of("node2"))[f"base_{base_ver}"][0]
            run_cmd(["dd", "if=/dev/zero", f"of=/dev/{n2_base}", "bs=4M", f"count={n2_base_mib // 4}", "oflag=direct", "conv=fsync", "status=none"], timeout=600)
            run_cmd(["lvremove", "-fy", n2_base])
            (n2_dir / "bases" / f"{base_ver}.digests").unlink(missing_ok=True)
            assert base_lv_tags("node2", base_ver) is None
            procs["node2"], _, _ = spawn_node("node-2", 9102, 2222, BASE2, "node2", extra=("--guest-bin", upgraded_guest))
            wait_online("node-2")
            t0 = time.monotonic()
            st, restarted_g = http_json("POST", f"{g_url}/start", {"preferred_node_id": "node-2"}, timeout=300)
            refetch_start_s = round(time.monotonic() - t0, 1)
            assert st == 200 and restarted_g["restored_from_s3"], restarted_g
            refetched = base_lv_tags("node2", base_ver) == [f"ortam.sha256={base_sha}"]
            _, g_sha_after = run_exec_and_wait(g_id, ["bash", "-c", "sha256sum /home/developer/base_gate.bin | cut -d' ' -f1"])
            data_matches_after_refetch = g_sha_after.strip() == g_sha
            assert refetched and data_matches_after_refetch, (refetched, g_sha_after, g_sha)
            # That Start booted the kernel the Sandbox was moved to, on the same disk.
            on_k2 = guest_kernel()
            _, g_now = http_json("GET", g_url)
            assert on_k2 == [kernel_2["kernel_release"], kernel_2["kernel_release"], "1", "1"] and g_now["running_kernel_version"] == k2_ver, (on_k2, g_now)
            # ... with the upgraded guest of node-2, and its own machine id.
            guest_on_g_upgraded = guest_program(g_id)
            id_g_after = identity(g_id)
            assert guest_program_ok(guest_on_g_upgraded, upgraded_sha) and id_g_after == id_g, (guest_on_g_upgraded, id_g_after, id_g)
            st, _ = http_json("POST", f"{g_url}/stop")
            assert st == 200
            procs["node2"].terminate()
            procs["node2"].wait(timeout=5)
            procs["node2"], _, _ = spawn_node("node-2", 9102, 2222, BASE2, "node2")
            wait_online("node-2")

            # A local base volume recorded under another hash than the registered one refuses Start.
            run_cmd(["lvchange", "--deltag", f"ortam.sha256={base_sha}", "--addtag", "ortam.sha256=" + "0" * 64, n2_base])
            st_tag, tag_err = http_json("POST", f"{g_url}/start", {"preferred_node_id": "node-2"}, timeout=300)
            local_hash_mismatch_refused = st_tag != 200 and "was verified as SHA-256" in json.dumps(tag_err)
            assert local_hash_mismatch_refused, (st_tag, tag_err)
            run_cmd(["lvchange", "--deltag", "ortam.sha256=" + "0" * 64, "--addtag", f"ortam.sha256={base_sha}", n2_base])

            # A registered base whose archive holds other bytes: the node downloads it, the hash
            # does not match, Start is refused and no volume is left behind.
            import boto3
            from botocore.config import Config
            bad_sha = hashlib.sha256(b"exp14: an image nobody built").hexdigest()
            bad_ver = f"ubuntu-24.04-{bad_sha[:12]}"
            bad_key = f"bases/{bad_ver}/{bad_sha}.img.zst"
            s3 = boto3.client(
                "s3", endpoint_url="http://127.0.0.1:9000", region_name="us-east-1",
                aws_access_key_id=s3_ak, aws_secret_access_key=s3_sk,
                config=Config(signature_version="s3v4", s3={"addressing_style": "path"}),
            )
            s3.upload_file(str(base_image_path), "ortam-slice", bad_key)
            run_cmd(["su", "-", "postgres", "-c", (
                'psql -d ortam_slice -v ON_ERROR_STOP=1 -c "INSERT INTO bases(version, kind, sha256, disk_bytes, object_key) '
                f"VALUES ('{bad_ver}', 'base', '{bad_sha}', {base['size_bytes']}, '{bad_key}')\""
            )])
            run_cmd(control_cli + ["base", "default", bad_ver])
            st, sbx_w = http_json("POST", f"{api}/v1/sandboxes", {"name": "wrong-base", "size": "small"})
            assert st == 201 and sbx_w["base_version"] == bad_ver, sbx_w
            run_cmd(control_cli + ["base", "default", base_ver])
            st_bad, bad_err = http_json("POST", f"{api}/v1/sandboxes/{sbx_w['id']}/start", {"preferred_node_id": "node-2"}, timeout=300)
            wrong_archive_refused = st_bad != 200 and "not to its registered SHA-256" in json.dumps(bad_err)
            assert wrong_archive_refused, (st_bad, bad_err)
            # A node may still be finishing a download it began while this base was the default: its
            # volume stays incomplete until it is given up.
            deadline = time.monotonic() + 120
            while lvs_named(bad_ver) and time.monotonic() < deadline:
                assert all("ortam.incomplete" in tags.split(",") for _, _, tags in lvs_named(bad_ver)), lvs_named(bad_ver)
                time.sleep(1)
            no_volume_from_wrong_archive = not lvs_named(bad_ver)
            assert no_volume_from_wrong_archive, lvs_named(bad_ver)
            http_json("DELETE", f"{api}/v1/sandboxes/{sbx_w['id']}")

            # With the recorded hash put back, the Sandbox starts on node-2 again, data intact.
            st, _ = http_json("POST", f"{g_url}/start", {"preferred_node_id": "node-2"}, timeout=300)
            assert st == 200
            _, g_sha_final = run_exec_and_wait(g_id, ["bash", "-c", "sha256sum /home/developer/base_gate.bin | cut -d' ' -f1"])
            assert g_sha_final.strip() == g_sha
            http_json("POST", f"{g_url}/stop")
            http_json("DELETE", g_url)

            # GC (zero retention window here): the base nothing uses loses its archive; the default
            # base keeps its own although no Sandbox is on it right now.
            _, gc_bases = collect_garbage(control_cli)
            listed_bases = {b["version"]: b for b in json.loads(run_cmd(control_cli + ["base", "list"]).stdout)["bases"]}
            unused_base_collected = gc_bases["deleted_bases"] == [bad_ver] and listed_bases[bad_ver]["deleted_at"] is not None
            default_base_kept = listed_bases[base_ver]["deleted_at"] is None and listed_bases[base_ver]["default"]
            # The first kernel is kept while a Sandbox of an earlier gate still runs on it.
            listed_kernels = {k["version"]: k for k in json.loads(run_cmd(control_cli + ["kernel", "list"]).stdout)["kernels"]}
            assert listed_kernels[k2_ver]["default"] and listed_kernels[k1_ver]["sandboxes"] == 0 and listed_kernels[k1_ver]["running"] >= 1, listed_kernels
            archive_keys = [o["Key"] for o in s3.list_objects_v2(Bucket="ortam-slice", Prefix="bases/").get("Contents", [])]
            kept_archives = sorted([f"bases/{base_ver}/{base_sha}.img.zst"] + [f"bases/{k['version']}/{k['sha256']}.img.zst" for k in (kernel, kernel_2)])
            assert unused_base_collected and default_base_kept and archive_keys == kept_archives, (gc_bases, listed_bases, archive_keys)

            report["gates"]["14h_base_image"] = {
                "version": base_ver,
                "sha256": base_sha,
                "image_bytes": base["size_bytes"],
                "archive_bytes": base["archive_bytes"],
                "apt_snapshot": base["apt_snapshot"],
                "packages_sha256": base["packages_sha256"],
                "base_add_twice_second_uploads_nothing": True,
                "both_nodes_fetched_and_verified": True,
                "guest_root_fs_gib": root_fs_gib,
                "guest_sshd_or_postgres_packages__modules_dir__machine_id_bytes": pkgs.split(),
                "wiped_base_refetched_on_cold_start": refetched,
                "cold_start_with_refetch_s": refetch_start_s,
                "guest_program": {
                    "probe": "sha256 of /run/ortam-guest/ortam-guest, running guest's exe, mount source fstype first option, ortam-guest on the Sandbox's disk, the disk's serial, blockdev --getro, root touch refused read-only, root remount rw exit code, root dd to the device refused",
                    "node_guest_sha256": host_guest_sha,
                    "on_new_sandbox": guest_on_g,
                    "running_second_sandbox_after_its_node_was_upgraded": guest_on_c_after_upgrade,
                    "upgraded_node_guest_sha256": upgraded_sha,
                    "next_start_on_the_upgraded_node": guest_on_g_upgraded,
                },
                "snapshot_of_running_sandbox": {"status": st_snap_g, "answer": snap_g, "saved": snapshot_of_running_saved, "deleted_status": st_del_snap_g},
                "identity": {
                    "probe": "machine-id, D-Bus machine-id path, SSH host keys, hostname, systemd-networkd state, DHCP clients installed",
                    "first": id_g,
                    "second_first_boot": id_c,
                    "second_warm_restart": id_c_warm,
                    "second_cold_start_from_its_own_save": id_c_cold,
                    "first_cold_start_from_its_own_save": id_g_after,
                    "docker_engine_id_first_and_second": engine_ids,
                    "systemd_random_seed_service_environment": random_seed_env,
                },
                "create_with_unknown_field": {"status": st_unknown_create, "error": unknown.get("error")},
                "data_sha256_matches_after_refetch": data_matches_after_refetch,
                "local_hash_mismatch_start_status": st_tag,
                "local_hash_mismatch_refused": local_hash_mismatch_refused,
                "wrong_archive_start_status": st_bad,
                "wrong_archive_refused": wrong_archive_refused,
                "no_volume_from_wrong_archive": no_volume_from_wrong_archive,
                "unused_base_collected_by_gc": unused_base_collected,
                "default_base_kept_by_gc": default_base_kept,
                "passed": True,
            }
            print("14H:", json.dumps(report["gates"]["14h_base_image"]), flush=True)

        # ================= GATE 14N =================
        if "N" in gates:
            # Its checks ran inside gate 14H, on the same Sandbox: every assertion there held.
            report["gates"]["14n_kernel"] = {
                "host_kernel": kver,
                "first": {k: kernel[k] for k in ("version", "kernel_release", "size_bytes", "archive_bytes", "vmlinuz_sha256")},
                "second": {k: kernel_2[k] for k in ("version", "kernel_release", "size_bytes", "archive_bytes", "vmlinuz_sha256")},
                "both_nodes_fetched_and_verified": nodes_hold_kernel,
                "guest_uname__modules_dir__wireguard_tun_netfilter_loaded__modules_read_only": on_k1,
                "guest_kernel_is_not_the_hosts": on_k1[0] != kver,
                "kernel_move": kernel_moved,
                "running_guest_keeps_its_kernel_after_move": still_on_k1,
                "after_next_start": on_k2,
                "data_intact_across_the_kernel_change": data_matches_after_refetch,
                "passed": True,
            }
            print("14N:", json.dumps(report["gates"]["14n_kernel"]), flush=True)

        # ================= GATE 14L =================
        if "L" in gates:
            gate_14l()

        # ================= GATE 14M =================
        if "M" in gates:
            gate_14m()

        # ================= GATE 14G =================
        if "G" in gates:
            print(">>> Gate 14G: Execute wakes a Stopped Sandbox + cancel kills the process tree + storage outage at Stop heals by itself and the data cold-starts on the other node...", flush=True)
            RETRY_SECS = 5
            procs["control"].terminate()
            procs["control"].wait(timeout=5)
            procs["control"] = spawn_control(save_retry_base_secs=RETRY_SECS)
            st, sbx_g = http_json("POST", "http://127.0.0.1:8080/v1/sandboxes", {"name": "slice-unattended", "size": "small"})
            assert st == 201, sbx_g
            sbx_g_id = sbx_g["id"]
            g_url = f"http://127.0.0.1:8080/v1/sandboxes/{sbx_g_id}"

            def g_activations():
                sql = f"SELECT count(*) FROM activations WHERE sandbox_id = '{sbx_g_id}'"
                return int(run_cmd(["su", "-", "postgres", "-c", f'psql -d ortam_slice -tAc "{sql}"']).stdout.strip())

            def g_exec(argv, timeout_secs=120):
                return run_exec_and_wait(sbx_g_id, argv, timeout_secs=timeout_secs)

            # 1. Execute on a Stopped Sandbox: no Start call is made here at all.
            t_wake = time.monotonic()
            woken_info, woken_out = g_exec(["/bin/echo", "WOKEN"])
            wake_ms = int((time.monotonic() - t_wake) * 1000)
            _, after_wake = http_json("GET", g_url)
            starts_after_wake = g_activations()
            wake_ok = (
                woken_info["outcome"] == "exited"
                and woken_out == "WOKEN\n"
                and after_wake["state"] == "Running"
                and starts_after_wake == 1
            )
            #    Two Executes at once on a Stopped Sandbox: one Start, both commands run.
            st, _ = http_json("POST", f"{g_url}/stop", timeout=300)
            assert st == 200
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                both = list(pool.map(lambda word: g_exec(["/bin/echo", word]), ["FIRST", "SECOND"]))
            _, after_both = http_json("GET", g_url)
            starts_after_both = g_activations()
            one_start_ok = (
                [out for _, out in both] == ["FIRST\n", "SECOND\n"]
                and all(info["outcome"] == "exited" for info, _ in both)
                and after_both["state"] == "Running"
                and starts_after_both == starts_after_wake + 1
            )

            # 2. Cancel a running command with children. The marker 31337 is matched with a bracket
            #    so the counting command does not count itself. Three processes carry it: the shell
            #    (its command line holds the text) and its two children.
            def marked_processes():
                _, out = g_exec(["/bin/bash", "-c", "pgrep -f 'slee[p] 31337' | wc -l"])
                return int(out.strip())

            st, long_exec = http_json("POST", f"{g_url}/executions", {"argv": ["/bin/bash", "-c", "sleep 31337 & sleep 31337 & wait"]})
            assert st == 202, long_exec
            exec_url = f"http://127.0.0.1:8080/v1/executions/{long_exec['id']}"
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and marked_processes() < 3:
                time.sleep(0.2)
            running_before_cancel = marked_processes()
            t_cancel = time.monotonic()
            st_cancel, cancelled = http_json("POST", f"{exec_url}/cancel")
            cancel_ms = int((time.monotonic() - t_cancel) * 1000)
            st_again, cancelled_again = http_json("POST", f"{exec_url}/cancel")
            left_after_cancel = marked_processes()
            _, exec_after = http_json("GET", exec_url)
            #    A command that ended by itself keeps its own outcome when cancelled afterwards.
            st, ended = http_json("POST", f"{g_url}/executions", {"argv": ["/bin/true"]})
            assert st == 202, ended
            ended_url = f"http://127.0.0.1:8080/v1/executions/{ended['id']}"
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and not http_json("GET", ended_url)[1].get("finished"):
                time.sleep(0.1)
            _, cancel_ended = http_json("POST", f"{ended_url}/cancel")
            cancel_ok = (
                running_before_cancel == 3
                and st_cancel == 200
                and cancelled.get("outcome") == "cancelled"
                and cancelled.get("finished") is True
                and (st_again, cancelled_again) == (st_cancel, cancelled)
                and left_after_cancel == 0
                and exec_after.get("outcome") == "cancelled"
                and cancel_ended.get("outcome") == "exited"
                and http_json("GET", g_url)[1]["state"] == "Running"
            )

            # 3. Storage outage at Stop. 64 MiB of random data are written and fsynced, RustFS is
            #    stopped, then the Sandbox is stopped: the Final upload cannot happen.
            g_exec(["/bin/bash", "-c", "dd if=/dev/urandom of=/home/developer/outage.bin bs=1M count=64 conv=fsync status=none && sync"], timeout_secs=300)
            _, sha_out = g_exec(["/bin/bash", "-c", "sha256sum /home/developer/outage.bin | awk '{print $1}'"])
            outage_sha = sha_out.strip()
            _, before_outage = http_json("GET", g_url)
            holder = before_outage["node_id"]
            other = "node-2" if holder == "node-1" else "node-1"
            procs["rustfs"].terminate()
            procs["rustfs"].wait(timeout=20)
            st_stop_g, stopped_g = http_json("POST", f"{g_url}/stop", timeout=600)
            _, failed_g = http_json("GET", g_url)
            outage_stop_ok = (
                st_stop_g == 200
                and stopped_g.get("final_uploaded") is False
                and failed_g["state"] == "Stopped"
                and failed_g["save_status"] == "failed"
                and failed_g["local_ahead_of_s3"] is True
                and failed_g["save_retry"] is not None
                and failed_g["save_retry"]["next_attempt_at"] is not None
            )
            #    While storage is down the retries fail, and status says so.
            retry_while_down = None
            deadline = time.monotonic() + RETRY_SECS * 8 + 120
            while time.monotonic() < deadline:
                _, info = http_json("GET", g_url)
                if (info.get("save_retry") or {}).get("attempts", 0) >= 1:
                    retry_while_down = info["save_retry"]
                    break
                time.sleep(0.5)
            still_failed = http_json("GET", g_url)[1]
            #    Storage comes back. From here on this harness only reads.
            t_back = time.monotonic()
            procs["rustfs"] = spawn_rustfs(STATE_ROOT, 9000, s3_ak, s3_sk)
            healed = None
            deadline = time.monotonic() + RETRY_SECS * 64 + 120
            while time.monotonic() < deadline:
                _, info = http_json("GET", g_url)
                if info["save_status"] == "current" and info["local_ahead_of_s3"] is False:
                    healed = info
                    break
                time.sleep(0.5)
            healed_after_ms = int((time.monotonic() - t_back) * 1000)
            heal_ok = (
                retry_while_down is not None
                and still_failed["save_status"] == "failed"
                and still_failed["state"] == "Stopped"
                and healed is not None
                and healed["state"] == "Stopped"
                and healed["save_retry"] is None
                and healed["restore_point"] is not None
                and healed["restore_point"]["id"] != before_outage.get("restore_point_id")
                and g_activations() == starts_after_both
            )
            #    The saved disk is the one that was stopped: a cold start on the other node has the data.
            st, cold_g = http_json("POST", f"{g_url}/start", {"preferred_node_id": other})
            assert st == 200, cold_g
            _, sha_cold = g_exec(["/bin/bash", "-c", "sha256sum /home/developer/outage.bin | awk '{print $1}'"])
            cold_ok = cold_g.get("restored_from_s3") is True and cold_g.get("node_id") == other and sha_cold.strip() == outage_sha

            report["gates"]["14g_unattended"] = {
                "execute_wakes_stopped": {"wake_ms": wake_ms, "state_after": after_wake["state"], "passed": wake_ok},
                "two_executes_one_start": {"starts": starts_after_both - starts_after_wake, "passed": one_start_ok},
                "cancel": {
                    "processes_before": running_before_cancel,
                    "processes_after": left_after_cancel,
                    "cancel_ms": cancel_ms,
                    "answer": cancelled,
                    "second_cancel_same_answer": (st_again, cancelled_again) == (st_cancel, cancelled),
                    "cancel_of_ended_execution": cancel_ended.get("outcome"),
                    "passed": cancel_ok,
                },
                "storage_outage_at_stop": {
                    "retry_base_secs": RETRY_SECS,
                    "stop_answer": stopped_g,
                    "status_after_stop": {k: failed_g.get(k) for k in ("state", "save_status", "local_ahead_of_s3", "save_retry")},
                    "retry_while_storage_down": retry_while_down,
                    "healed_after_storage_back_ms": healed_after_ms,
                    "status_after_heal": None if healed is None else {k: healed.get(k) for k in ("state", "save_status", "local_ahead_of_s3", "save_retry", "restore_point")},
                    "holder_node": holder,
                    "cold_start_node": cold_g.get("node_id"),
                    "cold_start_restored_from_s3": cold_g.get("restored_from_s3"),
                    "sha256_matches": sha_cold.strip() == outage_sha,
                    "passed": outage_stop_ok and heal_ok and cold_ok,
                },
                "passed": wake_ok and one_start_ok and cancel_ok and outage_stop_ok and heal_ok and cold_ok,
            }
            print("14G:", json.dumps(report["gates"]["14g_unattended"]), flush=True)
            http_json("DELETE", g_url)
            # Its packs go now, so the pack counts of gate 14C are its own.
            collect_garbage(control_cli)

        # ================= GATE 14J =================
        if "J" in gates:
            print(">>> Gate 14J: Sandbox networking: internet out, host / siblings / private ranges blocked, isolated, node restart, UFW + Docker...", flush=True)
            # What sends many packets or connections aims at this host's responder, which the
            # Sandboxes reach as an internet address (lab_responder.py): never at someone else.
            responder = lab_responder.Responder(egress_if)
            responder.__enter__()
            peer = lab_responder.RESPONDER_IP
            CANARY_PORT = 19999
            host_canary = subprocess.Popen(
                [sys.executable, "-m", "http.server", str(CANARY_PORT), "--bind", "0.0.0.0", "--directory", str(STATE_ROOT / "node1" / "kernels")],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            procs["host_canary"] = host_canary
            wait_tcp(host_public_ip, CANARY_PORT, timeout=10.0)

            def net_sandbox(name, node, isolated=False):
                st_c, sbx = http_json("POST", f"{api}/v1/sandboxes", {"name": name, "size": "small", "isolated": isolated})
                assert st_c == 201 and sbx["isolated"] == isolated, sbx
                st_s, started = http_json("POST", f"{api}/v1/sandboxes/{sbx['id']}/start", {"preferred_node_id": node})
                assert st_s == 200 and started["state"] == "Running", started
                return sbx["id"]

            def guest_addr(sid):
                """(interface, address, gateway) of the guest's one network interface."""
                dev, gw = guest_sh(sid, "ip -4 -o route show default | awk '{print $5, $3}'").split()
                addr = guest_sh(sid, f"ip -4 -o addr show dev {dev} | awk '{{print $4}}'").strip().split("/")[0]
                return dev, addr, gw

            def guest_listener(sid):
                guest_sh(sid, "sudo systemd-run --quiet --unit=net-listener python3 -m http.server 8000 --bind 0.0.0.0 --directory /usr/share/doc/bash; for i in $(seq 50); do nc -z 127.0.0.1 8000 && break; sleep 0.1; done; nc -z 127.0.0.1 8000")

            net_a, net_b = net_sandbox("net-a", "node-1"), net_sandbox("net-b", "node-1")
            net_c = net_sandbox("net-c", "node-2")
            dev_a, ip_a, gw_a = guest_addr(net_a)
            dev_b, ip_b, gw_b = guest_addr(net_b)
            dev_c, ip_c, gw_c = guest_addr(net_c)
            assert len({ip_a, ip_b, ip_c}) == 3, (ip_a, ip_b, ip_c)
            for sid in (net_a, net_b, net_c):
                guest_listener(sid)
            # The interface has the kernel's name from the start on (`net.ifnames=0`). Without the
            # kernel's first line the log is not read and the answer is no number.
            kept = "sudo udevadm settle; log=$(sudo dmesg); grep -q 'Linux version' <<<\"$log\" && grep -c 'virtio_net.*renamed from' <<<\"$log\""
            names = [(dev, guest_sh(sid, kept).strip()) for sid, dev in ((net_a, dev_a), (net_b, dev_b), (net_c, dev_c))]
            assert names == [("eth0", "0")] * 3, names

            HOST_PORTS = {"control": 8080, "control_internal": 8081, "node1_rpc": 9101, "node2_rpc": 9102, "ssh1": 2221, "ssh2": 2222, "postgres": 5432, "postgres_drill": 5433, "storage": 9000}
            REACH = {
                "https_by_name": "curl -sS -m 5 -o /dev/null https://example.com/",
                "dns_udp": "dig +time=2 +tries=2 @1.1.1.1 example.com",
                "resolver": "getent hosts example.org",
                "ping_public": "ping -c1 -W3 1.1.1.1",
            }

            def blocked_from(gw, siblings, extra=None):
                probes = {
                    "host_tap_addr_sshd": f"nc -z -w3 {gw} 22",
                    "host_public_addr_sshd": f"nc -z -w3 {host_public_ip} 22",
                    "host_tap_addr_canary": f"nc -z -w3 {gw} {CANARY_PORT}",
                    "host_public_addr_canary": f"nc -z -w3 {host_public_ip} {CANARY_PORT}",
                    "host_tap_addr_ping": f"ping -c1 -W2 {gw}",
                    "host_public_addr_ping": f"ping -c1 -W2 {host_public_ip}",
                    "metadata_tcp": "nc -z -w3 169.254.169.254 80",
                    "metadata_ping": "ping -c1 -W2 169.254.169.254",
                    "rfc1918_10": "ping -c1 -W2 10.0.0.1",
                    "rfc1918_192_168": "ping -c1 -W2 192.168.1.1",
                    "rfc1918_172_16": "ping -c1 -W2 172.20.0.1",
                    "cgnat_100_64": "ping -c1 -W2 100.64.0.1",
                    "host_lan_gateway_ping": f"ping -c1 -W2 {lan_gateway}",
                    "broadcast_ping": "ping -b -c1 -W2 255.255.255.255",
                }
                for label, port in HOST_PORTS.items():
                    probes[f"host_tap_addr_{label}_{port}"] = f"nc -z -w3 {gw} {port}"
                    probes[f"host_public_addr_{label}_{port}"] = f"nc -z -w3 {host_public_ip} {port}"
                for label, (sib_ip, sib_gw) in siblings.items():
                    probes[f"{label}_ping"] = f"ping -c1 -W2 {sib_ip}"
                    probes[f"{label}_tcp_8000"] = f"nc -z -w3 {sib_ip} 8000"
                    probes[f"{label}_tap_addr_sshd"] = f"nc -z -w3 {sib_gw} 22"
                probes.update(extra or {})
                return probes

            def reachability(extra_blocked=None, extra_host_controls=None):
                """The checks every host firewall setup has to pass."""
                from_a = probes_from_guest(net_a, {**REACH, "own_listener": "nc -z 127.0.0.1 8000", **blocked_from(gw_a, {"sibling_same_node": (ip_b, gw_b), "sibling_other_node": (ip_c, gw_c)}, extra_blocked)})
                from_b = probes_from_guest(net_b, {**REACH, "own_listener": "nc -z 127.0.0.1 8000", **blocked_from(gw_b, {"sibling_same_node": (ip_a, gw_a), "sibling_other_node": (ip_c, gw_c)})})
                from_c = probes_from_guest(net_c, {**REACH, "own_listener": "nc -z 127.0.0.1 8000", **blocked_from(gw_c, {"sibling_other_node_a": (ip_a, gw_a), "sibling_other_node_b": (ip_b, gw_b)})})
                # What a blocked probe aims at answers the host itself, so "blocked" is the rules' doing.
                host_controls = probes_from_host({
                    "sshd_on_public_addr": f"nc -z -w3 {host_public_ip} 22",
                    "sshd_on_tap_addr": f"nc -z -w3 {gw_a} 22",
                    "canary_on_public_addr": f"nc -z -w3 {host_public_ip} {CANARY_PORT}",
                    "canary_on_tap_addr": f"nc -z -w3 {gw_a} {CANARY_PORT}",
                    "lan_gateway_ping": f"ping -c1 -W2 {lan_gateway}",
                    **(extra_host_controls or {}),
                })
                to_guest = probes_from_host({
                    "ping_a": f"ping -c1 -W2 {ip_a}", "tcp_8000_a": f"nc -z -w3 {ip_a} 8000",
                    "ping_c": f"ping -c1 -W2 {ip_c}", "tcp_8000_c": f"nc -z -w3 {ip_c} 8000",
                })
                ok = True
                for got in (from_a, from_b, from_c):
                    ok = ok and all(got[k] == ("reached" if k in REACH or k == "own_listener" else "blocked") for k in got)
                ok = ok and all(v == "reached" for v in host_controls.values()) and all(v == "blocked" for v in to_guest.values())
                return {
                    "from_guest_a_node1": from_a, "from_guest_b_node1": from_b, "from_guest_c_node2": from_c,
                    "host_can_reach_what_guests_cannot": host_controls,
                    "from_host_to_guests": to_guest,
                    "forward_policy": run_cmd(["iptables", "-S", "FORWARD"]).stdout.splitlines()[0],
                    "ip_forward": run_cmd(["sysctl", "-n", "net.ipv4.ip_forward"]).stdout.strip(),
                    "passed": ok,
                }

            # The `ortam` CLI against the real system: login with the operator key file, list, exec.
            cli_env = {**os.environ, "XDG_CONFIG_HOME": str(STATE_ROOT / "cli-config"), "HOME": str(STATE_ROOT / "cli-home")}
            def ortam(*args):
                r = subprocess.run([str(BIN_DIR / "ortam"), *args], capture_output=True, text=True, timeout=60, env=cli_env, stdin=subprocess.DEVNULL)
                return {"exit": r.returncode, "stdout": r.stdout.strip()[-400:], "stderr": r.stderr.strip()[-400:]}
            cli_login = ortam("login", "--url", api, "--key-file", str(STATE_ROOT / "operator.key"))
            cli_ls = ortam("ls")
            cli_exec = ortam("exec", net_a, "--", "echo", "ok")
            cli_ok = cli_login["exit"] == 0 and cli_ls["exit"] == 0 and "net-a" in cli_ls["stdout"] and cli_exec["exit"] == 0 and cli_exec["stdout"] == "ok"
            print("14J cli:", json.dumps({"login": cli_login, "ls": cli_ls, "exec": cli_exec}), flush=True)

            plain = reachability()

            # With nodes running and `ip_forward=0`, the packet from outside is still not routed:
            # the node's "forwards for Sandboxes only" rule drops it.
            router_rule = "this host forwards for Sandboxes only"
            router_drops_before = nft_drop_counters("ortam_170")[router_rule] + nft_drop_counters(f"ortam_{BASE2}")[router_rule]
            outside_with_nodes = outside_packet_forwarded()
            router_drops = nft_drop_counters("ortam_170")[router_rule] + nft_drop_counters(f"ortam_{BASE2}")[router_rule] - router_drops_before
            egress_forwarding_now = egress_forwarding.read_text().strip()
            router_ok = outside_with_nodes is False and router_drops >= 1 and egress_forwarding_now == "1"
            assert router_ok, (outside_with_nodes, router_drops, egress_forwarding_now)
            print("14J no host firewall:", json.dumps(plain), flush=True)
            assert plain["passed"] and plain["ip_forward"] == "0", plain

            # A sibling's source address, another MAC, and IPv6: counted and dropped by the node's table.
            drops_before = nft_drop_counters("ortam_170")
            spoof = probes_from_guest(net_a, {"own_address_ping": "ping -c1 -W2 1.1.1.1"})
            guest_sh(net_a, f"sudo ip addr add {ip_b}/32 dev {dev_a}")
            spoof.update(probes_from_guest(net_a, {"sibling_source_address_ping": f"ping -I {ip_b} -c1 -W2 1.1.1.1", "sibling_source_address_tcp": f"nc -z -w3 -s {ip_b} 1.1.1.1 443"}))
            # A spoofed datagram in three fragments is dropped fragment by fragment: the rule runs
            # before the kernel reassembles, so it never joins a sibling's own fragments.
            spoof_rule = "not this Sandbox's own address and MAC"
            before_fragments = nft_drop_counters("ortam_170")[spoof_rule]
            guest_sh(net_a, f"ping -I {ip_b} -c1 -W1 -s 3000 1.1.1.1; true")
            spoofed_fragments_dropped = nft_drop_counters("ortam_170")[spoof_rule] - before_fragments
            guest_sh(net_a, f"sudo ip addr del {ip_b}/32 dev {dev_a}")
            own_mac = guest_sh(net_a, f"cat /sys/class/net/{dev_a}/address").strip()
            guest_sh(net_a, f"sudo ip link set dev {dev_a} address 02:4f:52:00:ff:ff")
            spoof.update(probes_from_guest(net_a, {"other_mac_ping": "ping -c1 -W2 1.1.1.1"}))
            guest_sh(net_a, f"sudo ip link set dev {dev_a} address {own_mac}")
            spoof.update(probes_from_guest(net_a, {"own_mac_again_ping": "ping -c1 -W2 1.1.1.1"}))
            spoof_drops = nft_drop_counters("ortam_170")["not this Sandbox's own address and MAC"] - drops_before["not this Sandbox's own address and MAC"]
            spoof_ok = spoof == {"own_address_ping": "reached", "sibling_source_address_ping": "blocked", "sibling_source_address_tcp": "blocked", "other_mac_ping": "blocked", "own_mac_again_ping": "reached"} and spoof_drops >= 6 and spoofed_fragments_dropped == 3
            print("14J spoofing:", json.dumps(spoof), spoof_drops, flush=True)
            assert spoof_ok, (spoof, spoof_drops, spoofed_fragments_dropped)

            # ARP is below the table. The host answers on a VM's interface for that interface's
            # address only: asked for its public address there, it stays silent.
            arp_public, arp_gateway = guest_sh(
                net_a,
                f"sudo ip route add {host_public_ip}/32 dev {dev_a}; ping -c1 -W1 {host_public_ip} >/dev/null 2>&1; ip neigh show {host_public_ip} dev {dev_a}; "
                f"sudo ip route del {host_public_ip}/32 dev {dev_a}; echo '|'; ip neigh show {gw_a} dev {dev_a}",
            ).split("|")
            # ARP that names senders the Sandbox made up never reaches the host's neighbour table.
            arp_rule = "ARP that names another sender than this Sandbox"
            arp_drops_before = nft_drop_counters("ortam_170", "arp")[arp_rule]
            forge = (
                "import socket,struct\n"
                f"s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW); s.bind(('{dev_a}',0))\n"
                "for i in range(20):\n"
                "    mac=bytes([2,0,0,0,9,i]); sip=bytes([198,51,100,i+1])\n"
                f"    s.send(b'\\xff'*6+mac+b'\\x08\\x06'+struct.pack('!HHBBH',1,0x0800,6,4,1)+mac+sip+b'\\0'*6+socket.inet_aton('{gw_a}'))\n"
            )
            guest_sh(net_a, f"sudo python3 -c \"{forge}\"; sleep 0.5")
            tap_of_a = next(i["ifname"] for i in json.loads(run_cmd(["ip", "-j", "-4", "addr", "show"]).stdout) if any(a.get("local") == gw_a for a in i["addr_info"]))
            forged_neighbours = [n["dst"] for n in json.loads(run_cmd(["ip", "-j", "neigh", "show", "dev", tap_of_a]).stdout) if n["dst"].startswith("198.51.100.")]
            forged_arp_drops = nft_drop_counters("ortam_170", "arp")[arp_rule] - arp_drops_before
            own_arp_still_works = probes_from_guest(net_a, {"ping_public": "ping -c1 -W3 1.1.1.1"})["ping_public"]
            arp_ok = "lladdr" not in arp_public and "lladdr" in arp_gateway and forged_neighbours == [] and forged_arp_drops == 20 and own_arp_still_works == "reached"
            assert arp_ok, (arp_public, arp_gateway, forged_neighbours, forged_arp_drops, own_arp_still_works)

            # Packets of no connection, ICMP errors and fragments, sent below the guest's own
            # firewall (AF_PACKET). The responder's namespace sees what leaves the egress interface
            # for it: nothing there may have a Sandbox's address as its source, and an ICMP error a
            # Sandbox sends leaves NATed only when it is about the Sandbox's own connection.
            ns_probe = ["ip", "netns", "exec", lab_responder.NETNS, "nft"]
            probe_rules = STATE_ROOT / "ns-probe.nft"
            probe_rules.write_text(
                "table ip probe {\n chain pre {\n  type filter hook prerouting priority -500; policy accept;\n"
                "  ip saddr 10.200.0.0/16 counter comment \"private source\"\n"
                f"  ip saddr {host_public_ip} icmp type destination-unreachable counter comment \"icmp error from the host\"\n"
                " }\n}\n")
            run_cmd(ns_probe + ["-f", str(probe_rules)])
            def ns_seen():
                listing = run_cmd(ns_probe + ["list", "table", "ip", "probe"]).stdout
                return {m.group(2): int(m.group(1)) for m in re.finditer(r'counter packets (\d+) bytes \d+ comment "([^"]+)"', listing)}
            def seen_since(before):
                return {k: v - before.get(k, 0) for k, v in ns_seen().items()}
            def tracked(src, sport):
                """The host's tracked UDP connection from src:sport to the responder's sink."""
                return run_cmd(["conntrack", "-L", "-s", src, "-p", "udp", "--sport", str(sport)], check=False).stdout.strip()
            guest_sh(net_a, f"cat > /tmp/raw.py <<'EOF'\n{GUEST_RAW_SENDER}\nEOF\nping -c1 -W1 {gw_a} >/dev/null 2>&1; true")
            gw_mac_a = guest_sh(net_a, f"ip neigh show {gw_a} dev {dev_a} | awk '{{print $3}}'").strip()
            raw_a = f"sudo python3 /tmp/raw.py {dev_a} {ip_a} {gw_mac_a}"
            untracked_rule, foreign_rule = "invalid or untracked: no connection to NAT it by", "an ICMP error about a connection that is not this Sandbox's"
            fragment_rule = "IP fragments, which the host would hold in one reassembly pool for all"
            peer_ip = lab_responder.RESPONDER_IP
            send_udp = "import socket; s=socket.socket(2,2); s.bind(('',{port})); s.sendto(b'x', ('" + peer_ip + "', 4444))"
            counters_before, seen_before = nft_drop_counters("ortam_170"), ns_seen()
            guest_sh(net_a, f"{raw_a} rst {peer_ip}; {raw_a} fin {peer_ip}; {raw_a} icmp_orphan {peer_ip}")
            # A sibling's connection (a datagram to the responder's sink, which never answers) and the
            # host's own: guest A sends an ICMP error about each, as if the responder had sent it.
            guest_sh(net_b, f"python3 -c \"{send_udp.format(port=40100)}\"")
            run_cmd([sys.executable, "-c", send_udp.format(port=40200)])
            tracked_before_forging = {"sibling": tracked(ip_b, 40100), "host": tracked(host_public_ip, 40200)}
            guest_sh(net_a, f"{raw_a} icmp_about {peer_ip} {ip_b} 40100; {raw_a} icmp_about {peer_ip} {host_public_ip} 40200; sleep 0.5")
            counters_after = nft_drop_counters("ortam_170")
            untracked = {
                "sent": ["tcp rst", "tcp fin", "icmp error of no connection", "icmp error about a sibling's connection", "icmp error about the host's connection"],
                "tracked_before_forging": tracked_before_forging,
                "dropped_as_invalid": counters_after.get(untracked_rule, 0) - counters_before.get(untracked_rule, 0),
                "dropped_as_about_another_connection": counters_after.get(foreign_rule, 0) - counters_before.get(foreign_rule, 0),
                "seen_leaving_the_egress_interface": seen_since(seen_before),
            }
            # An ICMP error about the Sandbox's own connection (a host behind it with a smaller MTU
            # sends these) leaves NATed into that connection.
            guest_sh(net_a, f"python3 -c \"{send_udp.format(port=40300)}\"")
            own_tracked, seen_before = tracked(ip_a, 40300), ns_seen()
            guest_sh(net_a, f"{raw_a} icmp_about {peer_ip} {ip_a} 40300; sleep 0.5")
            own = {"tracked": own_tracked, "seen_leaving_the_egress_interface": seen_since(seen_before)}
            # A connection the Sandbox begins while the node's table is missing is not NATed, and the
            # kernel never NATs a connection it already tracks. Once the table is back, guest_egress
            # drops what it still sends. Guest A pings the host's public address every 2 ms, which
            # answers only while the table is missing; at the first answer it opens a new connection
            # every millisecond for 0.5 s. Before each try the caps' new-connection burst is let fill
            # up again (B / R seconds), so the connections begun in the gap get through the caps.
            guard_rule = "a Sandbox address after NAT: a connection the table did not see begin"
            caps_listing = run_cmd(["nft", "list", "table", "inet", "ortam_170_caps"]).stdout
            rate, burst = map(int, re.search(rf'iifname "{tap_of_a}" limit rate over (\d+)/second burst (\d+) packets', caps_listing).groups())
            gap = {"tries": 0, "unnated": [], "caps_rate_and_burst": [rate, burst]}
            def gap_connections(entries):
                tokens = lambda e: e.split()
                return sorted(int(next(t for t in tokens(e) if t.startswith("sport="))[6:]) for e in entries
                              if tokens(e).count(f"dst={ip_a}") == 1 and f"dst={peer_ip}" in tokens(e) and "dport=4444" in tokens(e))
            gap_stream = (
                "import os, select, socket, struct, sys, time\n"
                "def csum(b):\n    s = sum(struct.unpack('!%dH' % (len(b) // 2), b))\n"
                "    while s >> 16:\n        s = (s & 0xffff) + (s >> 16)\n    return ~s & 0xffff\n"
                "host, peer, port = sys.argv[1], sys.argv[2], int(sys.argv[3])\n"
                "icmp = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)\n"
                "ident, seq, end = os.getpid() & 0xffff, 0, time.time() + 20\n"
                "print('ready', flush=True)\n"
                "while time.time() < end:\n"
                "    seq = (seq + 1) & 0xffff\n"
                "    h = struct.pack('!BBHHH', 8, 0, 0, ident, seq) + b'gap'*4\n"
                "    icmp.sendto(h[:2] + struct.pack('!H', csum(h)) + h[4:], (host, 0))\n"
                "    if select.select([icmp], [], [], 0.002)[0]:\n"
                "        got = icmp.recv(2048)\n"
                "        if got[20] == 0 and struct.unpack('!H', got[24:26])[0] == ident:\n"
                "            break\n"
                "else:\n    print('no gap'); sys.exit(1)\n"
                "first, end = port, time.time() + 0.5\n"
                "while time.time() < end:\n"
                "    s = socket.socket(2, 2); s.bind(('', port)); port += 1\n"
                "    s.sendto(b'x', (peer, 4444)); s.close(); time.sleep(0.001)\n"
                "print('sent', port - first, flush=True)\n")
            while not gap["unnated"] and gap["tries"] < 3:
                first_port = 41000 + 5000 * gap["tries"]
                gap["tries"] += 1
                run_cmd(["conntrack", "-D", "-s", ip_a, "-p", "udp", "--dport", "4444"], check=False)
                time.sleep(burst / rate + 1)
                seen_before = ns_seen()
                st_x, stream = http_json("POST", f"{api}/v1/sandboxes/{net_a}/executions",
                    {"argv": ["sudo", "python3", "-c", gap_stream, host_public_ip, peer_ip, str(first_port)], "timeout_secs": 30})
                assert st_x == 202, stream
                ready_by = time.monotonic() + 30
                while "ready" not in exec_stdout(stream["id"]):
                    assert time.monotonic() < ready_by, "the stream did not start"
                    time.sleep(0.02)
                deleted = time.monotonic()
                run_cmd(["nft", "delete", "table", "inet", "ortam_170"])
                while run_cmd(["nft", "list", "table", "inet", "ortam_170"], check=False).returncode != 0:
                    assert time.monotonic() - deleted < 10, "the node did not put its table back"
                    time.sleep(0.005)
                gap["table_back_after_ms"] = round((time.monotonic() - deleted) * 1000)
                done_by = time.monotonic() + 30
                while not http_json("GET", f"{api}/v1/executions/{stream['id']}")[1].get("finished"):
                    assert time.monotonic() < done_by, "the stream did not end"
                    time.sleep(0.1)
                gap["stream"] = exec_stdout(stream["id"]).split()
                # What the gap let out un-NATed reached the responder: the place the checks look at sees it.
                gap["seen_leaving_the_egress_interface_in_the_gap"] = seen_since(seen_before)
                gap["unnated"] = gap_connections(run_cmd(["conntrack", "-L", "-s", ip_a, "-p", "udp"], check=False).stdout.splitlines())
            # A check that could not make a connection in the gap did not run: it fails, and says why.
            if not gap["unnated"]:
                gap["not_run"] = ("the host did not answer guest A's pings on its public address while the table was missing"
                                  if "gap" in gap.get("stream", []) and "no" in gap.get("stream", []) else "no connection began in the gap in 3 tries")
            # One datagram from each of up to 5 of them, with the caps' burst full again.
            time.sleep(burst / rate + 1)
            resend_from = gap["unnated"][:5]
            seen_before, guard_before = ns_seen(), nft_drop_counters("ortam_170").get(guard_rule, 0)
            guest_sh(net_a, "python3 -c \"import socket\nfor p in " + repr(resend_from) + ":\n    s=socket.socket(2,2); s.bind(('',p)); s.sendto(b'z', ('" + peer_ip + "', 4444)); s.close()\"; sleep 0.5")
            gap.update({"resent_from": resend_from, "seen_leaving_the_egress_interface_after": seen_since(seen_before),
                        "dropped_by_the_rule": nft_drop_counters("ortam_170").get(guard_rule, 0) - guard_before})
            # The stream's connections would count against guest A's caps in later checks.
            run_cmd(["conntrack", "-D", "-s", ip_a, "-p", "udp", "--dport", "4444"], check=False)
            # The table was loaded again, so its counters started from zero: later deltas start here.
            drops_before = nft_drop_counters("ortam_170")
            # Fragments, half of them first and half later ones, each of its own datagram: the host
            # would keep every one for its reassembly time, in the one pool all its interfaces share
            # (about 1.9 KiB each: without the rule the pool fills to its 4 MiB limit; another
            # host's fragment arriving meanwhile is allowed for).
            # At least 5500 of the 6000 are dropped by the rule: the tap's backlog may drop a few
            # before it, which never reach the pool either; a rule for only first or only later
            # fragments drops 3000.
            frag_mem = lambda: int(next(l for l in Path("/proc/net/sockstat").read_text().splitlines() if l.startswith("FRAG:")).split()[4])
            fragments = {"pool_bytes_before": frag_mem(), "pool_limit": int(Path("/proc/sys/net/ipv4/ipfrag_high_thresh").read_text())}
            before = nft_drop_counters("ortam_170").get(fragment_rule, 0)
            fragments["sender"] = guest_sh(net_a, f"{raw_a} frags {peer_ip} 6000 1000").strip()
            time.sleep(0.5)
            fragments["dropped_by_the_rule"] = nft_drop_counters("ortam_170").get(fragment_rule, 0) - before
            fragments["pool_bytes_after"] = frag_mem()
            # The host's own fragmented traffic is reassembled in that pool: its large ping is answered.
            fragments["host_ping_3000_bytes"] = probes_from_host({"answered": f"ping -c3 -W2 -s 3000 {peer_ip}"})["answered"]
            # Path MTU: the responder's namespace sends UDP port 9 on to a hop behind a 1400-byte
            # link, so it answers a datagram too large for that link with an ICMP error, which reaches
            # the Sandbox through the egress interface as the reply to its connection.
            ns = ["ip", "-n", lab_responder.NETNS]
            pmtu_rules = STATE_ROOT / "ns-pmtu.nft"
            pmtu_rules.write_text("table ip pmtu {\n chain pre {\n  type nat hook prerouting priority dstnat; policy accept;\n  udp dport 9 dnat to 203.0.113.81\n }\n}\n")
            for cmd in (
                ns + ["link", "add", "opmtu0", "type", "dummy"], ns + ["link", "set", "opmtu0", "mtu", "1400", "up"], ns + ["route", "add", "203.0.113.81/32", "dev", "opmtu0"],
                ["ip", "netns", "exec", lab_responder.NETNS, "sysctl", "-qw", "net.ipv4.conf.all.forwarding=1"],
                ns_probe + ["-f", str(pmtu_rules)],
            ):
                run_cmd(cmd)
            # IP_MTU_DISCOVER (10), IP_PMTUDISC_DO (2) and IP_MTU (14): Python 3.12 names none of them.
            pmtu = guest_sh(net_a, (
                "python3 - <<'EOF'\nimport socket, time\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
                "s.setsockopt(socket.IPPROTO_IP, 10, 2)\n"
                f"s.connect(('{peer_ip}', 9))\n"
                "for _ in range(20):\n"
                "    try:\n        s.send(b'x' * 1472)\n    except OSError:\n        pass\n"
                "    if s.getsockopt(socket.IPPROTO_IP, 14) < 1500:\n        break\n"
                "    time.sleep(0.25)\n"
                "print(s.getsockopt(socket.IPPROTO_IP, 14))\nEOF"
            )).strip()
            run_cmd(ns + ["link", "del", "opmtu0"])
            run_cmd(ns_probe + ["delete", "table", "ip", "pmtu"])
            run_cmd(ns_probe + ["delete", "table", "ip", "probe"])
            not_a_connection = {"untracked": untracked, "own_connection_icmp_error": own, "begun_while_the_table_was_missing": gap, "fragments": fragments, "path_mtu_learned_from_a_router_outside": pmtu}
            not_a_connection_ok = (
                all(tracked_before_forging.values()) and untracked["dropped_as_invalid"] >= 3 and untracked["dropped_as_about_another_connection"] == 2
                and untracked["seen_leaving_the_egress_interface"] == {"private source": 0, "icmp error from the host": 0}
                and bool(own_tracked) and own["seen_leaving_the_egress_interface"] == {"private source": 0, "icmp error from the host": 1}
                and "not_run" not in gap and bool(resend_from) and gap["seen_leaving_the_egress_interface_in_the_gap"]["private source"] > 0
                and gap["seen_leaving_the_egress_interface_after"]["private source"] == 0 and gap["dropped_by_the_rule"] >= len(resend_from)
                and fragments["sender"] == "sent 6000" and fragments["dropped_by_the_rule"] >= 5500
                and fragments["pool_bytes_after"] - fragments["pool_bytes_before"] < 64 * 1024
                and fragments["host_ping_3000_bytes"] == "reached" and pmtu == "1400"
            )
            print("14J not a connection:", json.dumps(not_a_connection), flush=True)
            assert not_a_connection_ok, not_a_connection

            # IPv6. The node turns IPv6 off on a VM's interface, so the host's IPv6 stack does not
            # even look at what the guest sends. The table's rule is what holds when something turns
            # it back on (`sysctl net.ipv6.conf.all.disable_ipv6=0` does, for every interface): the
            # second half does exactly that for guest A's interface.
            host_ipv6 = [a["local"] for i in json.loads(run_cmd(["ip", "-j", "-6", "addr", "show", "dev", egress_if, "scope", "global"]).stdout) for a in i["addr_info"] if "local" in a]
            tap_a = next(i["ifname"] for i in json.loads(run_cmd(["ip", "-j", "-4", "addr", "show"]).stdout) if any(a.get("local") == gw_a for a in i["addr_info"]))
            tap_ipv6_sysctl = Path(f"/proc/sys/net/ipv6/conf/{tap_a}/disable_ipv6")
            tap_ipv6_off = tap_ipv6_sysctl.read_text().strip() == "1"
            tap_has_no_ipv6_addr = not any(i.get("addr_info") for i in json.loads(run_cmd(["ip", "-j", "-6", "addr", "show", "dev", tap_a]).stdout))
            guest_sh(net_a, f"sudo ip -6 addr add 2001:db8::2/64 dev {dev_a} nodad; sudo ip -6 route replace default dev {dev_a}")
            ipv6_targets = {"public_resolver_ping": "ping -6 -c2 -W2 2606:4700:4700::1111", "https_ipv6_only": "curl -6 -sS -m 4 -o /dev/null https://one.one.one.one/"}
            if host_ipv6:
                ipv6_targets.update({"host_global_addr_ping": f"ping -6 -c2 -W2 {host_ipv6[0]}", "host_global_addr_sshd": f"nc -6 -z -w3 {host_ipv6[0]} 22"})
            ipv6 = probes_from_guest(net_a, ipv6_targets)
            tap_ipv6_sysctl.write_text("0")
            deadline = time.monotonic() + 10
            while True:
                tap_ll = [a["local"] for i in json.loads(run_cmd(["ip", "-j", "-6", "addr", "show", "dev", tap_a, "scope", "link"]).stdout) for a in i.get("addr_info", []) if "local" in a and not a.get("tentative")]
                if tap_ll:
                    break
                assert time.monotonic() < deadline, "the host got no IPv6 link-local address on the TAP"
                time.sleep(0.2)
            ipv6_host_control = probes_from_host({"sshd_on_tap_link_local": f"nc -6 -z -w3 {tap_ll[0]}%{tap_a} 22"})
            ipv6_with_tap_ipv6_on = probes_from_guest(net_a, {
                **ipv6_targets,
                "host_tap_link_local_ping": f"ping -6 -c2 -W2 {tap_ll[0]}%{dev_a}",
                "host_tap_link_local_sshd": f"nc -6 -z -w3 {tap_ll[0]}%{dev_a} 22",
            })
            ipv6_drops = nft_drop_counters("ortam_170")["no IPv6"] - drops_before["no IPv6"]
            tap_ipv6_sysctl.write_text("1")
            guest_sh(net_a, f"sudo ip -6 route del default dev {dev_a}; sudo ip -6 addr del 2001:db8::2/64 dev {dev_a}")
            ipv6_ok = (
                all(v == "blocked" for v in {**ipv6, **ipv6_with_tap_ipv6_on}.values()) and ipv6_host_control == {"sshd_on_tap_link_local": "reached"}
                and ipv6_drops >= 4 and tap_ipv6_off and tap_has_no_ipv6_addr and bool(host_ipv6)
            )
            print("14J ipv6:", json.dumps(ipv6), json.dumps(ipv6_with_tap_ipv6_on), ipv6_drops, flush=True)
            assert ipv6_ok, (ipv6, ipv6_with_tap_ipv6_on, ipv6_host_control, ipv6_drops, tap_ipv6_off, tap_has_no_ipv6_addr)

            # An isolated Sandbox has no interface to send from; Executions and SSH reach it over vsock.
            taps_before_iso = sorted(l["ifname"] for l in json.loads(run_cmd(["ip", "-j", "link", "show"]).stdout) if l["ifname"].startswith("otap"))
            net_iso = net_sandbox("net-isolated", "node-1", isolated=True)
            taps_with_iso = sorted(l["ifname"] for l in json.loads(run_cmd(["ip", "-j", "link", "show"]).stdout) if l["ifname"].startswith("otap"))
            iso_links = guest_sh(net_iso, "ls /sys/class/net | grep -v -e '^lo$' -e '^docker' | tr '\n' ' '").strip()
            iso = probes_from_guest(net_iso, {
                "tcp_public": "nc -z -w3 1.1.1.1 443",
                "https_by_name": "curl -sS -m 5 -o /dev/null https://example.com/",
                "dns_udp": "dig +time=2 +tries=1 @1.1.1.1 example.com",
                "resolver": "getent hosts example.org",
                "ping_public": "ping -c1 -W2 1.1.1.1",
                "ping_host": f"ping -c1 -W2 {host_public_ip}",
                "ping_ipv6": "ping -6 -c1 -W2 2606:4700:4700::1111",
                "exec_works": "true",
            })
            st, _ = http_json("PUT", f"{api}/v1/sandboxes/{net_iso}/ssh-access", {"keys": [{"user_id": "alice", "public_key": client_pub}]})
            assert st == 200
            iso_ssh = run_cmd(ssh_base(2221) + [f"{net_iso}@127.0.0.1", "echo ISOLATED_SSH_OK"], check=False).stdout.strip()
            # Isolated is kept with the Sandbox: the same holds after Stop and a Start on the other node.
            st, _ = http_json("POST", f"{api}/v1/sandboxes/{net_iso}/stop")
            assert st == 200
            st, iso_moved = http_json("POST", f"{api}/v1/sandboxes/{net_iso}/start", {"preferred_node_id": "node-2"})
            assert st == 200 and iso_moved["node_id"] == "node-2", iso_moved
            iso_node2 = probes_from_guest(net_iso, {"tcp_public": "nc -z -w3 1.1.1.1 443", "ping_public": "ping -c1 -W2 1.1.1.1", "exec_works": "true"})
            iso_links_node2 = guest_sh(net_iso, "ls /sys/class/net | grep -v -e '^lo$' -e '^docker' | tr '\n' ' '").strip()
            iso_ok = (
                all(v == ("reached" if k == "exec_works" else "blocked") for k, v in {**iso, **{f"node2_{k}": v for k, v in iso_node2.items() if k != "exec_works"}}.items())
                and iso_node2["exec_works"] == "reached" and iso_links == "" and iso_links_node2 == ""
                and taps_with_iso == taps_before_iso and iso_ssh == "ISOLATED_SSH_OK"
            )
            print("14J isolated:", json.dumps(iso), json.dumps(iso_node2), repr(iso_links), iso_ssh, flush=True)
            assert iso_ok, (iso, iso_node2, iso_links, iso_links_node2, taps_before_iso, taps_with_iso, iso_ssh)
            http_json("DELETE", f"{api}/v1/sandboxes/{net_iso}")

            # node-1 restarts while guest A pings at 50 packets/s and downloads over one TCP connection.
            def node_table(table="ortam_170"):
                """The kernel's printing of a node's table without packet counts; None when there is none."""
                listed = [run_cmd(["nft", "-s", "list", "table", family, table], check=False) for family in ("inet", "arp")]
                return "".join(r.stdout for r in listed) if all(r.returncode == 0 for r in listed) else None

            table_before = node_table()
            assert table_before and "from_guest" in table_before
            guest_sh(net_a, f"sudo systemd-run --quiet --unit=gap-ping bash -c 'ping -D -i 0.02 -c 900 -W 1 {peer} > /tmp/gap_ping.txt 2>&1'; "
                            f"sudo systemd-run --quiet --unit=gap-tcp bash -c \"curl -sS --limit-rate 100k -o /dev/null -w '%{{size_download}} %{{time_total}} %{{http_code}}' 'http://{peer}/1800000' > /tmp/gap_tcp.txt 2>&1\"")
            time.sleep(4)
            n1_log_mark = (n1_dir / "node.log").stat().st_size
            t_down = time.time()
            procs["node1"].terminate()
            procs["node1"].wait(timeout=5)
            table_while_down = node_table() == table_before
            time.sleep(2)
            t_up = time.time()
            p_n1, _, _ = spawn_node("node-1", 9101, 2221, 170, "node1")
            procs["node1"] = p_n1
            time.sleep(16)
            ping_summary = guest_sh(net_a, "for i in $(seq 100); do systemctl is-active --quiet gap-ping gap-tcp || break; sleep 0.2; done; tail -n 3 /tmp/gap_ping.txt")
            reply_times = [float(t) for t in guest_sh(net_a, "awk -F'[][]' '/bytes from/ {print $2}' /tmp/gap_ping.txt").split()]
            tcp_txt = guest_sh(net_a, "cat /tmp/gap_tcp.txt").split()
            sent, received = map(int, re.search(r"(\d+) packets transmitted, (\d+) received", ping_summary).groups())
            assert len(reply_times) == received, (len(reply_times), received)
            gaps = [b - a for a, b in zip(reply_times, reply_times[1:])]
            n1_log_after = (n1_dir / "node.log").read_bytes()[n1_log_mark:].decode(errors="replace")
            table_found_on_restart = re.search(r"Sandbox network is set up table_was=(\w+)", re.sub(r"\x1b\[[0-9;]*m", "", n1_log_after)).group(1)
            restart = {
                "ping_interval_ms": 20,
                "ping_sent": sent,
                "ping_received": received,
                "ping_lost": sent - received,
                "longest_gap_between_replies_ms": round(max(gaps) * 1000, 1),
                "node_down_secs": round(t_up - t_down, 2),
                "tcp_download_bytes": int(tcp_txt[0]),
                "tcp_download_secs": float(tcp_txt[1]),
                "tcp_download_http_status": tcp_txt[2],
                "same_table_while_node_down": table_while_down,
                "table_state_the_restarted_node_found": table_found_on_restart,
                "same_table_after_restart": node_table() == table_before,
            }
            restart_ok = (
                sent == 900 and sent - received <= 2 and max(gaps) < 0.2
                and restart["tcp_download_bytes"] == 1800000 and tcp_txt[2] == "200"
                and table_while_down and table_found_on_restart == "InPlace" and restart["same_table_after_restart"]
            )
            print("14J node restart:", json.dumps(restart), flush=True)
            assert restart_ok, restart

            # Something else changes the node's table: deletes it (`nft flush ruleset` does), or empties
            # it and leaves the table itself. The node hears of every ruleset change and puts it back.
            def put_back_after(change):
                time.sleep(3)  # the node waits 1 s between two checks; start from a quiet state
                run_cmd(["nft", *change, "ortam_170", *(["from_guest"] if "chain" in change else [])])
                t0 = time.monotonic()
                while node_table() != table_before:
                    assert time.monotonic() - t0 < 20, f"node-1 did not put its table back after nft {change}"
                    time.sleep(0.005)
                return round((time.monotonic() - t0) * 1000)

            put_back_ms = {
                "nft delete table inet": put_back_after(["delete", "table", "inet"]),
                "nft flush table inet": put_back_after(["flush", "table", "inet"]),
                "nft flush chain inet from_guest": put_back_after(["flush", "chain", "inet"]),
                "nft delete table arp": put_back_after(["delete", "table", "arp"]),
            }
            after_reload = probes_from_guest(net_a, {"ping_public": "ping -c1 -W3 1.1.1.1", "host_public_addr_sshd": f"nc -z -w3 {host_public_ip} 22", "sibling_ping": f"ping -c1 -W2 {ip_b}"})
            reload_ok = after_reload == {"ping_public": "reached", "host_public_addr_sshd": "blocked", "sibling_ping": "blocked"} and max(put_back_ms.values()) < 1000
            print("14J table put back (ms):", json.dumps(put_back_ms), flush=True)
            assert reload_ok, (after_reload, put_back_ms)

            # ---- The node cannot load its table (its `nft` fails) and the table is gone: the VMs'
            # interfaces go down until the table is back. Executions and SSH go on.
            def link_is_up(tap):
                return "UP" in json.loads(run_cmd(["ip", "-j", "link", "show", "dev", tap]).stdout)[0]["flags"]

            def node1_fault():
                return next(n for n in http_json("GET", f"{api}/v1/nodes")[1]["nodes"] if n["id"] == "node-1")["network_fault"]

            def wait_until(what, cond, secs=20):
                t0 = time.monotonic()
                while not cond():
                    assert time.monotonic() - t0 < secs, f"timed out waiting for {what}"
                    time.sleep(0.005)
                return round((time.monotonic() - t0) * 1000)

            time.sleep(3)
            st, _ = http_json("PUT", f"{api}/v1/sandboxes/{net_a}/ssh-access", {"keys": [{"user_id": "alice", "public_key": client_pub}]})
            assert st == 200 and link_is_up(tap_a) and node1_fault() is None
            (n1_dir / "nft-broken").touch()
            run_cmd(["nft", "delete", "table", "inet", "ortam_170"])
            links_down_after_ms = wait_until("guest A's interface down", lambda: not link_is_up(tap_a))
            wait_until("node-1 reporting the fault", lambda: node1_fault() is not None, secs=15)
            fault_reported = node1_fault()
            while_broken = probes_from_guest(net_a, {
                "exec_works": "true", "ping_public": "ping -c1 -W2 1.1.1.1", "tcp_public": "nc -z -w3 1.1.1.1 443",
                "host_public_addr_sshd": f"nc -z -w3 {host_public_ip} 22", "host_tap_addr_sshd": f"nc -z -w3 {gw_a} 22", "sibling_ping": f"ping -c1 -W2 {ip_b}",
            })
            ssh_while_broken = run_cmd(ssh_base(2221) + [f"{net_a}@127.0.0.1", "echo SSH_WHILE_BROKEN"], check=False).stdout.strip()
            other_node_while_broken = probes_from_guest(net_c, {"ping_public": "ping -c1 -W3 1.1.1.1"})
            st_c, refused_sbx = http_json("POST", f"{api}/v1/sandboxes", {"name": "net-refused", "size": "small"})
            st_refused, why_refused = http_json("POST", f"{api}/v1/sandboxes/{refused_sbx['id']}/start", {"preferred_node_id": "node-1"})
            table_while_broken = node_table()
            (n1_dir / "nft-broken").unlink()
            back_after_ms = wait_until("node-1's table and guest A's interface back", lambda: node_table() == table_before and link_is_up(tap_a))
            wait_until("node-1 reporting no fault", lambda: node1_fault() is None, secs=15)
            after_recovery = probes_from_guest(net_a, {"ping_public": "ping -c1 -W3 1.1.1.1", "https_by_name": "curl -sS -m 5 -o /dev/null https://example.com/", "host_public_addr_sshd": f"nc -z -w3 {host_public_ip} 22", "sibling_ping": f"ping -c1 -W2 {ip_b}"})
            http_json("DELETE", f"{api}/v1/sandboxes/{refused_sbx['id']}")
            # The same, and the node is restarted while its links are down: the new process brings
            # them up once it has loaded the table.
            time.sleep(3)
            (n1_dir / "nft-broken").touch()
            run_cmd(["nft", "delete", "table", "inet", "ortam_170"])
            wait_until("guest A's interface down again", lambda: not link_is_up(tap_a))
            procs["node1"].terminate()
            procs["node1"].wait(timeout=5)
            link_up_while_node_down = link_is_up(tap_a)
            (n1_dir / "nft-broken").unlink()
            p_n1, _, _ = spawn_node("node-1", 9101, 2221, 170, "node1")
            procs["node1"] = p_n1
            wait_until("the restarted node-1's table and guest A's interface", lambda: node_table() == table_before and link_is_up(tap_a))
            time.sleep(3.5)  # allow heartbeat reconciliation
            after_restart_recovery = probes_from_guest(net_a, {"ping_public": "ping -c1 -W3 1.1.1.1", "host_public_addr_sshd": f"nc -z -w3 {host_public_ip} 22"})
            fail_closed = {
                "node_restarted_while_links_were_down": {"link_up_while_node_down": link_up_while_node_down, "guest_a_after_restart": after_restart_recovery},
                "links_down_after_table_loss_ms": links_down_after_ms,
                "fault_in_v1_nodes": fault_reported,
                "table_while_nft_fails": "absent" if table_while_broken is None else "present",
                "guest_a_while_nft_fails": while_broken,
                "ssh_to_guest_a_while_nft_fails": ssh_while_broken,
                "guest_on_other_node_while_nft_fails": other_node_while_broken,
                "start_on_the_node_while_nft_fails": {"status": st_refused, "answer": json.dumps(why_refused)[:300]},
                "table_and_link_back_after_nft_works_ms": back_after_ms,
                "guest_a_after": after_recovery,
            }
            fail_closed_ok = (
                all(v == ("reached" if k == "exec_works" else "blocked") for k, v in while_broken.items()) and ssh_while_broken == "SSH_WHILE_BROKEN"
                and other_node_while_broken == {"ping_public": "reached"} and table_while_broken is None and "nft" in fault_reported and fault_reported.startswith("Sandbox interfaces are down: ")
                and st_refused != 200 and links_down_after_ms < 1000
                and link_up_while_node_down is False and after_restart_recovery == {"ping_public": "reached", "host_public_addr_sshd": "blocked"}
                and after_recovery == {"ping_public": "reached", "https_by_name": "reached", "host_public_addr_sshd": "blocked", "sibling_ping": "blocked"}
            )
            print("14J fail closed:", json.dumps(fail_closed), flush=True)
            assert fail_closed_ok, fail_closed

            # ---- The node's `nft` hangs on the caps table, and both tables are deleted. A command
            # has 10 s; then the check fails and the VMs' interfaces go down.
            def caps_table(table="ortam_170_caps"):
                r = run_cmd(["nft", "-s", "list", "table", "inet", table], check=False)
                return r.stdout if r.returncode == 0 else None

            time.sleep(3)
            caps_before = caps_table()
            assert caps_before and link_is_up(tap_a) and node1_fault() is None
            (n1_dir / "nft-hang-caps").touch()
            run_cmd(["nft", "delete", "table", "inet", "ortam_170_caps"])
            run_cmd(["nft", "delete", "table", "inet", "ortam_170"])
            hung_links_down_after_ms = wait_until("guest A's interface down while nft hangs", lambda: not link_is_up(tap_a), secs=15)
            hung_fault_after_ms = hung_links_down_after_ms + wait_until("node-1 reporting the fault while nft hangs", lambda: node1_fault() is not None, secs=15)
            hung_fault = node1_fault()
            while_hung = probes_from_guest(net_a, {"exec_works": "true", "ping_public": "ping -c1 -W2 1.1.1.1", "host_public_addr_sshd": f"nc -z -w3 {host_public_ip} 22"})
            caps_while_hung = caps_table()
            (n1_dir / "nft-hang-caps").unlink()
            hung_back_after_ms = wait_until("node-1's tables and guest A's interface back after the hang", lambda: node_table() == table_before and caps_table() == caps_before and link_is_up(tap_a), secs=40)
            wait_until("node-1 reporting no fault after the hang", lambda: node1_fault() is None, secs=15)
            after_hang = probes_from_guest(net_a, {"ping_public": "ping -c1 -W3 1.1.1.1", "https_by_name": "curl -sS -m 5 -o /dev/null https://example.com/", "host_public_addr_sshd": f"nc -z -w3 {host_public_ip} 22", "sibling_ping": f"ping -c1 -W2 {ip_b}"})
            nft_hangs = {
                "links_down_after_ms": hung_links_down_after_ms,
                "fault_in_v1_nodes_after_ms": hung_fault_after_ms,
                "fault_in_v1_nodes": hung_fault,
                "caps_table_while_nft_hangs": "absent" if caps_while_hung is None else "present",
                "guest_a_while_nft_hangs": while_hung,
                "tables_and_link_back_after_nft_answers_ms": hung_back_after_ms,
                "guest_a_after": after_hang,
            }
            nft_hangs_ok = (
                hung_links_down_after_ms < 15000 and "did not finish" in hung_fault and caps_while_hung is None
                and while_hung == {"exec_works": "reached", "ping_public": "blocked", "host_public_addr_sshd": "blocked"}
                and after_hang == {"ping_public": "reached", "https_by_name": "reached", "host_public_addr_sshd": "blocked", "sibling_ping": "blocked"}
            )
            print("14J nft hangs:", json.dumps(nft_hangs), flush=True)
            assert nft_hangs_ok, nft_hangs

            # ---- The node's `iptables` hangs. The node's own table is in place, so the interfaces
            # stay up; the fault says so and names what did not answer. The node calls iptables
            # only where Docker's or UFW's chain exists; the UFW part below removes this one.
            run_cmd(["iptables", "-w", "-N", "DOCKER-USER"], check=False)
            (n1_dir / "iptables-hang").touch()
            wait_until("node-1 reporting the hung iptables", lambda: node1_fault() is not None, secs=45)
            firewall_fault = node1_fault()
            link_up_while_iptables_hangs = link_is_up(tap_a)
            while_iptables_hangs = probes_from_guest(net_a, {"ping_public": "ping -c1 -W3 1.1.1.1", "https_by_name": "curl -sS -m 5 -o /dev/null https://example.com/", "host_public_addr_sshd": f"nc -z -w3 {host_public_ip} 22"})
            (n1_dir / "iptables-hang").unlink()
            wait_until("node-1 reporting no fault once iptables answers", lambda: node1_fault() is None, secs=45)
            iptables_hangs = {"fault_in_v1_nodes": firewall_fault, "guest_a_link_up": link_up_while_iptables_hangs, "guest_a_while_iptables_hangs": while_iptables_hangs}
            iptables_hangs_ok = (
                firewall_fault.startswith("Sandbox interfaces are up, but: ") and "iptables" in firewall_fault and "did not finish" in firewall_fault
                and link_up_while_iptables_hangs and while_iptables_hangs == {"ping_public": "reached", "https_by_name": "reached", "host_public_addr_sshd": "blocked"}
            )
            print("14J iptables hangs:", json.dumps(iptables_hangs), flush=True)
            assert iptables_hangs_ok, iptables_hangs

            # ---- The node's sweep of closed connections hangs. Without it nothing bounds what a
            # Sandbox keeps in the host's connection table, so the interfaces go down.
            time.sleep(3)
            assert link_is_up(tap_a) and node1_fault() is None
            (n1_dir / "conntrack-hang").touch()
            sweep_links_down_after_ms = wait_until("guest A's interface down while the sweep hangs", lambda: not link_is_up(tap_a), secs=30)
            wait_until("node-1 reporting the failed sweep", lambda: node1_fault() is not None, secs=15)
            sweep_fault = node1_fault()
            while_sweep_hangs = probes_from_guest(net_a, {"exec_works": "true", "ping_public": "ping -c1 -W2 1.1.1.1"})
            (n1_dir / "conntrack-hang").unlink()
            sweep_back_after_ms = wait_until("guest A's interface back once the sweep works", lambda: link_is_up(tap_a), secs=45)
            wait_until("node-1 reporting no fault after the sweep works", lambda: node1_fault() is None, secs=15)
            after_sweep_hang = probes_from_guest(net_a, {"ping_public": "ping -c1 -W3 1.1.1.1", "host_public_addr_sshd": f"nc -z -w3 {host_public_ip} 22"})
            sweep_hangs = {
                "links_down_after_ms": sweep_links_down_after_ms, "fault_in_v1_nodes": sweep_fault, "guest_a_while_the_sweep_hangs": while_sweep_hangs,
                "link_back_after_conntrack_answers_ms": sweep_back_after_ms, "guest_a_after": after_sweep_hang,
            }
            sweep_hangs_ok = (
                sweep_fault.startswith("Sandbox interfaces are down: closed connections could not be deleted") and sweep_links_down_after_ms < 25000
                and while_sweep_hangs == {"exec_works": "reached", "ping_public": "blocked"}
                and after_sweep_hang == {"ping_public": "reached", "host_public_addr_sshd": "blocked"}
            )
            print("14J sweep hangs:", json.dumps(sweep_hangs), flush=True)
            assert sweep_hangs_ok, sweep_hangs

            # ---- One Sandbox cannot fill the host's connection table. Its share S of the table is
            # split as the node splits it: `cap` open connections, a burst, and `rate` new ones per
            # second (crates/node/src/net.rs, `ConnectionLimits`). First the open ones: guest A opens
            # more connections than its cap (UDP to a documentation address that never answers),
            # slower than the rate so that the count is what stops it.
            conntrack_max = int(Path("/proc/sys/net/netfilter/nf_conntrack_max").read_text())
            share = max(64, min(4096, conntrack_max // 2 // VM_SLOTS))
            cap, burst = share // 2, share // 8
            rate = (share - cap - burst) // 20  # a closed connection is swept within 20 s
            attempts = cap + 400

            def cap_drops():
                """Packets dropped for guest A by the count rule and by the rate rule."""
                listing = run_cmd(["nft", "list", "table", "inet", "ortam_170_caps"]).stdout
                by_count = re.search(rf'iifname "{tap_a}" ct count over {cap} counter packets (\d+)', listing)
                by_rate = re.search(rf'iifname "{tap_a}" limit rate over {rate}/second burst {burst} packets counter packets (\d+)', listing)
                return int(by_count.group(1)), int(by_rate.group(1))

            def tracked_to_testnet():
                return sum("dst=203.0.113.1 " in l for l in run_cmd(["conntrack", "-L", "-s", ip_a], check=False).stdout.splitlines())

            def tracked_of_a():
                return run_cmd(["conntrack", "-L", "-s", ip_a], check=False).stdout.splitlines()

            def open_udp(first_port, count):
                """Guest A sends one datagram to each of `count` ports, at three quarters of its rate."""
                pause = 1 / max(1, rate * 3 // 4)
                guest_sh(net_a, "python3 -c \"import socket, time\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\nfor p in range(%d,%d):\n s.sendto(b'x',('203.0.113.1',p))\n time.sleep(%f)\"" % (first_port, first_port + count, pause), timeout_secs=int(count * pause) + 60)

            time.sleep(35)  # guest A's earlier UDP and ICMP flows have left the table
            # An unanswered UDP flow leaves the table after 30 s. The steps below take longer.
            udp_timeout = Path("/proc/sys/net/netfilter/nf_conntrack_udp_timeout")
            udp_timeout_found = udp_timeout.read_text().strip()
            udp_timeout.write_text("900")
            try:
                tracked_before, host_table_before, drops_before_cap = len(tracked_of_a()), int(run_cmd(["conntrack", "-C"]).stdout), cap_drops()
                open_udp(20000, attempts)
                held = tracked_to_testnet()
                dropped_by_count, dropped_by_rate = (now - before for now, before in zip(cap_drops(), drops_before_cap))
                at_cap = probes_from_guest(net_a, {"new_connection_from_the_capped_guest": "nc -z -w3 1.1.1.1 443"})
                sibling_at_cap = probes_from_guest(net_b, {"https_by_name": "curl -sS -m 5 -o /dev/null https://example.com/", "ping_public": "ping -c1 -W3 1.1.1.1"})
                host_at_cap = probes_from_host({"https": "curl -sS -m 5 -o /dev/null https://example.com/", "ping": "ping -c1 -W3 1.1.1.1"})
                host_table_at_cap = int(run_cmd(["conntrack", "-C"]).stdout)
                # The count is kept across a node restart (which loads the other table again): the
                # guest still holds its connections and still gets no new one.
                procs["node1"].terminate()
                procs["node1"].wait(timeout=5)
                p_n1, _, _ = spawn_node("node-1", 9101, 2221, 170, "node1")
                procs["node1"] = p_n1
                time.sleep(3.5)  # allow heartbeat reconciliation
                drops_before_more = cap_drops()
                open_udp(40000, 100)
                held_after_restart, dropped_after_restart = tracked_to_testnet(), sum(cap_drops()) - sum(drops_before_more)

                # ---- The caps table is deleted while guest A is at its cap. A table that is loaded
                # counts from nothing, so the node first ends the connections the guests hold: the
                # guest gets its cap again, not a second one on top of what it held.
                run_cmd(["nft", "delete", "table", "inet", "ortam_170_caps"])
                caps_back_after_ms = wait_until("node-1's caps table and guest A's interface back", lambda: caps_table() == caps_before and link_is_up(tap_a))
                held_at_reload, all_of_a_at_reload = tracked_to_testnet(), len(tracked_of_a())
                open_udp(45000, attempts)
                held_after_reload = tracked_to_testnet()
                dropped_after_reload = sum(cap_drops())  # the new table's counters started at 0
                at_cap_after_reload = probes_from_guest(net_a, {"new_connection_from_the_capped_guest": "nc -z -w3 1.1.1.1 443"})
                run_cmd(["conntrack", "-D", "-s", ip_a, "-d", "203.0.113.1"], check=False)
            finally:
                udp_timeout.write_text(udp_timeout_found)
            after_cap = probes_from_guest(net_a, {"new_connection": "nc -z -w3 1.1.1.1 443"})
            conn_cap = {
                "host_nf_conntrack_max": conntrack_max, "share_per_sandbox": share, "cap_per_sandbox": cap, "new_per_second": rate, "burst": burst, "connections_attempted": attempts,
                "guest_connections_tracked_before": tracked_before, "tracked_to_the_test_address": held, "dropped_by_the_cap_rule": dropped_by_count, "dropped_by_the_rate_rule": dropped_by_rate,
                "host_table_entries_before_and_at_cap": [host_table_before, host_table_at_cap],
                "after_node_restart_100_more_attempts": {"tracked_to_the_test_address": held_after_restart, "dropped_by_the_cap_and_rate_rules": dropped_after_restart},
                "capped_guest": at_cap, "sibling_guest": sibling_at_cap, "host": host_at_cap, "capped_guest_after_its_connections_ended": after_cap,
            }
            conn_cap_ok = (
                held + dropped_by_count + dropped_by_rate == attempts and cap - 50 <= held <= cap and dropped_by_count + dropped_by_rate >= 400
                and held_after_restart == held and dropped_after_restart == 100
                and at_cap == {"new_connection_from_the_capped_guest": "blocked"} and all(v == "reached" for v in {**sibling_at_cap, **host_at_cap}.values())
                and after_cap == {"new_connection": "reached"}
            )
            print("14J connection cap:", json.dumps(conn_cap), flush=True)
            assert conn_cap_ok, conn_cap
            caps_reload = {
                "caps_table_and_link_back_after_ms": caps_back_after_ms,
                "tracked_to_the_test_address_before": held_after_restart, "tracked_to_the_test_address_at_reload": held_at_reload, "guest_connections_tracked_at_reload": all_of_a_at_reload,
                "connections_attempted_after": attempts, "tracked_to_the_test_address_after": held_after_reload, "dropped_by_the_cap_and_rate_rules_after": dropped_after_reload,
                "capped_guest_after": at_cap_after_reload,
            }
            caps_reload_ok = (
                held_at_reload == 0
                and held_after_reload + dropped_after_reload == attempts and cap - 50 <= held_after_reload <= cap
                and at_cap_after_reload == {"new_connection_from_the_capped_guest": "blocked"}
            )
            print("14J caps table replaced:", json.dumps(caps_reload), flush=True)
            assert caps_reload_ok, caps_reload

            # ---- Closed connections count too. Guest A opens and closes 3000 TCP connections as
            # fast as it can. A closed connection stays in the host's table without counting as
            # open: 120 s by its timeout, and for as long as the guest keeps sending on it. The node
            # deletes a Sandbox's closed connections at every 10-second check and limits new
            # connections per second, so the guest never occupies more than its share. (A guest that
            # replays ACKs on its closed connections is not part of this run: it needs raw sockets
            # that follow each connection's sequence numbers. What the run shows instead is that the
            # entries go while their timeout still has far more than 25 s left, so the timeout,
            # which is all such a guest can stretch, is not what removes them.)
            time.sleep(12)  # the burst allowance is full again
            rate_drops_before_churn = cap_drops()[1]
            guest_sh(net_a, """cat > /tmp/churn.py <<'PY'
import socket, sys, threading, time
# Enough senders to go over the rate (40 new connections a second at 60 slots, 76 at 24) at a
# connection latency of up to 100 ms. The peer is this host's responder.
ATTEMPTS, THREADS = 3000, 16
connected = [0] * THREADS
def work(i):
    for _ in range(ATTEMPTS // THREADS):
        s = socket.socket()
        s.settimeout(0.25)
        try:
            s.connect((sys.argv[1], 80))
            connected[i] += 1
        except OSError:
            pass
        s.close()
threads = [threading.Thread(target=work, args=(i,)) for i in range(THREADS)]
started = time.time()
for t in threads: t.start()
for t in threads: t.join()
print(sum(connected), round(time.time() - started, 1))
PY
rm -f /tmp/churn.txt; sudo systemd-run --quiet --unit=churn bash -c 'python3 /tmp/churn.py """ + peer + """ > /tmp/churn.tmp 2>&1; mv /tmp/churn.tmp /tmp/churn.txt'""")
            closed = lambda entries: [l for l in entries if l.startswith("tcp") and l.split()[3] in ("TIME_WAIT", "CLOSE")]
            tracked_samples, time_wait_longest, closed_most, churn_out, during_churn = [], 0, 0, "", None
            churn_deadline = time.monotonic() + 180
            while not churn_out:
                assert time.monotonic() < churn_deadline, "guest A's connection loop did not finish"
                entries = tracked_of_a()
                tracked_samples.append(len(entries))
                closed_most = max(closed_most, len(closed(entries)))
                # `tcp      6 9 TIME_WAIT src=...`: the third field is the seconds the entry has left.
                time_wait_longest = max([time_wait_longest] + [int(l.split()[2]) for l in entries if l.startswith("tcp") and l.split()[3] == "TIME_WAIT"])
                if len(tracked_samples) == 6:
                    during_churn = {
                        **probes_from_guest(net_b, {"sibling_https_by_name": "curl -sS -m 5 -o /dev/null https://example.com/", "sibling_ping_public": "ping -c1 -W3 1.1.1.1"}),
                        **probes_from_host({"host_https": "curl -sS -m 5 -o /dev/null https://example.com/", "host_ping": "ping -c1 -W3 1.1.1.1"}),
                    }
                churn_out = guest_sh(net_a, "cat /tmp/churn.txt 2>/dev/null || true").strip()
                time.sleep(0.3)
            churn_connected, churn_secs = int(churn_out.split()[0]), float(churn_out.split()[1])
            rate_drops_in_churn = cap_drops()[1] - rate_drops_before_churn
            time.sleep(25)  # two sweeps
            closed_25s_later = len(closed(tracked_of_a()))
            run_cmd(["conntrack", "-D", "-s", ip_a], check=False)
            after_churn = probes_from_guest(net_a, {"new_connection": "nc -z -w3 1.1.1.1 443"})
            churn = {
                "share_per_sandbox": share, "tcp_connections_attempted": 3000, "connected": churn_connected, "loop_secs": churn_secs,
                "guest_entries_in_the_hosts_table_samples": len(tracked_samples), "guest_entries_in_the_hosts_table_most": max(tracked_samples),
                "longest_time_left_of_a_closed_connection_secs": time_wait_longest,
                "closed_connections_tracked_at_most_during": closed_most, "closed_connections_tracked_25s_later": closed_25s_later,
                "new_connections_dropped_by_the_rate_rule": rate_drops_in_churn,
                "sibling_and_host_during": during_churn, "guest_a_after": after_churn,
            }
            churn_ok = (
                len(tracked_samples) >= 6 and max(tracked_samples) <= share and churn_connected >= burst
                and time_wait_longest > 60 and closed_most > 0 and closed_25s_later == 0
                and rate_drops_in_churn > 0 and during_churn is not None and all(v == "reached" for v in during_churn.values())
                and after_churn == {"new_connection": "reached"}
            )
            print("14J connection churn:", json.dumps(churn), flush=True)
            assert churn_ok, churn

            # A NAT rule of the host's own sends a Sandbox's packets to a local port after the
            # node's first chain has let them pass as "public". The input chain still drops them.
            input_rule = "nothing from a Sandbox is for the host"
            input_drops_before = nft_drop_counters("ortam_170")[input_rule]
            run_cmd(["iptables", "-w", "-t", "nat", "-I", *REDIRECT_TO_HOST])
            try:
                redirected = probes_from_guest(net_a, {"public_addr_port_8099_redirected_to_host_sshd": "nc -z -w3 1.1.1.1 8099"})
            finally:
                run_cmd(["iptables", "-w", "-t", "nat", "-D", *REDIRECT_TO_HOST])
            input_drops = nft_drop_counters("ortam_170")[input_rule] - input_drops_before
            # The same with a DNAT rule to a host on the LAN, which leaves through the egress interface.
            renat_rule = "blocked ranges again, after the host's own NAT"
            renat_drops_before = nft_drop_counters("ortam_170")[renat_rule]
            run_cmd(["iptables", "-w", "-t", "nat", "-I", *DNAT_TO_LAN])
            try:
                redirected.update(probes_from_guest(net_a, {"public_addr_port_8098_dnat_to_lan_gateway": "nc -z -w3 1.1.1.1 8098"}))
            finally:
                run_cmd(["iptables", "-w", "-t", "nat", "-D", *DNAT_TO_LAN])
            renat_drops = nft_drop_counters("ortam_170")[renat_rule] - renat_drops_before
            redirect_ok = all(v == "blocked" for v in redirected.values()) and len(redirected) == 2 and input_drops >= 1 and renat_drops >= 1
            assert redirect_ok, (redirected, input_drops, renat_drops)

            # A slot's next VM does not inherit the connections of the last one. Sandbox D holds a TCP
            # connection and a UDP flow open and is deleted; Sandbox E gets D's slot and address.
            def tracked(ip):
                return [l for l in run_cmd(["conntrack", "-L", "-s", ip], check=False).stdout.splitlines() if f"dst={peer} " in l]

            net_d = net_sandbox("net-d", "node-1")
            _, ip_d, _ = guest_addr(net_d)
            guest_sh(net_d, f"sudo systemd-run --quiet --unit=held-tcp bash -c 'sleep 600 | nc {peer} 443'; "
                            f"sudo systemd-run --quiet --unit=held-udp bash -c 'while sleep 0.2; do echo x; done | nc -u {peer} 4444'; sleep 2")
            flows_running = tracked(ip_d)
            http_json("DELETE", f"{api}/v1/sandboxes/{net_d}")
            flows_after_delete = tracked(ip_d)
            net_e = net_sandbox("net-e", "node-1")
            _, ip_e, _ = guest_addr(net_e)
            flows_after_reuse = tracked(ip_e)
            http_json("DELETE", f"{api}/v1/sandboxes/{net_e}")
            held = lambda flows: {"tcp_443": sum("dport=443" in l and l.startswith("tcp") for l in flows), "udp_4444": sum("dport=4444" in l and l.startswith("udp") for l in flows)}
            slot_reuse = {
                "address_of_both": [ip_d, ip_e],
                "flows_tracked_while_d_ran": held(flows_running),
                "flows_still_tracked_after_d_was_deleted": held(flows_after_delete),
                "flows_tracked_once_e_runs_in_the_slot": held(flows_after_reuse),
            }
            slot_reuse_ok = (
                ip_d == ip_e and held(flows_running) == {"tcp_443": 1, "udp_4444": 1}
                and held(flows_after_delete)["tcp_443"] == 1 and held(flows_after_reuse) == {"tcp_443": 0, "udp_4444": 0}
            )
            print("14J slot reuse:", json.dumps(slot_reuse), flush=True)
            assert slot_reuse_ok, (slot_reuse, flows_running, flows_after_delete, flows_after_reuse)

            # A Sandbox cannot reach the cluster's endpoints (every node's and join token's RPC
            # address, and Control's): on one host they are the host's own addresses, which no
            # Sandbox reaches anyway, so a join token names the responder's held port. Its port 80
            # stays reachable. Revoking the token takes the endpoint out again.
            def cluster_endpoints(table="ortam_170"):
                listing = json.loads(run_cmd(["nft", "-j", "list", "set", "inet", table, "cluster"]).stdout)["nftables"]
                elems = next(x["set"] for x in listing if "set" in x).get("elem", [])
                return {tuple(str(v) for v in (e["elem"]["val"] if "elem" in e else e)["concat"]) for e in elems}

            def cluster_rule_packets(table="ortam_170"):
                listing = run_cmd(["nft", "list", "chain", "inet", table, "guest_forward"]).stdout
                counts = [int(m.group(1)) for line in listing.splitlines() if "@cluster" in line for m in [re.search(r"counter packets (\d+)", line)] if m]
                assert len(counts) == 1, listing
                return counts[0]

            def endpoint_listed(listed, secs=40):
                t0 = time.monotonic()
                while ((peer, "443") in cluster_endpoints()) != listed:
                    assert time.monotonic() - t0 < secs, f"node-1's set cluster {'does not hold' if listed else 'still holds'} {peer} . 443 after {secs} s"
                    time.sleep(0.5)
                return round(time.monotonic() - t0, 1)

            endpoint_probes = {"responder_tcp_443": f"nc -z -w2 {peer} 443", "responder_http_80": f"curl -sS -m 5 -o /dev/null http://{peer}/16"}
            before_token = probes_from_guest(net_a, endpoint_probes)
            run_cmd(control_cli + ["node-token", "endpoint-probe", "--rpc-addr", f"{peer}:443", "--ssh-addr", f"{peer}:22"])
            try:
                loaded_after_s = endpoint_listed(True)
                endpoints_loaded = sorted(cluster_endpoints())
                cluster_drops_before = cluster_rule_packets()
                with_token = probes_from_guest(net_a, endpoint_probes)
                cluster_drops = cluster_rule_packets() - cluster_drops_before
            finally:
                run_cmd(control_cli + ["node", "revoke", "endpoint-probe"])
            removed_after_s = endpoint_listed(False)
            after_revoke = probes_from_guest(net_a, endpoint_probes)
            cluster_endpoints_check = {
                "probes_before_the_token": before_token,
                "set_cluster_held_the_tokens_rpc_addr_after_s": loaded_after_s,
                "set_cluster_with_the_token": [" . ".join(e) for e in endpoints_loaded],
                "probes_with_the_token": with_token,
                "packets_dropped_by_the_cluster_rule": cluster_drops,
                "set_cluster_without_it_after_revoke_s": removed_after_s,
                "probes_after_revoke": after_revoke,
            }
            reached_both = {"responder_tcp_443": "reached", "responder_http_80": "reached"}
            cluster_endpoints_ok = (
                before_token == reached_both and after_revoke == reached_both
                and with_token == {"responder_tcp_443": "blocked", "responder_http_80": "reached"} and cluster_drops >= 1
            )
            print("14J cluster endpoints:", json.dumps(cluster_endpoints_check), flush=True)
            assert cluster_endpoints_ok, cluster_endpoints_check

            # Nodes that would take slots away from running VMs refuse to start: a third node whose
            # slots overlap both running nodes', a second node on node-2's base... Each runs on the
            # group of its state directory: a group is locked by the node that runs on it.
            def refused_node(tap_base, sub):
                r = subprocess.run(
                    [str(BIN_DIR / "ortam-node"), "--node-id", "node-2", "--listen", "127.0.0.1:9109", *node_identity_args(n2_dir),
                     "--tap-base-idx", str(tap_base), "--state-dir", str(STATE_ROOT / sub),
                     "--kernel-dir", str(n2_dir / "kernels"), "--vg", vg_of(sub), "--guest-bin", str(GUEST_BIN)],
                    capture_output=True, text=True, timeout=30,
                )
                return r.returncode, r.stderr.strip().splitlines()[-1] if r.stderr.strip() else ""
            lab_groups.make(GROUP_ROOT, *GROUPS["node-refused"])
            rc_overlap, why_overlap = refused_node(BASE1 + VM_SLOTS // 2, "node-refused")
            rc_same, why_same = refused_node(BASE2, "node-refused")
            # ...and, while node-2 is down and its VM (guest C, slot BASE2) runs on: a node with another
            # state directory on node-2's base, and node-2 itself on another base.
            tables_before_refusals = sorted(run_cmd(["nft", "list", "tables"]).stdout.splitlines())
            procs["node2"].terminate()
            procs["node2"].wait(timeout=5)
            rc_foreign, why_foreign = refused_node(BASE2, "node-refused")
            rc_moved, why_moved = refused_node(BASE3, "node2")
            p_n2, _, _ = spawn_node("node-2", 9102, 2222, BASE2, "node2")
            procs["node2"] = p_n2
            time.sleep(3.5)  # allow heartbeat reconciliation
            c_after_refusals = probes_from_guest(net_c, {"ping_public": "ping -c1 -W3 1.1.1.1", "host_public_addr_sshd": f"nc -z -w3 {host_public_ip} 22"})
            overlap_ok = (
                rc_overlap != 0 and "overlap those of the ortam-node running on this host with --tap-base-idx" in why_overlap
                and rc_same != 0 and f"already runs with --tap-base-idx {BASE2}" in why_same
                and rc_foreign != 0 and f"interface otap{BASE2} is held open by a VM this node does not know" in why_foreign
                and rc_moved != 0 and f"uses network slot {BASE2}, outside this node's slots {BASE3} to {BASE3 + VM_SLOTS - 1}" in why_moved
                and sorted(run_cmd(["nft", "list", "tables"]).stdout.splitlines()) == tables_before_refusals
                and c_after_refusals == {"ping_public": "reached", "host_public_addr_sshd": "blocked"}
            )
            assert overlap_ok, (why_overlap, why_same, why_foreign, why_moved, c_after_refusals)

            # ---- Host firewalls. UFW first, without Docker's chains: its forward policy is DROP.
            def allowance_packets(chain):
                listing = run_cmd(["iptables", "-w", "-L", chain, "-v", "-n", "-x"]).stdout
                return sum(int(l.split()[0]) for l in listing.splitlines() if "otap+" in l)

            def wait_for_allowance(chain, rule):
                t0 = time.monotonic()
                while rule not in run_cmd(["iptables", "-w", "-S", chain], check=False).stdout.splitlines():
                    assert time.monotonic() - t0 < 25, f"the node did not add its allowance to {chain}"
                    time.sleep(0.25)
                return round(time.monotonic() - t0, 1)

            run_cmd(["systemd-run", "--quiet", "--unit", "ortam-ufw-deadman", "--on-active=1200", "ufw", "--force", "disable"])
            for args in (["-D", "FORWARD", "-j", "DOCKER-USER"], ["-D", "FORWARD", "-j", "DOCKER-FORWARD"], ["-F", "DOCKER-USER"], ["-X", "DOCKER-USER"]):
                run_cmd(["iptables", "-w", *args], check=False)
            run_cmd(["ufw", "allow", "22/tcp"])
            run_cmd(["ufw", "--force", "enable"])
            ufw_rule_after_s = wait_for_allowance("ufw-user-forward", f"-A ufw-user-forward -i otap+ -o {egress_if} -j ACCEPT")
            ufw_only = reachability()
            ufw_only.update({
                "ufw_status": run_cmd(["ufw", "status"]).stdout.splitlines()[0],
                "docker_user_chain_exists": run_cmd(["iptables", "-w", "-S", "DOCKER-USER"], check=False).returncode == 0,
                "node_added_ufw_route_rule_after_s": ufw_rule_after_s,
                "packets_through_the_ufw_allowance": allowance_packets("ufw-user-forward"),
            })
            print("14J ufw:", json.dumps(ufw_only), flush=True)
            ufw_only["passed"] = ufw_only["passed"] and ufw_only["forward_policy"] == "-P FORWARD DROP" and not ufw_only["docker_user_chain_exists"] and ufw_only["packets_through_the_ufw_allowance"] > 0
            assert ufw_only["passed"], ufw_only

            # ---- Host Docker alone. Docker turns `ip_forward` on itself and then sets the forward
            # policy to DROP (what a reboot of a host with Docker does); UFW is off again.
            run_cmd(["ufw", "--force", "disable"])
            assert run_cmd(["sysctl", "-n", "net.ipv4.ip_forward"]).stdout.strip() == "0"
            run_cmd(["systemctl", "start", "docker"], timeout=120)
            run_cmd(["docker", "network", "create", "--subnet", "172.31.250.0/24", "ortam-canary"])
            run_cmd(["docker", "run", "-d", "--rm", "--name", "ortam-canary", "--network", "ortam-canary", "-p", "19998:80", "busybox", "httpd", "-f", "-p", "80"], timeout=300)
            container_ip = run_cmd(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", "ortam-canary"]).stdout.strip()
            docker_rule_after_s = wait_for_allowance("DOCKER-USER", f"-A DOCKER-USER -i otap+ -o {egress_if} -j ACCEPT")
            docker_blocked = {
                "host_container_addr_80": f"nc -z -w3 {container_ip} 80",
                "host_container_published_on_public_addr": f"nc -z -w3 {host_public_ip} 19998",
                "host_container_published_on_tap_addr": f"nc -z -w3 {gw_a} 19998",
                "host_docker_bridge_addr_canary": f"nc -z -w3 172.31.250.1 {CANARY_PORT}",
                "host_container_ping": f"ping -c1 -W2 {container_ip}",
            }
            docker_controls = {
                "container_addr_80": f"nc -z -w3 {container_ip} 80",
                "container_published_on_public_addr": f"nc -z -w3 {host_public_ip} 19998",
                "docker_bridge_addr_canary": f"nc -z -w3 172.31.250.1 {CANARY_PORT}",
                "container_own_egress": "docker exec ortam-canary wget -q -T 5 -O /dev/null http://1.1.1.1/",
            }

            def with_docker():
                stray_rule = "nothing for a Sandbox address leaves the host"
                stray_before = nft_drop_counters("ortam_170")[stray_rule] + nft_drop_counters(f"ortam_{BASE2}")[stray_rule]
                # Node-1's last slot; no VM has it.
                run_cmd(["docker", "exec", "ortam-canary", "ping", "-c", "1", "-W", "1", guest_ip(BASE1 + VM_SLOTS - 1)], check=False)
                stray_drops = nft_drop_counters("ortam_170")[stray_rule] + nft_drop_counters(f"ortam_{BASE2}")[stray_rule] - stray_before
                got = reachability(docker_blocked, docker_controls)
                got["container_packet_for_an_unused_sandbox_addr_dropped_before_leaving"] = stray_drops
                got.update({
                    "ufw_status": run_cmd(["ufw", "status"]).stdout.splitlines()[0],
                    "node_added_docker_user_rules_after_s": docker_rule_after_s,
                    "docker_user_rules": [l for l in run_cmd(["iptables", "-w", "-S", "DOCKER-USER"]).stdout.splitlines() if "otap+" in l],
                    "packets_through_the_docker_allowance": allowance_packets("DOCKER-USER"),
                })
                got["passed"] = got["passed"] and got["forward_policy"] == "-P FORWARD DROP" and len(got["docker_user_rules"]) == 2 and got["packets_through_the_docker_allowance"] > 0 and stray_drops >= 1
                return got

            # Docker turned `ip_forward` on: the host now forwards on its own account, and the node
            # takes its "forwards for Sandboxes only" rule out (a container's replies need it gone).
            wait_until("node tables without the not-a-router rule", lambda: all(router_rule not in run_cmd(["nft", "list", "table", "inet", t]).stdout for t in ("ortam_170", f"ortam_{BASE2}")), secs=25)
            docker_only = with_docker()
            print("14J docker:", json.dumps(docker_only), flush=True)
            assert docker_only["passed"] and docker_only["ufw_status"] == "Status: inactive", docker_only
            # ---- UFW and host Docker together.
            run_cmd(["ufw", "--force", "enable"])
            ufw_docker = with_docker()
            assert ufw_docker["passed"] and ufw_docker["ufw_status"] == "Status: active", ufw_docker
            restore_host_firewalls()
            # Putting `ip_forward` back to 0 turned forwarding off on every interface, the egress
            # interface's too. The nodes turn it on again at their next check (every 10 s): the
            # state the end of the run removes their networks from.
            forwarding_back_ms = None
            if run_cmd(["sysctl", "-n", "net.ipv4.ip_forward"]).stdout.strip() == "0":
                forwarding_back_ms = wait_until("the nodes to turn forwarding on the egress interface on again",
                    lambda: Path(f"/proc/sys/net/ipv4/conf/{egress_if}/forwarding").read_text().strip() == "1", secs=25)
            print("14J egress forwarding back on after ip_forward=0 (ms):", forwarding_back_ms, flush=True)

            for sid in (net_a, net_b, net_c):
                http_json("DELETE", f"{api}/v1/sandboxes/{sid}")
            report["gates"]["14j_sandbox_networking"] = {
                "host": {"egress_interface": egress_if, "public_addr": host_public_ip, "lan_gateway": lan_gateway, "found_before_the_run": host_found},
                "guests": {"a_node1": ip_a, "b_node1": ip_b, "c_node2": ip_c},
                "tables": run_cmd(["bash", "-c", "nft list tables | grep ortam"]).stdout.split("\n")[:-1],
                "cli_smoke": {"login": cli_login, "ls": cli_ls, "exec": cli_exec, "passed": cli_ok},
                "no_host_firewall": plain,
                "packet_from_outside_for_someone_else": {
                    "routed_before_any_node_ip_forward_0": outside_before_node,
                    "routed_with_only_the_egress_forwarding_sysctl_on": outside_with_bare_sysctl,
                    "routed_with_nodes_running": outside_with_nodes,
                    "dropped_by_the_nodes_rule": router_drops,
                    "rule_absent_once_docker_turned_ip_forward_on": True,
                    "passed": router_ok,
                },
                "nft_fails_and_table_lost": {**fail_closed, "passed": fail_closed_ok},
                "nft_hangs_and_tables_lost": {**nft_hangs, "passed": nft_hangs_ok},
                "iptables_hangs": {**iptables_hangs, "passed": iptables_hangs_ok},
                "sweep_hangs": {**sweep_hangs, "passed": sweep_hangs_ok},
                "connection_cap": {**conn_cap, "passed": conn_cap_ok},
                "caps_table_replaced_at_cap": {**caps_reload, "passed": caps_reload_ok},
                "connection_churn": {**churn, "passed": churn_ok},
                "spoofing": {"probes": spoof, "packets_dropped_by_the_address_and_mac_rule": spoof_drops, "fragments_dropped_of_a_spoofed_3_fragment_datagram": spoofed_fragments_dropped, "passed": spoof_ok},
                "not_a_connection": {**not_a_connection, "passed": not_a_connection_ok},
                "arp": {"host_public_addr_asked_on_the_tap": arp_public.strip(), "tap_gateway_addr": arp_gateway.strip(), "forged_arp_requests_sent": 20, "forged_requests_dropped": forged_arp_drops, "forged_senders_in_the_hosts_neighbour_table": forged_neighbours, "passed": arp_ok},
                "ipv6": {
                    "tap_disable_ipv6": tap_ipv6_off, "tap_has_no_ipv6_address": tap_has_no_ipv6_addr, "probes": ipv6,
                    "with_ipv6_turned_back_on_for_the_tap": {"host_can_reach": ipv6_host_control, "probes": ipv6_with_tap_ipv6_on, "packets_dropped_by_the_ipv6_rule": ipv6_drops},
                    "passed": ipv6_ok,
                },
                "isolated": {"interfaces_in_guest_besides_lo": iso_links, "host_taps_unchanged_by_its_start": taps_with_iso == taps_before_iso, "probes_on_node1": iso, "ssh": iso_ssh, "probes_after_start_on_node2": iso_node2, "passed": iso_ok},
                "node_restart": {**restart, "passed": restart_ok},
                "table_changed_by_someone_else": {"put_back_after_ms": put_back_ms, "probes_after": after_reload, "passed": reload_ok},
                "host_nat_rules_of_its_own": {"probes": redirected, "packets_dropped_by_the_input_rule": input_drops, "packets_dropped_by_the_forward_rule_after_nat": renat_drops, "passed": redirect_ok},
                "slot_reuse": {**slot_reuse, "passed": slot_reuse_ok},
                "cluster_endpoints": {**cluster_endpoints_check, "passed": cluster_endpoints_ok},
                "nodes_refused": {
                    "base_between_the_running_nodes": why_overlap, "node2s_base_while_node2_runs": why_same,
                    "node2s_base_other_state_dir_while_node2_is_down_and_its_vm_runs": why_foreign,
                    "node2_on_another_base_with_a_vm_in_its_old_slot": why_moved,
                    "guest_c_after_node2_is_back": c_after_refusals, "passed": overlap_ok,
                },
                "ufw_enabled": ufw_only,
                "ufw_and_host_docker": ufw_docker,
                "egress_forwarding_back_on_after_ip_forward_0_ms": forwarding_back_ms,
                "host_docker_only": docker_only,
                "passed": cli_ok and router_ok and fail_closed_ok and nft_hangs_ok and iptables_hangs_ok and sweep_hangs_ok and conn_cap_ok and caps_reload_ok and churn_ok and plain["passed"] and spoof_ok and arp_ok and not_a_connection_ok and ipv6_ok and iso_ok and restart_ok and reload_ok and redirect_ok and slot_reuse_ok and cluster_endpoints_ok and overlap_ok and ufw_only["passed"] and ufw_docker["passed"] and docker_only["passed"],
            }
            responder.__exit__()
            responder = None
            print("14J:", json.dumps(report["gates"]["14j_sandbox_networking"]), flush=True)

        # ================= GATE 14B =================
        if "B" in gates:
            print(">>> Gate 14B: Control Restart Survival + Node 1 Restart Rehydration + 2nd VM TAP/CID Non-Collision...", flush=True)
            procs["control"].terminate()
            procs["control"].wait(timeout=5)
            time.sleep(0.5)
            r_surv = run_cmd(["ssh", "-S", str(cm_sock), "-p", "2221", f"{sbx1_id}@127.0.0.1", "echo SURVIVED_CTRL_DOWN"])
            ssh_survived_ctrl = r_surv.stdout.strip() == "SURVIVED_CTRL_DOWN"
            r_new_down = run_cmd(ssh_base(2221) + [f"{sbx1_id}@127.0.0.1", "echo FAIL"], check=False)
            new_ssh_failed_closed = (r_new_down.returncode != 0) and ("Permission denied" in r_new_down.stderr or "closed" in r_new_down.stderr.lower())

            procs["control"] = spawn_control()
            cm_proc.terminate()
            cm_proc.wait(timeout=5)

            # Restart node-1 -> sbx_1 survives AND starting sbx_extra on node-1 MUST NOT collide on TAP/CID!
            procs["node1"].terminate()
            procs["node1"].wait(timeout=5)
            p_n1, _, _ = spawn_node("node-1", 9101, 2221, 170, "node1")
            procs["node1"] = p_n1
            time.sleep(3.5)  # allow heartbeat reconciliation

            _, out_post_n1 = run_exec_and_wait(sbx1_id, ["/bin/echo", "VM_SURVIVED_NODE_RESTART"])
            vm_survived_node_restart = out_post_n1.strip() == "VM_SURVIVED_NODE_RESTART"

            # Start a SECOND VM on restarted node-1 -> verify ZERO TAP/CID collision (both sbx_1 and sbx_extra respond!)
            st_ex, sbx_extra = http_json("POST", "http://127.0.0.1:8080/v1/sandboxes", {"name": "extra-after-restart", "size": "small"})
            assert st_ex == 201
            sbx_extra_id = sbx_extra["id"]
            st_exs, _ = http_json("POST", f"http://127.0.0.1:8080/v1/sandboxes/{sbx_extra_id}/start", {"preferred_node_id": "node-1"})
            assert st_exs == 200
            _, out_sbx1_still = run_exec_and_wait(sbx1_id, ["/bin/echo", "SBX1_STILL_ALIVE"])
            _, out_extra = run_exec_and_wait(sbx_extra_id, ["/bin/echo", "SBX_EXTRA_ALIVE"])
            no_tap_cid_collision = (out_sbx1_still.strip() == "SBX1_STILL_ALIVE") and (out_extra.strip() == "SBX_EXTRA_ALIVE")
            http_json("DELETE", f"http://127.0.0.1:8080/v1/sandboxes/{sbx_extra_id}")

            report["gates"]["14b_control_and_node_restart_survival"] = {
                "ssh_survived_control_outage": ssh_survived_ctrl,
                "new_ssh_failed_closed_during_outage": new_ssh_failed_closed,
                "vm_survived_node_restart_and_exec_ok": vm_survived_node_restart,
                "post_restart_second_vm_no_tap_cid_collision": no_tap_cid_collision,
                "passed": ssh_survived_ctrl and new_ssh_failed_closed and vm_survived_node_restart and no_tap_cid_collision,
            }
            print("14B:", json.dumps(report["gates"]["14b_control_and_node_restart_survival"]), flush=True)

        # ================= GATE 14C =================
        if "C" in gates:
            print(">>> Gate 14C: Live Snapshot -> Incremental Stop -> Real Garage S3 -> Node 2 Cold Restore -> Control-Pushed Revoke -> True Shared-Pack GC...", flush=True)
            # 1. Live Snapshot `snp_1` uploads 512 MiB `pack_1` to real Garage S3!
            st, snp1 = http_json("POST", f"http://127.0.0.1:8080/v1/sandboxes/{sbx1_id}/snapshots")
            assert st == 201 and snp1["state"] == "Completed", snp1
            snp1_id = snp1["id"]
            pack1_id = snp1["new_pack_id"]
            assert pack1_id is not None
            # The Snapshot's cut ended with a change event of the disk: udev neither probed it nor
            # linked the guest's filesystem (deploy/host-prepare.sh's rule).
            run_cmd(["udevadm", "settle", "--timeout=30"])
            udev_props = run_cmd(["udevadm", "info", "--query=property", f"/dev/{vg_of('node1')}/{lab_groups.disk(sbx1_id)}"]).stdout.splitlines()
            assert "DM_UDEV_DISABLE_DISK_RULES_FLAG=1" in udev_props and not any(p.startswith("ID_FS_") for p in udev_props), udev_props

            # 2. Write small UN-FSYNCED file (`unsynced.txt`), then Stop `sbx_1` -> incremental thin_delta uploads ONLY small `pack_2`!
            _, out_u = run_exec_and_wait(
                sbx1_id,
                ["/bin/bash", "-c", "printf 'UNSYNCED_SURVIVES_2S_SYNC_STOP\\n' > /home/developer/unsynced.txt && sha256sum /home/developer/unsynced.txt | awk '{print $1}'"],
            )
            unsynced_sha = out_u.strip()

            t_stop = time.monotonic()
            st, stopped1 = http_json("POST", f"http://127.0.0.1:8080/v1/sandboxes/{sbx1_id}/stop")
            stop_upload_ms = round((time.monotonic() - t_stop) * 1000, 1)
            assert st == 200 and stopped1["state"] == "Stopped" and stopped1["final_uploaded"], stopped1
            assert stopped1.get("save_status") == "current", stopped1

            # 3. Cold restore `sbx_1` on `node-2` from REAL Garage S3 (must fetch shared pack_1 + incremental pack_2!)
            st, started2 = http_json("POST", f"http://127.0.0.1:8080/v1/sandboxes/{sbx1_id}/start", {"preferred_node_id": "node-2"})
            assert st == 200 and started2["node_id"] == "node-2" and started2["restored_from_s3"], started2

            _, out_chk2 = run_exec_and_wait(
                sbx1_id,
                ["/bin/bash", "-c", "sha256sum /home/developer/big.bin /home/developer/unsynced.txt | awk '{print $1}'"],
            )
            lines2 = out_chk2.strip().splitlines()
            sha_match_n2 = len(lines2) == 2 and lines2[0] == big_sha and lines2[1] == unsynced_sha
            assert sha_match_n2, f"SHA mismatch on Node 2: {lines2} vs ({big_sha}, {unsynced_sha})"

            # 4. SSH into `sbx_1` on Node 2 with SAME Cluster Host CA -> spawn background process -> revoke SOLELY via Control API!
            r_n2 = run_cmd(ssh_base(2222) + [f"{sbx1_id}@127.0.0.1", "echo NODE2_HOST_CA_OK"])
            assert r_n2.stdout.strip() == "NODE2_HOST_CA_OK"

            long_ssh = subprocess.Popen(
                ssh_base(2222) + [f"{sbx1_id}@127.0.0.1", "nohup sleep 300 >/dev/null 2>&1 & echo $! > /tmp/rev.pid; exec sleep 300"]
            )
            # Wait until /tmp/rev.pid exists inside guest
            rev_pid = None
            for _ in range(30):
                _, pid_out = run_exec_and_wait(sbx1_id, ["/bin/bash", "-c", "cat /tmp/rev.pid 2>/dev/null || true"])
                if pid_out.strip().isdigit():
                    rev_pid = pid_out.strip()
                    break
                time.sleep(0.1)
            assert rev_pid is not None, "background SSH process did not write /tmp/rev.pid"

            # Revoke SOLELY through Control's public API: Control -> node-2 (mTLS) -> ortam-ssh (Unix socket).
            t_rev = time.monotonic()
            st_rev, rev_resp = http_json("PUT", f"http://127.0.0.1:8080/v1/sandboxes/{sbx1_id}/ssh-access", {"keys": []})
            assert st_rev == 200, rev_resp
            rev_ok = False
            try:
                long_ssh.wait(timeout=4.0)
                rev_ok = True
            except subprocess.TimeoutExpired:
                long_ssh.kill()
            rev_ms = round((time.monotonic() - t_rev) * 1000, 1)

            # Verify background guest process in the session cgroup was ACTUALLY KILLED!
            _, alive_chk = run_exec_and_wait(sbx1_id, ["/bin/bash", "-c", f"kill -0 {rev_pid} 2>/dev/null && echo ALIVE || echo DEAD"])
            guest_proc_killed = alive_chk.strip() == "DEAD"

            # 5. Delete `sbx_1` + Run GC -> MUST delete incremental `pack_2` while RETAINING shared `pack_1`!
            #    GC deletes only while a recent successful PostgreSQL backup is on record.
            st, del_resp = http_json("DELETE", f"http://127.0.0.1:8080/v1/sandboxes/{sbx1_id}")
            assert st == 200 and del_resp.get("state") == "Deleted" and del_resp.get("node_cleanup_confirmed"), del_resp
            st, gc_res = collect_garbage(control_cli)
            assert st == 200, gc_res
            shared_pack_retained = pack1_id not in gc_res["deleted_packs"] and gc_res["retained_packs"] >= 1 and len(gc_res["deleted_packs"]) >= 1
            assert shared_pack_retained, f"expected incremental pack deleted and shared pack {pack1_id} retained: {gc_res}"

            # 6. Clone `snp_1` -> `sbx_2` on Node 2 -> 512 MiB SHA-256 MUST match bit-for-bit!
            st, sbx2 = http_json("POST", "http://127.0.0.1:8080/v1/sandboxes", {"name": "from-snp1", "size": "small", "snapshot_id": snp1_id})
            assert st == 201, sbx2
            sbx2_id = sbx2["id"]
            st, started_snp = http_json("POST", f"http://127.0.0.1:8080/v1/sandboxes/{sbx2_id}/start", {"preferred_node_id": "node-2"})
            assert st == 200 and started_snp["restored_from_s3"], started_snp
            _, out_snp = run_exec_and_wait(sbx2_id, ["/bin/bash", "-c", "sha256sum /home/developer/big.bin | awk '{print $1}'"])
            snp_sha_match = out_snp.strip() == big_sha

            report["gates"]["14c_rustfs_presigned_incremental_node2_revoke_and_shared_pack_gc"] = {
                "live_snapshot_stall_ms": snp1["stall_ms"],
                "stop_sync_ok": stopped1["sync_ok"],
                "incremental_stop_upload_ms": stop_upload_ms,
                "node2_cold_restore_ms": started2["restore_ms"],
                "node2_boot_ms": started2["boot_ms"],
                "node2_512m_and_unsynced_file_match": sha_match_n2,
                "node2_same_host_ca_ssh_ok": r_n2.returncode == 0,
                "control_push_revoke_delivered": rev_resp.get("revocation_delivered"),
                "control_push_revoke_processes_ended": rev_resp.get("processes_ended"),
                "mid_session_revoke_ok": rev_ok,
                "mid_session_revoke_ms": rev_ms,
                "guest_background_process_killed": guest_proc_killed,
                "gc_deleted_packs_count": len(gc_res["deleted_packs"]),
                "gc_retained_packs_count": gc_res["retained_packs"],
                "shared_pack_retained_after_source_delete": shared_pack_retained,
                "snapshot_clone_after_source_delete_and_gc_sha_match": snp_sha_match,
                "passed": (
                    stopped1["sync_ok"]
                    and sha_match_n2
                    and r_n2.returncode == 0
                    and rev_ok
                    and rev_resp.get("revocation_delivered") is True
                    and rev_resp.get("processes_ended") is True
                    and guest_proc_killed
                    and shared_pack_retained
                    and snp_sha_match
                ),
            }
            print("14C:", json.dumps(report["gates"]["14c_rustfs_presigned_incremental_node2_revoke_and_shared_pack_gc"]), flush=True)

        # ================= GATE 14D =================
        if "D" in gates:
            print(">>> Gate 14D: REAL Heartbeat-Expiry Exclusion (SIGKILL node-1 -> auto unreachable -> 409 -> fence-confirm -> recover on node-2)...", flush=True)
            http_json("POST", f"http://127.0.0.1:8080/v1/sandboxes/{sbx2_id}/stop")
            st, _ = http_json("POST", f"http://127.0.0.1:8080/v1/sandboxes/{sbx2_id}/start", {"preferred_node_id": "node-1"})
            assert st == 200

            # Actually SIGKILL node-1 (leaving its VM running) and wait for Control's heartbeat sweeper!
            procs["node1"].kill()
            procs["node1"].wait(timeout=5)
            del procs["node1"]

            became_lost = False
            lost_recovery_state = None
            for _ in range(30):
                _, s2_info = http_json("GET", f"http://127.0.0.1:8080/v1/sandboxes/{sbx2_id}")
                if s2_info.get("state") == "Lost":
                    became_lost = True
                    lost_recovery_state = s2_info.get("recovery_state")
                    break
                time.sleep(0.5)
            assert became_lost and lost_recovery_state == "rollback_to_restore_point", (became_lost, lost_recovery_state)

            # Attempting to Start on node-2 while node-1 is unreachable MUST be refused with 409,
            # also when the Start asks to recover the Sandbox!
            st_refused, _ = http_json("POST", f"http://127.0.0.1:8080/v1/sandboxes/{sbx2_id}/start", {"preferred_node_id": "node-2", "recover": True})

            # Simulate IPMI power-off of node-1's VM + operator `fence-confirm` -> Start on node-2 MUST succeed!
            run_cmd(["systemctl", "stop", lab_groups.unit(vg_of("node1"), sbx2_id)], check=False)
            st_fc, _ = http_json("POST", "http://127.0.0.1:8080/v1/nodes/node-1/fence-confirm")
            assert st_fc == 200
            # Now starting it means going back to its restore point: a plain Start is refused and
            # says so, and a Start that asks for it recovers the Sandbox.
            st_plain, plain_refusal = http_json("POST", f"http://127.0.0.1:8080/v1/sandboxes/{sbx2_id}/start", {"preferred_node_id": "node-2"})
            assert st_plain == 409 and "recovered only when asked to" in plain_refusal.get("error", ""), plain_refusal
            st_rec, body_rec = http_json("POST", f"http://127.0.0.1:8080/v1/sandboxes/{sbx2_id}/start", {"preferred_node_id": "node-2", "recover": True})

            report["gates"]["14d_real_heartbeat_expiry_exclusion_and_fence_confirm"] = {
                "auto_sweeper_marked_lost": became_lost,
                "lost_recovery_state": lost_recovery_state,
                "start_on_node2_while_node1_unreachable_status": st_refused,
                "start_on_node2_after_fence_confirm_status": st_rec,
                "recovered_from_s3_on_node2": body_rec.get("restored_from_s3", False),
                "passed": became_lost and lost_recovery_state == "rollback_to_restore_point" and st_refused == 409 and st_rec == 200 and body_rec.get("restored_from_s3", False),
            }
            print("14D:", json.dumps(report["gates"]["14d_real_heartbeat_expiry_exclusion_and_fence_confirm"]), flush=True)

        # ================= GATE 14E =================
        if "E" in gates:
            print(">>> Gate 14E: `mark-restored` + Durable Quarantine + Same-Node Cold Restore + Promote & Discard...", flush=True)
            # Write an unsaved file inside running `sbx_2` on `node-2` BEFORE the restore so we can
            # prove BOTH: (a) post-restore cold Start on the SAME `node-2` rolls back to acknowledged S3
            # state with `restored_from_backup_at != null` without touching the quarantined LV, AND
            # (b) operator `Promote` recovers the unsaved file durably from the quarantined LV!
            _, _ = run_exec_and_wait(sbx2_id, ["/bin/bash", "-c", "echo UNSAVED_PRE_DISASTER_DATA > /home/developer/unsaved.txt && sync"])

            # Stop Control and run the post-restore step on its database.
            procs["control"].terminate()
            procs["control"].wait(timeout=5)
            restored_report = json.loads(run_cmd(control_cli + ["mark-restored", "--confirm-old-control-stopped", "--nodes-verified"]).stdout)
            assert restored_report["restore_barrier_active"] is True, restored_report
            assert restored_report["cluster_epoch"] > 1, restored_report
            assert restored_report["waiting_nodes"] == ["node-1", "node-2"], restored_report
            assert restored_report["fenced_nodes"] == ["node-1"], restored_report

            # Cold-start Control; surviving `node-2` must see the new restore fence,
            # automatically stop its running `sbx_2` VM, move its LV into durable quarantine (`n2_quar_*`),
            # and clear the barrier!
            procs["control"] = spawn_control()
            # node-1, fenced in gate 14D and switched off, holds the barrier too until it is
            # fence-confirmed again; Control refuses that for --node-timeout-secs after it starts
            # (disaster-recovery.md step 10), so ask again until that has passed.
            node1_waits_e = False
            for _ in range(40):
                st_cs, cs = http_json("GET", "http://127.0.0.1:8080/v1/cluster/status")
                if st_cs == 200 and cs.get("waiting_nodes") == ["node-1"]:
                    node1_waits_e = True
                    break
                time.sleep(0.5)
            assert node1_waits_e, "node-2 did not report in, or node-1 did not hold the barrier"
            fence_deadline = time.monotonic() + 30
            while True:
                try:
                    st_fc, fc = http_json("POST", "http://127.0.0.1:8080/v1/nodes/node-1/fence-confirm")
                except (OSError, http.client.HTTPException) as e:
                    st_fc, fc = None, {"error": f"{e}"}
                again = st_fc is None or (st_fc == 409 and "Control started" in str(fc.get("error", "")))
                if not again or time.monotonic() > fence_deadline:
                    break
                time.sleep(1)
            assert st_fc == 200, (st_fc, fc)
            barrier_cleared = False
            for _ in range(40):
                st_cs, cs = http_json("GET", "http://127.0.0.1:8080/v1/cluster/status")
                if st_cs == 200 and cs.get("restore_barrier_active") is False:
                    barrier_cleared = True
                    break
                time.sleep(0.5)
            assert barrier_cleared, "node-2 did not stop VMs, quarantine disks, and clear post-restore barrier within 20s"

            # Verify `sbx_2`'s pre-disaster disk is durably quarantined in Control + LVM!
            st_ql, ql_body = http_json("GET", "http://127.0.0.1:8080/v1/quarantined-disks")
            assert st_ql == 200, ql_body
            sbx2_quars = [q for q in ql_body.get("quarantined_disks", []) if q["sandbox_id"] == sbx2_id and q["status"] == "quarantined"]
            assert len(sbx2_quars) == 1, f"expected 1 quarantined disk for sbx_2, got {ql_body}"
            quar_id = sbx2_quars[0]["id"]
            quar_lv = sbx2_quars[0]["lv_name"]

            # Verify Host CA public key is IDENTICAL after `mark-restored`!
            st_ca2, ca2 = http_json("GET", "http://127.0.0.1:8080/v1/cluster/ssh-host-ca")
            host_ca_preserved = (st_ca2 == 200) and (ca2["public_key"] == ca["public_key"])
            assert host_ca_preserved, (ca, ca2)

            # Verify deleted `sbx_1` stayed permanently Deleted (`409` on Start)!
            st_del_retry, _ = http_json("POST", f"http://127.0.0.1:8080/v1/sandboxes/{sbx1_id}/start", {"preferred_node_id": "node-2"})
            assert st_del_retry == 409, f"deleted sandbox must stay Deleted after mark-restored, got {st_del_retry}"

            # Cold-Start `sbx_2` ON THE SAME `node-2` -> MUST cold-restore from S3 with
            # `restored_from_backup_at != null`, match 512 MiB `big.bin`, NOT contain `unsaved.txt`,
            # AND leave `quar_lv` intact on LVM!
            st_reb_start, reb_started = http_json("POST", f"http://127.0.0.1:8080/v1/sandboxes/{sbx2_id}/start", {"preferred_node_id": "node-2", "recover": True})
            assert st_reb_start == 200 and reb_started["state"] == "Running", reb_started
            assert reb_started.get("restored_from_s3") is True, reb_started
            assert reb_started.get("restored_from_backup_at") is not None, reb_started
            _, out_reb = run_exec_and_wait(sbx2_id, ["/bin/bash", "-c", "sha256sum /home/developer/big.bin | awk '{print $1}'"])
            reb_sha_match = out_reb.strip() == big_sha
            assert reb_sha_match, f"post-restore SHA mismatch: {out_reb.strip()} != {big_sha}"
            _, out_unsaved_cold = run_exec_and_wait(sbx2_id, ["/bin/bash", "-c", "test -f /home/developer/unsaved.txt && echo PRESENT || echo ABSENT"])
            assert out_unsaved_cold.strip() == "ABSENT", f"cold restore must start from acknowledged S3 state, got {out_unsaved_cold}"

            # Re-grant client SSH key (Postgres-only access table) and connect with ORIGINAL `known_hosts`!
            st_grant2, _ = http_json("PUT", f"http://127.0.0.1:8080/v1/sandboxes/{sbx2_id}/ssh-access", {
                "keys": [{"user_id": "alice", "public_key": client_pub}]
            })
            assert st_grant2 == 200
            r_reb_ssh = run_cmd(ssh_base(2222) + [f"{sbx2_id}@127.0.0.1", "echo RESTORED_HOST_CA_OK"])
            reb_ssh_ok = r_reb_ssh.stdout.strip() == "RESTORED_HOST_CA_OK"
            assert reb_ssh_ok, r_reb_ssh.stderr

            # Operator Promote: Stop `sbx_2`, promote `quar_id` -> uploads quarantined LV to S3 &
            # commits durable restore point -> cold-Start `sbx_2` -> `unsaved.txt` IS NOW PRESENT!
            st_s2_stop, _ = http_json("POST", f"http://127.0.0.1:8080/v1/sandboxes/{sbx2_id}/stop")
            assert st_s2_stop == 200
            # The Stop saved the cold-started run, a later run than the one the disk is from: the
            # plain promote is refused, and `force` replaces that restore point.
            prom_url = f"http://127.0.0.1:8080/v1/quarantined-disks/{quar_id}/promote"
            st_prom, prom_body = http_json("POST", prom_url, timeout=180)
            assert st_prom == 409 and str(prom_body.get("error", "")).startswith("newer_restore_point_exists"), (st_prom, prom_body)
            st_prom, prom_body = http_json("POST", prom_url, {"force": True}, timeout=180)
            assert st_prom == 200 and prom_body.get("status") == "promoted", (st_prom, prom_body)
            st_after_prom, after_prom_started = http_json("POST", f"http://127.0.0.1:8080/v1/sandboxes/{sbx2_id}/start", {"preferred_node_id": "node-2"})
            assert st_after_prom == 200 and after_prom_started["state"] == "Running", after_prom_started
            _, out_unsaved_prom = run_exec_and_wait(sbx2_id, ["/bin/bash", "-c", "cat /home/developer/unsaved.txt"])
            promote_recovered_unsaved = out_unsaved_prom.strip() == "UNSAVED_PRE_DISASTER_DATA"
            assert promote_recovered_unsaved, f"promoted disk missing unsaved.txt: {out_unsaved_prom}"

            # Operator Discard: remove the quarantined LV cleanly via `DELETE /v1/quarantined-disks/{id}`!
            st_disc, disc_body = http_json("DELETE", f"http://127.0.0.1:8080/v1/quarantined-disks/{quar_id}")
            assert st_disc == 200 and disc_body.get("status") == "discarded" and disc_body.get("removed") is True, (st_disc, disc_body)
            lvs_after_disc = " ".join(lab_groups.volumes(vg_of("node2")))
            quar_lv_removed = quar_lv not in lvs_after_disc.split()
            assert quar_lv_removed, f"quarantined LV {quar_lv} still present after Discard!"

            report["gates"]["14e_mark_restored_quarantine_promote_discard"] = {
                "cluster_epoch_after_mark_restored": restored_report["cluster_epoch"],
                "waiting_nodes": restored_report["waiting_nodes"],
                "fenced_nodes_preserved": restored_report["fenced_nodes"],
                "node2_auto_stopped_vm_quarantined_and_cleared_barrier": barrier_cleared,
                "quarantined_lv_name": quar_lv,
                "same_node_cold_restore_from_s3": reb_started.get("restored_from_s3") is True,
                "restored_from_backup_at_reported": reb_started.get("restored_from_backup_at") is not None,
                "host_ca_pubkey_preserved": host_ca_preserved,
                "deleted_sandbox_stayed_deleted_status": st_del_retry,
                "post_restore_512m_sha_match": reb_sha_match,
                "post_restore_same_known_hosts_ssh_ok": reb_ssh_ok,
                "operator_promote_recovered_unsaved_file": promote_recovered_unsaved,
                "operator_discard_removed_quar_lv": quar_lv_removed,
                "passed": (
                    barrier_cleared
                    and host_ca_preserved
                    and st_del_retry == 409
                    and reb_sha_match
                    and reb_ssh_ok
                    and promote_recovered_unsaved
                    and quar_lv_removed
                ),
            }
            print("14E:", json.dumps(report["gates"]["14e_mark_restored_quarantine_promote_discard"]), flush=True)

        # ================= GATE 14F =================
        if "F" in gates:
            print(">>> Gate 14F: Periodic autosave (first / idle / 8 MiB / 512 MiB with timings) + Stop during an autosave upload + disaster restore from the last autosave...", flush=True)
            AUTOSAVE_SECS = 10
            MIB = 1024 * 1024
            # Only the Sandbox under test may run on node-2, so every save node-2 reports below is its own.
            st_s2_idle, _ = http_json("POST", f"http://127.0.0.1:8080/v1/sandboxes/{sbx2_id}/stop")
            assert st_s2_idle == 200
            procs["control"].terminate()
            procs["control"].wait(timeout=5)
            procs["control"] = spawn_control(autosave_interval_secs=AUTOSAVE_SECS)

            st, sbx_auto = http_json("POST", "http://127.0.0.1:8080/v1/sandboxes", {"name": "slice-autosave", "size": "small"})
            assert st == 201, sbx_auto
            sbx_auto_id = sbx_auto["id"]
            auto_url = f"http://127.0.0.1:8080/v1/sandboxes/{sbx_auto_id}"
            st, started_auto = http_json("POST", f"{auto_url}/start", {"preferred_node_id": "node-2"})
            assert st == 200 and started_auto["state"] == "Running", started_auto

            def captured_epoch(attempt):
                return epoch(attempt["captured_at"])

            def next_autosave(seen_at=None, captured_after=None, timeout=AUTOSAVE_SECS * 6 + 180):
                """Waits for an autosave attempt other than the one finished at `seen_at`. With
            `captured_after` (epoch seconds) it must be a save or check whose disk capture is
            at or after that time, so it contains everything written before it. Every attempt
            is in Control's log (`attempts_between`); this only waits for one."""
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    try:
                        st_poll, info = http_json("GET", auto_url, timeout=3)
                    except Exception:
                        st_poll, info = None, {}
                    a = info.get("autosave") if st_poll == 200 else None
                    if a and a["at"] != seen_at:
                        if captured_after is None:
                            return a, info
                        if a["outcome"] in ("saved", "unchanged") and captured_epoch(a) >= captured_after:
                            return a, info
                    time.sleep(0.2)
                raise RuntimeError(f"no autosave attempt within {timeout}s (seen_at={seen_at}, captured_after={captured_after})")

            def write_then_autosave(script):
                """Runs `script` in the guest (it must sync) and waits for the first autosave that
            captured the disk after the script finished. An autosave can also fire while the
            script runs and take part of the write, and end after it (a compare of the whole disk
            does), so this returns every attempt that ended after the script began, the one that
            uploaded the most first, and the Sandbox status after the last."""
                _, before = http_json("GET", auto_url)
                began = time.time()
                run_exec_and_wait(sbx_auto_id, ["/bin/bash", "-c", script], timeout_secs=300)
                written_at = time.time()
                final, info = next_autosave(seen_at=before["autosave"]["at"], captured_after=written_at)
                attempts = attempts_between(began, epoch(final["at"]))
                assert any(a["at"] == final["at"] for a in attempts), (final, attempts)
                attempts.sort(key=lambda a: a.get("changed_bytes", 0), reverse=True)
                return attempts, info

            def attempts_between(start, end):
                """Every autosave attempt of the Sandbox under test that ended from `start` to `end`
            (epoch seconds), from Control's log."""
                logged = autosaves_logged(STATE_ROOT / "control.log").get(sbx_auto_id, [])
                return [a for a in logged if start <= epoch(a["at"]) <= end]

            def guest_sha256(path):
                _, out = run_exec_and_wait(sbx_auto_id, ["/bin/bash", "-c", f"sha256sum {path} | awk '{{print $1}}'"], timeout_secs=120)
                return out.strip()

            # 1. First save of a fresh Sandbox: one interval after Start, compared against the base image.
            gate_from = time.time() - 60
            first, _ = next_autosave()
            first_attempts = attempts_between(gate_from, epoch(first["at"]))
            assert first_attempts and all(a["outcome"] == "saved" for a in first_attempts), first_attempts
            first = first_attempts[0]
            assert first["incremental"] is False, first

            # 2. Idle: three more attempts. When the disk was not written the node says so with its
            #    heartbeat and Control skips the attempt: `checked_by == "write_counter"`, no pause,
            #    and no pack or manifest allocation row. At least one attempt must be skipped that
            #    way; an attempt that did reach the node (a little background guest writing) costs
            #    exactly one pack and one manifest row.
            def rows_created(after, until):
                """Rows created in (after, until], times as Control logs them."""
                span = f"created_at > to_timestamp({after}) AND created_at <= to_timestamp({until})"
                sql = f"SELECT (SELECT count(*) FROM packs WHERE {span}) + (SELECT count(*) FROM allocated_manifests WHERE {span})"
                return int(run_cmd(["su", "-", "postgres", "-c", f'psql -d ortam_slice -tAc "{sql}"']).stdout.strip())

            # The idle attempts: the three after every first one. A Sandbox's attempts follow one
            # another and allocate after the one before ended, so the rows created after the last
            # first attempt ended and until the third idle one ended are the idle attempts'. Only
            # this Sandbox autosaves now.
            idle_from = epoch(first_attempts[-1]["at"]) + 0.001
            # Diagnostic, not part of the verdict: what was written to the disk in the idle window
            # (the host's counters of the Sandbox's volume, so that nothing runs in the guest during
            # it), and after it, which guest processes wrote most since boot (write_bytes; kernel
            # threads such as jbd2 and kworkers too). A failure here is reported, not raised.
            def volume_writes():
                dev = Path(os.path.realpath(f"/dev/{vg_of('node2')}/{lab_groups.disk(sbx_auto_id)}")).name
                f = [int(x) for x in Path(f"/sys/block/{dev}/stat").read_text().split()]
                return f[4], f[6], time.time()

            def guest_writers_since_boot():
                read = (
                    'import os\n'
                    'for p in filter(str.isdigit, os.listdir("/proc")):\n'
                    '    try:\n'
                    '        w = next(l.split()[1] for l in open("/proc/" + p + "/io") if l.startswith("write_bytes:"))\n'
                    '        print("P", p, w, "_".join(open("/proc/" + p + "/comm").read().split()))\n'
                    '    except (OSError, StopIteration):\n'
                    '        pass\n'
                    'print("U", open("/proc/uptime").read().split()[0])\n'
                )
                said = [l.split() for l in guest_sh(sbx_auto_id, f"sudo python3 -c '{read}'").splitlines()]
                procs = sorted(((f"{f[3]}[{f[1]}]", int(f[2]) // 1024) for f in said if len(f) == 4 and f[0] == "P" and f[2].isdigit()), key=lambda kv: -kv[1])
                uptime = next((float(f[1]) for f in said if len(f) == 2 and f[0] == "U"), None)
                return {"guest_uptime_secs": uptime, "kib_written_since_boot": dict(procs[:15])}

            try:
                writes_before = volume_writes()
            except Exception as e:
                writes_before = repr(e)
            idle = []
            idle_by = time.monotonic() + AUTOSAVE_SECS * 6 + 180
            while len(idle) < 3 and time.monotonic() < idle_by:
                time.sleep(0.5)
                idle = attempts_between(idle_from, time.time())
            try:
                writes_after = volume_writes()
                # diskstats: reads, merged, sectors, ms, writes, merged, sectors written, ...
                idle_writers = {
                    "secs": round(writes_after[2] - writes_before[2], 1),
                    "volume_writes": writes_after[0] - writes_before[0],
                    "volume_mib_written": round((writes_after[1] - writes_before[1]) * 512 / MIB, 2),
                    **guest_writers_since_boot(),
                }
            except Exception as e:
                idle_writers = {"error": repr(e), "before": writes_before if isinstance(writes_before, str) else None}
            assert len(idle) >= 3, idle
            idle = idle[:3]
            print("14F idle writers:", json.dumps(idle_writers), flush=True)
            idle_rows_added = rows_created(epoch(first_attempts[-1]["at"]), epoch(idle[-1]["at"]))
            idle_skipped = [a for a in idle if a["outcome"] == "unchanged" and a.get("checked_by") == "write_counter"]
            idle_ok = (
                len(idle_skipped) >= 1
                and all(a["pause_ms"] == 0 and a["changed_bytes"] == 0 and a["node_ms"] == 0 for a in idle_skipped)
                and all(a["outcome"] == "unchanged" or (a["outcome"] == "saved" and a["changed_bytes"] <= 64 * MIB) for a in idle)
                and idle_rows_added == 2 * (len(idle) - len(idle_skipped))
            )

            # 3. Small write: 8 MiB of random data.
            small_attempts, _ = write_then_autosave("dd if=/dev/urandom of=/home/developer/small.bin bs=1M count=8 conv=fsync status=none && sync")
            small = small_attempts[0]
            small_ok = (
                small["outcome"] == "saved"
                and small["incremental"] is True
                and 8 * MIB <= sum(a.get("changed_bytes", 0) for a in small_attempts) <= 96 * MIB
            )

            # 4. Large write: 512 MiB of random data.
            large_attempts, info_large = write_then_autosave("dd if=/dev/urandom of=/home/developer/large.bin bs=1M count=512 conv=fsync status=none && sync")
            large = large_attempts[0]
            large_sha = guest_sha256("/home/developer/large.bin")
            large_ok = (
                large["outcome"] == "saved"
                and large["incremental"] is True
                and sum(a.get("changed_bytes", 0) for a in large_attempts) >= 512 * MIB
            )
            status_ok = (
                info_large["state"] == "Running"
                and info_large["save_behind"] is False
                and info_large["last_saved_at"] is not None
                and info_large["restore_point"]["id"] == info_large["restore_point_id"]
            )

            def node2_saves(with_time=False):
                """Node-2's saves as its last heartbeat told them (ADR 0025, point 10): `in_flight`
                have a lane, `uploading` of those upload, `pending` were uploaded and not yet named
                by Control. With `with_time`, also when that heartbeat came."""
                st_cs, cs = http_json("GET", "http://127.0.0.1:8080/v1/cluster/status")
                assert st_cs == 200, cs
                node = next(n for n in cs["nodes"] if n["node_id"] == "node-2")
                saves = node.get("saves") or {}
                return (saves, epoch(node["last_heartbeat_at"])) if with_time else saves

            def wait_saves(key, present, timeout, after=None):
                """Until a heartbeat (one that came after `after`, when given) says some save is
            `key` (or none, without `present`)."""
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    saves, beat = node2_saves(with_time=True)
                    if (after is None or beat > after) and (saves.get(key, 0) > 0) == present:
                        return True
                    time.sleep(0.2)
                return False

            # 4b. A save whose Control is gone. Control is killed (SIGKILL) as soon as the node's log
            #     says the save took its lane, and started again. Only the Control that asked commits
            #     a save, so the node cancels a save that Control no longer waits for (ADR 0027: it
            #     closed the connection, it restarted or gave up): the save lets go of its
            #     lane cancelled, nothing stays in flight or pending, and the restore point is the one
            #     from before the write. The next autosave must still be incremental: it uploads
            #     what was written since the last committed restore point (3 GiB + 8 MiB), not the
            #     whole disk (more than 4 GiB by now), and the first save committed after the kill
            #     holds the whole write. Step 6's restore reads that write back.
            #     No restore point moves during the write: Control runs with autosave off from before
            #     it (once the node has no save in flight) until it ends, then with
            #     autosave on, so its first save has the whole write. After the kill Control runs with
            #     autosave off again, so no other save can be in flight or pending.
            #     The save was not committed: it had not let go of its lane at the kill, the killed
            #     Control logged no autosave after it took the lane, and the restore point is the one
            #     from before the write. It was cancelled because Control left: the node logged that
            #     the Control that asked no longer waits for it, its lane let go after the kill with
            #     cancelled=true, no other save took a lane, a heartbeat after that says nothing is in
            #     flight and nothing pending (or no more than before the kill: a cancel that comes
            #     before the save settles leaves an earlier save pending, and adds none), and the
            #     restore point is still the one from before.
            #     Up to three tries for the timing; the last one is judged.
            node2_lanes = lambda: lane_events((STATE_ROOT / "node2" / "node.log").read_text(errors="replace"), sbx_auto_id)

            def control_with_autosave(secs):
                procs["control"].kill()
                procs["control"].wait(timeout=5)
                procs["control"] = spawn_control(autosave_interval_secs=secs)

            killed_at = None
            for _ in range(3):
                # Each try is judged on its own.
                saw_save_before_kill = cancelled_control_gone = nothing_left = rp_unchanged = killed_before_commit = False
                _, settled = http_json("GET", auto_url)
                next_autosave(seen_at=settled["autosave"]["at"])
                control_with_autosave(0)
                quiet_from = time.time()
                if not wait_saves("in_flight", False, 120, after=quiet_from):
                    control_with_autosave(AUTOSAVE_SECS)
                    continue
                _, before = http_json("GET", auto_url)
                run_exec_and_wait(sbx_auto_id, ["/bin/bash", "-c",
                    "dd if=/dev/urandom of=/home/developer/mid.bin bs=1M count=3072 conv=fsync status=none && sync"], timeout_secs=300)
                # Before the restart: Control may send the overdue autosave as soon as it is up.
                on_at = time.time()
                control_with_autosave(AUTOSAVE_SECS)
                took_by = time.monotonic() + AUTOSAVE_SECS * 3
                took = []
                while time.monotonic() < took_by and not took:
                    took = [(t, fields.get("lane")) for t, kind, fields in node2_lanes() if kind == "took" and t > on_at]
                    time.sleep(0.05)
                saw_save_before_kill = bool(took)
                if not took:
                    continue
                # Taken before the kill: the node cancels the save within milliseconds of Control's
                # connection closing, before kill() and wait() would have returned.
                # Pending saves before the kill: an earlier one a skipped autosave left unnamed stays
                # pending if the cancel comes before this save settles; the cancelled save adds none.
                pending_before = node2_saves().get("pending", 0)
                killed_at = time.time()
                procs["control"].kill()
                procs["control"].wait(timeout=5)
                took_at, lane = took[0]
                let_go_of = lambda after: next(((t, fields) for t, kind, fields in node2_lanes() if kind == "let go" and fields.get("lane") == lane and t > after), None)
                # Not let go of before the kill (a let-go after it is the cancel this step looks for).
                early = let_go_of(took_at)
                unfinished = early is None or early[0] > killed_at
                logged_after = [a for a in autosaves_logged(STATE_ROOT / "control.log").get(sbx_auto_id, []) if epoch(a["at"]) > took_at]
                procs["control"] = spawn_control(autosave_interval_secs=0)
                _, after_kill = http_json("GET", auto_url)
                killed_before_commit = unfinished and not logged_after and after_kill["restore_point_id"] == before["restore_point_id"]
                if killed_before_commit:
                    # From the lane taken on: a let-go the log had not shown yet at the kill is seen.
                    let_go_by, let_go = time.monotonic() + 600, None
                    while let_go is None and time.monotonic() < let_go_by:
                        let_go = let_go_of(took_at)
                        time.sleep(0.5)
                    killed_before_commit = let_go is None or let_go[0] > killed_at
                    told = [l for l in (STATE_ROOT / "node2" / "node.log").read_text(errors="replace").splitlines()
                            if f"sandbox_id={sbx_auto_id}" in re.sub(r"\x1b\[[0-9;]*m", "", l)
                            and "does not wait for it any more: it is cancelled" in l and epoch(re.sub(r"\x1b\[[0-9;]*m", "", l).split()[0]) > killed_at]
                    alone = not any(kind == "took" and t > killed_at for t, kind, _ in node2_lanes())
                    cancelled_control_gone = (killed_before_commit and let_go is not None and let_go[1].get("cancelled") == "true"
                                              and bool(told) and alone)
                    nothing_left = cancelled_control_gone and wait_saves("in_flight", False, 60, after=let_go[0])
                    if nothing_left and not wait_saves("pending", False, 60, after=let_go[0]):
                        # Not cleared: then only what was pending before the kill may still be.
                        _, beat = node2_saves(with_time=True)
                        nothing_left = beat > let_go[0] and node2_saves().get("pending", 0) <= pending_before
                    _, after_cancel = http_json("GET", auto_url)
                    rp_unchanged = after_cancel["restore_point_id"] == before["restore_point_id"]
                control_with_autosave(AUTOSAVE_SECS)
                if killed_before_commit:
                    break
            after_kill_attempts, _ = write_then_autosave("dd if=/dev/urandom of=/home/developer/after_kill.bin bs=1M count=8 conv=fsync status=none && sync")
            # The first save committed after the kill has the whole write the uncommitted one had.
            first_saved_after_kill = next((a for a in autosaves_logged(STATE_ROOT / "control.log").get(sbx_auto_id, []) if killed_before_commit and epoch(a["at"]) > killed_at and a["outcome"] == "saved"), {})
            after_kill_sha = guest_sha256("/home/developer/after_kill.bin")
            mid_sha = guest_sha256("/home/developer/mid.bin")
            after_kill_save = after_kill_attempts[0]
            uncommitted_ok = (
                saw_save_before_kill
                and cancelled_control_gone
                and nothing_left
                and rp_unchanged
                and killed_before_commit
                and after_kill_save["outcome"] == "saved"
                and all(a.get("incremental") is True for a in after_kill_attempts)
                and sum(a.get("changed_bytes", 0) for a in after_kill_attempts) <= 3200 * MIB
                and first_saved_after_kill.get("incremental") is True
                and 3072 * MIB <= first_saved_after_kill.get("changed_bytes", 0) <= 3200 * MIB
            )

            # 4c. The node restarts while a save is pending (uploaded, and not yet named to the node
            #     by the next request). A small write's save makes one right before; the node is
            #     restarted once its status says so, before the next autosave names it. The VM
            #     survives; its marks did not: the next autosave compares the disk with what Control
            #     names and stays incremental.
            pending_before_node_restart = False
            for _ in range(3):
                write_then_autosave("dd if=/dev/urandom of=/home/developer/before_node.bin bs=1M count=4 conv=fsync status=none && sync")
                # Pending once the newest attempt saved, until the next request names it: a
                # heartbeat after that save says so, and no attempt ended since.
                newest = attempts_between(gate_from, time.time())[-1]
                if newest["outcome"] != "saved":
                    continue
                saved_at = epoch(newest["at"])
                # The save that saved took its lane right after its capture time was stamped and
                # before Control logged it; no save took one after it, so nothing settled it
                # before the restart.
                node2_log = lambda: lane_events((STATE_ROOT / "node2" / "node.log").read_text(errors="replace"), sbx_auto_id)
                took_a = min((t for t, kind, _ in node2_log() if kind == "took" and epoch(newest["captured_at"]) <= t <= saved_at), default=None)
                later = lambda: took_a is None or any(kind == "took" and t > took_a for t, kind, _ in node2_log())
                if not later() and wait_saves("pending", True, AUTOSAVE_SECS / 2, after=saved_at) and not later():
                    pending_before_node_restart = True
                    break
            procs["node2"].terminate()
            procs["node2"].wait(timeout=5)
            p_n2_again, _, _ = spawn_node("node-2", 9102, 2222, BASE2, "node2")
            procs["node2"] = p_n2_again
            time.sleep(3.5)  # allow heartbeat reconciliation
            after_node_attempts, _ = write_then_autosave("dd if=/dev/urandom of=/home/developer/after_node.bin bs=1M count=8 conv=fsync status=none && sync")
            after_node_sha = guest_sha256("/home/developer/after_node.bin")
            after_node_save = after_node_attempts[0]
            node_restart_ok = (
                pending_before_node_restart
                and after_node_save["outcome"] == "saved"
                and all(a.get("incremental") is True for a in after_node_attempts)
                and sum(a.get("changed_bytes", 0) for a in after_node_attempts) <= 96 * MIB
            )

            # 4d. A 3,000 IOPS writer through 10 autosaves (ADR 0025, gate 14F): 4 KiB O_DIRECT at
            #     random places of a 1 GiB file. Every autosave that ends while it writes counts
            #     (Control's log): converged or refused as not_converged, nothing else, and the
            #     writer must write through that time without a wait of a second. How many converge
            #     and its rate are reported, not judged: a heavy writer is never slowed for its saves
            #     and its saves fall behind (ADR 0025, G1 as redefined 2026-12-04); whether saves slow
            #     it is exp40's sandwich.
            run_exec_and_wait(sbx_auto_id, ["/bin/bash", "-c", f"cat > /tmp/w.c <<'EOF'\n{WRITER_C}\nEOF\ngcc -O2 -pthread -o /tmp/w /tmp/w.c && fallocate -l 1G /home/developer/w.dat"], timeout_secs=120)
            run_exec_and_wait(sbx_auto_id, ["/bin/bash", "-c", f"(setsid nohup /tmp/w 3000 {AUTOSAVE_SECS * 30} /home/developer/w.dat > /tmp/w.err 2>&1 &); for i in $(seq 1 50); do test -s /tmp/w.log && break; sleep 0.1; done; test -s /tmp/w.log"], timeout_secs=30)
            # It writes from here on: its first line is in its log. Its clock is read before the
            # counted time begins, so the writer surely began before it.
            in_guest = lambda command: run_exec_and_wait(sbx_auto_id, ["/bin/bash", "-c", command], timeout_secs=30)[1]
            w_clock = writer_clock(in_guest)
            writer_from = time.time()
            busy = []
            busy_until = time.monotonic() + AUTOSAVE_SECS * 25
            while time.monotonic() < busy_until and len(busy) < 10:
                time.sleep(1)
                busy = [a for a in attempts_between(writer_from, time.time()) if epoch(a.get("captured_at") or a["at"]) >= writer_from]
            writer_to = time.time()
            # Its seconds surely inside the time those autosaves were counted.
            w_done = writer_within(in_guest, w_clock, writer_from, writer_to)
            in_guest("pkill -x w; true")
            busy_converged = sum(1 for a in busy if a["outcome"] in ("saved", "unchanged"))
            busy_ok = (
                len(busy) >= 10
                and all(a["outcome"] in ("saved", "unchanged") or "not_converged" in json.dumps(a.get("host_detail") or "") for a in busy)
                and w_done["secs"] >= writer_to - writer_from - w_done.get("unsure_secs", 0) - 3
                and w_done["longest_gap_ms"] is not None and w_done["longest_gap_ms"] < 1000
            )

            # 4e. A Snapshot of another Sandbox while this one's autosave holds its lane: 3 GiB are
            #     written with autosave off, as in 4b and step 5, so the first autosave after it
            #     uploads all of it, and the Snapshot is sent once a heartbeat after autosave came
            #     on says an upload is under way. It counts if it was sent after that autosave's
            #     capture began and answered before its upload could have ended (capture + upload
            #     time). Both must succeed. Up to five tries for that timing (a guess from the last
            #     autosave's start missed it five times on dev-1, 53540d3). With autosave on during
            #     the write, autosaves took 1.4 to 2.4 GiB of it while dd ran and the rest uploaded in
            #     4 to 6 s, before a heartbeat and the Snapshot came: all five tries missed at
            #     4905ba40 on bm-b.
            st_s2, s2 = http_json("POST", f"http://127.0.0.1:8080/v1/sandboxes/{sbx2_id}/start", {"preferred_node_id": "node-2"})
            assert st_s2 == 200 and s2["state"] == "Running", s2
            concurrent_tries = []
            for _ in range(5):
                _, settled = http_json("GET", auto_url)
                next_autosave(seen_at=settled["autosave"]["at"])
                control_with_autosave(0)
                quiet = wait_saves("in_flight", False, 120, after=time.time())
                if quiet:
                    run_exec_and_wait(sbx_auto_id, ["/bin/bash", "-c", "dd if=/dev/urandom of=/home/developer/during_snap.bin bs=1M count=3072 status=none && sync"], timeout_secs=300)
                written = time.time()
                control_with_autosave(AUTOSAVE_SECS)
                if not (quiet and wait_saves("uploading", True, AUTOSAVE_SECS * 3, after=written)):
                    concurrent_tries.append({"upload_seen": False, "snapshot_during_autosave": False, "snapshot_status": None})
                    continue
                snap_at = time.time()
                st_snap2, snap2 = http_json("POST", f"http://127.0.0.1:8080/v1/sandboxes/{sbx2_id}/snapshots", timeout=600)
                snap_done = time.time()
                ended = []
                ended_by = time.monotonic() + 180
                while not ended and time.monotonic() < ended_by:
                    time.sleep(0.5)
                    ended = attempts_between(snap_at, time.time())
                attempt = ended[0] if ended else {}
                # The upload follows the capture's start, so capture + upload time is before the
                # upload ended: a Snapshot sent and answered within it ran while that autosave held
                # its lane, so in the other one.
                during = (
                    attempt.get("outcome") == "saved"
                    and epoch(attempt["captured_at"]) <= snap_at
                    and snap_done <= epoch(attempt["captured_at"]) + attempt["upload_ms"] / 1000
                )
                concurrent_tries.append({"snapshot_status": st_snap2, "snapshot_secs": round(snap_done - snap_at, 3), "autosave": attempt, "snapshot_during_autosave": during})
                if st_snap2 in (200, 201) and isinstance(snap2, dict) and snap2.get("id"):
                    http_json("DELETE", f"http://127.0.0.1:8080/v1/snapshots/{snap2['id']}")
                if during and st_snap2 in (200, 201):
                    break
            last_try = concurrent_tries[-1]
            concurrent_ok = last_try["snapshot_during_autosave"] and last_try["snapshot_status"] in (200, 201)
            st_s2_stop, _ = http_json("POST", f"http://127.0.0.1:8080/v1/sandboxes/{sbx2_id}/stop")
            assert st_s2_stop == 200
            wait_saves("in_flight", False, 60)

            # 5. Stop while an autosave uploads: an upload reported by a heartbeat after the
            #    write, and Stop is sent then. The node's log says which save Stop ended: one that
            #    let go of its lane after Stop was sent, cancelled, its upload begun. Its attempt
            #    must end `cancelled`, Stop must commit its Final diff, and no save may be left in
            #    flight. 3 GiB, written and hashed in one pass, with autosave off while it is
            #    written, as in 4b: the first autosave after it uploads all of it, which takes
            #    seconds more than the heartbeat (every 3 s) that reports it and the Stop sent then.
            #    With autosave on during the write, an autosave could take part of the write while
            #    it ran and the rest end before Stop came: at 9314d4a on bm-b (349 MiB/s) the Stop
            #    found no upload to cancel. How long Stop took is reported for the owner to judge.
            saw_inflight_save, big2_sha = False, None
            for _ in range(3):
                _, settled = http_json("GET", auto_url)
                next_autosave(seen_at=settled["autosave"]["at"])
                control_with_autosave(0)
                if not wait_saves("in_flight", False, 120, after=time.time()):
                    control_with_autosave(AUTOSAVE_SECS)
                    continue
                _, big2_out = run_exec_and_wait(sbx_auto_id, ["/bin/bash", "-c",
                    "dd if=/dev/urandom bs=1M count=3072 status=none | tee /home/developer/big2.bin | sha256sum | awk '{print $1}'; sync"], timeout_secs=300)
                big2_sha = big2_out.strip()
                on_at = time.time()
                control_with_autosave(AUTOSAVE_SECS)
                # The upload of the whole write, under way at a heartbeat after autosave came on;
                # if none was seen, the file is written again.
                saw_inflight_save = wait_saves("uploading", True, AUTOSAVE_SECS * 3, after=on_at)
                if saw_inflight_save:
                    break
            t_stop, stop_sent = time.monotonic(), time.time()
            st_stop_auto, stopped_auto = http_json("POST", f"{auto_url}/stop", timeout=300)
            stop_ms = int((time.monotonic() - t_stop) * 1000)
            assert st_stop_auto == 200 and stopped_auto.get("save_status") == "current" and stopped_auto.get("final_uploaded") is True, stopped_auto
            # The attempt Stop ended, from Control's log, and the save it was, from the node's: both
            # are written a little after Stop answers, so they are waited for.
            autosave_at_stop, cancelled_while_uploading = None, False
            logs_by = time.monotonic() + 30
            while time.monotonic() < logs_by and not (autosave_at_stop and cancelled_while_uploading):
                ended_by_stop = attempts_between(stop_sent, time.time())
                # Another attempt may have ended between Stop's send and its handling: the one
                # Stop ended is the cancelled one.
                autosave_at_stop = next((a for a in ended_by_stop if a["outcome"] == "cancelled"), None)
                gone = [f for t, kind, f in lane_events((STATE_ROOT / "node2" / "node.log").read_text(errors="replace"), sbx_auto_id) if kind == "let go" and t >= stop_sent]
                # Cancelled during its upload: the upload ended because of the cancel.
                cancelled_while_uploading = any(f.get("cancelled") == "true" and f.get("cancelled_in_upload") == "true" for f in gone)
                reader_ms = [int(f.get("reader_ms", "0")) for f in gone if f.get("cancelled_in_upload") == "true"]
                time.sleep(0.5)
            st_after, after_stop = http_json("GET", auto_url)
            assert st_after == 200, after_stop
            final_rp_kept = after_stop["state"] == "Stopped" and after_stop["restore_point_id"] == stopped_auto["restore_point_id"]
            left_in_flight = not wait_saves("in_flight", False, 15)
            st, restarted_auto = http_json("POST", f"{auto_url}/start", {"preferred_node_id": "node-2"})
            assert st == 200 and restarted_auto["state"] == "Running", restarted_auto
            big2_intact = guest_sha256("/home/developer/big2.bin") == big2_sha
            autosave_cancelled = cancelled_while_uploading and autosave_at_stop is not None and autosave_at_stop["outcome"] == "cancelled"
            stop_ok = autosave_cancelled and final_rp_kept and not left_in_flight and big2_intact

            # 6. Disaster restore. `saved.txt` is written before an autosave, `lost.txt` right after it
            #    and before the next one can start (Control is stopped within the same interval).
            last_attempts, _ = write_then_autosave("echo AUTOSAVED_DATA > /home/developer/saved.txt && sync")
            last_good = last_attempts[0]
            assert last_good["outcome"] == "saved", last_attempts
            run_exec_and_wait(sbx_auto_id, ["/bin/bash", "-c", "echo WRITTEN_AFTER_LAST_AUTOSAVE > /home/developer/lost.txt && sync"])
            procs["control"].terminate()
            procs["control"].wait(timeout=5)
            restored_auto = json.loads(run_cmd(control_cli + ["mark-restored", "--confirm-old-control-stopped", "--nodes-verified"]).stdout)
            assert restored_auto["waiting_nodes"] == ["node-1", "node-2"], restored_auto
            procs["control"] = spawn_control()
            # node-1, fenced in gate 14D and switched off, holds the barrier too until it is
            # fence-confirmed again; Control refuses that for --node-timeout-secs after it starts
            # (disaster-recovery.md step 10), so ask again until that has passed.
            node1_waits_f = False
            for _ in range(40):
                st_cs, cs = http_json("GET", "http://127.0.0.1:8080/v1/cluster/status")
                if st_cs == 200 and cs.get("waiting_nodes") == ["node-1"]:
                    node1_waits_f = True
                    break
                time.sleep(0.5)
            assert node1_waits_f, "node-2 did not report in, or node-1 did not hold the barrier"
            fence_deadline = time.monotonic() + 30
            while True:
                try:
                    st_fc, fc = http_json("POST", "http://127.0.0.1:8080/v1/nodes/node-1/fence-confirm")
                except (OSError, http.client.HTTPException) as e:
                    st_fc, fc = None, {"error": f"{e}"}
                again = st_fc is None or (st_fc == 409 and "Control started" in str(fc.get("error", "")))
                if not again or time.monotonic() > fence_deadline:
                    break
                time.sleep(1)
            assert st_fc == 200, (st_fc, fc)
            barrier_cleared_auto = False
            for _ in range(40):
                st_cs, cs = http_json("GET", "http://127.0.0.1:8080/v1/cluster/status")
                if st_cs == 200 and cs.get("restore_barrier_active") is False:
                    barrier_cleared_auto = True
                    break
                time.sleep(0.5)
            assert barrier_cleared_auto, "node-2 did not clear the post-restore barrier within 20s"
            _, lost_auto = http_json("GET", auto_url)
            st, recovered_auto = http_json("POST", f"{auto_url}/start", {"preferred_node_id": "node-2", "recover": True})
            assert st == 200 and recovered_auto.get("restored_from_s3") is True, recovered_auto
            _, out_rec = run_exec_and_wait(sbx_auto_id, ["/bin/bash", "-c",
                "cat /home/developer/saved.txt; cd /home/developer && sha256sum large.bin big2.bin mid.bin after_kill.bin after_node.bin | awk '{print $1}'; test -f /home/developer/lost.txt && echo PRESENT || echo ABSENT"])
            restore_ok = out_rec.strip().splitlines() == ["AUTOSAVED_DATA", large_sha, big2_sha, mid_sha, after_kill_sha, after_node_sha, "ABSENT"]

            # Every autosave of the gate's Sandbox Control logged, also those between the steps.
            timed = [a for a in attempts_between(gate_from, time.time()) if "pause_ms" in a]
            # ADR 0025, gate 14F: no autosave pauses the guest past 300 ms.
            pause_ok = max(a["pause_ms"] for a in timed) <= 300
            report["gates"]["14f_periodic_autosave"] = {
                "interval_secs": AUTOSAVE_SECS,
                "first_save": first,
                "idle_attempts": idle,
                "idle_unchanged_count": sum(1 for a in idle if a["outcome"] == "unchanged"),
                "idle_writers_in_the_guest": idle_writers,
                "small_write_8m": small,
                "small_write_attempts": small_attempts,
                "large_write_512m": large,
                "large_write_attempts": large_attempts,
                "large_upload_mib_per_s": round(large["changed_bytes"] / MIB / max(large["upload_ms"], 1) * 1000, 1),
                "max_pause_ms": max(a["pause_ms"] for a in timed),
                "pause_within_300_ms": pause_ok,
                "writer_3000_iops": {
                    "autosaves": len(busy),
                    "converged": busy_converged,
                    "writer": w_done,
                    "attempts": busy,
                    "passed": busy_ok,
                },
                "snapshot_during_another_autosave": {"tries": concurrent_tries, "passed": concurrent_ok},
                "status_after_large_write": {k: info_large[k] for k in ("state", "save_status", "save_behind", "last_saved_at", "restore_point")},
                "stop_during_autosave": {
                    "node_reported_save_in_flight_before_stop": saw_inflight_save,
                    "node_cancelled_a_save_that_was_uploading": cancelled_while_uploading,
                    # How long the lane then waited for the uploader's reader to let go of it.
                    "lane_waited_for_reader_ms": reader_ms,
                    "autosave_cancelled_by_stop": autosave_cancelled,
                    "stop_ms": stop_ms,
                    "autosave_recorded_after_stop": autosave_at_stop,
                    "final_restore_point_kept": final_rp_kept,
                    "save_left_in_flight": left_in_flight,
                    "data_intact_after_start": big2_intact,
                },
                "idle_skipped_by_write_counter": len(idle_skipped),
                "idle_allocation_rows_added": idle_rows_added,
                "uncommitted_save": {
                    "saw_save_in_flight_before_control_kill": saw_save_before_kill,
                    "first_save_after_kill_changed_bytes": first_saved_after_kill.get("changed_bytes"),
                    "node_cancelled_the_save_its_control_left": cancelled_control_gone,
                    "nothing_in_flight_or_pending_after": nothing_left,
                    "restore_point_unchanged_after_cancel": rp_unchanged,
                    "control_killed_before_commit": killed_before_commit,
                    "next_autosave_after_control_restart": after_kill_save,
                    "next_autosave_attempts": after_kill_attempts,
                    "passed": uncommitted_ok,
                },
                "node_restart_with_pending_save": {
                    "save_pending_before_restart": pending_before_node_restart,
                    "next_autosave_after_node_restart": after_node_save,
                    "next_autosave_attempts": after_node_attempts,
                    "passed": node_restart_ok,
                },
                "disaster_restore": {
                    "last_autosave_before_disaster": last_good,
                    "restore_point_at_restore": lost_auto.get("restore_point"),
                    "autosaved_data_restored_and_later_write_lost": restore_ok,
                },
                "passed": idle_ok and small_ok and large_ok and status_ok and uncommitted_ok and node_restart_ok and busy_ok and concurrent_ok and stop_ok and restore_ok and pause_ok,
            }
            print("14F:", json.dumps(report["gates"]["14f_periodic_autosave"]), flush=True)
            http_json("DELETE", auto_url)

        # ================= GATE 14I =================
        if "I" in gates:
            print(">>> Gate 14I: a fenced node returns (old certificate: disks quarantined, never deleted, still fenced -> new token + join -> schedulable), one VM per Sandbox throughout...", flush=True)
            C = "http://127.0.0.1:8080"

            def n1_lvs(kind):
                return sorted(n for n in lab_groups.volumes(vg_of("node1")) if lab_groups.kind(n) == kind)

            def vm_count(sid):
                short = sid.replace("-", "")[:12]
                out = run_cmd(["bash", "-c", "systemctl list-units --plain --no-legend --state=active 'ortam-vm-*' | awk '{print $1}'"]).stdout.split()
                return sum(1 for unit in out if short in unit)

            def node1():
                return next(n for n in http_json("GET", f"{C}/v1/nodes")[1]["nodes"] if n["id"] == "node-1")

            def wait_for(what, cond, secs=40):
                for _ in range(secs * 2):
                    if cond():
                        return
                    time.sleep(0.5)
                raise AssertionError(f"timed out waiting for {what}")

            def rejoin_node1():
                """New token, join, restart: the only way back for a fenced node."""
                if "node1" in procs:
                    procs["node1"].terminate()
                    procs["node1"].wait(timeout=10)
                enroll_node(control_cli, "node-1", n1_dir, 9101, 2221).unlink()
                procs["node1"], _, _ = spawn_node("node-1", 9101, 2221, 170, "node1")
                wait_for("node-1 online after re-join", lambda: node1()["status"] == "online" and not node1()["rejoin_quarantine_pending"])

            # node-1 has been fenced and off since gate 14D, and the database was restored twice
            # since. It returns by a new join, and takes work again.
            assert node1()["status"] == "fenced", node1()
            rejoin_node1()
            assert n1_lvs("sbx") == [], n1_lvs("sbx")
            st, sbx_i = http_json("POST", f"{C}/v1/sandboxes", {"name": "returns", "size": "small"})
            assert st in (200, 201), sbx_i
            sbx_i_id = sbx_i["id"]
            i_url = f"{C}/v1/sandboxes/{sbx_i_id}"
            st, _ = http_json("POST", f"{i_url}/start", {"preferred_node_id": "node-1"})
            assert st == 200, "a node that returned must take a Sandbox again"
            run_exec_and_wait(sbx_i_id, ["/bin/bash", "-c", "echo SAVED > /home/developer/saved.txt && sync"])
            assert http_json("POST", f"{i_url}/stop")[0] == 200
            assert http_json("POST", f"{i_url}/start", {"preferred_node_id": "node-1"})[0] == 200
            run_exec_and_wait(sbx_i_id, ["/bin/bash", "-c", "echo ONLY_ON_NODE_1 > /home/developer/unsaved.txt && sync"])
            assert vm_count(sbx_i_id) == 1

            # The server dies with unsaved data on its disk; the operator powers it off, confirms
            # that, and the Sandbox is recovered on node-2 from its restore point.
            procs.pop("node1").kill()
            wait_for("the Sandbox to be Lost", lambda: http_json("GET", i_url)[1].get("state") == "Lost")
            run_cmd(["systemctl", "stop", lab_groups.unit(vg_of("node1"), sbx_i_id)], check=False)
            assert http_json("POST", f"{C}/v1/nodes/node-1/fence-confirm")[0] == 200
            st, rec_i = http_json("POST", f"{i_url}/start", {"preferred_node_id": "node-2", "recover": True})
            assert st == 200 and rec_i.get("restored_from_s3") is True, rec_i
            assert vm_count(sbx_i_id) == 1
            disk_before = n1_lvs("sbx")
            quar_before = n1_lvs("quar")
            assert len(disk_before) == 1, disk_before

            # The server is switched on again with the certificate it always had. It stays fenced,
            # and its disk, the only copy of the unsaved file, is quarantined and not deleted.
            procs["node1"], _, _ = spawn_node("node-1", 9101, 2221, 170, "node1")
            wait_for("the fenced node to quarantine its disk", lambda: n1_lvs("sbx") == [])
            quarantined_not_deleted = len(n1_lvs("quar")) == len(quar_before) + 1
            time.sleep(8)  # two more heartbeats
            still_fenced = node1()["status"] == "fenced"
            not_yet_id = http_json("POST", f"{C}/v1/sandboxes", {"name": "not-yet", "size": "small"})[1]["id"]
            st_refused_i, _ = http_json("POST", f"{C}/v1/sandboxes/{not_yet_id}/start", {"preferred_node_id": "node-1"})
            one_vm_while_fenced = vm_count(sbx_i_id) == 1 and http_json("GET", i_url)[1].get("node_id") == "node-2"

            # New token + join: in service again, the quarantined disk is listed for the operator,
            # and a Sandbox starts on it.
            rejoin_node1()
            wait_for("the quarantined disk to be listed", lambda: any(
                q["sandbox_id"] == sbx_i_id and q["node_id"] == "node-1" and q["status"] == "quarantined"
                for q in http_json("GET", f"{C}/v1/quarantined-disks")[1].get("quarantined_disks", [])))
            st_after, _ = http_json("POST", f"{C}/v1/sandboxes/{not_yet_id}/start", {"preferred_node_id": "node-1"})
            _, out_i = run_exec_and_wait(sbx_i_id, ["/bin/bash", "-c", "cat /home/developer/saved.txt; test -f /home/developer/unsaved.txt && echo PRESENT || echo ABSENT"])
            one_vm_each = vm_count(sbx_i_id) == 1 and vm_count(not_yet_id) == 1

            # What the quarantined disk holds is what the server had: promoted, it brings the
            # unsaved file back.
            quar_i = next(q["id"] for q in http_json("GET", f"{C}/v1/quarantined-disks")[1]["quarantined_disks"]
                          if q["sandbox_id"] == sbx_i_id and q["node_id"] == "node-1" and q["status"] == "quarantined")
            assert http_json("POST", f"{i_url}/stop")[0] == 200
            # The Sandbox was saved on node-2 after the run the disk is from: the plain promote is
            # refused, and `force` replaces that restore point.
            st_prom_i, prom_i = http_json("POST", f"{C}/v1/quarantined-disks/{quar_i}/promote", timeout=180)
            assert st_prom_i == 409 and str(prom_i.get("error", "")).startswith("newer_restore_point_exists"), (st_prom_i, prom_i)
            st_prom_i, prom_i = http_json("POST", f"{C}/v1/quarantined-disks/{quar_i}/promote", {"force": True}, timeout=180)
            assert st_prom_i == 200 and prom_i.get("status") == "promoted", (st_prom_i, prom_i)
            assert http_json("POST", f"{i_url}/start", {"preferred_node_id": "node-2"})[0] == 200
            _, out_prom_i = run_exec_and_wait(sbx_i_id, ["/bin/bash", "-c", "cat /home/developer/unsaved.txt"])
            quarantined_disk_kept_unsaved_data = out_prom_i.strip() == "ONLY_ON_NODE_1"
            one_vm_each = one_vm_each and vm_count(sbx_i_id) == 1

            report["gates"]["14i_fenced_node_returns"] = {
                "fenced_node_with_old_certificate_quarantined_its_disk": quarantined_not_deleted,
                "still_fenced_after_heartbeats": still_fenced,
                "start_on_fenced_node_status": st_refused_i,
                "one_vm_while_fenced": one_vm_while_fenced,
                "start_on_returned_node_status": st_after,
                "recovered_sandbox_untouched": out_i.strip().splitlines() == ["SAVED", "ABSENT"],
                "one_vm_per_sandbox_at_end": one_vm_each,
                "quarantined_disk_kept_unsaved_data": quarantined_disk_kept_unsaved_data,
                "passed": quarantined_disk_kept_unsaved_data and quarantined_not_deleted and still_fenced and st_refused_i == 409 and one_vm_while_fenced
                    and st_after == 200 and out_i.strip().splitlines() == ["SAVED", "ABSENT"] and one_vm_each,
            }
            print("14I:", json.dumps(report["gates"]["14i_fenced_node_returns"]), flush=True)
            http_json("DELETE", i_url)
            http_json("DELETE", f"{C}/v1/sandboxes/{not_yet_id}")

        # Gate 14C's clone and Snapshot go once the gates that use them have run, before gate
        # 14K needs node-2's room.
        if "C" in gates:
            http_json("DELETE", f"http://127.0.0.1:8080/v1/sandboxes/{sbx2_id}")
            http_json("DELETE", f"http://127.0.0.1:8080/v1/snapshots/{snp1_id}")
            http_json("POST", "http://127.0.0.1:8080/v1/gc/run")

        # ================= GATE 14K =================
        if "K" in gates:
            gate_14k()

    except Exception as exc:
        import traceback
        report["error"] = f"{type(exc).__name__}: {exc}"
        report["traceback"] = traceback.format_exc()
        raise
    finally:
        if responder:
            responder.__exit__()
        for name, p in procs.items():
            try:
                p.terminate()
                p.wait(timeout=5)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        run_cmd(["bash", "-c", "systemctl list-units --plain --no-legend 'ortam-vm-*' | awk '{print $1}' | xargs -r systemctl stop"], check=False)
        run_cmd(["bash", "-c", "ip -o link show | awk -F': ' '/otap/{print $2}' | xargs -r -n1 ip link del"], check=False)
        # A node keeps its table when it stops (it names only the node's own interfaces, and a
        # running VM must stay confined while its node is down). `ortam-node network remove`
        # takes it away: after the first node's, the other's tables and forwarding on the egress
        # interface are as they were; with the last node's, forwarding is back as the run found
        # it (while `ip_forward` is off) and a UFW allowance is gone.
        ortam_tables = lambda: run_cmd(["bash", "-c", "nft list tables | grep ortam_"], check=False).stdout.split("\n")[:-1]
        forwarding_now = lambda: Path(f"/proc/sys/net/ipv4/conf/{egress_if}/forwarding").read_text().strip()
        ufw_allowance = f"ufw route allow in on otap+ out on {egress_if}"
        report["tables_kept_after_node_shutdown"] = ortam_tables()
        # Gate 14J put `ip_forward` back as the run found it. On a host where that is 1 the
        # command would leave forwarding alone, and there would be nothing to see. So the
        # host is put in the state a node leaves on a host that does not forward: `ip_forward`
        # off (which turns every interface's switch off) and the egress interface's switch on.
        # The record the first node wrote at its start is the real one.
        if run_cmd(["sysctl", "-n", "net.ipv4.ip_forward"]).stdout.strip() != "0":
            run_cmd(["sysctl", "-w", "net.ipv4.ip_forward=0"])
            Path(f"/proc/sys/net/ipv4/conf/{egress_if}/forwarding").write_text("1")
        forwarding_with_nodes_tables = forwarding_now()
        run_cmd(["ufw", "route", "allow", "in", "on", "otap+", "out", "on", egress_if], check=False)
        # Gate 14K's node (BASE3) goes first; the two nodes of gate 14J are what is looked at.
        remove_third = run_cmd([str(BIN_DIR / "ortam-node"), "network", "remove", "--tap-base-idx", str(BASE3)], check=False)
        remove_first = run_cmd([str(BIN_DIR / "ortam-node"), "network", "remove", "--tap-base-idx", "170"], check=False)
        tables_after_first, forwarding_after_first = ortam_tables(), forwarding_now()
        ufw_allowance_after_first = ufw_allowance in run_cmd(["ufw", "show", "added"], check=False).stdout
        remove_last = run_cmd([str(BIN_DIR / "ortam-node"), "network", "remove", "--tap-base-idx", str(BASE2)], check=False)
        ip_forward_at_removal = run_cmd(["sysctl", "-n", "net.ipv4.ip_forward"]).stdout.strip()
        removal = {
            "egress_forwarding_before_any_node": egress_forwarding_before,
            "egress_forwarding_with_the_nodes_tables": forwarding_with_nodes_tables,
            "remove_third_node": {"exit": remove_third.returncode, "said": (remove_third.stdout + remove_third.stderr).splitlines()},
            "remove_170": {"exit": remove_first.returncode, "said": (remove_first.stdout + remove_first.stderr).splitlines(), "tables_after": tables_after_first, "egress_forwarding_after": forwarding_after_first, "ufw_allowance_after": ufw_allowance_after_first},
            "remove_node2": {"exit": remove_last.returncode, "said": (remove_last.stdout + remove_last.stderr).splitlines(), "tables_after": ortam_tables(), "egress_forwarding_after": forwarding_now(), "ufw_allowance_after": ufw_allowance in run_cmd(["ufw", "show", "added"], check=False).stdout},
            "ip_forward_at_removal": ip_forward_at_removal,
            "forwarding_records_left": sorted(p.name for p in Path("/run/ortam/network").glob("*")) if Path("/run/ortam/network").exists() else [],
        }
        removal["passed"] = (
            remove_third.returncode == 0 and remove_first.returncode == 0 and remove_last.returncode == 0
            and sorted(tables_after_first) == [f"table arp ortam_{BASE2}", f"table inet ortam_{BASE2}", f"table inet ortam_{BASE2}_caps"] and forwarding_after_first == forwarding_with_nodes_tables and ufw_allowance_after_first
            and removal["remove_node2"]["tables_after"] == [] and not removal["remove_node2"]["ufw_allowance_after"] and removal["forwarding_records_left"] == []
            and (ip_forward_at_removal != "0" or (forwarding_with_nodes_tables == "1" and removal["remove_node2"]["egress_forwarding_after"] == egress_forwarding_before))
        )
        print("14J network remove:", json.dumps(removal), flush=True)
        if "14j_sandbox_networking" in report["gates"]:
            gate_14j = report["gates"]["14j_sandbox_networking"]
            gate_14j["network_removed_at_the_end"] = removal
            gate_14j["passed"] = gate_14j["passed"] and removal["passed"]
        shutil.rmtree("/run/ortam/slots", ignore_errors=True)
        shutil.rmtree("/run/ortam/network", ignore_errors=True)
        restore_host_firewalls()
        # The nodes' volume groups go once every node and VM has stopped.
        lab_units.stop_all()
        lab_units.kill_nodes()
        report["volume_groups_left"] = lab_groups.remove_all(GROUP_ROOT, [vg for vg, _ in GROUPS.values()])
        # Here too: at exit the harness's threads are waited for before atexit runs.
        lab_units.release_apt(apt_held)

        # Every gate asked for ran and passed, and the run left no group behind; the receipt
        # names the gates (`gates_requested`).
        ran = {key[2].upper(): result.get("passed") for key, result in report["gates"].items()}
        nothing_left = not any(report["volume_groups_left"].values())
        report["all_passed"] = all(ran.get(gate) is True for gate in gates) and set(ran) == gates and nothing_left
        # How each node wiped its group: by discard where a discard of its drives was seen to read
        # back zero, else by zeros (loop files have no discard the node trusts). Its log says.
        def wipe_mode(sub):
            log = STATE_ROOT / sub / "node.log"
            if not log.exists():
                return None
            said = re.findall(r"discards=(true|false)", re.sub(r"\x1b\[[0-9;]*m", "", log.read_text(errors="replace")))
            return {"true": "discard", "false": "zeros"}.get(said[-1]) if said else None
        report["provenance"]["wipe_mode"] = {sub: wipe_mode(sub) for sub in ("node1", "node2", "node3")}
        ts_slug = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        out = SPIKE_DIR / f"evidence/exp14-hardened-{ts_slug}.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2))
        print(f"RECEIPT_PATH={out}", flush=True)
        print(json.dumps(report, indent=2), flush=True)
    if not report["all_passed"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
