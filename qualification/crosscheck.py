"""Item X on layout 2 (fresh-1 runs Control and node-1, fresh-2 runs node-2): what one server
can do to the other, and a revocation that reaches the other machine.

- A node answers only Control (contract.md, "Nodes answer only Control"): each node's own
  certificate, which the cluster CA issued, is refused by the other node with 403.
- Removing a key from a Sandbox's SSH access list ends its open sessions (contract.md, "Access
  and revocation"): Control pushes the revocation to the server that runs the Sandbox at once,
  and `ortam-ssh` there also checks every open session with Control every 4 seconds.
"""

import re
import select
import subprocess
import threading
import time
import urllib.parse

import receipt
from common import Cluster, Stop, q, record_installed

NODE_PORT = 9101
# Where setup.sh enrolls a node (add-a-server.md, doctor.md): the key followed by the
# certificate, and the cluster CA, both root's alone.
IDENTITY = "/var/lib/ortam/identity/identity.pem"
CLUSTER_CA = "/var/lib/ortam/identity/ca.pem"
# From each node's machine, with its own certificate, one request to the other node: a GET of
# its /health and a POST to its Execution endpoint; both are behind the check for Control's
# certificate (crates/node/src/main.rs, require_control).
PEER_CALLS = (
    ("fresh-1", "node-1", "fresh-2", "node-2", "GET", "/health"),
    ("fresh-2", "node-2", "fresh-1", "node-1", "POST", "/internal/v1/executions/run"),
)
# The push waits up to 2 s for the guest and 0.5 s more before it closes the connection
# (crates/ssh/src/lib.rs, revoke); without the push, ortam-ssh's own check every 4 s ends it.
# Ten seconds from the removal's request covers either path with room for the round trips.
REVOCATION_LIMIT_SECS = 10
# How long after the removal is answered a session that has not ended is waited for.
SESSION_WAIT_SECS = 60
SESSION_LINES = 600

FACTS = {k: v for k, v in receipt.FACTS.items() if k.startswith("x_")}

STEPS = {
    "x": [
        ("mtls", "fresh-1, fresh-2", "with each node's own certificate, a request to the other node's 9101: node-1's to "
                                     "node-2's /health, node-2's to node-1's Execution endpoint; 403 each"),
        ("revoke", "this computer", "x-1 on node-2; an `ortam ssh` session into it with a key of its own, printing a line "
                                    "a second; that key removed through the API; seconds until the session ends; x-1 deleted"),
    ],
}


def node_name(node_id):
    """The one DNS name in a node's certificate (crates/pki/src/lib.rs, node_name)."""
    return f"{node_id}.node.ortam.internal"


def curl_command(target_id, address, method, path):
    """curl, run as root on a node's machine, with that node's key and certificate, to
    `target_id` at `address`: prints only the HTTP status. The name the target's certificate
    holds is what curl checks; --connect-to sends it to the machine's address."""
    name = node_name(target_id)
    body = "-X POST -H 'Content-Type: application/json' --data '{}' " if method == "POST" else ""
    return (f"curl -sS -o /dev/null -w '%{{http_code}}' --max-time 20 --cert {IDENTITY} --key {IDENTITY} "
            f"--cacert {CLUSTER_CA} --connect-to {q(f'{name}:{NODE_PORT}:{address}:{NODE_PORT}')} {body}"
            f"{q(f'https://{name}:{NODE_PORT}{path}')}")


def http_status(out):
    """The status curl's `-w %{http_code}` printed; 0 when it got no HTTP answer."""
    found = re.search(r"([0-9]{3})\s*$", out or "")
    return int(found.group(1)) if found else 0


def certificate_names(out):
    """The DNS names in `openssl x509 -noout -ext subjectAltName`'s output."""
    return re.findall(r"DNS:([A-Za-z0-9.-]+)", out or "")


def cross_node_mtls(ctx, inv):
    for caller_label, caller_id, target_label, target_id, method, path in PEER_CALLS:
        caller, target = inv.machine(caller_label), inv.machine(target_label)
        of = f"x-{caller_id.replace('-', '')}-to-{target_id.replace('-', '')}"
        names = certificate_names(caller.run(f"openssl x509 -noout -ext subjectAltName -in {IDENTITY}", sudo=True))
        ctx.fact("x_peer_own_certificate", names == [node_name(caller_id)], of=of)
        _, out = caller.run(curl_command(target_id, target.address, method, path), sudo=True, check=False)
        ctx.fact("x_peer_node_status", http_status(out), of=of)


class SessionWatch:
    """Reads a session's output to its end on a thread of its own and notes when the process
    ended (`ended`, time.monotonic())."""

    def __init__(self, proc):
        self.proc, self.ended, self.lines = proc, None, 0
        self.thread = threading.Thread(target=self._watch, daemon=True)
        self.thread.start()

    def _watch(self):
        for _ in iter(self.proc.stdout.readline, b""):
            self.lines += 1
        self.proc.wait()
        self.ended = time.monotonic()

    def seconds_after(self, began, wait):
        """Seconds from `began` to the session's end, or None if it has not ended `wait` seconds
        after now."""
        self.thread.join(wait)
        return None if self.ended is None else self.ended - began

    def close(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.thread.join(10)


def session_key(cluster):
    """An SSH key for this item's session only: removing it from x-1 cannot shut the run's own
    key out of anything."""
    key = cluster.dir / "x_session_ed25519"
    if not key.exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "ortam-qualification-x", "-f", str(key)],
                       check=True, stdin=subprocess.DEVNULL)
    return key


def fingerprint_of(access, public_key):
    """The `key_fingerprint` GET .../ssh-access lists for `public_key` (type and key compared,
    not the comment), or None."""
    want = public_key.split()[:2]
    for entry in (access or {}).get("keys", []):
        if str(entry.get("public_key", "")).split()[:2] == want:
            return entry.get("key_fingerprint")
    return None


def ssh_revocation(ctx, inv, name="x-1"):
    cluster = Cluster(inv, "layout1")
    key = session_key(cluster)
    cluster.create(name, "node-2")
    sandbox_id = cluster.show(name)["id"]
    session = subprocess.Popen([str(inv.cli), "ssh", name, "--identity", str(key), "--",
                                f"for i in $(seq 1 {SESSION_LINES}); do echo $i; sleep 1; done"], env=cluster.env,
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
    watch = None
    try:
        ready, _, _ = select.select([session.stdout], [], [], 60)
        if not ready or session.stdout.readline().strip() != b"1":
            raise Stop(f"the SSH session into {name} did not start")
        watch = SessionWatch(session)
        status, access = cluster.api("GET", f"/v1/sandboxes/{sandbox_id}/ssh-access")
        fingerprint = fingerprint_of(access, (key.parent / (key.name + ".pub")).read_text())
        if status != 200 or not fingerprint:
            raise Stop(f"the session's key is not on {name}'s SSH access list")
        if session.poll() is not None:
            raise Stop(f"the SSH session into {name} ended before its key was removed")
        began = time.monotonic()
        status, removed = cluster.api("DELETE", f"/v1/sandboxes/{sandbox_id}/ssh-access/keys/"
                                                f"{urllib.parse.quote(fingerprint, safe='')}", timeout=60)
        removed = removed or {}
        ctx.fact("x_revoke_status", status if status is not None else -1)
        ctx.fact("x_revoked_connections", removed.get("revoked_connections"))
        ctx.fact("x_revocation_delivered", removed.get("revocation_delivered"))
        ctx.fact("x_processes_ended", removed.get("processes_ended"))
        seconds = watch.seconds_after(began, max(0.0, began + SESSION_WAIT_SECS - time.monotonic()))
        ctx.fact("x_session_ended", seconds is not None)
        ctx.fact("x_session_end_seconds", seconds if seconds is not None else -1)
        ctx.fact("x_session_ended_in_time", seconds is not None and 0 <= seconds <= REVOCATION_LIMIT_SECS)
        if seconds is not None:
            ctx.fact("x_session_exit", session.returncode)
    finally:
        if watch is not None:
            watch.close()
        elif session.poll() is None:
            session.kill()
            session.wait()
        session.stdout.close()
    cluster.delete(name)


def run(ctx):
    inv = ctx.inv
    if getattr(ctx, "item", None) in ("x-fixed", "x-final"):  # X again, on the fixed release
        ctx.fact("fixed_commit", inv.fixed_commit)
    for label in ("fresh-1", "fresh-2"):
        record_installed(ctx, inv.machine(label))
    ctx.step("mtls")
    cross_node_mtls(ctx, inv)
    ctx.step("revoke")
    ssh_revocation(ctx, inv)
