"""Item P: a partition drill on layout 2. fresh-2 (node-2) is cut off from Control on fresh-1
by a firewall table of the drill's own, then handled as monitoring.md, the contract and
add-a-server.md say: unreachable, Lost, the server powered off (cli.md: confirm only a server
that is really off), fence-confirm, recovery elsewhere from storage, and the fenced server
powered on and brought back by enrolling it again, its quarantined copy promoted and discarded.

Only the drill's table `inet qual_partition` on fresh-2 is written; the node's own tables and
host-prepare.sh's egress guard are not touched. The table and its undo timer are runtime state
and go with the power cut; the table is also deleted in a `finally`, and the timer deletes it
after an hour should this computer go away before the power cut.
"""

import http.client
import ipaddress
import subprocess
import time

from common import Cluster, Stop, pipe, q, record_installed, say, status_problems, wait_until
import receipt
import reinstall
from receipt import short_name

NODE = "node-2"
CONTROL_PORT = 8081  # Control's internal listener, which the node's heartbeats reach
NODE_PORT = 9101  # the node's --listen, which Control calls
TABLE = "inet qual_partition"
UNDO_UNIT = "qual-partition-undo"
UNDO_AFTER_SECS = 3600
WHERE = ("node-1", "node-2")

STEPS = [
    ("place", "this computer", "p-2 on node-2: data written, a Snapshot (its restore point), more data written after it"),
    ("cut", "fresh-2", f"a table of the drill's own ({TABLE}) drops fresh-2's traffic to fresh-1's {CONTROL_PORT} and fresh-1's "
                       f"to fresh-2's {NODE_PORT}, checked both ways and 8443 still open; a timer deletes it after an hour"),
    ("unreachable", "this computer", "cluster status until node-2 is unreachable; p-2 Lost; a Start with recover refused"),
    ("place-new", "this computer", "p-1 created with no server named"),
    ("power-off", "fresh-2", "Robot: a long press of fresh-2's power button; until it no longer answers SSH"),
    ("fence", "this computer", "ortam fence-confirm node-2; ortam start --recover p-2, from storage, with the last save's bytes"),
    ("power-on", "fresh-2", "Robot: a press of the power button; until a new boot answers, without the drill's table; "
                            "node-2 reports again, stays fenced and moves its disks into quarantine"),
    ("rejoin", "fresh-1, fresh-2", "add-a-server.md, Enroll a node again: a new token, ortam-node join, restart; until online"),
    ("promote", "this computer", "p-2 stopped, saving its run on node-1; node-2's quarantined copy, of an earlier run, refused "
                                 "without force and promoted with it; p-2 started with the newer bytes, the copy discarded"),
    ("check", "fresh-2", "p-1 and p-2 deleted; settled cluster status; ortam-doctor on fresh-2"),
]

RECOVERED = ("last_save", "newer_writes", "other")
FACTS = {k: v for k, v in receipt.FACTS.items() if k.startswith("p_")}


def addresses(text):
    """The IP addresses `getent ahosts` printed, one per line in its first column."""
    found = sorted({line.split()[0] for line in text.splitlines() if line.strip()})
    try:
        return [str(ipaddress.ip_address(a)) for a in found]
    except ValueError:
        raise Stop("getent printed something that is not an address") from None


def drop_rules(control_addresses):
    """The drill's table for fresh-2: traffic between fresh-2 and Control's address on Control's
    internal port and the node's port is dropped, both ways; nothing else. Loaded with `nft -f`,
    which applies it whole or not at all; the first two lines remove an earlier copy of it."""
    if not control_addresses:
        raise ValueError("no address of Control")
    out, inp = [], []
    for a in control_addresses:
        family = "ip" if ipaddress.ip_address(a).version == 4 else "ip6"
        out += [f"\t\t{family} daddr {a} tcp dport {CONTROL_PORT} drop", f"\t\t{family} daddr {a} tcp sport {NODE_PORT} drop"]
        inp += [f"\t\t{family} saddr {a} tcp dport {NODE_PORT} drop", f"\t\t{family} saddr {a} tcp sport {CONTROL_PORT} drop"]
    return "\n".join([
        f"table {TABLE}", f"delete table {TABLE}", f"table {TABLE} {{",
        "\tchain output {", "\t\ttype filter hook output priority 0; policy accept;", *out, "\t}",
        "\tchain input {", "\t\ttype filter hook input priority 0; policy accept;", *inp, "\t}",
        "}", ""])


# Deletes the drill's table whether it exists or not, then the timer; fails if the table is left.
LIFT = (f"printf 'table {TABLE}\\ndelete table {TABLE}\\n' | nft -f -\n"
        f"systemctl stop {UNDO_UNIT}.timer 2>/dev/null || true\n"
        f"if nft list table {TABLE} >/dev/null 2>&1; then exit 1; fi")
UNDO = (f"systemctl stop {UNDO_UNIT}.timer 2>/dev/null || true\n"
        f"systemd-run --quiet --collect --unit {UNDO_UNIT} --on-active={UNDO_AFTER_SECS} \"$(command -v nft)\" delete table {TABLE}")


def cut(machine, rules):
    machine.run(UNDO, sudo=True, timeout=60)
    machine.run(f"nft -f - && nft list table {TABLE}", sudo=True, stdin=rules, timeout=60)


def lift(machine, attempts=3):
    """True once the table is gone; tries again on an SSH that fails."""
    for _ in range(attempts):
        try:
            machine.run(LIFT, sudo=True, timeout=60)
            return True
        except (Stop, subprocess.TimeoutExpired):
            time.sleep(5)
    return False


def table_present(machine):
    """The drill's table is on the machine: True or False, None when the check could not run."""
    code, out = machine.run("nft list tables", sudo=True, check=False, timeout=60)
    return (f"table {TABLE}" in out.splitlines()) if code == 0 else None


def connects(machine, host, port):
    code, _ = machine.run(f"timeout 5 bash -c {q(f'</dev/tcp/{host}/{port}')}", check=False, timeout=60)
    return code == 0


def ports_open(one, two):
    """fresh-2 reaches Control's internal port, and fresh-1 the node's port."""
    return connects(two, one.address, CONTROL_PORT) and connects(one, two.address, NODE_PORT)


def ports_closed(one, two):
    return not connects(two, one.address, CONTROL_PORT) and not connects(one, two.address, NODE_PORT)


def press(machine, kind):
    """Robot's reset `kind` for the server at the machine's address: `power_long` (a long press
    of the power button: off) or `power` (a press: on), as items.power_off and reinstall.py."""
    try:
        robot = reinstall.Robot(reinstall.load(reinstall.ROBOT_CREDENTIALS, ("username", "password", "ssh_fingerprint")))
        number = robot.server_number(machine.address)
    except (SystemExit, OSError, ValueError, http.client.HTTPException) as e:  # nothing pressed yet
        raise Stop(f"Robot: {e}", "refused") from None
    for attempt in range(3):  # Robot may refuse a reset for a while after another
        try:
            robot.call("POST", f"/reset/{number}", {"type": kind})
            return
        except ValueError:  # a 2xx whose body does not parse: Robot carried the press out
            return
        except reinstall.Refused as e:  # Robot refused it: the press did not happen, so it may be tried again
            if attempt == 2:
                raise Stop(f"Robot: {e}", "refused") from None
            time.sleep(30)
        except (SystemExit, OSError, http.client.HTTPException) as e:  # no whole answer (a transport
            # error included): the press may have happened, and a second one undoes it
            raise Stop(f"Robot: no answer to the {kind} press ({e.__class__.__name__})", "command_failed") from None


def answer(machine):
    """The boot id of what answers SSH now, None when nothing does (exit 255) or it hangs."""
    try:
        code, out = machine.run("cat /proc/sys/kernel/random/boot_id", check=False, timeout=20, connect_timeout=5)
    except subprocess.TimeoutExpired:  # a session that the power cut left hanging
        return None
    return (out.strip() or None) if code == 0 else None


def gone(machine):
    """SSH says nothing answers (exit 255), as items.power_off: a hanging session is not proof."""
    try:
        return machine.run("true", check=False, timeout=20, connect_timeout=5)[0] == 255
    except subprocess.TimeoutExpired:
        return False


def node_entry(cluster):
    """node-2 in GET /v1/nodes (which has `rejoin_quarantine_pending`)."""
    status, body = cluster.api("GET", "/v1/nodes")
    if status != 200:
        raise Stop(f"the node list was answered {status}")
    return next((n for n in body["nodes"] if n["id"] == NODE), None)


def disks_of(cluster, sandbox_id):
    status, body = cluster.api("GET", "/v1/quarantined-disks")
    if status != 200:
        raise Stop(f"the quarantined disks were answered {status}", "refused")
    return [d for d in body["quarantined_disks"] if d["sandbox_id"] == sandbox_id]


def recovered_bytes(digest, saved, newer):
    return RECOVERED[0] if digest == saved else RECOVERED[1] if digest == newer else RECOVERED[2]


def partition(ctx, inv=None):
    inv = inv or ctx.inv
    ctx.fact("fixed_commit", inv.fixed_commit)  # after D: layout 2 runs the fixed release
    one, two = inv.machine("fresh-1"), inv.machine("fresh-2")
    for machine in (one, two):
        record_installed(ctx, machine)
    cluster = Cluster(inv, "layout1")
    ctx.step("place")
    cluster.create("p-2", NODE)
    cluster.write_data("p-2", 64, "v1")
    saved = cluster.digest("p-2")
    # A user Snapshot moves the Sandbox's restore point forward (crates/control/src/snapshots_gc.rs).
    status, _ = cluster.snapshot("p-2")
    ctx.fact("p_snapshot_status", status)
    if status != 201:
        raise Stop(f"the Snapshot was answered {status}", "refused")
    restore_point = cluster.show("p-2")["restore_point_id"]
    # Written after the last save: only node-2's disk holds it. An autosave (every 300 s) that
    # caught it before the cut would show as p_restore_point_is_snapshot false.
    cluster.write_data("p-2", 16, "v2")
    newer = cluster.digest("p-2")
    pid = cluster.show("p-2")["id"]

    ctx.step("cut")
    control = addresses(two.run(f"getent ahosts {q(one.address)}"))
    own = addresses(two.run(f"getent ahosts {q(two.address)}"))
    if set(control) & set(own):
        raise Stop("fresh-1 and fresh-2 resolve to a same address")
    rules = drop_rules(control)
    ctx.fact("p_ports_open_before", ports_open(one, two))
    lifted = lift_tried = pressed_off = booted = False
    try:
        cut(two, rules)
        began = time.monotonic()
        ctx.fact("p_ports_dropped", ports_closed(one, two))
        # Nothing else between the two hosts is dropped: fresh-2 still reaches Control's API.
        ctx.fact("p_other_port_open", connects(two, one.address, 8443))

        ctx.step("unreachable")
        # monitoring.md: unreachable after --node-timeout-secs (60 s by default) without a heartbeat.
        n = wait_until("node-2 to be unreachable", lambda: (lambda n: n if n and n["status"] == "unreachable" else None)(
            cluster.node_status(NODE)), timeout=300)
        ctx.fact("p_seconds_to_unreachable", time.monotonic() - began)
        ctx.fact("p_heartbeat_age_when_unreachable", n["heartbeat_age_secs"])
        shown = wait_until("p-2 to be Lost", lambda: (lambda s: s if s["state"] != "Running" else None)(cluster.show("p-2")),
                           timeout=60)
        ctx.fact("p_state_when_unreachable", shown["state"])
        ctx.fact("p_recovery_state", shown.get("recovery_state"))
        # contract.md, A Lost Sandbox is rolled back only when asked: while its server is
        # unreachable and not fenced, no Start is accepted, with or without recover.
        status, _, _ = cluster.start("p-2", recover=True, check=False)
        ctx.fact("p_unfenced_recover_status", status if status is not None else -1)
        if status == 200:
            raise Stop("p-2 started elsewhere while node-2 was not fenced")

        ctx.step("place-new")
        cluster.create("p-1")
        ctx.fact("p_new_sandbox_node", cluster.show("p-1")["node_id"])

        ctx.step("power-off")
        ctx.fact("p_restore_point_is_snapshot", cluster.show("p-2")["restore_point_id"] == restore_point)
        # cli.md: "Confirm only a server that is really off". node-2 still runs p-2's VM behind
        # the cut, so the operator powers the server off first, as item C does with fresh-1.
        boot = answer(two)
        if boot is None:
            raise Stop("fresh-2's boot id could not be read before its power-off")
        pressed_off = True  # from the press on fresh-2 may be off: the finally checks before it uses SSH
        press(two, "power_long")
        began = time.monotonic()
        time.sleep(10)  # Robot's long press takes a few seconds
        try:
            wait_until("fresh-2 to stop answering", lambda: gone(two), timeout=600, interval=10)
        except Stop:
            ctx.fact("p_off_confirmed", False)
            raise
        ctx.fact("p_off_confirmed", True)
        ctx.fact("p_seconds_to_off", time.monotonic() - began)

        ctx.step("fence")
        done = cluster.cli("--json", "fence-confirm", NODE)
        ctx.fact("p_fence_exit", done.returncode)
        if done.returncode != 0:
            raise Stop("ortam fence-confirm node-2", "refused")
        status, seconds, started = cluster.start("p-2", recover=True, check=False)
        ctx.fact("p_recover_status", status if status is not None else -1)
        if status != 200:
            raise Stop(f"the recovery of p-2 was answered {status}", "refused")
        ctx.fact("p_recover_seconds", seconds)
        ctx.fact("p_recover_node", cluster.show("p-2")["node_id"])
        ctx.fact("p_recover_from_storage", started.get("restored_from_s3"))
        ctx.fact("p_recovered_from", started.get("recovered_from"))
        # contract.md: recovered from the last restore point; writes after it, on the lost
        # server, are gone (they are in node-2's quarantined copy, promoted below).
        ctx.fact("p_recovered_bytes", recovered_bytes(cluster.digest("p-2"), saved, newer))

        ctx.step("power-on")
        before = cluster.node_status(NODE)["last_heartbeat_at"]
        press(two, "power")
        began = time.monotonic()
        wait_until("a new boot of fresh-2 to answer", lambda: (lambda b: b is not None and b != boot)(answer(two)),
                   timeout=1200, interval=10)
        booted = True
        ctx.fact("p_seconds_to_boot", time.monotonic() - began)
        # The table and its timer were runtime state: gone with the power cut.
        ctx.fact("p_table_gone_after_boot", table_present(two) is False)
        lift_tried = True
        lifted = lift(two)  # deletes nothing that is left; fails only on an SSH that fails
        if not lifted:
            raise Stop("fresh-2 did not answer the table's check", "command_failed")
    finally:
        if pressed_off and not booted and answer(two) == boot:  # pressed, but it never went off
            pressed_off = False
        if pressed_off and not booted:
            say("fresh-2 was powered off and has not answered since: power it on with Robot, reset type "
                "power (reinstall.py --reset-type power); the drill's table goes with the power cut")
        elif not lifted and (lift_tried or not lift(two)):
            say(f"fresh-2 did not answer: if it still holds the table {TABLE}, delete it (`sudo nft delete table {TABLE}`); "
                f"the timer {UNDO_UNIT} deletes it within {UNDO_AFTER_SECS // 60} minutes of the cut, a power cut at once")
    began = time.monotonic()
    # add-a-server.md, Bring back a fenced or revoked server: a fenced server switched on again
    # stops any VM it still runs and moves its local Sandbox disks into quarantine; its
    # heartbeats do not end the fence.
    try:
        n = wait_until("node-2 to report its disks quarantined", lambda: (lambda n: n if n["last_heartbeat_at"] != before
                       and (n.get("quarantined_disk_mib") or 0) > 0 else None)(cluster.node_status(NODE)), timeout=600)
        ctx.fact("p_seconds_to_quarantine", time.monotonic() - began)
        ctx.fact("p_quarantined_while_fenced", True)
        ctx.fact("p_fenced_after_power_on", n["status"] == "fenced")
    except Stop:
        ctx.fact("p_quarantined_while_fenced", False)
        ctx.fact("p_fenced_after_power_on", cluster.node_status(NODE)["status"] == "fenced")

    ctx.step("rejoin")
    # add-a-server.md, Enroll a node again: a token for the same node id and addresses, from
    # the Control machine through this computer's memory, never logged.
    one.run(f"cd && (umask 077; sudo -u ortam-control ortam-control node-token {NODE} "
            f"--rpc-addr {q(two.address)}:{NODE_PORT} --ssh-addr {q(two.address)}:2222 > join.token)", secret=True)
    pipe(one, "cat ~/join.token && rm ~/join.token", two, "sudo sh -c 'umask 077; cat > /var/lib/ortam/join.token' && "
                                                       "sudo chmod 0400 /var/lib/ortam/join.token")
    two.run("trap 'rm -f /var/lib/ortam/join.token' EXIT && "
            f"ortam-node join --control-url https://{q(one.address)}:{CONTROL_PORT} "
            "--token-file /var/lib/ortam/join.token --identity-dir /var/lib/ortam/identity", sudo=True, timeout=300)
    two.run("systemctl restart ortam-node", sudo=True, timeout=300)
    began, pending = time.monotonic(), []

    def online():
        n = node_entry(cluster)
        pending.append(bool(n.get("rejoin_quarantine_pending")))
        return n["status"] == "online" and not n.get("rejoin_quarantine_pending")
    try:
        wait_until("node-2 to be online", online, timeout=600)
        ctx.fact("p_online_after_rejoin", True)
        ctx.fact("p_seconds_to_online", time.monotonic() - began)
    except Stop:
        ctx.fact("p_online_after_rejoin", False)
        raise
    finally:
        ctx.fact("p_rejoin_pending_seen", any(pending))

    ctx.step("promote")
    # A promote needs the disk's server online and no run of the Sandbox (POST
    # /v1/quarantined-disks/{id}/promote); add-a-server.md: promote before starting it.
    cluster.stop("p-2")
    rows = wait_until("node-2's copy of p-2 to be listed", lambda: [d for d in disks_of(cluster, pid)
                      if d["node_id"] == NODE and d["status"] == "quarantined"], timeout=120)
    ctx.fact("p_quarantined_copy", len(rows) == 1)
    # The Stop saved p-2's run on node-1, a later run than the one node-2's copy is from: a plain
    # promote is refused, and `force` replaces that restore point (disaster-recovery.md step 11).
    promote = f"/v1/quarantined-disks/{rows[0]['id']}/promote"
    status, body = cluster.api("POST", promote, {}, timeout=1800)
    ctx.fact("p_plain_promote_refused",
             status == 409 and str((body or {}).get("error", "")).startswith("newer_restore_point_exists"))
    began = time.monotonic()
    status, _ = cluster.api("POST", promote, {"force": True}, timeout=1800)
    ctx.fact("p_promote_status", status if status is not None else -1)
    if status != 200:
        raise Stop(f"the promote was answered {status}", "refused")
    ctx.fact("p_promote_seconds", time.monotonic() - began)
    status, _, _ = cluster.start("p-2", check=False)
    ctx.fact("p_promoted_start_status", status if status is not None else -1)
    # write_data ends with `sync` in the guest, so v2 was flushed to node-2's disk before the
    # power cut (contract.md: only fsync()ed writes are guaranteed to survive).
    if status == 200:
        ctx.fact("p_promoted_same_bytes", cluster.digest("p-2") == newer)
    # A promoted disk keeps its room on the server until discarded (add-a-server.md).
    for d in disks_of(cluster, pid):
        if d["status"] in ("quarantined", "promoted"):
            status, _ = cluster.api("DELETE", f"/v1/quarantined-disks/{d['id']}")
            if status != 200:
                raise Stop(f"a discard was answered {status}", "refused")
    try:
        ctx.fact("p_discarded", wait_until("p-2's copies to be discarded", lambda: all(
            d["status"] == "discarded" for d in disks_of(cluster, pid)), timeout=180))
    except Stop:
        ctx.fact("p_discarded", False)

    ctx.step("check")
    for name in ("p-1", "p-2"):
        cluster.delete(name)
    # install.md: for a minute or so after boot, doctor may say the clock is not synchronized (as F).
    wait_until("fresh-2's clock to synchronize", lambda: two.run("timedatectl show -p NTPSynchronized --value").strip() == "yes",
               timeout=600, interval=10)
    settled = cluster.settled_status()  # first: doctor reads the volumes, which a wipe that ends removes
    ok, failed = two.doctor()
    ctx.fact("p_doctor_ok", ok, of=two.label)
    ctx.fact("p_doctor_failed", [short_name(x) for x in failed], of=two.label)
    ctx.fact("p_status_problems", status_problems(settled))
