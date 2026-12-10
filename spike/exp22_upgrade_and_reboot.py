"""exp22: the runbooks for upgrading (docs/operations/upgrade.md) and for rebooting a server
(docs/operations/reboot-a-server.md), done step by step on one lab host: Control, one node
and its `ortam-ssh`, as `lab_stack.py` starts them.

upgrade: the release in `/srv/ortam-bm-slice/target/release` is "this release"; the binaries
in `--next-bin-dir` are "the next release", built from the same tree with the next protocol
and version. With a Sandbox running and an Execution in progress:
  - Control is upgraded: the node of the release before is still served, the Sandbox and the
    Execution go on.
  - The node and `ortam-ssh` are upgraded: the VM keeps running (same guest boot id). An
    Execution in progress loses its command and shows `unknown`, unfinished until its Sandbox
    stops.
  - Rolled back in the reverse order, nodes first: everything is served at every step.
  - Rolled back in the wrong order (Control first while the node is ahead): Control refuses
    the node and says to upgrade Control first; the node keeps its VM.
  - The same for longer than the node timeout: what happens to the Sandbox, and how it comes
    back once the node is rolled back too.

reboot-before / reboot-after, with the host rebooted in between: one Sandbox is stopped before
the reboot, as the runbook says; another is left running. After the reboot the services are
started again (in units with the unit files' settings, as the harnesses start them): the
stopped one starts warm from its local disk; the one left running comes back from its local
disk, with what it had synced.

The next release is this tree with the next protocol and version, built apart:

  sudo rsync -a --delete --exclude target /srv/ortam-bm-slice/ /srv/ortam-bm-next/
  cd /srv/ortam-bm-next
  sudo sed -i 's/^pub const PROTOCOL: u32 = 1;/pub const PROTOCOL: u32 = 2;/' crates/proto/src/protocol.rs
  sudo sed -i '0,/^version = "0.1.0"/s//version = "0.1.1"/' Cargo.toml
  sudo /root/.cargo/bin/cargo build --release -p ortam-control -p ortam-node -p ortam-ssh
  sudo /root/.cargo/bin/cargo build --release -p ortam-guest --target x86_64-unknown-linux-musl

  python3 spike/exp22_upgrade_and_reboot.py upgrade --git-commit <sha> --next-bin-dir /srv/ortam-bm-next/target/release
  python3 spike/exp22_upgrade_and_reboot.py reboot-before --git-commit <sha>
  systemctl reboot
  python3 spike/exp22_upgrade_and_reboot.py reboot-after --git-commit <sha>
"""

import argparse
import datetime
import json
import os
import re
import time
from pathlib import Path

import exp14_vertical_slice_2node as slice
import lab_groups
import lab_stack
from lab_stack import API, Stack, run_cmd
from exp14_vertical_slice_2node import STATE_ROOT, http_json

# What the reboot phases hand each other, in the state directory the reboot keeps.
REBOOT_STATE = STATE_ROOT / "exp22-reboot.json"
MARKER = "/home/developer/exp22.txt"
# Short, so that step 5 of the upgrade does not wait a minute; every other step keeps the node
# away for a few seconds at most.
NODE_TIMEOUT_SECS = 15


def wait_until(what, check, timeout=60.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        found = check()
        if found:
            return found
        time.sleep(0.5)
    raise AssertionError(f"timed out waiting for {what}")


def status():
    st, body = http_json("GET", f"{API}/v1/cluster/status")
    assert st == 200, body
    return body


def node_status():
    return next(n for n in status()["nodes"] if n["node_id"] == lab_stack.NODE_ID)


def node_reports(protocol, version):
    """The node is online, and a heartbeat that the Control serving now accepted, sent after
    this call, named this protocol and version."""
    since = time.time()
    def check():
        n = node_status()
        at = datetime.datetime.fromisoformat(n["last_heartbeat_at"].replace("Z", "+00:00")).timestamp()
        new = n["status"] == "online" and at > since
        return n if new and n["protocol"] == protocol and n["version"] == version else None
    return wait_until(f"the node to report protocol {protocol}, version {version}", check)


def guest(stack, sandbox_id, script):
    info, out = stack.sh(sandbox_id, script)
    assert info["exit_code"] == 0, (info, out)
    return out.strip()


def boot_id(stack, sandbox_id):
    return guest(stack, sandbox_id, "cat /proc/sys/kernel/random/boot_id")


def plain(line):
    """A log line without its terminal colours."""
    return re.sub(r"\x1b\[[0-9;]*m", "", line)


def execute(sandbox, script):
    st, started = http_json("POST", f"{API}/v1/sandboxes/{sandbox}/executions", {
        "argv": ["bash", "-c", script], "cwd": "/home/developer", "timeout_secs": 300,
    })
    assert st == 202, started
    return started["id"]


def finished(execution):
    """The Execution once it has ended, and the lines of its output."""
    done = wait_until("the Execution to end", lambda: (
        lambda info: info if info.get("finished") else None)(http_json("GET", f"{API}/v1/executions/{execution}")[1]), timeout=120)
    return done, slice.exec_stdout(execution).split()


def switch_control(stack, bin_dir):
    """Stops Control and starts the binary in `bin_dir`: the runbook's Control step."""
    t0 = time.monotonic()
    stack.procs["control"].terminate()
    stack.procs["control"].wait(timeout=30)
    stack.bin_dir = bin_dir
    stack.spawn_control()
    return round(time.monotonic() - t0, 2)


def switch_node(stack, bin_dir):
    """Stops `ortam-ssh` and the node, and starts both from `bin_dir`: the runbook's node step."""
    t0 = time.monotonic()
    for name in ("ssh", "node"):
        stack.procs[name].terminate()
        stack.procs[name].wait(timeout=30)
    stack.bin_dir = bin_dir
    stack.spawn_node()
    return round(time.monotonic() - t0, 2)


def upgrade(args):
    this_bin, next_bin = slice.BIN_DIR, Path(args.next_bin_dir)
    report = {"experiment": "exp22_upgrade", "git_commit": args.git_commit, "steps": {}}
    steps = report["steps"]
    with Stack(args.git_commit, control_args=["--node-timeout-secs", str(NODE_TIMEOUT_SECS)]) as stack:
        this = status()["control"]
        sandbox = stack.create("upgrade")
        stack.start(sandbox)
        guest(stack, sandbox, f"echo kept > {MARKER} && sync")
        first_boot = boot_id(stack, sandbox)
        node_reports(this["protocol"], this["version"])
        # An Execution that runs through the Control upgrade.
        through_control = execute(sandbox, "for i in $(seq 1 30); do echo $i; sleep 1; done")

        # 1. Control first.
        took = switch_control(stack, next_bin)
        nxt = status()["control"]
        assert nxt["protocol"] == this["protocol"] + 1 and nxt["version"] != this["version"], (this, nxt)
        n = node_reports(this["protocol"], this["version"])
        steps["control_upgraded"] = {
            "control_down_s": took, "control": nxt, "node": {k: n[k] for k in ("version", "protocol", "protocol_supported")},
            "sandbox_runs": stack.get(sandbox)["state"] == "Running",
            "same_vm": boot_id(stack, sandbox) == first_boot,
        }
        assert n["protocol_supported"] and steps["control_upgraded"]["sandbox_runs"] and steps["control_upgraded"]["same_vm"], steps
        done, lines = finished(through_control)
        steps["control_upgraded"]["execution_through_it"] = {k: done.get(k) for k in ("outcome", "exit_code")} | {"lines": len(lines)}
        assert done.get("exit_code") == 0 and lines == [str(i) for i in range(1, 31)], (done, lines[-3:])

        # 2. Then the node and its ortam-ssh. The command of an Execution in progress writes to a
        # file too, to see whether it goes on in the guest.
        through_node = execute(sandbox, "for i in $(seq 1 30); do echo $i; echo $i > /home/developer/progress; sleep 1; done")
        took = switch_node(stack, next_bin)
        n = node_reports(nxt["protocol"], nxt["version"])
        progress = guest(stack, sandbox, "sleep 35; cat /home/developer/progress")
        done = http_json("GET", f"{API}/v1/executions/{through_node}")[1]
        lines = slice.exec_stdout(through_node).split()
        steps["node_upgraded"] = {
            "node_down_s": took, "node": {k: n[k] for k in ("version", "protocol", "protocol_supported")},
            "same_vm": boot_id(stack, sandbox) == first_boot,
            "marker": guest(stack, sandbox, f"cat {MARKER}"),
            "execution_through_it": {k: done.get(k) for k in ("finished", "outcome", "exit_code")} | {"lines_read": len(lines), "command_reached_in_guest": progress},
        }
        print("exp22 node upgraded:", json.dumps(steps["node_upgraded"]), flush=True)
        assert steps["node_upgraded"]["same_vm"] and steps["node_upgraded"]["marker"] == "kept", steps
        # What the runbook says of an Execution in progress: its command ends in the guest, and
        # the API shows it unfinished with outcome `unknown`.
        assert (done.get("finished"), done.get("outcome")) == (False, "unknown") and int(progress) < 30, steps

        # 3. Rolled back, nodes first, then Control.
        switch_node(stack, this_bin)
        n = node_reports(this["protocol"], this["version"])
        switch_control(stack, this_bin)
        node_reports(this["protocol"], this["version"])
        steps["rolled_back_nodes_first"] = {
            "control": status()["control"], "same_vm": boot_id(stack, sandbox) == first_boot,
            "marker": guest(stack, sandbox, f"cat {MARKER}"),
        }
        assert steps["rolled_back_nodes_first"]["same_vm"] and steps["rolled_back_nodes_first"]["control"] == this, steps

        # 4. The wrong order: the node ahead of Control is refused, and says what to do.
        node_log_before = len(stack.node_log())
        switch_node(stack, next_bin)
        said = wait_until("the node to log Control's refusal", lambda: next(
            (line for line in stack.node_log()[node_log_before:].splitlines() if "upgrade Control first" in line), None), timeout=30)
        control_said = wait_until("Control to log the refusal", lambda: next(
            (line for line in (STATE_ROOT / "control.log").read_text(errors="replace").splitlines() if "node_protocol_refused" in line), None))
        unit = lab_stack.unit_of(sandbox)
        vm_kept = run_cmd(["systemctl", "is-active", unit], check=False).stdout.strip()
        shown = node_status()
        switch_node(stack, this_bin)
        node_reports(this["protocol"], this["version"])
        steps["node_ahead_of_control_refused"] = {
            "node_log": plain(said)[-400:], "control_log": plain(control_said)[-400:], "vm_unit_while_refused": vm_kept,
            "status_while_refused": {k: shown[k] for k in ("status", "version", "protocol", "protocol_supported")},
            "served_again_after_node_rollback": True, "same_vm": boot_id(stack, sandbox) == first_boot,
        }
        assert vm_kept == "active" and steps["node_ahead_of_control_refused"]["same_vm"], steps
        assert (shown["protocol"], shown["protocol_supported"]) == (nxt["protocol"], False), shown

        # 5. The same, refused for longer than the node timeout: what an operator then finds.
        switch_node(stack, next_bin)
        wait_until("the refused node to be unreachable", lambda: node_status()["status"] == "unreachable", timeout=NODE_TIMEOUT_SECS + 30)
        while_refused = {k: stack.get(sandbox).get(k) for k in ("state", "recovery_state")}
        vm_while_refused = run_cmd(["systemctl", "is-active", unit], check=False).stdout.strip()
        switch_node(stack, this_bin)
        node_reports(this["protocol"], this["version"])
        time.sleep(5)  # a heartbeat or two after the return
        after_return = {k: stack.get(sandbox).get(k) for k in ("state", "recovery_state")}
        vm_after_return = run_cmd(["systemctl", "is-active", unit], check=False).stdout.strip()
        running_now = after_return["state"] == "Running"
        steps["refused_past_node_timeout"] = {
            "node_status": "unreachable", "sandbox_while_refused": while_refused, "vm_unit_while_refused": vm_while_refused,
            "sandbox_after_node_returned": after_return, "vm_unit_after_node_returned": vm_after_return,
            "marker": guest(stack, sandbox, f"cat {MARKER}") if running_now else None,
            "same_vm": running_now and boot_id(stack, sandbox) == first_boot,
        }
        print("exp22 refused past the node timeout:", json.dumps(steps["refused_past_node_timeout"]), flush=True)
        assert while_refused["state"] == "Lost" and vm_while_refused == "active", steps
        assert running_now and vm_after_return == "active", steps
        assert steps["refused_past_node_timeout"]["marker"] == "kept" and steps["refused_past_node_timeout"]["same_vm"], steps

        # 6. The Execution the node upgrade cut off, once its Sandbox is stopped.
        stack.stop(sandbox)
        cut_off = http_json("GET", f"{API}/v1/executions/{through_node}")[1]
        steps["execution_cut_off_by_node_upgrade_after_stop"] = {k: cut_off.get(k) for k in ("finished", "outcome", "exit_code")}
        assert (cut_off.get("finished"), cut_off.get("outcome")) == (True, "unknown"), steps
        report["ok"] = True
    lab_stack.write_receipt("exp22-upgrade", args.git_commit, report)


def reboot_before(args):
    stack = Stack(args.git_commit).__enter__()
    stopped = stack.create("reboot-stopped")
    stack.start(stopped)
    guest(stack, stopped, f"echo stopped-first > {MARKER} && sync")
    running = stack.create("reboot-running")
    stack.start(running)
    guest(stack, running, f"echo synced > {MARKER} && sync")
    stack.stop(stopped)
    state = {
        "stopped": stopped, "running": running,
        "running_boot_id": boot_id(stack, running),
        "host_boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "before": {"stopped": stack.get(stopped)["state"], "running": stack.get(running)["state"]},
        "images": slice.lab_images.record(),
    }
    REBOOT_STATE.write_text(json.dumps(state))
    os.chmod(REBOOT_STATE, 0o600)
    print("exp22 before reboot:", json.dumps(state), flush=True)


def reboot_after(args):
    state = json.loads(REBOOT_STATE.read_text())
    host_boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    assert host_boot_id != state["host_boot_id"], "the host has not rebooted since reboot-before"
    stack = Stack(args.git_commit)
    try:
        # What the boot brought back by itself, before any Ortam service runs. The node's group
        # is on a loop file, which a boot does not attach: on a server it is a drive.
        lab_groups.reattach(slice.GROUP_ROOT)
        found = {
            "vm_units": run_cmd(["bash", "-c", "systemctl list-units --all --plain --no-legend 'ortam-vm-*' | wc -l"]).stdout.strip(),
            "sandbox_volumes": run_cmd(["bash", "-c", f"lvs --noheadings -o lv_name,lv_active {stack.vg} | grep -c '^ *sbx_' || true"]).stdout.strip(),
        }
        # The services, started again the way they were first started.
        run_cmd(["systemctl", "start", "postgresql"])
        credentials = dict(line.split("=", 1) for line in (STATE_ROOT / "s3.credentials").read_text().splitlines() if "=" in line)
        stack.procs["rustfs"] = slice.spawn_rustfs(STATE_ROOT, 9000, credentials["access_key"], credentials["secret_key"])
        slice.API_KEY = (STATE_ROOT / "operator.key").read_text().strip()
        stack.control_cli = [
            str(slice.BIN_DIR / "ortam-control"),
            "--database-url-file", str(STATE_ROOT / "database.url"),
            "--master-key-file", str(STATE_ROOT / "master.key"),
            "--s3-endpoint", "http://127.0.0.1:9000",
            "--s3-bucket", "ortam-slice",
            "--s3-credentials-file", str(STATE_ROOT / "s3.credentials"),
        ]
        t0 = time.monotonic()
        stack.spawn_control()
        stack.spawn_node()
        n = wait_until("the node to report", lambda: (lambda n: n if n["status"] == "online" and n["heartbeat_age_secs"] <= 3 else None)(node_status()))
        services_s = round(time.monotonic() - t0, 2)
        seen = {"stopped": stack.get(state["stopped"]), "running": stack.get(state["running"])}
        after = {k: {f: v.get(f) for f in ("state", "recovery_state", "next_start", "save_status")} for k, v in seen.items()}
        t1 = time.monotonic()
        # Control learns from the node's reports that the VM left running is gone: the node then
        # runs nothing (`running_sandboxes` in cluster status).
        wait_until("Control to see that the VM left running is gone", lambda: node_status()["running_sandboxes"] == 0, timeout=120)
        settled_s = round(time.monotonic() - t1, 2)
        settled = stack.get(state["running"])

        t0 = time.monotonic()
        warm = stack.start(state["stopped"])
        warm_s = round(time.monotonic() - t0, 2)
        stopped_marker = guest(stack, state["stopped"], f"cat {MARKER}")
        t0 = time.monotonic()
        back = stack.start(state["running"])
        back_s = round(time.monotonic() - t0, 2)
        running_marker = guest(stack, state["running"], f"cat {MARKER}")
        report = {
            "experiment": "exp22_reboot",
            "git_commit": args.git_commit,
            # Obtained before the reboot, by the other process.
            "images": state["images"],
            "before_reboot": state["before"],
            "after_boot_before_services": found,
            "services_up_s": services_s,
            "node": {k: n[k] for k in ("status", "version", "protocol")},
            "sandboxes_after_reboot": after,
            "running_one_settled": {"after_s": settled_s, "state": settled["state"], "recovery_state": settled["recovery_state"]},
            "stopped_one": {"start_s": warm_s, "restored_from_s3": warm.get("restored_from_s3"), "marker": stopped_marker},
            "running_one": {"start_s": back_s, "restored_from_s3": back.get("restored_from_s3"), "marker": running_marker,
                            "new_vm": boot_id(stack, state["running"]) != state["running_boot_id"]},
        }
        # Both come back from their own disks on this server, the one left running in a new VM.
        report["ok"] = (
            stopped_marker == "stopped-first" and warm.get("restored_from_s3") is False
            and running_marker == "synced" and back.get("restored_from_s3") is False
            and report["running_one"]["new_vm"]
        )
        print("exp22 after reboot:", json.dumps(report), flush=True)
        lab_stack.write_receipt("exp22-reboot", args.git_commit, report)
        assert report["ok"], report
    finally:
        stack.__exit__(None, None, None)
        REBOOT_STATE.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=["upgrade", "reboot-before", "reboot-after"])
    parser.add_argument("--git-commit", required=True)
    parser.add_argument("--next-bin-dir")
    args = parser.parse_args()
    {"upgrade": upgrade, "reboot-before": reboot_before, "reboot-after": reboot_after}[args.phase](args)


if __name__ == "__main__":
    main()
