"""exp29: the base image contract (ADR 0023) on real VMs. A Sandbox is created on this node; a later
node then attaches one more read-only disk at its next Starts, before the two delivered disks,
between them and after them, and none again. Every Start must find both delivered disks, whatever
their letters are, and be as fast. Also: what a base image sets up (units, network, resolvers, the
filesystem's size), the PATH of every way to run a command, a Sandbox whose user emptied
`/etc/fstab`, and a Start without the disk of the kernel's modules.

The later node is this tree with `spike/exp29_extra_disk.patch`, built apart. With `--other-base`,
a manifest of another base image (for example one whose fstab names disks by letter), the same
Starts are made from it and only recorded: the scenario must be able to fail.

  mkdir /srv/ortam-bm-later && cp -a /srv/ortam-bm-slice/. /srv/ortam-bm-later/
  cd /srv/ortam-bm-later && patch -p1 < spike/exp29_extra_disk.patch
  /root/.cargo/bin/cargo build --release -p ortam-node -p ortam-ssh
  python3 spike/exp29_extra_disk.py --git-commit <sha> --later-bin-dir /srv/ortam-bm-later/target/release
"""

import argparse
import json
import os
import statistics
import subprocess
import time
from pathlib import Path

import lab_stack
from lab_stack import API, SSH_PORT, STATE_ROOT, Stack, http_json, run_cmd

import exp14_vertical_slice_2node as slice

TOOLS = "/run/ortam-tools/bin"
# What a Start is judged by. Each line of the probe prints one value.
PROBE = {
    "guest_disk_serial": "d=$(findmnt -no SOURCE /run/ortam-guest); cat /sys/block/${d#/dev/}/serial",
    "modules_disk_serial": "d=$(findmnt -no SOURCE /lib/modules); cat /sys/block/${d#/dev/}/serial",
    "letters": "for d in /sys/block/vd?; do echo -n ${d##*/}=$(cat $d/serial)' '; done",
    "modules_of_this_kernel": "test -e /lib/modules/$(uname -r)/modules.dep && sudo modprobe wireguard && echo yes",
    "mounted_read_only": "for m in /run/ortam-guest /lib/modules; do findmnt -no OPTIONS $m; done | cut -d, -f1-3 | sort -u",
    "failed_units": "systemctl --failed --no-legend --plain | awk '{print $1}'",
    "resolv_conf": "readlink /etc/resolv.conf; grep -c nameserver /etc/resolv.conf",
    "default_route": "ip -o route show default | wc -l",
    "names_resolve": "getent hosts archive.ubuntu.com >/dev/null && echo yes",
    "docker": "for i in $(seq 1 40); do systemctl is-active -q docker && break; sleep 0.5; done; sudo docker info -f '{{.Driver}}'",
    "marker": "cat /home/developer/marker",
    "root_filesystem_is_20_gib": "[ $(df -B1G --output=size / | tail -1) -ge 19 ] && echo yes",
}
# A write to each delivered disk as root: the device is read-only and dd is refused.
WRITE_TO_DISKS = (
    "for m in /run/ortam-guest /lib/modules; do d=$(findmnt -no SOURCE $m); sudo blockdev --getro $d; "
    "sudo dd if=/dev/zero of=$d bs=4096 count=1 conv=notrunc,fsync status=none 2>&1 | grep -c -i -e 'not permitted' -e 'read-only' -e 'denied'; "
    "sudo mount -o remount,rw $m >/dev/null 2>&1 && echo remounted; done | tr '\n' ' '"
)


def probe(stack, sandbox):
    script = "".join(f"echo -n '{name}\t'; {{ {cmd}; }} 2>&1 | tr '\\n' ' '; echo; " for name, cmd in PROBE.items())
    _, out = stack.sh(sandbox, script, timeout_secs=90)
    return {name: value.strip() for name, _, value in (line.partition("\t") for line in out.splitlines())}


def probe_ok(got):
    return (
        got["guest_disk_serial"] == "ortam-guest"
        and got["modules_disk_serial"] == "ortam-kernel"
        and got["modules_of_this_kernel"] == "yes"
        and got["mounted_read_only"] == "ro,nosuid,nodev"
        and got["failed_units"] == ""
        and got["resolv_conf"] == "/run/ortam/resolv.conf 2"
        and got["default_route"] == "1"
        and got["names_resolve"] == "yes"
        and got["docker"] == "overlay2"
        and got["marker"] == "kept"
        and got["root_filesystem_is_20_gib"] == "yes"
    )


def later_node(stack, bin_dir, extra):
    """Restarts the node from `bin_dir`, with `extra` as the disk it attaches besides its own."""
    for name in ("ssh", "node"):
        stack.procs[name].terminate()
        stack.procs[name].wait(timeout=30)
    stack.bin_dir = bin_dir
    # The patched node reads the disk from this file.
    Path("/run/ortam-exp29").write_text(extra)
    stack.spawn_node()


def start_outcome(stack, sandbox):
    began = time.monotonic()
    st, body = http_json("POST", f"{API}/v1/sandboxes/{sandbox}/start", {}, timeout=300)
    if st != 200:
        return {"started": False, "status": st, "error": body.get("error"), "after_s": round(time.monotonic() - began, 1)}
    return {"started": True, "boot_ms": body["boot_ms"], **probe(stack, sandbox)}


def path_probe(stack, sandbox, ssh):
    """Which copy of `exp29-tool` each way of running a command finds."""
    ways = {
        "execution": lambda: stack_exec(sandbox, ["exp29-tool"]),
        "execution_shell": lambda: stack_exec(sandbox, ["bash", "-c", "exp29-tool"]),
        "ssh_command": lambda: run_cmd([*ssh, "exp29-tool"], check=False).stdout,
        "ssh_login_shell": lambda: run_cmd([*ssh, "-tt", "bash", "-lic", "exp29-tool"], check=False).stdout,
        "ssh_shell_on_stdin": lambda: subprocess.run(ssh, input="exp29-tool\nexit\n", capture_output=True, text=True, timeout=30).stdout,
        "sudo": lambda: stack_exec(sandbox, ["sudo", "exp29-tool"]),
        "sudo_login": lambda: stack_exec(sandbox, ["sudo", "-i", "exp29-tool"]),
        "su_login": lambda: stack_exec(sandbox, ["sudo", "su", "-", "developer", "-c", "exp29-tool"]),
        "service": lambda: stack_exec(sandbox, ["sudo", "systemd-run", "-q", "--wait", "--pipe", "sh", "-c", "exp29-tool"]),
        "service_of_developer": lambda: stack_exec(sandbox, ["sudo", "systemd-run", "-q", "--wait", "--pipe", "--uid=developer", "sh", "-c", "exp29-tool"]),
    }
    return {name: run().strip().splitlines()[-1:] for name, run in ways.items()}


def stack_exec(sandbox, argv):
    return slice.run_exec_and_wait(sandbox, argv)[1]


def put_tool(stack, sandbox, path, says):
    script = f"sudo mkdir -p $(dirname {path}); printf '#!/bin/sh\\necho {says}\\n' | sudo tee {path} >/dev/null; sudo chmod 755 {path}"
    info, _ = stack.sh(sandbox, script)
    assert info["exit_code"] == 0, info


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--git-commit", required=True)
    ap.add_argument("--later-bin-dir", required=True)
    ap.add_argument("--label", default="")
    ap.add_argument("--other-base", default=None, help="manifest of another base image, recorded and not judged")
    args = ap.parse_args()
    this_bin, later_bin = slice.BIN_DIR, Path(args.later_bin_dir)
    report = {"experiment": "exp29_extra_disk", "git_commit": args.git_commit, "host_kernel": run_cmd(["uname", "-r"]).stdout.strip()}
    with Stack(args.git_commit, control_args=["--idle-stop-default-secs", "0"]) as stack:
        report["base"], report["kernel"] = stack.base_version, stack.kernel["version"]
        extra_img = STATE_ROOT / "exp29-extra.img"
        run_cmd(["bash", "-c", f"mkdir -p {STATE_ROOT}/exp29 && echo extra > {STATE_ROOT}/exp29/extra && mke2fs -q -F -t ext4 -L ortam-kernel -d {STATE_ROOT}/exp29 {extra_img} 16M && chmod 644 {extra_img}"])

        sandbox = stack.create("exp29")
        key = STATE_ROOT / "exp29_key"
        run_cmd(["ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-f", str(key)])
        st, _ = http_json("PUT", f"{API}/v1/sandboxes/{sandbox}/ssh-access", {"keys": [{"user_id": "exp29", "public_key": Path(f"{key}.pub").read_text().strip()}]})
        assert st == 200
        ssh = ["ssh", "-p", str(SSH_PORT), "-i", str(key), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
               "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", f"{sandbox}@127.0.0.1"]
        stack.start(sandbox)
        stack.sh(sandbox, "echo kept > /home/developer/marker; sync")
        starts = report["starts"] = {"created_on_this_node": probe(stack, sandbox)}

        # The contract as the Sandbox shows it.
        facts = {
            "units": "systemctl show -p Id,ActiveState,SubState,Result ortam-early ortam-network ortam-guest | tr '\\n' ' '",
            "early_done_and_udev_started_us": "systemctl show -P ActiveEnterTimestampMonotonic ortam-early; systemctl show -P ExecMainStartTimestampMonotonic systemd-udevd",
            "early_took": "systemd-analyze blame --no-pager | grep -e ortam -e udev-trigger | tr '\\n' ' '",
            "critical_chain": "systemd-analyze critical-chain ortam-guest.service --no-pager 2>&1 | tail -n +4",
            "boot": "systemd-analyze 2>&1 | head -1",
            "static": "file -b /run/ortam-guest/ortam-guest | cut -c1-90",
            "static_nodes": "ls /dev/net/tun /dev/fuse /dev/loop-control 2>&1 | tr '\\n' ' '",
            "writes_to_disks": WRITE_TO_DISKS,
            "unit_settings_changed_from_the_program": "sudo mkdir -p /run/systemd/system/ortam-guest.service.d && printf '[Service]\\nRestartSec=3\\n' | sudo tee /run/systemd/system/ortam-guest.service.d/x.conf >/dev/null && sudo systemctl daemon-reload && systemctl show -P RestartUSec ortam-guest",
            "contract": "cat /usr/lib/ortam/contract",
            "guest_requires": "systemctl show -P Requires ortam-guest",
            "guest_after": "systemctl show -P After ortam-guest",
            "early_again": "sudo systemctl restart ortam-early ortam-network && echo ok",
            "unknown_hook": "sudo /run/ortam-guest/ortam-guest later 2>&1; echo exit=$?",
        }
        report["facts"] = {name: stack.sh(sandbox, cmd)[1].strip() for name, cmd in facts.items()}
        stack.sh(sandbox, "sudo rm -r /run/systemd/system/ortam-guest.service.d; sudo systemctl daemon-reload")

        # PATH, with a tool where a server would deliver one, then with copies the user installs.
        put_tool(stack, sandbox, f"{TOOLS}/exp29-tool", "delivered")
        path = report["path"] = {"delivered_only": path_probe(stack, sandbox, ssh)}
        put_tool(stack, sandbox, "/usr/local/bin/exp29-tool", "usr-local")
        path["copy_in_usr_local_bin"] = path_probe(stack, sandbox, ssh)
        stack.sh(sandbox, "sudo rm /usr/local/bin/exp29-tool; mkdir -p ~/.local/bin; printf '#!/bin/sh\\necho home\\n' > ~/.local/bin/exp29-tool; chmod 755 ~/.local/bin/exp29-tool")
        path["copy_in_home"] = path_probe(stack, sandbox, ssh)
        # A directory some package's profile script appends, as snapd's does.
        put_tool(stack, sandbox, "/opt/sdk/bin/exp29-tool", "sdk")
        stack.sh(sandbox, "rm ~/.local/bin/exp29-tool; echo 'export PATH=\"$PATH:/opt/sdk/bin\"' | sudo tee /etc/profile.d/sdk.sh >/dev/null")
        path["directory_appended_in_profile_d"] = path_probe(stack, sandbox, ssh)
        stack.sh(sandbox, "sudo rm -r /etc/profile.d/sdk.sh /opt/sdk")
        # A resolver file the user puts in the link's place stays.
        stack.sh(sandbox, "printf 'nameserver 192.0.2.53\\n' > /tmp/r; sudo cp --remove-destination /tmp/r /etc/resolv.conf; sync")
        stack.stop(sandbox)
        stack.start(sandbox)
        report["user_resolv_conf_after_restart"] = stack.sh(sandbox, "cat /etc/resolv.conf; test -L /etc/resolv.conf || echo file")[1].split()
        stack.sh(sandbox, "sudo ln -sf /run/ortam/resolv.conf /etc/resolv.conf; sync")
        stack.stop(sandbox)

        other = None
        if args.other_base:
            manifest = json.loads(Path(args.other_base).read_text())
            # The check at registration would refuse it: that is tested elsewhere.
            manifest["contract"] = 1
            lie = STATE_ROOT / "other-base.json"
            lie.write_text(json.dumps(manifest))
            run_cmd(stack.control_cli + ["base", "add", str(lie), str(Path(args.other_base).with_name(manifest["archive"]))], timeout=600)
            run_cmd(stack.control_cli + ["base", "default", manifest["version"]])
            other = stack.create("exp29-other")
            run_cmd(stack.control_cli + ["base", "default", stack.base_version])
            report["other_base"] = {"base": manifest["version"], "starts": {}}

        for name, where in (("extra_first", 1), ("extra_between", 2), ("extra_last", 3), ("none_again", None)):
            later_node(stack, later_bin, f"{where} {extra_img}" if where else "")
            starts[name] = start_outcome(stack, sandbox)
            if starts[name]["started"]:
                stack.stop(sandbox)
            if other:
                report["other_base"]["starts"][name] = outcome = start_outcome(stack, other)
                if outcome["started"]:
                    stack.stop(other)
        # The same later node, ten Starts with the extra disk before the others and ten without.
        boots = report["boot_ms"] = {"with_the_extra_disk": [], "without": []}
        networks = report["default_routes_and_resolvers_at_once"] = []
        for _ in range(10):
            for name, extra in (("with_the_extra_disk", f"1 {extra_img}"), ("without", "")):
                Path("/run/ortam-exp29").write_text(extra)
                boots[name].append(stack.start(sandbox)["boot_ms"])
                # The first command after a Start has the network.
                networks.append(stack.sh(sandbox, "ip -o route show default | wc -l; grep -c nameserver /etc/resolv.conf")[1].split())
                stack.stop(sandbox)
        report["boot_ms_median"] = {name: statistics.median(of) for name, of in boots.items()}
        # A Start without the kernel's modules: the node says no, in how long.
        later_node(stack, later_bin, "without-modules")
        report["without_the_modules_disk"] = start_outcome(stack, sandbox)
        later_node(stack, this_bin, "")
        starts["back_on_this_node"] = start_outcome(stack, sandbox)
        stack.sh(sandbox, "sudo sh -c ': > /etc/fstab'; sync")
        stack.stop(sandbox)
        starts["with_an_empty_fstab"] = start_outcome(stack, sandbox)

    ways = {name: {how: got[0] if got else None for how, got in found.items()} for name, found in path.items()}
    report["path"] = ways
    early_done, udev_started = report["facts"]["early_done_and_udev_started_us"].split()
    everywhere = lambda found, says: all(value == says for value in found.values())
    # sudo, and what it starts, takes nothing from the developer's home.
    home = {"execution", "execution_shell", "ssh_command", "ssh_login_shell", "ssh_shell_on_stdin", "su_login"}
    checks = report["checks"] = {
        "every_start_mounts_both": all(s.get("started", True) and probe_ok(s) for s in starts.values()),
        "letters_moved": all(
            letters in starts[name].get("letters", "")
            for name, letters in {
                "extra_first": "vdb=exp29 vdc=ortam-kernel vdd=ortam-guest",
                "extra_between": "vdb=ortam-kernel vdc=exp29 vdd=ortam-guest",
                "extra_last": "vdb=ortam-kernel vdc=ortam-guest vdd=exp29",
            }.items()
        ),
        "an_extra_disk_costs_under_5_percent": report["boot_ms_median"]["with_the_extra_disk"] < 1.05 * report["boot_ms_median"]["without"],
        "the_first_command_has_the_network": report["default_routes_and_resolvers_at_once"] == [["1", "2"]] * 20,
        # No guest without it; the node's own limit for an answer is 45 s.
        "without_the_modules_disk_the_start_fails": not report["without_the_modules_disk"]["started"] and report["without_the_modules_disk"]["after_s"] < 60,
        "early_is_done_before_udev_starts": 0 < int(early_done) < int(udev_started),
        "the_guest_program_is_static": "static-pie linked" in report["facts"]["static"],
        "static_device_nodes_are_there": report["facts"]["static_nodes"] == "/dev/fuse /dev/loop-control /dev/net/tun",
        "the_program_can_change_unit_settings": report["facts"]["unit_settings_changed_from_the_program"] == "3s",
        "the_base_names_its_contract": report["facts"]["contract"] == "1",
        "delivered_tool_found_everywhere": everywhere(ways["delivered_only"], "delivered"),
        "usr_local_copy_wins_everywhere": everywhere(ways["copy_in_usr_local_bin"], "usr-local"),
        "home_copy_wins_for_the_developer": all(says == ("home" if how in home else "delivered") for how, says in ways["copy_in_home"].items()),
        "what_profile_d_appends_wins_in_login_shells": all(
            ways["directory_appended_in_profile_d"][how] == "sdk" for how in ("ssh_command", "ssh_login_shell", "ssh_shell_on_stdin", "su_login", "sudo_login")
        ),
        "user_resolv_conf_stays": report["user_resolv_conf_after_restart"] == ["nameserver", "192.0.2.53", "file"],
        "delivered_disks_not_writable": report["facts"]["writes_to_disks"] == "1 1 1 1",
        "hooks_may_run_again": report["facts"]["early_again"] == "ok",
        "unknown_hook_is_an_error": report["facts"]["unknown_hook"].endswith("exit=1"),
        "units_are_fine": report["facts"]["units"].count("Result=success") == 3 and report["facts"]["units"].count("ActiveState=active ") == 3,
        "the_guest_does_not_require_the_mount_unit": "run-ortam" not in report["facts"]["guest_requires"],
    }
    report["all_passed"] = all(checks.values())
    lab_stack.write_receipt(f"exp29-extra-disk{'-' + args.label if args.label else ''}", args.git_commit, report)
    print(json.dumps(report, indent=2))
    assert report["all_passed"], checks


if __name__ == "__main__":
    os.chdir(slice.SLICE_DIR)
    try:
        main()
    finally:
        Path("/run/ortam-exp29").unlink(missing_ok=True)
