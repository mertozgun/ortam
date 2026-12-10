"""exp32: the name of a Sandbox's network interface from its first command on. Several `small`
Sandboxes at once, each started again and again: the name the first command after a Start sees,
the name 30 s later, and the renames the kernel logged in between.

With `--before-bin-dir`, a node built before the name was fixed creates one more Sandbox first.
Its user has a Docker network with a container that starts by itself, a firewall rule (nftables
and UFW) and a script that name the interface of then. The node of this tree starts it.

  python3 spike/exp32_interface_name.py --git-commit <sha> [--label <label>] [--boots 100] [--before-bin-dir <dir>] [--baseline]
"""

import argparse
import collections
import concurrent.futures
import statistics
from pathlib import Path

import lab_stack
from lab_stack import Stack, run_cmd

import exp14_vertical_slice_2node as slice

SANDBOXES = 5
NAMES = "ls /sys/class/net | grep -v -e '^lo$' -e '^docker' -e '^veth' -e '^br-' | tr '\\n' ' '; echo"
ROUTE = "echo \"$(ip -o -4 route show default | awk '{print $5}')\""
# Nothing a missing kernel log could be taken for: without the kernel's first line it is no number.
RENAMES = "log=$(sudo dmesg); if grep -q 'Linux version' <<<\"$log\"; then grep -c 'virtio_net.*renamed from' <<<\"$log\"; else echo no kernel log; fi"
LOOK = f"{NAMES}; {ROUTE}; {RENAMES}"

# What the user of an older Sandbox has, with the name of then in it.
USER_SETUP = """
set -e
dev=$(ip -o -4 route show default | awk '{print $5}')
echo $dev
sudo docker network create mynet >/dev/null
cd /
sudo tar -c bin lib lib64 usr/bin/sleep usr/bin/bash usr/bin/cat usr/lib/x86_64-linux-gnu/libc.so.6 usr/lib/x86_64-linux-gnu/libtinfo.so* usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 usr/lib64 | sudo docker import - mine >/dev/null
sudo docker run -d --name mine --network mynet --restart always mine /usr/bin/bash -c 'while :; do /usr/bin/sleep 1; done' >/dev/null
sudo nft add table inet mine
sudo nft add chain inet mine in '{ type filter hook input priority 0 ; }'
sudo nft add rule inet mine in iifname $dev tcp dport 9999 drop
sudo sh -c 'nft list table inet mine > /etc/mine.nft'
printf '[Service]\\nType=oneshot\\nExecStart=/usr/sbin/nft -f /etc/mine.nft\\n[Install]\\nWantedBy=multi-user.target\\n' | sudo tee /etc/systemd/system/mine.service >/dev/null
sudo systemctl enable -q mine.service
printf '#!/bin/sh\\nip -4 addr show dev %s\\n' $dev > ~/my-script; chmod 755 ~/my-script
(sudo apt-get -qq update && sudo DEBIAN_FRONTEND=noninteractive apt-get -qq -y install ufw && sudo ufw allow in on $dev to any port 8888 && sudo ufw --force enable) >/dev/null 2>&1 && echo ufw || echo no-ufw
sync
"""
USER_LOOK = {
    "names_route_renames": f"{{ {LOOK}; }} | tr '\\n' ' '",
    "egress": "ping -c1 -W3 1.1.1.1 >/dev/null && getent hosts archive.ubuntu.com >/dev/null && echo reached",
    "container": "for i in $(seq 1 60); do sudo docker inspect -f '{{.State.Running}}' mine 2>/dev/null | grep -q true && break; sleep 0.5; done; sleep 3; sudo docker inspect -f '{{.State.Running}} restarts={{.RestartCount}} {{.NetworkSettings.Networks.mynet.Gateway}}' mine",
    "egress_from_the_docker_network": "pid=$(sudo docker inspect -f '{{.State.Pid}}' mine); sudo nsenter -t $pid -n ping -c1 -W3 1.1.1.1 >/dev/null && echo reached",
    "nftables_rule_loaded": "sudo nft list table inet mine | grep -o 'iifname .*'",
    "ufw": "sudo ufw status 2>/dev/null | tr -s ' ' | tr '\\n' ';'",
    "script": "~/my-script 2>&1 | head -1",
    "other_names_of_the_interface": "ip -o link show dev $(ip -o -4 route show default | awk '{print $5}') | grep -o 'altname [^ ]*' | tr '\\n' ' '",
    "failed_units": "systemctl --failed --no-legend --plain | awk '{print $1}'",
    "names_route_renames_at_the_end": f"{{ sudo udevadm settle; {LOOK}; }} | tr '\\n' ' '",
}


def look(stack, sandbox):
    """`(names, interface of the default route, renames so far)`."""
    lines = stack.sh(sandbox, LOOK)[1].split("\n")
    return lines[0].split(), lines[1], int(lines[2])


def boots_of(stack, n, boots):
    sandbox = stack.create(f"exp32-{n}")
    seen = []
    for _ in range(boots):
        started = stack.start(sandbox)
        first = look(stack, sandbox)
        stack.sh(sandbox, "sleep 30")
        later = look(stack, sandbox)
        seen.append({"boot_ms": started["boot_ms"], "first": first, "after_30_s": later})
        stack.stop(sandbox)
    return seen


def user_of_before(stack, before_bin_dir, report):
    this_bin = stack.bin_dir
    sandbox = stack.create("exp32-before")

    def node_of(bin_dir):
        for name in ("ssh", "node"):
            stack.procs[name].terminate()
            stack.procs[name].wait(timeout=30)
        stack.bin_dir = bin_dir
        stack.spawn_node()

    def user_looks():
        return {name: stack.sh(sandbox, cmd, timeout_secs=90)[1].strip() for name, cmd in USER_LOOK.items()}

    node_of(Path(before_bin_dir))
    stack.start(sandbox)
    stack.sh(sandbox, "sleep 10")
    _, out = stack.sh(sandbox, USER_SETUP, timeout_secs=300)
    report["before"] = {"set_up": out.split(), **user_looks()}
    stack.stop(sandbox)
    stack.start(sandbox)
    stack.sh(sandbox, "sleep 10")
    report["before_restarted"] = user_looks()
    stack.stop(sandbox)
    node_of(this_bin)
    stack.start(sandbox)
    report["its_next_start_here"] = user_looks()
    stack.stop(sandbox)


def problems(report):
    """What a receipt of this script shows that must not be: a name that changes, or no network."""
    found = []
    boots = report["boots"]
    for when in ("names_at_the_first_command", "names_after_30_s"):
        if report[when] != {"eth0": boots}:
            found.append(f"{when}: {dict(report[when])} in {boots} boots")
    for what in ("boots_whose_name_changed_after_the_first_command", "boots_with_a_rename"):
        if report[what] != 0:
            found.append(f"{what}: {report[what]}")
    if report["boots_with_a_default_route_at_the_first_command"] != boots:
        found.append("a first command had no default route")
    for when, looked in report.get("a_sandbox_from_before", {}).items():
        if not looked["container"].startswith("true ") or " 172." not in looked["container"]:
            found.append(f"{when}: the container: {looked['container']}")
        if (looked["egress"], looked["egress_from_the_docker_network"], looked["failed_units"]) != ("reached", "reached", ""):
            found.append(f"{when}: {looked}")
        looks = [looked[name].split() for name in ("names_route_renames", "names_route_renames_at_the_end") if name in looked]
        if when == "its_next_start_here" and any(look != ["eth0", "eth0", "0"] for look in looks):
            found.append(f"{when}: {looks}")
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--git-commit", required=True)
    ap.add_argument("--label", default="")
    ap.add_argument("--boots", type=int, default=100)
    ap.add_argument("--before-bin-dir", default=None)
    ap.add_argument("--baseline", action="store_true", help="measure a node that does not keep the name: record, and fail on nothing")
    args = ap.parse_args()
    with Stack(args.git_commit, control_args=["--idle-stop-default-secs", "0"]) as stack:
        report = {
            "experiment": "exp32-interface-name",
            "git_commit": args.git_commit,
            "host_kernel": run_cmd(["uname", "-r"]).stdout.strip(),
            "base": stack.base_version,
            "guest_kernel": stack.kernel["version"],
        }
        if args.before_bin_dir:
            report["a_sandbox_from_before"] = {}
            user_of_before(stack, args.before_bin_dir, report["a_sandbox_from_before"])
        with concurrent.futures.ThreadPoolExecutor(SANDBOXES) as pool:
            per = [args.boots // SANDBOXES + (n < args.boots % SANDBOXES) for n in range(SANDBOXES)]
            boots = [boot for of in pool.map(lambda n: boots_of(stack, n, per[n]), range(SANDBOXES)) for boot in of]
        cmdline_sandbox = stack.create("exp32-cmdline")
        stack.start(cmdline_sandbox)
        report["cmdline"] = stack.sh(cmdline_sandbox, "cat /proc/cmdline")[1].strip()
        report["link_files_and_managers"] = stack.sh(
            cmdline_sandbox,
            "ls /etc/systemd/network /etc/netplan /usr/lib/systemd/network 2>&1 | tr '\\n' ' '; echo; systemctl is-active systemd-networkd NetworkManager 2>&1 | tr '\\n' ' '; "
            "dpkg-query -W -f '${Package}:${db:Status-Abbrev} ' biosdevname ifupdown netplan.io 2>/dev/null; ls /usr/lib/udev/rules.d | grep -e net -e biosdev | tr '\\n' ' '",
        )[1].split("\n")
    report |= {
        "sandboxes_at_once": SANDBOXES,
        "boots": len(boots),
        "boot_ms_median": statistics.median(b["boot_ms"] for b in boots),
        "names_at_the_first_command": collections.Counter(" ".join(b["first"][0]) for b in boots),
        "names_after_30_s": collections.Counter(" ".join(b["after_30_s"][0]) for b in boots),
        "boots_whose_name_changed_after_the_first_command": sum(b["first"][:2] != b["after_30_s"][:2] for b in boots),
        "boots_with_a_rename": sum(b["after_30_s"][2] > 0 for b in boots),
        "boots_with_a_default_route_at_the_first_command": sum(b["first"][1] != "" for b in boots),
    }
    lab_stack.write_receipt(f"exp32-interface-name{'-' + args.label if args.label else ''}", args.git_commit, report)
    print(report)
    assert args.baseline or not problems(report), problems(report)


if __name__ == "__main__":
    main()
