"""exp20: other network software on the server does not break the node or silently cut its
Sandboxes off. The other software is a real tailscaled joined to a self-hosted headscale
(`tailnet_lab.sh`; nothing talks to Tailscale's servers), because it does both things the node
has to live with:

  foreign rules   in its nftables firewall mode tailscaled writes into `ip filter` a rule that
                  iptables 1.8.10 cannot print (`iptables -S` exits 3)
  foreign routes  with --accept-routes and a peer that advertises 10.0.0.0/8, its routing table
                  52 (ip rule 5270, before main) covers every Sandbox address

One node, one Sandbox. Measured, in this order:

  1. baseline: the Sandbox reaches the internet; no network_fault
  2. tailscaled up in nftables mode: a full check later, network_fault and egress
  3. the peer's 10.0.0.0/8 accepted: egress and network_fault
  4. the same with net.ipv4.ip_forward=1: packets for Sandbox addresses that leave through
     tailscale0 (a counter in a table of this script's own, at postrouting)
  4b. the same with a rule ahead of everything (priority 100) that sends the Sandbox addresses
     to tailscaled's table: the node cannot route around it; it has to report it, and its table
     has to keep the replies from leaving through tailscale0
  4c. systemd-networkd restarted, which removes routing rules it did not make: the node's rules
     right after and a check later
  5. routes off again; the node restarted with tailscaled still in nftables mode: does it start,
     are the Sandbox's interface and egress back

The receipt holds no address and no key.

  python3 spike/exp20_host_coexistence.py --git-commit <sha> --label before|after
"""

import argparse
import json
import subprocess
import time
from pathlib import Path

import lab_stack
from lab_stack import API, Stack, http_json, run_cmd

TAILNET = str(Path(__file__).resolve().parent / "tailnet_lab.sh")
WATCH = "table inet exp20_watch {\n chain post {\n  type filter hook postrouting priority 100; policy accept;\n  oifname \"tailscale0\" ip daddr 10.200.0.0/16 counter\n }\n}\n"
AHEAD = ["priority", "100", "to", "10.200.0.0/16", "lookup", "52"]
PROBES = {
    "https": "curl -sS -m 8 -o /dev/null https://example.com/",
    "dns_udp": "dig +time=3 +tries=1 @1.1.1.1 example.com",
    "icmp": "ping -c1 -W3 1.1.1.1",
}


def tailnet(*args):
    return run_cmd(["bash", TAILNET, *args], timeout=300).stdout


def fault():
    nodes = http_json("GET", f"{API}/v1/nodes")[1]["nodes"]
    return next(n for n in nodes if n["id"] == lab_stack.NODE_ID)["network_fault"]


def egress(sandbox_id):
    """What the Sandbox reaches, or why it could not be asked (the probes run as an Execution,
    which needs a running node)."""
    try:
        return lab_stack.slice.probes_from_guest(sandbox_id, PROBES)
    except (AssertionError, RuntimeError) as e:
        return {"not_measured": str(e).split(":")[0][:120]}


def watched_packets():
    out = run_cmd(["nft", "-j", "list", "table", "inet", "exp20_watch"]).stdout
    return sum(e["counter"]["packets"] for item in json.loads(out)["nftables"] if "rule" in item for e in item["rule"]["expr"] if "counter" in e)


def node_rules():
    """The node's routing rules (priority 500, protocol 200)."""
    rules = json.loads(run_cmd(["ip", "-j", "-4", "rule", "show"]).stdout)
    return sum(r["priority"] == 500 and r.get("protocol") == "200" for r in rules)


def tailscale_rule():
    """Whether tailscaled's rule that sends everything to its table 52 is in place."""
    return any(r["priority"] == 5270 and r.get("table") == "52" for r in json.loads(run_cmd(["ip", "-j", "-4", "rule", "show"]).stdout))


def full_check():
    """The node's periodic check runs every 10 s; two of them have run after this."""
    time.sleep(22)


def link_up(tap):
    return int(Path(f"/sys/class/net/{tap}/flags").read_text(), 16) & 1 == 1


def node_lines(stack, *needles):
    """How many lines of the node's log carry each needle; the log holds addresses, the receipt
    only these counts."""
    log = stack.node_log()
    return {n: sum(n in line for line in log.splitlines()) for n in needles}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--git-commit", required=True)
    ap.add_argument("--label", required=True)
    args = ap.parse_args()
    report = {"experiment": "exp20_host_coexistence", "label": args.label, "git_commit": args.git_commit, "completed": False, "steps": {}}
    steps = report["steps"]
    ip_forward = run_cmd(["sysctl", "-n", "net.ipv4.ip_forward"]).stdout.strip()
    run_cmd(["sysctl", "-w", "net.ipv4.ip_forward=0"])
    try:
        with Stack(args.git_commit) as stack:
            sbx = stack.create("exp20")
            stack.start(sbx)
            tap = next(p.name for p in Path("/sys/class/net").iterdir() if p.name.startswith("otap"))
            steps["1_baseline"] = {"egress": egress(sbx), "network_fault": fault()}

            report["tailnet_up"] = tailnet("up", "nftables").count("\n")
            report["versions"] = {
                "tailscale": run_cmd(["/srv/ortam-spike/tailnet/bin/tailscale", "version"]).stdout.splitlines()[0],
                "iptables": run_cmd(["iptables", "--version"]).stdout.strip(),
                "nftables": run_cmd(["nft", "--version"]).stdout.strip(),
            }
            listing = subprocess.run(["iptables", "-w", "-S"], capture_output=True, text=True)
            full_check()
            steps["2_tailscaled_nftables_mode"] = {
                "iptables_S_exit": listing.returncode,
                "iptables_S_error": listing.stderr.strip().splitlines()[:2],
                "network_fault": fault(),
                "egress": egress(sbx),
                "node_log": node_lines(stack, "Sandbox network check failed", "Sandbox network fault"),
            }

            tailnet("routes", "10.0.0.0/8")
            full_check()
            steps["3_accepted_route_covers_sandbox_addresses"] = {
                "network_fault": fault(), "egress": egress(sbx), "node_routing_rules": node_rules(), "tailscale_rule_5270": tailscale_rule(),
            }

            subprocess.run(["nft", "-f", "-"], input=WATCH, text=True, check=True)
            run_cmd(["sysctl", "-w", "net.ipv4.ip_forward=1"])
            full_check()
            before = watched_packets()
            got = egress(sbx)
            steps["4_same_with_ip_forward_1"] = {
                "network_fault": fault(),
                "egress": got,
                "packets_for_sandbox_addresses_out_tailscale0": watched_packets() - before,
                "tailscale_rule_5270": tailscale_rule(),
            }
            run_cmd(["ip", "rule", "add", *AHEAD])
            try:
                full_check()
                before = watched_packets()
                got = egress(sbx)
                steps["4b_rule_ahead_of_the_nodes_with_ip_forward_1"] = {
                    "network_fault": fault(),
                    "egress": got,
                    "packets_for_sandbox_addresses_out_tailscale0": watched_packets() - before,
                }
            finally:
                run_cmd(["ip", "rule", "del", *AHEAD])
            run_cmd(["sysctl", "-w", "net.ipv4.ip_forward=0"])
            run_cmd(["nft", "delete", "table", "inet", "exp20_watch"])

            # systemd-networkd removes routing rules it did not make when it starts (tailscaled's
            # too, so this comes after the steps that need those).
            run_cmd(["systemctl", "restart", "systemd-networkd"])
            right_after = node_rules()
            full_check()
            steps["4c_systemd_networkd_restarted"] = {
                "node_routing_rules_right_after": right_after,
                "node_routing_rules_a_check_later": node_rules(),
                "tailscale_rule_5270_a_check_later": tailscale_rule(),
                "network_fault": fault(),
                "egress": egress(sbx),
                "node_log": node_lines(stack, "was gone; adding it again"),
            }

            tailnet("routes", "none")
            full_check()
            steps["5a_routes_off"] = {"network_fault": fault(), "egress": egress(sbx)}
            stack.procs["node"].terminate()
            stack.procs["node"].wait(timeout=30)
            started, why = True, ""
            try:
                stack.spawn_node()
            except Exception as e:  # noqa: BLE001 - recorded, not raised: the "before" run measures this
                started, why = False, type(e).__name__
            time.sleep(3)
            steps["5b_node_restart_with_tailscaled_nftables_mode"] = {
                "node_started": started,
                "start_error": why,
                "node_log": node_lines(stack, "cannot set up Sandbox networking", "Sandbox network is set up"),
                "sandbox_interface_up": link_up(tap),
                "egress": egress(sbx),
            }
        report["completed"] = True
    finally:
        run_cmd(["nft", "delete", "table", "inet", "exp20_watch"], check=False)
        run_cmd(["sysctl", "-w", f"net.ipv4.ip_forward={ip_forward}"])
        tailnet("down")
        lab_stack.write_receipt(f"exp20-host-coexistence-{args.label}", args.git_commit, report)


if __name__ == "__main__":
    main()
