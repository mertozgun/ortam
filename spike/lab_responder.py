"""Test traffic that stays on the lab host.

The RFC 5737 networks (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) are for documentation: the
harness aims its test traffic there. `deploy/host-prepare.sh --lab` makes the egress interface drop
every packet to them (`ortam-lab-egress-guard.service`), so none of that traffic leaves the host;
`check_guard` refuses a run without that drop.

`Responder` answers at RESPONDER_IP (in 203.0.113.0/24) from a network namespace on this host. A
Sandbox's packets to it go the way any packet of a Sandbox to the internet goes: through the node's
forward rules and caps, masqueraded, out of the egress interface. There, ahead of the guard's drop,
a tc filter hands them to a veth into the namespace; the namespace's answers are put into the
egress interface's receive path, where the host takes them as replies from outside. It serves:
TCP 80 (HTTP: `GET /<n>` answers n bytes), TCP 443 (accepts and holds the connection), UDP 4444
(takes datagrams and answers none), and ICMP echo.
"""

import json
import re
import subprocess
import sys
import time
from pathlib import Path

TEST_NETS = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
RESPONDER_IP = "203.0.113.80"
NETNS = "ortam-resp"
HOST_VETH, NS_VETH = "vrsp0", "vrsp1"
# The namespace's next hop, a name for "out of the veth": its neighbour entry is the host side's
# MAC. The kernel takes a frame for that MAC as "for this host" when the veth receives it, and
# keeps that when the redirect hands the frame to the egress interface's receive path; a frame
# for any other MAC would be dropped there as someone else's.
NEXT_HOP = "169.254.79.1"
# Ahead of every filter of the guard (host-prepare.sh, from pref 3000).
REDIRECT_PREF = 1

SERVER = r"""
import socket, threading
def listener(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ADDR, port)); s.listen(4096)
    return s
web, held_port, udp = listener(80), listener(443), socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind((ADDR, 4444))
def http(s):
    def one(c):
        try:
            c.settimeout(30)
            req = b""
            while b"\r\n\r\n" not in req and len(req) < 8192:
                got = c.recv(4096)
                if not got:
                    break
                req += got
            if not req:
                return
            parts = req.split(b" ")
            n = int(parts[1].strip(b"/") or b"0") if len(parts) > 1 and parts[1].strip(b"/").isdigit() else 0
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % n)
            chunk = b"x" * 65536
            while n > 0:
                c.sendall(chunk[:n]); n -= min(n, len(chunk))
        except OSError:
            pass
        finally:
            c.close()
    while True:
        c, _ = s.accept()
        threading.Thread(target=one, args=(c,), daemon=True).start()
def hold(s):
    held = []
    while True:
        held.append(s.accept()[0])
def sink(s):
    while True:
        s.recv(2048)
for f, s in ((http, web), (hold, held_port), (sink, udp)):
    threading.Thread(target=f, args=(s,), daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
"""


def _run(cmd, check=True):
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if check and done.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed: {done.stderr.strip()}")
    return done


def egress_interface():
    return json.loads(_run(["ip", "-j", "-4", "route", "show", "default"]).stdout)[0]["dev"]


def _entries(ifname):
    """The egress filter entries, as (pref, entry text): an entry's first line has a handle (fh for
    u32); a line without one is only its kind's header."""
    listing = _run(["tc", "filter", "show", "dev", ifname, "egress"], check=False).stdout
    out = []
    for block in re.split(r"\n(?=filter )", listing):
        first = block.strip().splitlines()[0] if block.strip() else ""
        m = re.match(r"filter .*\bpref (\d+) ", first)
        if m and re.search(r" (handle|fh) ", first):
            out.append((int(m.group(1)), block))
    return out


def _drops(block):
    """The test network a plain drop entry drops all IPv4 to: flower, chain 0, no other key, one
    action that drops, no random, not skip_sw. None for anything else."""
    lines = [l.strip() for l in block.splitlines()]
    if not re.match(r"filter protocol ip pref \d+ flower chain 0 handle ", lines[0]):
        return None
    keys = [l for l in lines[1:] if l and not l.startswith(("action", "random", "index", "Action", "Sent", "backlog", "not_in_hw", "in_hw", "used_hw_stats"))]
    actions = [l for l in lines if l.startswith("action order")]
    if actions != ["action order 1: gact action drop"] or "skip_sw" in block:
        return None
    if any(l.startswith("random type") and not l.startswith("random type none") for l in lines):
        return None
    return next((net for net in TEST_NETS if set(keys) <= {"eth_type ipv4", f"dst_ip {net}"} and f"dst_ip {net}" in keys), None)


def _is_redirect(block):
    """This module's redirect, also when its device is gone (tc then prints no device name). tc
    prints a /32 address without its prefix length."""
    lines = {l.strip() for l in block.splitlines()}
    return bool(lines & {f"dst_ip {RESPONDER_IP}", f"dst_ip {RESPONDER_IP}/32"}) and "mirred (Egress Redirect to " in block


def guarded_nets(ifname):
    """The RFC 5737 networks whose packets the interface's egress filters drop, each with the pref
    of the first drop of it."""
    found = {}
    for pref, block in _entries(ifname):
        net = _drops(block)
        if net and pref < found.get(net, 1 << 16):
            found[net] = pref
    return found


def filters_ahead_of_the_guard(ifname):
    """The egress filter entries that may decide before some network's drop (a lower pref, or the
    same pref, where tc's order among entries is not the guard's to choose), other than the guard's
    drops and this module's redirect: one that passes a packet on would let it out undropped."""
    guarded = guarded_nets(ifname)
    last = max(guarded.values(), default=0)
    return [block.strip().splitlines()[0] for pref, block in _entries(ifname)
            if pref <= last and not _drops(block) and not _is_redirect(block)]


def check_guard(ifname=None):
    ifname = ifname or egress_interface()
    missing = [n for n in TEST_NETS if n not in guarded_nets(ifname)]
    assert not missing, (
        f"{ifname} does not drop packets to {', '.join(missing)}: test traffic aimed there would leave this host. "
        "Run deploy/host-prepare.sh --lab (ortam-lab-egress-guard.service)")
    ahead = filters_ahead_of_the_guard(ifname)
    assert not ahead, f"{ifname} has egress filters ahead of the guard's drops, which could let test traffic out: {ahead}"


class Responder:
    """`with Responder() as r:` answers at RESPONDER_IP until the block ends."""

    def __init__(self, ifname=None):
        self.ifname = ifname or egress_interface()
        self.server = None

    def _cleanup(self):
        # A server a killed run left behind would keep the namespace alive after its name is gone.
        pids = _run(["ip", "netns", "pids", NETNS], check=False).stdout.split()
        if pids:
            _run(["kill", "-9", *pids], check=False)
        _run(["tc", "filter", "del", "dev", self.ifname, "egress", "pref", str(REDIRECT_PREF)], check=False)
        _run(["ip", "link", "del", HOST_VETH], check=False)
        _run(["ip", "netns", "del", NETNS], check=False)

    def __enter__(self):
        check_guard(self.ifname)
        # The redirect has to come before every drop, at a place no other filter holds: one there
        # that is not an earlier run's redirect is someone else's, and stays.
        other = _run(["tc", "filter", "show", "dev", self.ifname, "egress", "pref", str(REDIRECT_PREF)], check=False).stdout.strip()
        # Every filter entry there (a line with a handle, or fh for u32) must be this module's redirect.
        entries = [b for pref, b in _entries(self.ifname) if pref == REDIRECT_PREF]
        assert all(_is_redirect(e) for e in entries), \
            f"{self.ifname} has another egress filter at pref {REDIRECT_PREF}, where the responder's redirect goes: {other}"
        self._cleanup()
        ns = ["ip", "-n", NETNS]
        try:
            for cmd in (
                ["ip", "netns", "add", NETNS],
                ["ip", "link", "add", HOST_VETH, "type", "veth", "peer", "name", NS_VETH, "netns", NETNS],
                ["ip", "link", "set", HOST_VETH, "up"],
                [*ns, "link", "set", "lo", "up"],
                [*ns, "link", "set", NS_VETH, "up"],
                [*ns, "addr", "add", f"{RESPONDER_IP}/32", "dev", NS_VETH],
                # The namespace's answers go into the egress interface's receive path.
                ["tc", "qdisc", "add", "dev", HOST_VETH, "clsact"],
                ["tc", "filter", "add", "dev", HOST_VETH, "ingress", "matchall", "action", "mirred", "ingress", "redirect", "dev", self.ifname],
                ["tc", "qdisc", "replace", "dev", self.ifname, "clsact"],
            ):
                _run(cmd)
            host_mac = Path(f"/sys/class/net/{HOST_VETH}/address").read_text().strip()
            _run([*ns, "neigh", "add", NEXT_HOP, "lladdr", host_mac, "dev", NS_VETH, "nud", "permanent"])
            _run([*ns, "route", "add", "default", "via", NEXT_HOP, "dev", NS_VETH, "onlink"])
            ns_mac = _run([*ns, "-j", "link", "show", NS_VETH]).stdout
            ns_mac = json.loads(ns_mac)[0]["address"]
            # Packets for the responder leave through the egress interface, past the node's rules:
            # addressed to the namespace's interface, they go into it instead of onto the wire.
            _run(["tc", "filter", "add", "dev", self.ifname, "egress", "pref", str(REDIRECT_PREF), "protocol", "ip",
                  "flower", "dst_ip", f"{RESPONDER_IP}/32",
                  "action", "pedit", "ex", "munge", "eth", "dst", "set", ns_mac, "pipe",
                  "action", "mirred", "egress", "redirect", "dev", HOST_VETH])
            self.server = subprocess.Popen(
                ["ip", "netns", "exec", NETNS, sys.executable, "-c", f"ADDR={RESPONDER_IP!r}\n{SERVER}"],
                stdout=subprocess.PIPE, text=True)
            assert self.server.stdout.readline().strip() == "ready", "the responder did not start"
            time.sleep(0.2)
            return self
        except BaseException:
            if self.server is not None:
                self.server.kill()
                self.server.wait()
                self.server = None
            self._cleanup()
            raise

    def __exit__(self, *exc):
        if self.server is None:
            return False
        self.server.kill()
        self.server.wait()
        self.server = None
        self._cleanup()
        return False
