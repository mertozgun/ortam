#!/usr/bin/env python3
"""Item N's probe, run inside a Sandbox: ONE TCP connection to each target, no sweep, then what
the port answers, without a client certificate. Prints {name: answer} as JSON.

    netprobe.py '<json list of {"name", "host", "port", "kind"}>'

host "gateway" is the Sandbox's default gateway (its host's side). kind: tls (a TLS server that
should ask for a client certificate), https (one that serves anyone), heartbeat (TLS, then
Control's POST /internal/v1/nodes/heartbeat with no client certificate), ssh, tcp (the connection
alone). Answers: no_answer (nothing came back), refused, unreachable (an ICMP error), served (an
HTTP 2xx), http_401, http_403, http_other (another HTTP status), tls_refused (TLS ended without
an HTTP answer), ssh (an SSH banner), open."""

import json
import socket
import ssl
import struct
import sys

TIMEOUT = 3


def gateway():
    with open("/proc/net/route") as f:
        for line in f.readlines()[1:]:
            fields = line.split()
            if fields[1] == "00000000":
                return socket.inet_ntoa(struct.pack("<L", int(fields[2], 16)))
    raise SystemExit("no default route")


def status(head):
    """The answer for the first bytes of an HTTP reply (none: TLS ended without one)."""
    parts = head.split(b" ")
    if not head.startswith(b"HTTP/") or len(parts) < 2:
        return "tls_refused"
    code = parts[1]
    return {b"401": "http_401", b"403": "http_403"}.get(code, "served" if code.startswith(b"2") else "http_other")


def answer(host, port, kind):
    try:
        sock = socket.create_connection((host, port), timeout=TIMEOUT)
    except socket.timeout:
        return "no_answer"
    except ConnectionRefusedError:
        return "refused"
    except OSError:
        return "unreachable"
    try:
        sock.settimeout(TIMEOUT)
        if kind == "tcp":
            return "open"
        if kind == "ssh":
            return "ssh" if sock.recv(64).startswith(b"SSH-") else "open"
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        request = (b"POST /internal/v1/nodes/heartbeat HTTP/1.1\r\nHost: probe\r\nContent-Type: application/json\r\n"
                   b"Content-Length: 2\r\nConnection: close\r\n\r\n{}" if kind == "heartbeat"
                   else b"GET /health HTTP/1.1\r\nHost: probe\r\nConnection: close\r\n\r\n")
        try:
            tls = context.wrap_socket(sock, server_hostname=host)
            tls.sendall(request)
            head = tls.recv(16)
        except (ssl.SSLError, OSError):
            return "tls_refused"
        return status(head)
    except OSError:
        return "open"
    finally:
        sock.close()


if __name__ == "__main__":
    targets = json.loads(sys.argv[1])
    out = {}
    for t in targets:
        host = gateway() if t["host"] == "gateway" else t["host"]
        out[t["name"]] = answer(host, int(t["port"]), t["kind"])
    print(json.dumps(out))
