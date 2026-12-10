# ADR 0004: One `ortam-ssh` per node (`russh` to typed `vsock`), a cluster Host CA, and forwarding from any node over the LAN

- **Status:** Accepted. Amended: added routing across servers, the Cluster SSH Host CA, and a 5-minute grace during a partition.
- **Evidence rating:** Designed / Unverified. `exp6` proved only a 1.6s wake latency for raw TCP over `vsock`. The real `russh` to `vsock` channel bridge, the Host CA, forwarding from any node over the LAN, VS Code `ControlMaster`, and `<5s` revocation remain Unverified.
- **Date:** 2026-11-30
- **Evidence:** [`../evidence/exp6-ssh-mux.json`](../evidence/exp6-ssh-mux.json), [`../evidence/exp3-isolation.json`](../evidence/exp3-isolation.json)

## Decision

1. Run `ortam-ssh` as an independent daemon on each KVM node (`:2222`, in a systemd unit separate from `ortam-control` and `ortam-node`). It terminates SSH with the hardened `russh` of an earlier Ortam codebase (`vendor/russh`) and bridges typed channels over `vsock` into `ortam-guest`. The guest runs no `sshd`.
2. Address Sandboxes on several servers without DNS and without a Lobby daemon:
   - **Primary path (`ortam ssh`, and `ortam ssh-config` for VS Code Remote-SSH).** It uses `ProxyCommand` / Control lookup to wake the Sandbox on its best node (the one with the warm cache) and to connect directly to that node's `ortam-ssh:2222`.
   - **Fallback for stock `ssh` (`ssh -p 2222 <sandbox-id>@<any-node-or-lb>`).** `ortam-ssh` terminates `russh` and queries Control. If the Sandbox runs on this node, `ortam-ssh` bridges to the local `vsock`. If it runs on another node, `ortam-ssh` forwards the typed channels over mutual TLS to the owning node. This path is outside `ortam-control`'s failure domain, and a relayed session drops if the entry node or the owning node restarts. While Control is down, open sessions survive (up to the `5 m` grace), and new logins and wakes fail closed.
3. Keep host keys verifiable when a Sandbox moves to another server. `ortam-control bootstrap` generates one Ed25519 Cluster SSH Host CA. Each node keeps its own distinct private host key, signed by the CA. Clients trust one `@cert-authority` line in `known_hosts` once, so moving a Sandbox to another node never triggers `REMOTE HOST IDENTIFICATION HAS CHANGED!`.
4. Revoke keys without the 8453 pin-epoch mechanism. Nodes authenticate to Control with standard node client certificates over mutual TLS. Control pushes a key revocation to the owning node's `ortam-ssh` at once (within 5 seconds when Control and the node can communicate). It reports `revocation_delivered` separately from `processes_ended`, because guest root can resist. When a node cannot reach Control, open sessions may continue for up to 5 minutes after the last successful check with Control. So 5 minutes is the revocation bound during a partition.

## Why not SSH inside Control, and why not DNS with a Lobby

- With SSH outside `ortam-control`, a Control restart or upgrade never drops an open SSH session, and SSH traffic is never a bottleneck in Control.
- Without an authoritative DNS server and a Lobby reconnect step, an install needs no wildcard domain and is not affected by the 15-second TTL caching of macOS `mDNSResponder`.
- With SSH terminated in `russh` on the host, guest root cannot tamper with `authorized_keys` or host keys, and a revocation can end the transport on the host at once.

## Falsification trigger and cheapest test

- **Falsifier:** The host `russh` to `vsock` channel bridge breaks VS Code Remote-SSH (32 `ControlMaster` channels), fails `StrictHostKeyChecking=yes` across a move from Node 1 to Node 2, or fails `<5s` key revocation during a session.
- **Test (Phase 1 vertical slice):** Run 2 nodes behind `ortam-ssh` with the Host CA and a live PostgreSQL server. Test `StrictHostKeyChecking=yes`, a 32-channel `ControlMaster`, `sftp`, `-L`, `<5s` revocation, survival of a Control restart, and SSH after moving the Sandbox from Node 1 to Node 2.
