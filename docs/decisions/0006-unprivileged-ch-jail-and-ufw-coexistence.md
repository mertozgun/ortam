# ADR 0006: An unprivileged jail for Cloud Hypervisor (`--net fd=`), and coexistence with UFW and host Docker

- **Status:** Accepted. Amended: added the `DOCKER-USER` hook, which is required; a host reboot during `exp13` showed the need. Decision 2 is built in `ortam-node` (`crates/node/src/net.rs`, [`exp14` gate `14J` at `4715dca`](../evidence/exp14-4715dca.json)); see "As built" below. Decision 1 (the unprivileged jail) is built as [ADR 0020](0020-host-privilege-model.md) describes it: the user is `70000 + slot`, the disk's owner is set by the node, and the TAP descriptor goes over Cloud Hypervisor's API socket (`vm.add-net`), not its command line.
- **Evidence rating:** Proven: the unprivileged jail in a spike; UFW, host `dockerd`, and both together, on Ubuntu 24.04 with the rules `ortam-node` installs itself; `tailscaled` in its nftables mode with an accepted route over the Sandbox addresses (see "As built"). Unverified: `firewalld` / RHEL hosts.
- **Date:** 2026-11-30
- **Evidence:** [`../evidence/exp3-isolation.json`](../evidence/exp3-isolation.json), [`../evidence/exp7-jailer-ufw.json`](../evidence/exp7-jailer-ufw.json), [`../evidence/exp10-egress-policies.json`](../evidence/exp10-egress-policies.json), [`../evidence/exp12-falsification-20261130T224107Z.json`](../evidence/exp12-falsification-20261130T224107Z.json), [`../evidence/exp12a-docker0-20261130T224323Z.json`](../evidence/exp12a-docker0-20261130T224323Z.json)

## Decision

1. Launch every Cloud Hypervisor process unprivileged: a dedicated UID per VM (`65000+`), GID `kvm`, `CapEff: 0`, `PR_SET_NO_NEW_PRIVS`, and `--seccomp true`. That UID owns the VM's LV or device (`mode 0600`). The TAP is opened beforehand and passed with `--net fd=[<fd>]`.
2. Enforce VM network isolation in a `nftables` table that Ortam owns, `table inet ortam` (priority `-10`). On startup and on every reconcile, also reconcile both of the host's priority-`0` `FORWARD DROP` hooks:
   - If `ufw` is active, install `ufw route allow in on otap+ out on <egress>`.
   - If the iptables chain `DOCKER-USER` exists (host `dockerd` is installed, even when `ufw` is disabled), insert scoped `DOCKER-USER` accepts for `-i otap+ -o <egress>` and for `-i <egress> -o otap+ -m conntrack --ctstate ESTABLISHED,RELATED`. `table inet ortam` at priority `-10` still drops all host, private, metadata and lateral traffic before a packet reaches `DOCKER-USER`.

## Measured evidence

- **Unprivileged jail (`exp7`).** The VM booted in `1.291s` (`Uid: 65001`, `CapEff: 0000000000000000`, `NoNewPrivs: 1`, `Seccomp: 2`). HTTPS and `pause`/`resume` passed. Access to another tenant's mode-`0600` disk was denied by DAC.
- **Coexistence with UFW and host Docker (`exp7`, `exp12a-docker0`).** UFW's `FORWARD DROP` breaks VM outbound traffic without the route rule. With `ufw route allow in on otap+ out on <egress>`, and with both `ufw` and host `dockerd` active, host `docker run` passed and VM HTTPS returned `200`. The VM was blocked from metadata, host SSH, host `docker0:19999`, and a real host container at `172.17.0.2:19998`. Both host positive controls were verified.

  The original receipt `exp12-falsification-20261130T224107Z.json` is preserved unchanged. Its `host_docker0_blocked: false` was a harness bug: the probe went to the guest's own `172.17.0.1:22`. `exp12a-docker0-20261130T224323Z.json` resolves it.
- **Host `dockerd` without UFW, found after a host reboot (a failure while preparing `exp13`).** When the lab host rebooted onto `6.8.0-151-generic`, `docker.service` started on boot with `iptables -P FORWARD DROP` while `ufw` was disabled. That silently dropped VM egress: `apt-get update` timed out at 180s. So `DOCKER-USER` reconciliation is required whenever host Docker is installed, with or without UFW.

## As built (Decision 2)

What `ortam-node` does differs from the wording above in these points. [operations/networking.md](../operations/networking.md) describes it in full.

- The table is `ortam_<tap-base-idx>`, one per node, in the `inet` and `arp` families. So two nodes on one host do not replace each other's rules, and ARP is checked too. The table names the node's interfaces, one per slot, instead of matching `otap*`.
- The blocking chain hooks prerouting at priority `-450`, ahead of the forward and input chains at `-10`. One chain then covers traffic to the host and through it. It runs before Docker's DNAT for published ports and drops before a conntrack entry exists. It sees each fragment before the kernel reassembles, which the kernel does in one queue for all interfaces. An input chain at `-10` drops what a NAT rule of the host's own still delivers locally. A forward chain at `-10` enforces "leaves through the egress interface only". A postrouting chain lets only replies reach a VM.
- Anti-spoofing is in the table: a VM's packets must carry its slot's address and MAC.
- The table is static. It lists every slot of the node, and an interface exists only while its VM runs, so starting a VM changes no rule and a node restart loads the same table.
- The node watches its table (`nft monitor`, a 10-second timer, and a check before each Start) and compares the kernel's printing of it with what it loaded.
- Conntrack entries of a slot's address are deleted before the slot's next VM starts (this needs the `conntrack` tool).
- `isolated` is a VM without a network device, not a rule.
- Forwarding is turned on per interface. The host-wide `net.ipv4.ip_forward` is left alone.
- The Docker falsifier of this ADR was tested and did not occur: with host `dockerd` active, UFW off and the forward policy `DROP`, gate `14J` passes with the two `DOCKER-USER` rules the node inserts. `firewalld` remains untested.
- The `tailscaled` falsifier occurred twice ([`host-tailscale-2026-12-02`](../evidence/host-tailscale-2026-12-02.json); reproduced in [`exp20` before](../evidence/exp20-host-coexistence-before-d9c0794.json), gone [after](../evidence/exp20-host-coexistence-after-0ec019b.json); [`exp14` at `3438e62`](../evidence/exp14-3438e62.json) passes with it running) and is fixed:
  - In its nftables mode tailscaled writes a rule into `ip filter` that `iptables -S` cannot print. The node listed that whole table to find `DOCKER-USER` and UFW's chain, so it reported a fault every second and refused to start. It now reads the chains' names with `nft -j list chains ip` and checks its own rules on one chain with `iptables -C`, where only exit 1 means "not there". A failure of forwarding or of an allowance no longer stops the node at start; it is a fault like at any later check.
  - An accepted tailnet route covering `10.200.0.0/16` in a table consulted before `main` took every reply to a Sandbox, with no fault. The node now keeps `ip rule priority 500 to <network> lookup main proto 200` for its own addresses, its table drops anything for a Sandbox address that would leave through another interface than the Sandbox's own, and its 10-second check reports where the kernel routes each running Sandbox's replies and traffic when that is not the Sandbox's interface and the egress interface.

## Falsification trigger and cheapest test

- **Falsifier:** Host `dockerd` (with UFW off) or `tailscaled` breaks `otap+` egress, or leaks host or private traffic, after the `DOCKER-USER` rules are added.
- **Test (<30m):** Re-run `exp12a-docker0` with host `dockerd` active and UFW off, and again with `tailscaled` active. Verify that VM HTTPS returns `200` and that host `docker0`, the container and metadata are all blocked.
