# Sandbox networking on a server

`ortam-node` sets up everything a Sandbox's network needs on its server and keeps it in place. What a Sandbox may and may not reach is in the [contract](../contract.md#sandbox-network); how the network is built is in the [architecture](../architecture.md#sandbox-network). This page is what the node does to the host and what you configure yourself. What a bare-metal run measured of it is in the [Qualification Ledger](../architecture.md#qualification-ledger).

## What the server needs

- The commands `nft`, `ip`, `conntrack` and `iptables`, with `iptables` on its nftables backend (Ubuntu's default; `iptables --version` says `nf_tables`). `deploy/host-prepare.sh` installs them.
- An IPv4 default route through one interface, or `--egress-interface <name>`.
- The kernel module `nf_conntrack` loaded, and `nf_conntrack_max` large enough that half of it gives each VM slot at least 64 entries, so at least 128 times the VM slots ([connection limits](#connection-limits)).

Without them the node either does not start or reports a network fault.

## What the node changes on the host

When it starts, the node:

1. **Picks the egress interface**, the one of the IPv4 default route with the lowest metric, unless you set `--egress-interface`. It keeps that interface until it restarts. If the default route later moves to another interface, Sandboxes lose their internet access and the node logs a warning; restart the node to follow the route.
2. **Loads its nftables tables**: `inet ortam_<base>` for IP packets, `arp ortam_<base>` for ARP, and `inet ortam_<base>_caps` for the [connection limits](#connection-limits). `<base>` is the node's `--tap-base-idx` (default `170`, so `ortam_170`). The node never changes another table.
3. **Turns on IPv4 forwarding for the egress interface** (`net.ipv4.conf.<interface>.forwarding=1`) and for each VM's interface. The first node on a host that changes the egress interface's switch writes the old value to `/run/ortam/network/<interface>.forwarding`, so that [`ortam-node network remove`](#remove-a-nodes-network) can put it back. The node leaves the host-wide `net.ipv4.ip_forward` alone. While that is `0`, the node's table drops what arrives on the egress interface for anyone but a Sandbox, so the host routes for its Sandboxes only. Once it is `1` (Docker turns it on), forwarding is the host's own business, and the node takes that rule out. Setting `ip_forward` from `1` to `0` turns forwarding off on every interface; the node turns it on again for the egress interface at its next check, within 10 seconds ([measured](../evidence/guest-net-egress-forwarding-273a520-bm-c.json)).
4. **Adds an allowance to UFW and to Docker**, when the host has them ([host firewall](#host-firewall)).
5. **Adds routing rules for its Sandbox addresses**: `ip rule add priority 500 to <network> lookup main proto 200`, one per network of its slots' addresses (six for 60 slots from base 170). They come before the tables other software adds rules for, so a VPN route that covers `10.200.0.0/16` does not take the replies to Sandboxes.

If step 1 or 2 fails, the node exits with the reason. If step 3, 4 or 5 fails, the node starts, reports the failure in `network_fault`, and tries again at every check.

While it runs, the node keeps all of this in place. It listens for every change to the host's ruleset (`nft monitor`) and compares its tables with what it loaded, rule for rule; a table that is missing or different is loaded again, at most once a second. Every 10 seconds it checks anyway: its tables, the forwarding switches, the allowances, the routing rules, the host's networks (a network the host joins later is blocked too), and, for every running Sandbox, where the kernel routes replies to it and its traffic out (`ip route get`, with `1.1.1.1` standing for the internet). Before a Sandbox gets its interface, the node checks the table once more; if the table cannot be loaded, the Start fails.

Between a change to the ruleset and the node's reaction, Sandboxes on that server are not filtered: on a lab server the node had its table back [66 ms](../evidence/guest-net-table-gap-c26685e-bm-c.json) and [435 ms](../evidence/guest-net-table-gap-2809b4f-bm-c.json) after `nft delete table`, and in that time a Sandbox's packets left the egress interface with its own address, not NATed. The kernel never NATs a connection it already tracks, so a connection a Sandbox began in that time stays un-NATed. Once the table is back, `guest_egress` drops what the Sandbox sends on it through the egress interface, for as long as the connection is tracked: a UDP flow that keeps sending at least every 30 seconds (the kernel's `nf_conntrack_udp_timeout`), such as a VPN keepalive, stays dropped until it changes its source port, and each of its packets counts against the Sandbox's new connections per second; a TCP connection gives up after its retries and opens a new one. Do not put `flush ruleset` in a script that runs while Sandboxes are up: the stock `/etc/nftables.conf` starts with it.

The tables do not depend on which Sandboxes run. Each VM slot (1.5 per online CPU) has a fixed interface name, address and MAC, so starting or stopping a Sandbox changes no rule, and a node restart loads the same tables again while running Sandboxes keep their connections.

**The tables stay when the node stops.** A VM outlives its node's restarts and has to stay confined in between. To remove them after you take a server out of service, see [Remove a node's network](#remove-a-nodes-network).

An `isolated` Sandbox is not in the tables at all: its VM has no network interface.

Before a VM gets a slot's interface, the node deletes the connection tracking entries of the slot's address and checks that none is left; the Start fails otherwise. So whoever the last Sandbox in that slot talked to cannot reach the next one. On a VM's interface the host answers ARP only for that interface's own address (`arp_ignore=1`).

## When the node cannot keep the network

`network_fault` in `GET /v1/nodes` and cluster status says what is wrong, and the node's log has `Sandbox network fault:` with the same text. It starts with one of two things.

- **`Sandbox interfaces are down: <reason>`.** The node cannot enforce what confines its Sandboxes: the main table, the connection limits, or the [sweep of closed connections](#connection-limits). It takes the interface of every running VM down, which needs no nftables, and tries again every second. Sandboxes then have no network at all; Executions and SSH keep working. When it works again the interfaces come back up and `network_fault` is `null`. While the node loads the connection limits again, the reason is `the connection limits are being loaded again`.
- **`Sandbox interfaces are up, but: <reason>`.** The tables are in place, so the interfaces stay up, but something a Sandbox's network needs failed: an interface that would not come up (`cannot set Sandbox interfaces up: otap171: ...`), forwarding that could not be turned on, the host firewall's allowance (`allow Sandbox traffic through the host firewall (iptables, ufw): ...`; Sandboxes on a host with UFW or Docker may have no internet access until it works), a routing rule that could not be added, or a route that takes a Sandbox's traffic elsewhere (`Sandboxes cannot reach the internet: replies to 10.200.2.170 are routed to tailscale0, not otap170`). The node tries again at its next check, within 10 seconds, and the fault goes when that check passes.

While a server has a network fault, Control places a Sandbox with a network there only when you name that server or no other server can take it.

Every command the node runs for the network (`nft`, `ip`, `conntrack`, `iptables`, `ufw`) has 10 seconds. One that does not finish is killed and counts as failed, with the fault of the step it belongs to. While a call hangs the node checks nothing else, so a table lost in that time stays lost until the call's 10 seconds are over.

## Look at it

```
nft list table inet ortam_170
nft list table arp ortam_170
nft list table inet ortam_170_caps
```

| Part | What it does |
|---|---|
| `set taps` | The node's interface names, one per slot (`otap170` to `otap229` for 60 slots from 170). |
| `set slots` | For each interface, the one address and MAC its VM may send from. |
| `set blocked` | The address ranges no Sandbox reaches, and what this server reaches without a gateway, in every routing table: the IPv4 gateway of each route, also one reached through an `onlink` route outside the server's networks, and the destination of each route of scope `link` without a gateway. Routes of scope global without a gateway, such as tailscaled's, and a default route without a gateway are left out. |
| `set cluster` | The cluster's own endpoints, as address and port: Control's internal listener at the address in the node's `--control-url`, and the `rpc_addr` of every server, enrolled or with an open join token, which Control sends in every heartbeat answer. A name is resolved by the node when the list changes and every few minutes; the set keeps every address a listed name had, also when it stops resolving. A node that restarts keeps the set it finds in the kernel until a lookup has answered every endpoint, Control's own included. A node starts no Sandbox with a network before it has had Control's first answer and looked up what it names: a Start waits up to 15 seconds for that, and is then refused with `503` (`cluster_endpoints_not_known`) and `Retry-After`. |
| `set guests`, `set homes` | Each slot's Sandbox address, and that address with the slot's interface. |
| `chain from_guest` (prerouting, priority `-450`) | Every packet a VM sends: dropped if it is IPv6, if its source is not the VM's own address and MAC, if it is an IP fragment, if it is for one of the server's own addresses, or if it is for a blocked range. It runs before the kernel reassembles fragments, before connection tracking and before Docker's port publishing. The kernel keeps fragments for reassembly in one pool for the whole server (`net.ipv4.ipfrag_high_thresh`, 4 MiB by default), so fragments from one Sandbox could fill it and stop reassembly for the server and every other Sandbox. |
| `chain guest_input` (input, priority `-10`) | Drops whatever a VM sent that still ends up addressed to the host, for example through a `REDIRECT` or `DNAT` rule of the host's own. |
| `chain guest_forward` (forward, priority `-10`) | While `ip_forward` is `0`, drops what arrives on the egress interface for anyone but a Sandbox. Drops VM traffic that would leave through any interface but the egress one, checks the blocked ranges again after any `DNAT` rule of the host's own, drops TCP to the cluster's endpoints, drops what a VM sends that connection tracking finds `invalid` (a TCP reset of no connection, for example) or does not track, drops an ICMP error a VM sends about a connection that is not its own, and drops a packet for a Sandbox address that would leave through an interface that is not a Sandbox's. |
| `chain to_guest` (postrouting) | Drops a packet for a Sandbox's address that would leave through any interface but that Sandbox's own, also one the server itself sends. Lets only replies reach a VM, so `ping` to a Sandbox from the host does not work. |
| `chain guest_nat` (postrouting, `srcnat`) | Sends what a VM sent out with the server's address. NAT applies to tracked connections only, so `guest_forward` drops what is not tracked: it would leave with the Sandbox's private address. An ICMP error is NATed as part of the connection it names, so one about another Sandbox's or the server's connection is dropped there too. |
| `chain guest_egress` (postrouting, `srcnat + 10`) | Drops a packet that would still leave the egress interface from a Sandbox address after NAT: one of a connection that began while the table was missing. |
| `arp` table, `chain from_guest` (input) | Drops ARP from a VM that names another sender address or MAC than its own. |
| table `inet ortam_170_caps` | The [connection limits](#connection-limits): two rules per VM interface. |

A connection tracking helper for Sandbox traffic (an nftables `ct helper` or iptables `CT --helper` rule of the host's own) is not supported: a connection a helper expects is let in from outside, or out, without counting against the [connection limits](#connection-limits).

A Sandbox cannot send IPv4 fragments: keep datagrams within the 1500-byte MTU, or a smaller path MTU the Sandbox has learned (Path MTU Discovery works). Without the rule, 6200 first fragments from one Sandbox filled the pool in 0.2 s, and the server's own fragmented replies went unanswered until those fragments timed out after 30 s ([before](../evidence/guest-net-before-9314d4a-bm-c.json), [after](../evidence/guest-net-after-fa9cf14-bm-c.json)).

Each `drop` rule of `inet ortam_<base>` and `arp ortam_<base>` has a packet counter and a comment saying what it blocks. A counter that grows says where to look, not who is at fault: besides a Sandbox trying something that is not allowed, ordinary traffic reaches some rules too, such as a late packet of a connection the host no longer tracks, or a Sandbox's traffic that a NAT rule of the host's own sends to the host. `guest_egress`'s counter grows when something else deleted or changed the node's table while Sandboxes ran. The counters start from zero when the node loads the table.

## Connection limits

The host tracks every connection of every Sandbox in one table of `nf_conntrack_max` entries (262144 by default). A Sandbox that filled it would stop new connections for everyone on the server, so each Sandbox gets a share it cannot exceed.

**The share.** All of a node's Sandboxes together get half of the table. One Sandbox's share is `S = nf_conntrack_max / 2 / slots`, at most 4096, where `slots` is the node's VM slots (1.5 per hardware thread). A node whose share would be less than 64 refuses to start, and takes its Sandboxes' interfaces down if the table shrinks that far while it runs. With the default table, `S` is 4096 up to 21 threads, 1820 on 48 and 910 on 96.

**Two limits and a sweep.** The limit on open connections does not count a TCP connection once it is closed (`TIME_WAIT`, `CLOSE`), but its entry stays in the table for its timeout, 120 seconds by the kernel's default. A Sandbox that opens and closes connections in a loop could fill the table that way. So the node:

- limits open connections to `C = S / 2`;
- sweeps: every 10 seconds, on a thread of its own, it deletes the closed TCP connections of all Sandboxes (`conntrack -D -s 10.200.0.0/16 -p tcp --state TIME_WAIT`, and the same for `CLOSE`). A sweep has 10 seconds, so a closed connection is at most `T = 20` seconds old;
- limits new connections to `R = (S - C - B) / T` per second, with a burst of `B = S / 8`.

The most entries one Sandbox holds is then `C + B + 20 R`, which is never more than `S`, whatever the Sandbox sends, as long as the node runs and its sweep works.

| `nf_conntrack_max`, slots | Share `S` | Open `C` | Burst `B` | New per second `R` | Most entries |
|---|---|---|---|---|---|
| 262144, 60 slots (40 threads) | 2184 | 1092 | 273 | 40 | 2165 |
| 262144, 144 slots (96 threads) | 910 | 455 | 113 | 17 | 908 |
| 65536, 60 slots | 546 | 273 | 68 | 10 | 541 |
| 491520 or more, 60 slots; or 262144, 32 slots or fewer | 4096 | 2048 | 512 | 76 | 4080 |

In the caps table that is two rules per interface, for the packet that starts a connection:

```
iifname "otap170" limit rate over 40/second burst 273 packets counter drop
iifname "otap170" ct count over 1092 counter drop
```

A Sandbox that hits a limit sees new connections time out; the ones it has keep working. The two counters show which limit dropped packets. To give Sandboxes more, raise `nf_conntrack_max`.

What to know:

- **If the sweep fails** (`conntrack` does not answer, or the sweep does not finish within its 10 seconds), nothing bounds the closed connections, so the node takes the interfaces down and sets `network_fault`. They come back up at the first check after a sweep that worked.
- **While the node is not running, nothing sweeps.** The two rules stay in force, but closed connections then stay for their timeout. The node sweeps when it starts, before it sets any interface up.
- **Replacing the caps table ends the open connections of that node's Sandboxes, once.** A table that is loaded counts from nothing, so a Sandbox at its limit would get a second allowance. When the table is missing or its text changed (it was deleted, `nf_conntrack_max` changed, or the node was upgraded to other limits), the node takes the VM interfaces down, deletes the connection tracking entries of its Sandbox addresses, loads the table, checks it, and brings the interfaces up. Programs in the Sandboxes see their connections reset. A node restart alone does not replace the table.
- A UDP flow that never gets an answer counts as new with every packet, so it is limited to `R` packets per second. A flow that gets answers is not limited.
- Half-closed connections (`FIN_WAIT`, `CLOSE_WAIT`, `LAST_ACK`) count as open: they are inside `C`, and the sweep leaves them alone.

## Host firewall

The host forwards Sandbox traffic, so a host firewall whose forward policy is `drop` drops it unless told otherwise. The node tells the two common ones itself, each in the place they keep for the administrator's rules:

- **UFW, when active:** `ufw route allow in on otap+ out on <egress>`. This is a normal UFW rule: `ufw status` shows it and it survives reboots.
- **Docker, when its `DOCKER-USER` chain exists:** two rules at the top of `DOCKER-USER`, one accepting `otap+` to the egress interface, one accepting replies back. Docker empties this chain on reboot; the node puts the rules back.

Both allow only traffic between a Sandbox interface and the egress interface, which the node's table has already filtered. Docker's own containers are not affected. A running node never removes the allowances; [`ortam-node network remove`](#remove-a-nodes-network) does, with the last node on the host. To remove them by hand:

```
ufw route delete allow in on otap+ out on <egress>
iptables -D DOCKER-USER -i otap+ -o <egress> -j ACCEPT
iptables -D DOCKER-USER -i <egress> -o otap+ -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
```

The node finds Docker's and UFW's chains by name (`nft -j list chains ip`) and checks for its rules there with `iptables -C`. It adds the `DOCKER-USER` rules with `iptables -I`, and UFW's with the `ufw route allow` command above. With the legacy `iptables` backend it does not see those chains.

**Another firewall** (your own nftables forward chain with policy `drop`, `firewalld`): allow forwarding from interfaces named `otap*` to the egress interface, and replies back. The node does not do this for you, and these setups are not tested.

## Other network software on the server

Software that adds its own firewall rules or routing tables, such as a VPN client, can run next to the node. The node reads only its own rules and the names of Docker's and UFW's chains, so other programs' rules cannot make its checks fail. Its routing rules come before other software's tables, and its table drops a packet for a Sandbox address that would leave through any interface but that Sandbox's own, so replies to Sandboxes never reach the VPN.

The node reports in `network_fault` a route that sends a Sandbox's replies or traffic elsewhere, for example a VPN exit node or a rule of other software ahead of the node's at priority `500`. It does not change other software's routes. Its check asks the kernel's routing tables, so it does not see a rule that matches on a packet mark, or another program's forward chain that drops.

A reboot clears the node's routing rules, and so does a restart of `systemd-networkd`, which removes rules it did not make. The node adds them again at its next check, within 10 seconds, and logs it. In between, with a VPN route over the Sandbox addresses, replies to Sandboxes are dropped.

These were tested with tailscaled in its nftables mode, accepting a peer's `10.0.0.0/8` route ([`exp20` before the fix](../evidence/exp20-host-coexistence-before-d9c0794.json), [after](../evidence/exp20-host-coexistence-after-0ec019b.json)).

A gateway, or a route of scope `link` without a gateway, that overlaps the node's Sandbox addresses makes the node refuse to start, as any host network there does. A route of scope global without a gateway, such as tailscaled's, does not.

## Ports to open

The node's table opens and closes no port of the host. Inbound access to the Ortam services is your firewall's job; the ports are listed in [Expose Control on the network](expose-control.md#the-ports). With UFW on a server that runs everything:

```
ufw allow 22/tcp      # your own SSH
ufw allow 8443/tcp    # ortam-control API, if users reach it directly
ufw allow 2222/tcp    # ortam-ssh
ufw allow from <control address> to any port 9101 proto tcp   # node RPC, Control only
ufw allow from <server addresses> to any port 8081 proto tcp  # Control internal, servers only
```

Nothing has to be opened for the Sandboxes themselves: nothing connects to them from outside.

Outbound, Sandboxes need the host to reach the internet on whatever they use, and UDP and TCP port 53 to `1.1.1.1` and `8.8.8.8`, the resolvers every Sandbox is given.

## Addresses, and two nodes on one host

Every Sandbox address comes from `10.200.0.0/16`: slot `n` uses the four addresses from `10.200.0.0 + 4n`: the host side has `10.200.0.0 + 4n + 1`, and the VM `+ 2`. A slot also fixes the interface name `otap<n>` and the VM's vsock CID (`200 + n`). A node owns its slots from `--tap-base-idx` on; the default `170` with 60 slots gives `10.200.2.168` to `10.200.3.151`.

- Servers share nothing here: every server can use the default.
- The node refuses to start if a network of the host overlaps its addresses. Then choose another base, up to `16384` less the node's slots. Create the users of its slots with `sudo deploy/host-prepare.sh --vm-slots <base>-<last slot>`, and give that `--vm-slots` to every later run of the script. Then add `--tap-base-idx <base>` to `ORTAM_NODE_ARGS` in `/etc/ortam/node.env` and restart `ortam-node`.
- Keep a node's `--tap-base-idx` while it has running VMs. A node refuses to start when one of its running VMs uses a slot outside its base.
- Two nodes on one host (a test setup) need bases at least one node's slots apart, each with the users of its slots. Each gets its own tables, and each gives its Sandboxes half of the host's connection table. A node refuses to start while another node on the host holds overlapping slots (lock files in `/run/ortam/slots`), or when a VM it does not know has one of its slots' interfaces open.
- After moving a node to a `--tap-base-idx` whose slots overlap its old ones, remove the tables of the old base with `ortam-node network remove --tap-base-idx <old base>` once none of its VMs runs. The node refuses to start while that table is there.

## Remove a node's network

```
ortam-node network remove --tap-base-idx 170
```

Run it on the server after the node and its Sandboxes' VMs are stopped. It refuses while a node with that base runs or a VM still holds one of the base's interfaces. It prints what it did, and running it again after a failure is safe.

- If another node on the host uses the same egress interface, it leaves that interface's forwarding and the allowances alone.
- If it is the last node on its egress interface, it first sets forwarding on that interface back to the value the first node found (unless `ip_forward` is `1`), removes the UFW rule and the two `DOCKER-USER` rules, and removes the record in `/run/ortam/network`.
- In both cases it then deletes the connections the host still tracks for the base's addresses and the node's routing rules, and last the tables, the main one at the very end.

The record is in `/run` on purpose: after a reboot the kernel's own setting is back and there is nothing to restore.

## Check that it works

From a Sandbox (`ortam exec` or SSH):

```
curl -sS -o /dev/null -w '%{http_code}\n' https://example.com/    # 200
nc -z -w3 <server public address> 22; echo $?                      # 1
nc -z -w3 169.254.169.254 80; echo $?                              # 1
```

On the server, the node's log has `Sandbox network is set up` at start, and a warning whenever it had to load a table again.
