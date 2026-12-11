# ADR 0020: Who runs as what on a server — jailed VMs, capped VMs, an unprivileged SSH endpoint

- **Status:** Accepted. Built; the rules are pure functions under unit tests (`crates/node/src/jail.rs`, `crates/proto/src/local.rs`), mutation-checked. **Run on bare metal:** `spike/exp14_vertical_slice_2node.py` gate `14M` at `631dde3` ([receipt](../evidence/exp14-631dde3-lab2.json)).
- **Date:** 2026-12-02
- **Builds on:** [ADR 0006](0006-unprivileged-ch-jail-and-ufw-coexistence.md) decision 1 (the unprivileged VM process, proven in a spike), [ADR 0005](0005-dual-mode-control-node-seam-and-oom-invariants.md) (KSM off), [ADR 0014](0014-security-gate.md) (the two local sockets, secret files).

## Context

Until now every process of a server ran as root. Cloud Hypervisor was started by `systemd-run` with no user, no namespace and no limit, so a guest that broke out of its VM was root on the host. `ortam-ssh`, the one process that faces the internet, was root too and could open every Sandbox's socket. The contract promises "hard per-Sandbox vCPU ceilings" and fair shares; nothing enforced them. The architecture document said KSM is checked at startup; nothing checked it.

The first release ships with the layout below, so that the installer and the two-server qualification are tested on it.

## Decision

Three kinds of process, three levels:

| Process | Runs as | Can reach |
|---|---|---|
| `ortam-node` | root | everything it manages: volumes, interfaces, firewall, VM units |
| each Sandbox VM (Cloud Hypervisor) | a user of its own, no capability, jailed | `/dev/kvm`, its own disk, its run directory, one network interface that was handed to it |
| `ortam-ssh` | `ortam-ssh`, no capability | its listen port, its host key and certificate, the node's socket |
| `ortam-control` | `ortam-control`, no capability | the network and its three secret files |

### 1. Each VM runs in a systemd unit that is its jail

The node starts one transient unit per VM, as before, and now gives it the properties below (`jail::VmUnit::properties`, golden file `crates/node/tests/golden/vm-unit-small.properties`). systemd sets all of it up before Cloud Hypervisor runs; the node has no jail code of its own.

**Who the process is.** `User=<70000 + slot>`, `Group=kvm`, `NoNewPrivileges=yes`, empty `CapabilityBoundingSet=` and `AmbientCapabilities=`, `UMask=0077`. A slot is the VM's place on the host (interface `otap<slot>`, its address, its vsock CID), so two VMs that run at the same time never share a user, also with several nodes on one host. A slot's user is reused by the slot's next VM. systemd starts nothing as a user the host does not know, so `deploy/host-prepare.sh` creates `ortam-vm<slot>` for the node's slots (1.5 users per online CPU for a node; like the build users of Nix). The uids are above the ranges Ubuntu assigns to people and services and below the subordinate ranges `useradd` gives out from 100000 (`UID_MAX 60000`, `SUB_UID_MIN 100000` on the lab host).

**What it sees.** `TemporaryFileSystem=/:ro /run:ro` gives it an empty read-only root. Into it come, read-only, the Cloud Hypervisor binary, the kernel image and the modules image (`BindReadOnlyPaths=`), and writable, its run directory (`BindPaths=`). `PrivateDevices=yes` gives it a `/dev` with the pseudo-devices only, to which `/dev/kvm` and its own disk are added; `DevicePolicy=closed` with two `DeviceAllow=` lines makes the kernel refuse every other device even if a node for it appeared; `/dev/shm` and `/dev/mqueue` are made inaccessible. So the process can write to its run directory and to nothing else. Besides what was named, the jail holds a `/proc` with the unit's own processes and a read-only `/sys`; no file of the node or of another Sandbox has a name inside it.

**The run directory is bounded.** It is the one place the process can write, so it must not be a way to fill the server. All run directories (`<state dir>/runs`) are on a tmpfs of the node's own, sized for its slots (64 KiB and 16 files per slot, and 1 MiB and 1024 files more), with a quota per user: 16 files and 64 KiB (`usrquota_inode_hardlimit`, `usrquota_block_hardlimit`; tmpfs quotas need kernel 6.6). A VM's user can fill its own allowance and nothing of another VM's or of the node's. The node mounts it at startup in the host's mount namespace, where systemd binds each run directory into its unit, and keeps it across restarts, grown when it is too small for its slots and what earlier VMs left on it. Right before a VM starts, the node removes every run directory its user still owns (an earlier VM of the slot left it) and makes a new one.

**No network.** `PrivateNetwork=yes`: the process is in a network namespace of its own that holds a loopback interface and nothing else, and `RestrictAddressFamilies=AF_UNIX` lets it create no IP socket at all. It cannot reach a port of the host, nor the host's abstract Unix sockets (on lab-2: `multipathd` and `iscsid`). `PrivateIPC=yes` does the same for System V IPC.

**What else it may not do.** `RestrictNamespaces=yes`, `ProtectProc=invisible`, `ProcSubset=pid`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectKernelLogs=yes`, `ProtectControlGroups=yes`, `ProtectClock=yes`, `ProtectHostname=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`, `RestrictRealtime=yes`, `RestrictSUIDSGID=yes`, `KeyringMode=private`, `SystemCallArchitectures=native`, `LimitCORE=0` (a crashed VM process leaves no copy of the guest's memory on the host), and a system call filter (`@system-service @sandbox` without `@privileged @resources`) underneath the narrower per-thread filters Cloud Hypervisor installs itself (`--seccomp true`).

**The disk.** A VM's disk is a logical volume; its device node belongs to root. Right before the unit starts, the node makes the VM's user the owner of that one node and takes back every other device the user still owns (`jail::VmUnit::hand_over`). When a VM is gone, the node takes its user's devices back (`free_slot`). Measured on the lab host: the owner of a device-mapper node stays through `lvextend`, a snapshot of the volume and `lvrename` (quarantine), and is reset only when the volume is deactivated. That is why the node takes ownership back itself and does not wait for udev.

**The network device.** The node creates the slot's TAP interface as root, as before. Cloud Hypervisor can no longer open it: it has no capability and is in another network namespace. So the node starts Cloud Hypervisor with nothing but its API socket, creates the VM over that socket (`vm.create`), opens the TAP interface itself and sends the open descriptor over the socket with `vm.add-net`, and then boots the VM (`vm.boot`). After that the process holds exactly one interface. A Sandbox created `isolated` gets none, as before.

**The sockets.** Cloud Hypervisor creates its API socket and the vsock socket in the run directory, which is its user's, mode `0700`. The node reaches them as root. A VM's user could replace a socket in its directory with a link to another VM's socket and so have the node send one Sandbox's command to another. So the node checks, on every connection, that the VM's own user listens on the other end (`SO_PEERCRED`, `local::connect`) and talks to nobody else.

**What does not change.** A VM unit is not part of the node's unit: it survives a node restart, and the node takes it up again from its records. Pause and resume for snapshots, autosave, stop, kill, quarantine, eviction, disk rate limits and the fail-closed interface handling work as before; `exp14` runs all of them on jailed VMs.

### 2. The same unit caps the VM

| Property | Value | Meaning |
|---|---|---|
| `MemoryMax=` | guest RAM + 128 MiB + RAM/64 | A hard limit. What a VM's unit uses beyond the guest's RAM is measured below: 9 to 26 MiB, growing with the RAM. |
| `MemorySwapMax=` | `0` | Guest memory is never swapped. |
| `OOMPolicy=` | `kill` | If the kernel has to kill in this unit, it ends the whole unit and nothing outside it. |
| `CPUQuota=` | vCPUs × 100% | The hard ceiling the contract promises: the VM, with all of Cloud Hypervisor's own threads, never gets more CPU time than its vCPUs. |
| `CPUWeight=` | vCPUs × 100 | The fair share under contention, in proportion to vCPUs. |
| `TasksMax=` | 1024 | A VM under disk load has about 80 threads, most of them the kernel's I/O workers for Cloud Hypervisor. |

All VM units are in `ortam-vm.slice`. Weights count among siblings, so a VM's weight is its share among the VMs. The slice as a whole has the default weight, the same as `system.slice`: when a server is out of CPU, the Sandboxes together and the server's own services (the node, Control, PostgreSQL) get half each, and no load in the Sandboxes can starve what runs them. An operator can cap the slice (`deploy/systemd/ortam-vm.slice`).

A guest cannot push its unit over `MemoryMax`: its RAM is fixed and the rest is small. The limit is there for a Cloud Hypervisor that leaks or is made to allocate by a guest that has broken into it; then the kernel kills that VM alone.

### 3. The node refuses to run without what the jail rests on

At startup `ortam-node` refuses, with a message that says what to do:

- while KSM is on (`/sys/kernel/mm/ksm/run` is not `0`): merged pages let one Sandbox learn about another's memory;
- while `/dev/kvm` is not `root:kvm 0660`: either no VM could open it or others could;
- when a slot of the node has no user on the host;
- when a process already runs as the user of a slot in which the node knows no VM. That is a VM of another node on the same slots (another `--state-dir`); a VM started there would share its user. The node also still refuses when such a VM holds the slot's interface, which it now reads from `/proc/<pid>/fdinfo` itself: `ip tuntap show` no longer names the holder once the node process that opened the interface is gone (measured: the descriptor's path then reads `/net/tun`);
- when `--state-dir`, `--kernel-dir`, `--ch-bin` or the volume group's device path would not read as one path in a unit's settings (a space, a colon, `%`).

### 4. `ortam-ssh` is unprivileged and reaches a guest only through the node

`ortam-ssh` runs as the user `ortam-ssh` with the hardening of `deploy/systemd/ortam-ssh.service`. It can read its host key (its own file, mode `0400`) and the certificate the node writes next to it, and nothing else of Ortam: not the node's identity, not a Sandbox disk, not a VM's sockets.

How it gets into a Sandbox was the open question. Three ways were considered:

| Way | SSH data passes through | What a taken-over `ortam-ssh` can reach |
|---|---|---|
| The node relays every byte | the node's event loop | the Sandboxes it is allowed into |
| The vsock sockets are opened to the group `ortam-ssh` | nothing | every Sandbox on the server, at any time: the socket leads to the guest agent, which also starts commands |
| **The node hands over one open connection per login** | nothing | the Sandbox of a login Control allowed, one connection each |

The third is built. `ortam-ssh` asks the node whether a key may connect, after it has checked the client's signature. The node asks Control under its own certificate, as before. If Control allows the key, the node itself connects to that Sandbox's guest agent and sends the open connection back with the answer, as a file descriptor over the Unix socket. `ortam-ssh` cannot open such a connection itself, and the node never sees the session's bytes. Control's answer names the socket of the activation it allowed the login into; the node hands over a connection only when that is the VM it runs for the Sandbox.

A login to a Stopped Sandbox starts it, and Control answers when the Start is done. `ortam-ssh` and the node wait for that answer as long as a Start's caller does (4,200 s, [ADR 0027](0027-size-and-disk.md)) and a little more, and the node gives the question up when `ortam-ssh` goes away; before, the wait ended after 10 s and a cold start (13 s measured) failed the login. The login deadline of a connection (30 s) does not run while the node is asked. Nothing is sent to the client during the wait: `russh` gives no way to, and OpenSSH has no timer of its own there, so a network path that drops a TCP connection idle for minutes can still cut such a login.

The node's socket for `ortam-ssh` carries one request per connection as a line of JSON (`local::NodeRequest`); `ortam-ssh`'s socket for the node stays HTTP. The node's socket file is `root:ortam-ssh 0660`. Beyond the file modes, each side asks the kernel who is on the other end of every connection (`local::Peers`): the node answers only `ortam-ssh` and root, `ortam-ssh` listens only to the node's user and takes an answer only from a socket the node's user listens on.

### 5. Units and users an installation uses

`deploy/systemd/` has `ortam-node.service`, `ortam-ssh.service`, `ortam-control.service` and `ortam-vm.slice`. `deploy/host-prepare.sh` creates the users (`ortam-ssh`, `ortam-control` with `--control`, `ortam-vm<slot>`), puts `/dev/kvm` right, and creates `/run/ortam` (root, the node's socket), `/run/ortam-ssh` (`ortam-ssh`'s own socket), `/var/lib/ortam` (root alone) and `/var/lib/ortam-ssh` (`root:ortam-ssh 0750`: host key and certificate). The harness starts the node and `ortam-ssh` in transient units that take their settings from these unit files (`spike/lab_units.py`), so a run tests the files an installation uses.

## What is not confined, and why

- **`ortam-node` is root with every capability.** It creates volumes and interfaces, loads firewall rules, changes device owners and asks systemd for units. Its unit takes away what it has no use for (`ProtectSystem=full` except LVM's and UFW's directories, `ProtectHome`, `NoNewPrivileges`, and others), which is hardening, not a boundary: whoever takes over the node has the server and every Sandbox on it.
- **The KVM interface itself.** A VM process must use `/dev/kvm`; a kernel bug reachable through KVM ioctls is outside what any of this confines.
- **The host kernel is the guest kernel** (ADR 0001), read-only inside the jail. A Sandbox can read the kernel image it runs anyway.
- **A VM's user owns its run directory.** It can put anything there, within its quota. The node treats the directory as untrusted: it only connects to the two sockets and checks who listens.
- **The node does not check who listens on `ortam-ssh`'s socket.** The socket is in a directory only `ortam-ssh` can write to. A taken-over `ortam-ssh` could put a link to another Unix socket there, and the node would send its two fixed requests (`POST /revoke`, `GET /active`) to it.
- **The CPU ceiling counts the host's work for the guest.** Disk, network and vsock threads of Cloud Hypervisor are inside the VM's quota. A guest that uses all its vCPUs and does heavy I/O at once is held back (measured below).
- **VM users share the group `kvm`.** The group owns `/dev/kvm` and nothing else; files a VM creates are closed to the group (`UMask=0077`).
- **`ortam-ssh` holds every open SSH session.** Whoever takes it over can read and write the sessions that are open and open new ones as any key Control allows (it need not prove the key). It cannot get into a Sandbox no key is allowed into, cannot reach a guest except through the node, and cannot touch the node's files, the disks or Control's secrets.
- **The harness still starts `ortam-control` as root.** Its unit file is checked on its own in gate `14M` (a second Control as `ortam-control` with the unit's settings, on a database of its own).
- **A base image build undid `/dev/kvm`; it no longer does.** `images/build-base.sh` installed packages in a root that had the host's `/dev`; one of them gave `/dev/kvm` to that root's group id for `kvm`, which is another group on the host (on the lab hosts: `input`), and the node then refused to start. The build now has a `/dev` of its own.

## What was tried and not built

- **Starting Cloud Hypervisor with `--net tap=<name>` on an interface owned by the VM's user.** It needs `/dev/net/tun` in the jail and the host's network namespace, which leaves the host's ports and abstract sockets reachable. Handing over a descriptor allows `PrivateNetwork=yes`.
- **Passing the TAP descriptor on the command line (`--net fd=`), as in the spike of ADR 0006.** A systemd service does not inherit descriptors from the process that asks for it. The alternatives were a scope unit, which has resource limits but none of the sandboxing above, or a helper inside the jail that receives the descriptor and executes Cloud Hypervisor. The API socket does the same with no helper: `vm.add-net` takes a descriptor.
- **`DynamicUser=yes`.** The node must know the uid before the unit starts, to hand over the disk.
- **A numeric `User=` without an entry in the user database.** systemd 255 refuses it (`217/USER`).
- **ACLs or `udevadm settle` for the disk.** Not needed: LVM's own commands wait for udev (`activation/udev_sync=1`), and the owner of a device node stays until the volume is deactivated.
- **Run directories on the state filesystem.** The first version had them there; a VM's user could have filled it. A mount per VM would bound each as well and costs a mount and an unmount per start; one tmpfs with a quota per user does it with one mount per node.

## Measured

On lab-2 (AMD EPYC 7232P 8C/16T, 125 GiB RAM, Ubuntu 24.04, kernel `6.8.0-146`, systemd 255, Cloud Hypervisor v55.0). "Before" is `572244b`, with VMs and `ortam-ssh` as root, measured on the same server with the same commands; "after" is this change.

Receipt: [`exp14-631dde3-lab2.json`](../evidence/exp14-631dde3-lab2.json), gate `14m_host_privileges`; all 13 gates of that run passed with every VM jailed.

**Start time.** The same five warm starts of a `small` Sandbox (the time of the API call), and the node's own boot time from gate `14K`:

| | Before (root, no jail) | After (jailed) |
|---|---|---|
| Warm start, five in a row | 1761, 1767, 1615, 1675, 1637 ms (median 1675) | 1752, 1730, 2511, 1666, 1807 ms (median 1752) |
| Node's boot time, cold start / warm start (`14K`) | 1708 / 1616 ms | 1671 / 1805 ms |

The jail costs a start about 77 ms at the median (5%): systemd sets up the namespaces, and the VM is created with three requests over the API socket instead of the command line.

**Memory.** Each guest held nearly all its RAM (a process that filled what was available, then page cache). "Beyond" is what the unit used that is not guest RAM:

| Size | Guest RAM | Unit used | Beyond guest RAM | `MemoryMax` | Threads |
|---|---|---|---|---|---|
| `small` | 2048 MiB | 2017.2 MiB | 9.2 MiB (8.2 MiB of it kernel memory) | 2208 MiB | 77 |
| `medium` | 4096 MiB | 4037.1 MiB | 15.1 MiB (13.7 MiB of it kernel memory) | 4288 MiB | 80 |
| `large` | 8192 MiB | 8127.5 MiB | 25.5 MiB (23.7 MiB of it kernel memory) | 8448 MiB | 80 |

Nearly all of "beyond" is kernel memory charged to the unit, which grows with the guest's RAM. The allowance (128 MiB plus a sixty-fourth of the RAM) is several times that at every size. A unit put over its limit from outside (`MemoryMax=1G` on a 4 GiB VM that held 3.5 GiB) was killed by the kernel; its two neighbours went on, and its Sandbox became `Lost`.

**CPU.**

| | Measured |
|---|---|
| 4 vCPUs, 8 busy loops in the guest, quota 400% | 397.9% of one CPU |
| The same VM with its quota lowered to 100% | 100.0% |
| All VMs held to two CPUs: weight 400 against weight 200, both busy | 133.2% and 66.0% (two to one) |

**SSH throughput.** `scp` of 1 GiB through `ortam-ssh` into and out of a `small` Sandbox, three rounds:

| | Before (root) | After (unprivileged, jailed VM) |
|---|---|---|
| Upload | 50.3, 62.0, 62.0 MiB/s | 57.4, 63.8, 58.7 MiB/s |
| Download | 284.0, 301.0, 303.3 MiB/s | 212.6, 251.4, 247.9 MiB/s |
| Download with the VM's CPU ceiling lifted | | 285.4, 275.8 MiB/s |

Uploads are unchanged. Downloads are about a fifth slower. Most of that is the CPU ceiling, not the privilege change: during a download a 2-vCPU guest and Cloud Hypervisor's disk and vsock threads together want more than two CPUs, and the unit was held back for about a second of each four-second download (846, 930, 1016 ms). With the ceiling lifted the download is within a tenth of before.

**Posture.** Gate `14M` runs one list of probes in a unit with a running VM's own settings, as the VM's user without the jail, and as root. In the jail only the VM's own disk and run directory can be used; the VM's user alone already cannot read another Sandbox's disk, the node's identity or state, or the master key; as root every probe succeeds. The same for `ortam-ssh` in its unit and as its bare user. The receipt has every answer.

## Falsification trigger and cheapest test

- **Falsifier:** a property of the VM unit is missing on a host (another systemd version ignores it), or a probe in gate `14M` that must fail succeeds.
- **Test (about 10 minutes):** `spike/exp14_vertical_slice_2node.py --only-14m` on the host. It looks at the running VM processes, runs every probe inside a unit with the VM's own settings, as the VM's user without them, and as root (where each must succeed, so no probe passes for a wrong reason).
