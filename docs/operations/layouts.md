# Layouts

An Ortam install has four parts:

| Part | What it is | Where it runs |
|---|---|---|
| Control | `ortam-control` and its PostgreSQL database | one machine |
| Node | `ortam-node` (with the `ortam-guest` it delivers to every virtual machine), `ortam-resume@<group>` and `ortam-ssh`; runs the virtual machines | every server that hosts Sandboxes |
| Object storage | S3-compatible; holds the saves, the base images, the kernels and the database backups | outside the servers it protects |
| Client | the `ortam` CLI, or any caller of the API | the user's machine |

One rule holds in every layout: **the object storage is not on a server it protects.** A server that held both its Sandboxes and their saves would lose both together. Ortam does not check this; the operator does. The Master Key copy and the backup repository passphrase are also kept off the servers ([disaster recovery](disaster-recovery.md)).

The first release supports three layouts.

| | 1. One server | 2. Several servers | 3. Control on its own machine |
|---|---|---|---|
| Machines | One server runs Control, the database, a node and SSH | Each server runs a node and SSH; one of them also runs Control and the database | A machine for Control and the database; every server is a node |
| For | Starting out; a team with one server | More capacity; Sandboxes can move when a server fails | Keeping Control apart from the workloads |
| Control machine needs | KVM (it is a node too) | KVM (it is a node too) | No KVM; a small machine is enough |
| Bare-metal run | The `exp14` and `exp16` runs. v0.1.2: install ([`qual-a-layout1`](../evidence/qual-a-layout1-633b850-1.json), at v0.1.1; [`qual-a-fresh-fixed`](../evidence/qual-a-fresh-fixed-633b850-1.json)), and the install of the published release ([`qual-post-publish-v0.1.2`](../evidence/qual-post-publish-v0.1.2-51bc19d-1.json)). v0.1.1: install ([`qual-a-layout1`](../evidence/qual-a-layout1-f3aafe3-4.json), at v0.1.0; [`qual-a-fresh-fixed`](../evidence/qual-a-fresh-fixed-f3aafe3-4.json)). v0.1.0: install ([`qual-a-fresh-fixed`](../evidence/qual-a-fresh-fixed-273ffaf-1.json), [`qual-a-layout1`](../evidence/qual-a-layout1-273ffaf-1.json)) and VS Code ([`qual-e`](../evidence/qual-e-273ffaf-1.json)) | v0.1.2: a second server joining, at v0.1.1 ([`qual-b`](../evidence/qual-b-633b850-1.json)), and joining again ([`qual-b-fixed`](../evidence/qual-b-fixed-633b850-1.json)); upgrade from v0.1.1, and moves ([`qual-d`](../evidence/qual-d-633b850-1.json)); across machines ([`qual-n-fixed`](../evidence/qual-n-fixed-633b850-1.json), [`qual-x-fixed`](../evidence/qual-x-fixed-633b850-1.json)); VS Code ([`qual-e`](../evidence/qual-e-633b850-1.json)); a server cut off ([`qual-p`](../evidence/qual-p-633b850-1.json)); disaster recovery onto a new machine ([`qual-c`](../evidence/qual-c-633b850-1.json)). v0.1.1: a second server joining, at v0.1.0 ([`qual-b`](../evidence/qual-b-f3aafe3-4.json)), and joining again ([`qual-b-fixed`](../evidence/qual-b-fixed-f3aafe3-4.json)); upgrade from v0.1.0, and moves ([`qual-d`](../evidence/qual-d-f3aafe3-4.json)); across machines ([`qual-n-fixed`](../evidence/qual-n-fixed-f3aafe3-4.json), [`qual-x-fixed`](../evidence/qual-x-fixed-f3aafe3-4.json)); VS Code ([`qual-e`](../evidence/qual-e-f3aafe3-4.json)); a server cut off ([`qual-p`](../evidence/qual-p-f3aafe3-4.json)); disaster recovery onto a new machine ([`qual-c`](../evidence/qual-c-f3aafe3-4.json)). v0.1.0: a second server joining ([`qual-b`](../evidence/qual-b-273ffaf-1.json)); upgrade and moves ([`qual-d`](../evidence/qual-d-273ffaf-1.json), [`qual-d-final`](../evidence/qual-d-final-273ffaf-1.json)); across machines ([`qual-n`](../evidence/qual-n-273ffaf-1.json), [`qual-n-fixed`](../evidence/qual-n-fixed-273ffaf-1.json), [`qual-n-final`](../evidence/qual-n-final-273ffaf-1.json), [`qual-x`](../evidence/qual-x-273ffaf-1.json), [`qual-x-fixed`](../evidence/qual-x-fixed-273ffaf-1.json), [`qual-x-final`](../evidence/qual-x-final-273ffaf-1.json)); a server cut off ([`qual-p`](../evidence/qual-p-273ffaf-1.json), [`qual-p-final`](../evidence/qual-p-final-273ffaf-1.json)); disaster recovery onto a new machine ([`qual-c`](../evidence/qual-c-273ffaf-1.json)); a reboot of the server that runs only a node ([`qual-f-final3`](../evidence/qual-f-final3-273ffaf-1.json)) | v0.1.2: install ([`qual-a-layout3`](../evidence/qual-a-layout3-633b850-1.json)); across machines ([`qual-n-layout3`](../evidence/qual-n-layout3-633b850-1.json)); a server reboot and a hard reset ([`qual-f`](../evidence/qual-f-633b850-1.json), [`qual-f-reset`](../evidence/qual-f-reset-633b850-1.json)). v0.1.1: install ([`qual-a-layout3`](../evidence/qual-a-layout3-f3aafe3-4.json)); across machines ([`qual-n-layout3`](../evidence/qual-n-layout3-f3aafe3-4.json)); a server reboot ([`qual-f`](../evidence/qual-f-f3aafe3-4.json)). v0.1.0: install ([`qual-a-layout3`](../evidence/qual-a-layout3-273ffaf-1.json)); across machines, at `273ffaf` only, where Sandboxes reached Control's internal port ([`qual-n`](../evidence/qual-n-273ffaf-1.json)); a server reboot ([`qual-f`](../evidence/qual-f-273ffaf-1.json)) |

Layout 1 is the one the bare-metal harness runs use: `exp14` and `exp16` with two node processes on the one host, the other runs with one node. v0.1.2's [release qualification](../evidence/README.md#v012), at `633b850`, installed layout 1 of the released v0.1.1 on a reinstalled server by following [install](install.md), joined a second server to make layout 2, upgraded layout 2 to v0.1.2 and ran the checks across machines on it; it installed layout 1 of v0.1.2 on another server, and layout 3 of v0.1.2, whose server it probed, rebooted and reset. v0.1.1's [release qualification](../evidence/README.md#v011), at `f3aafe3`, did the same with v0.1.0 and v0.1.1, but did not reset layout 3's server; it rebooted it through systemd. Both ran layout 3 after C. v0.1.0's [release qualification](../evidence/README.md#v010) installed layouts 3 and 1 on reinstalled servers, and joined a second server to layout 1 to make layout 2, at `273ffaf`, and installed layout 1 again at `2ce1a60`; layout 2's upgrade and the checks after it ran at `7e029ca` and `2ce1a60`, so at v0.1.0 the fix of what Sandboxes reach was checked on layout 2 only. The `exp14` gates have not run on layouts 2 and 3.

## What a failure means

| What fails | Layout 1 | Layout 2 | Layout 3 |
|---|---|---|---|
| A server that only runs a node | n/a | Its running Sandboxes are `Lost` until the operator confirms the server is off; then they start on another server from their last save, with `--recover` | The same |
| The machine that runs Control | Everything is down. Rebuild the server, [restore the database](disaster-recovery.md), start Sandboxes from their last save | Sandboxes on the other servers keep running; nothing can be created, started or stopped until Control is restored. The restore then stops every VM: each Sandbox starts again from its last save, or from its disk if you promote it from quarantine | The same, and no Sandbox's disk is lost with the Control machine |
| The object storage | Running Sandboxes keep running; saves fail and are retried; a stopped Sandbox whose disk is no longer on a server cannot start | The same | The same |

A database restore loses the changes of the last seconds before the failure; the [contract](../contract.md#database-restore) says what a restore loses and keeps.

## Connections between the machines

| From | To | For |
|---|---|---|
| Users | Control, the `/v1` port (TLS) | The API |
| Users | Each server, the SSH port | SSH into a Sandbox on that server |
| Each node | Control, the internal port (mutual TLS) | Heartbeats and requests |
| Control | Each node, the node port (mutual TLS) | Starting and stopping Sandboxes |
| Each node and Control | The object storage (HTTPS) | Saves, base images, kernels, database backups |

[Expose Control on the network](expose-control.md) and [add a server](add-a-server.md) give the commands. [Networking](networking.md) covers what Sandboxes themselves can reach.

## Not supported in the first release

- **PostgreSQL on a different machine from Control,** or a managed PostgreSQL service. The backup and restore procedure assumes Control's own PostgreSQL.
- **Two Controls.** A second Control on the same database refuses to start.
- **A standby database.** See the [roadmap](../roadmap.md).
