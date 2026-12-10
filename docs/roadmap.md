# Roadmap

This page lists what may come after the first release, and what is not planned. It has no dates, and scope and order can change. What the first release does is in the [contract](contract.md), and what it must pass before it is tagged is in the [release checklist](release-checklist.md).

## After the first release

Planned for the next release:

- **Starts bounded by restore progress** instead of by time ([ADR 0027](decisions/0027-size-and-disk.md)), so that a cold Start of a large disk answers when its disk is restored.
- **A clean stop of the VMs when the host shuts down,** with a guest shutdown and a final report to Control. Today `ortam-node` does not handle the shutdown, and the VMs run in units of their own, so a planned reboot leaves the Sandboxes as a power cut would ([After a reboot](operations/install.md#after-a-reboot)).
- **Tests that leave the host as it was.** Tests that start the real `ortam-guest` with `--unix-socket` (two in `crates/node/src/exec.rs`, and those in `crates/ssh/tests/openssh_e2e.rs` and `crates/control/tests/cli/ssh.rs`) make it create its cgroups under `/sys/fs/cgroup` and change `cgroup.subtree_control` there when they run as root: the host's.
- **14F's stop-during-autosave check:** make the upload long enough that the Stop always meets it. At `9314d4a` the Stop once found no upload to cancel, and the check failed.
- **SSH kernel buffers bounded per connection without a speed cap,** for example by clamping a connection's TCP window only while `ortam-ssh` is not reading it ([capacity](operations/capacity.md#the-ssh-service)).
- **A per-source or per-connection cap on borrowed input window,** so one client can't hold the SSH service's input pool ([capacity](operations/capacity.md#the-ssh-service)).
- **`cluster_endpoints_not_known` in the API reference:** its description also covers the wait for the first lookup of the listed endpoints, as the [contract](contract.md) says (`crates/control/src/sandboxes.rs`, `executions.rs`).

These make a self-hosted install more useful. The first two come first; the rest follow what users ask for. To ask for one, open an issue.

1. **Private addresses and DNS.** A Sandbox reaches chosen private networks, such as an internal Git server or registry, and uses chosen resolvers. Without it some organizations cannot use Ortam at all.
2. **Agent credentials.** Ortam holds a coding agent's sign-in or API key, delivers it into a Sandbox's memory at Start, renews it, and withdraws it. In the first release a login done inside a Sandbox is saved with its disk and copied into every Snapshot of it.

Then, in no fixed order:

- **Reaching a port in a Sandbox** without typing an `ssh -L` command: an `ortam forward` command first.
- **Execution output in object storage,** so that output survives a move, an eviction and the loss of a server.
- **SSH through any server,** so that a login need not reach the server that runs the Sandbox.
- **Monitoring endpoints** for the signals that cluster status shows.
- **Master Key rotation,** and a key service to hold the Master Key.
- **A standby database,** so that a database failure loses nothing and stops no Sandbox.
- **Automatic confirmation that a failed server is off,** for example through its management interface.
- **Certificate authority rotation.**
- **Larger disks,** once saves and Starts are bounded by their progress instead of by time; size and disk changes while the Sandbox runs; sizes that the operator defines.
- **A console and user accounts,** with OIDC sign-in, beside API keys.
- **More platforms:** Intel CPUs, other Linux distributions for the server, IPv6 for Sandboxes, air-gapped installs.
- **A Sandbox that joins the user's own VPN,** such as a Tailscale network, if users ask for it.

## Running Ortam for someone else

The first release assumes that the operator and the users belong to one organization. An operator who runs an install for another organization, one install per customer, also needs the following. None of it exists.

- **An egress policy:** bandwidth limits, blocked ports, and records that attribute outbound traffic to a Sandbox.
- **A record of operator access** to a customer's Sandboxes and data.
- **A stated time after which deleted data is gone.**

## Not planned

- **A mode without object storage.** A Sandbox must survive the loss of its server, and that needs a copy elsewhere.
- **Containers instead of virtual machines.** Sandboxes run untrusted code as root, and a shared kernel is not enough isolation for that.
- **Several customers on one install.** An install is meant for one organization's own use. More organizations can be added, and the API keeps their keys and Sandboxes apart, but sign-up, billing, quotas and usage records per organization are not being built, nor a decision on CPU side channels between organizations on one server.
- **Telemetry sent to the authors.** Ortam's programs connect only to each other, to PostgreSQL and to the object storage ([architecture](architecture.md#telemetry)).

## Helping

Read [CONTRIBUTING.md](../CONTRIBUTING.md) and open an issue before you start. Useful now: the gates on an Intel server, the storage probe against another object store, an install from the documentation by someone who did not write it, and the VS Code desktop app over Remote-SSH.
