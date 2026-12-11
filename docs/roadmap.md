# Roadmap

This page lists what may come after this release, and what is not planned. It has no dates, and scope and order can change. What this release does is in the [contract](contract.md), and what a release must pass before it is tagged is in the [release checklist](release-checklist.md).

## Planned for the next release

- **A save that waits for a save lane does not fail with the saves that hold the lanes.** Today it fails with them ([ADR 0027](decisions/0027-size-and-disk.md#what-is-given-up)); it will wait 30 seconds longer than they do, which gives a holder whose uploads stalled time to let go of its lane.
- **Disks up to 200 GiB,** once a save and a cold Start of one are measured end to end within their hour.

## Later

These make a self-hosted install more useful. The first two come first; the rest follow what users ask for. To ask for one, open an issue.

1. **Private addresses and DNS.** A Sandbox reaches chosen private networks, such as an internal Git server or registry, and uses chosen resolvers. Without it some organizations cannot use Ortam at all.
2. **Agent credentials.** Ortam holds a coding agent's sign-in or API key, delivers it into a Sandbox's memory at Start, renews it, and withdraws it. In this release a login done inside a Sandbox is saved with its disk and copied into every Snapshot of it.

Then, in no fixed order:

- **Reaching a port in a Sandbox** without typing an `ssh -L` command: an `ortam forward` command first.
- **Execution output in object storage,** so that output survives a move, an eviction and the loss of a server.
- **SSH through any server,** so that a login need not reach the server that runs the Sandbox.
- **Monitoring endpoints** for the signals that cluster status shows.
- **Master Key rotation,** and a key service to hold the Master Key.
- **A standby database,** so that a database failure loses nothing and stops no Sandbox.
- **Automatic confirmation that a failed server is off,** for example through its management interface.
- **Certificate authority rotation.**
- **Disks above 200 GiB,** once saves and Starts of them are measured within their hour; size and disk changes while the Sandbox runs; sizes that the operator defines.
- **A console and user accounts,** with OIDC sign-in, beside API keys.
- **More platforms:** other Linux distributions for the server, IPv6 for Sandboxes, air-gapped installs.
- **A Sandbox that joins the user's own VPN,** such as a Tailscale network, if users ask for it.

## Running Ortam for someone else

This release assumes that the operator and the users belong to one organization. An operator who runs an install for another organization, one install per customer, also needs the following. None of it exists.

- **An egress policy:** bandwidth limits, blocked ports, and records that attribute outbound traffic to a Sandbox.
- **A record of operator access** to a customer's Sandboxes and data.
- **A stated time after which deleted data is gone.**

## Not planned

- **A mode without object storage.** A Sandbox must survive the loss of its server, and that needs a copy elsewhere.
- **Containers instead of virtual machines.** Sandboxes run untrusted code as root, and a shared kernel is not enough isolation for that.
- **Several customers on one install.** An install is meant for one organization's own use. More organizations can be added, and the API keeps their keys and Sandboxes apart, but sign-up, billing, quotas and usage records per organization are not being built, nor a decision on CPU side channels between organizations on one server.
- **Telemetry sent to the authors.** Ortam's programs connect only to each other, to PostgreSQL and to the object storage ([architecture](architecture.md#telemetry)).

## Helping

Read [CONTRIBUTING.md](../CONTRIBUTING.md) and open an issue before you start. Useful now: the `exp14` gates that have not run on an Intel server ([supported platform](contract.md#supported-platform)), the storage probe against another object store, an install from the documentation by someone who did not write it, and the VS Code desktop app over Remote-SSH.
