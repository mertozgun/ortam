# Ortam

Ortam runs Sandboxes: Linux development environments for coding agents and for people. Each Sandbox is a Cloud Hypervisor virtual machine on a bare-metal server you operate. A Sandbox keeps its disk when it stops, can be snapshotted while it runs, and is saved encrypted to object storage, so it survives the loss of its server.

Ortam is for an organization that wants to run Sandboxes on its own servers, for its own use. One install runs on one or more servers. You can add more organizations to it (`ortam-control create-organization`); each has its own keys and Sandboxes, and the API keeps them apart. Ortam has no billing, no resource quotas per organization and no isolation between organizations beyond that. You reach it through the `ortam` CLI, the `/v1` API and SSH.

## What you need

- One or more servers with Ubuntu 24.04 on x86-64 and KVM. Each needs a disk or a partition that only Ortam uses ([host requirements](docs/operations/host-requirements.md)).
- Two S3-compatible buckets outside the servers: one for the Sandboxes' data, one for the database backups.
- An Ubuntu 24.04 x86-64 machine (one of the servers is fine) with `git`, `rustup`, `build-essential` and `pkg-config` to build the release.

Control, the part that serves the API, can run on one of the servers or on a machine of its own. [Layouts](docs/operations/layouts.md) compares the choices.

## Quick start

[Install](docs/operations/install.md) has every step, the bucket policy and the ports. In short:

```console
$ git clone --branch v0.1.2 https://github.com/mertozgun/ortam ortam && cd ortam   # on the build machine
$ deploy/build-release.sh                                  # copy the tarball it makes to each machine
$ tar -xzf ortam-<commit>-x86_64-linux.tar.gz && cd ortam-<commit>-x86_64-linux   # on each machine; run the rest from here
$ sudo deploy/host-prepare.sh --pool-device /dev/nvme1n1   # on each server that runs Sandboxes
$ sudo deploy/setup.sh control --address ortam.example.com \
    --s3-endpoint https://<endpoint> --s3-region <region> \
    --s3-bucket <bucket> --backup-bucket <backup bucket> \
    --s3-credentials-file s3.credentials                       # on the Control machine
$ (umask 077; sudo -u ortam-control ortam-control node-token node-1 \
    --rpc-addr <server's IPv4 address>:9101 --ssh-addr <server address>:2222 > join.token)  # on the Control machine, once per server
$ sudo deploy/setup.sh node --control <Control's IPv4 address> --token-file join.token  # on that server
```

If `deploy/artifacts/url` names no address, add `--artifacts-url <URL>` or `--build-images` to the Control setup. Control's setup finishes only after the first database backup works and you have pasted back your copies of the Master Key and the backup passphrase. Then, on your computer, with the `ortam` CLI on your `PATH` (`bin/ortam` in the release, or `target/release/ortam` from `cargo build --release -p ortam-cli`):

```console
$ scp <control>:/etc/ortam/api-ca.crt ortam-api-ca.crt
$ ssh <control> sudo cat /etc/ortam/operator.key | ortam login --url https://ortam.example.com:8443 --ca-cert ortam-api-ca.crt
$ ortam create dev
$ ortam exec dev -- uname -a                                # exits with the command's exit code
$ ortam ssh dev
```

[CLI](docs/cli.md) lists every command. To check a machine at any time, run `sudo ortam-doctor` ([doctor](docs/operations/doctor.md)).

## Status

Ortam is released; v0.1.0 was the first release. You build a release from source at its tag ([install](docs/operations/install.md#1-build-a-release-once)). Upgrades go forward: a release upgrades an install of the one before it, and an upgrade is not undone ([upgrade](docs/operations/upgrade.md)). The [release qualification](docs/qualification.md) has run: installs on fresh servers, a second server joining, an upgrade, a reboot, a server cut off from Control, disaster recovery onto a new machine, and VS Code's server in a Sandbox over an SSH tunnel. What each area has shown on bare metal, with its receipts, and which risks are open, is in the [Qualification Ledger](docs/architecture.md#qualification-ledger). The [release checklist](docs/release-checklist.md) lists what a release must pass, and the [contract](docs/contract.md#not-in-this-release) lists what this release does not do.

## Parts

| Program | Crate | Runs | Does |
|---|---|---|---|
| `ortam-control` | `crates/control` | once per install, with PostgreSQL | The `/v1` API, scheduling, the signed links to object storage, the cluster CA |
| `ortam-node` | `crates/node` | on every server | Starts and stops the virtual machines, keeps each Sandbox disk in a volume of its own, saves and restores disks, runs the Sandbox network |
| `ortam-resume` | `crates/capture` | on every server, one per volume group (`ortam-resume@<group>`) | Lets a disk's writes go on when the node dies or hangs while a save holds the disk |
| `ortam-ssh` | `crates/ssh` | on every server | The SSH server that users connect to; passes each channel into the virtual machine |
| `ortam-guest` | `crates/guest` | inside each virtual machine | Runs commands and SSH channels for the node |
| `ortam` | `crates/cli` | on your computer | The command-line client of `/v1` |

[Architecture](docs/architecture.md) explains how the parts work together.

## Build and test

You need:

- Rust 1.89 or newer (`rust-version` in [`Cargo.toml`](Cargo.toml)).
- The PostgreSQL server programs (`initdb`, `postgres`, `pg_ctl`). The tests in `crates/control/tests` start their own server.
- The OpenSSH client (`ssh`, `sftp`, `ssh-keygen`).

```console
$ cargo build --workspace
$ cargo test --workspace
```

These tests need no root and no KVM. [CONTRIBUTING.md](CONTRIBUTING.md) lists the other checks that CI runs. The tests that need a real server (virtual machines, LVM, `nftables`, object storage) are the scripts in [`spike/`](spike/README.md).

## Repository map

| Path | Contents |
|---|---|
| `crates/control`, `node`, `ssh`, `guest`, `cli` | The programs above |
| `crates/capture` | The kernel program that marks written blocks, the cut of a save, and `ortam-resume` ([ADR 0025](docs/decisions/0025-local-disks-and-captures.md)) |
| `crates/proto` | Types and rules that the programs share |
| `crates/pki` | Certificates and the mutual-TLS transport between Control and nodes |
| `crates/seal` | Authenticated encryption of saved data |
| `crates/storage` | The stored format of disks, the S3 client and link signer, base image archives |
| `crates/testkit` | Code that the tests of several crates share |
| `migrations/` | The PostgreSQL schema |
| `images/` | The base image and kernel builds ([images/README.md](images/README.md)) |
| `deploy/` | `build-release.sh`, `host-prepare.sh`, `setup.sh`, `doctor.sh`, the systemd units and the pgBackRest files they install |
| `vendor/russh/` | The SSH library, with four patches ([README.ortam.md](vendor/russh/README.ortam.md)) |
| `spike/` | The bare-metal test scripts and the early experiments |
| `docs/` | Contract, architecture, decisions, operations, evidence |

## Documentation

- [Product contract](docs/contract.md): what this release promises, its limits and defaults.
- [CLI](docs/cli.md) and the [OpenAPI document](docs/openapi.json).
- [Architecture](docs/architecture.md): how Ortam is built, and the Qualification Ledger.
- [Decision records](docs/decisions/README.md): why each design was chosen.
- Operations: [install](docs/operations/install.md), [host requirements](docs/operations/host-requirements.md), [layouts](docs/operations/layouts.md), [doctor](docs/operations/doctor.md), [monitoring](docs/operations/monitoring.md), [capacity](docs/operations/capacity.md), [upgrade](docs/operations/upgrade.md), [disaster recovery](docs/operations/disaster-recovery.md), [add a server](docs/operations/add-a-server.md), [reboot a server](docs/operations/reboot-a-server.md), [networking](docs/operations/networking.md), [expose Control](docs/operations/expose-control.md), [base images and kernels](docs/operations/platform-artifacts.md).
- [Evidence](docs/evidence/README.md): the receipts of the bare-metal runs.
- [Release checklist](docs/release-checklist.md) and [roadmap](docs/roadmap.md).
- [Contributing](CONTRIBUTING.md), [notes for coding agents](AGENTS.md) and [security reports](SECURITY.md).

## License

GNU Affero General Public License, version 3 only (AGPL-3.0-only); see [LICENSE](LICENSE) and [NOTICE](NOTICE). If you run a modified Ortam for others over a network, the license asks you to offer them its source. Two parts carry their own licenses: `vendor/russh` is a patched copy of russh under Apache-2.0 (patches recorded in `vendor/russh/PROVENANCE.json`), and the kernel program `crates/capture/bpf/mark.bpf.c` is under MIT or GPL-2.0-only.
