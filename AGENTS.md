# Notes for coding agents

This file is for the coding agent of a contributor. People read [CONTRIBUTING.md](CONTRIBUTING.md); its rules apply to you too.

## What this repository is

Ortam runs Sandboxes, each a Cloud Hypervisor virtual machine, on bare-metal servers that one organization operates ([README](README.md)). It is a Rust workspace (`crates/`) with a PostgreSQL schema (`migrations/`), the image builds (`images/`), the install scripts (`deploy/`), bare-metal test scripts (`spike/`) and the documentation (`docs/`). v0.1.0 is released, and upgrades go forward ([upgrade](docs/operations/upgrade.md)).

## Build and test

```console
$ cargo build --workspace
$ cargo test --workspace
$ python3 vendor/russh/verify.py
$ python3 .github/scripts/check-links.py
$ python3 -m unittest discover -s images
$ python3 -m unittest discover -s deploy
$ python3 -m unittest discover -s qualification
$ python3 -m unittest discover -s spike -p 'test_*.py'
$ python3 -m unittest discover -s .github/publish
$ .github/publish/export.sh --check
```

The tests need PostgreSQL's server programs, the OpenSSH client, and `zstd` for the tests in `.github/publish`, but no root and no KVM. `crates/control/tests` start their own PostgreSQL server. [CONTRIBUTING.md](CONTRIBUTING.md#build-and-test) lists what CI runs besides these (clippy with Rust 1.89, shellcheck, `cargo audit`, the static guest, the marker object). The tree is not formatted with `rustfmt`; do not reformat code you do not change.

## Rules that are easy to break

[CONTRIBUTING.md](CONTRIBUTING.md#rules-that-are-easy-to-break) has the full list. These are the ones agents break most:

- **No secret in a command-line option, an environment variable, a log line or a receipt.** Programs read secrets from files.
- **No private details.** No real address, host name, lab machine name, bucket, account, e-mail address or home directory path. Write `ortam.example.com`, `<server address>`, `node-1`. `check-private-details.py` refuses public IPv4 and IPv6 addresses, the names of the lab machines, test buckets and hosting projects, macOS home directories, e-mail addresses outside a short allowed list, and the name of the private predecessor repository. It reads only tracked files, so `git add` a new file before you run it. `export.sh --check` runs the same check on a commit (the last one by default) as it would be published, and also refuses every value that `.github/publish/labels.tsv` lists where that file exists.
- **Migrations.** A file listed in `migrations/RELEASED` is released and never edited; CI refuses a change to it. A change to the schema is a new file in `migrations/`.
- **`vendor/russh`.** A change to an upstream file under `vendor/russh` needs a patch file listed in `vendor/russh/PROVENANCE.json`; `verify.py` checks it.
- **Receipts.** Never move, rename, edit or delete a file in `docs/evidence/`. Add new ones.
- **"Proven" needs a receipt.** The documentation says "proven" only for what a committed receipt shows; otherwise it says "built and tested", "not run" or "not built".
- **One place per fact.** Write a fact on its page (below) and link to it from the others.
- **Upgrades go forward, and nothing else is kept.** A release upgrades an install of the one before it: keep that working (what a release stored, such as the database, is carried forward; Control serves its protocol and the one before). Do not add code that keeps an old behaviour, a flag, or a format working beyond that, and do not describe older behaviour in the documentation.

## Where each fact goes

| Fact | Page |
|---|---|
| What Ortam is, who it is for, what you need, the quick start | [README.md](README.md) |
| Promises to users and operators, Sandbox states and what each accepts, limits and defaults | [docs/contract.md](docs/contract.md) |
| Request and response fields | [docs/openapi.json](docs/openapi.json), generated (a test checks it); the contract names a field only where a promise needs it |
| CLI commands and flags | [docs/cli.md](docs/cli.md) |
| How Ortam is built: trust model, programs, Control, node, guest, storage, `ortam-resume`, network, SSH | [docs/architecture.md](docs/architecture.md) |
| What a bare-metal run has shown, per area, with receipts; open risks | [Qualification Ledger](docs/architecture.md#qualification-ledger) |
| Why a design was chosen | `docs/decisions/NNNN-*.md` ([index](docs/decisions/README.md)) |
| Install steps, bucket policy, ports | [docs/operations/install.md](docs/operations/install.md) |
| Server hardware and OS requirements | [docs/operations/host-requirements.md](docs/operations/host-requirements.md) |
| What each `ortam-doctor` check means and how to fix it | [docs/operations/doctor.md](docs/operations/doctor.md) |
| Capacity for operators: room, eviction, wiping, CPU, idle stop, disk limits | [docs/operations/capacity.md](docs/operations/capacity.md) (the contract states the promise) |
| Health, cluster status fields, what to alert on | [docs/operations/monitoring.md](docs/operations/monitoring.md) |
| Upgrade, disaster recovery, adding or rebooting a server, layouts, exposing Control, networking, base images and kernels | their page in [docs/operations/](docs/operations/) |
| The receipts index | [docs/evidence/README.md](docs/evidence/README.md) |
| What a release must pass | [docs/release-checklist.md](docs/release-checklist.md) |
| Which receipts show that a release passed its bare-metal items | `docs/releases/<tag>.md`, from [the checklist](docs/release-checklist.md#bare-metal) |

## Bare-metal tests

`cargo test` runs nothing that needs a real server. The scripts in [`spike/`](spike/README.md) do: they run as root on a lab server prepared with `deploy/host-prepare.sh --lab`, start real virtual machines, create LVM volumes and change the firewall. Never run them on a machine you care about. Each run writes a JSON receipt; commit it under `docs/evidence/` with the commit in its name.

## Commit messages

A type, an optional scope, then one sentence that says what is true after the commit, for example `fix(control): the idempotency cleanup checks running attempts under the row lock`. Sign off every commit (`git commit -s`). [CONTRIBUTING.md](CONTRIBUTING.md#commit-messages) lists the types.
