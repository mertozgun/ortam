# Contributing

Open an issue before you start on a change.

Contributions are accepted under the [GNU Affero General Public License, version 3 only](LICENSE), except changes to `crates/capture/bpf/mark.bpf.c`, which are accepted under its own license, MIT or GPL-2.0-only ([`LICENSE-MIT`](crates/capture/bpf/LICENSE-MIT)). Sign off every commit (`git commit -s`): the `Signed-off-by` line states that you have the right to submit the change, as described in the [Developer Certificate of Origin](https://developercertificate.org/). There is no contributor agreement to sign.

## Build and test

You need Rust 1.89 or newer, the PostgreSQL server programs (`initdb`, `postgres`, `pg_ctl`), the OpenSSH client, and `zstd` for the tests of the publication scripts. The tests start their own PostgreSQL server; you do not have to set one up.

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

`export.sh --check` checks the last commit, not the files you have not committed.

Tests that start a program of another package (`ortam-guest`, `ortam`) have Cargo build it as `cargo build --workspace` does, so an old build is never tested. After that command the first of these tests has nothing left to compile. A test finds such a program with `ortam_testkit::program`, not by a path below `target/`: where Cargo keeps its output differs between versions.

CI runs these commands on Linux with stable Rust ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)). The publication tests and the private-details check run in [`.github/workflows/private-details.yml`](.github/workflows/private-details.yml) on every push to any branch, where `check-commits.sh` runs `export.sh --check` on each new commit. CI also runs:

- `cargo clippy` with Rust 1.89. Warnings fail it, except in `ortam-control`, `ortam-node`, `ortam-storage` and `ortam-guest`, which still have some.
- `shellcheck` on the shell scripts.
- `cargo audit`, also every day on `main` ([`.github/workflows/audit.yml`](.github/workflows/audit.yml)). GitHub turns a scheduled workflow off in a public repository after 60 days without activity; `gh workflow enable audit.yml` turns it on again. An advisory that cannot be fixed is listed in [`.github/audit-ignore`](.github/audit-ignore) with its reason.
- The static `ortam-guest`: `cargo test -p ortam-guest --target x86_64-unknown-linux-musl`.
- One test of `ortam-storage` that needs a loop device, as root.
- The check that `crates/capture/bpf/mark.bpf.o` is what its source compiles to.

`crates/capture/bpf/mark.bpf.o` is checked in. After a change of `mark.bpf.c`, build it again with `crates/capture/bpf/build.sh crates/capture/bpf/mark.bpf.o` (clang and llvm 18.1.3, Ubuntu's `1:18.1.3-1ubuntu1`). CI runs `crates/capture/bpf/build.sh` without an argument, which compiles it and fails unless the result is byte for byte the checked-in object.

The tests of `ortam-capture` that need a kernel run as root on a Linux host with lvm2 and mdadm: `sudo cargo test -p ortam-capture --test real -- --ignored --test-threads=1`. They work in a volume group of their own on loop devices they make, and they remove what they made and nothing else.

The tree is not formatted with `rustfmt`, and CI does not check formatting. Do not reformat files you are not changing.

## What a change needs

A change is tested where it runs. Logic in `ortam-control` is tested against a real PostgreSQL server with fake nodes (`crates/control/tests`). Anything that touches virtual machines, LVM, the firewall or object storage also needs a run of the bare-metal scripts ([`spike/README.md`](spike/README.md)). Commit the run's receipt under [`docs/evidence/`](docs/evidence/README.md), with the commit in its name.

The documentation says "proven" only for what a receipt shows, and says "not built" or "not run" for the rest. If your change makes such a statement wrong, correct it in the same change: in the [Qualification Ledger](docs/architecture.md#qualification-ledger), the [contract](docs/contract.md) or the [decision index](docs/decisions/README.md). [AGENTS.md](AGENTS.md#where-each-fact-goes) says which page holds which fact.

A change is reviewed in two passes: one reviewer who has not seen earlier findings, and one who checks that earlier fixes still hold. A decision that changes the design gets a record in [`docs/decisions/`](docs/decisions/README.md) with the evidence for it.

## Rules that are easy to break

- No secret goes into a command-line option, an environment variable, a log line or a receipt.
- No address of a real server, name of a lab machine, test bucket or hosting account, e-mail address, private repository name or home directory path goes into the tree. `.github/publish/export.sh --check` checks the committed tree as it would be published, with `.github/scripts/check-private-details.py`. In documentation, write `ortam.example.com`, `<server address>` or `node-1`.
- Do not edit a migration after it is released. `migrations/RELEASED` lists the released files, and CI refuses changes to them. A change to the schema is a new file in `migrations/`.
- Do not change an upstream file under `vendor/russh` without a patch file. `verify.py` compares the directory with the upstream archive plus the patches listed in `PROVENANCE.json`.
- Do not move or rename files in `docs/evidence/`. Add new receipts; keep old ones.
- Write each fact in one place and link to it from the others.
- v0.1.0 is released, and upgrades go forward ([upgrade](docs/operations/upgrade.md)): a release upgrades an install of the one before it, and Control serves its protocol and the one before. A change keeps that upgrade working: what a release stored, such as the database, is carried forward by the next one. Beyond that, do not add code that keeps an old behaviour working, and do not describe older behaviour in the documentation.

## Commit messages

Start with a type, then one sentence that says what is true after the commit:

```
feat(node): Sandbox networking fails closed, caps connections, and does not make the host a router
fix(control): the idempotency cleanup checks running attempts under the row lock
docs(evidence): exp14 gates 14A-14L at 9dc8c72 on lab-2
```

The types in use are `feat`, `fix`, `docs`, `test`, `refactor` and `chore`, and `spike` and `evidence` for the bare-metal scripts and their receipts. The scope in parentheses is optional and names a crate or an area.
