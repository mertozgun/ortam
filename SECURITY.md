# Security

## Report a vulnerability

Report it in private. Do not open a public issue or pull request for it.

Use GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Only the maintainers can see the report.

Say what you found, how to reproduce it, and which commit you tested.

## Which versions get fixes

Fixes go to `main` and into the next release.

## What Ortam defends against

The trust model is in [docs/architecture.md](docs/architecture.md#trust-model): code inside a Sandbox, root included, is treated as hostile to the host, to other Sandboxes and to Control. Who runs as what on a server, and what is deliberately not confined, is in [ADR 0020](docs/decisions/0020-host-privilege-model.md): each virtual machine runs jailed as a user of its own, and `ortam-node` runs as root. `ortam-resume` ([ADR 0025](docs/decisions/0025-local-disks-and-captures.md)) and the backup job (`ortam-backup@.service`) run as root too. The open risks are in the [Qualification Ledger](docs/architecture.md#qualification-ledger).
