# ADR 0003: Client delivery on a read-only `erofs` `virtio-blk` disk, and credentials in a guest tmpfs

- **Status:** Accepted. The reserved names are now those of [ADR 0023](0023-base-image-contract.md): the disk `ortam-tools`, at `/run/ortam-tools`.
- **Evidence rating:** Plausible. Proven in `exp5` and `exp11d`: API keys, live rotation, withdrawal, and a 12 GiB raw disk scan with no leak. Assumed until `qualify-client.py` runs in KVM: OAuth subscription sign-in, renewal, and Codex lock contention.
- **Date:** 2026-11-30
- **Evidence:** [`../evidence/exp5-erofs-creds.json`](../evidence/exp5-erofs-creds.json), [`../evidence/exp11-rigor-audit.json`](../evidence/exp11-rigor-audit.json) (`11d`)

## Decision

1. Deliver the Claude Code and Codex binaries (the vendor's latest, or the version the operator pinned) in one read-only `erofs` image that the host builds (`mkfs.erofs -zlz4hc`, root dir `0755`). Attach it as `/dev/vdc` (`readonly=on`, mounted at `/run/ortam-clients`). This avoids a `virtiofsd` daemon per VM.
2. Deliver short-lived access tokens and API keys over `vsock` into dedicated guest `tmpfs` mounts (`/run/ortam/claude`, `/run/ortam/codex`). Port the lock and store logic of an earlier Ortam codebase (`src/runtime/credentials/linux/store/{claude,codex,prepare}.rs`) directly into `ortam-guest`.

## Measured evidence and audit note

- `exp5` packed Claude `2.1.332` and Codex `0.172.0` into a single `524.7 MB` `erofs` image, mounted read-only (`RO_ENFORCED`). It verified a live `v1 → v2` API-key rotation and a recursive tmpfs withdrawal. A byte scan of the 12 GiB raw host disk found `0` leaked token bytes (`positive_control: 1`).
- **Audit correction.** In `exp5`, Codex failed with `stream disconnected` because the mock did not speak SSE, and a loose `all_passed` check hid the failure. `exp11d` fixed the mock to send proper Responses SSE (`event: response.completed`). It proved that the real Codex `0.172.0` exits `0` and returns `SPIKE_CODEX_OK` with both the `v1` key and the rotated `v2` key.

## Falsification trigger and cheapest test

- **Falsifier:** Claude or Codex with a real OAuth subscription writes a token fragment to `~/.claude` or `~/.codex` on ext4, or the Codex `auth.lock` deadlocks renewal.
- **Test (<1h):** Port `deploy/qualify-client.py` from an earlier Ortam codebase (loopback OAuth renewal, `auth.lock` contention, `strace`, and a raw LV scan) and run it against `ortam-bm`.
