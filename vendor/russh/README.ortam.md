# Ortam russh patches

This directory contains the published russh 0.65.1 crate and its original archive. `PROVENANCE.json` records the crates.io archive checksum, the patches in the order they apply and the source files they modify. The original Apache-2.0 license declaration and source headers remain unchanged. `receive-credit.patch`, `preauth-kex.patch`, `cert-probe.patch`, `credit-wakeup.patch` and `slow-reply.patch`, applied in that order, contain every upstream source change.

Run `python3 vendor/russh/verify.py` to verify the archive checksum, apply the patches in order to the original archive, and compare every vendored file. External crate documentation, comments, fixtures and license declarations are preserved as published. The product's SSH server is `crates/ssh`; this directory is a pinned dependency, used through `[patch.crates-io]` in the workspace `Cargo.toml`. The patches were written for an earlier Ortam codebase and came here with the crate.

## Channel flow (`receive-credit.patch`)

The earlier codebase reproduced a duplex stall with an ordinary SSH command that writes 8 MiB before reading 8 MiB of stdin. Both an awaited Handler input queue and split Channel pumps stalled for 30 seconds. Russh replenished receive credit before the application consumed data, so a bounded input queue could block the single packet loop while that loop was needed for output. The patched path completed the same workload in 4.53 seconds in the first local component run.

`server::Config::automatic_window_adjustment` defaults to true, preserving upstream receive-credit behavior. With it disabled, a channel the client opens starts with no credit and received bytes debit the advertised window without automatic renewal. `Handle::channel_consumed` returns credit after application consumption. Returned credit is capped at the configured window; data exceeding remaining credit is rejected. This patch leaves encryption, authentication and key exchange code unchanged.

`crates/ssh` turns automatic window adjustment off (`automatic_window_adjustment: false`), gives each channel a 1 MiB window (`CHANNEL_WINDOW_BYTES`), and calls `channel_consumed` to return credit for input the guest has taken.

Normal channel completion also needs a real peer acknowledgement before disconnecting the SSH connection. Linux OpenSSH 9.2 received Exit 7 and channel Close, then returned 255 when Disconnect arrived in the same read; removing only that success Disconnect returned 7. The server now recognizes a close acknowledgement when its existing ChannelRef remains but the encrypted channel record has already been removed by local Close. Unknown and unconfirmed IDs remain ignored, duplicate acknowledgements find no record, and closing an unconfirmed server-open channel is rejected before either record is removed. No additional channel map, identifier set or configuration mode is introduced.

The integration test written with this patch (`tests/ssh_credit.rs`) stayed in the earlier codebase. In this repository `crates/ssh/tests/openssh_e2e.rs` runs a real OpenSSH client against `ortam-ssh` with manual credit. Targeted vendor unit tests cover unknown and unconfirmed Close, record cleanup and once-only notification. Published upstream comments and licenses remain intact; `receive-credit.patch` includes these acknowledgement changes.

## Key exchanges before authentication (`preauth-kex.patch`)

Adds `server::Config::max_kex_before_auth`, a bound on key exchanges before authentication. Past the bound the connection ends with `Error::TooManyKeyExchanges`. The initial exchange counts, so `Some(2)` allows one re-exchange. The default, `None`, sets no bound. `ortam-ssh` sets `Some(2)`.

The count is kept in `Session::begin_rekey`, which starts every server exchange. An exchange counts only before keys exist or while the connection waits for authentication; once authentication succeeds, exchanges never count.

Unit tests in `server::session::preauth_kex_tests` cover the bound, a re-exchange after authentication, and `None`.

## Certificate probes (`cert-probe.patch`)

Changes when an offered OpenSSH certificate is checked during publickey authentication: its CA signature is verified for a signed request, before the user's signature. A request without a signature is answered from the certificate's key, as a plain key is. The validity-period check runs for both.

Tests are in `server::encrypted::tests` (names starting `cert_probe_`).

## Credit wake-up and delivery (`credit-wakeup.patch`)

Two changes to the code `receive-credit.patch` relies on, made in a review round of this repository (commit `88603d2`).

`ChannelWriteHalf::reserve_writable_chunk` waits for send window while it holds the window lock. It now registers for the notification (`Notified::enable`) before it releases the lock, so the check of the window and the registration happen under one lock.

`Handle::channel_consumed` sends its message through the session's unbounded priority queue instead of the bounded one, so returning credit never waits behind queued output.

## A reply that takes long (`slow-reply.patch`)

The session loop awaits the handler's answer to a packet before it polls its timers again. A login to a Stopped Sandbox is answered when the Sandbox has started, which can take an hour ([ADR 0027](../../docs/decisions/0027-size-and-disk.md)); by then the inactivity timer had run out, and the flush right after the answer failed with it. The timer is now set again, from the end of that answer, before that flush whenever the client sent something in the turn. So `inactivity_timeout` bounds only the time the client itself is silent or does not read, and `ortam-ssh` keeps it at 6 minutes however long a login waits.

`crates/ssh/tests/login_wait.rs` logs in with an answer that comes after the inactivity timeout.
