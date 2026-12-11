# ADR 0014: Security gate: API keys, a cluster CA with mutual TLS, one identity per host

- **Status:** Accepted. Units 1–3 are built: API keys, bootstrap, organization scoping and the `mark-restored` review list for keys, organizations and nodes (unit 1); the cluster CA, node enrollment, mutual TLS in both directions with node identity from the certificate, `ortam-ssh` behind its node's Unix socket, and the shared token deleted (units 2–3). Unit 4 is built too: TLS on `/v1` with the rule that a listener beyond loopback needs it, every secret from a `0400` file, connection, deadline and body limits on every listener, throttled API-key and join attempts, and the unconditional loopback guards removed. Unit 5, the two-server qualification, runs in every release's [qualification](../qualification.md) (layouts 2 and 3). Refines ADR 0005 (mutual TLS between Control and nodes, always). The console (password, OIDC, invites) is deferred to its own program.
- **Date:** 2026-12-02

## Context

Control and nodes may listen only on loopback today, because (study of the code at `bdeee5a`):

- `/v1` has no authentication and no organization scoping; operator actions (fence-confirm, GC, quarantine promote/discard) sit on the same open router.
- One shared `x-ortam-internal` token travels over plain HTTP between Control, nodes and `ortam-ssh`.
- A node's identity is whatever its heartbeat body says, and the heartbeat upserts the node row, so any token holder can register as any node and redirect Control's RPCs.
- The schema carries five user and console tables no code uses.

## Decision

1. **`/v1` uses API keys only.** Format `ortam_<key id>_<32 random bytes, base64url>`; Control stores the SHA-256 of the token and looks it up on every request (no cache, so a revoked key fails on the next request). A key is either bound to exactly one organization or is a cluster-wide operator key. Operator routes need an operator key.
2. **Default deny, by construction.** The public router is built from one route table (method, path, access class) behind one auth layer; `/health` is the only exemption. Every object lookup goes through helpers that take the caller's organization; another organization's object answers 404. A test checks every row of the table: no key answers 401, another organization's object answers 404, and an organization key on an operator route answers 403.
3. **Bootstrap is a host command.** `ortam-control bootstrap` creates the organization, the cluster CA, the SSH host CA and one operator key, in one transaction, and writes the key once to a new file (never overwriting, never printing it). Control refuses to serve an un-bootstrapped database. A lost key is replaced with a host command.
4. **Control is a small cluster CA; Control and nodes use mutual TLS.** Certificate profiles are fixed, the server chooses the names, and no CSR extension is copied. A node's identity is its certificate, never a request field, and it must match the node row created at enrollment (including the enrolled public key, so an old certificate cannot be reused under a re-created node id). Heartbeats only update an enrolled row. Both directions verify the expected peer, not just "any certificate from the CA". Every internal operation is checked against the calling node and the activation it claims (execution completion, upload and download links).
5. **Enrollment:** `ortam-control node-token <node id> --rpc-addr <host:port> --ssh-addr <host:port>` prints a one-time token carrying the CA fingerprint (stored hashed, one hour, bounded attempts, atomic consumption). `ortam-node join` creates its key, pins the CA, and receives its certificate. Certificates last 90 days and renew on a persisted schedule; an expired node re-joins with a new token. `ortam-control node revoke` refuses a node from its next request.
6. **One network identity per host.** `ortam-ssh` holds no network credential and has no network admin listener: it talks to the local `ortam-node` over a Unix socket (mode 0600), and the node relays key authorization and revocation to and from Control over its own mutual-TLS identity.
7. **`/v1` TLS is in-process** with an operator-supplied certificate and key, loaded at start (replace and restart; no hot reload yet). A non-loopback listener starts only with a successfully loaded TLS configuration. A reverse proxy on loopback is equally supported. No built-in ACME.
8. **Every secret comes from a file** checked with one shared rule (a regular file, not a symlink, owned by the service user, mode `0400`: readable by its owner and nothing else). Storage credentials and the database URL leave argv and the environment. Credentials and presigned URLs never reach logs.
9. **Before exposure:** handshake and request limits, throttled authentication and enrollment attempts, and structured log events for authentication failures, key and node changes. Guest (vsock) input stays treated as hostile, with bounded frames and deadlines.
10. **Removed:** the shared token, the unconditional loopback guards, the default organization, and the tables `users`, `organization_members`, `identities`, `password_credentials`, `sessions` (they return with the console). Node ids are restricted to DNS-label characters.

## Restore interaction (ADR 0012)

A database restore brings back whatever the backup held: revoked API keys, revoked nodes and used join tokens from the lost seconds return. `mark-restored` therefore lists keys and nodes changed shortly before the restore point for review, and the runbook says to re-revoke. A node enrolled in the lost seconds has no row: it is refused, holds the barrier via `--missing-node`, and re-joins with a new token.

## Order of work

1. API keys, bootstrap, organization scoping (still on loopback).
2. Cluster CA, enrollment, mutual TLS on Control's internal listener, node identity from the certificate.
3. Mutual TLS from Control to nodes, `ortam-ssh` behind the node's Unix socket, shared token deleted.
4. `/v1` TLS, secret files, limits and security log events, loopback guards replaced by the TLS rule.
5. Two-server qualification on a second physical host (needs the owner's approval to rent it).

Each unit lands with its negative tests: unauthenticated, wrong organization, wrong node, wrong role, revoked, restored and lost-tail credentials all fail closed, and recovery still completes.

## What is given up

- No console, no user accounts, no self-signup until the console program.
- The operator runs one join command per server and replaces the `/v1` certificate by restart.
- CA rotation is not designed: the CA lasts ten years and rotating it means re-enrolling nodes.

## As built in unit 4

- **Limits** live in one serve function used by every TCP listener (`ortam_pki::serve`, on `hyper` directly so the header deadline is real). Each listener counts its own connections. Per-source limits and throttling skip loopback peers, because behind a reverse proxy every client has the proxy's loopback address; limiting clients is then the proxy's job. When the listener is full, a connection that has not shown a credential yet (an API key, a cluster certificate, an SSH login signed with a listed key) can lose its place to a newcomer (v0.1.2; [the rule](../operations/expose-control.md#limits-you-may-run-into)), so a few addresses cannot keep everyone out without credentials. Measured on bm-a with `ortam-ssh`'s code in a test server (`crates/ssh/tests/memory_pressure.rs`) and `ortam_pki::serve` with the API's limits (`crates/pki/tests/slots_measurement.rs`): with 4 addresses holding 64 such connections each, a fifth address got 0 of 60 SSH logins and 1 of 60 API requests in without the rule, and 60 of 60 of each with it ([capacity](../operations/capacity.md#the-ssh-service)).
- **Checks of offered SSH keys take turns by client address** (v0.1.2): `ortam-ssh` sends at most 3 at once, and the addresses with checks waiting take turns ([capacity](../operations/capacity.md#logins-while-others-offer-keys)), so clients that offer refused keys without pause hold up one check per address, not one per connection. Measured on bm-c with Control, PostgreSQL and the node as installed (`74120115`) and `ortam-ssh` of `764d0ef1` (without the turns) and `fe679820` (with them; a branch build, the turns are `1f79f6c6` and `262b221c` on the main line), 240 such connections from 4 and then 64 addresses: the node answered about 2,140 checks a second without the turns and 2,000 with them. Quiet, 16 logins with one key at once from one address took 0.20 s without the turns and 0.17 with them. Five OpenSSH logins of each kind, seconds:

  | Login | 4 addresses offering, without the turns | with them | 64 addresses offering, without the turns | with them |
  | --- | --- | --- | --- | --- |
  | One key | 0.33 | 0.11 | 0.33 to 0.34 | 0.14 to 0.15 |
  | An agent with 29 refused keys before the granted one | 3.51 to 3.56 | 0.23 to 0.24 | 3.52 to 3.53 | 1.14 to 1.17 |
  | One key, from one of the offering addresses | 0.31 to 0.33 | 0.22 to 0.23 | 0.27 to 0.33 | 0.25 to 0.26 |

- **`ortam-ssh`'s bounds on windows and buffers, each address's share of its pools (v0.1.2) and its memory guard (v0.1.2) cost no speed** ([capacity](../operations/capacity.md#the-ssh-service)). With its code in a test server (`crates/ssh/tests/memory_pressure.rs`) over a link with a 50 ms round trip, one download, one upload and 8 uploads on one connection moved 9.1, 9.3 and 51.1 MiB/s with the bounds and 8.9, 9.4 and 51.7 without them. On bm-a with OpenSSH clients, medians of 3 runs, they moved 36.5, 9.6 and 105.1 MiB/s with the share and 36.2, 9.6 and 105.8 without it; while one address held 96 channels on 4 connections whose windows had grown, idle, an upload of 32 MiB from another address went at 7.2 MiB/s with the share and 0.6 without it (two runs each). On bm-c, a release build in the same kind of test server, medians of 3 runs, they moved 36.3, 9.6 and 105.3 MiB/s with the guard and 36.3, 9.6 and 105.6 without it.
- **What `ortam-ssh`'s memory bounds prevent** ([capacity](../operations/capacity.md#the-ssh-service)). Builds without each bound, in the same measurements as capacity's: 64 connections from 1 address that never log in held 392 MB of socket memory, 402 MB in `ortam-ssh` and a receive queue of 6.1 MB without the 256 KiB limit before login (with it, 0.3 MB, 17 MB and 0.26 MB); 200 clients that stop reading and 40 downloads held 760 MB of socket buffers without the bound on unsent output, and under a 300 MB cap the kernel ended the service (with it, 58 MB); 256 logged-in clients from 4 addresses that flood `ortam-ssh` drove it to its 1,039 MB cap, with 741 MB of socket memory, without the memory guard, the kernel ended the service and an honest session dropped after 21 s (with the guard, at most 662 MB, the service up and the session open).
- **SSH host certificates** name the host of the SSH address each node enrolled with. The cluster-wide `--cluster-ssh-principals` option is gone, so a network install cannot be left with loopback names in its certificates. `node-token` refuses loopback addresses for a node when Control's internal listener is on a network.
- **`/v1` TLS is 1.3 only.** A client limited to TLS 1.2 goes through a reverse proxy.
- **The operator states a node's addresses when creating its join token** (`node-token --rpc-addr --ssh-addr`). The join request carries none, so a server cannot choose where Control calls it or the name in its SSH host certificate. Changing them takes a new token and a new join.
- **A fenced or revoked node returns only by enrolling again**, and then only after it has stopped its VMs and quarantined its local disks; a heartbeat never ends a fence.
- **A node bounds its own requests to Control** (16 at a time, one reserved for the heartbeat); Control's internal listener gives one address twice that, so a node cannot be refused for its own load.
- **Left for later:** a limit on the rate of new TLS handshakes, a deadline on writing a response, and hot reload of the `/v1` certificate.
