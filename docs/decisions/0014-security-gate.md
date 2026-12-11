# ADR 0014: Security gate: API keys, a cluster CA with mutual TLS, one identity per host

- **Status:** Accepted. Units 1–3 are built: API keys, bootstrap, organization scoping and the `mark-restored` review list for keys, organizations and nodes (unit 1); the cluster CA, node enrollment, mutual TLS in both directions with node identity from the certificate, `ortam-ssh` behind its node's Unix socket, and the shared token deleted (units 2–3). Unit 4 is built too: TLS on `/v1` with the rule that a listener beyond loopback needs it, every secret from a `0400` file, connection, deadline and body limits on every listener, throttled API-key and join attempts, and the unconditional loopback guards removed. Unit 5 (two-server qualification) has not been run. Refines ADR 0005 (mutual TLS between Control and nodes, always). The console (password, OIDC, invites) is deferred to its own program.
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

- **Limits** live in one serve function used by every TCP listener (`ortam_pki::serve`, on `hyper` directly so the header deadline is real). Each listener counts its own connections. Per-source limits and throttling skip loopback peers, because behind a reverse proxy every client has the proxy's loopback address; limiting clients is then the proxy's job. A connection that has not shown a credential yet (an API key, a cluster certificate, an SSH login signed with a listed key) gives its place, when the listener is full, to a new one from an address with at least two fewer such connections (v0.1.2), so a few addresses cannot keep everyone out without credentials.
- **SSH host certificates** name the host of the SSH address each node enrolled with. The cluster-wide `--cluster-ssh-principals` option is gone, so a network install cannot be left with loopback names in its certificates. `node-token` refuses loopback addresses for a node when Control's internal listener is on a network.
- **`/v1` TLS is 1.3 only.** A client limited to TLS 1.2 goes through a reverse proxy.
- **The operator states a node's addresses when creating its join token** (`node-token --rpc-addr --ssh-addr`). The join request carries none, so a server cannot choose where Control calls it or the name in its SSH host certificate. Changing them takes a new token and a new join.
- **A fenced or revoked node returns only by enrolling again**, and then only after it has stopped its VMs and quarantined its local disks; a heartbeat never ends a fence.
- **A node bounds its own requests to Control** (16 at a time, one reserved for the heartbeat); Control's internal listener gives one address twice that, so a node cannot be refused for its own load.
- **Left for later:** a limit on the rate of new TLS handshakes, a deadline on writing a response, and hot reload of the `/v1` certificate.
