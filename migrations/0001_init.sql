-- Ortam Bare-Metal (ortam-bm) v1 initial schema
-- Multi-node ready from migration 001: node_id + monotonic authoritative_generation on sandboxes,
-- shared immutable S3 packs tracked by pack_references, organization-bound API keys.

CREATE TABLE organizations (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- API keys for `/v1` (ADR 0014). A token is `ortam_<id>_<secret>`; only its SHA-256 is stored.
CREATE TABLE api_keys (
    id TEXT PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    -- 'org' keys act inside their organization. 'operator' keys belong to the bootstrap
    -- organization, act inside it, and may also call the operator routes.
    scope TEXT NOT NULL CHECK (scope IN ('org', 'operator')),
    name TEXT NOT NULL,
    token_hash BYTEA NOT NULL CHECK (octet_length(token_hash) = 32),
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_api_keys_organization ON api_keys(organization_id);

CREATE TABLE cluster_state (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    -- Epoch raised by `ortam-control mark-restored` after every PostgreSQL restore (ADR 0012): 1 on a
    -- fresh install, then wall-clock microseconds, so it also increases when an older backup is restored.
    cluster_epoch BIGINT NOT NULL DEFAULT 1,
    -- Set once by `ortam-control bootstrap`; NULL means the database is not bootstrapped.
    -- Operator API keys belong to this organization.
    bootstrap_organization_id UUID REFERENCES organizations(id),
    -- Fresh random token minted on every restore barrier so repeated restores can never reuse a handshake.
    barrier_token UUID NOT NULL DEFAULT gen_random_uuid(),
    -- When true, Start returns 409 Conflict until every non-fenced node reports in or is fence-confirmed.
    restore_barrier_active BOOLEAN NOT NULL DEFAULT false,
    -- Whether the serving Control's internal listener is beyond loopback, written at every start.
    -- `ortam-control node-token` then refuses loopback addresses for a node.
    nodes_on_network BOOLEAN NOT NULL DEFAULT false,
    restored_at TIMESTAMPTZ,
    -- PostgreSQL timeline Control last served on; a different current timeline means the database
    -- was restored and Control refuses to serve until `mark-restored` has run.
    pg_timeline_id BIGINT,
    -- Last successful PostgreSQL backup reported by the backup job; destructive GC needs it recent.
    last_backup_ok_at TIMESTAMPTZ,
    -- When the oldest backup the repository still keeps was started, as the backup job reported
    -- it. No restore can go back before it, so GC deletes only what was unreferenced earlier.
    oldest_backup_started_at TIMESTAMPTZ
);

INSERT INTO cluster_state(id, cluster_epoch, restore_barrier_active) VALUES (1, 1, false);

CREATE TABLE cluster_host_ca (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    -- Master-Key-wrapped Ed25519 SSH Host CA private key (12B nonce || AES-256-GCM ciphertext+tag);
    -- plain private keys are never stored in PostgreSQL or its backups.
    kek_version INT NOT NULL,
    private_key_wrapped BYTEA NOT NULL,
    public_key_openssh TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- The cluster CA (ADR 0014): signs the certificates Control and nodes use with each other.
CREATE TABLE cluster_ca (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    -- Master-Key-wrapped ECDSA P-256 private key (PKCS#8), wrapped like `cluster_host_ca`.
    kek_version INT NOT NULL,
    private_key_wrapped BYTEA NOT NULL,
    certificate_der BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- A row exists once a node is enrolled (`ortam-node join`) or named by
-- `mark-restored --missing-node`. Heartbeats only update it.
CREATE TABLE nodes (
    id TEXT PRIMARY KEY,
    -- `host:port` of the node's RPC listener and of its SSH endpoint, given at enrollment.
    rpc_addr TEXT NOT NULL,
    ssh_addr TEXT NOT NULL,
    -- SHA-256 of the public key enrolled for this node. A certificate is accepted only when
    -- it carries this key. NULL until the node enrolls.
    tls_key_sha256 BYTEA CHECK (octet_length(tls_key_sha256) = 32),
    -- When the node last enrolled (`ortam-node join`); read by the restore review.
    enrolled_at TIMESTAMPTZ,
    -- When Control last issued this node a certificate; paces renewal.
    tls_cert_issued_at TIMESTAMPTZ,
    -- Set by `ortam-control node revoke`; the node is refused from its next request.
    revoked_at TIMESTAMPTZ,
    -- Set when a fenced or revoked node enrolls again: its local disks are not trusted. The
    -- node stays out of service until a heartbeat shows no VM and no disk outside quarantine.
    rejoin_quarantine_pending BOOLEAN NOT NULL DEFAULT false,
    ssh_host_pubkey TEXT,
    cert_signed_at TIMESTAMPTZ,
    total_vcpus INT NOT NULL,
    -- How many VMs the node can run at once, as it last reported.
    vm_slots INT NOT NULL DEFAULT 0,
    total_ram_mib BIGINT NOT NULL,
    total_disk_mib BIGINT NOT NULL,
    free_ram_mib BIGINT NOT NULL DEFAULT 0,
    free_disk_mib BIGINT NOT NULL DEFAULT 0,
    quarantined_disk_mib BIGINT NOT NULL DEFAULT 0,
    reserved_disk_mib BIGINT NOT NULL DEFAULT 0,
    -- The node's save lanes, in MiB each (0: not made), what it is wiping, and what volumes of
    -- its group that are not Ortam's hold (ADR 0025).
    lane_mib JSONB NOT NULL DEFAULT '[]'::jsonb,
    wipe_debt_mib BIGINT NOT NULL DEFAULT 0,
    -- How long wiping it takes on drives that are not busy otherwise, and why the wipe does not
    -- go on (`failed: ` or `stalled: `), as the last heartbeat told.
    wipe_eta_secs BIGINT NOT NULL DEFAULT 0,
    wipe_fault TEXT,
    foreign_disk_mib BIGINT NOT NULL DEFAULT 0,
    -- Why the node's storage is not whole; it gets no Sandbox while this is set.
    storage_fault TEXT,
    -- The node's saves of running disks as it last reported them (ortam_proto::SaveFigures).
    save_figures JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- The node's group is a lab group (loop files): not for production.
    lab_group BOOLEAN NOT NULL DEFAULT false,
    -- The stamp of the measurement behind total_disk_mib, free_disk_mib, lane_mib,
    -- wipe_debt_mib and cached_sandboxes: the node's start and that start's measurement number.
    -- A measurement not later than this arrived late and is not recorded. space_node_start is
    -- the latest start of the node Control has heard from.
    space_node_start BIGINT NOT NULL DEFAULT 0,
    space_seq BIGINT NOT NULL DEFAULT 0,
    -- The stamp of the last heartbeat taken. A heartbeat not later than it, or of an earlier
    -- start than space_node_start, is refused whole (it was put together before what is on
    -- record).
    heartbeat_node_start BIGINT NOT NULL DEFAULT 0,
    heartbeat_seq BIGINT NOT NULL DEFAULT 0,
    network_fault TEXT,
    -- The release and protocol (`ortam_proto::protocol::PROTOCOL`) the node named last, in an
    -- accepted heartbeat or a request refused for them, and when the certificate it presented in
    -- its last accepted heartbeat expires.
    version TEXT,
    protocol INT,
    tls_cert_expires_at TIMESTAMPTZ,
    status TEXT NOT NULL CHECK (status IN ('online', 'unreachable', 'fenced', 'draining')),
    barrier_cleared_epoch BIGINT NOT NULL DEFAULT 1,
    last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    cached_sandboxes JSONB NOT NULL DEFAULT '[]'::jsonb,
    -- The verified base images and kernels the node reported in its last heartbeat:
    -- [{version, sha256}].
    bases JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One-time enrollment tokens from `ortam-control node-token`, at most one per node: a new
-- token replaces the earlier one. Only the SHA-256 of the secret is stored. A consumed token
-- still answers a retry that presents the same public key.
CREATE TABLE node_join_tokens (
    node_id TEXT PRIMARY KEY,
    id TEXT NOT NULL UNIQUE,
    secret_hash BYTEA NOT NULL CHECK (octet_length(secret_hash) = 32),
    -- The node's addresses, stated by the operator who created the token. The node that joins
    -- with it is enrolled at these and does not choose its own.
    rpc_addr TEXT NOT NULL,
    ssh_addr TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    failed_attempts INT NOT NULL DEFAULT 0,
    -- Set when the token is used: the public key it enrolled.
    consumed_key_sha256 BYTEA,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Base images, registered by `ortam-control base add` (a Sandbox disk is a clone of one), and
-- kernels, registered by `ortam-control kernel add` (a Sandbox boots one).
CREATE TABLE bases (
    -- `ubuntu-24.04-<first 12 hex digits of sha256>` or `linux-<release>-<the same>`.
    version TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('base', 'kernel')),
    -- SHA-256 and size of the raw image; a node checks both before it uses a download.
    sha256 TEXT NOT NULL,
    disk_bytes BIGINT NOT NULL,
    -- The zstd-compressed archive in object storage.
    object_key TEXT NOT NULL,
    -- The base new Sandboxes are created from, or the kernel they boot: one per kind.
    is_default BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Since when nothing uses this base. Once that is longer ago than the backup retention
    -- horizon GC retires the base (deleted_at: no links, not the default) and then deletes
    -- the archive (archive_removed).
    unreferenced_at TIMESTAMPTZ,
    deleted_at TIMESTAMPTZ,
    archive_removed BOOLEAN NOT NULL DEFAULT false
);

CREATE UNIQUE INDEX idx_bases_one_default ON bases(kind) WHERE is_default;

CREATE TABLE packs (
    id UUID PRIMARY KEY,
    s3_prefix TEXT NOT NULL,
    chunk_count INT NOT NULL,
    object_count INT NOT NULL,
    max_objects INT NOT NULL DEFAULT 0,
    -- The chunks each object of the pack holds (ADR 0024), chosen at allocation.
    chunks_per_object INT NOT NULL CHECK (chunks_per_object BETWEEN 1 AND 32),
    upload_sandbox_id UUID,
    upload_generation BIGINT,
    upload_op_id UUID,
    packed_bytes BIGINT NOT NULL,
    -- Master-Key-wrapped AES-256-GCM pack key (12B nonce || AEAD ciphertext+tag);
    -- generated and wrapped by Control BEFORE node upload; immutable once created.
    kek_version INT NOT NULL,
    key_wrapped BYTEA NOT NULL,
    gc_state TEXT NOT NULL DEFAULT 'live' CHECK (gc_state IN ('live', 'deleting', 'deleted')),
    committed_at TIMESTAMPTZ,
    retired_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Written by the transaction that drops the last reference, with its start time: before
    -- that transaction commits.
    unreferenced_at TIMESTAMPTZ,
    -- When a GC run first saw the pack unreferenced: after that commit, for certain. This is
    -- what GC compares with the start of the oldest retained backup. Cleared with
    -- `unreferenced_at` when the pack is referenced again.
    unreferenced_seen_at TIMESTAMPTZ,
    deleted_at TIMESTAMPTZ,
    -- While `deleting`: GC's failed attempts to delete the objects, and when it tries next
    -- ('-infinity': claimed, not tried yet).
    gc_attempts INT NOT NULL DEFAULT 0 CHECK (gc_attempts >= 0),
    gc_next_attempt_at TIMESTAMPTZ,
    CHECK (unreferenced_seen_at IS NULL OR unreferenced_at IS NOT NULL),
    CHECK (gc_state <> 'deleting' OR gc_next_attempt_at IS NOT NULL)
);

-- What garbage collection looks for, in the order it takes it: packs due for deletion, rows
-- whose deletion failed, and finished rows to remove.
CREATE INDEX idx_packs_gc_committed ON packs(unreferenced_seen_at, id)
    WHERE gc_state = 'live' AND committed_at IS NOT NULL AND unreferenced_seen_at IS NOT NULL;
CREATE INDEX idx_packs_gc_abandoned ON packs(retired_at, id)
    WHERE gc_state = 'live' AND committed_at IS NULL AND retired_at IS NOT NULL;
CREATE INDEX idx_packs_gc_deleting_committed ON packs(gc_next_attempt_at, id)
    WHERE gc_state = 'deleting' AND committed_at IS NOT NULL;
CREATE INDEX idx_packs_gc_deleting_abandoned ON packs(gc_next_attempt_at, id)
    WHERE gc_state = 'deleting' AND committed_at IS NULL;
CREATE INDEX idx_packs_gc_deleted ON packs(deleted_at, id) WHERE gc_state = 'deleted';

-- Pre-allocated encrypted S3 manifests owned by Control before Stop/Snapshot RPC (Decision 3).
CREATE TABLE allocated_manifests (
    id UUID PRIMARY KEY,
    s3_key TEXT NOT NULL UNIQUE,
    upload_sandbox_id UUID,
    upload_generation BIGINT,
    upload_op_id UUID,
    -- The 1 MiB slots of the largest disk the manifest may be of: bounds its upload.
    max_slots INT NOT NULL,
    kek_version INT NOT NULL,
    key_wrapped BYTEA NOT NULL,
    gc_state TEXT NOT NULL DEFAULT 'live' CHECK (gc_state IN ('live', 'deleting', 'deleted')),
    committed_at TIMESTAMPTZ,
    retired_at TIMESTAMPTZ,
    abandoned_at TIMESTAMPTZ,
    unreferenced_at TIMESTAMPTZ,
    -- The committed manifest this upload builds on and its node reads. While this allocation is
    -- open (not committed, not retired) GC keeps that manifest.
    builds_on_manifest_id UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at TIMESTAMPTZ,
    -- As on `packs`.
    gc_attempts INT NOT NULL DEFAULT 0 CHECK (gc_attempts >= 0),
    gc_next_attempt_at TIMESTAMPTZ,
    CHECK (gc_state <> 'deleting' OR gc_next_attempt_at IS NOT NULL)
);

CREATE INDEX idx_allocated_manifests_gc_committed ON allocated_manifests(unreferenced_at, id)
    WHERE gc_state = 'live' AND committed_at IS NOT NULL AND unreferenced_at IS NOT NULL;
CREATE INDEX idx_allocated_manifests_gc_abandoned ON allocated_manifests(retired_at, id)
    WHERE gc_state = 'live' AND committed_at IS NULL AND retired_at IS NOT NULL;
CREATE INDEX idx_allocated_manifests_gc_deleting_committed ON allocated_manifests(gc_next_attempt_at, id)
    WHERE gc_state = 'deleting' AND committed_at IS NOT NULL;
CREATE INDEX idx_allocated_manifests_gc_deleting_abandoned ON allocated_manifests(gc_next_attempt_at, id)
    WHERE gc_state = 'deleting' AND committed_at IS NULL;
CREATE INDEX idx_allocated_manifests_gc_deleted ON allocated_manifests(deleted_at, id) WHERE gc_state = 'deleted';

CREATE INDEX idx_allocated_manifests_open_builds_on ON allocated_manifests(builds_on_manifest_id)
    WHERE committed_at IS NULL AND retired_at IS NULL;

CREATE TABLE restore_points (
    id UUID PRIMARY KEY,
    sandbox_id UUID NOT NULL,
    base_version TEXT NOT NULL REFERENCES bases(version),
    disk_bytes BIGINT NOT NULL,
    generation BIGINT NOT NULL,
    -- Decision 3: Full manifests live encrypted + bounded-compressed in object storage;
    -- PostgreSQL stores ONLY the reference, SHA-256, size, wrapped key,
    -- and Control-computed referenced pack IDs.
    manifest_s3_key TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    manifest_size_bytes BIGINT NOT NULL,
    manifest_kek_version INT NOT NULL,
    manifest_key_wrapped BYTEA NOT NULL,
    referenced_pack_ids UUID[] NOT NULL DEFAULT '{}',
    -- Actual host capture timestamp reported by the node (distinct from Control publication time).
    captured_at TIMESTAMPTZ NOT NULL,
    published_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Cluster status shows the newest one.
CREATE INDEX idx_restore_points_published ON restore_points(published_at);
-- A Start looks up the restore points of its Sandbox.
CREATE INDEX idx_restore_points_sandbox ON restore_points(sandbox_id);
-- GC keeps a pack a live restore point names (`referenced_pack_ids @> ARRAY[pack]`).
CREATE INDEX idx_restore_points_packs ON restore_points USING gin (referenced_pack_ids);

CREATE TABLE sandboxes (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id),
    -- One DNS label, because `ssh <name>.ortam` uses it as a host name. Unique in the
    -- organization among Sandboxes that are not Deleted (`idx_sandboxes_org_name`).
    name TEXT NOT NULL CHECK (name ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    -- Compute and disk (ADR 0027): what a run has, or what the next one will have. They change
    -- only while the Sandbox is Stopped without an open activation, and the disk only grows.
    size_name TEXT NOT NULL,
    vcpus INT NOT NULL CHECK (vcpus > 0),
    ram_mib INT NOT NULL CHECK (ram_mib > 0),
    disk_gib INT NOT NULL CHECK (disk_gib BETWEEN 1 AND 1024),
    base_version TEXT NOT NULL REFERENCES bases(version),
    -- The kernel the Sandbox boots at its next Start: the default one when it was created,
    -- until `ortam-control kernel move` records another.
    kernel_version TEXT NOT NULL REFERENCES bases(version),
    state TEXT NOT NULL CHECK (state IN ('Stopped', 'Starting', 'Running', 'Stopping', 'Lost', 'Deleted')),
    recovery_state TEXT CHECK (recovery_state IN ('local_disk_intact', 'rollback_to_restore_point')),
    -- Monotonic fencing pair (authoritative_epoch, authoritative_generation) decided by Control alone (ADR 0011).
    authoritative_epoch BIGINT NOT NULL DEFAULT 1,
    authoritative_generation BIGINT NOT NULL DEFAULT 0,
    node_id TEXT REFERENCES nodes(id),
    vsock_socket TEXT,
    local_ahead_of_s3 BOOLEAN NOT NULL DEFAULT false,
    local_ahead_generation BIGINT,
    restore_point_id UUID REFERENCES restore_points(id),
    restored_from_backup_at TIMESTAMPTZ,
    save_status TEXT NOT NULL DEFAULT 'current' CHECK (save_status IN ('current', 'saving', 'failed')),
    -- Periodic autosave (ADR 0013): when the next attempt is due, the capture time of the last
    -- save or "unchanged" check, and the last attempt (outcome, timings, error).
    autosave_next_at TIMESTAMPTZ,
    autosave_checked_at TIMESTAMPTZ,
    last_autosave JSONB,
    -- Saving a disk that is ahead of object storage while no VM runs on it (ADR 0015), after a
    -- failed Final upload or a lost VM: failed attempts since, when the next one is due (NULL:
    -- none planned), and the last error.
    save_retry_attempts INT NOT NULL DEFAULT 0,
    save_retry_next_at TIMESTAMPTZ,
    save_retry_error TEXT,
    -- How the Sandbox's last run ended, shown while it is Stopped: a Stop on request, idle
    -- auto-stop, or a VM that ended without a Stop and whose disk was saved after. NULL from
    -- the moment a run is up until a Stop begins.
    stop_reason TEXT CHECK (stop_reason IN ('stopped', 'idle', 'vm_lost')),
    isolated BOOLEAN NOT NULL DEFAULT false,
    protected BOOLEAN NOT NULL DEFAULT false,
    -- Idle auto-stop: stop the Sandbox once it has had no open SSH session and no running
    -- Execution for this long. NULL: never.
    idle_stop_secs INT CHECK (idle_stop_secs >= 60),
    ssh_connected BOOLEAN NOT NULL DEFAULT false,
    deleted_confirmed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_sandboxes_node_state ON sandboxes(node_id, state);
-- GC keeps the manifests and packs of restore points Sandboxes and Snapshots name.
CREATE INDEX idx_sandboxes_restore_point ON sandboxes(restore_point_id);
-- Deleted Sandboxes whose server has not confirmed the cleanup: their VMs still count at Start.
CREATE INDEX idx_sandboxes_deleted_unconfirmed ON sandboxes(id)
    WHERE state = 'Deleted' AND deleted_confirmed_at IS NULL AND node_id IS NOT NULL;
-- `GET /v1/sandboxes`: one organization's Sandboxes, newest first, continued by (created_at, id).
CREATE INDEX idx_sandboxes_org_created ON sandboxes(organization_id, created_at DESC, id DESC);
-- A name belongs to one Sandbox of an organization at a time; deleting the Sandbox frees it.
-- Also serves `GET /v1/sandboxes?name=`.
CREATE UNIQUE INDEX idx_sandboxes_org_name ON sandboxes(organization_id, name) WHERE state <> 'Deleted';

-- Monotonic activation lease table: one row per (sandbox_id, cluster_epoch, generation), immutable once ended.
-- The partial unique index enforces single-node execution and exclusive Promote fencing at the DB layer.
CREATE TABLE activations (
    sandbox_id UUID NOT NULL REFERENCES sandboxes(id) ON DELETE CASCADE,
    cluster_epoch BIGINT NOT NULL DEFAULT 1,
    generation BIGINT NOT NULL,
    node_id TEXT NOT NULL REFERENCES nodes(id),
    phase TEXT NOT NULL CHECK (phase IN ('Starting', 'Running', 'Stopping', 'Promoting')),
    op_id UUID NOT NULL,
    is_cold_recovery BOOLEAN NOT NULL DEFAULT false,
    reserved_disk_mib BIGINT NOT NULL DEFAULT 0,
    reserved_ram_mib BIGINT NOT NULL DEFAULT 0,
    reserved_vcpus INT NOT NULL DEFAULT 0,
    -- The size of the disk this run has, kept after it ends: no save of that disk is of a
    -- smaller one. NULL for an activation that boots nothing.
    disk_gib INT,
    -- Pool room held for a base image the node downloads for this Start; counted while Starting.
    reserved_base_mib BIGINT NOT NULL DEFAULT 0,
    -- The kernel this run booted. NULL for an activation that boots nothing (the promotion of
    -- a quarantined disk).
    kernel_version TEXT REFERENCES bases(version),
    vsock_socket TEXT,
    -- An SSH session may be open, as far as Control knows (idle auto-stop).
    ssh_connected BOOLEAN NOT NULL DEFAULT false,
    -- Restore point the node said the running disk still equals (nothing written since its
    -- capture), and when it said so: the Control time the node had when it put its last report
    -- together, also without such a restore point. Lets an autosave be skipped without a node
    -- call.
    unwritten_since UUID,
    unwritten_at TIMESTAMPTZ,
    -- The last sign of use, for idle auto-stop: the Sandbox came up, an SSH login, an Execution
    -- starting, or a node report that showed an open SSH session, a running Execution or a busy
    -- VM, or no longer showed a session that may have been open. The end of an Execution counts
    -- too (`executions.finished_at`).
    last_active_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- The last SSH login (or refused idle Stop), whose session a node report may not show yet.
    last_login_at TIMESTAMPTZ,
    missed_heartbeats INT NOT NULL DEFAULT 0,
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    phase_updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    ended_at TIMESTAMPTZ,
    end_reason TEXT,
    PRIMARY KEY (sandbox_id, cluster_epoch, generation)
);

CREATE UNIQUE INDEX idx_activations_one_live_per_sandbox
    ON activations(sandbox_id)
    WHERE ended_at IS NULL;

CREATE INDEX idx_activations_node_live
    ON activations(node_id)
    WHERE ended_at IS NULL;

-- When a Sandbox last ran: eviction takes the disk of the one stopped longest ago first. One
-- index step per disk, however often the Sandbox was started.
CREATE INDEX idx_activations_sandbox_used
    ON activations(sandbox_id, ended_at)
    WHERE phase <> 'Starting';

CREATE TABLE snapshots (
    id UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id),
    source_sandbox_id UUID REFERENCES sandboxes(id) ON DELETE SET NULL,
    base_version TEXT NOT NULL REFERENCES bases(version),
    disk_bytes BIGINT NOT NULL,
    restore_point_id UUID REFERENCES restore_points(id),
    state TEXT NOT NULL CHECK (state IN ('Completed', 'Deleted')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- `GET /v1/snapshots`: one organization's Snapshots, newest first, continued by (created_at, id).
CREATE INDEX idx_snapshots_org_created ON snapshots(organization_id, created_at DESC, id DESC);
CREATE INDEX idx_snapshots_restore_point ON snapshots(restore_point_id);

-- Shared-pack reference tracking: deleting a Sandbox deletes ONLY its own rows;
-- GC removes packs with 0 remaining rows (never breaking Snapshots or Clones).
CREATE TABLE pack_references (
    pack_id UUID NOT NULL REFERENCES packs(id) ON DELETE CASCADE,
    owner_kind TEXT NOT NULL CHECK (owner_kind IN ('sandbox', 'snapshot', 'snapshot_inflight', 'stop_inflight', 'promote_inflight')),
    owner_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (pack_id, owner_kind, owner_id)
);

CREATE INDEX idx_pack_references_owner ON pack_references(owner_kind, owner_id);

CREATE TABLE executions (
    id UUID PRIMARY KEY,
    sandbox_id UUID NOT NULL REFERENCES sandboxes(id) ON DELETE CASCADE,
    node_id TEXT REFERENCES nodes(id),
    generation BIGINT NOT NULL,
    argv JSONB NOT NULL,
    cwd TEXT NOT NULL DEFAULT '/home/developer',
    timeout_secs INT,
    -- Immutable recorded outcome (e.g., `unknown` stays `unknown`; late facts go in `learned_state`).
    outcome TEXT CHECK (outcome IN ('exited', 'timed_out', 'cancelled', 'interrupted', 'resource_exhausted', 'machine_lost', 'launch_failed', 'unknown')),
    exit_code INT,
    -- Separate operational liveness flag so `unknown` launches STILL count toward the 30-exec cap
    -- until reconciled by completion callback or activation termination!
    is_live BOOLEAN NOT NULL DEFAULT true,
    learned_state JSONB,
    stdout_bytes BIGINT NOT NULL DEFAULT 0,
    stderr_bytes BIGINT NOT NULL DEFAULT 0,
    stdout_truncated BOOLEAN NOT NULL DEFAULT false,
    stderr_truncated BOOLEAN NOT NULL DEFAULT false,
    output_missing_tail BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ
);

CREATE INDEX idx_executions_sandbox_live ON executions(sandbox_id) WHERE is_live = true;
-- The last end of an Execution of a Sandbox, for idle auto-stop.
CREATE INDEX idx_executions_sandbox_finished ON executions(sandbox_id, finished_at);

CREATE TABLE ssh_access (
    sandbox_id UUID NOT NULL REFERENCES sandboxes(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL,
    public_key TEXT NOT NULL,
    key_fingerprint TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (sandbox_id, user_id, key_fingerprint)
);

CREATE INDEX idx_ssh_access_lookup ON ssh_access(sandbox_id, key_fingerprint);

CREATE TABLE ssh_revocations (
    id BIGSERIAL PRIMARY KEY,
    revocation_id UUID NOT NULL DEFAULT gen_random_uuid(),
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    sandbox_id UUID NOT NULL,
    key_fingerprint TEXT NOT NULL,
    delivered_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX idx_ssh_revocations_rev_id ON ssh_revocations(revocation_id);
CREATE INDEX idx_ssh_revocations_pending ON ssh_revocations(node_id) WHERE delivered_at IS NULL;

-- One row per `Idempotency-Key` an organization sent on a mutating `/v1` request, kept 24 hours.
CREATE TABLE idempotency_keys (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    idem_key TEXT NOT NULL,
    -- The first request under the key; any other request under it is refused.
    request_hash BYTEA NOT NULL,
    -- The id of the object the request creates, the same in every attempt, so that an attempt
    -- after one whose answer was lost finds the object instead of creating a second one.
    object_id UUID NOT NULL,
    -- The attempt that runs the request now. NULL when none does. Control keeps the tokens of
    -- its running attempts in memory, so an attempt it does not know is over.
    attempt UUID,
    -- The first successful answer, as an operator key gets it. NULL until an attempt succeeds.
    status_code INT,
    response_body JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, idem_key),
    CHECK ((status_code IS NULL) = (response_body IS NULL))
);

CREATE INDEX idx_idempotency_keys_created ON idempotency_keys(created_at);

-- ADR 0011 Decision 1: Durable quarantine inventory for every local disk present on a compute
-- node at a database restore. Renamed to its own LV identity (`<lv_prefix>_quar_<short>`), never
-- automatically booted or deleted, surviving restarts, repeat restores, cache eviction, and cold
-- restores onto the same node until explicit operator Promote or Discard.
CREATE TABLE quarantined_disks (
    id UUID PRIMARY KEY,
    sandbox_id UUID NOT NULL,
    node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    lv_name TEXT NOT NULL,
    size_bytes BIGINT NOT NULL DEFAULT 0,
    restore_epoch BIGINT NOT NULL,
    source_epoch BIGINT NOT NULL DEFAULT 1,
    source_generation BIGINT NOT NULL DEFAULT 0,
    restore_point_id UUID,
    base_version TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'quarantined' CHECK (status IN ('quarantined', 'promoting', 'promoted', 'discarding', 'discarded')),
    promoted_restore_point_id UUID REFERENCES restore_points(id),
    detected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_quarantined_disks_sandbox ON quarantined_disks(sandbox_id);
CREATE INDEX idx_quarantined_disks_node_status ON quarantined_disks(node_id, status);
-- GC keeps the restore points quarantined disks name.
CREATE INDEX idx_quarantined_disks_restore_point ON quarantined_disks(restore_point_id);
CREATE INDEX idx_quarantined_disks_promoted_restore_point ON quarantined_disks(promoted_restore_point_id);
