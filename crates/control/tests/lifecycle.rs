//! Real PostgreSQL lifecycle, concurrency, fencing, Snapshot-vs-Stop, Clone-vs-Delete, GC,
//! execution-cap, and revocation-ACK tests for `ortam-control`.

use async_trait::async_trait;
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{Method, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::post,
};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use md5::Md5;
use ortam_control::capacity::{keep_groups_above_low_water, spawn_low_water_loop};
use ortam_control::idle::{due_idle_stops, spawn_idle_stop_loop, stop_if_idle};
use ortam_control::{
    auth::{self, Access},
    bases::{self, BaseCommand, BaseManifest, KernelCommand},
    autosave::{autosave_sandbox, due_autosaves, spawn_autosave_scheduler},
    INTERNAL_DB_CONNECTIONS, INTERNAL_LIMITS, PUBLIC_DB_CONNECTIONS, PUBLIC_LIMITS, build_internal_router, build_router,
    cluster_ca::{self, CERT_LIFETIME, InternalAccess},
    idempotency::{self, Keyed},
    internal_routes,
    nodes::spawn_heartbeat_sweeper,
    public_routes,
    restore::{
        MarkRestoredReport, current_pg_timeline, ensure_timeline_unchanged, mark_restored,
        report_backup_ok, restore_review,
    },
    save_retry::{due_save_retries, retry_stopped_save, spawn_save_retry_loop},
    snapshots_gc::spawn_gc_loop,
    starts::{StartBounds, StartWatch},
    state::{
        ControlState, DiskLimits, MasterKeyring, NodeRpc, RpcError, allocate_manifest_tx, migrate, open_db,
        record_restore_point_tx,
    },
    throttle::{self, Throttle},
    durable::{OffServer, WalArchive},
    check,
};
use ortam_pki::{
    CONTROL_NAME, ClientCerts, Hosts, Identity, KeyPair, Limits, Peer, PublicKeyData as _,
};
use ortam_proto::{
    BaseLinkReq, BaseLinkResp, CachedSandboxEntry, GRANULE_BYTES, HeldBase, ManifestRef, NodeActivationReport, NodeDeleteSandboxReq, VmUsage,
    NodeDeleteSandboxResp, NodeDiscardQuarantineReq, NodeDiscardQuarantineResp, NodeEvictDisksReq,
    NodeEvictDisksResp, NodeExecCancelReq, NodeExecReq, NodeExecStatusResp, NodeHeartbeatReq, SpaceStamp, NodeHeartbeatResp, NodeJoinReq, NodeJoinResp,
    NodePromoteQuarantineReq,
    NodePromoteQuarantineResp, NodeSnapshotReq, NodeSnapshotResp, NodeStartSandboxReq,
    IdleStopRefusal, NodeStartSandboxResp, NodeStopSandboxReq, NodeStopSandboxResp, PresignManifestPutReq,
    PackObject, PresignManifestPutResp, PresignRestoreReq, PresignRestoreResp, PresignUploadBatchReq, PresignUploadBatchResp,
    PresignedUploadLink, QuarantinedDiskReport, SandboxDeleteCmd, UploadedManifestStats, UploadedObjectDigest,
    UploadedPackStats,
};
use ortam_storage::{
    BaseRef, BlobStore, ChunkRef, Codec, DELETE_BATCH_KEYS, LocalDirStore, MAX_PACKS, MAX_SEALED_CHUNK_BYTES,
    MAX_SLOTS, ObjectMeta, PackEntry, PresignedHttpClient, RootManifest, SavePlan, Slot, VerifiedUpload,
    base_object_key, chunk::SealedChunk, manifest::ReadSlot, max_manifest_bytes, object_key, open_manifest,
    seal_manifest,
};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::net::TcpListener;
use uuid::Uuid;

/// Hetzner Object Storage's limits per bucket, Control's defaults.
const HETZNER: ortam_control::bucket::BucketLimits = ortam_control::bucket::BucketLimits {
    max_bytes: ortam_control::bucket::HETZNER_MAX_BYTES,
    max_objects: ortam_control::bucket::HETZNER_MAX_OBJECTS,
};

/// The base image every test cluster starts with, registered as the default.
const TEST_BASE: &str = "ubuntu-24.04-0123456789ab";
const TEST_BASE_SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
/// The kernel every test cluster starts with, registered as the default.
const TEST_KERNEL: &str = "linux-6.8.0-151-generic-fedcba987654";
const TEST_KERNEL_SHA256: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

/// Every request Control makes to a node must carry Control's certificate; the stub nodes
/// refuse anything else, as `ortam-node` does.
async fn only_control(req: Request, next: Next) -> Result<Response, StatusCode> {
    let caller = req
        .extensions()
        .get::<Peer>()
        .and_then(|peer| peer.cert.as_deref())
        .map(|cert| cert.name.as_str());
    if caller != Some(CONTROL_NAME) {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(next.run(req).await)
}

/// The report of a node with nothing running, acknowledging `(epoch, token)`.
/// The stamps a test hands out, in the order they are made: one count for every node, as one
/// node process counts its heartbeats and eviction answers.
static STAMPS: AtomicI64 = AtomicI64::new(0);

/// The stamp of a report made now by the node process of `node_start`.
fn fresh_stamp(node_start: i64) -> SpaceStamp {
    SpaceStamp { node_start, seq: STAMPS.fetch_add(1, Ordering::SeqCst) + 1 }
}

fn empty_heartbeat(observed_cluster_epoch: i64, observed_barrier_token: Option<Uuid>) -> NodeHeartbeatReq {
    NodeHeartbeatReq {
        ssh_host_pubkey: None,
        total_vcpus: 16,
        vm_slots: 60,
        total_ram_mib: 62000,
        total_disk_mib: 480000,
        free_ram_mib: 50000,
        free_disk_mib: 400000,
        lane_mib: vec![0, 0],
        wipe_debt_mib: 0,
        wipe_eta_secs: 0,
        wipe_fault: None,
        foreign_disk_mib: 0,
        storage_fault: None,
        saves: Default::default(),
        lab_group: false,
        activations: vec![],
        cached_sandboxes: vec![],
        quarantined_disks: vec![],
        journal_ended_pairs: BTreeMap::new(),
        observed_cluster_epoch,
        observed_barrier_token,
        acked_revocation_ids: vec![],
        local_disks_quarantined: false,
        network_fault: None,
        ssh_sessions_unknown: false,
        space_stamp: fresh_stamp(1),
        bases: vec![],
    }
}

/// The SSH address test nodes are enrolled at, and an RPC address for nodes nobody calls.
const SSH_ADDR: &str = "127.0.0.1:2221";
const RPC_ADDR: &str = "127.0.0.1:9";

/// A join token for a node at the test addresses.
async fn join_token(db: &PgPool, node_id: &str) -> zeroize::Zeroizing<String> {
    cluster_ca::create_join_token(db, node_id, RPC_ADDR, SSH_ADDR).await.unwrap()
}

/// What a test holds to act as one enrolled node.
#[derive(Clone)]
struct NodeCreds {
    key: Arc<KeyPair>,
    certificate_pem: String,
    tls: Arc<Identity>,
    /// Presents the node's certificate to Control's internal listener.
    http: reqwest::Client,
}

/// Enrolls nodes the way `ortam-node join` does: a join token from the host command, then the
/// join request over TLS pinned to the cluster CA.
#[derive(Clone)]
struct Enroller {
    db: PgPool,
    hosts: Arc<Hosts>,
    /// `https://control.ortam.internal:<port>` of the internal listener.
    internal_url: String,
    ca_der: Vec<u8>,
}

impl Enroller {
    fn ca_fingerprint(&self) -> [u8; 32] {
        Sha256::digest(&self.ca_der).into()
    }

    /// A client with no certificate that trusts the cluster CA, as a joining node is.
    fn anonymous(&self) -> reqwest::Client {
        ortam_pki::pinned_client(self.ca_fingerprint(), self.hosts.clone(), Duration::from_secs(10)).unwrap()
    }

    /// The join request alone, without a client certificate.
    async fn join(&self, token: &str, key: &KeyPair) -> reqwest::Response {
        self.anonymous()
            .post(format!("{}/internal/v1/nodes/join", self.internal_url))
            .json(&NodeJoinReq {
                token: token.to_owned(),
                csr_pem: ortam_pki::csr_pem(key).unwrap(),
            })
            .send()
            .await
            .unwrap()
    }

    /// A client that presents `certificate_pem` with `key` to the internal listener.
    fn creds(&self, key: Arc<KeyPair>, certificate_pem: String) -> NodeCreds {
        let chain = ortam_pki::certs_from_pem(&certificate_pem).unwrap();
        let tls = Identity::new(chain, &key).unwrap();
        let http = ortam_pki::mtls_client(tls.clone(), &self.ca_der, self.hosts.clone(), Duration::from_secs(30))
            .unwrap();
        NodeCreds {
            key,
            certificate_pem,
            tls,
            http,
        }
    }

    async fn enroll(&self, node_id: &str, rpc_addr: &str) -> NodeCreds {
        let token = cluster_ca::create_join_token(&self.db, node_id, rpc_addr, SSH_ADDR).await.unwrap();
        let key = Arc::new(ortam_pki::generate_key().unwrap());
        let resp = self.join(&token, &key).await;
        assert_eq!(resp.status(), 200, "join {node_id}");
        let joined: NodeJoinResp = resp.json().await.unwrap();
        assert_eq!(joined.node_id, node_id);
        assert_eq!(ortam_pki::certs_from_pem(&joined.ca_certificate_pem).unwrap(), vec![self.ca_der.clone()]);
        self.creds(key, joined.certificate_pem)
    }
}

/// Everything Control logs in this test binary, so tests can check events and that no secret
/// reaches a log line.
static LOGS: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct LogSink;

impl std::io::Write for LogSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        LOGS.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn capture_logs() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new("ortam_control=trace"))
            .with_ansi(false)
            .with_writer(|| LogSink)
            .init();
    });
}

fn logs() -> String {
    String::from_utf8_lossy(&LOGS.lock().unwrap()).into_owned()
}

/// A new empty database on the shared test PostgreSQL, and its URL.
async fn fresh_database() -> (Arc<EphemeralPg>, String) {
    fresh_database_on(shared_ephemeral_pg()).await
}

async fn fresh_database_on(pg: Arc<EphemeralPg>) -> (Arc<EphemeralPg>, String) {
    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect(&pg.url())
        .await
        .expect("connect ephemeral pg admin");
    let db_name = format!("t_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE DATABASE {db_name}"))
        .execute(&admin)
        .await
        .expect("create isolated test database");
    admin.close().await;
    let url = pg.db_url(&db_name);
    (pg, url)
}

fn client_with_key(key: &str) -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::AUTHORIZATION,
        format!("Bearer {key}").parse().unwrap(),
    );
    reqwest::Client::builder().default_headers(headers).build().unwrap()
}

fn find_pg_bin(name: &str) -> PathBuf {
    if let Ok(out) = Command::new("which").arg(name).output() {
        if out.status.success() {
            let p = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if !p.is_empty() {
                return PathBuf::from(p);
            }
        }
    }
    for dir in [
        "/opt/homebrew/opt/postgresql@18/bin",
        "/opt/homebrew/opt/postgresql@17/bin",
        "/opt/homebrew/opt/postgresql@16/bin",
        "/usr/lib/postgresql/18/bin",
        "/usr/lib/postgresql/17/bin",
        "/usr/lib/postgresql/16/bin",
    ] {
        let p = PathBuf::from(dir).join(name);
        if p.exists() {
            return p;
        }
    }
    panic!("could not find PostgreSQL binary `{name}` on PATH or standard dirs");
}

struct EphemeralPg {
    _dir: TempDir,
    data_dir: PathBuf,
    port: u16,
    child: Child,
}

impl EphemeralPg {
    fn start() -> Self {
        Self::start_with(&[])
    }

    /// A PostgreSQL of its own with `settings` (`(name, value)`) on top of the test defaults.
    /// They go into `postgresql.conf`, so `ALTER SYSTEM` can change them later.
    fn start_with(settings: &[(&str, String)]) -> Self {
        let dir = tempfile::tempdir().expect("tempdir for pg");
        let data_dir = dir.path().join("pgdata");
        let sock_dir = dir.path().join("sock");
        std::fs::create_dir_all(&sock_dir).unwrap();

        let port: u16 = free_addr().rsplit_once(':').unwrap().1.parse().unwrap();

        let initdb = find_pg_bin("initdb");
        let out = Command::new(initdb)
            .args([
                "-D",
                data_dir.to_str().unwrap(),
                "-U",
                "postgres",
                "--auth=trust",
                "--no-instructions",
                "--nosync",
            ])
            .output()
            .expect("run initdb");
        assert!(
            out.status.success(),
            "initdb failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let conf: String = settings.iter().map(|(name, value)| format!("{name} = '{value}'\n")).collect();
        let mut file = std::fs::OpenOptions::new().append(true).open(data_dir.join("postgresql.conf")).unwrap();
        std::io::Write::write_all(&mut file, conf.as_bytes()).unwrap();

        let postgres = find_pg_bin("postgres");
        let child = Command::new(postgres)
            .args([
                "-D",
                data_dir.to_str().unwrap(),
                "-h",
                "127.0.0.1",
                "-p",
                &port.to_string(),
                "-k",
                sock_dir.to_str().unwrap(),
                "-c",
                "fsync=off",
                "-c",
                "synchronous_commit=off",
                "-c",
                "full_page_writes=off",
                // Every test that runs has a pool of 16.
                "-c",
                "max_connections=400",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn postgres");

        for _ in 0..80 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        Self {
            _dir: dir,
            data_dir,
            port,
            child,
        }
    }

    fn url(&self) -> String {
        format!("postgres://postgres@127.0.0.1:{}/postgres", self.port)
    }

    fn db_url(&self, db_name: &str) -> String {
        format!("postgres://postgres@127.0.0.1:{}/{db_name}", self.port)
    }
}

fn shared_ephemeral_pg() -> Arc<EphemeralPg> {
    static SHARED: OnceLock<Mutex<Weak<EphemeralPg>>> = OnceLock::new();
    let lock = SHARED.get_or_init(|| Mutex::new(Weak::new()));
    let mut guard = lock.lock().unwrap();
    if let Some(existing) = guard.upgrade() {
        return existing;
    }
    let pg = Arc::new(EphemeralPg::start());
    *guard = Arc::downgrade(&pg);
    pg
}

impl Drop for EphemeralPg {
    fn drop(&mut self) {
        // Stop PostgreSQL gracefully via pg_ctl so it frees its SysV shared memory segment!
        let pg_ctl = find_pg_bin("pg_ctl");
        let _ = Command::new(pg_ctl)
            .args(["-D", self.data_dir.to_str().unwrap(), "-m", "immediate", "-w", "stop"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.data_dir);
    }
}

/// Wrapper BlobStore allowing tests to fault S3 puts, deletes, or lists on demand!
struct FaultableStore {
    inner: LocalDirStore,
    fail_puts: AtomicBool,
    fail_deletes: AtomicBool,
    fail_lists: AtomicBool,
    /// Every delete takes this long.
    delete_delay_ms: AtomicU64,
    deletes_active: AtomicUsize,
    /// The most deletes seen in flight at once.
    max_deletes_active: AtomicUsize,
    /// Create-only puts replace what is there, as a store that ignores `If-None-Match` does.
    overwrite_puts: AtomicBool,
    /// Listings name every key twice.
    list_twice: AtomicBool,
    /// Every key deleted, in order.
    deleted: std::sync::Mutex<Vec<String>>,
    /// A DeleteObjects refuses each key that starts with this (`AccessDenied`), the others it
    /// deletes.
    refuse_under: std::sync::Mutex<Option<String>>,
    /// The keys of every DeleteObjects, in order.
    batches: std::sync::Mutex<Vec<Vec<String>>>,
    /// DeleteObjects wait here for a permit first.
    delete_hold: std::sync::Mutex<Option<Arc<tokio::sync::Semaphore>>>,
    /// Listings of prefixes that start with this fail.
    fail_lists_under: std::sync::Mutex<Option<String>>,
    /// While `fail_puts`, upload links point here: a store that refuses every upload, as a full
    /// bucket does (`full_bucket`). Without it, no link is signed.
    refusing_links: OnceLock<String>,
}

/// A store that answers every request `403 QuotaExceeded`, as a bucket at its limit answers a
/// write: its base URL.
async fn full_bucket() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let refuse = || async {
        (StatusCode::FORBIDDEN, "<Error><Code>QuotaExceeded</Code><Message>the bucket is full</Message></Error>")
    };
    tokio::spawn(async move { axum::serve(listener, Router::new().fallback(refuse)).await });
    url
}

impl FaultableStore {
    fn new(dir: &Path) -> Self {
        Self {
            inner: LocalDirStore::new(dir).unwrap(),
            fail_puts: AtomicBool::new(false),
            fail_deletes: AtomicBool::new(false),
            fail_lists: AtomicBool::new(false),
            delete_delay_ms: AtomicU64::new(0),
            deletes_active: AtomicUsize::new(0),
            max_deletes_active: AtomicUsize::new(0),
            overwrite_puts: AtomicBool::new(false),
            refusing_links: OnceLock::new(),
            list_twice: AtomicBool::new(false),
            deleted: Default::default(),
            refuse_under: Default::default(),
            batches: Default::default(),
            delete_hold: Default::default(),
            fail_lists_under: Default::default(),
        }
    }
}

#[async_trait]
impl BlobStore for FaultableStore {
    async fn put_create_only(&self, key: &str, body: Bytes) -> anyhow::Result<()> {
        if self.fail_puts.load(Ordering::SeqCst) {
            anyhow::bail!("injected S3 put outage");
        }
        if self.overwrite_puts.load(Ordering::SeqCst) {
            self.inner.delete(key).await?;
        }
        self.inner.put_create_only(key, body).await
    }
    async fn put_create_only_file(&self, key: &str, path: &std::path::Path) -> anyhow::Result<()> {
        if self.fail_puts.load(Ordering::SeqCst) {
            anyhow::bail!("injected S3 put outage");
        }
        self.inner.put_create_only_file(key, path).await
    }
    async fn get(&self, key: &str) -> anyhow::Result<Bytes> {
        self.inner.get(key).await
    }
    async fn head(&self, key: &str) -> anyhow::Result<Option<ObjectMeta>> {
        self.inner.head(key).await
    }
    async fn delete(&self, key: &str) -> anyhow::Result<()> {
        if self.fail_deletes.load(Ordering::SeqCst) {
            anyhow::bail!("injected S3 delete outage");
        }
        let active = self.deletes_active.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_deletes_active.fetch_max(active, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(self.delete_delay_ms.load(Ordering::SeqCst))).await;
        self.deleted.lock().unwrap().push(key.to_owned());
        let deleted = self.inner.delete(key).await;
        self.deletes_active.fetch_sub(1, Ordering::SeqCst);
        deleted
    }
    async fn delete_batch(&self, keys: &[String]) -> anyhow::Result<Vec<(String, String)>> {
        if self.fail_deletes.load(Ordering::SeqCst) {
            anyhow::bail!("injected S3 delete outage");
        }
        let active = self.deletes_active.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_deletes_active.fetch_max(active, Ordering::SeqCst);
        let hold = self.delete_hold.lock().unwrap().clone();
        if let Some(hold) = hold {
            let _permit = hold.acquire().await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(self.delete_delay_ms.load(Ordering::SeqCst))).await;
        self.batches.lock().unwrap().push(keys.to_vec());
        let refused = self.refuse_under.lock().unwrap().clone();
        let (denied, allowed): (Vec<String>, Vec<String>) =
            keys.iter().cloned().partition(|key| refused.as_ref().is_some_and(|under| key.starts_with(under)));
        self.deleted.lock().unwrap().extend(allowed.iter().cloned());
        let deleted = self.inner.delete_batch(&allowed).await;
        self.deletes_active.fetch_sub(1, Ordering::SeqCst);
        let mut failed = deleted?;
        failed.extend(denied.into_iter().map(|key| (key, "AccessDenied: injected".to_owned())));
        Ok(failed)
    }
    async fn list_prefix(&self, prefix: &str) -> anyhow::Result<Vec<ObjectMeta>> {
        if self.fail_lists.load(Ordering::SeqCst) {
            anyhow::bail!("injected S3 list outage");
        }
        if self.fail_lists_under.lock().unwrap().as_ref().is_some_and(|under| prefix.starts_with(under)) {
            anyhow::bail!("injected S3 list refusal");
        }
        let listed = self.inner.list_prefix(prefix).await?;
        if self.list_twice.load(Ordering::SeqCst) {
            return Ok(listed.iter().flat_map(|object| [object.clone(), object.clone()]).collect());
        }
        Ok(listed)
    }
    async fn exists(&self, key: &str) -> anyhow::Result<bool> {
        self.inner.exists(key).await
    }
    fn presign_put_create_only(
        &self,
        object_index: u32,
        key: &str,
        expires_in_secs: u64,
        content_length: u64,
        sha256_hex: Option<&str>,
    ) -> anyhow::Result<PresignedUploadLink> {
        let link = self.inner.presign_put_create_only(object_index, key, expires_in_secs, content_length, sha256_hex)?;
        if !self.fail_puts.load(Ordering::SeqCst) {
            return Ok(link);
        }
        let refusing = self.refusing_links.get().ok_or_else(|| anyhow::anyhow!("injected S3 put outage"))?;
        Ok(PresignedUploadLink { put_url: format!("{refusing}/{key}"), ..link })
    }
    fn presign_get(&self, key: &str, expires_in_secs: u64) -> anyhow::Result<String> {
        self.inner.presign_get(key, expires_in_secs)
    }
}

/// One of Control's two handles on the test store (`store`, `background_store`): it records the
/// keys and prefixes its requests named, so a test can tell which work used which handle.
struct Handle {
    inner: Arc<FaultableStore>,
    named: std::sync::Mutex<Vec<String>>,
}

impl Handle {
    fn new(inner: Arc<FaultableStore>) -> Self {
        Self { inner, named: Default::default() }
    }

    fn note(&self, method: &str, what: &str) {
        self.named.lock().unwrap().push(format!("{method} {what}"));
    }

    /// Whether a `method` request of this handle named `under` or a key under it.
    fn asked(&self, method: &str, under: &str) -> bool {
        let under = format!("{method} {under}");
        self.named.lock().unwrap().iter().any(|named| named.starts_with(&under))
    }
}

#[async_trait]
impl BlobStore for Handle {
    async fn put_create_only(&self, key: &str, body: Bytes) -> anyhow::Result<()> {
        self.note("put", key);
        self.inner.put_create_only(key, body).await
    }
    async fn put_create_only_file(&self, key: &str, path: &std::path::Path) -> anyhow::Result<()> {
        self.note("put", key);
        self.inner.put_create_only_file(key, path).await
    }
    async fn get(&self, key: &str) -> anyhow::Result<Bytes> {
        self.note("get", key);
        self.inner.get(key).await
    }
    async fn head(&self, key: &str) -> anyhow::Result<Option<ObjectMeta>> {
        self.note("head", key);
        self.inner.head(key).await
    }
    async fn delete(&self, key: &str) -> anyhow::Result<()> {
        self.note("delete", key);
        self.inner.delete(key).await
    }
    async fn delete_batch(&self, keys: &[String]) -> anyhow::Result<Vec<(String, String)>> {
        for key in keys {
            self.note("delete", key);
        }
        self.inner.delete_batch(keys).await
    }
    async fn list_prefix(&self, prefix: &str) -> anyhow::Result<Vec<ObjectMeta>> {
        self.note("list", prefix);
        self.inner.list_prefix(prefix).await
    }
    async fn exists(&self, key: &str) -> anyhow::Result<bool> {
        self.note("exists", key);
        self.inner.exists(key).await
    }
    fn presign_put_create_only(
        &self,
        object_index: u32,
        key: &str,
        expires_in_secs: u64,
        content_length: u64,
        sha256_hex: Option<&str>,
    ) -> anyhow::Result<PresignedUploadLink> {
        self.inner.presign_put_create_only(object_index, key, expires_in_secs, content_length, sha256_hex)
    }
    fn presign_get(&self, key: &str, expires_in_secs: u64) -> anyhow::Result<String> {
        self.inner.presign_get(key, expires_in_secs)
    }
}

#[derive(Clone, Default)]
struct StubNodeBehavior {
    start_delay_ms: u64,
    /// Start calls wait here for a permit before they succeed or fail.
    start_hold: Option<Arc<tokio::sync::Semaphore>>,
    start_fail: bool,
    /// Starts are refused before a VM exists, and the answer never reaches Control (`500`).
    start_refused_unheard: bool,
    /// Starts are refused because every VM slot is taken (`429`), as by a VM Control no longer
    /// counts.
    start_no_vm_slot: bool,
    /// Starts are answered `503`: the room is still being wiped after the node waited for it.
    /// The node answers a Start `503` for this reason (`ortam_proto::NodeTryLater`).
    start_try_later: Option<&'static str>,
    /// Promotes are answered `503`: the room for the base image is still being wiped.
    promote_space_being_cleared: bool,
    /// Promote calls say here that they uploaded, then wait for a permit before they answer.
    promote_hold: Option<(Arc<AtomicBool>, Arc<tokio::sync::Semaphore>)>,
    /// The connection of every request that comes in is closed without an answer.
    hang_up: bool,
    stop_delay_ms: u64,
    /// Stop calls wait here for a permit before doing anything.
    stop_hold: Option<Arc<tokio::sync::Semaphore>>,
    stop_http_500: bool,
    /// An idle Stop is refused, for this.
    stop_refusal: Option<IdleStopRefusal>,
    /// What each Stop call said about being an idle Stop, oldest first.
    stop_only_if_idle: Vec<Option<ortam_proto::IdleStop>>,
    /// Delete calls fail (`500`), or answer that the disk could not be removed, or wait here
    /// for a permit first.
    delete_http_500: bool,
    delete_keeps_disk: bool,
    delete_hold: Option<Arc<tokio::sync::Semaphore>>,
    stop_final_uploaded: bool,
    stop_drop_prev_slots: bool,
    stop_bad_stats: bool,
    /// Saves store only the slots they found changed.
    never_compacts: bool,
    /// What every save does to its manifest before it seals it.
    change_manifest: Option<fn(&mut RootManifest)>,
    snapshot_delay_ms: u64,
    snapshot_one_shot_delay_ms: Option<u64>,
    snapshot_upload_then_fail: bool,
    /// The next Snapshot call fails after its delay, without uploading.
    snapshot_one_shot_fail: bool,
    fixed_captured_at: Option<DateTime<Utc>>,
    /// Slots the next Snapshots/autosaves write as one pack (default: one fresh slot).
    snapshot_slots: Option<Vec<u32>>,
    /// The node cannot reach object storage: Snapshot calls fail before uploading.
    snapshot_storage_down: bool,
    /// The bucket refuses new objects after a save's pack objects (a provider's limit reached
    /// on the way): the manifest is not stored, and Snapshot calls fail.
    bucket_full_after_pack: bool,
    /// Autosaves find no chunk changed since the last save.
    autosave_unchanged: bool,
    /// The autosave had finished uploading when the Stop/Snapshot/Delete arrived, so the node
    /// answers it normally instead of cancelling it.
    autosave_finishes_despite_cancel: bool,
    /// The node cannot reach the guest: Execution cancels fail.
    cancel_fail: bool,
    /// Cancel calls wait here for a permit before they answer.
    cancel_hold: Option<Arc<tokio::sync::Semaphore>>,
    /// Saves of a stopped disk wait here for a permit, as a slow upload would.
    stopped_save_hold: Option<Arc<tokio::sync::Semaphore>>,
    /// A save of a stopped disk finishes its upload although the disk moved on meanwhile.
    stopped_save_despite_moved_disk: bool,
    /// The stopped disk equals the last save: nothing is uploaded.
    stopped_disk_unchanged: bool,
    /// The stopped disk is saved and recorded, and the answer is lost (500).
    stopped_save_answer_lost: bool,
    /// Evictions wait here for a permit before the node looks at any disk.
    evict_hold: Option<Arc<tokio::sync::Semaphore>>,
    /// Evictions wait here for a permit after deleting, before they measure the pool.
    evict_measure_hold: Option<Arc<tokio::sync::Semaphore>>,
    /// Evictions wait here for a permit after measuring the pool, before they answer.
    evict_answer_hold: Option<Arc<tokio::sync::Semaphore>>,
}

/// A Sandbox's local disk on the stub node, as the real node's sidecar records it, and the
/// pool space deleting it frees.
#[derive(Clone, Debug, PartialEq)]
struct StubDisk {
    generation: i64,
    restore_point_id: Option<Uuid>,
    dirty: bool,
    mib: i64,
}

/// The pool space a stub disk takes unless a test says otherwise.
const STUB_DISK_MIB: i64 = 2048;

#[derive(Clone)]
struct StubNodeState {
    /// How often Control told the node to ask again.
    asked_again: Arc<AtomicUsize>,
    node_id: String,
    /// Decision 3: Even test stub nodes hold ZERO S3 keys and use only Control-signed links!
    presigned: PresignedHttpClient,
    /// The stub's client for Control's internal listener and its URL, set once it enrolled.
    control: Arc<std::sync::OnceLock<(reqwest::Client, String)>>,
    behavior: Arc<Mutex<StubNodeBehavior>>,
    start_calls: Arc<AtomicUsize>,
    /// Autosaves whose upload was done before their answer is delayed.
    early_uploads: Arc<AtomicUsize>,
    last_start_req: Arc<Mutex<Option<NodeStartSandboxReq>>>,
    /// Mirrors real `ortam-node` sidecar tracking: updated ONLY after successful boot!
    sidecar_gens: Arc<Mutex<BTreeMap<Uuid, i64>>>,
    /// How large the disk of a Sandbox is that this node started, or is told to promote (the
    /// tests say); 20 GiB if it did neither. Its saves are of a disk of that size.
    disk_gib: Arc<Mutex<BTreeMap<Uuid, i32>>>,
    /// The local disks and the free space of the pool they are in.
    disks: Arc<Mutex<BTreeMap<Uuid, StubDisk>>>,
    /// The disks in quarantine, by quarantine id, with the Sandbox each is of: as a node
    /// reported them (the test reports as the node), until a discard removes one.
    quarantined: Arc<Mutex<BTreeMap<Uuid, Uuid>>>,
    /// The newest cluster epoch the node reported: it went through the restore fence of each.
    fence_epoch: Arc<AtomicI64>,
    pool_free_mib: Arc<Mutex<i64>>,
    /// What the node's group has left to wipe, as its reports say.
    wipe_debt_mib: Arc<Mutex<i64>>,
    /// The size of that group.
    pool_total_mib: Arc<AtomicI64>,
    /// Which start of the node process the stub's reports count for.
    node_start: Arc<AtomicI64>,
    /// How many measurements of its group the stub handed out.
    measurements: Arc<AtomicUsize>,
    evict_reqs: Arc<Mutex<Vec<NodeEvictDisksReq>>>,
    last_pack_id: Arc<Mutex<Option<Uuid>>>,
    last_pack_key_hex: Arc<Mutex<Option<String>>>,
    next_slot: Arc<AtomicUsize>,
    exec_calls: Arc<AtomicUsize>,
    cancel_calls: Arc<AtomicUsize>,
    delete_calls: Arc<AtomicUsize>,
    /// Saves of a stopped disk: every request with its arrival time, how many are in flight
    /// and the most seen at once.
    stopped_save_reqs: Arc<Mutex<Vec<(Instant, NodeSnapshotReq)>>>,
    stopped_saves_active: Arc<AtomicUsize>,
    max_stopped_saves_active: Arc<AtomicUsize>,
    snapshot_reqs: Arc<Mutex<Vec<NodeSnapshotReq>>>,
    /// Autosaves in flight on this node, per Sandbox, and the most seen at once (per node and
    /// per Sandbox).
    autosaves_active: Arc<Mutex<BTreeMap<Uuid, usize>>>,
    max_autosaves_active: Arc<AtomicUsize>,
    max_autosaves_active_per_sandbox: Arc<AtomicUsize>,
    /// Mirrors real `ortam-node`: Stop, Snapshot and Delete cancel the Sandbox's autosave.
    autosave_cancels: Arc<Mutex<BTreeSet<Uuid>>>,
}

/// Counts one in-flight autosave on the stub node until dropped.
struct ActiveAutosave {
    st: StubNodeState,
    sandbox_id: Uuid,
}

impl Drop for ActiveAutosave {
    fn drop(&mut self) {
        let mut active = self.st.autosaves_active.lock().unwrap();
        if let Some(n) = active.get_mut(&self.sandbox_id) {
            *n -= 1;
            if *n == 0 {
                active.remove(&self.sandbox_id);
            }
        }
    }
}

impl StubNodeState {
    fn new(node_id: &str) -> Self {
        Self {
            node_id: node_id.to_owned(),
            presigned: PresignedHttpClient::new().unwrap(),
            control: Arc::new(std::sync::OnceLock::new()),
            behavior: Arc::new(Mutex::new(StubNodeBehavior {
                stop_final_uploaded: true,
                ..Default::default()
            })),
            asked_again: Arc::default(),
            start_calls: Arc::new(AtomicUsize::new(0)),
            early_uploads: Arc::default(),
            last_start_req: Arc::new(Mutex::new(None)),
            sidecar_gens: Arc::new(Mutex::new(BTreeMap::new())),
            disk_gib: Arc::default(),
            disks: Arc::new(Mutex::new(BTreeMap::new())),
            quarantined: Arc::default(),
            fence_epoch: Arc::new(AtomicI64::new(1)),
            pool_free_mib: Arc::new(Mutex::new(400_000)),
            wipe_debt_mib: Arc::new(Mutex::new(0)),
            pool_total_mib: Arc::new(AtomicI64::new(480_000)),
            node_start: Arc::new(AtomicI64::new(1)),
            measurements: Arc::default(),
            evict_reqs: Arc::new(Mutex::new(Vec::new())),
            last_pack_id: Arc::new(Mutex::new(None)),
            last_pack_key_hex: Arc::new(Mutex::new(None)),
            next_slot: Arc::new(AtomicUsize::new(if node_id == "node-2" { 1000 } else { 1 })),
            exec_calls: Arc::new(AtomicUsize::new(0)),
            delete_calls: Arc::new(AtomicUsize::new(0)),
            cancel_calls: Arc::new(AtomicUsize::new(0)),
            stopped_save_reqs: Arc::new(Mutex::new(Vec::new())),
            stopped_saves_active: Arc::new(AtomicUsize::new(0)),
            max_stopped_saves_active: Arc::new(AtomicUsize::new(0)),
            snapshot_reqs: Arc::new(Mutex::new(Vec::new())),
            autosaves_active: Arc::new(Mutex::new(BTreeMap::new())),
            max_autosaves_active: Arc::new(AtomicUsize::new(0)),
            max_autosaves_active_per_sandbox: Arc::new(AtomicUsize::new(0)),
            autosave_cancels: Arc::new(Mutex::new(BTreeSet::new())),
        }
    }

    /// The pool's free space with the stamp of this look at it.
    fn measure_pool(&self) -> (i64, SpaceStamp) {
        let free = *self.pool_free_mib.lock().unwrap();
        let stamp = fresh_stamp(self.node_start.load(Ordering::SeqCst));
        self.measurements.fetch_add(1, Ordering::SeqCst);
        (free, stamp)
    }

    /// Mirrors real `ortam-node`: one autosave per Sandbox, a second one is refused. The
    /// counters record what Control asked for, including a refused second request.
    fn begin_autosave(&self, sandbox_id: Uuid) -> Option<ActiveAutosave> {
        let mut active = self.autosaves_active.lock().unwrap();
        let requested = active.get(&sandbox_id).copied().unwrap_or(0) + 1;
        self.max_autosaves_active_per_sandbox.fetch_max(requested, Ordering::SeqCst);
        let on_node: usize = active.values().sum::<usize>() + 1;
        self.max_autosaves_active.fetch_max(on_node, Ordering::SeqCst);
        if requested > 1 {
            return None;
        }
        active.insert(sandbox_id, 1);
        self.autosave_cancels.lock().unwrap().remove(&sandbox_id);
        Some(ActiveAutosave {
            st: self.clone(),
            sandbox_id,
        })
    }

    fn cancel_autosave(&self, sandbox_id: Uuid) {
        if self.autosaves_active.lock().unwrap().contains_key(&sandbox_id) {
            self.autosave_cancels.lock().unwrap().insert(sandbox_id);
        }
    }

    fn autosave_reqs(&self) -> Vec<NodeSnapshotReq> {
        self.snapshot_reqs
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.autosave)
            .cloned()
            .collect()
    }

    /// Enrolls the stub under its node id and serves its RPCs over mutual TLS.
    async fn spawn(self, enroller: &Enroller) -> (String, Self, NodeCreds) {
        let app = Router::new()
            .route("/internal/v1/sandboxes/start", post(stub_start))
            .route("/internal/v1/sandboxes/stop", post(stub_stop))
            .route("/internal/v1/sandboxes/snapshot", post(stub_snapshot))
            .route("/internal/v1/sandboxes/save-stopped", post(stub_save_stopped))
            .route("/internal/v1/sandboxes/delete", post(stub_delete))
            .route("/internal/v1/disks/evict", post(stub_evict))
            .route("/internal/v1/quarantine/promote", post(stub_promote_quarantine))
            .route("/internal/v1/quarantine/discard", post(stub_discard_quarantine))
            .route("/internal/v1/executions/run", post(stub_exec))
            .route("/internal/v1/executions/{id}/cancel", post(stub_cancel_exec))
            .route_layer(middleware::from_fn(only_control))
            .layer(middleware::from_fn_with_state(self.clone(), stub_hang_up))
            .with_state(self.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let creds = enroller.enroll(&self.node_id, &addr).await;
        let _ = self.control.set((creds.http.clone(), enroller.internal_url.clone()));
        let tls = ortam_pki::server_config(creds.tls.clone(), &enroller.ca_der, ClientCerts::Required).unwrap();
        tokio::spawn(ortam_pki::serve(listener, Some(tls), INTERNAL_LIMITS, app));
        (addr, self, creds)
    }
}

async fn stub_hang_up(State(st): State<StubNodeState>, req: Request, next: Next) -> Response {
    if st.behavior.lock().unwrap().hang_up {
        // Ends the connection's task, as a node process that dies here would.
        std::panic::resume_unwind(Box::new(()));
    }
    next.run(req).await
}

/// An address nothing listens on. Port 0 takes no connection; a port let go of could be another
/// test's listener by now.
async fn dead_addr() -> String {
    "127.0.0.1:0".to_owned()
}

/// Asks Control's internal listener, as the stub node, for an upload link (`path`).
async fn stub_ask_control<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
    st: &StubNodeState,
    path: &str,
    req: &Req,
) -> Resp {
    let (http, url) = st.control.get().expect("the stub node enrolled");
    let began = Instant::now();
    loop {
        let resp = http.post(format!("{url}{path}")).json(req).send().await.unwrap();
        if resp.status() == StatusCode::SERVICE_UNAVAILABLE && began.elapsed() < Duration::from_secs(5) {
            // As a node does (`ask_until`).
            st.asked_again.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        }
        assert!(resp.status().is_success(), "{path}: {}", resp.status());
        return resp.json().await.unwrap();
    }
}

/// The base image of the test cluster, as a manifest names it.
fn test_base() -> BaseRef {
    BaseRef::new(TEST_BASE, TEST_BASE_SHA256).unwrap()
}

/// A manifest of a disk of `slots` slots on `base` whose slot 0 is a chunk of `pack`.
fn one_chunk_manifest(base: BaseRef, slots: usize, pack: Uuid) -> RootManifest {
    let mut manifest = RootManifest {
        base,
        packs: vec![PackEntry {
            id: pack,
            nonce_prefix: [1; 8],
            chunks_per_object: ortam_proto::DEFAULT_CHUNKS_PER_OBJECT,
            stored_bytes: MAX_SEALED_CHUNK_BYTES as u64,
        }],
        slots: vec![Slot::Base; slots],
    };
    manifest.slots[0] = Slot::Chunk(ChunkRef {
        pack: 0,
        chunk_index: 0,
        offset: 0,
        length: MAX_SEALED_CHUNK_BYTES as u32,
        codec: Codec::Raw,
    });
    manifest
}

/// The length of the chunks stub nodes store.
const FAKE_CHUNK_BYTES: usize = 4096;

/// Where Control keeps the manifest of a save `node-1` was asked for.
fn manifest_key(req: &NodeSnapshotReq) -> String {
    format!("manifests/node-1/{}.bin.enc", req.target_restore_point_id)
}

/// `manifest` as if Control had verified it in object storage.
fn verified(manifest: RootManifest) -> VerifiedUpload {
    VerifiedUpload {
        manifest,
        manifest_stats: UploadedManifestStats {
            size_bytes: 128,
            sha256_hex: "00".repeat(32),
            md5_hex: "00".repeat(16),
        },
    }
}

/// What a save asks of a stub node.
struct FakeSave<'a> {
    sandbox_id: Uuid,
    generation: i64,
    op_id: Uuid,
    base_version: &'a str,
    base_sha256: &'a str,
    pack_id: Uuid,
    pack_chunks_per_object: u32,
    manifest_id: Uuid,
    manifest_key_hex: &'a str,
    /// The manifest it builds on.
    prev: Option<&'a ManifestRef>,
}

impl<'a> FakeSave<'a> {
    fn stop(req: &'a NodeStopSandboxReq) -> Self {
        Self {
            sandbox_id: req.sandbox_id,
            generation: req.generation,
            op_id: req.op_id,
            base_version: &req.base_version,
            base_sha256: &req.base_sha256,
            pack_id: req.target_pack_id,
            pack_chunks_per_object: req.target_pack_chunks_per_object,
            manifest_id: req.target_restore_point_id,
            manifest_key_hex: &req.target_manifest_key_hex,
            prev: req.prev_manifest.as_ref(),
        }
    }

    fn snapshot(req: &'a NodeSnapshotReq) -> Self {
        Self {
            sandbox_id: req.sandbox_id,
            generation: req.generation,
            op_id: req.snapshot_id,
            base_version: &req.base_version,
            base_sha256: &req.base_sha256,
            pack_id: req.target_pack_id,
            pack_chunks_per_object: req.target_pack_chunks_per_object,
            manifest_id: req.target_restore_point_id,
            manifest_key_hex: &req.target_manifest_key_hex,
            prev: req.prev_manifest.as_ref(),
        }
    }
}

/// Uploads a one-object pack of `slots`, and of the slots compaction moves, and its manifest as a
/// node does: through links asked for the lengths of what it has.
async fn write_fake_pack_and_manifest(
    st: &StubNodeState,
    save: FakeSave<'_>,
    slots: &[u32],
) -> (UploadedPackStats, UploadedManifestStats, RootManifest) {
    write_fake_save(st, save, slots).await.expect("the bucket took the manifest")
}

/// [`write_fake_pack_and_manifest`], or `None` when the bucket refused the manifest after the
/// pack's objects were stored (`bucket_full_after_pack`).
async fn write_fake_save(
    st: &StubNodeState,
    save: FakeSave<'_>,
    slots: &[u32],
) -> Option<(UploadedPackStats, UploadedManifestStats, RootManifest)> {
    let presigned = &st.presigned;
    let base = BaseRef::new(save.base_version, save.base_sha256).unwrap();
    let prev = match save.prev {
        Some(mref) => {
            let key: [u8; 32] = hex::decode(&mref.key_hex).unwrap().try_into().unwrap();
            let raw = presigned.get_url(&mref.get_url).await.unwrap();
            Some(open_manifest(&raw, &mref.sha256_hex, mref.manifest_id, &base, &key, MAX_SLOTS).unwrap())
        }
        None => None,
    };
    let slots = match &prev {
        Some(prev) => {
            let plan = SavePlan::of(Some(prev), slots);
            // What does not fit one object is left for another save, as when time runs out.
            if st.behavior.lock().unwrap().never_compacts {
                slots.to_vec()
            } else {
                plan.required().into_iter().chain(plan.optional()).take(save.pack_chunks_per_object as usize).collect()
            }
        }
        None => slots.to_vec(),
    };

    // One object holds every chunk of the pack. Control never opens a chunk: what matters is
    // that the manifest lays them out as they are stored.
    assert!((1..=save.pack_chunks_per_object as usize).contains(&slots.len()), "{slots:?}");
    let packed_bytes = slots.len() * FAKE_CHUNK_BYTES;
    let mut body = vec![0x5Au8; packed_bytes];
    body[..16].copy_from_slice(save.pack_id.as_bytes());
    let digest = UploadedObjectDigest {
        object_index: 0,
        size_bytes: packed_bytes as u64,
        sha256_hex: hex::encode(Sha256::digest(&body)),
        md5_hex: hex::encode(Md5::digest(&body)),
    };
    let asked: PresignUploadBatchResp = stub_ask_control(
        st,
        "/internal/v1/uploads/presign-batch",
        &PresignUploadBatchReq {
            sandbox_id: save.sandbox_id,
            generation: save.generation,
            op_id: save.op_id,
            pack_id: save.pack_id,
            first_object_index: 0,
            sizes: vec![packed_bytes as u64],
        },
    )
    .await;
    // A bucket that refuses an object fails the save, as on a node.
    presigned.put_create_only_link(&asked.links[0], Bytes::from(body)).await.ok()?;
    if st.behavior.lock().unwrap().bucket_full_after_pack {
        return None;
    }
    let stats = UploadedPackStats {
        chunk_count: slots.len() as u32,
        object_count: 1,
        packed_bytes: packed_bytes as u64,
        objects: vec![digest],
    };
    let read: Vec<ReadSlot> = (0..)
        .zip(&slots)
        .map(|(chunk_index, &slot)| {
            ReadSlot::Chunk(SealedChunk {
                slot,
                chunk_index,
                offset: chunk_index * FAKE_CHUNK_BYTES as u32,
                length: FAKE_CHUNK_BYTES as u32,
                codec: Codec::Zstd,
            })
        })
        .collect();
    let pack = PackEntry {
        id: save.pack_id,
        nonce_prefix: [1; 8],
        chunks_per_object: save.pack_chunks_per_object,
        stored_bytes: packed_bytes as u64,
    };
    let disk_gib = st.disk_gib.lock().unwrap().get(&save.sandbox_id).copied().unwrap_or(20);
    let mut manifest = RootManifest::next(&base, disk_gib as u32 * 1024, prev.as_ref(), Some(pack), &read).unwrap();
    let change = st.behavior.lock().unwrap().change_manifest;
    if let Some(change) = change {
        change(&mut manifest);
    }
    let key: [u8; 32] = hex::decode(save.manifest_key_hex).unwrap().try_into().unwrap();
    let (sealed, manifest_stats) = seal_manifest(&manifest, save.manifest_id, &key).unwrap();
    let link: PresignManifestPutResp = stub_ask_control(
        st,
        "/internal/v1/uploads/presign-manifest",
        &PresignManifestPutReq {
            sandbox_id: save.sandbox_id,
            generation: save.generation,
            op_id: save.op_id,
            manifest_id: save.manifest_id,
            size_bytes: sealed.len() as u64,
        },
    )
    .await;
    presigned.put_create_only_link(&link.link, sealed).await.ok()?;
    Some((stats, manifest_stats, manifest))
}

async fn stub_start(
    State(st): State<StubNodeState>,
    Json(req): Json<NodeStartSandboxReq>,
) -> Result<Json<NodeStartSandboxResp>, (StatusCode, Json<serde_json::Value>)> {
    let refused = |status: StatusCode| (status, Json(serde_json::json!({"error": "refused"})));
    st.start_calls.fetch_add(1, Ordering::SeqCst);
    *st.last_start_req.lock().unwrap() = Some(req.clone());
    let (delay, hold, fail, unheard, no_slot) = {
        let b = st.behavior.lock().unwrap();
        (b.start_delay_ms, b.start_hold.clone(), b.start_fail, b.start_refused_unheard, b.start_no_vm_slot)
    };
    if let Some(why) = st.behavior.lock().unwrap().start_try_later {
        let clearing = ortam_proto::NodeTryLater { error: why.into(), retry_after_secs: 37 };
        return Err((StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::to_value(clearing).unwrap())));
    }
    // Mirrors `warm_disk_usable`'s must-use part: at the generation Control expects, or above it
    // and below the Start's (`ahead_since`).
    let ahead_ok = |at: i64| req.expected_cache_generation.is_some_and(|expected| (expected..req.generation).contains(&at));
    if req.must_use_local_cache {
        let cur = st.sidecar_gens.lock().unwrap().get(&req.sandbox_id).copied();
        if !cur.is_some_and(ahead_ok) {
            return Err(refused(StatusCode::CONFLICT));
        }
    }
    if delay > 0 {
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
    if let Some(hold) = hold {
        hold.acquire().await.unwrap().forget();
    }
    if fail || unheard || no_slot {
        // As a node does, a Start refused before its VM exists leaves the disk and its record as
        // they are.
        return Err(refused(if unheard {
            StatusCode::INTERNAL_SERVER_ERROR
        } else if no_slot {
            StatusCode::TOO_MANY_REQUESTS
        } else {
            StatusCode::UNPROCESSABLE_ENTITY
        }));
    }
    // Mirrors `replaceable`: a cold Start never replaces a disk written since its last save, which
    // may be newer than any restore point (refused), and does not replace a clean disk saved as
    // another restore point; Control decides about that one first, and the Start is asked again.
    let held = st.disks.lock().unwrap().get(&req.sandbox_id).cloned().filter(|_| !req.must_use_local_cache);
    if held.as_ref().is_some_and(|d| d.dirty) {
        return Err(refused(StatusCode::UNPROCESSABLE_ENTITY));
    }
    let settling = held.is_some_and(|d| {
        d.restore_point_id.is_some_and(|rp| Some(rp) != req.restore_point_id && !req.replaceable_saved_as.contains(&rp))
    });
    if settling {
        let later = ortam_proto::NodeTryLater { error: ortam_proto::DISK_BEING_SETTLED.into(), retry_after_secs: 10 };
        return Err((StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::to_value(later).unwrap())));
    }
    // As a node does, the disk is made as large as Control says before the VM boots.
    st.disk_gib.lock().unwrap().insert(req.sandbox_id, req.disk_gib);
    // Mirror real node: a booted disk is recorded at the new generation.
    st.sidecar_gens
        .lock()
        .unwrap()
        .insert(req.sandbox_id, req.generation);
    // Mirrors `warm_disk_usable`: the local disk is booted when it is the newest copy there is
    // (at the generation Control expects), or the unwritten copy of the restore point.
    let warm = {
        let mut disks = st.disks.lock().unwrap();
        let held = disks.get(&req.sandbox_id).cloned();
        let warm = held.as_ref().is_some_and(|d| match req.must_use_local_cache {
            true => ahead_ok(d.generation),
            false => !d.dirty && d.restore_point_id.is_some() && d.restore_point_id == req.restore_point_id,
        });
        disks.insert(
            req.sandbox_id,
            // As the node's running record: written, saved as nothing.
            StubDisk {
                generation: req.generation,
                restore_point_id: None,
                dirty: true,
                mib: held.map_or(STUB_DISK_MIB, |d| d.mib),
            },
        );
        warm
    };
    Ok(Json(NodeStartSandboxResp {
        ok: true,
        restored_from_s3: req.restore_manifest.is_some() && !warm,
        restore_ms: 10,
        boot_ms: 50,
        vsock_socket: format!("/tmp/{}/{}.g{}.sock", st.node_id, req.sandbox_id, req.generation),
    }))
}

async fn stub_stop(
    State(st): State<StubNodeState>,
    Json(req): Json<NodeStopSandboxReq>,
) -> Result<Json<NodeStopSandboxResp>, StatusCode> {
    let refusal = {
        let mut b = st.behavior.lock().unwrap();
        b.stop_only_if_idle.push(req.only_if_idle);
        b.stop_refusal.filter(|_| req.only_if_idle.is_some())
    };
    if refusal.is_none() {
        st.cancel_autosave(req.sandbox_id);
    }
    let hold = st.behavior.lock().unwrap().stop_hold.clone();
    if let Some(hold) = hold {
        hold.acquire().await.unwrap().forget();
    }
    if refusal.is_some() {
        return Ok(Json(NodeStopSandboxResp {
            ok: false,
            idle_refusal: refusal,
            sync_ok: false,
            final_uploaded: false,
            captured_at: None,
            new_manifest_stats: None,
            new_pack_stats: None,
            error: Some("the idle Stop is refused".into()),
        }));
    }
    let (delay, http_500, uploaded, drop_prev, bad_stats, fixed_ts) = {
        let b = st.behavior.lock().unwrap();
        (
            b.stop_delay_ms,
            b.stop_http_500,
            b.stop_final_uploaded,
            b.stop_drop_prev_slots,
            b.stop_bad_stats,
            b.fixed_captured_at,
        )
    };
    if delay > 0 {
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
    if http_500 {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let captured_at = fixed_ts.unwrap_or_else(Utc::now);
    if !uploaded {
        return Ok(Json(NodeStopSandboxResp {
            ok: true,
            idle_refusal: None,
            sync_ok: true,
            final_uploaded: false,
            captured_at: Some(captured_at),
            new_manifest_stats: None,
            new_pack_stats: None,
            error: Some("simulated S3 outage".into()),
        }));
    }
    let slot = st.next_slot.fetch_add(1, Ordering::SeqCst) as u32;
    let save = FakeSave { prev: req.prev_manifest.as_ref().filter(|_| !drop_prev), ..FakeSave::stop(&req) };
    let (mut stats, m_stats, _manifest) = write_fake_pack_and_manifest(&st, save, &[slot]).await;
    if bad_stats {
        stats.packed_bytes = 999_999_999_999; // bogus size Control MUST reject (Decision 2)!
    }
    *st.last_pack_id.lock().unwrap() = Some(req.target_pack_id);
    *st.last_pack_key_hex.lock().unwrap() = Some(req.target_pack_key_hex.clone());
    if let Some(d) = st.disks.lock().unwrap().get_mut(&req.sandbox_id) {
        d.dirty = false;
        d.restore_point_id = Some(req.target_restore_point_id);
    }
    Ok(Json(NodeStopSandboxResp {
        ok: true,
        idle_refusal: None,
        sync_ok: true,
        final_uploaded: true,
        captured_at: Some(captured_at),
        new_manifest_stats: Some(m_stats),
        new_pack_stats: Some(stats),
        error: None,
    }))
}

async fn stub_snapshot(
    State(st): State<StubNodeState>,
    Json(req): Json<NodeSnapshotReq>,
) -> Result<Json<NodeSnapshotResp>, StatusCode> {
    st.snapshot_reqs.lock().unwrap().push(req.clone());
    let _active = if req.autosave {
        Some(st.begin_autosave(req.sandbox_id).ok_or(StatusCode::CONFLICT)?)
    } else {
        st.cancel_autosave(req.sandbox_id);
        None
    };
    let (delay, one_shot_fail, upload_then_fail, fixed_ts, slots, storage_down, unchanged, despite_cancel) = {
        let mut b = st.behavior.lock().unwrap();
        let d = b.snapshot_one_shot_delay_ms.take().unwrap_or(b.snapshot_delay_ms);
        (
            d,
            std::mem::take(&mut b.snapshot_one_shot_fail),
            b.snapshot_upload_then_fail,
            b.fixed_captured_at,
            b.snapshot_slots.clone(),
            b.snapshot_storage_down,
            b.autosave_unchanged,
            b.autosave_finishes_despite_cancel,
        )
    };
    // A node that finishes despite a cancel has its upload done, links and all, before the
    // cancel reaches it; only its answer comes late.
    let upload = || async {
        let slots = slots
            .clone()
            .unwrap_or_else(|| vec![st.next_slot.fetch_add(1, Ordering::SeqCst) as u32]);
        write_fake_save(&st, FakeSave::snapshot(&req), &slots).await
    };
    let uploads_first =
        req.autosave && despite_cancel && !unchanged && !storage_down && !one_shot_fail;
    let uploaded_first = if uploads_first { Some(upload().await) } else { None };
    st.early_uploads.fetch_add(usize::from(uploads_first), Ordering::SeqCst);
    if delay > 0 {
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
    if req.autosave && st.autosave_cancels.lock().unwrap().remove(&req.sandbox_id) && !despite_cancel
    {
        return Err(StatusCode::CONFLICT);
    }
    if storage_down || one_shot_fail {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let captured_at = fixed_ts.unwrap_or_else(Utc::now);
    if req.autosave && unchanged {
        return Ok(Json(NodeSnapshotResp {
            ok: true,
            pause_ms: 5,
            rounds: 0,
            staged_bytes: 0,
            queued_ms: 0,
            compared: false,
            captured_at,
            manifest_stats: None,
            new_pack_stats: None,
            unchanged: true,
            incremental: true,
            changed_bytes: 0,
            upload_ms: 0,
            node_ms: 6,
        }));
    }
    let Some((stats, m_stats, _manifest)) = (match uploaded_first {
        Some(done) => done,
        None => upload().await,
    }) else {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
    *st.last_pack_id.lock().unwrap() = Some(req.target_pack_id);
    *st.last_pack_key_hex.lock().unwrap() = Some(req.target_pack_key_hex.clone());
    if upload_then_fail {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    Ok(Json(NodeSnapshotResp {
        ok: true,
        pause_ms: 5,
        rounds: 0,
        staged_bytes: 0,
        queued_ms: 0,
        compared: false,
        captured_at,
        manifest_stats: Some(m_stats),
        new_pack_stats: Some(stats),
        unchanged: false,
        incremental: req.prev_manifest.is_some(),
        changed_bytes: 3 * GRANULE_BYTES,
        upload_ms: 7,
        node_ms: 13,
    }))
}

/// Mirrors real `ortam-node`: it saves only a disk at rest at the generation Control names,
/// checked before the upload and again after it, so a Start or Delete in between wins.
async fn stub_save_stopped(
    State(st): State<StubNodeState>,
    Json(req): Json<NodeSnapshotReq>,
) -> Result<Json<NodeSnapshotResp>, StatusCode> {
    struct Active(Arc<AtomicUsize>);
    impl Drop for Active {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    // Mirrors `stopped_disk_wanted`: at the generation it ran as, or where a save whose answer
    // was lost, or a failed Start, recorded it: up to Control's generation.
    let disk_at_rest = || {
        let recorded = st.sidecar_gens.lock().unwrap().get(&req.sandbox_id).copied();
        recorded.is_some_and(|g| (req.generation..=req.authoritative_generation).contains(&g))
    };
    st.stopped_save_reqs.lock().unwrap().push((Instant::now(), req.clone()));
    if !disk_at_rest() {
        return Err(StatusCode::CONFLICT);
    }
    let active = st.stopped_saves_active.fetch_add(1, Ordering::SeqCst) + 1;
    let _active = Active(st.stopped_saves_active.clone());
    st.max_stopped_saves_active.fetch_max(active, Ordering::SeqCst);
    let (hold, storage_down, despite_moved_disk, unchanged) = {
        let b = st.behavior.lock().unwrap();
        (
            b.stopped_save_hold.clone(),
            b.snapshot_storage_down,
            b.stopped_save_despite_moved_disk,
            b.stopped_disk_unchanged,
        )
    };
    if let Some(hold) = hold {
        hold.acquire().await.unwrap().forget();
    }
    if storage_down {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    if !despite_moved_disk && !disk_at_rest() {
        return Err(StatusCode::CONFLICT);
    }
    // Mirrors `note_saved`: the saved disk is recorded at Control's generation, unless the disk
    // is another one by now (a save made despite a moved disk records nothing).
    let at_controls_generation = || {
        if !disk_at_rest() {
            return;
        }
        st.sidecar_gens.lock().unwrap().insert(req.sandbox_id, req.authoritative_generation);
        if let Some(d) = st.disks.lock().unwrap().get_mut(&req.sandbox_id) {
            d.generation = req.authoritative_generation;
        }
    };
    if unchanged {
        if disk_at_rest()
            && let Some(d) = st.disks.lock().unwrap().get_mut(&req.sandbox_id)
        {
            (d.dirty, d.restore_point_id) = (false, req.prev_restore_point_id);
        }
        at_controls_generation();
        return Ok(Json(NodeSnapshotResp {
            ok: true,
            pause_ms: 0,
            rounds: 0,
            staged_bytes: 0,
            queued_ms: 0,
            compared: false,
            captured_at: Utc::now(),
            manifest_stats: None,
            new_pack_stats: None,
            unchanged: true,
            incremental: true,
            changed_bytes: 0,
            upload_ms: 0,
            node_ms: 2,
        }));
    }
    let slot = st.next_slot.fetch_add(1, Ordering::SeqCst) as u32;
    let (stats, m_stats, _manifest) =
        write_fake_pack_and_manifest(&st, FakeSave::snapshot(&req), &[slot]).await;
    // Mirrors `note_saved`: nothing is recorded of a disk that moved meanwhile.
    if disk_at_rest()
        && let Some(d) = st.disks.lock().unwrap().get_mut(&req.sandbox_id)
    {
        d.dirty = false;
        d.restore_point_id = Some(req.target_restore_point_id);
    }
    at_controls_generation();
    if st.behavior.lock().unwrap().stopped_save_answer_lost {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    Ok(Json(NodeSnapshotResp {
        ok: true,
        pause_ms: 0,
        rounds: 0,
        staged_bytes: 0,
        queued_ms: 0,
        compared: false,
        captured_at: Utc::now(),
        manifest_stats: Some(m_stats),
        new_pack_stats: Some(stats),
        unchanged: false,
        incremental: req.prev_manifest.is_some(),
        changed_bytes: GRANULE_BYTES,
        upload_ms: 7,
        node_ms: 9,
    }))
}

async fn stub_delete(
    State(st): State<StubNodeState>,
    Json(req): Json<NodeDeleteSandboxReq>,
) -> Result<Json<NodeDeleteSandboxResp>, StatusCode> {
    st.delete_calls.fetch_add(1, Ordering::SeqCst);
    let (http_500, keeps_disk, hold) = {
        let b = st.behavior.lock().unwrap();
        (b.delete_http_500, b.delete_keeps_disk, b.delete_hold.clone())
    };
    if let Some(hold) = hold {
        hold.acquire().await.unwrap().forget();
    }
    if http_500 {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    st.cancel_autosave(req.sandbox_id);
    if !keeps_disk {
        st.sidecar_gens.lock().unwrap().remove(&req.sandbox_id);
        st.disks.lock().unwrap().remove(&req.sandbox_id);
    }
    Ok(Json(NodeDeleteSandboxResp {
        ok: true,
        vm_stopped: true,
        lv_removed: !keeps_disk,
    }))
}

/// Mirrors real `ortam-node`: deletes the named disks in order until the pool has the room,
/// and only a disk that is unwritten at exactly the generation and restore point named.
async fn stub_evict(
    State(st): State<StubNodeState>,
    Json(req): Json<NodeEvictDisksReq>,
) -> Json<NodeEvictDisksResp> {
    st.evict_reqs.lock().unwrap().push(req.clone());
    let hold = st.behavior.lock().unwrap().evict_hold.clone();
    if let Some(hold) = hold {
        hold.acquire().await.unwrap().forget();
    }
    let mut evicted = Vec::new();
    {
        let mut disks = st.disks.lock().unwrap();
        let mut free = st.pool_free_mib.lock().unwrap();
        let mut still_evictable: i64 = req.disks.iter().filter_map(|d| disks.get(&d.sandbox_id)).map(|d| d.mib).sum();
        for named in &req.disks {
            let cannot_make_room = req.all_or_nothing && free.saturating_add(still_evictable) < req.want_free_mib;
            if *free >= req.want_free_mib || cannot_make_room || evicted.len() == ortam_proto::MAX_EVICTIONS_PER_REQUEST {
                break;
            }
            still_evictable -= disks.get(&named.sandbox_id).map_or(0, |d| d.mib);
            let agrees = disks.get(&named.sandbox_id).is_some_and(|d| {
                !d.dirty && d.generation == named.generation && d.restore_point_id == Some(named.restore_point_id)
            });
            if agrees {
                *free += disks.remove(&named.sandbox_id).unwrap().mib;
                st.sidecar_gens.lock().unwrap().remove(&named.sandbox_id);
                evicted.push(named.sandbox_id);
            }
        }
    }
    let (measure_hold, answer_hold) = {
        let b = st.behavior.lock().unwrap();
        (b.evict_measure_hold.clone(), b.evict_answer_hold.clone())
    };
    if let Some(hold) = measure_hold {
        hold.acquire().await.unwrap().forget();
    }
    let (free_disk_mib, space_stamp) = st.measure_pool();
    if let Some(hold) = answer_hold {
        hold.acquire().await.unwrap().forget();
    }
    Json(NodeEvictDisksResp {
        evicted,
        total_disk_mib: st.pool_total_mib.load(Ordering::SeqCst),
        free_disk_mib,
        lane_mib: vec![0, 0],
        wipe_debt_mib: 0,
        space_stamp,
    })
}

async fn stub_promote_quarantine(
    State(st): State<StubNodeState>,
    Json(req): Json<NodePromoteQuarantineReq>,
) -> Result<Json<NodePromoteQuarantineResp>, (StatusCode, Json<serde_json::Value>)> {
    if st.behavior.lock().unwrap().promote_space_being_cleared {
        let clearing = ortam_proto::NodeTryLater { error: ortam_proto::SPACE_BEING_CLEARED.into(), retry_after_secs: 37 };
        return Err((StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::to_value(clearing).unwrap())));
    }
    let slot = st.next_slot.fetch_add(1, Ordering::SeqCst) as u32;
    let save = FakeSave {
        sandbox_id: req.sandbox_id,
        generation: req.generation,
        op_id: req.op_id,
        base_version: &req.base_version,
        base_sha256: &req.base_sha256,
        pack_id: req.target_pack_id,
        pack_chunks_per_object: req.target_pack_chunks_per_object,
        manifest_id: req.target_restore_point_id,
        manifest_key_hex: &req.target_manifest_key_hex,
        prev: None,
    };
    let (stats, m_stats, _manifest) = write_fake_pack_and_manifest(&st, save, &[slot]).await;
    let hold = st.behavior.lock().unwrap().promote_hold.clone();
    if let Some((uploaded, hold)) = hold {
        uploaded.store(true, Ordering::SeqCst);
        hold.acquire().await.unwrap().forget();
    }
    Ok(Json(NodePromoteQuarantineResp {
        ok: true,
        captured_at: Utc::now(),
        manifest_stats: Some(m_stats),
        new_pack_stats: Some(stats),
        error: None,
    }))
}

async fn stub_discard_quarantine(
    State(st): State<StubNodeState>,
    Json(req): Json<NodeDiscardQuarantineReq>,
) -> Json<NodeDiscardQuarantineResp> {
    // As a node does, a disk that is gone already counts as removed.
    st.quarantined.lock().unwrap().remove(&req.quarantine_id);
    Json(NodeDiscardQuarantineResp {
        ok: true,
        removed: true,
    })
}

async fn stub_exec(
    State(st): State<StubNodeState>,
    Json(req): Json<NodeExecReq>,
) -> Json<NodeExecStatusResp> {
    st.exec_calls.fetch_add(1, Ordering::SeqCst);
    Json(NodeExecStatusResp {
        exec_id: req.exec_id,
        finished: false,
        outcome: None,
        exit_code: None,
        stdout_bytes: 0,
        stderr_bytes: 0,
        stdout_truncated: false,
        stderr_truncated: false,
    })
}

/// Mirrors real `ortam-node`: it delivers the kill and answers; the Execution's outcome comes
/// with its completion, which the test sends as the node.
async fn stub_cancel_exec(
    State(st): State<StubNodeState>,
    Json(_req): Json<NodeExecCancelReq>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    st.cancel_calls.fetch_add(1, Ordering::SeqCst);
    let hold = st.behavior.lock().unwrap().cancel_hold.clone();
    if let Some(hold) = hold {
        let _permit = hold.acquire().await.unwrap();
    }
    if st.behavior.lock().unwrap().cancel_fail {
        return Err(StatusCode::BAD_GATEWAY);
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// How long the tests' Control waits for a Start: the least wait longer than any stub node takes
/// to answer (4 s) and than a connection to a node that does not answer may take to fail (10 s),
/// the rest short.
const TEST_START_BOUNDS: StartBounds = StartBounds {
    least: Duration::from_secs(12),
    silent: Duration::from_secs(2),
    ceiling: Duration::from_secs(60),
    // Room for a node that does not answer (10 s) and the least wait after it.
    answered_within: Duration::from_secs(30),
    poll: Duration::from_millis(100),
};

struct TestCluster {
    _pg: Arc<EphemeralPg>,
    _s3_dir: TempDir,
    db: PgPool,
    master_keys: MasterKeyring,
    fault_store: Arc<FaultableStore>,
    store: Arc<dyn BlobStore>,
    /// Control's two handles on `fault_store`.
    foreground: Arc<Handle>,
    background: Arc<Handle>,
    base_url: String,
    /// Sends the bootstrap operator key with every request.
    http: reqwest::Client,
    /// The bootstrap operator key, as `ortam-control bootstrap` wrote it to its key file.
    bootstrap_key: String,
    /// `host:port` of the stub nodes' RPC listeners.
    n1_addr: String,
    n1: StubNodeState,
    n2_addr: String,
    n2: StubNodeState,
    enroller: Enroller,
    /// Control's own TLS identity, for serving a second internal listener.
    control_tls: Arc<Identity>,
    /// The enrolled nodes the test can act as.
    nodes: Mutex<BTreeMap<String, NodeCreds>>,
    /// The Control state behind `base_url`, for driving autosaves directly.
    control: ControlState,
    /// How old the oldest backup this cluster's backup job keeps is, at every report.
    backup_retention_secs: i64,
    /// Whether the backup job still runs (`backup_job_runs`); a test of a missing or failing
    /// job turns it off.
    backup_job: AtomicBool,
    autosave_scheduler: Option<tokio::task::JoinHandle<()>>,
}

/// Serves Control's internal routes for `st` on a new TLS listener, as `ortam-control` does.
async fn serve_internal(st: &ControlState, control_tls: &Arc<Identity>) -> Enroller {
    serve_internal_app(st, control_tls, INTERNAL_LIMITS, build_internal_router(st.clone(), st.db.clone()), None).await
}

/// Serves `app`, a router for Control's internal listener, the way that listener is served.
/// With `seen_from`, every client counts as that network address instead of loopback.
async fn serve_internal_app(
    st: &ControlState,
    control_tls: &Arc<Identity>,
    limits: Limits,
    app: Router,
    seen_from: Option<std::net::IpAddr>,
) -> Enroller {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let tls = ortam_pki::server_config(control_tls.clone(), st.ca.cert_der(), ClientCerts::Optional).unwrap();
    match seen_from {
        Some(source) => tokio::spawn(ortam_pki::serve_seen_from(listener, Some(tls), limits, app, source)),
        None => tokio::spawn(ortam_pki::serve(listener, Some(tls), limits, app)),
    };
    let hosts = Arc::new(Hosts::default());
    Enroller {
        db: st.db.clone(),
        internal_url: hosts.url(CONTROL_NAME, &addr, "").unwrap(),
        hosts,
        ca_der: st.ca.cert_der().to_vec(),
    }
}

/// Whether `body` is Start's refusal to recover a Lost Sandbox it was not told to recover.
fn is_lost_refusal(body: &serde_json::Value) -> bool {
    body["error"]
        .as_str()
        .is_some_and(|error| error.starts_with("sandbox is Lost and is recovered only when asked to"))
}

impl TestCluster {
    async fn start(gc_grace_secs: i64, node_timeout_secs: u64) -> Self {
        Self::start_with_options(gc_grace_secs, 0, node_timeout_secs, 300).await
    }

    async fn start_with_options(
        gc_grace_secs: i64,
        backup_retention_secs: i64,
        node_timeout_secs: u64,
        presign_put_ttl_secs: u64,
    ) -> Self {
        Self::start_full(
            gc_grace_secs,
            backup_retention_secs,
            node_timeout_secs,
            presign_put_ttl_secs,
            Duration::ZERO,
            false,
            Duration::ZERO,
            false,
        )
        .await
    }

    /// Autosave on with `interval` and at most 2 per node. With `scheduler` the real loop runs;
    /// without it tests drive single autosaves through `autosave_sandbox`.
    async fn start_autosave(interval: Duration, scheduler: bool) -> Self {
        Self::start_full(0, 0, 0, 300, interval, scheduler, Duration::ZERO, false).await
    }

    /// Retries of a failed Final upload on, first after `base` and at most 2 per node. With
    /// `retry_loop` the real loop runs; without it tests drive single retries through
    /// `retry_stopped_save`.
    async fn start_save_retry(base: Duration, retry_loop: bool) -> Self {
        Self::start_full(0, 0, 0, 300, Duration::ZERO, false, base, retry_loop).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_full(
        gc_grace_secs: i64,
        backup_retention_secs: i64,
        node_timeout_secs: u64,
        presign_put_ttl_secs: u64,
        autosave_interval: Duration,
        autosave_scheduler: bool,
        save_retry_base: Duration,
        save_retry_loop: bool,
    ) -> Self {
        Self::start_on(
            fresh_database().await,
            gc_grace_secs,
            backup_retention_secs,
            node_timeout_secs,
            presign_put_ttl_secs,
            autosave_interval,
            autosave_scheduler,
            save_retry_base,
            save_retry_loop,
        )
        .await
    }

    /// `start_full` on a database of the caller's choosing.
    #[allow(clippy::too_many_arguments)]
    async fn start_on(
        (pg, db_url): (Arc<EphemeralPg>, String),
        gc_grace_secs: i64,
        backup_retention_secs: i64,
        node_timeout_secs: u64,
        presign_put_ttl_secs: u64,
        autosave_interval: Duration,
        autosave_scheduler: bool,
        save_retry_base: Duration,
        save_retry_loop: bool,
    ) -> Self {
        let db = PgPoolOptions::new()
            .max_connections(16)
            .connect(&db_url)
            .await
            .expect("connect ephemeral pg test db");
        let master_keys = MasterKeyring::from_single(1, [0x42u8; 32]).expect("test master key");
        capture_logs();
        migrate(&db).await.expect("migrate");
        let key_dir = tempfile::tempdir().unwrap();
        let key_file = key_dir.path().join("operator.key");
        auth::bootstrap(&db, &master_keys, "default", &key_file)
            .await
            .expect("bootstrap");
        let bootstrap_key = std::fs::read_to_string(&key_file).unwrap().trim_end().to_owned();
        let (ca_key, ca_pub) = open_db(&db, &master_keys).await.expect("open_db");
        let oldest_backup = chrono::Utc::now() - chrono::Duration::seconds(backup_retention_secs);
        report_backup_ok(&db, oldest_backup).await.expect("report_backup_ok");
        let test_kernel = BaseManifest {
            kind: bases::Kind::Kernel,
            version: TEST_KERNEL.into(),
            sha256: TEST_KERNEL_SHA256.into(),
            size_bytes: 512 << 20,
        };
        bases::register(&db, &test_kernel, &base_object_key(TEST_KERNEL, TEST_KERNEL_SHA256))
            .await
            .expect("register the test kernel");
        let test_base = BaseManifest {
            kind: bases::Kind::Base,
            version: TEST_BASE.into(),
            sha256: TEST_BASE_SHA256.into(),
            size_bytes: 4 << 30,
        };
        let is_default = bases::register(&db, &test_base, &base_object_key(TEST_BASE, TEST_BASE_SHA256))
            .await
            .expect("register the test base");
        assert!(is_default, "the first registered base is the default");

        let s3_dir = tempfile::tempdir().unwrap();
        let fault_store = Arc::new(FaultableStore::new(s3_dir.path()));
        let foreground = Arc::new(Handle::new(fault_store.clone()));
        let background = Arc::new(Handle::new(fault_store.clone()));
        let store: Arc<dyn BlobStore> = foreground.clone();

        let ca = Arc::new(cluster_ca::load_cluster_ca(&db, &master_keys).await.expect("cluster CA"));
        let control_tls = cluster_ca::control_identity(ca.clone()).unwrap();
        let st = ControlState {
            db: db.clone(),
            store: store.clone(),
            background_store: background.clone(),
            node_rpc: NodeRpc::new(control_tls.clone(), &ca, Duration::from_secs(10)).unwrap(),
            ca: ca.clone(),
            node_cert_lifetime: CERT_LIFETIME,
            // Control's default where the test runs no heartbeat sweeper.
            node_timeout_secs: if node_timeout_secs > 0 { node_timeout_secs } else { 60 },
            // Control has been up longer than its node timeout: a fence-confirm is judged by
            // what it heard (`a_fence_confirm_right_after_control_starts_needs_force`).
            refused_contacts: Arc::new(cluster_ca::RefusedContacts::since(None)),
            master_keys: master_keys.clone(),
            host_ca_key: Arc::new(ca_key),
            host_ca_pub_openssh: ca_pub,
            throttle: Arc::new(Throttle::new(throttle::MAX_FAILURES, throttle::WINDOW)),
            wal_archive: Arc::default(),
            output_waiters: ortam_control::executions::output_waiters(),
            sandbox_deleted: Arc::default(),
            cleanup_asked: Arc::default(),
            generated_name: ortam_control::sandboxes::generated_name,
            gc_grace_secs,
            backup_max_age_secs: 172_800,
            bucket_limits: HETZNER,
            bucket_count: Arc::default(),
            presign_put_ttl_secs,
            presign_get_ttl_secs: 600,
            autosave_interval,
            autosave_max_per_node: 2,
            save_retry_base,
            idle_stop_default_secs: Some(600),
            idle_busy_above: ortam_proto::BusyAbove { cpu_ms_per_min: 3000, net_bytes_per_min: 256, disk_read_bytes_per_min: 4 << 20, disk_written_bytes_per_min: 1 << 20 },
            disk_free_target_pct: 10,
            vcpus_per_thread: 2.0,
            disk_limits: DiskLimits { default_gib: 20, max_gib: 50 },
            gc_interval: Duration::ZERO,
            gc: Default::default(),
            api_certificate_expires_at: None,
            shutting_down: Default::default(),
            starts: Arc::new(StartWatch::new(TEST_START_BOUNDS)),
        };
        let enroller = serve_internal(&st, &control_tls).await;
        let (n1_addr, n1, n1_creds) = StubNodeState::new("node-1").spawn(&enroller).await;
        let (n2_addr, n2, n2_creds) = StubNodeState::new("node-2").spawn(&enroller).await;
        if node_timeout_secs > 0 {
            spawn_heartbeat_sweeper(st.clone(), node_timeout_secs);
        }
        let autosave_scheduler = if autosave_scheduler {
            spawn_autosave_scheduler(st.clone())
        } else {
            None
        };
        if save_retry_loop {
            spawn_save_retry_loop(st.clone()).expect("the retry loop needs a base delay");
        }
        let control = st.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(ortam_pki::serve(listener, None, PUBLIC_LIMITS, build_router(st)));

        let c = Self {
            _pg: pg,
            _s3_dir: s3_dir,
            db,
            master_keys,
            fault_store,
            store,
            foreground,
            background,
            base_url,
            http: client_with_key(&bootstrap_key),
            bootstrap_key,
            n1_addr,
            n1,
            n2_addr,
            n2,
            enroller,
            control_tls,
            nodes: Mutex::new(BTreeMap::from([
                ("node-1".to_owned(), n1_creds),
                ("node-2".to_owned(), n2_creds),
            ])),
            control,
            backup_retention_secs,
            backup_job: AtomicBool::new(true),
            autosave_scheduler,
        };
        c.heartbeat("node-1", vec![], vec![]).await;
        c.heartbeat("node-2", vec![], vec![]).await;
        c
    }

    /// Enrolls another node, whose RPC listener would be at `rpc_addr`.
    async fn enroll(&self, node_id: &str, rpc_addr: &str) -> NodeCreds {
        let creds = self.enroller.enroll(node_id, rpc_addr).await;
        self.nodes.lock().unwrap().insert(node_id.to_owned(), creds.clone());
        creds
    }

    /// Enrolls and serves another stub node.
    async fn spawn_node(&self, node_id: &str) -> (String, StubNodeState) {
        let (addr, stub, creds) = StubNodeState::new(node_id).spawn(&self.enroller).await;
        self.nodes.lock().unwrap().insert(node_id.to_owned(), creds);
        (addr, stub)
    }

    /// Moves where Control calls a node, as re-enrolling it at another address would.
    async fn set_rpc_addr(&self, node_id: &str, rpc_addr: &str) {
        sqlx::query("UPDATE nodes SET rpc_addr = $2 WHERE id = $1")
            .bind(node_id)
            .bind(rpc_addr)
            .execute(&self.db)
            .await
            .unwrap();
    }

    fn creds(&self, node_id: &str) -> NodeCreds {
        let nodes = self.nodes.lock().unwrap();
        nodes.get(node_id).unwrap_or_else(|| panic!("{node_id} is not enrolled")).clone()
    }

    /// A request to the internal listener as the enrolled node `node_id`.
    fn internal(&self, node_id: &str, path: &str) -> reqwest::RequestBuilder {
        self.creds(node_id).http.post(format!("{}{path}", self.enroller.internal_url))
    }

    /// The stamp of a report `node_id` makes now: of its stub's node start, if it has a stub.
    fn stamp_of(&self, node_id: &str) -> SpaceStamp {
        match node_id {
            "node-1" => self.n1.measure_pool().1,
            "node-2" => self.n2.measure_pool().1,
            _ => fresh_stamp(1),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn heartbeat_custom(
        &self,
        node_id: &str,
        free_disk_mib: i64,
        activations: Vec<NodeActivationReport>,
        cached_sandboxes: Vec<CachedSandboxEntry>,
        quarantined_disks: Vec<QuarantinedDiskReport>,
        journal_ended_pairs: BTreeMap<Uuid, (i64, i64)>,
        observed_cluster_epoch: i64,
        observed_barrier_token: Option<Uuid>,
        acked_revocation_ids: Vec<Uuid>,
    ) -> NodeHeartbeatResp {
        self.note_reported(node_id, observed_cluster_epoch, &quarantined_disks);
        let req = NodeHeartbeatReq {
            ssh_host_pubkey: None,
            total_vcpus: 16,
            vm_slots: 60,
            total_ram_mib: 62000,
            total_disk_mib: 960000,
            free_ram_mib: 50000,
            free_disk_mib,
            lane_mib: vec![0, 0],
            wipe_debt_mib: 0,
            wipe_eta_secs: 0,
            wipe_fault: None,
            foreign_disk_mib: 0,
            storage_fault: None,
            saves: Default::default(),
        lab_group: false,
            activations,
            cached_sandboxes,
            quarantined_disks,
            journal_ended_pairs,
            observed_cluster_epoch,
            observed_barrier_token,
            acked_revocation_ids,
            // As a node in service does: it fetched the default base when it first reported.
            bases: vec![HeldBase {
                version: TEST_BASE.into(),
                sha256: TEST_BASE_SHA256.into(),
            }],
            local_disks_quarantined: false,
            network_fault: None,
            ssh_sessions_unknown: false,
            space_stamp: self.stamp_of(node_id),
        };
        let resp = self
            .internal(node_id, "/internal/v1/nodes/heartbeat")
            .json(&req)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        resp.json().await.unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    async fn heartbeat_with_epoch_token(
        &self,
        node_id: &str,
        activations: Vec<NodeActivationReport>,
        cached_sandboxes: Vec<CachedSandboxEntry>,
        journal_ended_gens: BTreeMap<Uuid, i64>,
        observed_cluster_epoch: i64,
        observed_barrier_token: Option<Uuid>,
        acked_revocation_ids: Vec<Uuid>,
    ) -> NodeHeartbeatResp {
        let ep = observed_cluster_epoch.max(1);
        let ended_pairs: BTreeMap<Uuid, (i64, i64)> = journal_ended_gens
            .into_iter()
            .map(|(k, g)| (k, (ep, g)))
            .collect();
        self.heartbeat_custom(
            node_id,
            880000,
            activations,
            cached_sandboxes,
            vec![],
            ended_pairs,
            observed_cluster_epoch,
            observed_barrier_token,
            acked_revocation_ids,
        )
        .await
    }

    async fn heartbeat_with_hwm(
        &self,
        node_id: &str,
        activations: Vec<NodeActivationReport>,
        cached_sandboxes: Vec<CachedSandboxEntry>,
        journal_high_water_marks: BTreeMap<Uuid, i64>,
        acked_revocation_ids: Vec<Uuid>,
    ) -> NodeHeartbeatResp {
        self.heartbeat_with_epoch_token(
            node_id,
            activations,
            cached_sandboxes,
            journal_high_water_marks,
            1,
            None,
            acked_revocation_ids,
        )
        .await
    }

    async fn heartbeat_full(
        &self,
        node_id: &str,
        activations: Vec<NodeActivationReport>,
        cached_sandboxes: Vec<CachedSandboxEntry>,
        acked_revocation_ids: Vec<Uuid>,
    ) -> NodeHeartbeatResp {
        self.heartbeat_with_hwm(
            node_id,
            activations,
            cached_sandboxes,
            BTreeMap::new(),
            acked_revocation_ids,
        )
        .await
    }

    async fn heartbeat(
        &self,
        node_id: &str,
        activations: Vec<NodeActivationReport>,
        acked_revocation_ids: Vec<Uuid>,
    ) -> NodeHeartbeatResp {
        self.heartbeat_full(node_id, activations, vec![], acked_revocation_ids)
            .await
    }

    async fn create_sandbox(&self, body: serde_json::Value) -> (u16, serde_json::Value) {
        let r = self
            .http
            .post(format!("{}/v1/sandboxes", self.base_url))
            .json(&body)
            .send()
            .await
            .unwrap();
        (r.status().as_u16(), r.json().await.unwrap())
    }

    async fn get_sandbox(&self, id: Uuid) -> serde_json::Value {
        self.http
            .get(format!("{}/v1/sandboxes/{id}", self.base_url))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    /// A plain Start, which never recovers a Lost Sandbox. A test that starts a Lost one
    /// says so with `recover_sandbox`: this panics on Start's refusal to recover, so no test
    /// takes that refusal for the one it means to check.
    #[track_caller]
    fn start_sandbox(&self, id: Uuid, pref: Option<&str>) -> impl Future<Output = (u16, serde_json::Value)> + '_ {
        let caller = std::panic::Location::caller();
        let request = serde_json::json!({ "preferred_node_id": pref });
        async move {
            let (status, body) = self.start_with(id, request).await;
            assert!(!is_lost_refusal(&body), "{caller}: a plain Start of a Lost Sandbox; use recover_sandbox: {body}");
            (status, body)
        }
    }

    /// A Start that may recover a Lost Sandbox (`"recover": true`).
    async fn recover_sandbox(&self, id: Uuid, pref: Option<&str>) -> (u16, serde_json::Value) {
        self.start_with(id, serde_json::json!({ "preferred_node_id": pref, "recover": true })).await
    }

    async fn start_with(&self, id: Uuid, body: serde_json::Value) -> (u16, serde_json::Value) {
        let r = self
            .http
            .post(format!("{}/v1/sandboxes/{id}/start", self.base_url))
            .json(&body)
            .send()
            .await
            .unwrap();
        (r.status().as_u16(), r.json().await.unwrap())
    }

    async fn stop_sandbox(&self, id: Uuid) -> (u16, serde_json::Value) {
        let r = self
            .http
            .post(format!("{}/v1/sandboxes/{id}/stop", self.base_url))
            .send()
            .await
            .unwrap();
        (r.status().as_u16(), r.json().await.unwrap())
    }

    async fn mark_restored(&self) -> MarkRestoredReport {
        let timeline = current_pg_timeline(&self.db).await.unwrap();
        mark_restored(&self.db, timeline, &[], None).await.unwrap()
    }

    async fn cluster_status(&self) -> serde_json::Value {
        self.http
            .get(format!("{}/v1/cluster/status", self.base_url))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    /// The backup job: a backup succeeded, and the oldest one still kept is
    /// `backup_retention_secs` old.
    async fn backup_job_runs(&self) {
        let oldest_backup = chrono::Utc::now() - chrono::Duration::seconds(self.backup_retention_secs);
        report_backup_ok(&self.db, oldest_backup).await.unwrap();
    }

    /// GC on a cluster whose backup job keeps up, unless the test turned the job off: a run
    /// sees what is unreferenced now, a backup is taken, and the next run deletes. The answer
    /// is the last run's, with everything the two deleted.
    async fn run_gc(&self) -> serde_json::Value {
        if !self.backup_job.load(Ordering::SeqCst) {
            return self.gc_run().await;
        }
        let first = self.gc_run().await;
        self.backup_job_runs().await;
        let mut last = self.gc_run().await;
        for deleted in ["deleted_packs", "deleted_manifests", "deleted_bases"] {
            if let (Some(all), Some(earlier)) = (last[deleted].as_array_mut(), first[deleted].as_array()) {
                all.splice(0..0, earlier.iter().cloned());
            }
        }
        last
    }

    async fn gc_run(&self) -> serde_json::Value {
        let resp = self.http.post(format!("{}/v1/gc/run", self.base_url)).send().await.unwrap();
        let status = resp.status();
        let body = resp.text().await.unwrap();
        assert_eq!(status, 200, "POST /v1/gc/run: {body}");
        serde_json::from_str(&body).unwrap()
    }
}

fn act_report(
    sandbox_id: Uuid,
    generation: i64,
    phase: &str,
    vsock_socket: Option<String>,
) -> NodeActivationReport {
    NodeActivationReport {
        sandbox_id,
        cluster_epoch: 1,
        generation,
        phase: phase.to_owned(),
        vsock_socket,
        active_executions: 0,
        ssh_connected: false,
        unwritten_since: None,
        unwritten_at: None,
        last_minute: Some(VmUsage { cpu_ms: 0, net_bytes: 0, disk_read_bytes: 0, disk_written_bytes: 0 }),
        start_idle_ms: None,
    }
}

#[tokio::test]
async fn concurrent_start_and_cross_node_exclusion() {
    let c = TestCluster::start(0, 0).await;
    let (st, sbx) = c
        .create_sandbox(serde_json::json!({"name": "c1", "size": "small"}))
        .await;
    assert_eq!(st, 201);
    let id: Uuid = serde_json::from_value(sbx["id"].clone()).unwrap();

    c.n1.behavior.lock().unwrap().start_delay_ms = 250;
    c.n2.behavior.lock().unwrap().start_delay_ms = 250;

    let ((s1, _), (s2, _)) = tokio::join!(
        c.start_sandbox(id, Some("node-1")),
        c.start_sandbox(id, Some("node-2"))
    );
    let mut codes = [s1, s2];
    codes.sort();
    assert_eq!(codes, [200, 409], "concurrent Starts must allow strictly 1 winner");
    let total_starts =
        c.n1.start_calls.load(Ordering::SeqCst) + c.n2.start_calls.load(Ordering::SeqCst);
    assert_eq!(total_starts, 1, "only 1 node RPC start may run");

    let cur = c.get_sandbox(id).await;
    let owner = cur["node_id"].as_str().unwrap();
    let other = if owner == "node-1" { "node-2" } else { "node-1" };

    assert_eq!(c.start_sandbox(id, Some(other)).await.0, 409);
    assert_eq!(c.start_sandbox(id, Some(owner)).await.0, 200);
    assert_eq!(
        c.n1.start_calls.load(Ordering::SeqCst) + c.n2.start_calls.load(Ordering::SeqCst),
        1
    );
}

#[tokio::test]
async fn start_http_error_reverts_while_transport_error_reconciles_and_dead_vm_becomes_lost() {
    let c = TestCluster::start(0, 0).await;
    let (_, sbx) = c
        .create_sandbox(serde_json::json!({"name": "t1", "size": "small"}))
        .await;
    let id: Uuid = serde_json::from_value(sbx["id"].clone()).unwrap();

    // 1) Definite HTTP 500 from node (e.g. failed cold restore cleaned up by TempLvGuard)
    //    MUST revert Starting -> Stopped (keeping monotonic gen!) so Sandbox is NEVER wedged!
    c.n1.behavior.lock().unwrap().start_fail = true;
    let (st_http, _) = c.start_sandbox(id, Some("node-1")).await;
    assert_eq!(st_http, 502);
    let after_500 = c.get_sandbox(id).await;
    assert_eq!(after_500["state"], "Stopped");
    assert_eq!(after_500["authoritative_generation"], 1);
    c.n1.behavior.lock().unwrap().start_fail = false;

    // 2) Genuine transport error (node-1 takes the request and dies) retains Starting + ownership!
    c.n1.behavior.lock().unwrap().hang_up = true;
    c.heartbeat("node-1", vec![], vec![]).await;

    let (st_trans, _) = c.start_sandbox(id, Some("node-1")).await;
    assert_eq!(st_trans, 502);
    let info = c.get_sandbox(id).await;
    assert_eq!(info["state"], "Starting");
    assert_eq!(info["node_id"], "node-1");
    let gen_after_trans = info["authoritative_generation"].as_i64().unwrap();
    assert_eq!(gen_after_trans, 2);
    assert_eq!(c.start_sandbox(id, Some("node-2")).await.0, 409);

    // Heartbeat from node-1 reporting the booted VM reconciles Starting -> Running cleanly!
    c.n1.behavior.lock().unwrap().hang_up = false;
    let sock = format!("/tmp/node-1/{id}.g{gen_after_trans}.sock");
    c.heartbeat(
        "node-1",
        vec![act_report(id, gen_after_trans, "Running", Some(sock.clone()))],
        vec![],
    )
    .await;
    let reconciled = c.get_sandbox(id).await;
    assert_eq!(reconciled["state"], "Running");
    assert_eq!(reconciled["vsock_socket"], sock);

    // 3) Negative reconciliation requires 2 consecutive missed heartbeats so an in-flight stale
    //    heartbeat snapshot can NEVER falsely declare a fresh Start dead!
    c.heartbeat("node-1", vec![], vec![]).await;
    assert_eq!(
        c.get_sandbox(id).await["state"],
        "Running",
        "single stale heartbeat omission must NOT mark Running sandbox Lost!"
    );
    c.heartbeat("node-1", vec![], vec![]).await;
    let crashed = c.get_sandbox(id).await;
    assert_eq!(crashed["state"], "Lost");
    assert_eq!(crashed["recovery_state"], "local_disk_intact");
    assert_eq!(crashed["local_ahead_of_s3"], true);
}

/// A server that just died is online until it misses its heartbeats. A Start sent to it goes to
/// another one, if the Sandbox can run there; only a Start that may have arrived is left alone.
#[tokio::test]
async fn a_start_that_cannot_connect_to_its_server_is_taken_back_and_tried_on_another() {
    let c = TestCluster::start(0, 0).await;
    let n1_addr = c.n1_addr.clone();
    let ended = |id: Uuid| {
        sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT node_id, end_reason FROM activations WHERE sandbox_id = $1 AND ended_at IS NOT NULL ORDER BY generation",
        )
        .bind(id)
        .fetch_all(&c.db)
    };
    let not_sent = |node: &str| (node.to_owned(), Some("start_not_sent".to_owned()));

    // Stopped with its save in storage, and its saved disk on node-1, which a Start prefers.
    let saved = c.running_sandbox("saved", "node-1").await;
    let stopped = c.stop_sandbox(saved).await;
    assert_eq!((stopped.0, &stopped.1["final_uploaded"]), (200, &serde_json::json!(true)), "{stopped:?}");
    let before = c.get_sandbox(saved).await;
    let generation = before["authoritative_generation"].as_i64().unwrap();
    let held = CachedSandboxEntry {
        sandbox_id: saved,
        cluster_epoch: 1,
        generation,
        restore_point_id: Some(json_uuid(&before["restore_point_id"])),
        local_dirty: false,
        kept_mib: 0,
    };
    // Stopped with its newest data on node-1 only.
    let (ahead, ahead_generation) = c.stopped_with_failed_final_upload("ahead", "node-1").await;
    let held_ahead = CachedSandboxEntry { sandbox_id: ahead, generation: ahead_generation, local_dirty: true, ..held.clone() };
    let heartbeat = c.heartbeat_full("node-1", vec![], vec![held, held_ahead], vec![]);
    heartbeat.await;

    // node-1 dies; its last heartbeat is still fresh.
    c.set_rpc_addr("node-1", &dead_addr().await).await;

    // A Start that names node-1, and one that only node-1 can run, are refused at once and
    // leave the Sandbox as it was.
    let (status, body) = c.start_sandbox(saved, Some("node-1")).await;
    assert_eq!(status, 502, "{body}");
    assert_eq!(c.get_sandbox(saved).await["state"], "Stopped");
    let (status, body) = c.start_sandbox(ahead, None).await;
    assert_eq!(status, 502, "{body}");
    let kept = c.get_sandbox(ahead).await;
    assert_eq!(
        (kept["state"].as_str(), kept["node_id"].as_str(), &kept["local_ahead_of_s3"]),
        (Some("Stopped"), Some("node-1"), &serde_json::json!(true)),
        "{kept}"
    );
    assert_eq!(c.n2.start_calls.load(Ordering::SeqCst), 0);
    // It still starts there once node-1 is back.
    c.set_rpc_addr("node-1", &n1_addr).await;
    assert_eq!(c.start_sandbox(ahead, None).await.0, 200);
    assert_eq!(c.get_sandbox(ahead).await["node_id"], "node-1");

    // Any other Start runs on node-2 from the save, in the same request.
    let fresh = c.create_sandbox(serde_json::json!({"name": "fresh", "size": "small"})).await;
    let fresh = json_uuid(&fresh.1["id"]);
    // node-1 is the emptier one, so it is asked first.
    sqlx::query("UPDATE nodes SET free_ram_mib = free_ram_mib - 8192 WHERE id = 'node-2'").execute(&c.db).await.unwrap();
    c.set_rpc_addr("node-1", &dead_addr().await).await;
    for id in [saved, fresh] {
        let (status, started) = c.start_sandbox(id, None).await;
        assert_eq!((status, started["node_id"].as_str()), (200, Some("node-2")), "{started}");
        assert_eq!(c.get_sandbox(id).await["state"], "Running");
    }
    assert_eq!(c.get_sandbox(saved).await["restore_point_id"], before["restore_point_id"]);
    assert_eq!(ended(fresh).await.unwrap(), [not_sent("node-1")]);
    assert_eq!(ended(saved).await.unwrap()[1..], [not_sent("node-1"), not_sent("node-1")]);
    assert_eq!(c.n2.start_calls.load(Ordering::SeqCst), 2);

    // With no other server left it is refused, and nothing stays open.
    c.set_rpc_addr("node-2", &dead_addr().await).await;
    let alone = c.create_sandbox(serde_json::json!({"name": "alone", "size": "small"})).await;
    let alone = json_uuid(&alone.1["id"]);
    let (status, body) = c.start_sandbox(alone, None).await;
    assert_eq!(status, 502, "{body}");
    assert!(body["error"].as_str().unwrap().ends_with("(the Start could not be sent to node-1)"), "{body}");
    assert_eq!(c.get_sandbox(alone).await["state"], "Stopped");
    assert_eq!(ended(alone).await.unwrap(), [not_sent("node-1"), not_sent("node-2")]);

    // node-1 is back and dies with the request in its hands: it may run, so node-2 is not asked.
    c.set_rpc_addr("node-1", &n1_addr).await;
    c.set_rpc_addr("node-2", &c.n2_addr).await;
    c.n1.behavior.lock().unwrap().hang_up = true;
    let (status, body) = c.start_sandbox(alone, None).await;
    assert_eq!(status, 502, "{body}");
    let unknown = c.get_sandbox(alone).await;
    assert_eq!((unknown["state"].as_str(), unknown["node_id"].as_str()), (Some("Starting"), Some("node-1")), "{unknown}");
    assert_eq!(c.n2.start_calls.load(Ordering::SeqCst), 2);
}

/// A server that lost its power answers nothing at all, not even a refusal.
#[tokio::test]
async fn a_start_whose_server_does_not_answer_is_tried_on_another_within_seconds() {
    let c = TestCluster::start(0, 0).await;
    sqlx::query("UPDATE nodes SET free_ram_mib = free_ram_mib - 8192 WHERE id = 'node-2'").execute(&c.db).await.unwrap();
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    c.set_rpc_addr("node-1", &silent.local_addr().unwrap().to_string()).await;
    let (waits, leaves) = tokio::join!(
        c.create_sandbox(serde_json::json!({"name": "silent", "size": "small"})),
        c.create_sandbox(serde_json::json!({"name": "silent-2", "size": "small"})),
    );
    let (waits, leaves) = (json_uuid(&waits.1["id"]), json_uuid(&leaves.1["id"]));
    let began = Instant::now();
    // One client does not wait for the answer: its Start goes on all the same.
    let start = c.http.post(c.url(&format!("/v1/sandboxes/{leaves}/start"))).json(&serde_json::json!({}));
    let gone = start.timeout(Duration::from_secs(1)).send();
    let ((status, started), gone) = tokio::join!(c.start_sandbox(waits, None), gone);
    assert!(gone.is_err());
    assert_eq!((status, started["node_id"].as_str()), (200, Some("node-2")), "{started}");
    wait_for("the Start nobody waits for", || async { c.get_sandbox(leaves).await["state"] == "Running" }).await;
    assert!(began.elapsed() < Duration::from_secs(25), "{:?}", began.elapsed());
}

#[tokio::test]
async fn a_start_that_was_not_sent_evicts_nothing_on_the_other_server() {
    let c = TestCluster::start(0, 0).await;
    let stopped = c.running_sandbox("stopped", "node-2").await;
    assert_eq!(c.stop_sandbox(stopped).await.0, 200);
    let view = c.get_sandbox(stopped).await;
    let saved = CachedSandboxEntry {
        sandbox_id: stopped,
        cluster_epoch: 1,
        generation: view["authoritative_generation"].as_i64().unwrap(),
        restore_point_id: Some(json_uuid(&view["restore_point_id"])),
        local_dirty: false,
        kept_mib: 0,
    };
    c.heartbeat_full("node-2", vec![], vec![saved], vec![]).await;
    sqlx::query("UPDATE nodes SET free_disk_mib = 1000 WHERE id = 'node-2'").execute(&c.db).await.unwrap();
    c.set_rpc_addr("node-1", &dead_addr().await).await;
    let sbx = c.create_sandbox(serde_json::json!({"name": "wants-room", "size": "small"})).await;
    let id = json_uuid(&sbx.1["id"]);
    let (status, body) = c.start_sandbox(id, None).await;
    assert_eq!(status, 507, "{body}");
    assert!(body["error"].as_str().unwrap().ends_with("(the Start could not be sent to node-1)"), "{body}");
    assert_eq!(c.get_sandbox(id).await["state"], "Stopped");
    assert!(c.n2.evict_reqs.lock().unwrap().is_empty());
    // With node-1 known to be gone the room is made.
    sqlx::query("UPDATE nodes SET status = 'unreachable' WHERE id = 'node-1'").execute(&c.db).await.unwrap();
    c.start_sandbox(id, None).await;
    assert!(!c.n2.evict_reqs.lock().unwrap().is_empty());
}

/// Between the two servers a Start is tried on the Sandbox is `Stopped` for a moment. An Execute
/// that waits for the Start goes on waiting, but not for one that does not come.
#[tokio::test]
async fn an_execute_waits_for_a_start_that_goes_to_another_server() {
    let c = TestCluster::start(0, 0).await;
    let sbx = c.create_sandbox(serde_json::json!({"name": "between", "size": "small"})).await;
    let id = json_uuid(&sbx.1["id"]);
    // The moment between, drawn out: a Start under way, then found not to be sent.
    let under_way = || async {
        c.n1.behavior.lock().unwrap().hang_up = true;
        assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 502);
        c.n1.behavior.lock().unwrap().hang_up = false;
        assert_eq!(c.get_sandbox(id).await["state"], "Starting");
    };
    let not_sent = || async {
        sqlx::query("UPDATE activations SET ended_at = now(), end_reason = 'start_not_sent', reserved_disk_mib = 0 WHERE sandbox_id = $1 AND ended_at IS NULL")
            .bind(id)
            .execute(&c.db)
            .await
            .unwrap();
        sqlx::query("UPDATE sandboxes SET state = 'Stopped' WHERE id = $1").bind(id).execute(&c.db).await.unwrap();
    };
    under_way().await;
    let retried = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        not_sent().await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(c.start_sandbox(id, Some("node-2")).await.0, 200);
    };
    let (execute, ()) = tokio::join!(c.execute(id), retried);
    assert_eq!(execute.0, 202, "{execute:?}");
    assert_eq!(c.n2.exec_calls.load(Ordering::SeqCst), 1);

    assert_eq!(c.stop_sandbox(id).await.0, 200);
    under_way().await;
    let given_up = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        not_sent().await;
    };
    let (execute, ()) = tokio::join!(c.execute(id), given_up);
    assert_eq!(execute.0, 409, "{execute:?}");
    assert!(execute.1["host_detail"].as_str().unwrap().contains("start_not_sent"), "{execute:?}");
    assert_eq!(c.get_sandbox(id).await["state"], "Stopped");
}

#[tokio::test]
async fn stop_exclusivity_stopping_activation_exclusion_and_local_ahead_retries_safely() {
    let c = TestCluster::start(0, 0).await;
    let (_, sbx) = c
        .create_sandbox(serde_json::json!({"name": "s1", "size": "small"}))
        .await;
    let id: Uuid = serde_json::from_value(sbx["id"].clone()).unwrap();

    // Part A: Concurrent Stops are strictly exclusive (1 succeeds 200, 1 rejected 409!)
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    c.n1.behavior.lock().unwrap().stop_delay_ms = 250;
    let ((s1, _), (s2, _)) = tokio::join!(c.stop_sandbox(id), c.stop_sandbox(id));
    let mut stop_codes = [s1, s2];
    stop_codes.sort();
    assert_eq!(stop_codes, [200, 409], "concurrent Stops must reject duplicate with 409");
    c.n1.behavior.lock().unwrap().stop_delay_ms = 0;

    // Part B: Stop failure keeps `activations(G, Stopping)` OPEN + `local_ahead_of_s3 = true`,
    // refusing BOTH node-2 and premature node-1 Start until heartbeat confirms VM exited!
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    c.n1.behavior.lock().unwrap().stop_http_500 = true;
    assert_eq!(c.stop_sandbox(id).await.0, 502);
    let stopping = c.get_sandbox(id).await;
    assert_eq!(stopping["state"], "Stopping");
    assert_eq!(stopping["local_ahead_of_s3"], true);
    assert_eq!(c.start_sandbox(id, Some("node-2")).await.0, 409);
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 409);

    // Owning node heartbeat reports VM is no longer running (2 consecutive omissions) -> Lost(local_disk_intact)!
    c.heartbeat("node-1", vec![], vec![]).await;
    assert_eq!(c.get_sandbox(id).await["state"], "Stopping");
    c.heartbeat("node-1", vec![], vec![]).await;
    let after_hb = c.get_sandbox(id).await;
    assert_eq!(after_hb["state"], "Lost");
    assert_eq!(after_hb["recovery_state"], "local_disk_intact");
    // Still refuses node-2 (local_ahead_of_s3), allows owning node-1!
    assert_eq!(c.recover_sandbox(id, Some("node-2")).await.0, 409);
    c.n1.behavior.lock().unwrap().stop_http_500 = false;
    let (status, recovered) = c.recover_sandbox(id, Some("node-1")).await;
    assert_eq!((status, &recovered["recovered_from"]), (200, &serde_json::json!("local_disk")), "{recovered}");

    // Part C: Failed Final S3 upload pins local_ahead_generation; repeating Stop on already-Stopped
    // MUST accurately report `final_uploaded: false, local_ahead_of_s3: true` (never fabricating true!).
    c.n1.behavior.lock().unwrap().stop_final_uploaded = false;
    let (st_ok, stop_body) = c.stop_sandbox(id).await;
    assert_eq!(st_ok, 200);
    assert_eq!(stop_body["final_uploaded"], false);
    assert_eq!(stop_body["local_ahead_of_s3"], true);

    let (st_dup, dup_body) = c.stop_sandbox(id).await;
    assert_eq!(st_dup, 200);
    assert_eq!(dup_body["final_uploaded"], false);
    assert_eq!(dup_body["local_ahead_of_s3"], true);
    let dirty_gen = c.get_sandbox(id).await["authoritative_generation"]
        .as_i64()
        .unwrap();

    // First Start attempt fails with HTTP 500 (node leaves dirty sidecar at `dirty_gen`);
    // Second Start attempt succeeds and matches `dirty_gen` cleanly!
    c.n1.behavior.lock().unwrap().start_fail = true;
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 502);
    c.n1.behavior.lock().unwrap().start_fail = false;
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    let last_req = c.n1.last_start_req.lock().unwrap().clone().unwrap();
    assert_eq!(last_req.expected_cache_generation, Some(dirty_gen));
    assert!(last_req.must_use_local_cache);
    assert!(last_req.generation > dirty_gen + 1);
}

#[tokio::test]
async fn network_split_heal_and_fenced_node_cannot_resurrect_before_recovery() {
    let c = TestCluster::start(0, 0).await;
    let (_, sbx) = c
        .create_sandbox(serde_json::json!({"name": "split", "size": "small"}))
        .await;
    let id: Uuid = serde_json::from_value(sbx["id"].clone()).unwrap();

    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    let (st, started) = c.start_sandbox(id, Some("node-1")).await;
    assert_eq!(st, 200);
    let old_gen = started["generation"].as_i64().unwrap();

    // The sweeper marks node-1 unreachable and the Sandbox Lost.
    c.time_out("node-1").await;
    assert_eq!(c.get_sandbox(id).await["state"], "Lost");
    assert_eq!(c.recover_sandbox(id, Some("node-2")).await.0, 409);

    // Transient partition heals BEFORE fencing -> Lost reconciles to Running!
    c.heartbeat(
        "node-1",
        vec![act_report(
            id,
            old_gen,
            "Running",
            Some("/tmp/node-1/healed.sock".into()),
        )],
        vec![],
    )
    .await;
    assert_eq!(c.get_sandbox(id).await["state"], "Running");

    // Hard node loss + fence-confirm
    c.time_out("node-1").await;
    let fc = c
        .http
        .post(format!("{}/v1/nodes/node-1/fence-confirm", c.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(fc.status(), 200);
    assert_eq!(c.get_sandbox(id).await["state"], "Lost");

    // CRITICAL REGRESSION: Fenced node-1 heartbeats IMMEDIATELY BEFORE recovery Start on node-2!
    // Must NOT resurrect Lost -> Running, MUST stay `fenced`, and MUST receive generation-qualified delete!
    let hb_before_rec = c
        .heartbeat(
            "node-1",
            vec![act_report(
                id,
                old_gen,
                "Running",
                Some("/tmp/node-1/zombie.sock".into()),
            )],
            vec![],
        )
        .await;
    assert_eq!(
        c.get_sandbox(id).await["state"],
        "Lost",
        "fenced node heartbeat resurrected sandbox to Running!"
    );
    // It is told to stop the VM and quarantine the disk; that disk may hold the Sandbox's
    // newest state, so it is never told to delete it.
    assert_eq!(
        hb_before_rec.delete_sandboxes,
        vec![SandboxDeleteCmd::quarantine(id, i64::MAX, i64::MAX)],
        "a fenced node must be told to stop the reported VM and quarantine its disk"
    );
    let n1_status: String = sqlx::query_scalar("SELECT status FROM nodes WHERE id = 'node-1'")
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert_eq!(n1_status, "fenced");

    // Recovery Start on node-2 succeeds from S3 with strictly higher generation!
    let (st_rec, rec_body) = c.recover_sandbox(id, Some("node-2")).await;
    assert_eq!(st_rec, 200);
    assert_eq!(rec_body["restored_from_s3"], true);
    assert!(rec_body["generation"].as_i64().unwrap() > old_gen);
}

#[tokio::test]
async fn inflight_snapshot_pins_inherited_packs_and_reordered_running_snapshots_honor_cas() {
    let c = TestCluster::start(0, 0).await;
    let (_, sbx) = c
        .create_sandbox(serde_json::json!({"name": "snap-pin", "size": "small"}))
        .await;
    let id: Uuid = serde_json::from_value(sbx["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);

    // 1. Snapshot 1 establishes `pack_1` as sandbox's restore point
    let s1_r = c
        .http
        .post(format!("{}/v1/sandboxes/{id}/snapshots", c.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(s1_r.status(), 201);
    let s1: serde_json::Value = s1_r.json().await.unwrap();
    let snp1_id: Uuid = serde_json::from_value(s1["id"].clone()).unwrap();
    let pack1_id: Uuid = serde_json::from_value(s1["new_pack_id"].clone()).unwrap();
    let pack1_obj = object_key(&format!("packs/node-1/{pack1_id}"), 0);
    assert!(c.store.exists(&pack1_obj).await.unwrap());

    // 2. Start delayed Snapshot 2 (inheriting `pack_1`), then WHILE IT IS IN FLIGHT:
    //    - Delete Snapshot 1
    //    - Stop Sandbox with a fresh non-inheriting pack (releasing sandbox's ref to `pack_1`)
    //    - Run GC with grace = 0!
    //    Because Snapshot 2 pinned `pack_1` under `snapshot_inflight`, GC MUST NOT delete `pack_1`!
    c.n1.behavior.lock().unwrap().snapshot_one_shot_delay_ms = Some(400);
    c.n1.behavior.lock().unwrap().stop_drop_prev_slots = true;
    let snap2_url = format!("{}/v1/sandboxes/{id}/snapshots", c.base_url);
    let http_s = c.http.clone();
    let snap2_task = tokio::spawn(async move {
        let r = http_s.post(&snap2_url).send().await.unwrap();
        (r.status().as_u16(), r.json::<serde_json::Value>().await.unwrap())
    });

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        c.http
            .delete(format!("{}/v1/snapshots/{snp1_id}", c.base_url))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let (st_stop, stop_body) = c.stop_sandbox(id).await;
    assert_eq!(st_stop, 200);
    let final_rp: Uuid = serde_json::from_value(stop_body["restore_point_id"].clone()).unwrap();

    // Run GC while Snapshot 2 is STILL in flight -> `pack_1` MUST survive!
    let _ = c.run_gc().await;
    assert!(
        c.store.exists(&pack1_obj).await.unwrap(),
        "GC deleted inherited pack_1 while Snapshot 2 was in flight!"
    );

    let (st_s2, s2_body) = snap2_task.await.unwrap();
    assert_eq!(st_s2, 201);
    let s2_rp: Uuid = serde_json::from_value(s2_body["restore_point_id"].clone()).unwrap();
    assert_ne!(s2_rp, final_rp);
    // Sandbox stays on newer `final_rp`
    assert_eq!(
        serde_json::from_value::<Uuid>(c.get_sandbox(id).await["restore_point_id"].clone()).unwrap(),
        final_rp
    );
    // After Snapshot 2 commits, `pack_1` is STILL alive in S3 for Snapshot 2!
    let _ = c.run_gc().await;
    assert!(c.store.exists(&pack1_obj).await.unwrap());

    // 3. Reordered concurrent Snapshots while STILL Running: exercises `cur_rp == prev_rp` CAS!
    c.n1.behavior.lock().unwrap().stop_drop_prev_slots = false;
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    c.n1.behavior.lock().unwrap().snapshot_one_shot_delay_ms = Some(350);
    let snap_a_url = format!("{}/v1/sandboxes/{id}/snapshots", c.base_url);
    let http_a = c.http.clone();
    let snap_a = tokio::spawn(async move {
        let r = http_a.post(&snap_a_url).send().await.unwrap();
        (r.status().as_u16(), r.json::<serde_json::Value>().await.unwrap())
    });
    tokio::time::sleep(Duration::from_millis(60)).await;
    // Fast Snapshot B finishes first and advances `sandboxes.restore_point_id`
    let snap_b_r = c
        .http
        .post(format!("{}/v1/sandboxes/{id}/snapshots", c.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(snap_b_r.status(), 201);
    let snap_b: serde_json::Value = snap_b_r.json().await.unwrap();
    let rp_b: Uuid = serde_json::from_value(snap_b["restore_point_id"].clone()).unwrap();
    assert_eq!(
        serde_json::from_value::<Uuid>(c.get_sandbox(id).await["restore_point_id"].clone()).unwrap(),
        rp_b
    );

    // Delayed Snapshot A finishes second while Sandbox is STILL Running -> CAS MUST preserve `rp_b`!
    let (st_a, _) = snap_a.await.unwrap();
    assert_eq!(st_a, 201);
    assert_eq!(
        serde_json::from_value::<Uuid>(c.get_sandbox(id).await["restore_point_id"].clone()).unwrap(),
        rp_b,
        "delayed Snapshot A overwrote newer Running Snapshot B!"
    );
}

#[tokio::test]
async fn concurrent_clone_vs_snapshot_delete_never_loses_packs() {
    let c = TestCluster::start(0, 0).await;

    for iter in 0..8 {
        let (_, sbx) = c
            .create_sandbox(serde_json::json!({"name": format!("src-{iter}"), "size": "small"}))
            .await;
        let id: Uuid = serde_json::from_value(sbx["id"].clone()).unwrap();
        assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);

        let snap_r = c
            .http
            .post(format!("{}/v1/sandboxes/{id}/snapshots", c.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(snap_r.status(), 201);
        let snap_body: serde_json::Value = snap_r.json().await.unwrap();
        let snp_id: Uuid = serde_json::from_value(snap_body["id"].clone()).unwrap();
        let pack_id: Uuid = serde_json::from_value(snap_body["new_pack_id"].clone()).unwrap();
        let pack_obj = object_key(&format!("packs/node-1/{pack_id}"), 0);

        // Delete source Sandbox FIRST so `snp_id` is the SOLE owner of `pack_id` entering the race!
        assert_eq!(
            c.http
                .delete(format!("{}/v1/sandboxes/{id}", c.base_url))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );

        let clone_fut = c.create_sandbox(serde_json::json!({
            "name": format!("clone-{iter}"),
            "size": "small",
            "snapshot_id": snp_id,
        }));
        let del_url = format!("{}/v1/snapshots/{snp_id}", c.base_url);
        let del_fut = c.http.delete(&del_url).send();

        let ((clone_st, clone_body), del_res) = tokio::join!(clone_fut, del_fut);
        assert_eq!(del_res.unwrap().status(), 200);

        let _ = c.run_gc().await;

        if clone_st == 201 {
            let clone_id: Uuid = serde_json::from_value(clone_body["id"].clone()).unwrap();
            let refs: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pack_references WHERE owner_kind = 'sandbox' AND owner_id = $1 AND pack_id = $2",
            )
            .bind(clone_id)
            .bind(pack_id)
            .fetch_one(&c.db)
            .await
            .unwrap();
            assert_eq!(refs, 1);
            assert!(c.store.exists(&pack_obj).await.unwrap());
        } else {
            assert_eq!(clone_st, 404);
            assert!(!c.store.exists(&pack_obj).await.unwrap());
        }
    }
}

#[tokio::test]
async fn concurrent_final_ref_release_honors_grace_and_gc_retries_s3_failure_and_sweeps_orphan_uploads() {
    let c = TestCluster::start(3600, 0).await;
    let (_, sbx) = c
        .create_sandbox(serde_json::json!({"name": "gc1", "size": "small"}))
        .await;
    let id: Uuid = serde_json::from_value(sbx["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);

    // Take Snapshot 1 -> `pack_1` owned by both sandbox `id` and `snp_1`
    let s1: serde_json::Value = c
        .http
        .post(format!("{}/v1/sandboxes/{id}/snapshots", c.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let snp1_id: Uuid = serde_json::from_value(s1["id"].clone()).unwrap();
    let pack_id: Uuid = serde_json::from_value(s1["new_pack_id"].clone()).unwrap();
    let pack_obj = object_key(&format!("packs/node-1/{pack_id}"), 0);

    // Age `created_at` to be ancient so ONLY `unreferenced_at` protects the grace window!
    sqlx::query("UPDATE packs SET created_at = now() - interval '30 days' WHERE id = $1")
        .bind(pack_id)
        .execute(&c.db)
        .await
        .unwrap();

    // Concurrently delete BOTH remaining owners (sandbox + snapshot)!
    let del_sbx = c.http.delete(format!("{}/v1/sandboxes/{id}", c.base_url)).send();
    let del_snp = c.http.delete(format!("{}/v1/snapshots/{snp1_id}", c.base_url)).send();
    let (r1, r2) = tokio::join!(del_sbx, del_snp);
    assert_eq!(r1.unwrap().status(), 200);
    assert_eq!(r2.unwrap().status(), 200);

    // Ordered pack row locks MUST guarantee `unreferenced_at IS NOT NULL` -> GC grace protects it!
    let unref_set: bool =
        sqlx::query_scalar("SELECT unreferenced_at IS NOT NULL FROM packs WHERE id = $1")
            .bind(pack_id)
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert!(unref_set, "concurrent final release missed setting unreferenced_at!");
    let gc1 = c.run_gc().await;
    assert_eq!(gc1["deleted_packs"].as_array().unwrap().len(), 0);
    assert!(c.store.exists(&pack_obj).await.unwrap());

    // Age `unreferenced_at` past grace AND inject S3 delete failure:
    // GC must mark `gc_state = 'deleting'` (NOT `deleted`) and retry cleanly once S3 recovers!
    sqlx::query(
        "UPDATE packs SET unreferenced_at = now() - interval '2 hours', unreferenced_seen_at = now() - interval '2 hours', retired_at = now() - interval '2 hours' WHERE id = $1",
    )
        .bind(pack_id)
        .execute(&c.db)
        .await
        .unwrap();
    c.fault_store.fail_deletes.store(true, Ordering::SeqCst);
    let gc_fail = c.run_gc().await;
    assert_eq!(gc_fail["deleted_packs"].as_array().unwrap().len(), 0);
    let gc_state: String = sqlx::query_scalar("SELECT gc_state FROM packs WHERE id = $1")
        .bind(pack_id)
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert_eq!(gc_state, "deleting");
    // It waits a minute after its first failed attempt, two after its second, and is not tried
    // before.
    let waits = || async {
        let (attempts, wait): (i32, f64) = sqlx::query_as(
            "SELECT gc_attempts, extract(epoch FROM gc_next_attempt_at - now())::float8 FROM packs WHERE id = $1",
        )
        .bind(pack_id)
        .fetch_one(&c.db)
        .await
        .unwrap();
        (attempts, wait)
    };
    let (attempts, wait) = waits().await;
    assert!(attempts == 1 && (50.0..=60.0).contains(&wait), "{attempts} {wait}");
    let due_now = || async {
        sqlx::query("UPDATE packs SET gc_next_attempt_at = now() WHERE id = $1").bind(pack_id).execute(&c.db).await.unwrap();
    };
    due_now().await;
    assert!(c.run_gc().await["deleted_packs"].as_array().unwrap().is_empty());
    let (attempts, wait) = waits().await;
    assert!(attempts == 2 && (110.0..=120.0).contains(&wait), "{attempts} {wait}");
    c.fault_store.fail_deletes.store(false, Ordering::SeqCst);
    assert!(c.run_gc().await["deleted_packs"].as_array().unwrap().is_empty(), "tried before its time");
    assert!(c.store.exists(&pack_obj).await.unwrap());
    due_now().await;
    let gc_retry = c.run_gc().await;
    assert_eq!(gc_retry["deleted_packs"].as_array().unwrap().len(), 1);
    assert!(!c.store.exists(&pack_obj).await.unwrap());

    // Pre-registered orphaned pack from a Snapshot that uploaded objects then returned 500
    // MUST still be discoverable & cleaned by GC!
    let (_, sbx2) = c
        .create_sandbox(serde_json::json!({"name": "gc-orphan", "size": "small"}))
        .await;
    let id2: Uuid = serde_json::from_value(sbx2["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(id2, Some("node-1")).await.0, 200);
    c.n1.behavior.lock().unwrap().snapshot_upload_then_fail = true;
    let bad_snap = c
        .http
        .post(format!("{}/v1/sandboxes/{id2}/snapshots", c.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_snap.status(), 502);
    let orphan_pack_id = c.n1.last_pack_id.lock().unwrap().unwrap();
    let orphan_obj = object_key(&format!("packs/node-1/{orphan_pack_id}"), 0);
    assert!(c.store.exists(&orphan_obj).await.unwrap());

    sqlx::query(
        "UPDATE packs SET unreferenced_at = now() - interval '2 hours', unreferenced_seen_at = now() - interval '2 hours', retired_at = now() - interval '2 hours' WHERE id = $1",
    )
        .bind(orphan_pack_id)
        .execute(&c.db)
        .await
        .unwrap();
    let gc_orphan = c.run_gc().await;
    assert_eq!(gc_orphan["deleted_packs"].as_array().unwrap().len(), 1);
    assert!(
        !c.store.exists(&orphan_obj).await.unwrap(),
        "GC failed to sweep orphaned objects from failed pre-registered upload!"
    );
}

#[tokio::test]
async fn exec_cap_releases_on_completion_and_fence_and_revocation_requires_ack() {
    let c = TestCluster::start(0, 0).await;

    // 1. Internal call without a node certificate rejected with 401 BEFORE JSON parsing
    let unauth = c
        .enroller
        .anonymous()
        .post(format!("{}/internal/v1/nodes/heartbeat", c.enroller.internal_url))
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);

    // 2. Protected Sandbox refuses Delete with 409
    let (st_p, sbx_p) = c
        .create_sandbox(serde_json::json!({"name": "prot", "size": "small", "protected": true}))
        .await;
    assert_eq!(st_p, 201);
    let pid: Uuid = serde_json::from_value(sbx_p["id"].clone()).unwrap();
    assert_eq!(
        c.http
            .delete(format!("{}/v1/sandboxes/{pid}", c.base_url))
            .send()
            .await
            .unwrap()
            .status(),
        409
    );

    assert_eq!(c.start_sandbox(pid, Some("node-1")).await.0, 200);

    // 3. Invalid timeout_secs = 0 rejected with 400
    let bad_t = c
        .http
        .post(format!("{}/v1/sandboxes/{pid}/executions", c.base_url))
        .json(&serde_json::json!({"argv": ["/bin/true"], "timeout_secs": 0}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_t.status(), 400);

    // 4. Fire 35 concurrent executions -> strictly 30 accepted (202), 5 rejected (409)!
    let mut futs = Vec::new();
    for i in 0..35 {
        let http = c.http.clone();
        let url = format!("{}/v1/sandboxes/{pid}/executions", c.base_url);
        futs.push(tokio::spawn(async move {
            let r = http
                .post(&url)
                .json(&serde_json::json!({"argv": ["/bin/echo", format!("{i}")], "cwd": "/tmp", "env": BTreeMap::<String,String>::new()}))
                .send()
                .await
                .unwrap();
            (r.status().as_u16(), r.json::<serde_json::Value>().await.unwrap())
        }));
    }
    let mut accepted_ids = Vec::new();
    let mut cap_409 = 0usize;
    for f in futs {
        let (code, body) = f.await.unwrap();
        match code {
            202 => accepted_ids.push(serde_json::from_value::<Uuid>(body["id"].clone()).unwrap()),
            409 => cap_409 += 1,
            other => panic!("unexpected exec status {other}"),
        }
    }
    assert_eq!(accepted_ids.len(), 30);
    assert_eq!(cap_409, 5);
    assert_eq!(c.n1.exec_calls.load(Ordering::SeqCst), 30);

    // 5. Completing 1 execution frees 1 slot -> 31st execution is accepted (202)!
    let done_id = accepted_ids[0];
    let comp = c
        .internal("node-1", &format!("/internal/v1/executions/{done_id}/complete"))
        .json(&NodeExecStatusResp {
            exec_id: done_id,
            finished: true,
            outcome: Some("exited".into()),
            exit_code: Some(0),
            stdout_bytes: 2,
            stderr_bytes: 0,
            stdout_truncated: false,
            stderr_truncated: false,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(comp.status(), 200);
    let r31 = c
        .http
        .post(format!("{}/v1/sandboxes/{pid}/executions", c.base_url))
        .json(&serde_json::json!({"argv": ["/bin/true"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r31.status(), 202);

    // 6. SSH revocation outbox stays pending across heartbeats UNTIL explicitly ACKed by node!
    let k1 = ortam_ssh::generate_ed25519_key()
        .unwrap()
        .public_key()
        .to_openssh()
        .unwrap();
    assert_eq!(
        c.http
            .put(format!("{}/v1/sandboxes/{pid}/ssh-access", c.base_url))
            .json(&serde_json::json!({"keys": [{"user_id": "u1", "public_key": k1}]}))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    // Remove key (the stub node has no SSH relay -> push fails -> queued for heartbeat fallback)
    let rev_resp: serde_json::Value = c
        .http
        .put(format!("{}/v1/sandboxes/{pid}/ssh-access", c.base_url))
        .json(&serde_json::json!({"keys": []}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rev_resp["revocation_delivered"], false);

    let cur_gen = c.get_sandbox(pid).await["authoritative_generation"]
        .as_i64()
        .unwrap();
    let running_report = vec![NodeActivationReport {
        sandbox_id: pid,
        cluster_epoch: 1,
        generation: cur_gen,
        phase: "Running".into(),
        vsock_socket: Some(format!("/tmp/node-1/{pid}.g{cur_gen}.sock")),
        active_executions: 30,
        ssh_connected: false,
        unwritten_since: None,
        unwritten_at: None,
        last_minute: Some(VmUsage { cpu_ms: 0, net_bytes: 0, disk_read_bytes: 0, disk_written_bytes: 0 }),
        start_idle_ms: None,
    }];

    // First heartbeat WITHOUT ack: returns pending revocation
    let hb1 = c
        .heartbeat("node-1", running_report.clone(), vec![])
        .await;
    assert_eq!(hb1.revoked_keys.len(), 1);
    let rev_id = hb1.revoked_keys[0].revocation_id;
    // Second heartbeat STILL without ack: MUST still return the same pending revocation (at-least-once!)
    let hb2 = c
        .heartbeat("node-1", running_report.clone(), vec![])
        .await;
    assert_eq!(hb2.revoked_keys.len(), 1);
    assert_eq!(hb2.revoked_keys[0].revocation_id, rev_id);
    // Third heartbeat WITH ack: clears pending revocation!
    let hb3 = c
        .heartbeat("node-1", running_report, vec![rev_id])
        .await;
    assert!(hb3.revoked_keys.is_empty());

    // 7. Fence node-1 -> all 30 open executions finalized as `machine_lost` (`is_live = false`),
    //    so node-2 recovery has full 30-exec capacity!
    c.time_out("node-1").await;
    assert_eq!(
        c.http
            .post(format!("{}/v1/nodes/node-1/fence-confirm", c.base_url))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let open_after_fence: i64 =
        sqlx::query_scalar("SELECT count(*) FROM executions WHERE sandbox_id = $1 AND is_live = true")
            .bind(pid)
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert_eq!(open_after_fence, 0, "fencing must finalize orphaned executions");
    assert_eq!(c.recover_sandbox(pid, Some("node-2")).await.0, 200);
    let r_n2 = c
        .http
        .post(format!("{}/v1/sandboxes/{pid}/executions", c.base_url))
        .json(&serde_json::json!({"argv": ["/bin/true"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_n2.status(), 202);
}

#[tokio::test]
async fn control_crash_recovers_stuck_starting_and_stopping_activations_and_syncs_local_ahead_gen() {
    let c = TestCluster::start(0, 0).await;
    let (_, sbx) = c
        .create_sandbox(serde_json::json!({"name": "crash-rec", "size": "small"}))
        .await;
    let id: Uuid = serde_json::from_value(sbx["id"].clone()).unwrap();

    // 1. Legitimate 120s-old `Starting` activation (inside 300s Start RPC timeout) MUST NOT be aborted by heartbeats!
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    let cur_gen = c.get_sandbox(id).await["authoritative_generation"]
        .as_i64()
        .unwrap();
    let start_gen = cur_gen + 1;
    sqlx::query("UPDATE sandboxes SET state = 'Starting', authoritative_generation = $2 WHERE id = $1")
        .bind(id)
        .bind(start_gen)
        .execute(&c.db)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO activations (sandbox_id, generation, node_id, phase, op_id, phase_updated_at)
         VALUES ($1, $2, 'node-1', 'Starting', $3, now() - interval '2 minutes')",
    )
    .bind(id)
    .bind(start_gen)
    .bind(Uuid::new_v4())
    .execute(&c.db)
    .await
    .unwrap();
    c.heartbeat("node-1", vec![], vec![]).await;
    c.heartbeat("node-1", vec![], vec![]).await;
    assert_eq!(
        c.get_sandbox(id).await["state"],
        "Starting",
        "in-flight 120s cold restore must NOT be aborted before STALE_STARTING_SECS (360s)!"
    );

    // Once past STALE_STARTING_SECS (360s), if node-1 STILL reports `Starting` in `activations`
    // (e.g. a 400s cold S3 restore still running!), Control MUST keep `Starting` & exclusion intact!
    sqlx::query(
        "UPDATE activations
         SET phase_updated_at = now() - interval '7 minutes', missed_heartbeats = 0
         WHERE sandbox_id = $1 AND ended_at IS NULL",
    )
    .bind(id)
    .execute(&c.db)
    .await
    .unwrap();
    c.heartbeat(
        "node-1",
        vec![act_report(id, start_gen, "Starting", None)],
        vec![],
    )
    .await;
    c.heartbeat(
        "node-1",
        vec![act_report(id, start_gen, "Starting", None)],
        vec![],
    )
    .await;
    assert_eq!(
        c.get_sandbox(id).await["state"],
        "Starting",
        "must NOT abandon Starting while node affirmatively reports Starting activation!"
    );
    assert_eq!(
        c.start_sandbox(id, Some("node-2")).await.0,
        409,
        "must NOT reassign to node-2 while node-1 still runs active Start!"
    );

    // Once node-1 stops reporting the activation after STALE_STARTING_SECS:
    // HB 1 increments missed_heartbeats; HB 2 issues stop-only tombstone directive and holds
    // exclusion until node-1 ACKs the tombstone in `journal_high_water_marks` on HB 3!
    sqlx::query(
        "UPDATE activations
         SET phase_updated_at = now() - interval '7 minutes', missed_heartbeats = 0
         WHERE sandbox_id = $1 AND ended_at IS NULL",
    )
    .bind(id)
    .execute(&c.db)
    .await
    .unwrap();
    c.heartbeat("node-1", vec![], vec![]).await;
    assert_eq!(c.get_sandbox(id).await["state"], "Starting");
    let hb_tomb = c.heartbeat("node-1", vec![], vec![]).await;
    assert_eq!(c.get_sandbox(id).await["state"], "Starting", "must hold Starting exclusion until node ACKs tombstone!");
    assert!(
        hb_tomb
            .delete_sandboxes
            .iter()
            .any(|d| d.sandbox_id == id && d.max_generation == start_gen && d.stop_vm_only),
        "Control must push stop-only tombstone directive at start_gen!"
    );
    let mut ack_hwm = BTreeMap::new();
    ack_hwm.insert(id, start_gen);
    c.heartbeat_with_hwm("node-1", vec![], vec![], ack_hwm, vec![])
        .await;
    assert_eq!(c.get_sandbox(id).await["state"], "Lost");
    assert_eq!(c.recover_sandbox(id, Some("node-1")).await.0, 200);

    // 2. Active `Stopping` activation kept alive while node reports `Stopping`; recovers to `Lost(local_disk_intact)`
    //    when node stops reporting it (2 omitted heartbeats)!
    let stop_gen = c.get_sandbox(id).await["authoritative_generation"]
        .as_i64()
        .unwrap();
    sqlx::query("UPDATE sandboxes SET state = 'Stopping' WHERE id = $1")
        .bind(id)
        .execute(&c.db)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE activations SET phase = 'Stopping', missed_heartbeats = 0, phase_updated_at = now()
         WHERE sandbox_id = $1 AND generation = $2 AND ended_at IS NULL",
    )
    .bind(id)
    .bind(stop_gen)
    .execute(&c.db)
    .await
    .unwrap();
    c.heartbeat(
        "node-1",
        vec![act_report(id, stop_gen, "Stopping", None)],
        vec![],
    )
    .await;
    assert_eq!(c.get_sandbox(id).await["state"], "Stopping");

    c.heartbeat("node-1", vec![], vec![]).await;
    assert_eq!(c.get_sandbox(id).await["state"], "Stopping");
    c.heartbeat("node-1", vec![], vec![]).await;
    let after_stop_crash = c.get_sandbox(id).await;
    assert_eq!(after_stop_crash["state"], "Lost");
    assert_eq!(after_stop_crash["recovery_state"], "local_disk_intact");
    assert_eq!(after_stop_crash["local_ahead_of_s3"], true);

    // 3. Heartbeat completing `Starting -> Running` for a `local_ahead_of_s3` sandbox MUST update
    //    `local_ahead_generation` to the new generation (never leaving stale old gen!).
    let new_gen = stop_gen + 1;
    sqlx::query(
        "UPDATE sandboxes SET state = 'Starting', authoritative_generation = $2 WHERE id = $1",
    )
    .bind(id)
    .bind(new_gen)
    .execute(&c.db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO activations (sandbox_id, generation, node_id, phase, op_id)
         VALUES ($1, $2, 'node-1', 'Starting', $3)",
    )
    .bind(id)
    .bind(new_gen)
    .bind(Uuid::new_v4())
    .execute(&c.db)
    .await
    .unwrap();
    c.heartbeat(
        "node-1",
        vec![act_report(
            id,
            new_gen,
            "Running",
            Some("/tmp/node-1/rec.sock".into()),
        )],
        vec![],
    )
    .await;
    let req_gen: Option<i64> =
        sqlx::query_scalar("SELECT local_ahead_generation FROM sandboxes WHERE id = $1")
            .bind(id)
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert_eq!(
        req_gen,
        Some(new_gen),
        "heartbeat Starting->Running failed to update local_ahead_generation!"
    );
}

#[tokio::test]
async fn reconnecting_node_during_active_start_keeps_cross_node_exclusion() {
    let c = TestCluster::start(0, 0).await;
    let (_, sbx) = c
        .create_sandbox(serde_json::json!({"name": "part-start", "size": "small"}))
        .await;
    let id: Uuid = serde_json::from_value(sbx["id"].clone()).unwrap();

    // Put sandbox into Starting on node-1 with open `activations(1, Starting)`
    sqlx::query(
        "UPDATE sandboxes
         SET state = 'Starting',
             node_id = 'node-1',
             authoritative_generation = 1,
             local_ahead_of_s3 = false
         WHERE id = $1",
    )
    .bind(id)
    .execute(&c.db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO activations (sandbox_id, generation, node_id, phase, op_id)
         VALUES ($1, 1, 'node-1', 'Starting', $2)",
    )
    .bind(id)
    .bind(Uuid::new_v4())
    .execute(&c.db)
    .await
    .unwrap();

    // Let sweeper time out node-1 -> node-1 becomes unreachable and sandbox becomes Lost/rollback_to_restore_point
    c.time_out("node-1").await;
    assert_eq!(c.get_sandbox(id).await["state"], "Lost");
    assert_eq!(c.recover_sandbox(id, Some("node-2")).await.0, 409);

    // node-1 reconnects while its detached cold Start is STILL `Starting`:
    // Heartbeat MUST atomically restore Lost -> Starting with nodes.status = 'online', blocking node-2!
    c.heartbeat(
        "node-1",
        vec![act_report(id, 1, "Starting", None)],
        vec![],
    )
    .await;
    assert_eq!(
        c.get_sandbox(id).await["state"],
        "Starting",
        "reconnecting node with Starting activation must atomically restore Lost -> Starting"
    );
    assert_eq!(
        c.start_sandbox(id, Some("node-2")).await.0,
        409,
        "must NOT admit duplicate Start on node-2 while node-1 still runs detached Start!"
    );

    // Partition again, sweep back to Lost, then node-1 reconnects AFTER the detached Start aborted:
    c.time_out("node-1").await;
    assert_eq!(c.get_sandbox(id).await["state"], "Lost");

    // Before STALE_STARTING_SECS, absent heartbeats MUST STILL hold open activation exclusion!
    c.heartbeat("node-1", vec![], vec![]).await;
    c.heartbeat("node-1", vec![], vec![]).await;
    assert_eq!(c.recover_sandbox(id, Some("node-2")).await.0, 409);

    // Once phase_updated_at ages past STALE_STARTING_SECS (360s), Control pushes tombstone and
    // keeps exclusion (409 on node-2) until node-1 ACKs the fence in `journal_high_water_marks`!
    sqlx::query(
        "UPDATE activations
         SET phase_updated_at = now() - interval '7 minutes', missed_heartbeats = 0
         WHERE sandbox_id = $1 AND ended_at IS NULL",
    )
    .bind(id)
    .execute(&c.db)
    .await
    .unwrap();
    c.heartbeat("node-1", vec![], vec![]).await;
    assert_eq!(c.recover_sandbox(id, Some("node-2")).await.0, 409);
    let hb_tomb = c.heartbeat("node-1", vec![], vec![]).await;
    assert_eq!(
        c.recover_sandbox(id, Some("node-2")).await.0,
        409,
        "node-2 Start must remain blocked until node-1 ACKs tombstone in journal_high_water_marks!"
    );
    let tomb_gen = hb_tomb
        .delete_sandboxes
        .iter()
        .find(|d| d.sandbox_id == id)
        .expect("Control must emit tombstone directive")
        .max_generation;
    // Verify that empty `journal_ended_pairs` does NOT release timed-out Starting exclusion!
    let resp_no_end = c
        .internal("node-1", "/internal/v1/nodes/heartbeat")
        .json(&NodeHeartbeatReq {
            ssh_host_pubkey: None,
            total_vcpus: 16,
            vm_slots: 60,
            total_ram_mib: 62000,
            total_disk_mib: 480000,
            free_ram_mib: 50000,
            free_disk_mib: 400000,
            lane_mib: vec![0, 0],
            wipe_debt_mib: 0,
            wipe_eta_secs: 0,
            wipe_fault: None,
            foreign_disk_mib: 0,
            storage_fault: None,
            saves: Default::default(),
        lab_group: false,
            activations: vec![],
            cached_sandboxes: vec![],
            quarantined_disks: vec![],
            journal_ended_pairs: BTreeMap::new(),
            observed_cluster_epoch: 1,
            observed_barrier_token: None,
            acked_revocation_ids: vec![],
            bases: vec![],
            local_disks_quarantined: false,
            network_fault: None,
            ssh_sessions_unknown: false,
            space_stamp: fresh_stamp(1),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(resp_no_end.status(), 200);
    assert_eq!(
        c.recover_sandbox(id, Some("node-2")).await.0,
        409,
        "heartbeat without matching journal_ended_pairs MUST NOT release Starting exclusion!"
    );

    let mut ack_hwm = BTreeMap::new();
    ack_hwm.insert(id, tomb_gen);
    c.heartbeat_with_hwm("node-1", vec![], vec![], ack_hwm, vec![])
        .await;
    assert_eq!(c.recover_sandbox(id, Some("node-2")).await.0, 200);
}

#[tokio::test]
async fn concurrent_cross_node_heartbeats_do_not_deadlock() {
    let c = TestCluster::start(0, 0).await;
    let (_, sa) = c
        .create_sandbox(serde_json::json!({"name": "dl-a", "size": "small"}))
        .await;
    let (_, sb) = c
        .create_sandbox(serde_json::json!({"name": "dl-b", "size": "small"}))
        .await;
    let id_a: Uuid = serde_json::from_value(sa["id"].clone()).unwrap();
    let id_b: Uuid = serde_json::from_value(sb["id"].clone()).unwrap();

    assert_eq!(c.start_sandbox(id_a, Some("node-1")).await.0, 200);
    assert_eq!(c.start_sandbox(id_b, Some("node-2")).await.0, 200);

    for _ in 0..10 {
        let (r1, r2) = tokio::join!(
            c.heartbeat(
                "node-1",
                vec![
                    act_report(id_a, 1, "Running", Some("/tmp/a.sock".into())),
                    act_report(id_b, 0, "Running", Some("/tmp/stale-b.sock".into())),
                ],
                vec![],
            ),
            c.heartbeat(
                "node-2",
                vec![
                    act_report(id_b, 1, "Running", Some("/tmp/b.sock".into())),
                    act_report(id_a, 0, "Running", Some("/tmp/stale-a.sock".into())),
                ],
                vec![],
            ),
        );
        assert!(r1.ok && r2.ok);
    }
}

#[tokio::test]
async fn stale_reconciliation_update_cannot_revoke_freshly_refreshed_start() {
    let c = TestCluster::start(0, 0).await;
    let (_, sbx) = c
        .create_sandbox(serde_json::json!({"name": "refresh-race", "size": "small"}))
        .await;
    let id: Uuid = serde_json::from_value(sbx["id"].clone()).unwrap();

    sqlx::query(
        "UPDATE sandboxes SET state = 'Starting', node_id = 'node-1', authoritative_generation = 1 WHERE id = $1",
    )
    .bind(id)
    .execute(&c.db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO activations (sandbox_id, generation, node_id, phase, op_id, phase_updated_at, missed_heartbeats)
         VALUES ($1, 1, 'node-1', 'Starting', $2, now() - interval '7 minutes', 1)",
    )
    .bind(id)
    .bind(Uuid::new_v4())
    .execute(&c.db)
    .await
    .unwrap();

    // Start resumes and refreshes `phase_updated_at = now()` right before RPC dispatch:
    sqlx::query("UPDATE activations SET phase_updated_at = now() WHERE sandbox_id = $1 AND ended_at IS NULL")
        .bind(id)
        .execute(&c.db)
        .await
        .unwrap();

    let affected = ortam_control::nodes::expire_stale_starting_activation(&c.db, id, "node-1", 1, 1)
        .await
        .unwrap();
    assert_eq!(affected, 0, "stale reconciliation must NOT revoke a refreshed Start!");
    assert_eq!(c.get_sandbox(id).await["state"], "Starting");
    assert_eq!(c.start_sandbox(id, Some("node-2")).await.0, 409);

    // Only once `phase_updated_at` genuinely ages past STALE_STARTING_SECS does expiry apply.
    sqlx::query(
        "UPDATE activations SET phase_updated_at = now() - interval '7 minutes' WHERE sandbox_id = $1 AND ended_at IS NULL",
    )
    .bind(id)
    .execute(&c.db)
    .await
    .unwrap();
    let affected2 = ortam_control::nodes::expire_stale_starting_activation(&c.db, id, "node-1", 1, 1)
        .await
        .unwrap();
    assert_eq!(affected2, 1);
    assert_eq!(c.get_sandbox(id).await["state"], "Lost");
}

#[tokio::test]
async fn master_key_wraps_ca_and_control_owned_pack_keys_and_validates_stats_and_gc() {
    let c = TestCluster::start(0, 0).await;

    // 1. Cluster SSH Host CA is stored strictly wrapped in PostgreSQL (never plaintext OpenSSH PEM).
    let (ca_kek_ver, ca_wrapped, ca_pub): (i32, Vec<u8>, String) = sqlx::query_as(
        "SELECT kek_version, private_key_wrapped, public_key_openssh FROM cluster_host_ca WHERE id = 1",
    )
    .fetch_one(&c.db)
    .await
    .unwrap();
    assert_eq!(ca_kek_ver, 1);
    assert!(
        !String::from_utf8_lossy(&ca_wrapped).contains("OPENSSH PRIVATE KEY"),
        "cluster_host_ca private key MUST NOT be stored in plain form!"
    );

    let ok_kr = MasterKeyring::from_single(1, [0x42u8; 32]).unwrap();
    let (_, ca_pub_again) = open_db(&c.db, &ok_kr).await.unwrap();
    assert_eq!(ca_pub_again, ca_pub);
    let wrong_kr = MasterKeyring::from_single(1, [0x99u8; 32]).unwrap();
    assert!(
        open_db(&c.db, &wrong_kr).await.is_err(),
        "wrong Master Key MUST fail closed when unwrapping cluster_host_ca!"
    );

    // 2. Decision 2: Control creates the pack ID, s3_prefix, and wrapped AES-256 key BEFORE Stop RPC!
    let (_, sbx) = c
        .create_sandbox(serde_json::json!({"name": "wrap-test", "size": "small"}))
        .await;
    let id: Uuid = serde_json::from_value(sbx["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    let pack_id = c.n1.last_pack_id.lock().unwrap().unwrap();
    let assigned_key_hex = c.n1.last_pack_key_hex.lock().unwrap().clone().unwrap();
    let (p_kek_ver, p_wrapped): (i32, Vec<u8>) =
        sqlx::query_as("SELECT kek_version, key_wrapped FROM packs WHERE id = $1")
            .bind(pack_id)
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert_eq!(p_kek_ver, 1);
    assert_eq!(p_wrapped.len(), 12 + 32 + ortam_seal::TAG_BYTES);
    let assigned_raw = hex::decode(&assigned_key_hex).unwrap();
    assert_ne!(&p_wrapped[12..44], assigned_raw.as_slice(), "pack key must be wrapped");

    // Cold restore on node-2 unwraps Control's pack key transparently!
    let (st_n2, _) = c.start_sandbox(id, Some("node-2")).await;
    assert_eq!(st_n2, 200);
    let last_n2 = c.n2.last_start_req.lock().unwrap().clone().unwrap();
    assert_eq!(last_n2.pack_keys.len(), 1);
    assert_eq!(last_n2.pack_keys[0].pack_id, pack_id);
    assert_eq!(last_n2.pack_keys[0].key_hex, assigned_key_hex);

    // Re-committing an already-committed pack_id MUST fail closed!
    let mut conflict_tx = c.db.begin().await.unwrap();
    let conflict_rp_id = Uuid::new_v4();
    let conflict_alloc =
        allocate_manifest_tx(&mut conflict_tx, &c.master_keys, conflict_rp_id, "node-1", 20, None)
            .await
            .unwrap();
    let conflict_stats = UploadedPackStats {
        chunk_count: 1,
        object_count: 1,
        packed_bytes: MAX_SEALED_CHUNK_BYTES as u64,
        objects: vec![],
    };
    let conflict_upload = verified(one_chunk_manifest(test_base(), 20 * 1024, pack_id));
    let conflict_res = record_restore_point_tx(
        &mut conflict_tx,
        conflict_rp_id,
        "sandbox",
        id,
        id,
        99,
        &test_base(),
        Some(20 * 1024 * 1024 * 1024),
        Utc::now(),
        &conflict_upload,
        &conflict_alloc,
        Some((pack_id, &format!("packs/node-1/{pack_id}"), &conflict_stats)),
        None,
    )
    .await;
    assert!(
        conflict_res.is_err(),
        "re-committing an already-committed pack_id MUST fail!"
    );
    conflict_tx.rollback().await.unwrap();

    // Decision 2: Node reporting bogus `packed_bytes` MUST be rejected by Control!
    c.n2.behavior.lock().unwrap().stop_bad_stats = true;
    let (st_bad_stats, _) = c.stop_sandbox(id).await;
    assert_eq!(st_bad_stats, 502, "bogus node pack stats must be rejected by Control!");
    c.n2.behavior.lock().unwrap().stop_bad_stats = false;
    // Recover from rejected Stop activation via 2 heartbeats + Start on node-2:
    c.heartbeat("node-2", vec![], vec![]).await;
    c.heartbeat("node-2", vec![], vec![]).await;
    assert_eq!(c.recover_sandbox(id, Some("node-2")).await.0, 200);

    // 3. Decision 2: Node fails mid-upload leaving partial objects -> Control GC cleans ALL partial objects!
    c.n2.behavior.lock().unwrap().snapshot_upload_then_fail = true;
    let bad_snap = c
        .http
        .post(format!("{}/v1/sandboxes/{id}/snapshots", c.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_snap.status(), 502);
    let partial_pack_id = c.n2.last_pack_id.lock().unwrap().unwrap();
    let pref = format!("packs/node-2/{partial_pack_id}");
    let k0 = object_key(&pref, 0);
    let k8 = object_key(&pref, 1);
    let k16 = object_key(&pref, 2);
    c.store
        .put_create_only(&k8, Bytes::from_static(b"partial-obj-8"))
        .await
        .unwrap();
    c.store
        .put_create_only(&k16, Bytes::from_static(b"partial-obj-16"))
        .await
        .unwrap();
    assert!(c.store.exists(&k0).await.unwrap());
    assert!(c.store.exists(&k8).await.unwrap());
    assert!(c.store.exists(&k16).await.unwrap());

    sqlx::query("UPDATE packs SET retired_at = now() - interval '2 hours' WHERE id = $1")
        .bind(partial_pack_id)
        .execute(&c.db)
        .await
        .unwrap();
    let gc_out = c.run_gc().await;
    assert!(
        gc_out["deleted_packs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some(&partial_pack_id.to_string())),
        "Control GC must delete the pre-registered partial pack"
    );
    assert!(!c.store.exists(&k0).await.unwrap());
    assert!(!c.store.exists(&k8).await.unwrap());
    assert!(!c.store.exists(&k16).await.unwrap());
}

#[tokio::test]
async fn fault_injection_regressions_bugs_5_through_11() {
    // No heartbeat sweeper runs, so no node times out however slowly this test runs. #8 runs
    // one for as long as it needs it.
    let c = TestCluster::start(0, 0).await;

    // --- #5 (Detached Stop) & #11 (Host captured_at timestamp) ---
    let (_, sbx) = c
        .create_sandbox(serde_json::json!({"name": "fi-5-11", "size": "small"}))
        .await;
    let id: Uuid = serde_json::from_value(sbx["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);

    let host_ts = DateTime::parse_from_rfc3339("2026-01-15T12:34:56Z")
        .unwrap()
        .with_timezone(&Utc);
    c.n1.behavior.lock().unwrap().fixed_captured_at = Some(host_ts);
    // The node holds the Stop until the caller is gone, so the disconnect always lands in the
    // middle of the Stop -> the detached Stop task MUST still commit in Postgres!
    let node_hold = Arc::new(tokio::sync::Semaphore::new(0));
    c.n1.behavior.lock().unwrap().stop_hold = Some(node_hold.clone());
    let caller = tokio::spawn(c.http.post(c.url(&format!("/v1/sandboxes/{id}/stop"))).send());
    wait_for("the Stop to be admitted", || async {
        c.get_sandbox(id).await["state"] == "Stopping"
    })
    .await;
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled(), "the caller must leave before the Stop ends");
    assert_eq!(c.get_sandbox(id).await["state"], "Stopping");
    node_hold.add_permits(1);
    wait_for("#5: client disconnect must NOT cancel Stop commit!", || async {
        c.get_sandbox(id).await["state"] == "Stopped"
    })
    .await;
    c.n1.behavior.lock().unwrap().stop_hold = None;
    let after_dc = c.get_sandbox(id).await;
    let rp_id: Uuid = serde_json::from_value(after_dc["restore_point_id"].clone()).unwrap();
    let db_captured_at: DateTime<Utc> =
        sqlx::query_scalar("SELECT captured_at FROM restore_points WHERE id = $1")
            .bind(rp_id)
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert_eq!(db_captured_at, host_ts, "#11: restore_points.captured_at must come from host capture time!");
    c.n1.behavior.lock().unwrap().fixed_captured_at = None;

    // --- #6 (Cross-node cached-LV cleanup after Delete) ---
    // Start on node-2 (leaving cached LV on node-1), then Delete -> node-1 heartbeat reporting
    // cached_sandboxes MUST receive `SandboxDeleteCmd { stop_vm_only: false }`!
    assert_eq!(c.start_sandbox(id, Some("node-2")).await.0, 200);
    assert_eq!(
        c.http
            .delete(format!("{}/v1/sandboxes/{id}", c.base_url))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let hb_n1 = c
        .heartbeat_full(
            "node-1",
            vec![],
            vec![CachedSandboxEntry {
                sandbox_id: id,
                cluster_epoch: 1,
                generation: 1,
                restore_point_id: Some(rp_id),
                local_dirty: false,
                kept_mib: 0,
            }],
            vec![],
        )
        .await;
    assert!(
        hb_n1.delete_sandboxes.contains(&SandboxDeleteCmd {
            sandbox_id: id,
            max_epoch: i64::MAX,
            max_generation: i64::MAX,
            stop_vm_only: false,
            purge_dirty: true,
            quarantine: false,
            saved_as: None,
        }),
        "#6: non-owner node holding cached LV of Deleted sandbox must receive delete directive!"
    );

    // --- #7 (fence-confirm on Stopped(local_ahead_of_s3) transitions to Lost/rollback + cold Start clears flag) ---
    let (_, sbx7) = c
        .create_sandbox(serde_json::json!({"name": "fi-7", "size": "small"}))
        .await;
    let id7: Uuid = serde_json::from_value(sbx7["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(id7, Some("node-1")).await.0, 200);
    assert_eq!(c.stop_sandbox(id7).await.0, 200); // clean RP exists in S3
    assert_eq!(c.start_sandbox(id7, Some("node-1")).await.0, 200);
    c.n1.behavior.lock().unwrap().stop_final_uploaded = false;
    assert_eq!(c.stop_sandbox(id7).await.0, 200);
    c.n1.behavior.lock().unwrap().stop_final_uploaded = true;
    assert_eq!(c.get_sandbox(id7).await["state"], "Stopped");
    assert_eq!(c.get_sandbox(id7).await["local_ahead_of_s3"], true);
    // Before fencing node-1, node-2 Start MUST be refused:
    assert_eq!(c.start_sandbox(id7, Some("node-2")).await.0, 409);

    // Fence node-1 -> Stopped(local_ahead_of_s3) MUST become Lost(rollback_to_restore_point)!
    c.time_out("node-1").await;
    assert_eq!(
        c.http
            .post(format!("{}/v1/nodes/node-1/fence-confirm", c.base_url))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let after_fence7 = c.get_sandbox(id7).await;
    assert_eq!(after_fence7["state"], "Lost");
    assert_eq!(after_fence7["recovery_state"], "rollback_to_restore_point");
    // Cold Start on node-2 succeeds AND clears `local_ahead_of_s3 = false`!
    let (st7_rec, body7_rec) = c.recover_sandbox(id7, Some("node-2")).await;
    assert_eq!(st7_rec, 200);
    assert_eq!(body7_rec["restored_from_s3"], true);
    assert_eq!(c.get_sandbox(id7).await["local_ahead_of_s3"], false);

    // --- #8 (Partition-crash intact local disk promotes rollback -> local_disk_intact) ---
    let (_, sbx8) = c
        .create_sandbox(serde_json::json!({"name": "fi-8", "size": "small"}))
        .await;
    let id8: Uuid = serde_json::from_value(sbx8["id"].clone()).unwrap();
    // Bring node-1 back online for this sub-test via SQL so we have 2 online nodes; its
    // heartbeat is dated ahead so the sweeper below cannot time it out too.
    sqlx::query(
        "UPDATE nodes SET status = 'online', last_heartbeat_at = now() + interval '1 hour' WHERE id = 'node-1'",
    )
    .execute(&c.db)
    .await
    .unwrap();
    assert_eq!(c.start_sandbox(id8, Some("node-2")).await.0, 200);
    let gen8 = c.get_sandbox(id8).await["authoritative_generation"].as_i64().unwrap();
    // Node-2 goes silent and the sweeper times it out (node-1 stays online)
    // -> Lost/rollback_to_restore_point
    c.time_out("node-2").await;
    let statuses: Vec<(String, String)> = sqlx::query_as("SELECT id, status FROM nodes ORDER BY id")
        .fetch_all(&c.db)
        .await
        .unwrap();
    assert_eq!(
        statuses,
        [("node-1".to_owned(), "online".to_owned()), ("node-2".to_owned(), "unreachable".to_owned())]
    );
    // Node-2 reboots after crash: VM is dead (empty activations) BUT local LV at `gen8` is intact!
    let hb8 = c
        .heartbeat_full(
            "node-2",
            vec![],
            vec![CachedSandboxEntry {
                sandbox_id: id8,
                cluster_epoch: 1,
                generation: gen8,
                restore_point_id: None,
                local_dirty: true,
                kept_mib: 0,
            }],
            vec![],
        )
        .await;
    assert!(hb8.ok);
    let promoted8 = c.get_sandbox(id8).await;
    assert_eq!(promoted8["recovery_state"], "local_disk_intact", "#8: intact cached LV must promote Lost to local_disk_intact!");
    assert_eq!(promoted8["local_ahead_of_s3"], true);
    // Cross-node cold Start on node-1 MUST be refused, while warm recovery on node-2 succeeds!
    assert_eq!(c.recover_sandbox(id8, Some("node-1")).await.0, 409);
    // Close open activation via 2nd empty heartbeat so node-2 warm Start can open gen8+1
    c.heartbeat_full(
        "node-2",
        vec![],
        vec![CachedSandboxEntry {
            sandbox_id: id8,
            cluster_epoch: 1,
            generation: gen8,
            restore_point_id: None,
            local_dirty: true,
            kept_mib: 0,
        }],
        vec![],
    )
    .await;
    assert_eq!(c.recover_sandbox(id8, Some("node-2")).await.0, 200);

    // --- #9 (Deleted Sandbox output returns 404) & #10 (unknown exec counts toward cap + learned_state) ---
    let (_, sbx10) = c
        .create_sandbox(serde_json::json!({"name": "fi-9-10", "size": "small"}))
        .await;
    let id10: Uuid = serde_json::from_value(sbx10["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(id10, Some("node-2")).await.0, 200);

    // Run 29 normal execs
    for _ in 0..29 {
        let r = c
            .http
            .post(format!("{}/v1/sandboxes/{id10}/executions", c.base_url))
            .json(&serde_json::json!({"argv": ["/bin/true"]}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 202);
    }
    // node-2 takes the 30th exec and hangs up without an answer -> `outcome = 'unknown', is_live = true`!
    c.n2.behavior.lock().unwrap().hang_up = true;

    let unk_resp = c
        .http
        .post(format!("{}/v1/sandboxes/{id10}/executions", c.base_url))
        .json(&serde_json::json!({"argv": ["/bin/true"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(unk_resp.status(), 502);
    c.n2.behavior.lock().unwrap().hang_up = false;

    let (unk_exec_id, unk_outcome, unk_live): (Uuid, Option<String>, bool) = sqlx::query_as(
        "SELECT id, outcome, is_live FROM executions WHERE sandbox_id = $1 AND outcome = 'unknown'",
    )
    .bind(id10)
    .fetch_one(&c.db)
    .await
    .unwrap();
    assert_eq!(unk_outcome.as_deref(), Some("unknown"));
    assert!(unk_live, "#10: unknown exec must remain is_live=true!");

    // 31st exec MUST be rejected with 409 because 29 running + 1 unknown = 30 live!
    let r31 = c
        .http
        .post(format!("{}/v1/sandboxes/{id10}/executions", c.base_url))
        .json(&serde_json::json!({"argv": ["/bin/true"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r31.status(), 409, "#10: unknown exec must still count toward 30-exec cap!");

    // A completion that knows no more than the recorded `unknown` (the node's spool read back
    // after a restart) teaches nothing: no `learned_state`, and the Execution may still run.
    let unknown_end = NodeExecStatusResp {
        exec_id: unk_exec_id,
        finished: true,
        outcome: Some("unknown".into()),
        exit_code: None,
        stdout_bytes: 0,
        stderr_bytes: 0,
        stdout_truncated: false,
        stderr_truncated: false,
    };
    let early_unknown = c
        .internal("node-2", &format!("/internal/v1/executions/{unk_exec_id}/complete"))
        .json(&unknown_end)
        .send()
        .await
        .unwrap();
    assert_eq!(early_unknown.status(), 200);
    let (learned_none, still_live): (Option<serde_json::Value>, bool) =
        sqlx::query_as("SELECT learned_state, is_live FROM executions WHERE id = $1")
            .bind(unk_exec_id)
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert_eq!(learned_none, None, "an `unknown` completion was learned");
    assert!(still_live);

    // Late completion callback for `unk_exec_id` preserves `outcome = 'unknown'`, sets `learned_state = 'exited'`,
    // sets `is_live = false`, and frees the 30th cap slot!
    let cb = c
        .internal("node-2", &format!("/internal/v1/executions/{unk_exec_id}/complete"))
        .json(&NodeExecStatusResp {
            exec_id: unk_exec_id,
            finished: true,
            outcome: Some("exited".into()),
            exit_code: Some(0),
            stdout_bytes: 0,
            stderr_bytes: 0,
            stdout_truncated: false,
            stderr_truncated: false,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(cb.status(), 200);
    let (after_out, after_learned, after_live): (Option<String>, Option<serde_json::Value>, bool) =
        sqlx::query_as("SELECT outcome, learned_state, is_live FROM executions WHERE id = $1")
            .bind(unk_exec_id)
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert_eq!(after_out.as_deref(), Some("unknown"));
    assert_eq!(
        after_learned.as_ref().and_then(|v| v["outcome"].as_str()),
        Some("exited")
    );
    assert!(!after_live);
    // A completion that knows less, sent later (the node's spool read back after a restart
    // says `unknown`), leaves what was learned: only newer information replaces it.
    let late_unknown = c
        .internal("node-2", &format!("/internal/v1/executions/{unk_exec_id}/complete"))
        .json(&unknown_end)
        .send()
        .await
        .unwrap();
    assert_eq!(late_unknown.status(), 200);
    let (kept_out, kept_learned, kept_live): (Option<String>, Option<serde_json::Value>, bool) =
        sqlx::query_as("SELECT outcome, learned_state, is_live FROM executions WHERE id = $1")
            .bind(unk_exec_id)
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert_eq!(kept_out.as_deref(), Some("unknown"));
    assert_eq!(kept_learned, after_learned, "an `unknown` completion replaced what was learned");
    assert!(!kept_live);

    let r31_ok = c
        .http
        .post(format!("{}/v1/sandboxes/{id10}/executions", c.base_url))
        .json(&serde_json::json!({"argv": ["/bin/true"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r31_ok.status(), 202);

    // Delete Sandbox -> GET /v1/executions/{id}/output MUST return 404 (#9)!
    assert_eq!(
        c.http
            .delete(format!("{}/v1/sandboxes/{id10}", c.base_url))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let del_out = c
        .http
        .get(format!(
            "{}/v1/executions/{unk_exec_id}/output?stream=stdout",
            c.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(del_out.status(), 404, "#9: output for Deleted sandbox must return 404!");
}

#[tokio::test]
async fn round1_regressions_p0_dirty_lv_protection_pack_injection_and_exec_validation() {
    use ortam_control::state::record_restore_point_tx;
    use std::collections::BTreeSet;

    let c = TestCluster::start(0, 0).await;

    // 1. P0-1: Heartbeat during warm Start (G -> G+1) MUST NOT delete dirty local LV at generation G!
    let (_, sbx) = c
        .create_sandbox(serde_json::json!({"name": "p0-dirty", "size": "small"}))
        .await;
    let id: Uuid = serde_json::from_value(sbx["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    c.n1.behavior.lock().unwrap().stop_final_uploaded = false;
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    c.n1.behavior.lock().unwrap().stop_final_uploaded = true;
    assert_eq!(c.get_sandbox(id).await["local_ahead_of_s3"], true);
    let dirty_gen = c.get_sandbox(id).await["authoritative_generation"].as_i64().unwrap();

    // Delay warm Start G+1 on node-1 so Control is in `Starting` (auth_gen = dirty_gen + 1)
    // while node-1 sends a heartbeat reporting its cached LV at `dirty_gen`!
    c.n1.behavior.lock().unwrap().start_delay_ms = 400;
    let start_fut = c.start_sandbox(id, Some("node-1"));
    let hb_fut = async {
        tokio::time::sleep(Duration::from_millis(80)).await;
        c.heartbeat_full(
            "node-1",
            vec![],
            vec![CachedSandboxEntry {
                sandbox_id: id,
                cluster_epoch: 1,
                generation: dirty_gen,
                restore_point_id: None,
                local_dirty: true,
                kept_mib: 0,
            }],
            vec![],
        )
        .await
    };
    let ((st_warm, _), hb_mid_start) = tokio::join!(start_fut, hb_fut);
    c.n1.behavior.lock().unwrap().start_delay_ms = 0;
    assert_eq!(st_warm, 200);
    assert!(
        !hb_mid_start.delete_sandboxes.iter().any(|d| d.sandbox_id == id),
        "P0-1: heartbeat during warm Start MUST NEVER emit delete command for protected dirty LV!"
    );

    // 2. Unauthorized pack injection & base_version mismatch rejected by `record_restore_point_tx`!
    let mut tx = c.db.begin().await.unwrap();
    let dummy_rp = Uuid::new_v4();
    let dummy_alloc = allocate_manifest_tx(&mut tx, &c.master_keys, dummy_rp, "node-1", 20, None)
        .await
        .unwrap();
    let foreign_pack = Uuid::new_v4();
    let empty_allowed: BTreeSet<Uuid> = BTreeSet::new();
    let bad_manifest = verified(one_chunk_manifest(test_base(), 20 * 1024, foreign_pack));
    let inj_res = record_restore_point_tx(
        &mut tx,
        dummy_rp,
        "sandbox",
        id,
        id,
        10,
        &test_base(),
        Some(20 * 1024 * 1024 * 1024),
        Utc::now(),
        &bad_manifest,
        &dummy_alloc,
        None,
        Some(&empty_allowed),
    )
    .await;
    assert!(inj_res.is_err(), "unauthorized pack injection must be rejected!");

    // Oversized manifest (`disk_bytes > sandbox.disk_gib * GiB`) MUST be rejected!
    let unchanged = |base, gib: usize| {
        verified(RootManifest { base, packs: vec![], slots: vec![Slot::Base; gib * 1024] })
    };
    let oversized_manifest = unchanged(test_base(), 21);
    let os_res = record_restore_point_tx(
        &mut tx,
        dummy_rp,
        "sandbox",
        id,
        id,
        10,
        &test_base(),
        Some(20 * 1024 * 1024 * 1024),
        Utc::now(),
        &oversized_manifest,
        &dummy_alloc,
        None,
        Some(&empty_allowed),
    )
    .await;
    assert!(os_res.is_err(), "oversized manifest disk_bytes > sandbox.disk_gib MUST be rejected!");

    let bad_bv_manifest = unchanged(BaseRef::new("wrong-base", TEST_BASE_SHA256).unwrap(), 20);
    let bv_res = record_restore_point_tx(
        &mut tx,
        dummy_rp,
        "sandbox",
        id,
        id,
        10,
        &test_base(),
        Some(20 * 1024 * 1024 * 1024),
        Utc::now(),
        &bad_bv_manifest,
        &dummy_alloc,
        None,
        Some(&empty_allowed),
    )
    .await;
    assert!(bv_res.is_err(), "base_version mismatch must be rejected!");

    let overflow_stats = UploadedPackStats {
        chunk_count: (i32::MAX as u32) + 1,
        object_count: 1,
        packed_bytes: 100,
        objects: vec![],
    };
    let ov_res = record_restore_point_tx(
        &mut tx,
        dummy_rp,
        "sandbox",
        id,
        id,
        10,
        &test_base(),
        Some(20 * 1024 * 1024 * 1024),
        Utc::now(),
        &unchanged(test_base(), 20),
        &dummy_alloc,
        Some((Uuid::new_v4(), "packs/node-1/x", &overflow_stats)),
        Some(&empty_allowed),
    )
    .await;
    assert!(ov_res.is_err(), "i32::MAX overflow in chunk_count must be rejected!");
    tx.rollback().await.unwrap();

    // 3. `api_complete_exec` rejects `finished=false` with 400 and keeps `is_live=true` for `unknown`!
    let exec_resp = c
        .http
        .post(format!("{}/v1/sandboxes/{id}/executions", c.base_url))
        .json(&serde_json::json!({"argv": ["/bin/sleep", "1"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(exec_resp.status(), 202);
    let exec_body: serde_json::Value = exec_resp.json().await.unwrap();
    let eid: Uuid = serde_json::from_value(exec_body["id"].clone()).unwrap();

    let bad_cb = c
        .internal("node-1", &format!("/internal/v1/executions/{eid}/complete"))
        .json(&serde_json::json!({
            "exec_id": eid,
            "finished": false,
            "outcome": "exited",
            "exit_code": 0,
            "stdout_bytes": 0,
            "stderr_bytes": 0,
            "stdout_truncated": false,
            "stderr_truncated": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_cb.status(), 400, "finished=false callback must be rejected with 400!");

    let unk_cb = c
        .internal("node-1", &format!("/internal/v1/executions/{eid}/complete"))
        .json(&serde_json::json!({
            "exec_id": eid,
            "finished": true,
            "outcome": "unknown",
            "exit_code": null,
            "stdout_bytes": 0,
            "stderr_bytes": 0,
            "stdout_truncated": false,
            "stderr_truncated": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unk_cb.status(), 200);
    let still_live: bool = sqlx::query_scalar("SELECT is_live FROM executions WHERE id = $1")
        .bind(eid)
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert!(still_live, "unknown outcome callback must keep is_live=true!");

    // 4. Round 2 P0-level regression: cold recovery Start onto node-2 after fencing node-1 clears
    //    `local_ahead_of_s3` immediately at reservation so if node-2 times out and expires,
    //    node-2 is NEVER falsely pinned as holding node-1's dirty disk!
    let (_, sbx_cr) = c
        .create_sandbox(serde_json::json!({"name": "cold-rec-timeout", "size": "small"}))
        .await;
    let id_cr: Uuid = serde_json::from_value(sbx_cr["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(id_cr, Some("node-1")).await.0, 200);
    assert_eq!(c.stop_sandbox(id_cr).await.0, 200); // clean S3 RP exists
    assert_eq!(c.start_sandbox(id_cr, Some("node-1")).await.0, 200);
    c.n1.behavior.lock().unwrap().stop_final_uploaded = false;
    assert_eq!(c.stop_sandbox(id_cr).await.0, 200);
    c.n1.behavior.lock().unwrap().stop_final_uploaded = true;
    assert_eq!(c.get_sandbox(id_cr).await["local_ahead_of_s3"], true);
    // Fence node-1 -> Lost(rollback_to_restore_point)
    c.time_out("node-1").await;
    assert_eq!(
        c.http
            .post(format!("{}/v1/nodes/node-1/fence-confirm", c.base_url))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    // A cold-recovery Start that never reached node-2 is taken back: Lost as before.
    c.set_rpc_addr("node-2", &dead_addr().await).await;
    c.heartbeat("node-2", vec![], vec![]).await;
    assert_eq!(c.recover_sandbox(id_cr, Some("node-2")).await.0, 502);
    let still_lost = c.get_sandbox(id_cr).await;
    assert_eq!(
        (still_lost["state"].as_str(), still_lost["recovery_state"].as_str(), &still_lost["local_ahead_of_s3"]),
        (Some("Lost"), Some("rollback_to_restore_point"), &serde_json::json!(true)),
        "{still_lost}"
    );
    c.set_rpc_addr("node-2", &c.n2_addr).await;
    // node-2 takes the request and dies: the cold-recovery Start fails with its outcome unknown
    c.n2.behavior.lock().unwrap().hang_up = true;
    assert_eq!(c.recover_sandbox(id_cr, Some("node-2")).await.0, 502);
    // Expire the stale Starting activation via 2 heartbeats from node-2 (answering again)
    c.n2.behavior.lock().unwrap().hang_up = false;
    sqlx::query(
        "UPDATE activations SET phase_updated_at = now() - interval '600 seconds'
         WHERE sandbox_id = $1 AND ended_at IS NULL",
    )
    .bind(id_cr)
    .execute(&c.db)
    .await
    .unwrap();
    c.heartbeat("node-2", vec![], vec![]).await;
    let hb_tomb = c.heartbeat("node-2", vec![], vec![]).await;
    let tomb_gen = hb_tomb
        .delete_sandboxes
        .iter()
        .find(|d| d.sandbox_id == id_cr)
        .expect("Control must emit tombstone for timed-out cold recovery Start")
        .max_generation;
    let mut ack_hwm = BTreeMap::new();
    ack_hwm.insert(id_cr, tomb_gen);
    c.heartbeat_with_hwm("node-2", vec![], vec![], ack_hwm, vec![])
        .await;
    let after_exp = c.get_sandbox(id_cr).await;
    assert_eq!(after_exp["local_ahead_of_s3"], false, "cold recovery must clear local_ahead_of_s3 at reserve!");
    // Next Start on node-2 MUST succeed from S3 (never stuck requiring node-1's dirty disk on node-2!)
    let (st_retry, retry_body) = c.recover_sandbox(id_cr, Some("node-2")).await;
    assert_eq!(st_retry, 200);
    assert_eq!(retry_body["restored_from_s3"], true);
}

#[tokio::test]
async fn decision3_presigned_upload_links_batch_auth_caps_retirement_and_gc_window() {
    // Unversioned create-only store with 3600s backup retention window and 300s presigned PUT link TTL.
    let c = TestCluster::start_with_options(0, 3600, 0, 300).await;

    let (_, sbx) = c
        .create_sandbox(serde_json::json!({"name": "dec3-links", "size": "small"}))
        .await;
    let id: Uuid = serde_json::from_value(sbx["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);

    // Take Snapshot S1 (creates pack1 via Control-signed create-only PUT links; node has ZERO S3 keys!).
    let s1_resp = c
        .http
        .post(format!("{}/v1/sandboxes/{id}/snapshots", c.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(s1_resp.status(), 201);
    let s1_body: serde_json::Value = s1_resp.json().await.unwrap();
    let pack1: Uuid = serde_json::from_value(s1_body["new_pack_id"].clone()).unwrap();

    let (max_objects, chunks_per_object): (i32, i32) =
        sqlx::query_as("SELECT max_objects, chunks_per_object FROM packs WHERE id = $1")
            .bind(pack1)
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert_eq!(chunks_per_object, ortam_proto::DEFAULT_CHUNKS_PER_OBJECT as i32);
    assert_eq!(max_objects as u32, (20 * 1024_u32).div_ceil(chunks_per_object as u32));

    // `/internal/v1/uploads/presign-batch` MUST reject an already-committed pack (403)!
    let committed_refill = c
        .internal("node-1", "/internal/v1/uploads/presign-batch")
        .json(&PresignUploadBatchReq {
            sandbox_id: id,
            generation: 1,
            op_id: Uuid::new_v4(),
            pack_id: pack1,
            first_object_index: 0,
            sizes: vec![1000; 1],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(committed_refill.status(), 403);

    // Start a delayed Stop so an uncommitted pack is in-flight; verify `/internal/v1/uploads/presign-batch`:
    // - succeeds for the exact owning (node-1, sandbox, gen, op_id, pack_id) within `max_objects`
    // - rejects wrong node (`node-2` -> 403), wrong op_id (403), and out-of-cap index (400)!
    // The Stop is held for all the requests below, also on a loaded machine.
    c.n1.behavior.lock().unwrap().stop_delay_ms = 5_000;
    let stop_fut = tokio::spawn({
        let http = c.http.clone();
        let url = format!("{}/v1/sandboxes/{id}/stop", c.base_url);
        async move { http.post(url).send().await.unwrap() }
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    let (inflight_op_id, inflight_pack_id, inflight_max): (Uuid, Uuid, i32) = sqlx::query_as(
        "SELECT a.op_id, pr.pack_id, p.max_objects
         FROM activations a
         JOIN pack_references pr ON pr.owner_kind = 'stop_inflight' AND pr.owner_id = a.op_id
         JOIN packs p ON p.id = pr.pack_id
         WHERE a.sandbox_id = $1 AND a.phase = 'Stopping' AND a.ended_at IS NULL",
    )
    .bind(id)
    .fetch_one(&c.db)
    .await
    .unwrap();

    // The same request under another node's certificate is refused: the links belong to node-1.
    let other_node = c
        .internal("node-2", "/internal/v1/uploads/presign-batch")
        .json(&PresignUploadBatchReq {
            sandbox_id: id,
            generation: 1,
            op_id: inflight_op_id,
            pack_id: inflight_pack_id,
            first_object_index: 1,
            sizes: vec![1000; 2],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(other_node.status(), 403);

    // Valid refill succeeds!
    let ok_refill = c
        .internal("node-1", "/internal/v1/uploads/presign-batch")
        .json(&PresignUploadBatchReq {
            sandbox_id: id,
            generation: 1,
            op_id: inflight_op_id,
            pack_id: inflight_pack_id,
            first_object_index: 1,
            sizes: vec![1000; 2],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(ok_refill.status(), 200);
    let ok_body: serde_json::Value = ok_refill.json().await.unwrap();
    assert_eq!(ok_body["links"].as_array().unwrap().len(), 2);

    // Wrong node MUST be rejected (403)!
    let wrong_node = c
        .internal("node-2", "/internal/v1/uploads/presign-batch")
        .json(&PresignUploadBatchReq {
            sandbox_id: id,
            generation: 1,
            op_id: inflight_op_id,
            pack_id: inflight_pack_id,
            first_object_index: 1,
            sizes: vec![1000; 1],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_node.status(), 403);

    // Out-of-cap object index (`>= max_objects`) MUST be rejected (400)!
    let over_cap = c
        .internal("node-1", "/internal/v1/uploads/presign-batch")
        .json(&PresignUploadBatchReq {
            sandbox_id: id,
            generation: 1,
            op_id: inflight_op_id,
            pack_id: inflight_pack_id,
            first_object_index: inflight_max as u32,
            sizes: vec![1000; 1],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(over_cap.status(), 400);

    // Each link is signed for the length the node stated, create-only, on Control's own path, and
    // only for a length an object can have.
    let ask = |first_object_index: u32, sizes: Vec<u64>| {
        c.internal("node-1", "/internal/v1/uploads/presign-batch")
            .json(&PresignUploadBatchReq {
                sandbox_id: id,
                generation: 1,
                op_id: inflight_op_id,
                pack_id: inflight_pack_id,
                first_object_index,
                sizes,
            })
            .send()
    };
    // Packs are allocated with objects of the default number of chunks.
    let most = ortam_storage::max_object_bytes(ortam_proto::DEFAULT_CHUNKS_PER_OBJECT) as u64;
    let per_request = ortam_proto::objects_in_flight(ortam_proto::DEFAULT_CHUNKS_PER_OBJECT);
    let sizes = [17, most, 5_000_000];
    // As many lengths a request as Control signs at once.
    for (batch, first) in sizes.chunks(per_request).zip((1..).step_by(per_request)) {
        let links: PresignUploadBatchResp = ask(first, batch.to_vec()).await.unwrap().json().await.unwrap();
        assert_eq!(links.links.len(), batch.len());
        for ((link, size), index) in links.links.iter().zip(batch).zip(first..) {
            assert_eq!(link.object_index, index);
            assert_eq!(link.key, object_key(&format!("packs/node-1/{inflight_pack_id}"), index));
            assert_eq!(link.required_headers["content-length"], size.to_string());
            assert_eq!(link.required_headers["if-none-match"], "*");
        }
    }
    let last = inflight_max as u32 - 1;
    assert_eq!(ask(last, vec![17]).await.unwrap().status(), 200);
    for (first, sizes) in [
        (0, vec![]),
        (0, vec![1000; per_request + 1]),
        (0, vec![16]),
        (0, vec![0]),
        (0, vec![most + 1]),
        (0, vec![1000, u64::MAX]),
        (last, vec![1000; 2]),
        (last + 1, vec![1000]),
        (u32::MAX, vec![1000; per_request]),
    ] {
        assert_eq!(ask(first, sizes.clone()).await.unwrap().status(), 400, "{first} {sizes:?}");
    }
    // The bounds are the pack's own: for a pack of objects of 32 chunks, objects of up to 32 raw
    // chunks, as many links a request as such a save has objects on their way.
    let set_chunks_per_object = |k: u32| {
        sqlx::query("UPDATE packs SET chunks_per_object = $1 WHERE id = $2")
            .bind(k as i32)
            .bind(inflight_pack_id)
            .execute(&c.db)
    };
    let big = ortam_proto::MAX_CHUNKS_PER_OBJECT;
    set_chunks_per_object(big).await.unwrap();
    let (big_most, big_per_request) = (ortam_storage::max_object_bytes(big) as u64, ortam_proto::objects_in_flight(big));
    assert!(big_per_request < per_request && big_most > most);
    assert_eq!(ask(0, vec![big_most; big_per_request]).await.unwrap().status(), 200);
    assert_eq!(ask(0, vec![big_most + 1]).await.unwrap().status(), 400);
    assert_eq!(ask(0, vec![1000; big_per_request + 1]).await.unwrap().status(), 400);
    set_chunks_per_object(ortam_proto::DEFAULT_CHUNKS_PER_OBJECT).await.unwrap();
    assert_eq!(ask(0, vec![most + 1]).await.unwrap().status(), 400);
    // A node Control has not heard from for a moment is told to ask again, not refused for good.
    for (status, expected) in [("unreachable", 503), ("fenced", 403), ("online", 200)] {
        sqlx::query("UPDATE nodes SET status = $1 WHERE id = 'node-1'").bind(status).execute(&c.db).await.unwrap();
        assert_eq!(ask(0, vec![1000]).await.unwrap().status(), expected, "{status}");
    }

    let stop_resp = stop_fut.await.unwrap();
    assert_eq!(stop_resp.status(), 200);
    c.n1.behavior.lock().unwrap().stop_delay_ms = 0;
    let pack2 = inflight_pack_id;

    // Delete Sandbox -> pack2 becomes unreferenced while S1 still holds pack1.
    let del = c
        .http
        .delete(format!("{}/v1/sandboxes/{id}", c.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), 200);

    // Immediate GC MUST keep pack2 inside backup_retention_secs (3600s) and keep pack1 (held by S1).
    let gc1: serde_json::Value = c.run_gc().await;
    assert!(gc1["deleted_packs"].as_array().unwrap().is_empty());

    // Age pack2 past backup_retention_secs -> GC deletes pack2 while strictly preserving pack1!
    sqlx::query(
        "UPDATE packs SET unreferenced_at = now() - interval '7200 seconds', unreferenced_seen_at = now() - interval '7200 seconds' WHERE id = $1",
    )
    .bind(pack2)
    .execute(&c.db)
    .await
    .unwrap();
    let gc2: serde_json::Value = c.run_gc().await;
    let deleted_ids: Vec<Uuid> = serde_json::from_value(gc2["deleted_packs"].clone()).unwrap();
    assert_eq!(deleted_ids, vec![pack2]);
    assert!(!c.store.exists(&object_key(&format!("packs/node-1/{pack2}"), 0)).await.unwrap());
    assert!(c.store.exists(&object_key(&format!("packs/node-1/{pack1}"), 0)).await.unwrap());

    // Decision 3 late-upload sweep: simulate a failed Snapshot whose pack was retired (`retired_at`),
    // received a late upload, and MUST wait `presign_put_ttl_secs` before GC sweeps it!
    let (_, sbx_late) = c
        .create_sandbox(serde_json::json!({"name": "dec3-late", "size": "small"}))
        .await;
    let id_late: Uuid = serde_json::from_value(sbx_late["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(id_late, Some("node-1")).await.0, 200);
    c.n1.behavior.lock().unwrap().snapshot_upload_then_fail = true;
    let snp_fail = c
        .http
        .post(format!("{}/v1/sandboxes/{id_late}/snapshots", c.base_url))
        .send()
        .await
        .unwrap();
    c.n1.behavior.lock().unwrap().snapshot_upload_then_fail = false;
    assert_eq!(snp_fail.status(), 502);
    let retired_pack = c.n1.last_pack_id.lock().unwrap().unwrap();
    let retired_key = object_key(&format!("packs/node-1/{retired_pack}"), 0);
    assert!(c.store.exists(&retired_key).await.unwrap());

    // Immediately after retirement (< 300s link TTL): GC MUST NOT sweep yet!
    let gc3: serde_json::Value = c.run_gc().await;
    assert!(gc3["deleted_packs"].as_array().unwrap().is_empty());

    // Once `retired_at` ages past the longest link lifetime (3600s + margin): GC sweeps the late upload.
    sqlx::query("UPDATE packs SET retired_at = now() - interval '7200 seconds' WHERE id = $1")
        .bind(retired_pack)
        .execute(&c.db)
        .await
        .unwrap();
    let gc4: serde_json::Value = c.run_gc().await;
    let swept: Vec<Uuid> = serde_json::from_value(gc4["deleted_packs"].clone()).unwrap();
    assert_eq!(swept, vec![retired_pack]);
    assert!(!c.store.exists(&retired_key).await.unwrap());
}

#[tokio::test]
async fn stop_snapshot_delete_return_plain_results_and_gc_pauses_without_recent_backup() {
    let c = TestCluster::start_with_options(0, 0, 0, 300).await;

    let (_, sbx) = c
        .create_sandbox(serde_json::json!({"name": "plain-results", "size": "small"}))
        .await;
    let id: Uuid = serde_json::from_value(sbx["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);

    let snap_resp = c
        .http
        .post(format!("{}/v1/sandboxes/{id}/snapshots", c.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(snap_resp.status(), 201);
    let snap_body: serde_json::Value = snap_resp.json().await.unwrap();
    assert_eq!(snap_body["state"], "Completed");
    let snap_id: Uuid = serde_json::from_value(snap_body["id"].clone()).unwrap();

    let (st_stop, body_stop) = c.stop_sandbox(id).await;
    assert_eq!(st_stop, 200);
    assert_eq!(body_stop["state"], "Stopped");
    assert_eq!(body_stop["final_uploaded"], true);
    assert_eq!(body_stop["save_status"], "current");
    let (st_stop2, body_stop2) = c.stop_sandbox(id).await;
    assert_eq!(st_stop2, 200);
    assert_eq!(body_stop2["final_uploaded"], true);
    assert_eq!(body_stop2["save_status"], "current");
    assert_eq!(body_stop2["restore_point_id"], body_stop["restore_point_id"]);

    // Delete is final on the first call and idempotent on repeat.
    for _ in 0..2 {
        let del_snap: serde_json::Value = c
            .http
            .delete(format!("{}/v1/snapshots/{snap_id}", c.base_url))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(del_snap["state"], "Deleted");
        let del_sbx: serde_json::Value = c
            .http
            .delete(format!("{}/v1/sandboxes/{id}", c.base_url))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(del_sbx["state"], "Deleted");
        assert_eq!(c.get_sandbox(id).await["state"], "Deleted");
    }

    // Every pack is now unreferenced and past the (zero) retention window, but GC must not
    // delete anything while no successful backup has been reported.
    c.backup_job.store(false, Ordering::SeqCst);
    sqlx::query("UPDATE cluster_state SET last_backup_ok_at = NULL")
        .execute(&c.db)
        .await
        .unwrap();
    let gc_unknown = c.run_gc().await;
    assert_eq!(gc_unknown["paused_reason"], "no_backup_reported");
    assert!(gc_unknown["deleted_packs"].as_array().unwrap().is_empty());
    assert!(gc_unknown["deleted_manifests"].as_array().unwrap().is_empty());
    assert_eq!(c.cluster_status().await["gc_paused_reason"], "no_backup_reported");

    // A backup older than `backup_max_age_secs` (2 days) pauses GC as well.
    sqlx::query("UPDATE cluster_state SET last_backup_ok_at = now() - interval '3 days'")
        .execute(&c.db)
        .await
        .unwrap();
    let gc_stale = c.run_gc().await;
    assert_eq!(gc_stale["paused_reason"], "last_backup_too_old");
    assert!(gc_stale["deleted_packs"].as_array().unwrap().is_empty());
    assert!(gc_stale["deleted_manifests"].as_array().unwrap().is_empty());
    assert_eq!(c.cluster_status().await["gc_paused_reason"], "last_backup_too_old");
    let claimed: i64 = sqlx::query_scalar("SELECT count(*) FROM packs WHERE gc_state <> 'live'")
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert_eq!(claimed, 0, "paused GC must not claim any pack for deletion");

    // A fresh backup report resumes destructive GC.
    c.backup_job_runs().await;
    let gc_resumed = c.run_gc().await;
    assert!(gc_resumed["paused_reason"].is_null());
    assert!(!gc_resumed["deleted_packs"].as_array().unwrap().is_empty());
    assert!(!gc_resumed["deleted_manifests"].as_array().unwrap().is_empty());
    assert!(c.cluster_status().await["gc_paused_reason"].is_null());
}

#[tokio::test]
async fn adr0011_d1_quarantine_same_node_cold_restore_promote_discard_and_capacity() {
    let c = TestCluster::start(0, 0).await;

    // Create 2 sandboxes: one live (`id_live`) and one deleted (`id_deleted`).
    let (_, sbx_live) = c
        .create_sandbox(serde_json::json!({"name": "d1-live", "size": "small"}))
        .await;
    let id_live: Uuid = serde_json::from_value(sbx_live["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(id_live, Some("node-1")).await.0, 200);
    let (st_stop, stop_body) = c.stop_sandbox(id_live).await;
    assert_eq!(st_stop, 200);
    let rp_live: Uuid = serde_json::from_value(stop_body["restore_point_id"].clone()).unwrap();

    let (_, sbx_del) = c
        .create_sandbox(serde_json::json!({"name": "d1-del", "size": "small"}))
        .await;
    let id_deleted: Uuid = serde_json::from_value(sbx_del["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(id_deleted, Some("node-1")).await.0, 200);
    assert_eq!(c.stop_sandbox(id_deleted).await.0, 200);
    let del_resp: serde_json::Value = c
        .http
        .delete(format!("{}/v1/sandboxes/{id_deleted}", c.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_resp["state"], "Deleted");

    // Start `id_live` so it has a live activation before the restore.
    assert_eq!(c.start_sandbox(id_live, Some("node-1")).await.0, 200);

    // Operator restores the database and runs `mark-restored`!
    let rep = c.mark_restored().await;
    assert!(rep.restore_barrier_active);
    let epoch = rep.cluster_epoch;
    let tok = rep.barrier_token;

    // Verify Decision 1 normalization: non-Deleted sandbox is `Lost(rollback_to_restore_point)` at
    // `(new_epoch, 0)` with `node_id = NULL`, and ALL open activations are closed!
    let live_after = c.get_sandbox(id_live).await;
    assert_eq!(live_after["state"], "Lost");
    assert_eq!(live_after["recovery_state"], "rollback_to_restore_point");
    assert_eq!(live_after["authoritative_epoch"], epoch);
    assert_eq!(live_after["authoritative_generation"], 0);
    assert!(live_after["node_id"].is_null());
    let open_acts: i64 =
        sqlx::query_scalar("SELECT count(*) FROM activations WHERE ended_at IS NULL")
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert_eq!(open_acts, 0);

    // 1. Node-1 heartbeating while STILL running a VM MUST NOT clear the barrier (no VM takeover!),
    //    and Control emits `stop_vm_only: true, purge_dirty: false`!
    let hb_running = c
        .heartbeat_with_epoch_token(
            "node-1",
            vec![NodeActivationReport {
                sandbox_id: id_live,
                cluster_epoch: 1,
                generation: 2,
                phase: "Running".into(),
                vsock_socket: Some("/tmp/n1/live.g2.sock".into()),
                active_executions: 0,
                ssh_connected: false,
                unwritten_since: None,
                unwritten_at: None,
                last_minute: Some(VmUsage { cpu_ms: 0, net_bytes: 0, disk_read_bytes: 0, disk_written_bytes: 0 }),
                start_idle_ms: None,
            }],
            vec![],
            BTreeMap::new(),
            epoch,
            Some(tok),
            vec![],
        )
        .await;
    assert!(hb_running.restore_barrier_active);
    let stop_cmd = hb_running
        .delete_sandboxes
        .iter()
        .find(|d| d.sandbox_id == id_live)
        .expect("Control must instruct node to stop running VM during restore barrier");
    assert!(stop_cmd.stop_vm_only);
    assert!(!stop_cmd.purge_dirty);

    // 2. Node-1 stops all VMs, moves ALL local disks into durable quarantine, and reports them:
    //    - `qid_live` for `id_live` -> KEPT in `'quarantined'`
    //    - `qid_del` for `id_deleted` -> tombstones win -> marked `'discarding'` + returned in `discard_quarantine_ids`!
    //    - `qid_unknown` for an unknown sandbox -> KEPT in `'quarantined'`
    let qid_live = Uuid::new_v4();
    let qid_del = Uuid::new_v4();
    let qid_unknown = Uuid::new_v4();
    let unknown_sid = Uuid::new_v4();
    let hb1 = c
        .heartbeat_custom(
            "node-1",
            400_000,
            vec![],
            vec![],
            vec![
                QuarantinedDiskReport {
                    quarantine_id: qid_live,
                    sandbox_id: id_live,
                    lv_name: format!("ortam_quar_{}", &qid_live.simple().to_string()[..12]),
                    size_bytes: 20 * 1024 * 1024 * 1024,
                    restore_epoch: epoch,
                    source_epoch: 1,
                    source_generation: 2,
                    restore_point_id: Some(rp_live),
                    base_version: TEST_BASE.into(),
                },
                QuarantinedDiskReport {
                    quarantine_id: qid_del,
                    sandbox_id: id_deleted,
                    lv_name: format!("ortam_quar_{}", &qid_del.simple().to_string()[..12]),
                    size_bytes: 20 * 1024 * 1024 * 1024,
                    restore_epoch: epoch,
                    source_epoch: 1,
                    source_generation: 1,
                    restore_point_id: None,
                    base_version: TEST_BASE.into(),
                },
                QuarantinedDiskReport {
                    quarantine_id: qid_unknown,
                    sandbox_id: unknown_sid,
                    lv_name: format!("ortam_quar_{}", &qid_unknown.simple().to_string()[..12]),
                    size_bytes: 10 * 1024 * 1024 * 1024,
                    restore_epoch: epoch,
                    source_epoch: 1,
                    source_generation: 1,
                    restore_point_id: None,
                    base_version: TEST_BASE.into(),
                },
            ],
            BTreeMap::new(),
            epoch,
            Some(tok),
            vec![],
        )
        .await;
    assert!(
        hb1.discard_quarantine_ids.contains(&qid_del),
        "Deleted sandbox's quarantined disk MUST be ordered discarded (tombstones always win!)"
    );
    assert!(!hb1.discard_quarantine_ids.contains(&qid_live));
    assert!(!hb1.discard_quarantine_ids.contains(&qid_unknown));

    // Node-2 acknowledges -> barrier lifts!
    let hb2 = c
        .heartbeat_with_epoch_token("node-2", vec![], vec![], BTreeMap::new(), epoch, Some(tok), vec![])
        .await;
    assert!(!hb2.restore_barrier_active);

    // 3. Decision 1: Cold-Start `id_live` ON THE SAME NODE (`node-1`) MUST succeed, set
    //    `restored_from_backup_at != null`, boot at `(epoch, 1)`, AND keep `qid_live` intact!
    let (st_cold, cold_body) = c.recover_sandbox(id_live, Some("node-1")).await;
    assert_eq!(st_cold, 200, "cold Start onto same node holding quarantined LV must succeed: {cold_body}");
    assert_eq!(cold_body["restored_from_s3"], true);
    assert_eq!(cold_body["cluster_epoch"], epoch);
    assert_eq!(cold_body["generation"], 1);
    assert!(
        !cold_body["restored_from_backup_at"].is_null(),
        "post-restore cold Start must report restored_from_backup_at!"
    );

    // Status endpoints (`GET /v1/sandboxes/{id}`, `GET /v1/quarantined-disks`, `GET /v1/cluster/status`)
    // MUST surface `restored_from_backup_at` and every quarantined disk!
    let sbx_status = c.get_sandbox(id_live).await;
    assert!(!sbx_status["restored_from_backup_at"].is_null());
    assert!(
        sbx_status["quarantined_disks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|q| q["id"] == qid_live.to_string() && q["status"] == "quarantined")
    );
    let cl_status: serde_json::Value = c
        .http
        .get(format!("{}/v1/cluster/status", c.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cl_quars = cl_status["quarantined_disks"].as_array().unwrap();
    assert!(cl_quars.iter().any(|q| q["id"] == qid_live.to_string()));
    assert!(cl_quars.iter().any(|q| q["id"] == qid_unknown.to_string()));

    // 4. Operator Promote:
    //    - Refused 409 while sandbox is Running!
    let prom_while_run = c
        .http
        .post(format!("{}/v1/quarantined-disks/{qid_live}/promote", c.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(prom_while_run.status(), 409);

    //    - Refused 409 for Deleted sandbox (tombstones always win)!
    let prom_del = c
        .http
        .post(format!("{}/v1/quarantined-disks/{qid_del}/promote", c.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(prom_del.status(), 409);

    //    - Stop `id_live`, then Promote `qid_live` -> commits new durable restore point!
    assert_eq!(c.stop_sandbox(id_live).await.0, 200);
    //      The Stop saved the cold-started run, which came after the run the disk is from:
    //      the disk replaces that restore point only when the operator says `force`.
    let before = c.get_sandbox(id_live).await["restore_point_id"].clone();
    let (status, refused) = send(c.http.post(format!("{}/v1/quarantined-disks/{qid_live}/promote", c.base_url))).await;
    assert_eq!(status, 409, "{refused}");
    assert!(refused["error"].as_str().unwrap().starts_with("newer_restore_point_exists:"), "{refused}");
    let forced = serde_json::json!({"force": true});
    //      ...but not one that is smaller than the disk: nothing is committed.
    c.n1.behavior.lock().unwrap().change_manifest = Some(|m| m.slots.truncate(19 * 1024));
    let prom_short = c
        .http
        .post(format!("{}/v1/quarantined-disks/{qid_live}/promote", c.base_url))
        .json(&forced)
        .send()
        .await
        .unwrap();
    assert_eq!(prom_short.status(), 502);
    assert_eq!(c.get_sandbox(id_live).await["restore_point_id"], before);
    c.n1.behavior.lock().unwrap().change_manifest = None;
    let prom_ok = c
        .http
        .post(format!("{}/v1/quarantined-disks/{qid_live}/promote", c.base_url))
        .json(&forced)
        .send()
        .await
        .unwrap();
    assert_eq!(prom_ok.status(), 200);
    {
        // A promotion is asked for now: its check goes through the foreground handle.
        let prefix: String = sqlx::query_scalar(
            "SELECT s3_prefix FROM packs WHERE committed_at IS NOT NULL ORDER BY committed_at DESC LIMIT 1",
        )
        .fetch_one(&c.db)
        .await
        .unwrap();
        let prefix = format!("{}/", prefix.trim_end_matches('/'));
        assert!(c.foreground.asked("list", &prefix) && !c.background.asked("list", &prefix), "{prefix}");
    }
    let prom_body: serde_json::Value = prom_ok.json().await.unwrap();
    assert_eq!(prom_body["status"], "promoted");
    assert_eq!(prom_body["save_status"], "current");
    let promoted_rp: Uuid = serde_json::from_value(prom_body["restore_point_id"].clone()).unwrap();
    let sbx_after_prom = c.get_sandbox(id_live).await;
    assert_eq!(sbx_after_prom["restore_point_id"], promoted_rp.to_string());
    assert!(sbx_after_prom["restored_from_backup_at"].is_null());
    // The disk is kept until the operator discards it (a restore to an earlier backup would need
    // it again), and the answer says so.
    let (q_status, q_rp): (String, Option<Uuid>) =
        sqlx::query_as("SELECT status, promoted_restore_point_id FROM quarantined_disks WHERE id = $1")
            .bind(qid_live)
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert_eq!((q_status.as_str(), q_rp), ("promoted", Some(promoted_rp)));
    assert!(c.n1.quarantined.lock().unwrap().contains_key(&qid_live));
    assert_eq!(
        prom_body["note"],
        format!("the quarantined copy is kept; discard it with DELETE /v1/quarantined-disks/{qid_live} when you no longer need it")
    );

    // 5. Operator Discard (`DELETE /v1/quarantined-disks/{id}`): removes disk & marks `'discarded'`!
    let disc_resp = c
        .http
        .delete(format!("{}/v1/quarantined-disks/{qid_unknown}", c.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(disc_resp.status(), 200);
    let disc_body: serde_json::Value = disc_resp.json().await.unwrap();
    assert_eq!(disc_body["status"], "discarded");
    assert_eq!(disc_body["removed"], true);

    // 6. Capacity reservation and storage that is not whole (`507 Insufficient Storage`):
    //    - Set node-1 to only 10 GiB free (small sandbox needs 20 GiB) -> 507!
    c.heartbeat_custom("node-1", 10_240, vec![], vec![], vec![], BTreeMap::new(), epoch, Some(tok), vec![]).await;
    let (st_full, full_body) = c.start_sandbox(id_live, Some("node-1")).await;
    assert_eq!(st_full, 507, "Start must fail visibly with 507 when pool lacks space: {full_body}");

    //    - Set node-1 to 400 GiB free BUT a drive of it missing -> 507, and nothing evicted!
    c.heartbeat_custom("node-1", 400_000, vec![], vec![], vec![], BTreeMap::new(), epoch, Some(tok), vec![]).await;
    sqlx::query("UPDATE nodes SET storage_fault = 'a drive is missing' WHERE id = 'node-1'").execute(&c.db).await.unwrap();
    let (st_fault, fault_body) = c.start_sandbox(id_live, Some("node-1")).await;
    assert_eq!(st_fault, 507, "Start must fail visibly with 507 on a server whose storage is not whole: {fault_body}");
    assert!(fault_body["error"].as_str().unwrap().contains("a drive is missing"), "{fault_body}");

    //    - Atomic disk reservation under concurrent Starts: give node-1 room for EXACTLY ONE
    //      20 GiB sandbox (25 GiB free), fire TWO concurrent Starts on node-1 -> EXACTLY ONE 200
    //      and ONE 507, and `reserved_disk_mib` returns to 0 after completion!
    let (_, sbx_cap2) = c
        .create_sandbox(serde_json::json!({"name": "d1-cap2", "size": "small"}))
        .await;
    let id_cap2: Uuid = serde_json::from_value(sbx_cap2["id"].clone()).unwrap();
    // node-1's earlier copy of the promoted Sandbox goes with its next report, as on a node.
    c.settle_disks("node-1").await;
    c.heartbeat_custom("node-1", room(&[SMALL_MIB]) + 5_120, vec![], vec![], vec![], BTreeMap::new(), epoch, Some(tok), vec![]).await;
    c.n1.behavior.lock().unwrap().start_delay_ms = 250;
    let ((sc1, _), (sc2, _)) = tokio::join!(
        c.start_sandbox(id_live, Some("node-1")),
        c.start_sandbox(id_cap2, Some("node-1")),
    );
    c.n1.behavior.lock().unwrap().start_delay_ms = 0;
    let mut codes = vec![sc1, sc2];
    codes.sort();
    assert_eq!(
        codes,
        vec![200, 507],
        "atomic disk reservation must allow exactly one 20 GiB Start in room for one and 5 GiB more, and reject the second 507!"
    );
    let running_reserved: i64 =
        sqlx::query_scalar("SELECT reserved_disk_mib FROM nodes WHERE id = 'node-1'")
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert_eq!(
        running_reserved,
        20 * 1024,
        "R10 P1-4: strict 1.0x accounting retains 20 GiB virtual disk reservation while VM is Running!"
    );

    //    - A pool one MiB smaller than two 20 GiB disks need: starting the 2nd one MUST fail 507,
    //      whatever the node reports free.
    let running_id = if sc1 == 200 { id_live } else { id_cap2 };
    let stopped_id = if sc1 == 200 { id_cap2 } else { id_live };
    sqlx::query("UPDATE nodes SET total_disk_mib = $1, free_disk_mib = $1 WHERE id = 'node-1'")
        .bind(room(&[SMALL_MIB, SMALL_MIB]) - 1)
        .execute(&c.db)
        .await
        .unwrap();
    let (st_overcommit, _) = c.start_sandbox(stopped_id, Some("node-1")).await;
    assert_eq!(
        st_overcommit, 507,
        "R10 P1-4: a 2nd 20 GiB VM must be refused on a pool too small for two, even when thin extents are mostly empty!"
    );
    // Stop the running VM -> reservation releases cleanly back to 0!
    assert_eq!(c.stop_sandbox(running_id).await.0, 200);
    let after_stop_reserved: i64 =
        sqlx::query_scalar("SELECT reserved_disk_mib FROM nodes WHERE id = 'node-1'")
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert_eq!(after_stop_reserved, 0, "reserved_disk_mib must return to 0 after Stop!");

    // 7. R10 P1-3: A repeat `mark-restored` clears stuck `'promoting'` quarantined disks, and a
    //    save at `(epoch + 1, gen=1)` is accepted after earlier saves at `(epoch, gen=3)`!
    let (_, sbx_rep) = c
        .create_sandbox(serde_json::json!({"name": "r10-repeat-epoch", "size": "small"}))
        .await;
    let id_rep: Uuid = serde_json::from_value(sbx_rep["id"].clone()).unwrap();
    sqlx::query("UPDATE nodes SET total_disk_mib = 480000, free_disk_mib = 400000 WHERE id = 'node-1'")
        .execute(&c.db)
        .await
        .unwrap();
    // Run 3 Start/Stop cycles in current epoch (`epoch`) -> reaches gen=3!
    for _ in 0..3 {
        assert_eq!(c.start_sandbox(id_rep, Some("node-1")).await.0, 200);
        assert_eq!(c.stop_sandbox(id_rep).await.0, 200);
    }
    let rp_old_epoch: Uuid =
        serde_json::from_value(c.get_sandbox(id_rep).await["restore_point_id"].clone()).unwrap();
    // Mark `qid_live` as stuck `'promoting'` to verify P1-3 cleanup across `mark-restored`!
    sqlx::query("UPDATE quarantined_disks SET status = 'promoting' WHERE id = $1")
        .bind(qid_live)
        .execute(&c.db)
        .await
        .unwrap();
    // Second restore (advances to `epoch + 1`, resetting gen=0)
    let rep_e3 = c.mark_restored().await;
    let stuck_promoting_left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM quarantined_disks WHERE status = 'promoting'",
    )
    .fetch_one(&c.db)
    .await
    .unwrap();
    assert_eq!(
        stuck_promoting_left, 0,
        "R10 P1-3 + R13 P2-3: mark-restored must clear stale/stuck 'promoting' quarantined_disks rows!"
    );
    // When node-1 reports `qid_live` on its barrier-clearing heartbeat, it re-registers cleanly as `'quarantined'`!
    c.heartbeat_custom(
        "node-1",
        400_000,
        vec![],
        vec![],
        vec![QuarantinedDiskReport {
            quarantine_id: qid_live,
            sandbox_id: id_live,
            lv_name: "n1_quar_live".into(),
            size_bytes: 20 * 1024 * 1024 * 1024,
            restore_epoch: rep_e3.cluster_epoch,
            source_epoch: 1,
            source_generation: 1,
            restore_point_id: None,
            base_version: TEST_BASE.into(),
        }],
        BTreeMap::new(),
        rep_e3.cluster_epoch,
        Some(rep_e3.barrier_token),
        vec![],
    )
    .await;
    c.heartbeat_with_epoch_token(
        "node-2",
        vec![],
        vec![],
        BTreeMap::new(),
        rep_e3.cluster_epoch,
        Some(rep_e3.barrier_token),
        vec![],
    )
    .await;
    let q_status_after_reb: String =
        sqlx::query_scalar("SELECT status FROM quarantined_disks WHERE id = $1")
            .bind(qid_live)
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert_eq!(
        q_status_after_reb, "quarantined",
        "R10 P1-3: after mark-restored a quarantined disk must re-register cleanly as 'quarantined'!"
    );
    // Single Start/Stop in `epoch + 1` -> `(epoch + 1, gen = 1)` (`1 < 3`, higher epoch!)
    assert_eq!(c.recover_sandbox(id_rep, Some("node-1")).await.0, 200);
    assert_eq!(c.stop_sandbox(id_rep).await.0, 200);
    let rp_new_epoch: Uuid =
        serde_json::from_value(c.get_sandbox(id_rep).await["restore_point_id"].clone()).unwrap();
    assert_ne!(rp_new_epoch, rp_old_epoch);
}

/// Holds `node_id`'s row as a Start on that node does, until the transaction ends.
async fn hold_node_row(db: &PgPool, node_id: &str) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut tx = db.begin().await.unwrap();
    sqlx::query("SELECT id FROM nodes WHERE id = $1 FOR NO KEY UPDATE")
        .bind(node_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx
}

/// Whether `fut` is still waiting after a second: it was let run that long.
async fn still_waits<F: Future + Unpin>(fut: &mut F) -> bool {
    tokio::time::timeout(Duration::from_secs(1), fut).await.is_err()
}

#[tokio::test]
async fn heartbeats_of_two_nodes_run_side_by_side_and_only_the_barrier_lift_takes_cluster_state() {
    let c = TestCluster::start(0, 0).await;
    let soon = Duration::from_secs(15);

    // node-1's heartbeat is inside its transaction, past `cluster_state`, waiting for its node's
    // row (held as a Start there holds it). node-2's heartbeat runs meanwhile.
    let start_on_n1 = hold_node_row(&c.db, "node-1").await;
    let hb1 = c.heartbeat("node-1", vec![], vec![]);
    tokio::pin!(hb1);
    assert!(still_waits(&mut hb1).await, "node-1's heartbeat waits for its node's row");
    tokio::time::timeout(soon, c.heartbeat("node-2", vec![], vec![]))
        .await
        .expect("node-2's heartbeat runs while node-1's is in its transaction");
    start_on_n1.rollback().await.unwrap();
    tokio::time::timeout(soon, &mut hb1).await.expect("node-1's heartbeat goes on once its row is free");

    // While the barrier is down a heartbeat holds nothing on `cluster_state`, and waits for
    // nothing there: not even for a backup report that is writing the row.
    let mut backup_report = c.db.begin().await.unwrap();
    sqlx::query("UPDATE cluster_state SET last_backup_ok_at = last_backup_ok_at WHERE id = 1")
        .execute(&mut *backup_report)
        .await
        .unwrap();
    tokio::time::timeout(soon, c.heartbeat("node-1", vec![], vec![]))
        .await
        .expect("a heartbeat does not wait for a writer of cluster_state while the barrier is down");
    backup_report.rollback().await.unwrap();

    // With the barrier up, a heartbeat may lift it: it takes `cluster_state` alone, so it waits
    // for a holder of the row, and the heartbeats that may lift it run one at a time.
    let rep = c.mark_restored().await;
    assert!(rep.restore_barrier_active);
    let ack = |node: &'static str| {
        c.heartbeat_with_epoch_token(node, vec![], vec![], BTreeMap::new(), rep.cluster_epoch, Some(rep.barrier_token), vec![])
    };
    let mut holder = c.db.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM cluster_state WHERE id = 1 FOR SHARE")
        .execute(&mut *holder)
        .await
        .unwrap();
    let hb1 = ack("node-1");
    tokio::pin!(hb1);
    assert!(still_waits(&mut hb1).await, "a heartbeat that may lift the barrier waits for a holder of cluster_state");
    holder.rollback().await.unwrap();
    let hb1 = tokio::time::timeout(soon, &mut hb1).await.expect("it goes on once the row is free");
    assert!(hb1.restore_barrier_active, "node-2 has not reported yet");

    // mark-restored waits for a heartbeat that is lifting the barrier: the heartbeat holds the
    // cluster lock shared for its whole transaction.
    let start_on_n2 = hold_node_row(&c.db, "node-2").await;
    let hb2 = ack("node-2");
    tokio::pin!(hb2);
    assert!(still_waits(&mut hb2).await, "node-2's heartbeat waits for its node's row");
    let again = c.mark_restored();
    tokio::pin!(again);
    assert!(still_waits(&mut again).await, "mark-restored waits for the heartbeat in its transaction");
    start_on_n2.rollback().await.unwrap();
    let hb2 = tokio::time::timeout(soon, &mut hb2).await.expect("node-2's heartbeat goes on");
    assert!(!hb2.restore_barrier_active, "the last node's report lifts the barrier");
    let again = tokio::time::timeout(soon, &mut again).await.expect("mark-restored runs after it");
    assert!(again.restore_barrier_active, "and raises a new barrier");
    assert!(again.cluster_epoch > rep.cluster_epoch);
}

#[tokio::test]
async fn mark_restored_bumps_epoch_engages_barrier_and_cold_restores_from_database() {
    let c = TestCluster::start(0, 0).await;
    c.spawn_node("node-3").await;
    c.heartbeat("node-3", vec![], vec![]).await;

    // Sandbox A (stopped, has a restore point), Snapshot of A, Clone of the Snapshot,
    // Sandbox R (still Running on node-2 at restore time), Sandbox D (deleted).
    let (_, sbx_a) = c
        .create_sandbox(serde_json::json!({"name": "restored-a", "size": "small"}))
        .await;
    let id_a: Uuid = serde_json::from_value(sbx_a["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(id_a, Some("node-1")).await.0, 200);
    let snp_resp: serde_json::Value = c
        .http
        .post(format!("{}/v1/sandboxes/{id_a}/snapshots", c.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let snap_id: Uuid = serde_json::from_value(snp_resp["id"].clone()).unwrap();
    assert_eq!(c.stop_sandbox(id_a).await.0, 200);
    let rp_a: Uuid =
        serde_json::from_value(c.get_sandbox(id_a).await["restore_point_id"].clone()).unwrap();

    let (st_clone, clone_b) = c
        .create_sandbox(serde_json::json!({"name": "restored-clone", "size": "small", "snapshot_id": snap_id}))
        .await;
    assert_eq!(st_clone, 201);
    let id_clone: Uuid = serde_json::from_value(clone_b["id"].clone()).unwrap();

    let (_, sbx_r) = c
        .create_sandbox(serde_json::json!({"name": "restored-running", "size": "small"}))
        .await;
    let id_run: Uuid = serde_json::from_value(sbx_r["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(id_run, Some("node-2")).await.0, 200);
    // The backup caught `id_run` with a failed local save pending on node-2.
    sqlx::query(
        "UPDATE sandboxes SET save_status = 'failed', local_ahead_of_s3 = true, local_ahead_generation = 1 WHERE id = $1",
    )
    .bind(id_run)
    .execute(&c.db)
    .await
    .unwrap();

    let (_, sbx_del) = c
        .create_sandbox(serde_json::json!({"name": "restored-del", "size": "small"}))
        .await;
    let id_del: Uuid = serde_json::from_value(sbx_del["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(id_del, Some("node-2")).await.0, 200);
    assert_eq!(c.stop_sandbox(id_del).await.0, 200);
    let del_res: serde_json::Value = c
        .http
        .delete(format!("{}/v1/sandboxes/{id_del}", c.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_res["state"], "Deleted");

    let token_before: Uuid = sqlx::query_scalar("SELECT barrier_token FROM cluster_state WHERE id = 1")
        .fetch_one(&c.db)
        .await
        .unwrap();

    // --- The operator restores PostgreSQL and runs `mark-restored`. ---
    let report1 = c.mark_restored().await;
    let epoch1 = report1.cluster_epoch;
    assert!(epoch1 > 1);
    assert_ne!(report1.barrier_token, token_before);
    assert!(report1.restore_barrier_active);
    assert_eq!(report1.waiting_nodes, vec!["node-1", "node-2", "node-3"]);
    assert!(report1.fenced_nodes.is_empty());
    assert_eq!(report1.sandboxes_to_cold_restore, 3); // id_a + id_clone + id_run

    let (db_epoch, db_token, db_barrier, restored_at): (i64, Uuid, bool, Option<DateTime<Utc>>) =
        sqlx::query_as(
            "SELECT cluster_epoch, barrier_token, restore_barrier_active, restored_at FROM cluster_state WHERE id = 1",
        )
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert_eq!((db_epoch, db_token, db_barrier), (epoch1, report1.barrier_token, true));
    assert!(restored_at.is_some());

    // The Sandbox that was Running is Lost at `(new_epoch, 0)` with no node and no open activation;
    // the stopped one keeps its restore point.
    let run_after = c.get_sandbox(id_run).await;
    assert_eq!(run_after["state"], "Lost");
    assert_eq!(run_after["recovery_state"], "rollback_to_restore_point");
    assert_eq!(run_after["authoritative_epoch"], epoch1);
    assert_eq!(run_after["authoritative_generation"], 0);
    assert!(run_after["node_id"].is_null());
    assert_eq!(run_after["local_ahead_of_s3"], false);
    assert_eq!(run_after["save_status"], "current");
    let open_acts: i64 =
        sqlx::query_scalar("SELECT count(*) FROM activations WHERE ended_at IS NULL")
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert_eq!(open_acts, 0);
    assert_eq!(c.get_sandbox(id_a).await["restore_point_id"], rp_a.to_string());

    let node_statuses: Vec<String> = sqlx::query_scalar("SELECT status FROM nodes ORDER BY id")
        .fetch_all(&c.db)
        .await
        .unwrap();
    assert_eq!(node_statuses, vec!["unreachable"; 3]);

    let status = c.cluster_status().await;
    assert_eq!(status["cluster_epoch"], epoch1);
    assert_eq!(status["restore_barrier_active"], true);
    assert_eq!(status["waiting_nodes"], serde_json::json!(["node-1", "node-2", "node-3"]));

    // Start MUST return 409 while waiting for node-1, node-2, node-3!
    assert_eq!(c.start_sandbox(id_a, Some("node-1")).await.0, 409);

    // A heartbeat that has not observed the new `(epoch, token)` does not clear the node.
    c.heartbeat("node-1", vec![], vec![]).await;
    assert_eq!(
        c.cluster_status().await["waiting_nodes"],
        serde_json::json!(["node-1", "node-2", "node-3"])
    );

    // Node-1 & Node-2 stop VMs, quarantine local disks, and report in!
    let qid_a = Uuid::new_v4();
    let qid_del = Uuid::new_v4();
    for (nid, qid, sid, src_gen, rp) in [
        ("node-1", qid_a, id_a, 2, Some(rp_a)),
        ("node-2", qid_del, id_del, 1, None),
    ] {
        let hb_ans = c
            .heartbeat_custom(
                nid,
                400_000,
                vec![],
                vec![],
                vec![QuarantinedDiskReport {
                    quarantine_id: qid,
                    sandbox_id: sid,
                    lv_name: format!("ortam_quar_{nid}"),
                    size_bytes: 20 * 1024 * 1024 * 1024,
                    restore_epoch: report1.cluster_epoch,
                    source_epoch: 1,
                    source_generation: src_gen,
                    restore_point_id: rp,
                    base_version: TEST_BASE.into(),
                }],
                BTreeMap::new(),
                report1.cluster_epoch,
                Some(report1.barrier_token),
                vec![],
            )
            .await;
        if nid == "node-2" {
            assert!(
                hb_ans.discard_quarantine_ids.contains(&qid_del),
                "Control MUST discard the quarantined disk of a deleted sandbox on node-2!"
            );
        }
    }
    let quar_owner: String =
        sqlx::query_scalar("SELECT node_id FROM quarantined_disks WHERE id = $1 AND status = 'quarantined'")
            .bind(qid_a)
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert_eq!(quar_owner, "node-1");

    // Missing `node-3` STILL holds the barrier -> Start STILL returns 409!
    assert_eq!(c.cluster_status().await["waiting_nodes"], serde_json::json!(["node-3"]));
    assert_eq!(c.start_sandbox(id_a, Some("node-1")).await.0, 409);

    // Operator runs `fence-confirm` on missing `node-3` -> barrier lifts!
    let fence3: serde_json::Value = c
        .http
        .post(format!("{}/v1/nodes/node-3/fence-confirm", c.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fence3["barrier_lifted"], true);
    assert_eq!(c.cluster_status().await["restore_barrier_active"], false);

    // `id_a` and `id_clone` cold-restore from their restore points in the database.
    for sid in [id_a, id_clone] {
        let (st, body) = c.recover_sandbox(sid, Some("node-1")).await;
        assert_eq!(st, 200, "{body}");
        assert_eq!(body["state"], "Running");
        assert_eq!(body["cluster_epoch"], epoch1);
        assert_eq!(body["generation"], 1);
    }
    // Verify the presigned manifest GET URL actually decrypts & opens cleanly without S3 creds!
    let last_req = c.n1.last_start_req.lock().unwrap().clone().unwrap();
    let mref = last_req.restore_manifest.expect("cold-restore Start must include ManifestRef");
    let raw_m = PresignedHttpClient::new().unwrap().get_url(&mref.get_url).await.unwrap();
    let mk: [u8; 32] = hex::decode(&mref.key_hex).unwrap().try_into().unwrap();
    let opened = open_manifest(&raw_m, &mref.sha256_hex, mref.manifest_id, &test_base(), &mk, MAX_SLOTS)
        .expect("manifest MUST decrypt & open cleanly via presigned GET!");
    assert!(opened.chunks().next().is_some());

    // Deleted sandbox `id_del` MUST remain Deleted (409 on Start)!
    assert_eq!(c.start_sandbox(id_del, None).await.0, 409);

    // --- REPEATED RESTORE: `cluster_epoch` advances strictly higher (3 > 2) with a fresh
    // `barrier_token`, and `node-3` stays `fenced`. It is waited for too: the restored database
    // cannot tell whether it enrolled again since. ---
    let report2 = c.mark_restored().await;
    assert!(report2.cluster_epoch > epoch1, "repeated restore MUST strictly advance cluster_epoch!");
    assert_ne!(report2.barrier_token, report1.barrier_token);
    assert!(report2.restore_barrier_active);
    assert_eq!(report2.waiting_nodes, vec!["node-1", "node-2", "node-3"]);
    assert_eq!(report2.fenced_nodes, vec!["node-3"]);
    assert_eq!(report2.sandboxes_to_cold_restore, 3);
    assert_eq!(c.start_sandbox(id_run, Some("node-2")).await.0, 409);

    // A node still acknowledging the previous restore's `(epoch, token)` does not clear the new barrier.
    c.heartbeat_custom(
        "node-1",
        400_000,
        vec![],
        vec![],
        vec![],
        BTreeMap::new(),
        report1.cluster_epoch,
        Some(report1.barrier_token),
        vec![],
    )
    .await;
    assert_eq!(
        c.cluster_status().await["waiting_nodes"],
        serde_json::json!(["node-1", "node-2", "node-3"])
    );

    // --- RESTORE TO AN EARLIER POINT: the restored database predates both earlier
    // `mark-restored` runs (epoch 1 again), but nodes have already seen `report2`'s epoch.
    // The new epoch must still be above everything issued before. ---
    sqlx::query("UPDATE cluster_state SET cluster_epoch = 1")
        .execute(&c.db)
        .await
        .unwrap();
    sqlx::query("UPDATE nodes SET barrier_cleared_epoch = 1")
        .execute(&c.db)
        .await
        .unwrap();
    let report3 = c.mark_restored().await;
    assert!(
        report3.cluster_epoch > report2.cluster_epoch,
        "a restore to an earlier point MUST NOT reuse an epoch nodes have already seen!"
    );
    let hb = c
        .heartbeat_custom(
            "node-1",
            400_000,
            vec![],
            vec![],
            vec![],
            BTreeMap::new(),
            report2.cluster_epoch,
            Some(report2.barrier_token),
            vec![],
        )
        .await;
    assert_eq!(hb.cluster_epoch, report3.cluster_epoch);
}

#[tokio::test]
async fn mark_restored_missing_and_unknown_nodes_hold_or_obey_the_barrier_and_min_epoch_floors() {
    let c = TestCluster::start(0, 0).await;
    let timeline = current_pg_timeline(&c.db).await.unwrap();
    let (_, sbx) = c
        .create_sandbox(serde_json::json!({"name": "missing-node", "size": "small"}))
        .await;
    let id: Uuid = serde_json::from_value(sbx["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    assert_eq!(c.stop_sandbox(id).await.0, 200);

    assert!(mark_restored(&c.db, timeline, &["../evil".into()], None).await.is_err());
    assert!(mark_restored(&c.db, timeline, &[], Some(i64::MAX)).await.is_err());
    // sqlx rolls a dropped transaction back after the error is returned. Until then the refused
    // attempt holds the lock a serving Control would hold; the command's process has ended.
    wait_for("the refused mark-restored to be rolled back", || async {
        sqlx::query_scalar(
            "SELECT NOT EXISTS (
                 SELECT 1 FROM pg_locks l JOIN pg_database d ON d.oid = l.database AND d.datname = current_database()
                 WHERE l.locktype = 'advisory' AND l.classid::bigint << 32 | l.objid::bigint = $1)",
        )
        .bind(ortam_control::instance::INSTANCE_LOCK_ID)
        .fetch_one(&c.db)
        .await
        .unwrap()
    })
    .await;

    // `node-9` exists in reality but not in the restored database: the operator names it.
    let rep = mark_restored(&c.db, timeline, &["node-9".into()], None)
        .await
        .unwrap();
    assert_eq!(rep.waiting_nodes, vec!["node-1", "node-2", "node-9"]);
    for nid in ["node-1", "node-2"] {
        c.heartbeat_with_epoch_token(nid, vec![], vec![], BTreeMap::new(), rep.cluster_epoch, Some(rep.barrier_token), vec![])
            .await;
    }
    assert_eq!(c.cluster_status().await["waiting_nodes"], serde_json::json!(["node-9"]));
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 409);

    // A node enrolled while the barrier is active, still running a VM on the old epoch: it
    // holds the barrier from the moment it enrolls, and its heartbeat is told the new
    // `(epoch, token)` and to stop the VM.
    c.spawn_node("node-7").await;
    assert_eq!(
        c.cluster_status().await["waiting_nodes"],
        serde_json::json!(["node-7", "node-9"])
    );
    let hb7 = c
        .heartbeat("node-7", vec![act_report(id, 1, "Running", Some("/tmp/n7.sock".into()))], vec![])
        .await;
    assert_eq!(hb7.cluster_epoch, rep.cluster_epoch);
    assert_eq!(hb7.barrier_token, Some(rep.barrier_token));
    assert!(hb7.delete_sandboxes.iter().any(|d| d.sandbox_id == id && d.stop_vm_only));
    assert_eq!(
        c.cluster_status().await["waiting_nodes"],
        serde_json::json!(["node-7", "node-9"])
    );
    assert_eq!(c.get_sandbox(id).await["state"], "Lost");

    // The missing node still holds the certificate of an enrollment the restore lost: its
    // placeholder row carries no key, so it is refused and keeps holding the barrier.
    let lost_key = Arc::new(ortam_pki::generate_key().unwrap());
    let lost_cert = c
        .control
        .ca
        .issue(&ortam_pki::node_name("node-9"), &lost_key.subject_public_key_info(), CERT_LIFETIME)
        .unwrap();
    let lost = c.enroller.creds(lost_key, lost_cert.pem);
    let refused = lost
        .http
        .post(format!("{}/internal/v1/nodes/heartbeat", c.enroller.internal_url))
        .json(&empty_heartbeat(rep.cluster_epoch, Some(rep.barrier_token)))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 403);
    let refused = lost
        .http
        .post(format!("{}/internal/v1/ssh/verify", c.enroller.internal_url))
        .json(&ortam_proto::SshVerifySessionReq {
            sandbox_id: id,
            key_fingerprint: "SHA256:none".into(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 403, "refused at the gate, on every route");
    assert_eq!(
        c.cluster_status().await["waiting_nodes"],
        serde_json::json!(["node-7", "node-9"])
    );

    // It joins again with a new token and then reports in like any node; node-7 acknowledges
    // after stopping its VM: the barrier lifts.
    let (n9_url, _n9) = c.spawn_node("node-9").await;
    for nid in ["node-9", "node-7"] {
        c.heartbeat_with_epoch_token(nid, vec![], vec![], BTreeMap::new(), rep.cluster_epoch, Some(rep.barrier_token), vec![])
            .await;
    }
    let (n9_status, n9_rpc): (String, String) =
        sqlx::query_as("SELECT status, rpc_addr FROM nodes WHERE id = 'node-9'")
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert_eq!((n9_status.as_str(), n9_rpc.as_str()), ("online", n9_url.as_str()));
    assert_eq!(c.cluster_status().await["restore_barrier_active"], false);

    // A node that enrolls AFTER the barrier lifted is still told the new `(epoch, token)` and
    // to stop its VM, and receives no Sandbox until it acknowledges.
    let (_, n8) = c.spawn_node("node-8").await;
    let hb8 = c
        .heartbeat("node-8", vec![act_report(id, 1, "Running", Some("/tmp/n8.sock".into()))], vec![])
        .await;
    assert_eq!(hb8.cluster_epoch, rep.cluster_epoch);
    assert_eq!(hb8.barrier_token, Some(rep.barrier_token));
    assert!(hb8.delete_sandboxes.iter().any(|d| d.sandbox_id == id && d.stop_vm_only));
    assert_eq!(c.get_sandbox(id).await["state"], "Lost");
    let n8_cleared: i64 =
        sqlx::query_scalar("SELECT barrier_cleared_epoch FROM nodes WHERE id = 'node-8'")
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert!(n8_cleared < rep.cluster_epoch);
    assert_eq!(c.recover_sandbox(id, Some("node-8")).await.0, 409);
    assert!(n8.last_start_req.lock().unwrap().is_none());

    // `--min-epoch`: a node holds a higher epoch than Control (the clock went backwards between
    // restores). Control refuses only that node and names the floor to pass.
    let ahead = rep.cluster_epoch + 1_000_000_000_000;
    let refused = c
        .internal("node-2", "/internal/v1/nodes/heartbeat")
        .json(&NodeHeartbeatReq {
            ssh_host_pubkey: None,
            total_vcpus: 16,
            vm_slots: 60,
            total_ram_mib: 62000,
            total_disk_mib: 480000,
            free_ram_mib: 50000,
            free_disk_mib: 400000,
            lane_mib: vec![0, 0],
            wipe_debt_mib: 0,
            wipe_eta_secs: 0,
            wipe_fault: None,
            foreign_disk_mib: 0,
            storage_fault: None,
            saves: Default::default(),
        lab_group: false,
            activations: vec![],
            cached_sandboxes: vec![],
            quarantined_disks: vec![],
            journal_ended_pairs: BTreeMap::new(),
            observed_cluster_epoch: ahead,
            observed_barrier_token: None,
            acked_revocation_ids: vec![],
            bases: vec![],
            local_disks_quarantined: false,
            network_fault: None,
            ssh_sessions_unknown: false,
            space_stamp: fresh_stamp(1),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status().as_u16(), 409);
    let refused_body = refused.text().await.unwrap();
    assert!(
        refused_body.contains(&format!("--min-epoch {}", ahead + 1)),
        "{refused_body}"
    );
    let floored = mark_restored(&c.db, timeline, &[], Some(ahead + 1)).await.unwrap();
    assert_eq!(floored.cluster_epoch, ahead + 1);
    let hb2 = c
        .heartbeat_with_epoch_token("node-2", vec![], vec![], BTreeMap::new(), ahead, None, vec![])
        .await;
    assert_eq!(hb2.cluster_epoch, ahead + 1);
}

impl TestCluster {
    /// A committed pack that nothing references any more: a Sandbox ran, was stopped (its
    /// Final save made the pack) and deleted.
    async fn unreferenced_pack(&self, name: &str) -> Uuid {
        let id = self.running_sandbox(name, "node-1").await;
        assert_eq!(self.stop_sandbox(id).await.0, 200);
        assert_eq!(send(self.http.delete(self.url(&format!("/v1/sandboxes/{id}")))).await.0, 200);
        sqlx::query_scalar("SELECT id FROM packs WHERE committed_at IS NOT NULL AND unreferenced_at IS NOT NULL AND deleted_at IS NULL")
            .fetch_one(&self.db)
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn gc_deletes_only_what_was_unreferenced_before_the_oldest_retained_backup_started() {
    let c = TestCluster::start(0, 0).await;
    // This test reports backups itself.
    c.backup_job.store(false, Ordering::SeqCst);
    let pack = c.unreferenced_pack("horizon").await;
    let days_ago = |days: i64| chrono::Utc::now() - chrono::Duration::days(days);
    let deleted = |gc: &serde_json::Value| -> Vec<Uuid> { serde_json::from_value(gc["deleted_packs"].clone()).unwrap() };

    // The pack has been unreferenced for 20 days: longer than any retention anyone configured.
    // But the repository keeps backups by count, and its oldest one is 30 days old. That
    // backup still references the pack, so GC keeps it and says how far it may delete.
    sqlx::query("UPDATE packs SET unreferenced_at = now() - interval '20 days', unreferenced_seen_at = now() - interval '20 days' WHERE id = $1")
        .bind(pack)
        .execute(&c.db)
        .await
        .unwrap();
    let oldest = days_ago(30);
    report_backup_ok(&c.db, oldest).await.unwrap();
    let kept = c.run_gc().await;
    assert!(kept["paused_reason"].is_null() && deleted(&kept).is_empty(), "{kept}");
    for reported in [&kept["oldest_backup_started_at"], &kept["delete_unreferenced_before"]] {
        assert_eq!(json_time(reported).timestamp_micros(), oldest.timestamp_micros(), "{kept}");
    }
    assert_eq!(
        json_time(&c.cluster_status().await["oldest_backup_started_at"]).timestamp_micros(),
        oldest.timestamp_micros()
    );

    // The old backup expires: the oldest one kept now started after the pack was let go.
    report_backup_ok(&c.db, days_ago(10)).await.unwrap();
    assert_eq!(deleted(&c.run_gc().await), vec![pack]);

    // A report without a usable time changes nothing: a time in the future is refused.
    let before: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT oldest_backup_started_at FROM cluster_state").fetch_one(&c.db).await.unwrap();
    let error = report_backup_ok(&c.db, chrono::Utc::now() + chrono::Duration::hours(1)).await.unwrap_err();
    assert!(error.to_string().contains("in the future"), "{error}");
    let after: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT oldest_backup_started_at FROM cluster_state").fetch_one(&c.db).await.unwrap();
    assert_eq!(before, after);

    // Nor does one on a restored database not marked restored yet (another timeline than Control
    // last served on): it would move the restore review's window.
    let reported = |db: &PgPool| {
        let db = db.clone();
        async move {
            sqlx::query_scalar::<_, Option<chrono::DateTime<chrono::Utc>>>("SELECT last_backup_ok_at FROM cluster_state")
                .fetch_one(&db)
                .await
                .unwrap()
        }
    };
    let served: Option<i64> = sqlx::query_scalar("SELECT pg_timeline_id FROM cluster_state").fetch_one(&c.db).await.unwrap();
    let current = ortam_control::restore::current_pg_timeline(&c.db).await.unwrap();
    sqlx::query("UPDATE cluster_state SET pg_timeline_id = $1").bind(current + 1).execute(&c.db).await.unwrap();
    let before = reported(&c.db).await;
    let error = report_backup_ok(&c.db, days_ago(10)).await.unwrap_err();
    assert!(error.to_string().contains("is not marked restored"), "{error}");
    assert_eq!(reported(&c.db).await, before);
    sqlx::query("UPDATE cluster_state SET pg_timeline_id = $1").bind(served).execute(&c.db).await.unwrap();

    // Control does not know how far back the backups reach: destructive GC pauses.
    let second = c.unreferenced_pack("horizon-2").await;
    sqlx::query("UPDATE packs SET unreferenced_at = now() - interval '20 days', unreferenced_seen_at = now() - interval '20 days' WHERE id = $1")
        .bind(second)
        .execute(&c.db)
        .await
        .unwrap();
    sqlx::query("UPDATE cluster_state SET oldest_backup_started_at = NULL").execute(&c.db).await.unwrap();
    let paused = c.run_gc().await;
    assert_eq!(paused["paused_reason"], "no_backup_reported", "{paused}");
    assert!(deleted(&paused).is_empty() && paused["delete_unreferenced_before"].is_null(), "{paused}");
    assert_eq!(c.cluster_status().await["gc_paused_reason"], "no_backup_reported");
}

/// Background work goes to the object store through Control's background handle, work asked
/// for now through the foreground one: the checks of an autosave and of an idle Stop, and
/// garbage collection's listings and deletes, on one side; the check of a requested Stop on the
/// other. Both handles share one client and one set of request turns (unit tests of the store).
#[tokio::test]
async fn background_saves_and_gc_use_the_background_store_and_requested_stops_the_foreground_one() {
    let c = TestCluster::start_autosave(Duration::from_secs(3600), false).await;
    let (_, sbx) = c.create_sandbox(serde_json::json!({"name": "routes", "idle_stop_secs": 60})).await;
    let id = json_uuid(&sbx["id"]);
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    c.report_running("node-1", id, |_| {}).await;
    // The pack prefix of the save that committed last.
    let last_save = || async {
        let prefix: String = sqlx::query_scalar(
            "SELECT s3_prefix FROM packs WHERE committed_at IS NOT NULL ORDER BY committed_at DESC LIMIT 1",
        )
        .fetch_one(&c.db)
        .await
        .unwrap();
        format!("{}/", prefix.trim_end_matches('/'))
    };

    assert_eq!(autosave_sandbox(&c.control, id).await, "saved");
    let autosaved = last_save().await;
    assert!(c.background.asked("list", &autosaved) && !c.foreground.asked("list", &autosaved), "{autosaved}");

    c.last_used_ago(id, 3600).await;
    assert_eq!(c.idle_due().await, [id]);
    assert_eq!(stop_if_idle(&c.control, id).await, "stopped");
    let idle_stopped = last_save().await;
    assert_ne!(idle_stopped, autosaved);
    assert!(c.background.asked("list", &idle_stopped) && !c.foreground.asked("list", &idle_stopped), "{idle_stopped}");

    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    c.report_running("node-1", id, |r| r.generation = 2).await;
    let (status, _) = send(c.http.post(c.url(&format!("/v1/sandboxes/{id}/snapshots")))).await;
    assert_eq!(status, 201);
    let snapshot = last_save().await;
    assert_ne!(snapshot, idle_stopped);
    assert!(c.foreground.asked("list", &snapshot) && !c.background.asked("list", &snapshot), "{snapshot}");
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    let stopped = last_save().await;
    assert_ne!(stopped, snapshot);
    assert!(c.foreground.asked("list", &stopped) && !c.background.asked("list", &stopped), "{stopped}");

    // Garbage collection deletes an unused pack through the background handle.
    c.backup_job.store(false, Ordering::SeqCst);
    let pack = c.unreferenced_pack("routes-gc").await;
    // A first run notes what is unused now (the manifests too); nothing is old enough to go.
    let noted = c.run_gc().await;
    assert!(noted["deleted_packs"].as_array().unwrap().is_empty(), "{noted}");
    sqlx::query("UPDATE packs SET unreferenced_at = now() - interval '20 days', unreferenced_seen_at = now() - interval '20 days' WHERE id = $1")
        .bind(pack)
        .execute(&c.db)
        .await
        .unwrap();
    report_backup_ok(&c.db, chrono::Utc::now() - chrono::Duration::days(10)).await.unwrap();
    sqlx::query("UPDATE allocated_manifests SET unreferenced_at = now() - interval '20 days' WHERE unreferenced_at IS NOT NULL")
        .execute(&c.db)
        .await
        .unwrap();
    // A store whose listing names each key twice: each is deleted once.
    c.fault_store.list_twice.store(true, Ordering::SeqCst);
    let gc = c.run_gc().await;
    c.fault_store.list_twice.store(false, Ordering::SeqCst);
    let deleted: Vec<Uuid> = serde_json::from_value(gc["deleted_packs"].clone()).unwrap();
    assert_eq!(deleted, vec![pack], "{gc}");
    let mut deletes = c.fault_store.deleted.lock().unwrap().clone();
    let all = deletes.len();
    deletes.sort();
    deletes.dedup();
    assert_eq!(deletes.len(), all, "a key listed twice is deleted once: {deletes:?}");
    // Its manifests go through the background handle too.
    let manifests: Vec<Uuid> = serde_json::from_value(gc["deleted_manifests"].clone()).unwrap();
    assert!(!manifests.is_empty(), "{gc}");
    for manifest in manifests {
        let key: String =
            sqlx::query_scalar("SELECT s3_key FROM allocated_manifests WHERE id = $1").bind(manifest).fetch_one(&c.db).await.unwrap();
        assert!(c.background.asked("delete", &key) && !c.foreground.asked("delete", &key), "{key}");
    }
    let prefix: String = sqlx::query_scalar("SELECT s3_prefix FROM packs WHERE id = $1").bind(pack).fetch_one(&c.db).await.unwrap();
    let prefix = format!("{}/", prefix.trim_end_matches('/'));
    // (The requested Stop that saved it listed it through the foreground handle.)
    assert!(c.background.asked("list", &prefix) && c.background.asked("delete", &prefix), "{prefix}");
    assert!(!c.foreground.asked("delete", &prefix), "{prefix}");
}

#[tokio::test]
async fn gc_keeps_a_pack_whose_last_reference_was_dropped_by_a_transaction_that_outlived_a_backups_start() {
    let c = TestCluster::start(0, 0).await;
    c.backup_job.store(false, Ordering::SeqCst);
    let id = c.running_sandbox("slow-delete", "node-1").await;
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    let pack: Uuid = sqlx::query_scalar("SELECT pack_id FROM pack_references WHERE owner_kind = 'sandbox' AND owner_id = $1")
        .bind(id)
        .fetch_one(&c.db)
        .await
        .unwrap();

    // A transaction starts, a backup starts, and only then does the transaction drop the
    // pack's last reference and commit. The backup still references the pack, though the
    // pack's `unreferenced_at` (the transaction's start) is before the backup's.
    let mut tx = c.db.begin().await.unwrap();
    sqlx::query("SELECT now()").execute(&mut *tx).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let backup_started = chrono::Utc::now();
    tokio::time::sleep(Duration::from_millis(50)).await;
    ortam_control::state::release_owner_refs_tx(&mut tx, "sandbox", id).await.unwrap();
    sqlx::query("UPDATE sandboxes SET state = 'Deleted' WHERE id = $1").bind(id).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let stamped: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT unreferenced_at FROM packs WHERE id = $1").bind(pack).fetch_one(&c.db).await.unwrap();
    assert!(stamped < backup_started, "the test needs a stamp from before the backup");

    // That backup is the oldest one kept: GC keeps the pack, run after run.
    report_backup_ok(&c.db, backup_started).await.unwrap();
    for _ in 0..2 {
        let kept = c.run_gc().await;
        assert!(kept["paused_reason"].is_null() && kept["deleted_packs"].as_array().unwrap().is_empty(), "{kept}");
    }
    // The pack gets a reference again: it is not unreferenced any more, and what GC saw
    // before does not count when it loses that reference later.
    let marks = || async {
        sqlx::query_as::<_, (bool, bool)>("SELECT unreferenced_at IS NULL, unreferenced_seen_at IS NULL FROM packs WHERE id = $1")
            .bind(pack)
            .fetch_one(&c.db)
            .await
            .unwrap()
    };
    assert_eq!(marks().await, (false, false));
    let owner = Uuid::new_v4();
    let mut tx = c.db.begin().await.unwrap();
    ortam_control::state::pin_packs_tx(&mut tx, "sandbox", owner, &[pack]).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(marks().await, (true, true));
    report_backup_ok(&c.db, chrono::Utc::now()).await.unwrap();
    assert!(c.run_gc().await["deleted_packs"].as_array().unwrap().is_empty());
    let mut tx = c.db.begin().await.unwrap();
    ortam_control::state::release_owner_refs_tx(&mut tx, "sandbox", owner).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(marks().await, (false, true));
    // A pack whose upload is not committed can still be committed and referenced, so GC
    // records nothing for it.
    let uploading = Uuid::new_v4();
    let mut tx = c.db.begin().await.unwrap();
    ortam_control::state::allocate_pack_tx(&mut tx, &c.master_keys, uploading, "node-1", 20, None).await.unwrap();
    sqlx::query("UPDATE packs SET unreferenced_at = now() WHERE id = $1").bind(uploading).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    // That backup is older than the new loss of the reference: the pack stays.
    assert!(c.run_gc().await["deleted_packs"].as_array().unwrap().is_empty());
    assert_eq!(marks().await, (false, false));
    let seen: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT unreferenced_seen_at FROM packs WHERE id = $1").bind(uploading).fetch_one(&c.db).await.unwrap();
    assert_eq!(seen, None);

    // Once the oldest backup kept started after a GC run saw the pack unreferenced, it goes.
    report_backup_ok(&c.db, chrono::Utc::now()).await.unwrap();
    let gone: Vec<Uuid> = serde_json::from_value(c.run_gc().await["deleted_packs"].clone()).unwrap();
    assert_eq!(gone, vec![pack]);
}

#[tokio::test]
async fn gc_grace_still_applies_when_the_oldest_backup_is_newer() {
    let c = TestCluster::start(3600, 0).await;
    let pack = c.unreferenced_pack("grace").await;
    // The oldest retained backup started after the pack was let go, but only moments ago.
    let kept = c.run_gc().await;
    assert!(kept["paused_reason"].is_null() && kept["deleted_packs"].as_array().unwrap().is_empty(), "{kept}");
    sqlx::query("UPDATE packs SET unreferenced_at = now() - interval '2 hours', unreferenced_seen_at = now() - interval '2 hours' WHERE id = $1")
        .bind(pack)
        .execute(&c.db)
        .await
        .unwrap();
    let gone: Vec<Uuid> = serde_json::from_value(c.run_gc().await["deleted_packs"].clone()).unwrap();
    assert_eq!(gone, vec![pack]);
}

impl TestCluster {
    /// `n` packs no one references, due for deletion: committed and unreferenced 30 days ago, or
    /// (`committed` false) allocations retired 30 days ago. Each counts `object_count` objects and
    /// has `stored` of them in the store, under `packs/gc/{label}/{id}`. In the order GC takes them.
    async fn garbage_packs(&self, label: &str, n: usize, object_count: i32, stored: u32, committed: bool) -> Vec<Uuid> {
        let ids: Vec<Uuid> = (0..n).map(|_| Uuid::new_v4()).collect();
        sqlx::query(
            "INSERT INTO packs(id, s3_prefix, chunk_count, object_count, max_objects, chunks_per_object, packed_bytes, kek_version,
                               key_wrapped, committed_at, retired_at, unreferenced_at, unreferenced_seen_at)
             SELECT id, 'packs/gc/' || $2 || '/' || id, 1, $3, 10240, 8, 0, 1, '\\x00',
                    CASE WHEN $4 THEN now() - interval '31 days' END,
                    CASE WHEN NOT $4 THEN now() - interval '30 days' + i * interval '1 ms' END,
                    now() - interval '30 days',
                    CASE WHEN $4 THEN now() - interval '30 days' + i * interval '1 ms' END
             FROM unnest($1::uuid[]) WITH ORDINALITY AS t(id, i)",
        )
        .bind(&ids)
        .bind(label)
        .bind(object_count)
        .bind(committed)
        .execute(&self.db)
        .await
        .unwrap();
        for id in &ids {
            for i in 0..stored {
                self.store.put_create_only(&object_key(&format!("packs/gc/{label}/{id}"), i), Bytes::from_static(b"x")).await.unwrap();
            }
        }
        ids
    }

    /// `n` manifests no one references, each in the store: committed and unreferenced 30 days
    /// ago, or (`committed` false) allocations retired 30 days ago.
    async fn garbage_manifests(&self, label: &str, n: usize, committed: bool) -> Vec<Uuid> {
        let ids: Vec<Uuid> = (0..n).map(|_| Uuid::new_v4()).collect();
        sqlx::query(
            "INSERT INTO allocated_manifests(id, s3_key, max_slots, kek_version, key_wrapped, committed_at, unreferenced_at, retired_at)
             SELECT id, 'manifests/gc/' || $2 || '/' || id, 1, 1, '\\x00',
                    CASE WHEN $3 THEN now() - interval '31 days' END,
                    CASE WHEN $3 THEN now() - interval '30 days' + i * interval '1 ms' END,
                    CASE WHEN NOT $3 THEN now() - interval '30 days' + i * interval '1 ms' END
             FROM unnest($1::uuid[]) WITH ORDINALITY AS t(id, i)",
        )
        .bind(&ids)
        .bind(label)
        .bind(committed)
        .execute(&self.db)
        .await
        .unwrap();
        for id in &ids {
            self.store.put_create_only(&format!("manifests/gc/{label}/{id}"), Bytes::from_static(b"m")).await.unwrap();
        }
        ids
    }

    /// How many of `ids` are in `gc_state` `state`.
    async fn in_state(&self, table: &str, ids: &[Uuid], state: &str) -> usize {
        let n: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {table} WHERE id = ANY($1) AND gc_state = $2"))
            .bind(ids)
            .bind(state)
            .fetch_one(&self.db)
            .await
            .unwrap();
        n as usize
    }
}

/// Ids of a run's `field` that are among `ids`.
fn among(run: &serde_json::Value, field: &str, ids: &[Uuid]) -> usize {
    let listed: Vec<Uuid> = serde_json::from_value(run[field].clone()).unwrap();
    listed.iter().filter(|id| ids.contains(id)).count()
}

/// A run deletes at most 256 packs of each class, committed and abandoned, and 1,000 manifests,
/// packs up to 2,000 objects as their rows count them (one pack whatever its size), says whether
/// more may be due, and deletes what a pack's listing shows beyond its count. Its DeleteObjects
/// name at most 250 keys, packs' or manifests', never both.
#[tokio::test]
async fn a_gc_run_deletes_within_its_bounds_and_says_whether_more_is_due() {
    let c = TestCluster::start(0, 0).await;
    c.backup_job.store(false, Ordering::SeqCst);
    report_backup_ok(&c.db, chrono::Utc::now() - chrono::Duration::days(10)).await.unwrap();
    let committed = c.garbage_packs("committed", 300, 1, 1, true).await;
    let abandoned = c.garbage_packs("abandoned", 300, 0, 1, false).await;
    let manifests = c.garbage_manifests("m", 1_100, true).await;

    let first = c.gc_run().await;
    assert_eq!(first["has_more"], true, "{first}");
    assert_eq!(among(&first, "deleted_packs", &committed), 256);
    assert_eq!(among(&first, "deleted_packs", &abandoned), 256);
    assert_eq!(among(&first, "deleted_manifests", &manifests), 1_000);
    let second = c.gc_run().await;
    assert_eq!(second["has_more"], false, "{second}");
    assert_eq!(among(&second, "deleted_packs", &committed), 44);
    assert_eq!(among(&second, "deleted_packs", &abandoned), 44);
    assert_eq!(among(&second, "deleted_manifests", &manifests), 100);
    assert!(c.store.list_prefix("packs/gc/").await.unwrap().is_empty());
    assert!(c.store.list_prefix("manifests/gc/").await.unwrap().is_empty());

    // Keys: 1,500 + 1,500 is over 2,000, so one pack a run; 2,500 alone is taken too.
    let big = c.garbage_packs("big", 2, 1_500, 1, true).await;
    let bigger = c.garbage_packs("bigger", 1, 2_500, 1, true).await;
    let runs = [c.gc_run().await, c.gc_run().await, c.gc_run().await];
    let taken: Vec<usize> = runs.iter().map(|run| among(run, "deleted_packs", &[&big[..], &bigger[..]].concat())).collect();
    assert_eq!(taken, [1, 1, 1], "{runs:?}");
    assert_eq!(runs.map(|run| run["has_more"].clone()), [serde_json::json!(true), serde_json::json!(true), serde_json::json!(false)]);

    // A pack's listing shows two objects more than its row counts: all three go.
    let late = c.garbage_packs("late", 1, 1, 3, true).await;
    assert_eq!(among(&c.gc_run().await, "deleted_packs", &late), 1);
    assert!(c.store.list_prefix("packs/gc/late/").await.unwrap().is_empty());

    let batches = c.fault_store.batches.lock().unwrap().clone();
    assert!(!batches.is_empty());
    for batch in &batches {
        assert!(batch.len() <= DELETE_BATCH_KEYS, "{}", batch.len());
        let packs = batch.iter().filter(|key| key.starts_with("packs/")).count();
        assert!(packs == 0 || packs == batch.len(), "a DeleteObjects mixed pack and manifest keys");
    }
}

/// Rows whose deletion failed wait (a minute, then longer) and take at most a quarter of a run;
/// the other rows go meanwhile.
#[tokio::test]
async fn failing_deletions_wait_and_take_at_most_a_quarter_of_a_run() {
    let c = TestCluster::start(0, 0).await;
    c.backup_job.store(false, Ordering::SeqCst);
    report_backup_ok(&c.db, chrono::Utc::now() - chrono::Duration::days(10)).await.unwrap();
    // Unreferenced before the others: taken first.
    let refused = c.garbage_packs("refused", 100, 1, 1, true).await;
    let good = c.garbage_packs("good", 300, 1, 1, true).await;
    let db = &c.db;
    let later = move |ids: Vec<Uuid>, by: i32| async move {
        sqlx::query("UPDATE packs SET unreferenced_seen_at = unreferenced_seen_at + $2 * interval '1 minute' WHERE id = ANY($1)")
            .bind(&ids)
            .bind(by)
            .execute(db)
            .await
            .unwrap();
        ids
    };
    let good = later(good, 1).await;
    *c.fault_store.refuse_under.lock().unwrap() = Some("packs/gc/refused/".to_owned());

    let first = c.gc_run().await;
    assert_eq!((among(&first, "deleted_packs", &refused), among(&first, "deleted_packs", &good)), (0, 156));
    assert_eq!(c.in_state("packs", &refused, "deleting").await, 100);
    let waiting: i64 = c.count("SELECT count(*) FROM packs WHERE gc_attempts = 1 AND gc_next_attempt_at > now() + interval '50 seconds'").await;
    assert_eq!(waiting, 100);

    // Waiting rows are not taken: the next run takes good ones only.
    let second = c.gc_run().await;
    assert_eq!(among(&second, "deleted_packs", &good), 144);
    assert_eq!(c.count("SELECT count(*) FROM packs WHERE gc_attempts > 1").await, 0);

    // Due again: at most 64 of them are tried in a run.
    sqlx::query("UPDATE packs SET gc_next_attempt_at = now() WHERE id = ANY($1)").bind(&refused).execute(&c.db).await.unwrap();
    let more = later(c.garbage_packs("more", 300, 1, 1, true).await, 2).await;
    let third = c.gc_run().await;
    assert_eq!(c.count("SELECT count(*) FROM packs WHERE gc_attempts = 2").await, 64);
    assert_eq!(among(&third, "deleted_packs", &more), 192);
    assert_eq!(third["has_more"], true);

    // Storage lets them go: every row is deleted in the end.
    *c.fault_store.refuse_under.lock().unwrap() = None;
    sqlx::query("UPDATE packs SET gc_next_attempt_at = now() WHERE id = ANY($1)").bind(&refused).execute(&c.db).await.unwrap();
    while c.gc_run().await["has_more"] == true {}
    for ids in [&refused, &good, &more] {
        assert_eq!(c.in_state("packs", ids, "deleted").await, ids.len());
    }
}

/// A row that keeps failing waits at most an hour; an oversized failing pack is tried alone in
/// the retries' quarter and the fresh packs still get the other three quarters of the keys; a
/// refused manifest stays while the others of its DeleteObjects go; while GC is paused nothing in
/// `deleting` is tried.
#[tokio::test]
async fn failing_rows_wait_an_hour_at_most_and_leave_fresh_ones_their_share() {
    let c = TestCluster::start(0, 0).await;
    c.backup_job.store(false, Ordering::SeqCst);
    report_backup_ok(&c.db, chrono::Utc::now() - chrono::Duration::days(10)).await.unwrap();
    let huge = c.garbage_packs("huge", 1, 2_500, 1, true).await;
    let manifests = c.garbage_manifests("m", 20, true).await;
    let refused_manifest = format!("manifests/gc/m/{}", manifests[7]);
    *c.fault_store.refuse_under.lock().unwrap() = Some(refused_manifest.clone());
    let first = c.gc_run().await;
    assert_eq!(among(&first, "deleted_manifests", &manifests), 19);
    assert_eq!(c.in_state("allocated_manifests", &manifests[7..8], "deleting").await, 1);
    *c.fault_store.refuse_under.lock().unwrap() = Some("packs/gc/huge/".to_owned());
    sqlx::query("UPDATE packs SET gc_state = 'deleting', gc_attempts = 9, gc_next_attempt_at = now() WHERE id = $1")
        .bind(huge[0])
        .execute(&c.db)
        .await
        .unwrap();
    let wait = || async {
        c.count("SELECT extract(epoch FROM gc_next_attempt_at - now())::bigint FROM packs WHERE gc_attempts = 10").await
    };
    let small = c.garbage_packs("small", 30, 100, 1, true).await;
    let run = c.gc_run().await;
    assert!((3_590..=3_600).contains(&wait().await), "{}", wait().await);
    // 2,500 keys of retries count as 500: 1,500 left for fresh packs of 100.
    assert_eq!(among(&run, "deleted_packs", &small), 15, "{run}");

    // Paused: the refused manifest, due again, is not tried; nothing is due.
    *c.fault_store.refuse_under.lock().unwrap() = None;
    sqlx::query("UPDATE allocated_manifests SET gc_next_attempt_at = now() WHERE gc_state = 'deleting'").execute(&c.db).await.unwrap();
    sqlx::query("UPDATE cluster_state SET last_backup_ok_at = now() - interval '3 days'").execute(&c.db).await.unwrap();
    let paused = c.gc_run().await;
    assert_eq!((paused["paused_reason"].as_str(), &paused["has_more"]), (Some("last_backup_too_old"), &serde_json::json!(false)));
    assert!(c.store.exists(&refused_manifest).await.unwrap());
    report_backup_ok(&c.db, chrono::Utc::now() - chrono::Duration::days(10)).await.unwrap();
    assert_eq!(among(&c.gc_run().await, "deleted_manifests", &manifests), 1);
}

/// A deletion pass only deletes: it does not note what became unreferenced, retire, prune or
/// count; upkeep (in every whole run) does, and clears the stamp of a manifest referenced again.
#[tokio::test]
async fn a_drain_pass_only_deletes_and_a_full_pass_notes_and_prunes() {
    let c = TestCluster::start(0, 0).await;
    c.backup_job.store(false, Ordering::SeqCst);
    report_backup_ok(&c.db, chrono::Utc::now() - chrono::Duration::days(10)).await.unwrap();
    let due = c.garbage_packs("due", 1, 1, 1, true).await;
    let unseen = c.garbage_packs("unseen", 1, 1, 1, true).await;
    sqlx::query("UPDATE packs SET unreferenced_seen_at = NULL WHERE id = $1").bind(unseen[0]).execute(&c.db).await.unwrap();
    // An allocation nothing committed for three hours, which upkeep retires.
    let stale = c.garbage_packs("stale", 1, 0, 0, false).await;
    sqlx::query("UPDATE packs SET retired_at = NULL, created_at = now() - interval '3 hours' WHERE id = $1")
        .bind(stale[0])
        .execute(&c.db)
        .await
        .unwrap();
    let retired = || async {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM packs WHERE id = $1 AND retired_at IS NOT NULL")
            .bind(stale[0])
            .fetch_one(&c.db)
            .await
            .unwrap();
        n
    };
    let done = c.garbage_packs("done", 1, 1, 0, true).await;
    sqlx::query("UPDATE packs SET gc_state = 'deleted', deleted_at = now() - interval '1 day' WHERE id = $1")
        .bind(done[0])
        .execute(&c.db)
        .await
        .unwrap();
    // A base image out of use for long enough: only upkeep collects it.
    let built = BuiltBase::new(3);
    c.base(built.add()).await.unwrap();
    sqlx::query("UPDATE bases SET unreferenced_at = now() - interval '20 days' WHERE version = $1")
        .bind(&built.version)
        .execute(&c.db)
        .await
        .unwrap();
    // A manifest a Completed Snapshot names, and one only a Deleted Sandbox names, both stamped.
    let snapped = c.running_sandbox("snapped", "node-1").await;
    let snap: serde_json::Value =
        c.http.post(format!("{}/v1/sandboxes/{snapped}/snapshots", c.base_url)).send().await.unwrap().json().await.unwrap();
    let snapshot_manifest = json_uuid(&snap["restore_point_id"]);
    // Only the Snapshot names it: its Sandbox is deleted.
    assert_eq!(c.stop_sandbox(snapped).await.0, 200);
    assert_eq!(send(c.http.delete(c.url(&format!("/v1/sandboxes/{snapped}")))).await.0, 200);
    let named_by_sandboxes: i64 = sqlx::query_scalar("SELECT count(*) FROM sandboxes WHERE restore_point_id = $1 AND state <> 'Deleted'")
        .bind(snapshot_manifest)
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert_eq!(named_by_sandboxes, 0);
    let gone = c.running_sandbox("gone", "node-1").await;
    assert_eq!(c.stop_sandbox(gone).await.0, 200);
    let gone_manifest: Uuid = sqlx::query_scalar("SELECT restore_point_id FROM sandboxes WHERE id = $1").bind(gone).fetch_one(&c.db).await.unwrap();
    assert_eq!(send(c.http.delete(c.url(&format!("/v1/sandboxes/{gone}")))).await.0, 200);
    sqlx::query("UPDATE allocated_manifests SET unreferenced_at = now() WHERE id = ANY($1)")
        .bind(vec![snapshot_manifest, gone_manifest])
        .execute(&c.db)
        .await
        .unwrap();
    let db = &c.db;
    let stamped_at = move |id: Uuid| async move {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM allocated_manifests WHERE id = $1 AND unreferenced_at IS NOT NULL")
            .bind(id)
            .fetch_one(db)
            .await
            .unwrap();
        n
    };
    let sandbox = c.running_sandbox("reref", "node-1").await;
    assert_eq!(c.stop_sandbox(sandbox).await.0, 200);
    let referenced: Uuid = sqlx::query_scalar("SELECT restore_point_id FROM sandboxes WHERE id = $1").bind(sandbox).fetch_one(&c.db).await.unwrap();
    sqlx::query("UPDATE allocated_manifests SET unreferenced_at = now() WHERE id = $1").bind(referenced).execute(&c.db).await.unwrap();

    let drain = ortam_control::snapshots_gc::run_deletions(&c.control).await.unwrap();
    assert_eq!(among(&drain, "deleted_packs", &due), 1);
    assert!(drain["retained_packs"].is_null() && drain["deleted_bases"].is_null(), "{drain}");
    let stamped = || async {
        let p: i64 = sqlx::query_scalar("SELECT count(*) FROM packs WHERE id = $1 AND unreferenced_seen_at IS NOT NULL")
            .bind(unseen[0])
            .fetch_one(&c.db)
            .await
            .unwrap();
        let m: i64 = sqlx::query_scalar("SELECT count(*) FROM allocated_manifests WHERE id = $1 AND unreferenced_at IS NULL")
            .bind(referenced)
            .fetch_one(&c.db)
            .await
            .unwrap();
        (p, m)
    };
    assert_eq!(stamped().await, (0, 0));
    assert_eq!(retired().await, 0);
    assert_eq!(stamped_at(snapshot_manifest).await, 1);
    assert!(c.store.head(&built.key()).await.unwrap().is_some(), "a deletion pass collected a base image");
    assert_eq!(c.count(&format!("SELECT count(*) FROM packs WHERE id = '{}'", done[0])).await, 1);

    let full = c.gc_run().await;
    assert!(full["retained_packs"].is_number(), "{full}");
    assert_eq!(stamped().await, (1, 1));
    assert_eq!(retired().await, 1);
    assert_eq!((stamped_at(snapshot_manifest).await, stamped_at(gone_manifest).await), (0, 1));
    assert_eq!(full["deleted_bases"], serde_json::json!([built.version]), "{full}");
    assert_eq!(c.count(&format!("SELECT count(*) FROM packs WHERE id = '{}'", done[0])).await, 0);
}

/// Pruning looks at most at 20 x 5,000 rows of a table in a full pass and goes on after them in
/// the next, so rows it must keep (packs still referenced) do not keep it from the rest.
#[tokio::test]
async fn pruning_is_bounded_per_pass_and_goes_on_past_rows_it_keeps() {
    let c = TestCluster::start(0, 0).await;
    c.backup_job.store(false, Ordering::SeqCst);
    report_backup_ok(&c.db, chrono::Utc::now() - chrono::Duration::days(10)).await.unwrap();
    // 100,003 finished pack rows; the 100,001 oldest still referenced.
    sqlx::query(
        "INSERT INTO packs(id, s3_prefix, chunk_count, object_count, max_objects, chunks_per_object, packed_bytes, kek_version,
                           key_wrapped, committed_at, unreferenced_at, unreferenced_seen_at, gc_state, deleted_at)
         SELECT gen_random_uuid(), 'packs/gc/done/' || i, 1, 1, 1, 8, 0, 1, '\\x00', now() - interval '30 days',
                now() - interval '30 days', now() - interval '30 days', 'deleted', now() - interval '1 day' + i * interval '1 ms'
         FROM generate_series(1, 100003) i",
    )
    .execute(&c.db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO pack_references(pack_id, owner_kind, owner_id)
         SELECT id, 'snapshot', gen_random_uuid() FROM packs WHERE s3_prefix LIKE 'packs/gc/done/%' ORDER BY deleted_at LIMIT 100001",
    )
    .execute(&c.db)
    .await
    .unwrap();
    // A restore point names the newest.
    sqlx::query(
        "INSERT INTO restore_points(id, sandbox_id, base_version, disk_bytes, generation, manifest_s3_key, manifest_sha256,
                                    manifest_size_bytes, manifest_kek_version, manifest_key_wrapped, referenced_pack_ids, captured_at)
         SELECT gen_random_uuid(), gen_random_uuid(), $1, 0, 1, 'manifests/x', '', 0, 1, '\\x00',
                ARRAY(SELECT id FROM packs WHERE s3_prefix = 'packs/gc/done/100003'), now()",
    )
    .bind(TEST_BASE)
    .execute(&c.db)
    .await
    .unwrap();
    let left = || c.count("SELECT count(*) FROM packs WHERE s3_prefix LIKE 'packs/gc/done/%'");
    // The first full run looks at the 100,000 oldest, all referenced: nothing goes.
    c.gc_run().await;
    assert_eq!(left().await, 100_003);
    // The next goes on after them: the one neither referenced nor named goes.
    c.gc_run().await;
    assert_eq!(left().await, 100_002);
    c.gc_run().await;
    assert_eq!(left().await, 100_002);
}

/// Upkeep prunes a restore point whose manifest is deleted, and then the manifest's row, unless a
/// quarantined disk names it (as its restore point or as the one it was promoted to); once none
/// does, both go.
#[tokio::test]
async fn pruning_keeps_restore_points_quarantined_disks_name() {
    let c = TestCluster::start(0, 0).await;
    c.backup_job.store(false, Ordering::SeqCst);
    report_backup_ok(&c.db, chrono::Utc::now() - chrono::Duration::days(10)).await.unwrap();
    let manifests = c.garbage_manifests("pruned", 3, true).await;
    sqlx::query("UPDATE allocated_manifests SET gc_state = 'deleted', deleted_at = now() - interval '1 day' WHERE id = ANY($1)")
        .bind(&manifests)
        .execute(&c.db)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO restore_points(id, sandbox_id, base_version, disk_bytes, generation, manifest_s3_key, manifest_sha256,
                                    manifest_size_bytes, manifest_kek_version, manifest_key_wrapped, captured_at)
         SELECT id, gen_random_uuid(), $2, 0, 1, s3_key, '', 0, 1, '\\x00', now() FROM allocated_manifests WHERE id = ANY($1)",
    )
    .bind(&manifests)
    .bind(TEST_BASE)
    .execute(&c.db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO quarantined_disks(id, sandbox_id, node_id, lv_name, restore_epoch, restore_point_id, promoted_restore_point_id)
         VALUES (gen_random_uuid(), gen_random_uuid(), 'node-1', 'lv-a', 1, $1, NULL),
                (gen_random_uuid(), gen_random_uuid(), 'node-1', 'lv-b', 1, NULL, $2)",
    )
    .bind(manifests[0])
    .bind(manifests[1])
    .execute(&c.db)
    .await
    .unwrap();
    let left = || async {
        let rps: i64 = sqlx::query_scalar("SELECT count(*) FROM restore_points WHERE id = ANY($1)").bind(&manifests).fetch_one(&c.db).await.unwrap();
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM allocated_manifests WHERE id = ANY($1)").bind(&manifests).fetch_one(&c.db).await.unwrap();
        (rps, rows)
    };
    c.gc_run().await;
    assert_eq!(left().await, (2, 2));
    sqlx::query("DELETE FROM quarantined_disks").execute(&c.db).await.unwrap();
    c.gc_run().await;
    assert_eq!(left().await, (0, 0));
}

/// Pruning of restore points and of manifest rows goes on after the rows it must keep too: with
/// 100,001 deleted manifests whose restore points Deleted Snapshots name, a newer one whose
/// restore point nothing names goes in the next upkeep, and its row with it.
#[tokio::test]
async fn pruning_restore_points_and_manifests_goes_on_past_rows_it_keeps() {
    let c = TestCluster::start(0, 0).await;
    c.backup_job.store(false, Ordering::SeqCst);
    report_backup_ok(&c.db, chrono::Utc::now() - chrono::Duration::days(10)).await.unwrap();
    sqlx::query(
        "INSERT INTO allocated_manifests(id, s3_key, max_slots, kek_version, key_wrapped, committed_at, gc_state, deleted_at)
         SELECT gen_random_uuid(), 'manifests/gc/kept/' || i, 1, 1, '\\x00', now() - interval '31 days', 'deleted',
                now() - interval '1 day' + i * interval '1 ms'
         FROM generate_series(1, 100002) i",
    )
    .execute(&c.db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO restore_points(id, sandbox_id, base_version, disk_bytes, generation, manifest_s3_key, manifest_sha256,
                                    manifest_size_bytes, manifest_kek_version, manifest_key_wrapped, captured_at)
         SELECT id, gen_random_uuid(), $1, 0, 1, s3_key, '', 0, 1, '\\x00', now()
         FROM allocated_manifests WHERE s3_key LIKE 'manifests/gc/kept/%'",
    )
    .bind(TEST_BASE)
    .execute(&c.db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO snapshots(id, organization_id, base_version, disk_bytes, restore_point_id, state)
         SELECT gen_random_uuid(), (SELECT id FROM organizations LIMIT 1), $1, 0, am.id, 'Deleted'
         FROM allocated_manifests am WHERE am.s3_key LIKE 'manifests/gc/kept/%' ORDER BY am.deleted_at LIMIT 100001",
    )
    .bind(TEST_BASE)
    .execute(&c.db)
    .await
    .unwrap();
    let newest: Uuid = sqlx::query_scalar("SELECT id FROM allocated_manifests WHERE s3_key = 'manifests/gc/kept/100002'")
        .fetch_one(&c.db)
        .await
        .unwrap();
    let left = || async {
        let rp: i64 = sqlx::query_scalar("SELECT count(*) FROM restore_points WHERE id = $1").bind(newest).fetch_one(&c.db).await.unwrap();
        let row: i64 = sqlx::query_scalar("SELECT count(*) FROM allocated_manifests WHERE id = $1").bind(newest).fetch_one(&c.db).await.unwrap();
        (rp, row)
    };
    // The first upkeep looks at the 100,000 oldest of each table, all kept.
    c.gc_run().await;
    assert_eq!(left().await, (1, 1));
    // The next goes on after them: the newest restore point goes, then its manifest's row.
    c.gc_run().await;
    assert_eq!(left().await, (0, 0));
    assert_eq!(c.count("SELECT count(*) FROM restore_points").await, 100_001);
}

/// Rows a run claimed and did not try are the next run's fresh rows, not held to the retries'
/// quarter; new rows are claimed only once they are gone.
#[tokio::test]
async fn rows_claimed_and_not_tried_go_first_in_the_next_run() {
    let c = TestCluster::start(0, 0).await;
    c.backup_job.store(false, Ordering::SeqCst);
    report_backup_ok(&c.db, chrono::Utc::now() - chrono::Duration::days(10)).await.unwrap();
    let untried = c.garbage_packs("untried", 300, 1, 1, true).await;
    sqlx::query("UPDATE packs SET gc_state = 'deleting', gc_next_attempt_at = '-infinity', unreferenced_seen_at = now() WHERE id = ANY($1)")
        .bind(&untried)
        .execute(&c.db)
        .await
        .unwrap();
    let due = c.garbage_packs("due", 100, 1, 1, true).await;
    let run = c.gc_run().await;
    assert_eq!((among(&run, "deleted_packs", &untried), among(&run, "deleted_packs", &due)), (256, 0), "{run}");
    assert_eq!(c.in_state("packs", &due, "live").await, 100, "nothing claimed while rows not tried remain");
    let run = c.gc_run().await;
    assert_eq!((among(&run, "deleted_packs", &untried), among(&run, "deleted_packs", &due), &run["has_more"]), (44, 0, &serde_json::json!(true)), "{run}");
    let run = c.gc_run().await;
    assert_eq!(among(&run, "deleted_packs", &due), 100, "{run}");
}

/// Storage failing stops a run: the packs whose listings failed wait, the others are left not
/// tried, and the run says more is due.
#[tokio::test]
async fn storage_failing_stops_a_run_and_leaves_the_rest_for_the_next() {
    let c = TestCluster::start(0, 0).await;
    c.backup_job.store(false, Ordering::SeqCst);
    report_backup_ok(&c.db, chrono::Utc::now() - chrono::Duration::days(10)).await.unwrap();
    let packs = c.garbage_packs("down", 10, 1, 1, true).await;
    c.fault_store.fail_lists.store(true, Ordering::SeqCst);
    let run = c.gc_run().await;
    assert_eq!((among(&run, "deleted_packs", &packs), &run["has_more"]), (0, &serde_json::json!(true)), "{run}");
    // The listings begun together that failed before the pass stopped wait; the rest are not tried.
    let failed = c.count("SELECT count(*) FROM packs WHERE gc_attempts = 1").await;
    assert!((1..=4).contains(&failed), "{failed}");
    assert_eq!(c.count("SELECT count(*) FROM packs WHERE gc_next_attempt_at = '-infinity'").await, 10 - failed);
    c.fault_store.fail_lists.store(false, Ordering::SeqCst);
    assert_eq!(among(&c.gc_run().await, "deleted_packs", &packs) as i64, 10 - failed);
}

/// Manifests have bounds of their own: 1,000 a run of abandoned ones too, and failing ones at
/// most 250 of a run's.
#[tokio::test]
async fn manifests_have_their_own_bounds_and_retry_share() {
    let c = TestCluster::start(0, 0).await;
    c.backup_job.store(false, Ordering::SeqCst);
    report_backup_ok(&c.db, chrono::Utc::now() - chrono::Duration::days(10)).await.unwrap();
    let abandoned = c.garbage_manifests("a", 1_100, false).await;
    let first = c.gc_run().await;
    assert_eq!((among(&first, "deleted_manifests", &abandoned), &first["has_more"]), (1_000, &serde_json::json!(true)), "{first}");
    let second = c.gc_run().await;
    assert_eq!((among(&second, "deleted_manifests", &abandoned), &second["has_more"]), (100, &serde_json::json!(false)), "{second}");

    let refused = c.garbage_manifests("refused", 300, true).await;
    *c.fault_store.refuse_under.lock().unwrap() = Some("manifests/gc/refused/".to_owned());
    assert_eq!(among(&c.gc_run().await, "deleted_manifests", &refused), 0);
    sqlx::query("UPDATE allocated_manifests SET gc_next_attempt_at = now() WHERE id = ANY($1)").bind(&refused).execute(&c.db).await.unwrap();
    let fresh = c.garbage_manifests("fresh", 1_000, true).await;
    let run = c.gc_run().await;
    assert_eq!(among(&run, "deleted_manifests", &fresh), 750, "{run}");
    assert_eq!(c.count("SELECT count(*) FROM allocated_manifests WHERE gc_attempts = 2").await, 250);
}

/// Upkeep keeps its cadence while a deletion pass is held up: what became unreferenced is noted
/// while a DeleteObjects of the pass is still open.
#[tokio::test]
async fn upkeep_keeps_its_cadence_while_a_deletion_pass_is_held_up() {
    let c = TestCluster::start(0, 0).await;
    c.backup_job.store(false, Ordering::SeqCst);
    report_backup_ok(&c.db, chrono::Utc::now() - chrono::Duration::days(10)).await.unwrap();
    let backlog = c.garbage_packs("slow", 10, 1, 1, true).await;
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    *c.fault_store.delete_hold.lock().unwrap() = Some(hold.clone());
    let gc_loop = spawn_gc_loop(ControlState { gc_interval: Duration::from_secs(1), ..c.control.clone() }).unwrap();
    wait_for("a DeleteObjects to be open", || async { c.fault_store.deletes_active.load(Ordering::SeqCst) == 1 }).await;
    let unseen = c.garbage_packs("unseen", 1, 1, 1, true).await;
    sqlx::query("UPDATE packs SET unreferenced_seen_at = NULL WHERE id = $1").bind(unseen[0]).execute(&c.db).await.unwrap();
    wait_for("upkeep to note the pack", || async {
        c.count(&format!("SELECT count(*) FROM packs WHERE id = '{}' AND unreferenced_seen_at IS NOT NULL", unseen[0])).await == 1
    })
    .await;
    assert_eq!(c.fault_store.deletes_active.load(Ordering::SeqCst), 1, "the DeleteObjects is still open");
    assert_eq!(c.in_state("packs", &backlog, "deleted").await, 0);
    hold.add_permits(1_000);
    wait_for("the backlog to be deleted", || async { c.in_state("packs", &backlog, "deleted").await == backlog.len() }).await;
    gc_loop.abort();
}

/// A requested run collects base images by no later a cutoff than its deletion pass reports: a
/// backup report that moves the cutoff while the pass runs takes effect in the next run.
#[tokio::test]
async fn a_requested_run_collects_bases_by_the_cutoff_it_reports() {
    let c = TestCluster::start(0, 0).await;
    c.backup_job.store(false, Ordering::SeqCst);
    report_backup_ok(&c.db, chrono::Utc::now() - chrono::Duration::days(30)).await.unwrap();
    let built = BuiltBase::new(3);
    c.base(built.add()).await.unwrap();
    sqlx::query("UPDATE bases SET unreferenced_at = now() - interval '20 days' WHERE version = $1")
        .bind(&built.version)
        .execute(&c.db)
        .await
        .unwrap();
    let held = c.garbage_packs("held", 1, 1, 1, true).await;
    sqlx::query("UPDATE packs SET unreferenced_at = now() - interval '40 days', unreferenced_seen_at = now() - interval '40 days' WHERE id = $1")
        .bind(held[0])
        .execute(&c.db)
        .await
        .unwrap();
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    *c.fault_store.delete_hold.lock().unwrap() = Some(hold.clone());
    let run = tokio::spawn({
        let (http, url) = (c.http.clone(), format!("{}/v1/gc/run", c.base_url));
        async move { http.post(url).send().await.unwrap().json::<serde_json::Value>().await.unwrap() }
    });
    wait_for("the run's DeleteObjects to be open", || async { c.fault_store.deletes_active.load(Ordering::SeqCst) == 1 }).await;
    report_backup_ok(&c.db, chrono::Utc::now() - chrono::Duration::days(10)).await.unwrap();
    hold.add_permits(1_000);
    let run = run.await.unwrap();
    let cutoff = json_time(&run["delete_unreferenced_before"]);
    assert!(cutoff < chrono::Utc::now() - chrono::Duration::days(29), "{run}");
    assert_eq!(run["deleted_bases"], serde_json::json!([]), "a base out of use 20 days went by a cutoff 30 days back: {run}");
    assert_eq!(c.gc_run().await["deleted_bases"], serde_json::json!([built.version]));
}

/// A DeleteObjects of manifests that fails as a whole stops the run before any pack: none is
/// listed, none counts an attempt.
#[tokio::test]
async fn a_failed_manifest_request_begins_no_pack() {
    let c = TestCluster::start(0, 0).await;
    c.backup_job.store(false, Ordering::SeqCst);
    report_backup_ok(&c.db, chrono::Utc::now() - chrono::Duration::days(10)).await.unwrap();
    let manifests = c.garbage_manifests("m", 3, true).await;
    let packs = c.garbage_packs("after", 3, 1, 1, true).await;
    c.fault_store.fail_deletes.store(true, Ordering::SeqCst);
    let run = c.gc_run().await;
    assert_eq!(run["has_more"], true, "{run}");
    assert!(!c.background.asked("list", "packs/gc/after/"), "a pack was listed after storage failed");
    assert_eq!(c.count("SELECT count(*) FROM packs WHERE gc_attempts > 0").await, 0);
    assert_eq!(c.count("SELECT count(*) FROM allocated_manifests WHERE gc_attempts = 1").await, 3);
    c.fault_store.fail_deletes.store(false, Ordering::SeqCst);
    assert_eq!(among(&c.gc_run().await, "deleted_packs", &packs), 3);
    assert_eq!(c.in_state("allocated_manifests", &manifests, "deleting").await, 3, "the manifests wait their turn");
}

/// Retries whose listings keep failing do not keep fresh packs from being deleted: fresh rows
/// go first.
#[tokio::test]
async fn failing_listings_of_retries_do_not_stop_fresh_packs() {
    let c = TestCluster::start(0, 0).await;
    c.backup_job.store(false, Ordering::SeqCst);
    report_backup_ok(&c.db, chrono::Utc::now() - chrono::Duration::days(10)).await.unwrap();
    let retries = c.garbage_packs("broken", 64, 1, 1, true).await;
    sqlx::query("UPDATE packs SET gc_state = 'deleting', gc_attempts = 6, gc_next_attempt_at = now() WHERE id = ANY($1)")
        .bind(&retries)
        .execute(&c.db)
        .await
        .unwrap();
    let fresh = c.garbage_packs("healthy", 100, 1, 1, true).await;
    *c.fault_store.fail_lists_under.lock().unwrap() = Some("packs/gc/broken/".to_owned());
    let run = c.gc_run().await;
    assert_eq!(among(&run, "deleted_packs", &fresh), 100, "{run}");
    assert_eq!(c.in_state("packs", &retries, "deleting").await, 64);
}

/// A retry that lists well is deleted although retries after it keep failing their listings:
/// retries go one pack at a time, each finished before the next is listed.
#[tokio::test]
async fn a_healthy_retry_is_deleted_among_failing_ones() {
    let c = TestCluster::start(0, 0).await;
    c.backup_job.store(false, Ordering::SeqCst);
    report_backup_ok(&c.db, chrono::Utc::now() - chrono::Duration::days(10)).await.unwrap();
    let healthy = c.garbage_packs("healthy", 1, 1, 1, true).await;
    let broken = c.garbage_packs("broken", 20, 1, 1, true).await;
    sqlx::query("UPDATE packs SET gc_state = 'deleting', gc_attempts = 6, gc_next_attempt_at = now() - interval '1 hour' WHERE id = ANY($1)")
        .bind(&healthy)
        .execute(&c.db)
        .await
        .unwrap();
    sqlx::query("UPDATE packs SET gc_state = 'deleting', gc_attempts = 6, gc_next_attempt_at = now() WHERE id = ANY($1)")
        .bind(&broken)
        .execute(&c.db)
        .await
        .unwrap();
    *c.fault_store.fail_lists_under.lock().unwrap() = Some("packs/gc/broken/".to_owned());
    let run = c.gc_run().await;
    assert_eq!(among(&run, "deleted_packs", &healthy), 1, "{run}");
    assert_eq!(c.in_state("packs", &broken, "deleting").await, 20);

    // Across classes too: an abandoned retry that lists well, due since longer, goes before
    // committed ones whose listings fail.
    let abandoned = c.garbage_packs("abandoned", 1, 0, 1, false).await;
    sqlx::query("UPDATE packs SET gc_state = 'deleting', gc_attempts = 6, gc_next_attempt_at = now() - interval '1 hour' WHERE id = ANY($1)")
        .bind(&abandoned)
        .execute(&c.db)
        .await
        .unwrap();
    sqlx::query("UPDATE packs SET gc_next_attempt_at = now() WHERE id = ANY($1)").bind(&broken).execute(&c.db).await.unwrap();
    let run = c.gc_run().await;
    assert_eq!(among(&run, "deleted_packs", &abandoned), 1, "{run}");
}

/// A row a pass claimed and did not try is deleted by a later pass although rows claimed with it
/// fail their listings and more such rows keep coming due: rows claimed before go first and
/// alone, and none are claimed while they are left, so each pass finishes or fails at least one.
#[tokio::test]
async fn a_row_left_untried_is_deleted_among_failing_fresh_ones() {
    let c = TestCluster::start(0, 0).await;
    c.backup_job.store(false, Ordering::SeqCst);
    report_backup_ok(&c.db, chrono::Utc::now() - chrono::Duration::days(10)).await.unwrap();
    let left = c.garbage_packs("left", 1, 1, 1, false).await;
    let broken = c.garbage_packs("broken", 6, 1, 1, true).await;
    sqlx::query("UPDATE packs SET gc_state = 'deleting', gc_next_attempt_at = '-infinity' WHERE id = ANY($1)")
        .bind([&left[..], &broken[..]].concat())
        .execute(&c.db)
        .await
        .unwrap();
    *c.fault_store.fail_lists_under.lock().unwrap() = Some("packs/gc/broken/".to_owned());
    let mut deleted = 0;
    for _ in 0..8 {
        // One more failing row comes due each pass.
        c.garbage_packs("broken", 1, 1, 1, true).await;
        deleted += among(&c.gc_run().await, "deleted_packs", &left);
    }
    assert_eq!(deleted, 1);
}

/// A retry that lists well is deleted although fresh rows' listings fail every pass: a listing
/// failing ends its kind's packs, not the pass.
#[tokio::test]
async fn a_healthy_retry_is_deleted_while_fresh_listings_fail() {
    let c = TestCluster::start(0, 0).await;
    c.backup_job.store(false, Ordering::SeqCst);
    report_backup_ok(&c.db, chrono::Utc::now() - chrono::Duration::days(10)).await.unwrap();
    let healthy = c.garbage_packs("healthy", 1, 1, 1, true).await;
    sqlx::query("UPDATE packs SET gc_state = 'deleting', gc_attempts = 1, gc_next_attempt_at = now() - interval '1 minute' WHERE id = ANY($1)")
        .bind(&healthy)
        .execute(&c.db)
        .await
        .unwrap();
    let broken = c.garbage_packs("broken", 20, 1, 1, true).await;
    *c.fault_store.fail_lists_under.lock().unwrap() = Some("packs/gc/broken/".to_owned());
    let run = c.gc_run().await;
    assert_eq!(among(&run, "deleted_packs", &healthy), 1, "{run}");
    assert_eq!(c.in_state("packs", &broken, "deleting").await, 20);
}

/// Rows claimed before whose listings fail, of both classes, fail by themselves: each pass gets
/// through several, so a healthy row among them is deleted within a few passes, not one pass per
/// failing row ahead of it.
#[tokio::test]
async fn failing_rows_claimed_before_do_not_hold_up_a_healthy_one_for_long() {
    let c = TestCluster::start(0, 0).await;
    c.backup_job.store(false, Ordering::SeqCst);
    report_backup_ok(&c.db, chrono::Utc::now() - chrono::Duration::days(10)).await.unwrap();
    let healthy = c.garbage_packs("healthy", 1, 1, 1, false).await;
    let broken = [c.garbage_packs("broken", 6, 1, 1, false).await, c.garbage_packs("broken", 20, 1, 1, true).await].concat();
    sqlx::query("UPDATE packs SET gc_state = 'deleting', gc_next_attempt_at = '-infinity' WHERE id = ANY($1)")
        .bind([&healthy[..], &broken[..]].concat())
        .execute(&c.db)
        .await
        .unwrap();
    *c.fault_store.fail_lists_under.lock().unwrap() = Some("packs/gc/broken/".to_owned());
    let mut deleted = 0;
    for _ in 0..5 {
        deleted += among(&c.gc_run().await, "deleted_packs", &healthy);
    }
    assert_eq!(deleted, 1);
}

/// A row claimed before goes ahead of rows the other class claims now, so new rows whose
/// listings fail cannot end its step first.
#[tokio::test]
async fn a_row_claimed_before_goes_ahead_of_new_claims() {
    let c = TestCluster::start(0, 0).await;
    c.backup_job.store(false, Ordering::SeqCst);
    report_backup_ok(&c.db, chrono::Utc::now() - chrono::Duration::days(10)).await.unwrap();
    let left = c.garbage_packs("left", 1, 1, 1, false).await;
    sqlx::query("UPDATE packs SET gc_state = 'deleting', gc_next_attempt_at = '-infinity' WHERE id = ANY($1)")
        .bind(&left)
        .execute(&c.db)
        .await
        .unwrap();
    c.garbage_packs("broken", 20, 1, 1, true).await;
    *c.fault_store.fail_lists_under.lock().unwrap() = Some("packs/gc/broken/".to_owned());
    assert_eq!(among(&c.gc_run().await, "deleted_packs", &left), 1);
}

/// The loop drains a backlog without waiting for its next interval.
#[tokio::test]
async fn the_gc_loop_drains_a_backlog_at_once() {
    let c = TestCluster::start(0, 0).await;
    c.backup_job.store(false, Ordering::SeqCst);
    report_backup_ok(&c.db, chrono::Utc::now() - chrono::Duration::days(10)).await.unwrap();
    let packs = c.garbage_packs("backlog", 900, 1, 1, true).await;
    let gc_loop = spawn_gc_loop(ControlState { gc_interval: Duration::from_secs(3600), ..c.control.clone() }).unwrap();
    wait_for("the backlog to be deleted", || async { c.in_state("packs", &packs, "deleted").await == packs.len() }).await;
    wait_for("a run that leaves nothing due", || async { c.cluster_status().await["last_gc_run"]["has_more"] == false }).await;
    gc_loop.abort();
}

#[tokio::test]
async fn allocations_retired_by_mark_restored_wait_the_backup_horizon() {
    // 36000s backup retention. GC sweeps ordinary retired allocations after the longest link
    // lifetime (3660s), whatever the configured link TTL is.
    let c = TestCluster::start_with_options(0, 36000, 0, 300).await;
    let (_, sbx) = c
        .create_sandbox(serde_json::json!({"name": "retired-horizon", "size": "small"}))
        .await;
    let id: Uuid = serde_json::from_value(sbx["id"].clone()).unwrap();

    async fn allocate(c: &TestCluster, id: Uuid) -> (Uuid, Uuid) {
        let (pack_id, manifest_id, op_id) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let mut tx = c.db.begin().await.unwrap();
        let pack = ortam_control::state::allocate_pack_tx(&mut tx, &c.master_keys, pack_id, "node-1", 20, Some((id, 1, op_id)))
            .await
            .unwrap();
        let manifest = allocate_manifest_tx(&mut tx, &c.master_keys, manifest_id, "node-1", 20, Some((id, 1, op_id)))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        // Late uploads through still-valid links: these are the objects GC would delete.
        c.store
            .put_create_only(&object_key(&pack.s3_prefix, 0), Bytes::from_static(b"late-pack-object"))
            .await
            .unwrap();
        c.store
            .put_create_only(&manifest.s3_key, Bytes::from_static(b"late-manifest"))
            .await
            .unwrap();
        (pack_id, manifest_id)
    }
    async fn gc_states(c: &TestCluster, pack: Uuid, manifest: Uuid) -> (String, String) {
        let p: String = sqlx::query_scalar("SELECT gc_state FROM packs WHERE id = $1")
            .bind(pack)
            .fetch_one(&c.db)
            .await
            .unwrap();
        let m: String = sqlx::query_scalar("SELECT gc_state FROM allocated_manifests WHERE id = $1")
            .bind(manifest)
            .fetch_one(&c.db)
            .await
            .unwrap();
        (p, m)
    }
    async fn backdate(c: &TestCluster, pack: Uuid, manifest: Uuid, secs: i64) {
        for table in ["packs", "allocated_manifests"] {
            sqlx::query(&format!(
                "UPDATE {table} SET retired_at = now() - ($2::bigint * interval '1 second') WHERE id = ANY($1)"
            ))
            .bind(vec![pack, manifest])
            .bind(secs)
            .execute(&c.db)
            .await
            .unwrap();
        }
    }

    // In flight when the backup was taken: uncommitted in the restored database, but possibly
    // committed in a newer retained backup.
    let (old_pack, old_manifest) = allocate(&c, id).await;
    c.mark_restored().await;
    for nid in ["node-1", "node-2"] {
        let cs: (i64, Uuid) = sqlx::query_as("SELECT cluster_epoch, barrier_token FROM cluster_state WHERE id = 1")
            .fetch_one(&c.db)
            .await
            .unwrap();
        c.heartbeat_with_epoch_token(nid, vec![], vec![], BTreeMap::new(), cs.0, Some(cs.1), vec![])
            .await;
    }
    // Allocated and abandoned after the restore: an ordinary orphan.
    let (new_pack, new_manifest) = allocate(&c, id).await;
    sqlx::query("UPDATE packs SET retired_at = now() WHERE id = $1")
        .bind(new_pack)
        .execute(&c.db)
        .await
        .unwrap();
    sqlx::query("UPDATE allocated_manifests SET retired_at = now(), abandoned_at = now() WHERE id = $1")
        .bind(new_manifest)
        .execute(&c.db)
        .await
        .unwrap();

    // 20000s after the restore: past the link lifetime, inside the backup horizon, backup report fresh.
    sqlx::query("UPDATE cluster_state SET restored_at = now() - interval '20000 seconds'")
        .execute(&c.db)
        .await
        .unwrap();
    backdate(&c, old_pack, old_manifest, 20001).await;
    backdate(&c, new_pack, new_manifest, 10000).await;
    let gc_inside = c.run_gc().await;
    assert!(gc_inside["paused_reason"].is_null());
    assert_eq!(
        gc_states(&c, old_pack, old_manifest).await,
        ("live".into(), "live".into()),
        "allocations retired by mark-restored must survive inside the backup horizon: {gc_inside}"
    );
    assert_eq!(
        gc_states(&c, new_pack, new_manifest).await,
        ("deleted".into(), "deleted".into()),
        "orphans retired after the restore are swept after the link TTL: {gc_inside}"
    );

    // Past the horizon the restored-time allocations are swept as well.
    sqlx::query("UPDATE cluster_state SET restored_at = now() - interval '37000 seconds'")
        .execute(&c.db)
        .await
        .unwrap();
    backdate(&c, old_pack, old_manifest, 37001).await;
    let gc_past = c.run_gc().await;
    assert_eq!(
        gc_states(&c, old_pack, old_manifest).await,
        ("deleted".into(), "deleted".into()),
        "{gc_past}"
    );
}

#[tokio::test]
async fn startup_refuses_on_timeline_change_until_mark_restored() {
    let c = TestCluster::start(0, 0).await;
    let timeline = current_pg_timeline(&c.db).await.unwrap();
    let checkpoint_timeline: i32 =
        sqlx::query_scalar("SELECT timeline_id FROM pg_control_checkpoint()")
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert_eq!(timeline, i64::from(checkpoint_timeline));

    // First start records the timeline; later starts on the same timeline pass.
    ensure_timeline_unchanged(&c.db, timeline).await.unwrap();
    ensure_timeline_unchanged(&c.db, timeline).await.unwrap();

    // A restore moves PostgreSQL to a new timeline: Control refuses and changes nothing.
    let restored_timeline = timeline + 1;
    let err = ensure_timeline_unchanged(&c.db, restored_timeline)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("mark-restored"), "{err}");
    let (stored, epoch): (i64, i64) =
        sqlx::query_as("SELECT pg_timeline_id, cluster_epoch FROM cluster_state WHERE id = 1")
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert_eq!((stored, epoch), (timeline, 1));

    // `mark-restored` adopts the new timeline together with the new epoch; Control then starts,
    // and a Control pointed at a database on the old timeline is refused in turn.
    let report = mark_restored(&c.db, restored_timeline, &[], None).await.unwrap();
    assert!(report.cluster_epoch > 1);
    ensure_timeline_unchanged(&c.db, restored_timeline).await.unwrap();
    ensure_timeline_unchanged(&c.db, timeline).await.unwrap_err();
}

#[tokio::test]
async fn adr0011_kept_regressions_presign_auth_refill_deleted_ssh_and_fence_failover() {
    let c = TestCluster::start(0, 0).await;

    let (_, sbx_live) = c
        .create_sandbox(serde_json::json!({"name": "kept-live", "size": "small"}))
        .await;
    let id_live: Uuid = serde_json::from_value(sbx_live["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(id_live, Some("node-1")).await.0, 200);
    assert_eq!(c.stop_sandbox(id_live).await.0, 200);

    let pack_id: Uuid = sqlx::query_scalar("SELECT id FROM packs WHERE committed_at IS NOT NULL LIMIT 1")
        .fetch_one(&c.db)
        .await
        .unwrap();

    // 2. Blind R1 P1-2: `/internal/v1/uploads/presign-manifest` authorization checks!
    let test_rp = Uuid::new_v4();
    let test_op = Uuid::new_v4();
    let mut tx = c.db.begin().await.unwrap();
    allocate_manifest_tx(
        &mut tx,
        &c.master_keys,
        test_rp,
        "node-1",
        20,
        Some((id_live, 1, test_op)),
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO pack_references(pack_id, owner_kind, owner_id)
         VALUES ($1, 'snapshot_inflight', $2) ON CONFLICT DO NOTHING",
    )
    .bind(pack_id)
    .bind(test_op)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // Another node's certificate cannot get the link for node-1's manifest.
    let other_node = c
        .internal("node-2", "/internal/v1/uploads/presign-manifest")
        .json(&PresignManifestPutReq {
            sandbox_id: id_live,
            generation: 1,
            op_id: test_op,
            manifest_id: test_rp,
            size_bytes: 1024,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(other_node.status(), 403);

    let ok_res = c
        .internal("node-1", "/internal/v1/uploads/presign-manifest")
        .json(&PresignManifestPutReq {
            sandbox_id: id_live,
            generation: 1,
            op_id: test_op,
            manifest_id: test_rp,
            size_bytes: 1024,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(ok_res.status(), 200);
    let parsed: PresignManifestPutResp = ok_res.json().await.unwrap();
    // The link uploads exactly the stated size, and a size the manifest of this Sandbox's 20 GiB
    // disk cannot have gets no link.
    assert_eq!(parsed.link.required_headers["content-length"], "1024");
    let most = max_manifest_bytes(20 * 1024) as u64;
    assert!(most < 1 << 20);
    for size_bytes in [0, most + 1] {
        let refused = c
            .internal("node-1", "/internal/v1/uploads/presign-manifest")
            .json(&PresignManifestPutReq {
                sandbox_id: id_live,
                generation: 1,
                op_id: test_op,
                manifest_id: test_rp,
                size_bytes,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status(), 400, "{size_bytes}");
    }
    assert!(
        parsed
            .link
            .required_headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("if-none-match") && v == "*")
    );

    let bad_op_res = c
        .internal("node-1", "/internal/v1/uploads/presign-manifest")
        .json(&PresignManifestPutReq {
            sandbox_id: id_live,
            generation: 1,
            op_id: Uuid::new_v4(),
            manifest_id: test_rp,
            size_bytes: 1024,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(bad_op_res.status(), 403);

    let bad_node_res = c
        .internal("node-2", "/internal/v1/uploads/presign-manifest")
        .json(&PresignManifestPutReq {
            sandbox_id: id_live,
            generation: 1,
            op_id: test_op,
            manifest_id: test_rp,
            size_bytes: 1024,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(bad_node_res.status(), 403);

    // 4. A batch that reaches the last object of the allocation, and one that goes past it.
    let max_objects = (40 * 1024_u32).div_ceil(ortam_proto::DEFAULT_CHUNKS_PER_OBJECT);
    let per_request = ortam_proto::objects_in_flight(ortam_proto::DEFAULT_CHUNKS_PER_OBJECT);
    let tail_first = max_objects - per_request as u32;
    let tail_pack_id = Uuid::new_v4();
    let tail_op_id = Uuid::new_v4();
    let mut tx_tail = c.db.begin().await.unwrap();
    ortam_control::state::allocate_pack_tx(
        &mut tx_tail,
        &c.master_keys,
        tail_pack_id,
        "node-1",
        40, // max_objects = 40 GiB of slots / chunks per object
        Some((id_live, 1, tail_op_id)),
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO pack_references(pack_id, owner_kind, owner_id)
         VALUES ($1, 'snapshot_inflight', $2) ON CONFLICT DO NOTHING",
    )
    .bind(tail_pack_id)
    .bind(tail_op_id)
    .execute(&mut *tx_tail)
    .await
    .unwrap();
    tx_tail.commit().await.unwrap();

    let tail_resp = c
        .internal("node-1", "/internal/v1/uploads/presign-batch")
        .json(&PresignUploadBatchReq {
            sandbox_id: id_live,
            generation: 1,
            op_id: tail_op_id,
            pack_id: tail_pack_id,
            first_object_index: tail_first,
            sizes: vec![1000; per_request],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(tail_resp.status(), 200);
    let tail_body: ortam_proto::PresignUploadBatchResp = tail_resp.json().await.unwrap();
    assert_eq!(tail_body.links.len(), per_request);
    assert_eq!(tail_body.links[0].object_index, tail_first);
    assert_eq!(tail_body.links[per_request - 1].object_index, max_objects - 1);

    let oob_resp = c
        .internal("node-1", "/internal/v1/uploads/presign-batch")
        .json(&PresignUploadBatchReq {
            sandbox_id: id_live,
            generation: 1,
            op_id: tail_op_id,
            pack_id: tail_pack_id,
            first_object_index: tail_first + 1,
            sizes: vec![1000; per_request],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(oob_resp.status(), 400);

    // 6. Blind R6 P2-6: `ssh-access` on a Deleted sandbox -> 409, and `fence-confirm` of the
    //    owner node lets the Sandbox fail over to another node.
    let (_, sbx_del) = c
        .create_sandbox(serde_json::json!({"name": "r6-del-ssh", "size": "small"}))
        .await;
    let id_del: Uuid = serde_json::from_value(sbx_del["id"].clone()).unwrap();
    let _: serde_json::Value = c
        .http
        .delete(format!("{}/v1/sandboxes/{id_del}", c.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ssh_del_resp = c
        .http
        .put(format!("{}/v1/sandboxes/{id_del}/ssh-access", c.base_url))
        .json(&serde_json::json!({ "keys": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(ssh_del_resp.status().as_u16(), 409);

    let (_, sbx_f) = c
        .create_sandbox(serde_json::json!({"name": "r6-fence-dur", "size": "small"}))
        .await;
    let id_f: Uuid = serde_json::from_value(sbx_f["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(id_f, Some("node-1")).await.0, 200);
    assert_eq!(c.start_sandbox(id_f, Some("node-2")).await.0, 409);
    c.time_out("node-1").await;
    let fc: serde_json::Value = c
        .http
        .post(format!("{}/v1/nodes/node-1/fence-confirm", c.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fc["status"], "fenced");
    assert_eq!(fc["barrier_lifted"], false);
    assert_eq!(c.recover_sandbox(id_f, Some("node-2")).await.0, 200);
    assert_eq!(c.stop_sandbox(id_f).await.0, 200);
}

#[tokio::test]
async fn adr0011_d2_control_epoch_authority() {
    let c = TestCluster::start(0, 0).await;

    // Start a sandbox on node-1 and verify `(epoch=1, gen=1)` is running.
    let (_, sbx) = c
        .create_sandbox(serde_json::json!({"name": "d2-d3", "size": "small"}))
        .await;
    let sid: Uuid = serde_json::from_value(sbx["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(sid, Some("node-1")).await.0, 200);

    // 1. Decision 2: Node reporting `observed_cluster_epoch = i64::MAX - 2` -> 400;
    //    node reporting `observed_cluster_epoch = cluster_epoch + 1` -> 409 ONLY for that node;
    //    `cluster_epoch` unchanged, honest peer VM stays Running!
    c.enroll("node-evil", &c.n2_addr).await;
    let evil_max = c
        .internal("node-evil", "/internal/v1/nodes/heartbeat")
        .json(&NodeHeartbeatReq {
            ssh_host_pubkey: None,
            total_vcpus: 4,
            vm_slots: 60,
            total_ram_mib: 8192,
            total_disk_mib: 100_000,
            free_ram_mib: 8192,
            free_disk_mib: 100_000,
            lane_mib: vec![0, 0],
            wipe_debt_mib: 0,
            wipe_eta_secs: 0,
            wipe_fault: None,
            foreign_disk_mib: 0,
            storage_fault: None,
            saves: Default::default(),
        lab_group: false,
            activations: vec![],
            cached_sandboxes: vec![],
            quarantined_disks: vec![],
            journal_ended_pairs: BTreeMap::new(),
            observed_cluster_epoch: i64::MAX - 2,
            observed_barrier_token: None,
            acked_revocation_ids: vec![],
            bases: vec![],
            local_disks_quarantined: false,
            network_fault: None,
            ssh_sessions_unknown: false,
            space_stamp: fresh_stamp(1),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(evil_max.status().as_u16(), 400);

    let ahead_resp = c
        .internal("node-2", "/internal/v1/nodes/heartbeat")
        .json(&NodeHeartbeatReq {
            ssh_host_pubkey: None,
            total_vcpus: 16,
            vm_slots: 60,
            total_ram_mib: 62000,
            total_disk_mib: 480000,
            free_ram_mib: 50000,
            free_disk_mib: 400000,
            lane_mib: vec![0, 0],
            wipe_debt_mib: 0,
            wipe_eta_secs: 0,
            wipe_fault: None,
            foreign_disk_mib: 0,
            storage_fault: None,
            saves: Default::default(),
        lab_group: false,
            activations: vec![],
            cached_sandboxes: vec![],
            quarantined_disks: vec![],
            journal_ended_pairs: BTreeMap::new(),
            observed_cluster_epoch: 2, // ahead of Control's epoch 1!
            observed_barrier_token: None,
            acked_revocation_ids: vec![],
            bases: vec![],
            local_disks_quarantined: false,
            network_fault: None,
            ssh_sessions_unknown: false,
            space_stamp: fresh_stamp(1),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(
        ahead_resp.status().as_u16(),
        409,
        "node ahead of Control must receive 409 node_epoch_ahead_of_control"
    );
    let ep_after: i64 = sqlx::query_scalar("SELECT cluster_epoch FROM cluster_state WHERE id = 1")
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert_eq!(ep_after, 1, "node report must NEVER bump Control's cluster_epoch!");
    assert_eq!(c.get_sandbox(sid).await["state"], "Running");

    // 2. Decision 3: there is no live restore-barrier endpoint (404)!
    let gone = c
        .internal("node-1", "/internal/v1/cluster/restore-barrier")
        .send()
        .await
        .unwrap();
    assert_eq!(gone.status().as_u16(), 404);
}

#[tokio::test]
async fn adr0011_d4_concurrent_interleaving_lock_order_proof() {
    // ADR 0011 Decision 4 + R10 P2-4: Controlled concurrent-interleaving deadlock proof across ALL
    // contending Control transactions (`heartbeat`, `sweeper`, `start`, `stop`, `snapshot`, `exec`,
    // `ssh-access`, `gc`, `promote`, `discard`, `fence-confirm`, `delete`, AND the
    // `mark-restored` Tier 0 lock!) synchronized with `tokio::sync::Barrier` -> ZERO 500 / `40P01` deadlocks!
    let c = TestCluster::start(0, 0).await;

    // Create 4 sandboxes so multiple concurrent writers contend on the same nodes, packs, and sandboxes!
    let mut sids = Vec::new();
    for i in 0..4 {
        let (st, body) = c
            .create_sandbox(serde_json::json!({"name": format!("lo-{i}"), "size": "small"}))
            .await;
        assert_eq!(st, 201);
        let id: Uuid = serde_json::from_value(body["id"].clone()).unwrap();
        sids.push(id);
    }
    assert_eq!(c.start_sandbox(sids[0], Some("node-1")).await.0, 200);
    assert_eq!(c.start_sandbox(sids[1], Some("node-2")).await.0, 200);

    // Seed 2 quarantined disks on node-1 for `sids[2]` and `sids[3]` so Promote & Discard contend too!
    let q_prom = Uuid::new_v4();
    let q_disc = Uuid::new_v4();
    c.heartbeat_custom(
        "node-1",
        400_000,
        vec![act_report(sids[0], 1, "Running", Some("/tmp/n1/s0.sock".into()))],
        vec![],
        vec![
            QuarantinedDiskReport {
                quarantine_id: q_prom,
                sandbox_id: sids[2],
                lv_name: "ortam_quar_prom".into(),
                size_bytes: 1024 * 1024 * 1024,
                restore_epoch: 1,
                source_epoch: 1,
                source_generation: 1,
                restore_point_id: None,
                base_version: TEST_BASE.into(),
            },
            QuarantinedDiskReport {
                quarantine_id: q_disc,
                sandbox_id: sids[3],
                lv_name: "ortam_quar_disc".into(),
                size_bytes: 1024 * 1024 * 1024,
                restore_epoch: 1,
                source_epoch: 1,
                source_generation: 1,
                restore_point_id: None,
                base_version: TEST_BASE.into(),
            },
        ],
        BTreeMap::new(),
        1,
        None,
        vec![],
    )
    .await;

    let ssh_pub = ortam_ssh::generate_ed25519_key()
        .unwrap()
        .public_key()
        .to_openssh()
        .unwrap();

    // The sweeper contends from here on, with its nodes reporting in every round. Started
    // only now, it cannot take the nodes away from the setup above on a slow host.
    let _sweeper = spawn_heartbeat_sweeper(c.control.clone(), 1);
    // Run 12 synchronized barrier rounds hammering ALL steady-state write paths simultaneously!
    for round in 0..12 {
        let barrier = Arc::new(tokio::sync::Barrier::new(9));
        let mut handles = Vec::new();

        // Task 1: node-1 heartbeat
        {
            let b = barrier.clone();
            let hb = c.internal("node-1", "/internal/v1/nodes/heartbeat");
            let s0 = sids[0];
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let r = hb
                    .json(&NodeHeartbeatReq {
                        ssh_host_pubkey: None,
                        total_vcpus: 16,
                        vm_slots: 60,
                        total_ram_mib: 62000,
                        total_disk_mib: 480000,
                        free_ram_mib: 50000,
                        free_disk_mib: 400000,
                        lane_mib: vec![0, 0],
                        wipe_debt_mib: 0,
                        wipe_eta_secs: 0,
                        wipe_fault: None,
                        foreign_disk_mib: 0,
                        storage_fault: None,
                        saves: Default::default(),
        lab_group: false,
                        activations: vec![act_report(s0, 1, "Running", Some("/tmp/n1/s0.sock".into()))],
                        cached_sandboxes: vec![],
                        quarantined_disks: vec![],
                        journal_ended_pairs: BTreeMap::new(),
                        observed_cluster_epoch: 1,
                        observed_barrier_token: None,
                        acked_revocation_ids: vec![],
                        bases: vec![],
                        local_disks_quarantined: false,
                        network_fault: None,
                        ssh_sessions_unknown: false,
                        space_stamp: fresh_stamp(1),
                    })
                    .send()
                    .await
                    .unwrap();
                let st = r.status().as_u16();
                assert_eq!(st, 200, "round {round} hb1: {}", r.text().await.unwrap_or_default());
            }));
        }

        // Task 2: node-2 heartbeat
        {
            let b = barrier.clone();
            let hb = c.internal("node-2", "/internal/v1/nodes/heartbeat");
            let s1 = sids[1];
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let r = hb
                    .json(&NodeHeartbeatReq {
                        ssh_host_pubkey: None,
                        total_vcpus: 16,
                        vm_slots: 60,
                        total_ram_mib: 62000,
                        total_disk_mib: 480000,
                        free_ram_mib: 50000,
                        free_disk_mib: 400000,
                        lane_mib: vec![0, 0],
                        wipe_debt_mib: 0,
                        wipe_eta_secs: 0,
                        wipe_fault: None,
                        foreign_disk_mib: 0,
                        storage_fault: None,
                        saves: Default::default(),
        lab_group: false,
                        activations: vec![act_report(s1, 1, "Running", Some("/tmp/n2/s1.sock".into()))],
                        cached_sandboxes: vec![],
                        quarantined_disks: vec![],
                        journal_ended_pairs: BTreeMap::new(),
                        observed_cluster_epoch: 1,
                        observed_barrier_token: None,
                        acked_revocation_ids: vec![],
                        bases: vec![],
                        local_disks_quarantined: false,
                        network_fault: None,
                        ssh_sessions_unknown: false,
                        space_stamp: fresh_stamp(1),
                    })
                    .send()
                    .await
                    .unwrap();
                let st = r.status().as_u16();
                assert_eq!(st, 200, "round {round} hb2: {}", r.text().await.unwrap_or_default());
            }));
        }

        // Task 3: Snapshot on sids[0]
        {
            let b = barrier.clone();
            let http = c.http.clone();
            let base = c.base_url.clone();
            let s0 = sids[0];
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let r = http
                    .post(format!("{base}/v1/sandboxes/{s0}/snapshots"))
                    .send()
                    .await
                    .unwrap();
                let st = r.status().as_u16();
                assert_ne!(st, 500, "round {round} snapshot returned 500: {}", r.text().await.unwrap_or_default());
            }));
        }

        // Task 4: Exec on sids[0]
        {
            let b = barrier.clone();
            let http = c.http.clone();
            let base = c.base_url.clone();
            let s0 = sids[0];
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let r = http
                    .post(format!("{base}/v1/sandboxes/{s0}/executions"))
                    .json(&serde_json::json!({ "argv": ["echo", "ok"] }))
                    .send()
                    .await
                    .unwrap();
                let st = r.status().as_u16();
                assert_ne!(st, 500, "round {round} exec returned 500: {}", r.text().await.unwrap_or_default());
            }));
        }

        // Task 5: SSH-access grant/revoke toggle on sids[0]
        {
            let b = barrier.clone();
            let http = c.http.clone();
            let base = c.base_url.clone();
            let s0 = sids[0];
            let pk = ssh_pub.clone();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let keys = if round % 2 == 0 {
                    serde_json::json!([{ "user_id": "u1", "public_key": pk }])
                } else {
                    serde_json::json!([])
                };
                let r = http
                    .put(format!("{base}/v1/sandboxes/{s0}/ssh-access"))
                    .json(&serde_json::json!({ "keys": keys }))
                    .send()
                    .await
                    .unwrap();
                let st = r.status().as_u16();
                assert_ne!(st, 500, "round {round} ssh-access returned 500: {}", r.text().await.unwrap_or_default());
            }));
        }

        // Task 6: GC run
        {
            let b = barrier.clone();
            let http = c.http.clone();
            let base = c.base_url.clone();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let r = http.post(format!("{base}/v1/gc/run")).send().await.unwrap();
                let st = r.status().as_u16();
                assert_ne!(st, 500, "round {round} gc returned 500: {}", r.text().await.unwrap_or_default());
            }));
        }

        // Task 7: Start / Stop contention on sids[2]
        {
            let b = barrier.clone();
            let http = c.http.clone();
            let base = c.base_url.clone();
            let s2 = sids[2];
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let url = if round % 2 == 0 {
                    format!("{base}/v1/sandboxes/{s2}/start")
                } else {
                    format!("{base}/v1/sandboxes/{s2}/stop")
                };
                let r = http.post(url).json(&serde_json::json!({})).send().await.unwrap();
                let st = r.status().as_u16();
                assert_ne!(st, 500, "round {round} start/stop s2 returned 500: {}", r.text().await.unwrap_or_default());
            }));
        }

        // Task 8: Promote / Discard contention on quarantined disks
        {
            let b = barrier.clone();
            let http = c.http.clone();
            let base = c.base_url.clone();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let r = if round == 0 {
                    http.post(format!("{base}/v1/quarantined-disks/{q_prom}/promote"))
                        .send()
                        .await
                        .unwrap()
                } else {
                    http.delete(format!("{base}/v1/quarantined-disks/{q_disc}"))
                        .send()
                        .await
                        .unwrap()
                };
                let st = r.status().as_u16();
                assert_ne!(st, 500, "round {round} promote/discard returned 500: {}", r.text().await.unwrap_or_default());
            }));
        }

        // Task 9: Create + Delete ephemeral sandbox (touches sandboxes, packs)
        {
            let b = barrier.clone();
            let http = c.http.clone();
            let base = c.base_url.clone();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let r = http
                    .post(format!("{base}/v1/sandboxes"))
                    .json(&serde_json::json!({ "name": format!("eph-{round}"), "size": "small" }))
                    .send()
                    .await
                    .unwrap();
                let st = r.status().as_u16();
                assert_ne!(st, 500, "round {round} create returned 500: {}", r.text().await.unwrap_or_default());
                if st == 201 {
                    let body: serde_json::Value = r.json().await.unwrap();
                    let eid = body["id"].as_str().unwrap();
                    let rd = http
                        .delete(format!("{base}/v1/sandboxes/{eid}"))
                        .send()
                        .await
                        .unwrap();
                    assert_ne!(rd.status().as_u16(), 500, "round {round} delete returned 500");
                }
            }));
        }

        for h in handles {
            h.await.unwrap();
        }
    }

    // Final Tier 0 Exclusive vs Shared contention check: run `mark_restored` concurrently with
    // `gc/run` and `fence-confirm`!
    let timeline = current_pg_timeline(&c.db).await.unwrap();
    let b2 = Arc::new(tokio::sync::Barrier::new(3));
    let (r_mark, r_gc, r_fc) = tokio::join!(
        {
            let b = b2.clone();
            let db = c.db.clone();
            async move {
                b.wait().await;
                mark_restored(&db, timeline, &[], None).await
            }
        },
        {
            let b = b2.clone();
            let http = c.http.clone();
            let base = c.base_url.clone();
            async move {
                b.wait().await;
                http.post(format!("{base}/v1/gc/run")).send().await.unwrap().status().as_u16()
            }
        },
        {
            let b = b2.clone();
            let http = c.http.clone();
            let base = c.base_url.clone();
            async move {
                b.wait().await;
                http.post(format!("{base}/v1/nodes/node-2/fence-confirm"))
                    .send()
                    .await
                    .unwrap()
                    .status()
                    .as_u16()
            }
        }
    );
    r_mark.expect("concurrent mark-restored must succeed with zero 40P01 deadlock!");
    assert_ne!(r_gc, 500, "concurrent GC vs mark-restored must not 500/deadlock!");
    assert_ne!(r_fc, 500, "concurrent fence-confirm vs mark-restored must not 500/deadlock!");
}

#[tokio::test]
async fn adr0011_r11_regression_physical_capacity() {
    let c = TestCluster::start(0, 0).await;

    // 1. Blind R11 P1-1 + Reg R11 P2-1: physical `free_disk_mib` occupied by base_lv / cached LVs
    //    MUST NOT be overcommitted across Running Sandboxes (live reservations are deducted from
    //    `free_disk_mib` so Start fails visibly with 507 even before the next heartbeat arrives).
    sqlx::query("UPDATE nodes SET free_disk_mib = $1 WHERE id = 'node-1'")
        .bind(room(&[MEDIUM_MIB]) + 14_040)
        .execute(&c.db)
        .await
        .unwrap();
    // Mark node-2 draining so placement only considers node-1.
    sqlx::query("UPDATE nodes SET status = 'draining' WHERE id = 'node-2'")
        .execute(&c.db)
        .await
        .unwrap();

    let (_, s1_json) = c
        .create_sandbox(serde_json::json!({ "name": "r11-cap-1", "size": "medium", "disk_gib": 40 }))
        .await;
    let s1_id: Uuid = serde_json::from_value(s1_json["id"].clone()).unwrap();
    let (_, s2_json) = c
        .create_sandbox(serde_json::json!({ "name": "r11-cap-2", "size": "medium", "disk_gib": 40 }))
        .await;
    let s2_id: Uuid = serde_json::from_value(s2_json["id"].clone()).unwrap();

    // The first 40 GiB disk fits: there is the room for one, and 14,040 MiB more.
    assert_eq!(c.start_sandbox(s1_id, Some("node-1")).await.0, 200);
    // The second does not: 14,040 MiB are not the room for another -> MUST fail 507!
    let (st_s2, body_s2) = c.start_sandbox(s2_id, Some("node-1")).await;
    assert_eq!(
        st_s2, 507,
        "Blind R11 P1-1: second medium Start must fail 507 when free_disk_mib - live_res < need, got {st_s2}: {body_s2}"
    );
    assert_eq!(c.stop_sandbox(s1_id).await.0, 200);
}

/// vCPU admission: the vCPUs of open activations on a node stay within `vcpus_per_thread`
/// (2.0 here) times its hardware threads, also when Starts race.
#[tokio::test]
async fn a_start_is_refused_above_the_vcpu_ratio_and_concurrent_starts_never_exceed_it() {
    let c = TestCluster::start(0, 0).await;
    // node-1 has 4 threads: at most 8 vCPUs. node-2 is out of the picture at first.
    sqlx::query("UPDATE nodes SET total_vcpus = 4 WHERE id = 'node-1'").execute(&c.db).await.unwrap();
    sqlx::query("UPDATE nodes SET status = 'draining' WHERE id = 'node-2'").execute(&c.db).await.unwrap();
    let mut ids = Vec::new();
    for i in 0..6 {
        let (_, json) = c.create_sandbox(serde_json::json!({ "name": format!("cpu-{i}"), "size": "small" })).await;
        ids.push(serde_json::from_value::<Uuid>(json["id"].clone()).unwrap());
    }
    // Six Starts of 2 vCPUs each at once: exactly four fit under 8.
    let answers = futures_util::future::join_all(ids.iter().map(|id| c.start_sandbox(*id, None))).await;
    let started = answers.iter().filter(|(status, _)| *status == 200).count();
    assert_eq!(started, 4, "{answers:?}");
    for (status, body) in answers.iter().filter(|(status, _)| *status != 200) {
        assert_eq!(*status, 503, "{body}");
        let error = body["error"].as_str().unwrap();
        assert!(error.starts_with("insufficient_cpu_capacity"), "{error}");
        assert!(error.contains("live_vcpus=8, need_vcpus=2") && error.contains("threads=4, vcpus_per_thread=2, vcpu_limit=8"), "{error}");
    }
    let reserved: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(reserved_vcpus), 0)::bigint FROM activations WHERE node_id = 'node-1' AND ended_at IS NULL",
    )
    .fetch_one(&c.db)
    .await
    .unwrap();
    assert_eq!(reserved, 8);

    let waiting: Vec<Uuid> = ids.iter().zip(&answers).filter(|(_, (status, _))| *status != 200).map(|(id, _)| *id).collect();
    // Naming the full node does not get around the limit.
    let (status, body) = c.start_sandbox(waiting[0], Some("node-1")).await;
    assert_eq!(status, 503, "{body}");
    assert!(body["error"].as_str().unwrap().starts_with("insufficient_cpu_capacity"), "{body}");
    // Placement goes to a node with CPU to spare, although node-1 has more memory free.
    sqlx::query("UPDATE nodes SET status = 'online', free_ram_mib = 20000 WHERE id = 'node-2'").execute(&c.db).await.unwrap();
    let (status, body) = c.start_sandbox(waiting[0], None).await;
    assert_eq!((status, body["node_id"].as_str()), (200, Some("node-2")), "{body}");
    // A Stop gives the vCPUs back.
    sqlx::query("UPDATE nodes SET status = 'draining' WHERE id = 'node-2'").execute(&c.db).await.unwrap();
    let running = ids.iter().find(|id| !waiting.contains(id)).unwrap();
    assert_eq!(c.stop_sandbox(*running).await.0, 200);
    assert_eq!(c.start_sandbox(waiting[1], None).await.0, 200);
}

/// Disk admission: the disks of a node's Sandboxes need room for themselves and their snapshots
/// (`ortam_proto::pool_space_needed_mib`), and concurrent Starts never take a node over it.
#[tokio::test]
async fn a_start_needs_room_for_the_disk_and_its_snapshots_and_concurrent_starts_never_exceed_it() {
    let c = TestCluster::start(0, 0).await;
    // node-1 has room for two `small` disks and 4 GiB more, which is not the room for a third.
    let (two, three) = (room(&[SMALL_MIB; 2]), room(&[SMALL_MIB; 3]));
    assert!(two + 4096 < three);
    let set_free = |mib: i64| sqlx::query("UPDATE nodes SET free_disk_mib = $1 WHERE id = 'node-1'").bind(mib).execute(&c.db);
    set_free(two + 4096).await.unwrap();
    sqlx::query("UPDATE nodes SET status = 'draining' WHERE id = 'node-2'").execute(&c.db).await.unwrap();
    let mut ids = Vec::new();
    for i in 0..4 {
        let (_, json) = c.create_sandbox(serde_json::json!({ "name": format!("disk-{i}"), "size": "small" })).await;
        ids.push(serde_json::from_value::<Uuid>(json["id"].clone()).unwrap());
    }
    let answers = futures_util::future::join_all(ids.iter().map(|id| c.start_sandbox(*id, None))).await;
    assert_eq!(answers.iter().filter(|(status, _)| *status == 200).count(), 2, "{answers:?}");
    for (status, body) in answers.iter().filter(|(status, _)| *status != 200) {
        assert_eq!(*status, 507, "{body}");
        let error = body["error"].as_str().unwrap();
        assert!(
            error.starts_with("insufficient_disk_capacity")
                && error.contains("live_reserved=40960 MiB")
                && error.contains("need=20480 MiB")
                && error.contains(&format!("needs_free={three} MiB")),
            "{error}"
        );
    }
    let reserved: Vec<i64> =
        sqlx::query_scalar("SELECT reserved_disk_mib FROM activations WHERE node_id = 'node-1' AND ended_at IS NULL").fetch_all(&c.db).await.unwrap();
    assert_eq!(reserved, [20480, 20480]);
    // One MiB short of what three need is not a third disk; all of it is.
    let waiting = ids.iter().zip(&answers).find(|(_, (status, _))| *status != 200).map(|(id, _)| *id).unwrap();
    set_free(three - 1).await.unwrap();
    assert_eq!(c.start_sandbox(waiting, None).await.0, 507);
    set_free(three).await.unwrap();
    assert_eq!(c.start_sandbox(waiting, None).await.0, 200);
    // A larger disk beside them makes every capture's share larger too.
    let (_, medium) = c.create_sandbox(serde_json::json!({ "name": "disk-medium", "disk_gib": 40 })).await;
    let medium = serde_json::from_value::<Uuid>(medium["id"].clone()).unwrap();
    let with_medium = room(&[SMALL_MIB, SMALL_MIB, SMALL_MIB, MEDIUM_MIB]);
    set_free(with_medium - 1).await.unwrap();
    assert_eq!(c.start_sandbox(medium, None).await.0, 507);
    set_free(with_medium).await.unwrap();
    assert_eq!(c.start_sandbox(medium, None).await.0, 200);
    // And a small one beside the larger one counts captures of the larger.
    let last = ids.iter().zip(&answers).filter(|(_, (status, _))| *status != 200).map(|(id, _)| *id).nth(1).unwrap();
    let with_all = room(&[SMALL_MIB, SMALL_MIB, SMALL_MIB, MEDIUM_MIB, SMALL_MIB]);
    set_free(with_all - 1).await.unwrap();
    assert_eq!(c.start_sandbox(last, None).await.0, 507);
    set_free(with_all).await.unwrap();
    assert_eq!(c.start_sandbox(last, None).await.0, 200);
}

/// VM slot admission: a node runs at most the VMs it reports slots for, isolated ones
/// included, also when Starts race. CPU and memory would allow many more here.
#[tokio::test]
async fn a_start_is_refused_when_the_node_has_no_vm_slot_left_and_concurrent_starts_never_exceed_it() {
    let c = TestCluster::start(0, 0).await;
    // node-1 reports 3 slots. node-2 is out of the picture at first.
    let beat = c
        .internal("node-1", "/internal/v1/nodes/heartbeat")
        .json(&NodeHeartbeatReq { vm_slots: 3, ..empty_heartbeat(1, None) })
        .send()
        .await
        .unwrap();
    assert_eq!(beat.status(), 200);
    let stored: i32 = sqlx::query_scalar("SELECT vm_slots FROM nodes WHERE id = 'node-1'").fetch_one(&c.db).await.unwrap();
    assert_eq!(stored, 3);
    sqlx::query("UPDATE nodes SET status = 'draining' WHERE id = 'node-2'").execute(&c.db).await.unwrap();

    let (_, isolated) = c.create_sandbox(serde_json::json!({ "name": "slot-isolated", "size": "small", "isolated": true })).await;
    let isolated: Uuid = serde_json::from_value(isolated["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(isolated, None).await.0, 200);
    let mut ids = Vec::new();
    for i in 0..4 {
        let (_, json) = c.create_sandbox(serde_json::json!({ "name": format!("slot-{i}"), "size": "small" })).await;
        ids.push(serde_json::from_value::<Uuid>(json["id"].clone()).unwrap());
    }
    // Four Starts at once with two slots left: exactly two start.
    let answers = futures_util::future::join_all(ids.iter().map(|id| c.start_sandbox(*id, None))).await;
    let started = answers.iter().filter(|(status, _)| *status == 200).count();
    assert_eq!(started, 2, "{answers:?}");
    for (status, body) in answers.iter().filter(|(status, _)| *status != 200) {
        assert_eq!(*status, 503, "{body}");
        let error = body["error"].as_str().unwrap();
        assert!(error.starts_with("insufficient_vm_slots"), "{error}");
        assert!(error.contains("vm_slots=3, live_vms=3"), "{error}");
    }
    let open: i64 = sqlx::query_scalar("SELECT count(*) FROM activations WHERE node_id = 'node-1' AND ended_at IS NULL")
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert_eq!(open, 3);

    let waiting: Vec<Uuid> = ids.iter().zip(&answers).filter(|(_, (status, _))| *status != 200).map(|(id, _)| *id).collect();
    // Naming the full node does not get around the limit.
    let (status, body) = c.start_sandbox(waiting[0], Some("node-1")).await;
    assert_eq!(status, 503, "{body}");
    assert!(body["error"].as_str().unwrap().starts_with("insufficient_vm_slots"), "{body}");
    // A full node short of disk too is refused for its slots, and nothing is evicted there.
    sqlx::query("UPDATE nodes SET free_disk_mib = 1000 WHERE id = 'node-1'").execute(&c.db).await.unwrap();
    let (status, body) = c.start_sandbox(waiting[0], None).await;
    assert_eq!(status, 503, "{body}");
    assert!(body["error"].as_str().unwrap().starts_with("insufficient_vm_slots"), "{body}");
    assert!(c.n1.evict_reqs.lock().unwrap().is_empty());
    sqlx::query("UPDATE nodes SET free_disk_mib = 400000 WHERE id = 'node-1'").execute(&c.db).await.unwrap();
    // A node out of vCPUs and slots at once is refused for its vCPUs, named or not.
    sqlx::query("UPDATE nodes SET total_vcpus = 3 WHERE id = 'node-1'").execute(&c.db).await.unwrap();
    for preferred in [Some("node-1"), None] {
        let (status, body) = c.start_sandbox(waiting[0], preferred).await;
        let error = body["error"].as_str().unwrap();
        assert_eq!(status, 503, "{body}");
        assert!(error.starts_with("insufficient_cpu_capacity") && error.contains("live_vcpus=6"), "{error}");
    }
    sqlx::query("UPDATE nodes SET total_vcpus = 16 WHERE id = 'node-1'").execute(&c.db).await.unwrap();
    // Refused for the disk the other node lacks, node-1 is named with what it lacks: the slots.
    sqlx::query("UPDATE nodes SET status = 'online', free_ram_mib = 20000, free_disk_mib = 1000 WHERE id = 'node-2'").execute(&c.db).await.unwrap();
    let (status, body) = c.start_sandbox(waiting[0], None).await;
    let error = body["error"].as_str().unwrap();
    assert_eq!(status, 507, "{body}");
    assert!(error.contains("node 'node-1' (vm_slots=3, live_vms=3)") && error.contains("node 'node-2' (total="), "{error}");
    sqlx::query("UPDATE nodes SET free_disk_mib = 400000 WHERE id = 'node-2'").execute(&c.db).await.unwrap();
    // Placement goes to a node with a slot to spare, although node-1 has more memory free.
    sqlx::query("UPDATE nodes SET status = 'online', free_ram_mib = 20000 WHERE id = 'node-2'").execute(&c.db).await.unwrap();
    let (status, body) = c.start_sandbox(waiting[0], None).await;
    assert_eq!((status, body["node_id"].as_str()), (200, Some("node-2")), "{body}");
    // A Stop gives the slot back once it is done, not while the VM is still stopping.
    sqlx::query("UPDATE nodes SET status = 'draining' WHERE id = 'node-2'").execute(&c.db).await.unwrap();
    let node_hold = Arc::new(tokio::sync::Semaphore::new(0));
    c.n1.behavior.lock().unwrap().stop_hold = Some(node_hold.clone());
    let stopping = tokio::spawn(c.http.post(c.url(&format!("/v1/sandboxes/{isolated}/stop"))).send());
    wait_for("the Stop to be admitted", || async { c.get_sandbox(isolated).await["state"] == "Stopping" }).await;
    let (status, body) = c.start_sandbox(waiting[1], None).await;
    assert_eq!(status, 503, "{body}");
    assert!(body["error"].as_str().unwrap().starts_with("insufficient_vm_slots"), "{body}");
    node_hold.add_permits(1);
    assert_eq!(stopping.await.unwrap().unwrap().status(), 200);
    c.n1.behavior.lock().unwrap().stop_hold = None;
    let (status, body) = c.start_sandbox(waiting[1], None).await;
    assert_eq!((status, body["node_id"].as_str()), (200, Some("node-1")), "{body}");

    // A node that has no free slot although Control counts one (a VM it is still stopping
    // after a Delete) refuses the Start before any disk work: 503, and the Sandbox stays Stopped.
    assert_eq!(c.stop_sandbox(waiting[1]).await.0, 200);
    c.n1.behavior.lock().unwrap().start_no_vm_slot = true;
    let (status, body) = c.start_sandbox(waiting[1], Some("node-1")).await;
    assert_eq!(status, 503, "{body}");
    assert!(body["error"].as_str().unwrap().starts_with("insufficient_vm_slots: node 'node-1' refused the Start"), "{body}");
    assert_eq!(c.get_sandbox(waiting[1]).await["state"], "Stopped");
    let open: i64 = sqlx::query_scalar("SELECT count(*) FROM activations WHERE sandbox_id = $1 AND ended_at IS NULL")
        .bind(waiting[1])
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert_eq!(open, 0);
}

/// A deleted Sandbox's VM keeps its vCPUs, memory and slot until its server confirms it is
/// gone: Delete ends the activation at once, but the VM stops on the server after.
#[tokio::test]
async fn a_deleted_vm_counts_until_its_server_confirms_it_is_gone() {
    for (slots, vcpus, code, numbers) in [
        (2, 16, "insufficient_vm_slots", "vm_slots=2, live_vms=2"),
        (60, 2, "insufficient_cpu_capacity", "live_vcpus=4, need_vcpus=2"),
    ] {
        let c = TestCluster::start(0, 0).await;
        sqlx::query("UPDATE nodes SET status = 'draining' WHERE id = 'node-2'").execute(&c.db).await.unwrap();
        let mut ids = Vec::new();
        for name in ["gone", "kept", "next"] {
            let (_, json) = c.create_sandbox(serde_json::json!({ "name": format!("{name}-{slots}"), "size": "small" })).await;
            ids.push(serde_json::from_value::<Uuid>(json["id"].clone()).unwrap());
        }
        let [gone, kept, next] = ids[..] else { unreachable!() };
        let limits = format!("UPDATE nodes SET vm_slots = {slots}, total_vcpus = {vcpus} WHERE id = 'node-1'");
        sqlx::query(&limits).execute(&c.db).await.unwrap();
        assert_eq!(c.start_sandbox(gone, None).await.0, 200);
        let (status, started) = c.start_sandbox(kept, None).await;
        assert_eq!(status, 200, "{started}");
        let kept_running = act_report(kept, started["generation"].as_i64().unwrap(), "Running", None);
        c.n1.behavior.lock().unwrap().delete_http_500 = true;
        let (status, deleted) = send(c.http.delete(c.url(&format!("/v1/sandboxes/{gone}")))).await;
        assert_eq!((status, deleted["node_cleanup_confirmed"].as_bool()), (200, Some(false)), "{deleted}");
        let (status, body) = c.start_sandbox(next, None).await;
        assert_eq!(status, 503, "{body}");
        let error = body["error"].as_str().unwrap();
        assert!(error.starts_with(code) && error.contains(numbers), "{error}");
        // The server confirms after its next heartbeat; from then on the VM counts no more.
        c.n1.behavior.lock().unwrap().delete_http_500 = false;
        wait_for("the cleanup to be confirmed", || async {
            c.heartbeat("node-1", vec![kept_running.clone()], vec![]).await;
            c.count(&format!("SELECT count(*) FROM sandboxes WHERE id = '{gone}' AND deleted_confirmed_at IS NOT NULL")).await == 1
        })
        .await;
        assert_eq!(c.get_sandbox(kept).await["state"], "Running");
        sqlx::query(&limits).execute(&c.db).await.unwrap();
        assert_eq!(c.start_sandbox(next, None).await.0, 200);
    }
}

/// A deleted VM counts for vCPUs, memory and slots, not for the pool: what its disk and its base
/// image still hold there is missing from what the server reports as free.
#[tokio::test]
async fn a_deleted_vm_reserves_nothing_of_the_pool() {
    let c = TestCluster::start(0, 0).await;
    sqlx::query("UPDATE nodes SET status = 'draining' WHERE id = 'node-2'").execute(&c.db).await.unwrap();
    let mut ids = Vec::new();
    for name in ["gone", "next"] {
        let (_, json) = c.create_sandbox(serde_json::json!({ "name": name, "size": "small" })).await;
        ids.push(serde_json::from_value::<Uuid>(json["id"].clone()).unwrap());
    }
    let [gone, next] = ids[..] else { unreachable!() };
    assert_eq!(c.start_sandbox(gone, None).await.0, 200);
    c.n1.behavior.lock().unwrap().delete_http_500 = true;
    let (status, deleted) = send(c.http.delete(c.url(&format!("/v1/sandboxes/{gone}")))).await;
    assert_eq!((status, deleted["node_cleanup_confirmed"].as_bool()), (200, Some(false)), "{deleted}");
    // Deleted while its Start downloaded a base image larger than the pool has room for.
    sqlx::query("UPDATE activations SET phase = 'Starting', reserved_base_mib = 1 << 30 WHERE sandbox_id = $1")
        .bind(gone)
        .execute(&c.db)
        .await
        .unwrap();
    let (status, body) = c.start_sandbox(next, None).await;
    assert_eq!(status, 200, "{body}");
}

/// Memory is admitted by what the server lets each VM use (its unit's `MemoryMax`), not by the
/// guest's RAM alone.
#[tokio::test]
async fn memory_is_admitted_by_each_vms_ceiling_on_its_server() {
    let c = TestCluster::start(0, 0).await;
    sqlx::query("UPDATE nodes SET status = 'draining' WHERE id = 'node-2'").execute(&c.db).await.unwrap();
    // 16384 MiB less the 4096 MiB host reserve: room for six 2048 MiB guests, but five ceilings.
    sqlx::query("UPDATE nodes SET total_ram_mib = 16384, free_ram_mib = 16384 WHERE id = 'node-1'").execute(&c.db).await.unwrap();
    let ceiling = ortam_proto::sizing::vm_memory_max_mib(2048) as i64;
    assert_eq!(ceiling, 2208);
    let mut answers = Vec::new();
    for i in 0..6 {
        let (_, json) = c.create_sandbox(serde_json::json!({ "name": format!("mem-{i}"), "size": "small" })).await;
        let id = serde_json::from_value::<Uuid>(json["id"].clone()).unwrap();
        answers.push(c.start_sandbox(id, None).await);
    }
    assert!(answers[..5].iter().all(|(status, _)| *status == 200), "{answers:?}");
    let (status, body) = &answers[5];
    assert_eq!(*status, 503, "{body}");
    let error = body["error"].as_str().unwrap();
    assert!(error.contains(&format!("live_ram_reserved={} MiB", 5 * ceiling)) && error.contains(&format!("need_ram={ceiling} MiB")), "{error}");
    let reserved: Vec<i64> = sqlx::query_scalar("SELECT reserved_ram_mib FROM activations WHERE ended_at IS NULL")
        .fetch_all(&c.db)
        .await
        .unwrap();
    assert_eq!(reserved, [ceiling; 5]);
}

#[tokio::test]
async fn adr0011_r12_regressions_ram_reserve_and_local_ahead_capacity() {
    let c = TestCluster::start(0, 0).await;

    // --- 1. Blind R12 P1-4: Strict 1.0x atomic RAM reservation + max(4 GiB, 10% RAM) host reserve ---
    sqlx::query("UPDATE nodes SET total_ram_mib = 16384, free_ram_mib = 14000 WHERE id = 'node-1'")
        .execute(&c.db)
        .await
        .unwrap();
    sqlx::query("UPDATE nodes SET status = 'draining' WHERE id = 'node-2'")
        .execute(&c.db)
        .await
        .unwrap();
    let (_, r1_json) = c
        .create_sandbox(serde_json::json!({ "name": "r12-ram-1", "size": "large", "disk_gib": 50 }))
        .await;
    let r1_id: Uuid = serde_json::from_value(r1_json["id"].clone()).unwrap();
    let (_, r2_json) = c
        .create_sandbox(serde_json::json!({ "name": "r12-ram-2", "size": "large" }))
        .await;
    let r2_id: Uuid = serde_json::from_value(r2_json["id"].clone()).unwrap();
    // First large (8192 MiB) fits inside 16384 - 4096 = 12288 MiB!
    assert_eq!(c.start_sandbox(r1_id, Some("node-1")).await.0, 200);
    // Second large (8192 MiB) exceeds 12288 MiB even though free_ram_mib is still 14000 -> MUST 503!
    let (st_r2, body_r2) = c.start_sandbox(r2_id, Some("node-1")).await;
    assert_eq!(
        st_r2, 503,
        "Blind R12 P1-4: second large Start must fail 503 under 1.0x RAM + 4 GiB reserve, got {st_r2}: {body_r2}"
    );
    assert_eq!(c.stop_sandbox(r1_id).await.0, 200);

    // --- 2. Blind R12 P1-3: `must_use_local_cache = true` MUST NOT bypass physical `free_disk_mib` ---
    sqlx::query(
        "UPDATE nodes SET total_ram_mib = 62000, free_ram_mib = 50000, free_disk_mib = $1 WHERE id = 'node-1'",
    )
    .bind(room(&[MEDIUM_MIB]) + 10_240)
    .execute(&c.db)
    .await
    .unwrap();
    // Simulate r1_id (`large`, 50 GiB = 51200 MiB) having an un-uploaded dirty local thin LV on node-1.
    sqlx::query("UPDATE sandboxes SET local_ahead_of_s3 = true, node_id = 'node-1' WHERE id = $1")
        .bind(r1_id)
        .execute(&c.db)
        .await
        .unwrap();
    let (_, m1_json) = c
        .create_sandbox(serde_json::json!({ "name": "r12-med-1", "size": "medium", "disk_gib": 40 }))
        .await;
    let m1_id: Uuid = serde_json::from_value(m1_json["id"].clone()).unwrap();
    // Start medium (40960 MiB) -> succeeds: there is the room for it and 10,240 MiB more.
    assert_eq!(c.start_sandbox(m1_id, Some("node-1")).await.0, 200);
    // Starting the `local_ahead_of_s3` large (51200 MiB) beside it needs far more -> MUST 507!
    let (st_dirty, body_dirty) = c.start_sandbox(r1_id, Some("node-1")).await;
    assert_eq!(
        st_dirty, 507,
        "Blind R12 P1-3: local_ahead_of_s3 Start must NOT bypass physical free_disk_mib check, got {st_dirty}: {body_dirty}"
    );
    assert_eq!(c.stop_sandbox(m1_id).await.0, 200);
}

#[tokio::test]
async fn adr0011_r13_regressions_quarantine_spoofing_and_repeat_restore_clears_inventory() {
    let c = TestCluster::start(0, 0).await;

    let (_, sbx_a) = c
        .create_sandbox(serde_json::json!({"name": "r13-a", "size": "small"}))
        .await;
    let id_a: Uuid = serde_json::from_value(sbx_a["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(id_a, Some("node-1")).await.0, 200);
    assert_eq!(c.stop_sandbox(id_a).await.0, 200);

    let rep2 = c.mark_restored().await;
    assert!(rep2.cluster_epoch > 1);

    // --- Blind R13 P2-4: Cross-node quarantine_id spoofing cannot touch node-1's row ---
    let q_n1 = Uuid::new_v4();
    for (nid, lv_name, size_bytes) in [
        ("node-1", "n1_quar_r13", 20 * 1024 * 1024 * 1024),
        // Node-2 falsely reports `q_n1` (belonging to node-1) -> MUST be ignored!
        ("node-2", "spoofed", 1024),
    ] {
        c.heartbeat_custom(
            nid,
            400_000,
            vec![],
            vec![],
            vec![QuarantinedDiskReport {
                quarantine_id: q_n1,
                sandbox_id: id_a,
                lv_name: lv_name.into(),
                size_bytes,
                restore_epoch: rep2.cluster_epoch,
                source_epoch: 1,
                source_generation: 1,
                restore_point_id: None,
                base_version: TEST_BASE.into(),
            }],
            BTreeMap::new(),
            rep2.cluster_epoch,
            Some(rep2.barrier_token),
            vec![],
        )
        .await;
    }
    let (q_owner, q_status, q_lv): (String, String, String) =
        sqlx::query_as("SELECT node_id, status, lv_name FROM quarantined_disks WHERE id = $1")
            .bind(q_n1)
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert_eq!(q_owner, "node-1");
    assert_eq!(q_status, "quarantined");
    assert_eq!(q_lv, "n1_quar_r13");

    // Start & Stop `id_a` in Epoch 2 -> commits `rp_ep2`!
    assert_eq!(c.recover_sandbox(id_a, Some("node-1")).await.0, 200);
    let (st_stop, stop_body) = c.stop_sandbox(id_a).await;
    assert_eq!(st_stop, 200);
    let rp_ep2: Uuid = serde_json::from_value(stop_body["restore_point_id"].clone()).unwrap();

    // --- Blind R13 P2-3: a second restore clears the stale quarantine inventory (nodes report
    // their authoritative inventory again) and keeps the Epoch-2 restore point ---
    let rep3 = c.mark_restored().await;
    assert!(rep3.cluster_epoch > rep2.cluster_epoch);
    let quar_left: i64 = sqlx::query_scalar("SELECT count(*) FROM quarantined_disks")
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert_eq!(
        quar_left, 0,
        "Blind R13 P2-3: mark-restored MUST clear stale quarantined_disks rows!"
    );
    let (a_state, a_rp): (String, Option<Uuid>) =
        sqlx::query_as("SELECT state, restore_point_id FROM sandboxes WHERE id = $1")
            .bind(id_a)
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert_eq!(a_state, "Lost");
    assert_eq!(a_rp, Some(rp_ep2));
}

// ---------------------------------------------------------------------------------------------
// Periodic autosave (ADR 0013)
// ---------------------------------------------------------------------------------------------

async fn wait_for<F, Fut>(what: &str, cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    wait_at_most(Duration::from_secs(15), what, cond).await
}

async fn wait_at_most<F, Fut>(limit: Duration, what: &str, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = std::time::Instant::now() + limit;
    while !cond().await {
        assert!(std::time::Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn json_uuid(v: &serde_json::Value) -> Uuid {
    serde_json::from_value(v.clone()).unwrap_or_else(|_| panic!("expected a UUID, got {v}"))
}

fn json_time(v: &serde_json::Value) -> DateTime<Utc> {
    serde_json::from_value(v.clone()).unwrap_or_else(|_| panic!("expected a timestamp, got {v}"))
}

impl TestCluster {
    async fn running_sandbox(&self, name: &str, node: &str) -> Uuid {
        let (_, sbx) = self
            .create_sandbox(serde_json::json!({"name": name, "size": "small"}))
            .await;
        let id = json_uuid(&sbx["id"]);
        let started = self.start_sandbox(id, Some(node)).await; assert_eq!(started.0, 200, "{}", started.1);
        id
    }

    fn spawn_autosave(&self, id: Uuid) -> tokio::task::JoinHandle<&'static str> {
        let st = self.control.clone();
        tokio::spawn(async move { autosave_sandbox(&st, id).await })
    }

    /// Starts an autosave that stays in flight on node-1 for `ms`.
    async fn inflight_autosave(&self, id: Uuid, ms: u64) -> tokio::task::JoinHandle<&'static str> {
        let finishes = {
            let mut behavior = self.n1.behavior.lock().unwrap();
            behavior.snapshot_one_shot_delay_ms = Some(ms);
            behavior.autosave_finishes_despite_cancel
        };
        let uploads = self.n1.early_uploads.load(Ordering::SeqCst);
        let task = self.spawn_autosave(id);
        wait_for("the autosave to reach the node", || async {
            self.n1.autosaves_active.lock().unwrap().contains_key(&id)
                && (!finishes || self.n1.early_uploads.load(Ordering::SeqCst) > uploads)
        })
        .await;
        task
    }

    /// `node_id` has stopped reporting, and Control has noticed: it is unreachable.
    async fn time_out(&self, node_id: &str) {
        sqlx::query("UPDATE nodes SET last_heartbeat_at = now() - interval '1 hour' WHERE id = $1")
            .bind(node_id)
            .execute(&self.db)
            .await
            .unwrap();
        // The other nodes report only when the test makes them: they count as silent much later.
        let sweeper = spawn_heartbeat_sweeper(self.control.clone(), 600);
        wait_for("the sweeper to time out the node", || async {
            let status: String =
                sqlx::query_scalar("SELECT status FROM nodes WHERE id = $1").bind(node_id).fetch_one(&self.db).await.unwrap();
            status == "unreachable"
        })
        .await;
        sweeper.abort();
    }

    async fn count(&self, sql: &str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(&self.db).await.unwrap()
    }

    /// Asserts no save left anything behind: no in-flight pin and no allocation still open for upload.
    async fn assert_no_open_saves(&self) {
        assert_eq!(
            self.count("SELECT count(*) FROM pack_references WHERE owner_kind = 'snapshot_inflight'")
                .await,
            0,
            "in-flight pins left behind"
        );
        assert_eq!(
            self.count("SELECT count(*) FROM packs WHERE committed_at IS NULL AND retired_at IS NULL")
                .await,
            0,
            "pack allocation left open"
        );
        assert_eq!(
            self.count(
                "SELECT count(*) FROM allocated_manifests WHERE committed_at IS NULL AND retired_at IS NULL"
            )
            .await,
            0,
            "manifest allocation left open"
        );
    }

    async fn sandbox_packs(&self, id: Uuid) -> BTreeSet<Uuid> {
        sqlx::query_scalar::<_, Uuid>(
            "SELECT pack_id FROM pack_references WHERE owner_kind = 'sandbox' AND owner_id = $1",
        )
        .bind(id)
        .fetch_all(&self.db)
        .await
        .unwrap()
        .into_iter()
        .collect()
    }

    /// The autosave request the node received last, and whether Control committed it.
    async fn last_autosave_req_and_committed(&self) -> (NodeSnapshotReq, bool) {
        let req = self.n1.autosave_reqs().pop().expect("an autosave reached node-1");
        let committed: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM restore_points WHERE id = $1)
                 OR EXISTS(SELECT 1 FROM packs WHERE id = $2 AND committed_at IS NOT NULL)",
        )
        .bind(req.target_restore_point_id)
        .bind(req.target_pack_id)
        .fetch_one(&self.db)
        .await
        .unwrap();
        (req, committed)
    }
}

#[tokio::test]
async fn delete_says_whether_the_server_confirmed_the_cleanup_and_heartbeats_finish_it() {
    let c = TestCluster::start(0, 0).await;
    let delete = |id: Uuid| send(c.http.delete(c.url(&format!("/v1/sandboxes/{id}"))));
    let deleted = |id: Uuid, confirmed: bool| {
        serde_json::json!({"id": id, "state": "Deleted", "durable_off_server": null, "node_cleanup_confirmed": confirmed})
    };

    // The server stops the VM and removes the disk: the answer says so, and nothing else.
    let quick = c.running_sandbox("quick", "node-1").await;
    assert_eq!(delete(quick).await, (200, deleted(quick, true)));
    // A Sandbox that never ran has nothing on any server.
    let (_, never) = c.create_sandbox(serde_json::json!({"name": "never", "size": "small"})).await;
    let never = json_uuid(&never["id"]);
    assert_eq!(delete(never).await, (200, deleted(never, true)));

    // The server fails the request. The Sandbox is deleted in Control all the same, and the
    // answer says that the server has not confirmed: its VM may still be running there.
    let slow = c.running_sandbox("slow", "node-1").await;
    let generation = c.get_sandbox(slow).await["authoritative_generation"].as_i64().unwrap();
    c.n1.behavior.lock().unwrap().delete_http_500 = true;
    let (status, body) = delete(slow).await;
    let pending = |body: &serde_json::Value| {
        let detail = body["host_detail"].as_str().unwrap_or_default().to_owned();
        let mut rest = body.clone();
        rest.as_object_mut().unwrap().remove("host_detail");
        assert_eq!(rest, deleted(slow, false), "{body}");
        detail
    };
    assert_eq!(status, 200);
    let detail = pending(&body);
    assert!(detail.contains("node 'node-1' did not confirm") && detail.contains("after each of its heartbeats"), "{detail}");
    assert_eq!(c.get_sandbox(slow).await["state"], "Deleted");
    let (status, refused) = c.start_sandbox(slow, None).await;
    assert_eq!(status, 409, "{refused}");
    // An organization key is told the same, without the server's name.
    let (_, key) = send(c.http.post(c.url("/v1/api-keys")).json(&serde_json::json!({"name": "org"}))).await;
    let org = client_with_key(key["key"].as_str().unwrap());
    assert_eq!(send(org.delete(c.url(&format!("/v1/sandboxes/{slow}")))).await, (200, deleted(slow, false)));

    // Asking again does not confirm anything by itself.
    let (_, again) = delete(slow).await;
    assert!(pending(&again).contains("node 'node-1' has not confirmed"), "{again}");
    // The server's next heartbeat still shows the VM: it is answered with the order to stop
    // it and remove the disk, unwritten or not.
    let hb = c.heartbeat("node-1", vec![act_report(slow, generation, "Running", None)], vec![]).await;
    let order = hb.delete_sandboxes.iter().find(|cmd| cmd.sandbox_id == slow).expect("the cleanup is ordered again");
    assert!(order.purge_dirty && !order.stop_vm_only && !order.quarantine, "{order:?}");
    // Reports that do not show the Sandbox confirm nothing, however many: one may have been
    // put together before the Sandbox started there. After each heartbeat Control asks the
    // server again, and the server still fails that request.
    for _ in 0..3 {
        c.heartbeat("node-1", vec![], vec![]).await;
    }
    wait_for("Control to have asked the server again", || async { c.n1.delete_calls.load(Ordering::SeqCst) >= 2 }).await;
    wait_for("that request to have ended", || async { c.control.cleanup_asked.lock().unwrap().is_empty() }).await;
    pending(&delete(slow).await.1);
    // The server answers again: the request after its next heartbeat is the confirmation.
    c.n1.behavior.lock().unwrap().delete_http_500 = false;
    c.heartbeat("node-1", vec![], vec![]).await;
    wait_for("the server's answer to confirm the cleanup", || async { delete(slow).await.1 == deleted(slow, true) }).await;
    let asked = c.n1.delete_calls.load(Ordering::SeqCst);
    c.heartbeat("node-1", vec![], vec![]).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(c.n1.delete_calls.load(Ordering::SeqCst), asked, "a confirmed cleanup is not asked for again");

    // A server that answers but could not remove the disk has not confirmed either.
    let stuck = c.running_sandbox("stuck", "node-1").await;
    c.n1.behavior.lock().unwrap().delete_keeps_disk = true;
    let (_, body) = delete(stuck).await;
    c.n1.behavior.lock().unwrap().delete_keeps_disk = false;
    assert_eq!(body["node_cleanup_confirmed"], false, "{body}");
    assert!(body["host_detail"].as_str().unwrap().contains("vm_stopped=true, disk_removed=false"), "{body}");
    c.heartbeat("node-1", vec![], vec![]).await;
    wait_for("the cleanup that was pending to be confirmed", || async { delete(stuck).await.1 == deleted(stuck, true) }).await;

    // Many cleanups pending on a server that answers slowly: Control asks for one Sandbox
    // once at a time, and for eight Sandboxes at a time, however often the server reports.
    let mut many = Vec::new();
    for n in 0..10 {
        many.push(c.running_sandbox(&format!("many-{n}"), "node-1").await);
    }
    c.n1.behavior.lock().unwrap().delete_http_500 = true;
    for id in &many {
        assert_eq!(delete(*id).await.1["node_cleanup_confirmed"], false);
    }
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    {
        let mut behavior = c.n1.behavior.lock().unwrap();
        (behavior.delete_http_500, behavior.delete_hold) = (false, Some(hold.clone()));
    }
    let before = c.n1.delete_calls.load(Ordering::SeqCst);
    for _ in 0..3 {
        c.heartbeat("node-1", vec![], vec![]).await;
    }
    wait_for("eight requests to reach the server", || async { c.n1.delete_calls.load(Ordering::SeqCst) == before + 8 }).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(c.n1.delete_calls.load(Ordering::SeqCst), before + 8);
    // The server answers them; the rest follow with its next heartbeats.
    hold.add_permits(100);
    wait_for("every cleanup to be confirmed", || async {
        c.heartbeat("node-1", vec![], vec![]).await;
        c.count("SELECT count(*) FROM sandboxes WHERE state = 'Deleted' AND node_id IS NOT NULL AND deleted_confirmed_at IS NULL").await == 0
    })
    .await;
}

#[tokio::test]
async fn a_stopped_sandbox_with_a_current_save_starts_elsewhere_while_its_last_server_is_unreachable() {
    let c = TestCluster::start(0, 0).await;
    let unreachable = |on: bool| {
        let status = if on { "unreachable" } else { "online" };
        sqlx::query("UPDATE nodes SET status = $1 WHERE id = 'node-1'").bind(status).execute(&c.db)
    };
    let refused = |(status, body): (u16, serde_json::Value), what: &str| {
        assert_eq!(status, 409, "{what}: {body}");
        assert!(body["error"].as_str().unwrap().contains("the Sandbox's server is unreachable"), "{what}: {body}");
    };

    // Stopped on node-1 with its Final save in storage: the copy on node-1 is not needed.
    let saved = c.running_sandbox("saved", "node-1").await;
    let (status, stopped) = c.stop_sandbox(saved).await;
    assert_eq!((status, &stopped["final_uploaded"]), (200, &serde_json::json!(true)), "{stopped}");
    let before = c.get_sandbox(saved).await;
    let restore_point = before["restore_point_id"].clone();
    // Stopped on node-1 with a failed Final upload: its newest data is on node-1 only.
    let (ahead, _) = c.stopped_with_failed_final_upload("ahead", "node-1").await;
    // Running on node-1 when it went away, then marked Lost: its VM may still run there.
    let lost = c.running_sandbox("lost", "node-1").await;
    // Stopped with a current save, but a save is recorded as still in progress.
    let saving = c.running_sandbox("saving", "node-1").await;
    assert_eq!(c.stop_sandbox(saving).await.0, 200);
    sqlx::query("UPDATE sandboxes SET save_status = 'saving' WHERE id = $1").bind(saving).execute(&c.db).await.unwrap();

    unreachable(true).await.unwrap();
    sqlx::query("UPDATE sandboxes SET state = 'Lost', recovery_state = 'rollback_to_restore_point' WHERE id = $1")
        .bind(lost)
        .execute(&c.db)
        .await
        .unwrap();
    sqlx::query("UPDATE activations SET ended_at = now(), end_reason = 'node_unreachable' WHERE sandbox_id = $1")
        .bind(lost)
        .execute(&c.db)
        .await
        .unwrap();

    // Every case where node-1 could run the VM or hold newer data stays refused.
    refused(c.start_sandbox(ahead, None).await, "a Stopped Sandbox whose newest data is on the server");
    // Each of the two signs of newer data on the server is enough alone.
    sqlx::query("UPDATE sandboxes SET save_status = 'current' WHERE id = $1").bind(ahead).execute(&c.db).await.unwrap();
    refused(c.start_sandbox(ahead, None).await, "a Stopped Sandbox marked ahead of storage");
    refused(c.recover_sandbox(lost, None).await, "a Lost Sandbox");
    refused(c.start_sandbox(saving, None).await, "a Stopped Sandbox whose save is not current");
    // It cannot start on the unreachable server itself.
    let (status, body) = c.start_sandbox(saved, Some("node-1")).await;
    assert_eq!(status, 409, "{body}");

    // The saved one starts on the other server from its restore point, with no fence-confirm.
    let (status, started) = c.start_sandbox(saved, None).await;
    assert_eq!(status, 200, "{started}");
    assert_eq!((started["node_id"].as_str(), &started["restored_from_s3"]), (Some("node-2"), &serde_json::json!(true)), "{started}");
    let after = c.get_sandbox(saved).await;
    assert_eq!((after["state"].as_str(), &after["restore_point_id"]), (Some("Running"), &restore_point), "{after}");
    let generation = after["authoritative_generation"].as_i64().unwrap();
    assert!(generation > before["authoritative_generation"].as_i64().unwrap());

    // node-1 comes back still holding its clean copy of the old generation: the copy now
    // belongs to no one there, and node-1 is told to remove it (never a copy with new data).
    unreachable(false).await.unwrap();
    let cached = |sandbox_id: Uuid, generation: i64| CachedSandboxEntry {
        sandbox_id,
        cluster_epoch: 1,
        generation,
        restore_point_id: Some(json_uuid(&restore_point)),
        local_dirty: false,
        kept_mib: 0,
    };
    let hb = c
        .heartbeat_full("node-1", vec![], vec![cached(saved, generation - 1)], vec![])
        .await;
    let purge = hb.delete_sandboxes.iter().find(|cmd| cmd.sandbox_id == saved).expect("the stale copy is purged");
    assert!(!purge.purge_dirty && !purge.quarantine && !purge.stop_vm_only, "{purge:?}");
    assert_eq!((purge.max_epoch, purge.max_generation), (1, generation - 1));
}

#[tokio::test]
async fn autosave_commits_a_restore_point_and_node_loss_recovers_from_it() {
    let c = TestCluster::start_autosave(Duration::from_secs(3600), false).await;
    let id = c.running_sandbox("autosave", "node-1").await;
    let fresh = c.get_sandbox(id).await;
    assert!(fresh["restore_point"].is_null());
    assert!(fresh["last_saved_at"].is_null());
    assert_eq!(fresh["save_behind"], false);

    // The first autosave is due one interval after the Sandbox started, and only on an online node.
    assert!(due_autosaves(&c.control).await.unwrap().is_empty());
    sqlx::query("UPDATE activations SET started_at = now() - interval '90 minutes' WHERE sandbox_id = $1")
        .bind(id)
        .execute(&c.db)
        .await
        .unwrap();
    assert_eq!(due_autosaves(&c.control).await.unwrap(), vec![(id, "node-1".to_owned())]);
    sqlx::query("UPDATE nodes SET status = 'unreachable' WHERE id = 'node-1'")
        .execute(&c.db)
        .await
        .unwrap();
    assert!(due_autosaves(&c.control).await.unwrap().is_empty());
    sqlx::query("UPDATE nodes SET status = 'online' WHERE id = 'node-1'")
        .execute(&c.db)
        .await
        .unwrap();

    assert_eq!(autosave_sandbox(&c.control, id).await, "saved");
    let sbx = c.get_sandbox(id).await;
    assert_eq!(sbx["state"], "Running");
    assert_eq!(sbx["save_status"], "current");
    let rp = json_uuid(&sbx["restore_point"]["id"]);
    assert_eq!(json_uuid(&sbx["restore_point_id"]), rp);
    assert!(sbx["restore_point"]["age_secs"].as_i64().unwrap() >= 0);
    assert_eq!(sbx["last_saved_at"], sbx["restore_point"]["captured_at"]);
    assert_eq!(sbx["save_behind"], false);
    // What the bare-metal gate reads to choose the interval.
    let report = &sbx["autosave"];
    assert_eq!(report["outcome"], "saved");
    assert_eq!(report["pause_ms"], 5);
    assert_eq!(report["changed_bytes"], 3 * GRANULE_BYTES);
    assert_eq!(report["uploaded_bytes"], FAKE_CHUNK_BYTES as u64);
    assert_eq!(report["upload_ms"], 7);
    assert_eq!(report["node_ms"], 13);
    assert_eq!(report["incremental"], false);
    assert!(report["total_ms"].is_u64() && report["at"].is_string());

    // An internal restore point: no Snapshot object, one pack owned by the Sandbox, nothing open.
    assert_eq!(c.count("SELECT count(*) FROM snapshots").await, 0);
    assert_eq!(c.sandbox_packs(id).await.len(), 1);
    c.assert_no_open_saves().await;
    // Starting the autosave pushed the next one a full interval out.
    assert!(due_autosaves(&c.control).await.unwrap().is_empty());

    // The node is lost: the Sandbox recovers on another node from the autosave.
    c.time_out("node-1").await;
    let fc = c
        .http
        .post(format!("{}/v1/nodes/node-1/fence-confirm", c.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(fc.status(), 200);
    let lost = c.get_sandbox(id).await;
    assert_eq!(lost["state"], "Lost");
    assert_eq!(lost["recovery_state"], "rollback_to_restore_point");
    assert_eq!(json_uuid(&lost["restore_point"]["id"]), rp);
    let (st_rec, rec) = c.recover_sandbox(id, Some("node-2")).await;
    assert_eq!(st_rec, 200);
    assert_eq!(rec["restored_from_s3"], true);
    let start_req = c.n2.last_start_req.lock().unwrap().clone().unwrap();
    assert_eq!(start_req.restore_point_id, Some(rp));
    assert_eq!(start_req.restore_manifest.unwrap().manifest_id, rp);
}

#[tokio::test]
async fn autosave_skips_when_nothing_changed() {
    let c = TestCluster::start_autosave(Duration::from_secs(3600), false).await;
    let id = c.running_sandbox("unchanged", "node-1").await;

    let saved_at = DateTime::from_timestamp(Utc::now().timestamp() - 600, 0).unwrap();
    c.n1.behavior.lock().unwrap().fixed_captured_at = Some(saved_at);
    assert_eq!(autosave_sandbox(&c.control, id).await, "saved");
    let rp = json_uuid(&c.get_sandbox(id).await["restore_point"]["id"]);

    let checked_at = DateTime::from_timestamp(Utc::now().timestamp() - 60, 0).unwrap();
    {
        let mut b = c.n1.behavior.lock().unwrap();
        b.autosave_unchanged = true;
        b.fixed_captured_at = Some(checked_at);
    }
    assert_eq!(autosave_sandbox(&c.control, id).await, "unchanged");

    // The node was given the previous manifest to compare with.
    let reqs = c.n1.autosave_reqs();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[1].prev_restore_point_id, Some(rp));
    assert_eq!(reqs[1].prev_manifest.as_ref().unwrap().manifest_id, rp);

    // No new restore point and nothing left open, but the Sandbox counts as saved up to the check.
    let sbx = c.get_sandbox(id).await;
    assert_eq!(json_uuid(&sbx["restore_point"]["id"]), rp);
    assert_eq!(json_time(&sbx["restore_point"]["captured_at"]), saved_at);
    assert_eq!(json_time(&sbx["last_saved_at"]), checked_at);
    assert_eq!(sbx["autosave"]["outcome"], "unchanged");
    assert_eq!(sbx["autosave"]["changed_bytes"], 0);
    assert_eq!(sbx["autosave"]["uploaded_bytes"], 0);
    assert_eq!(sbx["state"], "Running");
    assert_eq!(c.count("SELECT count(*) FROM restore_points").await, 1);
    assert_eq!(c.count("SELECT count(*) FROM packs WHERE committed_at IS NOT NULL").await, 1);
    assert_eq!(c.sandbox_packs(id).await.len(), 1);
    c.assert_no_open_saves().await;
}

#[tokio::test]
async fn autosave_scheduler_runs_one_per_sandbox_and_bounds_each_node() {
    let c = TestCluster::start_autosave(Duration::from_millis(300), true).await;

    // One Sandbox whose autosave takes longer than three intervals: the next one waits for it.
    c.n1.behavior.lock().unwrap().snapshot_delay_ms = 1000;
    let slow = c.running_sandbox("slow", "node-1").await;
    wait_for("a second autosave of the slow Sandbox", || async {
        c.n1.autosave_reqs().len() >= 2
    })
    .await;
    assert_eq!(
        c.n1.max_autosaves_active_per_sandbox.load(Ordering::SeqCst),
        1,
        "two autosaves ran at once for one Sandbox"
    );

    // Five due Sandboxes on one node with a bound of 2: never more than 2 at once, all get saved.
    c.n1.behavior.lock().unwrap().snapshot_delay_ms = 400;
    let mut ids = vec![slow];
    for i in 0..4 {
        ids.push(c.running_sandbox(&format!("bound-{i}"), "node-1").await);
    }
    let other_node = c.running_sandbox("other-node", "node-2").await;
    ids.push(other_node);
    wait_for("every Sandbox to be autosaved", || async {
        for id in &ids {
            if c.get_sandbox(*id).await["restore_point"].is_null() {
                return false;
            }
        }
        true
    })
    .await;
    assert_eq!(
        c.n1.max_autosaves_active.load(Ordering::SeqCst),
        2,
        "node-1 must reach its bound of 2 autosaves and never exceed it"
    );
    assert_eq!(c.n1.max_autosaves_active_per_sandbox.load(Ordering::SeqCst), 1);
    assert!(c.n2.autosave_reqs().iter().all(|r| r.sandbox_id == other_node));
}

#[tokio::test]
async fn stop_snapshot_and_delete_win_over_an_inflight_autosave() {
    let c = TestCluster::start_autosave(Duration::from_secs(3600), false).await;
    let id = c.running_sandbox("priority", "node-1").await;
    assert_eq!(autosave_sandbox(&c.control, id).await, "saved");
    let rp1 = json_uuid(&c.get_sandbox(id).await["restore_point_id"]);

    // Stop during an autosave: the node cancels the autosave, Stop does not wait for it and
    // commits its own Final diff.
    let autosave = c.inflight_autosave(id, 800).await;
    let (st_stop, stop_body) = c.stop_sandbox(id).await;
    assert_eq!(st_stop, 200);
    assert!(!autosave.is_finished(), "Stop waited for the in-flight autosave");
    assert_eq!(stop_body["final_uploaded"], true);
    assert_eq!(stop_body["save_status"], "current");
    let final_rp = json_uuid(&stop_body["restore_point_id"]);
    assert_ne!(final_rp, rp1);
    assert_eq!(autosave.await.unwrap(), "cancelled");
    let sbx = c.get_sandbox(id).await;
    assert_eq!(sbx["state"], "Stopped");
    assert_eq!(sbx["save_status"], "current");
    assert_eq!(json_uuid(&sbx["restore_point_id"]), final_rp);
    assert_eq!(sbx["autosave"]["outcome"], "cancelled");
    assert!(!c.last_autosave_req_and_committed().await.1);
    c.assert_no_open_saves().await;

    // Stop when the autosave had already finished uploading on the node: Control still throws
    // the autosave away, and the Final diff stays the restore point.
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    c.n1.behavior.lock().unwrap().autosave_finishes_despite_cancel = true;
    let autosave = c.inflight_autosave(id, 600).await;
    let (st_stop, stop_body) = c.stop_sandbox(id).await;
    assert_eq!(st_stop, 200);
    assert_eq!(stop_body["save_status"], "current");
    let final_rp2 = json_uuid(&stop_body["restore_point_id"]);
    assert_eq!(autosave.await.unwrap(), "cancelled");
    let sbx = c.get_sandbox(id).await;
    assert_eq!(sbx["state"], "Stopped");
    assert_eq!(json_uuid(&sbx["restore_point_id"]), final_rp2);
    let (req, committed) = c.last_autosave_req_and_committed().await;
    assert_ne!(req.target_restore_point_id, final_rp2);
    assert!(!committed, "an autosave that lost to Stop must not be committed");
    c.assert_no_open_saves().await;
    c.n1.behavior.lock().unwrap().autosave_finishes_despite_cancel = false;

    // Snapshot during an autosave: the Snapshot is taken and becomes the restore point.
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    let autosave = c.inflight_autosave(id, 600).await;
    let snap_r = c
        .http
        .post(format!("{}/v1/sandboxes/{id}/snapshots", c.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(snap_r.status(), 201);
    let snap: serde_json::Value = snap_r.json().await.unwrap();
    let snap_rp = json_uuid(&snap["restore_point_id"]);
    assert_eq!(autosave.await.unwrap(), "cancelled");
    let sbx = c.get_sandbox(id).await;
    assert_eq!(sbx["state"], "Running");
    assert_eq!(json_uuid(&sbx["restore_point_id"]), snap_rp);
    c.assert_no_open_saves().await;

    // Delete during an autosave.
    let autosave = c.inflight_autosave(id, 600).await;
    let del = c
        .http
        .delete(format!("{}/v1/sandboxes/{id}", c.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), 200);
    assert_eq!(autosave.await.unwrap(), "cancelled");
    assert_eq!(c.get_sandbox(id).await["state"], "Deleted");
    assert!(!c.last_autosave_req_and_committed().await.1);
    c.assert_no_open_saves().await;
    assert!(c.sandbox_packs(id).await.is_empty());
}

/// Sandboxes started together do not save together: the first autosave of each is due 0.9 to
/// 1.1 intervals after its start, by the last byte of its id.
#[tokio::test]
async fn sandboxes_started_together_are_due_their_first_autosave_apart() {
    let c = TestCluster::start_autosave(Duration::from_secs(300), false).await;
    let mut ids = Vec::new();
    for n in 0..6 {
        ids.push(c.running_sandbox(&format!("together-{n}"), if n % 2 == 0 { "node-1" } else { "node-2" }).await);
    }
    // Each started 5 s before or after its own first autosave is due, at 300 s times
    // 0.9 + byte / 1275: on the side where an autosave due one interval after the start would
    // be due when this one is not, or the other way round (bytes 106 to 148 tell neither).
    let mut expected = BTreeSet::new();
    for id in &ids {
        let byte = id.as_bytes()[15];
        let first_due_secs = 300.0 * (0.9 + byte as f64 / 1275.0);
        let ago = if byte < 128 { first_due_secs + 5.0 } else { first_due_secs - 5.0 };
        if byte < 128 {
            expected.insert(*id);
        }
        sqlx::query("UPDATE activations SET started_at = now() - make_interval(secs => $2) WHERE sandbox_id = $1 AND ended_at IS NULL")
            .bind(id)
            .bind(ago)
            .execute(&c.db)
            .await
            .unwrap();
    }
    let due: BTreeSet<Uuid> = due_autosaves(&c.control).await.unwrap().into_iter().map(|(id, _)| id).collect();
    assert_eq!(due, expected);
    // A tenth of an interval later every one is due.
    sqlx::query("UPDATE activations SET started_at = now() - interval '331 seconds' WHERE ended_at IS NULL")
        .execute(&c.db)
        .await
        .unwrap();
    assert_eq!(due_autosaves(&c.control).await.unwrap().len(), ids.len());
}

/// A failed autosave is tried again after a minute; one that fails again waits an interval, so
/// a storage outage does not pause every VM once a minute.
#[tokio::test]
async fn an_autosave_that_fails_again_waits_an_interval() {
    let c = TestCluster::start_autosave(Duration::from_secs(300), false).await;
    c.n1.behavior.lock().unwrap().snapshot_storage_down = true;
    let id = c.running_sandbox("failing", "node-1").await;
    let next_in = || async {
        let secs: f64 = sqlx::query_scalar("SELECT extract(epoch FROM autosave_next_at - now())::float8 FROM sandboxes WHERE id = $1")
            .bind(id)
            .fetch_one(&c.db)
            .await
            .unwrap();
        secs
    };
    assert_eq!(autosave_sandbox(&c.control, id).await, "failed");
    let first = next_in().await;
    assert!((50.0..=66.0).contains(&first), "{first}");
    assert_eq!(autosave_sandbox(&c.control, id).await, "failed");
    let again = next_in().await;
    assert!((265.0..=330.0).contains(&again), "{again}");
    // Once one succeeds, a failure is retried after a minute again.
    c.n1.behavior.lock().unwrap().snapshot_storage_down = false;
    assert_eq!(autosave_sandbox(&c.control, id).await, "saved");
    c.n1.behavior.lock().unwrap().snapshot_storage_down = true;
    assert_eq!(autosave_sandbox(&c.control, id).await, "failed");
    let after_success = next_in().await;
    assert!((50.0..=66.0).contains(&after_success), "{after_success}");
}

#[tokio::test]
async fn autosave_storage_failure_reports_behind_keeps_running_and_retries() {
    let c = TestCluster::start_autosave(Duration::from_millis(400), true).await;
    c.n1.behavior.lock().unwrap().snapshot_storage_down = true;
    let id = c.running_sandbox("storage-down", "node-1").await;

    wait_for("the Sandbox to report its save is behind", || async {
        c.get_sandbox(id).await["save_behind"] == true
    })
    .await;
    let sbx = c.get_sandbox(id).await;
    assert_eq!(sbx["state"], "Running");
    assert_eq!(sbx["save_status"], "current");
    assert!(sbx["restore_point"].is_null());
    assert_eq!(sbx["autosave"]["outcome"], "failed");
    assert!(sbx["autosave"]["host_detail"]["error"].as_str().unwrap().contains("node snapshot failed"));
    assert_eq!(
        c.count("SELECT count(*) FROM activations WHERE phase = 'Running' AND ended_at IS NULL").await,
        1
    );
    wait_for("a retry while storage is still down", || async {
        c.n1.autosave_reqs().len() >= 2
    })
    .await;

    // Storage is back: the next retry saves and the Sandbox is no longer behind.
    c.n1.behavior.lock().unwrap().snapshot_storage_down = false;
    wait_for("an autosave to succeed after storage came back", || async {
        let s = c.get_sandbox(id).await;
        s["autosave"]["outcome"] == "saved" && s["save_behind"] == false
    })
    .await;
    let sbx = c.get_sandbox(id).await;
    assert_eq!(sbx["state"], "Running");
    assert!(sbx["restore_point"]["id"].is_string());
    assert!(sbx["last_saved_at"].is_string());
}

#[tokio::test]
async fn stale_autosave_completion_is_rejected() {
    let c = TestCluster::start_autosave(Duration::from_secs(3600), false).await;
    let id = c.running_sandbox("stale", "node-1").await;
    assert_eq!(autosave_sandbox(&c.control, id).await, "saved");
    // The stale node finishes its upload and answers normally in both cases below.
    c.n1.behavior.lock().unwrap().autosave_finishes_despite_cancel = true;

    // Superseded: a Snapshot commits a newer restore point while the autosave is in flight. Same
    // activation, still Running, but the autosave no longer builds on the current restore point.
    let autosave = c.inflight_autosave(id, 500).await;
    let snap_r = c
        .http
        .post(format!("{}/v1/sandboxes/{id}/snapshots", c.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(snap_r.status(), 201);
    let snap: serde_json::Value = snap_r.json().await.unwrap();
    let rp1 = json_uuid(&snap["restore_point_id"]);
    assert_eq!(autosave.await.unwrap(), "cancelled");
    assert_eq!(json_uuid(&c.get_sandbox(id).await["restore_point_id"]), rp1);
    assert!(
        !c.last_autosave_req_and_committed().await.1,
        "an autosave that no longer builds on the current restore point was committed"
    );
    assert_eq!(c.count("SELECT count(*) FROM restore_points").await, 2);

    // Stale activation: while the autosave is in flight the Sandbox stops without a new restore
    // point (Final upload failed) and starts again. It is Running on the same restore point,
    // but on a newer generation, so the old activation's autosave must not commit.
    let autosave = c.inflight_autosave(id, 700).await;
    c.n1.behavior.lock().unwrap().stop_final_uploaded = false;
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    c.n1.behavior.lock().unwrap().stop_final_uploaded = true;
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    let restarted = c.get_sandbox(id).await;
    assert_eq!(restarted["state"], "Running");
    assert_eq!(json_uuid(&restarted["restore_point_id"]), rp1);
    assert_eq!(autosave.await.unwrap(), "cancelled");
    assert_eq!(json_uuid(&c.get_sandbox(id).await["restore_point_id"]), rp1);
    assert!(
        !c.last_autosave_req_and_committed().await.1,
        "an autosave from an ended activation was committed"
    );
    assert_eq!(c.count("SELECT count(*) FROM restore_points").await, 2);

    // Stale epoch: the database is marked restored while an autosave is in flight.
    let autosave = c.inflight_autosave(id, 500).await;
    let old_epoch = c.n1.autosave_reqs().pop().unwrap().cluster_epoch;
    assert!(c.mark_restored().await.cluster_epoch > old_epoch);
    assert_eq!(autosave.await.unwrap(), "cancelled");
    let sbx = c.get_sandbox(id).await;
    assert_eq!(sbx["state"], "Lost");
    assert_eq!(json_uuid(&sbx["restore_point_id"]), rp1);
    assert!(
        !c.last_autosave_req_and_committed().await.1,
        "an autosave from an old cluster epoch was committed"
    );
    assert_eq!(c.count("SELECT count(*) FROM restore_points").await, 2);
}

#[tokio::test]
async fn superseded_autosave_packs_become_unreferenced_and_compaction_releases_half_dead_packs() {
    let c = TestCluster::start_autosave(Duration::from_secs(3600), false).await;
    let id = c.running_sandbox("packs", "node-1").await;
    let save = |slots: std::ops::RangeInclusive<u32>| {
        let c = &c;
        async move {
            c.n1.behavior.lock().unwrap().snapshot_slots = Some(slots.collect());
            assert_eq!(autosave_sandbox(&c.control, id).await, "saved");
            c.n1.autosave_reqs().pop().unwrap()
        }
    };
    let pack_object = |pack: Uuid| object_key(&format!("packs/node-1/{pack}"), 0);
    let unreferenced = |pack: Uuid| {
        let c = &c;
        async move {
            sqlx::query_scalar::<_, bool>("SELECT unreferenced_at IS NOT NULL FROM packs WHERE id = $1")
                .bind(pack)
                .fetch_one(&c.db)
                .await
                .unwrap()
        }
    };

    // Three chained saves that each rewrite half of what the one before left in use. Every older
    // pack still holds chunks in use and nothing more than twice as much as is used of it, so
    // all three stay referenced: 8 + 4 + 2 = 14 chunks stored for 8 in use.
    let a = save(1..=8).await;
    let b = save(5..=8).await;
    let c3 = save(7..=8).await;
    assert!(a.prev_manifest.is_none());
    assert!(b.prev_manifest.is_some() && c3.prev_manifest.is_some());
    assert_eq!(
        c.sandbox_packs(id).await,
        BTreeSet::from([a.target_pack_id, b.target_pack_id, c3.target_pack_id])
    );

    // The next save leaves two chunks in use of the first pack's eight: it moves those two, and
    // the pack is released. It builds on the previous manifest like any other.
    let moving = save(3..=4).await;
    assert!(moving.prev_manifest.is_some());
    assert_eq!(moving.prev_restore_point_id, Some(c3.target_restore_point_id));
    assert_eq!(c.get_sandbox(id).await["autosave"]["incremental"], true);
    assert_eq!(
        c.sandbox_packs(id).await,
        BTreeSet::from([b.target_pack_id, c3.target_pack_id, moving.target_pack_id])
    );
    assert!(unreferenced(a.target_pack_id).await, "the emptied pack is still referenced");

    // A save that rewrites every chunk in use supersedes every older pack.
    let next = save(1..=8).await;
    assert_eq!(c.sandbox_packs(id).await, BTreeSet::from([next.target_pack_id]));
    for old in [b.target_pack_id, c3.target_pack_id, moving.target_pack_id] {
        assert!(unreferenced(old).await, "pack {old} still referenced");
    }

    // GC (grace 0 here) reclaims every superseded pack and manifest, and keeps the current ones.
    let gc = c.run_gc().await;
    assert!(gc["paused_reason"].is_null());
    for old in [a.target_pack_id, b.target_pack_id, c3.target_pack_id, moving.target_pack_id] {
        assert!(!c.store.exists(&pack_object(old)).await.unwrap(), "superseded pack {old} not reclaimed");
    }
    assert!(c.store.exists(&pack_object(next.target_pack_id)).await.unwrap());
    assert!(!c.store.exists(&manifest_key(&a)).await.unwrap());
    assert!(c.store.exists(&manifest_key(&next)).await.unwrap());
    assert_eq!(
        c.count("SELECT count(*) FROM restore_points").await,
        1,
        "rows of reclaimed restore points must be deleted"
    );

    // A failed attempt leaves a retired allocation that was never uploaded.
    c.n1.behavior.lock().unwrap().snapshot_one_shot_fail = true;
    assert_eq!(autosave_sandbox(&c.control, id).await, "failed");
    let failed = c.n1.autosave_reqs().pop().unwrap();
    for table in ["packs", "allocated_manifests"] {
        sqlx::query(&format!("UPDATE {table} SET retired_at = retired_at - interval '2 hours'"))
            .execute(&c.db)
            .await
            .unwrap();
    }
    c.run_gc().await;

    // Finished allocation rows stay for one more link lifetime after their deletion, then go.
    let finished_rows = "SELECT (SELECT count(*) FROM packs WHERE gc_state = 'deleted')
                              + (SELECT count(*) FROM allocated_manifests WHERE gc_state = 'deleted')";
    assert_eq!(c.count(finished_rows).await, 10, "4 superseded saves and 1 failed attempt, pack and manifest each");
    for table in ["packs", "allocated_manifests"] {
        sqlx::query(&format!("UPDATE {table} SET deleted_at = deleted_at - interval '2 hours'"))
            .execute(&c.db)
            .await
            .unwrap();
    }
    c.run_gc().await;
    assert_eq!(c.count(finished_rows).await, 0, "finished allocation rows were not pruned");
    let left: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM packs UNION ALL SELECT id FROM allocated_manifests ORDER BY 1")
        .fetch_all(&c.db)
        .await
        .unwrap();
    let mut current = vec![next.target_pack_id, next.target_restore_point_id];
    current.sort();
    assert_eq!(left, current, "only the current restore point's pack and manifest rows remain");
    assert!(!left.contains(&failed.target_pack_id));
    assert_eq!(c.get_sandbox(id).await["state"], "Running");
    assert_eq!(autosave_sandbox(&c.control, id).await, "saved");
}

#[tokio::test]
async fn autosave_scheduler_survives_a_control_restart_without_a_stuck_marker() {
    let mut c = TestCluster::start_autosave(Duration::from_millis(400), true).await;
    // The first autosave is still running on the node when Control dies, and nobody commits it:
    // the node works on for 1.5 s and what it answers then changes nothing.
    {
        let mut b = c.n1.behavior.lock().unwrap();
        b.snapshot_one_shot_delay_ms = Some(1500);
        b.snapshot_one_shot_fail = true;
    }
    let id = c.running_sandbox("restart", "node-1").await;
    wait_for("the first autosave to be in flight", || async {
        c.n1.autosaves_active.lock().unwrap().contains_key(&id)
    })
    .await;

    // Control dies mid-save. What it leaves in the database: the Sandbox still Running, and the
    // dead attempt's pins and open allocations.
    c.autosave_scheduler.take().unwrap().abort();
    assert_eq!(c.get_sandbox(id).await["state"], "Running");
    assert!(c.get_sandbox(id).await["restore_point"].is_null());
    assert!(
        c.count("SELECT count(*) FROM pack_references WHERE owner_kind = 'snapshot_inflight'").await > 0
    );

    // A new Control on the same database tries again once the Sandbox is due. The node refuses
    // while the dead Control's autosave still runs there, and a later retry saves.
    let restarted = spawn_autosave_scheduler(c.control.clone()).unwrap();
    wait_for("the node to refuse a second autosave while the first still runs", || async {
        c.get_sandbox(id).await["autosave"]["outcome"] == "cancelled"
    })
    .await;
    wait_for("the restarted Control to autosave the Sandbox", || async {
        c.get_sandbox(id).await["autosave"]["outcome"] == "saved"
    })
    .await;
    let sbx = c.get_sandbox(id).await;
    assert_eq!(sbx["state"], "Running");
    assert!(sbx["restore_point"]["id"].is_string());
    // At this interval, on a loaded machine, the next save can already be late when it is read.
    wait_for("the Sandbox not to be behind with its saves", || async {
        c.get_sandbox(id).await["save_behind"] == false
    })
    .await;
    restarted.abort();

    // The dead attempt's leftovers are swept by GC's existing two-hour rule.
    for table in ["pack_references", "packs", "allocated_manifests"] {
        sqlx::query(&format!("UPDATE {table} SET created_at = created_at - interval '3 hours'"))
            .execute(&c.db)
            .await
            .unwrap();
    }
    c.run_gc().await;
    c.assert_no_open_saves().await;
    assert!(c.get_sandbox(id).await["restore_point"]["id"].is_string());
}

#[tokio::test]
async fn autosave_is_skipped_without_node_call_or_allocation_when_the_disk_was_not_written() {
    let c = TestCluster::start_autosave(Duration::from_secs(3600), false).await;
    let id = c.running_sandbox("idle", "node-1").await;
    let generation = c.get_sandbox(id).await["authoritative_generation"].as_i64().unwrap();
    assert_eq!(autosave_sandbox(&c.control, id).await, "saved");
    let rp = json_uuid(&c.get_sandbox(id).await["restore_point_id"]);

    // What the node reports with its heartbeat: the restore point the disk still equals.
    // Like the real node, it echoes the Control time it received with its previous heartbeat,
    // here `echo_age_secs` older to stand for a report that stalled on its way.
    let heartbeat_echoing = |unwritten_since: Option<Uuid>, echo_age_secs: Option<i64>| {
        let c = &c;
        async move {
            let plain = act_report(id, generation, "Running", None);
            let control_time = c
                .heartbeat("node-1", vec![plain.clone()], vec![])
                .await
                .control_time
                .expect("Control answers a heartbeat with its time");
            let mut report = plain;
            report.unwritten_since = unwritten_since;
            report.unwritten_at = echo_age_secs.map(|age| control_time - chrono::Duration::seconds(age));
            c.heartbeat("node-1", vec![report], vec![]).await;
        }
    };
    let heartbeat = |unwritten_since: Option<Uuid>| heartbeat_echoing(unwritten_since, Some(0));
    let allocation_rows = "SELECT (SELECT count(*) FROM packs) + (SELECT count(*) FROM allocated_manifests)";
    let rows_before = c.count(allocation_rows).await;

    // Not written since the current restore point: no node call, no pause, no allocation.
    heartbeat(Some(rp)).await;
    let reported_at: DateTime<Utc> =
        sqlx::query_scalar("SELECT unwritten_at FROM activations WHERE sandbox_id = $1 AND ended_at IS NULL")
            .bind(id)
            .fetch_one(&c.db)
            .await
            .unwrap();
    // Anything else that touches the activation later (a late Start answer, a phase change) says
    // nothing about the disk and must not move the time the Sandbox counts as saved up to.
    sqlx::query("UPDATE activations SET phase_updated_at = now() + interval '1 hour' WHERE sandbox_id = $1")
        .bind(id)
        .execute(&c.db)
        .await
        .unwrap();
    assert_eq!(autosave_sandbox(&c.control, id).await, "unchanged");
    assert_eq!(c.n1.autosave_reqs().len(), 1, "the node was called for an unwritten disk");
    assert_eq!(c.count(allocation_rows).await, rows_before, "an unwritten disk cost an allocation");
    let sbx = c.get_sandbox(id).await;
    assert_eq!(sbx["state"], "Running");
    assert_eq!(json_uuid(&sbx["restore_point_id"]), rp);
    assert_eq!(sbx["autosave"]["outcome"], "unchanged");
    assert_eq!(sbx["autosave"]["pause_ms"], 0);
    assert_eq!(sbx["autosave"]["checked_by"], "write_counter");
    // Saved up to the heartbeat that said so, not up to now.
    assert_eq!(json_time(&sbx["last_saved_at"]), reported_at);
    assert!(due_autosaves(&c.control).await.unwrap().is_empty());

    // Every case the node did not vouch for takes the real path: a look at the counters that is
    // old by the time it arrives (the heartbeat stalled on the node while the VM ran on)...
    heartbeat_echoing(Some(rp), Some(60)).await;
    assert_eq!(autosave_sandbox(&c.control, id).await, "saved");
    assert_eq!(c.n1.autosave_reqs().len(), 2);
    let rp = json_uuid(&c.get_sandbox(id).await["restore_point_id"]);
    // ...a report without a Control time to anchor it...
    heartbeat_echoing(Some(rp), None).await;
    assert_eq!(autosave_sandbox(&c.control, id).await, "saved");
    assert_eq!(c.n1.autosave_reqs().len(), 3);
    let rp = json_uuid(&c.get_sandbox(id).await["restore_point_id"]);
    // ...a report that was fresh but has aged since (the node went quiet)...
    heartbeat(Some(rp)).await;
    sqlx::query("UPDATE activations SET unwritten_at = now() - interval '1 minute' WHERE sandbox_id = $1")
        .bind(id)
        .execute(&c.db)
        .await
        .unwrap();
    assert_eq!(autosave_sandbox(&c.control, id).await, "saved");
    assert_eq!(c.n1.autosave_reqs().len(), 4);
    let rp = json_uuid(&c.get_sandbox(id).await["restore_point_id"]);
    // ...nothing reported...
    heartbeat(None).await;
    assert_eq!(autosave_sandbox(&c.control, id).await, "saved");
    assert_eq!(c.n1.autosave_reqs().len(), 5);
    let rp2 = json_uuid(&c.get_sandbox(id).await["restore_point_id"]);
    assert_ne!(rp2, rp);
    // ...unwritten since an older restore point (Control has committed a newer one since)...
    heartbeat(Some(rp)).await;
    assert_eq!(autosave_sandbox(&c.control, id).await, "saved");
    assert_eq!(c.n1.autosave_reqs().len(), 6);
    // ...or since a save Control never committed.
    heartbeat(Some(Uuid::new_v4())).await;
    assert_eq!(autosave_sandbox(&c.control, id).await, "saved");
    assert_eq!(c.n1.autosave_reqs().len(), 7);
    c.assert_no_open_saves().await;
}

#[tokio::test]
async fn gc_keeps_only_the_manifest_an_inflight_save_reads() {
    let c = TestCluster::start_autosave(Duration::from_secs(3600), false).await;

    // Sandbox B has a superseded restore point whose manifest is ready for GC (grace 0 here).
    let b = c.running_sandbox("b", "node-1").await;
    assert_eq!(autosave_sandbox(&c.control, b).await, "saved");
    let b1 = manifest_key(&c.n1.autosave_reqs().pop().unwrap());
    assert_eq!(autosave_sandbox(&c.control, b).await, "saved");
    let b2 = manifest_key(&c.n1.autosave_reqs().pop().unwrap());

    // Sandbox A has an autosave in flight that builds on its restore point A1. A Snapshot then
    // moves A to a newer restore point, so only the in-flight autosave still needs A1.
    let a = c.running_sandbox("a", "node-1").await;
    assert_eq!(autosave_sandbox(&c.control, a).await, "saved");
    let a1 = manifest_key(&c.n1.autosave_reqs().pop().unwrap());
    let inflight = c.inflight_autosave(a, 2000).await;
    let snap = c
        .http
        .post(format!("{}/v1/sandboxes/{a}/snapshots", c.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(snap.status(), 201);

    // GC while A's autosave is in flight: B's expired manifest is collected, A1 is kept.
    c.run_gc().await;
    assert!(!inflight.is_finished(), "the autosave ended before GC ran");
    assert!(!c.store.exists(&b1).await.unwrap(), "an in-flight save on A blocked GC of B's manifest");
    assert!(c.store.exists(&b2).await.unwrap());
    assert!(c.store.exists(&a1).await.unwrap(), "GC deleted the manifest an in-flight save builds on");

    // Once the autosave has ended nothing reads A1 any more.
    assert_eq!(inflight.await.unwrap(), "cancelled");
    c.run_gc().await;
    assert!(!c.store.exists(&a1).await.unwrap());
}

// ADR 0014 unit 1: API keys, bootstrap, organization scoping, operator routes.

/// The route paths an axum router serves, read from its debug form.
fn router_paths(router: &Router) -> BTreeSet<String> {
    format!("{router:?}")
        .split('"')
        .filter(|s| s.starts_with('/') && !["/", "/{*__private__axum_fallback}"].contains(s))
        .map(str::to_owned)
        .collect()
}

async fn send(req: reqwest::RequestBuilder) -> (u16, serde_json::Value) {
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    (status, resp.json().await.unwrap_or(serde_json::Value::Null))
}

fn key_id_of(key: &str) -> &str {
    key["ortam_".len()..].split_once('_').unwrap().0
}

impl TestCluster {
    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    /// A new organization, and a client that sends one of its organization keys.
    async fn new_organization(&self, name: &str) -> (Uuid, reqwest::Client) {
        let org = auth::create_organization(&mut *self.db.acquire().await.unwrap(), name)
            .await
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let key_file = dir.path().join("org.key");
        auth::create_key_file(&self.db, Some(org), "test", &key_file).await.unwrap();
        let key = std::fs::read_to_string(&key_file).unwrap();
        (org, client_with_key(key.trim_end()))
    }
}

/// A heartbeat as `creds`, straight to the internal listener of `enroller`.
async fn heartbeat_as(enroller: &Enroller, creds: &NodeCreds) -> reqwest::Response {
    creds
        .http
        .post(format!("{}/internal/v1/nodes/heartbeat", enroller.internal_url))
        .json(&empty_heartbeat(1, None))
        .send()
        .await
        .unwrap()
}

/// [`heartbeat_as`] for a spawned task: the status it was answered with.
async fn heartbeat_as_owned(enroller: Enroller, creds: NodeCreds) -> u16 {
    heartbeat_as(&enroller, &creds).await.status().as_u16()
}

/// A heartbeat as `creds` that must be accepted; the renewed certificate it was answered with.
async fn renewal_offered(enroller: &Enroller, creds: &NodeCreds) -> Option<String> {
    let resp = heartbeat_as(enroller, creds).await;
    assert_eq!(resp.status(), 200);
    resp.json::<NodeHeartbeatResp>().await.unwrap().node_certificate_pem
}

/// Every `/v1` JSON body refuses a field its request does not have with `400` and an error that
/// names the field: a typo or a field of a later version is never ignored. So does a body that
/// does not fit its request otherwise. A node's requests are read as its protocol wrote them
/// (`internal_bodies_are_read_as_the_node_s_protocol_wrote_them`).
#[tokio::test]
async fn every_json_body_refuses_a_field_it_does_not_know_and_names_it() {
    let c = TestCluster::start(0, 0).await;
    let (_, sbx) = c.create_sandbox(serde_json::json!({"name": "strict", "size": "small"})).await;
    let id = json_uuid(&sbx["id"]);
    let public = [
        (Method::POST, "/v1/api-keys".to_owned()),
        (Method::POST, "/v1/sandboxes".to_owned()),
        (Method::PATCH, format!("/v1/sandboxes/{id}")),
        (Method::POST, format!("/v1/sandboxes/{id}/start")),
        (Method::POST, format!("/v1/sandboxes/{id}/executions")),
        (Method::PUT, format!("/v1/sandboxes/{id}/ssh-access")),
        (Method::POST, format!("/v1/sandboxes/{id}/ssh-access/keys")),
    ];
    let unknown = serde_json::json!({"not_a_field": 1});
    let mut refused = Vec::new();
    for (method, path) in &public {
        refused.push((path.clone(), send(c.http.request(method.clone(), c.url(path)).json(&unknown)).await));
    }
    for (path, (status, body)) in &refused {
        let why = body["error"].as_str().unwrap_or_default();
        assert!(*status == 400 && why.contains("unknown field `not_a_field`"), "{path}: {status} {body}");
    }

    // A field nested in a body is read as strictly as one at the top.
    let nested = serde_json::json!({"keys": [{"user_id": "u", "public_key": "k", "comment": "x"}]});
    let (status, body) = send(c.http.put(c.url(&format!("/v1/sandboxes/{id}/ssh-access"))).json(&nested)).await;
    assert!(status == 400 && body["error"].as_str().unwrap().contains("unknown field `comment`"), "{status} {body}");

    // A wrong type and a missing field are refused the same way; a body that is not JSON too.
    let (status, body) = send(c.http.post(c.url("/v1/sandboxes")).json(&serde_json::json!({"size": 2}))).await;
    assert!(status == 400 && body["error"].as_str().unwrap().contains("invalid type"), "{status} {body}");
    let (status, body) = send(c.http.post(c.url("/v1/api-keys")).json(&serde_json::json!({}))).await;
    assert!(status == 400 && body["error"].as_str().unwrap().contains("missing field `name`"), "{status} {body}");
    let not_json = c.http.post(c.url("/v1/sandboxes")).header("content-type", "application/json").body("{");
    assert_eq!(send(not_json).await.0, 400);
    // Start's body may be left out, but a body without a JSON `Content-Type` is refused.
    let start = c.url(&format!("/v1/sandboxes/{id}/start"));
    let (status, body) = send(c.http.post(&start).body(r#"{"recover": true}"#)).await;
    assert!(status == 415 && body["error"].as_str().unwrap().contains("Content-Type"), "{status} {body}");
    // PUT takes back the fields GET lists, as text; the single-key POST does not have them.
    let public_key = ortam_ssh::generate_ed25519_key().unwrap().public_key().to_openssh().unwrap();
    let listed = serde_json::json!({"keys": [{"user_id": "u", "public_key": public_key, "key_fingerprint": 12345}]});
    let (status, body) = send(c.http.put(c.url(&format!("/v1/sandboxes/{id}/ssh-access"))).json(&listed)).await;
    assert!(status == 400 && body["error"].as_str().unwrap().contains("invalid type"), "{status} {body}");
    let with_fingerprint = serde_json::json!({"user_id": "u", "public_key": public_key, "key_fingerprint": "SHA256:x"});
    let (status, body) = send(c.http.post(c.url(&format!("/v1/sandboxes/{id}/ssh-access/keys"))).json(&with_fingerprint)).await;
    assert!(status == 400 && body["error"].as_str().unwrap().contains("unknown field `key_fingerprint`"), "{status} {body}");
    assert_eq!(send(c.http.post(&start)).await.0, 200, "no body at all is an empty Start");

    // A Create with only known fields still creates.
    assert_eq!(c.create_sandbox(serde_json::json!({"name": "known", "size": "small", "isolated": false})).await.0, 201);
}

/// An SSH key grant's `user_id` and key line have a length limit, in both requests that take
/// grants, so Control never stores or lists more than that per key.
#[tokio::test]
async fn an_ssh_key_grant_has_bounded_user_id_and_key_line() {
    let c = TestCluster::start(0, 0).await;
    let (_, sbx) = c.create_sandbox(serde_json::json!({"name": "grants", "size": "small"})).await;
    let id = json_uuid(&sbx["id"]);
    let key = ortam_ssh::generate_ed25519_key().unwrap().public_key().to_openssh().unwrap();
    // The comment makes the line as long as allowed, or one character longer.
    let line = |length: usize| format!("{key} {}", "c".repeat(length - key.len() - 1));
    let (longest_id, longest_line) = ("u".repeat(255), line(8192));
    let add = c.url(&format!("/v1/sandboxes/{id}/ssh-access/keys"));
    let put = c.url(&format!("/v1/sandboxes/{id}/ssh-access"));
    for (user_id, public_key, field) in [("u".repeat(256), longest_line.clone(), "user_id"), (longest_id.clone(), line(8193), "public_key")] {
        let grant = serde_json::json!({"user_id": user_id, "public_key": public_key});
        let (status, body) = send(c.http.post(&add).json(&grant)).await;
        assert!(status == 400 && body["error"].as_str().unwrap().starts_with(field), "{status} {body}");
        let (status, body) = send(c.http.put(&put).json(&serde_json::json!({"keys": [grant]}))).await;
        assert!(status == 400 && body["error"].as_str().unwrap().starts_with(field), "{status} {body}");
    }
    let grant = serde_json::json!({"user_id": longest_id, "public_key": longest_line});
    assert_eq!(send(c.http.post(&add).json(&grant)).await.0, 201);
    assert_eq!(send(c.http.put(&put).json(&serde_json::json!({"keys": [grant]}))).await.0, 200);
    let listed = send(c.http.get(&put)).await.1;
    assert_eq!(listed["keys"][0]["public_key"], longest_line);
}

/// A node's requests are read as its protocol wrote them. Control serves only the protocols it
/// knows (`412` for another), so a field it does not have comes from a node of the protocol
/// before, or from records written by a later release that was rolled back (the reports Control
/// keeps in its database are these same types): it is dropped, not refused. A body that does not
/// fit is refused with `400` and the reason, as on `/v1`.
#[tokio::test]
async fn internal_bodies_are_read_as_the_node_s_protocol_wrote_them() {
    let c = TestCluster::start(0, 0).await;
    let node = &c.creds("node-1").http;
    let heartbeat_url = format!("{}/internal/v1/nodes/heartbeat", c.enroller.internal_url);
    let mut heartbeat = serde_json::to_value(empty_heartbeat(1, None)).unwrap();
    heartbeat["dropped_in_a_later_protocol"] = true.into();
    heartbeat["bases"] = serde_json::json!([{"version": "v", "sha256": "s", "added_later": 1}]);
    assert_eq!(send(node.post(&heartbeat_url).json(&heartbeat)).await.0, 200);
    let (status, body) = send(node.post(&heartbeat_url).json(&serde_json::json!({"total_vcpus": "many"}))).await;
    assert!(status == 400 && body["error"].as_str().unwrap().contains("invalid type"), "{status} {body}");
}

/// A node asks where Control calls it, to put its RPC listener there (deploy/setup.sh): the
/// address it is enrolled at, its own and no other's, until it joins at another.
#[tokio::test]
async fn a_node_learns_the_address_it_is_enrolled_at() {
    let c = TestCluster::start(0, 0).await;
    c.enroll("node-7", "10.0.0.7:9101").await;
    let enrollment = |node: &str| {
        send(c.creds(node).http.get(format!("{}/internal/v1/nodes/enrollment", c.enroller.internal_url)))
    };
    assert_eq!(enrollment("node-7").await, (200, serde_json::json!({"node_id": "node-7", "rpc_addr": "10.0.0.7:9101"})));
    let node_1: String = sqlx::query_scalar("SELECT rpc_addr FROM nodes WHERE id = 'node-1'").fetch_one(&c.db).await.unwrap();
    assert_ne!(node_1, "10.0.0.7:9101");
    assert_eq!(enrollment("node-1").await, (200, serde_json::json!({"node_id": "node-1", "rpc_addr": node_1})));
    // A token for another address changes nothing until the node joins with it.
    cluster_ca::create_join_token(&c.db, "node-7", "10.0.0.8:9101", SSH_ADDR).await.unwrap();
    assert_eq!(enrollment("node-7").await.1["rpc_addr"], "10.0.0.7:9101");
    c.enroll("node-7", "10.0.0.8:9101").await;
    assert_eq!(enrollment("node-7").await.1["rpc_addr"], "10.0.0.8:9101");
    // Also on its way back after a fence, as right after setup enrolled it again; not revoked.
    sqlx::query("UPDATE nodes SET rejoin_quarantine_pending = true WHERE id = 'node-7'").execute(&c.db).await.unwrap();
    assert_eq!(enrollment("node-7").await.0, 200);
    cluster_ca::revoke_node(&c.db, "node-7").await.unwrap();
    assert_eq!(enrollment("node-7").await.0, 403);
}

#[tokio::test]
async fn internal_routes_need_a_node_certificate_from_the_cluster_ca() {
    let c = TestCluster::start(0, 0).await;
    let internal_url = &c.enroller.internal_url;

    // The router serves exactly the table, and only the join route is open without a certificate.
    let table = internal_routes();
    let table_paths: BTreeSet<String> = table.iter().map(|r| r.path.to_owned()).collect();
    assert_eq!(router_paths(&build_internal_router(c.control.clone(), c.db.clone())), table_paths);
    let open: Vec<&str> = table
        .iter()
        .filter(|r| r.access == InternalAccess::Join)
        .map(|r| r.path)
        .collect();
    assert_eq!(open, ["/internal/v1/nodes/join"]);

    let anonymous = c.enroller.anonymous();
    for route in &table {
        let url = format!("{internal_url}{}", route.path.replace("{id}", &Uuid::new_v4().to_string()));
        let request = |client: &reqwest::Client| {
            client.request(route.method.clone(), &url).json(&serde_json::json!({}))
        };
        let (no_cert, _) = send(request(&anonymous)).await;
        match route.access {
            // Reached without a certificate: the empty body is what is refused.
            InternalAccess::Join => assert_eq!(no_cert, 400, "{}", route.path),
            InternalAccess::AlsoFenced | InternalAccess::Node => {
                assert_eq!(no_cert, 401, "{}", route.path);
                // With a node certificate the request gets past the gate, to the handler.
                let (with_cert, _) = send(request(&c.creds("node-1").http)).await;
                assert!(![401, 403].contains(&with_cert), "{} answered {with_cert}", route.path);
            }
        }
    }
    // Another method on a listed path, and a path that is not listed, reach no handler.
    let heartbeat_url = format!("{internal_url}/internal/v1/nodes/heartbeat");
    assert_eq!(c.creds("node-1").http.get(&heartbeat_url).send().await.unwrap().status(), 405);
    assert_eq!(
        c.creds("node-1").http.post(format!("{internal_url}/v1/sandboxes")).send().await.unwrap().status(),
        404
    );

    // A certificate from another CA, for the same node name and a key of its own: the TLS
    // handshake fails, so no request is ever made.
    let (other_ca, _) = ortam_pki::Ca::create().unwrap();
    let key = Arc::new(ortam_pki::generate_key().unwrap());
    let forged = other_ca
        .issue(&ortam_pki::node_name("node-1"), &key.subject_public_key_info(), CERT_LIFETIME)
        .unwrap();
    let stranger = c.enroller.creds(key, forged.pem);
    assert!(stranger.http.post(&heartbeat_url).json(&empty_heartbeat(1, None)).send().await.is_err());

    // Plain HTTP to the internal port gets nowhere.
    let port = internal_url.rsplit(':').next().unwrap();
    let plain = reqwest::Client::builder().timeout(Duration::from_secs(5)).build().unwrap();
    assert!(plain
        .post(format!("http://127.0.0.1:{port}/internal/v1/nodes/heartbeat"))
        .json(&empty_heartbeat(1, None))
        .send()
        .await
        .is_err());

    // Control's own certificate is not a node's.
    let control_as_client = ortam_pki::mtls_client(
        c.control_tls.clone(),
        &c.enroller.ca_der,
        c.enroller.hosts.clone(),
        Duration::from_secs(5),
    )
    .unwrap();
    let resp = control_as_client.post(&heartbeat_url).json(&empty_heartbeat(1, None)).send().await.unwrap();
    assert_eq!(resp.status(), 403);

    let logs = logs();
    for reason in ["no_certificate", "not_a_node_certificate"] {
        assert!(logs.contains(&format!("event=\"internal_auth_failure\" reason=\"{reason}\"")), "{reason}");
    }
}

#[tokio::test]
async fn a_node_is_its_certificate_and_only_while_its_row_holds_the_same_key() {
    let c = TestCluster::start(0, 0).await;
    let node_row = |id: &'static str| {
        let db = c.db.clone();
        async move {
            sqlx::query_as::<_, (String, DateTime<Utc>, i64)>(
                "SELECT rpc_addr, last_heartbeat_at, free_disk_mib FROM nodes WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&db)
            .await
            .unwrap()
        }
    };

    // A heartbeat reports for the node of the certificate and touches no other row.
    let n2_before = node_row("node-2").await;
    c.heartbeat_custom("node-1", 123_456, vec![], vec![], vec![], BTreeMap::new(), 1, None, vec![])
        .await;
    assert_eq!(node_row("node-1").await.2, 123_456);
    assert_eq!(node_row("node-2").await, n2_before);
    // A request body cannot name the node: the old identity fields are ignored.
    let mut spoof = serde_json::to_value(empty_heartbeat(1, None)).unwrap();
    spoof["node_id"] = "node-2".into();
    spoof["rpc_addr"] = "127.0.0.1:1".into();
    spoof["free_disk_mib"] = 222_222.into();
    let resp = c.internal("node-1", "/internal/v1/nodes/heartbeat").json(&spoof).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(node_row("node-1").await.2, 222_222);
    assert_eq!(node_row("node-1").await.0, c.n1_addr);
    assert_eq!(node_row("node-2").await, n2_before);

    // An Execution is completed only by the node it runs on.
    let (_, sbx) = c.create_sandbox(serde_json::json!({"name": "owned", "size": "small"})).await;
    let id: Uuid = serde_json::from_value(sbx["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    let (status, exec) = send(
        c.http
            .post(c.url(&format!("/v1/sandboxes/{id}/executions")))
            .json(&serde_json::json!({"argv": ["/bin/true"]})),
    )
    .await;
    assert_eq!(status, 202);
    let exec_id: Uuid = serde_json::from_value(exec["id"].clone()).unwrap();
    let done = NodeExecStatusResp {
        exec_id,
        finished: true,
        outcome: Some("exited".into()),
        exit_code: Some(0),
        stdout_bytes: 0,
        stderr_bytes: 0,
        stdout_truncated: false,
        stderr_truncated: false,
    };
    let complete = format!("/internal/v1/executions/{exec_id}/complete");
    let exec_row = || async {
        sqlx::query_as::<_, (Option<String>, bool)>("SELECT outcome, is_live FROM executions WHERE id = $1")
            .bind(exec_id)
            .fetch_one(&c.db)
            .await
            .unwrap()
    };
    assert_eq!(c.internal("node-2", &complete).json(&done).send().await.unwrap().status(), 403);
    assert_eq!(exec_row().await, (None, true));
    // An Execution Control has no row for answers 404, which tells the node to drop it.
    let unknown = format!("/internal/v1/executions/{}/complete", Uuid::new_v4());
    assert_eq!(c.internal("node-1", &unknown).json(&done).send().await.unwrap().status(), 404);
    assert_eq!(c.internal("node-1", &complete).json(&done).send().await.unwrap().status(), 200);
    assert_eq!(exec_row().await, (Some("exited".into()), false));

    // SSH: a node is given the way into a Sandbox only when the Sandbox runs on it.
    let ssh_key = ortam_ssh::generate_ed25519_key().unwrap();
    let public_key = ssh_key.public_key().to_openssh().unwrap();
    let fingerprint = ssh_key
        .public_key()
        .fingerprint(russh::keys::ssh_key::HashAlg::Sha256)
        .to_string();
    let (status, _) = send(
        c.http
            .put(c.url(&format!("/v1/sandboxes/{id}/ssh-access")))
            .json(&serde_json::json!({"keys": [{"user_id": "u1", "public_key": public_key}]})),
    )
    .await;
    assert_eq!(status, 200);
    let ssh_req = ortam_proto::SshAuthorizeReq {
        sandbox_id: id,
        key_fingerprint: fingerprint.clone(),
        public_key: public_key.clone(),
    };
    let authorize = |node: &'static str| {
        let req = c.internal(node, "/internal/v1/ssh/authorize").json(&ssh_req);
        async move { req.send().await.unwrap().json::<ortam_proto::SshAuthorizeResp>().await.unwrap() }
    };
    let verify = |node: &'static str| {
        let req = c.internal(node, "/internal/v1/ssh/verify").json(&ortam_proto::SshVerifySessionReq {
            sandbox_id: id,
            key_fingerprint: fingerprint.clone(),
        });
        async move { req.send().await.unwrap().json::<ortam_proto::SshVerifySessionResp>().await.unwrap().valid }
    };
    let owner = authorize("node-1").await;
    assert!(owner.allowed);
    assert!(owner.vsock_socket.is_some());
    assert_eq!(owner.vsock_socket.as_deref(), c.get_sandbox(id).await["vsock_socket"].as_str());
    let other = authorize("node-2").await;
    assert!(!other.allowed);
    assert_eq!(other.vsock_socket, None);
    assert!(verify("node-1").await);
    assert!(!verify("node-2").await);

    // A stopped Sandbox is started by an SSH login through the node it ran on last, on that
    // node, or not at all. A node that names the Sandbox of another gets nothing, whether the
    // Sandbox is Stopped, Lost, or never ran.
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    let starts = || (c.n1.start_calls.load(Ordering::SeqCst), c.n2.start_calls.load(Ordering::SeqCst));
    let activations = || c.count("SELECT count(*) FROM activations");
    let (starts_before, activations_before) = (starts(), activations().await);
    let set_state = |state: &'static str, node: Option<&'static str>| {
        sqlx::query("UPDATE sandboxes SET state = $2, node_id = $3 WHERE id = $1").bind(id).bind(state).bind(node).execute(&c.db)
    };
    for (state, node) in [("Stopped", Some("node-1")), ("Lost", Some("node-1")), ("Stopped", None)] {
        set_state(state, node).await.unwrap();
        let refused = authorize("node-2").await;
        assert!(!refused.allowed && refused.vsock_socket.is_none(), "{state} {node:?}");
        assert!(refused.reason.as_deref().is_some_and(|why| why.contains("start it through the API or with `ortam ssh`")), "{refused:?}");
        let view = c.get_sandbox(id).await;
        assert_eq!((view["state"].as_str(), view["node_id"].as_str()), (Some(state), node), "{view}");
        // The check a node makes before a login may start the Sandbox: only the node it ran
        // on last hears that the key may enter.
        assert_eq!(verify("node-1").await, node == Some("node-1"), "{state} {node:?}");
        assert!(!verify("node-2").await, "{state} {node:?}");
    }
    set_state("Stopped", Some("node-1")).await.unwrap();
    // Start itself holds to it under the row lock: the Sandbox can have moved since the look.
    let moved = ortam_control::sandboxes::start_sandbox_for_login(&c.control, id, "node-2".into()).await.err().unwrap();
    assert_eq!(moved.0, 409);
    assert_eq!((starts(), activations().await), (starts_before, activations_before));
    // While node-1 cannot take it, its login is refused and nothing is started elsewhere.
    sqlx::query("UPDATE nodes SET status = 'draining' WHERE id = 'node-1'").execute(&c.db).await.unwrap();
    let refused = c.internal("node-1", "/internal/v1/ssh/authorize").json(&ssh_req).send().await.unwrap();
    assert_eq!(refused.status(), 409);
    assert_eq!(c.get_sandbox(id).await["state"], "Stopped");
    assert_eq!((starts(), activations().await), (starts_before, activations_before));
    sqlx::query("UPDATE nodes SET status = 'online' WHERE id = 'node-1'").execute(&c.db).await.unwrap();
    let woken = authorize("node-1").await;
    assert!(woken.allowed && woken.vsock_socket.is_some());
    assert_eq!(c.get_sandbox(id).await["node_id"], "node-1");
    assert_eq!(starts(), (starts_before.0 + 1, starts_before.1));
    // The login that woke it is a login for idle auto-stop too.
    let logged_in: bool = sqlx::query_scalar("SELECT last_login_at IS NOT NULL FROM activations WHERE sandbox_id = $1 AND ended_at IS NULL")
        .bind(id)
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert!(logged_in);
    assert!(!authorize("node-2").await.allowed);
    // The API moves it, and then its login is the other node's.
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    assert_eq!(c.start_sandbox(id, Some("node-2")).await.0, 200);
    assert!(authorize("node-2").await.allowed && !authorize("node-1").await.allowed);

    // Re-enrolling node-2 gives it a new key. Its earlier certificate is still valid by date
    // and by CA, but is no longer the enrolled key: refused on the very next request.
    let old = c.creds("node-2");
    assert_eq!(heartbeat_as(&c.enroller, &old).await.status(), 200);
    let new = c.enroll("node-2", &c.n2_addr).await;
    assert_eq!(heartbeat_as(&c.enroller, &old).await.status(), 403);
    assert_eq!(heartbeat_as(&c.enroller, &new).await.status(), 200);
    // So is a certificate the CA signed for the right name and a key that never enrolled.
    let key = Arc::new(ortam_pki::generate_key().unwrap());
    let unenrolled = c
        .control
        .ca
        .issue(&ortam_pki::node_name("node-2"), &key.subject_public_key_info(), CERT_LIFETIME)
        .unwrap();
    assert_eq!(heartbeat_as(&c.enroller, &c.enroller.creds(key.clone(), unenrolled.pem)).await.status(), 403);
    // And a certificate for a node that has no row.
    let ghost = c
        .control
        .ca
        .issue(&ortam_pki::node_name("node-ghost"), &key.subject_public_key_info(), CERT_LIFETIME)
        .unwrap();
    assert_eq!(heartbeat_as(&c.enroller, &c.enroller.creds(key, ghost.pem)).await.status(), 403);
    let ghost_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM nodes WHERE id = 'node-ghost'")
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert_eq!(ghost_rows, 0, "a heartbeat never creates a node");

    // Revoked: refused from the next request, and back only by joining again.
    cluster_ca::revoke_node(&c.db, "node-2").await.unwrap();
    assert_eq!(heartbeat_as(&c.enroller, &new).await.status(), 403);
    assert!(cluster_ca::revoke_node(&c.db, "node-nope").await.is_err());
    let rejoined = c.enroll("node-2", &c.n2_addr).await;
    assert_eq!(heartbeat_as(&c.enroller, &new).await.status(), 403);
    assert_eq!(heartbeat_as(&c.enroller, &rejoined).await.status(), 200);

    // A heartbeat that passed the gate a moment before a revocation committed must not report
    // for the node: it is checked again under the node row lock. The row is held locked here
    // while the heartbeat arrives, revoked, and released.
    let mut held = c.db.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM nodes WHERE id = 'node-1' FOR UPDATE")
        .execute(&mut *held)
        .await
        .unwrap();
    let racing = tokio::spawn(heartbeat_as_owned(c.enroller.clone(), c.creds("node-1")));
    tokio::time::sleep(Duration::from_millis(500)).await;
    sqlx::query("UPDATE nodes SET revoked_at = now(), free_disk_mib = 1 WHERE id = 'node-1'")
        .execute(&mut *held)
        .await
        .unwrap();
    held.commit().await.unwrap();
    assert_eq!(racing.await.unwrap(), 403);
    assert_eq!(node_row("node-1").await.2, 1, "the late report changed nothing");

    let logs = logs();
    for reason in ["not_the_enrolled_key", "unknown_node", "revoked_node", "not_this_nodes_execution"] {
        assert!(logs.contains(&format!("reason=\"{reason}\"")), "{reason}");
    }
    assert!(logs.contains("event=\"node_revoked\" node_id=node-2"));
}

#[tokio::test]
async fn a_join_token_enrolls_one_key_once_within_the_hour() {
    let c = TestCluster::start(0, 0).await;
    let e = &c.enroller;
    let key = ortam_pki::generate_key().unwrap();
    let node_key = |id: &'static str| {
        let db = c.db.clone();
        async move {
            sqlx::query_scalar::<_, Option<Vec<u8>>>("SELECT tls_key_sha256 FROM nodes WHERE id = $1")
                .bind(id)
                .fetch_optional(&db)
                .await
                .unwrap()
        }
    };

    // The token names the CA; a client that pins another CA never sends the request.
    let token = join_token(&c.db, "node-5").await;
    let parsed = ortam_pki::JoinToken::parse(&token).unwrap();
    assert_eq!(parsed.ca_fingerprint, e.ca_fingerprint());
    let (other_ca, _) = ortam_pki::Ca::create().unwrap();
    let wrong_pin = ortam_pki::pinned_client(other_ca.fingerprint(), e.hosts.clone(), Duration::from_secs(5)).unwrap();
    assert!(wrong_pin.post(format!("{}/internal/v1/nodes/join", e.internal_url)).send().await.is_err());

    // Wrong secret, unknown token, malformed token: refused, and no node appears.
    let wrong_secret = {
        // Same token id, another secret.
        let other = ortam_pki::JoinToken::generate(parsed.ca_fingerprint).encode();
        let mut parts: Vec<&str> = other.split('.').collect();
        parts[1] = &parsed.id;
        parts.join(".")
    };
    let unknown = ortam_pki::JoinToken::generate(parsed.ca_fingerprint).encode();
    for bad in [wrong_secret.as_str(), unknown.as_str(), "not-a-token"] {
        assert_eq!(e.join(bad, &key).await.status(), 403);
    }
    assert_eq!(node_key("node-5").await, None);
    // A request that is not a valid certificate request is refused and does not use the token up.
    let with_garbage = |token: &str| {
        e.anonymous().post(format!("{}/internal/v1/nodes/join", e.internal_url)).json(&NodeJoinReq {
            token: token.to_owned(),
            csr_pem: "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n".into(),
        })
    };
    assert_eq!(with_garbage(&token).send().await.unwrap().status(), 400);
    // The token is checked first: without its secret the request is refused as a wrong token,
    // and is never read.
    assert_eq!(with_garbage(&wrong_secret).send().await.unwrap().status(), 403);

    // The right token enrolls the node under the token's id, with the request's key.
    let resp = e.join(&token, &key).await;
    assert_eq!(resp.status(), 200);
    let joined: NodeJoinResp = resp.json().await.unwrap();
    assert_eq!(joined.node_id, "node-5");
    let enrolled_key = ortam_pki::key_sha256(&key.subject_public_key_info()).to_vec();
    assert_eq!(node_key("node-5").await, Some(Some(enrolled_key.clone())));
    let (status, cleared): (String, i64) =
        sqlx::query_as("SELECT status, barrier_cleared_epoch FROM nodes WHERE id = 'node-5'")
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert_eq!((status.as_str(), cleared), ("unreachable", 0), "no Sandbox lands on it before its first heartbeat");
    let creds = e.creds(Arc::new(key), joined.certificate_pem);
    assert_eq!(heartbeat_as(e, &creds).await.status(), 200);

    // The answer was lost: the same token with the same key gets a certificate again.
    let retry = e.join(&token, &creds.key).await;
    assert_eq!(retry.status(), 200);
    let again: NodeJoinResp = retry.json().await.unwrap();
    assert_ne!(again.certificate_pem, creds.certificate_pem);
    assert_eq!(heartbeat_as(e, &e.creds(creds.key.clone(), again.certificate_pem)).await.status(), 200);
    assert_eq!(node_key("node-5").await, Some(Some(enrolled_key.clone())));

    // The same token with another key is a reuse: refused, and the enrolled key stays.
    let thief = ortam_pki::generate_key().unwrap();
    assert_eq!(e.join(&token, &thief).await.status(), 403);
    assert_eq!(node_key("node-5").await, Some(Some(enrolled_key.clone())));

    // Attempts are bounded: after five wrong presentations the token is dead, even for the
    // key that used it.
    for _ in 0..4 {
        assert_eq!(e.join(&token, &thief).await.status(), 403);
    }
    assert_eq!(e.join(&token, &creds.key).await.status(), 403);
    let attempts: i32 = sqlx::query_scalar("SELECT failed_attempts FROM node_join_tokens WHERE id = $1")
        .bind(&parsed.id)
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert_eq!(attempts, 5);

    // An expired token is refused; a newer token for the same node replaces an older one.
    let expired = join_token(&c.db, "node-6").await;
    sqlx::query("UPDATE node_join_tokens SET expires_at = now() - interval '1 second' WHERE node_id = 'node-6'")
        .execute(&c.db)
        .await
        .unwrap();
    assert_eq!(e.join(&expired, &thief).await.status(), 403);
    // Its request is not read either.
    assert_eq!(with_garbage(&expired).send().await.unwrap().status(), 403);
    let first = join_token(&c.db, "node-6").await;
    let second = join_token(&c.db, "node-6").await;
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM node_join_tokens WHERE node_id = 'node-6'")
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert_eq!(rows, 1, "one token per node");
    assert_eq!(e.join(&first, &thief).await.status(), 403);
    assert_eq!(e.join(&second, &thief).await.status(), 200);
    let (ttl_secs,): (f64,) = sqlx::query_as(
        "SELECT extract(epoch FROM expires_at - created_at)::float8 FROM node_join_tokens WHERE node_id = 'node-6'",
    )
    .fetch_one(&c.db)
    .await
    .unwrap();
    assert_eq!(ttl_secs, 3600.0);

    // `node revoke` cancels the token of a node that has not joined yet.
    let cancelled = join_token(&c.db, "node-8").await;
    cluster_ca::revoke_node(&c.db, "node-8").await.unwrap();
    assert_eq!(e.join(&cancelled, &thief).await.status(), 403);
    assert_eq!(node_key("node-8").await, None);
    assert!(cluster_ca::revoke_node(&c.db, "node-8").await.is_err(), "nothing left to revoke");

    // Node ids are DNS labels, and both addresses are host:port; nothing is stored otherwise.
    for bad in ["Node-1", "node_1", "a.b", "-a", ""] {
        assert!(cluster_ca::create_join_token(&c.db, bad, RPC_ADDR, SSH_ADDR).await.is_err(), "{bad}");
    }
    for bad_addr in ["no-port", "http://127.0.0.1:9", "127.0.0.1:99999", ""] {
        assert!(cluster_ca::create_join_token(&c.db, "node-9", bad_addr, SSH_ADDR).await.is_err(), "{bad_addr}");
        assert!(cluster_ca::create_join_token(&c.db, "node-9", RPC_ADDR, bad_addr).await.is_err(), "{bad_addr}");
    }
    let tokens: i64 = sqlx::query_scalar("SELECT count(*) FROM node_join_tokens WHERE node_id = 'node-9'")
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert_eq!(tokens, 0);

    // Tokens never reach the log; the events do.
    let logs = logs();
    for secret in [token.as_str(), first.as_str(), second.as_str(), wrong_secret.as_str()] {
        let secret_part = secret.split('.').nth(2).unwrap();
        assert!(!logs.contains(secret_part), "a join token secret was logged");
    }
    for needle in [
        "event=\"node_joined\" node_id=node-5",
        "event=\"node_certificate_issued\" node_id=node-5 reason=\"join\"",
        "event=\"node_join_refused\" reason=\"wrong_secret\"",
        "event=\"node_join_refused\" reason=\"unknown_token\"",
        "event=\"node_join_refused\" reason=\"malformed_token\"",
        "event=\"node_join_refused\" reason=\"token_already_used\"",
        "event=\"node_join_refused\" reason=\"too_many_attempts\"",
        "event=\"node_join_refused\" reason=\"expired_token\"",
    ] {
        assert!(logs.contains(needle), "{needle}");
    }
}

#[tokio::test]
async fn a_heartbeat_answer_names_every_server_that_listens_or_may_join() {
    let c = TestCluster::start(0, 0).await;
    // The node row says where a server listens; the token it joined with no longer does.
    c.enroll("node-moved", "10.0.0.1:7001").await;
    c.set_rpc_addr("node-moved", "10.0.0.2:7001").await;
    // Control may still call a fenced node, never a revoked one.
    c.time_out("node-2").await;
    let fenced = c.http.post(format!("{}/v1/nodes/node-2/fence-confirm", c.base_url)).send().await.unwrap();
    assert_eq!(fenced.status(), 200);
    c.enroll("node-revoked", "10.0.0.3:7001").await;
    cluster_ca::revoke_node(&c.db, "node-revoked").await.unwrap();
    // A node named by `mark-restored --missing-node` has no address.
    sqlx::query(
        "INSERT INTO nodes(id, rpc_addr, ssh_addr, total_vcpus, total_ram_mib, total_disk_mib, status)
         VALUES ('node-missing', '', '', 0, 0, 0, 'unreachable')",
    )
    .execute(&c.db)
    .await
    .unwrap();
    cluster_ca::create_join_token(&c.db, "node-open", "10.0.0.4:7001", SSH_ADDR).await.unwrap();
    cluster_ca::create_join_token(&c.db, "node-expired", "10.0.0.5:7001", SSH_ADDR).await.unwrap();
    sqlx::query("UPDATE node_join_tokens SET expires_at = now() - interval '1 second' WHERE node_id = 'node-expired'")
        .execute(&c.db)
        .await
        .unwrap();
    // An address both enrolled and in an open token is named once.
    cluster_ca::create_join_token(&c.db, "node-same", &c.n1_addr, SSH_ADDR).await.unwrap();

    let mut want = vec![
        c.n1_addr.clone(),
        c.n2_addr.clone(),
        "10.0.0.2:7001".to_owned(),
        "10.0.0.4:7001".to_owned(),
    ];
    want.sort();
    assert_eq!(c.heartbeat("node-1", vec![], vec![]).await.cluster_endpoints, want);
}

#[tokio::test]
async fn a_certificate_is_renewed_in_its_last_third_and_not_on_every_heartbeat() {
    let c = TestCluster::start(0, 0).await;
    // A second internal listener of the same Control, issuing 90-second certificates: renewal
    // is due in the last 30 seconds, and at most once every 3 seconds.
    let mut short = c.control.clone();
    short.node_cert_lifetime = Duration::from_secs(90);
    let e = serve_internal(&short, &c.control_tls).await;
    let creds = e.enroll("node-short", "127.0.0.1:9").await;
    let name = ortam_pki::node_name("node-short");
    let spki = creds.key.subject_public_key_info();
    // The node's certificate as it will be later in its life: same key, `secs` left.
    let aged = |secs: u64| e.creds(creds.key.clone(), c.control.ca.issue(&name, &spki, Duration::from_secs(secs)).unwrap().pem);

    // Fresh: nothing to renew, heartbeat after heartbeat.
    assert_eq!(renewal_offered(&e, &creds).await, None);
    assert_eq!(renewal_offered(&e, &creds).await, None);
    // Due by its dates, but Control issued this node a certificate a moment ago (the join).
    let aging = aged(20);
    assert_eq!(renewal_offered(&e, &aging).await, None);

    // In the last third of its life the heartbeat answer carries a new certificate for the
    // same key, once: the next heartbeat with the old certificate gets none.
    tokio::time::sleep(Duration::from_millis(3200)).await;
    let renewed = renewal_offered(&e, &aging).await.expect("a renewed certificate");
    assert_eq!(renewal_offered(&e, &aging).await, None, "no re-issue on the next heartbeat");
    let old = aging.tls.leaf().unwrap();
    let new = ortam_pki::PeerCert::parse(&ortam_pki::certs_from_pem(&renewed).unwrap()[0]).unwrap();
    assert_eq!(new.name, name);
    assert_eq!(new.spki_der, old.spki_der);
    assert!(new.not_after >= old.not_after + 60);

    // The node goes on with the new certificate, which is fresh again.
    let renewed = e.creds(creds.key.clone(), renewed);
    assert_eq!(renewal_offered(&e, &renewed).await, None);

    // After the pause a fresh certificate still gets nothing, while a node that never picked
    // the renewal up (the answer was lost) is offered one again.
    tokio::time::sleep(Duration::from_millis(3200)).await;
    assert_eq!(renewal_offered(&e, &renewed).await, None, "a fresh certificate is not renewed");
    assert!(renewal_offered(&e, &aging).await.is_some(), "offered again after the pause");

    // Every request is a new handshake, so an expired certificate gets no request through.
    // A caller that keeps its connection open instead is refused on that connection too.
    let brief = aged(2);
    let lingering = ortam_pki::mtls_client_builder(brief.tls.clone(), &e.ca_der, e.hosts.clone())
        .unwrap()
        .pool_max_idle_per_host(1)
        .build()
        .unwrap();
    let heartbeat_url = format!("{}/internal/v1/nodes/heartbeat", e.internal_url);
    let linger = || lingering.post(&heartbeat_url).json(&empty_heartbeat(1, None)).send();
    assert_eq!(heartbeat_as(&e, &brief).await.status(), 200);
    assert_eq!(linger().await.unwrap().status(), 200);
    tokio::time::sleep(Duration::from_millis(3100)).await;
    assert!(brief.http.post(&heartbeat_url).json(&empty_heartbeat(1, None)).send().await.is_err());
    assert_eq!(linger().await.unwrap().status(), 401);

    let logs = logs();
    let renewals = logs
        .lines()
        .filter(|l| l.contains("event=\"node_certificate_issued\" node_id=node-short reason=\"renewal\""))
        .count();
    assert_eq!(renewals, 2);

    // The pause is shorter for a certificate that is about to expire. With 30-day certificates
    // (renewal due in the last 10 days, at most once a day): 12 hours after the last issue, a
    // certificate with 9 days left still waits, and one with 6 hours left is offered a renewal,
    // because its pause is half of what it has left.
    const HOUR: Duration = Duration::from_secs(3600);
    let mut long = c.control.clone();
    long.node_cert_lifetime = 30 * 24 * HOUR;
    let e = serve_internal(&long, &c.control_tls).await;
    let creds = e.enroll("node-long", "127.0.0.1:9").await;
    let spki = creds.key.subject_public_key_info();
    let aged = |left: Duration| {
        let cert = c.control.ca.issue(&ortam_pki::node_name("node-long"), &spki, left).unwrap();
        e.creds(creds.key.clone(), cert.pem)
    };
    sqlx::query("UPDATE nodes SET tls_cert_issued_at = now() - interval '12 hours' WHERE id = 'node-long'")
        .execute(&c.db)
        .await
        .unwrap();
    assert_eq!(renewal_offered(&e, &aged(9 * 24 * HOUR)).await, None);
    assert!(renewal_offered(&e, &aged(6 * HOUR)).await.is_some(), "offered again before it expires");
    assert!(logs.contains("reason=\"expired_certificate\" node_id=\"node-short\""));
}

#[tokio::test]
async fn control_calls_only_the_node_it_means_and_nodes_answer_only_control() {
    let c = TestCluster::start(0, 0).await;
    let (_, sbx) = c.create_sandbox(serde_json::json!({"name": "meant", "size": "small"})).await;
    let id: Uuid = serde_json::from_value(sbx["id"].clone()).unwrap();

    // node-2's row points at node-1's listener (a wrong address, or a node that lies about
    // where it is). Control asks for node-2 by name, the server there proves to be node-1,
    // and the call fails before any request is sent.
    c.set_rpc_addr("node-2", &c.n1_addr).await;
    assert_eq!(c.start_sandbox(id, Some("node-2")).await.0, 502);
    assert_eq!(c.n1.start_calls.load(Ordering::SeqCst), 0);
    assert_eq!(c.n2.start_calls.load(Ordering::SeqCst), 0);
    assert_eq!(c.get_sandbox(id).await["state"], "Stopped", "the Start was never sent");

    // The node's listener answers only Control: another node's certificate is refused, and no
    // certificate at all does not get through the handshake.
    let start_url = c
        .enroller
        .hosts
        .url(&ortam_pki::node_name("node-1"), &c.n1_addr, "/internal/v1/sandboxes/start")
        .unwrap();
    let as_node_2 = c.creds("node-2").http.post(&start_url).json(&serde_json::json!({})).send().await.unwrap();
    assert_eq!(as_node_2.status(), 403);
    assert!(c.enroller.anonymous().post(&start_url).json(&serde_json::json!({})).send().await.is_err());
    assert_eq!(c.n1.start_calls.load(Ordering::SeqCst), 0);

    // What Control's own node client does with a request, whatever the handler above it.
    let call = |node: &'static str| {
        let control = c.control.clone();
        async move {
            control
                .post_internal_classified::<_, serde_json::Value>(
                    node,
                    "/internal/v1/sandboxes/start",
                    &serde_json::json!({}),
                    None,
                )
                .await
        }
    };
    // A request the node takes and does not answer may have been carried out.
    c.n1.behavior.lock().unwrap().hang_up = true;
    assert!(matches!(call("node-1").await, Err(RpcError::Transport(_))));
    c.n1.behavior.lock().unwrap().hang_up = false;
    // One whose server name does not resolve, or whose port is closed, cannot have been.
    for addr in ["no-such-host.invalid:9101".to_owned(), dead_addr().await] {
        c.set_rpc_addr("node-1", &addr).await;
        assert!(matches!(call("node-1").await, Err(RpcError::NotConnected(_))), "{addr}");
    }
    // Nor one whose server ends the connection before the handshake is done.
    let closes = TcpListener::bind("127.0.0.1:0").await.unwrap();
    c.set_rpc_addr("node-1", &closes.local_addr().unwrap().to_string()).await;
    let closing = tokio::spawn(async move {
        loop {
            let _ = closes.accept().await;
        }
    });
    assert!(matches!(call("node-1").await, Err(RpcError::NotConnected(_))));
    closing.abort();
    // A call that ran out of its own time is not taken apart: its outcome is unknown.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    c.set_rpc_addr("node-1", &silent.local_addr().unwrap().to_string()).await;
    let timed_out = c
        .control
        .post_internal_classified::<_, serde_json::Value>("node-1", "/health", &serde_json::json!({}), Some(Duration::from_millis(300)))
        .await;
    assert!(matches!(timed_out, Err(RpcError::Transport(_))), "{timed_out:?}");
    c.set_rpc_addr("node-1", &c.n1_addr).await;
    // node-1 is reached: its handler answers (and refuses the empty request).
    assert!(matches!(call("node-1").await, Err(RpcError::HttpStatus { status, .. }) if status == 422));

    // node-1 enrolls again under a new key while the server at its address still holds the old
    // one (a stolen or stale key). The name is right and the CA is right, Control talked to
    // that very server a moment ago, and it still refuses it now: it is not the enrolled key.
    let (_, other) = c.create_sandbox(serde_json::json!({"name": "meant-2", "size": "small"})).await;
    let other: Uuid = serde_json::from_value(other["id"].clone()).unwrap();
    c.enroll("node-1", &c.n1_addr).await;
    c.heartbeat("node-1", vec![], vec![]).await;
    assert!(matches!(call("node-1").await, Err(RpcError::NotConnected(_))));
    let (status, body) = c.start_sandbox(other, Some("node-1")).await;
    assert_eq!(status, 502);
    assert_eq!(c.n1.start_calls.load(Ordering::SeqCst), 0);
    // The caller is told which node and why, not the internal URL with the key in it.
    let error = body["error"].as_str().unwrap();
    let key_hex = hex::encode(ortam_pki::key_sha256(&c.creds("node-1").key.subject_public_key_info()));
    assert!(error.contains("on node 'node-1'") && error.contains("other than the one enrolled"), "{error}");
    assert!(!error.contains("https://") && !error.contains(&key_hex[..32]), "{error}");
    assert_eq!(error.matches("POST /internal/v1/sandboxes/start").count(), 1, "{error}");

    // A node Control decides not to call (here: its enrolled key is gone) gets no request, and
    // the Start is reverted as certainly not done: Stopped again, no activation left open.
    let (_, unsent_stub) = c.spawn_node("node-3").await;
    c.heartbeat("node-3", vec![], vec![]).await;
    sqlx::query("UPDATE nodes SET tls_key_sha256 = NULL WHERE id = 'node-3'").execute(&c.db).await.unwrap();
    let (_, unsent) = c.create_sandbox(serde_json::json!({"name": "meant-unsent", "size": "small"})).await;
    let unsent: Uuid = serde_json::from_value(unsent["id"].clone()).unwrap();
    let (status, body) = c.start_sandbox(unsent, Some("node-3")).await;
    assert_eq!(status, 502, "{body}");
    assert!(body["error"].as_str().unwrap().contains("not called"), "{body}");
    assert_eq!(unsent_stub.start_calls.load(Ordering::SeqCst), 0);
    assert_eq!(c.get_sandbox(unsent).await["state"], "Stopped");
    let end_reasons: Vec<Option<String>> =
        sqlx::query_scalar("SELECT end_reason FROM activations WHERE sandbox_id = $1 AND ended_at IS NOT NULL")
            .bind(unsent)
            .fetch_all(&c.db)
            .await
            .unwrap();
    assert_eq!(end_reasons, [Some("start_not_sent".to_owned())]);
    let open: i64 = sqlx::query_scalar("SELECT count(*) FROM activations WHERE sandbox_id = $1 AND ended_at IS NULL")
        .bind(unsent)
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert_eq!(open, 0);

    // Revoking a node takes it out at once: it is unreachable, its Sandboxes are Lost, nothing
    // more is placed on it, and Control sends it nothing.
    let (_, third) = c.create_sandbox(serde_json::json!({"name": "meant-3", "size": "small"})).await;
    let third: Uuid = serde_json::from_value(third["id"].clone()).unwrap();
    c.set_rpc_addr("node-2", &c.n2_addr).await;
    assert_eq!(c.start_sandbox(third, Some("node-2")).await.0, 200);
    let n2_starts = c.n2.start_calls.load(Ordering::SeqCst);
    assert!(matches!(call("node-2").await, Err(RpcError::HttpStatus { status, .. }) if status == 422));
    // Whatever its status, except fenced: here it is draining.
    sqlx::query("UPDATE nodes SET status = 'draining' WHERE id = 'node-2'").execute(&c.db).await.unwrap();
    cluster_ca::revoke_node(&c.db, "node-2").await.unwrap();
    let n2_status: String = sqlx::query_scalar("SELECT status FROM nodes WHERE id = 'node-2'")
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert_eq!(n2_status, "unreachable");
    let lost = c.get_sandbox(third).await;
    assert_eq!((lost["state"].as_str(), lost["recovery_state"].as_str()), (Some("Lost"), Some("rollback_to_restore_point")));
    assert!(matches!(call("node-2").await, Err(RpcError::NotSent(_))));
    let (_, fourth) = c.create_sandbox(serde_json::json!({"name": "meant-4", "size": "small"})).await;
    let fourth: Uuid = serde_json::from_value(fourth["id"].clone()).unwrap();
    assert_eq!(c.start_sandbox(fourth, Some("node-2")).await.0, 409);
    assert_eq!(c.n2.start_calls.load(Ordering::SeqCst), n2_starts);

    // A fenced node stays fenced when it is revoked: the operator's fence-confirm stands.
    sqlx::query("UPDATE nodes SET status = 'fenced' WHERE id = 'node-3'").execute(&c.db).await.unwrap();
    cluster_ca::revoke_node(&c.db, "node-3").await.unwrap();
    let (status, revoked): (String, bool) =
        sqlx::query_as("SELECT status, revoked_at IS NOT NULL FROM nodes WHERE id = 'node-3'")
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert_eq!((status.as_str(), revoked), ("fenced", true));
}

#[tokio::test]
async fn every_public_route_is_in_the_table_and_denies_by_default() {
    let c = TestCluster::start(0, 0).await;
    let (_, org) = c.new_organization("walker").await;
    let anon = reqwest::Client::new();
    let table: Vec<(Method, &str, Access)> = public_routes()
        .iter()
        .map(|r| (r.method.clone(), r.path, r.access))
        .collect();
    let table_paths: BTreeSet<String> = table.iter().map(|(_, p, _)| (*p).to_owned()).collect();

    // The router has exactly the table's paths. The internal routes are not on this listener
    // at all, whatever API key the caller sends.
    assert_eq!(
        router_paths(&build_router(c.control.clone())),
        table_paths,
        "a public route is missing from the route table"
    );
    for route in internal_routes() {
        let url = c.url(&route.path.replace("{id}", &Uuid::new_v4().to_string()));
        let resp = c.http.post(url).json(&serde_json::json!({})).send().await.unwrap();
        assert_eq!(resp.status(), 404, "{}", route.path);
    }

    let wrong_secret = format!("ortam_{}_{}", key_id_of(&c.bootstrap_key), "A".repeat(43));
    let unknown_key = format!("ortam_{}_{}", "0".repeat(16), "B".repeat(43));
    let bad_authorizations = [
        "Bearer not-a-key".to_owned(),
        format!("Bearer {unknown_key}"),
        format!("Bearer {wrong_secret}"),
        format!("Bearer {}x", c.bootstrap_key),
        format!("Bearer  {}", c.bootstrap_key),
        format!("Basic {}", c.bootstrap_key),
        c.bootstrap_key.clone(),
    ];

    assert!(table.iter().any(|(_, _, a)| *a == Access::Org));
    assert!(table.iter().any(|(_, _, a)| *a == Access::Operator));
    let sandbox = c.running_sandbox("walked", "node-1").await;
    for (method, path, access) in &table {
        let url = c.url(&path.replace("{id}", &Uuid::new_v4().to_string()));
        let what = format!("{method} {path}");
        if *access == Access::Public {
            assert_eq!(*path, "/health", "only /health may be public");
            assert_eq!(send(anon.request(method.clone(), &url)).await.0, 200, "{what}");
            continue;
        }
        let no_key = anon.request(method.clone(), &url).send().await.unwrap();
        assert_eq!(no_key.status(), 401, "{what} without a key");
        assert_eq!(no_key.headers()["www-authenticate"], "Bearer", "{what}");
        if *method == Method::GET {
            // HEAD is answered by the GET handler and needs the same key.
            assert_eq!(anon.head(&url).send().await.unwrap().status(), 401, "HEAD {path}");
        }
        for authorization in &bad_authorizations {
            let req = anon.request(method.clone(), &url).header("authorization", authorization);
            assert_eq!(send(req).await.0, 401, "{what} with a bad key");
        }
        let (org_status, _) = send(org.request(method.clone(), &url)).await;
        if *access == Access::Operator {
            assert_eq!(org_status, 403, "{what} with an organization key");
        } else {
            assert!(![401, 403, 405].contains(&org_status), "{what} refused an organization key: {org_status}");
        }
        if *method == Method::GET {
            // HEAD is answered as GET is, for either kind of key: the same status, no body.
            // For a Sandbox that exists (the operator's) and for an id that does not.
            let existing = c.url(&path.replace("{id}", &sandbox.to_string()));
            for (client, url) in [(&c.http, &existing), (&c.http, &url), (&org, &url)] {
                let get = client.get(url).send().await.unwrap();
                let head = client.head(url).send().await.unwrap();
                assert_ne!(head.status(), 500, "HEAD {path}");
                assert_eq!(head.status(), get.status(), "HEAD {path}");
                assert_eq!(head.headers().get("content-type"), get.headers().get("content-type"), "HEAD {path}");
                assert!(head.bytes().await.unwrap().is_empty(), "HEAD {path} has a body");
            }
        }
    }

    // A method the table does not list for a path is refused, even for the operator key.
    for path in &table_paths {
        let url = c.url(&path.replace("{id}", &Uuid::new_v4().to_string()));
        for method in [Method::GET, Method::HEAD, Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            let listed = if method == Method::HEAD { Method::GET } else { method.clone() };
            if table.iter().any(|(m, p, _)| *m == listed && p == path) {
                continue;
            }
            let status = c.http.request(method.clone(), &url).send().await.unwrap().status();
            assert_eq!(status, 405, "{method} {path} is not in the route table");
        }
    }

    // The gate itself refuses a route that reached a router without being in the table.
    let (db, throttle) = (c.db.clone(), c.control.throttle.clone());
    let rogue = Router::new()
        .route("/v1/rogue", axum::routing::get(|| async { "open" }))
        .route_layer(axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let (db, throttle) = (db.clone(), throttle.clone());
                async move { auth::require_api_key(&db, &throttle, &[], req, next).await }
            },
        ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rogue_url = format!("http://{}/v1/rogue", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, rogue).await;
    });
    assert_eq!(c.http.get(&rogue_url).send().await.unwrap().status(), 405);

    // Refusals are logged with a reason and the key id, never with the key.
    let logs = logs();
    for reason in ["missing_authorization", "malformed_key", "unknown_key"] {
        assert!(
            logs.lines().any(|l| l.contains("auth_failure") && l.contains(reason)),
            "no auth_failure log line with reason {reason}"
        );
    }
    for reason in ["wrong_secret", "operator_key_required"] {
        assert!(
            logs.lines().any(|l| l.contains("auth_failure") && l.contains(reason) && l.contains("key_id=")),
            "no auth_failure log line with reason {reason}"
        );
    }
    for secret in [c.bootstrap_key.as_str(), "not-a-key", &"A".repeat(43), &"B".repeat(43)] {
        assert!(!logs.contains(secret), "a presented key reached the log");
    }
}

#[tokio::test]
async fn another_organizations_objects_answer_404_and_stay_untouched() {
    let c = TestCluster::start_autosave(Duration::from_secs(3600), false).await;
    let (org_a, a) = c.new_organization("a").await;
    let (_, b) = c.new_organization("b").await;

    // Organization A makes one of everything.
    let (status, sbx) =
        send(a.post(c.url("/v1/sandboxes")).json(&serde_json::json!({"name": "a1", "size": "small"}))).await;
    assert_eq!(status, 201, "{sbx}");
    let sandbox = json_uuid(&sbx["id"]);
    let (status, started) = send(a.post(c.url(&format!("/v1/sandboxes/{sandbox}/start")))).await;
    assert_eq!(status, 200, "{started}");
    let (status, exec) = send(
        a.post(c.url(&format!("/v1/sandboxes/{sandbox}/executions")))
            .json(&serde_json::json!({"argv": ["/bin/true"]})),
    )
    .await;
    assert_eq!(status, 202, "{exec}");
    let execution = json_uuid(&exec["id"]);
    let (status, snap) = send(a.post(c.url(&format!("/v1/sandboxes/{sandbox}/snapshots")))).await;
    assert_eq!(status, 201, "{snap}");
    let snapshot = json_uuid(&snap["id"]);
    let ssh_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl a@example";
    let grant = serde_json::json!({"keys": [{"user_id": "u1", "public_key": ssh_key}]});
    let (status, ssh) =
        send(a.put(c.url(&format!("/v1/sandboxes/{sandbox}/ssh-access"))).json(&grant)).await;
    assert_eq!(status, 200, "{ssh}");
    let (_, listed) = send(a.get(c.url(&format!("/v1/sandboxes/{sandbox}/ssh-access")))).await;
    let ssh_fingerprint = listed["keys"][0]["key_fingerprint"].as_str().unwrap().replace('/', "%2F");

    // Every request that names a Sandbox, Execution or Snapshot.
    let probes = |client: &reqwest::Client, sandbox: Uuid, execution: Uuid, snapshot: Uuid| {
        vec![
            client.get(c.url(&format!("/v1/sandboxes/{sandbox}"))),
            client.post(c.url(&format!("/v1/sandboxes/{sandbox}/start"))),
            client.post(c.url(&format!("/v1/sandboxes/{sandbox}/stop"))),
            client.post(c.url(&format!("/v1/sandboxes/{sandbox}/snapshots"))),
            client
                .post(c.url(&format!("/v1/sandboxes/{sandbox}/executions")))
                .json(&serde_json::json!({"argv": ["/bin/true"]})),
            client.get(c.url(&format!("/v1/sandboxes/{sandbox}/ssh-access"))),
            client
                .put(c.url(&format!("/v1/sandboxes/{sandbox}/ssh-access")))
                .json(&serde_json::json!({"keys": []})),
            client
                .post(c.url(&format!("/v1/sandboxes/{sandbox}/ssh-access/keys")))
                .json(&serde_json::json!({"user_id": "u2", "public_key": ssh_key})),
            client.delete(c.url(&format!("/v1/sandboxes/{sandbox}/ssh-access/keys/{ssh_fingerprint}"))),
            client
                .patch(c.url(&format!("/v1/sandboxes/{sandbox}")))
                .json(&serde_json::json!({"protected": true, "name": "taken-over"})),
            client.delete(c.url(&format!("/v1/sandboxes/{sandbox}"))),
            client.get(c.url(&format!("/v1/executions/{execution}"))),
            client.get(c.url(&format!("/v1/executions/{execution}/output"))),
            client.post(c.url(&format!("/v1/executions/{execution}/cancel"))),
            client.delete(c.url(&format!("/v1/snapshots/{snapshot}"))),
            client
                .post(c.url("/v1/sandboxes"))
                .json(&serde_json::json!({"size": "small", "snapshot_id": snapshot})),
        ]
    };
    // The same set of routes the table marks as taking an object id, so a new one cannot be
    // left out of this test.
    let probed = probes(&b, sandbox, execution, snapshot).len();
    let id_routes = public_routes()
        .iter()
        .filter(|r| {
            r.access == Access::Org && r.path.contains("{id}") && !r.path.starts_with("/v1/api-keys")
        })
        .count();
    assert_eq!(probed, id_routes + 1, "one probe per object route, plus clone-from-Snapshot");

    // Organization B's key, and the operator key (on organization routes it acts inside the
    // bootstrap organization), get the answer they would get for an id that does not exist.
    let missing = Uuid::new_v4();
    for outsider in [&b, &c.http] {
        let real = probes(outsider, sandbox, execution, snapshot);
        let absent = probes(outsider, missing, missing, missing);
        for (i, (real, absent)) in real.into_iter().zip(absent).enumerate() {
            let real = send(real).await;
            assert_eq!(real.0, 404, "probe {i}: {}", real.1);
            assert_eq!(real, send(absent).await, "probe {i} tells a real object from a missing one");
        }
    }

    // Nothing of A's changed, and A can still use all of it.
    let (status, got) = send(a.get(c.url(&format!("/v1/sandboxes/{sandbox}")))).await;
    assert_eq!((status, got["state"].as_str()), (200, Some("Running")), "{got}");
    assert_eq!((&got["protected"], got["name"].as_str()), (&serde_json::json!(false), Some("a1")), "{got}");
    assert_eq!(c.count("SELECT count(*) FROM ssh_access").await, 1);
    assert_eq!(c.count("SELECT count(*) FROM executions").await, 1);
    assert_eq!(c.n1.cancel_calls.load(Ordering::SeqCst) + c.n2.cancel_calls.load(Ordering::SeqCst), 0);
    let (status, keys) = send(a.get(c.url(&format!("/v1/sandboxes/{sandbox}/ssh-access")))).await;
    assert_eq!((status, keys["keys"].as_array().map(Vec::len)), (200, Some(1)), "{keys}");
    assert_eq!(send(a.get(c.url(&format!("/v1/executions/{execution}")))).await.0, 200);
    let (status, clone) = send(
        a.post(c.url("/v1/sandboxes"))
            .json(&serde_json::json!({"size": "small", "snapshot_id": snapshot})),
    )
    .await;
    assert_eq!(status, 201, "{clone}");

    // Objects carry their creator's organization, a Snapshot its Sandbox's.
    let owners: Vec<Uuid> = sqlx::query_scalar(
        "SELECT organization_id FROM sandboxes UNION ALL SELECT organization_id FROM snapshots",
    )
    .fetch_all(&c.db)
    .await
    .unwrap();
    assert_eq!(owners, vec![org_a; 3]);

    // Autosave has no caller and works on any organization's Sandbox.
    assert_eq!(autosave_sandbox(&c.control, sandbox).await, "saved");

    // Key lists and revocation stay inside the organization too.
    let (_, a_keys) = send(a.get(c.url("/v1/api-keys"))).await;
    let (_, b_keys) = send(b.get(c.url("/v1/api-keys"))).await;
    let ids = |list: &serde_json::Value| -> BTreeSet<String> {
        list["api_keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let (a_ids, b_ids) = (ids(&a_keys), ids(&b_keys));
    assert_eq!((a_ids.len(), b_ids.len()), (1, 1));
    assert!(a_ids.is_disjoint(&b_ids));
    let a_key_id = a_ids.first().unwrap();
    assert_eq!(send(b.delete(c.url(&format!("/v1/api-keys/{a_key_id}")))).await.0, 404);
    assert_eq!(send(c.http.delete(c.url(&format!("/v1/api-keys/{a_key_id}")))).await.0, 404);

    assert_eq!(send(a.post(c.url(&format!("/v1/sandboxes/{sandbox}/stop")))).await.0, 200);
    assert_eq!(send(a.delete(c.url(&format!("/v1/sandboxes/{sandbox}")))).await.0, 200);
    assert_eq!(send(a.delete(c.url(&format!("/v1/snapshots/{snapshot}")))).await.0, 200);
}

#[tokio::test]
async fn api_keys_are_issued_once_listed_without_secrets_and_refused_once_revoked() {
    let c = TestCluster::start(0, 0).await;
    let keys_url = c.url("/v1/api-keys");
    let bootstrap_id = key_id_of(&c.bootstrap_key).to_owned();

    let (status, created) =
        send(c.http.post(&keys_url).json(&serde_json::json!({"name": "  ci  "}))).await;
    assert_eq!(status, 201, "{created}");
    let key = created["key"].as_str().unwrap().to_owned();
    let key_id = created["id"].as_str().unwrap().to_owned();
    assert_eq!((created["name"].as_str(), created["scope"].as_str()), (Some("ci"), Some("org")));
    assert_eq!(key_id_of(&key), key_id);
    assert_eq!(key.len(), "ortam_".len() + 16 + 1 + 43);
    let stored: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM api_keys WHERE id = $1")
        .bind(&key_id)
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert_eq!(stored, Sha256::digest(key.as_bytes()).to_vec());

    // The new key works inside the organization of the key that made it, and only there.
    let ci = client_with_key(&key);
    let (_, sbx) = c.create_sandbox(serde_json::json!({"name": "shared", "size": "small"})).await;
    let sandbox = json_uuid(&sbx["id"]);
    assert_eq!(send(ci.get(c.url(&format!("/v1/sandboxes/{sandbox}")))).await.0, 200);
    assert_eq!(send(ci.get(c.url("/v1/cluster/ssh-host-ca"))).await.0, 200);
    assert_eq!(send(ci.get(c.url("/v1/cluster/status"))).await.0, 403);

    // Lists show both keys of the organization and nothing secret.
    let (status, list) = send(ci.get(&keys_url)).await;
    assert_eq!(status, 200);
    let listed = list["api_keys"].as_array().unwrap();
    assert_eq!(listed.len(), 2);
    for entry in listed {
        let fields: BTreeSet<&str> = entry.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(fields, BTreeSet::from(["created_at", "id", "name", "revoked_at", "scope"]));
        assert!(entry["revoked_at"].is_null());
    }
    assert_eq!(listed[0]["id"], bootstrap_id.as_str());
    assert_eq!(listed[0]["scope"], "operator");

    for bad_name in ["", "   ", &"x".repeat(101)] {
        let (status, _) = send(ci.post(&keys_url).json(&serde_json::json!({"name": bad_name}))).await;
        assert_eq!(status, 400, "name {bad_name:?}");
    }
    assert_eq!(send(ci.delete(c.url("/v1/api-keys/0000000000000000"))).await.0, 404);

    // An organization key cannot revoke the operator key.
    assert_eq!(send(ci.delete(c.url(&format!("/v1/api-keys/{bootstrap_id}")))).await.0, 403);
    assert_eq!(send(c.http.get(c.url("/v1/cluster/status"))).await.0, 200);

    // Revoked: refused on the very next request. Revoking again changes nothing.
    assert_eq!(send(ci.get(&keys_url)).await.0, 200);
    assert_eq!(send(c.http.delete(c.url(&format!("/v1/api-keys/{key_id}")))).await.0, 200);
    assert_eq!(send(ci.get(&keys_url)).await.0, 401);
    assert_eq!(send(ci.get(c.url(&format!("/v1/sandboxes/{sandbox}")))).await.0, 401);
    let revoked_at = |list: serde_json::Value| {
        let entry = list["api_keys"].as_array().unwrap().iter().find(|k| k["id"] == key_id.as_str());
        json_time(&entry.unwrap()["revoked_at"])
    };
    let first = revoked_at(send(c.http.get(&keys_url)).await.1);
    assert_eq!(send(c.http.delete(c.url(&format!("/v1/api-keys/{key_id}")))).await.0, 200);
    assert_eq!(revoked_at(send(c.http.get(&keys_url)).await.1), first);

    // The host command revokes any key, the operator key included.
    assert!(auth::revoke_key(&c.db, "0000000000000000").await.is_err());
    auth::revoke_key(&c.db, &bootstrap_id).await.unwrap();
    assert_eq!(send(c.http.get(c.url("/v1/cluster/status"))).await.0, 401);

    let logs = logs();
    for event in ["api_key_created", "api_key_revoked", "revoked_key"] {
        assert!(
            logs.lines().any(|l| l.contains(event) && l.contains(&key_id)),
            "no {event} log line for the key"
        );
    }
    assert!(!logs.contains(&key), "an issued key reached the log");
}

#[tokio::test]
async fn bootstrap_key_runs_a_full_sandbox_lifecycle_and_the_operator_actions() {
    let c = TestCluster::start(0, 0).await;
    let (bootstrap_org, scope): (Uuid, String) = sqlx::query_as(
        "SELECT cs.bootstrap_organization_id, k.scope
         FROM cluster_state cs JOIN api_keys k ON k.organization_id = cs.bootstrap_organization_id",
    )
    .fetch_one(&c.db)
    .await
    .unwrap();
    assert_eq!(scope, "operator");
    assert_eq!(c.count("SELECT count(*) FROM organizations").await, 1);

    let (status, sbx) = c.create_sandbox(serde_json::json!({"name": "flow", "size": "small"})).await;
    assert_eq!(status, 201, "{sbx}");
    let id = json_uuid(&sbx["id"]);
    let owner: Uuid = sqlx::query_scalar("SELECT organization_id FROM sandboxes WHERE id = $1")
        .bind(id)
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert_eq!(owner, bootstrap_org);
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    let exec = c
        .http
        .post(c.url(&format!("/v1/sandboxes/{id}/executions")))
        .json(&serde_json::json!({"argv": ["/bin/true"]}));
    assert_eq!(send(exec).await.0, 202);
    assert_eq!(send(c.http.post(c.url(&format!("/v1/sandboxes/{id}/snapshots")))).await.0, 201);
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    assert_eq!(c.get_sandbox(id).await["state"], "Stopped");
    assert_eq!(send(c.http.delete(c.url(&format!("/v1/sandboxes/{id}")))).await.0, 200);

    assert_eq!(send(c.http.get(c.url("/v1/cluster/status"))).await.0, 200);
    assert_eq!(send(c.http.get(c.url("/v1/nodes"))).await.0, 200);
    assert_eq!(send(c.http.get(c.url("/v1/quarantined-disks"))).await.0, 200);
    assert_eq!(send(c.http.post(c.url("/v1/gc/run"))).await.0, 200);
    c.time_out("node-2").await;
    assert_eq!(send(c.http.post(c.url("/v1/nodes/node-2/fence-confirm"))).await.0, 200);
}

/// An address that a program the test starts can listen on: below the ports that connections of
/// the tests that run meanwhile are given, not one that another test of this process was given,
/// and hardly one that another process picks.
fn free_addr() -> String {
    static GIVEN: std::sync::Mutex<BTreeSet<u16>> = std::sync::Mutex::new(BTreeSet::new());
    let mut given = GIVEN.lock().unwrap();
    for _ in 0..1000 {
        let port = 10_000 + (Uuid::new_v4().as_u128() % 22_000) as u16;
        match std::net::TcpListener::bind(("127.0.0.1", port)) {
            Ok(_) if given.insert(port) => return format!("127.0.0.1:{port}"),
            Err(e) if e.kind() != std::io::ErrorKind::AddrInUse => panic!("bind 127.0.0.1:{port}: {e}"),
            _ => {}
        }
    }
    panic!("no free port");
}

/// A running `ortam-control`, killed when dropped.
struct ControlProcess(Child);

impl Drop for ControlProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A PostgreSQL that archives its WAL: every finished segment is copied into `dir`.
fn archiving_pg(dir: &Path, command_prefix: &str) -> Arc<EphemeralPg> {
    Arc::new(EphemeralPg::start_with(&[
        ("wal_level", "replica".into()),
        ("archive_mode", "on".into()),
        ("archive_command", format!("{command_prefix}cp %p {}/%f", dir.display())),
    ]))
}

async fn set_archive_command(db: &PgPool, command: &str) {
    // `ALTER SYSTEM` takes no bind parameters; the commands here hold no quotes.
    sqlx::query(&format!("ALTER SYSTEM SET archive_command = '{command}'")).execute(db).await.unwrap();
    sqlx::query("SELECT pg_reload_conf()").execute(db).await.unwrap();
    wait_for("the new archive_command", || async {
        sqlx::query_scalar::<_, String>("SHOW archive_command").fetch_one(db).await.unwrap() == command
    })
    .await;
}

#[tokio::test]
async fn revocations_and_deletes_are_in_the_wal_archive_before_they_are_answered() {
    let archive = tempfile::tempdir().unwrap();
    let pg = archiving_pg(archive.path(), "");
    let c = TestCluster::start_on(fresh_database_on(pg.clone()).await, 0, 0, 0, 300, Duration::ZERO, false, Duration::ZERO, false).await;
    // The segment being written now. It is not in the archive: only finished segments are.
    let open_segment = || async {
        let segment: String = sqlx::query_scalar("SELECT pg_walfile_name(pg_current_wal_insert_lsn())")
            .fetch_one(&c.db)
            .await
            .unwrap();
        assert!(!archive.path().join(&segment).exists(), "{segment} is still being written");
        segment
    };
    // Sends a request that takes something away. Its commit goes into the segment open
    // before it (nothing else ends a segment here), and that segment is in the archive by
    // the time the answer is back.
    let durably = |what: &'static str, request: reqwest::RequestBuilder| {
        let open_segment = &open_segment;
        let archive = archive.path();
        async move {
            let segment = open_segment().await;
            let (status, body) = send(request).await;
            assert_eq!((status, &body["durable_off_server"]), (200, &serde_json::json!(true)), "{what}: {body}");
            assert!(archive.join(&segment).exists(), "{what}: answered before {segment} was archived");
            body
        }
    };

    // An API key revocation.
    let (_, key) = send(c.http.post(c.url("/v1/api-keys")).json(&serde_json::json!({"name": "to-revoke"}))).await;
    let key_url = c.url(&format!("/v1/api-keys/{}", key["id"].as_str().unwrap()));
    durably("revoke an API key", c.http.delete(&key_url)).await;
    // Asking again waits again, and finds it archived.
    durably("revoke it again", c.http.delete(&key_url)).await;

    // SSH access: a list that drops a key, and one key removed.
    let id = c.running_sandbox("durable", "node-1").await;
    let ssh_access = c.url(&format!("/v1/sandboxes/{id}/ssh-access"));
    let public_key = || ortam_ssh::generate_ed25519_key().unwrap().public_key().to_openssh().unwrap();
    let one_key = serde_json::json!({"keys": [{"user_id": "u1", "public_key": public_key()}]});
    assert_eq!(send(c.http.put(&ssh_access).json(&one_key)).await.0, 200);
    durably("drop an SSH key from the list", c.http.put(&ssh_access).json(&serde_json::json!({"keys": []}))).await;
    let (status, added) = send(c.http.post(format!("{ssh_access}/keys")).json(&one_key["keys"][0])).await;
    assert!(status == 200 || status == 201, "{added}");
    let (_, listed) = send(c.http.get(&ssh_access)).await;
    let fingerprint = listed["keys"][0]["key_fingerprint"].as_str().unwrap().to_owned();
    let one = format!("{ssh_access}/keys/{}", fingerprint.replace('/', "%2F").replace('+', "%2B"));
    durably("remove one SSH key", c.http.delete(&one)).await;
    // Asked again, the key is not there any more; the answer still waits for the archive.
    let segment = open_segment().await;
    let (status, body) = send(c.http.delete(&one)).await;
    assert_eq!((status, &body["durable_off_server"]), (404, &serde_json::json!(true)), "{body}");
    assert!(archive.path().join(&segment).exists(), "the repeat answered before {segment} was archived");

    // A Snapshot Delete and a Sandbox Delete, and the repeat of each.
    let (status, snapshot) = send(c.http.post(c.url(&format!("/v1/sandboxes/{id}/snapshots")))).await;
    assert_eq!(status, 201, "{snapshot}");
    let snapshot_url = c.url(&format!("/v1/snapshots/{}", json_uuid(&snapshot["id"])));
    durably("delete a Snapshot", c.http.delete(&snapshot_url)).await;
    durably("delete it again", c.http.delete(&snapshot_url)).await;
    let sandbox_url = c.url(&format!("/v1/sandboxes/{id}"));
    durably("delete a Sandbox", c.http.delete(&sandbox_url)).await;
    durably("delete it again", c.http.delete(&sandbox_url)).await;

    // The host commands that revoke wait the same way.
    let dir = tempfile::tempdir().unwrap();
    let (_, db_url) = fresh_database_on(pg.clone()).await;
    let db_url_file = dir.path().join("database.url");
    ortam_proto::secret_file::replace(&db_url_file, db_url.as_bytes()).unwrap();
    ortam_control::state::write_dev_master_key_file(&dir.path().join("master.key"), &[7u8; 32]).unwrap();
    let host = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_ortam-control"))
            .env_clear()
            .args(["--database-url-file", db_url_file.to_str().unwrap()])
            .args(["--master-key-file", dir.path().join("master.key").to_str().unwrap()])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let key_file = dir.path().join("operator.key");
    host(&["bootstrap", "--key-file", key_file.to_str().unwrap()]);
    let operator_key = std::fs::read_to_string(&key_file).unwrap();
    host(&["node-token", "node-7", "--rpc-addr", "192.0.2.7:7000", "--ssh-addr", "192.0.2.7:22"]);
    for revoke in [&["revoke-key", key_id_of(operator_key.trim_end())][..], &["node", "revoke", "node-7"]] {
        let segment = open_segment().await;
        let printed: serde_json::Value = serde_json::from_str(&host(revoke)).unwrap();
        assert_eq!(printed["durable_off_server"], true, "{revoke:?}: {printed}");
        assert!(archive.path().join(&segment).exists(), "{revoke:?} answered before {segment} was archived");
    }

    // The archive stops working. A revocation still takes effect at once; its answer says it
    // is not in the archive, after a bounded wait, and is not stored for its Idempotency-Key.
    let mut st = c.control.clone();
    st.wal_archive = Arc::new(WalArchive::with_wait(Duration::from_millis(500)));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let impatient = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(ortam_pki::serve(listener, None, PUBLIC_LIMITS, build_router(st)));
    let (_, key) = send(c.http.post(c.url("/v1/api-keys")).json(&serde_json::json!({"name": "second"}))).await;
    let (key_id, secret) = (key["id"].as_str().unwrap(), key["key"].as_str().unwrap());
    assert_eq!(send(client_with_key(secret).get(c.url("/v1/whoami"))).await.0, 200);
    set_archive_command(&c.db, "false").await;
    let revoke = || c.http.delete(format!("{impatient}/v1/api-keys/{key_id}"));
    let asked = std::time::Instant::now();
    let (status, body, replayed) = send_keyed(revoke(), "revoke-second").await;
    assert_eq!((status, &body["durable_off_server"], replayed), (200, &serde_json::json!(false), false), "{body}");
    assert!(asked.elapsed() < Duration::from_secs(5), "the wait is bounded: {:?}", asked.elapsed());
    assert_eq!(send(client_with_key(secret).get(c.url("/v1/whoami"))).await.0, 401, "the key is revoked all the same");
    // While the archive is down, further requests do not pile up WAL on the server: they
    // wait for the segment that is already on its way and end no segment of their own.
    let segment_now = || async {
        sqlx::query_scalar::<_, String>("SELECT pg_walfile_name(pg_current_wal_insert_lsn())").fetch_one(&c.db).await.unwrap()
    };
    let after_first = segment_now().await;
    for _ in 0..3 {
        let (status, body) = send(revoke()).await;
        assert_eq!((status, &body["durable_off_server"]), (200, &serde_json::json!(false)), "{body}");
    }
    assert_eq!(segment_now().await, after_first, "requests ended WAL segments while none could be archived");
    // PostgreSQL could not write the segment's "waiting to be archived" mark (it carries on
    // when that fails). The segment is no more archived for it, and the answer says so.
    let status_dir = pg.data_dir.join("pg_wal").join("archive_status");
    let marks = |suffix: &str| {
        let names = std::fs::read_dir(&status_dir).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap());
        names.filter(|name| name.ends_with(suffix)).collect::<Vec<_>>()
    };
    assert!(!marks(".ready").is_empty());
    for mark in marks(".ready") {
        std::fs::remove_file(status_dir.join(mark)).unwrap();
    }
    let (status, body) = send(revoke()).await;
    assert_eq!((status, &body["durable_off_server"]), (200, &serde_json::json!(false)), "{body}");
    assert_eq!(segment_now().await, after_first, "a segment without a mark was taken for archived");
    // The archive works again: the same request, with the same key, runs again and confirms.
    // (PostgreSQL writes the missing mark again at its next checkpoint.)
    set_archive_command(&c.db, &format!("cp %p {}/%f", archive.path().display())).await;
    sqlx::query("CHECKPOINT").execute(&c.db).await.unwrap();
    // How soon is PostgreSQL's business: its archiver is woken when the mark is written, and
    // looks again by itself every 60 s. The wait allows for that.
    wait_at_most(Duration::from_secs(90), "the retried revocation to be archived", || async {
        let (status, body, replayed) = send_keyed(revoke(), "revoke-second").await;
        assert!(status == 200 && !replayed, "{body}");
        body["durable_off_server"] == true
    })
    .await;
    let (_, body, replayed) = send_keyed(revoke(), "revoke-second").await;
    assert!(replayed && body["durable_off_server"] == true, "the confirmed answer is the stored one: {body}");

    // After a restore or a promotion the archive may lack WAL from before it, so what is
    // archived now can only be restored on top of a backup taken since. Until one is reported
    // nothing is confirmed, though the archive works.
    c.mark_restored().await;
    let (status, body) = send(revoke()).await;
    assert_eq!((status, &body["durable_off_server"]), (200, &serde_json::json!(false)), "{body}");
    c.backup_job_runs().await;
    // Each answer waits a bounded time for its segment, so under load the first may still say
    // false; the archive keeps working, and a later answer confirms.
    wait_for("a revocation after the backup to be confirmed", || async {
        let (status, body) = send(revoke()).await;
        assert_eq!(status, 200, "{body}");
        body["durable_off_server"] == true
    })
    .await;
}

#[tokio::test]
async fn revocations_that_commit_together_share_one_wal_segment() {
    let archive = tempfile::tempdir().unwrap();
    // Each segment takes a while to archive, as it does to object storage.
    let pg = archiving_pg(archive.path(), "sleep 0.3 && ");
    let c = TestCluster::start_on(fresh_database_on(pg).await, 0, 0, 0, 300, Duration::ZERO, false, Duration::ZERO, false).await;
    let mut key_urls = Vec::new();
    for n in 0..8 {
        let (_, key) = send(c.http.post(c.url("/v1/api-keys")).json(&serde_json::json!({"name": format!("k{n}")}))).await;
        key_urls.push(c.url(&format!("/v1/api-keys/{}", key["id"].as_str().unwrap())));
    }
    let segments = || std::fs::read_dir(archive.path()).unwrap().count();
    let before = segments();
    let answers = futures_util::future::join_all(key_urls.iter().map(|url| send(c.http.delete(url)))).await;
    for (status, body) in answers {
        assert_eq!((status, &body["durable_off_server"]), (200, &serde_json::json!(true)), "{body}");
    }
    // The first to arrive ends a segment; those that commit while it is archived share the next.
    let used = segments() - before;
    assert!((1..=4).contains(&used), "8 revocations at once used {used} WAL segments");
}

#[tokio::test]
async fn with_wal_archiving_on_control_needs_the_right_to_end_a_wal_segment() {
    let archive = tempfile::tempdir().unwrap();
    let role = format!("app_{}", Uuid::new_v4().simple());
    // A database with Control's tables, and a connection to it as a user that is no superuser.
    let as_role = |pg: Arc<EphemeralPg>| {
        let role = role.clone();
        async move {
            let (pg, url) = fresh_database_on(pg).await;
            let admin = PgPool::connect(&url).await.unwrap();
            migrate(&admin).await.unwrap();
            sqlx::query(&format!("CREATE ROLE {role} LOGIN")).execute(&admin).await.unwrap();
            sqlx::query(&format!("GRANT SELECT ON cluster_state TO {role}")).execute(&admin).await.unwrap();
            (pg, admin, PgPool::connect(&url.replace("postgres@", &format!("{role}@"))).await.unwrap())
        }
    };
    // Archiving off: nothing to end, nothing needed.
    let (_pg, _, app) = as_role(shared_ephemeral_pg()).await;
    ortam_control::durable::ensure_can_switch_wal(&app).await.unwrap();
    assert_eq!(WalArchive::default().wait_archived(&app).await, OffServer::NoArchive);

    let (_pg, admin, app) = as_role(archiving_pg(archive.path(), "")).await;
    let error = ortam_control::durable::ensure_can_switch_wal(&app).await.unwrap_err().to_string();
    let grant = format!("GRANT EXECUTE ON FUNCTION pg_switch_wal(), pg_ls_waldir(), pg_ls_archive_statusdir() TO \"{role}\";");
    assert!(error.contains(&grant), "{error}");
    sqlx::query(&grant).execute(&admin).await.unwrap();
    ortam_control::durable::ensure_can_switch_wal(&app).await.unwrap();
    assert_eq!(WalArchive::default().wait_archived(&app).await, OffServer::Archived);
}

#[tokio::test]
async fn one_control_serves_a_database_and_stops_when_it_loses_the_instance_lock() {
    let (_pg, db_url) = fresh_database().await;
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
    ortam_control::state::write_dev_master_key_file(&dir.path().join("master.key"), &[7u8; 32]).unwrap();
    ortam_proto::secret_file::replace(&dir.path().join("database.url"), db_url.as_bytes()).unwrap();
    ortam_proto::secret_file::replace(&dir.path().join("s3.credentials"), b"access_key=a\nsecret_key=s\n").unwrap();
    // `ortam-control <args>`; without arguments it serves on `listen`.
    let control = |listen: &str, args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ortam-control"));
        cmd.env_clear()
            .env("NO_COLOR", "1")
            .args(["--database-url-file", &path("database.url"), "--master-key-file", &path("master.key")]);
        if args.is_empty() {
            cmd.args(["--listen", listen, "--internal-listen", &free_addr()])
                .args(["--s3-endpoint", "http://127.0.0.1:9", "--s3-bucket", "b"])
                .args(["--s3-credentials-file", &path("s3.credentials")]);
        }
        cmd.args(args);
        cmd
    };
    let run = |args: &[&str]| {
        let out = control("", args).output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let serve = |listen: &str| {
        let child = control(listen, &[]).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
        let health = format!("http://{listen}/health");
        async move {
            let serving = ControlProcess(child);
            wait_for("ortam-control to serve", || async {
                reqwest::get(&health).await.is_ok_and(|r| r.status() == 200)
            })
            .await;
            serving
        }
    };
    assert!(run(&["bootstrap", "--key-file", &path("operator.key")]).0);
    let mark_restored = ["mark-restored", "--confirm-old-control-stopped", "--nodes-verified"];

    let (first_addr, second_addr) = (free_addr(), free_addr());
    let mut first = serve(&first_addr).await;
    // A second Control on the same database refuses to start, and says why.
    let error = refused_start(control(&second_addr, &[]));
    assert!(error.contains("another ortam-control is serving this database"), "{error}");
    // `mark-restored` needs Control stopped; the other host commands run next to it.
    let (ok, error) = run(&mark_restored);
    assert!(!ok && error.contains("an ortam-control is serving this database: stop it"), "{error}");
    let epoch = |db: PgPool| async move {
        sqlx::query_scalar::<_, i64>("SELECT cluster_epoch FROM cluster_state WHERE id = 1").fetch_one(&db).await.unwrap()
    };
    let db = PgPool::connect(&db_url).await.unwrap();
    let epoch_before = epoch(db.clone()).await;
    let (ok, error) = run(&["create-key", "--key-file", &path("second.key"), "--name", "second", "--operator"]);
    assert!(ok, "{error}");
    let (ok, error) = run(&["node-token", "node-9", "--rpc-addr", "192.0.2.9:7000", "--ssh-addr", "192.0.2.9:22"]);
    assert!(ok, "{error}");
    let (ok, error) = run(&["report-backup-ok", "--oldest-backup-start", "1700000000"]);
    assert!(ok, "{error}");

    // The first Control loses the connection that holds its lock: it stops with a failure
    // instead of serving without the lock.
    let ended: i64 = sqlx::query_scalar(
        "SELECT count(pg_terminate_backend(pid)) FROM pg_locks
         WHERE locktype = 'advisory' AND objsubid = 1
           AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
           AND ((classid::bigint << 32) | objid::bigint) = $1",
    )
    .bind(ortam_control::instance::INSTANCE_LOCK_ID)
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(ended, 1, "exactly one session holds the instance lock");
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = first.0.try_wait().unwrap() {
            break status;
        }
        assert!(std::time::Instant::now() < deadline, "Control kept serving without its instance lock");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(!status.success());
    let mut log = String::new();
    std::io::Read::read_to_string(&mut first.0.stderr.take().unwrap(), &mut log).unwrap();
    assert!(log.contains("instance_lock_lost"), "{log}");
    assert!(reqwest::get(format!("http://{first_addr}/health")).await.is_err());

    // With no Control running, `mark-restored` runs, and afterwards a Control starts again.
    assert_eq!(epoch(db.clone()).await, epoch_before, "the refused mark-restored changed nothing");
    let (ok, error) = run(&mark_restored);
    assert!(ok, "{error}");
    assert!(epoch(db).await > epoch_before);
    let _second = serve(&second_addr).await;
}

#[tokio::test]
async fn host_commands_bootstrap_once_issue_keys_to_new_files_and_serve_needs_a_bootstrapped_database() {
    use std::os::unix::fs::PermissionsExt as _;

    let (_pg, db_url) = fresh_database().await;
    let dir = tempfile::tempdir().unwrap();
    let master_key_file = dir.path().join("master.key");
    ortam_control::state::write_dev_master_key_file(&master_key_file, &[7u8; 32]).unwrap();
    let (db_url_file, s3_credentials_file) = (dir.path().join("database.url"), dir.path().join("s3.credentials"));
    ortam_proto::secret_file::replace(&db_url_file, db_url.as_bytes()).unwrap();
    ortam_proto::secret_file::replace(&s3_credentials_file, b"access_key=a\nsecret_key=s\n").unwrap();
    let (listen, internal_listen) = (free_addr(), free_addr());

    // Host commands get the database alone, `bootstrap` the Master Key too; only serving (no
    // subcommand) needs the rest.
    let control = |args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ortam-control"));
        cmd.env_clear()
            .env("RUST_LOG", "trace")
            .env("NO_COLOR", "1")
            .args(["--database-url-file", db_url_file.to_str().unwrap()]);
        if matches!(args.first(), None | Some(&"bootstrap")) {
            cmd.args(["--master-key-file", master_key_file.to_str().unwrap()]);
        }
        if args.is_empty() {
            cmd.args(["--listen", &listen, "--internal-listen", &internal_listen])
                .args(["--s3-endpoint", "http://127.0.0.1:9", "--s3-bucket", "b"])
                .args(["--s3-credentials-file", s3_credentials_file.to_str().unwrap()]);
        }
        cmd.args(args);
        cmd
    };
    // Runs a host command to its end: (succeeded, everything it printed or logged).
    let run = |args: &[&str]| {
        let out = control(args).output().unwrap();
        let printed = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), printed)
    };
    // Runs a host command that must fail, and returns its error message.
    let refused = |args: &[&str]| {
        let out = control(args).output().unwrap();
        assert!(!out.status.success(), "{args:?} must be refused");
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
    let read_key = |name: &str| {
        let file = dir.path().join(name);
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o7777, 0o600);
        let content = std::fs::read_to_string(&file).unwrap();
        let key = content.strip_suffix('\n').expect("key file ends with a newline").to_owned();
        assert_eq!(key.len(), "ortam_".len() + 16 + 1 + 43, "{name}");
        key
    };

    // Serving without its settings is refused by name, before anything else.
    let error = String::from_utf8_lossy(
        &Command::new(env!("CARGO_BIN_EXE_ortam-control"))
            .env_clear()
            .args(["--database-url-file", db_url_file.to_str().unwrap()])
            .output()
            .unwrap()
            .stderr,
    )
    .into_owned();
    assert!(error.contains("--s3-endpoint / ORTAM_S3_ENDPOINT must be set"), "{error}");

    // Not bootstrapped: Control does not serve, and keys cannot be issued.
    let error = refused(&[]);
    assert!(error.contains("not bootstrapped") && error.contains("ortam-control bootstrap"), "{error}");
    let error = refused(&["create-key", "--operator", "--name", "early", "--key-file", &path("early.key")]);
    assert!(error.contains("not bootstrapped"), "{error}");
    assert!(!dir.path().join("early.key").exists());

    // The key file must be new: an existing file is kept as it is and nothing is created.
    std::fs::write(dir.path().join("taken.key"), "keep").unwrap();
    let error = refused(&["bootstrap", "--key-file", &path("taken.key")]);
    assert!(error.contains("must not exist"), "{error}");
    assert_eq!(std::fs::read_to_string(dir.path().join("taken.key")).unwrap(), "keep");
    std::os::unix::fs::symlink(dir.path().join("target.key"), dir.path().join("link.key")).unwrap();
    refused(&["bootstrap", "--key-file", &path("link.key")]);
    assert!(!dir.path().join("target.key").exists());
    assert!(refused(&[]).contains("not bootstrapped"), "a refused bootstrap must change nothing");

    let (ok, printed) = run(&["bootstrap", "--key-file", &path("operator.key")]);
    assert!(ok, "{printed}");
    let operator_key = read_key("operator.key");
    assert!(printed.contains(key_id_of(&operator_key)), "{printed}");
    assert!(printed.contains("event=\"bootstrap\""), "{printed}");
    assert!(!printed.contains(&operator_key), "bootstrap printed or logged the key");

    // A second bootstrap is refused and writes nothing.
    let error = refused(&["bootstrap", "--key-file", &path("second.key")]);
    assert!(error.contains("already bootstrapped"), "{error}");
    assert!(!dir.path().join("second.key").exists());

    // More keys from the host: a replacement operator key, and a key for a second organization.
    let (ok, printed) = run(&["create-key", "--operator", "--name", "spare", "--key-file", &path("spare.key")]);
    assert!(ok, "{printed}");
    let spare_key = read_key("spare.key");
    assert!(!printed.contains(&spare_key), "create-key printed or logged the key");
    let error = refused(&["create-key", "--operator", "--name", "again", "--key-file", &path("spare.key")]);
    assert!(error.contains("must not exist"), "{error}");
    assert_eq!(read_key("spare.key"), spare_key);

    let (ok, printed) = run(&["create-organization", "--name", "second"]);
    assert!(ok, "{printed}");
    let org_line = printed.lines().find(|l| l.starts_with("{\"organization_id\"")).unwrap();
    let org: Uuid = json_uuid(&serde_json::from_str::<serde_json::Value>(org_line).unwrap()["organization_id"]);
    let org_arg = org.to_string();
    let (ok, printed) =
        run(&["create-key", "--organization", &org_arg, "--name", "team", "--key-file", &path("org.key")]);
    assert!(ok, "{printed}");
    let org_key = read_key("org.key");
    let missing_org = Uuid::new_v4().to_string();
    let error = refused(&["create-key", "--organization", &missing_org, "--name", "x", "--key-file", &path("x.key")]);
    assert!(error.contains("does not exist"), "{error}");
    assert!(!dir.path().join("x.key").exists());
    // A scope is required.
    refused(&["create-key", "--name", "x", "--key-file", &path("x.key")]);
    assert!(!dir.path().join("x.key").exists());

    // An operator key always belongs to the bootstrap organization, whatever was created since.
    let (ok, printed) = run(&["create-key", "--operator", "--name", "late", "--key-file", &path("late.key")]);
    assert!(ok, "{printed}");
    let late_key = read_key("late.key");

    assert!(run(&["revoke-key", key_id_of(&spare_key)]).0);
    refused(&["revoke-key", "0000000000000000"]);

    // After a restore, `mark-restored` also lists the recent key and organization changes.
    let (ok, printed) = run(&["mark-restored", "--confirm-old-control-stopped", "--nodes-verified"]);
    assert!(ok, "{printed}");
    let report = &printed[printed.find("{\n  \"").expect("a JSON report")..];
    let report: serde_json::Value = serde_json::Deserializer::from_str(report)
        .into_iter()
        .next()
        .unwrap()
        .unwrap();
    assert!(report["cluster_epoch"].as_i64().unwrap() > 1, "{report}");
    let review = &report["review"];
    assert_eq!(review["window_hours"], 24);
    let listed = |list: &str| -> BTreeSet<String> {
        let rows = review[list].as_array().unwrap().iter();
        rows.map(|row| row["id"].as_str().unwrap().to_owned()).collect()
    };
    let all_keys = [&operator_key, &spare_key, &org_key, &late_key].map(|k| key_id_of(k).to_owned());
    assert_eq!(listed("api_keys_created"), BTreeSet::from(all_keys));
    assert_eq!(listed("api_keys_revoked"), BTreeSet::from([key_id_of(&spare_key).to_owned()]));
    assert!(listed("organizations_created").contains(&org.to_string()), "{review}");
    refused(&["mark-restored", "--confirm-old-control-stopped", "--nodes-verified", "--review-window-hours", "0"]);

    // Bootstrapped: Control serves, and the keys from the files behave as issued.
    let _serving = ControlProcess(
        control(&[]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap(),
    );
    let base = format!("http://{listen}");
    let anon = reqwest::Client::new();
    wait_for("ortam-control to serve", || async {
        anon.get(format!("{base}/health")).send().await.is_ok_and(|r| r.status() == 200)
    })
    .await;
    let status_with = |key: &str| send(client_with_key(key).get(format!("{base}/v1/cluster/status")));
    assert_eq!(send(anon.get(format!("{base}/v1/cluster/status"))).await.0, 401);
    assert_eq!(status_with(&operator_key).await.0, 200);
    assert_eq!(status_with(&org_key).await.0, 403);
    assert_eq!(status_with(&spare_key).await.0, 401);
    assert_eq!(status_with(&late_key).await.0, 200);
    let key_ids = |key: &str| {
        let list = send(client_with_key(key).get(format!("{base}/v1/api-keys")));
        async move {
            let (status, list) = list.await;
            assert_eq!(status, 200, "{list}");
            let ids = list["api_keys"].as_array().unwrap().iter();
            ids.map(|k| k["id"].as_str().unwrap().to_owned()).collect::<BTreeSet<String>>()
        }
    };
    assert_eq!(key_ids(&org_key).await, BTreeSet::from([key_id_of(&org_key).to_owned()]));
    let operator_ids = [&operator_key, &spare_key, &late_key].map(|k| key_id_of(k).to_owned());
    assert_eq!(key_ids(&operator_key).await, BTreeSet::from(operator_ids));

    // Nodes: `node-token` prints a join token and nothing else; the token enrolls the node on
    // the serving Control's internal listener; `node revoke` shuts it out again.
    let at = ["--rpc-addr", "127.0.0.1:9101", "--ssh-addr", "127.0.0.1:2221"];
    assert!(refused(&[&["node-token", "Bad_Id"], &at[..]].concat()).contains("invalid node id"));
    // The operator states the node's addresses; a token without them is not created.
    assert!(refused(&["node-token", "node-a"]).contains("--rpc-addr"));
    assert!(refused(&["node-token", "node-a", "--rpc-addr", "127.0.0.1:9101", "--ssh-addr", "nowhere"]).contains("host:port"));
    let (ok, printed) = run(&[&["node-token", "node-a"], &at[..]].concat());
    assert!(ok, "{printed}");
    // Its standard output is the token alone, ready to be redirected into the token file.
    let out = control(&[&["node-token", "node-a"], &at[..]].concat()).output().unwrap();
    assert!(out.status.success());
    let token = String::from_utf8(out.stdout).unwrap().trim_end().to_owned();
    let pinned = ortam_pki::JoinToken::parse(&token).expect("standard output is the join token").ca_fingerprint;
    let logged = format!("{printed}{}", String::from_utf8_lossy(&out.stderr));
    assert!(logged.contains("event=\"node_join_token_created\" node_id=node-a"), "{logged}");
    assert!(!logged.contains(token.split('.').nth(2).unwrap()), "a token secret was logged");
    let hosts = Arc::new(Hosts::default());
    let internal = hosts.url(CONTROL_NAME, &internal_listen, "").unwrap();
    let key = ortam_pki::generate_key().unwrap();
    let joined: NodeJoinResp = ortam_pki::pinned_client(pinned, hosts.clone(), Duration::from_secs(10))
        .unwrap()
        .post(format!("{internal}/internal/v1/nodes/join"))
        .json(&NodeJoinReq {
            token,
            csr_pem: ortam_pki::csr_pem(&key).unwrap(),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(joined.node_id, "node-a");
    let ca_der = ortam_pki::certs_from_pem(&joined.ca_certificate_pem).unwrap().remove(0);
    assert_eq!(<[u8; 32]>::from(Sha256::digest(&ca_der)), pinned);
    let tls = Identity::new(ortam_pki::certs_from_pem(&joined.certificate_pem).unwrap(), &key).unwrap();
    let node = ortam_pki::mtls_client(tls, &ca_der, hosts, Duration::from_secs(10)).unwrap();
    let heartbeat = || async {
        let request = node.post(format!("{internal}/internal/v1/nodes/heartbeat"));
        request.json(&empty_heartbeat(1, None)).send().await.unwrap().status()
    };
    assert_eq!(heartbeat().await, 200);
    let (_, nodes) = send(client_with_key(&operator_key).get(format!("{base}/v1/nodes"))).await;
    assert_eq!(nodes["nodes"][0]["id"], "node-a");
    assert_eq!(nodes["nodes"][0]["rpc_addr"], "127.0.0.1:9101");
    assert!(nodes["nodes"][0]["enrolled_at"].is_string() && nodes["nodes"][0]["revoked_at"].is_null(), "{nodes}");
    let (ok, printed) = run(&["node", "revoke", "node-a"]);
    assert!(ok && printed.contains("event=\"node_revoked\""), "{printed}");
    assert_eq!(heartbeat().await, 403);
    let (_, nodes) = send(client_with_key(&operator_key).get(format!("{base}/v1/nodes"))).await;
    assert!(nodes["nodes"][0]["revoked_at"].is_string(), "{nodes}");
    assert_eq!(nodes["nodes"][0]["status"], "unreachable");
    assert!(refused(&["node", "revoke", "node-nope"]).contains("does not exist"));
}

// Lists, cluster topology hidden from organization keys, and the restore review list.

impl TestCluster {
    /// A client that sends a new organization key of the bootstrap organization.
    async fn org_key_in_bootstrap_organization(&self) -> reqwest::Client {
        let (status, created) =
            send(self.http.post(self.url("/v1/api-keys")).json(&serde_json::json!({"name": "org"}))).await;
        assert_eq!(status, 201, "{created}");
        client_with_key(created["key"].as_str().unwrap())
    }
}

/// Every object key in `value`, at any depth.
fn json_keys(value: &serde_json::Value, keys: &mut BTreeSet<String>) {
    match value {
        serde_json::Value::Object(fields) => {
            for (name, inner) in fields {
                keys.insert(name.clone());
                json_keys(inner, keys);
            }
        }
        serde_json::Value::Array(items) => items.iter().for_each(|item| json_keys(item, keys)),
        _ => {}
    }
}

#[tokio::test]
async fn organization_keys_see_no_cluster_topology_and_operator_keys_see_all_of_it() {
    let c = TestCluster::start_autosave(Duration::from_secs(3600), false).await;
    let org = c.org_key_in_bootstrap_organization().await;
    let operator = &c.http;
    let sandboxes = c.url("/v1/sandboxes");

    // Only an operator key may choose the server.
    let (_, sbx) = send(org.post(&sandboxes).json(&serde_json::json!({"name": "t", "size": "small"}))).await;
    let id = json_uuid(&sbx["id"]);
    let sandbox = c.url(&format!("/v1/sandboxes/{id}"));
    let start = format!("{sandbox}/start");
    let pinned = serde_json::json!({"preferred_node_id": "node-1"});
    assert_eq!(send(org.post(&start).json(&pinned)).await.0, 403);
    assert_eq!(send(org.get(&sandbox)).await.1["state"], "Stopped", "a refused Start starts nothing");

    // Each step is made with the organization key and returns what both keys then read.
    let mut seen_by_org: Vec<(String, u16, serde_json::Value)> = Vec::new();
    let mut seen_by_operator: Vec<(String, u16, serde_json::Value)> = Vec::new();
    let mut note = |seen: &mut Vec<(String, u16, serde_json::Value)>, what: &str, got: (u16, serde_json::Value)| {
        seen.push((what.to_owned(), got.0, got.1.clone()));
        got
    };

    let (status, _) = note(&mut seen_by_org, "start", send(org.post(&start)).await);
    assert_eq!(status, 200);
    // Starting a Running Sandbox answers with the same body, so the operator sees it too.
    let (status, _) = note(&mut seen_by_operator, "start", send(operator.post(&start).json(&pinned)).await);
    assert_eq!(status, 200);

    let (status, exec) = note(
        &mut seen_by_org,
        "create execution",
        send(org.post(format!("{sandbox}/executions")).json(&serde_json::json!({"argv": ["/bin/true"]}))).await,
    );
    assert_eq!(status, 202);
    let execution = c.url(&format!("/v1/executions/{}", json_uuid(&exec["id"])));
    note(&mut seen_by_org, "get execution", send(org.get(&execution)).await);
    let (status, _) = note(&mut seen_by_org, "snapshot", send(org.post(format!("{sandbox}/snapshots"))).await);
    assert_eq!(status, 201);
    let (status, _) = note(&mut seen_by_operator, "snapshot", send(operator.post(format!("{sandbox}/snapshots"))).await);
    assert_eq!(status, 201);
    note(
        &mut seen_by_org,
        "ssh access",
        send(org.put(format!("{sandbox}/ssh-access")).json(&serde_json::json!({"keys": []}))).await,
    );

    // A failed autosave records why; the reason comes from the server.
    c.n1.behavior.lock().unwrap().snapshot_storage_down = true;
    assert_eq!(autosave_sandbox(&c.control, id).await, "failed");
    c.n1.behavior.lock().unwrap().snapshot_storage_down = false;

    note(&mut seen_by_org, "get sandbox", send(org.get(&sandbox)).await);
    note(&mut seen_by_operator, "get sandbox", send(operator.get(&sandbox)).await);
    note(&mut seen_by_org, "list sandboxes", send(org.get(&sandboxes)).await);
    note(&mut seen_by_operator, "list sandboxes", send(operator.get(&sandboxes)).await);
    note(&mut seen_by_org, "list snapshots", send(org.get(c.url("/v1/snapshots"))).await);
    note(&mut seen_by_org, "list keys", send(org.get(c.url("/v1/api-keys"))).await);
    let (_, ca) = note(&mut seen_by_org, "ssh host ca", send(org.get(c.url("/v1/cluster/ssh-host-ca"))).await);
    assert!(ca["public_key"].as_str().unwrap().starts_with("ssh-ed25519 "), "{ca}");
    note(&mut seen_by_operator, "ssh host ca", send(operator.get(c.url("/v1/cluster/ssh-host-ca"))).await);

    // Another Sandbox's server answers its Stop with an error: a failure on the server side.
    let (_, other) = send(org.post(&sandboxes).json(&serde_json::json!({"name": "o", "size": "small"}))).await;
    let other = c.url(&format!("/v1/sandboxes/{}", json_uuid(&other["id"])));
    assert_eq!(send(org.post(format!("{other}/start"))).await.0, 200);
    c.n1.behavior.lock().unwrap().stop_http_500 = true;
    let (status, body) = note(&mut seen_by_org, "stop, node error", send(org.post(format!("{other}/stop"))).await);
    c.n1.behavior.lock().unwrap().stop_http_500 = false;
    assert_eq!(status, 502);
    assert_eq!(
        body,
        serde_json::json!({"error": "the Sandbox's server did not confirm the request; its outcome may be unknown"})
    );

    // The Sandbox's server is unreachable: a conflict both keys are told about, each in its terms.
    sqlx::query("UPDATE nodes SET status = 'unreachable' WHERE id = 'node-1'")
        .execute(&c.db)
        .await
        .unwrap();
    for (what, request) in [
        ("stop, node unreachable", format!("{sandbox}/stop")),
        ("snapshot, node unreachable", format!("{sandbox}/snapshots")),
        ("start, node unreachable", start.clone()),
    ] {
        let (status, body) = note(&mut seen_by_org, what, send(org.post(&request)).await);
        assert_eq!(status, 409, "{what}: {body}");
        assert!(body["error"].as_str().unwrap().contains("the Sandbox's server is unreachable"), "{body}");
        let (status, body) = note(&mut seen_by_operator, what, send(operator.post(&request)).await);
        assert_eq!(status, 409, "{what}: {body}");
        assert!(body["host_detail"].as_str().unwrap().contains("node-1"), "{what}: {body}");
    }
    let unreachable_exec = serde_json::json!({"argv": ["/bin/true"]});
    let (status, _) = note(
        &mut seen_by_org,
        "create execution, node unreachable",
        send(org.post(format!("{sandbox}/executions")).json(&unreachable_exec)).await,
    );
    assert_eq!(status, 409);

    // No response to the organization key names a host field or a server, at any depth.
    let host_fields = [
        "node_id",
        "ssh_hosts",
        "vsock_socket",
        "authoritative_epoch",
        "authoritative_generation",
        "cluster_epoch",
        "generation",
        "quarantined_disks",
        "new_pack_id",
        "host_detail",
    ];
    let n1_address = c.n1_addr.as_str();
    for (what, status, body) in &seen_by_org {
        let mut keys = BTreeSet::new();
        json_keys(body, &mut keys);
        for hidden in host_fields {
            assert!(!keys.contains(hidden), "{what} ({status}) shows `{hidden}` to an organization key: {body}");
        }
        let text = body.to_string();
        for server in ["node-1", "node-2", n1_address, ".sock"] {
            assert!(!text.contains(server), "{what} ({status}) names `{server}` to an organization key: {body}");
        }
    }
    // What the organization key still gets: where to connect, and its own Sandbox's state.
    let org_sandbox = &seen_by_org.iter().find(|(what, ..)| what == "get sandbox").unwrap().2;
    assert_eq!(org_sandbox["ssh_host"], "127.0.0.1:2221");
    assert_eq!(org_sandbox["state"], "Running");
    assert_eq!(org_sandbox["autosave"]["outcome"], "failed");

    // The operator key sees every one of the fields somewhere in the same responses.
    let mut operator_keys = BTreeSet::new();
    for (_, _, body) in &seen_by_operator {
        json_keys(body, &mut operator_keys);
    }
    for field in host_fields {
        assert!(operator_keys.contains(field), "no operator response carries `{field}`");
    }
    let operator_sandbox = &seen_by_operator.iter().find(|(what, ..)| what == "get sandbox").unwrap().2;
    assert_eq!(operator_sandbox["node_id"], "node-1");
    assert!(operator_sandbox["vsock_socket"].as_str().unwrap().ends_with(".sock"));
    assert!(
        operator_sandbox["autosave"]["host_detail"]["error"].as_str().unwrap().contains("node snapshot failed"),
        "{operator_sandbox}"
    );

    // What was hidden from the organization key is in the log.
    assert!(logs().lines().any(|l| l.contains("error_detail_hidden") && l.contains("status=502")));
}

#[tokio::test]
async fn lists_page_through_the_organizations_objects_newest_first() {
    let c = TestCluster::start(0, 0).await;
    let (_, a) = c.new_organization("a").await;
    let (_, b) = c.new_organization("b").await;
    let sandboxes = c.url("/v1/sandboxes");
    let snapshots = c.url("/v1/snapshots");

    // Organization A: five Sandboxes, the last one running with three Snapshots. B: one Sandbox.
    let mut created = Vec::new();
    for i in 0..5 {
        let body = serde_json::json!({"name": format!("s{i}"), "size": "small"});
        let (status, sbx) = send(a.post(&sandboxes).json(&body)).await;
        assert_eq!(status, 201, "{sbx}");
        created.push(json_uuid(&sbx["id"]));
    }
    let running = created[4];
    assert_eq!(send(a.post(format!("{sandboxes}/{running}/start"))).await.0, 200);
    let mut snapshot_ids = Vec::new();
    for _ in 0..3 {
        let (status, snap) = send(a.post(format!("{sandboxes}/{running}/snapshots"))).await;
        assert_eq!(status, 201, "{snap}");
        snapshot_ids.push(json_uuid(&snap["id"]));
    }
    let (_, b_sbx) = send(b.post(&sandboxes).json(&serde_json::json!({"name": "b", "size": "small"}))).await;
    let b_sandbox = json_uuid(&b_sbx["id"]);

    // Walks every page of a list and returns the ids in the order served.
    let walk = |client: &reqwest::Client, url: &str, list: &str, query: &str| {
        let (client, url, list, query) = (client.clone(), url.to_owned(), list.to_owned(), query.to_owned());
        async move {
            let mut ids = Vec::new();
            let mut after = String::new();
            loop {
                let (status, page) = send(client.get(format!("{url}?{query}{after}"))).await;
                assert_eq!(status, 200, "{page}");
                let rows = page[&list].as_array().unwrap();
                ids.extend(rows.iter().map(|row| json_uuid(&row["id"])));
                match page["next_after"].as_str() {
                    Some(next) => {
                        assert_eq!(next, rows.last().unwrap()["id"].as_str().unwrap());
                        after = format!("&after={next}");
                    }
                    None => return ids,
                }
            }
        }
    };
    let newest_first = |ids: &[Uuid]| ids.iter().rev().copied().collect::<Vec<_>>();

    // One page by default; pages of two or one walk the same rows in the same order.
    assert_eq!(walk(&a, &sandboxes, "sandboxes", "").await, newest_first(&created));
    assert_eq!(walk(&a, &sandboxes, "sandboxes", "limit=2").await, newest_first(&created));
    assert_eq!(walk(&a, &sandboxes, "sandboxes", "limit=1").await, newest_first(&created));
    assert_eq!(walk(&a, &snapshots, "snapshots", "limit=2").await, newest_first(&snapshot_ids));
    let (_, first_page) = send(a.get(format!("{sandboxes}?limit=2"))).await;
    assert_eq!(first_page["sandboxes"].as_array().unwrap().len(), 2);
    assert_eq!(first_page["sandboxes"][0]["name"], "s4");
    assert_eq!(first_page["sandboxes"][0]["state"], "Running");

    // Each organization lists only its own objects; the operator key lists its own organization's.
    assert_eq!(walk(&b, &sandboxes, "sandboxes", "limit=1").await, vec![b_sandbox]);
    assert_eq!(walk(&b, &snapshots, "snapshots", "").await, Vec::<Uuid>::new());
    assert_eq!(walk(&c.http, &sandboxes, "sandboxes", "").await, Vec::<Uuid>::new());
    assert_eq!(walk(&c.http, &snapshots, "snapshots", "").await, Vec::<Uuid>::new());

    // A page cannot be continued from another organization's object, or from none.
    for after in [created[0], snapshot_ids[0], Uuid::new_v4()] {
        assert_eq!(send(b.get(format!("{sandboxes}?after={after}"))).await.0, 400);
        assert_eq!(send(b.get(format!("{snapshots}?after={after}"))).await.0, 400);
    }
    for bad in ["limit=0", "limit=201", "limit=-1", "limit=x", "after=x", "include_deleted=maybe"] {
        assert_eq!(send(a.get(format!("{sandboxes}?{bad}"))).await.0, 400, "{bad}");
    }
    assert_eq!(send(a.get(format!("{sandboxes}?limit=200"))).await.0, 200);

    // Deleted objects leave the lists unless asked for, and a page can still continue from one.
    assert_eq!(send(a.delete(format!("{sandboxes}/{}", created[2]))).await.0, 200);
    assert_eq!(send(a.delete(format!("{snapshots}/{}", snapshot_ids[1]))).await.0, 200);
    let live: Vec<Uuid> = created.iter().copied().filter(|id| *id != created[2]).collect();
    assert_eq!(walk(&a, &sandboxes, "sandboxes", "limit=2").await, newest_first(&live));
    assert_eq!(
        walk(&a, &sandboxes, "sandboxes", "limit=2&include_deleted=true").await,
        newest_first(&created)
    );
    assert_eq!(
        walk(&a, &snapshots, "snapshots", "").await,
        vec![snapshot_ids[2], snapshot_ids[0]]
    );
    assert_eq!(
        walk(&a, &snapshots, "snapshots", "include_deleted=true&limit=1").await,
        newest_first(&snapshot_ids)
    );
    let (status, rest) = send(a.get(format!("{sandboxes}?after={}", created[2]))).await;
    assert_eq!(status, 200);
    let rest: Vec<Uuid> = rest["sandboxes"].as_array().unwrap().iter().map(|r| json_uuid(&r["id"])).collect();
    assert_eq!(rest, vec![created[1], created[0]]);
}

#[tokio::test]
async fn restore_review_lists_recent_key_and_organization_changes_by_the_databases_own_time() {
    let c = TestCluster::start(0, 0).await;
    let bootstrap_key_id = key_id_of(&c.bootstrap_key).to_owned();
    let (old_org, _) = c.new_organization("old").await;
    let (new_org, _) = c.new_organization("new").await;
    let key_of = |org: Uuid| {
        let db = c.db.clone();
        async move {
            sqlx::query_scalar::<_, String>("SELECT id FROM api_keys WHERE organization_id = $1")
                .bind(org)
                .fetch_one(&db)
                .await
                .unwrap()
        }
    };
    let (old_key, new_key) = (key_of(old_org).await, key_of(new_org).await);
    auth::revoke_key(&c.db, &old_key).await.unwrap();
    assert_eq!(c.create_sandbox(serde_json::json!({"name": "kept", "size": "small"})).await.0, 201);
    // Nodes: `node-old` enrolled long before the restore point, node-1 and node-2 shortly
    // before it, and node-2 was revoked shortly before it.
    c.enroll("node-old", "127.0.0.1:9").await;
    cluster_ca::revoke_node(&c.db, "node-2").await.unwrap();

    // The database was restored to a point three days ago: everything it holds is that old or
    // older. The "old" organization and its key are two days older still; the key was revoked
    // shortly before the restore point.
    for sql in [
        "UPDATE nodes SET last_heartbeat_at = last_heartbeat_at - interval '3 days',
             enrolled_at = enrolled_at - interval '3 days', revoked_at = revoked_at - interval '3 days'",
        "UPDATE nodes SET enrolled_at = enrolled_at - interval '2 days' WHERE id = 'node-old'",
        "UPDATE cluster_state SET last_backup_ok_at = last_backup_ok_at - interval '3 days'",
        "UPDATE organizations SET created_at = created_at - interval '3 days'",
        "UPDATE api_keys SET created_at = created_at - interval '3 days', revoked_at = revoked_at - interval '3 days'",
        "UPDATE sandboxes SET updated_at = updated_at - interval '3 days'",
    ] {
        sqlx::query(sql).execute(&c.db).await.unwrap();
    }
    sqlx::query("UPDATE organizations SET created_at = created_at - interval '2 days' WHERE id = $1")
        .bind(old_org)
        .execute(&c.db)
        .await
        .unwrap();
    sqlx::query("UPDATE api_keys SET created_at = created_at - interval '2 days' WHERE id = $1")
        .bind(&old_key)
        .execute(&c.db)
        .await
        .unwrap();

    let ids = |keys: &[ortam_control::restore::ReviewedApiKey]| -> BTreeSet<String> {
        keys.iter().map(|k| k.id.clone()).collect()
    };
    let review = restore_review(&c.db, 24).await.unwrap();
    let age = Utc::now() - review.restore_point;
    assert!(age > chrono::Duration::hours(71) && age < chrono::Duration::hours(73), "{age}");
    assert_eq!(review.window_hours, 24);
    assert_eq!(ids(&review.api_keys_created), BTreeSet::from([bootstrap_key_id.clone(), new_key.clone()]));
    assert_eq!(ids(&review.api_keys_revoked), BTreeSet::from([old_key.clone()]));
    assert!(review.api_keys_revoked[0].revoked_at.is_some());
    let orgs: BTreeSet<Uuid> = review.organizations_created.iter().map(|o| o.id).collect();
    assert!(orgs.contains(&new_org) && !orgs.contains(&old_org) && orgs.len() == 2, "{orgs:?}");
    let node_ids = |nodes: &[ortam_control::restore::ReviewedNode]| -> Vec<String> {
        nodes.iter().map(|n| n.id.clone()).collect()
    };
    assert_eq!(node_ids(&review.nodes_enrolled), ["node-1", "node-2"]);
    assert_eq!(node_ids(&review.nodes_revoked), ["node-2"]);
    assert!(review.nodes_revoked[0].revoked_at.is_some() && review.nodes_revoked[0].enrolled_at.is_some());
    let printed = serde_json::to_value(&review).unwrap();
    assert_eq!(printed["nodes_revoked"][0]["id"], "node-2");

    // `mark-restored` stamps Sandboxes and missing nodes with its own time. Run again (for
    // example with a corrected --min-epoch), the review still looks back from the same point.
    let timeline = current_pg_timeline(&c.db).await.unwrap();
    for missing_node in ["node-8", "node-9"] {
        mark_restored(&c.db, timeline, &[missing_node.to_owned()], None).await.unwrap();
        let again = restore_review(&c.db, 24).await.unwrap();
        assert_eq!(again.restore_point, review.restore_point);
        assert_eq!(ids(&again.api_keys_created), ids(&review.api_keys_created));
        assert_eq!(ids(&again.api_keys_revoked), ids(&review.api_keys_revoked));
        // A node named by `--missing-node` never enrolled in this database: it is not listed.
        assert_eq!(node_ids(&again.nodes_enrolled), ["node-1", "node-2"]);
        assert_eq!(node_ids(&again.nodes_revoked), ["node-2"]);
    }

    // A wider window reaches the older changes too.
    let wide = restore_review(&c.db, 24 * 3).await.unwrap();
    assert_eq!(ids(&wide.api_keys_created), BTreeSet::from([bootstrap_key_id, new_key, old_key]));
    assert_eq!(wide.organizations_created.len(), 3);
    assert_eq!(node_ids(&wide.nodes_enrolled), ["node-old", "node-1", "node-2"]);
    assert!(restore_review(&c.db, 0).await.is_err());
}

/// A small raw image with its archive and manifest on disk, as `images/build-base.sh` leaves them.
struct BuiltBase {
    _dir: TempDir,
    version: String,
    sha256: String,
    size_bytes: u64,
    manifest: PathBuf,
    image: PathBuf,
}

impl BuiltBase {
    fn new(marker: u8) -> Self {
        Self::of_kind("base", "ubuntu-24.04", marker)
    }

    /// What `images/build-kernel.sh` writes.
    fn kernel(marker: u8) -> Self {
        Self::of_kind("kernel", "linux-6.8.0-151-generic", marker)
    }

    fn of_kind(kind: &str, name: &str, marker: u8) -> Self {
        let mut raw = vec![0u8; 2 << 20];
        raw[4096] = marker;
        raw[4097] = kind.len() as u8;
        let sha256 = hex::encode(Sha256::digest(&raw));
        let version = format!("{name}-{}", &sha256[..12]);
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join(format!("{version}.img.zst"));
        std::fs::write(&image, zstd::encode_all(&raw[..], 3).unwrap()).unwrap();
        let manifest = dir.path().join(format!("{version}.json"));
        let mut described = serde_json::json!({
            "kind": kind,
            "version": version,
            "sha256": sha256,
            "size_bytes": raw.len(),
            "apt_snapshot": "20261201T000000Z",
        });
        if kind == "base" {
            described["contract"] = 1.into();
        }
        std::fs::write(&manifest, described.to_string()).unwrap();
        Self {
            _dir: dir,
            version,
            sha256,
            size_bytes: raw.len() as u64,
            manifest,
            image,
        }
    }

    fn add(&self) -> BaseCommand {
        BaseCommand::Add {
            manifest: self.manifest.clone(),
            image: self.image.clone(),
        }
    }

    fn add_kernel(&self) -> KernelCommand {
        KernelCommand::Add {
            manifest: self.manifest.clone(),
            image: self.image.clone(),
        }
    }

    fn key(&self) -> String {
        base_object_key(&self.version, &self.sha256)
    }
}

impl TestCluster {
    /// `ortam-control base <command>` against this cluster's database and bucket.
    async fn base(&self, command: BaseCommand) -> anyhow::Result<serde_json::Value> {
        let store = self.store.clone();
        bases::run_command(&self.db, || Ok(store), command).await
    }

    /// `ortam-control kernel <command>` against this cluster's database and bucket.
    async fn kernel(&self, command: KernelCommand) -> anyhow::Result<serde_json::Value> {
        let store = self.store.clone();
        bases::run_kernel_command(&self.db, || Ok(store), command).await
    }

    async fn make_default(&self, version: &str) {
        let version = version.to_owned();
        self.base(BaseCommand::Default { version }).await.unwrap();
    }

    async fn base_row(&self, version: &str) -> (bool, bool, bool) {
        sqlx::query_as("SELECT is_default, unreferenced_at IS NOT NULL, deleted_at IS NOT NULL FROM bases WHERE version = $1")
            .bind(version)
            .fetch_one(&self.db)
            .await
            .unwrap()
    }

    async fn sandbox_base(&self, id: Uuid) -> String {
        sqlx::query_scalar("SELECT base_version FROM sandboxes WHERE id = $1")
            .bind(id)
            .fetch_one(&self.db)
            .await
            .unwrap()
    }

    async fn base_link(&self, version: &str) -> reqwest::Response {
        self.internal("node-1", "/internal/v1/bases/link")
            .json(&BaseLinkReq { version: version.into() })
            .send()
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn base_add_is_idempotent_and_only_new_sandboxes_follow_the_default() {
    let c = TestCluster::start(0, 0).await;
    let built = BuiltBase::new(1);

    // Adding archives the image under its content-addressed key and registers it. The cluster
    // already has a default, so this one is not it.
    let first = c.base(built.add()).await.unwrap();
    assert_eq!(first["version"], built.version);
    assert_eq!(first["uploaded"], true);
    assert_eq!(first["default"], false);
    assert_eq!(first["object_key"], built.key());
    let archived = c.store.head(&built.key()).await.unwrap().unwrap();
    assert_eq!(archived.size_bytes, std::fs::metadata(&built.image).unwrap().len());

    // Again: nothing uploaded, nothing changed.
    let again = c.base(built.add()).await.unwrap();
    assert_eq!(again["uploaded"], false);
    assert_eq!(again["default"], false);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM bases WHERE kind = 'base'").fetch_one(&c.db).await.unwrap();
    assert_eq!(rows, 2);

    // An image that is not the one its manifest describes is refused before anything is stored.
    let other = BuiltBase::new(2);
    let mismatched = BaseCommand::Add {
        manifest: other.manifest.clone(),
        image: built.image.clone(),
    };
    let err = format!("{:#}", c.base(mismatched).await.unwrap_err());
    assert!(err.contains("does not match its manifest"), "{err}");
    assert!(c.store.head(&other.key()).await.unwrap().is_none());
    // So is a version that is not derived from the hash.
    let renamed = other.manifest.with_file_name("renamed.json");
    let lie = serde_json::json!({ "kind": "base", "contract": 1, "version": "ubuntu-24.04-ffffffffffff", "sha256": other.sha256, "size_bytes": other.size_bytes });
    std::fs::write(&renamed, lie.to_string()).unwrap();
    let err = c
        .base(BaseCommand::Add { manifest: renamed, image: other.image.clone() })
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("does not end in the first 12 digits"), "{err}");
    // So is a base of another contract, or of none: a Sandbox would keep it for life (ADR 0023).
    for (contract, said) in [(None, "names no base image contract"), (Some(0), "is of base image contract 0"), (Some(2), "is of base image contract 2")] {
        let mut manifest: serde_json::Value = serde_json::from_slice(&std::fs::read(&other.manifest).unwrap()).unwrap();
        match contract {
            Some(n) => manifest["contract"] = n.into(),
            None => drop(manifest.as_object_mut().unwrap().remove("contract")),
        }
        let path = other.manifest.with_file_name("another-contract.json");
        std::fs::write(&path, manifest.to_string()).unwrap();
        let err = c.base(BaseCommand::Add { manifest: path, image: other.image.clone() }).await.unwrap_err().to_string();
        assert!(err.contains(said), "{err}");
        assert!(c.store.head(&other.key()).await.unwrap().is_none());
    }
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM bases WHERE kind = 'base'").fetch_one(&c.db).await.unwrap();
    assert_eq!(rows, 2);

    // An object that already sits under an image's key is read back, not trusted: one holding
    // other bytes refuses the registration.
    let foreign = Bytes::from(std::fs::read(&built.image).unwrap());
    c.store.put_create_only(&other.key(), foreign).await.unwrap();
    let err = format!("{:#}", c.base(other.add()).await.unwrap_err());
    assert!(err.contains("already exists and is not this image"), "{err}");
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM bases WHERE kind = 'base'").fetch_one(&c.db).await.unwrap();
    assert_eq!(rows, 2);

    // New Sandboxes use the default; changing it leaves existing Sandboxes where they are.
    let (_, before) = c.create_sandbox(serde_json::json!({"name": "before", "size": "small"})).await;
    assert_eq!(before["base_version"], TEST_BASE);
    c.make_default(&built.version).await;
    let (_, after) = c.create_sandbox(serde_json::json!({"name": "after", "size": "small"})).await;
    assert_eq!(after["base_version"], built.version);
    assert_eq!(c.sandbox_base(json_uuid(&before["id"])).await, TEST_BASE);
    assert_eq!(c.base_row(TEST_BASE).await.0, false);
    assert_eq!(c.base_row(&built.version).await.0, true);
    let unknown = BaseCommand::Default { version: "ubuntu-24.04-000000000000".into() };
    assert!(c.base(unknown).await.unwrap_err().to_string().contains("no base image"));
    assert_eq!(c.base_row(&built.version).await.0, true, "a refused change keeps the default");
    let listed = c.base(BaseCommand::List).await.unwrap();
    let defaults: Vec<_> = listed["bases"].as_array().unwrap().iter().filter(|b| b["default"] == true).collect();
    assert_eq!(defaults.len(), 1);
    assert_eq!(defaults[0]["version"], built.version);

    // The list counts the Sandboxes on each base; a deleted one is on none.
    let counts = || async {
        let listed = c.base(BaseCommand::List).await.unwrap();
        let on = |version: &str| {
            let base = listed["bases"].as_array().unwrap().iter().find(|b| b["version"] == version).unwrap();
            base["sandboxes"].as_i64().unwrap()
        };
        (on(TEST_BASE), on(&built.version))
    };
    assert_eq!(counts().await, (1, 1));
    let third = c.new_sandbox("third", "small").await;
    assert_eq!(counts().await, (1, 2));
    assert_eq!(send(c.http.delete(c.url(&format!("/v1/sandboxes/{third}")))).await.0, 200);
    assert_eq!(counts().await, (1, 1));

    // A node that lacks the image gets a link and the registered hash and size, and what it
    // downloads through the link verifies against them.
    let link: BaseLinkResp = c.base_link(&built.version).await.json().await.unwrap();
    assert_eq!((link.sha256.as_str(), link.size_bytes), (built.sha256.as_str(), built.size_bytes));
    let written = Arc::new(Mutex::new(Vec::new()));
    let sink = written.clone();
    PresignedHttpClient::new().unwrap()
        .fetch_base_image(&link.get_url, &link.sha256, link.size_bytes, move |offset, data| {
            sink.lock().unwrap().push((offset, data.len()));
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(*written.lock().unwrap(), vec![(0, 1 << 20)]);
    assert_eq!(c.base_link("ubuntu-24.04-000000000000").await.status(), 404);

    // Start tells the node which image the Sandbox is a clone of, by version and hash.
    let after_id = json_uuid(&after["id"]);
    assert_eq!(c.start_sandbox(after_id, Some("node-1")).await.0, 200);
    let start = c.n1.last_start_req.lock().unwrap().clone().unwrap();
    assert_eq!((start.base_version, start.base_sha256), (built.version.clone(), built.sha256.clone()));
}

#[tokio::test]
async fn gc_deletes_a_base_archive_only_after_nothing_used_it_for_the_retention_window() {
    // A one-hour window: an archive goes only once its base was out of use for that long.
    let c = TestCluster::start(3600, 0).await;
    let built = BuiltBase::new(3);
    c.base(built.add()).await.unwrap();
    let expire_clocks = || async {
        for table in ["bases", "packs", "allocated_manifests"] {
            sqlx::query(&format!(
                "UPDATE {table} SET unreferenced_at = now() - interval '2 hours' WHERE unreferenced_at IS NOT NULL"
            ))
            .execute(&c.db)
            .await
            .unwrap();
        }
        // For a pack, the clock that counts is when a GC run saw it unreferenced.
        sqlx::query("UPDATE packs SET unreferenced_seen_at = unreferenced_at").execute(&c.db).await.unwrap();
    };
    let archived = || async { c.store.head(&built.key()).await.unwrap().is_some() };
    let out_of_use_since_set = || async { c.base_row(&built.version).await.1 };

    // A Sandbox and a Snapshot on the new base; the default goes back to the first base.
    c.make_default(&built.version).await;
    let (_, sbx) = c.create_sandbox(serde_json::json!({"name": "on-new-base", "size": "small"})).await;
    let id = json_uuid(&sbx["id"]);
    c.make_default(TEST_BASE).await;
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    let snap: serde_json::Value = c
        .http
        .post(format!("{}/v1/sandboxes/{id}/snapshots", c.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let snap_id = json_uuid(&snap["id"]);
    let snap_base: String = sqlx::query_scalar("SELECT base_version FROM snapshots WHERE id = $1")
        .bind(snap_id)
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert_eq!(snap_base, built.version);
    assert_eq!(c.stop_sandbox(id).await.0, 200);

    // In use by a Sandbox: not even the clock starts, however old a stale clock claims to be.
    sqlx::query("UPDATE bases SET unreferenced_at = now() - interval '2 hours' WHERE version = $1")
        .bind(&built.version)
        .execute(&c.db)
        .await
        .unwrap();
    assert!(c.run_gc().await["deleted_bases"].as_array().unwrap().is_empty());
    assert!(!out_of_use_since_set().await && archived().await);

    // The Sandbox is deleted: the Snapshot still needs the base.
    c.http.delete(format!("{}/v1/sandboxes/{id}", c.base_url)).send().await.unwrap();
    expire_clocks().await;
    c.run_gc().await;
    assert!(!out_of_use_since_set().await && archived().await);

    // The Snapshot is deleted too: its restore point can still be restored until GC has
    // deleted the manifest, so the base stays in use.
    c.http.delete(format!("{}/v1/snapshots/{snap_id}", c.base_url)).send().await.unwrap();
    c.run_gc().await;
    assert!(!out_of_use_since_set().await && archived().await);

    // The manifests are collected. Only now is the base out of use, and its own window starts.
    expire_clocks().await;
    let collected = c.run_gc().await;
    assert!(!collected["deleted_manifests"].as_array().unwrap().is_empty());
    assert!(collected["deleted_bases"].as_array().unwrap().is_empty());
    assert!(out_of_use_since_set().await && archived().await);

    // Past the window, but without a recent backup GC deletes nothing.
    expire_clocks().await;
    c.backup_job.store(false, Ordering::SeqCst);
    sqlx::query("UPDATE cluster_state SET last_backup_ok_at = NULL").execute(&c.db).await.unwrap();
    assert!(c.run_gc().await["deleted_bases"].as_array().unwrap().is_empty());
    assert!(archived().await);
    c.backup_job.store(true, Ordering::SeqCst);

    // Back in use as the default: the clock is cleared.
    c.make_default(&built.version).await;
    c.run_gc().await;
    assert!(!out_of_use_since_set().await);
    // A Sandbox that was never started has no restore point; it alone keeps its base.
    let (_, fresh) = c.create_sandbox(serde_json::json!({"name": "never-started", "size": "small"})).await;
    let fresh_id = json_uuid(&fresh["id"]);
    c.make_default(TEST_BASE).await;
    sqlx::query("UPDATE bases SET unreferenced_at = now() - interval '2 hours' WHERE version = $1")
        .bind(&built.version)
        .execute(&c.db)
        .await
        .unwrap();
    assert!(c.run_gc().await["deleted_bases"].as_array().unwrap().is_empty());
    assert!(!out_of_use_since_set().await && archived().await);
    // So does a Snapshot row on its own. (Every real Snapshot also has a restore point; the
    // rule must not depend on that.)
    let bare_snapshot = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO snapshots(id, organization_id, base_version, disk_bytes, state)
         SELECT $1, organization_id, base_version, 0, 'Completed' FROM sandboxes WHERE id = $2",
    )
    .bind(bare_snapshot)
    .bind(fresh_id)
    .execute(&c.db)
    .await
    .unwrap();
    c.http.delete(format!("{}/v1/sandboxes/{fresh_id}", c.base_url)).send().await.unwrap();
    expire_clocks().await;
    assert!(c.run_gc().await["deleted_bases"].as_array().unwrap().is_empty());
    assert!(!out_of_use_since_set().await && archived().await);
    // So does a disk quarantined after a restore, until it is promoted or discarded.
    let quarantined = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO quarantined_disks(id, sandbox_id, node_id, lv_name, restore_epoch, base_version)
         VALUES ($1, $2, 'node-1', 'n1_quar_test', 2, $3)",
    )
    .bind(quarantined)
    .bind(fresh_id)
    .bind(&built.version)
    .execute(&c.db)
    .await
    .unwrap();
    c.http.delete(format!("{}/v1/snapshots/{bare_snapshot}", c.base_url)).send().await.unwrap();
    expire_clocks().await;
    assert!(c.run_gc().await["deleted_bases"].as_array().unwrap().is_empty());
    assert!(!out_of_use_since_set().await && archived().await);
    // Out of use again: the window starts over.
    sqlx::query("UPDATE quarantined_disks SET status = 'discarded' WHERE id = $1")
        .bind(quarantined)
        .execute(&c.db)
        .await
        .unwrap();
    assert!(c.run_gc().await["deleted_bases"].as_array().unwrap().is_empty());
    assert!(out_of_use_since_set().await && archived().await);

    // Out of use for longer than the window, and storage refuses the delete: the base is
    // retired all the same (no link, cannot become the default) and the archive waits.
    expire_clocks().await;
    c.fault_store.fail_deletes.store(true, Ordering::SeqCst);
    assert!(c.run_gc().await["deleted_bases"].as_array().unwrap().is_empty());
    assert!(archived().await);
    assert_eq!(c.base_row(&built.version).await, (false, true, true));
    assert_eq!(c.base_link(&built.version).await.status(), 404);
    // The next run deletes the archive; the row stays.
    c.fault_store.fail_deletes.store(false, Ordering::SeqCst);
    assert_eq!(c.run_gc().await["deleted_bases"], serde_json::json!([built.version]));
    assert!(!archived().await);
    // It holds the bases table lock while it deletes: never behind background requests.
    assert!(c.foreground.asked("delete", &built.key()) && !c.background.asked("delete", &built.key()));
    assert!(c.run_gc().await["deleted_bases"].as_array().unwrap().is_empty());

    // The default is kept whatever a clock says, and it has no Sandbox here.
    sqlx::query("UPDATE bases SET unreferenced_at = now() - interval '2 hours'").execute(&c.db).await.unwrap();
    assert!(c.run_gc().await["deleted_bases"].as_array().unwrap().is_empty());
    assert_eq!(c.base_row(TEST_BASE).await, (true, false, false));

    // A node still holding the deleted image is told to drop it, and which base is the default.
    let held = |version: &str, sha256: &str| HeldBase { version: version.into(), sha256: sha256.into() };
    let report = NodeHeartbeatReq {
        bases: vec![held(TEST_BASE, TEST_BASE_SHA256), held(&built.version, &built.sha256)],
        ..empty_heartbeat(1, None)
    };
    let answer: NodeHeartbeatResp = c
        .internal("node-1", "/internal/v1/nodes/heartbeat")
        .json(&report)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(answer.drop_bases, vec![built.version.clone()]);
    assert_eq!(answer.default_base.as_deref(), Some(TEST_BASE));
    let recorded: i32 = sqlx::query_scalar("SELECT jsonb_array_length(bases) FROM nodes WHERE id = 'node-1'")
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert_eq!(recorded, 2);

    // A deleted image cannot become the default; adding it again brings it back.
    let version = built.version.clone();
    let err = c.base(BaseCommand::Default { version }).await.unwrap_err().to_string();
    assert!(err.contains("add it again"), "{err}");
    assert_eq!(c.base(built.add()).await.unwrap()["uploaded"], true);
    assert!(archived().await);
    assert_eq!(c.base_row(&built.version).await, (false, false, false));
}

#[tokio::test]
async fn creating_a_sandbox_without_a_registered_base_is_refused() {
    let c = TestCluster::start(0, 0).await;
    sqlx::query("UPDATE bases SET is_default = false").execute(&c.db).await.unwrap();
    let (status, body) = c.create_sandbox(serde_json::json!({"name": "no-base", "size": "small"})).await;
    assert_eq!(status, 409);
    assert!(body["error"].as_str().unwrap().contains("ortam-control base add"), "{body}");
}

#[tokio::test]
async fn creating_a_sandbox_without_a_registered_kernel_is_refused() {
    let c = TestCluster::start(0, 0).await;
    sqlx::query("UPDATE bases SET is_default = false WHERE kind = 'kernel'").execute(&c.db).await.unwrap();
    let (status, body) = c.create_sandbox(serde_json::json!({"name": "no-kernel", "size": "small"})).await;
    assert_eq!(status, 409);
    assert!(body["error"].as_str().unwrap().contains("ortam-control kernel add"), "{body}");
}

/// A kernel is registered like a base image, under its own default, and the two kinds are
/// not taken for each other.
#[tokio::test]
async fn kernel_add_is_idempotent_and_kernels_and_bases_are_kept_apart() {
    let c = TestCluster::start(0, 0).await;
    let (kernel, base) = (BuiltBase::kernel(1), BuiltBase::new(1));

    let first = c.kernel(kernel.add_kernel()).await.unwrap();
    assert_eq!((&first["version"], &first["uploaded"], &first["default"]), (&kernel.version.clone().into(), &true.into(), &false.into()));
    assert!(c.store.head(&kernel.key()).await.unwrap().is_some());
    let again = c.kernel(kernel.add_kernel()).await.unwrap();
    assert_eq!(again["uploaded"], false);

    // A base image is not a kernel and a kernel is not a base image, whatever command is used.
    let err = c.kernel(base.add_kernel()).await.unwrap_err().to_string();
    assert!(err.contains("describes a base image, not a kernel"), "{err}");
    let err = c.base(kernel.add()).await.unwrap_err().to_string();
    assert!(err.contains("describes a kernel, not a base image"), "{err}");
    assert!(c.store.head(&base.key()).await.unwrap().is_none(), "a refused image is not archived");
    let err = c.base(BaseCommand::Default { version: kernel.version.clone() }).await.unwrap_err().to_string();
    assert!(err.contains("no base image"), "{err}");
    let err = c.kernel(KernelCommand::Default { version: TEST_BASE.into() }).await.unwrap_err().to_string();
    assert!(err.contains("no kernel"), "{err}");

    // Each kind has its own default: choosing a kernel leaves the default base alone.
    c.kernel(KernelCommand::Default { version: kernel.version.clone() }).await.unwrap();
    assert_eq!(c.base_row(TEST_BASE).await.0, true);
    assert_eq!(c.base_row(TEST_KERNEL).await.0, false);
    let kernels = c.kernel(KernelCommand::List).await.unwrap();
    let listed: Vec<(&str, bool)> = kernels["kernels"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| (k["version"].as_str().unwrap(), k["default"].as_bool().unwrap()))
        .collect();
    assert_eq!(listed, [(TEST_KERNEL, false), (kernel.version.as_str(), true)]);
    let bases = c.base(BaseCommand::List).await.unwrap();
    assert_eq!(bases["bases"].as_array().unwrap().len(), 1, "{bases}");

    // A node is told both defaults, and gets a link for a kernel as for a base.
    let answer = c.heartbeat("node-1", vec![], vec![]).await;
    assert_eq!((answer.default_base.as_deref(), answer.default_kernel.as_deref()), (Some(TEST_BASE), Some(kernel.version.as_str())));
    let link: BaseLinkResp = c.base_link(&kernel.version).await.json().await.unwrap();
    assert_eq!((link.sha256.as_str(), link.size_bytes), (kernel.sha256.as_str(), kernel.size_bytes));
}

/// A Sandbox boots the kernel recorded for it: the default one when it was created, until
/// `kernel move` records another, which it boots at its next Start.
#[tokio::test]
async fn a_sandbox_keeps_its_kernel_until_it_is_moved_and_boots_the_new_one_at_its_next_start() {
    let cluster = TestCluster::start(0, 0).await;
    let c = &cluster;
    let patched = BuiltBase::kernel(2);
    c.kernel(patched.add_kernel()).await.unwrap();
    let old = json_uuid(&c.create_sandbox(serde_json::json!({"name": "old", "size": "small"})).await.1["id"]);
    let kernel_of = |id| async move {
        let got = c.get_sandbox(id).await;
        (got["kernel_version"].as_str().map(str::to_owned), got["running_kernel_version"].as_str().map(str::to_owned))
    };
    let told = || {
        let req = c.n1.last_start_req.lock().unwrap().clone().unwrap();
        (req.kernel_version, req.kernel_sha256)
    };
    let counts = |version: &'static str| async move {
        let listed = c.kernel(KernelCommand::List).await.unwrap();
        let kernel = listed["kernels"].as_array().unwrap().iter().find(|k| k["version"] == version).unwrap().clone();
        (kernel["sandboxes"].as_i64().unwrap(), kernel["running"].as_i64().unwrap(), kernel["in_use"].as_bool().unwrap())
    };
    assert_eq!(kernel_of(old).await, (Some(TEST_KERNEL.into()), None));

    // A new default is for new Sandboxes only.
    c.kernel(KernelCommand::Default { version: patched.version.clone() }).await.unwrap();
    let new = json_uuid(&c.create_sandbox(serde_json::json!({"name": "new", "size": "small"})).await.1["id"]);
    assert_eq!(kernel_of(new).await.0, Some(patched.version.clone()));
    assert_eq!(c.start_sandbox(old, Some("node-1")).await.0, 200);
    assert_eq!(told(), (TEST_KERNEL.to_owned(), TEST_KERNEL_SHA256.to_owned()));
    assert_eq!(kernel_of(old).await, (Some(TEST_KERNEL.into()), Some(TEST_KERNEL.into())));
    assert_eq!(counts(TEST_KERNEL).await, (1, 1, true));

    // Moved while it runs: recorded on the new kernel, still running on the one it booted.
    let unknown = KernelCommand::Move { from: TEST_KERNEL.into(), to: "linux-6.8.0-1-generic-000000000000".into() };
    assert!(c.kernel(unknown).await.unwrap_err().to_string().contains("no kernel"));
    let to_a_base = KernelCommand::Move { from: TEST_KERNEL.into(), to: TEST_BASE.into() };
    assert!(c.kernel(to_a_base).await.unwrap_err().to_string().contains("no kernel"));
    assert_eq!(kernel_of(old).await.0, Some(TEST_KERNEL.into()), "a refused move changes nothing");
    let moved = c.kernel(KernelCommand::Move { from: TEST_KERNEL.into(), to: patched.version.clone() }).await.unwrap();
    assert_eq!((moved["sandboxes_moved"].as_i64(), moved["still_running_on_from"].as_i64()), (Some(1), Some(1)));
    assert_eq!(kernel_of(old).await, (Some(patched.version.clone()), Some(TEST_KERNEL.into())));
    // The old kernel is in use while a Sandbox runs on it: garbage collection, which here
    // retires what is out of use at once, keeps it.
    assert_eq!(counts(TEST_KERNEL).await, (0, 1, true));
    let archive = base_object_key(TEST_KERNEL, TEST_KERNEL_SHA256);
    c.store.put_create_only(&archive, b"kernel archive".to_vec().into()).await.unwrap();
    assert!(c.run_gc().await["deleted_bases"].as_array().unwrap().is_empty());

    // Its next Start boots the new kernel.
    assert_eq!(c.stop_sandbox(old).await.0, 200);
    assert_eq!(c.start_sandbox(old, Some("node-1")).await.0, 200);
    assert_eq!(told(), (patched.version.clone(), patched.sha256.clone()));
    assert_eq!(kernel_of(old).await, (Some(patched.version.clone()), Some(patched.version.clone())));
    // Nothing is recorded on the old kernel or runs on it now: garbage collection retires it
    // and nodes drop their copies.
    assert_eq!(counts(TEST_KERNEL).await, (0, 0, false));
    assert_eq!(c.run_gc().await["deleted_bases"], serde_json::json!([TEST_KERNEL]));
    assert!(c.store.head(&archive).await.unwrap().is_none());
    let report = NodeHeartbeatReq {
        bases: vec![HeldBase { version: TEST_KERNEL.into(), sha256: TEST_KERNEL_SHA256.into() }],
        ..empty_heartbeat(1, None)
    };
    let answer: NodeHeartbeatResp =
        c.internal("node-2", "/internal/v1/nodes/heartbeat").json(&report).send().await.unwrap().json().await.unwrap();
    assert_eq!(answer.drop_bases, [TEST_KERNEL]);
}

/// `kernel move` puts Sandboxes on a kernel that garbage collection had already seen out of
/// use. A backup taken while they are on it needs that kernel, so the kernel counts as out of
/// use only from when the last Sandbox left it again, not from before the move.
#[tokio::test]
async fn a_kernel_sandboxes_were_moved_to_outlives_the_backups_taken_while_they_were_on_it() {
    let cluster = TestCluster::start(0, 0).await;
    let c = &cluster;
    c.backup_job.store(false, Ordering::SeqCst);
    let patched = BuiltBase::kernel(3);
    c.kernel(patched.add_kernel()).await.unwrap();
    json_uuid(&c.create_sandbox(serde_json::json!({"name": "k", "size": "small"})).await.1["id"]);
    // Garbage collection notes the new kernel as out of use. A backup is kept from before then.
    report_backup_ok(&c.db, chrono::Utc::now()).await.unwrap();
    assert!(c.gc_run().await["deleted_bases"].as_array().unwrap().is_empty());
    assert_eq!(c.base_row(&patched.version).await, (false, true, false));

    // The Sandbox moves to it, a backup is taken (the oldest one kept from now on), and the
    // Sandbox moves back before garbage collection runs again.
    c.kernel(KernelCommand::Move { from: TEST_KERNEL.into(), to: patched.version.clone() }).await.unwrap();
    report_backup_ok(&c.db, chrono::Utc::now()).await.unwrap();
    c.kernel(KernelCommand::Move { from: patched.version.clone(), to: TEST_KERNEL.into() }).await.unwrap();

    let gc = c.gc_run().await;
    assert!(gc["deleted_bases"].as_array().unwrap().is_empty(), "the kept backup has a Sandbox on it: {gc}");
    assert_eq!(c.base_row(&patched.version).await.2, false, "retired");
    assert!(c.store.head(&patched.key()).await.unwrap().is_some());
}

/// `kernel move` locks the Sandboxes it moves in ascending id, as a heartbeat does (ADR 0011
/// Tier 3), so the two never deadlock.
#[tokio::test]
async fn kernel_move_locks_sandboxes_in_id_order() {
    let cluster = TestCluster::start(0, 0).await;
    let c = &cluster;
    let patched = BuiltBase::kernel(4);
    c.kernel(patched.add_kernel()).await.unwrap();
    let a = json_uuid(&c.create_sandbox(serde_json::json!({"name": "a", "size": "small"})).await.1["id"]);
    let b = json_uuid(&c.create_sandbox(serde_json::json!({"name": "b", "size": "small"})).await.1["id"]);
    let (low, high) = (a.min(b), a.max(b));
    // The lower id's row is written last, so a scan of the table meets the higher id first.
    sqlx::query("UPDATE sandboxes SET updated_at = now() WHERE id = $1").bind(low).execute(&c.db).await.unwrap();
    let in_heap_order: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM sandboxes WHERE id = ANY($1) ORDER BY ctid").bind([low, high]).fetch_all(&c.db).await.unwrap();
    assert_eq!(in_heap_order, [high, low], "the premise: heap order is not id order");

    // A heartbeat holds the lower id and is about to lock the higher one.
    let mut heartbeat = c.db.begin().await.unwrap();
    sqlx::query("SELECT id FROM sandboxes WHERE id = $1 FOR UPDATE").bind(low).execute(&mut *heartbeat).await.unwrap();
    let moved = c.kernel(KernelCommand::Move { from: TEST_KERNEL.into(), to: patched.version.clone() });
    let heartbeat_goes_on = async {
        wait_for("kernel move to wait for a row lock", || async {
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                                WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE '%kernel_version%')",
            )
            .fetch_one(&c.db)
            .await
            .unwrap()
        })
        .await;
        let locked = sqlx::query("SELECT id FROM sandboxes WHERE id = $1 FOR UPDATE").bind(high).execute(&mut *heartbeat).await;
        locked.map(drop).and(heartbeat.commit().await)
    };
    let (moved, heartbeat) = tokio::join!(moved, heartbeat_goes_on);
    heartbeat.expect("the heartbeat");
    assert_eq!(moved.expect("kernel move")["sandboxes_moved"], 2);
}

impl TestCluster {
    fn start_calls(&self) -> usize {
        self.n1.start_calls.load(Ordering::SeqCst) + self.n2.start_calls.load(Ordering::SeqCst)
    }

    async fn execute(&self, sandbox: Uuid) -> (u16, serde_json::Value) {
        send(
            self.http
                .post(self.url(&format!("/v1/sandboxes/{sandbox}/executions")))
                .json(&serde_json::json!({"argv": ["/bin/sleep", "600"]})),
        )
        .await
    }

    /// The node's completion callback for an Execution.
    async fn complete_execution(&self, node: &str, exec_id: Uuid, outcome: &str, exit_code: Option<i32>) -> u16 {
        self.internal(node, &format!("/internal/v1/executions/{exec_id}/complete"))
            .json(&NodeExecStatusResp {
                exec_id,
                finished: true,
                outcome: Some(outcome.into()),
                exit_code,
                stdout_bytes: 0,
                stderr_bytes: 0,
                stdout_truncated: false,
                stderr_truncated: false,
            })
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    }
}

#[tokio::test]
async fn a_node_that_cannot_enforce_its_network_table_is_shown_with_the_reason_until_it_can() {
    let c = TestCluster::start(0, 0).await;
    let fault_of = |nodes: &serde_json::Value, id: &str| {
        nodes["nodes"].as_array().unwrap().iter().find(|n| n["id"] == id).unwrap()["network_fault"].clone()
    };
    let report = |fault: Option<&str>| {
        let mut req = empty_heartbeat(1, None);
        req.network_fault = fault.map(str::to_string);
        c.internal("node-1", "/internal/v1/nodes/heartbeat").json(&req).send()
    };
    assert_eq!(report(Some("nft refused the table ortam_170: boom")).await.unwrap().status(), 200);
    let (_, nodes) = send(c.http.get(c.url("/v1/nodes"))).await;
    assert_eq!(fault_of(&nodes, "node-1"), "nft refused the table ortam_170: boom");
    assert_eq!(fault_of(&nodes, "node-2"), serde_json::Value::Null);

    // It gets no Sandbox with a network meanwhile; one without a network may start there.
    let start = |body: serde_json::Value, node: Option<&'static str>| {
        let c = &c;
        async move {
            let (_, sbx) = c.create_sandbox(body).await;
            c.start_sandbox(json_uuid(&sbx["id"]), node).await
        }
    };
    let (status, started) = start(serde_json::json!({"name": "a", "size": "small"}), None).await;
    assert_eq!((status, &started["node_id"]), (200, &serde_json::json!("node-2")), "{started}");
    let (status, started) = start(serde_json::json!({"name": "b", "size": "small", "isolated": true}), Some("node-1")).await;
    assert_eq!((status, &started["node_id"]), (200, &serde_json::json!("node-1")), "{started}");

    assert_eq!(report(None).await.unwrap().status(), 200);
    let (_, nodes) = send(c.http.get(c.url("/v1/nodes"))).await;
    assert_eq!(fault_of(&nodes, "node-1"), serde_json::Value::Null);
    let (status, started) = start(serde_json::json!({"name": "c", "size": "small"}), Some("node-1")).await;
    assert_eq!((status, &started["node_id"]), (200, &serde_json::json!("node-1")), "{started}");
}

#[tokio::test]
async fn isolated_is_kept_with_the_sandbox_and_sent_to_whichever_node_starts_it() {
    let c = TestCluster::start(0, 0).await;
    let (status, sbx) = c
        .create_sandbox(serde_json::json!({"name": "air-gapped", "size": "small", "isolated": true}))
        .await;
    assert_eq!((status, &sbx["isolated"]), (201, &serde_json::json!(true)), "{sbx}");
    let id = json_uuid(&sbx["id"]);
    assert_eq!(c.get_sandbox(id).await["isolated"], true);

    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    assert!(c.n1.last_start_req.lock().unwrap().clone().unwrap().isolated);
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    assert_eq!(c.start_sandbox(id, Some("node-2")).await.0, 200);
    assert!(c.n2.last_start_req.lock().unwrap().clone().unwrap().isolated);
    assert_eq!(c.get_sandbox(id).await["isolated"], true);

    let (_, open) = c.create_sandbox(serde_json::json!({"name": "default", "size": "small"})).await;
    let open_id = json_uuid(&open["id"]);
    assert_eq!((&open["isolated"], &c.get_sandbox(open_id).await["isolated"]), (&serde_json::json!(false), &serde_json::json!(false)));
    assert_eq!(c.start_sandbox(open_id, Some("node-1")).await.0, 200);
    assert!(!c.n1.last_start_req.lock().unwrap().clone().unwrap().isolated);
}

#[tokio::test]
async fn protected_is_cleared_with_patch_and_then_delete_works() {
    let c = TestCluster::start(0, 0).await;
    let (_, sbx) = c
        .create_sandbox(serde_json::json!({"name": "p", "size": "small", "protected": true}))
        .await;
    let id = json_uuid(&sbx["id"]);
    let url = c.url(&format!("/v1/sandboxes/{id}"));

    let (status, refused) = send(c.http.delete(&url)).await;
    assert_eq!(status, 409, "{refused}");
    let why = refused["error"].as_str().unwrap();
    assert!(why.starts_with("sandbox_protected") && why.contains("PATCH /v1/sandboxes/{id}"), "{why}");

    // A body that does not say what to set changes nothing.
    assert_eq!(send(c.http.patch(&url).json(&serde_json::json!({}))).await.0, 400);
    let unknown_setting = serde_json::json!({"protected": false, "sizes": "large"});
    assert_eq!(send(c.http.patch(&url).json(&unknown_setting)).await.0, 400);
    assert_eq!(c.get_sandbox(id).await["protected"], true);

    let (status, cleared) = send(c.http.patch(&url).json(&serde_json::json!({"protected": false}))).await;
    assert_eq!((status, &cleared["protected"]), (200, &serde_json::json!(false)), "{cleared}");
    assert_eq!(c.get_sandbox(id).await["protected"], false);
    // Setting it again protects again, in any state before Deleted and without starting anything.
    assert_eq!(send(c.http.patch(&url).json(&serde_json::json!({"protected": true}))).await.0, 200);
    assert_eq!(send(c.http.delete(&url)).await.0, 409);
    assert_eq!(c.get_sandbox(id).await["state"], "Stopped");
    assert_eq!(c.start_calls(), 0);

    assert_eq!(send(c.http.patch(&url).json(&serde_json::json!({"protected": false}))).await.0, 200);
    let (status, deleted) = send(c.http.delete(&url)).await;
    assert_eq!((status, deleted["state"].as_str()), (200, Some("Deleted")), "{deleted}");
    assert_eq!(send(c.http.patch(&url).json(&serde_json::json!({"protected": true}))).await.0, 409);
}

#[tokio::test]
async fn ssh_access_can_be_read_back() {
    let c = TestCluster::start(0, 0).await;
    let org = c.org_key_in_bootstrap_organization().await;
    let (_, sbx) = c.create_sandbox(serde_json::json!({"name": "k", "size": "small"})).await;
    let url = c.url(&format!("/v1/sandboxes/{}/ssh-access", json_uuid(&sbx["id"])));
    assert_eq!(send(org.get(&url)).await, (200, serde_json::json!({"keys": []})));

    let key = |user: &str| {
        let public_key = ortam_ssh::generate_ed25519_key().unwrap().public_key().to_openssh().unwrap();
        serde_json::json!({"user_id": user, "public_key": public_key})
    };
    let granted = [key("alice"), key("bob")];
    assert_eq!(send(org.put(&url).json(&serde_json::json!({"keys": granted}))).await.0, 200);

    let (status, got) = send(org.get(&url)).await;
    assert_eq!(status, 200, "{got}");
    let listed = got["keys"].as_array().unwrap();
    assert_eq!(listed.len(), 2);
    for (listed, granted) in listed.iter().zip(&granted) {
        assert_eq!(listed["user_id"], granted["user_id"]);
        assert_eq!(listed["public_key"], granted["public_key"]);
        assert!(listed["key_fingerprint"].as_str().unwrap().starts_with("SHA256:"), "{listed}");
        json_time(&listed["created_at"]);
    }
    // What GET returns is what PUT takes: putting it back changes nothing.
    assert_eq!(send(org.put(&url).json(&got)).await.1["revoked_fingerprints"], 0);
    assert_eq!(send(org.get(&url)).await.1["keys"].as_array().unwrap().len(), 2);
    // The operator key reads the same list: it holds no host-internal field.
    assert_eq!(send(c.http.get(&url)).await.1, send(org.get(&url)).await.1);
}

#[tokio::test]
async fn cancel_ends_a_running_execution_and_never_replaces_a_recorded_outcome() {
    let c = TestCluster::start(0, 0).await;
    let id = c.running_sandbox("x", "node-1").await;
    let cancel_url = |exec: Uuid| c.url(&format!("/v1/executions/{exec}/cancel"));
    let cancel_calls = || c.n1.cancel_calls.load(Ordering::SeqCst);
    let new_execution = || async {
        let (status, exec) = c.execute(id).await;
        assert_eq!(status, 202, "{exec}");
        json_uuid(&exec["id"])
    };

    // The node kills the command and reports it; Cancel answers with that outcome.
    let killed = new_execution().await;
    let cancel = tokio::spawn(send(c.http.post(cancel_url(killed))));
    wait_for("the cancel to reach the node", || async { cancel_calls() == 1 }).await;
    assert_eq!(c.get_sandbox(id).await["state"], "Running");
    assert_eq!(c.complete_execution("node-1", killed, "cancelled", Some(-1)).await, 200);
    let (status, body) = cancel.await.unwrap();
    assert_eq!(status, 200, "{body}");
    assert_eq!((body["outcome"].as_str(), &body["finished"]), (Some("cancelled"), &serde_json::json!(true)), "{body}");

    // Cancelling again changes nothing and does not go to the node.
    let again = send(c.http.post(cancel_url(killed))).await;
    assert_eq!(again, (200, body.clone()));
    assert_eq!(cancel_calls(), 1);

    // The command ends by itself while the cancel is on its way: its own exit is the outcome,
    // and nothing that arrives later replaces it.
    let raced = new_execution().await;
    let cancel = tokio::spawn(send(c.http.post(cancel_url(raced))));
    wait_for("the second cancel to reach the node", || async { cancel_calls() == 2 }).await;
    assert_eq!(c.complete_execution("node-1", raced, "exited", Some(0)).await, 200);
    let (status, body) = cancel.await.unwrap();
    assert_eq!((status, body["outcome"].as_str(), body["exit_code"].as_i64()), (200, Some("exited"), Some(0)), "{body}");
    assert_eq!(c.complete_execution("node-1", raced, "cancelled", Some(-1)).await, 200);
    let (_, after) = send(c.http.get(c.url(&format!("/v1/executions/{raced}")))).await;
    assert_eq!((after["outcome"].as_str(), after["exit_code"].as_i64()), (Some("exited"), Some(0)), "{after}");
    assert_eq!(after["learned_state"]["outcome"], "cancelled");

    // An Execution that already ended is not sent to the node at all.
    let ended = new_execution().await;
    assert_eq!(c.complete_execution("node-1", ended, "exited", Some(3)).await, 200);
    let (status, body) = send(c.http.post(cancel_url(ended))).await;
    assert_eq!((status, body["outcome"].as_str(), body["exit_code"].as_i64()), (200, Some("exited"), Some(3)), "{body}");
    assert_eq!(cancel_calls(), 2);

    // A cancel the node could not deliver is an error, and the Execution keeps running.
    let unreached = new_execution().await;
    c.n1.behavior.lock().unwrap().cancel_fail = true;
    let (status, body) = send(c.http.post(cancel_url(unreached))).await;
    assert_eq!(status, 502, "{body}");
    c.n1.behavior.lock().unwrap().cancel_fail = false;
    let (_, still) = send(c.http.get(c.url(&format!("/v1/executions/{unreached}")))).await;
    assert_eq!((&still["outcome"], &still["is_live"]), (&serde_json::Value::Null, &serde_json::json!(true)), "{still}");

    // Stop ends what still runs; a cancel afterwards reports that and calls no node.
    let calls_before_stop = cancel_calls();
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    let (status, body) = send(c.http.post(cancel_url(unreached))).await;
    assert_eq!((status, body["outcome"].as_str()), (200, Some("interrupted")), "{body}");
    assert_eq!(cancel_calls(), calls_before_stop);
    assert_eq!(
        c.count("SELECT count(*) FROM executions WHERE outcome IS NULL OR is_live").await,
        0,
        "every Execution has exactly one outcome"
    );
}

#[tokio::test]
async fn execute_wakes_a_stopped_sandbox_with_one_start_and_starts_refusals() {
    let c = TestCluster::start(0, 0).await;
    let org = c.org_key_in_bootstrap_organization().await;
    let (_, sbx) = c.create_sandbox(serde_json::json!({"name": "w", "size": "small"})).await;
    let id = json_uuid(&sbx["id"]);
    let activations = || c.count("SELECT count(*) FROM activations");
    let exec_calls =
        || c.n1.exec_calls.load(Ordering::SeqCst) + c.n2.exec_calls.load(Ordering::SeqCst);

    // A Stopped Sandbox is started, then the command runs.
    let (status, exec) = c.execute(id).await;
    assert_eq!(status, 202, "{exec}");
    assert_eq!(c.get_sandbox(id).await["state"], "Running");
    assert_eq!((c.start_calls(), activations().await, exec_calls()), (1, 1, 1));

    // Two Executes find it Stopped: one Start, and both commands run in that activation.
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    for node in [&c.n1, &c.n2] {
        node.behavior.lock().unwrap().start_delay_ms = 300;
    }
    let ((s1, e1), (s2, e2)) = tokio::join!(c.execute(id), c.execute(id));
    assert_eq!((s1, s2), (202, 202), "{e1} {e2}");
    assert_eq!((c.start_calls(), activations().await, exec_calls()), (2, 2, 3));
    let generations: Vec<i64> =
        sqlx::query_scalar("SELECT generation FROM executions WHERE id = ANY($1)")
            .bind([json_uuid(&e1["id"]), json_uuid(&e2["id"])])
            .fetch_all(&c.db)
            .await
            .unwrap();
    assert_eq!(generations, [2, 2]);

    // An Execute that arrives while it is Starting waits for that Start.
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    let start = tokio::spawn({
        let (http, url) = (c.http.clone(), c.url(&format!("/v1/sandboxes/{id}/start")));
        async move { http.post(url).send().await.unwrap().status().as_u16() }
    });
    wait_for("the Start to begin", || async { c.get_sandbox(id).await["state"] == "Starting" }).await;
    assert_eq!(c.execute(id).await.0, 202);
    assert_eq!(start.await.unwrap(), 200);
    assert_eq!((c.start_calls(), activations().await), (3, 3));
    for node in [&c.n1, &c.n2] {
        node.behavior.lock().unwrap().start_delay_ms = 0;
    }

    // No server has room: Start's refusal is the answer, and nothing starts.
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    for node in ["node-1", "node-2"] {
        c.heartbeat_custom(node, 100, vec![], vec![], vec![], BTreeMap::new(), 1, None, vec![]).await;
    }
    let (status, refused) = c.execute(id).await;
    assert_eq!(status, 507, "{refused}");
    assert!(refused["error"].as_str().unwrap().contains("insufficient_disk_capacity"), "{refused}");
    let (status, refused) = send(
        org.post(c.url(&format!("/v1/sandboxes/{id}/executions")))
            .json(&serde_json::json!({"argv": ["/bin/true"]})),
    )
    .await;
    assert_eq!((status, refused["error"].as_str()), (507, Some("the cluster is out of capacity")));
    assert_eq!(c.get_sandbox(id).await["state"], "Stopped");
    assert_eq!((c.start_calls(), activations().await, exec_calls()), (3, 3, 4));
    for node in ["node-1", "node-2"] {
        c.heartbeat(node, vec![], vec![]).await;
    }

    // A Lost Sandbox whose VM is gone while its disk is intact on its server is woken: it
    // loses nothing by starting there.
    assert_eq!(c.execute(id).await.0, 202);
    let owner = c.get_sandbox(id).await["node_id"].as_str().unwrap().to_owned();
    c.heartbeat(&owner, vec![], vec![]).await;
    c.heartbeat(&owner, vec![], vec![]).await;
    let lost = c.get_sandbox(id).await;
    assert_eq!((lost["state"].as_str(), lost["recovery_state"].as_str()), (Some("Lost"), Some("local_disk_intact")));
    let starts = c.start_calls();
    assert_eq!(c.execute(id).await.0, 202);
    assert_eq!((c.get_sandbox(id).await["node_id"].as_str(), c.start_calls()), (Some(owner.as_str()), starts + 1));
    // One whose server is gone is not woken: rolling it back is a Start's decision.
    c.time_out(&owner).await;
    assert_eq!(c.http.post(c.url(&format!("/v1/nodes/{owner}/fence-confirm"))).send().await.unwrap().status(), 200);
    assert_eq!(c.get_sandbox(id).await["state"], "Lost");
    let starts = c.start_calls();
    let (status, refused) = c.execute(id).await;
    assert_eq!(status, 409, "{refused}");
    assert!(refused["error"].as_str().unwrap().contains("call Start"), "{refused}");
    assert_eq!((c.get_sandbox(id).await["state"].as_str(), c.start_calls()), (Some("Lost"), starts));
}

#[tokio::test]
async fn executes_waiting_for_a_start_that_fails_are_refused_and_start_nothing_more() {
    let c = TestCluster::start(0, 0).await;
    let org = c.org_key_in_bootstrap_organization().await;
    let (_, sbx) = c.create_sandbox(serde_json::json!({"name": "f", "size": "small"})).await;
    let id = json_uuid(&sbx["id"]);
    let activations = || c.count("SELECT count(*) FROM activations");
    // Every Start reaches the node, takes a while and is rejected there.
    for node in [&c.n1, &c.n2] {
        let mut b = node.behavior.lock().unwrap();
        b.start_delay_ms = 400;
        b.start_fail = true;
    }
    let failing_start = || {
        let (http, url) = (c.http.clone(), c.url(&format!("/v1/sandboxes/{id}/start")));
        tokio::spawn(async move { http.post(url).send().await.unwrap().status().as_u16() })
    };
    let starting = || async {
        wait_for("the Start to begin", || async { c.get_sandbox(id).await["state"] == "Starting" }).await;
    };
    let waited_refusal = |(status, body): &(u16, serde_json::Value)| {
        *status == 409 && body["error"].as_str().is_some_and(|e| e.contains("the Start this Execute waited for did not succeed"))
    };

    // One Execute waits for a Start that the node rejects: it is told so and starts nothing.
    let start = failing_start();
    starting().await;
    let refused = c.execute(id).await;
    assert!(waited_refusal(&refused), "{refused:?}");
    assert!(refused.1["host_detail"].as_str().unwrap().contains("start_rejected"), "{refused:?}");
    assert_eq!(start.await.unwrap(), 502);
    assert_eq!(c.get_sandbox(id).await["state"], "Stopped");
    assert_eq!((c.start_calls(), activations().await), (1, 1));

    // Several wait, one of them with an organization key: all refused, still one attempt.
    let start = failing_start();
    starting().await;
    let org_execute = send(
        org.post(c.url(&format!("/v1/sandboxes/{id}/executions")))
            .json(&serde_json::json!({"argv": ["/bin/true"]})),
    );
    let (w1, w2, w3, by_org) = tokio::join!(c.execute(id), c.execute(id), c.execute(id), org_execute);
    for waiter in [&w1, &w2, &w3, &by_org] {
        assert!(waited_refusal(waiter), "{waiter:?}");
    }
    assert!(by_org.1.get("host_detail").is_none(), "{by_org:?}");
    assert_eq!(start.await.unwrap(), 502);
    assert_eq!(c.get_sandbox(id).await["state"], "Stopped");
    assert_eq!((c.start_calls(), activations().await), (2, 2));

    // Executes that arrive together on a Stopped Sandbox: one makes the attempt and gets the
    // node's failure, the others get the refusal for having waited, not a stale state error.
    let (e1, e2, e3) = tokio::join!(c.execute(id), c.execute(id), c.execute(id));
    let together = [e1, e2, e3];
    assert_eq!(together.iter().filter(|(status, _)| *status == 502).count(), 1, "{together:?}");
    assert_eq!(together.iter().filter(|e| waited_refusal(e)).count(), 2, "{together:?}");
    assert_eq!(c.get_sandbox(id).await["state"], "Stopped");
    assert_eq!((c.start_calls(), activations().await), (3, 3));
    assert_eq!(c.n1.exec_calls.load(Ordering::SeqCst) + c.n2.exec_calls.load(Ordering::SeqCst), 0);

    // The node is well again: a fresh Execute wakes the Sandbox.
    for node in [&c.n1, &c.n2] {
        node.behavior.lock().unwrap().start_fail = false;
    }
    assert_eq!(c.execute(id).await.0, 202);
    assert_eq!(c.get_sandbox(id).await["state"], "Running");
    assert_eq!((c.start_calls(), activations().await), (4, 4));
}

impl TestCluster {
    /// A Sandbox that ran on `node` and was stopped while storage was down: Stopped, its Final
    /// upload failed, its newest data only on that node. The generation its disk carries.
    async fn stopped_with_failed_final_upload(&self, name: &str, node: &str) -> (Uuid, i64) {
        let id = self.running_sandbox(name, node).await;
        let generation = self.stop_with_failed_final_upload(id).await;
        (id, generation)
    }

    async fn stop_with_failed_final_upload(&self, id: Uuid) -> i64 {
        let stub = if self.get_sandbox(id).await["node_id"] == "node-1" { &self.n1 } else { &self.n2 };
        stub.behavior.lock().unwrap().stop_final_uploaded = false;
        let (status, stopped) = self.stop_sandbox(id).await;
        stub.behavior.lock().unwrap().stop_final_uploaded = true;
        assert_eq!((status, &stopped["final_uploaded"]), (200, &serde_json::json!(false)), "{stopped}");
        let sbx = self.get_sandbox(id).await;
        assert_eq!(
            (sbx["state"].as_str(), sbx["save_status"].as_str(), &sbx["local_ahead_of_s3"]),
            (Some("Stopped"), Some("failed"), &serde_json::json!(true)),
            "{sbx}"
        );
        sbx["authoritative_generation"].as_i64().unwrap()
    }

    fn stopped_save_reqs(&self) -> Vec<(Instant, NodeSnapshotReq)> {
        self.n1.stopped_save_reqs.lock().unwrap().clone()
    }

    /// Starts a retry that is uploading on node-1 when this returns.
    async fn inflight_stopped_save_retry(&self, id: Uuid) -> tokio::task::JoinHandle<&'static str> {
        let st = self.control.clone();
        let asked = self.stopped_save_reqs().len();
        let retry = tokio::spawn(async move { retry_stopped_save(&st, id).await });
        wait_for("the retry to reach the node", || async {
            self.stopped_save_reqs().len() == asked + 1
                && self.n1.stopped_saves_active.load(Ordering::SeqCst) == 1
        })
        .await;
        retry
    }

    /// Whether Control committed the save the node was last asked for.
    async fn last_stopped_save_committed(&self) -> bool {
        let (_, req) = self.stopped_save_reqs().pop().expect("a save of a stopped disk reached node-1");
        self.count(&format!(
            "SELECT count(*) FROM restore_points WHERE id = '{}'",
            req.target_restore_point_id
        ))
        .await
            == 1
    }
}

/// A Sandbox whose VM ended without a Stop (its server rebooted, or the VM crashed) holds its
/// newest data on that one server. It is saved like a stopped disk whose Final upload failed,
/// without booting it, and then is `Stopped`: saved off the server, startable anywhere, and
/// still saying that its VM was lost.
#[tokio::test]
async fn a_lost_sandbox_whose_disk_is_intact_is_saved_in_the_background_and_becomes_stopped() {
    let cluster = TestCluster::start_save_retry(Duration::from_secs(3600), false).await;
    let c = &cluster;
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    c.n1.behavior.lock().unwrap().stopped_save_hold = Some(hold.clone());
    let lose_vm_on = |node: &'static str, id: Uuid| async move {
        // Two heartbeats without the VM.
        c.heartbeat(node, vec![], vec![]).await;
        c.heartbeat(node, vec![], vec![]).await;
        let lost = c.get_sandbox(id).await;
        assert_eq!(
            (lost["state"].as_str(), lost["recovery_state"].as_str(), &lost["local_ahead_of_s3"]),
            (Some("Lost"), Some("local_disk_intact"), &serde_json::json!(true)),
            "{lost}"
        );
    };
    let lose_vm = |id: Uuid| lose_vm_on("node-1", id);

    let id = c.running_sandbox("crashed", "node-1").await;
    let generation = c.get_sandbox(id).await["authoritative_generation"].as_i64().unwrap();
    // Retries of an older disk were failing and waiting: the lost disk is a new one, saved at once.
    sqlx::query("UPDATE sandboxes SET save_retry_attempts = 5, save_retry_next_at = now() + interval '1 hour' WHERE id = $1")
        .bind(id)
        .execute(&c.db)
        .await
        .unwrap();
    lose_vm(id).await;
    assert_eq!(due_save_retries(&c.control).await.unwrap(), [(id, "node-1".to_owned())]);
    hold.add_permits(1);
    assert_eq!(retry_stopped_save(&c.control, id).await, "saved");
    {
        // The retry's check went through the background handle.
        let prefix: String = sqlx::query_scalar(
            "SELECT s3_prefix FROM packs WHERE committed_at IS NOT NULL ORDER BY committed_at DESC LIMIT 1",
        )
        .fetch_one(&c.db)
        .await
        .unwrap();
        let prefix = format!("{}/", prefix.trim_end_matches('/'));
        assert!(c.background.asked("list", &prefix) && !c.foreground.asked("list", &prefix), "{prefix}");
    }
    assert_eq!(c.stopped_save_reqs().pop().unwrap().1.generation, generation, "the disk the VM ran on");
    assert!(c.last_stopped_save_committed().await);
    let saved = c.get_sandbox(id).await;
    assert_eq!(
        (saved["state"].as_str(), saved["save_status"].as_str(), &saved["local_ahead_of_s3"], &saved["recovery_state"], saved["stop_reason"].as_str()),
        (Some("Stopped"), Some("current"), &serde_json::json!(false), &serde_json::Value::Null, Some("vm_lost")),
        "{saved}"
    );
    assert!(due_save_retries(&c.control).await.unwrap().is_empty());
    c.assert_no_open_saves().await;
    // One whose disk equals its restore point (nothing written since its last save) is settled
    // the same way, on that restore point.
    let unchanged = c.running_sandbox("unchanged", "node-1").await;
    assert_eq!(c.stop_sandbox(unchanged).await.0, 200);
    let saved_before = json_uuid(&c.get_sandbox(unchanged).await["restore_point"]["id"]);
    assert_eq!(c.start_sandbox(unchanged, Some("node-1")).await.0, 200);
    lose_vm(unchanged).await;
    c.n1.behavior.lock().unwrap().stopped_disk_unchanged = true;
    hold.add_permits(1);
    assert_eq!(retry_stopped_save(&c.control, unchanged).await, "saved");
    c.n1.behavior.lock().unwrap().stopped_disk_unchanged = false;
    let settled = c.get_sandbox(unchanged).await;
    assert_eq!(
        (settled["state"].as_str(), settled["save_status"].as_str(), &settled["local_ahead_of_s3"], settled["stop_reason"].as_str()),
        (Some("Stopped"), Some("current"), &serde_json::json!(false), Some("vm_lost")),
        "{settled}"
    );
    assert_eq!(json_uuid(&settled["restore_point"]["id"]), saved_before);
    assert_eq!(c.start_sandbox(unchanged, Some("node-2")).await.0, 200);
    // The first one starts on another server from its save, without `recover`.
    assert_eq!(c.start_sandbox(id, Some("node-2")).await.0, 200);
    assert_eq!(c.get_sandbox(id).await["node_id"], "node-2");

    // A save that fails says so, and is tried again later.
    let failing = c.running_sandbox("failing", "node-1").await;
    lose_vm(failing).await;
    c.n1.behavior.lock().unwrap().snapshot_storage_down = true;
    hold.add_permits(1);
    assert_eq!(retry_stopped_save(&c.control, failing).await, "failed");
    let behind = c.get_sandbox(failing).await;
    assert_eq!((behind["state"].as_str(), behind["save_status"].as_str(), &behind["save_retry"]["attempts"]), (Some("Lost"), Some("failed"), &serde_json::json!(1)), "{behind}");
    assert!(due_save_retries(&c.control).await.unwrap().is_empty(), "the next attempt waits");
    let attention = c.cluster_status().await["saves"]["attention"].clone();
    let listed = attention.as_array().unwrap().iter().find(|s| s["sandbox_id"] == failing.to_string()).cloned().unwrap();
    assert!(listed["error"].as_str().is_some_and(|e| !e.is_empty()), "the cluster status says why: {listed}");
    c.n1.behavior.lock().unwrap().snapshot_storage_down = false;

    // With an activation still open the disk is not at rest: nothing is asked of the node.
    sqlx::query("UPDATE sandboxes SET save_retry_next_at = NULL WHERE id = $1").bind(failing).execute(&c.db).await.unwrap();
    sqlx::query("UPDATE activations SET ended_at = NULL WHERE sandbox_id = $1").bind(failing).execute(&c.db).await.unwrap();
    assert!(due_save_retries(&c.control).await.unwrap().is_empty());
    let asked = c.stopped_save_reqs().len();
    assert_eq!(retry_stopped_save(&c.control, failing).await, "failed");
    assert_eq!(c.stopped_save_reqs().len(), asked);
    sqlx::query("UPDATE activations SET ended_at = now() WHERE sandbox_id = $1").bind(failing).execute(&c.db).await.unwrap();

    // Woken while its disk is being saved: the save is not committed, and the Start is
    // untouched by it. The node uploads anyway; Control's commit is what stands in between.
    c.n1.behavior.lock().unwrap().stopped_save_despite_moved_disk = true;
    let woken = c.running_sandbox("woken", "node-1").await;
    lose_vm(woken).await;
    let retry = c.inflight_stopped_save_retry(woken).await;
    assert_eq!(c.start_sandbox(woken, None).await.0, 200);
    hold.add_permits(1);
    assert_eq!(retry.await.unwrap(), "failed");
    assert!(!c.last_stopped_save_committed().await);
    let running = c.get_sandbox(woken).await;
    assert_eq!((running["state"].as_str(), running["node_id"].as_str()), (Some("Running"), Some("node-1")), "{running}");
    c.assert_no_open_saves().await;

    // A Stop the node could not confirm, whose VM is then gone: the disk is saved the same
    // way, and the Sandbox says it was stopped, not lost.
    c.n1.behavior.lock().unwrap().stopped_save_despite_moved_disk = false;
    let unconfirmed = c.running_sandbox("unconfirmed", "node-1").await;
    c.n1.behavior.lock().unwrap().stop_http_500 = true;
    assert_eq!(c.stop_sandbox(unconfirmed).await.0, 502);
    c.n1.behavior.lock().unwrap().stop_http_500 = false;
    lose_vm(unconfirmed).await;
    hold.add_permits(1);
    assert_eq!(retry_stopped_save(&c.control, unconfirmed).await, "saved");
    let stopped = c.get_sandbox(unconfirmed).await;
    assert_eq!((stopped["state"].as_str(), stopped["stop_reason"].as_str()), (Some("Stopped"), Some("stopped")), "{stopped}");
    // The same for the Stop of a server's shutdown: its reason stays too.
    let shut = c.running_sandbox("unconfirmed-shutdown", "node-1").await;
    let run = c.get_sandbox(shut).await;
    let (epoch, generation) = (run["authoritative_epoch"].as_i64().unwrap(), run["authoritative_generation"].as_i64().unwrap());
    c.n1.behavior.lock().unwrap().stop_http_500 = true;
    let cause = ortam_control::sandboxes::StopCause::ServerShutdown { epoch, generation };
    assert!(ortam_control::sandboxes::stop_sandbox_core(&c.control, shut, cause).await.is_err());
    c.n1.behavior.lock().unwrap().stop_http_500 = false;
    lose_vm(shut).await;
    hold.add_permits(1);
    assert_eq!(retry_stopped_save(&c.control, shut).await, "saved");
    let stopped = c.get_sandbox(shut).await;
    assert_eq!((stopped["state"].as_str(), stopped["stop_reason"].as_str()), (Some("Stopped"), Some("server_shutdown")), "{stopped}");
    // A Stop the node began on its own (nobody asked), whose VM is then gone: its VM was lost,
    // whatever an earlier run's Stop said.
    assert_eq!(c.start_sandbox(unconfirmed, Some("node-1")).await.0, 200);
    let generation = c.get_sandbox(unconfirmed).await["authoritative_generation"].as_i64().unwrap();
    c.heartbeat("node-1", vec![act_report(unconfirmed, generation, "Stopping", None)], vec![]).await;
    assert_eq!(c.get_sandbox(unconfirmed).await["state"], "Stopping");
    lose_vm(unconfirmed).await;
    hold.add_permits(1);
    assert_eq!(retry_stopped_save(&c.control, unconfirmed).await, "saved");
    let lost = c.get_sandbox(unconfirmed).await;
    assert_eq!((lost["state"].as_str(), lost["stop_reason"].as_str()), (Some("Stopped"), Some("vm_lost")), "{lost}");
    c.n1.behavior.lock().unwrap().stopped_save_despite_moved_disk = true;

    // Its server is fence-confirmed while the disk is being saved, once with changes and once
    // without (on another server): the Sandbox stays Lost and is rolled back only when someone
    // asks.
    let hold2 = Arc::new(tokio::sync::Semaphore::new(0));
    {
        let mut b = c.n2.behavior.lock().unwrap();
        b.stopped_save_hold = Some(hold2.clone());
        b.stopped_save_despite_moved_disk = true;
        b.stopped_disk_unchanged = true;
    }
    let fenced = [("node-1", c.running_sandbox("fenced", "node-1").await), ("node-2", c.running_sandbox("fenced-unchanged", "node-2").await)];
    let mut retries = Vec::new();
    for (node, id) in fenced {
        lose_vm_on(node, id).await;
        let st = c.control.clone();
        retries.push(tokio::spawn(async move { retry_stopped_save(&st, id).await }));
        let stub = if node == "node-1" { &c.n1 } else { &c.n2 };
        wait_for("the save to reach the node", || async { stub.stopped_saves_active.load(Ordering::SeqCst) == 1 }).await;
    }
    let restore_points = c.count("SELECT count(*) FROM restore_points").await;
    for node in ["node-1", "node-2"] {
        c.time_out(node).await;
        assert_eq!(c.http.post(c.url(&format!("/v1/nodes/{node}/fence-confirm"))).send().await.unwrap().status(), 200);
    }
    hold.add_permits(1);
    hold2.add_permits(1);
    for ((_, id), retry) in fenced.into_iter().zip(retries) {
        assert_eq!(retry.await.unwrap(), "failed");
        let lost = c.get_sandbox(id).await;
        assert_eq!((lost["state"].as_str(), lost["recovery_state"].as_str()), (Some("Lost"), Some("rollback_to_restore_point")), "{lost}");
    }
    assert_eq!(c.count("SELECT count(*) FROM restore_points").await, restore_points);
    c.assert_no_open_saves().await;
}

/// A server revoked while it uploads a lost VM's disk is not trusted with it: the save counts
/// for nothing, also though revoking leaves the Lost Sandbox as it was.
#[tokio::test]
async fn a_disk_save_from_a_server_revoked_meanwhile_is_not_committed() {
    let c = TestCluster::start_save_retry(Duration::from_secs(3600), false).await;
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    {
        let mut b = c.n1.behavior.lock().unwrap();
        b.stopped_save_hold = Some(hold.clone());
        b.stopped_save_despite_moved_disk = true;
    }
    let id = c.running_sandbox("revoked", "node-1").await;
    c.heartbeat("node-1", vec![], vec![]).await;
    c.heartbeat("node-1", vec![], vec![]).await;
    let retry = c.inflight_stopped_save_retry(id).await;
    ortam_control::cluster_ca::revoke_node(&c.db, "node-1").await.unwrap();
    hold.add_permits(1);
    assert_eq!(retry.await.unwrap(), "failed");
    assert!(!c.last_stopped_save_committed().await);
    let lost = c.get_sandbox(id).await;
    assert_eq!((lost["state"].as_str(), lost["recovery_state"].as_str()), (Some("Lost"), Some("local_disk_intact")), "{lost}");
    assert_eq!(c.count(&format!("SELECT save_retry_attempts::bigint FROM sandboxes WHERE id = '{id}'")).await, 0, "no retry recorded for it: {lost}");
    assert!(lost["save_retry"].is_null(), "no retry shown for a revoked server: {lost}");
    c.assert_no_open_saves().await;
}

#[tokio::test]
async fn a_failed_final_upload_is_retried_with_backoff_until_the_stopped_disk_is_saved() {
    let base = Duration::from_millis(200);
    let c = TestCluster::start_save_retry(base, true).await;
    let org = c.org_key_in_bootstrap_organization().await;
    c.n1.behavior.lock().unwrap().snapshot_storage_down = true;
    let (id, dirty_gen) = c.stopped_with_failed_final_upload("r", "node-1").await;
    let stopped = c.get_sandbox(id).await;
    assert!(stopped["restore_point"].is_null(), "{stopped}");
    assert_eq!(stopped["save_retry"]["attempts"], 0, "{stopped}");
    assert_eq!(stopped["save_retry"]["host_detail"], "simulated S3 outage");
    assert!(json_time(&stopped["save_retry"]["next_attempt_at"]) > Utc::now());

    // Storage stays down: every retry fails, is shown with its error, and the next one is twice
    // as far away as the last.
    wait_for("three failed retries", || async { c.get_sandbox(id).await["save_retry"]["attempts"] == 3 }).await;
    let failing = c.get_sandbox(id).await;
    assert_eq!((failing["state"].as_str(), failing["save_status"].as_str()), (Some("Stopped"), Some("failed")));
    assert!(failing["save_retry"]["host_detail"].as_str().unwrap().contains("node snapshot failed"), "{failing}");
    let asked: Vec<Instant> = c.stopped_save_reqs().iter().map(|(at, _)| *at).collect();
    assert_eq!(asked.len(), 3);
    for (attempt, pair) in asked.windows(2).enumerate() {
        let (gap, wait) = (pair[1] - pair[0], base * 2u32.pow(attempt as u32 + 1));
        assert!(gap >= wait, "retry {} came {gap:?} after the one before, sooner than {wait:?}", attempt + 2);
    }
    assert!(c.stopped_save_reqs().iter().all(|(_, req)| req.generation == dirty_gen && !req.autosave));
    // An organization key sees that retries are running, not the server's error.
    let (_, seen) = send(org.get(c.url(&format!("/v1/sandboxes/{id}")))).await;
    assert_eq!(seen["save_retry"]["attempts"], 3, "{seen}");
    assert!(seen["save_retry"].get("host_detail").is_none(), "{seen}");

    // Storage is back: the next retry saves the disk, without any request from outside.
    c.n1.behavior.lock().unwrap().snapshot_storage_down = false;
    wait_for("the stopped disk to be saved", || async { c.get_sandbox(id).await["save_status"] == "current" }).await;
    let saved = c.get_sandbox(id).await;
    assert_eq!((saved["state"].as_str(), &saved["local_ahead_of_s3"]), (Some("Stopped"), &serde_json::json!(false)), "{saved}");
    assert!(saved["save_retry"].is_null(), "{saved}");
    assert!(c.last_stopped_save_committed().await);
    let restore_point = json_uuid(&saved["restore_point"]["id"]);
    assert_eq!(restore_point, c.stopped_save_reqs().pop().unwrap().1.target_restore_point_id);
    c.assert_no_open_saves().await;
    assert_eq!(c.start_calls(), 1, "a retry starts nothing");

    // Nothing more is asked of the node, and the saved disk now starts on any server.
    let asked = c.stopped_save_reqs().len();
    tokio::time::sleep(base * 3).await;
    assert_eq!(c.stopped_save_reqs().len(), asked);
    assert_eq!(c.start_sandbox(id, Some("node-2")).await.0, 200);
    let start = c.n2.last_start_req.lock().unwrap().clone().unwrap();
    assert_eq!((start.restore_point_id, start.must_use_local_cache), (Some(restore_point), false));
}

#[tokio::test]
async fn a_start_or_delete_during_a_final_upload_retry_wins() {
    let c = TestCluster::start_save_retry(Duration::from_millis(100), true).await;
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    c.n1.behavior.lock().unwrap().stopped_save_hold = Some(hold.clone());
    let uploading = || async {
        wait_for("a retry to be uploading", || async { c.n1.stopped_saves_active.load(Ordering::SeqCst) == 1 }).await;
    };
    let upload_over = || async {
        hold.add_permits(1);
        wait_for("the retry to end", || async { c.n1.stopped_saves_active.load(Ordering::SeqCst) == 0 }).await;
    };

    // Start while the retry uploads: it starts at once, from the local disk that holds the
    // newest data, and the retry's upload is thrown away.
    let (id, dirty_gen) = c.stopped_with_failed_final_upload("s", "node-1").await;
    uploading().await;
    assert_eq!(c.start_sandbox(id, None).await.0, 200);
    let start = c.n1.last_start_req.lock().unwrap().clone().unwrap();
    assert_eq!((start.must_use_local_cache, start.expected_cache_generation), (true, Some(dirty_gen)));
    upload_over().await;
    let running = c.get_sandbox(id).await;
    assert_eq!((running["state"].as_str(), running["node_id"].as_str()), (Some("Running"), Some("node-1")), "{running}");
    assert!(running["restore_point"].is_null() && running["save_retry"].is_null(), "{running}");
    assert!(!c.last_stopped_save_committed().await);
    c.assert_no_open_saves().await;

    // Delete while a retry uploads: deleted at once, and the upload is thrown away.
    c.stop_with_failed_final_upload(id).await;
    uploading().await;
    let (status, deleted) = send(c.http.delete(c.url(&format!("/v1/sandboxes/{id}")))).await;
    assert_eq!((status, deleted["state"].as_str()), (200, Some("Deleted")), "{deleted}");
    upload_over().await;
    assert_eq!(c.get_sandbox(id).await["state"], "Deleted");
    assert!(!c.last_stopped_save_committed().await);
    assert_eq!(c.count("SELECT count(*) FROM restore_points").await, 0);
    c.assert_no_open_saves().await;
}

#[tokio::test]
async fn a_stale_final_upload_retry_is_rejected_at_commit() {
    let c = TestCluster::start_save_retry(Duration::from_secs(3600), false).await;
    // The stale node finishes its upload and answers normally in every case below, so only
    // Control's commit stands between the upload and the Sandbox.
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    {
        let mut b = c.n1.behavior.lock().unwrap();
        b.stopped_save_hold = Some(hold.clone());
        b.stopped_save_despite_moved_disk = true;
    }
    let inflight_retry = |id: Uuid| c.inflight_stopped_save_retry(id);

    // Stale generation: during the upload the Sandbox starts and stops again, its Final upload
    // failing again. It is Stopped and ahead as before, but its disk is a newer one.
    let (id, _) = c.stopped_with_failed_final_upload("g", "node-1").await;
    // Its first retry is an hour away. One whose Stop failed while retries were off has none
    // planned and is due at once.
    assert!(due_save_retries(&c.control).await.unwrap().is_empty());
    sqlx::query("UPDATE sandboxes SET save_retry_next_at = NULL WHERE id = $1")
        .bind(id)
        .execute(&c.db)
        .await
        .unwrap();
    assert_eq!(due_save_retries(&c.control).await.unwrap(), [(id, "node-1".to_owned())]);
    let retry = inflight_retry(id).await;
    assert_eq!(c.start_sandbox(id, None).await.0, 200);
    let newer_gen = c.stop_with_failed_final_upload(id).await;
    hold.add_permits(1);
    assert_eq!(retry.await.unwrap(), "failed");
    assert!(!c.last_stopped_save_committed().await, "a retry for an older disk was committed");
    let sbx = c.get_sandbox(id).await;
    // The newer disk's own retries are untouched by the old one's failure.
    assert_eq!((&sbx["save_retry"]["attempts"], &sbx["save_retry"]["host_detail"]), (&serde_json::json!(0), &serde_json::json!("simulated S3 outage")), "{sbx}");
    assert_eq!((sbx["save_status"].as_str(), &sbx["local_ahead_of_s3"]), (Some("failed"), &serde_json::json!(true)), "{sbx}");
    assert!(sbx["restore_point"].is_null(), "{sbx}");
    c.assert_no_open_saves().await;

    // A retry for the disk as it is now commits.
    hold.add_permits(1);
    assert_eq!(retry_stopped_save(&c.control, id).await, "saved");
    assert_eq!(c.stopped_save_reqs().pop().unwrap().1.generation, newer_gen);
    assert!(c.last_stopped_save_committed().await);
    let saved = c.get_sandbox(id).await;
    assert_eq!((saved["save_status"].as_str(), &saved["local_ahead_of_s3"]), (Some("current"), &serde_json::json!(false)), "{saved}");
    let restore_point = json_uuid(&saved["restore_point"]["id"]);
    // Nothing is left to retry: asking again is refused before any node call.
    let asked = c.stopped_save_reqs().len();
    assert_eq!(retry_stopped_save(&c.control, id).await, "failed");
    assert_eq!(c.stopped_save_reqs().len(), asked);

    // A stopped disk that equals its restore point is settled without a new one.
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    c.stop_with_failed_final_upload(id).await;
    c.n1.behavior.lock().unwrap().stopped_disk_unchanged = true;
    hold.add_permits(1);
    assert_eq!(retry_stopped_save(&c.control, id).await, "saved");
    let settled = c.get_sandbox(id).await;
    assert_eq!((settled["save_status"].as_str(), &settled["local_ahead_of_s3"]), (Some("current"), &serde_json::json!(false)), "{settled}");
    assert_eq!(json_uuid(&settled["restore_point"]["id"]), restore_point);
    // But not when that answer is about an older disk: this one ran again meanwhile.
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    c.stop_with_failed_final_upload(id).await;
    let retry = inflight_retry(id).await;
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    c.stop_with_failed_final_upload(id).await;
    hold.add_permits(1);
    assert_eq!(retry.await.unwrap(), "failed");
    let ahead = c.get_sandbox(id).await;
    assert_eq!((ahead["save_status"].as_str(), &ahead["local_ahead_of_s3"]), (Some("failed"), &serde_json::json!(true)), "{ahead}");
    c.n1.behavior.lock().unwrap().stopped_disk_unchanged = false;
    assert_eq!(c.count("SELECT count(*) FROM restore_points").await, 1);
    c.assert_no_open_saves().await;

    // Two retries for the same disk, as a restarted Control could ask for: one of them commits.
    let first = inflight_retry(id).await;
    let st = c.control.clone();
    let second = tokio::spawn(async move { retry_stopped_save(&st, id).await });
    wait_for("both retries to be uploading", || async {
        c.n1.stopped_saves_active.load(Ordering::SeqCst) == 2
    })
    .await;
    hold.add_permits(2);
    let mut outcomes = [first.await.unwrap(), second.await.unwrap()];
    outcomes.sort();
    assert_eq!(outcomes, ["failed", "saved"]);
    assert_eq!(c.count("SELECT count(*) FROM restore_points").await, 2);
    let restore_point = json_uuid(&c.get_sandbox(id).await["restore_point"]["id"]);
    c.assert_no_open_saves().await;

    // Deleted during the upload.
    let (deleted, _) = c.stopped_with_failed_final_upload("d", "node-1").await;
    let retry = inflight_retry(deleted).await;
    assert_eq!(send(c.http.delete(c.url(&format!("/v1/sandboxes/{deleted}")))).await.0, 200);
    hold.add_permits(1);
    assert_eq!(retry.await.unwrap(), "failed");
    assert!(!c.last_stopped_save_committed().await, "a retry for a Deleted Sandbox was committed");
    assert_eq!(c.get_sandbox(deleted).await["state"], "Deleted");

    // Stale epoch with nothing else changed: after a database restore a Sandbox can come to be
    // Stopped again on the generation number it had before, in the newer epoch.
    let (restored, _) = c.stopped_with_failed_final_upload("e", "node-1").await;
    let retry = inflight_retry(restored).await;
    sqlx::query("UPDATE sandboxes SET authoritative_epoch = authoritative_epoch + 1 WHERE id = $1")
        .bind(restored)
        .execute(&c.db)
        .await
        .unwrap();
    hold.add_permits(1);
    assert_eq!(retry.await.unwrap(), "failed");
    assert!(!c.last_stopped_save_committed().await, "a retry from an older epoch was committed");
    assert!(c.get_sandbox(restored).await["restore_point"].is_null());

    // The database is marked restored during the upload.
    c.settle_disks("node-1").await;
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    c.stop_with_failed_final_upload(id).await;
    let retry = inflight_retry(id).await;
    let old_epoch = c.stopped_save_reqs().pop().unwrap().1.cluster_epoch;
    assert!(c.mark_restored().await.cluster_epoch > old_epoch);
    hold.add_permits(1);
    assert_eq!(retry.await.unwrap(), "failed");
    assert!(!c.last_stopped_save_committed().await, "a retry from before a restore was committed");
    let lost = c.get_sandbox(id).await;
    assert_eq!((lost["state"].as_str(), json_uuid(&lost["restore_point"]["id"])), (Some("Lost"), restore_point), "{lost}");
    assert_eq!(c.count("SELECT count(*) FROM restore_points").await, 2);
    c.assert_no_open_saves().await;
}

#[tokio::test]
async fn final_upload_retries_are_bounded_per_node() {
    let c = TestCluster::start_save_retry(Duration::from_millis(100), true).await;
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    for node in [&c.n1, &c.n2] {
        node.behavior.lock().unwrap().stopped_save_hold = Some(hold.clone());
    }
    let mut ids = Vec::new();
    for (name, node) in [("a", "node-1"), ("b", "node-1"), ("c", "node-1"), ("d", "node-2")] {
        ids.push(c.stopped_with_failed_final_upload(name, node).await.0);
    }
    let active = |node: &StubNodeState| node.stopped_saves_active.load(Ordering::SeqCst);
    wait_for("both nodes to be uploading", || async { active(&c.n1) == 2 && active(&c.n2) == 1 }).await;
    // The third Sandbox on node-1 is due all this time and has to wait for a free place.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!((active(&c.n1), active(&c.n2)), (2, 1));
    hold.add_permits(16);
    wait_for("every stopped disk to be saved", || async {
        c.count("SELECT count(*) FROM sandboxes WHERE save_status = 'current' AND NOT local_ahead_of_s3").await == 4
    })
    .await;
    assert_eq!(c.n1.max_stopped_saves_active.load(Ordering::SeqCst), 2);
    assert_eq!(c.n1.stopped_save_reqs.lock().unwrap().len(), 3, "one save per Sandbox");
    assert_eq!(c.count("SELECT count(*) FROM restore_points").await, ids.len() as i64);
}

#[tokio::test]
async fn the_gc_loop_collects_by_itself_pauses_on_a_stale_backup_and_never_overlaps_a_manual_run() {
    let c = TestCluster::start(0, 0).await;
    // Three deleted Sandboxes leave three packs and three manifests nothing refers to.
    for name in ["a", "b", "c"] {
        let id = c.running_sandbox(name, "node-1").await;
        assert_eq!(c.stop_sandbox(id).await.0, 200);
        assert_eq!(send(c.http.delete(c.url(&format!("/v1/sandboxes/{id}")))).await.0, 200);
    }
    let live = || c.count("SELECT count(*) FROM packs WHERE committed_at IS NOT NULL AND gc_state = 'live'");
    let stored = || async { c.store.list_prefix("packs/").await.unwrap().len() };
    assert_eq!((live().await, stored().await), (3, 3));
    assert!(c.cluster_status().await["last_gc_run"].is_null());

    // The last backup report is too old: the loop runs, deletes nothing and says why.
    sqlx::query("UPDATE cluster_state SET last_backup_ok_at = now() - interval '3 days'")
        .execute(&c.db)
        .await
        .unwrap();
    let gc_loop = spawn_gc_loop(ControlState { gc_interval: Duration::from_millis(50), ..c.control.clone() }).unwrap();
    wait_for("a GC run by the loop", || async { c.cluster_status().await["last_gc_run"]["trigger"] == "interval" }).await;
    let paused = c.cluster_status().await["last_gc_run"].clone();
    assert_eq!((&paused["ok"], paused["paused_reason"].as_str()), (&serde_json::json!(true), Some("last_backup_too_old")), "{paused}");
    assert_eq!((&paused["deleted_packs"], &paused["deleted_manifests"]), (&serde_json::json!(0), &serde_json::json!(0)));
    assert!(json_time(&paused["finished_at"]) >= json_time(&paused["started_at"]));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!((live().await, stored().await), (3, 3));

    // A backup is reported: the loop deletes the packs, with no request to `/v1/gc/run`.
    c.fault_store.delete_delay_ms.store(40, Ordering::SeqCst);
    c.backup_job_runs().await;
    wait_for("the loop to start deleting", || async { c.fault_store.deletes_active.load(Ordering::SeqCst) == 1 }).await;
    // Manual runs asked for while the loop is deleting wait their turn.
    let manual = tokio::join!(c.run_gc(), c.run_gc(), c.run_gc());
    for run in [manual.0, manual.1, manual.2] {
        assert!(run["paused_reason"].is_null(), "{run}");
    }
    wait_for("everything unreferenced to be deleted", || async { live().await == 0 && stored().await == 0 }).await;
    assert_eq!(c.count("SELECT count(*) FROM packs WHERE gc_state = 'deleting'").await, 0);
    assert_eq!(c.store.list_prefix("manifests/").await.unwrap().len(), 0);
    assert_eq!(c.fault_store.max_deletes_active.load(Ordering::SeqCst), 1, "two GC runs deleted at the same time");
    let done = c.cluster_status().await["last_gc_run"].clone();
    assert_eq!((&done["ok"], &done["paused_reason"]), (&serde_json::json!(true), &serde_json::Value::Null), "{done}");
    gc_loop.abort();
}

/// A well-formed API key that was never issued.
fn unknown_api_key(n: u8) -> String {
    format!("ortam_{:016x}_{}", n, "A".repeat(43))
}

#[tokio::test]
async fn a_throttled_source_is_refused_for_wrong_credentials_only_and_valid_ones_still_work() {
    const WINDOW: Duration = Duration::from_secs(3);
    let c = TestCluster::start(0, 0).await;
    let mut st = c.control.clone();
    st.throttle = Arc::new(Throttle::new(3, WINDOW));
    // A pool that counts every connection it hands out: no query runs without one.
    let acquired = Arc::new(AtomicUsize::new(0));
    let (on_connect, on_reuse) = (acquired.clone(), acquired.clone());
    st.db = PgPoolOptions::new()
        .after_connect(move |_, _| {
            on_connect.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        })
        .before_acquire(move |_, _| {
            on_reuse.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(true) })
        })
        .connect_with((*c.db.connect_options()).clone())
        .await
        .unwrap();
    let acquired = || acquired.load(Ordering::SeqCst);

    // The same Control, reached from two network addresses.
    let (a, b) = ("203.0.113.1", "203.0.113.2");
    let public = |source: &'static str| {
        let app = build_router(st.clone());
        async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/v1/sandboxes", listener.local_addr().unwrap());
            tokio::spawn(ortam_pki::serve_seen_from(listener, None, PUBLIC_LIMITS, app, source.parse().unwrap()));
            url
        }
    };
    let (public_a, public_b) = (public(a).await, public(b).await);
    let (st_ref, control_tls) = (&st, &c.control_tls);
    let internal = |source: &'static str| async move {
        let app = build_internal_router(st_ref.clone(), st_ref.db.clone());
        serve_internal_app(st_ref, control_tls, INTERNAL_LIMITS, app, Some(source.parse().unwrap())).await
    };
    let (internal_a, internal_b) = (internal(a).await, internal(b).await);
    let with_key = |url: &str, key: &str| {
        let request = client_with_key(key).get(url);
        async move {
            let response = request.send().await.unwrap();
            (response.status().as_u16(), response.headers().get("retry-after").is_some())
        }
    };
    let good = c.bootstrap_key.clone();
    let join = |e: &Enroller| {
        let e = e.clone();
        async move {
            let token = ortam_pki::JoinToken::generate(e.ca_fingerprint()).encode();
            e.join(&token, &ortam_pki::generate_key().unwrap()).await.status().as_u16()
        }
    };

    // Requests without any key are refused and not counted: a missing key is not a wrong one.
    for _ in 0..5 {
        let keyless = reqwest::Client::new().get(&public_a).send().await.unwrap();
        assert_eq!(keyless.status(), 401);
    }
    // Three wrong keys from one address: each is refused as a wrong key. From then on every
    // request from the address that fails the key check gets `429`. A valid key still works:
    // Sandboxes on one server share an address, and one bad client must not lock the rest out.
    for n in 0..3 {
        assert_eq!(with_key(&public_a, &unknown_api_key(n)).await, (401, false));
    }
    let before = acquired();
    assert_eq!(with_key(&public_a, &unknown_api_key(9)).await, (429, true));
    // The refused request cost at most the one key lookup, and no body was read for it.
    assert!(acquired() - before <= 1, "a throttled wrong key did more than one lookup");
    let keyless = reqwest::Client::new().get(&public_a).send().await.unwrap();
    assert_eq!(keyless.status(), 429, "a throttled source without a key");
    assert_eq!(with_key(&public_a, &good).await, (200, false), "a valid key behind a throttled address");
    let throttled = "event=\"auth_throttled\" source=203.0.113.1 credential=\"api_key\" failures=3 window_secs=3";
    assert_eq!(logs().matches(throttled).count(), 1, "one line when the address becomes throttled");
    // Another address is not affected, and its own wrong keys are counted separately.
    assert_eq!(with_key(&public_b, &good).await, (200, false));
    assert_eq!(with_key(&public_b, &unknown_api_key(1)).await, (401, false));
    assert_eq!(with_key(&public_b, &good).await, (200, false));

    // After the window a wrong key is an ordinary refusal again.
    tokio::time::sleep(WINDOW + Duration::from_millis(100)).await;
    assert_eq!(with_key(&public_a, &unknown_api_key(9)).await, (401, false));

    // Join tokens: three refused ones (with the wrong key above still in the window, two more)
    // throttle the address on both listeners, again for refused credentials only.
    for _ in 0..2 {
        assert_eq!(join(&internal_a).await, 403);
    }
    assert_eq!(join(&internal_a).await, 429);
    assert_eq!(with_key(&public_a, &unknown_api_key(9)).await, (429, true));
    assert_eq!(with_key(&public_a, &good).await, (200, false));
    assert!(logs().contains("event=\"auth_throttled\" source=203.0.113.1 credential=\"join_token\""));
    assert_eq!(join(&internal_b).await, 403);
    // A valid join token from the throttled address enrolls its node.
    let token = cluster_ca::create_join_token(&c.db, "node-behind-nat", "127.0.0.1:1", SSH_ADDR).await.unwrap();
    assert_eq!(internal_a.join(&token, &ortam_pki::generate_key().unwrap()).await.status(), 200);
    // A throttled address does not stop an enrolled node behind it: its certificate is its
    // credential, and only refused keys and tokens are counted.
    let heartbeat = c.creds("node-1").http.post(format!("{}/internal/v1/nodes/heartbeat", internal_a.internal_url));
    assert_eq!(heartbeat.json(&empty_heartbeat(1, None)).send().await.unwrap().status(), 200);
}

#[tokio::test]
async fn internal_requests_have_database_connections_of_their_own() {
    let c = TestCluster::start(0, 0).await;
    // The two pools as `ortam-control` opens them, behind a `/v1` and an internal listener.
    let pool = |connections: u32| PgPoolOptions::new().max_connections(connections).connect_with((*c.db.connect_options()).clone());
    let (public_db, internal_db) = (pool(PUBLIC_DB_CONNECTIONS).await.unwrap(), pool(INTERNAL_DB_CONNECTIONS).await.unwrap());
    let st = ControlState { db: public_db.clone(), ..c.control.clone() };
    let internal =
        serve_internal_app(&st, &c.control_tls, INTERNAL_LIMITS, build_internal_router(st.clone(), internal_db), None).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let status_url = format!("http://{}/v1/cluster/status", listener.local_addr().unwrap());
    tokio::spawn(ortam_pki::serve(listener, None, PUBLIC_LIMITS, build_router(st)));
    let status = || c.http.get(&status_url).timeout(Duration::from_millis(500)).send();
    let heartbeat = || {
        c.creds("node-1")
            .http
            .post(format!("{}/internal/v1/nodes/heartbeat", internal.internal_url))
            .json(&empty_heartbeat(1, None))
            .timeout(Duration::from_secs(5))
            .send()
    };
    assert_eq!(status().await.unwrap().status(), 200);

    // `/v1` requests hold every connection of their pool: the next one waits.
    let mut held = Vec::new();
    for _ in 0..PUBLIC_DB_CONNECTIONS {
        held.push(public_db.acquire().await.unwrap());
    }
    assert!(status().await.is_err(), "/v1 answered with its pool empty");
    // A node's heartbeat is answered all the same.
    assert_eq!(heartbeat().await.unwrap().status(), 200);
    drop(held);
    assert_eq!(status().await.unwrap().status(), 200);
}

#[tokio::test]
async fn each_listener_has_its_own_connections_and_a_full_one_leaves_the_other_serving() {
    let c = TestCluster::start(0, 0).await;
    let st = c.control.clone();
    const SLOTS: usize = 4;
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_addr = public.local_addr().unwrap();
    let limits = Limits { connections: SLOTS, ..PUBLIC_LIMITS };
    tokio::spawn(ortam_pki::serve(public, None, limits, build_router(st.clone())));
    let limits = Limits { connections: SLOTS, ..INTERNAL_LIMITS };
    let internal = serve_internal_app(&st, &c.control_tls, limits, build_internal_router(st.clone(), st.db.clone()), None).await;
    let internal_addr = internal.internal_url.rsplit_once(':').map(|(_, port)| format!("127.0.0.1:{port}")).unwrap();

    let status = || {
        // A new connection for every request, as a client that just arrived.
        let client = reqwest::Client::builder().pool_max_idle_per_host(0).build().unwrap();
        let request = client.get(format!("http://{public_addr}/v1/cluster/status")).bearer_auth(&c.bootstrap_key);
        async move { request.send().await.map(|r| r.status().as_u16()) }
    };
    let heartbeat = || {
        let request = c.creds("node-1").http.post(format!("{}/internal/v1/nodes/heartbeat", internal.internal_url));
        async move { request.json(&empty_heartbeat(1, None)).send().await.map(|r| r.status().as_u16()) }
    };
    let fill = |addr: String| async move {
        let mut idle = Vec::new();
        for _ in 0..SLOTS {
            idle.push(tokio::net::TcpStream::connect(&addr).await.unwrap());
        }
        // Let the listener take them in.
        tokio::time::sleep(Duration::from_millis(200)).await;
        idle
    };
    assert_eq!(status().await.unwrap(), 200);
    assert_eq!(heartbeat().await.unwrap(), 200);

    // Idle clients hold every public connection: a new API client is turned away, and the
    // node's heartbeat is served as before.
    let idle = fill(public_addr.to_string()).await;
    assert!(status().await.is_err(), "the public listener must be full");
    assert_eq!(heartbeat().await.unwrap(), 200);
    drop(idle);
    wait_for("the public listener to serve again", || async { status().await.is_ok_and(|s| s == 200) }).await;

    // The other way round: clients that never start the TLS handshake hold every internal
    // connection. Heartbeats are turned away, and the API is served as before.
    let idle = fill(internal_addr).await;
    assert!(heartbeat().await.is_err(), "the internal listener must be full");
    assert_eq!(status().await.unwrap(), 200);
    drop(idle);
    wait_for("the internal listener to serve again", || async { heartbeat().await.is_ok_and(|s| s == 200) }).await;
}

/// Waits for a process that must refuse to start: its exit status and what it wrote to
/// standard error. A process that keeps running is killed and fails the test.
fn refused_start(mut cmd: Command) -> String {
    let mut child = cmd.stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(!status.success(), "{cmd:?} must be refused");
            let mut error = String::new();
            std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut error).unwrap();
            return error;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            panic!("{cmd:?} kept running; it must refuse to start");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[tokio::test]
async fn control_serves_beyond_loopback_only_with_tls_and_takes_its_secrets_only_from_strict_files() {
    use ortam_proto::secret_file;
    use std::os::unix::fs::PermissionsExt as _;

    let (_pg, db_url) = fresh_database().await;
    let dir = tempfile::tempdir().unwrap();
    let file = |name: &str| dir.path().join(name);
    let path = |name: &str| file(name).to_str().unwrap().to_owned();
    ortam_control::state::write_dev_master_key_file(&file("master.key"), &[7u8; 32]).unwrap();
    let (s3_access_key, s3_secret_key) = ("AKTESTACCESSKEY", "s3-test-secret-key");
    secret_file::replace(&file("database.url"), db_url.as_bytes()).unwrap();
    secret_file::replace(
        &file("s3.credentials"),
        format!("access_key={s3_access_key}\nsecret_key={s3_secret_key}\n").as_bytes(),
    )
    .unwrap();
    // The operator's certificate for `/v1`, from the operator's own CA.
    let (operator_ca, _) = ortam_pki::Ca::create().unwrap();
    let tls_key = ortam_pki::generate_key().unwrap();
    let tls_cert = operator_ca
        .issue("api.example.test", &tls_key.subject_public_key_info(), Duration::from_secs(3600))
        .unwrap();
    std::fs::write(file("tls.crt"), &tls_cert.pem).unwrap();
    secret_file::replace(&file("tls.key"), tls_key.serialize_pem().as_bytes()).unwrap();
    // The same secrets in files other users could read.
    for name in ["database.url", "s3.credentials", "tls.key"] {
        let loose = file(&format!("loose.{name}"));
        std::fs::copy(file(name), &loose).unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o640)).unwrap();
    }

    // `ortam-control` with a given `--listen`, its secret files, and TLS or not.
    let control = |listen: &str, db: &str, s3: &str, tls: Option<&str>| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ortam-control"));
        cmd.env_clear()
            .args(["--database-url-file", &path(db)])
            .args(["--master-key-file", &path("master.key")])
            .args(["--listen", listen, "--internal-listen", &free_addr()])
            .args(["--s3-endpoint", "http://127.0.0.1:9", "--s3-bucket", "b"])
            .args(["--s3-credentials-file", &path(s3)]);
        if let Some(tls_key) = tls {
            cmd.args(["--tls-cert", &path("tls.crt"), "--tls-key", &path(tls_key)]);
        }
        // No secret is in what the process is started with: not in its arguments, not in its
        // environment.
        let started_with: Vec<String> = cmd
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .chain(cmd.get_envs().map(|(name, value)| format!("{name:?}={value:?}")))
            .collect();
        for secret in [db_url.as_str(), "postgres://", s3_access_key, s3_secret_key, "PRIVATE KEY"] {
            assert!(!started_with.iter().any(|part| part.contains(secret)), "{started_with:?}");
        }
        cmd
    };
    let bootstrap = Command::new(env!("CARGO_BIN_EXE_ortam-control"))
        .env_clear()
        .args(["--database-url-file", &path("database.url"), "--master-key-file", &path("master.key")])
        .args(["bootstrap", "--key-file", &path("operator.key")])
        .output()
        .unwrap();
    assert!(bootstrap.status.success(), "{}", String::from_utf8_lossy(&bootstrap.stderr));
    let operator_key = std::fs::read_to_string(file("operator.key")).unwrap().trim_end().to_owned();
    let port = |addr: &str| addr.rsplit_once(':').unwrap().1.to_owned();
    let all_interfaces = || format!("0.0.0.0:{}", port(&free_addr()));

    // Beyond loopback without TLS: refused, for every interface and for one address.
    for listen in [all_interfaces(), "192.0.2.1:8080".to_owned(), "[::]:8080".to_owned()] {
        let error = refused_start(control(&listen, "database.url", "s3.credentials", None));
        assert!(error.contains(&format!("refusing to serve /v1 on '{listen}' without TLS")), "{error}");
    }
    // The options and variables that used to carry a secret are gone, and a database password
    // in the environment is refused.
    for old in [["--database-url", db_url.as_str()], ["--s3-access-key", s3_access_key], ["--s3-secret-key", s3_secret_key]] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ortam-control"));
        let error = refused_start({
            cmd.env_clear().args(["--database-url-file", &path("database.url")]).args(old);
            cmd
        });
        assert!(error.contains(&format!("unexpected argument '{}'", old[0])), "{error}");
    }
    let mut from_env = Command::new(env!("CARGO_BIN_EXE_ortam-control"));
    from_env.env_clear().env("DATABASE_URL", &db_url);
    // Control reads its default file, /etc/ortam/control/database.url, and nothing else.
    assert!(refused_start(from_env).contains("read the database URL file"));
    let mut pg_password = control(&free_addr(), "database.url", "s3.credentials", None);
    pg_password.env("PGPASSWORD", "x");
    assert!(refused_start(pg_password).contains("PGPASSWORD is set"));
    // One of the two TLS options alone is not a TLS configuration.
    let mut half = control(&all_interfaces(), "database.url", "s3.credentials", None);
    half.args(["--tls-cert", &path("tls.crt")]);
    refused_start(half);
    // A secret file other users can read is refused, whichever secret it holds, and the
    // message names the file without repeating what is in it.
    for (db, s3, tls, loose) in [
        ("loose.database.url", "s3.credentials", None, "loose.database.url"),
        ("database.url", "loose.s3.credentials", None, "loose.s3.credentials"),
        ("database.url", "s3.credentials", Some("loose.tls.key"), "loose.tls.key"),
    ] {
        let error = refused_start(control(&free_addr(), db, s3, tls));
        assert!(error.contains(&path(loose)) && error.contains("unsafe mode 0640"), "{error}");
        for secret in [db_url.as_str(), s3_secret_key, "PRIVATE KEY"] {
            assert!(!error.contains(secret), "{error}");
        }
    }

    // With TLS, Control serves on every interface: HTTPS works and plain HTTP gets no answer.
    let listen = all_interfaces();
    let serving = ControlProcess(
        control(&listen, "database.url", "s3.credentials", Some("tls.key"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let local: std::net::SocketAddr = format!("127.0.0.1:{}", port(&listen)).parse().unwrap();
    let https = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_der(operator_ca.cert_der()).unwrap())
        .resolve("api.example.test", local)
        .build()
        .unwrap();
    let base = format!("https://api.example.test:{}", local.port());
    wait_for("ortam-control to serve HTTPS", || async {
        https.get(format!("{base}/health")).send().await.is_ok_and(|r| r.status() == 200)
    })
    .await;
    assert_eq!(send(https.get(format!("{base}/v1/cluster/status"))).await.0, 401);
    assert_eq!(send(https.get(format!("{base}/v1/cluster/status")).bearer_auth(&operator_key)).await.0, 200);
    assert!(reqwest::Client::new().get(format!("http://{local}/health")).send().await.is_err());

    // On loopback, plain HTTP stays possible, for development and behind a reverse proxy.
    // One Control serves a database at a time, so the first one stops before this one starts.
    drop(serving);
    let listen = free_addr();
    let _plain = ControlProcess(
        control(&listen, "database.url", "s3.credentials", None)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_for("ortam-control to serve HTTP on loopback", || async {
        reqwest::get(format!("http://{listen}/health")).await.is_ok_and(|r| r.status() == 200)
    })
    .await;
}

#[tokio::test]
async fn a_nodes_ssh_host_certificate_names_the_address_it_enrolled_with() {
    use russh::keys::{Certificate, PublicKey};

    let c = TestCluster::start(0, 0).await;
    let (e, db) = (&c.enroller, &c.db);
    // Enrolls `node-ssh` at `ssh_addr` and returns a client holding its certificate.
    let enroll_at = |ssh_addr: &'static str| async move {
        let token = cluster_ca::create_join_token(db, "node-ssh", RPC_ADDR, ssh_addr).await.unwrap();
        let key = Arc::new(ortam_pki::generate_key().unwrap());
        let joined = e.join(&token, &key).await;
        assert_eq!(joined.status(), 200);
        e.creds(key, joined.json::<NodeJoinResp>().await.unwrap().certificate_pem).http
    };
    let host_key = ortam_ssh::generate_ed25519_key().unwrap().public_key().to_openssh().unwrap();
    // A heartbeat that reports the node's SSH host key: the certificate Control answers with.
    let signed = |node: &reqwest::Client| {
        let request = node.post(format!("{}/internal/v1/nodes/heartbeat", e.internal_url)).json(&NodeHeartbeatReq {
            ssh_host_pubkey: Some(host_key.clone()),
            ..empty_heartbeat(1, None)
        });
        async move {
            let answer: NodeHeartbeatResp = request.send().await.unwrap().json().await.unwrap();
            answer.signed_host_cert.map(|cert| Certificate::from_openssh(&cert).unwrap())
        }
    };
    let host_ca = |client: &reqwest::Client| send(client.get(c.url("/v1/cluster/ssh-host-ca")));

    // The certificate carries one name: the host users are told to dial for this node, in
    // lower case, as OpenSSH compares it.
    let node = enroll_at("SSH-7.Example.test:2200").await;
    let cert = signed(&node).await.expect("a certificate for a new host key");
    assert_eq!(cert.valid_principals(), ["ssh-7.example.test"]);
    let (_, ca) = host_ca(&c.http).await;
    let ca_key = PublicKey::from_openssh(ca["public_key"].as_str().unwrap()).unwrap();
    assert_eq!(cert.signature_key(), ca_key.key_data());
    // Signed once, not on every heartbeat.
    assert!(signed(&node).await.is_none());

    // An operator gets every enrolled node's address as a `known_hosts` pattern: with the
    // public key, one `@cert-authority` line. An organization key gets the public key.
    assert_eq!(ca["ssh_hosts"], serde_json::json!(["[127.0.0.1]:2221", "[ssh-7.example.test]:2200"]));
    let (_, org) = c.new_organization("ssh-hosts").await;
    let (status, for_org) = host_ca(&org).await;
    assert_eq!(status, 200);
    assert_eq!(for_org, serde_json::json!({ "public_key": ca["public_key"] }));

    // Enrolled again at another address: the next heartbeat brings a certificate for it.
    let node = enroll_at("[2001:db8::7]:22").await;
    let cert = signed(&node).await.expect("a certificate for the new address");
    assert_eq!(cert.valid_principals(), ["2001:db8::7"]);
    assert_eq!(host_ca(&c.http).await.1["ssh_hosts"], serde_json::json!(["2001:db8::7", "[127.0.0.1]:2221"]));

    // A revoked node is no longer one of the cluster's hosts.
    cluster_ca::revoke_node(&c.db, "node-ssh").await.unwrap();
    assert_eq!(host_ca(&c.http).await.1["ssh_hosts"], serde_json::json!(["[127.0.0.1]:2221"]));
}

#[tokio::test]
async fn a_node_is_enrolled_at_the_addresses_its_token_was_created_with() {
    let c = TestCluster::start(0, 0).await;
    let (e, db) = (&c.enroller, &c.db);
    let addresses = |node_id: &'static str| async move {
        sqlx::query_as::<_, (String, String)>("SELECT rpc_addr, ssh_addr FROM nodes WHERE id = $1")
            .bind(node_id)
            .fetch_one(db)
            .await
            .unwrap()
    };
    let at = |rpc: &str, ssh: &str| (rpc.to_owned(), ssh.to_owned());

    // The operator states the addresses with the token. The join request has no say: fields a
    // node adds to it are not read.
    let token = cluster_ca::create_join_token(&c.db, "node-net", "203.0.113.7:9101", "node-net.example.test:2221")
        .await
        .unwrap();
    let key = ortam_pki::generate_key().unwrap();
    let joined = e
        .anonymous()
        .post(format!("{}/internal/v1/nodes/join", e.internal_url))
        .json(&serde_json::json!({
            "token": token.as_str(),
            "csr_pem": ortam_pki::csr_pem(&key).unwrap(),
            "rpc_addr": "198.51.100.66:1",
            "ssh_addr": "elsewhere.example.test:22",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(joined.status(), 200);
    assert_eq!(addresses("node-net").await, at("203.0.113.7:9101", "node-net.example.test:2221"));
    // The retry of a join whose answer was lost enrolls at the same addresses.
    assert_eq!(e.join(&token, &key).await.status(), 200);
    assert_eq!(addresses("node-net").await, at("203.0.113.7:9101", "node-net.example.test:2221"));

    // Moving a node: a new token with the new addresses, and a new join. Until the join, the
    // node keeps its addresses.
    let moved = cluster_ca::create_join_token(&c.db, "node-net", "203.0.113.8:9101", "203.0.113.8:22")
        .await
        .unwrap();
    assert_eq!(addresses("node-net").await, at("203.0.113.7:9101", "node-net.example.test:2221"));
    assert_eq!(e.join(&moved, &ortam_pki::generate_key().unwrap()).await.status(), 200);
    assert_eq!(addresses("node-net").await, at("203.0.113.8:9101", "203.0.113.8:22"));

    // The join request is the one internal request without a certificate, so it may not be
    // large.
    let large = e
        .anonymous()
        .post(format!("{}/internal/v1/nodes/join", e.internal_url))
        .header("content-type", "application/json")
        .body(format!("{{\"token\": \"{}\"}}", "x".repeat(64 * 1024)))
        .send()
        .await
        .unwrap();
    assert_eq!(large.status(), 413);
}

#[tokio::test]
async fn a_control_that_serves_nodes_over_the_network_refuses_loopback_addresses_for_a_node() {
    let c = TestCluster::start(0, 0).await;
    // A Control whose nodes are all on its own host takes loopback addresses.
    assert!(cluster_ca::create_join_token(&c.db, "node-local", "127.0.0.1:9101", "localhost:2221").await.is_ok());

    // What `ortam-control` records when it starts with an internal listener beyond loopback.
    cluster_ca::record_nodes_on_network(&c.db, true).await.unwrap();
    for (rpc_addr, ssh_addr) in [
        ("127.0.0.1:9101", "203.0.113.7:2221"),
        ("203.0.113.7:9101", "127.0.0.1:2221"),
        ("203.0.113.7:9101", "localhost:2221"),
        ("203.0.113.7:9101", "LocalHost.:2221"),
        ("[::1]:9101", "203.0.113.7:2221"),
        ("[::ffff:127.0.0.1]:9101", "203.0.113.7:2221"),
        ("203.0.113.7:9101", "0.0.0.0:2221"),
    ] {
        let error = cluster_ca::create_join_token(&c.db, "node-net", rpc_addr, ssh_addr).await.unwrap_err();
        let error = error.to_string();
        assert!(error.contains("cannot be loopback") && error.contains(rpc_addr) && error.contains(ssh_addr), "{error}");
    }
    // Nothing was stored for the refused addresses, and addresses other machines reach are taken.
    let tokens = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM node_join_tokens WHERE node_id = 'node-net'")
            .fetch_one(&c.db)
            .await
            .unwrap()
    };
    assert_eq!(tokens().await, 0);
    assert!(cluster_ca::create_join_token(&c.db, "node-net", "203.0.113.7:9101", "node-net.example.test:2221").await.is_ok());
    assert_eq!(tokens().await, 1);

    // Back on one host, loopback is fine again.
    cluster_ca::record_nodes_on_network(&c.db, false).await.unwrap();
    assert!(cluster_ca::create_join_token(&c.db, "node-net", "127.0.0.1:9101", "127.0.0.1:2221").await.is_ok());
}

#[tokio::test]
async fn a_fenced_node_returns_only_by_enrolling_again_and_serves_only_after_it_quarantined_its_disks() {
    let c = TestCluster::start(0, 0).await;
    let (_, sbx) = c.create_sandbox(serde_json::json!({"name": "survivor", "size": "small"})).await;
    let id = json_uuid(&sbx["id"]);
    // Running on node-1, with a save to recover from.
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    let (status, started) = c.start_sandbox(id, Some("node-1")).await;
    assert_eq!(status, 200);
    let old_generation = started["generation"].as_i64().unwrap();

    let node_1 = || async {
        sqlx::query_as::<_, (String, bool)>("SELECT status, rejoin_quarantine_pending FROM nodes WHERE id = 'node-1'")
            .fetch_one(&c.db)
            .await
            .unwrap()
    };
    let state = |status: &str, pending: bool| (status.to_owned(), pending);
    let zombie = || vec![act_report(id, old_generation, "Running", Some("/tmp/node-1/zombie.sock".into()))];
    let disk = || {
        vec![CachedSandboxEntry {
            sandbox_id: id,
            cluster_epoch: 1,
            generation: old_generation,
            restore_point_id: None,
            local_dirty: true,
            kept_mib: 0,
        }]
    };

    // A second Sandbox on node-1 whose newest state never left the server (its last save
    // failed). It is not recovered before the server returns.
    let (_, dirty) = c.create_sandbox(serde_json::json!({"name": "dirty", "size": "small"})).await;
    let dirty = json_uuid(&dirty["id"]);
    assert_eq!(c.start_sandbox(dirty, Some("node-1")).await.0, 200);
    assert_eq!(c.stop_sandbox(dirty).await.0, 200);
    assert_eq!(c.start_sandbox(dirty, Some("node-1")).await.0, 200);
    sqlx::query("UPDATE sandboxes SET local_ahead_of_s3 = true, local_ahead_generation = authoritative_generation WHERE id = $1")
        .bind(dirty)
        .execute(&c.db)
        .await
        .unwrap();
    // And a third like it, which is still not recovered when the server is back in service.
    let (_, late) = c.create_sandbox(serde_json::json!({"name": "late", "size": "small"})).await;
    let late = json_uuid(&late["id"]);
    assert_eq!(c.start_sandbox(late, Some("node-1")).await.0, 200);
    assert_eq!(c.stop_sandbox(late).await.0, 200);
    assert_eq!(c.start_sandbox(late, Some("node-1")).await.0, 200);
    sqlx::query("UPDATE sandboxes SET local_ahead_of_s3 = true, local_ahead_generation = authoritative_generation WHERE id = $1")
        .bind(late)
        .execute(&c.db)
        .await
        .unwrap();
    let db = &c.db;
    let copy_of = |sandbox: Uuid| async move {
        sqlx::query_as::<_, (String, Option<String>, bool)>(
            "SELECT state, recovery_state, local_ahead_of_s3 FROM sandboxes WHERE id = $1",
        )
        .bind(sandbox)
        .fetch_one(db)
        .await
        .unwrap()
    };
    let lost = |ahead: bool| ("Lost".to_owned(), Some("rollback_to_restore_point".to_owned()), ahead);

    // The server is lost; the operator confirms it is off, and the Sandbox is recovered on node-2.
    c.time_out("node-1").await;
    let fenced = c.http.post(c.url("/v1/nodes/node-1/fence-confirm")).send().await.unwrap();
    assert_eq!(fenced.status(), 200);
    let (status, recovered) = c.recover_sandbox(id, Some("node-2")).await;
    assert_eq!(status, 200);
    let generation = recovered["generation"].as_i64().unwrap();
    assert!(generation > old_generation);
    let starts = c.start_calls();
    // Where the Sandbox runs, and how many open activations it has.
    let runs = || async {
        let sandbox = c.get_sandbox(id).await;
        let open: i64 = sqlx::query_scalar("SELECT count(*) FROM activations WHERE sandbox_id = $1 AND ended_at IS NULL")
            .bind(id)
            .fetch_one(&c.db)
            .await
            .unwrap();
        (sandbox["state"].clone(), sandbox["node_id"].clone(), sandbox["authoritative_generation"].as_i64().unwrap(), open)
    };
    let on_node_2 = (serde_json::json!("Running"), serde_json::json!("node-2"), generation, 1);
    assert_eq!(runs().await, on_node_2);

    // The server comes back with its old certificate. However often it reports, it stays fenced.
    for _ in 0..3 {
        c.heartbeat("node-1", zombie(), vec![]).await;
        assert_eq!(node_1().await, state("fenced", false));
    }
    assert_eq!(c.start_sandbox(json_uuid(&c.create_sandbox(serde_json::json!({"name": "n1", "size": "small"})).await.1["id"]), Some("node-1")).await.0, 409);

    // The operator enrolls it again with a new token. That starts its return, and nothing
    // more: the node is still fenced, and its old certificate is refused.
    assert_eq!((copy_of(dirty).await, copy_of(late).await), (lost(true), lost(true)));
    let old = c.creds("node-1");
    let new = c.enroll("node-1", &c.n1_addr).await;
    assert_eq!(node_1().await, state("fenced", true));
    assert_eq!((copy_of(dirty).await, copy_of(late).await), (lost(true), lost(true)));
    let with_old = old.http.post(format!("{}/internal/v1/nodes/heartbeat", c.enroller.internal_url));
    assert_eq!(with_old.json(&empty_heartbeat(1, None)).send().await.unwrap().status(), 403);
    // The node restarts with its new identity: its RPC listener presents the new certificate.
    old.tls.replace(ortam_pki::certs_from_pem(&new.certificate_pem).unwrap(), &new.key).unwrap();
    let (_, nodes) = send(c.http.get(c.url("/v1/nodes"))).await;
    let listed = nodes["nodes"].as_array().unwrap().iter().find(|n| n["id"] == "node-1").unwrap();
    assert_eq!((&listed["status"], &listed["rejoin_quarantine_pending"]), (&serde_json::json!("fenced"), &serde_json::json!(true)));

    // It still runs the old VM. Control tells it to stop the VM, keeping the disk, and to
    // quarantine what it holds; the Sandbox on node-2 is not touched.
    let answer = c.heartbeat_full("node-1", zombie(), disk(), vec![]).await;
    assert!(answer.quarantine_local_disks);
    assert_eq!(
        answer.delete_sandboxes,
        vec![SandboxDeleteCmd {
            sandbox_id: id,
            max_epoch: 1,
            max_generation: old_generation,
            stop_vm_only: true,
            purge_dirty: false,
            quarantine: false,
            saved_as: None,
        }]
    );
    assert_eq!(node_1().await, state("fenced", true));
    assert_eq!(runs().await, on_node_2);
    // The VM is stopped but the disk is not in quarantine yet: still out of service, and no
    // Sandbox is placed on it, asked for or not.
    let answer = c.heartbeat_full("node-1", vec![], disk(), vec![]).await;
    assert!(answer.quarantine_local_disks);
    assert_eq!(node_1().await, state("fenced", true));
    // Nor does a report that shows nothing left count before the node says it ran the
    // quarantine: a disk it does not list could still be there.
    assert!(c.heartbeat("node-1", vec![], vec![]).await.quarantine_local_disks);
    assert_eq!(node_1().await, state("fenced", true));
    // Meanwhile the Sandbox that was never recovered can start on another server, as it could
    // before the server enrolled again.
    let (status, started) = c.recover_sandbox(dirty, Some("node-2")).await;
    assert_eq!((status, &started["restored_from_s3"]), (200, &serde_json::json!(true)), "{started}");
    let (_, other) = c.create_sandbox(serde_json::json!({"name": "other", "size": "small"})).await;
    let other = json_uuid(&other["id"]);
    assert_eq!(c.start_sandbox(other, Some("node-1")).await.0, 409);
    let (status, placed) = c.start_sandbox(other, None).await;
    assert_eq!((status, &placed["node_id"]), (200, &serde_json::json!("node-2")));

    // Its report shows no VM and no disk outside quarantine: it is in service again, and the
    // operator finds the quarantined disk in the list.
    let quarantine_id = Uuid::new_v4();
    let quarantined = |done: bool| {
        let request = c.internal("node-1", "/internal/v1/nodes/heartbeat").json(&NodeHeartbeatReq {
            local_disks_quarantined: done,
            network_fault: None,
            ssh_sessions_unknown: false,
            space_stamp: fresh_stamp(1),
            quarantined_disks: vec![QuarantinedDiskReport {
                quarantine_id,
                sandbox_id: id,
                lv_name: "n1_quar_0123456789ab".into(),
                size_bytes: 20 * 1024 * 1024 * 1024,
                restore_epoch: 1,
                source_epoch: 1,
                source_generation: old_generation,
                restore_point_id: None,
                base_version: TEST_BASE.into(),
            }],
            ..empty_heartbeat(1, None)
        });
        async move { request.send().await.unwrap().json::<NodeHeartbeatResp>().await.unwrap() }
    };
    assert!(quarantined(false).await.quarantine_local_disks);
    // Nor does its word count while its own report still lists a disk outside quarantine.
    let claimed = c.internal("node-1", "/internal/v1/nodes/heartbeat").json(&NodeHeartbeatReq {
        local_disks_quarantined: true,
        network_fault: None,
        ssh_sessions_unknown: false,
        space_stamp: fresh_stamp(1),
        cached_sandboxes: disk(),
        ..empty_heartbeat(1, None)
    });
    assert!(claimed.send().await.unwrap().json::<NodeHeartbeatResp>().await.unwrap().quarantine_local_disks);
    assert_eq!(node_1().await, state("fenced", true));
    let answer = quarantined(true).await;
    assert!(!answer.quarantine_local_disks);
    assert_eq!(node_1().await, state("online", false));
    // The copy the Sandbox that was never recovered had on this server is in quarantine with
    // the rest, so the Sandbox no longer waits for it: it recovers from its restore point,
    // on any server.
    assert_eq!(copy_of(late).await, lost(false));
    let (status, started) = c.recover_sandbox(late, Some("node-2")).await;
    assert_eq!((status, &started["restored_from_s3"]), (200, &serde_json::json!(true)), "{started}");
    // Its reports are read again from the next one on, and that one brings the quarantined disk.
    quarantined(true).await;
    let (_, disks) = send(c.http.get(c.url("/v1/quarantined-disks"))).await;
    let listed: Vec<_> = disks["quarantined_disks"].as_array().unwrap().iter().collect();
    assert_eq!(listed.len(), 1, "{disks}");
    assert_eq!(
        (json_uuid(&listed[0]["id"]), &listed[0]["node_id"], json_uuid(&listed[0]["sandbox_id"]), &listed[0]["status"]),
        (quarantine_id, &serde_json::json!("node-1"), id, &serde_json::json!("quarantined"))
    );

    // The recovered Sandbox was started once, on node-2, and stayed there; the returned node
    // takes new work.
    assert_eq!(runs().await, on_node_2);
    assert_eq!(c.start_calls(), starts + 3, "only the three other Sandboxes were started since the recovery");
    let (_, fresh) = c.create_sandbox(serde_json::json!({"name": "fresh", "size": "small"})).await;
    assert_eq!(c.start_sandbox(json_uuid(&fresh["id"]), Some("node-1")).await.0, 200);

    // A fence also cancels the token the node enrolled with: used again with the same key,
    // it would otherwise answer like the retry of a lost join and end the fence.
    let e = &c.enroller;
    let token = join_token(&c.db, "node-r").await;
    let key = Arc::new(ortam_pki::generate_key().unwrap());
    let joined = e.join(&token, &key).await;
    assert_eq!(joined.status(), 200);
    let first = e.creds(key.clone(), joined.json::<NodeJoinResp>().await.unwrap().certificate_pem);
    assert_eq!(e.join(&token, &key).await.status(), 200, "the retry of a lost answer");
    c.time_out("node-r").await;
    assert_eq!(c.http.post(c.url("/v1/nodes/node-r/fence-confirm")).send().await.unwrap().status(), 200);
    assert_eq!(e.join(&token, &key).await.status(), 403);
    let node_r = || async {
        sqlx::query_scalar::<_, String>("SELECT status FROM nodes WHERE id = 'node-r'").fetch_one(&c.db).await.unwrap()
    };
    assert_eq!(node_r().await, "fenced");
    let beat = first.http.post(format!("{}/internal/v1/nodes/heartbeat", e.internal_url));
    assert_eq!(beat.json(&empty_heartbeat(1, None)).send().await.unwrap().status(), 200);
    assert_eq!(node_r().await, "fenced");
    // Fenced again while it is on its way back: the report that would have put it in service
    // no longer does. Only another join starts that over.
    let again = join_token(&c.db, "node-r").await;
    let key = Arc::new(ortam_pki::generate_key().unwrap());
    let rejoined = e.join(&again, &key).await.json::<NodeJoinResp>().await.unwrap();
    let second = e.creds(key, rejoined.certificate_pem);
    // It reported a moment ago, so the operator says `force`.
    let fenced = c.http.post(c.url("/v1/nodes/node-r/fence-confirm"));
    assert_eq!(fenced.json(&serde_json::json!({"force": true})).send().await.unwrap().status(), 200);
    let done = || {
        let beat = second.http.post(format!("{}/internal/v1/nodes/heartbeat", e.internal_url)).json(&NodeHeartbeatReq {
            local_disks_quarantined: true,
            network_fault: None,
            ssh_sessions_unknown: false,
            space_stamp: fresh_stamp(1),
            ..empty_heartbeat(1, None)
        });
        async move { beat.send().await.unwrap().json::<NodeHeartbeatResp>().await.unwrap().quarantine_local_disks }
    };
    assert!(!done().await);
    assert_eq!(node_r().await, "fenced");
    assert_eq!(e.join(&again, &second.key).await.status(), 403);
    let third = join_token(&c.db, "node-r").await;
    assert_eq!(e.join(&third, &second.key).await.status(), 200);
    assert!(!done().await);
    assert_eq!(node_r().await, "online");

    // A revoked node comes back the same way, with one difference: nobody confirmed it off,
    // so the Sandbox it ran stays where it is until the node itself reports that it runs
    // nothing. Neither the revocation nor the new join lets it start elsewhere.
    let fresh = json_uuid(&fresh["id"]);
    cluster_ca::revoke_node(&c.db, "node-1").await.unwrap();
    assert_eq!(c.get_sandbox(fresh).await["state"], "Lost");
    assert_eq!(c.recover_sandbox(fresh, Some("node-2")).await.0, 409);
    c.enroll("node-1", &c.n1_addr).await;
    assert_eq!(node_1().await, state("unreachable", true));
    assert_eq!(c.recover_sandbox(fresh, Some("node-2")).await.0, 409, "the server may still run it");
    let fresh_generation = c.get_sandbox(fresh).await["authoritative_generation"].as_i64().unwrap();
    assert!(c.heartbeat("node-1", vec![act_report(fresh, fresh_generation, "Running", None)], vec![]).await.quarantine_local_disks);
    assert_eq!(c.get_sandbox(fresh).await["state"], "Lost", "the returned node's report brings nothing back");
    assert_eq!(c.recover_sandbox(fresh, Some("node-2")).await.0, 409);
    let done = c.internal("node-1", "/internal/v1/nodes/heartbeat").json(&NodeHeartbeatReq {
        local_disks_quarantined: true,
        network_fault: None,
        ssh_sessions_unknown: false,
        space_stamp: fresh_stamp(1),
        ..empty_heartbeat(1, None)
    });
    assert!(!done.send().await.unwrap().json::<NodeHeartbeatResp>().await.unwrap().quarantine_local_disks);
    assert_eq!(node_1().await, state("online", false));
    // Later reports do not tie the Sandbox to a disk on the node again.
    for _ in 0..3 {
        c.heartbeat("node-1", vec![], vec![]).await;
    }
    assert_eq!(copy_of(fresh).await, lost(false));
    assert_eq!(c.recover_sandbox(fresh, Some("node-2")).await.0, 200);
}

/// `/health` answers without a key, says whether Control reaches its database, and gives no
/// reason when it does not.
#[tokio::test]
async fn health_says_whether_control_reaches_its_database() {
    let c = TestCluster::start(3600, 0).await;
    let anonymous = reqwest::Client::new();
    assert_eq!(send(anonymous.get(c.url("/health"))).await, (200, serde_json::json!({ "ok": true })));

    let database: String = sqlx::query_scalar("SELECT current_database()").fetch_one(&c.db).await.unwrap();
    let admin = PgPoolOptions::new().max_connections(1).connect(&c._pg.url()).await.unwrap();
    let allow = |allowed: bool| format!("ALTER DATABASE {database} ALLOW_CONNECTIONS {allowed}");
    sqlx::query(&allow(false)).execute(&admin).await.unwrap();
    sqlx::query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1")
        .bind(&database)
        .execute(&admin)
        .await
        .unwrap();
    let (status, body) = send(anonymous.get(c.url("/health"))).await;
    assert_eq!(status, 503, "{body}");
    assert_eq!(body, serde_json::json!({ "ok": false, "error": "Control cannot reach its database" }));

    sqlx::query(&allow(true)).execute(&admin).await.unwrap();
    wait_for("health once the database takes connections again", || async {
        send(anonymous.get(c.url("/health"))).await.0 == 200
    })
    .await;
}

/// Every request between Control and a node names the sender's protocol. Control refuses a
/// node it does not serve before it reads the request, with `412` (which no handler answers),
/// and the refusal names both protocols.
#[tokio::test]
async fn control_refuses_a_node_whose_protocol_it_does_not_serve() {
    use ortam_proto::protocol::{PROTOCOL, PROTOCOL_HEADER};
    let c = TestCluster::start(3600, 0).await;
    let heartbeat = |protocol: String| {
        c.internal("node-1", "/internal/v1/nodes/heartbeat")
            .header(PROTOCOL_HEADER, protocol)
            .json(&empty_heartbeat(1, None))
    };
    let (status, body) = send(heartbeat((PROTOCOL + 1).to_string())).await;
    assert_eq!(status, 412, "{body}");
    let refusal = body["error"].as_str().unwrap();
    assert!(
        refusal.contains(&format!("the node speaks protocol {} and Control speaks protocol {PROTOCOL}", PROTOCOL + 1)),
        "{refusal}"
    );
    assert!(refusal.contains("upgrade Control first"), "{refusal}");
    // Cluster status shows what the refused node named, and that this Control does not serve it.
    let node_1 = |status: serde_json::Value| status["nodes"].as_array().unwrap().iter().find(|n| n["node_id"] == "node-1").cloned().unwrap();
    let refused = node_1(c.cluster_status().await);
    assert_eq!((refused["protocol"].as_u64(), refused["protocol_supported"].as_bool()), (Some(u64::from(PROTOCOL) + 1), Some(false)), "{refused}");
    let (status, body) = send(heartbeat("one".into())).await;
    assert_eq!(status, 412, "{body}");
    assert!(body["error"].as_str().unwrap().contains("names no protocol"), "{body}");
    assert!(logs().contains("node_protocol_refused"));
    // A node of the protocol before, during an upgrade (Control first), is served.
    assert_eq!(send(heartbeat((PROTOCOL - 1).to_string())).await.0, 200);
    let served = node_1(c.cluster_status().await);
    assert_eq!((served["protocol"].as_u64(), served["protocol_supported"].as_bool()), (Some(u64::from(PROTOCOL) - 1), Some(true)), "{served}");
    assert_eq!(send(heartbeat(PROTOCOL.to_string())).await.0, 200);
    let served = node_1(c.cluster_status().await);
    assert_eq!((served["protocol"].as_u64(), served["protocol_supported"].as_bool()), (Some(u64::from(PROTOCOL)), Some(true)), "{served}");
    // The client a node uses names its protocol by itself.
    assert_eq!(heartbeat_as(&c.enroller, &c.creds("node-1")).await.status(), 200);

    // A join is refused the same way, before its token is looked at: the token still works.
    let token = join_token(&c.db, "node-3").await;
    let key = ortam_pki::generate_key().unwrap();
    let refused = c
        .enroller
        .anonymous()
        .post(format!("{}/internal/v1/nodes/join", c.enroller.internal_url))
        .header(PROTOCOL_HEADER, (PROTOCOL + 1).to_string())
        .json(&NodeJoinReq {
            token: token.to_string(),
            csr_pem: ortam_pki::csr_pem(&key).unwrap(),
        });
    let (status, body) = send(refused).await;
    assert_eq!(status, 412, "{body}");
    assert!(body["error"].as_str().unwrap().contains("upgrade Control first"), "{body}");
    assert_eq!(c.enroller.join(&token, &key).await.status(), 200);
}

/// `GET /v1/cluster/status` shows an operator each server's heartbeat, volume group, version,
/// protocol and certificate, the Sandboxes whose saves need attention, the WAL archive, the
/// backups, the certificates and Control's own version.
#[tokio::test]
async fn cluster_status_shows_what_an_operator_must_watch() {
    use ortam_proto::protocol::{PROTOCOL, VERSION};
    let c = TestCluster::start_autosave(Duration::from_secs(3600), false).await;
    // node-1's group: 360,000 of its 480,000 MiB the room for Sandboxes, one lane of 20 GiB
    // made, 5 GiB being wiped and 3 GiB of somebody else's.
    let report = NodeHeartbeatReq {
        free_disk_mib: 360_000,
        lane_mib: vec![20_480, 0],
        wipe_debt_mib: 5_120,
        foreign_disk_mib: 3_072,
        storage_fault: None,
        saves: Default::default(),
        lab_group: false,
        bases: vec![HeldBase { version: TEST_BASE.into(), sha256: TEST_BASE_SHA256.into() }],
        ..empty_heartbeat(1, None)
    };
    assert_eq!(c.internal("node-1", "/internal/v1/nodes/heartbeat").json(&report).send().await.unwrap().status(), 200);

    let saved = c.running_sandbox("saved", "node-1").await;
    assert_eq!(autosave_sandbox(&c.control, saved).await, "saved");
    // An autosave that fails, and a Sandbox that has run for longer than two intervals since.
    let failing = c.running_sandbox("failing", "node-1").await;
    c.n1.behavior.lock().unwrap().snapshot_storage_down = true;
    assert_eq!(autosave_sandbox(&c.control, failing).await, "failed");
    c.n1.behavior.lock().unwrap().snapshot_storage_down = false;
    sqlx::query("UPDATE activations SET started_at = now() - interval '3 hours' WHERE sandbox_id = $1")
        .bind(failing)
        .execute(&c.db)
        .await
        .unwrap();
    // An autosave that failed, then a Stop that saved: nothing is left to attend to.
    let recovered = c.running_sandbox("recovered", "node-1").await;
    c.n1.behavior.lock().unwrap().snapshot_storage_down = true;
    assert_eq!(autosave_sandbox(&c.control, recovered).await, "failed");
    c.n1.behavior.lock().unwrap().snapshot_storage_down = false;
    assert_eq!(c.stop_sandbox(recovered).await.0, 200);
    assert_eq!(c.get_sandbox(recovered).await["save_status"], "current");
    // A new run starts without the failure of the run before.
    assert_eq!(c.start_sandbox(recovered, Some("node-1")).await.0, 200);
    assert_eq!(c.get_sandbox(recovered).await["autosave"]["failing"], false);
    // It falls behind before its first autosave: listed, without the last run's error.
    for behind in [
        "UPDATE activations SET started_at = now() - interval '3 hours' WHERE sandbox_id = $1 AND ended_at IS NULL",
        "UPDATE restore_points SET captured_at = now() - interval '3 hours'
         WHERE id = (SELECT restore_point_id FROM sandboxes WHERE id = $1)",
        "UPDATE sandboxes SET autosave_checked_at = NULL WHERE id = $1",
    ] {
        sqlx::query(behind).bind(recovered).execute(&c.db).await.unwrap();
    }
    // A Stop whose save failed.
    // Its last autosave failed too: once it is stopped, that belongs to a run that is over.
    let unsaved = c.running_sandbox("unsaved", "node-2").await;
    c.n2.behavior.lock().unwrap().snapshot_storage_down = true;
    assert_eq!(autosave_sandbox(&c.control, unsaved).await, "failed");
    c.n2.behavior.lock().unwrap().snapshot_storage_down = false;
    c.n2.behavior.lock().unwrap().stop_final_uploaded = false;
    c.stop_sandbox(unsaved).await;
    assert_eq!(c.get_sandbox(unsaved).await["save_status"], "failed");
    // A VM that ended while running, on a server that is alive: its disk there is the only copy
    // of its newest data.
    let lost = c.running_sandbox("lost", "node-2").await;
    c.heartbeat("node-2", vec![], vec![]).await;
    c.heartbeat("node-2", vec![], vec![]).await;
    let lost_now = c.get_sandbox(lost).await;
    assert_eq!((lost_now["state"].as_str(), lost_now["recovery_state"].as_str()), (Some("Lost"), Some("local_disk_intact")), "{lost_now}");
    // The same, then deleted: nothing is left to attend to.
    let deleted = c.running_sandbox("deleted", "node-2").await;
    c.stop_sandbox(deleted).await;
    assert_eq!(c.get_sandbox(deleted).await["save_status"], "failed");
    assert_eq!(c.http.delete(c.url(&format!("/v1/sandboxes/{deleted}"))).send().await.unwrap().status(), 200);

    let status = c.cluster_status().await;
    let now = Utc::now();

    assert_eq!(status["control"]["version"], VERSION);
    assert_eq!(status["control"]["protocol"], PROTOCOL);
    assert!(status["control"]["database_version"].as_str().unwrap().starts_with(char::is_numeric), "{status}");

    let nodes = status["nodes"].as_array().unwrap();
    let node = |id: &str| nodes.iter().find(|n| n["node_id"] == id).unwrap_or_else(|| panic!("{id}: {status}"));
    let n1 = node("node-1");
    assert_eq!(n1["status"], "online");
    assert_eq!(n1["version"], VERSION);
    assert_eq!(n1["protocol"], PROTOCOL);
    assert_eq!(n1["protocol_supported"], true);
    assert!(n1["heartbeat_age_secs"].as_i64().unwrap() < 60, "{n1}");
    assert!(json_time(&n1["last_heartbeat_at"]) <= now);
    assert_eq!((n1["lane_mib"].clone(), n1["wipe_debt_mib"].clone(), n1["foreign_disk_mib"].clone()), (serde_json::json!([20_480, 0]), serde_json::json!(5_120), serde_json::json!(3_072)));
    assert_eq!(n1["storage_fault"], serde_json::Value::Null);
    assert_eq!(n1["running_sandboxes"], 3, "saved, failing and recovered");
    // What is left for further Starts: every running disk, the lanes for the largest of them
    // (the one that is made is as large already) and 1 GiB come off the room for Sandboxes.
    // The list of nodes says the same.
    let reserved = n1["reserved_disk_mib"].as_i64().unwrap();
    assert!(reserved > 0, "{n1}");
    let lanes = 20_480 + SMALL_MIB;
    assert_eq!(n1["available_disk_mib"].as_i64(), Some(n1["free_disk_mib"].as_i64().unwrap() - reserved - lanes - 1024), "{n1}");
    let (_, listed) = send(c.http.get(c.url("/v1/nodes"))).await;
    let listed_n1 = listed["nodes"].as_array().unwrap().iter().find(|n| n["id"] == "node-1").unwrap();
    assert_eq!(listed_n1["available_disk_mib"], n1["available_disk_mib"], "{listed_n1}");
    let node_cert_left = json_time(&n1["certificate_expires_at"]) - now;
    assert!(node_cert_left > chrono::Duration::days(89) && node_cert_left <= chrono::Duration::days(90), "{n1}");
    assert_eq!(node("node-2")["running_sandboxes"], 0);

    let attention = status["saves"]["attention"].as_array().unwrap();
    let listed = |id: Uuid| attention.iter().find(|s| s["sandbox_id"] == id.to_string());
    assert!(listed(saved).is_none(), "{status}");
    let recovered = listed(recovered).unwrap_or_else(|| panic!("{status}"));
    assert_eq!(
        (recovered["save_behind"].as_bool(), recovered["autosave_failing"].as_bool(), recovered["error"].as_str()),
        (Some(true), Some(false), None),
        "{recovered}"
    );
    assert!(listed(deleted).is_none(), "{status}");
    let failing = listed(failing).unwrap_or_else(|| panic!("{status}"));
    assert_eq!((failing["name"].as_str(), failing["state"].as_str()), (Some("failing"), Some("Running")));
    assert_eq!(
        (failing["autosave_failing"].as_bool(), failing["save_behind"].as_bool(), failing["newest_data_only_on_server"].as_bool()),
        (Some(true), Some(true), Some(false)),
        "{failing}"
    );
    assert!(failing["error"].as_str().unwrap().contains("node snapshot failed"), "{failing}");
    let failing_id = json_uuid(&failing["sandbox_id"]);
    // An attempt cancelled after the failure keeps the failure, but its message is no error.
    sqlx::query(
        "UPDATE sandboxes SET last_autosave = last_autosave
             || '{\"outcome\": \"cancelled\", \"host_detail\": {\"error\": \"cancelled by a Stop\"}}'::jsonb
         WHERE id = $1",
    )
    .bind(failing_id)
    .execute(&c.db)
    .await
    .unwrap();
    let after_cancel = c.cluster_status().await["saves"]["attention"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["sandbox_id"] == failing_id.to_string())
        .cloned()
        .unwrap();
    assert_eq!((after_cancel["autosave_failing"].as_bool(), after_cancel["error"].as_str()), (Some(true), None), "{after_cancel}");
    let unsaved = listed(unsaved).unwrap_or_else(|| panic!("{status}"));
    assert_eq!(
        (unsaved["state"].as_str(), unsaved["newest_data_only_on_server"].as_bool(), unsaved["autosave_failing"].as_bool()),
        (Some("Stopped"), Some(true), Some(false)),
        "{unsaved}"
    );
    let lost = listed(lost).unwrap_or_else(|| panic!("{status}"));
    assert_eq!(
        (lost["state"].as_str(), lost["newest_data_only_on_server"].as_bool(), lost["autosave_failing"].as_bool()),
        (Some("Lost"), Some(true), Some(false)),
        "{lost}"
    );
    assert_eq!(unsaved["newest_data_only_on_server"], true, "{unsaved}");
    assert_eq!(failing["newest_data_only_on_server"], false, "a running Sandbox's newest data is its own: {failing}");
    assert!(json_time(&status["saves"]["newest_restore_point_at"]) <= now);

    let wal = &status["wal_archive"];
    assert!(wal["archive_mode"].is_string(), "{wal}");
    assert!(wal["failed_count"].is_i64() && wal["archived_count"].is_i64() && wal["failing"].is_boolean(), "{wal}");
    assert!(status["last_backup_age_secs"].as_i64().unwrap() >= 0, "{status}");

    let certificates = &status["certificates"];
    assert!(json_time(&certificates["cluster_ca_expires_at"]) - now > chrono::Duration::days(9 * 365), "{certificates}");
    let control_left = json_time(&certificates["control_expires_at"]) - now;
    assert!(control_left > chrono::Duration::days(2) && control_left <= chrono::Duration::days(3), "{certificates}");
    assert!(certificates["api_expires_at"].is_null(), "plain HTTP in this test: {certificates}");

    // Once the server's copy no longer counts (recovered elsewhere, or quarantined after the
    // server returned), the failed save at Stop is no longer open, though `save_status` stays.
    let unsaved_id = json_uuid(&unsaved["sandbox_id"]);
    sqlx::query("UPDATE sandboxes SET local_ahead_of_s3 = false WHERE id = $1")
        .bind(unsaved_id)
        .execute(&c.db)
        .await
        .unwrap();
    assert_eq!(c.get_sandbox(unsaved_id).await["save_status"], "failed");
    let attention = c.cluster_status().await["saves"]["attention"].clone();
    assert!(
        !attention.as_array().unwrap().iter().any(|s| s["sandbox_id"] == unsaved_id.to_string()),
        "{attention}"
    );
}

/// A database a newer release migrated is refused, and the refusal says what to do: an
/// upgrade that changed the schema is rolled back with the database, not with the binary alone.
#[tokio::test]
async fn control_refuses_a_database_a_newer_release_migrated() {
    let (_pg, url) = fresh_database().await;
    let db = PgPoolOptions::new().max_connections(2).connect(&url).await.unwrap();
    migrate(&db).await.unwrap();
    migrate(&db).await.unwrap();
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time)
         VALUES (9999, 'from a newer release', true, '\\x00', 1)",
    )
    .execute(&db)
    .await
    .unwrap();
    let refusal = format!("{:#}", migrate(&db).await.unwrap_err());
    assert!(refusal.starts_with("the database was migrated by a newer release (migration 9999); install that release or newer"), "{refusal}");
    assert!(!refusal.contains("restore"), "upgrades go forward: {refusal}");

    // A migration the newer release began and did not finish counts too, at a start and in
    // ortam-control check's database line, which migrates nothing.
    sqlx::query("UPDATE _sqlx_migrations SET success = false WHERE version = 9999").execute(&db).await.unwrap();
    let refusal = format!("{:#}", migrate(&db).await.unwrap_err());
    assert!(refusal.starts_with("the database was migrated by a newer release (migration 9999)"), "{refusal}");
    let dir = tempfile::tempdir().unwrap();
    let db_url_file = dir.path().join("database.url");
    ortam_proto::secret_file::replace(&db_url_file, url.as_bytes()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ortam-control"))
        .env_clear()
        .args(["--database-url-file", db_url_file.to_str().unwrap(), "check"])
        .output()
        .unwrap();
    let printed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let database = printed["checks"].as_array().unwrap().iter().find(|line| line["name"] == "database").unwrap().clone();
    assert_eq!(database["ok"], false, "{printed}");
    assert!(
        database["detail"].as_str().unwrap().starts_with("the database was migrated by a newer release (migration 9999)"),
        "{printed}"
    );
    let versions: Vec<i64> = sqlx::query_scalar("SELECT version FROM _sqlx_migrations ORDER BY version").fetch_all(&db).await.unwrap();
    assert_eq!(versions.last(), Some(&9999));
}

/// `ortam-control check --schema` answers only whether this release takes the database, reading
/// it alone: what setup.sh asks before it installs anything, and an upgrade before it stops
/// anything.
#[tokio::test]
async fn check_schema_answers_whether_this_release_takes_the_database() {
    let (_pg, url) = fresh_database().await;
    let db = PgPoolOptions::new().max_connections(2).connect(&url).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let db_url_file = dir.path().join("database.url");
    ortam_proto::secret_file::replace(&db_url_file, url.as_bytes()).unwrap();
    let ask = || {
        let out = Command::new(env!("CARGO_BIN_EXE_ortam-control"))
            .env_clear()
            .args(["--database-url-file", db_url_file.to_str().unwrap(), "check", "--schema"])
            .output()
            .unwrap();
        (out.status.code(), String::from_utf8_lossy(&out.stdout).trim().to_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let run = |sql: &'static str| {
        let db = db.clone();
        async move { sqlx::query(sql).execute(&db).await.unwrap() }
    };

    // No schema yet: older, and the question creates none.
    let (code, said, err) = ask();
    assert_eq!(code, Some(0), "{err}");
    assert!(said.starts_with("older: "), "{said}");
    let tables: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_tables WHERE schemaname = 'public'").fetch_one(&db).await.unwrap();
    assert_eq!(tables, 0, "the question migrated the database");

    migrate(&db).await.unwrap();
    let (code, said, err) = ask();
    assert_eq!(code, Some(0), "{err}");
    assert!(said.starts_with("current: "), "{said}");

    // Restored and not marked restored: another timeline than Control last served on.
    let timeline = ortam_control::restore::current_pg_timeline(&db).await.unwrap();
    sqlx::query("UPDATE cluster_state SET pg_timeline_id = $1").bind(timeline + 1).execute(&db).await.unwrap();
    let (code, said, err) = ask();
    assert_eq!(code, Some(0), "{err}");
    assert!(said.starts_with("restored: the database was restored and is not marked restored"), "{said}");
    run("UPDATE cluster_state SET pg_timeline_id = NULL").await;

    // A migration of this release that began and did not finish.
    run("UPDATE _sqlx_migrations SET success = false WHERE version = 1").await;
    let (code, said, err) = ask();
    assert_eq!(code, Some(1), "{said}");
    assert!(err.contains("migration 1 began and did not finish"), "{err}");
    run("UPDATE _sqlx_migrations SET success = true WHERE version = 1").await;

    // The same migration from another build (the same number, other contents).
    let checksum: Vec<u8> = sqlx::query_scalar("SELECT checksum FROM _sqlx_migrations WHERE version = 1").fetch_one(&db).await.unwrap();
    run("UPDATE _sqlx_migrations SET checksum = '\\x00' WHERE version = 1").await;
    let (code, said, err) = ask();
    assert_eq!(code, Some(1), "{said}");
    assert!(err.contains("migration 1 of the database is not this release's: another build applied it"), "{err}");
    let refusal = format!("{:#}", migrate(&db).await.unwrap_err());
    assert!(refusal.starts_with("migration 1 of the database is not this release's"), "{refusal}");
    sqlx::query("UPDATE _sqlx_migrations SET checksum = $1 WHERE version = 1").bind(&checksum).execute(&db).await.unwrap();

    // A newer release's migration.
    run("INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time)
         VALUES (9999, 'from a newer release', true, '\\x00', 1)")
    .await;
    let (code, said, err) = ask();
    assert_eq!(code, Some(1), "{said}");
    assert!(err.contains("the database was migrated by a newer release (migration 9999); install that release or newer"), "{err}");
}

/// An autosave records its outcome only on the run it belongs to: a failure that comes back
/// after the Sandbox moved on to another run says nothing about that run.
#[tokio::test]
async fn an_autosave_outcome_is_recorded_only_on_its_own_run() {
    let c = TestCluster::start_autosave(Duration::from_secs(3600), false).await;
    let id = c.running_sandbox("moved-on", "node-1").await;
    c.n1.behavior.lock().unwrap().snapshot_one_shot_fail = true;
    let autosave = c.inflight_autosave(id, 600).await;
    // Meanwhile the Sandbox stopped and started again: a new generation.
    sqlx::query("UPDATE sandboxes SET authoritative_generation = authoritative_generation + 1 WHERE id = $1")
        .bind(id)
        .execute(&c.db)
        .await
        .unwrap();
    assert_eq!(autosave.await.unwrap(), "failed");
    assert!(c.get_sandbox(id).await["autosave"].is_null(), "{}", c.get_sandbox(id).await);
}

mod cli;
mod cli_api;
mod openapi;
mod sizes;
mod slots;

/// A Sandbox created from another's Snapshot starts as that Sandbox's restore point: a clean
/// copy of it is redundant like any copy of a committed restore point, not unknown.
#[tokio::test]
async fn a_copy_of_a_restore_point_another_sandbox_saved_is_known() {
    let cluster = TestCluster::start(0, 0).await;
    let c = &cluster;
    let source = json_uuid(&c.create_sandbox(serde_json::json!({"name": "source", "size": "small"})).await.1["id"]);
    assert_eq!(c.start_sandbox(source, Some("node-1")).await.0, 200);
    let snapshot = send(c.http.post(c.url(&format!("/v1/sandboxes/{source}/snapshots")))).await;
    assert_eq!(snapshot.0, 201, "{}", snapshot.1);
    let saved = json_uuid(&snapshot.1["restore_point_id"]);
    let clone = c.create_sandbox(serde_json::json!({"name": "clone", "size": "small", "snapshot_id": snapshot.1["id"]})).await.1;
    let clone = json_uuid(&clone["id"]);
    assert_eq!(json_uuid(&c.get_sandbox(clone).await["restore_point_id"]), saved);
    let copy = CachedSandboxEntry { sandbox_id: clone, cluster_epoch: 1, generation: 1, restore_point_id: Some(saved), local_dirty: false, kept_mib: 0 };
    let answer = c.heartbeat_full("node-2", vec![], vec![copy], vec![]).await;
    let told = answer.delete_sandboxes.iter().find(|cmd| cmd.sandbox_id == clone).cloned();
    assert_eq!(
        told,
        Some(SandboxDeleteCmd { sandbox_id: clone, max_epoch: 1, max_generation: 1, stop_vm_only: false, purge_dirty: false, quarantine: false, saved_as: Some(saved) })
    );
}

#[tokio::test]
async fn control_tells_a_node_to_delete_a_disk_only_when_that_is_provably_safe() {
    let cluster = TestCluster::start(0, 0).await;
    let c = &cluster;
    let new_sandbox = |name: &'static str| async move {
        json_uuid(&c.create_sandbox(serde_json::json!({"name": name, "size": "small"})).await.1["id"])
    };
    let cached = |sandbox_id: Uuid, generation: i64, local_dirty: bool| CachedSandboxEntry {
        sandbox_id,
        cluster_epoch: 1,
        generation,
        restore_point_id: None,
        local_dirty,
        kept_mib: 0,
    };
    // What Control tells `node` to do about `sandbox`, given what the node reports.
    let told = |answer: &NodeHeartbeatResp, sandbox: Uuid| {
        answer.delete_sandboxes.iter().find(|cmd| cmd.sandbox_id == sandbox).cloned()
    };
    let delete = |sandbox_id, max_generation, purge_dirty| SandboxDeleteCmd {
        sandbox_id,
        max_epoch: if purge_dirty { i64::MAX } else { 1 },
        max_generation,
        stop_vm_only: false,
        purge_dirty,
        quarantine: false,
        saved_as: None,
    };

    // 1. A Sandbox the user deleted: its disk is deleted, whatever is on it.
    let deleted = new_sandbox("deleted").await;
    assert_eq!(c.start_sandbox(deleted, Some("node-2")).await.0, 200);
    let gone = c.http.delete(c.url(&format!("/v1/sandboxes/{deleted}"))).send().await.unwrap();
    assert!(gone.status().is_success());
    let answer = c.heartbeat_full("node-2", vec![], vec![cached(deleted, 1, true)], vec![]).await;
    assert_eq!(told(&answer, deleted), Some(delete(deleted, i64::MAX, true)));

    // 2. A clean copy older than what the Sandbox was saved at since, now running on another
    //    server: deleted, but never if the node finds it dirty (`purge_dirty` is off).
    let moved = new_sandbox("moved").await;
    assert_eq!(c.start_sandbox(moved, Some("node-2")).await.0, 200);
    assert_eq!(c.stop_sandbox(moved).await.0, 200);
    let (status, on_node_1) = c.start_sandbox(moved, Some("node-1")).await;
    assert_eq!(status, 200);
    let current = on_node_1["generation"].as_i64().unwrap();
    let saved = json_uuid(&c.get_sandbox(moved).await["restore_point_id"]);
    let copy = CachedSandboxEntry { restore_point_id: Some(saved), ..cached(moved, current - 1, false) };
    let answer = c.heartbeat_full("node-2", vec![], vec![copy], vec![]).await;
    assert_eq!(told(&answer, moved), Some(SandboxDeleteCmd { saved_as: Some(saved), ..delete(moved, current - 1, false) }));

    // 3. A Sandbox this database has never heard of, running or only on disk: Control cannot
    //    know what the disk is worth. The VM is stopped and the disk quarantined.
    let (unknown_vm, unknown_disk) = (Uuid::new_v4(), Uuid::new_v4());
    let answer = c
        .heartbeat_full("node-2", vec![act_report(unknown_vm, 7, "Running", None)], vec![cached(unknown_disk, 3, true)], vec![])
        .await;
    assert_eq!(told(&answer, unknown_vm), Some(SandboxDeleteCmd::quarantine(unknown_vm, 1, 7)));
    assert_eq!(told(&answer, unknown_disk), Some(SandboxDeleteCmd::quarantine(unknown_disk, i64::MAX, i64::MAX)));

    // 4. A fenced server that still reports, with the certificate it always had: the Sandbox
    //    rolled back to its restore point, and the server's disk may be newer than that. The
    //    VM is stopped and the disk quarantined, whether or not a VM is reported with it, and
    //    the same if the Sandbox has meanwhile been recovered elsewhere.
    let lost = new_sandbox("lost").await;
    assert_eq!(c.start_sandbox(lost, Some("node-1")).await.0, 200);
    assert_eq!(c.stop_sandbox(lost).await.0, 200);
    let generation = c.start_sandbox(lost, Some("node-1")).await.1["generation"].as_i64().unwrap();
    c.time_out("node-1").await;
    assert_eq!(c.http.post(c.url("/v1/nodes/node-1/fence-confirm")).send().await.unwrap().status(), 200);
    let quarantine = Some(SandboxDeleteCmd::quarantine(lost, i64::MAX, i64::MAX));
    let zombie = || vec![act_report(lost, generation, "Running", None)];
    let answer = c.heartbeat_full("node-1", zombie(), vec![cached(lost, generation, true)], vec![]).await;
    assert_eq!(told(&answer, lost), quarantine);
    assert_eq!(told(&answer, moved), None, "nothing is said about what it does not report");
    let answer = c.heartbeat_full("node-1", vec![], vec![cached(lost, generation, true)], vec![]).await;
    assert_eq!(told(&answer, lost), quarantine);
    assert_eq!(c.recover_sandbox(lost, Some("node-2")).await.0, 200);
    let answer = c.heartbeat_full("node-1", zombie(), vec![cached(lost, generation, true)], vec![]).await;
    assert_eq!(told(&answer, lost), quarantine);
    assert_eq!(c.get_sandbox(lost).await["node_id"], "node-2");

    // No answer in this test told a node to delete a disk that might be the only copy.
    assert!(!answer.delete_sandboxes.iter().any(|cmd| cmd.purge_dirty));
}

// The optional `Idempotency-Key` header.

/// The status, the body, and whether the answer says it is a stored one.
async fn send_keyed(req: reqwest::RequestBuilder, key: &str) -> (u16, serde_json::Value, bool) {
    let resp = req.header("idempotency-key", key).send().await.unwrap();
    let status = resp.status().as_u16();
    let replayed = resp.headers().get(idempotency::REPLAYED_HEADER).is_some_and(|v| v == "true");
    (status, resp.json().await.unwrap_or(serde_json::Value::Null), replayed)
}

impl TestCluster {
    /// Leaves the key as a Control that stopped after the request's work was committed and
    /// before its answer was stored would: an attempt no running Control knows, no answer.
    async fn forget_answer_as_a_stopped_control_would(&self, key: &str) {
        let changed = sqlx::query(
            "UPDATE idempotency_keys
             SET status_code = NULL, response_body = NULL, attempt = gen_random_uuid()
             WHERE idem_key = $1 AND status_code IS NOT NULL",
        )
        .bind(key)
        .execute(&self.db)
        .await
        .unwrap();
        assert_eq!(changed.rows_affected(), 1, "{key} has no stored answer");
    }

    async fn idempotency_rows(&self) -> i64 {
        self.count("SELECT count(*) FROM idempotency_keys").await
    }
}

#[tokio::test]
async fn every_mutating_route_takes_an_idempotency_key_or_says_why_not() {
    // The routes that refuse the header. docs/contract.md lists the same ones.
    let unkeyed = BTreeSet::from([("POST".to_owned(), "/v1/api-keys")]);
    let mut seen_unkeyed = BTreeSet::new();
    for route in public_routes() {
        let what = format!("{} {}", route.method, route.path);
        match route.keyed() {
            Keyed::Read => assert_eq!(route.method, Method::GET, "{what} changes something"),
            Keyed::Yes => assert_ne!(route.method, Method::GET, "{what}"),
            Keyed::No(why) => {
                assert_ne!(route.method, Method::GET, "{what}");
                assert!(why.contains("Idempotency-Key"), "{what} must say what it refuses: {why}");
                seen_unkeyed.insert((route.method.to_string(), route.path));
            }
        }
    }
    assert_eq!(seen_unkeyed, unkeyed, "a mutating route without an Idempotency-Key must be listed and documented");

    // The gate acts on the marker: every route that takes a key refuses a bad one before its
    // handler runs, an unkeyed route refuses any key, and a read ignores the header.
    let c = TestCluster::start(0, 0).await;
    let too_long = "k".repeat(idempotency::MAX_KEY_BYTES + 1);
    for route in public_routes() {
        if route.access == Access::Public {
            continue;
        }
        let url = c.url(&route.path.replace("{id}", &Uuid::new_v4().to_string()));
        let what = format!("{} {}", route.method, route.path);
        let (status, body, _) = send_keyed(c.http.request(route.method.clone(), &url), &too_long).await;
        match route.keyed() {
            Keyed::Read => assert_ne!(status, 400, "{what}: {body}"),
            Keyed::Yes => {
                assert_eq!(status, 400, "{what}: {body}");
                assert!(body["error"].as_str().unwrap().contains("Idempotency-Key must be"), "{what}: {body}");
            }
            Keyed::No(why) => {
                assert_eq!((status, body["error"].as_str()), (400, Some(why)), "{what}");
                let (status, body, _) = send_keyed(c.http.request(route.method.clone(), &url), "fine").await;
                assert_eq!((status, body["error"].as_str()), (400, Some(why)), "{what}");
            }
        }
    }
    assert_eq!(c.idempotency_rows().await, 0, "a refused or ignored key leaves no row");
}

#[tokio::test]
async fn an_idempotency_key_replays_the_first_success_and_binds_the_key_to_its_request() {
    let c = &TestCluster::start(0, 0).await;
    let sandboxes = c.url("/v1/sandboxes");
    let sandbox_count = || c.count("SELECT count(*) FROM sandboxes");
    let body = serde_json::json!({"name": "one", "size": "small"});

    // The same request again gets the first answer, and nothing is created.
    let (status, first, replayed) = send_keyed(c.http.post(&sandboxes).json(&body), "create-1").await;
    assert_eq!((status, replayed), (201, false), "{first}");
    let (status, again, replayed) = send_keyed(c.http.post(&sandboxes).json(&body), "create-1").await;
    assert_eq!((status, &again, replayed), (201, &first, true));
    // The same JSON written differently is the same request.
    let respelled = c
        .http
        .post(&sandboxes)
        .header("content-type", "application/json")
        .body("{ \"size\": \"small\",\n  \"name\": \"one\" }");
    assert_eq!(send_keyed(respelled, "create-1").await, (201, first.clone(), true));
    assert_eq!(sandbox_count().await, 1);

    // Another request under the same key is refused and does nothing.
    let other = serde_json::json!({"name": "two", "size": "small"});
    let (status, refusal, _) = send_keyed(c.http.post(&sandboxes).json(&other), "create-1").await;
    assert_eq!(status, 422, "{refusal}");
    let id = json_uuid(&first["id"]);
    let (status, _, _) = send_keyed(c.http.post(c.url(&format!("/v1/sandboxes/{id}/start"))), "create-1").await;
    assert_eq!(status, 422, "the key is bound to the request, path included");
    assert_eq!(sandbox_count().await, 1);
    assert_eq!(c.get_sandbox(id).await["state"], "Stopped");

    // Without the header every request acts, and nothing is recorded. (A request without a
    // name: a name can be taken only once.)
    let unnamed = serde_json::json!({"size": "small"});
    let rows = c.idempotency_rows().await;
    assert_eq!(c.create_sandbox(unnamed.clone()).await.0, 201);
    assert_eq!(c.create_sandbox(unnamed.clone()).await.0, 201);
    assert_eq!(sandbox_count().await, 3);
    assert_eq!(c.idempotency_rows().await, rows);

    // The key has a bounded shape; a key on a read is ignored.
    let longest = "k".repeat(idempotency::MAX_KEY_BYTES);
    assert_eq!(send_keyed(c.http.post(&sandboxes).json(&unnamed), &longest).await.0, 201);
    for bad in [format!("{longest}k"), String::new()] {
        let (status, refusal, _) = send_keyed(c.http.post(&sandboxes).json(&body), &bad).await;
        assert_eq!(status, 400, "{refusal}");
    }
    let not_ascii = c.http.post(&sandboxes).json(&body).header(
        "idempotency-key",
        reqwest::header::HeaderValue::from_bytes(b"k\xffy").unwrap(),
    );
    assert_eq!(send(not_ascii).await.0, 400);
    assert_eq!(sandbox_count().await, 4);
    let rows = c.idempotency_rows().await;
    let (status, list, replayed) = send_keyed(c.http.get(&sandboxes), "create-1").await;
    assert_eq!((status, replayed), (200, false), "{list}");
    assert_eq!(c.idempotency_rows().await, rows);

    // A body over the listener's limit is refused before anything is recorded.
    let huge = c.http.post(&sandboxes).body(vec![b' '; PUBLIC_LIMITS.body_bytes + 1]);
    assert_eq!(send_keyed(huge, "huge").await.0, 413);
    assert_eq!(c.idempotency_rows().await, rows);

    // Another organization uses the same key string for itself.
    let (other_org, theirs) = c.new_organization("second").await;
    let (status, their_first, replayed) = send_keyed(theirs.post(&sandboxes).json(&body), "create-1").await;
    assert_eq!((status, replayed), (201, false), "{their_first}");
    assert_ne!(their_first["id"], first["id"]);
    assert_eq!(send_keyed(theirs.post(&sandboxes).json(&body), "create-1").await, (201, their_first.clone(), true));
    assert_eq!(send_keyed(c.http.post(&sandboxes).json(&body), "create-1").await, (201, first.clone(), true));
    let owner: Uuid = sqlx::query_scalar("SELECT organization_id FROM sandboxes WHERE id = $1")
        .bind(json_uuid(&their_first["id"]))
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert_eq!(owner, other_org);

    // Until 24 hours have passed the key holds; after that it is new again and takes any request.
    let set_age = |age: &'static str| async move {
        sqlx::query(&format!(
            "UPDATE idempotency_keys SET created_at = now() - interval '{age}'
             WHERE idem_key = 'create-1' AND organization_id <> $1"
        ))
        .bind(other_org)
        .execute(&c.db)
        .await
        .unwrap();
    };
    let before = sandbox_count().await;
    set_age("23 hours 59 minutes").await;
    assert_eq!(send_keyed(c.http.post(&sandboxes).json(&body), "create-1").await, (201, first.clone(), true));
    assert_eq!(send_keyed(c.http.post(&sandboxes).json(&other), "create-1").await.0, 422);
    set_age("24 hours 1 second").await;
    let (status, renewed, replayed) = send_keyed(c.http.post(&sandboxes).json(&other), "create-1").await;
    assert_eq!((status, replayed), (201, false), "{renewed}");
    assert_ne!(renewed["id"], first["id"]);
    assert_eq!(sandbox_count().await, before + 1);
    assert_eq!(send_keyed(c.http.post(&sandboxes).json(&other), "create-1").await, (201, renewed, true));
    assert_eq!(send_keyed(theirs.post(&sandboxes).json(&body), "create-1").await, (201, their_first, true));

    // The cleanup deletes exactly the expired keys.
    let rows = c.idempotency_rows().await;
    assert_eq!(idempotency::delete_expired(&c.db).await.unwrap(), 0);
    sqlx::query("UPDATE idempotency_keys SET created_at = now() - interval '24 hours 1 second' WHERE organization_id = $1")
        .bind(other_org)
        .execute(&c.db)
        .await
        .unwrap();
    assert_eq!(idempotency::delete_expired(&c.db).await.unwrap(), 1);
    assert_eq!(c.idempotency_rows().await, rows - 1);
}

/// A database of the first release keeps its stored keys through the upgrade that separates
/// the keys of operator and organization keys: in an organization with operator keys a stored
/// key serves both kinds until it expires, since it does not say which one sent it.
#[tokio::test]
async fn an_upgrade_keeps_the_stored_idempotency_keys_for_the_keys_that_may_have_sent_them() {
    let (_pg, url) = fresh_database().await;
    let db = PgPoolOptions::new().max_connections(2).connect(&url).await.unwrap();
    let released = tempfile::tempdir().unwrap();
    let first = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../migrations/0001_init.sql");
    std::fs::copy(&first, released.path().join("0001_init.sql")).unwrap();
    sqlx::migrate::Migrator::new(released.path()).await.unwrap().run(&db).await.unwrap();
    let (with_operator, without) = (Uuid::new_v4(), Uuid::new_v4());
    // The bootstrap organization has both kinds of key; another has organization keys only.
    let keys = [(with_operator, "operator"), (with_operator, "org"), (without, "org")];
    for org in [with_operator, without] {
        sqlx::query("INSERT INTO organizations(id, name) VALUES ($1, 'o')").bind(org).execute(&db).await.unwrap();
        for (n, (_, scope)) in keys.iter().enumerate().filter(|(_, (of, _))| *of == org) {
            sqlx::query("INSERT INTO api_keys(id, organization_id, scope, name, token_hash) VALUES ($1, $2, $3, 'k', $4)")
                .bind(format!("k{n}"))
                .bind(org)
                .bind(scope)
                .bind(vec![0u8; 32])
                .execute(&db)
                .await
                .unwrap();
        }
        sqlx::query(
            "INSERT INTO idempotency_keys(organization_id, idem_key, request_hash, object_id, status_code, response_body)
             VALUES ($1, 'create-1', '\\x01', $1, 201, '{}')",
        )
        .bind(org)
        .execute(&db)
        .await
        .unwrap();
    }

    migrate(&db).await.unwrap();
    let rows: Vec<(Uuid, bool, Uuid, Option<i32>)> = sqlx::query_as(
        "SELECT organization_id, operator, object_id, status_code FROM idempotency_keys
         WHERE idem_key = 'create-1' ORDER BY organization_id = $1 DESC, operator",
    )
    .bind(with_operator)
    .fetch_all(&db)
    .await
    .unwrap();
    assert_eq!(
        rows,
        vec![
            (with_operator, false, with_operator, Some(201)),
            (with_operator, true, with_operator, Some(201)),
            (without, false, without, Some(201)),
        ]
    );
}

#[tokio::test]
async fn operator_and_organization_keys_never_share_an_idempotency_key_and_no_key_secret_is_stored() {
    let c = TestCluster::start(0, 0).await;
    let org = c.org_key_in_bootstrap_organization().await;
    let (_, sbx) = c.create_sandbox(serde_json::json!({"name": "v", "size": "small"})).await;
    let start = c.url(&format!("/v1/sandboxes/{}/start", json_uuid(&sbx["id"])));
    let host_fields = |value: &serde_json::Value| {
        let mut keys = BTreeSet::new();
        json_keys(value, &mut keys);
        keys.into_iter().filter(|k| auth::HOST_FIELDS.contains(&k.as_str())).collect::<BTreeSet<_>>()
    };

    // The operator key made the request. The organization key of the same organization does
    // not get the operator's answer under the same key: its request runs as its own.
    let (status, by_operator, _) = send_keyed(c.http.post(&start), "start-1").await;
    assert_eq!(status, 200, "{by_operator}");
    assert!(host_fields(&by_operator).contains("node_id"), "{by_operator}");
    let (status, by_org, replayed) = send_keyed(org.post(&start), "start-1").await;
    assert_eq!((status, replayed), (200, false), "{by_org}");
    assert_eq!(host_fields(&by_org), BTreeSet::new(), "{by_org}");
    // Each one's retry gets its own answer, in its own view.
    assert_eq!(send_keyed(c.http.post(&start), "start-1").await, (200, by_operator.clone(), true));
    assert_eq!(send_keyed(org.post(&start), "start-1").await, (200, by_org.clone(), true));

    // The organization key cannot take a key first that the operator key then uses for
    // another request.
    let stop = c.url(&format!("/v1/sandboxes/{}/stop", json_uuid(&sbx["id"])));
    assert_eq!(send_keyed(org.post(&stop), "stop-1").await.0, 200);
    let (status, started, replayed) = send_keyed(c.http.post(&start), "stop-1").await;
    assert_eq!((status, replayed), (200, false), "{started}");
    // The stored Stop is not run again by its retry.
    let (status, _, replayed) = send_keyed(org.post(&stop), "stop-1").await;
    assert_eq!((status, replayed), (200, true));
    assert_eq!(send(org.get(c.url(&format!("/v1/sandboxes/{}", json_uuid(&sbx["id"]))))).await.1["state"], "Running");

    // Creating an API key takes no Idempotency-Key, so its secret is never stored. With the
    // header nothing is created.
    let api_keys = c.url("/v1/api-keys");
    let key_count = || c.count("SELECT count(*) FROM api_keys");
    let before = key_count().await;
    let (status, refusal, _) = send_keyed(org.post(&api_keys).json(&serde_json::json!({"name": "n"})), "key-1").await;
    assert_eq!(status, 400, "{refusal}");
    assert_eq!(key_count().await, before);
    let (status, created) = send(org.post(&api_keys).json(&serde_json::json!({"name": "n"}))).await;
    assert_eq!(status, 201);
    let secret = created["key"].as_str().unwrap();
    assert!(secret.starts_with("ortam_"));
    // Revoking one does take a key.
    let revoke = c.url(&format!("/v1/api-keys/{}", created["id"].as_str().unwrap()));
    let (status, revoked, _) = send_keyed(org.delete(&revoke), "revoke-1").await;
    assert_eq!(status, 200, "{revoked}");
    assert_eq!(send_keyed(org.delete(&revoke), "revoke-1").await, (200, revoked, true));
    let stored: Vec<(String, String)> =
        sqlx::query_as("SELECT idem_key, response_body::text FROM idempotency_keys WHERE response_body IS NOT NULL")
            .fetch_all(&c.db)
            .await
            .unwrap();
    assert_eq!(stored.len(), 5, "{stored:?}");
    for (key, body) in &stored {
        assert!(!body.contains("ortam_"), "{key} stored an API key: {body}");
        assert_ne!(key, "key-1");
    }
}

#[tokio::test]
async fn one_request_runs_at_a_time_under_a_key_and_finishes_without_its_client() {
    let c = &TestCluster::start(0, 0).await;
    let sandboxes = c.url("/v1/sandboxes");

    // Many copies of one Create at once: one Sandbox. Each copy is told it is still running
    // or gets the one answer.
    let body = serde_json::json!({"name": "many", "size": "small"});
    let copies = (0..12).map(|_| send_keyed(c.http.post(&sandboxes).json(&body), "many"));
    let answers = futures_util::future::join_all(copies).await;
    let created: BTreeSet<String> =
        answers.iter().filter(|a| a.0 == 201).map(|a| a.1["id"].to_string()).collect();
    assert_eq!(created.len(), 1, "{answers:?}");
    assert_eq!(answers.iter().filter(|a| a.0 == 201 && !a.2).count(), 1, "one copy ran: {answers:?}");
    assert!(answers.iter().all(|a| a.0 == 201 || a.0 == 409), "{answers:?}");
    assert_eq!(c.count("SELECT count(*) FROM sandboxes").await, 1);

    // A Stop the node holds. Its client leaves; the same request is told it is still running.
    let id = c.running_sandbox("held", "node-1").await;
    let stop = c.url(&format!("/v1/sandboxes/{id}/stop"));
    let node_hold = Arc::new(tokio::sync::Semaphore::new(0));
    c.n1.behavior.lock().unwrap().stop_hold = Some(node_hold.clone());
    let caller = tokio::spawn(c.http.post(&stop).header("idempotency-key", "stop").send());
    wait_for("the Stop to be admitted", || async { c.get_sandbox(id).await["state"] == "Stopping" }).await;
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());

    let running = c.http.post(&stop).header("idempotency-key", "stop").send().await.unwrap();
    assert_eq!(running.status(), 409);
    assert_eq!(running.headers()["retry-after"], "1");
    assert!(running.headers().get(idempotency::REPLAYED_HEADER).is_none());
    // Another request under the key is told so, running or not.
    let (status, _, _) = send_keyed(c.http.post(c.url(&format!("/v1/sandboxes/{id}/start"))), "stop").await;
    assert_eq!(status, 422);
    // The key does not expire under the running request: its retry starts no second one, and
    // the cleanup leaves the row.
    let set_created = |at: &'static str| async move {
        sqlx::query(&format!("UPDATE idempotency_keys SET created_at = {at} WHERE idem_key = 'stop'"))
            .execute(&c.db)
            .await
            .unwrap();
    };
    set_created("now() - interval '25 hours'").await;
    assert_eq!(send_keyed(c.http.post(&stop), "stop").await.0, 409);
    assert_eq!(idempotency::delete_expired(&c.db).await.unwrap(), 0);
    set_created("now()").await;

    // The Stop ends without its client, and its answer is there for the retry.
    node_hold.add_permits(1);
    wait_for("the Stop's answer to be stored", || async {
        c.count("SELECT count(*) FROM idempotency_keys WHERE idem_key = 'stop' AND status_code = 200").await == 1
    })
    .await;
    c.n1.behavior.lock().unwrap().stop_hold = None;
    let (status, stopped, replayed) = send_keyed(c.http.post(&stop), "stop").await;
    assert_eq!((status, replayed), (200, true), "{stopped}");
    assert_eq!(stopped["state"], "Stopped", "{stopped}");
    assert_eq!(
        c.count("SELECT count(*) FROM activations WHERE end_reason IS NOT NULL").await,
        1,
        "the Stop ran once"
    );
}

#[tokio::test]
async fn a_retry_after_a_lost_answer_or_a_failure_never_creates_or_runs_anything_twice() {
    let c = &TestCluster::start(0, 0).await;
    let sandboxes = c.url("/v1/sandboxes");
    let count = |table: &'static str| async move { c.count(&format!("SELECT count(*) FROM {table}")).await };

    // Control stopped after the Sandbox was created and before the answer was stored: the
    // retry answers with that Sandbox.
    let body = serde_json::json!({"name": "c", "size": "small", "protected": true, "isolated": true});
    let (status, first, _) = send_keyed(c.http.post(&sandboxes).json(&body), "create").await;
    assert_eq!(status, 201, "{first}");
    c.forget_answer_as_a_stopped_control_would("create").await;
    let (status, retried, replayed) = send_keyed(c.http.post(&sandboxes).json(&body), "create").await;
    assert_eq!((status, &retried, replayed), (201, &first, false));
    assert_eq!((&retried["isolated"], &retried["protected"]), (&serde_json::json!(true), &serde_json::json!(true)));
    assert_eq!(c.get_sandbox(json_uuid(&retried["id"])).await["isolated"], true);
    assert_eq!(count("sandboxes").await, 1);
    // That answer is stored now.
    assert_eq!(send_keyed(c.http.post(&sandboxes).json(&body), "create").await, (201, first.clone(), true));

    // The same for a Sandbox created from a Snapshot, for the Snapshot, and for an Execution.
    let id = json_uuid(&first["id"]);
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    let snapshots = c.url(&format!("/v1/sandboxes/{id}/snapshots"));
    let (status, snapshot, _) = send_keyed(c.http.post(&snapshots), "snapshot").await;
    assert_eq!(status, 201, "{snapshot}");
    c.forget_answer_as_a_stopped_control_would("snapshot").await;
    let (status, retried, replayed) = send_keyed(c.http.post(&snapshots), "snapshot").await;
    assert_eq!((status, replayed), (201, false), "{retried}");
    for field in ["id", "state", "restore_point_id"] {
        assert_eq!(retried[field], snapshot[field], "{field}");
    }
    assert_eq!((count("snapshots").await, c.n1.snapshot_reqs.lock().unwrap().len()), (1, 1));

    let clone = serde_json::json!({"name": "clone", "size": "small", "snapshot_id": snapshot["id"]});
    let (status, cloned, _) = send_keyed(c.http.post(&sandboxes).json(&clone), "clone").await;
    assert_eq!(status, 201, "{cloned}");
    c.forget_answer_as_a_stopped_control_would("clone").await;
    // The Snapshot is gone meanwhile; the retry still answers with the Sandbox made from it.
    let deleted = send(c.http.delete(c.url(&format!("/v1/snapshots/{}", json_uuid(&snapshot["id"]))))).await;
    assert_eq!(deleted.0, 200, "{}", deleted.1);
    assert_eq!(send_keyed(c.http.post(&sandboxes).json(&clone), "clone").await, (201, cloned, false));
    assert_eq!(count("sandboxes").await, 2);

    let executions = c.url(&format!("/v1/sandboxes/{id}/executions"));
    let command = serde_json::json!({"argv": ["/bin/sleep", "600"]});
    let exec_calls = || c.n1.exec_calls.load(Ordering::SeqCst);
    let (status, execution, _) = send_keyed(c.http.post(&executions).json(&command), "exec").await;
    assert_eq!(status, 202, "{execution}");
    c.forget_answer_as_a_stopped_control_would("exec").await;
    let (status, retried, replayed) = send_keyed(c.http.post(&executions).json(&command), "exec").await;
    assert_eq!((status, &retried, replayed), (202, &execution, false));
    assert_eq!((count("executions").await, exec_calls()), (1, 1));

    // A launch whose result Control never learned answers 502 and is not stored. The command
    // may be running, so the retry does not launch it again: it answers with the Execution.
    c.n1.behavior.lock().unwrap().hang_up = true;
    let (status, failed, _) = send_keyed(c.http.post(&executions).json(&command), "exec-lost").await;
    assert_eq!(status, 502, "{failed}");
    c.n1.behavior.lock().unwrap().hang_up = false;
    let (status, retried, replayed) = send_keyed(c.http.post(&executions).json(&command), "exec-lost").await;
    assert_eq!((status, replayed), (202, false), "{retried}");
    assert_eq!(retried["outcome"], "unknown", "{retried}");
    assert_eq!((count("executions").await, exec_calls()), (2, 1));
    // One that could not be sent did not happen, and Control knows it.
    let n1_addr = c.n1_addr.clone();
    c.set_rpc_addr("node-1", &dead_addr().await).await;
    let (status, failed, _) = send_keyed(c.http.post(&executions).json(&command), "exec-unsent").await;
    assert_eq!(status, 502, "{failed}");
    c.set_rpc_addr("node-1", &n1_addr).await;
    let (status, retried, _) = send_keyed(c.http.post(&executions).json(&command), "exec-unsent").await;
    assert_eq!((status, &retried["outcome"], &retried["finished"]), (202, &"launch_failed".into(), &true.into()), "{retried}");
    assert_eq!((count("executions").await, exec_calls()), (3, 1));
    // A retry of an Execution that exists does not wake its stopped Sandbox either.
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    c.forget_answer_as_a_stopped_control_would("exec").await;
    assert_eq!(send_keyed(c.http.post(&executions).json(&command), "exec").await.0, 202);
    assert_eq!(c.get_sandbox(id).await["state"], "Stopped");
    assert_eq!((count("executions").await, exec_calls()), (3, 1));

    // A failure is not stored: the retry runs again, and can succeed.
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    c.n1.behavior.lock().unwrap().snapshot_one_shot_fail = true;
    let (status, failed, _) = send_keyed(c.http.post(&snapshots), "snapshot-2").await;
    assert_eq!(status, 502, "{failed}");
    assert_eq!(count("snapshots").await, 1);
    let (status, saved, replayed) = send_keyed(c.http.post(&snapshots), "snapshot-2").await;
    assert_eq!((status, replayed), (201, false), "{saved}");
    assert_eq!(count("snapshots").await, 2);
    assert_eq!(send_keyed(c.http.post(&snapshots), "snapshot-2").await, (201, saved, true));
    // Neither is a refusal: once the Sandbox can be snapshotted, the same request works.
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    let (status, refused, _) = send_keyed(c.http.post(&snapshots), "snapshot-3").await;
    assert_eq!(status, 409, "{refused}");
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    // Nor does an attempt that never ended and made nothing block the key: Control stopped
    // before the request did anything, or could not write the row when it ended.
    sqlx::query("UPDATE idempotency_keys SET attempt = gen_random_uuid() WHERE idem_key = 'snapshot-3'")
        .execute(&c.db)
        .await
        .unwrap();
    assert_eq!(send_keyed(c.http.post(&snapshots), "snapshot-3").await.0, 201);
    assert_eq!(count("snapshots").await, 3);
    assert_eq!(
        c.count("SELECT count(*) FROM idempotency_keys WHERE attempt IS NOT NULL").await,
        0,
        "no attempt is left running"
    );
}

impl TestCluster {
    fn stub(&self, node_id: &str) -> &StubNodeState {
        if node_id == "node-1" { &self.n1 } else { &self.n2 }
    }

    /// What a heartbeat of `node_id` says its stub, if it has one, holds. The quarantined disks it
    /// reports are in quarantine there. A node reports a cluster epoch newer than its own only
    /// after its restore fence, which moved every local disk it had into quarantine (ADR 0011
    /// Decision 1): its Sandboxes have no local disk there any more.
    fn note_reported(&self, node_id: &str, observed_cluster_epoch: i64, reports: &[QuarantinedDiskReport]) {
        if node_id != "node-1" && node_id != "node-2" {
            return;
        }
        let stub = self.stub(node_id);
        if stub.fence_epoch.fetch_max(observed_cluster_epoch, Ordering::SeqCst) < observed_cluster_epoch {
            stub.disks.lock().unwrap().clear();
            stub.sidecar_gens.lock().unwrap().clear();
        }
        stub.quarantined.lock().unwrap().extend(reports.iter().map(|q| (q.quarantine_id, q.sandbox_id)));
    }

    /// A heartbeat of `node_id` as its stub stands: the pool's free space, the local disks and
    /// the test base, plus the activations and quarantined disks given.
    async fn report_disks(
        &self,
        node_id: &str,
        activations: Vec<NodeActivationReport>,
        quarantined_disks: Vec<QuarantinedDiskReport>,
    ) -> NodeHeartbeatResp {
        self.note_reported(node_id, 1, &quarantined_disks);
        let stub = self.stub(node_id);
        let cached_sandboxes = stub
            .disks
            .lock()
            .unwrap()
            .iter()
            .map(|(id, d)| CachedSandboxEntry {
                sandbox_id: *id,
                cluster_epoch: 1,
                generation: d.generation,
                restore_point_id: d.restore_point_id,
                local_dirty: d.dirty,
                // What the node does not report as free on account of this disk.
                kept_mib: if activations.iter().any(|a| a.sandbox_id == *id) { 0 } else { d.mib },
            })
            .collect();
        let (free_disk_mib, space_stamp) = stub.measure_pool();
        let req = NodeHeartbeatReq {
            free_disk_mib,
            wipe_debt_mib: *stub.wipe_debt_mib.lock().unwrap(),
            total_disk_mib: stub.pool_total_mib.load(Ordering::SeqCst),
            space_stamp,
            activations,
            cached_sandboxes,
            quarantined_disks,
            bases: vec![HeldBase {
                version: TEST_BASE.into(),
                sha256: TEST_BASE_SHA256.into(),
            }],
            ..empty_heartbeat(1, None)
        };
        let resp = self.internal(node_id, "/internal/v1/nodes/heartbeat").json(&req).send().await.unwrap();
        assert_eq!(resp.status(), 200);
        resp.json().await.unwrap()
    }

    /// A Sandbox that ran on `node` and was stopped there with its disk saved; the disk takes
    /// `mib` of the node's pool.
    /// A report of the node's disks whose answer the stub acts on as a node does: a disk Control
    /// deletes or quarantines is gone from it.
    async fn settle_disks(&self, node_id: &str) {
        let answer = self.report_disks(node_id, vec![], vec![]).await;
        let stub = self.stub(node_id);
        for cmd in answer.delete_sandboxes.iter().filter(|cmd| cmd.quarantine || !cmd.stop_vm_only) {
            stub.disks.lock().unwrap().remove(&cmd.sandbox_id);
            stub.sidecar_gens.lock().unwrap().remove(&cmd.sandbox_id);
        }
    }

    async fn stopped_sandbox(&self, name: &str, node: &str, mib: i64) -> Uuid {
        let id = self.running_sandbox(name, node).await;
        let (status, stopped) = self.stop_sandbox(id).await;
        assert_eq!((status, stopped["save_status"].as_str()), (200, Some("current")), "{stopped}");
        self.stub(node).disks.lock().unwrap().get_mut(&id).unwrap().mib = mib;
        id
    }

    async fn new_sandbox(&self, name: &str, size: &str) -> Uuid {
        self.new_sandbox_with(serde_json::json!({"name": name, "size": size})).await
    }

    async fn new_sandbox_with(&self, body: serde_json::Value) -> Uuid {
        let (status, sbx) = self.create_sandbox(body).await;
        assert_eq!(status, 201, "{sbx}");
        json_uuid(&sbx["id"])
    }

    fn set_pool_free(&self, node: &str, mib: i64) {
        *self.stub(node).pool_free_mib.lock().unwrap() = mib;
    }

    fn disks_on(&self, node: &str) -> BTreeSet<Uuid> {
        self.stub(node).disks.lock().unwrap().keys().copied().collect()
    }

    /// The Sandboxes each eviction request to `node` named, in order.
    fn evictions_asked(&self, node: &str) -> Vec<Vec<Uuid>> {
        let reqs = self.stub(node).evict_reqs.lock().unwrap();
        reqs.iter().map(|r| r.disks.iter().map(|d| d.sandbox_id).collect()).collect()
    }

    async fn reserved_disk_mib(&self, node: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT COALESCE(SUM(reserved_disk_mib), 0)::bigint FROM activations WHERE node_id = $1 AND ended_at IS NULL",
        )
        .bind(node)
        .fetch_one(&self.db)
        .await
        .unwrap()
    }
}

const SMALL_MIB: i64 = 20 * 1024;
const MEDIUM_MIB: i64 = 40 * 1024;

/// The room Sandboxes with these disks need on one node, with its two lanes not made yet
/// (ADR 0025, point 9).
fn room(disks_mib: &[i64]) -> i64 {
    ortam_proto::disk_room_needed_mib(disks_mib.iter().sum(), disks_mib.iter().copied().max().unwrap_or(0), &[0, 0])
}

/// A clean copy of a restore point Control committed, on a node the Sandbox has moved on from, is
/// replaced by a cold Start there at once (Control names it in the Start, from the Stop it
/// committed): no wait for a report.
#[tokio::test]
async fn a_cold_start_replaces_a_clean_copy_of_a_committed_restore_point_at_once() {
    let c = TestCluster::start(0, 0).await;
    let s = c.stopped_sandbox("s", "node-1", SMALL_MIB).await;
    // No report of node-1's disks comes in between: its copy is saved as that Stop's restore point.
    let first = c.n1.disks.lock().unwrap()[&s].restore_point_id;
    // The Sandbox runs on node-2 and is saved there: node-1's copy is of an older restore point.
    assert_eq!(c.start_sandbox(s, Some("node-2")).await.0, 200);
    assert_eq!(c.stop_sandbox(s).await.0, 200);
    assert_ne!(json_uuid(&c.get_sandbox(s).await["restore_point_id"]), first.unwrap());
    let (status, body) = c.start_sandbox(s, Some("node-1")).await;
    assert_eq!(status, 200, "{body}");
    assert!(c.n1.last_start_req.lock().unwrap().clone().unwrap().replaceable_saved_as.contains(&first.unwrap()));
}

/// The restore point the node reported its clean disk saved as counts too, when Control committed
/// it, also beside another one Control committed of a run there: both are named.
#[tokio::test]
async fn a_cold_start_also_replaces_a_disk_saved_as_the_committed_restore_point_the_node_reported() {
    let c = TestCluster::start(0, 0).await;
    let s = c.stopped_sandbox("s", "node-1", SMALL_MIB).await;
    let other = c.stopped_sandbox("other", "node-2", SMALL_MIB).await;
    let committed_elsewhere = json_uuid(&c.get_sandbox(other).await["restore_point_id"]);
    // node-1's disk of s is saved as a committed restore point other than the last one Control
    // committed of a run of s there (as after a save that found nothing changed against it).
    c.n1.disks.lock().unwrap().get_mut(&s).unwrap().restore_point_id = Some(committed_elsewhere);
    c.report_disks("node-1", vec![], vec![]).await;
    assert_eq!(c.start_sandbox(s, Some("node-2")).await.0, 200);
    assert_eq!(c.stop_sandbox(s).await.0, 200);
    let (status, body) = c.start_sandbox(s, Some("node-1")).await;
    assert_eq!(status, 200, "{body}");
    assert!(c.n1.last_start_req.lock().unwrap().clone().unwrap().replaceable_saved_as.contains(&committed_elsewhere));
}

/// A disk saved as a restore point Control never committed (a save whose answer was lost) is
/// not replaced by a cold Start: the node answers `503 disk_being_settled`, the Start is undone,
/// the next report quarantines the disk, and the Start asked again goes through.
#[tokio::test]
async fn a_cold_start_waits_while_control_settles_a_disk_saved_as_an_unknown_restore_point() {
    let c = TestCluster::start(0, 0).await;
    let s = c.stopped_sandbox("s", "node-1", SMALL_MIB).await;
    let lost_save = Uuid::new_v4();
    c.n1.disks.lock().unwrap().get_mut(&s).unwrap().restore_point_id = Some(lost_save);
    let (status, body) = c.start_sandbox(s, Some("node-1")).await;
    assert_eq!(status, 503, "{body}");
    assert!(body["error"].as_str().unwrap().starts_with("disk_being_settled"), "{body}");
    assert_eq!(c.get_sandbox(s).await["state"], "Stopped", "the Start is undone");
    let answer = c.report_disks("node-1", vec![], vec![]).await;
    let told = answer.delete_sandboxes.iter().find(|cmd| cmd.sandbox_id == s).cloned().unwrap();
    assert!(told.quarantine, "{told:?}");
    // The node quarantines it: the Start asked again restores from storage.
    c.n1.disks.lock().unwrap().remove(&s);
    let (status, body) = c.start_sandbox(s, Some("node-1")).await;
    assert_eq!(status, 200, "{body}");
}

/// Room that is being wiped is room to come (ADR 0025, point 9): a Start that fits only with it
/// goes to the node with no eviction, and the node's `503` while it still waits for the wipe is
/// passed on as `503` `space_being_cleared`, with the Start undone. Room that is neither free
/// nor being wiped is made by evicting, as before.
#[tokio::test]
async fn room_being_wiped_is_room_to_come_and_a_node_that_waits_for_it_is_answered_503() {
    let c = TestCluster::start(0, 0).await;
    let saved = c.stopped_sandbox("saved", "node-1", SMALL_MIB).await;
    c.set_pool_free("node-2", 0);
    c.report_disks("node-2", vec![], vec![]).await;
    c.set_pool_free("node-1", room(&[SMALL_MIB]) - 10_000);
    *c.n1.wipe_debt_mib.lock().unwrap() = 10_000;
    c.report_disks("node-1", vec![], vec![]).await;

    let d = c.new_sandbox("d", "small").await;
    c.n1.behavior.lock().unwrap().start_try_later = Some(ortam_proto::SPACE_BEING_CLEARED);
    // With the node's estimate of when the room is wiped as `Retry-After`, also for an
    // organization key, whose answer says less.
    let org = c.org_key_in_bootstrap_organization().await;
    for client in [&c.http, &org] {
        let answer = client.post(format!("{}/v1/sandboxes/{d}/start", c.base_url)).send().await.unwrap();
        let (status, retry_after) = (answer.status().as_u16(), answer.headers().get("retry-after").cloned());
        let body: serde_json::Value = answer.json().await.unwrap();
        assert_eq!((status, retry_after.as_ref().map(|v| v.to_str().unwrap())), (503, Some("37")), "{body}");
        assert!(body.get("retry_after_secs").is_none(), "{body}");
    }
    let (status, body) = c.start_sandbox(d, None).await;
    assert_eq!(status, 503, "{body}");
    assert!(body["error"].as_str().unwrap().starts_with("space_being_cleared"), "{body}");
    assert_eq!(c.get_sandbox(d).await["state"], "Stopped", "the Start is undone");
    assert_eq!(c.reserved_disk_mib("node-1").await, 0);
    // A disk of the Sandbox there waits for Control's table: the same `503` with the node's
    // time to ask again, which the CLI waits for, not a failed Start.
    c.n1.behavior.lock().unwrap().start_try_later = Some(ortam_proto::DISK_BEING_SETTLED);
    let answer = c.http.post(format!("{}/v1/sandboxes/{d}/start", c.base_url)).send().await.unwrap();
    let (status, retry_after) = (answer.status().as_u16(), answer.headers().get("retry-after").cloned());
    let body: serde_json::Value = answer.json().await.unwrap();
    assert_eq!((status, retry_after.as_ref().map(|v| v.to_str().unwrap())), (503, Some("37")), "{body}");
    assert!(body["error"].as_str().unwrap().starts_with("disk_being_settled"), "{body}");
    assert_eq!(c.get_sandbox(d).await["state"], "Stopped", "the Start is undone");
    // A node that does not know the cluster's endpoints yet: the same, under its own word.
    c.n1.behavior.lock().unwrap().start_try_later = Some(ortam_proto::CLUSTER_ENDPOINTS_NOT_KNOWN);
    let (status, body) = c.start_sandbox(d, None).await;
    assert_eq!(status, 503, "{body}");
    let refused = body["error"].as_str().unwrap();
    assert!(refused.starts_with("cluster_endpoints_not_known") && !refused.contains("wiping"), "{body}");
    assert_eq!(c.get_sandbox(d).await["state"], "Stopped", "the Start is undone");
    // The wipe is done: the same Start goes through, and nothing was evicted for it.
    c.n1.behavior.lock().unwrap().start_try_later = None;
    let (status, body) = c.start_sandbox(d, None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(c.evictions_asked("node-1"), Vec::<Vec<Uuid>>::new());
    assert!(c.disks_on("node-1").contains(&saved));

    // Without the room being wiped, the same shortfall is made up by evicting the saved disk.
    assert_eq!(c.stop_sandbox(d).await.0, 200);
    let e = c.new_sandbox("e", "small").await;
    c.set_pool_free("node-1", room(&[SMALL_MIB]) - 10_000);
    *c.n1.wipe_debt_mib.lock().unwrap() = 0;
    c.report_disks("node-1", vec![], vec![]).await;
    let (status, body) = c.start_sandbox(e, Some("node-1")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(c.evictions_asked("node-1").concat().first(), Some(&saved));
}

/// What a server is wiping, how long that takes on drives that are not busy otherwise, and why
/// its wipe does not go on, as its heartbeat tells, in the list of servers and in the cluster
/// status.
#[tokio::test]
async fn a_servers_wipe_debt_its_eta_and_a_stalled_wipe_are_shown() {
    let c = TestCluster::start(0, 0).await;
    let (free_disk_mib, space_stamp) = c.n1.measure_pool();
    let stalled = "stalled: the wipe did nothing for 130 s";
    let report = NodeHeartbeatReq {
        free_disk_mib,
        space_stamp,
        wipe_debt_mib: 20_480,
        wipe_eta_secs: 202,
        wipe_fault: Some(stalled.into()),
        ..empty_heartbeat(1, None)
    };
    assert_eq!(c.internal("node-1", "/internal/v1/nodes/heartbeat").json(&report).send().await.unwrap().status(), 200);
    let (_, listed) = send(c.http.get(c.url("/v1/nodes"))).await;
    let listed = listed["nodes"].as_array().unwrap().iter().find(|n| n["id"] == "node-1").unwrap().clone();
    let status = c.cluster_status().await;
    let in_status = status["nodes"].as_array().unwrap().iter().find(|n| n["node_id"] == "node-1").unwrap().clone();
    for shown in [listed, in_status] {
        let wipe = (shown["wipe_debt_mib"].clone(), shown["wipe_eta_secs"].clone(), shown["wipe_fault"].clone());
        assert_eq!(wipe, (serde_json::json!(20_480), serde_json::json!(202), serde_json::json!(stalled)), "{shown}");
    }
}

/// A node whose room for the Start is still being wiped is chosen before a node that has the room
/// free but would refuse the Start for its network.
#[tokio::test]
async fn a_node_with_room_being_wiped_comes_before_one_that_would_refuse_the_start() {
    let c = TestCluster::start(0, 0).await;
    c.set_pool_free("node-1", room(&[SMALL_MIB]) - 10_000);
    *c.n1.wipe_debt_mib.lock().unwrap() = 10_000;
    c.report_disks("node-1", vec![], vec![]).await;
    let (free_disk_mib, space_stamp) = c.n2.measure_pool();
    let faulty = NodeHeartbeatReq { free_disk_mib, space_stamp, network_fault: Some("the network table could not be set".into()), ..empty_heartbeat(1, None) };
    assert_eq!(c.internal("node-2", "/internal/v1/nodes/heartbeat").json(&faulty).send().await.unwrap().status(), 200);
    let d = c.new_sandbox("d", "small").await;
    let (status, body) = c.start_sandbox(d, None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(c.get_sandbox(d).await["node_id"], "node-1");
}

/// A node without a free VM slot is not asked to evict for a Start: the room would be of no
/// use there. The Start is refused for disk, which the node with a slot lacks.
#[tokio::test]
async fn a_node_without_a_vm_slot_is_not_asked_to_evict_for_a_start() {
    let c = TestCluster::start(0, 0).await;
    let saved = c.stopped_sandbox("saved", "node-1", 2048).await;
    c.set_pool_free("node-1", 0);
    c.set_pool_free("node-2", 0);
    c.report_disks("node-1", vec![], vec![]).await;
    c.report_disks("node-2", vec![], vec![]).await;
    sqlx::query("UPDATE nodes SET vm_slots = 0 WHERE id = 'node-1'").execute(&c.db).await.unwrap();
    let d = c.new_sandbox("d", "small").await;
    let (status, body) = c.start_sandbox(d, None).await;
    assert_eq!(status, 507, "{body}");
    assert!(body["error"].as_str().unwrap().starts_with("insufficient_disk_capacity"), "{body}");
    assert_eq!(c.evictions_asked("node-1"), Vec::<Vec<Uuid>>::new());
    assert!(c.disks_on("node-1").contains(&saved));
}

/// A Lost Sandbox's clean copy of its committed restore point is a cache too: a node short of room
/// evicts it, after every ordinary saved disk, and the recovery restores from storage.
#[tokio::test]
async fn a_lost_sandboxs_clean_copy_is_evicted_last_and_its_recovery_restores_from_storage() {
    let c = TestCluster::start(0, 0).await;
    let lost = c.stopped_sandbox("lost", "node-1", 2048).await;
    let warm = c.stopped_sandbox("warm", "node-1", 2048).await;
    let saved = c.get_sandbox(lost).await["restore_point_id"].clone();
    // As a Start that timed out leaves it: Lost, rolled back to its restore point, nothing newer.
    sqlx::query("UPDATE sandboxes SET state = 'Lost', recovery_state = 'rollback_to_restore_point' WHERE id = $1")
        .bind(lost)
        .execute(&c.db)
        .await
        .unwrap();
    // Short of more than one saved disk takes: both go, the Lost copy named last.
    c.set_pool_free("node-1", room(&[SMALL_MIB]) - 3_000);
    c.report_disks("node-1", vec![], vec![]).await;
    c.report_disks("node-2", vec![], vec![]).await;
    let d = c.new_sandbox("d", "small").await;
    let (status, started) = c.start_sandbox(d, Some("node-1")).await;
    assert_eq!(status, 200, "{started}");
    assert_eq!(c.evictions_asked("node-1"), [vec![warm, lost]]);
    assert!(!c.disks_on("node-1").contains(&lost) && !c.disks_on("node-1").contains(&warm));
    // Its recovery restores the committed restore point from storage.
    let recovered = send(c.http.post(c.url(&format!("/v1/sandboxes/{lost}/start"))).json(&serde_json::json!({"recover": true}))).await;
    assert_eq!(recovered.0, 200, "{}", recovered.1);
    assert_eq!(recovered.1["restored_from_s3"], true, "{}", recovered.1);
    assert_eq!(c.get_sandbox(lost).await["restore_point_id"], saved);
}

#[tokio::test]
async fn a_start_that_lacks_room_evicts_the_least_recently_used_saved_disk_and_the_evicted_sandbox_starts_cold() {
    let c = TestCluster::start(0, 0).await;
    let a = c.stopped_sandbox("a", "node-1", 2048).await;
    let b = c.stopped_sandbox("b", "node-1", 2048).await;
    let keep = c.stopped_sandbox("keep", "node-1", 2048).await;
    c.set_pool_free("node-1", room(&[SMALL_MIB]) - 1_480);
    c.report_disks("node-1", vec![], vec![]).await;
    c.report_disks("node-2", vec![], vec![]).await;

    // Status says how the next Start gets its disk. Only an operator sees on which server.
    let org = c.org_key_in_bootstrap_organization().await;
    let (_, org_view) = send(org.get(c.url(&format!("/v1/sandboxes/{a}")))).await;
    assert_eq!(org_view["next_start"], "warm", "{org_view}");
    assert!(org_view.get("node_id").is_none(), "{org_view}");
    let operator_view = c.get_sandbox(a).await;
    assert_eq!((operator_view["next_start"].as_str(), operator_view["node_id"].as_str()), (Some("warm"), Some("node-1")));

    // 1,480 MiB short of what a 20 GiB disk needs: the oldest saved disk goes, and no more than that.
    let d = c.new_sandbox("d", "small").await;
    let (status, started) = c.start_sandbox(d, Some("node-1")).await;
    assert_eq!(status, 200, "{started}");
    assert_eq!(c.evictions_asked("node-1"), [vec![a, b, keep]]);
    let asked = c.n1.evict_reqs.lock().unwrap()[0].clone();
    assert_eq!((asked.want_free_mib, asked.cluster_epoch), (room(&[SMALL_MIB]), 1));
    assert_eq!(c.disks_on("node-1"), BTreeSet::from([b, keep, d]));
    assert_eq!(*c.n1.pool_free_mib.lock().unwrap(), room(&[SMALL_MIB]) + 568);
    assert_eq!(c.reserved_disk_mib("node-1").await, SMALL_MIB);

    // The evicted Sandbox is Stopped as before, saved, and now starts cold; the others warm.
    let evicted = c.get_sandbox(a).await;
    assert_eq!(
        (evicted["state"].as_str(), evicted["save_status"].as_str(), evicted["next_start"].as_str()),
        (Some("Stopped"), Some("current"), Some("cold")),
        "{evicted}"
    );
    assert_eq!(c.get_sandbox(b).await["next_start"], "warm");
    assert!(c.get_sandbox(d).await["next_start"].is_null(), "only a Stopped Sandbox has a next start");
    let (status, cold) = c.start_sandbox(a, None).await;
    assert_eq!((status, cold["restored_from_s3"].as_bool()), (200, Some(true)), "{cold}");

    // With room on its server, a Stopped Sandbox starts there from its saved disk, although
    // the other server has more free memory.
    c.set_pool_free("node-1", 300_000);
    let d_runs = act_report(d, 1, "Running", started["vsock_socket"].as_str().map(str::to_owned));
    c.report_disks("node-1", vec![d_runs], vec![]).await;
    sqlx::query("UPDATE nodes SET free_ram_mib = 30000 WHERE id = 'node-1'").execute(&c.db).await.unwrap();
    let (status, warm) = c.start_sandbox(b, None).await;
    assert_eq!(
        (status, warm["node_id"].as_str(), warm["restored_from_s3"].as_bool()),
        (200, Some("node-1"), Some(false)),
        "{warm}"
    );
    let warm_req = c.n1.last_start_req.lock().unwrap().clone().unwrap();
    assert_eq!((warm_req.expected_cache_generation, warm_req.must_use_local_cache), (None, false), "a saved disk is named by its restore point");
    assert!(warm_req.restore_manifest.is_some(), "the node can always fall back to a restore");

    // A disk that is gone although Control still lists it: the node restores instead.
    c.n1.disks.lock().unwrap().remove(&keep);
    let (status, restored) = c.start_sandbox(keep, None).await;
    assert_eq!(
        (status, restored["node_id"].as_str(), restored["restored_from_s3"].as_bool()),
        (200, Some("node-1"), Some(true)),
        "{restored}"
    );
}

/// A node never replaces a disk written since its last save with a restore (`replaceable` in
/// crates/node/src/disks.rs), and the stub refuses as it does: a cold Start that meets such a
/// disk is refused, and the disk and the Sandbox stay as they were.
#[tokio::test]
async fn a_start_never_replaces_a_disk_written_since_its_save() {
    let c = TestCluster::start(0, 0).await;
    let id = c.stopped_sandbox("written", "node-1", 2048).await;
    // Written after the save, and Control has not heard of it yet: it names the restore point.
    c.n1.disks.lock().unwrap().get_mut(&id).unwrap().dirty = true;
    let (status, refused) = c.start_sandbox(id, Some("node-1")).await;
    let sent = c.n1.last_start_req.lock().unwrap().clone().unwrap();
    assert!(!sent.must_use_local_cache && sent.restore_manifest.is_some(), "a cold Start was sent");
    assert_eq!(status, 502, "{refused}");
    assert!(refused["error"].as_str().unwrap().contains("422"), "the node refused it: {refused}");
    assert!(c.n1.disks.lock().unwrap()[&id].dirty, "the written disk is kept");
    assert_eq!(c.get_sandbox(id).await["state"], "Stopped");
}

#[tokio::test]
async fn a_disk_that_is_not_only_a_cache_is_never_evicted_and_the_start_is_refused_with_507() {
    let c = TestCluster::start_save_retry(Duration::from_secs(3600), false).await;
    // `unsaved`: saved once, then run again and its Final upload failed, so the node holds its
    // newest data and a retry is pending. `quarantined`: saved, but a quarantined copy of it
    // awaits the operator.
    let unsaved = c.stopped_sandbox("unsaved", "node-1", 30_000).await;
    assert_eq!(c.start_sandbox(unsaved, Some("node-1")).await.0, 200);
    c.n1.behavior.lock().unwrap().stop_final_uploaded = false;
    let (_, stopped) = c.stop_sandbox(unsaved).await;
    assert_eq!((stopped["save_status"].as_str(), stopped["local_ahead_of_s3"].as_bool()), (Some("failed"), Some(true)));
    c.n1.behavior.lock().unwrap().stop_final_uploaded = true;
    // Whatever the node's own record says: here it calls the disk unwritten since the last
    // restore point, as after an upload it finished and Control never committed. Control
    // knows the disk is ahead and does not name it.
    c.n1.disks.lock().unwrap().get_mut(&unsaved).unwrap().dirty = false;
    let quarantined = c.stopped_sandbox("quarantined", "node-1", 30_000).await;
    let quarantined_copy = QuarantinedDiskReport {
        quarantine_id: Uuid::new_v4(),
        sandbox_id: quarantined,
        lv_name: "n1_quar_x".into(),
        size_bytes: 1 << 30,
        restore_epoch: 1,
        source_epoch: 1,
        source_generation: 1,
        restore_point_id: None,
        base_version: TEST_BASE.into(),
    };
    for node in ["node-1", "node-2"] {
        c.set_pool_free(node, 100);
    }
    c.report_disks("node-1", vec![], vec![quarantined_copy.clone()]).await;
    c.report_disks("node-2", vec![], vec![]).await;
    assert_eq!(c.count("SELECT count(*) FROM quarantined_disks WHERE status = 'quarantined'").await, 1);
    assert!(c.get_sandbox(unsaved).await["save_retry"]["next_attempt_at"].is_string());

    let wanted = c.new_sandbox("wanted", "small").await;
    let (status, refused) = c.start_sandbox(wanted, None).await;
    assert_eq!(status, 507, "{refused}");
    assert!(refused["error"].as_str().unwrap().contains("insufficient_disk_capacity"), "{refused}");
    let org = c.org_key_in_bootstrap_organization().await;
    let (status, refused) = send(org.post(c.url(&format!("/v1/sandboxes/{wanted}/start")))).await;
    assert_eq!((status, refused["error"].as_str()), (507, Some("the cluster is out of capacity")));
    assert_eq!(c.evictions_asked("node-1"), Vec::<Vec<Uuid>>::new(), "no node was asked to delete anything");
    assert_eq!(c.disks_on("node-1"), BTreeSet::from([unsaved, quarantined]));
    assert_eq!(c.get_sandbox(wanted).await["state"], "Stopped");
    assert_eq!(c.reserved_disk_mib("node-1").await, 0);

    // Once the retry has the disk in object storage it is a cache like any other; the Sandbox
    // with the quarantined copy still is not.
    assert_eq!(retry_stopped_save(&c.control, unsaved).await, "saved");
    c.set_pool_free("node-1", room(&[SMALL_MIB]) - 1_000);
    c.report_disks("node-1", vec![], vec![quarantined_copy]).await;
    let (status, started) = c.start_sandbox(wanted, Some("node-1")).await;
    assert_eq!(status, 200, "{started}");
    assert_eq!(c.evictions_asked("node-1"), [vec![unsaved]]);
    assert_eq!(c.disks_on("node-1"), BTreeSet::from([quarantined, wanted]));
}

/// A stopped Sandbox's own disk is part of what its node does not report as free. Starting it
/// there takes that disk over, so it needs only the rest.
#[tokio::test]
async fn a_start_on_the_node_that_holds_the_sandboxs_disk_does_not_need_that_disks_room_twice() {
    let c = TestCluster::start(0, 0).await;
    let own = c.stopped_sandbox("own", "node-1", 30_000).await;
    sqlx::query("UPDATE nodes SET status = 'draining' WHERE id = 'node-2'").execute(&c.db).await.unwrap();
    // One MiB short of what one disk needs, less what the Sandbox's own disk holds.
    c.set_pool_free("node-1", room(&[SMALL_MIB]) - 30_000 - 1);
    c.report_disks("node-1", vec![], vec![]).await;
    let (status, refused) = c.start_sandbox(own, None).await;
    assert_eq!(status, 507, "{refused}");
    assert!(refused["error"].as_str().unwrap().contains(&format!("needs_free={} MiB", room(&[SMALL_MIB]) - 30_000)), "{refused}");
    assert_eq!(c.disks_on("node-1"), BTreeSet::from([own]), "its own disk is not evicted to make room for it");
    c.set_pool_free("node-1", room(&[SMALL_MIB]) - 30_000);
    c.report_disks("node-1", vec![], vec![]).await;
    let (status, started) = c.start_sandbox(own, None).await;
    assert_eq!((status, started["restored_from_s3"].as_bool()), (200, Some(false)), "{started}");
    // Another Sandbox gets no credit for a disk that is not its own.
    assert_eq!(c.stop_sandbox(own).await.0, 200);
    c.n1.disks.lock().unwrap().get_mut(&own).unwrap().dirty = true;
    c.report_disks("node-1", vec![], vec![]).await;
    let other = c.new_sandbox("other", "small").await;
    assert_eq!(c.start_sandbox(other, None).await.0, 507);
}

/// What a Sandbox's own disk holds is room it does not need twice, not a pool larger than it is.
#[tokio::test]
async fn a_start_that_needs_more_than_the_whole_pool_evicts_nothing_whatever_its_own_disk_holds() {
    let c = TestCluster::start(0, 0).await;
    let own = c.stopped_sandbox("own", "node-1", 30_000).await;
    let cache = c.stopped_sandbox("cache", "node-1", 5_000).await;
    sqlx::query("UPDATE nodes SET status = 'draining' WHERE id = 'node-2'").execute(&c.db).await.unwrap();
    c.set_pool_free("node-1", 0);
    c.report_disks("node-1", vec![], vec![]).await;
    // A pool one MiB smaller than one disk needs by the rule.
    sqlx::query("UPDATE nodes SET total_disk_mib = $1 WHERE id = 'node-1'").bind(room(&[SMALL_MIB]) - 1).execute(&c.db).await.unwrap();
    let (status, refused) = c.start_sandbox(own, None).await;
    assert_eq!(status, 507, "{refused}");
    assert_eq!(c.evictions_asked("node-1"), Vec::<Vec<Uuid>>::new(), "no disk is evicted for a Start that cannot be");
    assert_eq!(c.disks_on("node-1"), BTreeSet::from([own, cache]));
}

#[tokio::test]
async fn concurrent_starts_for_the_last_room_both_fit_after_eviction_or_exactly_one_wins() {
    // Three saved disks of 12,000 MiB, and 26,000 MiB short of the room for two: evicting all makes it.
    let c = TestCluster::start(0, 0).await;
    for name in ["s1", "s2", "s3"] {
        c.stopped_sandbox(name, "node-1", 12_000).await;
    }
    let two = room(&[SMALL_MIB, SMALL_MIB]);
    c.set_pool_free("node-1", two - 26_000);
    c.report_disks("node-1", vec![], vec![]).await;
    let (e1, e2) = (c.new_sandbox("e1", "small").await, c.new_sandbox("e2", "small").await);
    let ((s1, b1), (s2, b2)) = tokio::join!(c.start_sandbox(e1, Some("node-1")), c.start_sandbox(e2, Some("node-1")));
    assert_eq!((s1, s2), (200, 200), "{b1} {b2}");
    assert_eq!(c.disks_on("node-1"), BTreeSet::from([e1, e2]));
    assert_eq!(c.reserved_disk_mib("node-1").await, 2 * SMALL_MIB);
    assert_eq!(*c.n1.pool_free_mib.lock().unwrap(), two + 10_000);
    let node_row: (i64, i64) =
        sqlx::query_as("SELECT free_disk_mib, reserved_disk_mib FROM nodes WHERE id = 'node-1'")
            .fetch_one(&c.db)
            .await
            .unwrap();
    assert_eq!(node_row, (two + 10_000, 2 * SMALL_MIB), "Control counts what the node measured and what it reserved");

    // Two saved disks of 6,000 MiB, and 10,000 MiB short of the room for one: evicting both makes
    // it, for one and not for two, however they interleave.
    let c = TestCluster::start(0, 0).await;
    for name in ["s1", "s2"] {
        c.stopped_sandbox(name, "node-1", 6_000).await;
    }
    c.set_pool_free("node-1", room(&[SMALL_MIB]) - 10_000);
    c.report_disks("node-1", vec![], vec![]).await;
    let (e1, e2) = (c.new_sandbox("e1", "small").await, c.new_sandbox("e2", "small").await);
    let ((s1, b1), (s2, b2)) = tokio::join!(c.start_sandbox(e1, Some("node-1")), c.start_sandbox(e2, Some("node-1")));
    let mut statuses = [s1, s2];
    statuses.sort();
    assert_eq!(statuses, [200, 507], "{b1} {b2}");
    assert_eq!(c.reserved_disk_mib("node-1").await, SMALL_MIB);
    let states = [c.get_sandbox(e1).await["state"].clone(), c.get_sandbox(e2).await["state"].clone()];
    assert!(states.contains(&"Running".into()) && states.contains(&"Stopped".into()), "{states:?}");
    assert_eq!(c.count("SELECT count(*) FROM activations WHERE ended_at IS NULL").await, 1);
}

#[tokio::test]
async fn a_start_of_the_victim_that_gets_there_first_keeps_its_disk() {
    let c = TestCluster::start(0, 0).await;
    let victim = c.stopped_sandbox("victim", "node-1", 2048).await;
    c.set_pool_free("node-1", room(&[SMALL_MIB]) + 9_520);
    c.report_disks("node-1", vec![], vec![]).await;

    // A Sandbox with 40 GiB lacks room; its eviction request is on its way to the node.
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    c.n1.behavior.lock().unwrap().evict_hold = Some(hold.clone());
    let big = c.new_sandbox_with(serde_json::json!({"name": "big", "disk_gib": 40})).await;
    let big_start = tokio::spawn({
        let (http, url) = (c.http.clone(), c.url(&format!("/v1/sandboxes/{big}/start")));
        async move { send(http.post(url).json(&serde_json::json!({"preferred_node_id": "node-1"}))).await }
    });
    wait_for("the eviction request to reach the node", || async { !c.evictions_asked("node-1").is_empty() }).await;
    assert_eq!(c.evictions_asked("node-1"), [vec![victim]]);

    // Meanwhile the victim is started: it boots from its disk.
    let (status, started) = c.start_sandbox(victim, None).await;
    assert_eq!((status, started["restored_from_s3"].as_bool()), (200, Some(false)), "{started}");

    // The node now finds a disk that is no longer what Control named, and leaves it.
    hold.add_permits(10);
    let (status, refused) = big_start.await.unwrap();
    assert_eq!(status, 507, "{refused}");
    let disk = c.n1.disks.lock().unwrap().get(&victim).cloned().unwrap();
    assert_eq!((disk.generation, disk.dirty), (2, true));
    assert_eq!(c.get_sandbox(victim).await["state"], "Running");
    assert_eq!(c.get_sandbox(big).await["state"], "Stopped");
    assert_eq!(c.reserved_disk_mib("node-1").await, SMALL_MIB);
}

#[tokio::test]
async fn a_pool_below_its_free_target_evicts_saved_disks_in_the_background_until_it_is_back() {
    let c = TestCluster::start(0, 0).await;
    let a = c.stopped_sandbox("a", "node-1", 5_000).await;
    let b = c.stopped_sandbox("b", "node-1", 5_000).await;
    let kept = c.stopped_sandbox("kept", "node-1", 5_000).await;
    // 480,000 MiB in the group, target 10 %: 48,000 MiB beyond what always stays free, more
    // than a Start of the default disk needs (15 GiB, with two lanes as large, and 1 GiB).
    let control = ControlState { disk_limits: DiskLimits { default_gib: 15, max_gib: 50 }, ..c.control.clone() };
    let target = 48_000 + ortam_proto::KEPT_FREE_MIB;
    c.set_pool_free("node-1", target);
    c.report_disks("node-1", vec![], vec![]).await;
    keep_groups_above_low_water(&control).await;
    assert_eq!(c.evictions_asked("node-1"), Vec::<Vec<Uuid>>::new(), "at the target nothing is asked");

    c.set_pool_free("node-1", target - 8_000);
    c.report_disks("node-1", vec![], vec![]).await;
    keep_groups_above_low_water(&control).await;
    assert_eq!(c.evictions_asked("node-1"), [vec![a, b, kept]]);
    let asked = c.n1.evict_reqs.lock().unwrap()[0].clone();
    assert_eq!(asked.want_free_mib, target);
    assert_eq!(c.disks_on("node-1"), BTreeSet::from([kept]));
    keep_groups_above_low_water(&control).await;
    assert_eq!(c.evictions_asked("node-1").len(), 1, "back at the target");

    let off = ControlState { disk_free_target_pct: 0, ..c.control.clone() };
    assert!(spawn_low_water_loop(off).is_none(), "a target of zero turns the loop off");
}

/// The free-space target is room beyond what the Sandboxes running on a node need by the
/// capacity rule: what the node reports as free is theirs first.
#[tokio::test]
async fn the_free_target_is_room_beyond_what_running_sandboxes_need() {
    let c = TestCluster::start(0, 0).await;
    let cached = c.stopped_sandbox("cached", "node-1", 5_000).await;
    let runs = c.running_sandbox("runs", "node-1").await;
    let running = vec![act_report(runs, 1, "Running", None)];
    // 480,000 MiB pool, target 10 %: 48,000 MiB, and what the running Sandbox needs.
    let target = 48_000 + room(&[SMALL_MIB]);
    c.set_pool_free("node-1", target);
    c.report_disks("node-1", running.clone(), vec![]).await;
    keep_groups_above_low_water(&c.control).await;
    assert_eq!(c.evictions_asked("node-1"), Vec::<Vec<Uuid>>::new(), "at the target nothing is asked");
    c.set_pool_free("node-1", target - 1);
    c.report_disks("node-1", running, vec![]).await;
    keep_groups_above_low_water(&c.control).await;
    assert_eq!(c.evictions_asked("node-1"), [vec![cached]]);
    assert_eq!(c.n1.evict_reqs.lock().unwrap()[0].want_free_mib, target);
}

impl TestCluster {
    async fn patch_sandbox(&self, http: &reqwest::Client, id: Uuid, body: serde_json::Value) -> (u16, serde_json::Value) {
        send(http.patch(self.url(&format!("/v1/sandboxes/{id}"))).json(&body)).await
    }

    /// As if the Sandbox was last used `secs` ago.
    async fn last_used_ago(&self, id: Uuid, secs: i64) {
        sqlx::query(
            "UPDATE activations SET last_active_at = now() - ($2::bigint * interval '1 second'),
                                    last_login_at = CASE WHEN last_login_at IS NOT NULL
                                                         THEN LEAST(last_login_at, now() - ($2::bigint * interval '1 second')) END
             WHERE sandbox_id = $1 AND ended_at IS NULL",
        )
        .bind(id)
        .bind(secs)
        .execute(&self.db)
        .await
        .unwrap();
    }

    async fn idle_due(&self) -> Vec<Uuid> {
        due_idle_stops(&self.control).await.unwrap().into_iter().map(|(id, _)| id).collect()
    }

    /// A heartbeat of `node` that reports `id` running at generation 1 and could not ask which
    /// SSH sessions are open.
    async fn heartbeat_unknown_sessions(&self, node: &str, id: Uuid) {
        let mut report = act_report(id, 1, "Running", Some("/tmp/x.sock".into()));
        report.unwritten_at = Some(Utc::now());
        let resp = self
            .internal(node, "/internal/v1/nodes/heartbeat")
            .json(&NodeHeartbeatReq { activations: vec![report], ssh_sessions_unknown: true, ..empty_heartbeat(1, None) })
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
    }

    /// A heartbeat of `node` that reports `id` running at generation 1.
    async fn report_running(&self, node: &str, id: Uuid, change: impl FnOnce(&mut NodeActivationReport)) {
        let mut report = act_report(id, 1, "Running", Some("/tmp/x.sock".into()));
        // Put together now: the newest Control time the node had is about now.
        report.unwritten_at = Some(Utc::now());
        change(&mut report);
        self.heartbeat(node, vec![report], vec![]).await;
    }
}

/// The node has the last word on an idle Stop: a VM that is in use by the time the Stop gets
/// there is not stopped, and the Sandbox is `Running` again at once, counted as used now, with
/// nothing of the Stop left behind. Also when a heartbeat already put it back to `Running`.
#[tokio::test]
async fn an_idle_stop_the_node_refuses_leaves_the_sandbox_running_as_it_was() {
    let cluster = TestCluster::start(0, 0).await;
    let c = &cluster;
    let (_, sbx) = c.create_sandbox(serde_json::json!({"name": "r", "idle_stop_secs": 60})).await;
    let id = json_uuid(&sbx["id"]);
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    c.report_running("node-1", id, |_| {}).await;
    let as_it_was = |view: &serde_json::Value| {
        (view["state"].clone(), view["save_status"].clone(), view["restore_point"].clone(), view["node_id"].clone())
    };
    let before = as_it_was(&c.get_sandbox(id).await);
    let nothing_left = || async {
        assert_eq!(c.count("SELECT count(*) FROM pack_references WHERE owner_kind = 'stop_inflight'").await, 0);
        c.assert_no_open_saves().await;
    };
    let last_stop_said = || c.n1.behavior.lock().unwrap().stop_only_if_idle.last().copied().expect("a Stop reached node-1");

    c.n1.behavior.lock().unwrap().stop_refusal = Some(IdleStopRefusal::InUse);
    c.last_used_ago(id, 3600).await;
    assert_eq!(c.idle_due().await, [id]);
    assert_eq!(stop_if_idle(&c.control, id).await, "kept");
    let reason: Option<String> = sqlx::query_scalar("SELECT stop_reason FROM sandboxes WHERE id = $1").bind(id).fetch_one(&c.db).await.unwrap();
    assert_eq!(reason, None, "the refused Stop leaves no reason behind");
    let said = last_stop_said().expect("an idle Stop says so");
    assert_eq!(said.busy_above, c.control.idle_busy_above);
    let (report_at, decided_at): (DateTime<Utc>, DateTime<Utc>) =
        sqlx::query_as("SELECT last_heartbeat_at, now() FROM nodes WHERE id = 'node-1'").fetch_one(&c.db).await.unwrap();
    assert_eq!(said.report_at, report_at, "the report the decision was made on");
    assert!(said.decided_at <= decided_at && said.decided_at >= report_at, "{said:?}");
    assert_eq!(as_it_was(&c.get_sandbox(id).await), before);
    assert!(c.idle_due().await.is_empty(), "in use a moment ago");
    nothing_left().await;

    // The refusal comes after two heartbeats have put the Sandbox back to `Running` (the node
    // took long to get to the Stop): the save status and the time of use are set right too.
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    c.n1.behavior.lock().unwrap().stop_hold = Some(hold.clone());
    c.last_used_ago(id, 3600).await;
    let st = c.control.clone();
    let stop = tokio::spawn(async move { stop_if_idle(&st, id).await });
    wait_for("the idle Stop to reach the node", || async { c.get_sandbox(id).await["state"] == "Stopping" }).await;
    sqlx::query("UPDATE activations SET phase_updated_at = now() - interval '20 seconds' WHERE sandbox_id = $1 AND ended_at IS NULL")
        .bind(id)
        .execute(&c.db)
        .await
        .unwrap();
    c.report_running("node-1", id, |_| {}).await;
    c.report_running("node-1", id, |_| {}).await;
    let reverted = c.get_sandbox(id).await;
    assert_eq!((reverted["state"].as_str(), reverted["save_status"].as_str()), (Some("Running"), Some("saving")), "{reverted}");
    assert!(c.idle_due().await.is_empty(), "nothing was known of it while it was Stopping: used now");
    c.last_used_ago(id, 3600).await;
    hold.add_permits(1);
    assert_eq!(stop.await.unwrap(), "kept");
    assert_eq!(as_it_was(&c.get_sandbox(id).await), before);
    assert!(c.idle_due().await.is_empty(), "in use a moment ago");
    nothing_left().await;

    // A Stop someone asks for is not an idle one, and goes ahead.
    c.n1.behavior.lock().unwrap().stop_hold = None;
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    assert_eq!(last_stop_said(), None);
    assert_eq!(c.get_sandbox(id).await["state"], "Stopped");
}

/// The node refuses an idle Stop, but its answer is late: meanwhile the VM was lost and its disk
/// saved. The Sandbox says its VM was lost, not that it was stopped for being idle.
#[tokio::test]
async fn a_refused_idle_stop_answered_after_the_lost_disk_was_saved_says_vm_lost() {
    let cluster = TestCluster::start_save_retry(Duration::from_secs(3600), false).await;
    let c = &cluster;
    let (_, sbx) = c.create_sandbox(serde_json::json!({"name": "late-refusal", "idle_stop_secs": 60})).await;
    let id = json_uuid(&sbx["id"]);
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    c.report_running("node-1", id, |_| {}).await;
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    {
        let mut b = c.n1.behavior.lock().unwrap();
        b.stop_refusal = Some(IdleStopRefusal::InUse);
        b.stop_hold = Some(hold.clone());
    }
    c.last_used_ago(id, 3600).await;
    let st = c.control.clone();
    let stop = tokio::spawn(async move { stop_if_idle(&st, id).await });
    wait_for("the idle Stop to reach the node", || async { c.get_sandbox(id).await["state"] == "Stopping" }).await;
    // The VM is gone: the Stop is unconfirmed, the Sandbox Lost, and its disk saved.
    c.heartbeat("node-1", vec![], vec![]).await;
    c.heartbeat("node-1", vec![], vec![]).await;
    assert_eq!(c.get_sandbox(id).await["state"], "Lost");
    assert_eq!(retry_stopped_save(&c.control, id).await, "saved");
    assert_eq!(c.get_sandbox(id).await["state"], "Stopped");
    hold.add_permits(1);
    assert_eq!(stop.await.unwrap(), "kept");
    let settled = c.get_sandbox(id).await;
    assert_eq!((settled["state"].as_str(), settled["stop_reason"].as_str()), (Some("Stopped"), Some("vm_lost")), "{settled}");
}

/// The node's answer that no VM of the Sandbox runs does not make it `Running` again: it stays
/// `Stopping`, with nothing of the idle Stop left behind, until the node's heartbeats say what
/// became of the VM. Also when heartbeats had put it back to `Running` before the answer.
#[tokio::test]
async fn an_idle_stop_answered_with_no_vm_leaves_the_sandbox_to_the_heartbeats() {
    let cluster = TestCluster::start_save_retry(Duration::from_secs(3600), false).await;
    let c = &cluster;
    let idle_sandbox = |name: &'static str| async move {
        let id = json_uuid(&c.create_sandbox(serde_json::json!({"name": name, "idle_stop_secs": 60})).await.1["id"]);
        assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
        c.report_running("node-1", id, |_| {}).await;
        c.last_used_ago(id, 3600).await;
        id
    };
    let reason_of = |id: Uuid| async move {
        sqlx::query_scalar::<_, Option<String>>("SELECT stop_reason FROM sandboxes WHERE id = $1").bind(id).fetch_one(&c.db).await.unwrap()
    };
    c.n1.behavior.lock().unwrap().stop_refusal = Some(IdleStopRefusal::NoVm);

    let id = idle_sandbox("gone").await;
    let save_status = c.get_sandbox(id).await["save_status"].clone();
    assert_eq!(stop_if_idle(&c.control, id).await, "failed");
    let answered = c.get_sandbox(id).await;
    assert_eq!((answered["state"].as_str(), &answered["save_status"]), (Some("Stopping"), &save_status), "{answered}");
    assert_eq!(reason_of(id).await, None, "the Stop did not happen");
    assert_eq!(c.count("SELECT count(*) FROM pack_references WHERE owner_kind = 'stop_inflight'").await, 0);
    c.assert_no_open_saves().await;
    c.heartbeat("node-1", vec![], vec![]).await;
    c.heartbeat("node-1", vec![], vec![]).await;
    let lost = c.get_sandbox(id).await;
    assert_eq!((lost["state"].as_str(), lost["recovery_state"].as_str()), (Some("Lost"), Some("local_disk_intact")), "{lost}");
    assert_eq!(retry_stopped_save(&c.control, id).await, "saved");
    let saved = c.get_sandbox(id).await;
    assert_eq!((saved["state"].as_str(), saved["stop_reason"].as_str()), (Some("Stopped"), Some("vm_lost")), "{saved}");

    let id = idle_sandbox("late").await;
    let save_status = c.get_sandbox(id).await["save_status"].clone();
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    c.n1.behavior.lock().unwrap().stop_hold = Some(hold.clone());
    let st = c.control.clone();
    let stop = tokio::spawn(async move { stop_if_idle(&st, id).await });
    wait_for("the idle Stop to reach the node", || async { c.get_sandbox(id).await["state"] == "Stopping" }).await;
    sqlx::query("UPDATE activations SET phase_updated_at = now() - interval '20 seconds' WHERE sandbox_id = $1 AND ended_at IS NULL")
        .bind(id)
        .execute(&c.db)
        .await
        .unwrap();
    c.report_running("node-1", id, |_| {}).await;
    c.report_running("node-1", id, |_| {}).await;
    assert_eq!(c.get_sandbox(id).await["state"], "Running");
    c.last_used_ago(id, 3600).await;
    hold.add_permits(1);
    assert_eq!(stop.await.unwrap(), "failed");
    let answered = c.get_sandbox(id).await;
    assert_eq!((answered["state"].as_str(), &answered["save_status"]), (Some("Running"), &save_status), "{answered}");
    let used: f64 = sqlx::query_scalar("SELECT EXTRACT(EPOCH FROM now() - last_active_at)::float8 FROM activations WHERE sandbox_id = $1 AND ended_at IS NULL")
        .bind(id)
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert!(used > 3500.0, "no VM was in use: {used}");
    c.heartbeat("node-1", vec![], vec![]).await;
    c.heartbeat("node-1", vec![], vec![]).await;
    assert_eq!(c.get_sandbox(id).await["state"], "Lost");
}

/// A Stop that reaches its node late, after heartbeats put the Sandbox back to `Running`, still
/// says it was a Stop when it ends.
#[tokio::test]
async fn a_late_stop_keeps_its_reason() {
    let cluster = TestCluster::start(0, 0).await;
    let c = &cluster;
    let id = c.running_sandbox("late", "node-1").await;
    let generation = c.get_sandbox(id).await["authoritative_generation"].as_i64().unwrap();
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    c.n1.behavior.lock().unwrap().stop_hold = Some(hold.clone());
    let stop = {
        let (http, url) = (c.http.clone(), c.url(&format!("/v1/sandboxes/{id}/stop")));
        tokio::spawn(async move { http.post(url).send().await.unwrap().status().as_u16() })
    };
    wait_for("the Stop to reach the node", || async { c.get_sandbox(id).await["state"] == "Stopping" }).await;
    sqlx::query("UPDATE activations SET phase_updated_at = now() - interval '20 seconds' WHERE sandbox_id = $1 AND ended_at IS NULL")
        .bind(id)
        .execute(&c.db)
        .await
        .unwrap();
    // Reports the node put together before the Stop began, or within its first 15 s, delayed on
    // their way, do not put it back.
    for ago in [60, 15, 15] {
        c.report_running("node-1", id, |r| r.unwritten_at = Some(Utc::now() - chrono::Duration::seconds(ago))).await;
    }
    assert_eq!(c.get_sandbox(id).await["state"], "Stopping");
    c.report_running("node-1", id, |_| {}).await;
    c.report_running("node-1", id, |_| {}).await;
    assert_eq!(c.get_sandbox(id).await["state"], "Running");
    // The node now works on the Stop and says so.
    c.heartbeat("node-1", vec![act_report(id, generation, "Stopping", None)], vec![]).await;
    assert_eq!(c.get_sandbox(id).await["state"], "Stopping");
    hold.add_permits(1);
    assert_eq!(stop.await.unwrap(), 200);
    let stopped = c.get_sandbox(id).await;
    assert_eq!((stopped["state"].as_str(), stopped["stop_reason"].as_str()), (Some("Stopped"), Some("stopped")), "{stopped}");
}

#[tokio::test]
async fn idle_stop_secs_is_set_at_create_changed_by_patch_and_stays_inside_the_organization() {
    let c = TestCluster::start(0, 0).await;
    // Left out: the cluster default. `null`: never. Below a minute: refused.
    let (_, by_default) = c.create_sandbox(serde_json::json!({"name": "d"})).await;
    let id = json_uuid(&by_default["id"]);
    assert_eq!(c.get_sandbox(id).await["idle_stop_secs"], 600);
    let (_, never) = c.create_sandbox(serde_json::json!({"name": "n", "idle_stop_secs": null})).await;
    assert!(c.get_sandbox(json_uuid(&never["id"])).await["idle_stop_secs"].is_null());
    let (_, own) = c.create_sandbox(serde_json::json!({"name": "o", "idle_stop_secs": 3600})).await;
    assert_eq!(c.get_sandbox(json_uuid(&own["id"])).await["idle_stop_secs"], 3600);
    let (status, refused) = c.create_sandbox(serde_json::json!({"name": "r", "idle_stop_secs": 59})).await;
    assert_eq!(status, 400, "{refused}");
    assert!(refused["error"].as_str().unwrap().contains("at least 60"), "{refused}");
    assert_eq!(c.count("SELECT count(*) FROM sandboxes").await, 3);

    // PATCH changes what it names and leaves the rest.
    let (status, patched) = c.patch_sandbox(&c.http, id, serde_json::json!({"idle_stop_secs": 60})).await;
    assert_eq!((status, &patched["idle_stop_secs"], &patched["protected"]), (200, &60.into(), &false.into()));
    let (status, patched) = c.patch_sandbox(&c.http, id, serde_json::json!({"protected": true})).await;
    assert_eq!((status, &patched["idle_stop_secs"], &patched["protected"]), (200, &60.into(), &true.into()));
    let (status, patched) = c.patch_sandbox(&c.http, id, serde_json::json!({"idle_stop_secs": null})).await;
    assert_eq!(status, 200, "{patched}");
    let view = c.get_sandbox(id).await;
    assert!(view["idle_stop_secs"].is_null() && view["protected"] == true, "{view}");
    for bad in [serde_json::json!({}), serde_json::json!({"idle_stop_secs": 10})] {
        let (status, refused) = c.patch_sandbox(&c.http, id, bad.clone()).await;
        assert_eq!(status, 400, "{bad} {refused}");
    }
    assert_eq!(c.patch_sandbox(&c.http, id, serde_json::json!({"idle_stop_secs": "soon"})).await.0, 400);

    // Another organization neither sees nor changes it; an organization key of this one does.
    let (_, other) = c.new_organization("other").await;
    assert_eq!(c.patch_sandbox(&other, id, serde_json::json!({"idle_stop_secs": 60})).await.0, 404);
    assert!(c.get_sandbox(id).await["idle_stop_secs"].is_null());
    let org = c.org_key_in_bootstrap_organization().await;
    assert_eq!(c.patch_sandbox(&org, id, serde_json::json!({"idle_stop_secs": 120})).await.0, 200);
    let (_, org_view) = send(org.get(c.url(&format!("/v1/sandboxes/{id}")))).await;
    assert_eq!(org_view["idle_stop_secs"], 120);
}

/// exp33: Sandboxes left alone were kept running by uses their own counters did not show, each
/// within seconds of another Sandbox's Start, Stop or Delete on the same node. A report that
/// cannot tell what one VM did keeps that Sandbox running, and only that one.
#[tokio::test]
async fn one_vms_unknown_minute_keeps_its_own_sandbox_running_and_no_other() {
    let c = TestCluster::start(0, 0).await;
    let mut ids = Vec::new();
    for name in ["quiet", "unknown"] {
        let (_, sbx) = c.create_sandbox(serde_json::json!({"name": name, "idle_stop_secs": 60})).await;
        let id = json_uuid(&sbx["id"]);
        assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
        ids.push(id);
    }
    let (quiet, unknown) = (ids[0], ids[1]);
    let report = |id| NodeActivationReport { unwritten_at: Some(Utc::now()), ..act_report(id, 1, "Running", Some("/tmp/x.sock".into())) };
    c.heartbeat("node-1", vec![report(quiet), report(unknown)], vec![]).await;
    for id in [quiet, unknown] {
        c.last_used_ago(id, 3600).await;
    }
    assert_eq!(c.idle_due().await.into_iter().collect::<BTreeSet<_>>(), BTreeSet::from([quiet, unknown]));

    c.heartbeat("node-1", vec![report(quiet), NodeActivationReport { last_minute: None, ..report(unknown) }], vec![]).await;
    assert_eq!(c.idle_due().await, [quiet], "the unknown minute is the other Sandbox's");
}

/// A node whose heartbeat is held up does not report for a while. An SSH session that may have
/// been open counts as use until the report that says it is not, also when the report before
/// could not tell or was put together before a login; an Execution counts until it ends.
#[tokio::test]
async fn a_use_that_ends_while_the_node_does_not_report_counts_until_its_end_is_known() {
    let cluster = TestCluster::start(0, 0).await;
    let c = &cluster;
    let (_, sbx) = c.create_sandbox(serde_json::json!({"name": "u", "idle_stop_secs": 60})).await;
    let id = json_uuid(&sbx["id"]);
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    c.report_running("node-1", id, |_| {}).await;
    let may_be_open = || {
        sqlx::query_scalar::<_, bool>("SELECT ssh_connected FROM activations WHERE sandbox_id = $1 AND ended_at IS NULL")
            .bind(id)
            .fetch_one(&c.db)
    };
    let used_at = || {
        sqlx::query_scalar::<_, f64>("SELECT EXTRACT(EPOCH FROM last_active_at)::float8 FROM activations WHERE sandbox_id = $1 AND ended_at IS NULL")
            .bind(id)
            .fetch_one(&c.db)
    };
    // An SSH login, as a node asks Control for it.
    let ssh_key = ortam_ssh::generate_ed25519_key().unwrap();
    let public_key = ssh_key.public_key().to_openssh().unwrap();
    let (_, granted) = send(
        c.http
            .post(c.url(&format!("/v1/sandboxes/{id}/ssh-access/keys")))
            .json(&serde_json::json!({"user_id": "u", "public_key": public_key})),
    )
    .await;
    let login = || {
        let req = c.internal("node-1", "/internal/v1/ssh/authorize").json(&ortam_proto::SshAuthorizeReq {
            sandbox_id: id,
            key_fingerprint: granted["key_fingerprint"].as_str().unwrap().to_owned(),
            public_key: public_key.clone(),
        });
        async move { assert!(req.send().await.unwrap().json::<ortam_proto::SshAuthorizeResp>().await.unwrap().allowed) }
    };
    let logged_in_ago = |secs: i64| {
        sqlx::query("UPDATE activations SET last_login_at = now() - ($2::bigint * interval '1 second') WHERE sandbox_id = $1 AND ended_at IS NULL")
            .bind(id)
            .bind(secs)
            .execute(&c.db)
    };
    // The report after a wait: the session is gone, and that counts as use, once.
    let session_gone = |why: &'static str| async move {
        c.last_used_ago(id, 3600).await;
        c.report_running("node-1", id, |_| {}).await;
        assert!(c.idle_due().await.is_empty(), "{why}");
        let at = used_at().await.unwrap();
        c.report_running("node-1", id, |_| {}).await;
        assert_eq!(used_at().await.unwrap(), at, "counted once: {why}");
        c.last_used_ago(id, 3600).await;
        assert_eq!(c.idle_due().await, [id], "{why}");
    };

    // The report before the wait showed a session.
    c.report_running("node-1", id, |r| r.ssh_connected = true).await;
    session_gone("a session the report before showed").await;

    // The report before the wait could not tell which sessions were open.
    c.heartbeat_unknown_sessions("node-1", id).await;
    assert!(c.idle_due().await.is_empty());
    session_gone("sessions the report before could not tell").await;

    // The report before the wait was put together before a login.
    login().await;
    c.report_running("node-1", id, |r| r.unwritten_at = Some(Utc::now() - chrono::Duration::seconds(10))).await;
    assert!(may_be_open().await.unwrap(), "the login's session may be open");
    session_gone("a login after the report before was put together").await;
    // It had no Control time at all, also long after the login.
    login().await;
    logged_in_ago(16).await.unwrap();
    c.report_running("node-1", id, |r| r.unwritten_at = None).await;
    assert!(may_be_open().await.unwrap(), "no Control time in the report");
    session_gone("a report without a Control time").await;
    // It was put together in the 15 s after the login: the login's answer and the guest may
    // not have reached the node yet.
    login().await;
    c.report_running("node-1", id, |_| {}).await;
    assert!(may_be_open().await.unwrap(), "the login's session may not be listed yet");
    session_gone("a report put together a moment after the login").await;
    // One put together later says whether the login's session is open.
    login().await;
    logged_in_ago(16).await.unwrap();
    c.report_running("node-1", id, |_| {}).await;
    assert!(!may_be_open().await.unwrap());
    c.last_used_ago(id, 3600).await;
    assert_eq!(c.idle_due().await, [id]);

    // An Execution that ended a moment ago, after the node's last report, which showed it
    // long ago: the idle time counts from its end, before any report says so.
    let (status, exec) = c.execute(id).await;
    assert_eq!(status, 202, "{exec}");
    c.report_running("node-1", id, |r| r.active_executions = 1).await;
    c.last_used_ago(id, 3600).await;
    assert_eq!(c.complete_execution("node-1", json_uuid(&exec["id"]), "exited", Some(0)).await, 200);
    assert!(c.idle_due().await.is_empty(), "the Execution ended a moment ago");
    sqlx::query("UPDATE executions SET finished_at = now() - interval '61 seconds' WHERE sandbox_id = $1").bind(id).execute(&c.db).await.unwrap();
    assert_eq!(c.idle_due().await, [id]);
}


#[tokio::test]
async fn an_idle_sandbox_is_stopped_with_its_reason_and_one_in_use_is_not() {
    let c = TestCluster::start(0, 0).await;
    let (_, sbx) = c.create_sandbox(serde_json::json!({"name": "i", "idle_stop_secs": 60})).await;
    let id = json_uuid(&sbx["id"]);
    // The idle time counts from when the Sandbox is up, not from when its Start began.
    c.n1.behavior.lock().unwrap().start_delay_ms = 1500;
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    c.n1.behavior.lock().unwrap().start_delay_ms = 0;
    let idle_for: f64 = sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM now() - last_active_at)::float8 FROM activations WHERE sandbox_id = $1",
    )
    .bind(id)
    .fetch_one(&c.db)
    .await
    .unwrap();
    assert!(idle_for < 1.0, "idle for {idle_for} s right after a 1.5 s Start");
    c.report_running("node-1", id, |_| {}).await;
    assert!(c.idle_due().await.is_empty(), "just started");

    // Unused for longer than its setting: due.
    c.last_used_ago(id, 61).await;
    assert_eq!(c.idle_due().await, [id]);
    c.last_used_ago(id, 59).await;
    assert!(c.idle_due().await.is_empty());

    // An open SSH session keeps it, and counts as use until the report that no longer shows it.
    c.last_used_ago(id, 3600).await;
    c.report_running("node-1", id, |r| r.ssh_connected = true).await;
    assert!(c.idle_due().await.is_empty());
    c.report_running("node-1", id, |_| {}).await;
    assert!(c.idle_due().await.is_empty(), "the session ended a moment ago");
    c.last_used_ago(id, 3600).await;
    assert_eq!(c.idle_due().await, [id]);

    // A report that shows a running command is use too.
    c.report_running("node-1", id, |r| r.active_executions = 1).await;
    assert!(c.idle_due().await.is_empty());
    c.last_used_ago(id, 3600).await;

    // A VM that worked in its last minute is in use although nobody is connected: more CPU
    // time, network traffic or disk reads and writes than an unused Sandbox has. At the limits
    // it is not.
    for (did, in_use) in [
        (VmUsage { cpu_ms: 3001, net_bytes: 0, disk_read_bytes: 0, disk_written_bytes: 0 }, true),
        (VmUsage { cpu_ms: 0, net_bytes: 257, disk_read_bytes: 0, disk_written_bytes: 0 }, true),
        (VmUsage { cpu_ms: 0, net_bytes: 0, disk_read_bytes: (4 << 20) + 1, disk_written_bytes: 0 }, true),
        (VmUsage { cpu_ms: 0, net_bytes: 0, disk_read_bytes: 0, disk_written_bytes: (1 << 20) + 1 }, true),
        (VmUsage { cpu_ms: 3000, net_bytes: 256, disk_read_bytes: 4 << 20, disk_written_bytes: 1 << 20 }, false),
    ] {
        c.last_used_ago(id, 3600).await;
        c.report_running("node-1", id, |r| r.last_minute = Some(did)).await;
        assert_eq!(c.idle_due().await.is_empty(), in_use, "{did:?}");
    }
    // A node that has not watched the VM for a minute cannot tell, and that counts as use.
    c.last_used_ago(id, 3600).await;
    c.report_running("node-1", id, |r| r.last_minute = None).await;
    assert!(c.idle_due().await.is_empty());
    c.last_used_ago(id, 3600).await;

    // So is the report that first shows the Sandbox up, when Control missed the end of its
    // Start (a restart in between): the idle time does not count from the Start's beginning.
    sqlx::query("UPDATE activations SET phase = 'Starting' WHERE sandbox_id = $1 AND ended_at IS NULL")
        .bind(id)
        .execute(&c.db)
        .await
        .unwrap();
    c.report_running("node-1", id, |_| {}).await;
    assert!(c.idle_due().await.is_empty());
    c.last_used_ago(id, 3600).await;
    assert_eq!(c.idle_due().await, [id]);

    // So does a node that cannot tell which sessions are open.
    c.internal("node-1", "/internal/v1/nodes/heartbeat")
        .json(&NodeHeartbeatReq {
            activations: vec![act_report(id, 1, "Running", None)],
            ssh_sessions_unknown: true,
            ..empty_heartbeat(1, None)
        })
        .send()
        .await
        .unwrap();
    assert!(c.idle_due().await.is_empty());
    // Until a report says which are: then no session is open.
    c.report_running("node-1", id, |_| {}).await;

    // An SSH login counts as use from the moment Control allows it.
    let ssh_key = ortam_ssh::generate_ed25519_key().unwrap();
    let public_key = ssh_key.public_key().to_openssh().unwrap();
    let (_, granted) = send(
        c.http
            .post(c.url(&format!("/v1/sandboxes/{id}/ssh-access/keys")))
            .json(&serde_json::json!({"user_id": "u", "public_key": public_key})),
    )
    .await;
    let login = || {
        let req = c.internal("node-1", "/internal/v1/ssh/authorize").json(&ortam_proto::SshAuthorizeReq {
            sandbox_id: id,
            key_fingerprint: granted["key_fingerprint"].as_str().unwrap().to_owned(),
            public_key: public_key.clone(),
        });
        async move { req.send().await.unwrap().json::<ortam_proto::SshAuthorizeResp>().await.unwrap() }
    };
    c.last_used_ago(id, 3600).await;
    assert_eq!(c.idle_due().await, [id]);
    assert!(login().await.allowed);
    assert!(c.idle_due().await.is_empty(), "someone just logged in");

    // A Stop that already holds the Sandbox goes first: the login waits for it and is then
    // refused, so nobody is let into a Sandbox that is being stopped.
    let mut stop_tx = c.db.begin().await.unwrap();
    sqlx::query("UPDATE sandboxes SET state = 'Stopping' WHERE id = $1").bind(id).execute(&mut *stop_tx).await.unwrap();
    let late_login = tokio::spawn(login());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!late_login.is_finished(), "the login waits for the Stop that holds the Sandbox");
    stop_tx.commit().await.unwrap();
    let refused = late_login.await.unwrap();
    assert!(!refused.allowed && refused.reason.as_deref().unwrap().contains("being stopped"), "{refused:?}");
    sqlx::query("UPDATE sandboxes SET state = 'Running' WHERE id = $1").bind(id).execute(&c.db).await.unwrap();

    // A new Execution counts as use from the moment it is accepted, also once it has ended.
    c.last_used_ago(id, 3600).await;
    assert_eq!(c.idle_due().await, [id]);
    let (status, exec) = c.execute(id).await;
    assert_eq!(status, 202, "{exec}");
    assert_eq!(c.complete_execution("node-1", json_uuid(&exec["id"]), "exited", Some(0)).await, 200);
    assert!(c.idle_due().await.is_empty(), "a command ran within the last minute");

    // A running Execution keeps it however long ago it started, also when it started after
    // the loop looked: the Stop decides again and leaves the Sandbox running.
    let (status, exec) = c.execute(id).await;
    assert_eq!(status, 202, "{exec}");
    c.last_used_ago(id, 3600).await;
    assert!(c.idle_due().await.is_empty());
    assert_eq!(stop_if_idle(&c.control, id).await, "kept");
    assert_eq!(c.get_sandbox(id).await["state"], "Running");
    assert_eq!(c.complete_execution("node-1", json_uuid(&exec["id"]), "exited", Some(0)).await, 200);
    // It was use until it ended: the idle time counts from its end.
    assert!(c.idle_due().await.is_empty(), "it ended a moment ago");
    sqlx::query("UPDATE executions SET finished_at = now() - interval '61 seconds' WHERE sandbox_id = $1").bind(id).execute(&c.db).await.unwrap();
    assert_eq!(c.idle_due().await, [id]);

    // A setting of "never", and a restore barrier, keep it.
    c.last_used_ago(id, 3600).await;
    assert_eq!(c.patch_sandbox(&c.http, id, serde_json::json!({"idle_stop_secs": null})).await.0, 200);
    assert!(c.idle_due().await.is_empty());
    assert_eq!(stop_if_idle(&c.control, id).await, "kept");
    // Setting the idle time is itself use: the new time counts from then.
    assert_eq!(c.patch_sandbox(&c.http, id, serde_json::json!({"idle_stop_secs": 60})).await.0, 200);
    assert!(c.idle_due().await.is_empty());
    c.last_used_ago(id, 3600).await;
    assert_eq!(c.idle_due().await, [id]);
    sqlx::query("UPDATE cluster_state SET restore_barrier_active = true").execute(&c.db).await.unwrap();
    assert!(c.idle_due().await.is_empty());
    sqlx::query("UPDATE cluster_state SET restore_barrier_active = false").execute(&c.db).await.unwrap();

    // A node whose last report is old says nothing about sessions.
    sqlx::query("UPDATE nodes SET last_heartbeat_at = now() - interval '16 seconds' WHERE id = 'node-1'")
        .execute(&c.db)
        .await
        .unwrap();
    assert!(c.idle_due().await.is_empty());
    c.report_running("node-1", id, |_| {}).await;

    // Idle: stopped like a Stop request, saved, and the reason is in its status.
    assert_eq!(c.idle_due().await, [id]);
    assert_eq!(stop_if_idle(&c.control, id).await, "stopped");
    let stopped = c.get_sandbox(id).await;
    assert_eq!(
        (stopped["state"].as_str(), stopped["save_status"].as_str(), stopped["stop_reason"].as_str()),
        (Some("Stopped"), Some("current"), Some("idle")),
        "{stopped}"
    );
    assert!(stopped["restore_point_id"].is_string(), "{stopped}");
    assert!(c.idle_due().await.is_empty());

    // A Start that fails is not a run: the reason stays.
    c.n1.behavior.lock().unwrap().start_fail = true;
    c.n2.behavior.lock().unwrap().start_fail = true;
    assert_ne!(c.start_sandbox(id, None).await.0, 200);
    c.n1.behavior.lock().unwrap().start_fail = false;
    c.n2.behavior.lock().unwrap().start_fail = false;
    assert_eq!(c.get_sandbox(id).await["stop_reason"], "idle");

    // It wakes as any Stopped Sandbox does; a Stop on request says so.
    assert_eq!(c.start_sandbox(id, None).await.0, 200);
    assert!(c.get_sandbox(id).await["stop_reason"].is_null(), "a running Sandbox has no stop reason");
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    assert_eq!(c.get_sandbox(id).await["stop_reason"], "stopped");
}

#[tokio::test]
async fn an_idle_sandbox_whose_saves_fail_keeps_running_until_one_succeeds() {
    let c = TestCluster::start_autosave(Duration::from_secs(3600), false).await;
    let (_, sbx) = c.create_sandbox(serde_json::json!({"name": "f", "idle_stop_secs": 60})).await;
    let id = json_uuid(&sbx["id"]);
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    c.report_running("node-1", id, |_| {}).await;
    c.last_used_ago(id, 3600).await;
    assert_eq!(c.idle_due().await, [id]);

    c.n1.behavior.lock().unwrap().snapshot_storage_down = true;
    assert_eq!(autosave_sandbox(&c.control, id).await, "failed");
    assert!(c.idle_due().await.is_empty(), "stopping now would leave the newest files on one server");
    assert_eq!(stop_if_idle(&c.control, id).await, "kept");
    // `at` is on Control's clock, which can be behind the database's, that the run began on.
    sqlx::query("UPDATE sandboxes SET last_autosave = last_autosave || '{\"at\": \"2020-01-01T00:00:00Z\"}' WHERE id = $1")
        .bind(id)
        .execute(&c.db)
        .await
        .unwrap();
    assert!(c.idle_due().await.is_empty(), "the save fails whatever Control's clock says");
    // An attempt that is cancelled (here by a Snapshot that then fails too) changes nothing:
    // no save has succeeded yet.
    let autosave = c.inflight_autosave(id, 1500).await;
    let (status, _) = send(c.http.post(c.url(&format!("/v1/sandboxes/{id}/snapshots")))).await;
    assert_ne!(status, 201);
    assert_eq!(autosave.await.unwrap(), "cancelled");
    c.last_used_ago(id, 3600).await;
    assert!(c.idle_due().await.is_empty(), "a cancelled attempt is not a save");

    // A failure of an earlier run says nothing about this one.
    c.n1.behavior.lock().unwrap().snapshot_storage_down = false;
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    c.report_running("node-1", id, |r| r.generation = 2).await;
    c.last_used_ago(id, 3600).await;
    assert_eq!(c.idle_due().await, [id]);

    c.n1.behavior.lock().unwrap().snapshot_storage_down = true;
    assert_eq!(autosave_sandbox(&c.control, id).await, "failed");
    assert!(c.idle_due().await.is_empty());
    c.n1.behavior.lock().unwrap().snapshot_storage_down = false;
    assert_eq!(autosave_sandbox(&c.control, id).await, "saved");
    assert_eq!(c.idle_due().await, [id]);

    // The loop does the same on its own.
    let stop_loop = spawn_idle_stop_loop(c.control.clone());
    wait_for("the idle Sandbox to be stopped", || async { c.get_sandbox(id).await["state"] == "Stopped" }).await;
    stop_loop.abort();
    assert_eq!(c.get_sandbox(id).await["stop_reason"], "idle");
}

#[tokio::test]
async fn a_start_on_a_node_without_the_base_image_needs_and_reserves_room_for_it_too() {
    let c = TestCluster::start(0, 0).await;
    // Neither node holds the 4 GiB base yet; node-1 is 576 MiB short of the room for a 20 GiB
    // disk and the image, node-2 has none.
    let without_base = |free_disk_mib| NodeHeartbeatReq { free_disk_mib, ..empty_heartbeat(1, None) };
    let report = |node: &'static str, free_disk_mib| {
        let req = c.internal(node, "/internal/v1/nodes/heartbeat").json(&without_base(free_disk_mib));
        async move { assert_eq!(req.send().await.unwrap().status(), 200) }
    };
    report("node-2", 0).await;
    let with_base = room(&[SMALL_MIB]) + 4096;
    report("node-1", with_base - 576).await;
    let (first, second) = (c.new_sandbox("first", "small").await, c.new_sandbox("second", "small").await);
    let (status, refused) = c.start_sandbox(first, None).await;
    assert_eq!(status, 507, "20 GiB of disk and 4 GiB of base image do not fit: {refused}");
    assert!(refused["error"].as_str().unwrap().contains("need=20480 MiB, base_image=4096 MiB"), "{refused}");

    // With exactly the room for the disk by the rule and for the image once, the Start goes
    // ahead. A second Start before the node's next report finds no room for itself.
    report("node-1", with_base).await;
    assert_eq!(c.start_sandbox(first, None).await.0, 200);
    assert_eq!(c.reserved_disk_mib("node-1").await, SMALL_MIB);
    assert_eq!(c.count("SELECT reserved_base_mib FROM activations WHERE ended_at IS NULL").await, 4096);
    let (status, refused) = c.start_sandbox(second, None).await;
    assert_eq!(status, 507, "there is no room for another disk and image: {refused}");

    // Two Starts at once on a node without the image, with room for both disks and one
    // image: the image a Start is downloading counts while that Start is under way.
    assert_eq!(c.stop_sandbox(first).await.0, 200);
    report("node-1", room(&[SMALL_MIB, SMALL_MIB]) + 4096 + 4095).await;
    c.n1.behavior.lock().unwrap().start_delay_ms = 250;
    let ((one, _), (other, _)) = tokio::join!(c.start_sandbox(first, Some("node-1")), c.start_sandbox(second, Some("node-1")));
    c.n1.behavior.lock().unwrap().start_delay_ms = 0;
    let mut statuses = [one, other];
    statuses.sort();
    assert_eq!(statuses, [200, 507]);
}

#[tokio::test]
async fn an_eviction_answer_that_arrives_late_does_not_forget_the_sandboxs_new_disk() {
    let c = TestCluster::start(0, 0).await;
    // Without the victim's disk there is room for two; with it, not for one.
    let (one, two) = (room(&[SMALL_MIB]), room(&[SMALL_MIB, SMALL_MIB]));
    let victim = c.stopped_sandbox("victim", "node-1", two - one + 20_000).await;
    c.set_pool_free("node-1", one - 10_000);
    c.report_disks("node-1", vec![], vec![]).await;

    // The node evicts the victim's disk for another Start, and is still at work on that
    // request (it measures its pool last).
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    c.n1.behavior.lock().unwrap().evict_measure_hold = Some(hold.clone());
    let other = c.new_sandbox("other", "small").await;
    let other_start = tokio::spawn({
        let (http, url) = (c.http.clone(), c.url(&format!("/v1/sandboxes/{other}/start")));
        async move { send(http.post(url).json(&serde_json::json!({"preferred_node_id": "node-1"}))).await.0 }
    });
    wait_for("the victim's disk to be evicted", || async { !c.disks_on("node-1").contains(&victim) }).await;

    // Meanwhile the victim starts there again, cold, and the node reports its new disk.
    c.report_disks("node-1", vec![], vec![]).await;
    let (status, restarted) = c.start_sandbox(victim, Some("node-1")).await;
    assert_eq!((status, restarted["restored_from_s3"].as_bool()), (200, Some(true)), "{restarted}");
    assert_eq!(c.stop_sandbox(victim).await.0, 200);
    c.report_disks("node-1", vec![], vec![]).await;
    assert_eq!(c.get_sandbox(victim).await["next_start"], "warm");

    // The answer is newer than that report and names the disk of generation 1. The one of
    // generation 2 stays known.
    hold.add_permits(10);
    assert_eq!(other_start.await.unwrap(), 200);
    assert_eq!(c.get_sandbox(victim).await["next_start"], "warm");
}

#[tokio::test]
async fn a_pool_measurement_that_arrives_after_a_newer_one_is_not_recorded() {
    let c = TestCluster::start(0, 0).await;
    let recorded_free = || async {
        sqlx::query_scalar::<_, i64>("SELECT free_disk_mib FROM nodes WHERE id = 'node-1'").fetch_one(&c.db).await.unwrap()
    };
    let report = |node_start, seq, free_disk_mib, taken: bool| {
        let req = c.internal("node-1", "/internal/v1/nodes/heartbeat").json(&NodeHeartbeatReq {
            free_disk_mib,
            space_stamp: SpaceStamp { node_start, seq },
            ..empty_heartbeat(1, None)
        });
        async move { assert_eq!(req.send().await.unwrap().status(), if taken { 200 } else { 409 }) }
    };
    report(7, 10, 18_000, true).await;
    assert_eq!(recorded_free().await, 18_000);
    report(7, 9, 30_000, false).await;
    assert_eq!(recorded_free().await, 18_000, "an older measurement of the same node start");
    report(7, 11, 17_000, true).await;
    assert_eq!(recorded_free().await, 17_000);
    report(8, 1, 25_000, true).await;
    assert_eq!(recorded_free().await, 25_000, "the node restarted: its count starts again");
    // The stub reports for that start from here on.
    c.n1.node_start.store(8, Ordering::SeqCst);

    // An eviction answer that a newer report overtook: the pool had 40,000 MiB free when the
    // node measured it for the answer, and has 18,000 by the time of its next report. The
    // same when the node process restarted in between and the report is the new one's.
    for (round, node_restarts) in [false, true].into_iter().enumerate() {
        c.set_pool_free("node-1", 400_000);
        c.report_disks("node-1", vec![], vec![]).await;
        let victim = c.stopped_sandbox(&format!("victim-{round}"), "node-1", 30_000).await;
        c.set_pool_free("node-1", 10_000);
        c.report_disks("node-1", vec![], vec![]).await;
        let hold = Arc::new(tokio::sync::Semaphore::new(0));
        c.n1.behavior.lock().unwrap().evict_answer_hold = Some(hold.clone());
        let room = ortam_control::capacity::Room { free_mib: SMALL_MIB, all_or_nothing: true };
        let measured_before = c.n1.measurements.load(Ordering::SeqCst);
        let making_room = tokio::spawn({
            let st = c.control.clone();
            async move { ortam_control::capacity::make_room(&st, "node-1", room, None).await.unwrap() }
        });
        wait_for("the victim's disk to be evicted", || async { !c.disks_on("node-1").contains(&victim) }).await;
        wait_for("the answer to be measured", || async { c.n1.measurements.load(Ordering::SeqCst) > measured_before }).await;
        if node_restarts {
            // The new process's first measurement has a lower number than the answer's.
            let restarted = c.n1.node_start.fetch_add(1, Ordering::SeqCst) + 1;
            report(restarted, 1, 18_000, true).await;
        } else {
            c.set_pool_free("node-1", 18_000);
            c.report_disks("node-1", vec![], vec![]).await;
        }
        assert_eq!(recorded_free().await, 18_000);
        hold.add_permits(10);
        assert_eq!(making_room.await.unwrap(), (1, true), "what the node answered");
        assert_eq!(recorded_free().await, 18_000, "the answer's 40,000 MiB are older than the report");
        c.n1.behavior.lock().unwrap().evict_answer_hold = None;
    }
}

#[tokio::test]
async fn a_start_evicts_as_many_small_disks_as_it_takes_and_none_when_all_of_them_are_too_few() {
    // 85 saved disks of 250 MiB, and 19,480 MiB short of what a 20 GiB disk needs: 78 of them
    // have to go. A node deletes 64 for one request, so that takes two.
    let c = TestCluster::start(0, 0).await;
    let mut saved = Vec::new();
    for n in 0..85 {
        saved.push(c.stopped_sandbox(&format!("s{n}"), "node-1", 250).await);
    }
    c.set_pool_free("node-1", room(&[SMALL_MIB]) - 19_480);
    c.report_disks("node-1", vec![], vec![]).await;
    let wanted = c.new_sandbox("wanted", "small").await;
    let (status, started) = c.start_sandbox(wanted, Some("node-1")).await;
    assert_eq!(status, 200, "{started}");
    assert_eq!(
        c.evictions_asked("node-1"),
        [saved.clone(), saved[64..].to_vec()],
        "each request names every evictable disk there is"
    );
    let kept: BTreeSet<Uuid> = saved[78..].iter().copied().chain([wanted]).collect();
    assert_eq!(c.disks_on("node-1"), kept, "the 78 stopped longest ago went, and no more");

    // A disk of 40 GiB beside it needs far more: the 7 disks left cannot make that, so
    // none of them is deleted for a Start that is refused anyway.
    c.report_disks("node-1", vec![act_report(wanted, 1, "Running", None)], vec![]).await;
    let big = c.new_sandbox_with(serde_json::json!({"name": "big", "disk_gib": 40})).await;
    let (status, refused) = c.start_sandbox(big, Some("node-1")).await;
    assert_eq!(status, 507, "{refused}");
    assert_eq!(c.disks_on("node-1"), kept);

    // The background loop leaves them alone as well: all of them together would not bring the
    // pool to its target, and each of them is a fast Start for its Sandbox.
    c.set_pool_free("node-1", 30_000);
    c.report_disks("node-1", vec![act_report(wanted, 1, "Running", None)], vec![]).await;
    let asked_before = c.evictions_asked("node-1").len();
    keep_groups_above_low_water(&c.control).await;
    assert_eq!(c.disks_on("node-1"), kept);
    assert_eq!(c.evictions_asked("node-1").len(), asked_before, "the node is not even asked");
}

/// A Start undone before it ran (refused by another node, never sent, or refused by the node that
/// holds the saved disk before it booted anything) leaves the disk as it is: warm, not purged, and
/// the next Start boots it. The Sandbox's generation is its newest attempt's and never goes back.
/// While a Start is in progress elsewhere, the disk is not purged either.
#[tokio::test]
async fn a_start_undone_before_it_ran_keeps_the_saved_disk_warm_where_it_is() {
    let c = TestCluster::start(0, 0).await;
    let id = c.stopped_sandbox("kept", "node-1", 2048).await;
    c.report_disks("node-1", vec![], vec![]).await;
    let generation = c.get_sandbox(id).await["authoritative_generation"].as_i64().unwrap();
    let purged = |hb: &NodeHeartbeatResp| hb.delete_sandboxes.iter().any(|cmd| cmd.sandbox_id == id);
    let c = &c;
    let still_warm = |attempts: i64| async move {
        let after = c.get_sandbox(id).await;
        assert_eq!(
            (after["state"].as_str(), after["node_id"].as_str(), after["authoritative_generation"].as_i64(), after["next_start"].as_str()),
            (Some("Stopped"), Some("node-1"), Some(generation + attempts), Some("warm")),
            "{after}"
        );
        assert!(!purged(&c.report_disks("node-1", vec![], vec![]).await), "the warm disk is not purged");
    };

    // node-2 has no free VM slot; node-1 reports while the Start waits there.
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    {
        let mut b = c.n2.behavior.lock().unwrap();
        (b.start_no_vm_slot, b.start_hold) = (true, Some(hold.clone()));
    }
    let refused = async {
        let (status, body) = c.start_sandbox(id, Some("node-2")).await;
        assert_eq!(status, 503, "{body}");
    };
    let meanwhile = async {
        while c.n2.start_calls.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!purged(&c.report_disks("node-1", vec![], vec![]).await), "not while the Start has not come up");
        hold.add_permits(1);
    };
    tokio::join!(refused, meanwhile);
    {
        let mut b = c.n2.behavior.lock().unwrap();
        (b.start_no_vm_slot, b.start_hold) = (false, None);
    }
    still_warm(1).await;

    // A Start that cannot be sent to the node it names.
    let n2_addr = c.n2_addr.clone();
    c.set_rpc_addr("node-2", &dead_addr().await).await;
    assert_eq!(c.start_sandbox(id, Some("node-2")).await.0, 502);
    c.set_rpc_addr("node-2", &n2_addr).await;
    still_warm(2).await;

    // The node that holds the disk refuses before it could boot anything (its room is still
    // being wiped).
    c.n1.behavior.lock().unwrap().start_try_later = Some(ortam_proto::SPACE_BEING_CLEARED);
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 503);
    c.n1.behavior.lock().unwrap().start_try_later = None;
    still_warm(3).await;

    // The next Start boots the disk where it is.
    let (status, warm) = c.start_sandbox(id, Some("node-1")).await;
    assert_eq!((status, warm["restored_from_s3"].as_bool()), (200, Some(false)), "{warm}");
    assert_eq!(c.get_sandbox(id).await["authoritative_generation"].as_i64(), Some(generation + 4));
}

/// The disk of the node the Sandbox is on is never purged while it may hold what is not committed:
/// during a Stop (its save recorded on the node before Control commits it), and for a disk ahead
/// of storage whose stopped save recorded a restore point Control never heard of (its answer was
/// lost after a refused Start). A clean disk is purged once the Sandbox's committed restore point
/// is another than the one it holds.
#[tokio::test]
async fn a_disk_whose_save_may_not_be_committed_is_never_purged_and_a_superseded_one_is() {
    let c = TestCluster::start(0, 0).await;
    let purged = |hb: &NodeHeartbeatResp, id: Uuid| hb.delete_sandboxes.iter().find(|cmd| cmd.sandbox_id == id).cloned();
    let saved_as = |id: Uuid, rp: Uuid| {
        let mut disks = c.n1.disks.lock().unwrap();
        let d = disks.get_mut(&id).unwrap();
        (d.restore_point_id, d.dirty) = (Some(rp), false);
    };

    // A: the Stop holds; the node already recorded its save, which Control has not committed.
    let stopping = c.running_sandbox("stopping", "node-1").await;
    let generation = c.get_sandbox(stopping).await["authoritative_generation"].as_i64().unwrap();
    let node_hold = Arc::new(tokio::sync::Semaphore::new(0));
    c.n1.behavior.lock().unwrap().stop_hold = Some(node_hold.clone());
    let stop = tokio::spawn(c.http.post(c.url(&format!("/v1/sandboxes/{stopping}/stop"))).send());
    wait_for("the Stop to be admitted", || async { c.get_sandbox(stopping).await["state"] == "Stopping" }).await;
    saved_as(stopping, Uuid::new_v4());
    let hb = c.report_disks("node-1", vec![act_report(stopping, generation, "Stopping", None)], vec![]).await;
    assert_eq!(purged(&hb, stopping), None, "not during its Stop");
    node_hold.add_permits(1);
    c.n1.behavior.lock().unwrap().stop_hold = None;
    assert_eq!(stop.await.unwrap().unwrap().status(), 200);

    // B: ahead of storage; a stopped save recorded a restore point whose answer was lost.
    let (ahead, _) = c.stopped_with_failed_final_upload("ahead", "node-1").await;
    saved_as(ahead, Uuid::new_v4());
    let hb = c.report_disks("node-1", vec![], vec![]).await;
    assert_eq!(purged(&hb, ahead), None, "not while it may be the newest copy");

    // A clean copy on a node the Sandbox is no longer on (a Start elsewhere timed out and the
    // Sandbox is Lost there) goes once no Start of it is under way.
    let moved = c.stopped_sandbox("moved", "node-1", 2048).await;
    sqlx::query("UPDATE sandboxes SET state = 'Lost', recovery_state = 'rollback_to_restore_point', node_id = 'node-2' WHERE id = $1")
        .bind(moved)
        .execute(&c.db)
        .await
        .unwrap();
    let cached = c.n1.disks.lock().unwrap()[&moved].generation;
    let cmd = purged(&c.report_disks("node-1", vec![], vec![]).await, moved).expect("the copy elsewhere is purged");
    assert_eq!((cmd.max_epoch, cmd.max_generation, cmd.purge_dirty), (1, cached, false));
    // The same report also shows a VM of that Sandbox here, of another node's run: its stop is not
    // turned into a purge the node may then skip.
    let cmd = purged(&c.report_disks("node-1", vec![act_report(moved, cached + 1, "Starting", None)], vec![]).await, moved).expect("stopped");
    assert_eq!((cmd.stop_vm_only, cmd.saved_as), (true, None), "{cmd:?}");
    // A written one there (a Promote replaced it, or the Sandbox was recovered elsewhere) is
    // quarantined, not deleted and not kept for ever.
    let written = c.stopped_sandbox("written", "node-1", 2048).await;
    sqlx::query("UPDATE sandboxes SET node_id = 'node-2' WHERE id = $1").bind(written).execute(&c.db).await.unwrap();
    c.n1.disks.lock().unwrap().get_mut(&written).unwrap().dirty = true;
    let cached = c.n1.disks.lock().unwrap()[&written].generation;
    let cmd = purged(&c.report_disks("node-1", vec![], vec![]).await, written).expect("quarantined");
    assert_eq!((cmd.quarantine, cmd.purge_dirty, cmd.max_epoch, cmd.max_generation), (true, false, 1, cached));

    // Fact (a): a clean disk of another restore point than the committed one goes, at its own
    // generation.
    let superseded = c.stopped_sandbox("superseded", "node-1", 2048).await;
    let reported = json_uuid(&c.get_sandbox(superseded).await["restore_point_id"]);
    assert_eq!(c.start_sandbox(superseded, Some("node-1")).await.0, 200);
    assert_eq!(c.stop_sandbox(superseded).await.0, 200);
    assert_ne!(json_uuid(&c.get_sandbox(superseded).await["restore_point_id"]), reported);
    saved_as(superseded, reported);
    let cached = c.n1.disks.lock().unwrap()[&superseded].generation;
    let cmd = purged(&c.report_disks("node-1", vec![], vec![]).await, superseded).expect("purged");
    // It names what the report said the disk was: the node keeps a disk saved as another since.
    assert_eq!((cmd.max_epoch, cmd.max_generation, cmd.purge_dirty, cmd.saved_as), (1, cached, false, Some(reported)));

    // Saved as a restore point Control does not know (a save whose answer was lost, after which the
    // Sandbox moved on): it may hold what is in no committed restore point, so it is quarantined.
    let unknown = c.stopped_sandbox("unknown", "node-1", 2048).await;
    sqlx::query("UPDATE sandboxes SET node_id = 'node-2' WHERE id = $1").bind(unknown).execute(&c.db).await.unwrap();
    saved_as(unknown, Uuid::new_v4());
    let cmd = purged(&c.report_disks("node-1", vec![], vec![]).await, unknown).expect("quarantined");
    assert!(cmd.quarantine && !cmd.purge_dirty, "{cmd:?}");
}

/// A Lost Sandbox's clean disk saved as a restore point Control never committed (a save whose
/// answer was lost) is newer than storage: it is adopted, not purged as another restore point.
#[tokio::test]
async fn a_lost_sandboxs_disk_saved_as_an_uncommitted_restore_point_is_adopted_before_any_purge() {
    let c = TestCluster::start(0, 0).await;
    let id = c.running_sandbox("lost", "node-1").await;
    let generation = c.get_sandbox(id).await["authoritative_generation"].as_i64().unwrap();
    sqlx::query("UPDATE activations SET ended_at = now(), end_reason = 'lost' WHERE sandbox_id = $1 AND ended_at IS NULL")
        .bind(id)
        .execute(&c.db)
        .await
        .unwrap();
    sqlx::query("UPDATE sandboxes SET state = 'Lost', recovery_state = 'rollback_to_restore_point' WHERE id = $1")
        .bind(id)
        .execute(&c.db)
        .await
        .unwrap();
    {
        let mut disks = c.n1.disks.lock().unwrap();
        let d = disks.get_mut(&id).unwrap();
        (d.generation, d.restore_point_id, d.dirty) = (generation, Some(Uuid::new_v4()), false);
    }
    let hb = c.report_disks("node-1", vec![], vec![]).await;
    assert!(!hb.delete_sandboxes.iter().any(|cmd| cmd.sandbox_id == id), "{:?}", hb.delete_sandboxes);
    let after = c.get_sandbox(id).await;
    assert_eq!((after["recovery_state"].as_str(), &after["local_ahead_of_s3"]), (Some("local_disk_intact"), &serde_json::json!(true)), "{after}");

    // Not a disk a Promote that succeeded after it superseded: the promoted disk is newer.
    let promoted = c.running_sandbox("promoted", "node-1").await;
    let generation = c.get_sandbox(promoted).await["authoritative_generation"].as_i64().unwrap();
    sqlx::query("UPDATE activations SET ended_at = now(), end_reason = 'lost' WHERE sandbox_id = $1 AND ended_at IS NULL")
        .bind(promoted)
        .execute(&c.db)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO activations(sandbox_id, cluster_epoch, generation, node_id, phase, op_id, ended_at, end_reason)
         VALUES ($1, 1, $2, 'node-2', 'Promoting', $3, now(), 'promoted')",
    )
    .bind(promoted)
    .bind(generation + 1)
    .bind(Uuid::new_v4())
    .execute(&c.db)
    .await
    .unwrap();
    sqlx::query("UPDATE sandboxes SET state = 'Lost', recovery_state = 'rollback_to_restore_point', authoritative_generation = $2 WHERE id = $1")
        .bind(promoted)
        .bind(generation + 1)
        .execute(&c.db)
        .await
        .unwrap();
    {
        let mut disks = c.n1.disks.lock().unwrap();
        let d = disks.get_mut(&promoted).unwrap();
        (d.generation, d.restore_point_id, d.dirty) = (generation, Some(Uuid::new_v4()), false);
    }
    c.report_disks("node-1", vec![], vec![]).await;
    let after = c.get_sandbox(promoted).await;
    assert_eq!((after["recovery_state"].as_str(), &after["local_ahead_of_s3"]), (Some("rollback_to_restore_point"), &serde_json::json!(false)), "{after}");

    // Nor one a later activation whose end nobody saw may have superseded: a Start that timed
    // out may have booted, been adopted and saved on its node.
    let timed_out = c.running_sandbox("timed-out", "node-1").await;
    let generation = c.get_sandbox(timed_out).await["authoritative_generation"].as_i64().unwrap();
    sqlx::query("UPDATE activations SET ended_at = now(), end_reason = 'lost' WHERE sandbox_id = $1 AND ended_at IS NULL")
        .bind(timed_out)
        .execute(&c.db)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO activations(sandbox_id, cluster_epoch, generation, node_id, phase, op_id, ended_at, end_reason)
         VALUES ($1, 1, $2, 'node-2', 'Starting', $3, now(), 'start_timeout')",
    )
    .bind(timed_out)
    .bind(generation + 1)
    .bind(Uuid::new_v4())
    .execute(&c.db)
    .await
    .unwrap();
    sqlx::query("UPDATE sandboxes SET state = 'Lost', recovery_state = 'rollback_to_restore_point', authoritative_generation = $2 WHERE id = $1")
        .bind(timed_out)
        .bind(generation + 1)
        .execute(&c.db)
        .await
        .unwrap();
    {
        let mut disks = c.n1.disks.lock().unwrap();
        let d = disks.get_mut(&timed_out).unwrap();
        (d.generation, d.restore_point_id, d.dirty) = (generation, None, true);
    }
    let hb = c.report_disks("node-1", vec![], vec![]).await;
    let after = c.get_sandbox(timed_out).await;
    assert_eq!((after["recovery_state"].as_str(), &after["local_ahead_of_s3"]), (Some("rollback_to_restore_point"), &serde_json::json!(false)), "{after}");
    // Neither adopted nor kept for ever: it may be newer than storage, so it is quarantined.
    let cmd = hb.delete_sandboxes.iter().find(|cmd| cmd.sandbox_id == timed_out).expect("quarantined");
    assert!(cmd.quarantine && !cmd.purge_dirty, "{cmd:?}");

    // Nor while a Start of the Sandbox is under way: what it comes to decides first.
    let starting = c.running_sandbox("starting", "node-1").await;
    let generation = c.get_sandbox(starting).await["authoritative_generation"].as_i64().unwrap();
    sqlx::query("UPDATE activations SET ended_at = now(), end_reason = 'lost' WHERE sandbox_id = $1 AND ended_at IS NULL")
        .bind(starting)
        .execute(&c.db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO activations(sandbox_id, cluster_epoch, generation, node_id, phase, op_id) VALUES ($1, 1, $2, 'node-2', 'Starting', $3)")
        .bind(starting)
        .bind(generation + 1)
        .bind(Uuid::new_v4())
        .execute(&c.db)
        .await
        .unwrap();
    sqlx::query("UPDATE sandboxes SET state = 'Lost', recovery_state = 'rollback_to_restore_point', authoritative_generation = $2 WHERE id = $1")
        .bind(starting)
        .bind(generation + 1)
        .execute(&c.db)
        .await
        .unwrap();
    {
        let mut disks = c.n1.disks.lock().unwrap();
        let d = disks.get_mut(&starting).unwrap();
        (d.generation, d.restore_point_id, d.dirty) = (generation, None, true);
    }
    c.report_disks("node-1", vec![], vec![]).await;
    let after = c.get_sandbox(starting).await;
    assert_eq!((after["recovery_state"].as_str(), &after["local_ahead_of_s3"]), (Some("rollback_to_restore_point"), &serde_json::json!(false)), "{after}");
}

#[tokio::test]
async fn a_start_the_node_refuses_before_boot_keeps_the_saved_disk_warm_and_adopts_nothing() {
    let c = TestCluster::start(0, 0).await;
    let id = c.stopped_sandbox("kept", "node-1", 2048).await;
    c.report_disks("node-1", vec![], vec![]).await;
    assert_eq!(c.get_sandbox(id).await["next_start"], "warm");

    // The node refuses the Start before any VM exists. Its disk is still the unwritten copy
    // of the restore point, now at the generation Control moved on to: warm, and evictable.
    c.n1.behavior.lock().unwrap().start_fail = true;
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 502);
    c.n1.behavior.lock().unwrap().start_fail = false;
    c.report_disks("node-1", vec![], vec![]).await;
    let after = c.get_sandbox(id).await;
    assert_eq!((after["state"].as_str(), after["next_start"].as_str()), (Some("Stopped"), Some("warm")), "{after}");
    let (status, warm) = c.start_sandbox(id, Some("node-1")).await;
    assert_eq!((status, warm["restored_from_s3"].as_bool()), (200, Some(false)), "{warm}");
    assert_eq!(c.stop_sandbox(id).await.0, 200);

    // The same for a node that has no free VM slot: 503, and the disk stays warm.
    c.report_disks("node-1", vec![], vec![]).await;
    c.n1.behavior.lock().unwrap().start_no_vm_slot = true;
    let (status, body) = c.start_sandbox(id, Some("node-1")).await;
    assert_eq!(status, 503, "{body}");
    c.n1.behavior.lock().unwrap().start_no_vm_slot = false;
    c.report_disks("node-1", vec![], vec![]).await;
    let after = c.get_sandbox(id).await;
    assert_eq!((after["state"].as_str(), after["next_start"].as_str()), (Some("Stopped"), Some("warm")), "{after}");
    let (status, warm) = c.start_sandbox(id, Some("node-1")).await;
    assert_eq!((status, warm["restored_from_s3"].as_bool()), (200, Some(false)), "{warm}");
    assert_eq!(c.stop_sandbox(id).await.0, 200);

    // The same refusal, but Control never hears the answer: the Start times out and the
    // Sandbox is Lost. The disk the node kept is unwritten, so it is not taken for a copy
    // that is newer than storage.
    c.report_disks("node-1", vec![], vec![]).await;
    c.n1.behavior.lock().unwrap().start_refused_unheard = true;
    assert_ne!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    c.n1.behavior.lock().unwrap().start_refused_unheard = false;
    sqlx::query("UPDATE activations SET phase_updated_at = now() - interval '1 hour', missed_heartbeats = 1 WHERE sandbox_id = $1 AND ended_at IS NULL")
        .bind(id)
        .execute(&c.db)
        .await
        .unwrap();
    let generation = c.get_sandbox(id).await["authoritative_generation"].as_i64().unwrap();
    let expired = ortam_control::nodes::expire_stale_starting_activation(&c.db, id, "node-1", 1, generation).await.unwrap();
    assert_eq!(expired, 1);
    let kept = c.n1.disks.lock().unwrap()[&id].clone();
    assert_eq!((kept.generation, kept.dirty), (generation - 1, false), "the disk as it was: {kept:?}");
    c.report_disks("node-1", vec![], vec![]).await;
    let lost = c.get_sandbox(id).await;
    assert_eq!(
        (lost["state"].as_str(), lost["recovery_state"].as_str(), lost["local_ahead_of_s3"].as_bool()),
        (Some("Lost"), Some("rollback_to_restore_point"), Some(false)),
        "{lost}"
    );
}

/// A refused Start of a disk ahead of storage moves Control's generation on, and the node's
/// journal with it, while the disk stays at the generation it ran as. The stopped save names
/// both: the disk is recorded at Control's generation, so it is a warm cache there, and once
/// the Sandbox runs elsewhere a heartbeat's purge names a generation the node's journal lets go.
#[tokio::test]
async fn a_disk_saved_after_a_refused_start_is_the_cache_at_controls_generation_and_its_purge_goes_through() {
    let cluster = TestCluster::start_save_retry(Duration::from_secs(3600), false).await;
    let c = &cluster;
    let id = c.running_sandbox("ahead", "node-1").await;
    let ran_as = c.get_sandbox(id).await["authoritative_generation"].as_i64().unwrap();
    c.n1.behavior.lock().unwrap().stop_final_uploaded = false;
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    c.n1.behavior.lock().unwrap().stop_final_uploaded = true;
    assert_eq!(c.get_sandbox(id).await["local_ahead_of_s3"], true);

    c.n1.behavior.lock().unwrap().start_fail = true;
    assert_ne!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    c.n1.behavior.lock().unwrap().start_fail = false;
    let controls = c.get_sandbox(id).await["authoritative_generation"].as_i64().unwrap();
    assert!(controls > ran_as);
    assert_eq!(c.n1.disks.lock().unwrap()[&id].generation, ran_as, "the refused Start left the disk as it ran");

    // The first save's answer is lost after the node recorded the disk at Control's generation:
    // the retry still names the generation it ran as, and finds the disk the save recorded.
    c.n1.behavior.lock().unwrap().stopped_save_answer_lost = true;
    let lost = retry_stopped_save(&c.control, id).await;
    c.n1.behavior.lock().unwrap().stopped_save_answer_lost = false;
    assert_eq!((lost, c.n1.disks.lock().unwrap()[&id].generation), ("failed", controls));
    assert_eq!(c.get_sandbox(id).await["local_ahead_of_s3"], true);
    sqlx::query("UPDATE sandboxes SET save_retry_next_at = now() WHERE id = $1").bind(id).execute(&c.db).await.unwrap();

    assert_eq!(retry_stopped_save(&c.control, id).await, "saved");
    let asked = c.stopped_save_reqs().pop().unwrap().1;
    assert_eq!((asked.generation, asked.authoritative_generation), (ran_as, controls));
    c.report_disks("node-1", vec![], vec![]).await;
    let saved = c.get_sandbox(id).await;
    assert_eq!(
        (saved["state"].as_str(), &saved["local_ahead_of_s3"], saved["next_start"].as_str()),
        (Some("Stopped"), &serde_json::json!(false), Some("warm")),
        "{saved}"
    );

    // Started on the other node: the purge node-1 is told of names at least the generation of
    // the refused Start, the highest its journal holds.
    let (status, moved) = c.start_sandbox(id, Some("node-2")).await;
    assert_eq!((status, moved["restored_from_s3"].as_bool()), (200, Some(true)), "{moved}");
    let hb = c.report_disks("node-1", vec![], vec![]).await;
    let purge = hb.delete_sandboxes.iter().find(|cmd| cmd.sandbox_id == id).expect("node-1's disk is purged");
    assert!(!purge.stop_vm_only && (purge.max_epoch, purge.max_generation) >= (1, controls), "{purge:?}");
}

/// A disk ahead of storage grown in Control while Stopped, whose Start that would have grown it
/// was refused: when Control comes to know the disk at that Start's generation (a save whose
/// answer was lost recorded it there, and a heartbeat of a `Lost` Sandbox adopted it), its save is
/// still of the disk's own size, the size of the newest run that came up.
#[tokio::test]
async fn a_stopped_disk_whose_growing_start_never_came_up_is_saved_at_its_own_size() {
    let cluster = TestCluster::start_save_retry(Duration::from_secs(3600), false).await;
    let c = &cluster;
    let id = c.running_sandbox("grown", "node-1").await;
    c.n1.behavior.lock().unwrap().stop_final_uploaded = false;
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    c.n1.behavior.lock().unwrap().stop_final_uploaded = true;
    let ran_at = c.get_sandbox(id).await["disk_gib"].as_i64().unwrap();
    let (status, grown) = c.patch_sandbox(&c.http, id, serde_json::json!({"disk_gib": ran_at + 20})).await;
    assert_eq!(status, 200, "{grown}");
    c.n1.behavior.lock().unwrap().start_fail = true;
    assert_ne!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    c.n1.behavior.lock().unwrap().start_fail = false;
    // What the lost answer and the heartbeat's adoption leave: the disk recorded, and known by
    // Control, at the refused Start's generation; the disk still of the size it ran with.
    let controls = c.get_sandbox(id).await["authoritative_generation"].as_i64().unwrap();
    sqlx::query("UPDATE sandboxes SET local_ahead_generation = authoritative_generation WHERE id = $1").bind(id).execute(&c.db).await.unwrap();
    c.n1.sidecar_gens.lock().unwrap().insert(id, controls);
    c.n1.disks.lock().unwrap().get_mut(&id).unwrap().generation = controls;
    assert_eq!(retry_stopped_save(&c.control, id).await, "saved");
    let saved = c.get_sandbox(id).await;
    assert_eq!((&saved["local_ahead_of_s3"], saved["save_status"].as_str()), (&serde_json::json!(false), Some("current")), "{saved}");
}

/// `ortam-control check`, which `ortam-doctor` runs: each line passes on a healthy install and
/// fails on its own when the one thing it is about is broken.
#[tokio::test]
async fn check_passes_on_a_healthy_install_and_fails_only_the_line_that_is_broken() {
    let archive = tempfile::tempdir().unwrap();
    let pg = archiving_pg(archive.path(), "");
    let (_pg, db_url) = fresh_database_on(pg).await;
    let db = PgPoolOptions::new().max_connections(4).connect(&db_url).await.unwrap();
    let keys = || Ok(MasterKeyring::from_single(1, [0x42u8; 32]).unwrap());
    let s3_dir = tempfile::tempdir().unwrap();
    let fault_store = Arc::new(FaultableStore::new(s3_dir.path()));
    let store = || Ok(fault_store.clone() as Arc<dyn BlobStore>);
    const MAX_AGE: i64 = 3600;
    let failed = |checks: Vec<check::Check>| -> Vec<&'static str> {
        checks.into_iter().filter(|c| !c.ok && !c.warning).map(|c| c.name).collect()
    };
    let warned = |checks: &[check::Check]| -> Vec<&'static str> {
        checks.iter().filter(|c| c.warning).map(|c| c.name).collect()
    };

    // A database without the schema fails the database line, and the check migrates nothing.
    let not_set_up = check::run(&db, keys(), store(), MAX_AGE, HETZNER).await;
    let names: Vec<_> = not_set_up.iter().map(|c| c.name).collect();
    assert_eq!(
        names,
        ["database", "restore", "master_key", "object_storage", "wal_archive", "backup", "oldest_backup", "bucket", "platform_artifacts"]
    );
    assert!(failed(not_set_up).contains(&"database"));
    let tables: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(tables, 0, "the check must not migrate");

    migrate(&db).await.unwrap();
    let key_dir = tempfile::tempdir().unwrap();
    auth::bootstrap(&db, &keys().unwrap(), "default", &key_dir.path().join("operator.key")).await.unwrap();
    // Not backed up yet, and nothing to create a Sandbox from. No backup has no age.
    assert_eq!(failed(check::run(&db, keys(), store(), MAX_AGE, HETZNER).await), ["backup", "platform_artifacts"]);
    let none = ortam_control::snapshots_gc::backup_horizon(&db, MAX_AGE, 0).await.unwrap();
    assert_eq!((none.last_backup_age_secs, none.oldest_backup_age_secs, none.late(), none.oldest_too_old()), (None, None, true, false));
    report_backup_ok(&db, chrono::Utc::now() - chrono::Duration::days(3)).await.unwrap();
    let register = |kind, version: &str, sha256: &str| {
        let manifest = BaseManifest { kind, version: version.into(), sha256: sha256.into(), size_bytes: 4096 };
        let key = base_object_key(version, sha256);
        let (db, store) = (db.clone(), fault_store.clone());
        async move {
            store.put_create_only(&key, Bytes::from_static(b"archive")).await.unwrap();
            bases::register(&db, &manifest, &key).await.unwrap()
        }
    };
    register(bases::Kind::Base, TEST_BASE, TEST_BASE_SHA256).await;
    assert_eq!(failed(check::run(&db, keys(), store(), MAX_AGE, HETZNER).await), ["platform_artifacts"], "no kernel yet");
    register(bases::Kind::Kernel, TEST_KERNEL, TEST_KERNEL_SHA256).await;
    // A registered kernel whose archive is gone from the bucket: no new node could fetch it.
    let kernel_archive = base_object_key(TEST_KERNEL, TEST_KERNEL_SHA256);
    fault_store.inner.delete(&kernel_archive).await.unwrap();
    assert_eq!(failed(check::run(&db, keys(), store(), MAX_AGE, HETZNER).await), ["platform_artifacts"], "kernel archive missing");
    fault_store.put_create_only(&kernel_archive, Bytes::from_static(b"archive")).await.unwrap();
    let healthy = check::run(&db, keys(), store(), MAX_AGE, HETZNER).await;
    assert!(healthy.iter().all(|c| c.ok && c.fix.is_none()), "{healthy:?}");
    assert!(
        fault_store.inner.list_prefix(check::PROBE_PREFIX).await.unwrap().is_empty(),
        "the probe left its object behind"
    );

    // Another key than the one the database was bootstrapped with, or none.
    let wrong = Ok(MasterKeyring::from_single(1, [0x07u8; 32]).unwrap());
    assert_eq!(failed(check::run(&db, wrong, store(), MAX_AGE, HETZNER).await), ["master_key"]);
    let missing = Err(anyhow::anyhow!("no master key file"));
    assert_eq!(failed(check::run(&db, missing, store(), MAX_AGE, HETZNER).await), ["master_key"]);

    // Storage that refuses writes, lists or deletes, that overwrites a create-only object, or
    // that is not configured.
    for fault in [&fault_store.fail_puts, &fault_store.fail_lists, &fault_store.fail_deletes, &fault_store.overwrite_puts] {
        fault.store(true, Ordering::SeqCst);
        let checks = check::run(&db, keys(), store(), MAX_AGE, HETZNER).await;
        fault.store(false, Ordering::SeqCst);
        assert_eq!(failed(checks), ["object_storage"]);
    }
    let unset = Err(anyhow::anyhow!("--s3-endpoint must be set"));
    assert_eq!(failed(check::run(&db, keys(), unset, MAX_AGE, HETZNER).await), ["object_storage", "platform_artifacts"]);

    // An archive that fails, then works again.
    set_archive_command(&db, "false").await;
    assert_eq!(failed(check::run(&db, keys(), store(), MAX_AGE, HETZNER).await), ["wal_archive"]);
    set_archive_command(&db, &format!("cp %p {}/%f", archive.path().display())).await;
    assert!(failed(check::run(&db, keys(), store(), MAX_AGE, HETZNER).await).is_empty());

    // A backup reported longer ago than the limit.
    sqlx::query("UPDATE cluster_state SET last_backup_ok_at = now() - interval '2 hours' WHERE id = 1")
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(failed(check::run(&db, keys(), store(), MAX_AGE, HETZNER).await), ["backup"]);
    assert!(ortam_control::snapshots_gc::backup_horizon(&db, MAX_AGE, 0).await.unwrap().late(), "paused is late");

    // Later than the daily backup allows, before garbage collection pauses: a warning, and so is
    // an oldest backup kept more than 8 days ago. Neither fails.
    const TWO_DAYS: i64 = 172_800;
    sqlx::query("UPDATE cluster_state SET last_backup_ok_at = now() - interval '27 hours' WHERE id = 1")
        .execute(&db)
        .await
        .unwrap();
    let late = check::run(&db, keys(), store(), TWO_DAYS, HETZNER).await;
    assert_eq!((warned(&late), failed(late)), (vec!["backup"], vec![]));
    report_backup_ok(&db, chrono::Utc::now() - chrono::Duration::days(9)).await.unwrap();
    let old = check::run(&db, keys(), store(), TWO_DAYS, HETZNER).await;
    let oldest = old.iter().find(|c| c.name == "oldest_backup").unwrap();
    assert!(oldest.detail.contains("more than 8 days ago") && oldest.fix.is_some(), "{oldest:?}");
    assert_eq!((warned(&old), failed(old)), (vec!["oldest_backup"], vec![]));
    report_backup_ok(&db, chrono::Utc::now()).await.unwrap();

    // The bucket against its limits: two archives and a pack of 8 objects are 10 objects; a pack
    // garbage collection deleted is no longer in the bucket.
    for gc_state in ["live", "deleted"] {
        sqlx::query(
            "INSERT INTO packs(id, s3_prefix, chunk_count, chunks_per_object, object_count, packed_bytes, kek_version, key_wrapped, committed_at, gc_state)
             VALUES ($1, 'packs/node-1/p', 64, 8, 8, 8000, 1, '\\x00', now(), $2)",
        )
        .bind(Uuid::new_v4())
        .bind(gc_state)
        .execute(&db)
        .await
        .unwrap();
    }
    let limited = |max_objects| ortam_control::bucket::BucketLimits { max_bytes: 0, max_objects };
    let at = |max_objects| check::run(&db, keys(), store(), TWO_DAYS, limited(max_objects));
    let ok = at(13).await;
    let line = ok.iter().find(|c| c.name == "bucket").unwrap();
    assert!(line.ok && line.detail.starts_with("10 objects of 13 (76.9%), 8000 bytes (no limit set); not counted"), "{line:?}");
    let warning = at(12).await;
    assert_eq!((warned(&warning), failed(warning)), (vec!["bucket"], vec![]));
    let critical = at(11).await;
    assert_eq!((warned(&critical), failed(critical)), (vec![], vec!["bucket"]));

    // A restored database (on another timeline than Control last served on) until it is marked
    // restored; the check changes nothing.
    let current: i64 = ortam_control::restore::current_pg_timeline(&db).await.unwrap();
    for (served, fails) in [(None, false), (Some(current), false), (Some(current - 1), true)] {
        sqlx::query("UPDATE cluster_state SET pg_timeline_id = $1 WHERE id = 1").bind(served).execute(&db).await.unwrap();
        let checks = check::run(&db, keys(), store(), MAX_AGE, HETZNER).await;
        assert_eq!(failed(checks), if fails { vec!["restore"] } else { vec![] }, "{served:?}");
        let kept: Option<i64> = sqlx::query_scalar("SELECT pg_timeline_id FROM cluster_state WHERE id = 1").fetch_one(&db).await.unwrap();
        assert_eq!(kept, served);
    }
}

/// The command prints every line as JSON, exits 1 when one fails, and leaves the schema to
/// the service: a check run with a newer binary migrates nothing under a running Control.
#[tokio::test]
async fn check_command_prints_json_fails_with_status_1_and_does_not_migrate() {
    let (_pg, db_url) = fresh_database().await;
    let dir = tempfile::tempdir().unwrap();
    let db_url_file = dir.path().join("database.url");
    ortam_proto::secret_file::replace(&db_url_file, db_url.as_bytes()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ortam-control"))
        .env_clear()
        .args(["--database-url-file", db_url_file.to_str().unwrap(), "check"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", String::from_utf8_lossy(&out.stderr));
    let printed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let lines = printed["checks"].as_array().unwrap();
    assert_eq!(lines.len(), 9, "{printed}");
    // A database with no cluster yet was not restored; every other line fails, with its fix.
    assert!(
        lines.iter().all(|line| if line["name"] == "restore" { line["ok"] == true } else { line["ok"] == false && line["fix"].is_string() }),
        "{printed}"
    );
    let db = PgPoolOptions::new().max_connections(1).connect(&db_url).await.unwrap();
    let tables: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(tables, 0, "the check migrated the database");
}

/// Without WAL archiving no restore reaches past the last backup: the check fails although
/// Control itself runs without it.
#[tokio::test]
async fn check_fails_when_wal_archiving_is_off() {
    let (_pg, db_url) = fresh_database().await;
    let db = PgPoolOptions::new().max_connections(4).connect(&db_url).await.unwrap();
    migrate(&db).await.unwrap();
    let keys = MasterKeyring::from_single(1, [0x42u8; 32]).unwrap();
    let key_dir = tempfile::tempdir().unwrap();
    auth::bootstrap(&db, &keys, "default", &key_dir.path().join("operator.key")).await.unwrap();
    report_backup_ok(&db, chrono::Utc::now()).await.unwrap();
    let s3_dir = tempfile::tempdir().unwrap();
    let store: Arc<dyn BlobStore> = Arc::new(LocalDirStore::new(s3_dir.path()).unwrap());
    let checks = check::run(&db, Ok(keys), Ok(store), 3600, HETZNER).await;
    let wal = checks.iter().find(|c| c.name == "wal_archive").unwrap();
    assert!(!wal.ok && wal.detail.contains("archive_mode"), "{wal:?}");
}

/// Control's checks of a save with what it knows of the Sandbox: each change to a manifest the
/// node seals makes it one Control must not commit, and the Sandbox keeps its restore point.
#[tokio::test]
async fn a_save_whose_manifest_is_not_of_the_sandboxes_disk_is_not_committed() {
    let c = TestCluster::start(0, 0).await;
    let id = c.running_sandbox("manifests", "node-1").await;
    let snapshot = || async {
        let sent = c.http.post(format!("{}/v1/sandboxes/{id}/snapshots", c.base_url)).send();
        sent.await.unwrap().status().as_u16()
    };
    assert_eq!(snapshot().await, 201);
    let saved = c.get_sandbox(id).await["restore_point_id"].clone();
    assert!(saved.is_string());

    let wrong: [(&str, fn(&mut RootManifest)); 7] = [
        ("a smaller disk than before", |m| {
            m.slots.truncate(19 * 1024);
        }),
        ("a larger disk", |m| m.slots.resize(20 * 1024 + 1, Slot::Base)),
        ("another base image", |m| m.base.sha256[0] ^= 1),
        ("another base version", |m| m.base.version.push('x')),
        ("the new pack's size", |m| m.packs.iter_mut().for_each(|p| p.stored_bytes += 1)),
        ("the nonces of an inherited pack", |m| m.packs.iter_mut().for_each(|p| p.nonce_prefix[7] ^= 1)),
        ("an inherited chunk in another slot", |m| m.slots.reverse()),
    ];
    for (what, change) in wrong {
        c.n1.behavior.lock().unwrap().change_manifest = Some(change);
        assert_eq!(snapshot().await, 502, "{what}");
        assert_eq!(c.get_sandbox(id).await["restore_point_id"], saved, "{what}");
    }
    assert_eq!(c.count("SELECT count(*) FROM snapshots").await, 1);
    c.n1.behavior.lock().unwrap().change_manifest = None;
    assert_eq!(snapshot().await, 201);
    assert_ne!(c.get_sandbox(id).await["restore_point_id"], saved);
}

/// What the bucket holds, read from it: its objects of packs, manifests and base images, and the
/// bytes of the first two (the figures `bucket::stored` counts from the database).
async fn bucket_holds(store: &LocalDirStore) -> (i64, i64) {
    let (mut objects, mut bytes) = (0, 0);
    for object in store.list_prefix("").await.unwrap() {
        if object.key.starts_with("bases/") {
            objects += 1;
        } else if object.key.starts_with("packs/") || object.key.starts_with("manifests/") {
            objects += 1;
            bytes += object.size_bytes as i64;
        }
    }
    (objects, bytes)
}

/// A bucket at its limit (docs/operations/capacity.md, When the bucket is full): a save is
/// answered only once all of it is stored, one cut short leaves the Sandbox its last save and what
/// that needs, garbage collection removes what the failed one stored, and Starts restore on. What
/// Control counts in the bucket is what it holds, but for the objects of a failed save.
#[tokio::test]
async fn a_full_bucket_fails_saves_and_loses_nothing_while_gc_and_restores_go_on() {
    let c = TestCluster::start(0, 0).await;
    let snapshot = |id: Uuid| {
        let sent = c.http.post(format!("{}/v1/sandboxes/{id}/snapshots", c.base_url)).send();
        async move {
            let answer = sent.await.unwrap();
            let status = answer.status().as_u16();
            (status, answer.json::<serde_json::Value>().await.unwrap()["id"].clone())
        }
    };
    let counted = || async {
        let stored = ortam_control::bucket::stored(&c.db).await.unwrap();
        (stored.objects, stored.bytes)
    };
    // The archives of the registered base image and kernel, which a cluster's bucket holds.
    for (version, sha256) in [(TEST_BASE, TEST_BASE_SHA256), (TEST_KERNEL, TEST_KERNEL_SHA256)] {
        c.fault_store.inner.put_create_only(&base_object_key(version, sha256), Bytes::from_static(b"archive")).await.unwrap();
    }
    let kept = c.running_sandbox("kept", "node-1").await;
    assert_eq!(c.stop_sandbox(kept).await.0, 200);
    let id = c.running_sandbox("full", "node-1").await;
    // A Snapshot deleted: its manifest goes at the next garbage collection, and its restore
    // point's row stays, as a deleted Snapshot names it.
    let (status, first) = snapshot(id).await;
    assert_eq!(status, 201);
    assert_eq!(snapshot(id).await.0, 201);
    let deleted = c.http.delete(format!("{}/v1/snapshots/{}", c.base_url, first.as_str().unwrap())).send().await.unwrap();
    assert_eq!(deleted.status(), 200);
    let saved = c.get_sandbox(id).await["restore_point_id"].clone();
    let saved_packs = c.sandbox_packs(id).await;
    assert!(saved.is_string() && !saved_packs.is_empty());
    let before = bucket_holds(&c.fault_store.inner).await;
    assert_eq!(counted().await, before);

    // The bucket takes the pack's objects and refuses the manifest: no answer of success, the
    // Sandbox keeps its save, and what the failed save stored is not counted.
    c.n1.behavior.lock().unwrap().bucket_full_after_pack = true;
    assert_eq!(snapshot(id).await.0, 502);
    c.n1.behavior.lock().unwrap().bucket_full_after_pack = false;
    assert_eq!(c.get_sandbox(id).await["restore_point_id"], saved);
    assert_eq!(c.sandbox_packs(id).await, saved_packs);
    let failed: Uuid = sqlx::query_scalar("SELECT id FROM packs WHERE upload_sandbox_id = $1 AND committed_at IS NULL")
        .bind(id)
        .fetch_one(&c.db)
        .await
        .unwrap();
    let failed_prefix = format!("packs/node-1/{failed}/");
    assert!(!c.fault_store.inner.list_prefix(&failed_prefix).await.unwrap().is_empty());
    assert!(bucket_holds(&c.fault_store.inner).await.0 > before.0);
    assert_eq!(counted().await, before);

    // Now the bucket refuses every new object, Control's and the servers'.
    c.fault_store.refusing_links.set(full_bucket().await).unwrap();
    c.fault_store.fail_puts.store(true, Ordering::SeqCst);
    assert_eq!(snapshot(id).await.0, 502);
    assert_eq!(c.get_sandbox(id).await["restore_point_id"], saved);

    // Garbage collection deletes the failed save's objects once no link to them can be used,
    // and keeps every object of the Sandbox's save.
    for table in ["packs", "allocated_manifests"] {
        sqlx::query(&format!("UPDATE {table} SET retired_at = now() - interval '2 hours' WHERE committed_at IS NULL AND retired_at IS NOT NULL"))
            .execute(&c.db)
            .await
            .unwrap();
    }
    let gc = c.run_gc().await;
    assert!(gc["deleted_packs"].as_array().unwrap().contains(&serde_json::json!(failed)), "{gc}");
    assert!(c.fault_store.inner.list_prefix(&failed_prefix).await.unwrap().is_empty());
    for pack in &saved_packs {
        assert!(!c.fault_store.inner.list_prefix(&format!("packs/node-1/{pack}/")).await.unwrap().is_empty(), "{pack}");
    }
    let after = bucket_holds(&c.fault_store.inner).await;
    assert!(after.0 < before.0, "the deleted Snapshot's manifest is gone: {after:?} {before:?}");
    assert_eq!(counted().await, after);

    // A Start on a server without the disk restores it from the bucket: the manifest and every
    // object of its pack are read through Control's links.
    c.n2.behavior.lock().unwrap().start_delay_ms = 2000;
    let start = tokio::spawn({
        let http = c.http.clone();
        let url = format!("{}/v1/sandboxes/{kept}/start", c.base_url);
        async move { http.post(url).json(&serde_json::json!({"preferred_node_id": "node-2"})).send().await.unwrap() }
    });
    let start_req = loop {
        let sent = c.n2.last_start_req.lock().unwrap().clone();
        match sent.filter(|r| r.sandbox_id == kept) {
            Some(req) => break req,
            None => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    };
    let manifest_ref = start_req.restore_manifest.clone().unwrap();
    let client = PresignedHttpClient::new().unwrap();
    let key: [u8; 32] = hex::decode(&manifest_ref.key_hex).unwrap().try_into().unwrap();
    let base = BaseRef::new(TEST_BASE, TEST_BASE_SHA256).unwrap();
    let raw = client.get_url(&manifest_ref.get_url).await.unwrap();
    let manifest = open_manifest(&raw, &manifest_ref.sha256_hex, manifest_ref.manifest_id, &base, &key, MAX_SLOTS).unwrap();
    let packs: Vec<Uuid> = manifest.pack_ids().collect();
    assert_eq!(packs, start_req.pack_keys.iter().map(|k| k.pack_id).collect::<Vec<_>>());
    for pack in packs {
        let links: PresignRestoreResp = c
            .internal("node-2", "/internal/v1/restores/presign-objects")
            .json(&PresignRestoreReq {
                sandbox_id: kept,
                cluster_epoch: start_req.cluster_epoch,
                generation: start_req.generation,
                restore_point_id: manifest_ref.manifest_id,
                objects: vec![PackObject { pack_id: pack, object_index: 0 }],
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let read = client.get_url(&links.get_urls[0]).await.unwrap();
        let stored = c.fault_store.inner.get(&object_key(&format!("packs/node-1/{pack}"), 0)).await.unwrap();
        assert_eq!(read, stored, "{pack}");
    }
    assert_eq!(start.await.unwrap().status(), 200);
    assert_eq!(c.get_sandbox(kept).await["state"], "Running");
}

/// A node gets links to a Sandbox's objects only for the Start that restores them.
#[tokio::test]
async fn download_links_are_signed_for_the_start_under_way_alone() {
    let c = TestCluster::start(0, 0).await;
    let id = c.running_sandbox("restoring", "node-1").await;
    let other = c.running_sandbox("other", "node-1").await;
    for sandbox in [id, other] {
        assert_eq!(c.stop_sandbox(sandbox).await.0, 200);
    }
    let restore_point = json_uuid(&c.get_sandbox(id).await["restore_point_id"]);
    let pack = *c.sandbox_packs(id).await.first().unwrap();
    let other_pack = *c.sandbox_packs(other).await.first().unwrap();

    // A cold Start on another node, held while it restores.
    c.n2.behavior.lock().unwrap().start_delay_ms = 4000;
    let start = tokio::spawn({
        let http = c.http.clone();
        let url = format!("{}/v1/sandboxes/{id}/start", c.base_url);
        async move { http.post(url).json(&serde_json::json!({"preferred_node_id": "node-2"})).send().await.unwrap() }
    });
    let start_req = loop {
        let sent = c.n2.last_start_req.lock().unwrap().clone();
        match sent.filter(|r| r.sandbox_id == id) {
            Some(req) => break req,
            None => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    };
    assert_eq!(start_req.pack_keys.iter().map(|k| k.pack_id).collect::<Vec<_>>(), [pack]);
    let good = PresignRestoreReq {
        sandbox_id: id,
        cluster_epoch: start_req.cluster_epoch,
        generation: start_req.generation,
        restore_point_id: restore_point,
        objects: vec![PackObject { pack_id: pack, object_index: 0 }],
    };
    let ask = |node: &'static str, req: &PresignRestoreReq| {
        c.internal(node, "/internal/v1/restores/presign-objects").json(req).send()
    };
    let answer = ask("node-2", &good).await.unwrap();
    assert_eq!(answer.status(), 200);
    let links: PresignRestoreResp = answer.json().await.unwrap();
    assert!(links.ttl_secs >= 60);
    let body = PresignedHttpClient::new().unwrap().get_url(&links.get_urls[0]).await.unwrap();
    assert_eq!(body.len(), FAKE_CHUNK_BYTES);

    let object = |pack_id, object_index| PackObject { pack_id, object_index };
    let refused = [
        (400, "nothing", PresignRestoreReq { objects: vec![], ..good.clone() }),
        (400, "too many", PresignRestoreReq { objects: vec![object(pack, 0); 33], ..good.clone() }),
        (403, "an object it does not have", PresignRestoreReq { objects: vec![object(pack, 1)], ..good.clone() }),
        (403, "one of two", PresignRestoreReq { objects: vec![object(pack, 0), object(other_pack, 0)], ..good.clone() }),
        (403, "another Sandbox's pack", PresignRestoreReq { objects: vec![object(other_pack, 0)], ..good.clone() }),
        (403, "another Sandbox", PresignRestoreReq { sandbox_id: other, ..good.clone() }),
        (403, "another generation", PresignRestoreReq { generation: good.generation + 1, ..good.clone() }),
        (403, "another epoch", PresignRestoreReq { cluster_epoch: good.cluster_epoch + 1, ..good.clone() }),
        (403, "another restore point", PresignRestoreReq { restore_point_id: Uuid::new_v4(), ..good.clone() }),
    ];
    for (status, what, req) in &refused {
        assert_eq!(ask("node-2", req).await.unwrap().status().as_u16(), *status, "{what}");
    }
    assert_eq!(ask("node-1", &good).await.unwrap().status(), 403, "another node");
    let set = |sql: &'static str| sqlx::query(sql).bind(id).execute(&c.db);
    set("UPDATE sandboxes SET local_ahead_of_s3 = true WHERE id = $1").await.unwrap();
    assert_eq!(ask("node-2", &good).await.unwrap().status(), 403, "the disk on a server is newer");
    set("UPDATE sandboxes SET local_ahead_of_s3 = false WHERE id = $1").await.unwrap();
    for (status, expected) in [("unreachable", 503), ("online", 200)] {
        sqlx::query("UPDATE nodes SET status = $1 WHERE id = 'node-2'").bind(status).execute(&c.db).await.unwrap();
        assert_eq!(ask("node-2", &good).await.unwrap().status(), expected, "{status}");
    }
    assert_eq!(start.await.unwrap().status(), 200);
    // The Start is over, and so is its claim to links.
    assert_eq!(ask("node-2", &good).await.unwrap().status(), 403);
}

/// A restore point of as many packs as one can refer to: it is committed, builds up and starts
/// cold like any other, whatever it takes in requests.
#[tokio::test]
async fn a_restore_point_of_the_most_packs_is_saved_and_starts_cold() {
    let c = TestCluster::start(0, 0).await;
    let id = c.running_sandbox("many-packs", "node-1").await;
    assert_eq!(c.stop_sandbox(id).await.0, 200);

    // A restore point as it is after many saves whose packs were too large to fold: committed
    // packs of a chunk each, as many as a manifest can refer to.
    let mut tx = c.db.begin().await.unwrap();
    let mut manifest = RootManifest {
        base: test_base(),
        packs: vec![],
        slots: vec![Slot::Base; 20 * 1024],
    };
    let mut ids: Vec<Uuid> = (0..MAX_PACKS).map(|_| Uuid::new_v4()).collect();
    ids.sort();
    for (n, &pack) in ids.iter().enumerate() {
        ortam_control::state::allocate_pack_tx(&mut tx, &c.master_keys, pack, "node-1", 20, None).await.unwrap();
        manifest.packs.push(PackEntry {
            id: pack,
            nonce_prefix: [2; 8],
            chunks_per_object: ortam_proto::DEFAULT_CHUNKS_PER_OBJECT,
            stored_bytes: 100,
        });
        manifest.slots[10_000 + n] = Slot::Chunk(ChunkRef {
            pack: n as u32,
            chunk_index: 0,
            offset: 0,
            length: 100,
            codec: Codec::Zstd,
        });
    }
    sqlx::query(
        "UPDATE packs SET chunk_count = 1, object_count = 1, packed_bytes = 100, committed_at = now() WHERE id = ANY($1)",
    )
    .bind(&ids)
    .execute(&mut *tx)
    .await
    .unwrap();
    let restore_point = Uuid::new_v4();
    let alloc = allocate_manifest_tx(&mut tx, &c.master_keys, restore_point, "node-1", 20, None).await.unwrap();
    let (object, manifest_stats) = seal_manifest(&manifest, restore_point, &alloc.key_raw).unwrap();
    c.store.put_create_only(&alloc.s3_key, object).await.unwrap();
    record_restore_point_tx(
        &mut tx,
        restore_point,
        "sandbox",
        id,
        id,
        1,
        &test_base(),
        Some(20 << 30),
        Utc::now(),
        &VerifiedUpload { manifest, manifest_stats },
        &alloc,
        None,
        None,
    )
    .await
    .unwrap();
    sqlx::query("UPDATE sandboxes SET restore_point_id = $2 WHERE id = $1")
        .bind(id)
        .bind(restore_point)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(c.sandbox_packs(id).await.len(), MAX_PACKS);

    // It starts cold on a server that never had it, in a request far from the 32 MiB a node
    // takes.
    let (status, body) = c.start_sandbox(id, Some("node-2")).await;
    assert_eq!(status, 200, "{body}");
    let start = c.n2.last_start_req.lock().unwrap().clone().unwrap();
    assert_eq!(start.pack_keys.iter().map(|k| k.pack_id).collect::<Vec<_>>(), ids);
    assert!(serde_json::to_vec(&start).unwrap().len() < 256 * 1024);

    let save = || async {
        let sent = c.http.post(format!("{}/v1/sandboxes/{id}/snapshots", c.base_url)).send();
        sent.await.unwrap().status().as_u16()
    };
    // A save that makes no room for its pack has no manifest. One that does is committed.
    c.n2.behavior.lock().unwrap().never_compacts = true;
    assert_eq!(save().await, 502);
    c.n2.behavior.lock().unwrap().never_compacts = false;
    for n in 1..=3 {
        assert_eq!(save().await, 201);
        assert!(c.sandbox_packs(id).await.len() <= MAX_PACKS - n, "save {n}");
    }
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    // Its first copy on node-1 is redundant now and goes with node-1's next report.
    c.settle_disks("node-1").await;
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
}

/// A save whose node Control does not hear from for a moment, while it waits for links: it goes on
/// once Control does, and is committed once.
#[tokio::test]
async fn a_save_that_waited_for_control_is_committed_once() {
    let c = TestCluster::start(0, 0).await;
    let id = c.running_sandbox("waiting", "node-1").await;
    for kind in ["snapshot", "stop"] {
        c.n1.asked_again.store(0, Ordering::SeqCst);
        {
            let mut b = c.n1.behavior.lock().unwrap();
            (b.snapshot_delay_ms, b.stop_delay_ms) = (2000, 2000);
        }
        let saves = "SELECT count(*) FROM restore_points";
        let before = c.count(saves).await;
        let request = {
            let (http, base) = (c.http.clone(), c.base_url.clone());
            let path = if kind == "stop" { "stop" } else { "snapshots" };
            tokio::spawn(async move {
                let sent = http.post(format!("{base}/v1/sandboxes/{id}/{path}")).send().await.unwrap();
                sent.status().as_u16()
            })
        };
        let inflight = "SELECT count(*) FROM pack_references WHERE owner_kind IN ('snapshot_inflight', 'stop_inflight')";
        wait_for("the save to be allocated", || async { c.count(inflight).await > 0 }).await;
        sqlx::query("UPDATE nodes SET status = 'unreachable' WHERE id = 'node-1'").execute(&c.db).await.unwrap();
        wait_for("the node to be told to ask again", || async { c.n1.asked_again.load(Ordering::SeqCst) >= 3 }).await;
        assert_eq!(c.count(saves).await, before, "{kind}: nothing is committed meanwhile");
        sqlx::query("UPDATE nodes SET status = 'online' WHERE id = 'node-1'").execute(&c.db).await.unwrap();
        assert!((200..300).contains(&request.await.unwrap()), "{kind}");
        assert_eq!(c.count(saves).await, before + 1, "{kind}");
        let committed = "SELECT count(*) FROM packs WHERE committed_at IS NOT NULL";
        assert_eq!(c.count(committed).await, before + 1, "{kind}");
        c.assert_no_open_saves().await;
    }
}

/// A node Control has not heard from is told to ask again only for an operation that goes on.
#[tokio::test]
async fn a_save_that_ended_is_refused_for_good_to_an_unreachable_node() {
    let c = TestCluster::start(0, 0).await;
    let id = c.running_sandbox("ended", "node-1").await;
    c.n1.behavior.lock().unwrap().stop_delay_ms = 3000;
    let (http, url) = (c.http.clone(), c.url(&format!("/v1/sandboxes/{id}/stop")));
    let stop = tokio::spawn(async move { http.post(url).send().await });
    let allocated = || async {
        sqlx::query_as::<_, (Uuid, i64, Uuid, Uuid)>(
            "SELECT p.id, p.upload_generation, p.upload_op_id, m.id
             FROM packs p JOIN activations a ON a.op_id = p.upload_op_id AND a.phase = 'Stopping'
             JOIN allocated_manifests m ON m.upload_op_id = a.op_id",
        )
        .fetch_optional(&c.db)
        .await
        .unwrap()
    };
    wait_for("the Stop to be allocated", || async { allocated().await.is_some() }).await;
    let (pack_id, generation, op_id, manifest_id) = allocated().await.unwrap();
    let pack = serde_json::json!({
        "sandbox_id": id, "generation": generation, "op_id": op_id, "pack_id": pack_id,
        "first_object_index": 0, "sizes": [1000],
    });
    let manifest = serde_json::json!({
        "sandbox_id": id, "generation": generation, "op_id": op_id,
        "manifest_id": manifest_id, "size_bytes": 1000,
    });
    let ask = || async {
        let (http, url) = c.n1.control.get().unwrap();
        let mut answers = Vec::new();
        for (path, req) in [("presign-batch", &pack), ("presign-manifest", &manifest)] {
            let sent = http.post(format!("{url}/internal/v1/uploads/{path}")).json(req).send().await.unwrap();
            answers.push(sent.status().as_u16());
        }
        answers
    };
    assert_eq!(ask().await, [200, 200]);
    sqlx::query("UPDATE nodes SET status = 'unreachable' WHERE id = 'node-1'").execute(&c.db).await.unwrap();
    assert_eq!(ask().await, [503, 503]);
    sqlx::query("UPDATE activations SET ended_at = now() WHERE op_id = $1").bind(op_id).execute(&c.db).await.unwrap();
    assert_eq!(ask().await, [403, 403]);
    stop.abort();
}

/// A node that lost the record of a Sandbox's disk reports the disk in quarantine and no longer
/// as its local disk (ADR 0025, point 3). A `Stopped` Sandbox whose newest data was on that disk
/// is never silently older: it is `Lost`, back to its restore point, and the quarantined copy
/// is kept for the operator. Other Sandboxes are not touched.
#[tokio::test]
async fn a_disk_quarantined_at_node_start_makes_its_sandbox_lost() {
    let c = TestCluster::start(0, 0).await;
    let mut ids = Vec::new();
    for name in ["ahead", "kept", "saved"] {
        let (_, body) = c.create_sandbox(serde_json::json!({"name": name, "size": "small"})).await;
        let id = json_uuid(&body["id"]);
        assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
        assert_eq!(c.stop_sandbox(id).await.0, 200);
        ids.push(id);
    }
    let [ahead, kept, saved] = ids[..] else { unreachable!() };
    sqlx::query("UPDATE sandboxes SET local_ahead_of_s3 = true, local_ahead_generation = authoritative_generation WHERE id = ANY($1)")
        .bind(vec![ahead, kept])
        .execute(&c.db)
        .await
        .unwrap();
    let kept_generation: i64 = sqlx::query_scalar("SELECT authoritative_generation FROM sandboxes WHERE id = $1")
        .bind(kept)
        .fetch_one(&c.db)
        .await
        .unwrap();
    // A copy of the disk the Sandbox's run of `source_generation` left.
    let in_quarantine = |id: Uuid, qid: Uuid, source_generation: i64| QuarantinedDiskReport {
        quarantine_id: qid,
        sandbox_id: id,
        lv_name: format!("quar_{}", qid.simple()),
        size_bytes: 20 << 30,
        restore_epoch: 1,
        source_epoch: 1,
        source_generation,
        restore_point_id: None,
        base_version: TEST_BASE.into(),
    };
    let kept_disk = CachedSandboxEntry {
        sandbox_id: kept,
        cluster_epoch: 1,
        generation: kept_generation,
        restore_point_id: None,
        local_dirty: true,
        kept_mib: 0,
    };
    let (q_ahead, q_saved, q_kept) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    // The copy of `ahead` is one whose source its server no longer knows (its record and journal
    // were lost): it may be the newest there is.
    c.heartbeat_custom(
        "node-1",
        400_000,
        vec![],
        vec![kept_disk],
        vec![
            QuarantinedDiskReport { source_epoch: 0, ..in_quarantine(ahead, q_ahead, 0) },
            in_quarantine(saved, q_saved, kept_generation),
            in_quarantine(kept, q_kept, kept_generation - 1),
        ],
        BTreeMap::new(),
        1,
        None,
        vec![],
    )
    .await;
    let state_of = |id: Uuid| {
        sqlx::query_as::<_, (String, Option<String>, bool)>("SELECT state, recovery_state, local_ahead_of_s3 FROM sandboxes WHERE id = $1")
            .bind(id)
            .fetch_one(&c.db)
    };
    assert_eq!(state_of(ahead).await.unwrap(), ("Lost".into(), Some("rollback_to_restore_point".into()), false));
    assert_eq!(state_of(kept).await.unwrap(), ("Stopped".into(), None, true), "its disk is still its local disk");
    assert_eq!(state_of(saved).await.unwrap(), ("Stopped".into(), None, false), "nothing of it was only on the disk");
    let quarantined: i64 = sqlx::query_scalar("SELECT count(*) FROM quarantined_disks WHERE id = ANY($1) AND status = 'quarantined'")
        .bind(vec![q_ahead, q_saved])
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert_eq!(quarantined, 2, "the copies are kept to be promoted");

    // A copy older than the disk Control counts on is not that disk: a report that leaves the
    // disk out (one made before it) does not make the Sandbox Lost.
    c.heartbeat_custom("node-1", 400_000, vec![], vec![], vec![in_quarantine(kept, q_kept, kept_generation - 1)], BTreeMap::new(), 1, None, vec![]).await;
    assert_eq!(state_of(kept).await.unwrap(), ("Stopped".into(), None, true));
}

/// A heartbeat older than one taken, or of an earlier node start than one heard from, changes
/// neither the space nor the disks Control counts on there. A heartbeat measured before an
/// eviction answer of its start that is recorded already is taken, but keeps the answer's space
/// figures and disks.
#[tokio::test]
async fn an_older_heartbeat_does_not_undo_a_newer_measurement() {
    let c = TestCluster::start(0, 0).await;
    let disk = |id: u128| CachedSandboxEntry {
        sandbox_id: Uuid::from_u128(id),
        cluster_epoch: 1,
        generation: 1,
        restore_point_id: None,
        local_dirty: false,
        kept_mib: 0,
    };
    let report = |node_start: i64, seq: i64, free: i64, disks: Vec<CachedSandboxEntry>| NodeHeartbeatReq {
        free_disk_mib: free,
        cached_sandboxes: disks,
        space_stamp: SpaceStamp { node_start, seq },
        ..empty_heartbeat(1, None)
    };
    for (sent, taken, expected) in [
        (report(100, 5, 1000, vec![disk(1)]), true, (1000, 1)),
        // Sent before the one above, arriving after it.
        (report(100, 4, 9, vec![]), false, (1000, 1)),
        (report(100, 6, 2000, vec![]), true, (2000, 0)),
        // A later start counts from 0 again.
        (report(200, 0, 3000, vec![disk(1), disk(2)]), true, (3000, 2)),
        // An earlier start's, late: whatever it measured is older.
        (report(150, 9, 4000, vec![disk(1)]), false, (3000, 2)),
    ] {
        let answered = c.internal("node-1", "/internal/v1/nodes/heartbeat").json(&sent).send().await.unwrap();
        assert_eq!(answered.status(), if taken { 200 } else { 409 });
        let seen: (i64, i64) =
            sqlx::query_as("SELECT free_disk_mib, jsonb_array_length(cached_sandboxes)::bigint FROM nodes WHERE id = 'node-1'")
                .fetch_one(&c.db)
                .await
                .unwrap();
        assert_eq!(seen, expected);
    }

    // The node process of start 300: a heartbeat it put together before it answered an
    // eviction arrives after the answer was recorded.
    c.n1.node_start.store(300, Ordering::SeqCst);
    c.set_pool_free("node-1", 400_000);
    c.report_disks("node-1", vec![], vec![]).await;
    let victim = c.stopped_sandbox("victim", "node-1", 30_000).await;
    c.set_pool_free("node-1", 10_000);
    c.report_disks("node-1", vec![], vec![]).await;
    let (free_then, measured_then) = c.n1.measure_pool();
    let room = ortam_control::capacity::Room { free_mib: SMALL_MIB, all_or_nothing: true };
    assert_eq!(ortam_control::capacity::make_room(&c.control, "node-1", room, None).await.unwrap(), (1, true));
    let recorded = || async {
        sqlx::query_as::<_, (i64, i64)>("SELECT free_disk_mib, jsonb_array_length(cached_sandboxes)::bigint FROM nodes WHERE id = 'node-1'")
            .fetch_one(&c.db)
            .await
            .unwrap()
    };
    assert_eq!(recorded().await, (40_000, 0), "the answer");
    let q = QuarantinedDiskReport {
        quarantine_id: Uuid::new_v4(),
        sandbox_id: Uuid::new_v4(),
        lv_name: "n1_quar_y".into(),
        size_bytes: 1 << 30,
        restore_epoch: 1,
        source_epoch: 1,
        source_generation: 1,
        restore_point_id: None,
        base_version: TEST_BASE.into(),
    };
    let late = NodeHeartbeatReq {
        free_disk_mib: free_then,
        cached_sandboxes: vec![disk(3)],
        quarantined_disks: vec![q.clone()],
        space_stamp: measured_then,
        ..empty_heartbeat(1, None)
    };
    let answered = c.internal("node-1", "/internal/v1/nodes/heartbeat").json(&late).send().await.unwrap();
    assert_eq!(answered.status(), 200, "no heartbeat newer than it was taken");
    assert_eq!(recorded().await, (40_000, 0), "the answer's figures are newer");
    assert_eq!(c.count(&format!("SELECT count(*) FROM quarantined_disks WHERE id = '{}' AND status = 'quarantined'", q.quarantine_id)).await, 1);
    assert!(!c.disks_on("node-1").contains(&victim));

    // The node process restarts (start 400) and answers an eviction before its first
    // heartbeat. A heartbeat of start 300 that arrives then is of an earlier start than one
    // heard from, however late in its start it was made.
    c.set_pool_free("node-1", 400_000);
    c.report_disks("node-1", vec![], vec![]).await;
    c.stopped_sandbox("victim-2", "node-1", 30_000).await;
    c.set_pool_free("node-1", 10_000);
    c.report_disks("node-1", vec![], vec![]).await;
    c.n1.node_start.store(400, Ordering::SeqCst);
    assert_eq!(ortam_control::capacity::make_room(&c.control, "node-1", room, None).await.unwrap(), (1, true));
    let answered = recorded().await;
    let late = NodeHeartbeatReq { space_stamp: fresh_stamp(300), quarantined_disks: vec![], ..empty_heartbeat(1, None) };
    let refused = c.internal("node-1", "/internal/v1/nodes/heartbeat").json(&late).send().await.unwrap();
    assert_eq!(refused.status(), 409);
    assert_eq!(recorded().await, answered);
}

/// A heartbeat that a node process put together before the process ended (or before its
/// successor's heartbeat was taken) says nothing about the node now. Control refuses it whole:
/// it changes nothing, and the quarantined disk the newer process reported is not given up.
#[tokio::test]
async fn a_heartbeat_of_an_older_node_process_is_refused_whole() {
    let c = TestCluster::start(0, 0).await;
    let stamp = |node_start: i64, seq: i64| SpaceStamp { node_start, seq };
    let q = QuarantinedDiskReport {
        quarantine_id: Uuid::new_v4(),
        sandbox_id: Uuid::new_v4(),
        lv_name: "n1_quar_x".into(),
        size_bytes: 1 << 30,
        restore_epoch: 1,
        source_epoch: 1,
        source_generation: 1,
        restore_point_id: None,
        base_version: TEST_BASE.into(),
    };
    let send = |space_stamp: SpaceStamp, quarantined_disks: Vec<QuarantinedDiskReport>, free_disk_mib: i64| {
        let req = c.internal("node-1", "/internal/v1/nodes/heartbeat").json(&NodeHeartbeatReq {
            free_disk_mib,
            quarantined_disks,
            space_stamp,
            ..empty_heartbeat(1, None)
        });
        async move {
            let answered = req.send().await.unwrap();
            let status = answered.status().as_u16();
            (status, answered.json::<serde_json::Value>().await.unwrap_or_default())
        }
    };
    let status_of_q = || async {
        sqlx::query_scalar::<_, String>("SELECT status FROM quarantined_disks WHERE id = $1")
            .bind(q.quarantine_id)
            .fetch_one(&c.db)
            .await
            .unwrap()
    };
    let recorded_free = || async {
        sqlx::query_scalar::<_, i64>("SELECT free_disk_mib FROM nodes WHERE id = 'node-1'").fetch_one(&c.db).await.unwrap()
    };

    // The node process of start 2000 quarantined Q at its start and reports it.
    let (status, _) = send(stamp(2000, 1), vec![q.clone()], 30_000).await;
    assert_eq!(status, 200);
    assert_eq!(status_of_q().await, "quarantined");

    // A heartbeat of the process before it (start 1000, any seq), delayed on its way: it was put
    // together before Q existed.
    let (old_status, _) = send(stamp(1000, 500), vec![], 99_000).await;
    assert_eq!(status_of_q().await, "quarantined", "a report of an older process does not count");
    assert_eq!(recorded_free().await, 30_000);

    // The live process reports Q again: it is kept, not discarded.
    let (status, answer) = send(stamp(2000, 2), vec![q.clone()], 31_000).await;
    assert_eq!(status, 200);
    assert!(!answer["discard_quarantine_ids"].to_string().contains(&q.quarantine_id.to_string()), "{answer}");
    assert_eq!(status_of_q().await, "quarantined");
    assert_eq!(old_status, 409, "refused whole");

    // A heartbeat of the live process that its client gave up on and that arrives after a later
    // one was taken: refused whole as well.
    let (status, body) = send(stamp(2000, 1), vec![], 77_000).await;
    assert_eq!((status, status_of_q().await.as_str(), recorded_free().await), (409, "quarantined", 31_000), "{body}");
    // The same heartbeat twice: the second is not later than the first.
    let (status, _) = send(stamp(2000, 2), vec![], 77_000).await;
    assert_eq!((status, status_of_q().await.as_str(), recorded_free().await), (409, "quarantined", 31_000));
    for broken in [stamp(-1, 5), stamp(5000, -1)] {
        assert_eq!(send(broken, vec![], 77_000).await.0, 400);
    }

    // A delayed heartbeat that arrives before any of its successor's is in order; the
    // successor's then counts.
    let (status, _) = send(stamp(3000, 9), vec![q.clone()], 40_000).await;
    assert_eq!(status, 200);
    let (status, _) = send(stamp(4000, 1), vec![q.clone()], 41_000).await;
    assert_eq!((status, recorded_free().await), (200, 41_000));
    let (status, _) = send(stamp(3000, 10), vec![], 42_000).await;
    assert_eq!((status, status_of_q().await.as_str(), recorded_free().await), (409, "quarantined", 41_000));
}

/// A new enrollment (a new key) counts the node's starts afresh: its state directory may be
/// new, and its clock behind the old one. A retry of the same join does not: a late report of
/// the enrollment is still refused. An eviction answer of the enrollment before is not
/// recorded for the new one.
#[tokio::test]
async fn a_new_enrollment_counts_node_starts_afresh_and_a_retried_join_does_not() {
    let c = TestCluster::start(0, 0).await;
    let e = &c.enroller;
    let beat = |creds: &NodeCreds, node_start: i64, seq: i64| {
        let req = creds.http.post(format!("{}/internal/v1/nodes/heartbeat", e.internal_url)).json(&NodeHeartbeatReq {
            space_stamp: SpaceStamp { node_start, seq },
            ..empty_heartbeat(1, None)
        });
        async move { req.send().await.unwrap().status().as_u16() }
    };
    let token = join_token(&c.db, "node-3").await;
    let key = Arc::new(ortam_pki::generate_key().unwrap());
    let joined: NodeJoinResp = e.join(&token, &key).await.json().await.unwrap();
    let first = e.creds(key.clone(), joined.certificate_pem);
    assert_eq!(beat(&first, 1000, 2).await, 200);
    // The answer to the join was lost and the node asks again with the same key.
    assert_eq!(e.join(&token, &key).await.status(), 200);
    assert_eq!(beat(&first, 1000, 1).await, 409, "a late report of the same enrollment");
    assert_eq!(beat(&first, 900, 7).await, 409);
    assert_eq!(beat(&first, 1000, 3).await, 200);
    // Enrolled again with a new key, from a new state directory, its clock behind.
    let second_key = Arc::new(ortam_pki::generate_key().unwrap());
    let rejoined: NodeJoinResp = e.join(&join_token(&c.db, "node-3").await, &second_key).await.json().await.unwrap();
    let second = e.creds(second_key, rejoined.certificate_pem);
    assert_eq!(beat(&second, 10, 1).await, 200);
    assert_eq!(beat(&first, 1000, 9).await, 403, "the old enrollment");

    // node-1, start 50, answers an eviction; before the answer is recorded the node enrolls
    // again and its new process (start 10) reports. The answer is not recorded for it.
    c.n1.node_start.store(50, Ordering::SeqCst);
    c.set_pool_free("node-1", 400_000);
    c.report_disks("node-1", vec![], vec![]).await;
    c.stopped_sandbox("victim", "node-1", 30_000).await;
    c.set_pool_free("node-1", 10_000);
    c.report_disks("node-1", vec![], vec![]).await;
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    c.n1.behavior.lock().unwrap().evict_answer_hold = Some(hold.clone());
    let room = ortam_control::capacity::Room { free_mib: SMALL_MIB, all_or_nothing: true };
    let making_room = tokio::spawn({
        let st = c.control.clone();
        async move { ortam_control::capacity::make_room(&st, "node-1", room, None).await }
    });
    wait_for("the eviction to be answered", || async { c.n1.evict_reqs.lock().unwrap().len() == 1 }).await;
    let new_node_1 = c.enroll("node-1", &c.n1_addr).await;
    assert_eq!(beat(&new_node_1, 10, 1).await, 200);
    hold.add_permits(10);
    assert_eq!(making_room.await.unwrap().unwrap(), (1, true), "the answer came");
    let recorded: (i64, i64) = sqlx::query_as("SELECT space_node_start, free_disk_mib FROM nodes WHERE id = 'node-1'").fetch_one(&c.db).await.unwrap();
    assert_eq!(recorded, (10, 400_000), "what the new enrollment reported");
    assert_eq!(beat(&new_node_1, 10, 2).await, 200);
    c.n1.behavior.lock().unwrap().evict_answer_hold = None;

    // Nor is one that comes after the node was revoked.
    let recorded = || async {
        sqlx::query_as::<_, (i64, i64, i64)>("SELECT space_node_start, space_seq, free_disk_mib FROM nodes WHERE id = 'node-2'").fetch_one(&c.db).await.unwrap()
    };
    let cluster = &c;
    let evict_on_node_2 = move |name: &'static str| async move {
        cluster.set_pool_free("node-2", 400_000);
        cluster.report_disks("node-2", vec![], vec![]).await;
        cluster.stopped_sandbox(name, "node-2", 30_000).await;
        cluster.set_pool_free("node-2", 10_000);
        cluster.report_disks("node-2", vec![], vec![]).await;
    };
    evict_on_node_2("victim-revoked").await;
    let before = recorded().await;
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    c.n2.behavior.lock().unwrap().evict_answer_hold = Some(hold.clone());
    let measured_before = c.n2.measurements.load(Ordering::SeqCst);
    let making_room = tokio::spawn({
        let st = c.control.clone();
        async move { ortam_control::capacity::make_room(&st, "node-2", room, None).await }
    });
    wait_for("the answer to be measured", || async { c.n2.measurements.load(Ordering::SeqCst) > measured_before }).await;
    cluster_ca::revoke_node(&c.db, "node-2").await.unwrap();
    hold.add_permits(10);
    assert_eq!(making_room.await.unwrap().unwrap(), (1, true), "the answer came");
    assert_eq!(recorded().await, before, "the node was revoked");
}

/// A Stop that failed while the node then reports the VM running: the Sandbox is `Running`
/// again, its last save marked failed and its disk ahead of storage, never `Stopping` for good,
/// also when the failure is recorded after the reports (or after the Sandbox was taken for
/// `Lost`). A later Stop goes ahead.
#[tokio::test]
async fn a_stop_that_failed_with_its_vm_running_leaves_the_sandbox_running() {
    let cluster = TestCluster::start(0, 0).await;
    let c = &cluster;
    let id = json_uuid(&c.create_sandbox(serde_json::json!({"name": "unstoppable"})).await.1["id"]);
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    c.report_running("node-1", id, |_| {}).await;
    c.n1.behavior.lock().unwrap().stop_http_500 = true;
    assert_eq!(c.stop_sandbox(id).await.0, 502);
    assert_eq!(c.get_sandbox(id).await["state"], "Stopping");
    // Reports made after the Stop began, past its grace, say the VM runs.
    sqlx::query("UPDATE activations SET phase_updated_at = now() - interval '20 seconds' WHERE sandbox_id = $1 AND ended_at IS NULL")
        .bind(id)
        .execute(&c.db)
        .await
        .unwrap();
    c.report_running("node-1", id, |_| {}).await;
    c.report_running("node-1", id, |_| {}).await;
    let running = c.get_sandbox(id).await;
    assert_eq!(
        (running["state"].as_str(), running["save_status"].as_str(), running["local_ahead_of_s3"].as_bool()),
        (Some("Running"), Some("failed"), Some(true)),
        "{running}"
    );
    c.n1.behavior.lock().unwrap().stop_http_500 = false;
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    assert_eq!(c.get_sandbox(id).await["state"], "Stopped");

    // The same when the reports put it back to `Running` before the failed Stop's answer came:
    // the failure is recorded all the same.
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    let generation = c.get_sandbox(id).await["authoritative_generation"].as_i64().unwrap();
    let running_now = |report: &mut NodeActivationReport| report.generation = generation;
    c.report_running("node-1", id, running_now).await;
    let ahead = |view: &serde_json::Value| (view["state"].clone(), view["save_status"].clone(), view["local_ahead_of_s3"].clone());
    assert_eq!(ahead(&c.get_sandbox(id).await), (serde_json::json!("Running"), serde_json::json!("current"), serde_json::json!(false)));
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    {
        let mut b = c.n1.behavior.lock().unwrap();
        b.stop_http_500 = true;
        b.stop_hold = Some(hold.clone());
    }
    let stop = tokio::spawn({
        let (http, url) = (c.http.clone(), c.url(&format!("/v1/sandboxes/{id}/stop")));
        async move { send(http.post(url)).await.0 }
    });
    wait_for("the Stop to reach the node", || async { c.get_sandbox(id).await["state"] == "Stopping" }).await;
    sqlx::query("UPDATE activations SET phase_updated_at = now() - interval '20 seconds' WHERE sandbox_id = $1 AND ended_at IS NULL")
        .bind(id)
        .execute(&c.db)
        .await
        .unwrap();
    c.report_running("node-1", id, running_now).await;
    c.report_running("node-1", id, running_now).await;
    assert_eq!(c.get_sandbox(id).await["state"], "Running");
    hold.add_permits(1);
    assert_eq!(stop.await.unwrap(), 502);
    assert_eq!(ahead(&c.get_sandbox(id).await), (serde_json::json!("Running"), serde_json::json!("failed"), serde_json::json!(true)));

    // And when the node went silent meanwhile and the Sandbox was taken for `Lost`, its Stop
    // still open: the failure is recorded, and the node's reports bring the VM back.
    c.n1.behavior.lock().unwrap().stop_http_500 = false;
    c.n1.behavior.lock().unwrap().stop_hold = None;
    assert_eq!(c.stop_sandbox(id).await.0, 200);
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    let generation = c.get_sandbox(id).await["authoritative_generation"].as_i64().unwrap();
    let running_now = |report: &mut NodeActivationReport| report.generation = generation;
    c.report_running("node-1", id, running_now).await;
    {
        let mut b = c.n1.behavior.lock().unwrap();
        b.stop_http_500 = true;
        b.stop_hold = Some(hold.clone());
    }
    let stop = tokio::spawn({
        let (http, url) = (c.http.clone(), c.url(&format!("/v1/sandboxes/{id}/stop")));
        async move { send(http.post(url)).await.0 }
    });
    wait_for("the Stop to reach the node", || async { c.get_sandbox(id).await["state"] == "Stopping" }).await;
    sqlx::query("UPDATE nodes SET last_heartbeat_at = now() - interval '1 hour' WHERE id = 'node-1'").execute(&c.db).await.unwrap();
    let sweeper = spawn_heartbeat_sweeper(c.control.clone(), 60);
    wait_for("the Sandbox to be taken for lost", || async { c.get_sandbox(id).await["state"] == "Lost" }).await;
    sweeper.abort();
    hold.add_permits(1);
    assert_eq!(stop.await.unwrap(), 502);
    assert_eq!(ahead(&c.get_sandbox(id).await), (serde_json::json!("Lost"), serde_json::json!("failed"), serde_json::json!(true)));
    sqlx::query("UPDATE activations SET phase_updated_at = now() - interval '20 seconds' WHERE sandbox_id = $1 AND ended_at IS NULL")
        .bind(id)
        .execute(&c.db)
        .await
        .unwrap();
    c.report_running("node-1", id, running_now).await;
    c.report_running("node-1", id, running_now).await;
    assert_eq!(ahead(&c.get_sandbox(id).await), (serde_json::json!("Running"), serde_json::json!("failed"), serde_json::json!(true)));

    // A save that completed after the reports put it back to `Running` is not undone by the
    // failure of the Stop before it.
    sqlx::query("UPDATE sandboxes SET save_status = 'current', local_ahead_of_s3 = false, local_ahead_generation = NULL WHERE id = $1")
        .bind(id)
        .execute(&c.db)
        .await
        .unwrap();
    let stop = tokio::spawn({
        let (http, url) = (c.http.clone(), c.url(&format!("/v1/sandboxes/{id}/stop")));
        async move { send(http.post(url)).await.0 }
    });
    wait_for("the Stop to reach the node", || async { c.get_sandbox(id).await["state"] == "Stopping" }).await;
    sqlx::query("UPDATE activations SET phase_updated_at = now() - interval '20 seconds' WHERE sandbox_id = $1 AND ended_at IS NULL")
        .bind(id)
        .execute(&c.db)
        .await
        .unwrap();
    c.report_running("node-1", id, running_now).await;
    c.report_running("node-1", id, running_now).await;
    sqlx::query("UPDATE sandboxes SET save_status = 'current' WHERE id = $1").bind(id).execute(&c.db).await.unwrap();
    hold.add_permits(1);
    assert_eq!(stop.await.unwrap(), 502);
    assert_eq!(ahead(&c.get_sandbox(id).await), (serde_json::json!("Running"), serde_json::json!("current"), serde_json::json!(false)));
}

/// A Stop's failure that waits for the Sandbox's row while another transaction closes the Stop's
/// activation (the heartbeat that ends a quarantine after a new enrollment, say) records
/// nothing once that transaction committed: it looks at the activation after the wait.
#[tokio::test]
async fn a_stop_failure_that_waited_for_the_sandbox_sees_its_activation_closed() {
    let cluster = TestCluster::start(0, 0).await;
    let c = &cluster;
    let id = json_uuid(&c.create_sandbox(serde_json::json!({"name": "closed-meanwhile"})).await.1["id"]);
    assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
    c.report_running("node-1", id, |_| {}).await;
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    {
        let mut b = c.n1.behavior.lock().unwrap();
        b.stop_http_500 = true;
        b.stop_hold = Some(hold.clone());
    }
    let stop = tokio::spawn({
        let (http, url) = (c.http.clone(), c.url(&format!("/v1/sandboxes/{id}/stop")));
        async move { send(http.post(url)).await.0 }
    });
    wait_for("the Stop to reach the node", || async { c.get_sandbox(id).await["state"] == "Stopping" }).await;
    let mut closing = c.db.begin().await.unwrap();
    let closing_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&mut *closing).await.unwrap();
    sqlx::query("SELECT 1 FROM sandboxes WHERE id = $1 FOR UPDATE").bind(id).execute(&mut *closing).await.unwrap();
    sqlx::query("UPDATE activations SET ended_at = now(), end_reason = 'rejoined' WHERE sandbox_id = $1 AND ended_at IS NULL")
        .bind(id)
        .execute(&mut *closing)
        .await
        .unwrap();
    sqlx::query("UPDATE sandboxes SET state = 'Lost', recovery_state = 'rollback_to_restore_point' WHERE id = $1")
        .bind(id)
        .execute(&mut *closing)
        .await
        .unwrap();
    hold.add_permits(1);
    wait_for("the failure to wait for the Sandbox", || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))")
            .bind(closing_pid)
            .fetch_one(&c.db)
            .await
            .unwrap()
            > 0
    })
    .await;
    closing.commit().await.unwrap();
    assert_eq!(stop.await.unwrap(), 502);
    let after = c.get_sandbox(id).await;
    assert_eq!((after["state"].as_str(), after["local_ahead_of_s3"].as_bool()), (Some("Lost"), Some(false)), "{after}");
}

/// A disk node-1 set aside in quarantine: of `sandbox`, from its run at `source`.
fn quarantined_disk(quarantine_id: Uuid, sandbox: Uuid, restore_epoch: i64, source: (i64, i64)) -> QuarantinedDiskReport {
    QuarantinedDiskReport {
        quarantine_id,
        sandbox_id: sandbox,
        lv_name: format!("ortam_quar_{}", &quarantine_id.simple().to_string()[..12]),
        size_bytes: 20 * 1024 * 1024 * 1024,
        restore_epoch,
        source_epoch: source.0,
        source_generation: source.1,
        restore_point_id: None,
        base_version: TEST_BASE.into(),
    }
}

impl TestCluster {
    /// Confirms that `node_id` is off, as an operator does once its heartbeats stopped.
    async fn fence_lost_node(&self, node_id: &str) -> serde_json::Value {
        self.time_out(node_id).await;
        let (status, fenced) = send(self.http.post(self.url(&format!("/v1/nodes/{node_id}/fence-confirm")))).await;
        assert_eq!(status, 200, "{fenced}");
        fenced
    }

    /// node-1 enrolls again after a fence or a revocation, and restarts with its new certificate.
    async fn node_1_enrolls_again(&self) {
        let old = self.creds("node-1");
        let new = self.enroll("node-1", &self.n1_addr).await;
        old.tls.replace(ortam_pki::certs_from_pem(&new.certificate_pem).unwrap(), &new.key).unwrap();
    }

    /// node-1, enrolled again, reports `disks` in quarantine and nothing else, and is in service
    /// again with them listed.
    async fn node_1_returns_with(&self, disks: Vec<QuarantinedDiskReport>) {
        for _ in 0..2 {
            let report = NodeHeartbeatReq {
                local_disks_quarantined: true,
                quarantined_disks: disks.clone(),
                space_stamp: self.stamp_of("node-1"),
                ..empty_heartbeat(1, None)
            };
            let answer = self.internal("node-1", "/internal/v1/nodes/heartbeat").json(&report).send().await.unwrap();
            assert_eq!(answer.status(), 200);
        }
        let status: String = sqlx::query_scalar("SELECT status FROM nodes WHERE id = 'node-1'").fetch_one(&self.db).await.unwrap();
        assert_eq!(status, "online");
    }

    async fn promote(&self, quarantine_id: Uuid, body: Option<serde_json::Value>) -> (u16, serde_json::Value) {
        let request = self.http.post(self.url(&format!("/v1/quarantined-disks/{quarantine_id}/promote")));
        send(match body {
            Some(body) => request.json(&body),
            None => request,
        })
        .await
    }

    async fn restore_point_of(&self, sandbox: Uuid) -> serde_json::Value {
        self.get_sandbox(sandbox).await["restore_point_id"].clone()
    }
}

/// A server fenced in the restored database may have enrolled again after the restore point
/// and run Sandboxes there: the database cannot tell. It holds the barrier like every server,
/// until it reports in at the new epoch with no VM running or is fence-confirmed again, and
/// cluster status and a refused Start name it.
#[tokio::test]
async fn a_server_fenced_in_the_restored_database_holds_the_barrier_until_it_reports_or_is_fenced_again() {
    let c = TestCluster::start(0, 0).await;
    let timeline = current_pg_timeline(&c.db).await.unwrap();
    let id = c.running_sandbox("fenced-then-back", "node-1").await;
    // node-1 is lost and fenced. The backup that is restored below is taken here.
    c.fence_lost_node("node-1").await;
    // After the backup node-1 enrolled again under a new key and ran Sandboxes. The restore
    // loses that enrollment: the restored database does not know the key.
    let key = Arc::new(ortam_pki::generate_key().unwrap());
    let cert = c.control.ca.issue(&ortam_pki::node_name("node-1"), &key.subject_public_key_info(), CERT_LIFETIME).unwrap();
    let returned = c.enroller.creds(key, cert.pem);

    // Named as a missing server too, it is the one row it was.
    let rep = mark_restored(&c.db, timeline, &["node-1".into()], None).await.unwrap();
    assert!(rep.restore_barrier_active);
    assert_eq!((rep.waiting_nodes, rep.fenced_nodes), (vec!["node-1".to_owned(), "node-2".to_owned()], vec!["node-1".to_owned()]));
    c.heartbeat_with_epoch_token("node-2", vec![], vec![], BTreeMap::new(), rep.cluster_epoch, Some(rep.barrier_token), vec![])
        .await;
    let status = c.cluster_status().await;
    assert_eq!((&status["restore_barrier_active"], &status["waiting_nodes"]), (&serde_json::json!(true), &serde_json::json!(["node-1"])));
    let (code, refused) = c.recover_sandbox(id, Some("node-2")).await;
    assert_eq!(code, 409, "{refused}");
    assert!(refused["host_detail"].as_str().unwrap().contains(r#"["node-1"]"#), "{refused}");

    // The server itself is refused: Control does not know its key.
    let heartbeat = returned
        .http
        .post(format!("{}/internal/v1/nodes/heartbeat", c.enroller.internal_url))
        .json(&empty_heartbeat(rep.cluster_epoch, Some(rep.barrier_token)));
    assert_eq!(heartbeat.send().await.unwrap().status(), 403);
    // It runs, so a fence-confirm is refused, and cluster status says why.
    let refused_nodes = c.cluster_status().await["refused_nodes"].clone();
    assert_eq!((&refused_nodes[0]["node_id"], &refused_nodes[0]["reason"]), (&serde_json::json!("node-1"), &serde_json::json!("not_the_enrolled_key")), "{refused_nodes}");
    let (code, refused) = send(c.http.post(c.url("/v1/nodes/node-1/fence-confirm"))).await;
    assert_eq!(code, 409, "{refused}");
    assert!(refused["error"].as_str().unwrap().contains("not_the_enrolled_key"), "{refused}");
    // The operator makes sure it is off and fences it again: that lifts the barrier.
    let fence = c.http.post(c.url("/v1/nodes/node-1/fence-confirm")).json(&serde_json::json!({"force": true}));
    let (code, fenced) = send(fence).await;
    assert_eq!((code, &fenced["barrier_lifted"]), (200, &serde_json::json!(true)), "{fenced}");
    assert_eq!(c.recover_sandbox(id, Some("node-2")).await.0, 200);

    // Restored again. This time node-1 never enrolled again: it still holds the certificate
    // the database knows, and reports in at the new epoch, first with a VM it still runs.
    let rep = c.mark_restored().await;
    assert_eq!(rep.waiting_nodes, ["node-1", "node-2"]);
    c.heartbeat_with_epoch_token("node-2", vec![], vec![], BTreeMap::new(), rep.cluster_epoch, Some(rep.barrier_token), vec![])
        .await;
    let zombie = vec![act_report(id, 1, "Running", Some("/tmp/node-1/zombie.sock".into()))];
    let held = c
        .heartbeat_with_epoch_token("node-1", zombie, vec![], BTreeMap::new(), rep.cluster_epoch, Some(rep.barrier_token), vec![])
        .await;
    assert!(held.restore_barrier_active);
    assert!(held.delete_sandboxes.iter().any(|cmd| cmd.sandbox_id == id), "{:?}", held.delete_sandboxes);
    assert_eq!(c.cluster_status().await["waiting_nodes"], serde_json::json!(["node-1"]));
    let lifted = c
        .heartbeat_with_epoch_token("node-1", vec![], vec![], BTreeMap::new(), rep.cluster_epoch, Some(rep.barrier_token), vec![])
        .await;
    assert!(!lifted.restore_barrier_active);
    // It reported in, and it is still fenced: it gets no Sandbox.
    let node_1 = || async { sqlx::query_scalar::<_, String>("SELECT status FROM nodes WHERE id = 'node-1'").fetch_one(&c.db).await.unwrap() };
    assert_eq!(node_1().await, "fenced");
    assert_eq!(c.recover_sandbox(id, Some("node-1")).await.0, 409);

    // Restored again. A server the database does not know the key of can also come back by
    // enrolling again with a new token: it reports its disks quarantined at the new epoch,
    // which lifts the barrier, and it is in service again.
    let rep = c.mark_restored().await;
    c.heartbeat_with_epoch_token("node-2", vec![], vec![], BTreeMap::new(), rep.cluster_epoch, Some(rep.barrier_token), vec![])
        .await;
    assert_eq!(c.cluster_status().await["waiting_nodes"], serde_json::json!(["node-1"]));
    c.node_1_enrolls_again().await;
    let qid = Uuid::new_v4();
    let report = || NodeHeartbeatReq {
        local_disks_quarantined: true,
        quarantined_disks: vec![quarantined_disk(qid, id, rep.cluster_epoch, (1, 1))],
        space_stamp: c.stamp_of("node-1"),
        ..empty_heartbeat(rep.cluster_epoch, Some(rep.barrier_token))
    };
    let heartbeat = || async {
        let answer = c.internal("node-1", "/internal/v1/nodes/heartbeat").json(&report()).send().await.unwrap();
        assert_eq!(answer.status(), 200);
        answer.json::<NodeHeartbeatResp>().await.unwrap()
    };
    // The report that ends its wait records nothing else: the barrier holds until the disks it
    // quarantined are listed.
    assert!(heartbeat().await.restore_barrier_active);
    assert_eq!(node_1().await, "online");
    assert!(!heartbeat().await.restore_barrier_active);
    let (_, disks) = send(c.http.get(c.url("/v1/quarantined-disks"))).await;
    assert!(disks["quarantined_disks"].as_array().unwrap().iter().any(|d| d["id"] == qid.to_string()), "{disks}");
}

/// A server whose heartbeats arrive is not off: fence-confirm refuses it unless the operator
/// says `force`.
#[tokio::test]
async fn fence_confirm_refuses_a_server_that_still_reports_unless_forced() {
    let c = TestCluster::start(0, 0).await;
    let id = c.running_sandbox("still-there", "node-1").await;
    let fence = |node: &str, body: Option<serde_json::Value>| {
        let request = c.http.post(c.url(&format!("/v1/nodes/{node}/fence-confirm")));
        send(match body {
            Some(body) => request.json(&body),
            None => request,
        })
    };
    for body in [None, Some(serde_json::json!({})), Some(serde_json::json!({"force": false}))] {
        let (code, refused) = fence("node-1", body).await;
        assert_eq!(code, 409, "{refused}");
        assert!(refused["error"].as_str().unwrap().starts_with("node_online:"), "{refused}");
    }
    assert_eq!(c.get_sandbox(id).await["state"], "Running");
    assert_eq!(fence("node-1", Some(serde_json::json!({"forced": true}))).await.0, 400);

    let (code, fenced) = fence("node-1", Some(serde_json::json!({"force": true}))).await;
    assert_eq!((code, &fenced["status"]), (200, &serde_json::json!("fenced")), "{fenced}");
    let lost = c.get_sandbox(id).await;
    assert_eq!((&lost["state"], &lost["recovery_state"]), (&serde_json::json!("Lost"), &serde_json::json!("rollback_to_restore_point")));
    let ended: Option<String> = sqlx::query_scalar("SELECT end_reason FROM activations WHERE sandbox_id = $1")
        .bind(id)
        .fetch_one(&c.db)
        .await
        .unwrap();
    assert_eq!(ended.as_deref(), Some("node_fenced"));

    // Fenced, it still reports, with the VM it still runs: confirming it again needs `force`
    // too, for its status stays `fenced` while it reports.
    c.heartbeat("node-1", vec![act_report(id, 1, "Running", Some("/tmp/node-1/still.sock".into()))], vec![]).await;
    let (code, refused) = fence("node-1", None).await;
    assert_eq!(code, 409, "{refused}");
    assert!(refused["error"].as_str().unwrap().starts_with("node_online:"), "{refused}");
    // Once its heartbeats stop for `--node-timeout-secs`, no `force` is needed.
    sqlx::query("UPDATE nodes SET last_heartbeat_at = now() - interval '1 hour' WHERE id = 'node-1'").execute(&c.db).await.unwrap();
    assert_eq!(fence("node-1", None).await.0, 200);
    c.time_out("node-2").await;
    // As a client of v0.1.0 asks: `Content-Type: application/json` and no body.
    let v010 = c.http.post(c.url("/v1/nodes/node-2/fence-confirm")).header("content-type", "application/json");
    assert_eq!(send(v010).await.0, 200);
    // A server that joined and never reported has not been heard from.
    c.enroll("node-new", "127.0.0.1:9").await;
    assert_eq!(fence("node-new", None).await.0, 200);

    // A server that reported, was revoked and enrolled again is as alive as before: a new
    // enrollment stops none of its VMs.
    c.spawn_node("node-3").await;
    c.heartbeat("node-3", vec![], vec![]).await;
    cluster_ca::revoke_node(&c.db, "node-3").await.unwrap();
    c.enroll("node-3", "127.0.0.1:9").await;
    let (code, refused) = fence("node-3", None).await;
    assert_eq!(code, 409, "{refused}");

    // A server whose heartbeats Control refuses still reports: here one that holds an epoch
    // ahead of Control's.
    c.spawn_node("node-4").await;
    let ahead = c.internal("node-4", "/internal/v1/nodes/heartbeat").json(&empty_heartbeat(1_000, None));
    assert_eq!(ahead.send().await.unwrap().status(), 409);
    let refused_nodes = c.cluster_status().await["refused_nodes"].clone();
    assert!(
        refused_nodes.as_array().unwrap().iter().any(|n| n["node_id"] == "node-4" && n["reason"] == "epoch_ahead_of_control"),
        "{refused_nodes}"
    );
    let (code, refused) = fence("node-4", None).await;
    assert_eq!(code, 409, "{refused}");
    assert!(refused["error"].as_str().unwrap().contains("epoch_ahead_of_control"), "{refused}");
    // So does one whose reports are older than one Control took: its start count went back.
    c.spawn_node("node-5").await;
    c.heartbeat("node-5", vec![], vec![]).await;
    let stale = NodeHeartbeatReq { space_stamp: SpaceStamp { node_start: 1, seq: 0 }, ..empty_heartbeat(1, None) };
    assert_eq!(c.internal("node-5", "/internal/v1/nodes/heartbeat").json(&stale).send().await.unwrap().status(), 409);
    sqlx::query("UPDATE nodes SET status = 'unreachable', last_heartbeat_at = now() - interval '1 hour' WHERE id = 'node-5'")
        .execute(&c.db)
        .await
        .unwrap();
    let (code, refused) = fence("node-5", None).await;
    assert_eq!(code, 409, "{refused}");
    assert!(refused["error"].as_str().unwrap().contains("stale_heartbeat"), "{refused}");
    // Such a record counts for `--node-timeout-secs` only.
    let contacts = cluster_ca::RefusedContacts::default();
    contacts.record("node-4", "revoked_node");
    assert!(contacts.of("node-4", Duration::from_secs(60)).is_some());
    assert!(contacts.of("node-4", Duration::ZERO).is_none());
}

/// A heartbeat that the gate let through and that is refused under the node's row lock, because
/// the node was revoked meanwhile, still shows the server runs: a fence-confirm needs `force`.
#[tokio::test]
async fn a_heartbeat_refused_under_its_row_lock_still_counts_as_reporting() {
    let c = Arc::new(TestCluster::start(0, 0).await);
    c.time_out("node-1").await;
    // A revocation under way holds node-1's row.
    let mut revoking = c.db.begin().await.unwrap();
    sqlx::query("SELECT id FROM nodes WHERE id = 'node-1' FOR NO KEY UPDATE").execute(&mut *revoking).await.unwrap();
    sqlx::query("UPDATE nodes SET revoked_at = now() WHERE id = 'node-1'").execute(&mut *revoking).await.unwrap();
    let beating = tokio::spawn({
        let c = c.clone();
        async move {
            let report = NodeHeartbeatReq { space_stamp: c.stamp_of("node-1"), ..empty_heartbeat(1, None) };
            c.internal("node-1", "/internal/v1/nodes/heartbeat").json(&report).send().await.unwrap().status().as_u16()
        }
    });
    wait_for("the heartbeat to wait for the revocation", || async {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'
                           AND query LIKE '%space_node_start, heartbeat_node_start, heartbeat_seq%')",
        )
        .fetch_one(&c.db)
        .await
        .unwrap()
    })
    .await;
    revoking.commit().await.unwrap();
    assert_eq!(beating.await.unwrap(), 403);
    let (code, refused) = send(c.http.post(c.url("/v1/nodes/node-1/fence-confirm"))).await;
    assert_eq!(code, 409, "{refused}");
    assert!(refused["error"].as_str().unwrap().contains("node_changed"), "{refused}");
}

/// Right after Control starts it has heard from no server yet: after a database restore, a server
/// that runs looks as silent as one that is off. A fence-confirm needs `force` until
/// `--node-timeout-secs` have passed.
#[tokio::test]
async fn a_fence_confirm_right_after_control_starts_needs_force() {
    let c = TestCluster::start(0, 0).await;
    c.time_out("node-1").await;
    // The same Control, just started.
    let mut st = c.control.clone();
    st.refused_contacts = Arc::new(cluster_ca::RefusedContacts::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let started = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(ortam_pki::serve(listener, None, PUBLIC_LIMITS, build_router(st)));
    let fence = |body: Option<serde_json::Value>| {
        let request = c.http.post(format!("{started}/v1/nodes/node-1/fence-confirm"));
        send(match body {
            Some(body) => request.json(&body),
            None => request,
        })
    };
    let (code, refused) = fence(None).await;
    assert_eq!(code, 409, "{refused}");
    let error = refused["error"].as_str().unwrap();
    assert!(error.starts_with("node_online:") && error.contains("Control started") && error.contains("ask again in"), "{refused}");
    let (code, fenced) = fence(Some(serde_json::json!({"force": true}))).await;
    assert_eq!((code, &fenced["status"]), (200, &serde_json::json!("fenced")), "{fenced}");
}

/// An Execution's completion that comes in while its server is being fenced waits for the fence
/// and counts for nothing after it.
#[tokio::test]
async fn an_execution_completion_racing_a_fence_counts_for_nothing() {
    let c = Arc::new(TestCluster::start(0, 0).await);
    let id = c.running_sandbox("racing", "node-1").await;
    let (code, exec) = c.execute(id).await;
    assert_eq!(code, 202, "{exec}");
    let exec_id = json_uuid(&exec["id"]);

    // A fence-confirm under way: it holds node-1's row and has ended its Executions.
    let mut fencing = c.db.begin().await.unwrap();
    sqlx::query("SELECT id FROM nodes WHERE id = 'node-1' FOR NO KEY UPDATE").execute(&mut *fencing).await.unwrap();
    sqlx::query("UPDATE nodes SET status = 'fenced' WHERE id = 'node-1'").execute(&mut *fencing).await.unwrap();
    sqlx::query("UPDATE executions SET outcome = 'machine_lost', is_live = false, finished_at = now() WHERE id = $1")
        .bind(exec_id)
        .execute(&mut *fencing)
        .await
        .unwrap();
    let completing = tokio::spawn({
        let c = c.clone();
        async move { c.complete_execution("node-1", exec_id, "exited", Some(0)).await }
    });
    wait_for("the completion to wait for the fence", || async {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'
                           AND query LIKE '%FROM nodes WHERE id = $1 FOR SHARE%')",
        )
        .fetch_one(&c.db)
        .await
        .unwrap()
    })
    .await;
    fencing.commit().await.unwrap();
    assert_eq!(completing.await.unwrap(), 403);
    let (outcome, learned): (Option<String>, Option<serde_json::Value>) =
        sqlx::query_as("SELECT outcome, learned_state FROM executions WHERE id = $1").bind(exec_id).fetch_one(&c.db).await.unwrap();
    assert_eq!((outcome.as_deref(), learned), (Some("machine_lost"), None));
    // The refused completion shows the server runs.
    let refused_nodes = c.cluster_status().await["refused_nodes"].clone();
    assert!(refused_nodes.as_array().unwrap().iter().any(|n| n["node_id"] == "node-1" && n["reason"] == "node_changed"), "{refused_nodes}");
}

/// A promotion replaces the Sandbox's restore point, which garbage collection then deletes. A
/// quarantined disk from an earlier run than the one that saved that restore point is older:
/// promoting it is refused unless the operator says `force`.
#[tokio::test]
async fn a_promote_never_replaces_a_newer_restore_point_unless_forced() {
    let c = TestCluster::start(0, 0).await;
    // Two Sandboxes saved at their first run and running a second time on node-1.
    let mut sandboxes = vec![];
    for name in ["moved-on", "left-behind"] {
        let id = c.running_sandbox(name, "node-1").await;
        assert_eq!(c.stop_sandbox(id).await.0, 200);
        assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
        sandboxes.push(id);
    }
    let (moved_on, left_behind) = (sandboxes[0], sandboxes[1]);
    let generation = c.get_sandbox(moved_on).await["authoritative_generation"].as_i64().unwrap();
    c.fence_lost_node("node-1").await;
    // One of them runs on node-2 and is saved there.
    assert_eq!(c.recover_sandbox(moved_on, Some("node-2")).await.0, 200);
    assert_eq!(c.stop_sandbox(moved_on).await.0, 200);
    let newer = c.restore_point_of(moved_on).await;

    // node-1 comes back with both disks of the second run in quarantine, and one more copy of
    // the first whose record it lost: it does not know which run that copy is from.
    let (q_moved_on, q_left_behind, q_unknown) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    c.node_1_enrolls_again().await;
    c.node_1_returns_with(vec![
        quarantined_disk(q_moved_on, moved_on, 1, (1, generation)),
        quarantined_disk(q_left_behind, left_behind, 1, (1, generation)),
        quarantined_disk(q_unknown, left_behind, 1, (0, 0)),
    ])
    .await;

    // The disk is older than what the Sandbox saved on node-2.
    for body in [None, Some(serde_json::json!({"force": false}))] {
        let (code, refused) = c.promote(q_moved_on, body).await;
        assert_eq!(code, 409, "{refused}");
        assert!(refused["error"].as_str().unwrap().starts_with("newer_restore_point_exists:"), "{refused}");
    }
    assert_eq!(c.restore_point_of(moved_on).await, newer);
    // A disk of an unknown run may be older than any restore point.
    let before = c.restore_point_of(left_behind).await;
    let (code, refused) = c.promote(q_unknown, None).await;
    assert_eq!(code, 409, "{refused}");
    assert!(refused["error"].as_str().unwrap().contains("no longer knows"), "{refused}");
    assert_eq!(c.restore_point_of(left_behind).await, before);
    // The Sandbox left behind saved nothing since: its disk is the newest it has.
    let before = c.restore_point_of(left_behind).await;
    // As a client of v0.1.0 asks: `Content-Type: application/json` and no body.
    let v010 = c.http.post(c.url(&format!("/v1/quarantined-disks/{q_left_behind}/promote"))).header("content-type", "application/json");
    let (code, promoted) = send(v010).await;
    assert_eq!(code, 200, "{promoted}");
    assert_ne!(c.restore_point_of(left_behind).await, before);
    // The operator wants the older copy anyway.
    let (code, promoted) = c.promote(q_moved_on, Some(serde_json::json!({"force": true}))).await;
    assert_eq!(code, 200, "{promoted}");
    assert_eq!(c.restore_point_of(moved_on).await, promoted["restore_point_id"]);
}

/// A Sandbox created from a Snapshot starts from a restore point of another Sandbox: every run
/// of its own is newer, also one its server no longer knows.
#[tokio::test]
async fn a_promote_of_a_disk_of_a_sandbox_created_from_a_snapshot_needs_no_force() {
    let c = TestCluster::start(0, 0).await;
    let origin = c.running_sandbox("origin", "node-2").await;
    let (code, snapshot) = send(c.http.post(c.url(&format!("/v1/sandboxes/{origin}/snapshots")))).await;
    assert_eq!(code, 201, "{snapshot}");
    let (code, clone) = c.create_sandbox(serde_json::json!({"name": "clone", "size": "small", "snapshot_id": snapshot["id"]})).await;
    assert_eq!(code, 201, "{clone}");
    let clone = json_uuid(&clone["id"]);
    assert!(!c.restore_point_of(clone).await.is_null());
    let qid = Uuid::new_v4();
    c.heartbeat_custom("node-1", 400_000, vec![], vec![], vec![quarantined_disk(qid, clone, 1, (0, 0))], BTreeMap::new(), 1, None, vec![])
        .await;
    let (code, promoted) = c.promote(qid, None).await;
    assert_eq!(code, 200, "{promoted}");
    assert_eq!(c.restore_point_of(clone).await, promoted["restore_point_id"]);
}

/// A promotion's upload is the server's word: it counts only if the server is still trusted
/// when the promotion commits.
#[tokio::test]
async fn a_promote_counts_for_nothing_when_its_server_is_revoked_during_the_upload() {
    let c = Arc::new(TestCluster::start(0, 0).await);
    let id = c.running_sandbox("revoked-mid-promote", "node-1").await;
    let rep = c.mark_restored().await;
    let qid = Uuid::new_v4();
    c.heartbeat_custom(
        "node-1",
        400_000,
        vec![],
        vec![],
        vec![quarantined_disk(qid, id, rep.cluster_epoch, (1, 1))],
        BTreeMap::new(),
        rep.cluster_epoch,
        Some(rep.barrier_token),
        vec![],
    )
    .await;
    c.heartbeat_with_epoch_token("node-2", vec![], vec![], BTreeMap::new(), rep.cluster_epoch, Some(rep.barrier_token), vec![])
        .await;
    let before = c.restore_point_of(id).await;

    // The server has uploaded the disk and not answered yet when it is revoked.
    let (uploaded, hold) = (Arc::new(AtomicBool::new(false)), Arc::new(tokio::sync::Semaphore::new(0)));
    c.n1.behavior.lock().unwrap().promote_hold = Some((uploaded.clone(), hold.clone()));
    let promoting = tokio::spawn({
        let c = c.clone();
        async move { c.promote(qid, None).await }
    });
    wait_for("the server to upload the disk", || async { uploaded.load(Ordering::SeqCst) }).await;
    cluster_ca::revoke_node(&c.db, "node-1").await.unwrap();
    hold.add_permits(1);
    let (code, refused) = promoting.await.unwrap();
    assert_eq!(code, 409, "{refused}");
    assert_eq!(c.restore_point_of(id).await, before);
    let status: String =
        sqlx::query_scalar("SELECT status FROM quarantined_disks WHERE id = $1").bind(qid).fetch_one(&c.db).await.unwrap();
    assert_eq!(status, "quarantined");
}

/// A fenced server, and one on its way back after a fence, may report and do nothing else: no
/// renewed certificates, no SSH sessions, Execution results, base image links or uploads.
#[tokio::test]
async fn a_fenced_or_returning_server_may_only_report() {
    let c = TestCluster::start(0, 0).await;
    let id = c.running_sandbox("fenced-sessions", "node-1").await;
    let key = ortam_ssh::generate_ed25519_key().unwrap().public_key().to_openssh().unwrap();
    let granted = c.http.put(c.url(&format!("/v1/sandboxes/{id}/ssh-access")));
    assert_eq!(send(granted.json(&serde_json::json!({"keys": [{"user_id": "u1", "public_key": key}]}))).await.0, 200);
    let fingerprint: String =
        sqlx::query_scalar("SELECT key_fingerprint FROM ssh_access WHERE sandbox_id = $1").bind(id).fetch_one(&c.db).await.unwrap();
    let (code, exec) = c.execute(id).await;
    assert_eq!(code, 202, "{exec}");
    let exec_id = json_uuid(&exec["id"]);

    let verify = |node: &str| {
        let request = c.internal(node, "/internal/v1/ssh/verify");
        send(request.json(&ortam_proto::SshVerifySessionReq { sandbox_id: id, key_fingerprint: fingerprint.clone() }))
    };
    let base_link = |node: &str| send(c.internal(node, "/internal/v1/bases/link").json(&BaseLinkReq { version: TEST_BASE.into() }));
    let host_key = ortam_ssh::generate_ed25519_key().unwrap().public_key().to_openssh().unwrap();
    // A heartbeat that reports an SSH host key Control has not signed, with a node certificate
    // in the last third of its life: whether it gets a host certificate and a renewal.
    let credentials = |node: &'static str| {
        let c = &c;
        let host_key = host_key.clone();
        async move {
            sqlx::query(
                "UPDATE nodes SET ssh_host_pubkey = NULL, cert_signed_at = NULL, tls_cert_issued_at = now() - interval '1 hour'
                 WHERE id = $1",
            )
            .bind(node)
            .execute(&c.db)
            .await
            .unwrap();
            let creds = c.creds(node);
            let aging = c.control.ca.issue(&ortam_pki::node_name(node), &creds.key.subject_public_key_info(), Duration::from_secs(60)).unwrap();
            let aging = c.enroller.creds(creds.key.clone(), aging.pem);
            let report = NodeHeartbeatReq { ssh_host_pubkey: Some(host_key), space_stamp: c.stamp_of(node), ..empty_heartbeat(1, None) };
            let answer = aging.http.post(format!("{}/internal/v1/nodes/heartbeat", c.enroller.internal_url)).json(&report).send().await.unwrap();
            assert_eq!(answer.status(), 200);
            let answer: NodeHeartbeatResp = answer.json().await.unwrap();
            (answer.signed_host_cert.is_some(), answer.node_certificate_pem.is_some())
        }
    };
    // Every internal route that answers only a node in service, as `node`: the status each answers.
    let other_routes = |node: &'static str| {
        let c = &c;
        async move {
            let mut answered = vec![];
            for route in internal_routes() {
                if route.access != InternalAccess::Node {
                    continue;
                }
                let url = format!("{}{}", c.enroller.internal_url, route.path.replace("{id}", &Uuid::new_v4().to_string()));
                let request = c.creds(node).http.request(route.method.clone(), &url).json(&serde_json::json!({}));
                answered.push((route.path, send(request).await.0));
            }
            answered
        }
    };
    // Only these answer such a node, and give it nothing.
    let also_fenced: Vec<&str> = internal_routes().iter().filter(|r| r.access == InternalAccess::AlsoFenced).map(|r| r.path).collect();
    assert_eq!(also_fenced, ["/internal/v1/nodes/enrollment", "/internal/v1/nodes/heartbeat", "/internal/v1/ssh/verify"]);
    let refused_everywhere = |answered: Vec<(&'static str, u16)>| {
        assert!(answered.len() >= 6, "{answered:?}");
        for (path, code) in answered {
            assert_eq!(code, 403, "{path}");
        }
    };

    // In service, node-1 gets all of these.
    assert_eq!(verify("node-1").await, (200, serde_json::json!({"valid": true})));
    assert_eq!(base_link("node-1").await.0, 200);
    assert_eq!(credentials("node-1").await, (true, true));

    // Fenced, it may only report.
    c.fence_lost_node("node-1").await;
    assert_eq!(credentials("node-1").await, (false, false));
    // Its open sessions are told to close, at once.
    assert_eq!(verify("node-1").await, (200, serde_json::json!({"valid": false})));
    assert_eq!(base_link("node-1").await.0, 403);
    assert_eq!(c.complete_execution("node-1", exec_id, "exited", Some(0)).await, 403);
    let (outcome, learned): (Option<String>, Option<serde_json::Value>) =
        sqlx::query_as("SELECT outcome, learned_state FROM executions WHERE id = $1").bind(exec_id).fetch_one(&c.db).await.unwrap();
    assert_eq!((outcome.as_deref(), learned), (Some("machine_lost"), None));
    refused_everywhere(other_routes("node-1").await);

    // Enrolled again, it reports until it has quarantined what it holds, and may do no more.
    c.node_1_enrolls_again().await;
    assert_eq!(credentials("node-1").await, (false, false));
    assert_eq!(verify("node-1").await, (200, serde_json::json!({"valid": false})));
    assert_eq!(base_link("node-1").await.0, 403);
    refused_everywhere(other_routes("node-1").await);

    // Back in service once it has, from the report that says so: that one brings its SSH host
    // certificate.
    let done = NodeHeartbeatReq {
        local_disks_quarantined: true,
        ssh_host_pubkey: Some(host_key.clone()),
        space_stamp: c.stamp_of("node-1"),
        ..empty_heartbeat(1, None)
    };
    let answer: NodeHeartbeatResp = c.internal("node-1", "/internal/v1/nodes/heartbeat").json(&done).send().await.unwrap().json().await.unwrap();
    assert!(answer.signed_host_cert.is_some());
    c.node_1_returns_with(vec![]).await;
    assert_eq!(base_link("node-1").await.0, 200);
    assert_eq!(credentials("node-1").await, (true, true));
}

/// A node whose server shuts down has Control stop each Sandbox that runs on it as a Stop request
/// would, saved, with `stop_reason` `server_shutdown`: once per Sandbox however often the node
/// asks while the Stops run, and none of another server. The answer counts the node's Sandboxes
/// not settled yet. A shutdown Stop stops only the run it was for.
#[tokio::test]
async fn a_server_that_shuts_down_has_its_sandboxes_stopped_and_saved() {
    use ortam_control::sandboxes::{StopCause, stop_sandbox_core};
    let c = TestCluster::start(0, 0).await;
    let a = c.running_sandbox("shut-a", "node-1").await;
    let b = c.running_sandbox("shut-b", "node-1").await;
    let elsewhere = c.running_sandbox("elsewhere", "node-2").await;
    let stop_loop = ortam_control::shutdown::spawn_shutdown_stop_loop(c.control.clone());
    let cluster = &c;
    let asked_in = move |shutdown_id: Uuid| async move {
        let req = ortam_proto::NodeShutdownReq { shutdown_id };
        let answer = cluster.internal("node-1", "/internal/v1/nodes/shutdown").json(&req).send().await.unwrap();
        assert_eq!(answer.status(), 200);
        answer.json::<serde_json::Value>().await.unwrap()["unsettled"].as_u64().unwrap()
    };
    let first_shutdown = Uuid::new_v4();
    let unsettled = || asked_in(first_shutdown);
    let stops_asked = || c.n1.behavior.lock().unwrap().stop_only_if_idle.len();
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    c.n1.behavior.lock().unwrap().stop_hold = Some(hold.clone());

    assert_eq!(unsettled().await, 2);
    wait_for("both Stops at the node", || async { stops_asked() == 2 }).await;
    // A run that begins after the node first asked is left running (one on its server back after a
    // quick reboot, say); and while the node asks again and again, no second Stop of either.
    let late = c.running_sandbox("late", "node-1").await;
    for _ in 0..5 {
        assert_eq!(unsettled().await, 3);
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    assert_eq!(stops_asked(), 2);
    assert_eq!(c.get_sandbox(late).await["state"], "Running");
    hold.add_permits(2);
    wait_for("the Sandboxes stopped for the shutdown settled", || async { unsettled().await == 1 }).await;
    c.n1.behavior.lock().unwrap().stop_hold = None;
    for id in [a, b] {
        let stopped = c.get_sandbox(id).await;
        assert_eq!(
            (stopped["state"].as_str(), stopped["stop_reason"].as_str(), stopped["save_status"].as_str()),
            (Some("Stopped"), Some("server_shutdown"), Some("current")),
            "{stopped}"
        );
    }
    assert_eq!(c.get_sandbox(elsewhere).await["state"], "Running");
    assert_eq!(c.n2.behavior.lock().unwrap().stop_only_if_idle.len(), 0);
    // The server shuts down again (its node is back at once), though the first shutdown did not end
    // with nothing left: this one stops the run that began after the first.
    let second_shutdown = Uuid::new_v4();
    assert_eq!(asked_in(second_shutdown).await, 1);
    wait_for("the second shutdown's Stop", || async { c.get_sandbox(late).await["state"] == "Stopped" }).await;
    assert_eq!(c.get_sandbox(late).await["stop_reason"], "server_shutdown");
    wait_for("the second shutdown settled", || async { asked_in(second_shutdown).await == 0 }).await;
    // Once nothing was left, the server's shutdown is over: a Sandbox started there now runs on.
    assert_eq!(c.start_sandbox(a, Some("node-1")).await.0, 200);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(c.get_sandbox(a).await["state"], "Running");
    // A third shutdown of the server soon after stops it.
    let third_shutdown = Uuid::new_v4();
    assert_eq!(asked_in(third_shutdown).await, 1);
    wait_for("the third shutdown's Stop", || async { c.get_sandbox(a).await["state"] == "Stopped" }).await;
    wait_for("the third shutdown settled", || async { asked_in(third_shutdown).await == 0 }).await;
    stop_loop.abort();
    assert_eq!(c.start_sandbox(a, Some("node-1")).await.0, 200);

    // A shutdown Stop that comes after the Sandbox runs another run is refused.
    let run = c.get_sandbox(a).await;
    let (epoch, generation) = (run["authoritative_epoch"].as_i64().unwrap(), run["authoritative_generation"].as_i64().unwrap());
    let earlier_run = stop_sandbox_core(&c.control, a, StopCause::ServerShutdown { epoch, generation: generation - 1 }).await;
    assert_eq!(earlier_run.err().map(|(status, _)| status), Some(StatusCode::CONFLICT));
    assert_eq!(c.get_sandbox(a).await["state"], "Running");
    // One whose save failed keeps its reason, also through a later loss of its server's report
    // and the save of its disk after.
    c.n1.behavior.lock().unwrap().stop_final_uploaded = false;
    assert!(stop_sandbox_core(&c.control, a, StopCause::ServerShutdown { epoch, generation }).await.is_ok());
    c.n1.behavior.lock().unwrap().stop_final_uploaded = true;
    let stopped = c.get_sandbox(a).await;
    assert_eq!((stopped["state"].as_str(), stopped["stop_reason"].as_str(), stopped["save_status"].as_str()), (Some("Stopped"), Some("server_shutdown"), Some("failed")), "{stopped}");
    sqlx::query("UPDATE sandboxes SET state = 'Lost', recovery_state = 'local_disk_intact' WHERE id = $1").bind(a).execute(&c.db).await.unwrap();
    assert_eq!(retry_stopped_save(&c.control, a).await, "saved");
    let saved = c.get_sandbox(a).await;
    assert_eq!((saved["state"].as_str(), saved["stop_reason"].as_str(), saved["save_status"].as_str()), (Some("Stopped"), Some("server_shutdown"), Some("current")), "{saved}");

    // While the server shuts down it refuses Starts: one asked of it is answered so, and one that
    // names no server is taken by another, though its disk is on this one.
    c.n1.behavior.lock().unwrap().start_try_later = Some(ortam_proto::SERVER_SHUTTING_DOWN);
    let (status, body) = c.start_sandbox(b, Some("node-1")).await;
    assert_eq!(status, 503, "{body}");
    assert!(body["error"].as_str().unwrap().starts_with("server_shutting_down"), "{body}");
    assert_eq!(c.get_sandbox(b).await["state"], "Stopped", "the Start is undone");
    let asked = c.n1.start_calls.load(Ordering::SeqCst);
    let (status, body) = c.start_sandbox(b, None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(c.n1.start_calls.load(Ordering::SeqCst), asked + 1, "the server that holds its disk was asked first");
    assert_eq!(c.get_sandbox(b).await["node_id"], "node-2");
    c.n1.behavior.lock().unwrap().start_try_later = None;
}

/// A Start is waited for while its node reports it going forward, past the least wait, and an
/// Execute that finds it `Starting` waits as long. Once the node's reports show no progress for
/// the silent bound, Control stops waiting (`502`) and keeps the activation for the heartbeats. A
/// restore that stalled on the node is a refusal: the Sandbox is `Stopped` again.
#[tokio::test]
async fn a_start_is_waited_for_while_it_goes_forward_and_given_up_when_it_stands_still() {
    let c = TestCluster::start(0, 0).await;
    let bounds = TEST_START_BOUNDS;
    let mut ids = Vec::new();
    for name in ["big", "quiet", "stalled", "endless"] {
        let (_, sbx) = c.create_sandbox(serde_json::json!({ "name": name })).await;
        ids.push(json_uuid(&sbx["id"]));
    }
    let (big, quiet, stalled, endless) = (ids[0], ids[1], ids[2], ids[3]);
    // Reports the Start of `id` on node-1 as going forward `idle_ms` ago, every 500 ms while
    // `report_for` has not passed since `since`.
    let report = |id: Uuid, since: Instant, report_for: Duration| {
        let c = &c;
        async move {
            while c.n1.start_calls.load(Ordering::SeqCst) == 0 || c.get_sandbox(id).await["state"] != "Starting" {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let generation = c.get_sandbox(id).await["authoritative_generation"].as_i64().unwrap();
            let going = NodeActivationReport { start_idle_ms: Some(100), ..act_report(id, generation, "Starting", None) };
            while since.elapsed() < report_for {
                c.heartbeat("node-1", vec![going.clone()], vec![]).await;
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    };

    // Goes forward for the least wait and two silent bounds more, then answers.
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    c.n1.behavior.lock().unwrap().start_hold = Some(hold.clone());
    let since = Instant::now();
    let long = bounds.least + 2 * bounds.silent;
    let started = c.start_sandbox(big, Some("node-1"));
    let executed = async {
        while c.get_sandbox(big).await["state"] != "Starting" {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        c.execute(big).await
    };
    let reported = async {
        report(big, since, long).await;
        hold.add_permits(1);
    };
    let ((status, body), (exec_status, exec_body), ()) = tokio::join!(started, executed, reported);
    assert_eq!(status, 200, "{body}");
    assert_eq!(exec_status, 202, "{exec_body}");
    assert!(since.elapsed() >= long, "{:?}", since.elapsed());

    // Goes forward for a while past the least wait, then stands still: given up a silent bound
    // after its last progress. An Execute that came late stops waiting with it, not a least wait
    // after it came.
    let since = Instant::now();
    let went_on = bounds.least + Duration::from_secs(1);
    let late = async {
        tokio::time::sleep(went_on - Duration::from_secs(3)).await;
        let answer = c.execute(quiet).await;
        (answer, since.elapsed())
    };
    let start = async { (c.start_sandbox(quiet, Some("node-1")).await, since.elapsed()) };
    let (((status, body), waited), (), ((exec_status, exec_body), exec_waited)) = tokio::join!(start, report(quiet, since, went_on), late);
    assert_eq!(exec_status, 409, "{exec_body}");
    assert!(exec_waited < waited + Duration::from_secs(2) && exec_waited + Duration::from_secs(1) >= waited, "{exec_waited:?} {waited:?}");
    assert_eq!(status, 502, "{body}");
    assert!(body["error"].as_str().unwrap().contains("reported no progress of the Start for 2 s"), "{body}");
    assert!(waited >= went_on - Duration::from_millis(600) + bounds.silent - Duration::from_millis(100), "{waited:?}");
    assert!(waited < went_on + bounds.silent + Duration::from_secs(2), "{waited:?}");
    // The node may still bring it up: the activation stays, for its reports to settle.
    assert_eq!(c.get_sandbox(quiet).await["state"], "Starting");
    hold.add_permits(1);
    c.n1.behavior.lock().unwrap().start_hold = None;

    // Goes forward without end: answered when Control promised to answer, counted from the
    // request.
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    c.n1.behavior.lock().unwrap().start_hold = Some(hold.clone());
    let since = Instant::now();
    let start = async { (c.start_sandbox(endless, Some("node-1")).await, since.elapsed()) };
    let (((status, body), waited), ()) = tokio::join!(start, report(endless, since, bounds.answered_within + Duration::from_secs(5)));
    assert_eq!(status, 502, "{body}");
    assert!(body["error"].as_str().unwrap().contains("as long as Control waits for one"), "{body}");
    // A few seconds before the caller is due, so that this answer comes first.
    assert!(waited >= bounds.answered_within - Duration::from_secs(5) && waited < bounds.answered_within, "{waited:?}");
    hold.add_permits(1);
    c.n1.behavior.lock().unwrap().start_hold = None;

    // A Start that could no longer be waited for the least time before its caller is due is not
    // sent: here every Start, with an answer due sooner than the least wait.
    let due_soon = ControlState { starts: Arc::new(StartWatch::new(StartBounds { answered_within: Duration::from_secs(10), ..bounds })), ..c.control.clone() };
    let calls = c.n1.start_calls.load(Ordering::SeqCst);
    let Err(refused) = ortam_control::sandboxes::start_sandbox_core(&due_soon, stalled, Some("node-1".into()), false).await else {
        panic!("a Start due before its least wait was sent");
    };
    assert_eq!(refused.0, StatusCode::SERVICE_UNAVAILABLE, "{:?}", refused.1);
    assert_eq!(c.n1.start_calls.load(Ordering::SeqCst), calls, "a Start was sent");
    assert_eq!(c.get_sandbox(stalled).await["state"], "Stopped");

    // The node's restore wrote nothing for its bound: nothing of the Start is left.
    c.n1.behavior.lock().unwrap().start_try_later = Some(ortam_proto::RESTORE_STALLED);
    let (status, body) = c.start_sandbox(stalled, Some("node-1")).await;
    c.n1.behavior.lock().unwrap().start_try_later = None;
    assert_eq!(status, 503, "{body}");
    assert!(body["error"].as_str().unwrap().starts_with("restore_stalled: "), "{body}");
    assert_eq!(c.get_sandbox(stalled).await["state"], "Stopped");
}

/// An Execute that finds its Sandbox `Starting` without a Start this Control watches (one not
/// sent yet, or sent before Control started) waits the least wait for it, counted afresh for each
/// Start it finds: a Start that moves to another server is waited for again.
#[tokio::test]
async fn an_execute_waits_the_least_wait_for_each_start_it_finds_unwatched() {
    let c = TestCluster::start(0, 0).await;
    let bounds = TEST_START_BOUNDS;
    let id = c.running_sandbox("moved", "node-1").await;
    let generation = c.get_sandbox(id).await["authoritative_generation"].as_i64().unwrap();
    let set = |state: &'static str, generation: i64| {
        let db = c.db.clone();
        async move {
            sqlx::query("UPDATE sandboxes SET state = $2, authoritative_generation = $3 WHERE id = $1")
                .bind(id)
                .bind(state)
                .bind(generation)
                .execute(&db)
                .await
                .unwrap();
        }
    };
    // A Start nobody here watches, then, two thirds into its least wait, another one; the
    // Sandbox runs a third of a least wait after that, before the second Start's wait is over
    // though after the first's.
    set("Starting", generation + 1).await;
    let since = Instant::now();
    let moves = async {
        tokio::time::sleep(bounds.least * 2 / 3).await;
        set("Starting", generation + 2).await;
        tokio::time::sleep(bounds.least * 2 / 3).await;
        set("Running", generation).await;
    };
    let ((status, body), ()) = tokio::join!(c.execute(id), moves);
    assert_eq!(status, 202, "{body}");
    assert!(since.elapsed() >= bounds.least * 4 / 3, "{:?}", since.elapsed());
}

/// Control waits for a node's save for as long as the save's ceiling, and no longer once the node
/// is not online: a server that lost its power mid-save answers nothing. A Stop ends as one whose
/// answer was lost when the node is unreachable, a Snapshot when it is fenced.
#[tokio::test]
async fn a_save_is_not_waited_for_once_its_node_is_not_online() {
    for (gone, what) in [("unreachable", "stop"), ("fenced", "snapshots")] {
        let c = TestCluster::start(0, 0).await;
        let id = c.new_sandbox("s", "small").await;
        assert_eq!(c.start_sandbox(id, Some("node-1")).await.0, 200);
        {
            let mut b = c.n1.behavior.lock().unwrap();
            b.stop_delay_ms = 3_600_000;
            b.snapshot_delay_ms = 3_600_000;
        }
        let began = std::time::Instant::now();
        let save = send(c.http.post(format!("{}/v1/sandboxes/{id}/{what}", c.base_url)));
        let (answer, ()) = tokio::join!(save, async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            sqlx::query("UPDATE nodes SET status = $1 WHERE id = 'node-1'").bind(gone).execute(&c.db).await.unwrap();
        });
        assert_eq!(answer.0, 502, "{gone}: {answer:?}");
        assert!(answer.1.to_string().contains(&format!("the node is {gone}")), "{gone}: {answer:?}");
        assert!(began.elapsed() < Duration::from_secs(30), "{gone}: Control waited {:?}", began.elapsed());
    }
}
