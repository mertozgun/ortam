//! Shared Control state, DB migration/bootstrap, size catalog validation, pack locking, and typed NodeClient.

use anyhow::{Context, Result, bail};
use axum::{Json, http::StatusCode};
use clap::{Parser, Subcommand};
use ortam_proto::sizing::{self, Size};
use ortam_proto::{
    DEFAULT_CHUNKS_PER_OBJECT, GRANULE_BYTES, ManifestRef, PackKey, PresignedUploadLink,
    SAVE_RPC_TIMEOUT_SECS, UploadedManifestStats, UploadedPackStats, objects_in_flight,
};
use crate::throttle::Throttle;
use ortam_storage::verify::Allocation;
use ortam_storage::{
    BaseRef, BlobStore, MIN_SEALED_CHUNK_BYTES, S3Config, VerifiedUpload, max_object_bytes,
    max_manifest_bytes, object_key,
};
use rand::RngCore as _;
use russh::keys::PrivateKey;
use serde::{Serialize, de::DeserializeOwned};
use sqlx::postgres::PgConnectOptions;
use sqlx::{ConnectOptions as _, PgPool, Postgres, Transaction};
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Longest lifetime a signed upload link can have, whatever `--presign-put-ttl-secs` says.
pub const MAX_PRESIGN_PUT_TTL_SECS: u64 = 3600;
/// How often Control looks whether the node of a save it waits for is still online.
const NODE_LOST_LOOK_EVERY: Duration = Duration::from_secs(5);

#[derive(Subcommand, Clone)]
pub enum Command {
    /// Run once after restoring PostgreSQL from a backup, before starting Control again.
    /// Allocates a new cluster epoch and engages the node barrier: no Sandbox starts until
    /// every known node has stopped its VMs, quarantined its local disks and reported in, or
    /// been fence-confirmed.
    MarkRestored {
        /// Confirms that every Control that served the database before the restore is stopped.
        #[arg(long)]
        confirm_old_control_stopped: bool,
        /// Confirms that the node list this command prints matches the real servers, with any
        /// server absent from it named by `--missing-node`.
        #[arg(long)]
        nodes_verified: bool,
        /// A server that exists but is absent from the restored database. It holds the barrier
        /// until it reports in or is fence-confirmed. Repeatable.
        #[arg(long = "missing-node", value_name = "NODE_ID")]
        missing_nodes: Vec<String>,
        /// Lowest acceptable new cluster epoch, for when a node already holds a higher one.
        #[arg(long)]
        min_epoch: Option<i64>,
        /// The report lists the API keys created or revoked and the organizations created in
        /// this many hours before the restore point, for you to review.
        #[arg(long, default_value_t = 24)]
        review_window_hours: i64,
    },
    /// Records that a PostgreSQL backup just completed successfully, and how far back the
    /// backups reach. Run by the backup job (`deploy/pgbackrest/backup-and-report.sh`).
    ReportBackupOk {
        /// When the oldest backup the repository still keeps was started, in seconds since
        /// 1970 (pgBackRest: the smallest `timestamp.start` in `pgbackrest info --output=json`).
        /// Garbage collection deletes only what it had found unreferenced before then.
        #[arg(long, value_name = "UNIX_SECONDS")]
        oldest_backup_start: i64,
    },
    /// Run once on a new database, before the first start: creates the organization, the
    /// Cluster SSH Host CA and one operator API key. The key is written to a new file and
    /// shown nowhere else.
    Bootstrap {
        /// Where to write the operator API key. The file must not exist; it is created with
        /// mode 0600.
        #[arg(long)]
        key_file: PathBuf,
        #[arg(long, default_value = "default")]
        organization_name: String,
    },
    /// Creates another organization and prints its id. Give it a key with
    /// `create-key --organization <id>`.
    CreateOrganization {
        #[arg(long)]
        name: String,
    },
    /// Issues an API key from the host, for a new organization or to replace a lost key.
    CreateKey {
        /// Where to write the API key. The file must not exist; it is created with mode 0600.
        #[arg(long)]
        key_file: PathBuf,
        #[arg(long)]
        name: String,
        /// Issue a cluster-wide operator key.
        #[arg(long, conflicts_with = "organization", required_unless_present = "organization")]
        operator: bool,
        /// Issue a key for this organization.
        #[arg(long, value_name = "ORGANIZATION_ID")]
        organization: Option<Uuid>,
    },
    /// Revokes an API key. It is refused from its next request.
    RevokeKey {
        /// The key id: the part between `ortam_` and the second `_` of the key.
        key_id: String,
    },
    /// Prints a one-time token that lets one server enroll as this node, at the addresses
    /// given here, within the hour: put it in a file on that server and run `ortam-node join`.
    /// To change a node's addresses later, create a new token and join again. Also how a
    /// node whose certificate expired, or that was revoked or fenced, comes back.
    NodeToken {
        /// 1 to 63 of `a-z`, `0-9` and `-`.
        node_id: String,
        /// `host:port` Control reaches this node's `--listen` address on.
        #[arg(long)]
        rpc_addr: String,
        /// `host:port` users reach this node's `ortam-ssh` on. Users are told this address,
        /// and the node's SSH host certificate is issued for its host part.
        #[arg(long)]
        ssh_addr: String,
    },
    /// Checks what this Control needs, with the settings it is given: the database and its
    /// schema, the Master Key against the database, the object storage (a write, read, list
    /// and delete under `packs/.doctor/`), the WAL archive (it ends a WAL segment and waits
    /// for it to be archived) and the age of the last backup report. Prints JSON and exits 1
    /// when a check fails. Migrates nothing. `ortam-doctor` runs it.
    Check {
        /// Only whether this release can take the database, reading it and nothing else (no
        /// object store, no WAL). Prints one line, `current: ...`, `older: ...` (this release
        /// migrates it when it starts) or `restored: ...` (not marked restored yet); exits 1
        /// with what to do otherwise (a newer release's schema, a migration that did not
        /// finish, PostgreSQL still recovering). setup.sh asks it before it installs anything.
        #[arg(long)]
        schema: bool,
    },
    /// Node administration.
    Node {
        #[command(subcommand)]
        command: NodeCommand,
    },
    /// Base images: what a new Sandbox's disk starts as.
    Base {
        #[command(subcommand)]
        command: crate::bases::BaseCommand,
    },
    /// Kernels: what a Sandbox boots.
    Kernel {
        #[command(subcommand)]
        command: crate::bases::KernelCommand,
    },
    /// Print the OpenAPI document of the public API (`docs/openapi.json`). Needs no settings
    /// and no database.
    Openapi,
}

#[derive(Subcommand, Clone)]
pub enum NodeCommand {
    /// Refuses this node from its next request and marks it unreachable at once. Its Sandboxes
    /// that are Running, Starting or Stopping become Lost; Stopped ones stay Stopped.
    Revoke { node_id: String },
}

#[derive(Parser, Clone)]
pub struct Args {
    #[command(subcommand)]
    pub command: Option<Command>,
    /// Where `/v1` is served, `ip:port`. An address beyond loopback needs `--tls-cert` and
    /// `--tls-key`.
    #[arg(long, default_value = "127.0.0.1:8080")]
    pub listen: String,
    /// The certificate for `/v1`, PEM, followed by its issuers' certificates if any. Read at
    /// start: to replace it, replace the files and restart.
    #[arg(long, requires = "tls_key")]
    pub tls_cert: Option<PathBuf>,
    /// The private key of `--tls-cert`, PEM: a regular file owned by the service user, mode
    /// 0400.
    #[arg(long, requires = "tls_cert")]
    pub tls_key: Option<PathBuf>,
    /// A file holding the PostgreSQL URL, which carries the password: a regular file owned by
    /// the service user, mode 0400. The default is where setup puts it.
    #[arg(long, env = "ORTAM_DATABASE_URL_FILE", default_value = "/etc/ortam/control/database.url")]
    pub database_url_file: PathBuf,
    /// Where nodes reach Control, `ip:port`: heartbeats, enrollment and upload links, over
    /// mutual TLS with the cluster CA's certificates.
    #[arg(long, default_value = "127.0.0.1:8081")]
    pub internal_listen: String,
    /// Path to the Master Key (KEK) file (Decision 3: file-only, regular file, owned by service
    /// user, mode 0400 or stricter, exact format: 64 ASCII hex chars + optional trailing newline).
    /// Needed to serve and to bootstrap. The default is where setup puts it.
    #[arg(long, env = "ORTAM_MASTER_KEY_FILE", default_value = "/etc/ortam/control/master.key")]
    pub master_key_file: PathBuf,
    /// Active Master Key version stamped on wrapped DB rows (`kek_version`).
    #[arg(long, default_value_t = 1)]
    pub master_key_version: i32,
    /// The storage settings are needed to serve.
    #[arg(long, env = "ORTAM_S3_ENDPOINT")]
    pub s3_endpoint: Option<String>,
    #[arg(long, default_value = "us-east-1", env = "ORTAM_S3_REGION")]
    pub s3_region: String,
    #[arg(long, env = "ORTAM_S3_BUCKET")]
    pub s3_bucket: Option<String>,
    /// A file holding the storage credentials as two lines, `access_key=...` and
    /// `secret_key=...`: a regular file owned by the service user, mode 0400. The default is
    /// where setup puts it.
    #[arg(long, env = "ORTAM_S3_CREDENTIALS_FILE", default_value = "/etc/ortam/control/s3.credentials")]
    pub s3_credentials_file: PathBuf,
    /// Heartbeat staleness threshold (seconds) after which a node is marked `unreachable`.
    #[arg(long, default_value_t = 60)]
    pub node_timeout_secs: u64,
    /// Minimum age (seconds) an unreferenced object must sit before GC deletes it. GC also
    /// waits until the oldest retained database backup is newer than the moment the object
    /// became unreferenced (`report-backup-ok --oldest-backup-start`).
    #[arg(long, default_value_t = 604800)]
    pub gc_grace_secs: i64,
    /// Maximum age (seconds) of the last reported successful backup. When the last report is
    /// older or missing, destructive GC pauses.
    #[arg(long, default_value_t = 172_800)]
    pub backup_max_age_secs: i64,
    /// The most bytes the object store keeps in the bucket; 0: no limit. Cluster status and
    /// `check` warn at 80% of what Control stored, and are critical at 90%. The default is
    /// Hetzner Object Storage's limit (100 TB).
    #[arg(long, default_value_t = crate::bucket::HETZNER_MAX_BYTES)]
    pub bucket_max_bytes: u64,
    /// The most objects the object store keeps in the bucket; 0: no limit. The default is
    /// Hetzner Object Storage's limit.
    #[arg(long, default_value_t = crate::bucket::HETZNER_MAX_OBJECTS)]
    pub bucket_max_objects: u64,
    /// Short-lived TTL (seconds) for Control-signed create-only PUT upload links (Decision 3).
    #[arg(long, default_value_t = 300)]
    pub presign_put_ttl_secs: u64,
    /// Short-lived TTL (seconds) for Control-signed read-only GET links (Decision 3).
    #[arg(long, default_value_t = 600)]
    pub presign_get_ttl_secs: u64,
    /// Seconds between periodic autosaves of a running Sandbox (ADR 0013). 0 turns autosave off.
    #[arg(long, default_value_t = 300)]
    pub autosave_interval_secs: u64,
    /// Most autosaves Control runs on one node at the same time. Retries of a failed Final
    /// upload have the same bound, counted separately.
    /// The node queues them for its save lanes (ADR 0025): more than it has lanes keeps every
    /// lane fed while one waits for its turn.
    #[arg(long, default_value_t = 6)]
    pub autosave_max_per_node: usize,
    /// Seconds before the first retry of a failed Final upload of a Stopped Sandbox; each
    /// further retry waits twice as long, up to 32 times this. 0 turns the retries off.
    #[arg(long, default_value_t = 30)]
    pub save_retry_base_secs: u64,
    /// `idle_stop_secs` of a Sandbox created without one: it is stopped once it has been idle
    /// for this many seconds (no open SSH session, no running Execution, a VM that does no
    /// more than an unused one, ADR 0019). 0, the default: never, unless the Sandbox says
    /// otherwise. A process that only waits looks unused, so a default other than 0 stops it.
    #[arg(long, default_value_t = 0, value_parser = idle_stop_default)]
    pub idle_stop_default_secs: i32,
    /// A Sandbox whose VM used more CPU time than this in a minute, in milliseconds over all
    /// its vCPUs, is in use and not stopped for being idle.
    #[arg(long, default_value_t = 3000)]
    pub idle_busy_cpu_ms_per_min: u64,
    /// The same for the bytes its network interface carried in a minute, both directions.
    #[arg(long, default_value_t = 256)]
    pub idle_busy_net_bytes_per_min: u64,
    /// The same for the bytes it read from its disk in a minute. Higher than for writes: the
    /// host reads about 1 MiB of a VM's disk at its first save (ADR 0019).
    #[arg(long, default_value_t = 4 << 20)]
    pub idle_busy_disk_read_bytes_per_min: u64,
    /// The same for the bytes it wrote to its disk in a minute.
    #[arg(long, default_value_t = 1 << 20)]
    pub idle_busy_disk_written_bytes_per_min: u64,
    /// Percent of every node's volume group kept free: below it, saved disks of Stopped
    /// Sandboxes are deleted from the node, least recently used first. 0 turns this off; a
    /// Start that lacks room still evicts.
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u8).range(0..=99))]
    pub disk_free_target_pct: u8,
    /// How many vCPUs of running Sandboxes a node carries per hardware thread, from 1.0 to
    /// 3.0. A Start that would take a node above it goes to another node or is refused.
    #[arg(long, default_value_t = 2.0, value_parser = vcpus_per_thread)]
    pub vcpus_per_thread: f64,
    /// The disk, in GiB, of a Sandbox created without `disk_gib`: from 10 to `--max-disk-gib`.
    #[arg(long, default_value_t = sizing::DEFAULT_DISK_GIB)]
    pub default_disk_gib: i32,
    /// The largest disk, in GiB, a Sandbox may be created with or grown to: from 10 to 100, the
    /// largest whose save and cold Start were measured within their hour over 1 Gbit/s (ADR 0027).
    /// Larger disks that exist stay.
    #[arg(long, default_value_t = sizing::LARGEST_DISK_GIB)]
    pub max_disk_gib: i32,
    /// Seconds between garbage collection runs. 0 turns the loop off; `POST /v1/gc/run` still works.
    #[arg(long, default_value_t = 3600)]
    pub gc_interval_secs: u64,
}

/// Versioned AES-256-GCM Master Keyring (KEK) used to wrap/unwrap pack data keys and the
/// Cluster SSH Host CA private key. The KEK itself is NEVER persisted in PostgreSQL or its backups.
#[derive(Clone)]
pub struct MasterKeyring {
    pub active_version: i32,
    keys: BTreeMap<i32, Arc<Zeroizing<[u8; 32]>>>,
}

/// Writes a dev/test Master Key file in the one canonical format (64 lowercase ASCII hex chars + `\n`)
/// with mode `0400`.
pub fn write_dev_master_key_file(path: &Path, key: &[u8; 32]) -> Result<()> {
    use std::io::Write as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("create master key file {}", path.display()))?;
    let hex_line = Zeroizing::new(format!("{}\n", hex::encode(key)));
    f.write_all(hex_line.as_bytes())?;
    f.sync_all()?;
    f.set_permissions(std::fs::Permissions::from_mode(0o400))?;
    Ok(())
}

impl Args {
    pub fn bucket_limits(&self) -> crate::bucket::BucketLimits {
        crate::bucket::BucketLimits { max_bytes: self.bucket_max_bytes, max_objects: self.bucket_max_objects }
    }

    /// The Master Key, for the commands that need it. Host commands that only touch API keys
    /// or the restore state run without it.
    pub fn master_keys(&self) -> Result<MasterKeyring> {
        MasterKeyring::from_file(self.master_key_version, &self.master_key_file)
    }

    /// How to connect to PostgreSQL, from the database URL file alone.
    pub fn database_options(&self) -> Result<PgConnectOptions> {
        // The database driver would take a password from here when the URL has none.
        if std::env::var_os("PGPASSWORD").is_some() {
            bail!("PGPASSWORD is set: the database password comes from the --database-url-file, not from the environment");
        }
        let url = ortam_proto::secret_file::read_string(&self.database_url_file, 4096)
            .context("read the database URL file")?;
        database_options(url.trim())
    }

    /// The storage settings, which serving needs in full.
    pub fn s3_config(&self) -> Result<S3Config> {
        let required = |value: &Option<String>, name: &str| match value {
            Some(v) if !v.trim().is_empty() => Ok(v.clone()),
            _ => Err(anyhow::anyhow!("{name} must be set and not empty")),
        };
        let endpoint = required(&self.s3_endpoint, "--s3-endpoint / ORTAM_S3_ENDPOINT")?;
        let bucket = required(&self.s3_bucket, "--s3-bucket / ORTAM_S3_BUCKET")?;
        let file = &self.s3_credentials_file;
        let text = ortam_proto::secret_file::read_string(file, 4096)
            .context("read the storage credentials file")?;
        let (access_key, secret_key) = parse_s3_credentials(&text)
            .with_context(|| format!("storage credentials file {}", file.display()))?;
        Ok(S3Config {
            endpoint,
            region: self.s3_region.clone(),
            bucket,
            access_key,
            secret_key,
        })
    }

    /// The TLS settings of the `/v1` listener and when its certificate expires: `None` serves
    /// plain HTTP, which is allowed on loopback only (for development and behind a reverse proxy).
    pub fn public_tls(&self) -> Result<Option<(Arc<ortam_pki::ServerConfig>, chrono::DateTime<chrono::Utc>)>> {
        let listen = listen_addr(&self.listen)?;
        let (Some(cert), Some(key)) = (&self.tls_cert, &self.tls_key) else {
            if !listen.ip().is_loopback() {
                bail!(
                    "refusing to serve /v1 on '{}' without TLS: pass --tls-cert and --tls-key, or listen on loopback behind a reverse proxy that terminates TLS",
                    self.listen
                );
            }
            return Ok(None);
        };
        let chain =
            std::fs::read(cert).with_context(|| format!("read the TLS certificate {}", cert.display()))?;
        let key = ortam_proto::secret_file::read(key, 64 * 1024).context("read the TLS private key")?;
        let config = ortam_pki::public_server_config(&chain, &key)?;
        let leaf = std::str::from_utf8(&chain)
            .ok()
            .and_then(|pem| ortam_pki::certs_from_pem(pem).ok()?.into_iter().next())
            .context("read the TLS certificate")?;
        let expires_at = chrono::DateTime::from_timestamp(ortam_pki::not_after(&leaf)?, 0).context("the TLS certificate's end date")?;
        Ok(Some((config, expires_at)))
    }
}

fn database_options(url: &str) -> Result<PgConnectOptions> {
    // The errors are not passed on: they could repeat part of the URL.
    let not_a_url = || anyhow::anyhow!("the database URL file does not hold a PostgreSQL URL");
    let url = url::Url::parse(url).map_err(|_| not_a_url())?;
    let options = PgConnectOptions::from_url(&url).map_err(|_| not_a_url())?;
    // A URL without a password means no password: the driver would otherwise look one up in a
    // `.pgpass` file, which is not under the secret-file rule. The driver reads the password
    // from these two places of the same parsed URL.
    let has_password = url.password().is_some() || url.query_pairs().any(|(name, _)| name == "password");
    Ok(if has_password { options } else { options.password("") })
}

/// `--vcpus-per-thread`: from 1.0 to the most a node keeps VM slots for.
fn vcpus_per_thread(arg: &str) -> Result<f64, String> {
    let most = f64::from(ortam_proto::sizing::MOST_VCPUS_PER_THREAD);
    match arg.parse::<f64>() {
        Ok(ratio) if (1.0..=most).contains(&ratio) => Ok(ratio),
        _ => Err(format!("must be a number from 1.0 to {most:.1}")),
    }
}

fn idle_stop_default(arg: &str) -> Result<i32> {
    let secs: i32 = arg.parse()?;
    if secs != 0 && secs < crate::idle::MIN_IDLE_STOP_SECS {
        bail!("must be 0 (never) or at least {}", crate::idle::MIN_IDLE_STOP_SECS);
    }
    Ok(secs)
}

pub fn listen_addr(addr: &str) -> Result<std::net::SocketAddr> {
    addr.parse()
        .with_context(|| format!("invalid listen address '{addr}' (expected ip:port)"))
}

/// The access key and the secret key from the two lines `access_key=...` and `secret_key=...`.
fn parse_s3_credentials(text: &str) -> Result<(String, String)> {
    let (mut access_key, mut secret_key) = (None, None);
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let slot = match line.split_once('=') {
            Some(("access_key", value)) => access_key.replace(value),
            Some(("secret_key", value)) => secret_key.replace(value),
            // The line may hold a secret: it is not repeated.
            _ => bail!("every line must be access_key=<value> or secret_key=<value>"),
        };
        if slot.is_some() {
            bail!("access_key and secret_key must each be given once");
        }
    }
    match (access_key, secret_key) {
        (Some(access), Some(secret)) if !access.is_empty() && !secret.is_empty() => {
            Ok((access.to_owned(), secret.to_owned()))
        }
        _ => bail!("both access_key and secret_key must be set and not empty"),
    }
}

impl MasterKeyring {
    pub fn from_single(version: i32, key: [u8; 32]) -> Result<Self> {
        if version <= 0 {
            bail!("master key version must be >= 1 (got {version})");
        }
        let mut keys = BTreeMap::new();
        keys.insert(version, Arc::new(Zeroizing::new(key)));
        Ok(Self {
            active_version: version,
            keys,
        })
    }

    fn parse_canonical_hex(bytes: &[u8]) -> Result<[u8; 32]> {
        // Decision 3: ONE exact file format — 64 ASCII hex chars + optional single '\n' (64 or 65 bytes).
        let hex_bytes = match bytes.len() {
            64 => bytes,
            65 if bytes[64] == b'\n' => &bytes[..64],
            n => bail!(
                "invalid master key file length ({n} bytes): expected exactly 64 ASCII hex characters (optionally followed by a single newline)"
            ),
        };
        if !hex_bytes.iter().all(|b| b.is_ascii_hexdigit()) {
            bail!("invalid master key file format: must contain only ASCII hex digits [0-9a-fA-F]");
        }
        let raw = Zeroizing::new(hex::decode(hex_bytes).context("decode master key hex")?);
        let mut key = [0u8; 32];
        key.copy_from_slice(&raw);
        Ok(key)
    }

    /// Loads the Master Key from its file, under the shared secret-file rule
    /// (`ortam_proto::secret_file`).
    pub fn from_file(version: i32, path: &Path) -> Result<Self> {
        let raw = ortam_proto::secret_file::read(path, 65).context("read the master key file")?;
        let key = Self::parse_canonical_hex(&raw)?;
        Self::from_single(version, key)
    }

    pub fn wrap(&self, table: &str, row_id: &str, plaintext: &[u8]) -> Result<(i32, Vec<u8>)> {
        let kek = self
            .keys
            .get(&self.active_version)
            .with_context(|| format!("active kek_version {} missing from keyring", self.active_version))?;
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let aad = format!("ortam-kek-v1:{table}:{row_id}:{}", self.active_version);
        let sealed = ortam_seal::seal(kek, &nonce, aad.as_bytes(), plaintext)
            .context("AES-256-GCM master-key wrap failed")?;
        let mut out = Vec::with_capacity(12 + sealed.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
        Ok((self.active_version, out))
    }

    pub fn unwrap(
        &self,
        table: &str,
        row_id: &str,
        kek_version: i32,
        wrapped: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let kek = self
            .keys
            .get(&kek_version)
            .with_context(|| format!("unknown kek_version {kek_version} in master keyring"))?;
        if wrapped.len() < 12 + ortam_seal::TAG_BYTES {
            bail!("wrapped key payload too short ({} bytes)", wrapped.len());
        }
        let (nonce_slice, sealed) = wrapped.split_at(12);
        let nonce: [u8; 12] = nonce_slice.try_into().expect("12-byte nonce");
        let aad = format!("ortam-kek-v1:{table}:{row_id}:{kek_version}");
        ortam_seal::open(kek, &nonce, aad.as_bytes(), sealed)
            .context("AES-256-GCM master-key unwrap failed (wrong key, version, or tampered row)")
    }
}

/// Tier 0 of the lock order: a coarse reader/writer transaction advisory lock.
/// Normal Control write transactions take it shared; `mark-restored` takes it exclusive.
pub const CLUSTER_LOCK_ID: i64 = 7_959_099_722_222_222;

pub async fn lock_shared_cluster_tx(tx: &mut Transaction<'_, Postgres>) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock_shared($1)")
        .bind(CLUSTER_LOCK_ID)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub async fn lock_exclusive_cluster_tx(tx: &mut Transaction<'_, Postgres>) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(CLUSTER_LOCK_ID)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

#[derive(Clone)]
pub struct ControlState {
    pub db: PgPool,
    /// The object store, for requests asked for now: checks of requested Stops, Snapshots and
    /// promotions, deletes of base image archives.
    pub store: Arc<dyn BlobStore>,
    /// The same store, client and request turns, for background work: checks of autosaves,
    /// retries of Final uploads and idle Stops, and garbage collection. Its requests hold at
    /// most part of the turns (`ortam_storage::BACKGROUND_REQUEST_TURNS`).
    pub background_store: Arc<dyn BlobStore>,
    /// The cluster CA, for enrolling nodes and renewing their certificates.
    pub ca: Arc<ortam_pki::Ca>,
    /// How long a node certificate issued now is valid.
    pub node_cert_lifetime: Duration,
    /// How long after its last heartbeat a node still counts as reporting
    /// (`--node-timeout-secs`).
    pub node_timeout_secs: u64,
    /// The nodes whose requests were refused though their certificate is the cluster CA's.
    pub refused_contacts: Arc<crate::cluster_ca::RefusedContacts>,
    pub node_rpc: NodeRpc,
    pub master_keys: MasterKeyring,
    pub host_ca_key: Arc<PrivateKey>,
    pub host_ca_pub_openssh: String,
    /// Failed API keys and join tokens per source address.
    pub throttle: Arc<Throttle>,
    /// Where revocations and deletes wait until they are in the WAL archive.
    pub wal_archive: Arc<crate::durable::WalArchive>,
    pub gc_grace_secs: i64,
    pub backup_max_age_secs: i64,
    pub bucket_limits: crate::bucket::BucketLimits,
    pub bucket_count: Arc<crate::bucket::LastCount>,
    pub presign_put_ttl_secs: u64,
    pub presign_get_ttl_secs: u64,
    /// Time between periodic autosaves of a running Sandbox; zero turns autosave off.
    pub autosave_interval: Duration,
    pub autosave_max_per_node: usize,
    /// Wait before the first retry of a failed Final upload; zero turns the retries off.
    pub save_retry_base: Duration,
    /// `idle_stop_secs` of a Sandbox created without one; `None`: never stopped for being idle.
    pub idle_stop_default_secs: Option<i32>,
    /// What a VM does at most in a minute while it counts as unused.
    pub idle_busy_above: ortam_proto::BusyAbove,
    /// Share of every node's volume group the background eviction keeps free, in percent; zero turns
    /// that loop off.
    pub disk_free_target_pct: u8,
    /// vCPUs of open activations a node carries per hardware thread.
    pub vcpus_per_thread: f64,
    pub disk_limits: DiskLimits,
    /// Time between garbage collection runs; zero turns the loop off.
    pub gc_interval: Duration,
    pub gc: Arc<crate::snapshots_gc::GcState>,
    /// Deleted Sandboxes whose server is being asked right now to confirm its cleanup, after
    /// a heartbeat (`nodes::api_node_heartbeat`): one request at a time for each.
    pub cleanup_asked: Arc<std::sync::Mutex<std::collections::HashSet<Uuid>>>,
    /// Signalled when a Sandbox has become `Deleted`, for the output reads that wait: the
    /// output of its Executions is gone from that moment, whatever its server still holds.
    pub sandbox_deleted: Arc<tokio::sync::Notify>,
    /// Picks the name of a Sandbox created without one (`sandboxes::generated_name`).
    pub generated_name: fn() -> String,
    /// One slot per output read that waits for news (`executions::MAX_OUTPUT_WAITERS`, and
    /// `MAX_OUTPUT_WAITERS_PER_SOURCE` of them for one source).
    pub output_waiters: Arc<ortam_proto::slots::Slots>,
    /// When the certificate of the `/v1` listener expires; `None` without TLS.
    pub api_certificate_expires_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The servers that shut down, whose Sandboxes the shutdown loop stops (`shutdown`).
    pub shutting_down: crate::shutdown::ShuttingDown,
    /// The Starts sent to nodes and not answered yet, with their progress (`starts`).
    pub starts: Arc<crate::starts::StartWatch>,
}

/// The HTTPS client for calling nodes. It presents Control's certificate and reaches a node
/// under the node's certificate name and enrolled key, so a request can only go to the node
/// that was meant.
#[derive(Clone)]
pub struct NodeRpc {
    http: reqwest::Client,
    hosts: Arc<ortam_pki::Hosts>,
    identity: Arc<ortam_pki::Identity>,
}

impl NodeRpc {
    pub fn new(identity: Arc<ortam_pki::Identity>, ca: &ortam_pki::Ca, timeout: Duration) -> Result<Self> {
        let hosts = Arc::new(ortam_pki::Hosts::default());
        Ok(Self {
            http: ortam_pki::mtls_client(identity.clone(), ca.cert_der(), hosts.clone(), timeout)?,
            hosts,
            identity,
        })
    }

    /// The certificate Control presents to nodes now.
    pub fn certificate(&self) -> Result<ortam_pki::PeerCert> {
        self.identity.leaf()
    }
}

pub type ApiErr = (StatusCode, Json<serde_json::Value>);

/// A refusal or failure.
#[derive(utoipa::ToSchema)]
#[schema(as = Error)]
pub struct ErrorBody {
    /// What is wrong. Some refusals start with a fixed word a client can match:
    /// `sandbox_protected`, `sandbox_not_stopped`, `disk_cannot_shrink`,
    /// `execution_limit_reached`, `ssh_key_limit_reached`, `post_restore_barrier_active`, and
    /// `execution_output_gone` (`410`). Only operator keys get these: `sandbox_deleted` and
    /// `newer_restore_point_exists` (a promote), `node_online` (a fence-confirm); the `503` words `insufficient_cpu_capacity`, `insufficient_ram_capacity`,
    /// `insufficient_vm_slots`, `space_being_cleared`, `disk_being_settled`,
    /// `cluster_endpoints_not_known`, `server_shutting_down` and `restore_stalled`; and the `507`
    /// word `insufficient_disk_capacity`. An organization key gets every `500`, `502`, `503`,
    /// `504` and `507` with a fixed message instead, but for the `503` of too many requests with
    /// an `Idempotency-Key`.
    pub error: String,
    /// The servers and other host details behind the refusal.
    pub host_detail: Option<String>,
}

pub fn api_err(code: StatusCode, msg: impl std::fmt::Display) -> ApiErr {
    (code, Json(serde_json::json!({ "error": format!("{msg}") })))
}

/// A node's `503`: `space_being_cleared` (it is still wiping the room for `room_for`),
/// `disk_being_settled` (a disk of the Sandbox waits for this Control's decision),
/// `cluster_endpoints_not_known` (the node has not had this Control's answer yet) or
/// `server_shutting_down` (its server shuts down) or `restore_stalled` (the restore of a Start
/// wrote nothing for a while). Its answer's
/// estimate of when to ask again goes along as `retry_after_secs`, for `with_retry_after`.
pub fn try_later(node: &str, room_for: &str, node_answer: &str) -> ApiErr {
    let later = serde_json::from_str::<ortam_proto::NodeTryLater>(node_answer).ok();
    let msg = match later.as_ref().map(|later| later.error.as_str()) {
        Some(ortam_proto::DISK_BEING_SETTLED) => format!(
            "{}: node '{node}' holds a disk of the Sandbox that Control decides about first; try again: {node_answer}",
            ortam_proto::DISK_BEING_SETTLED
        ),
        Some(ortam_proto::CLUSTER_ENDPOINTS_NOT_KNOWN) => format!(
            "{}: node '{node}' does not know the cluster's endpoints yet, which it keeps Sandboxes from; try again: {node_answer}",
            ortam_proto::CLUSTER_ENDPOINTS_NOT_KNOWN
        ),
        Some(ortam_proto::SERVER_SHUTTING_DOWN) => format!(
            "{}: the server of node '{node}' shuts down; try again once it is back: {node_answer}",
            ortam_proto::SERVER_SHUTTING_DOWN
        ),
        Some(ortam_proto::RESTORE_STALLED) => format!(
            "{}: node '{node}' wrote nothing of the disk it restored for {} s, as object storage or Control's links to it did not come; the Start was taken back; try again: {node_answer}",
            ortam_proto::RESTORE_STALLED,
            ortam_proto::PROGRESS_STALL_SECS
        ),
        _ => format!("{}: node '{node}' is still wiping the room for {room_for}; try again: {node_answer}", ortam_proto::SPACE_BEING_CLEARED),
    };
    let mut refusal = api_err(StatusCode::SERVICE_UNAVAILABLE, msg);
    if let Some(later) = later {
        refusal.1.0["retry_after_secs"] = later.retry_after_secs.into();
    }
    refusal
}

/// A refusal as an answer, with the `retry_after_secs` it carries as its `Retry-After` header.
pub fn with_retry_after((status, Json(mut body)): ApiErr) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    let secs = body.as_object_mut().and_then(|fields| fields.remove("retry_after_secs")).and_then(|secs| secs.as_u64());
    let mut answer = (status, Json(body)).into_response();
    if let Some(secs) = secs {
        answer.headers_mut().insert(axum::http::header::RETRY_AFTER, secs.into());
    }
    answer
}

/// A JSON request body: the one way Control reads one, on both listeners. Every `/v1` request
/// type refuses a field it does not have (`#[serde(deny_unknown_fields)]`, nested types
/// included), so a misspelt field or one of a later version is never ignored. A node's request
/// types (`ortam_proto`) are read as the node's protocol wrote them: Control serves only the
/// protocols it knows, and its database keeps the same types, which a release that was rolled
/// back must still read. A body that does not fit its
/// type, for that or any other reason, or is not JSON, answers `400` with `{"error"}` saying
/// what is wrong and naming the field.
pub struct JsonBody<T>(pub T);

impl<T: DeserializeOwned, S: Send + Sync> axum::extract::FromRequest<S> for JsonBody<T> {
    type Rejection = ApiErr;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, ApiErr> {
        <Json<T> as axum::extract::FromRequest<S>>::from_request(req, state).await.map(|Json(body)| Self(body)).map_err(refused_body)
    }
}

/// A body that may be left out. A request with neither a body nor a `Content-Type` has none;
/// a body without a `Content-Type` is refused, not dropped.
impl<T: DeserializeOwned, S: Send + Sync> axum::extract::OptionalFromRequest<S> for JsonBody<T> {
    type Rejection = ApiErr;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Option<Self>, ApiErr> {
        if req.headers().contains_key(axum::http::header::CONTENT_TYPE) {
            return <Self as axum::extract::FromRequest<S>>::from_request(req, state).await.map(Some);
        }
        let bytes = <axum::body::Bytes as axum::extract::FromRequest<S>>::from_request(req, state)
            .await
            .map_err(|rejection| api_err(rejection.status(), rejection.body_text()))?;
        if bytes.is_empty() {
            return Ok(None);
        }
        Err(api_err(StatusCode::UNSUPPORTED_MEDIA_TYPE, "a request body must have `Content-Type: application/json`"))
    }
}

fn refused_body(rejection: axum::extract::rejection::JsonRejection) -> ApiErr {
    use axum::extract::rejection::JsonRejection;
    let status = match rejection {
        JsonRejection::JsonDataError(_) => StatusCode::BAD_REQUEST,
        _ => rejection.status(),
    };
    api_err(status, rejection.body_text())
}

/// An error whose explanation names servers or other host internals. `msg` is for every
/// caller; `host_detail` reaches operator keys only (`auth::HOST_FIELDS`).
pub fn api_err_host(
    code: StatusCode,
    msg: impl std::fmt::Display,
    host_detail: impl std::fmt::Display,
) -> ApiErr {
    (
        code,
        Json(serde_json::json!({ "error": format!("{msg}"), "host_detail": format!("{host_detail}") })),
    )
}

/// Distinguishes definite HTTP error responses from genuinely ambiguous transport/timeout failures.
#[derive(Debug)]
pub enum RpcError {
    /// Node explicitly replied with a non-2xx HTTP status (e.g. rejected/rolled back before boot).
    HttpStatus { status: StatusCode, body: String },
    /// Control made no call: the node is revoked, not enrolled or has no usable address, or
    /// its row could not be read. Nothing happened on the node.
    NotSent(String),
    /// No connection to the node came about: its name did not resolve, it refused or did not
    /// answer, or the TLS handshake failed or did not end in time. Nothing was sent.
    NotConnected(anyhow::Error),
    /// Network/timeout/decode failure where the remote outcome is genuinely unknown.
    Transport(anyhow::Error),
}

impl RpcError {
    /// Whether the node certainly did not carry the request out: it refused it (a `4xx`
    /// answer) or no request went out. Anything else may have happened on the node.
    pub fn not_executed(&self) -> bool {
        match self {
            RpcError::HttpStatus { status, .. } => status.is_client_error(),
            RpcError::NotSent(_) | RpcError::NotConnected(_) => true,
            RpcError::Transport(_) => false,
        }
    }

    /// Whether no byte of the request went out.
    pub fn never_sent(&self) -> bool {
        matches!(self, RpcError::NotSent(_) | RpcError::NotConnected(_))
    }
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RpcError::HttpStatus { status, body } => write!(f, "HTTP {status}: {body}"),
            RpcError::NotSent(why) => write!(f, "not called: {why}"),
            RpcError::NotConnected(e) | RpcError::Transport(e) => write!(f, "{e:#}"),
        }
    }
}

/// The compute size a request names.
pub fn resolve_size(name: &str) -> Result<Size, ApiErr> {
    sizing::size(name).ok_or_else(|| {
        let known = sizing::SIZES.map(|size| size.name).join(", ");
        api_err(StatusCode::BAD_REQUEST, format!("unknown size '{name}'; expected one of: {known}"))
    })
}

/// The disks Sandboxes may have here, in GiB. They bound Creates and grows from now on; a disk
/// that exists is never refused for its size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskLimits {
    /// What a Sandbox gets that is created without saying.
    pub default_gib: i32,
    pub max_gib: i32,
}

impl DiskLimits {
    /// The operator's settings, unless they contradict each other or the limits of the code.
    pub fn new(default_gib: i32, max_gib: i32) -> Result<Self> {
        let allowed = sizing::SMALLEST_DISK_GIB..=sizing::LARGEST_DISK_GIB_ALLOWED;
        if !allowed.contains(&max_gib) {
            bail!("--max-disk-gib must be from {} to {}", allowed.start(), allowed.end());
        }
        if !(sizing::SMALLEST_DISK_GIB..=max_gib).contains(&default_gib) {
            bail!("--default-disk-gib must be from {} to --max-disk-gib ({max_gib})", sizing::SMALLEST_DISK_GIB);
        }
        Ok(Self { default_gib, max_gib })
    }

    pub fn refuse_outside(self, disk_gib: i32) -> Result<(), ApiErr> {
        let Self { max_gib, .. } = self;
        if (sizing::SMALLEST_DISK_GIB..=max_gib).contains(&disk_gib) {
            return Ok(());
        }
        Err(api_err(
            StatusCode::BAD_REQUEST,
            format!("disk_gib must be from {} to {max_gib}", sizing::SMALLEST_DISK_GIB),
        ))
    }

    /// The disk of a new Sandbox that is made from `base_bytes` of base image and, for a clone,
    /// from a Snapshot of `snapshot_bytes`. A clone has the Snapshot's disk unless a larger one
    /// is asked for, also when the limits have changed since the Snapshot was taken.
    pub fn for_new(self, asked: Option<i32>, base_bytes: i64, snapshot_bytes: Option<i64>) -> Result<i32, ApiErr> {
        let of_snapshot = snapshot_bytes.map(gib_for);
        let disk_gib = asked.or(of_snapshot).unwrap_or(self.default_gib);
        if let Some(of_snapshot) = of_snapshot.filter(|of_snapshot| (sizing::SMALLEST_DISK_GIB..*of_snapshot).contains(&disk_gib)) {
            return Err(api_err(
                StatusCode::CONFLICT,
                format!("disk_cannot_shrink: the Snapshot's disk has {of_snapshot} GiB; a Sandbox made from it has at least that"),
            ));
        }
        if of_snapshot != Some(disk_gib) {
            self.refuse_outside(disk_gib)?;
        }
        if disk_gib < gib_for(base_bytes) {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                format!("disk_gib must be at least {}, the size of the base image", gib_for(base_bytes)),
            ));
        }
        Ok(disk_gib)
    }

    /// Whether `asked` is another size than the disk's `now_gib`, and it may grow to that.
    pub fn grows(self, now_gib: i32, asked: i32) -> Result<bool, ApiErr> {
        if asked == now_gib {
            return Ok(false);
        }
        if (1..now_gib).contains(&asked) {
            return Err(api_err(
                StatusCode::CONFLICT,
                format!("disk_cannot_shrink: the disk has {now_gib} GiB; it can grow and never shrinks"),
            ));
        }
        self.refuse_outside(asked)?;
        Ok(true)
    }
}

/// The whole GiB that hold `bytes`.
pub fn gib_for(bytes: i64) -> i32 {
    i32::try_from(bytes.max(0).unsigned_abs().div_ceil(1 << 30)).unwrap_or(i32::MAX)
}

/// The bytes of a disk of `disk_gib`.
pub fn gib_bytes(disk_gib: i32) -> u64 {
    u64::from(disk_gib.max(0).unsigned_abs()) << 30
}

impl ControlState {
    /// The URL of `path` on node `node_id`, from the node's row as it is now. The node must be
    /// enrolled and not revoked, and the URL makes the TLS layer accept only a server that
    /// holds the node's name and its enrolled key. Nothing is sent to any other.
    async fn node_url(&self, node_id: &str, path: &str) -> std::result::Result<String, RpcError> {
        let not_sent = |why: &dyn std::fmt::Display| RpcError::NotSent(format!("node '{node_id}': {why}"));
        let row: Option<(String, Option<Vec<u8>>)> = sqlx::query_as(
            "SELECT rpc_addr, tls_key_sha256 FROM nodes WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(node_id)
        .fetch_optional(&self.db)
        .await
        .map_err(|e| not_sent(&e))?;
        let (rpc_addr, key) = row.ok_or_else(|| not_sent(&"it is revoked or unknown"))?;
        let key: [u8; 32] = key
            .and_then(|k| k.try_into().ok())
            .ok_or_else(|| not_sent(&"it is not enrolled"))?;
        self.node_rpc
            .hosts
            .url_for_key(&ortam_pki::node_name(node_id), &rpc_addr, path, key)
            .map_err(|e| not_sent(&e))
    }

    /// The answer of an HTTP exchange with a node, classified.
    async fn node_response(
        builder: reqwest::RequestBuilder,
        what: &str,
    ) -> std::result::Result<reqwest::Response, RpcError> {
        // `is_connect`: resolving, connecting or the TLS handshake failed or took too long. The node client
        // (`ortam_pki::mtls_client`) makes one connection per request and sends the request
        // only once the handshake is complete: it uses no proxy, follows no redirect and sends
        // no early data. A call that ran out of its own time (`timeout`) is never `is_connect`.
        // The URL stays out of the error: its host part is internal detail.
        let resp = builder.send().await.map_err(|e| {
            let class = if e.is_connect() { RpcError::NotConnected } else { RpcError::Transport };
            class(anyhow::Error::from(e.without_url()).context(what.to_owned()))
        })?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(RpcError::HttpStatus { status, body });
        }
        Ok(resp)
    }

    /// Typed node RPC POST with explicit HTTP-vs-transport classification and optional
    /// per-request timeout.
    pub async fn post_internal_classified<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        node_id: &str,
        path: &str,
        req: &Req,
        timeout: Option<Duration>,
    ) -> std::result::Result<Resp, RpcError> {
        let url = self.node_url(node_id, path).await?;
        let mut builder = self.node_rpc.http.post(&url).json(req);
        if let Some(t) = timeout {
            builder = builder.timeout(t);
        }
        let what = format!("POST {path} on node '{node_id}'");
        Self::node_response(builder, &what)
            .await?
            .json::<Resp>()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("decode the answer to {what}"))
            .map_err(RpcError::Transport)
    }

    /// A node's answer to a save (a Stop, a Snapshot, an autosave, a save of a stopped disk, a
    /// promote), waited for up to [`SAVE_RPC_TIMEOUT_SECS`], after the node's own ceiling, and no
    /// longer once the node is not online any more: a server that lost its power mid-save
    /// answers nothing, and an hour is too long to wait for it. That end is a
    /// [`RpcError::Transport`], as a lost connection is: the outcome is not known, nothing of the
    /// save is committed, and the save is tried again as any failed one is. A cut between Control
    /// and the server longer than `--node-timeout-secs` therefore ends a save that might have
    /// finished (also of a stopped disk, or a promote, whose Sandbox does not become `Lost`).
    pub async fn post_save<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        node_id: &str,
        path: &str,
        req: &Req,
    ) -> std::result::Result<Resp, RpcError> {
        let answer = self.post_internal_classified(node_id, path, req, Some(Duration::from_secs(SAVE_RPC_TIMEOUT_SECS)));
        tokio::select! {
            biased;
            answer = answer => answer,
            status = self.until_not_online(node_id) => Err(RpcError::Transport(anyhow::anyhow!(
                "POST {path} on node '{node_id}': Control stopped waiting, the node is {status}"
            ))),
        }
    }

    /// Ends once the node's row says it is not online (unreachable, fenced or gone), looked at
    /// every [`NODE_LOST_LOOK_EVERY`].
    async fn until_not_online(&self, node_id: &str) -> String {
        loop {
            tokio::time::sleep(NODE_LOST_LOOK_EVERY).await;
            let status: std::result::Result<Option<String>, sqlx::Error> =
                sqlx::query_scalar("SELECT status FROM nodes WHERE id = $1").bind(node_id).fetch_optional(&self.db).await;
            match status {
                Ok(Some(status)) if status == "online" => {}
                Ok(Some(status)) => return status,
                Ok(None) => return "gone".to_owned(),
                // The database did not answer: the node's state is not known, so the wait goes on.
                Err(_) => {}
            }
        }
    }

    pub async fn post_internal<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        node_id: &str,
        path: &str,
        req: &Req,
    ) -> Result<Resp> {
        self.post_internal_classified(node_id, path, req, None)
            .await
            .map_err(|e| match e {
                // Already names the request.
                RpcError::NotConnected(e) | RpcError::Transport(e) => e,
                e => anyhow::anyhow!("POST {path} on node '{node_id}': {e}"),
            })
    }

    /// Typed node RPC GET, classified like [`ControlState::post_internal_classified`], with
    /// the same optional per-request timeout.
    pub async fn get_internal<Resp: DeserializeOwned>(
        &self,
        node_id: &str,
        path: &str,
        timeout: Option<Duration>,
    ) -> std::result::Result<Resp, RpcError> {
        let url = self.node_url(node_id, path).await?;
        let mut builder = self.node_rpc.http.get(&url);
        if let Some(t) = timeout {
            builder = builder.timeout(t);
        }
        let what = format!("GET {path} on node '{node_id}'");
        Self::node_response(builder, &what)
            .await?
            .json::<Resp>()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("decode the answer to {what}"))
            .map_err(RpcError::Transport)
    }

    /// Signs a short-lived create-only PUT link (`If-None-Match: *`) for a Control-allocated
    /// manifest key (Decision 3), for one sealed manifest of `size_bytes` of a disk of
    /// `max_slots` slots.
    pub fn presign_manifest_put(
        &self,
        s3_key: &str,
        size_bytes: u64,
        max_slots: usize,
    ) -> Result<PresignedUploadLink> {
        let max_bytes = max_manifest_bytes(max_slots) as u64;
        if size_bytes == 0 || size_bytes > max_bytes {
            bail!("manifest size ({size_bytes}) must be in 1..={max_bytes}");
        }
        let ttl = self.presign_put_ttl_secs.clamp(60, MAX_PRESIGN_PUT_TTL_SECS);
        self.store
            .presign_put_create_only(0, s3_key, ttl, size_bytes, None)
            .with_context(|| format!("presign create-only PUT for manifest {s3_key}"))
    }

    /// Signs short-lived create-only PUT links (`If-None-Match: *`) for the Control-allocated
    /// pack objects from `first_object` on (Decision 3: Control NEVER signs caller-supplied paths
    /// or out-of-range indices!), one per length in `sizes`: the node states what it sealed, and
    /// a link uploads exactly that many bytes, at most what an object of the pack's
    /// `chunks_per_object` can hold. One answer has at most as many links as a save of the pack
    /// has objects on their way.
    pub fn presign_pack_put_batch(
        &self,
        s3_prefix: &str,
        first_object: u32,
        sizes: &[u64],
        max_objects: u32,
        chunks_per_object: u32,
    ) -> Result<Vec<PresignedUploadLink>> {
        if !ortam_proto::valid_chunks_per_object(chunks_per_object) {
            bail!("a pack of {chunks_per_object} chunks per object");
        }
        let per_request = objects_in_flight(chunks_per_object);
        if sizes.is_empty() || sizes.len() > per_request {
            bail!("links for {} objects, must be for 1..={per_request}", sizes.len());
        }
        if u64::from(first_object) + sizes.len() as u64 > u64::from(max_objects) {
            bail!(
                "links for {} objects from {first_object} on exceed the allocation cap max_objects={max_objects}",
                sizes.len()
            );
        }
        let allowed = MIN_SEALED_CHUNK_BYTES as u64..=max_object_bytes(chunks_per_object) as u64;
        if let Some(size) = sizes.iter().find(|size| !allowed.contains(size)) {
            bail!("an object of {size} bytes, must be {} to {}", allowed.start(), allowed.end());
        }
        let ttl = self.presign_put_ttl_secs.clamp(60, MAX_PRESIGN_PUT_TTL_SECS);
        (first_object..)
            .zip(sizes)
            .map(|(index, &size)| {
                let key = object_key(s3_prefix, index);
                self.store
                    .presign_put_create_only(index, &key, ttl, size, None)
                    .with_context(|| format!("presign create-only PUT for pack object {key}"))
            })
            .collect()
    }

    /// Checks what a node uploaded for a save before it is committed (`ortam_storage::verify`).
    /// `prev_manifest` is the one the node was given to build on; `background` says it is an
    /// autosave, a retry of a Final upload or an idle Stop, whose checks leave turns to the
    /// others'. The saved disk has at most
    /// `disk_gib`, at least `at_least_bytes` and at least what was saved before: no save loses a
    /// disk's end.
    #[allow(clippy::too_many_arguments)]
    pub async fn verify_upload(
        &self,
        pack_id: Uuid,
        pack_prefix: &str,
        chunks_per_object: u32,
        pack_stats: Option<&UploadedPackStats>,
        manifest: &AllocatedManifest,
        manifest_stats: &UploadedManifestStats,
        base: &BaseRef,
        disk_gib: i32,
        at_least_bytes: u64,
        prev_manifest: Option<&ManifestRef>,
        background: bool,
    ) -> Result<VerifiedUpload> {
        let allocated = Allocation {
            pack_id,
            pack_prefix,
            chunks_per_object,
            manifest_id: manifest.manifest_id,
            manifest_key: &manifest.s3_key,
            manifest_aes_key: &manifest.key_raw,
            base,
            max_slots: disk_slots(disk_gib),
            min_disk_bytes: at_least_bytes.max(prev_manifest.map_or(0, |prev| prev.disk_bytes)),
            prev: prev_manifest,
            background,
        };
        let store = if background { &self.background_store } else { &self.store };
        ortam_storage::verify_upload(store.as_ref(), &allocated, pack_stats, manifest_stats).await
    }

    /// Loads ONLY the lightweight `ManifestRef` (with a Control-signed presigned GET URL) for
    /// `rp_id`, without the keys of its packs (used by `Stop` and `Snapshot`!).
    pub async fn fetch_restore_manifest_ref(&self, rp_id: Uuid) -> Result<ManifestRef> {
        let (
            manifest_s3_key,
            manifest_sha256,
            manifest_size_bytes,
            manifest_kek_ver,
            manifest_key_wrapped,
            disk_bytes,
        ): (String, String, i64, i32, Vec<u8>, i64) = sqlx::query_as(
            "SELECT manifest_s3_key, manifest_sha256, manifest_size_bytes,
                    manifest_kek_version, manifest_key_wrapped, disk_bytes
             FROM restore_points WHERE id = $1",
        )
        .bind(rp_id)
        .fetch_one(&self.db)
        .await?;

        let manifest_key_plain = self
            .master_keys
            .unwrap(
                "allocated_manifests",
                &rp_id.to_string(),
                manifest_kek_ver,
                &manifest_key_wrapped,
            )
            .with_context(|| format!("unwrap manifest key for restore_point {rp_id}"))?;

        let get_ttl = self.presign_get_ttl_secs.clamp(60, 3600);
        let manifest_get_url = self
            .store
            .presign_get(&manifest_s3_key, get_ttl)
            .with_context(|| format!("presign GET for manifest {manifest_s3_key}"))?;

        Ok(ManifestRef {
            manifest_id: rp_id,
            s3_key: manifest_s3_key,
            get_url: manifest_get_url,
            disk_bytes: u64::try_from(disk_bytes).context("negative disk_bytes")?,
            sha256_hex: manifest_sha256,
            size_bytes: u64::try_from(manifest_size_bytes)
                .context("negative manifest_size_bytes")?,
            key_hex: hex::encode(manifest_key_plain.as_slice()),
        })
    }

    /// The `ManifestRef` of `rp_id` and the keys of the packs it refers to. The node asks for
    /// links to their objects as it restores (`sandboxes::api_presign_restore`).
    pub async fn fetch_restore_manifest_and_keys(
        &self,
        rp_id: Uuid,
    ) -> Result<(ManifestRef, Vec<PackKey>)> {
        let manifest = self.fetch_restore_manifest_ref(rp_id).await?;
        let pack_ids: Vec<Uuid> =
            self.fetch_restore_point_allowed_packs(rp_id).await?.into_iter().collect();
        let rows: Vec<(Uuid, i32, Vec<u8>)> = sqlx::query_as(
            "SELECT id, kek_version, key_wrapped FROM packs
             WHERE id = ANY($1) AND gc_state = 'live' AND deleted_at IS NULL
               AND committed_at IS NOT NULL
             ORDER BY id",
        )
        .bind(&pack_ids)
        .fetch_all(&self.db)
        .await?;
        if rows.len() != pack_ids.len() {
            bail!("{} of {} packs of restore point {rp_id} are missing", pack_ids.len() - rows.len(), pack_ids.len());
        }
        let mut keys = Vec::with_capacity(rows.len());
        for (pack_id, kek_ver, key_wrapped) in rows {
            let key = self
                .master_keys
                .unwrap("packs", &pack_id.to_string(), kek_ver, &key_wrapped)
                .with_context(|| format!("unwrap pack {pack_id} key"))?;
            keys.push(PackKey { pack_id, key_hex: hex::encode(key.as_slice()) });
        }
        Ok((manifest, keys))
    }

    pub async fn fetch_restore_point_allowed_packs(&self, rp_id: Uuid) -> Result<BTreeSet<Uuid>> {
        let ids: Vec<Uuid> =
            sqlx::query_scalar("SELECT referenced_pack_ids FROM restore_points WHERE id = $1")
                .bind(rp_id)
                .fetch_one(&self.db)
                .await?;
        Ok(ids.into_iter().collect())
    }
}

/// Control-allocated manifest assignment returned to Stop / Snapshot RPC callers (Decision 3).
#[derive(Clone)]
pub struct AllocatedManifest {
    pub manifest_id: Uuid,
    pub s3_key: String,
    pub key_raw: Arc<Zeroizing<[u8; 32]>>,
    pub key_hex: Zeroizing<String>,
    pub kek_version: i32,
    pub key_wrapped: Vec<u8>,
}

/// Decision 3: Control creates every manifest's ID, immutable `s3_key`, upload binding
/// `(sandbox_id, generation, op_id)`, and random 32-byte AES-256-GCM key (wrapped under
/// MasterKeyring) in PostgreSQL BEFORE Stop/Snapshot RPC!
pub async fn allocate_manifest_tx(
    tx: &mut Transaction<'_, Postgres>,
    master_keys: &MasterKeyring,
    manifest_id: Uuid,
    node_id: &str,
    disk_gib: i32,
    upload_binding: Option<(Uuid, i64, Uuid)>,
) -> Result<AllocatedManifest> {
    let s3_key = format!("manifests/{node_id}/{manifest_id}.bin.enc");
    let mut raw_key = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(raw_key.as_mut());
    let (kek_version, key_wrapped) =
        master_keys.wrap("allocated_manifests", &manifest_id.to_string(), raw_key.as_slice())?;
    let (up_sid, up_gen, up_op) = match upload_binding {
        Some((s, g, o)) => (Some(s), Some(g), Some(o)),
        None => (None, None, None),
    };
    let res = sqlx::query(
        "INSERT INTO allocated_manifests(
             id, s3_key, upload_sandbox_id, upload_generation, upload_op_id,
             kek_version, key_wrapped, max_slots, gc_state, committed_at
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'live', NULL)
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(manifest_id)
    .bind(&s3_key)
    .bind(up_sid)
    .bind(up_gen)
    .bind(up_op)
    .bind(kek_version)
    .bind(&key_wrapped)
    .bind(i32::try_from(disk_slots(disk_gib))?)
    .execute(&mut **tx)
    .await?;
    if res.rows_affected() == 0 {
        bail!("manifest {manifest_id} already exists; refusing conflicting allocation");
    }
    Ok(AllocatedManifest {
        manifest_id,
        s3_key,
        key_hex: Zeroizing::new(hex::encode(raw_key.as_slice())),
        key_raw: Arc::new(raw_key),
        kek_version,
        key_wrapped,
    })
}

pub async fn mark_manifest_abandoned_tx(
    tx: &mut Transaction<'_, Postgres>,
    manifest_id: Uuid,
) -> Result<()> {
    sqlx::query(
        "UPDATE allocated_manifests
         SET abandoned_at = COALESCE(abandoned_at, now()),
             retired_at = COALESCE(retired_at, now())
         WHERE id = $1 AND committed_at IS NULL",
    )
    .bind(manifest_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Retires an uncommitted pack allocation so Control stops signing upload links for it
/// before GC sweeps any late uploads after link TTL (Decision 3).
pub async fn mark_pack_retired_tx(
    tx: &mut Transaction<'_, Postgres>,
    pack_id: Uuid,
) -> Result<()> {
    sqlx::query(
        "UPDATE packs
         SET retired_at = COALESCE(retired_at, now())
         WHERE id = $1 AND committed_at IS NULL",
    )
    .bind(pack_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Control-allocated pack assignment returned to Stop / Snapshot RPC callers (Decision 3).
pub struct AllocatedPack {
    pub pack_id: Uuid,
    pub s3_prefix: String,
    pub max_objects: u32,
    /// The chunks each object of the pack holds: [`DEFAULT_CHUNKS_PER_OBJECT`] for every new pack.
    pub chunks_per_object: u32,
    pub key_hex: Zeroizing<String>,
}

/// Decision 3: Control creates every pack's ID, immutable `s3_prefix`, per-allocation `max_objects`
/// cap, exact upload binding `(sandbox_id, generation, op_id)`, and random 32-byte AES-256-GCM key
/// (wrapped under MasterKeyring) in PostgreSQL BEFORE dispatching Stop/Snapshot RPC to the node!
pub async fn allocate_pack_tx(
    tx: &mut Transaction<'_, Postgres>,
    master_keys: &MasterKeyring,
    pack_id: Uuid,
    node_id: &str,
    disk_gib: i32,
    upload_binding: Option<(Uuid, i64, Uuid)>,
) -> Result<AllocatedPack> {
    let s3_prefix = format!("packs/{node_id}/{pack_id}");
    let total_granules = (disk_gib.max(1) as u32).saturating_mul(1024);
    let chunks_per_object = DEFAULT_CHUNKS_PER_OBJECT;
    let max_objects = total_granules.div_ceil(chunks_per_object).max(1);
    let mut raw_key = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(raw_key.as_mut());
    let (kek_ver, key_wrapped) =
        master_keys.wrap("packs", &pack_id.to_string(), raw_key.as_slice())?;
    let (up_sid, up_gen, up_op) = match upload_binding {
        Some((s, g, o)) => (Some(s), Some(g), Some(o)),
        None => (None, None, None),
    };
    let res = sqlx::query(
        "INSERT INTO packs(
             id, s3_prefix, chunk_count, object_count, max_objects, chunks_per_object,
             upload_sandbox_id, upload_generation, upload_op_id,
             packed_bytes, kek_version, key_wrapped, unreferenced_at, gc_state, committed_at
         )
         VALUES ($1, $2, 0, 0, $3, $9, $4, $5, $6, 0, $7, $8, now(), 'live', NULL)
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(pack_id)
    .bind(&s3_prefix)
    .bind(max_objects as i32)
    .bind(up_sid)
    .bind(up_gen)
    .bind(up_op)
    .bind(kek_ver)
    .bind(&key_wrapped)
    .bind(chunks_per_object as i32)
    .execute(&mut **tx)
    .await?;
    if res.rows_affected() == 0 {
        bail!("pack {pack_id} already exists; refusing conflicting allocation");
    }
    Ok(AllocatedPack {
        pack_id,
        s3_prefix,
        max_objects,
        chunks_per_object,
        key_hex: Zeroizing::new(hex::encode(raw_key.as_slice())),
    })
}

/// The base image `version` as it is registered.
pub async fn base_ref_tx(tx: &mut Transaction<'_, Postgres>, version: &str) -> Result<BaseRef> {
    let sha256: String = sqlx::query_scalar("SELECT sha256 FROM bases WHERE version = $1")
        .bind(version)
        .fetch_one(&mut **tx)
        .await
        .with_context(|| format!("base image {version}"))?;
    BaseRef::new(version, &sha256)
}

/// The 1 MiB slots of a Sandbox disk of `disk_gib`.
pub fn disk_slots(disk_gib: i32) -> usize {
    disk_gib.max(0) as usize * 1024
}

/// The last checks of a save inside the transaction that commits it: its manifest is of this
/// Sandbox's base image and fits its disk, and the pack it adds is one it refers to. Everything
/// else was checked against object storage before ([`ControlState::verify_upload`]).
fn check_commit(
    upload: &VerifiedUpload,
    base: &BaseRef,
    max_disk_bytes: Option<u64>,
    committed_pack: Option<(Uuid, &str, &UploadedPackStats)>,
) -> Result<()> {
    let manifest = &upload.manifest;
    if manifest.base != *base {
        bail!("manifest base image '{}' != expected '{}'", manifest.base.version, base.version);
    }
    if let Some(max_bytes) = max_disk_bytes.filter(|max| manifest.disk_bytes() > *max) {
        bail!("manifest disk_bytes ({}) exceeds sandbox allocated disk_bytes ({max_bytes})", manifest.disk_bytes());
    }
    if let Some((pack_id, _, stats)) = committed_pack {
        if stats.chunk_count == 0 || u64::from(stats.chunk_count) > manifest.disk_bytes() / GRANULE_BYTES {
            bail!("uploaded pack {pack_id} reported chunk_count {}", stats.chunk_count);
        }
        if !manifest.pack_ids().any(|id| id == pack_id) {
            bail!("uploaded pack {pack_id} is not referred to by its manifest");
        }
    }
    Ok(())
}

/// Locks a set of packs in strictly ascending `id` order (`FOR UPDATE`) to prevent deadlocks and
/// serialize all `pack_references` mutations against concurrent releases and GC claims!
/// Returns `(id, gc_state, is_deleted, is_committed, chunk_count)`.
pub async fn lock_packs_ordered_tx(
    tx: &mut Transaction<'_, Postgres>,
    pack_ids: &[Uuid],
) -> Result<Vec<(Uuid, String, bool, bool, i32)>> {
    if pack_ids.is_empty() {
        return Ok(Vec::new());
    }
    let sorted: Vec<Uuid> = pack_ids.iter().copied().collect::<BTreeSet<_>>().into_iter().collect();
    let rows: Vec<(Uuid, String, bool, bool, i32)> = sqlx::query_as(
        "SELECT id, gc_state, (deleted_at IS NOT NULL), (committed_at IS NOT NULL), chunk_count
         FROM packs
         WHERE id = ANY($1)
         ORDER BY id ASC
         FOR UPDATE",
    )
    .bind(&sorted)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows)
}

/// Pins a set of live packs under `(owner_kind, owner_id)` after locking them in ascending order
/// and verifying NONE have been claimed/deleted by GC.
pub async fn pin_packs_tx(
    tx: &mut Transaction<'_, Postgres>,
    owner_kind: &str,
    owner_id: Uuid,
    pack_ids: &[Uuid],
) -> Result<()> {
    if pack_ids.is_empty() {
        return Ok(());
    }
    let sorted: Vec<Uuid> = pack_ids.iter().copied().collect::<BTreeSet<_>>().into_iter().collect();
    let locked = lock_packs_ordered_tx(tx, &sorted).await?;
    if locked.len() != sorted.len() {
        bail!("cannot pin missing pack(s)");
    }
    for (pid, gc_state, is_deleted, _, _) in &locked {
        if gc_state != "live" || *is_deleted {
            bail!("cannot reference pack {pid}: gc_state={gc_state}");
        }
    }
    add_references_tx(tx, owner_kind, owner_id, &sorted).await?;
    referenced_again_tx(tx, &sorted).await?;
    Ok(())
}

async fn add_references_tx(
    tx: &mut Transaction<'_, Postgres>,
    owner_kind: &str,
    owner_id: Uuid,
    pack_ids: &[Uuid],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO pack_references(pack_id, owner_kind, owner_id)
         SELECT pack_id, $2, $3 FROM unnest($1::uuid[]) AS pack_id
         ON CONFLICT DO NOTHING",
    )
    .bind(pack_ids)
    .bind(owner_kind)
    .bind(owner_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Packs that just got a reference are not unreferenced any more: clears when their last
/// reference was dropped, and when GC saw that.
async fn referenced_again_tx(tx: &mut Transaction<'_, Postgres>, pack_ids: &[Uuid]) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE packs SET unreferenced_at = NULL, unreferenced_seen_at = NULL
         WHERE id = ANY($1) AND unreferenced_at IS NOT NULL",
    )
    .bind(pack_ids)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Removes all `pack_references` for `(owner_kind, owner_id)` under ordered pack row locks and
/// atomically stamps `packs.unreferenced_at` on every pack that just reached zero remaining references.
pub async fn release_owner_refs_tx(
    tx: &mut Transaction<'_, Postgres>,
    owner_kind: &str,
    owner_id: Uuid,
) -> Result<Vec<Uuid>> {
    let cur_packs: Vec<(Uuid,)> = sqlx::query_as(
        "SELECT pack_id FROM pack_references WHERE owner_kind = $1 AND owner_id = $2 ORDER BY pack_id ASC",
    )
    .bind(owner_kind)
    .bind(owner_id)
    .fetch_all(&mut **tx)
    .await?;
    let pack_ids: Vec<Uuid> = cur_packs.into_iter().map(|(p,)| p).collect();
    if pack_ids.is_empty() {
        return Ok(Vec::new());
    }

    // Lock affected packs in ascending order BEFORE deleting references so two concurrent final
    // releases serialize cleanly and NEVER both skip setting `unreferenced_at`!
    let _ = lock_packs_ordered_tx(tx, &pack_ids).await?;

    sqlx::query("DELETE FROM pack_references WHERE owner_kind = $1 AND owner_id = $2")
        .bind(owner_kind)
        .bind(owner_id)
        .execute(&mut **tx)
        .await?;

    sqlx::query(
        "UPDATE packs p
         SET unreferenced_at = COALESCE(p.unreferenced_at, now())
         WHERE p.id = ANY($1)
           AND NOT EXISTS (SELECT 1 FROM pack_references pr WHERE pr.pack_id = p.id)",
    )
    .bind(&pack_ids)
    .execute(&mut **tx)
    .await?;

    Ok(pack_ids)
}

/// Finalizes a Control-allocated pack + Control-verified S3
/// manifest + validates allowed inherited
/// packs + inserts `restore_points` (NO JSONB manifest in Postgres — Decision 3!) + swaps owner's
/// `pack_references` inside the CALLER'S transaction under ordered pack locks.
#[allow(clippy::too_many_arguments)]
pub async fn record_restore_point_tx(
    tx: &mut Transaction<'_, Postgres>,
    rp_id: Uuid,
    owner_kind: &str,
    owner_id: Uuid,
    sandbox_id: Uuid,
    generation: i64,
    expected_base: &BaseRef,
    max_disk_bytes: Option<u64>,
    captured_at: chrono::DateTime<chrono::Utc>,
    upload: &VerifiedUpload,
    manifest_alloc: &AllocatedManifest,
    committed_pack: Option<(Uuid, &str, &UploadedPackStats)>,
    allowed_prev_packs: Option<&BTreeSet<Uuid>>,
) -> Result<Uuid> {
    check_commit(upload, expected_base, max_disk_bytes, committed_pack)?;
    let manifest = &upload.manifest;

    let old_packs: Vec<Uuid> = sqlx::query_scalar(
        "SELECT pack_id FROM pack_references WHERE owner_kind = $1 AND owner_id = $2",
    )
    .bind(owner_kind)
    .bind(owner_id)
    .fetch_all(&mut **tx)
    .await?;

    let referenced_packs: BTreeSet<Uuid> = manifest.pack_ids().collect();
    let target_pid_opt = committed_pack.map(|(pid, _, _)| pid);

    // Decision 2 & 3 / Cross-tenant pack injection guard: a node's manifest may ONLY reference the
    // Control-allocated target pack (if stats were committed) plus packs from the previous manifest!
    if let Some(allowed) = allowed_prev_packs {
        for &pid in &referenced_packs {
            if Some(pid) != target_pid_opt && !allowed.contains(&pid) {
                bail!(
                    "manifest references unauthorized pack {pid} not in previous restore point or target pack"
                );
            }
        }
    }

    // Lock ALL involved packs (target pack + inherited packs + old owner packs) in ONE single
    // strictly ascending `id` pass BEFORE any `UPDATE packs` or `DELETE FROM pack_references`
    // so concurrent Snapshot/Delete/Clone/GC can NEVER deadlock!
    let mut all_packs: BTreeSet<Uuid> = referenced_packs.clone();
    for &p in &old_packs {
        all_packs.insert(p);
    }
    let all_vec: Vec<Uuid> = all_packs.into_iter().collect();
    let locked = lock_packs_ordered_tx(tx, &all_vec).await?;

    if let Some((pack_id, expected_prefix, stats)) = committed_pack {
        // Finalize ONLY the exact Control-allocated pending row (`committed_at IS NULL AND retired_at IS NULL`)!
        // `s3_prefix`, `kek_version`, and `key_wrapped` are strictly immutable!
        let chunk_i32 = i32::try_from(stats.chunk_count).context("chunk_count exceeds i32")?;
        let obj_i32 = i32::try_from(stats.object_count).context("object_count exceeds i32")?;
        let bytes_i64 = i64::try_from(stats.packed_bytes).context("packed_bytes exceeds i64")?;
        let res = sqlx::query(
            "UPDATE packs
             SET chunk_count = $3,
                 object_count = $4,
                 packed_bytes = $5,
                 unreferenced_at = NULL,
                 committed_at = now()
             WHERE id = $1
               AND s3_prefix = $2
               AND gc_state = 'live'
               AND deleted_at IS NULL
               AND committed_at IS NULL
               AND retired_at IS NULL",
        )
        .bind(pack_id)
        .bind(expected_prefix)
        .bind(chunk_i32)
        .bind(obj_i32)
        .bind(bytes_i64)
        .execute(&mut **tx)
        .await?;
        if res.rows_affected() == 0 {
            bail!(
                "refusing conflicting, unknown, retired, or already-committed pack {pack_id} (prefix {expected_prefix})"
            );
        }
    }

    // Reject if ANY referenced pack is missing, uncommitted, `deleting` or `deleted`!
    let locked: BTreeMap<Uuid, _> = locked.into_iter().map(|row| (row.0, row)).collect();
    for &pid in referenced_packs.iter().filter(|pid| Some(**pid) != target_pid_opt) {
        let Some((_, gc_state, is_deleted, is_committed, chunk_count)) = locked.get(&pid) else {
            bail!("cannot commit restore point: referenced pack {pid} does not exist");
        };
        if gc_state != "live" || *is_deleted || !*is_committed || *chunk_count <= 0 {
            bail!(
                "cannot commit restore point: referenced pack {pid} invalid (gc_state={gc_state}, committed={is_committed}, chunks={chunk_count})"
            );
        }
    }

    // Mark Control's allocated manifest committed (idempotent if already committed for the same rp_id, e.g. snapshot->sandbox advance).
    let m_upd = sqlx::query(
        "UPDATE allocated_manifests
         SET committed_at = COALESCE(committed_at, now()),
             abandoned_at = NULL
         WHERE id = $1 AND s3_key = $2 AND gc_state = 'live' AND deleted_at IS NULL AND retired_at IS NULL",
    )
    .bind(rp_id)
    .bind(&manifest_alloc.s3_key)
    .execute(&mut **tx)
    .await?;
    if m_upd.rows_affected() == 0 {
        bail!(
            "refusing unknown, retired, or GC-deleted manifest allocation {rp_id} (key {})",
            manifest_alloc.s3_key
        );
    }

    let ref_vec: Vec<Uuid> = referenced_packs.iter().copied().collect();
    let manifest_size_i64 =
        i64::try_from(upload.manifest_stats.size_bytes).context("manifest_size_bytes exceeds i64")?;
    sqlx::query(
        "INSERT INTO restore_points(
             id, sandbox_id, base_version, disk_bytes, generation,
             manifest_s3_key, manifest_sha256, manifest_size_bytes,
             manifest_kek_version, manifest_key_wrapped, referenced_pack_ids, captured_at
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(rp_id)
    .bind(sandbox_id)
    .bind(&manifest.base.version)
    .bind(manifest.disk_bytes() as i64)
    .bind(generation)
    .bind(&manifest_alloc.s3_key)
    .bind(&upload.manifest_stats.sha256_hex)
    .bind(manifest_size_i64)
    .bind(manifest_alloc.kek_version)
    .bind(&manifest_alloc.key_wrapped)
    .bind(&ref_vec)
    .bind(captured_at)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "DELETE FROM pack_references
         WHERE owner_kind = $1 AND owner_id = $2 AND NOT (pack_id = ANY($3))",
    )
    .bind(owner_kind)
    .bind(owner_id)
    .bind(&ref_vec)
    .execute(&mut **tx)
    .await?;
    add_references_tx(tx, owner_kind, owner_id, &ref_vec).await?;
    referenced_again_tx(tx, &ref_vec).await?;

    let dropped_vec: Vec<Uuid> = old_packs
        .into_iter()
        .filter(|p| !referenced_packs.contains(p))
        .collect();
    if !dropped_vec.is_empty() {
        sqlx::query(
            "UPDATE packs p
             SET unreferenced_at = COALESCE(p.unreferenced_at, now())
             WHERE p.id = ANY($1)
               AND NOT EXISTS (SELECT 1 FROM pack_references pr WHERE pr.pack_id = p.id)",
        )
        .bind(&dropped_vec)
        .execute(&mut **tx)
        .await?;
    }

    Ok(rp_id)
}

/// The schema this binary serves.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

/// Brings the database's schema up to this release. A database that a newer release has
/// migrated is refused: this release does not know that schema.
pub async fn migrate(db: &PgPool) -> Result<()> {
    match MIGRATOR.run(db).await {
        Err(sqlx::migrate::MigrateError::VersionMissing(version)) => bail!("{}", migrated_by_a_newer_release(version)),
        // A migration that began and did not finish: a newer release's, or one of this release's.
        Err(sqlx::migrate::MigrateError::Dirty(version)) if MIGRATOR.iter().all(|m| m.version != version) => {
            bail!("{}", migrated_by_a_newer_release(version))
        }
        Err(sqlx::migrate::MigrateError::Dirty(version)) => bail!("{}", migration_did_not_finish(version)),
        Err(sqlx::migrate::MigrateError::VersionMismatch(version)) => bail!("{}", migration_of_another_build(version)),
        done => Ok(done?),
    }
}

/// Why a database whose migration `version` was applied from another build than this release's
/// (the same number, other contents) is refused.
pub fn migration_of_another_build(version: i64) -> String {
    format!(
        "migration {version} of the database is not this release's: another build applied it; install that build"
    )
}

/// Why a database whose migration `version` of this release began and did not finish is refused.
pub fn migration_did_not_finish(version: i64) -> String {
    format!(
        "migration {version} began and did not finish: no release serves the database until that migration is \
         repaired in it (its row in _sqlx_migrations says it failed)"
    )
}

/// Why this release refuses a database that holds `version`, a migration it does not have; the
/// words `ortam-control check` and every start say, and setup.sh stops on.
pub fn migrated_by_a_newer_release(version: i64) -> String {
    format!(
        "the database was migrated by a newer release (migration {version}); install that release or newer \
         (upgrades go forward: docs/operations/upgrade.md)"
    )
}

/// Loads what serving needs from a bootstrapped database: the Cluster SSH Host CA key (created
/// by `ortam-control bootstrap`) and its public key.
pub async fn open_db(db: &PgPool, master_keys: &MasterKeyring) -> Result<(PrivateKey, String)> {
    crate::auth::ensure_bootstrapped(db).await?;

    let (kek_ver, priv_wrapped, ca_pub): (i32, Vec<u8>, String) = sqlx::query_as(
        "SELECT kek_version, private_key_wrapped, public_key_openssh FROM cluster_host_ca WHERE id = 1",
    )
    .fetch_one(db)
    .await
    .context("load the Cluster SSH Host CA")?;
    let priv_plain = master_keys
        .unwrap("cluster_host_ca", "1", kek_ver, &priv_wrapped)
        .context("unwrap cluster_host_ca private key")?;
    let priv_str = std::str::from_utf8(priv_plain.as_slice())
        .context("cluster_host_ca unwrapped private key is not UTF-8")?;
    Ok((PrivateKey::from_openssh(priv_str)?, ca_pub))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sandbox_is_never_stopped_for_being_idle_unless_the_operator_or_the_sandbox_says_so() {
        let args = |extra: &[&str]| {
            Args::try_parse_from(["ortam-control", "--database-url-file", "database.url"].iter().chain(extra))
                .map(|args| args.idle_stop_default_secs)
                .map_err(|e| e.to_string())
        };
        assert_eq!(args(&[]), Ok(0));
        assert_eq!(args(&["--idle-stop-default-secs", "600"]), Ok(600));
        assert!(args(&["--idle-stop-default-secs", "30"]).is_err());
    }

    /// A node keeps its disks in a volume group of its own (ADR 0025); there is no thin pool.
    #[test]
    fn the_help_names_no_thin_pool() {
        use clap::CommandFactory as _;
        let help = Args::command().render_long_help().to_string();
        assert!(help.contains("--disk-free-target-pct"), "{help}");
        assert!(!help.to_lowercase().contains("thin pool"), "{help}");
    }

    #[test]
    fn the_secret_files_default_to_where_setup_puts_them() {
        let defaults = Args::try_parse_from(["ortam-control"]).unwrap();
        assert_eq!(
            [defaults.database_url_file, defaults.master_key_file, defaults.s3_credentials_file],
            ["/etc/ortam/control/database.url", "/etc/ortam/control/master.key", "/etc/ortam/control/s3.credentials"].map(PathBuf::from)
        );
    }

    #[test]
    fn an_unknown_size_is_refused_and_the_known_ones_are_named() {
        assert_eq!(resolve_size("medium").unwrap().ram_mib, 4096);
        let (status, body) = resolve_size("huge").unwrap_err();
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body.0["error"], "unknown size 'huge'; expected one of: small, medium, large");
    }

    /// The document names the sizes there are, and in their order.
    #[test]
    fn the_documented_sizes_are_the_ones_there_are() {
        use utoipa::PartialSchema as _;
        let schema = serde_json::to_value(crate::sandboxes::Size::schema()).unwrap();
        assert_eq!(schema["enum"], serde_json::json!(sizing::SIZES.map(|size| size.name)));
        let create = serde_json::to_value(<crate::sandboxes::CreateSandboxReq as utoipa::PartialSchema>::schema()).unwrap();
        assert_eq!(create["properties"]["size"]["default"], sizing::DEFAULT_SIZE.name);
        let described = schema["description"].as_str().unwrap();
        for size in sizing::SIZES {
            let says = format!("`{}` {}{} vCPUs and {} GiB", size.name, if size.name == "small" { "is " } else { "" }, size.vcpus, size.ram_mib / 1024);
            assert!(described.replace(" of memory", "").contains(&says), "{says:?} is not in {described:?}");
        }
    }

    #[test]
    fn the_operators_disk_limits_stay_within_the_codes() {
        use sizing::{DEFAULT_DISK_GIB, LARGEST_DISK_GIB, LARGEST_DISK_GIB_ALLOWED, SMALLEST_DISK_GIB};
        assert!(DiskLimits::new(DEFAULT_DISK_GIB, LARGEST_DISK_GIB).is_ok());
        assert!(DiskLimits::new(SMALLEST_DISK_GIB, SMALLEST_DISK_GIB).is_ok());
        assert!(DiskLimits::new(LARGEST_DISK_GIB_ALLOWED, LARGEST_DISK_GIB_ALLOWED).is_ok());
        let refused = |default, max| DiskLimits::new(default, max).unwrap_err().to_string();
        for (default, max) in [(DEFAULT_DISK_GIB, LARGEST_DISK_GIB_ALLOWED + 1), (SMALLEST_DISK_GIB, SMALLEST_DISK_GIB - 1), (1, 0), (1, -1)] {
            assert_eq!(refused(default, max), format!("--max-disk-gib must be from 10 to {LARGEST_DISK_GIB_ALLOWED}"));
        }
        for (default, max) in [(SMALLEST_DISK_GIB - 1, 50), (51, 50), (0, 50), (-1, 50)] {
            assert_eq!(refused(default, max), "--default-disk-gib must be from 10 to --max-disk-gib (50)");
        }
        // The default fits under a lowered maximum only if it is lowered too.
        assert!(DiskLimits::new(DEFAULT_DISK_GIB, 15).is_err());
    }

    const GIB: i64 = 1 << 30;

    /// Every size that can be asked for, against the rules as ADR 0027 words them.
    #[test]
    fn a_new_disk_is_what_was_asked_for_within_the_limits_the_base_and_the_snapshot() {
        let limits = DiskLimits { default_gib: 20, max_gib: 50 };
        for base in [1, 4 * GIB, 12 * GIB, 12 * GIB + 1, 25 * GIB] {
            let base_gib = (base + GIB - 1) / GIB;
            for snapshot in [None, Some(5 * GIB), Some(20 * GIB), Some(20 * GIB + (1 << 20)), Some(50 * GIB), Some(80 * GIB)] {
                let of_snapshot = snapshot.map(|bytes| (bytes + GIB - 1) / GIB);
                for asked in [i32::MIN, -1, 0, 1, 4, 5, 9, 10, 11, 12, 13, 20, 21, 25, 49, 50, 51, 79, 80, 81, 1024, i32::MAX].map(Some).into_iter().chain([None]) {
                    let gib = i64::from(asked.unwrap_or(of_snapshot.map_or(20, |gib| gib as i32)));
                    let as_the_snapshot = of_snapshot == Some(gib);
                    let expected = if gib >= 10 && of_snapshot.is_some_and(|of_snapshot| gib < of_snapshot) {
                        Err(409)
                    } else if !as_the_snapshot && !(10..=50).contains(&gib) {
                        Err(400)
                    } else if gib < base_gib {
                        Err(400)
                    } else {
                        Ok(gib as i32)
                    };
                    let got = limits.for_new(asked, base, snapshot).map_err(|(status, _)| status.as_u16());
                    assert_eq!(got, expected, "asked {asked:?}, base {base}, Snapshot {snapshot:?}");
                }
            }
        }
    }

    #[test]
    fn a_disk_only_grows_and_an_equal_size_is_no_change_whatever_the_limits() {
        let limits = DiskLimits { default_gib: 20, max_gib: 50 };
        for now in [5, 10, 20, 50, 80, 1024] {
            for asked in [i32::MIN, -1, 0, 1, 4, 5, 9, 10, 20, 49, 50, 51, 79, 80, 81, 1023, 1024, 1025, i32::MAX] {
                let expected = match asked {
                    _ if asked == now => Ok(false),
                    1.. if asked < now => Err(409),
                    10..=50 => Ok(true),
                    _ => Err(400),
                };
                assert_eq!(limits.grows(now, asked).map_err(|(status, _)| status.as_u16()), expected, "{now} to {asked}");
            }
        }
        assert!(limits.grows(20, 10).unwrap_err().1.0["error"].as_str().unwrap().starts_with("disk_cannot_shrink: the disk has 20 GiB"));
        assert_eq!(limits.grows(20, 51).unwrap_err().1.0["error"], "disk_gib must be from 10 to 50");
    }

    #[test]
    fn whole_gib_and_bytes() {
        for (bytes, gib) in [(i64::MIN, 0), (-1, 0), (0, 0), (1, 1), (GIB - 1, 1), (GIB, 1), (GIB + 1, 2), (1024 * GIB, 1024), (i64::MAX, i32::MAX)] {
            assert_eq!(gib_for(bytes), gib, "{bytes}");
        }
        for (gib, bytes) in [(-1, 0), (0, 0), (1, 1 << 30), (1024, 1 << 40)] {
            assert_eq!(gib_bytes(gib), bytes);
        }
        assert_eq!(disk_slots(sizing::MOST_DISK_GIB), ortam_storage::MAX_SLOTS);
    }

    #[test]
    fn only_a_refusal_or_no_call_at_all_is_certainly_not_done() {
        let answered = |code: u16| RpcError::HttpStatus {
            status: StatusCode::from_u16(code).unwrap(),
            body: String::new(),
        };
        assert!(answered(409).not_executed());
        assert!(answered(422).not_executed());
        assert!(RpcError::NotSent("revoked".into()).not_executed());
        assert!(RpcError::NotConnected(anyhow::anyhow!("connection refused")).not_executed());
        assert!(!answered(500).not_executed());
        assert!(!answered(502).not_executed());
        assert!(!RpcError::Transport(anyhow::anyhow!("connection reset")).not_executed());
    }

    #[test]
    fn the_database_password_comes_from_the_url_or_there_is_none() {
        // What the driver will send, as its `Debug` shows it.
        let password = |url| {
            let options = format!("{:?}", database_options(url).unwrap());
            let (_, rest) = options.split_once("password: ").unwrap();
            rest.split_once(',').unwrap().0.to_owned()
        };
        assert_eq!(password("postgres://ortam:s3cret@db.example:5432/ortam"), r#"Some("s3cret")"#);
        assert_eq!(password("postgres://ortam@db.example/ortam?password=s3cret"), r#"Some("s3cret")"#);
        assert_eq!(password("postgres://ortam@db.example/ortam?%70assword=s3cret"), r#"Some("s3cret")"#);
        // No password in the URL: an empty one, whatever a `.pgpass` file holds.
        for url in [
            "postgres://ortam@db.example/ortam",
            "postgres:///ortam?host=/run/postgresql",
            "postgres://db.example/a:b@c",
            "postgres://ortam@db.example/ortam#?password=ignored",
            "postgres://ortam:@db.example/ortam",
        ] {
            assert_eq!(password(url), r#"Some("")"#, "{url}");
        }
        let error = database_options("s3cret is not a URL").unwrap_err().to_string();
        assert!(!error.contains("s3cret"), "{error}");
    }

    #[test]
    fn storage_credentials_are_two_named_lines() {
        let parsed = |text| parse_s3_credentials(text).map_err(|e| e.to_string());
        let both = Ok(("AK".to_owned(), "s=cr/et+".to_owned()));
        assert_eq!(parsed("access_key=AK\nsecret_key=s=cr/et+\n"), both);
        assert_eq!(parsed("secret_key=s=cr/et+ \r\n\n  access_key=AK"), both);
        for bad in [
            "",
            "access_key=AK\n",
            "access_key=AK\nsecret_key=\n",
            "access_key=AK\naccess_key=AK\nsecret_key=s\n",
            "access_key=AK\nsecret_key=s\nregion=x\n",
            "AK\ns\n",
            "access_key = AK\nsecret_key = s\n",
        ] {
            let error = parsed(bad).expect_err(bad);
            assert!(!error.contains("AK"), "the error repeats the file: {error}");
        }
    }

    #[test]
    fn master_keyring_wraps_unwraps_and_rejects_wrong_key_or_aad() {
        let kr1 = MasterKeyring::from_single(1, [0x11u8; 32]).unwrap();
        let kr2 = MasterKeyring::from_single(1, [0x22u8; 32]).unwrap();
        let secret = b"0123456789abcdef0123456789abcdef";
        let (ver, wrapped) = kr1.wrap("packs", "pack-1", secret).unwrap();
        assert_eq!(ver, 1);
        assert_eq!(wrapped.len(), 12 + secret.len() + ortam_seal::TAG_BYTES);
        assert_ne!(&wrapped[12..12 + secret.len()], secret);
        assert_eq!(
            kr1.unwrap("packs", "pack-1", ver, &wrapped).unwrap().as_slice(),
            secret
        );
        // Wrong Master Key, wrong row_id, wrong table, wrong kek_version, or flipped byte all fail!
        assert!(kr2.unwrap("packs", "pack-1", ver, &wrapped).is_err());
        assert!(kr1.unwrap("packs", "pack-2", ver, &wrapped).is_err());
        assert!(kr1.unwrap("cluster_host_ca", "pack-1", ver, &wrapped).is_err());
        assert!(kr1.unwrap("packs", "pack-1", 2, &wrapped).is_err());
        let mut tampered = wrapped.clone();
        tampered[20] ^= 0x01;
        assert!(kr1.unwrap("packs", "pack-1", ver, &tampered).is_err());
        // Reject invalid hex lengths and version <= 0
        assert!(MasterKeyring::from_single(0, [0x11u8; 32]).is_err());

        // Decision 3: from_file enforces regular file, owner == geteuid(), mode <= 0400,
        // exact 64-hex-char (+ optional '\n') format, and rejects symlinks / 0600 / 32B raw files!
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("master.key");
        write_dev_master_key_file(&good, &[0xABu8; 32]).unwrap();
        let loaded = MasterKeyring::from_file(1, &good).unwrap();
        let (v, w) = loaded.wrap("packs", "p", b"hello").unwrap();
        assert_eq!(loaded.unwrap("packs", "p", v, &w).unwrap().as_slice(), b"hello");

        // Reject 0600 (too permissive!)
        let loose = dir.path().join("loose.key");
        std::fs::write(&loose, format!("{}\n", hex::encode([0xABu8; 32]))).unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(MasterKeyring::from_file(1, &loose).is_err());

        // Reject 32-byte raw file (ambiguous format!)
        let raw32 = dir.path().join("raw32.key");
        std::fs::write(&raw32, [0xABu8; 32]).unwrap();
        std::fs::set_permissions(&raw32, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(MasterKeyring::from_file(1, &raw32).is_err());

        // Reject symlink (O_NOFOLLOW!)
        let link = dir.path().join("link.key");
        std::os::unix::fs::symlink(&good, &link).unwrap();
        assert!(MasterKeyring::from_file(1, &link).is_err());
    }
}
