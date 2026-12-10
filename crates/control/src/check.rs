//! `ortam-control check`: what `ortam-doctor` asks of Control on the machine it runs on. Each
//! check goes through the code the service itself uses, with the service's own settings, so a
//! pass means the service can do the same thing now.

use crate::bucket::{BucketLevel, BucketLimits};
use crate::durable::{OffServer, WalArchive, ensure_can_switch_wal};
use crate::snapshots_gc::{BACKUP_LATE_AFTER_SECS, OLDEST_BACKUP_ALERT_SECS};
use crate::state::MasterKeyring;
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use ortam_storage::BlobStore;
use rand::RngCore as _;
use serde::Serialize;
use sqlx::PgPool;
use std::sync::Arc;

/// Where the storage probe writes. Node ids cannot contain a `.`, so no node's packs are ever
/// under it, and garbage collection lists only the prefixes of packs it knows.
pub const PROBE_PREFIX: &str = "packs/.doctor/";

/// One line of the report: what was checked, whether it passed, what was found, and what to do
/// when it did not pass. A warning did not pass and keeps nothing from working: something for
/// the operator to do before it does.
#[derive(Serialize, Debug)]
pub struct Check {
    pub name: &'static str,
    pub ok: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub warning: bool,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<&'static str>,
}

/// Whether a line failed: `ortam-control check` exits 1 then. A warning alone is not a failure.
pub fn any_failed(checks: &[Check]) -> bool {
    checks.iter().any(|c| !c.ok && !c.warning)
}

fn outcome(name: &'static str, result: Result<String>, fix: &'static str) -> Check {
    graded(name, result.map(Graded::Fine), fix)
}

/// What a check that can warn found.
enum Graded {
    Fine(String),
    Warning(String),
}

fn graded(name: &'static str, result: Result<Graded>, fix: &'static str) -> Check {
    match result {
        Ok(Graded::Fine(detail)) => Check { name, ok: true, warning: false, detail, fix: None },
        Ok(Graded::Warning(detail)) => Check { name, ok: false, warning: true, detail, fix: Some(fix) },
        Err(e) => Check { name, ok: false, warning: false, detail: format!("{e:#}"), fix: Some(fix) },
    }
}

/// Runs every check. A setting that could not be read fails its own check and no other.
pub async fn run(
    db: &PgPool,
    master_keys: Result<MasterKeyring>,
    store: Result<Arc<dyn BlobStore>>,
    backup_max_age_secs: i64,
    bucket_limits: BucketLimits,
) -> Vec<Check> {
    let store = store.map_err(|e| format!("{e:#}"));
    vec![
        outcome(
            "database",
            database(db).await,
            "do what the detail says; a database with no schema or no cluster: run setup.sh control again",
        ),
        outcome(
            "restore",
            restore(db).await,
            "the database was restored: stop ortam-control, run `ortam-control mark-restored --confirm-old-control-stopped`, then take a new full backup (docs/operations/disaster-recovery.md)",
        ),
        outcome(
            "master_key",
            master_key(db, master_keys).await,
            "put back the Master Key from your off-server copy: the file must be ortam-control's, mode 0400",
        ),
        {
            let probed = match &store {
                Ok(store) => probe(store.as_ref()).await,
                Err(e) => Err(anyhow::anyhow!("{e}")),
            };
            let fix = object_storage_fix(probed.as_ref().err().map(|e| format!("{e:#}")).as_deref());
            outcome("object_storage", probed, fix)
        },
        outcome(
            "wal_archive",
            wal_archive(db).await,
            "run `sudo -u postgres pgbackrest --stanza=ortam check` and read its error; see pg_stat_archiver",
        ),
        graded(
            "backup",
            backup(db, backup_max_age_secs).await,
            "run `sudo systemctl start ortam-backup@full.service` and read `journalctl -u ortam-backup@full.service`",
        ),
        graded(
            "oldest_backup",
            oldest_backup(db).await,
            "the daily full backup failed, and pgBackRest keeps older backups until seven new ones succeed: read `journalctl -u ortam-backup@full.service`; meanwhile garbage collection keeps unused objects as long (docs/operations/capacity.md)",
        ),
        graded(
            "bucket",
            bucket(db, bucket_limits).await,
            "make room or move to another bucket before it is full: docs/operations/capacity.md, When the bucket is full",
        ),
        outcome(
            "platform_artifacts",
            match &store {
                Ok(store) => platform_artifacts(db, store.as_ref()).await,
                Err(e) => Err(anyhow::anyhow!("the archives cannot be looked up: {e}")),
            },
            "build and register them: docs/operations/platform-artifacts.md",
        ),
    ]
}

/// Reachable, with every migration of this binary applied, and bootstrapped. Nothing is
/// migrated here: that is the service's to do when it starts.
/// What to do when the object store probe failed with `error`: the fix for a store this machine
/// does not trust, or for a trust store with nothing usable, by the errors' own words.
fn object_storage_fix(error: Option<&str>) -> &'static str {
    match error {
        Some(e) if e.contains(ortam_storage::s3::UNTRUSTED_CA) => {
            "add the object store's CA on Control and on every server: copy it as a .crt file to /usr/local/share/ca-certificates/, run sudo update-ca-certificates, then restart ortam-control (and ortam-node on each server)"
        }
        Some(e) if e.contains(ortam_pki::NO_USABLE_CA) => {
            "install ca-certificates (sudo apt-get install ca-certificates), or fix the files of /etc/ssl/certs, then restart ortam-control"
        }
        _ => "check the storage endpoint, region, bucket and credentials Control is given",
    }
}

async fn database(db: &PgPool) -> Result<String> {
    if !schema_is_current(db).await? {
        bail!("the schema is older than this release: start ortam-control to migrate it");
    }
    crate::auth::ensure_bootstrapped(db).await?;
    Ok("reachable, schema current, bootstrapped".into())
}

/// Whether this release's migrations are all applied (true) or only the first of them (false,
/// none when the database has no schema yet). Anything else is an error that says what to do: a
/// migration this release does not have (a newer release's), or one that began and did not
/// finish (counted whoever's it is).
async fn schema_is_current(db: &PgPool) -> Result<bool> {
    let table: bool = sqlx::query_scalar("SELECT to_regclass('public._sqlx_migrations') IS NOT NULL").fetch_one(db).await?;
    let begun: Vec<(i64, bool, Vec<u8>)> = if table {
        sqlx::query_as("SELECT version, success, checksum FROM _sqlx_migrations ORDER BY version").fetch_all(db).await?
    } else {
        Vec::new()
    };
    let known: Vec<i64> = crate::state::MIGRATOR.iter().map(|m| m.version).collect();
    if let Some((newer, ..)) = begun.iter().find(|(version, ..)| !known.contains(version)) {
        bail!("{}", crate::state::migrated_by_a_newer_release(*newer));
    }
    if let Some((unfinished, ..)) = begun.iter().find(|(_, success, _)| !success) {
        bail!("{}", crate::state::migration_did_not_finish(*unfinished));
    }
    // The same number with other contents: another build's migration, which a start refuses.
    if let Some((other, ..)) = begun.iter().find(|(version, _, checksum)| {
        crate::state::MIGRATOR.iter().any(|m| m.version == *version && *m.checksum != checksum[..])
    }) {
        bail!("{}", crate::state::migration_of_another_build(*other));
    }
    let applied: Vec<i64> = begun.iter().map(|(version, ..)| *version).collect();
    if !known.starts_with(&applied) {
        bail!("the schema has migrations {applied:?}, which are not the first of this release's {known:?}");
    }
    Ok(applied.len() == known.len())
}

/// `ortam-control check --schema`: whether this release can take the database, by reading it
/// alone (no object store, no WAL). One line: `current: ...`, `older: ...` or `restored: ...`;
/// an error that says what to do when it cannot.
pub async fn schema(db: &PgPool) -> Result<String> {
    let recovering: bool = sqlx::query_scalar("SELECT pg_is_in_recovery()").fetch_one(db).await?;
    if recovering {
        bail!("PostgreSQL is still recovering (a restore that has not finished): wait until it takes writes, then run this again");
    }
    let current = schema_is_current(db).await?;
    if crate::restore::restored_not_marked(db).await?.is_some() {
        return Ok("restored: the database was restored and is not marked restored: mark it restored first \
                   (docs/operations/disaster-recovery.md)"
            .into());
    }
    Ok(if current {
        "current: this release serves the database as it is".into()
    } else {
        "older: this release migrates the database when it starts".into()
    })
}

/// Control serves the database: it is not a restored one that is not marked restored yet,
/// which Control refuses to serve.
async fn restore(db: &PgPool) -> Result<String> {
    match crate::restore::restored_not_marked(db).await? {
        None => Ok("not restored since Control last served it, or marked restored".into()),
        Some((stored, current)) => bail!(
            "PostgreSQL's timeline changed from {stored} to {current}: this database was restored, and Control serves it once it is marked restored"
        ),
    }
}

/// The key opens what the database holds: a wrong key fails here, not at the first restore.
async fn master_key(db: &PgPool, master_keys: Result<MasterKeyring>) -> Result<String> {
    let keys = master_keys?;
    crate::cluster_ca::load_cluster_ca(db, &keys).await.context("this is not the Master Key the database was set up with")?;
    crate::state::open_db(db, &keys).await.context("this is not the Master Key the database was set up with")?;
    Ok("opens the cluster CA and the SSH host CA".into())
}

/// What saves, restores and garbage collection do with the store, on one object of its own: a
/// create-only write that a second write must not replace, a read, a listing and a delete.
async fn probe(store: &dyn BlobStore) -> Result<String> {
    let key = format!("{PROBE_PREFIX}{}", uuid::Uuid::new_v4());
    let written = probe_steps(store, &key).await;
    // However far the steps got, the object goes.
    let deleted = store.delete(&key).await.context("delete");
    written?;
    deleted?;
    if store.head(&key).await.context("look up after the delete")?.is_some() {
        bail!("{key} is still there after its delete");
    }
    Ok(format!("wrote, read, listed and deleted {key}"))
}

async fn probe_steps(store: &dyn BlobStore, key: &str) -> Result<()> {
    // Of two lengths, so the listing's size tells which one is stored.
    let (mut first, mut second) = ([0u8; 32], [0u8; 48]);
    rand::thread_rng().fill_bytes(&mut first);
    rand::thread_rng().fill_bytes(&mut second);
    store.put_create_only(key, Bytes::copy_from_slice(&first)).await.context("write")?;
    store.put_create_only(key, Bytes::copy_from_slice(&second)).await.context("write again")?;
    let read = store.get(key).await.context("read back")?;
    if read.as_ref() == second {
        bail!("a create-only write replaced the object: the store ignores If-None-Match");
    }
    if read.as_ref() != first {
        bail!("read back other bytes than were written");
    }
    let listed = store.list_prefix(PROBE_PREFIX).await.context("list")?;
    let Some(object) = listed.iter().find(|listed| listed.key == key) else {
        bail!("the listing of {PROBE_PREFIX} does not show the object");
    };
    // Saves are checked by the listed size (and ETag, which may be other than an MD5).
    if object.size_bytes != first.len() as u64 {
        bail!("the listing gives {key} {} bytes, it holds {}", object.size_bytes, first.len());
    }
    Ok(())
}

/// Writes to the WAL, ends the segment and waits until it is archived, as a revocation does.
/// Without the write an idle database would have no new segment to end, and the check would
/// pass on segments archived before the archive broke.
async fn wal_archive(db: &PgPool) -> Result<String> {
    ensure_can_switch_wal(db).await?;
    // A transaction with an id writes its commit record, and changes no data.
    sqlx::query("SELECT pg_current_xact_id()").execute(db).await?;
    match WalArchive::default().wait_archived(db).await {
        OffServer::Archived => Ok("a new WAL segment was archived".into()),
        OffServer::NoArchive => bail!("WAL archiving is off (archive_mode): a restore would lose everything since the last backup"),
        OffServer::NotYet => bail!("a new WAL segment was not archived within {} s", crate::durable::ARCHIVE_WAIT.as_secs()),
    }
}

/// The backup job reported a backup recently enough for garbage collection to run (or this
/// fails), and as the daily schedule does (or this warns).
async fn backup(db: &PgPool, max_age_secs: i64) -> Result<Graded> {
    let horizon = crate::snapshots_gc::backup_horizon(db, max_age_secs, 0).await?;
    match (horizon.gc_paused_reason, horizon.last_backup_ok_at) {
        (None, Some(at)) if horizon.late() => Ok(Graded::Warning(format!(
            "the last backup was reported at {at}, more than {} hours ago: the daily one did not run or failed; garbage collection pauses {max_age_secs} s after the last report",
            BACKUP_LATE_AFTER_SECS / 3600
        ))),
        (None, Some(at)) => Ok(Graded::Fine(format!("last backup reported at {at}"))),
        (_, None) => bail!("no backup was ever reported"),
        (_, Some(at)) => bail!("the last backup was reported at {at}, more than {max_age_secs} s ago: garbage collection is paused"),
    }
}

/// The oldest backup kept is no older than the bucket is planned for.
async fn oldest_backup(db: &PgPool) -> Result<Graded> {
    let horizon = crate::snapshots_gc::backup_horizon(db, 0, 0).await?;
    Ok(match horizon.oldest_backup_started_at {
        None => Graded::Fine("no backup reported yet".into()),
        Some(at) if horizon.oldest_too_old() => Graded::Warning(format!(
            "the oldest backup kept was started at {at}, more than {} days ago",
            OLDEST_BACKUP_ALERT_SECS / (24 * 3600)
        )),
        Some(at) => Graded::Fine(format!("the oldest backup kept was started at {at}")),
    })
}

/// What Control stored in the bucket, against its limits: a warning from 80%, a failure from 90%.
async fn bucket(db: &PgPool, limits: BucketLimits) -> Result<Graded> {
    let stored = crate::bucket::stored(db).await?;
    let detail = crate::bucket::describe(&stored, limits);
    match crate::bucket::level(&stored, limits) {
        BucketLevel::Ok => Ok(Graded::Fine(detail)),
        BucketLevel::Warning => Ok(Graded::Warning(detail)),
        BucketLevel::Critical => bail!("{detail}"),
    }
}

/// A Sandbox is created from the default base image and boots the default kernel: without
/// both, creating one answers 409. A node that does not hold them yet downloads their
/// archives, so both archives must be in the bucket.
async fn platform_artifacts(db: &PgPool, store: &dyn BlobStore) -> Result<String> {
    let defaults: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT kind, version, object_key FROM bases WHERE is_default AND deleted_at IS NULL ORDER BY kind",
    )
    .fetch_all(db)
    .await?;
    let mut found = Vec::new();
    for (kind, noun) in [("base", "base image"), ("kernel", "kernel")] {
        let Some((_, version, key)) = defaults.iter().find(|(k, _, _)| k == kind) else {
            bail!("no default {noun} is registered");
        };
        if store.head(key).await.with_context(|| format!("look up {key}"))?.is_none() {
            bail!("the archive of the default {noun} {version} is not in the bucket ({key})");
        }
        found.push(format!("default {noun} {version}"));
    }
    Ok(found.join(", "))
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_warning_alone_fails_nothing() {
        use super::{Graded, any_failed, graded};
        let fine = graded("a", Ok(Graded::Fine("x".into())), "f");
        let warning = graded("b", Ok(Graded::Warning("x".into())), "f");
        let failed = graded("c", Err(anyhow::anyhow!("x")), "f");
        assert!(!warning.ok && warning.warning && warning.fix.is_some());
        assert!(!any_failed(&[fine, warning]));
        assert!(any_failed(&[failed]));
    }

    #[test]
    fn the_object_storage_fix_follows_the_error() {
        use super::object_storage_fix as fix;
        let untrusted = format!("S3 GET k: {}: invalid peer certificate: UnknownIssuer", ortam_storage::s3::UNTRUSTED_CA);
        assert!(fix(Some(&untrusted)).starts_with("add the object store's CA"));
        let empty = format!("{} (no such file); it is read from ...", ortam_pki::NO_USABLE_CA);
        assert!(fix(Some(&empty)).starts_with("install ca-certificates"));
        assert!(fix(Some("S3 GET k failed (403 Forbidden)")).starts_with("check the storage endpoint"));
    }
}
