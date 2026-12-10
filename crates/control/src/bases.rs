//! The two artifacts a Sandbox is made of besides its own files: the base image, the disk every
//! Sandbox starts as, and the kernel it boots, with that kernel's modules. Each registered
//! artifact is archived in object storage under a key that carries its SHA-256, so a node that
//! lost its copy, or a new node, downloads it and checks it.
//!
//! A Sandbox stays on the base it was created from. Its kernel is separate from its disk: the
//! Sandbox boots the kernel recorded for it, which `kernel move` changes for its next Start.
//! New Sandboxes get the default base and the default kernel.

use crate::state::{ApiErr, JsonBody, ControlState, api_err, lock_exclusive_cluster_tx};
use anyhow::{Context, Result, bail};
use axum::{Json, extract::State, http::StatusCode};
use ortam_proto::{BaseLinkReq, BaseLinkResp, HeldBase};
use ortam_storage::{BlobStore, base_object_key, base_version_matches, unpack_base_image};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::path::{Path, PathBuf};
use tracing::warn;

#[derive(clap::Subcommand, Clone)]
pub enum BaseCommand {
    /// Checks an image built by `images/build-base.sh` against its manifest, archives it in
    /// object storage and registers it. The first registered image becomes the default.
    /// Running it again for the same image changes nothing.
    Add { manifest: PathBuf, image: PathBuf },
    /// Makes a registered image the one new Sandboxes are created from. Existing Sandboxes
    /// and Snapshots stay on their own base.
    Default { version: String },
    /// Lists the registered images.
    List,
}

#[derive(clap::Subcommand, Clone)]
pub enum KernelCommand {
    /// Checks a kernel built by `images/build-kernel.sh` against its manifest, archives it in
    /// object storage and registers it. The first registered kernel becomes the default.
    /// Running it again for the same kernel changes nothing.
    Add { manifest: PathBuf, image: PathBuf },
    /// Makes a registered kernel the one new Sandboxes boot. Existing Sandboxes keep theirs.
    Default { version: String },
    /// Gives every Sandbox recorded on kernel `from` the kernel `to`. Each boots it at its
    /// next Start; a running one keeps the kernel it booted until then.
    Move { from: String, to: String },
    /// Lists the registered kernels, with how many Sandboxes are recorded on each and how
    /// many run on it now.
    List,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Base,
    Kernel,
}

impl Kind {
    /// The value of `bases.kind`.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Base => "base",
            Kind::Kernel => "kernel",
        }
    }

    fn noun(self) -> &'static str {
        match self {
            Kind::Base => "base image",
            Kind::Kernel => "kernel",
        }
    }
}

/// What `images/build-base.sh` or `images/build-kernel.sh` writes next to the image. Fields
/// it also records, such as the package list hash, are for people.
#[derive(Deserialize)]
pub struct BaseManifest {
    pub kind: Kind,
    pub version: String,
    /// SHA-256 and size of the raw (uncompressed) image.
    pub sha256: String,
    pub size_bytes: u64,
}

/// The base image contract this release knows (ADR 0023). A base built before it was numbered
/// finds its disks by letter, and a Sandbox would keep it for life.
const BASE_CONTRACT: u32 = 1;

/// The manifest as `add` reads it. The contract is the base image's alone: a kernel's manifest
/// names none.
#[derive(Deserialize)]
struct ManifestFile {
    #[serde(flatten)]
    manifest: BaseManifest,
    contract: Option<u32>,
}

/// An artifact is in use while it is the default of its kind, anything that can still be
/// started, cloned or restored was created from it (a base), or a Sandbox is recorded on it or
/// runs on it (a kernel). `b` is the `bases` row.
const IN_USE: &str = "(
    b.is_default
    OR EXISTS (SELECT 1 FROM sandboxes s
               WHERE (s.base_version = b.version OR s.kernel_version = b.version) AND s.state <> 'Deleted')
    OR EXISTS (SELECT 1 FROM activations a WHERE a.kernel_version = b.version AND a.ended_at IS NULL)
    OR EXISTS (SELECT 1 FROM snapshots sn WHERE sn.base_version = b.version AND sn.state = 'Completed')
    OR EXISTS (SELECT 1 FROM restore_points rp
               WHERE rp.base_version = b.version
                 AND NOT EXISTS (SELECT 1 FROM allocated_manifests am
                                 WHERE am.id = rp.id AND am.deleted_at IS NOT NULL))
    OR EXISTS (SELECT 1 FROM quarantined_disks q
               WHERE q.base_version = b.version AND q.status IN ('quarantined', 'promoting'))
)";

pub async fn run_command(db: &PgPool, store: impl FnOnce() -> Result<std::sync::Arc<dyn BlobStore>>, command: BaseCommand) -> Result<serde_json::Value> {
    match command {
        BaseCommand::Add { manifest, image } => add(db, store()?.as_ref(), Kind::Base, &manifest, &image).await,
        BaseCommand::Default { version } => {
            set_default(db, Kind::Base, &version).await?;
            Ok(serde_json::json!({ "default": version }))
        }
        BaseCommand::List => list(db, Kind::Base).await,
    }
}

pub async fn run_kernel_command(db: &PgPool, store: impl FnOnce() -> Result<std::sync::Arc<dyn BlobStore>>, command: KernelCommand) -> Result<serde_json::Value> {
    match command {
        KernelCommand::Add { manifest, image } => add(db, store()?.as_ref(), Kind::Kernel, &manifest, &image).await,
        KernelCommand::Default { version } => {
            set_default(db, Kind::Kernel, &version).await?;
            Ok(serde_json::json!({ "default": version }))
        }
        KernelCommand::Move { from, to } => move_kernel(db, &from, &to).await,
        KernelCommand::List => list(db, Kind::Kernel).await,
    }
}

async fn add(db: &PgPool, store: &dyn BlobStore, kind: Kind, manifest_path: &Path, image: &Path) -> Result<serde_json::Value> {
    let raw = std::fs::read(manifest_path).with_context(|| format!("read {}", manifest_path.display()))?;
    let ManifestFile { manifest, contract } = serde_json::from_slice(&raw).context("parse the manifest")?;
    if manifest.kind != kind {
        bail!("{} describes a {}, not a {}", manifest_path.display(), manifest.kind.noun(), kind.noun());
    }
    if kind == Kind::Base && contract != Some(BASE_CONTRACT) {
        bail!(
            "{} {}; this release takes base images of contract {BASE_CONTRACT}. Build one with images/build-base.sh",
            manifest_path.display(),
            match contract {
                None => "names no base image contract".to_owned(),
                Some(other) => format!("is of base image contract {other}"),
            }
        );
    }
    if !base_version_matches(&manifest.version, &manifest.sha256) {
        bail!(
            "version '{}' does not end in the first 12 digits of SHA-256 {}",
            manifest.version,
            manifest.sha256
        );
    }
    let (archive, sha256, size_bytes) = (image.to_owned(), manifest.sha256.clone(), manifest.size_bytes);
    tokio::task::spawn_blocking(move || {
        let file = std::fs::File::open(&archive).with_context(|| format!("open {}", archive.display()))?;
        unpack_base_image(std::io::BufReader::new(file), &sha256, size_bytes, |_, _| Ok(()))
    })
    .await?
    .context("the image does not match its manifest")?;

    let key = base_object_key(&manifest.version, &manifest.sha256);
    let mut uploaded = store.head(&key).await?.is_none();
    if uploaded {
        store.put_create_only_file(&key, image).await?;
    } else {
        verify_archived(store, &key, &manifest).await?;
    }
    let mut tx = db.begin().await?;
    lock_bases(&mut tx).await?;
    check_unclaimed(&mut tx, &manifest).await?;
    // Garbage collection deletes archives under the same lock. If it took this one between the
    // upload and here, upload again now that it cannot.
    if store.head(&key).await?.is_none() {
        store.put_create_only_file(&key, image).await?;
        uploaded = true;
    }
    let is_default = upsert(&mut tx, &manifest, &key).await?;
    tx.commit().await?;
    Ok(serde_json::json!({
        "version": manifest.version,
        "sha256": manifest.sha256,
        "object_key": key,
        "uploaded": uploaded,
        "default": is_default,
    }))
}

/// The upload is create-only, so an object already under the key stays. It is read back once
/// and must unpack to the image the manifest describes, whatever put it there.
async fn verify_archived(store: &dyn BlobStore, key: &str, manifest: &BaseManifest) -> Result<()> {
    let url = store.presign_get(key, 3600)?;
    ortam_storage::PresignedHttpClient::new()?
        .fetch_base_image(&url, &manifest.sha256, manifest.size_bytes, |_, _| Ok(()))
        .await
        .with_context(|| format!("object {key} already exists and is not this image; remove it and add the image again"))
}

/// Serializes registering, choosing the default, and garbage collection's retiring and
/// deleting.
async fn lock_bases(tx: &mut sqlx::PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("LOCK TABLE bases IN SHARE ROW EXCLUSIVE MODE").execute(tx).await.map(|_| ())
}

async fn check_unclaimed(tx: &mut sqlx::PgConnection, manifest: &BaseManifest) -> Result<()> {
    let known: Option<(String, String)> = sqlx::query_as("SELECT sha256, kind FROM bases WHERE version = $1")
        .bind(&manifest.version)
        .fetch_optional(tx)
        .await?;
    if known.is_some_and(|(sha256, kind)| sha256 != manifest.sha256 || kind != manifest.kind.as_str()) {
        bail!("version '{}' is already registered with another SHA-256 or as another kind", manifest.version);
    }
    Ok(())
}

/// Inserts the image, or brings back one whose archive garbage collection had deleted. The
/// first image registered of its kind becomes that kind's default. Returns whether this one is
/// the default.
async fn upsert(tx: &mut sqlx::PgConnection, manifest: &BaseManifest, object_key: &str) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "INSERT INTO bases(version, kind, sha256, disk_bytes, object_key, is_default)
         VALUES ($1, $5, $2, $3, $4, NOT EXISTS (SELECT 1 FROM bases WHERE is_default AND kind = $5))
         ON CONFLICT (version) DO UPDATE SET deleted_at = NULL, unreferenced_at = NULL, archive_removed = false
         RETURNING is_default",
    )
    .bind(&manifest.version)
    .bind(&manifest.sha256)
    .bind(manifest.size_bytes as i64)
    .bind(object_key)
    .bind(manifest.kind.as_str())
    .fetch_one(tx)
    .await?)
}

/// Records an image whose archive is already at `object_key`. Returns whether it is the default.
pub async fn register(db: &PgPool, manifest: &BaseManifest, object_key: &str) -> Result<bool> {
    let mut tx = db.begin().await?;
    lock_bases(&mut tx).await?;
    check_unclaimed(&mut tx, manifest).await?;
    let is_default = upsert(&mut tx, manifest, object_key).await?;
    tx.commit().await?;
    Ok(is_default)
}

/// Fails unless `version` is a registered artifact of `kind` that garbage collection has not
/// retired. The caller holds `lock_bases`.
async fn check_usable(tx: &mut sqlx::PgConnection, kind: Kind, version: &str) -> Result<()> {
    let deleted: Option<bool> =
        sqlx::query_scalar("SELECT deleted_at IS NOT NULL FROM bases WHERE version = $1 AND kind = $2")
            .bind(version)
            .bind(kind.as_str())
            .fetch_optional(tx)
            .await?;
    let (noun, command) = (kind.noun(), kind.as_str());
    match deleted {
        None => bail!("no {noun} '{version}' is registered; see `ortam-control {command} list`"),
        Some(true) => bail!("{noun} '{version}' was retired by garbage collection; add it again first"),
        Some(false) => Ok(()),
    }
}

pub async fn set_default(db: &PgPool, kind: Kind, version: &str) -> Result<()> {
    let mut tx = db.begin().await?;
    lock_bases(&mut tx).await?;
    check_usable(&mut tx, kind, version).await?;
    sqlx::query("UPDATE bases SET is_default = false WHERE is_default AND kind = $2 AND version <> $1")
        .bind(version)
        .bind(kind.as_str())
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE bases SET is_default = true, unreferenced_at = NULL WHERE version = $1")
        .bind(version)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// Records kernel `to` for every Sandbox recorded on kernel `from`. Returns how many Sandboxes
/// that were, and how many of them run now and so stay on `from` until their next Start.
async fn move_kernel(db: &PgPool, from: &str, to: &str) -> Result<serde_json::Value> {
    let mut tx = db.begin().await?;
    // Shared with Create and Start, exclusive in garbage collection: `to` cannot be retired
    // between the check and the commit.
    crate::state::lock_shared_cluster_tx(&mut tx).await?;
    lock_bases(&mut tx).await?;
    check_usable(&mut tx, Kind::Kernel, to).await?;
    // ADR 0011 Tier 3: the rows in ascending id, as a heartbeat locks them.
    let ids: Vec<uuid::Uuid> = sqlx::query_scalar(
        "SELECT id FROM sandboxes WHERE kernel_version = $1 AND state <> 'Deleted' ORDER BY id ASC FOR UPDATE",
    )
    .bind(from)
    .fetch_all(&mut *tx)
    .await?;
    let moved = sqlx::query("UPDATE sandboxes SET kernel_version = $2, updated_at = now() WHERE id = ANY($1)")
        .bind(&ids)
        .bind(to)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if moved > 0 {
        // In use from now on. Garbage collection may have noted it out of use before; it
        // counts again from when the last Sandbox leaves it, so it outlives every backup taken
        // in between.
        sqlx::query("UPDATE bases SET unreferenced_at = NULL WHERE version = $1")
            .bind(to)
            .execute(&mut *tx)
            .await?;
    }
    let still_running: i64 =
        sqlx::query_scalar("SELECT count(*) FROM activations WHERE kernel_version = $1 AND ended_at IS NULL")
            .bind(from)
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(serde_json::json!({ "from": from, "to": to, "sandboxes_moved": moved, "still_running_on_from": still_running }))
}

async fn list(db: &PgPool, kind: Kind) -> Result<serde_json::Value> {
    type Row = (String, String, i64, bool, bool, chrono::DateTime<chrono::Utc>, Option<chrono::DateTime<chrono::Utc>>, i64, i64);
    let recorded_on = match kind {
        Kind::Base => "base_version",
        Kind::Kernel => "kernel_version",
    };
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "SELECT b.version, b.sha256, b.disk_bytes, b.is_default, {IN_USE}, b.created_at, b.deleted_at,
                (SELECT count(*) FROM sandboxes s WHERE s.{recorded_on} = b.version AND s.state <> 'Deleted'),
                (SELECT count(*) FROM activations a WHERE a.kernel_version = b.version AND a.ended_at IS NULL)
         FROM bases b WHERE b.kind = $1 ORDER BY b.created_at, b.version"
    ))
    .bind(kind.as_str())
    .fetch_all(db)
    .await?;
    let listed: Vec<_> = rows
        .into_iter()
        .map(|(version, sha256, disk_bytes, default, in_use, created_at, deleted_at, sandboxes, running)| {
            let mut entry = serde_json::json!({
                "version": version,
                "sha256": sha256,
                "size_bytes": disk_bytes,
                "default": default,
                "in_use": in_use,
                "created_at": created_at,
                "deleted_at": deleted_at,
                "sandboxes": sandboxes,
            });
            if kind == Kind::Kernel {
                entry["running"] = running.into();
            }
            entry
        })
        .collect();
    Ok(match kind {
        Kind::Base => serde_json::json!({ "bases": listed }),
        Kind::Kernel => serde_json::json!({ "kernels": listed }),
    })
}

/// The base new Sandboxes are created from, or the kernel they boot, if one is registered.
/// The caller's transaction holds the shared cluster lock, which keeps garbage collection
/// from retiring it before the new Sandbox on it is committed.
pub async fn default_version(tx: &mut sqlx::PgConnection, kind: Kind) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT version FROM bases WHERE is_default AND kind = $1").bind(kind.as_str()).fetch_optional(tx).await
}

/// A node asks where to download a base image or kernel it does not hold.
pub async fn api_base_link(
    State(st): State<ControlState>,
    JsonBody(req): JsonBody<BaseLinkReq>,
) -> Result<Json<BaseLinkResp>, ApiErr> {
    let row: Option<(String, i64, String)> =
        sqlx::query_as("SELECT sha256, disk_bytes, object_key FROM bases WHERE version = $1 AND deleted_at IS NULL")
            .bind(&req.version)
            .fetch_optional(&st.db)
            .await
            .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let (sha256, disk_bytes, object_key) = row.ok_or_else(|| {
        api_err(StatusCode::NOT_FOUND, format!("no base image or kernel '{}' is registered", req.version))
    })?;
    let get_url = st
        .store
        .presign_get(&object_key, st.presign_get_ttl_secs)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(BaseLinkResp {
        sha256,
        size_bytes: disk_bytes as u64,
        get_url,
    }))
}

/// What a heartbeat answer says about the base images and kernels a node holds (the heartbeat
/// records them): the default base, the default kernel, and the held ones whose archive is
/// deleted.
pub async fn heartbeat(db: &PgPool, held: &[HeldBase]) -> Result<(Option<String>, Option<String>, Vec<String>), sqlx::Error> {
    let versions: Vec<&str> = held.iter().map(|b| b.version.as_str()).collect();
    sqlx::query_as(
        "SELECT (SELECT version FROM bases WHERE is_default AND kind = 'base'),
                (SELECT version FROM bases WHERE is_default AND kind = 'kernel'),
                ARRAY(SELECT version FROM bases WHERE deleted_at IS NOT NULL AND version = ANY($1))",
    )
    .bind(&versions)
    .fetch_one(db)
    .await
}

/// The base image and kernel step of garbage collection. Notes when each went out of use, and,
/// unless GC is paused, retires every image that has been out of use for longer than
/// `window_secs`: by then no retained database backup has anything created from it (ADR 0012).
/// A retired image is marked deleted first, which stops links and the default, and its archive
/// is deleted after that, in this run or, if storage fails or Control stops, a later one. The
/// row stays; nodes drop their copies on their next heartbeat. Returns the versions whose
/// archive this run deleted.
pub async fn gc(st: &ControlState, delete_before: Option<chrono::DateTime<chrono::Utc>>) -> Result<Vec<String>> {
    // Under the cluster lock, which every Create and Start holds shared, and the bases lock,
    // which `kernel move` and `kernel default` take: what they put on a base or kernel is seen
    // here, or clears what this notes.
    let mut tx = st.db.begin().await?;
    lock_exclusive_cluster_tx(&mut tx).await?;
    lock_bases(&mut tx).await?;
    sqlx::query(&format!(
        "UPDATE bases b SET unreferenced_at = CASE WHEN {IN_USE} THEN NULL ELSE COALESCE(b.unreferenced_at, clock_timestamp()) END
         WHERE b.deleted_at IS NULL AND (b.unreferenced_at IS NULL) = NOT {IN_USE}"
    ))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let Some(delete_before) = delete_before else {
        return Ok(Vec::new());
    };

    let due = format!(
        "b.deleted_at IS NULL
         AND b.unreferenced_at < $1
         AND NOT {IN_USE}"
    );
    let any_due: bool = sqlx::query_scalar(&format!("SELECT EXISTS (SELECT 1 FROM bases b WHERE {due})"))
        .bind(delete_before)
        .fetch_one(&st.db)
        .await?;
    if any_due {
        // Everything that creates a Sandbox, Snapshot, restore point or quarantined disk does
        // so in a transaction holding the cluster lock shared. Taking it exclusively means
        // each of those is either committed, and seen below, or not begun.
        let mut tx = st.db.begin().await?;
        lock_exclusive_cluster_tx(&mut tx).await?;
        lock_bases(&mut tx).await?;
        sqlx::query(&format!("UPDATE bases b SET deleted_at = now() WHERE {due}"))
            .bind(delete_before)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }

    let mut tx = st.db.begin().await?;
    lock_bases(&mut tx).await?;
    let retired: Vec<(String, String)> = sqlx::query_as(
        "SELECT version, object_key FROM bases WHERE deleted_at IS NOT NULL AND NOT archive_removed ORDER BY version",
    )
    .fetch_all(&mut *tx)
    .await?;
    let mut removed = Vec::new();
    for (version, object_key) in retired {
        if let Err(e) = st.store.delete(&object_key).await {
            warn!(%version, "GC could not delete the archive of a base image or kernel; it tries again on its next run: {e:#}");
            continue;
        }
        sqlx::query("UPDATE bases SET archive_removed = true WHERE version = $1")
            .bind(&version)
            .execute(&mut *tx)
            .await?;
        removed.push(version);
    }
    tx.commit().await?;
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The base image this tree pins, the one it builds and what that image says of itself.
    #[test]
    fn the_contract_is_the_one_of_the_pinned_base_and_of_the_base_this_tree_builds() {
        let pinned: ManifestFile = serde_json::from_str(include_str!("../../../deploy/artifacts/base.json")).unwrap();
        assert_eq!((pinned.manifest.kind, pinned.contract), (Kind::Base, Some(BASE_CONTRACT)));
        assert!(include_str!("../../../images/build-base.sh").contains(&format!("\"contract\": {BASE_CONTRACT},\n")));
        assert_eq!(include_str!("../../../images/rootfs/usr/lib/ortam/contract"), format!("{BASE_CONTRACT}\n"));
    }
}
