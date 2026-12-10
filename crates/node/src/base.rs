//! The base images this node holds. A cold Start copies what of its base image it needs from the
//! base's volume, and a save compares with the base's digests. A node that lacks one asks
//! Control for a download link, unpacks the archive into a new volume while hashing it, and only
//! completes the volume when the hash matched: a complete volume is always a verified image,
//! whatever was interrupted before.
//!
//! Kernels are fetched and verified by the same steps (`Bases` over `kernel::KernelDir`).

use anyhow::{Context, Result, bail};
use ortam_proto::{BaseLinkResp, HeldBase};
use ortam_storage::{PresignedHttpClient, base_version_matches};
use std::collections::BTreeMap;
use std::future::Future;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Mutex as AsyncMutex;
use tracing::info;

use crate::record::Records;
use crate::volumes::{Kind, Room, Volumes};

/// Where base images are kept on this node.
pub trait BaseVolumes: Send + Sync + 'static {
    /// The verified images, each with the SHA-256 recorded when it was verified.
    fn held(&self) -> Result<Vec<HeldBase>>;
    /// A new, empty staging volume of `size_bytes` for `version`, replacing one left by an
    /// interrupted download. Returns the path to write the raw image to.
    fn create_staging(&self, version: &str, size_bytes: u64) -> Result<PathBuf>;
    /// Makes the staging volume the image for `version`, recording its SHA-256.
    fn commit(&self, version: &str, sha256: &str) -> Result<()>;
    fn discard_staging(&self, version: &str) -> Result<()>;
    /// Removes the image for `version`; fine when it is not held.
    fn remove(&self, version: &str) -> Result<()>;
}

#[derive(Clone)]
pub struct Bases {
    /// What the images are, for messages: "base image" or "kernel".
    what: &'static str,
    volumes: Arc<dyn BaseVolumes>,
    presigned: PresignedHttpClient,
    /// One download per version at a time; later callers wait and then find the image held.
    fetching: Arc<Mutex<BTreeMap<String, Arc<AsyncMutex<()>>>>>,
    prefetch_failed_at: Arc<Mutex<Option<Instant>>>,
}

/// How long the node waits after a failed download ahead of use before it tries another.
const PREFETCH_RETRY: Duration = Duration::from_secs(60);

impl Bases {
    pub fn new(what: &'static str, volumes: Arc<dyn BaseVolumes>, presigned: PresignedHttpClient) -> Self {
        Self {
            what,
            volumes,
            presigned,
            fetching: Arc::default(),
            prefetch_failed_at: Arc::default(),
        }
    }

    /// Like `ensure`, for a base nothing is waiting for yet (the default one, announced in a
    /// heartbeat answer). Does nothing while a download of `version` is running, or within a
    /// minute of a failed attempt, so repeated heartbeats cannot pile up downloads.
    pub async fn prefetch<F, Fut>(&self, version: &str, locate: F) -> Result<()>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<BaseLinkResp>>,
    {
        let downloading =
            self.fetching.lock().unwrap().get(version).is_some_and(|gate| gate.try_lock().is_err());
        let cooling_down = self.prefetch_failed_at.lock().unwrap().is_some_and(|at| at.elapsed() < PREFETCH_RETRY);
        if downloading || cooling_down {
            return Ok(());
        }
        let fetched = self.ensure(version, None, locate).await;
        if fetched.is_err() {
            *self.prefetch_failed_at.lock().unwrap() = Some(Instant::now());
        }
        fetched
    }

    pub async fn held(&self) -> Result<Vec<HeldBase>> {
        let volumes = self.volumes.clone();
        tokio::task::spawn_blocking(move || volumes.held()).await?
    }

    pub async fn remove(&self, version: &str) -> Result<()> {
        let gate = self.fetching.lock().unwrap().entry(version.to_owned()).or_default().clone();
        let _not_while_fetching = gate.lock().await;
        let (volumes, version) = (self.volumes.clone(), version.to_owned());
        tokio::task::spawn_blocking(move || volumes.remove(&version)).await?
    }

    /// Whether this node holds an image for `version`. A held image recorded under a hash that
    /// does not belong to the version is an error; so is one recorded under another hash than
    /// `registered_sha256`, the hash Control has for the version, when the caller knows it.
    pub async fn held_is_right(&self, version: &str, registered_sha256: Option<&str>) -> Result<bool> {
        let Some(held) = self.held().await?.into_iter().find(|b| b.version == version) else {
            return Ok(false);
        };
        if let Some(registered) = registered_sha256.filter(|registered| *registered != held.sha256) {
            bail!(
                "this node's copy of {} {version} was verified as SHA-256 {}, but the registered image is {registered}; remove the local copy so it is downloaded again",
                self.what,
                held.sha256
            );
        }
        // The version names the first 12 digits of the hash, which gives a wrong copy away
        // also where the caller has no registered hash at hand (a download ahead of use).
        if !base_version_matches(version, &held.sha256) {
            bail!(
                "this node's copy of {} {version} was verified as SHA-256 {}, which is not that version's; remove the local copy so it is downloaded again",
                self.what,
                held.sha256
            );
        }
        Ok(true)
    }

    /// Returns once this node holds a verified image for `version`, downloading it if needed.
    /// A held image that is not the right one is refused (`held_is_right`). `locate` asks
    /// Control where the archive is; it runs only when the image has to be downloaded.
    pub async fn ensure<F, Fut>(&self, version: &str, registered_sha256: Option<&str>, locate: F) -> Result<()>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<BaseLinkResp>>,
    {
        let gate = self.fetching.lock().unwrap().entry(version.to_owned()).or_default().clone();
        let _one_at_a_time = gate.lock().await;

        if self.held_is_right(version, registered_sha256).await? {
            return Ok(());
        }

        let what = self.what;
        let link = locate().await.with_context(|| format!("ask Control for {what} {version}"))?;
        if !base_version_matches(version, &link.sha256)
            || registered_sha256.is_some_and(|registered| registered != link.sha256)
        {
            bail!("Control's SHA-256 for {what} {version} ({}) does not belong to that version", link.sha256);
        }

        let started = Instant::now();
        let (volumes, staged) = (self.volumes.clone(), version.to_owned());
        let size_bytes = link.size_bytes;
        let path = tokio::task::spawn_blocking(move || volumes.create_staging(&staged, size_bytes)).await??;
        let fetched = self.fetch_into(path, &link).await;
        let (volumes, staged, sha256) = (self.volumes.clone(), version.to_owned(), link.sha256.clone());
        tokio::task::spawn_blocking(move || match fetched {
            Ok(()) => volumes.commit(&staged, &sha256),
            Err(e) => {
                let _ = volumes.discard_staging(&staged);
                Err(e)
            }
        })
        .await?
        .with_context(|| format!("fetch {what} {version}"))?;
        info!(%version, secs = started.elapsed().as_secs_f32(), "downloaded and verified a {what}");
        Ok(())
    }

    async fn fetch_into(&self, path: PathBuf, link: &BaseLinkResp) -> Result<()> {
        let device = Arc::new(DirectWriter::open(&path)?);
        let writer = device.clone();
        self.presigned
            .fetch_base_image(&link.get_url, &link.sha256, link.size_bytes, move |offset, data| writer.write_at(offset, data))
            .await?;
        tokio::task::spawn_blocking(move || device.file.sync_all()).await??;
        Ok(())
    }
}

/// Writes to a file, or to a block device with `O_DIRECT`: what is unpacked neither fills the
/// host's page cache nor stays in it.
struct DirectWriter {
    file: std::fs::File,
    direct: bool,
}

impl DirectWriter {
    fn open(path: &std::path::Path) -> Result<Self> {
        use std::os::unix::fs::FileTypeExt as _;
        let direct = cfg!(target_os = "linux") && std::fs::metadata(path)?.file_type().is_block_device();
        let mut options = std::fs::OpenOptions::new();
        options.write(true);
        #[cfg(target_os = "linux")]
        if direct {
            std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_DIRECT);
        }
        let file = options.open(path).with_context(|| format!("open {}", path.display()))?;
        Ok(Self { file, direct })
    }

    /// `offset` is a multiple of 4 KiB; the last piece is made one with zeros, which the volume
    /// holds there anyway.
    fn write_at(&self, offset: u64, data: &[u8]) -> std::io::Result<()> {
        if !self.direct {
            return self.file.write_all_at(data, offset);
        }
        let mut aligned = ortam_storage::SlotBuf::default();
        let len = data.len().next_multiple_of(4096).min(aligned.len());
        aligned[..data.len()].copy_from_slice(data);
        aligned[data.len()..len].fill(0);
        self.file.write_all_at(&aligned[..len], offset)
    }
}

/// Base images as volumes of the group, `base_<version>`, tagged with their SHA-256 once they
/// are complete; and their digests, in the state directory.
pub struct VolumeBases {
    pub volumes: Volumes,
    pub records: Records,
    /// Digests that were lost are read again by one caller at a time.
    pub digesting: Mutex<()>,
}

impl VolumeBases {
    /// What every slot of the base image holds. Read from its volume again if it was not written
    /// down, or not whole.
    pub fn digests(&self, version: &str) -> Result<ortam_storage::Digests> {
        let kind = Kind::Base(version.to_owned());
        let volume = self.volumes.find(&kind)?.filter(|v| !v.incomplete).with_context(|| format!("there is no base image {version} here"))?;
        // A copy recorded under a hash that is not its version's is no base to compare with.
        anyhow::ensure!(
            volume.sha256.as_deref().is_some_and(|sha| ortam_storage::base_version_matches(version, sha)),
            "this node's copy of base image {version} is recorded under another hash; remove it so it is downloaded again"
        );
        let slots = u32::try_from(volume.bytes / ortam_proto::GRANULE_BYTES)?;
        if let Some(digests) = self.records.base_digests(version, slots) {
            return Ok(digests);
        }
        let _one = self.digesting.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(digests) = self.records.base_digests(version, slots) {
            return Ok(digests);
        }
        self.volumes.ready(&kind)?;
        let source = ortam_storage::BlockDeviceSource::open_readonly(self.volumes.path(&kind))?;
        let digests = ortam_storage::Digests::of(&source)?;
        self.records.write_base_digests(version, &digests)?;
        Ok(digests)
    }

}

impl BaseVolumes for VolumeBases {
    fn held(&self) -> Result<Vec<HeldBase>> {
        let held = self.volumes.list()?.into_iter().filter(|v| !v.incomplete);
        let held = held.filter_map(|v| match v.kind {
            Kind::Base(version) => Some(HeldBase { version, sha256: v.sha256? }),
            _ => None,
        });
        Ok(held.collect())
    }

    fn create_staging(&self, version: &str, size_bytes: u64) -> Result<PathBuf> {
        // The image fills its volume: a download is admitted like a Start, and waits as long as
        // one for room that is being wiped.
        let until = Instant::now() + crate::disks::WAIT_FOR_WIPES;
        loop {
            match self.volumes.make_base(version, size_bytes)? {
                Room::Made(fresh) => return Ok(self.volumes.path(&fresh.0.kind)),
                Room::Clearing(_) if Instant::now() < until => std::thread::sleep(Duration::from_secs(1)),
                Room::Clearing(secs) => return Err(anyhow::Error::new(crate::volumes::SpaceBeingCleared(secs)).context(format!("no room for base image {version} yet"))),
                Room::Lacking(why) => bail!("no room for base image {version}: {why}"),
            }
        }
    }

    fn commit(&self, version: &str, sha256: &str) -> Result<()> {
        let kind = Kind::Base(version.to_owned());
        let volume = self.volumes.find(&kind)?.filter(|v| v.incomplete).context("the download's volume went away")?;
        self.volumes.complete(crate::volumes::Fresh(volume), Some(sha256))?;
        self.digests(version).map(drop)
    }

    fn discard_staging(&self, version: &str) -> Result<()> {
        let kind = Kind::Base(version.to_owned());
        match self.volumes.find(&kind)? {
            Some(volume) if volume.incomplete => self.volumes.release(&kind, Some(&volume.lvm_uuid)),
            _ => Ok(()),
        }
    }

    fn remove(&self, version: &str) -> Result<()> {
        let _one = self.digesting.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        self.volumes.release_base(version)?;
        self.records.remove_base_digests(version)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use ortam_storage::{BlobStore, LocalDirStore, base_object_key};
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Base volumes as files in a directory: `<version>` holds the image, `<version>.sha256`
    /// its recorded hash, `<version>.staging` a download in progress.
    pub struct DirBases(pub PathBuf);

    impl BaseVolumes for DirBases {
        fn held(&self) -> Result<Vec<HeldBase>> {
            let mut held = Vec::new();
            for entry in std::fs::read_dir(&self.0)? {
                let path = entry?.path();
                if path.extension().is_some_and(|e| e == "sha256") {
                    held.push(HeldBase {
                        version: path.file_stem().unwrap().to_string_lossy().into_owned(),
                        sha256: std::fs::read_to_string(&path)?,
                    });
                }
            }
            Ok(held)
        }
        fn create_staging(&self, version: &str, size_bytes: u64) -> Result<PathBuf> {
            let path = self.0.join(format!("{version}.staging"));
            std::fs::File::create(&path)?.set_len(size_bytes)?;
            Ok(path)
        }
        fn commit(&self, version: &str, sha256: &str) -> Result<()> {
            std::fs::rename(self.0.join(format!("{version}.staging")), self.0.join(format!("{version}.img")))?;
            Ok(std::fs::write(self.0.join(format!("{version}.sha256")), sha256)?)
        }
        fn discard_staging(&self, version: &str) -> Result<()> {
            Ok(std::fs::remove_file(self.0.join(format!("{version}.staging")))?)
        }
        fn remove(&self, version: &str) -> Result<()> {
            let _ = std::fs::remove_file(self.0.join(format!("{version}.img")));
            let _ = std::fs::remove_file(self.0.join(format!("{version}.sha256")));
            Ok(())
        }
    }

    pub struct Fixture {
        dir: tempfile::TempDir,
        store: LocalDirStore,
        pub bases: Bases,
        pub raw: Vec<u8>,
        pub sha256: String,
        pub version: String,
        located: Arc<AtomicUsize>,
    }

    impl Fixture {
        /// A registered image whose archive in the store holds `stored` (the image itself
        /// unless a test stores something else under its key).
        async fn new(stored: Option<Vec<u8>>) -> Self {
            Self::over(stored, |volumes| Arc::new(DirBases(volumes))).await
        }

        /// The same over other volumes, made in the directory `volume` looks in.
        pub async fn over(stored: Option<Vec<u8>>, volumes_in: impl FnOnce(PathBuf) -> Arc<dyn BaseVolumes>) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = LocalDirStore::new(dir.path().join("bucket")).unwrap();
            let volumes = dir.path().join("volumes");
            std::fs::create_dir(&volumes).unwrap();
            let mut raw = vec![0u8; 4 << 20];
            raw[(1 << 20) + 5..(1 << 20) + 9].copy_from_slice(b"base");
            let sha256 = hex::encode(Sha256::digest(&raw));
            let version = format!("ubuntu-24.04-{}", &sha256[..12]);
            let archive = zstd::encode_all(&stored.unwrap_or_else(|| raw.clone())[..], 3).unwrap();
            store.put_create_only(&base_object_key(&version, &sha256), archive.into()).await.unwrap();
            Self {
                bases: Bases::new("base image", volumes_in(volumes), PresignedHttpClient::new().unwrap()),
                dir,
                store,
                raw,
                sha256,
                version,
                located: Arc::default(),
            }
        }

        fn link(&self) -> BaseLinkResp {
            BaseLinkResp {
                sha256: self.sha256.clone(),
                size_bytes: self.raw.len() as u64,
                get_url: self.store.presign_get(&base_object_key(&self.version, &self.sha256), 60).unwrap(),
            }
        }

        pub async fn ensure(&self, registered: Option<&str>) -> Result<()> {
            let (link, located) = (self.link(), self.located.clone());
            self.bases
                .ensure(&self.version, registered, || async move {
                    located.fetch_add(1, Ordering::SeqCst);
                    Ok(link)
                })
                .await
        }

        pub fn volume(&self, suffix: &str) -> PathBuf {
            self.dir.path().join("volumes").join(format!("{}.{suffix}", self.version))
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_missing_base_is_downloaded_verified_and_then_held() {
        let f = Fixture::new(None).await;
        assert!(f.bases.held().await.unwrap().is_empty());
        f.ensure(Some(&f.sha256)).await.unwrap();
        assert_eq!(
            f.bases.held().await.unwrap(),
            vec![HeldBase { version: f.version.clone(), sha256: f.sha256.clone() }]
        );
        assert_eq!(std::fs::read(f.volume("img")).unwrap(), f.raw);
        assert!(!f.volume("staging").exists());

        // Held now: no second download, no question to Control.
        f.ensure(Some(&f.sha256)).await.unwrap();
        assert_eq!(f.located.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_archive_with_other_bytes_never_becomes_a_usable_base() {
        let mut other = vec![0u8; 4 << 20];
        other[0] = 1;
        let f = Fixture::new(Some(other)).await;
        let err = format!("{:#}", f.ensure(Some(&f.sha256)).await.unwrap_err());
        assert!(err.contains("not to its registered SHA-256"), "{err}");
        assert!(f.bases.held().await.unwrap().is_empty());
        assert!(!f.volume("img").exists() && !f.volume("staging").exists());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_download_cut_short_leaves_nothing_usable_and_the_next_start_fetches_again() {
        let f = Fixture::new(None).await;
        // What a node killed in the middle of a download leaves behind.
        std::fs::write(f.volume("staging"), b"half an image").unwrap();
        assert!(f.bases.held().await.unwrap().is_empty());

        // A link that stops working mid-way: nothing is held afterwards either.
        let mut broken = f.link();
        broken.get_url.push_str("0");
        let failed = f.bases.ensure(&f.version, None, || async move { Ok(broken) }).await;
        assert!(failed.is_err());
        assert!(f.bases.held().await.unwrap().is_empty());
        assert!(!f.volume("staging").exists());

        f.ensure(None).await.unwrap();
        assert_eq!(std::fs::read(f.volume("img")).unwrap(), f.raw);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_starts_share_one_download() {
        let f = Fixture::new(None).await;
        let results = futures_util::future::join_all((0..8).map(|_| f.ensure(Some(&f.sha256)))).await;
        assert!(results.iter().all(Result::is_ok), "{results:?}");
        assert_eq!(f.located.load(Ordering::SeqCst), 1);
        assert_eq!(f.bases.held().await.unwrap().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_held_base_recorded_under_another_hash_is_refused() {
        let f = Fixture::new(None).await;
        f.ensure(None).await.unwrap();
        let registered = "f".repeat(64);
        let err = f.ensure(Some(&registered)).await.unwrap_err().to_string();
        assert!(err.contains("was verified as SHA-256") && err.contains(&registered), "{err}");
        assert_eq!(f.located.load(Ordering::SeqCst), 1, "a mismatch must not trigger a download");

        // Without a registered hash at hand (a save), the version still gives a wrong copy away.
        std::fs::write(f.volume("sha256"), "0".repeat(64)).unwrap();
        let err = f.ensure(None).await.unwrap_err().to_string();
        assert!(err.contains("was verified as SHA-256"), "{err}");
    }

    /// What a Start from the Sandbox's own local disk asks: it needs no base image, so none
    /// is downloaded, but a held copy that is wrong refuses it too.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_held_base_is_checked_without_downloading_one() {
        let f = Fixture::new(None).await;
        assert!(!f.bases.held_is_right(&f.version, Some(&f.sha256)).await.unwrap());
        assert_eq!(f.located.load(Ordering::SeqCst), 0, "nothing is downloaded");
        f.ensure(None).await.unwrap();
        assert!(f.bases.held_is_right(&f.version, Some(&f.sha256)).await.unwrap());
        let registered = "f".repeat(64);
        let err = f.bases.held_is_right(&f.version, Some(&registered)).await.unwrap_err().to_string();
        assert!(err.contains("was verified as SHA-256") && err.contains(&registered), "{err}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_hash_from_control_that_does_not_belong_to_the_version_is_refused() {
        let f = Fixture::new(None).await;
        let mut link = f.link();
        link.sha256 = "0".repeat(64);
        let err = f.bases.ensure(&f.version, None, || async move { Ok(link) }).await.unwrap_err();
        assert!(err.to_string().contains("does not belong to that version"), "{err}");
        assert!(f.bases.held().await.unwrap().is_empty());
        assert!(!f.volume("staging").exists());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_prefetch_is_not_repeated_at_once_but_a_start_still_fetches() {
        let f = Fixture::new(None).await;
        let asked = Arc::new(AtomicUsize::new(0));
        let failing = || {
            let asked = asked.clone();
            || async move {
                asked.fetch_add(1, Ordering::SeqCst);
                bail!("Control is away")
            }
        };
        assert!(f.bases.prefetch(&f.version, failing()).await.is_err());
        // The next heartbeats do not ask again...
        f.bases.prefetch(&f.version, failing()).await.unwrap();
        f.bases.prefetch(&f.version, failing()).await.unwrap();
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert!(f.bases.held().await.unwrap().is_empty());
        // ...but a Start that needs the base is not held back by that.
        f.ensure(Some(&f.sha256)).await.unwrap();
        assert_eq!(f.bases.held().await.unwrap().len(), 1);
    }
}
