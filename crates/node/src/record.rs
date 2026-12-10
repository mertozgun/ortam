//! What the state directory says of the disks in the group (ADR 0025): `cache/<id>.json` of a
//! Sandbox's disk, `quarantine/<id>.json` of one in quarantine, `disks/<id>/digests.*` of what a
//! disk held at its restore points. A file that cannot be read is an error and never "none".

use crate::vm::{create_dir_durably, write_json_atomic_fsync};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use ortam_storage::Digests;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskRecord {
    pub sandbox_id: Uuid,
    /// The LVM UUID of the volume this is about. Another volume of the same name is not.
    pub lvm_uuid: String,
    pub cluster_epoch: i64,
    pub generation: i64,
    /// The base image the disk was filled from.
    pub base_version: String,
    /// The restore point the disk equals. `None`: it was written since, it is `local_dirty`.
    pub saved_as: Option<Uuid>,
    /// Its boot is under way, or failed, and everything of it is elsewhere: it is removed if the
    /// boot does not complete. Never of a disk that is ahead of storage. While this is set it is
    /// no disk for any purpose: not reported, not booted, not saved.
    pub doomed: bool,
}

impl DiskRecord {
    pub fn local_dirty(&self) -> bool {
        self.saved_as.is_none()
    }

    pub fn pair(&self) -> (i64, i64) {
        (self.cluster_epoch, self.generation)
    }
}

/// A disk in quarantine. Its volume is `quar_<id>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub quarantine_id: Uuid,
    pub sandbox_id: Uuid,
    pub restore_epoch: i64,
    pub source_epoch: i64,
    pub source_generation: i64,
    pub restore_point_id: Option<Uuid>,
    pub base_version: String,
    pub created_at: DateTime<Utc>,
}

/// How many digest files a disk has at most: of the restore point Control last named, and of the
/// two newest others.
const DIGEST_FILES: usize = 3;

#[derive(Debug, Clone)]
pub struct Records {
    state_dir: PathBuf,
}

impl Records {
    pub fn new(state_dir: &Path) -> Self {
        Self { state_dir: state_dir.to_owned() }
    }

    fn cache_dir(&self) -> PathBuf {
        self.state_dir.join("cache")
    }

    fn quarantine_dir(&self) -> PathBuf {
        self.state_dir.join("quarantine")
    }

    fn digests_dir(&self, sandbox_id: Uuid) -> PathBuf {
        self.state_dir.join("disks").join(sandbox_id.to_string())
    }

    fn base_digests_path(&self, version: &str) -> PathBuf {
        self.state_dir.join("bases").join(format!("{version}.digests"))
    }

    pub fn disk_path(&self, sandbox_id: Uuid) -> PathBuf {
        self.cache_dir().join(format!("{sandbox_id}.json"))
    }

    fn quarantine_path(&self, id: Uuid) -> PathBuf {
        self.quarantine_dir().join(format!("{id}.json"))
    }

    pub fn disk(&self, sandbox_id: Uuid) -> Result<Option<DiskRecord>> {
        read(&self.disk_path(sandbox_id))
    }

    pub fn disks(&self) -> Result<Vec<DiskRecord>> {
        read_all(&self.cache_dir())
    }

    pub fn write_disk(&self, record: &DiskRecord) -> Result<()> {
        debug_assert!(!(record.doomed && record.saved_as.is_some()), "a doomed disk equals no restore point");
        write_json_atomic_fsync(&self.disk_path(record.sandbox_id), record)
    }

    /// The record of a disk that is no more, and its digests.
    pub fn remove_disk(&self, sandbox_id: Uuid) -> Result<()> {
        remove(&self.disk_path(sandbox_id))?;
        match std::fs::remove_dir_all(self.digests_dir(sandbox_id)) {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(e).context("remove the digests of a disk"),
            _ => Ok(()),
        }
    }

    pub fn quarantined(&self, id: Uuid) -> Result<Option<QuarantineRecord>> {
        read(&self.quarantine_path(id))
    }

    pub fn all_quarantined(&self) -> Result<Vec<QuarantineRecord>> {
        read_all(&self.quarantine_dir())
    }

    pub fn write_quarantined(&self, record: &QuarantineRecord) -> Result<()> {
        write_json_atomic_fsync(&self.quarantine_path(record.quarantine_id), record)
    }

    pub fn remove_quarantined(&self, id: Uuid) -> Result<()> {
        remove(&self.quarantine_path(id))
    }

    /// Whether there is a record of any disk, quarantined disk or VM, readable or not.
    pub fn any_of_a_disk(&self) -> Result<bool> {
        for dir in [self.cache_dir(), self.quarantine_dir(), self.state_dir.join("vms")] {
            if !json_files(&dir)?.is_empty() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// What every slot of the disk held at `restore_point`, if it was written down and is whole.
    pub fn digests(&self, sandbox_id: Uuid, restore_point: Uuid, slots: u32) -> Option<Digests> {
        read_digests(&self.digests_dir(sandbox_id).join(format!("digests.{restore_point}")), restore_point, slots)
    }

    /// Writes down what the disk held at `restore_point`. The files of `named`, the restore point
    /// Control named last, and of the newest others stay.
    pub fn write_digests(&self, sandbox_id: Uuid, restore_point: Uuid, digests: &Digests, named: Option<Uuid>) -> Result<()> {
        let dir = self.digests_dir(sandbox_id);
        create_dir_durably(&dir)?;
        let path = dir.join(format!("digests.{restore_point}"));
        digests.write(&path, restore_point)?;
        let mut others = Vec::new();
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let kept = named.is_some_and(|named| entry.path() == dir.join(format!("digests.{named}")));
            let whole = entry.file_name().to_str().is_some_and(|name| name.starts_with("digests.") && !name.ends_with(".tmp"));
            if whole && !kept && entry.path() != path {
                others.push((entry.metadata()?.modified()?, entry.path()));
            }
        }
        others.sort();
        let keep = DIGEST_FILES - 1 - usize::from(named.is_some_and(|named| named != restore_point));
        for (_, old) in others.iter().rev().skip(keep) {
            std::fs::remove_file(old)?;
        }
        Ok(())
    }

    /// What every slot of a base image holds.
    pub fn base_digests(&self, version: &str, slots: u32) -> Option<Digests> {
        read_digests(&self.base_digests_path(version), base_digests_id(version), slots)
    }

    pub fn write_base_digests(&self, version: &str, digests: &Digests) -> Result<()> {
        let path = self.base_digests_path(version);
        create_dir_durably(path.parent().context("the state directory")?)?;
        digests.write(&path, base_digests_id(version))
    }

    pub fn remove_base_digests(&self, version: &str) -> Result<()> {
        remove(&self.base_digests_path(version))
    }
}

/// The digests of a base image are of its version, which names its bytes.
fn base_digests_id(version: &str) -> Uuid {
    use sha2::{Digest as _, Sha256};
    let digest: [u8; 32] = Sha256::digest(version).into();
    Uuid::from_bytes(std::array::from_fn(|i| digest[i]))
}

/// A digest file only saves work: one that cannot be used is as good as none.
fn read_digests(path: &Path, id: Uuid, slots: u32) -> Option<Digests> {
    Digests::read(path, id, slots).unwrap_or_else(|e| {
        tracing::warn!("digests are not used: {e:#}");
        None
    })
}

fn read<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let raw = match std::fs::read(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        raw => raw.with_context(|| format!("read {}", path.display()))?,
    };
    Ok(Some(serde_json::from_slice(&raw).with_context(|| format!("parse {}", path.display()))?))
}

fn read_all<T: DeserializeOwned>(dir: &Path) -> Result<Vec<T>> {
    json_files(dir)?.iter().filter_map(|path| read(path).transpose()).collect()
}

fn json_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries.with_context(|| format!("list {}", dir.display()))?,
    };
    let mut files = Vec::new();
    for entry in entries {
        let path = entry.with_context(|| format!("list {}", dir.display()))?.path();
        if path.extension().is_some_and(|e| e == "json") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

/// Removes a file for good, or finds it gone.
fn remove(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        removed => removed.with_context(|| format!("remove {}", path.display()))?,
    }
    let dir = path.parent().context("a record has a directory")?;
    Ok(std::fs::File::open(dir)?.sync_all()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: Uuid) -> DiskRecord {
        DiskRecord {
            sandbox_id: id,
            lvm_uuid: "u".into(),
            cluster_epoch: 1,
            generation: 2,
            base_version: "base".into(),
            saved_as: None,
            doomed: false,
        }
    }

    #[test]
    fn a_record_that_cannot_be_read_is_not_taken_for_none() {
        let dir = tempfile::tempdir().unwrap();
        let records = Records::new(dir.path());
        let id = Uuid::new_v4();
        assert_eq!(records.disk(id).unwrap(), None);
        assert!(records.disks().unwrap().is_empty() && !records.any_of_a_disk().unwrap());
        records.write_disk(&record(id)).unwrap();
        assert_eq!((records.disk(id).unwrap(), records.disks().unwrap()), (Some(record(id)), vec![record(id)]));
        std::fs::write(records.disk_path(id), b"{").unwrap();
        assert!(records.disk(id).is_err() && records.disks().is_err());
        assert!(records.any_of_a_disk().unwrap(), "unreadable, but there");
        records.remove_disk(id).unwrap();
        records.remove_disk(id).unwrap();
        assert_eq!(records.disk(id).unwrap(), None);
        // A directory that cannot be listed is an error too.
        std::fs::remove_dir_all(dir.path().join("cache")).unwrap();
        std::fs::write(dir.path().join("cache"), b"").unwrap();
        assert!(records.disks().is_err() && records.any_of_a_disk().is_err() && records.disk(id).is_err());
    }

    #[test]
    fn a_disk_keeps_the_digests_control_named_and_the_two_newest_others() {
        let dir = tempfile::tempdir().unwrap();
        let records = Records::new(dir.path());
        let id = Uuid::new_v4();
        let digests = Digests::of_zeros(4);
        let points: Vec<Uuid> = (1..=5).map(Uuid::from_u128).collect();
        let held = |records: &Records| -> Vec<u128> { points.iter().filter(|p| records.digests(id, **p, 4).is_some()).map(|p| p.as_u128()).collect() };
        for point in &points {
            records.write_digests(id, *point, &digests, Some(points[0])).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(held(&records), [1, 4, 5]);
        records.write_digests(id, points[1], &digests, Some(points[1])).unwrap();
        assert_eq!(held(&records), [2, 4, 5]);
        // A damaged one is as good as none.
        std::fs::write(dir.path().join("disks").join(id.to_string()).join(format!("digests.{}", points[4])), b"x").unwrap();
        assert_eq!(held(&records), [2, 4]);
        records.remove_disk(id).unwrap();
        assert!(held(&records).is_empty());
    }

    #[test]
    fn the_digests_of_a_base_image_are_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let records = Records::new(dir.path());
        let digests = Digests::of_zeros(2);
        assert!(records.base_digests("ubuntu-1", 2).is_none());
        records.write_base_digests("ubuntu-1", &digests).unwrap();
        assert!(records.base_digests("ubuntu-1", 2).is_some());
        std::fs::rename(dir.path().join("bases/ubuntu-1.digests"), dir.path().join("bases/ubuntu-2.digests")).unwrap();
        assert!(records.base_digests("ubuntu-2", 2).is_none());
        records.remove_base_digests("ubuntu-2").unwrap();
    }
}
