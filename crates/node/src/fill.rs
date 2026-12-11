//! What a new disk holds before its VM boots (ADR 0025, point 2). The volume reads zero, so a slot
//! that is zeros needs nothing; a slot that is the base image's is copied from the base's volume;
//! a stored slot is written from object storage. The digests of what was written come along.

use anyhow::{Context, Result};
use crate::progress::Progress;
use ortam_storage::chunk::SLOT_BYTES;
use ortam_storage::{BlockDeviceSource, Digests, RootManifest, Slot, SlotBuf, SlotDigest, SlotSource, SlotTarget};
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex};

/// A target that notes the digest of every slot written to it, and counts it as progress of its
/// Start.
pub struct Noting<T> {
    target: T,
    written: Mutex<BTreeMap<u32, SlotDigest>>,
    progress: Option<Arc<Progress>>,
}

impl<T: SlotTarget> SlotTarget for Noting<T> {
    fn slot_count(&self) -> u32 {
        self.target.slot_count()
    }

    fn write_slot(&self, slot: u32, buf: &SlotBuf) -> Result<()> {
        // Noted first: whatever is written, its digest is the slot's from then on.
        self.written.lock().unwrap().insert(slot, SlotDigest::of(buf));
        self.target.write_slot(slot, buf)?;
        if let Some(progress) = &self.progress {
            progress.wrote(SLOT_BYTES as u64);
        }
        Ok(())
    }

    fn sync(&self) -> Result<()> {
        self.target.sync()
    }
}

/// The slots that are the base image's, and are not zeros there: on the disk of `slot_count`
/// slots that `manifest` describes, or a new disk without one.
pub fn base_slots(base: &Digests, manifest: Option<&RootManifest>, slot_count: u32) -> Vec<u32> {
    let is_base = |slot: u32| manifest.is_none_or(|m| matches!(m.slots.get(slot as usize), Some(Slot::Base)));
    (0..slot_count.min(base.slot_count())).filter(|&slot| base.get(slot) != SlotDigest::of_zeros() && is_base(slot)).collect()
}

/// Fills `disk`, a new volume that reads zero, and returns the digests of all its slots.
/// `restore` writes the stored slots through the target it is given, and nothing else. Every slot
/// written counts as `progress`.
pub async fn fill<T, R, F>(
    disk: T,
    base: BlockDeviceSource,
    base_digests: &Digests,
    manifest: Option<&RootManifest>,
    progress: Option<Arc<Progress>>,
    restore: R,
) -> Result<Digests>
where
    T: SlotTarget + 'static,
    R: FnOnce(Arc<dyn SlotTarget>) -> F,
    F: Future<Output = Result<()>>,
{
    let slot_count = disk.slot_count();
    let copied = base_slots(base_digests, manifest, slot_count);
    let disk = Arc::new(Noting { target: disk, written: Mutex::default(), progress });
    let (target, slots) = (disk.clone(), copied.clone());
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut buf = SlotBuf::default();
        for slot in slots {
            base.read_slot(slot, &mut buf).with_context(|| format!("read slot {slot} of the base image"))?;
            target.target.write_slot(slot, &buf)?;
            if let Some(progress) = &target.progress {
                progress.wrote(SLOT_BYTES as u64);
            }
        }
        Ok(())
    })
    .await??;
    if manifest.is_some() {
        restore(disk.clone()).await?;
    }
    let target = disk.clone();
    tokio::task::spawn_blocking(move || target.sync()).await??;
    let written = std::mem::take(&mut *disk.written.lock().unwrap());
    let from_base = copied.into_iter().map(|slot| (slot, base_digests.get(slot)));
    Digests::of_zeros(slot_count).with(slot_count, from_base.chain(written))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ortam_storage::BaseRef;

    const MIB: usize = 1 << 20;

    fn digests_of(content: &[u8]) -> Digests {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), content).unwrap();
        Digests::of(&BlockDeviceSource::open_readonly(file.path()).unwrap()).unwrap()
    }

    fn manifest(slots: Vec<Slot>) -> RootManifest {
        let base = BaseRef::new("ubuntu-24.04-0123456789ab", &format!("0123456789ab{}", "0".repeat(52))).unwrap();
        RootManifest { base, packs: vec![], slots }
    }

    /// The base image has 4 slots, of which slot 1 is zeros; the disk has 6.
    #[tokio::test]
    async fn a_disk_holds_what_its_manifest_says_and_its_digests_say_so() {
        let mut base = vec![0u8; 4 * MIB];
        for (slot, byte) in [(0, 1u8), (2, 2), (3, 3)] {
            base[slot * MIB..][..MIB].fill(byte);
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("base"), &base).unwrap();
        let base_digests = digests_of(&base);
        let open_base = || BlockDeviceSource::open_readonly(dir.path().join("base")).unwrap();
        let disk = dir.path().join("disk");
        let new_disk = || {
            std::fs::write(&disk, vec![0u8; 6 * MIB]).unwrap();
            ortam_storage::BlockDeviceTarget::open(&disk).unwrap()
        };

        // No manifest: the base, and zeros beyond it.
        let digests = fill(new_disk(), open_base(), &base_digests, None, None, |_| async { Ok(()) }).await.unwrap();
        let mut expected = base.clone();
        expected.resize(6 * MIB, 0);
        assert_eq!(std::fs::read(&disk).unwrap(), expected);
        assert_eq!(digests, digests_of(&expected));

        // Slot 0 is the base's, 2 is zeros over the base's, 3 is what the restore writes; the manifest is of a
        // disk of 5 slots, so slot 5 is zeros however much base there is.
        let slots = vec![Slot::Base, Slot::Base, Slot::Zero, Slot::Zero, Slot::Base];
        let digests = fill(new_disk(), open_base(), &base_digests, Some(&manifest(slots)), None, |target| async move {
            let mut stored = SlotBuf::default();
            stored.fill(9);
            target.write_slot(3, &stored)
        })
        .await
        .unwrap();
        let mut expected = vec![0u8; 6 * MIB];
        expected[..MIB].fill(1);
        expected[3 * MIB..][..MIB].fill(9);
        assert_eq!(std::fs::read(&disk).unwrap(), expected);
        assert_eq!(digests, digests_of(&expected));
        assert_eq!(base_slots(&base_digests, None, 2), [0]);
    }

    /// Every slot a fill writes, from the base or restored, is progress of its Start.
    #[tokio::test]
    async fn every_slot_written_counts_as_progress() {
        let mut base = vec![0u8; 4 * MIB];
        for (slot, byte) in [(0, 1u8), (2, 2), (3, 3)] {
            base[slot * MIB..][..MIB].fill(byte);
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("base"), &base).unwrap();
        let base_digests = digests_of(&base);
        let open_base = || BlockDeviceSource::open_readonly(dir.path().join("base")).unwrap();
        let disk = dir.path().join("disk");
        let new_disk = || {
            std::fs::write(&disk, vec![0u8; 6 * MIB]).unwrap();
            ortam_storage::BlockDeviceTarget::open(&disk).unwrap()
        };
        let starts = Arc::new(crate::progress::Starts::default());
        let id = uuid::Uuid::new_v4();

        let under_way = starts.begin(id, (1, 2));
        fill(new_disk(), open_base(), &base_digests, None, Some(under_way.progress.clone()), |_| async { Ok(()) }).await.unwrap();
        assert_eq!(under_way.progress.filled().0, 3 * MIB as u64);
        drop(under_way);

        let under_way = starts.begin(id, (1, 3));
        let slots = vec![Slot::Base, Slot::Zero, Slot::Zero, Slot::Zero];
        fill(new_disk(), open_base(), &base_digests, Some(&manifest(slots)), Some(under_way.progress.clone()), |target| async move {
            target.write_slot(3, &SlotBuf::default())
        })
        .await
        .unwrap();
        assert_eq!(under_way.progress.filled().0, 2 * MIB as u64);
    }
}
