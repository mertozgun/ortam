//! What every slot of a disk held at one restore point, as digests: how a disk whose changes are
//! not known is compared with what is stored of it, which is sealed and compressed.

use crate::block_source::{SlotBuf, SlotSource};
use crate::chunk::SLOT_BYTES;
use anyhow::{Context, Result, anyhow, ensure};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::path::Path;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};
use uuid::Uuid;

const MAGIC: &[u8; 16] = b"ortam-digests-1\n";
const HEADER_BYTES: usize = MAGIC.len() + 16 + 4;
const CHECKSUM_BYTES: usize = 32;
/// How many threads read a disk at most.
const READERS: usize = 4;

/// The first 16 bytes of a slot's SHA-256. Who can make two slots of one digest is the Sandbox
/// itself, about its own saves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotDigest([u8; 16]);

impl SlotDigest {
    pub fn of(slot: &SlotBuf) -> Self {
        Self::of_bytes(slot)
    }

    pub fn of_zeros() -> Self {
        static ZEROS: LazyLock<SlotDigest> = LazyLock::new(|| SlotDigest::of_bytes(&vec![0; SLOT_BYTES]));
        *ZEROS
    }

    fn of_bytes(slot: &[u8]) -> Self {
        let sha256: [u8; 32] = Sha256::digest(slot).into();
        Self(std::array::from_fn(|i| sha256[i]))
    }
}

/// The digest of every slot of a disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Digests(Vec<SlotDigest>);

impl Digests {
    /// Reads all of `source`, such as a base image or a disk nothing writes to.
    pub fn of(source: &dyn SlotSource) -> Result<Self> {
        Self::of_unless(source, &AtomicBool::new(false))
    }

    /// The same, given up (an error) at the next slot once `stopped` is set.
    pub fn of_unless(source: &dyn SlotSource, stopped: &AtomicBool) -> Result<Self> {
        let mut slots = vec![SlotDigest([0; 16]); source.slot_count() as usize];
        let readers = std::thread::available_parallelism().map_or(1, |n| n.get()).clamp(1, READERS);
        // Neighbouring slots go to different readers, so that all of them end at about the same
        // time whatever the disk is like where.
        let mut shares: Vec<Vec<(u32, &mut SlotDigest)>> = (0..readers).map(|_| Vec::new()).collect();
        for (slot, digest) in (0u32..).zip(&mut slots) {
            shares[slot as usize % readers].push((slot, digest));
        }
        std::thread::scope(|scope| {
            let readers: Vec<_> = shares
                .into_iter()
                .map(|share| {
                    scope.spawn(move || {
                        let mut raw = SlotBuf::default();
                        for (slot, digest) in share {
                            ensure!(!stopped.load(Ordering::Relaxed), "the read of the disk was stopped");
                            source.read_slot(slot, &mut raw)?;
                            *digest = SlotDigest::of(&raw);
                        }
                        anyhow::Ok(())
                    })
                })
                .collect();
            readers.into_iter().try_for_each(|reader| reader.join().map_err(|_| anyhow!("a reader of the disk panicked"))?)
        })?;
        Ok(Self(slots))
    }

    /// Of a disk of nothing but zeros.
    pub fn of_zeros(slot_count: u32) -> Self {
        Self(vec![SlotDigest::of_zeros(); slot_count as usize])
    }

    pub fn slot_count(&self) -> u32 {
        self.0.len() as u32
    }

    /// The slots that do not hold what they hold in `other`. Beyond a disk's end there are zeros.
    pub fn changed_from(&self, other: &Self) -> Vec<u32> {
        (0u32..).zip(&self.0).filter(|&(slot, &digest)| !other.unchanged(slot, digest)).map(|(slot, _)| slot).collect()
    }

    /// What `slot` holds, for `with`. Beyond the disk's end there are zeros.
    pub fn get(&self, slot: u32) -> SlotDigest {
        self.0.get(slot as usize).copied().unwrap_or(SlotDigest::of_zeros())
    }

    /// Of the disk that has `slot_count` slots and equals this one, zeros beyond its end, but for
    /// the slots in `changed`.
    pub fn with(
        &self,
        slot_count: u32,
        changed: impl IntoIterator<Item = (u32, SlotDigest)>,
    ) -> Result<Self> {
        ensure!(self.0.len() <= slot_count as usize, "digests of a larger disk");
        let mut slots = self.0.clone();
        slots.resize(slot_count as usize, SlotDigest::of_zeros());
        for (slot, digest) in changed {
            *slots.get_mut(slot as usize).context("a slot outside the disk")? = digest;
        }
        Ok(Self(slots))
    }

    /// Whether `slot` held what `digest` is of. Beyond the disk's end there are zeros.
    pub fn unchanged(&self, slot: u32, digest: SlotDigest) -> bool {
        self.get(slot) == digest
    }

    /// The digests that were written to `path` of the restore point `id` of a disk of at most
    /// `slot_count` slots: it may have grown since. `None` if there is no file. An error if it is
    /// not exactly what was written.
    pub fn read(path: &Path, id: Uuid, slot_count: u32) -> Result<Option<Self>> {
        let file = match File::open(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            file => file.with_context(|| format!("open {}", path.display()))?,
        };
        let most = HEADER_BYTES + slot_count as usize * 16 + CHECKSUM_BYTES;
        let mut bytes = Vec::new();
        file.take(most as u64 + 1).read_to_end(&mut bytes)?;
        let digests = Self::decode(&bytes, most, id);
        Ok(Some(digests.with_context(|| format!("digests in {}", path.display()))?))
    }

    fn decode(bytes: &[u8], most: usize, id: Uuid) -> Result<Self> {
        ensure!(bytes.len() <= most, "more than {most} bytes");
        let (content, checksum) = bytes.split_last_chunk::<CHECKSUM_BYTES>().context("too short")?;
        ensure!(Sha256::digest(content)[..] == *checksum, "a wrong checksum");
        let slots = content.get(HEADER_BYTES..).context("too short")?;
        let expected = header(id, u32::try_from(slots.len() / 16)?);
        ensure!(slots.len() % 16 == 0 && content.starts_with(&expected), "of another format, disk or restore point");
        Ok(Self(slots.as_chunks().0.iter().map(|&digest| SlotDigest(digest)).collect()))
    }

    /// Replaces the file `path`, which holds the old or the new content whatever happens. One
    /// caller at a time.
    pub fn write(&self, path: &Path, id: Uuid) -> Result<()> {
        let mut bytes = header(id, u32::try_from(self.0.len())?);
        bytes.extend(self.0.iter().flat_map(|digest| digest.0));
        let checksum = Sha256::digest(&bytes);
        bytes.extend(checksum);

        let directory = path.parent().filter(|d| !d.as_os_str().is_empty()).context("digests need a directory")?;
        let mut unfinished = path.as_os_str().to_owned();
        unfinished.push(".tmp");
        let write = || {
            let mut file = File::create(&unfinished)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            std::fs::rename(&unfinished, path)?;
            File::open(directory)?.sync_all()
        };
        write().with_context(|| format!("write {}", path.display())).inspect_err(|_| {
            let _ = std::fs::remove_file(&unfinished);
        })
    }
}

fn header(id: Uuid, slot_count: u32) -> Vec<u8> {
    [&MAGIC[..], id.as_bytes(), &slot_count.to_le_bytes()].concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_source::tests::MemoryDisk;
    use rand::{Rng, RngCore, SeedableRng, rngs::StdRng};

    fn digest(byte: u8) -> SlotDigest {
        SlotDigest([byte; 16])
    }

    #[test]
    fn a_read_told_to_stop_ends() {
        let disk = MemoryDisk::new(vec![1; 4 * SLOT_BYTES]);
        assert!(Digests::of_unless(&disk, &AtomicBool::new(true)).is_err());
        assert_eq!(Digests::of_unless(&disk, &AtomicBool::new(false)).unwrap(), Digests::of(&disk).unwrap());
    }

    fn slot(content: &[u8]) -> SlotBuf {
        let mut buf = SlotBuf::default();
        buf.copy_from_slice(content);
        buf
    }

    #[test]
    fn a_digest_is_the_first_half_of_the_sha256() {
        // head -c 1048576 /dev/zero | sha256sum
        let zeros = hex::decode("30e14955ebf1352266dc2ff8067e6810").unwrap();
        assert_eq!(SlotDigest::of_zeros().0[..], zeros);
        assert_eq!(SlotDigest::of(&SlotBuf::default()), SlotDigest::of_zeros());
    }

    /// However a disk changes and grows, the digests kept along are those of all its slots.
    #[test]
    fn digests_made_from_the_changed_slots_are_those_of_the_whole_disk() {
        let mut rng = StdRng::seed_from_u64(25);
        let mut disk = vec![0x11; 3 * SLOT_BYTES];
        let mut kept = Digests::of(&MemoryDisk::new(disk.clone())).unwrap();
        for _ in 0..6 {
            let before = disk.clone();
            disk.resize(disk.len() + rng.gen_range(0..3) * SLOT_BYTES, 0);
            let slots = disk.len() / SLOT_BYTES;
            let changed: Vec<usize> = (0..slots).filter(|_| rng.gen_bool(0.3)).collect();
            for &at in &changed {
                let content = &mut disk[at * SLOT_BYTES..][..SLOT_BYTES];
                match rng.gen_range(0..3) {
                    0 => content.fill(0),
                    1 => rng.fill_bytes(content),
                    _ => content[rng.gen_range(0..SLOT_BYTES)] ^= 1,
                }
            }
            for (at, content) in disk.chunks(SLOT_BYTES).enumerate() {
                let was = before.chunks(SLOT_BYTES).nth(at).unwrap_or(&[0; SLOT_BYTES]);
                assert_eq!(kept.unchanged(at as u32, SlotDigest::of(&slot(content))), was == content);
            }
            let content = |at: usize| slot(&disk[at * SLOT_BYTES..][..SLOT_BYTES]);
            let digests = changed.iter().map(|&at| (at as u32, SlotDigest::of(&content(at))));
            kept = kept.with(slots as u32, digests).unwrap();
            assert!(kept == Digests::of(&MemoryDisk::new(disk.clone())).unwrap());
        }
        let slots = kept.0.len() as u32;
        assert!(kept.with(slots - 1, []).is_err());
        assert!(kept.with(slots, [(slots, digest(1))]).is_err());
    }

    #[test]
    fn what_changed_is_what_differs_and_a_grown_disk_is_compared_with_zeros() {
        let zeros = SlotDigest::of_zeros();
        let old = Digests(vec![digest(1), digest(2), zeros]);
        let new = Digests(vec![digest(1), digest(3), digest(4), zeros, digest(5)]);
        assert_eq!(new.changed_from(&old), [1, 2, 4]);
        assert!(new.changed_from(&new).is_empty() && Digests::of_zeros(9).changed_from(&Digests::of_zeros(2)).is_empty());
        assert_eq!((new.get(4), new.get(5), new.slot_count()), (digest(5), zeros, 5));
        // A larger disk than there are readers, and one whose reading fails.
        let disk = MemoryDisk::new((0..11u8).flat_map(|i| vec![i; SLOT_BYTES]).collect());
        let of = Digests::of(&disk).unwrap();
        for at in 0..11u8 {
            assert!(of.unchanged(at.into(), SlotDigest::of(&slot(&[at; SLOT_BYTES]))), "slot {at}");
        }
        struct Broken;
        impl SlotSource for Broken {
            fn slot_count(&self) -> u32 {
                9
            }
            fn read_slot(&self, slot: u32, _: &mut SlotBuf) -> Result<()> {
                ensure!(slot != 7, "cannot read");
                Ok(())
            }
        }
        assert!(Digests::of(&Broken).is_err());
    }

    /// What nodes have on their disks: a change of these bytes needs another magic.
    #[test]
    fn the_file_format() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("digests.x");
        Digests(vec![digest(1), digest(2)]).write(&path, Uuid::from_bytes([7; 16])).unwrap();
        let mut expected = b"ortam-digests-1\n".to_vec();
        expected.extend([7; 16]);
        expected.extend([2, 0, 0, 0]);
        expected.extend([1; 16]);
        expected.extend([2; 16]);
        let checksum = Sha256::digest(&expected);
        expected.extend(checksum);
        assert_eq!(std::fs::read(&path).unwrap(), expected);
    }

    #[test]
    fn a_file_is_read_back_exactly_and_nothing_else_is() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("digests.x");
        let id = Uuid::new_v4();
        assert_eq!(Digests::read(&path, id, 3).unwrap(), None);
        for slots in [0u8, 1, 200] {
            let digests = Digests((0..slots).map(digest).collect());
            digests.write(&path, id).unwrap();
            assert_eq!(Digests::read(&path, id, slots.into()).unwrap(), Some(digests));
        }
        assert!(Digests::read(&path.join("below"), id, 1).is_err(), "not a missing file");
        let digests = Digests(vec![digest(1), digest(2), digest(3)]);
        digests.write(&path, id).unwrap();
        let read = || Digests::read(&path, id, 3);
        assert_eq!(read().unwrap(), Some(digests.clone()));
        assert!(Digests::read(&path, Uuid::new_v4(), 3).is_err(), "another restore point");
        for slot_count in [0, 2] {
            assert!(Digests::read(&path, id, slot_count).is_err(), "a disk of {slot_count} slots");
        }
        // The disk has grown since: zeros beyond.
        for slot_count in [4, 1000, u32::MAX] {
            assert_eq!(Digests::read(&path, id, slot_count).unwrap(), Some(digests.clone()));
        }
        assert!(!digests.unchanged(2, SlotDigest::of_zeros()) && digests.unchanged(3, SlotDigest::of_zeros()));
        let good = std::fs::read(&path).unwrap();
        for at in 0..good.len() {
            let mut flipped = good.clone();
            flipped[at] ^= 1;
            std::fs::write(&path, &flipped).unwrap();
            assert!(read().is_err(), "byte {at}");
            std::fs::write(&path, &good[..at]).unwrap();
            assert!(read().is_err(), "{at} bytes");
        }
        std::fs::write(&path, [&good[..], &[0]].concat()).unwrap();
        assert!(read().is_err(), "a byte too many");
        // Right in itself, but of another format, or said to be of more slots than it has.
        for at in [14, 32] {
            let mut other = good[..good.len() - CHECKSUM_BYTES].to_vec();
            other[at] += 1;
            let checksum = Sha256::digest(&other);
            other.extend(checksum);
            std::fs::write(&path, &other).unwrap();
            let err = format!("{:#}", read().unwrap_err());
            assert!(err.contains("another format"), "{err}");
        }
    }

    #[test]
    fn a_write_that_cannot_replace_the_file_leaves_it_and_nothing_stays_beside_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("digests.x");
        let unfinished = dir.path().join("digests.x.tmp");
        let id = Uuid::new_v4();
        let old = Digests(vec![digest(1)]);
        old.write(&path, id).unwrap();
        // Left by a crash in the middle of a write.
        std::fs::write(&unfinished, [9; 1000]).unwrap();
        old.write(&path, id).unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        std::fs::create_dir(&unfinished).unwrap();
        assert!(Digests(vec![digest(2)]).write(&path, id).is_err());
        assert_eq!(Digests::read(&path, id, 1).unwrap(), Some(old.clone()));
        // Nor is anything left of a write that failed later.
        let directory = dir.path().join("directory");
        std::fs::create_dir(&directory).unwrap();
        assert!(old.write(&directory, id).is_err());
        assert!(!dir.path().join("directory.tmp").exists());
        assert!(old.write(Path::new("digests.x"), id).is_err());
        assert!(!Path::new("digests.x").exists());
    }
}
