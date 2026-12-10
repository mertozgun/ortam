//! A disk in slots of 1 MiB: what a save reads from and a restore writes to.
//!
//! A block device is opened with `O_DIRECT`, as the VMs open theirs: the page cache of the host
//! neither grows by what the platform copies nor holds an older content than the device. A
//! regular file is read and written through the page cache. Both are positional, so a source or
//! a target can be shared between threads.

use crate::chunk::SLOT_BYTES;
use anyhow::{Context, Result, ensure};
use ortam_proto::GRANULE_BYTES;
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom};
use std::ops::{Deref, DerefMut};
use std::os::unix::fs::{FileExt, FileTypeExt};
use std::path::Path;
use zeroize::Zeroizing;

/// What `O_DIRECT` needs of an address. No supported drive has larger sectors.
const ALIGN: usize = 4096;

/// The content of one slot, in memory aligned for `O_DIRECT`. It is cleared when dropped.
pub struct SlotBuf {
    memory: Zeroizing<Vec<u8>>,
    start: usize,
}

impl Default for SlotBuf {
    fn default() -> Self {
        let memory = Zeroizing::new(vec![0u8; SLOT_BYTES + ALIGN]);
        let start = memory.as_ptr().addr().wrapping_neg() % ALIGN;
        Self { memory, start }
    }
}

impl Deref for SlotBuf {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.memory[self.start..][..SLOT_BYTES]
    }
}

impl DerefMut for SlotBuf {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.memory[self.start..][..SLOT_BYTES]
    }
}

pub trait SlotSource: Send + Sync {
    fn slot_count(&self) -> u32;
    /// Fills `buf` with the slot. Anything less is an error.
    fn read_slot(&self, slot: u32, buf: &mut SlotBuf) -> Result<()>;
    /// A save has taken what it needs of the slot and does not read it again.
    fn done_with(&self, _slot: u32) {}
}

pub trait SlotTarget: Send + Sync {
    fn slot_count(&self) -> u32;
    fn write_slot(&self, slot: u32, buf: &SlotBuf) -> Result<()>;
    /// Returns once everything that was written is on the drive.
    fn sync(&self) -> Result<()>;
}

/// A file or block device that is only read.
pub struct BlockDeviceSource {
    file: File,
    slot_count: u32,
}

impl BlockDeviceSource {
    pub fn open_readonly(path: impl AsRef<Path>) -> Result<Self> {
        let (file, slot_count) = open(path.as_ref(), OpenOptions::new().read(true))?;
        Ok(Self { file, slot_count })
    }
}

impl SlotSource for BlockDeviceSource {
    fn slot_count(&self) -> u32 {
        self.slot_count
    }

    fn read_slot(&self, slot: u32, buf: &mut SlotBuf) -> Result<()> {
        let offset = offset(slot, self.slot_count)?;
        self.file.read_exact_at(buf, offset).with_context(|| format!("read slot {slot}"))
    }
}

/// A file or block device that is written.
pub struct BlockDeviceTarget {
    file: File,
    slot_count: u32,
}

impl BlockDeviceTarget {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let (file, slot_count) = open(path.as_ref(), OpenOptions::new().read(true).write(true))?;
        Ok(Self { file, slot_count })
    }
}

impl SlotTarget for BlockDeviceTarget {
    fn slot_count(&self) -> u32 {
        self.slot_count
    }

    fn write_slot(&self, slot: u32, buf: &SlotBuf) -> Result<()> {
        let offset = offset(slot, self.slot_count)?;
        self.file.write_all_at(buf, offset).with_context(|| format!("write slot {slot}"))
    }

    fn sync(&self) -> Result<()> {
        Ok(self.file.sync_all()?)
    }
}

fn offset(slot: u32, slot_count: u32) -> Result<u64> {
    ensure!(slot < slot_count, "slot {slot} is outside a disk of {slot_count} slots");
    Ok(u64::from(slot) * GRANULE_BYTES)
}

/// Opens a file, or a block device with `O_DIRECT`, and returns its number of slots too.
fn open(path: &Path, options: &mut OpenOptions) -> Result<(File, u32)> {
    let opening = || format!("open {}", path.display());
    let kind = std::fs::metadata(path).with_context(opening)?.file_type();
    let device = cfg!(target_os = "linux") && kind.is_block_device();
    ensure!(device || kind.is_file(), "{} is neither a file nor a block device", path.display());
    #[cfg(target_os = "linux")]
    if device {
        std::os::unix::fs::OpenOptionsExt::custom_flags(options, libc::O_DIRECT);
    }
    let mut file = options.open(path).with_context(opening)?;
    ensure!(file.metadata()?.file_type() == kind, "{} was replaced", path.display());
    // A block device has no length in its metadata.
    let size_bytes = file.seek(SeekFrom::End(0))?;
    ensure!(
        size_bytes > 0 && size_bytes.is_multiple_of(GRANULE_BYTES),
        "{} size {size_bytes} is not a positive multiple of {GRANULE_BYTES} bytes",
        path.display()
    );
    Ok((file, u32::try_from(size_bytes / GRANULE_BYTES)?))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Mutex;

    /// A disk in memory that records what is done with it.
    pub(crate) struct MemoryDisk {
        pub content: Mutex<Vec<u8>>,
        pub events: Mutex<Vec<Event>>,
        pub sync_fails: bool,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub(crate) enum Event {
        Read(u32),
        Done(u32),
        Written(u32),
        Synced,
    }

    impl MemoryDisk {
        pub fn new(content: Vec<u8>) -> Self {
            Self { content: Mutex::new(content), events: Mutex::default(), sync_fails: false }
        }

        pub fn events(&self) -> Vec<Event> {
            self.events.lock().unwrap().clone()
        }

        fn log(&self, event: Event) {
            self.events.lock().unwrap().push(event);
        }

        fn slots(&self) -> u32 {
            (self.content.lock().unwrap().len() / SLOT_BYTES) as u32
        }
    }

    impl SlotSource for MemoryDisk {
        fn slot_count(&self) -> u32 {
            self.slots()
        }

        fn read_slot(&self, slot: u32, buf: &mut SlotBuf) -> Result<()> {
            self.log(Event::Read(slot));
            buf.copy_from_slice(&self.content.lock().unwrap()[slot as usize * SLOT_BYTES..][..SLOT_BYTES]);
            Ok(())
        }

        fn done_with(&self, slot: u32) {
            self.log(Event::Done(slot));
        }
    }

    impl SlotTarget for MemoryDisk {
        fn slot_count(&self) -> u32 {
            self.slots()
        }

        fn write_slot(&self, slot: u32, buf: &SlotBuf) -> Result<()> {
            self.log(Event::Written(slot));
            self.content.lock().unwrap()[slot as usize * SLOT_BYTES..][..SLOT_BYTES].copy_from_slice(buf);
            Ok(())
        }

        fn sync(&self) -> Result<()> {
            self.log(Event::Synced);
            ensure!(!self.sync_fails, "the sync failed");
            Ok(())
        }
    }

    fn filled(byte: u8) -> SlotBuf {
        let mut buf = SlotBuf::default();
        buf.fill(byte);
        buf
    }

    fn fails<T>(result: Result<T>, expected: &str) {
        let err = format!("{:#}", result.err().expect("it must fail"));
        assert!(err.contains(expected), "{err}");
    }

    #[test]
    fn a_slot_buffer_is_one_zeroed_aligned_slot_wherever_it_is_moved() {
        let buffers: Vec<SlotBuf> = (0..20).map(|_| SlotBuf::default()).collect();
        let moved: Vec<Box<SlotBuf>> = buffers.into_iter().map(Box::new).collect();
        for buf in moved {
            assert_eq!((buf.len(), buf.as_ptr().addr() % ALIGN), (SLOT_BYTES, 0));
            assert!(buf.iter().all(|&b| b == 0));
        }
    }

    /// What a save and a restore rely on, of a file and of a device of four slots.
    fn reads_and_writes_whole_slots(path: &Path) {
        let target = BlockDeviceTarget::open(path).unwrap();
        let source = BlockDeviceSource::open_readonly(path).unwrap();
        assert_eq!((target.slot_count(), source.slot_count()), (4, 4));
        for slot in [3, 0, 1] {
            target.write_slot(slot, &filled(slot as u8 + 1)).unwrap();
        }
        target.sync().unwrap();
        let mut buf = filled(0xEE);
        for (slot, byte) in [(0, 1), (1, 2), (2, 0), (3, 4)] {
            source.read_slot(slot, &mut buf).unwrap();
            assert!(buf.iter().all(|&b| b == byte), "slot {slot}");
        }
        fails(source.read_slot(4, &mut buf), "outside a disk of 4 slots");
        fails(target.write_slot(4, &buf), "outside a disk of 4 slots");
        fails(target.write_slot(u32::MAX, &buf), "outside");
    }

    #[test]
    fn a_file_is_read_and_written_in_whole_slots_and_a_short_one_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk.img");
        let file = File::create(&path).unwrap();
        file.set_len(4 * GRANULE_BYTES).unwrap();
        reads_and_writes_whole_slots(&path);
        let source = BlockDeviceSource::open_readonly(&path).unwrap();
        for short in [3 * GRANULE_BYTES, 4 * GRANULE_BYTES - 4096, 4 * GRANULE_BYTES - 1] {
            file.set_len(short).unwrap();
            fails(source.read_slot(3, &mut filled(0)), "read slot 3");
            source.read_slot(2, &mut filled(0)).unwrap();
        }
        for size in [4 * GRANULE_BYTES - 1, 4 * GRANULE_BYTES + 4096, 0] {
            file.set_len(size).unwrap();
            fails(BlockDeviceSource::open_readonly(&path), "not a positive multiple");
            fails(BlockDeviceTarget::open(&path), "not a positive multiple");
        }
        fails(BlockDeviceSource::open_readonly(dir.path()), "neither a file nor a block device");
        fails(BlockDeviceTarget::open("/dev/null"), "neither a file nor a block device");
        fails(BlockDeviceTarget::open(dir.path().join("none")), "open ");
    }

    /// As root on Linux: `cargo test -p ortam-storage -- --ignored on_a_block_device`.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root and a loop device"]
    fn on_a_block_device_every_access_is_direct_and_a_short_one_is_an_error() {
        use std::process::Command;
        struct Loop(String);
        impl Drop for Loop {
            fn drop(&mut self) {
                let _ = Command::new("losetup").args(["-d", &self.0]).status();
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("disk.img");
        let backing = File::create(&path).unwrap();
        for sector in ["512", "4096"] {
            backing.set_len(0).unwrap();
            backing.set_len(4 * GRANULE_BYTES).unwrap();
            let made = Command::new("losetup").args(["-f", "--show", "-b", sector]).arg(&path).output().unwrap();
            assert!(made.status.success(), "{made:?}");
            let device = Loop(String::from_utf8(made.stdout).unwrap().trim().to_owned());
            reads_and_writes_whole_slots(Path::new(&device.0));

            let source = BlockDeviceSource::open_readonly(&device.0).unwrap();
            let target = BlockDeviceTarget::open(&device.0).unwrap();
            for file in [&source.file, &target.file] {
                // The kernel refuses what only the page cache could serve.
                let err = file.read_at(&mut filled(0)[..100], 0).unwrap_err();
                assert_eq!(err.raw_os_error(), Some(libc::EINVAL), "{err}");
            }
            let err = target.file.write_at(&filled(0)[..100], 0).unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::EINVAL), "{err}");
            // What others have written through the page cache is seen, also before they sync
            // it, and they see what is written past it.
            let cached = OpenOptions::new().read(true).write(true).open(&device.0).unwrap();
            cached.write_all_at(&[0x77; 4096], GRANULE_BYTES).unwrap();
            let mut buf = filled(0);
            source.read_slot(1, &mut buf).unwrap();
            assert!(buf[..4096].iter().all(|&b| b == 0x77) && buf[4096..].iter().all(|&b| b == 2));
            target.write_slot(1, &filled(0x66)).unwrap();
            cached.read_exact_at(&mut buf, GRANULE_BYTES).unwrap();
            assert!(buf.iter().all(|&b| b == 0x66));

            backing.set_len(4 * GRANULE_BYTES - 4096).unwrap();
            assert!(Command::new("losetup").args(["-c", &device.0]).status().unwrap().success());
            fails(source.read_slot(3, &mut buf), "read slot 3");
            fails(target.write_slot(3, &buf), "write slot 3");
            source.read_slot(2, &mut buf).unwrap();
        }
    }
}
