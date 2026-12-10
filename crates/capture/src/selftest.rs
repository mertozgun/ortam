//! What a node checks of the marker before it relies on it, on a volume of its own that nothing else uses.

use std::fs::OpenOptions;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

use crate::cut::{Cut, Device, Disk, Known, Refused};
use crate::dm::Control;
use crate::kernel::{Host, Volume};
use crate::table::{BLOCK, EXTENT};

const KIB: u64 = 1 << 10;
/// Writes of one cut, offset and length, for a device with logical blocks of `unit` bytes: within a block, across
/// blocks, across the words of an extent's marks (64 blocks, 256 KiB), across extents, and many words at once.
fn writes(unit: u64) -> [(u64, u64); 8] {
    [
        (0, unit),
        (128 * KIB - unit, 2 * unit),
        (5 * BLOCK + unit, unit),
        (256 * KIB - unit, 2 * unit),
        (EXTENT - unit, 2 * unit),
        (EXTENT + 640 * KIB, 192 * KIB),
        (2 * EXTENT - 4096, 8192),
        (3 * EXTENT - 32 * KIB, EXTENT / 2),
    ]
}
/// The discard is where the qualified kernels were tested with it at 64 KiB: one below a device's granularity may be
/// dropped whole. The write-zeroes crosses blocks, and a word of marks.
const DISCARD: (u64, u64) = (EXTENT + 1280 * KIB, 128 * KIB);
fn zeroes(unit: u64) -> (u64, u64) {
    (EXTENT + 1920 * KIB + unit, 256 * KIB)
}
const BLKSSZGET: u32 = 0x1268;

/// Aligned for direct I/O.
#[repr(align(4096))]
#[derive(Clone)]
struct Page(#[allow(dead_code)] [u8; 4096]);

const BLKDISCARD: u32 = 0x1277;
const BLKZEROOUT: u32 = 0x127f;

/// The kernels a G4 run qualified: the machine, a space, and the start of the release (ADR 0025, open question 9).
/// `deploy/doctor.sh` checks the same list.
pub const QUALIFIED_KERNELS: &[&str] = &["x86_64 6.8.0-", "x86_64 6.11.0-", "x86_64 6.14.0-", "x86_64 6.17.0-", "x86_64 7.0.0-"];

impl Host {
    /// On the volume `uuid`, 16 MiB, which nothing has open. The kernel is one of `kernels` (`QUALIFIED_KERNELS`);
    /// every kind of write is marked where it went and counted, and a write that is not is noticed.
    pub fn self_test(self: &Arc<Self>, uuid: &str, kernels: &[&str]) -> io::Result<()> {
        let fail = |what: String| Err(io::Error::other(format!("the marker does not work here: {what}")));
        // SAFETY: fills a utsname.
        let mut name: libc::utsname = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        if unsafe { libc::uname(&mut name) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let field = |f: &[libc::c_char]| f.iter().take_while(|c| **c != 0).map(|c| char::from(c.to_ne_bytes()[0])).collect::<String>();
        let kernel = format!("{} {}", field(&name.machine), field(&name.release));
        if !kernels.iter().any(|k| kernel.starts_with(k)) {
            return fail(format!("kernel {kernel} is not one that was qualified"));
        }
        let mut volume = self.volume(uuid);
        volume.watched = false;
        let mut disk = Disk::new(volume)?;
        disk.begin(Known::Base)?;
        let status = Control::open()?.status(uuid)?;
        let path = format!("/dev/block/{}:{}", status.major, status.minor);
        let file = OpenOptions::new().write(true).custom_flags(libc::O_DIRECT).open(path)?;
        let pages = vec![Page([0x5a; 4096]); (EXTENT / 2 / 4096) as usize];
        // SAFETY: the pages are plain bytes.
        let data = unsafe { std::slice::from_raw_parts(pages.as_ptr().cast::<u8>(), size_of_val(&pages[..])) };
        let mut unit: libc::c_int = 0;
        // SAFETY: writes one int.
        if unsafe { libc::ioctl(file.as_raw_fd(), BLKSSZGET as _, &mut unit) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut places = writes(unit as u64).to_vec();
        for (offset, len) in writes(unit as u64) {
            file.write_all_at(&data[..len as usize], offset)?;
        }
        for (request, range) in [(BLKDISCARD, DISCARD), (BLKZEROOUT, zeroes(unit as u64))] {
            let argument = [range.0, range.1];
            // SAFETY: both take two u64, offset and length.
            match unsafe { libc::ioctl(file.as_raw_fd(), request as _, argument.as_ptr()) } {
                0 => places.push(range),
                _ if io::Error::last_os_error().raw_os_error() == Some(libc::EOPNOTSUPP) => {}
                _ => return Err(io::Error::last_os_error()),
            }
        }
        let mut want: Vec<u64> = places.iter().flat_map(|(at, len)| at / BLOCK..=(at + len - 1) / BLOCK).collect();
        want.sort();
        want.dedup();
        for all in [false, true] {
            let got: Vec<u64> = match disk.settle(None).0.cut(all) {
                Ok(Cut::Round { blocks, .. }) => blocks.iter().collect(),
                Ok(Cut::Final { .. }) => return fail("a saved point without a copy".into()),
                Err(e) => return fail(e.to_string()),
            };
            if got != want {
                return fail(format!("blocks {want:?} were written and {got:?} marked"));
            }
        }
        // A write nobody counted: the marker's counter and marks are put back.
        let before = disk.device().counted().sectors;
        file.write_all_at(&data[..4096], 0)?;
        uncount(disk.device(), before);
        let refused = disk.settle(None).0.cut(false);
        match refused {
            Err(Refused::Untrusted(_)) if disk.dirty_since_boot_unknown() => Ok(()),
            other => fail(format!("a write that was not counted: {}", other.map_or_else(|e| e.to_string(), |_| "not noticed".into()))),
        }
    }
}

fn uncount(volume: &Volume, sectors: u64) {
    volume.host.marker.counter(volume.minor).store(sectors, SeqCst);
    for index in 0..volume.words.len() * crate::table::EXTENT_WORDS {
        if let Some(word) = volume.word(index) {
            word.store(0, SeqCst);
        }
    }
}

#[cfg(test)]
mod qualified {
    /// What `doctor` checks is what the self-test takes.
    #[test]
    fn doctor_checks_the_kernels_the_self_test_takes() {
        let doctor = include_str!("../../../deploy/doctor.sh");
        let line = doctor.lines().find(|l| l.starts_with("QUALIFIED_KERNELS=")).expect("doctor names the qualified kernels");
        let listed: Vec<String> = line.trim_start_matches("QUALIFIED_KERNELS=(").trim_end_matches(')').split_whitespace().map(|k| k.trim_matches('"').replace(':', " ")).collect();
        assert_eq!(listed, super::QUALIFIED_KERNELS);
    }
}
