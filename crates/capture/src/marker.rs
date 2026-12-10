//! The program of `bpf/mark.bpf.c` and its two maps, mapped into this process.

use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

use aya::maps::{Map, MapData};
use aya::programs::BtfTracePoint;
use aya::{Btf, Ebpf, EbpfLoader};

use crate::table::{BLOCK_SECTORS, EXTENT_SECTORS, EXTENT_WORDS};

pub const MAX_PHYSICAL_VOLUMES: usize = 16;
pub const MINORS: u32 = 4096;
const COUNTER_WORDS: usize = 8;
static OBJECT: &[u8] = aya::include_bytes_aligned!("../bpf/mark.bpf.o");

/// A physical volume, as LVM describes it. `first` is the sector of its first extent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhysicalVolume {
    pub major: u32,
    pub minor: u32,
    pub first: u64,
    pub extents: u64,
}

/// `struct pv` of the program.
#[derive(Clone, Copy)]
#[repr(C)]
struct Pv {
    first: u64,
    base: u64,
    words: u64,
    dev: u64,
}
// SAFETY: four u64 without padding.
unsafe impl aya::Pod for Pv {}

struct Shared {
    at: *mut AtomicU64,
    len: usize,
}
// SAFETY: the mapping lives as long as the value and is only reached as atomics.
unsafe impl Send for Shared {}
// SAFETY: as above.
unsafe impl Sync for Shared {}
impl Shared {
    fn map(map: &MapData, len: usize) -> io::Result<Self> {
        // SAFETY: a new shared mapping of a map made with BPF_F_MMAPABLE; the result is checked.
        let at = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len * 8,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                map.fd().as_fd().as_raw_fd(),
                0,
            )
        };
        if at == libc::MAP_FAILED { Err(io::Error::last_os_error()) } else { Ok(Self { at: at.cast(), len }) }
    }
    fn words(&self) -> &[AtomicU64] {
        // SAFETY: `at` maps `len` aligned words until drop.
        unsafe { std::slice::from_raw_parts(self.at, self.len) }
    }
}
impl Drop for Shared {
    fn drop(&mut self) {
        // SAFETY: unmaps exactly what `map` mapped.
        unsafe { libc::munmap(self.at.cast(), self.len * 8) };
    }
}

/// Counted since the program was loaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counted {
    pub sectors: u64,
    pub lost: u64,
}

pub struct Marker {
    bits: Shared,
    counters: Shared,
    volumes: Vec<(PhysicalVolume, usize)>,
    _program: Ebpf,
}

impl Marker {
    /// Loads and attaches the program. `dm_major` is device-mapper's major.
    pub fn load(volumes: &[PhysicalVolume], dm_major: u32) -> io::Result<Self> {
        let mut pvs = [Pv { first: 0, base: 0, words: 0, dev: 0 }; MAX_PHYSICAL_VOLUMES];
        let mut base = 0;
        let mut placed = Vec::new();
        if volumes.is_empty() || volumes.len() > pvs.len() {
            return Err(io::Error::other("1 to 16 physical volumes"));
        }
        for (pv, v) in pvs.iter_mut().zip(volumes) {
            if !v.first.is_multiple_of(BLOCK_SECTORS) || v.extents == 0 || v.extents > u64::from(u32::MAX) {
                return Err(io::Error::other(format!("physical volume {}:{} has extents that cannot be marked", v.major, v.minor)));
            }
            let words = v.extents * EXTENT_WORDS as u64;
            *pv = Pv { first: v.first, base, words, dev: u64::from(v.major) << 20 | u64::from(v.minor) };
            placed.push((*v, base as usize));
            base += words;
        }
        let words = u32::try_from(base).map_err(io::Error::other)?;
        let btf = Btf::from_sys_fs().map_err(io::Error::other)?;
        let mut program = EbpfLoader::new()
            .btf(Some(&btf))
            .override_global("pvs", &pvs[..], true)
            .override_global("dm_major", &dm_major, true)
            .map_max_entries("bits", words)
            .load(OBJECT)
            .map_err(io::Error::other)?;
        let map = |name, len| match program.map(name) {
            Some(Map::Array(m)) => Shared::map(m, len),
            _ => Err(io::Error::other("a map is missing in mark.bpf.o")),
        };
        let bits = map("bits", base as usize)?;
        let counters = map("counters", MINORS as usize * COUNTER_WORDS)?;
        let mark: &mut BtfTracePoint = program
            .program_mut("mark")
            .ok_or_else(|| io::Error::other("no program in mark.bpf.o"))?
            .try_into()
            .map_err(io::Error::other)?;
        mark.load("block_bio_remap", &btf).map_err(io::Error::other)?;
        mark.attach().map_err(io::Error::other)?;
        Ok(Self { bits, counters, volumes: placed, _program: program })
    }

    /// The index of the first of the `EXTENT_WORDS` words of the extent that begins at `sector` of the device.
    pub fn word(&self, major: u32, minor: u32, sector: u64) -> Option<usize> {
        let (v, base) = self.volumes.iter().find(|(v, _)| (v.major, v.minor) == (major, minor))?;
        let at = sector.checked_sub(v.first)?;
        let extent = at / EXTENT_SECTORS;
        (at.is_multiple_of(EXTENT_SECTORS) && extent < v.extents).then(|| base + extent as usize * EXTENT_WORDS)
    }
    pub fn bits(&self) -> &[AtomicU64] {
        self.bits.words()
    }
    pub(crate) fn counter(&self, minor: u32) -> &AtomicU64 {
        &self.counters.words()[minor as usize * COUNTER_WORDS]
    }
    pub fn counted(&self, minor: u32) -> Counted {
        let c = &self.counters.words()[minor as usize * COUNTER_WORDS..][..2];
        Counted { sectors: c[0].load(SeqCst), lost: c[1].load(SeqCst) }
    }
}

#[cfg(test)]
mod tests {
    /// The program's marks and its count are atomics that fetch (BPF_STX | BPF_DW | BPF_ATOMIC with BPF_FETCH): only
    /// those are ordered on arm64. A compiler that makes them plain ones breaks the cut there.
    #[test]
    fn the_marks_and_the_count_are_ordered() {
        let atomic = |imm: u8| super::OBJECT.as_chunks::<8>().0.iter().filter(|i| i[0] == 0xdb && i[4..] == [imm, 0, 0, 0]).count();
        // BPF_OR | BPF_FETCH, BPF_ADD | BPF_FETCH; and the plain ones.
        assert_eq!((atomic(0x41) > 0, atomic(0x01) > 0, atomic(0x40), atomic(0)), (true, true, 0, 0));
    }
}
