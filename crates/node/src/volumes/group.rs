//! The node's volume group as LVM and the kernel show it, and what is done to it: the seam
//! between what the node decides (`volumes`, `start`, `wipe`) and LVM's commands (`lvm`).
//!
//! Nothing here decides anything, and nothing here is durable before [`Group::flush`]: LVM writes
//! its metadata without a cache flush, so a power cut takes back what was not flushed.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// The one extent size a group may have.
pub const EXTENT: u64 = 4 << 20;
const SECTORS_PER_EXTENT: u64 = EXTENT / 512;

/// Extents of one physical volume: ascending, apart from each other.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Extents(Vec<(u64, u64)>);

impl Extents {
    pub fn new(start: u64, len: u64) -> Self {
        Self(if len == 0 { Vec::new() } else { vec![(start, len)] })
    }

    pub fn count(&self) -> u64 {
        self.0.iter().map(|(_, len)| len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// `(first extent, how many)`, ascending.
    pub fn runs(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.0.iter().copied()
    }

    pub fn and(&self, other: &Self) -> Self {
        self.without(&self.without(other))
    }

    pub fn without(&self, other: &Self) -> Self {
        let mut left = Vec::new();
        for (start, len) in self.runs() {
            let (mut at, end) = (start, start + len);
            for (other_start, other_len) in other.runs().filter(|(s, l)| s + l > start && *s < end) {
                if other_start > at {
                    left.push((at, other_start - at));
                }
                at = at.max(other_start + other_len);
            }
            if at < end {
                left.push((at, end - at));
            }
        }
        Self(left)
    }

    pub fn or(&self, other: &Self) -> Self {
        let mut runs: Vec<_> = self.runs().chain(other.runs()).collect();
        runs.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (start, len) in runs {
            match merged.last_mut() {
                Some((s, l)) if start <= *s + *l => *l = (*l).max(start + len - *s),
                _ => merged.push((start, len)),
            }
        }
        Self(merged)
    }

    /// In pieces of at most `most` extents.
    pub fn pieces(&self, most: u64) -> impl Iterator<Item = Extents> + '_ {
        self.runs().flat_map(move |(start, len)| {
            (0..len.div_ceil(most)).map(move |i| Extents::new(start + i * most, most.min(len - i * most)))
        })
    }
}

/// Extents by the LVM UUID of their physical volume.
pub type Places = BTreeMap<String, Extents>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pv {
    pub uuid: String,
    pub path: PathBuf,
    /// Device number.
    pub dev: (u32, u32),
    /// Where the first extent begins, in sectors.
    pub data_start: u64,
    pub extents: u64,
    pub missing: bool,
    /// What the kernel says of the drive this is on, whatever LVM wrote onto it.
    pub drive: String,
    /// A namespace of an NVMe drive, or a partition of one.
    pub nvme: bool,
    /// What it is when it is no plain disk or partition of one: `md`, `dm`, `loop` and the like.
    pub layer: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub pv: String,
    pub first: u64,
    pub len: u64,
}

/// A volume as LVM's metadata has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lv {
    pub name: String,
    pub uuid: String,
    pub tags: BTreeSet<String>,
    pub extents: u64,
    /// In the order of the volume. `None`: it is not linear, or a part of it is missing.
    pub segments: Option<Vec<Segment>>,
    /// The extents it takes on the physical volumes that are there.
    pub places: Places,
}

/// The group at one moment, as one LVM command showed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub uuid: String,
    pub tags: BTreeSet<String>,
    pub extent_bytes: u64,
    pub pvs: Vec<Pv>,
    pub lvs: Vec<Lv>,
}

impl Report {
    pub fn lv(&self, name: &str) -> Option<&Lv> {
        self.lvs.iter().find(|lv| lv.name == name)
    }

    pub fn pv(&self, uuid: &str) -> Option<&Pv> {
        self.pvs.iter().find(|pv| pv.uuid == uuid)
    }

    /// The device-mapper table the device of `lv` must have.
    pub fn table_of(&self, lv: &Lv) -> Result<Vec<TableLine>> {
        let mut lines = Vec::new();
        let mut start = 0;
        for segment in lv.segments.as_deref().with_context(|| format!("{} is not linear, or a part of it is missing", lv.name))? {
            let pv = self.pv(&segment.pv).filter(|pv| !pv.missing);
            let pv = pv.with_context(|| format!("{} is on a drive that is missing", lv.name))?;
            let len = segment.len * SECTORS_PER_EXTENT;
            lines.push(TableLine { start, len, dev: pv.dev, offset: pv.data_start + segment.first * SECTORS_PER_EXTENT });
            start += len;
        }
        ensure!(start == lv.extents * SECTORS_PER_EXTENT && start > 0, "the segments of {} are not all of it", lv.name);
        Ok(TableLine::merged(lines))
    }

    /// The extents of this group a table maps.
    pub fn places_of(&self, table: &[TableLine]) -> Places {
        let mut places = Places::new();
        for line in table {
            for pv in self.pvs.iter().filter(|pv| pv.dev == line.dev && !pv.missing) {
                let first = line.offset.saturating_sub(pv.data_start) / SECTORS_PER_EXTENT;
                let end = (line.offset + line.len).saturating_sub(pv.data_start).div_ceil(SECTORS_PER_EXTENT);
                let held: &mut Extents = places.entry(pv.uuid.clone()).or_default();
                *held = held.or(&Extents::new(first, end.saturating_sub(first)));
            }
        }
        places
    }
}

/// One line of a linear device-mapper table, in sectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TableLine {
    pub start: u64,
    pub len: u64,
    pub dev: (u32, u32),
    pub offset: u64,
}

impl TableLine {
    /// With every two lines as one that go on where the other ends: LVM and the kernel may
    /// show one stretch in different parts.
    pub fn merged(lines: impl IntoIterator<Item = TableLine>) -> Vec<TableLine> {
        let mut table: Vec<TableLine> = Vec::new();
        for line in lines {
            match table.last_mut() {
                Some(last) if last.dev == line.dev && last.start + last.len == line.start && last.offset + last.len == line.offset => {
                    last.len += line.len;
                }
                _ => table.push(line),
            }
        }
        table
    }
}

/// The live table of a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Table {
    None,
    /// Merged ([`TableLine::merged`]).
    Linear(Vec<TableLine>),
    Other,
}

/// A device-mapper device whose UUID says it is of the group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// [`Group::device_name`] of its volume, unless a command was killed while it renamed it.
    pub name: String,
    /// The LVM UUID of the volume it was made for. `None` for a layer of something else.
    pub lv_uuid: Option<String>,
    pub dev: (u32, u32),
    pub open: u32,
    pub suspended: bool,
    pub inactive: bool,
    pub table: Table,
}

/// A volume opened to be wiped, or for the discard probe: `O_DIRECT`, both ways.
pub trait Raw: Send {
    fn bytes(&self) -> u64;
    /// All of `buf`, or an error.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()>;
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()>;
    /// `false`: the device refuses discards.
    fn discard(&self, offset: u64, len: u64) -> Result<bool>;
    fn flush(&self) -> Result<()>;
    /// What was written to it and discarded since it appeared, in sectors, by the kernel's count.
    fn writes(&self) -> Result<u64>;
}

/// What LVM and the kernel do to the group. One caller changes it at a time (the group's lock).
pub trait Group: Send + Sync + 'static {
    fn report(&self) -> Result<Report>;
    /// Returns once what the kernel told udev of the devices so far is done with: udev opens a
    /// device for a moment when it learns of a change, which is no holder.
    fn settle(&self);
    /// Every device of the group, of any name, also of volumes LVM does not list.
    fn devices(&self) -> Result<Vec<Device>>;
    /// The device-mapper name of the device of `lv`.
    fn device_name(&self, lv: &str) -> String;
    /// Where the device of `lv` is found in `/dev`.
    fn path(&self, lv: &str) -> PathBuf;

    /// A linear volume from the extents `from` alone. Nothing is written into it.
    fn create(&self, lv: &str, extents: u64, tags: &[String], from: &Places) -> Result<()>;
    /// To `extents` in all, the new ones from `from` alone.
    fn extend(&self, lv: &str, extents: u64, from: &Places) -> Result<()>;
    fn rename(&self, lv: &str, to: &str) -> Result<()>;
    fn tag(&self, lv: &str, add: &[String], del: &[String]) -> Result<()>;
    fn tag_group(&self, add: &[String], del: &[String]) -> Result<()>;
    fn remove(&self, lv: &str) -> Result<()>;
    fn activate_all(&self) -> Result<()>;
    /// Makes the device of `lv` what the metadata says: there, its name, its table, resumed.
    fn refresh(&self, lv: &str) -> Result<()>;
    /// A cache flush of every physical volume that is there.
    fn flush(&self) -> Result<()>;

    /// Drops the inactive table.
    fn clear(&self, device: &Device) -> Result<()>;
    fn resume(&self, device: &Device) -> Result<()>;
    fn remove_device(&self, device: &Device) -> Result<()>;

    fn open(&self, device: &Device) -> Result<Box<dyn Raw>>;
    /// The device-mapper devices of no volume of this group that map any of `devs`.
    fn others_over(&self, devs: &[(u32, u32)]) -> Result<Vec<String>>;
    /// What was written to the device and discarded since it appeared, in sectors.
    fn written(&self, device: &Device) -> Result<u64>;
    /// The most bytes one discard of the device may have: 0 refuses every one. Returns what the
    /// kernel says it is then.
    fn set_discard_limit(&self, device: &Device, bytes: u64) -> Result<u64>;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Against sets of numbers, for every pair of sets of six extents.
    #[test]
    fn extents_are_sets() {
        let set = |bits: u32| (0..6u64).filter(|i| bits >> i & 1 == 1).fold(Extents::default(), |all, i| all.or(&Extents::new(i, 1)));
        let bits = |e: &Extents| e.runs().flat_map(|(s, l)| s..s + l).fold(0u32, |all, i| all | 1 << i);
        for a in 0..64u32 {
            assert_eq!((bits(&set(a)), set(a).count()), (a, u64::from(a.count_ones())));
            for b in 0..64u32 {
                assert_eq!(set(a).and(&set(b)), set(a & b), "{a:b} and {b:b}");
                assert_eq!(set(a).or(&set(b)), set(a | b), "{a:b} or {b:b}");
                assert_eq!(set(a).without(&set(b)), set(a & !b), "{a:b} without {b:b}");
            }
            for most in 1..8 {
                let pieces: Vec<_> = set(a).pieces(most).collect();
                assert!(pieces.iter().all(|p| (1..=most).contains(&p.count()) && p.0.len() == 1));
                assert_eq!(pieces.iter().fold(Extents::default(), |all, p| all.or(p)), set(a));
            }
        }
    }

    fn report(segments: Option<Vec<Segment>>) -> Report {
        let pv = |uuid: &str, minor, data_start, missing| Pv {
            uuid: uuid.into(),
            path: format!("/dev/{uuid}").into(),
            dev: (259, minor),
            data_start,
            extents: 100,
            missing,
            drive: uuid.into(),
            nvme: true,
            layer: None,
        };
        let lv = Lv { name: "sbx_1".into(), uuid: "u".into(), tags: BTreeSet::new(), extents: 5, segments, places: Places::new() };
        Report {
            uuid: "vg".into(),
            tags: BTreeSet::new(),
            extent_bytes: EXTENT,
            pvs: vec![pv("a", 3, 2048, false), pv("b", 4, 4096, false), pv("gone", 5, 2048, true)],
            lvs: vec![lv],
        }
    }

    #[test]
    fn the_table_of_a_volume_follows_its_segments() {
        let segment = |pv: &str, first, len| Segment { pv: pv.into(), first, len };
        let line = |start, len, minor, offset| TableLine { start, len, dev: (259, minor), offset };
        let of = |segments| {
            let report = report(segments);
            report.table_of(&report.lvs[0])
        };
        // Two neighbours are one line; another drive is another.
        let table = of(Some(vec![segment("a", 10, 2), segment("a", 12, 1), segment("b", 0, 2)])).unwrap();
        assert_eq!(table, [line(0, 3 * 8192, 3, 2048 + 10 * 8192), line(3 * 8192, 2 * 8192, 4, 4096)]);
        let places = report(None).places_of(&table);
        assert_eq!(places, Places::from([("a".into(), Extents::new(10, 3)), ("b".into(), Extents::new(0, 2))]));
        assert!(of(None).is_err());
        assert!(of(Some(vec![])).is_err());
        assert!(of(Some(vec![segment("a", 10, 4)])).is_err(), "shorter than LVM says");
        assert!(of(Some(vec![segment("gone", 10, 5)])).is_err());
        assert!(of(Some(vec![segment("unknown", 10, 5)])).is_err());
    }
}
