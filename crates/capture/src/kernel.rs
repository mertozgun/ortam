//! A disk of this host, for `cut::Disk`.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

use crate::cut::{Device, Stat};
use crate::dm::Status;
use crate::guard::{Claim, Holds};
use crate::marker::{Counted, MINORS, Marker, PhysicalVolume};
use crate::table::{EXTENT_WORDS, Segments};
use crate::view::{Sources, View};

/// The marker and all a disk needs to be cut. One per process.
pub struct Host {
    pub(crate) marker: Marker,
    sources: Arc<Sources>,
    holds: Arc<Holds>,
}

/// A physical volume as LVM describes it: `first` is the sector of its first extent.
pub struct Source {
    pub path: PathBuf,
    pub first: u64,
    pub extents: u64,
}

impl Host {
    /// `table` is the file of the volume group `group`, which `ortam-resume@<group>` serves. Called once the node holds
    /// its group's lock: what an earlier node left in the table is freed. The marks begin here; call `self_test` before
    /// relying on them.
    pub fn start(sources: &[Source], group: &str, table: &std::path::Path) -> io::Result<Arc<Self>> {
        let files = Sources::open(sources.iter().map(|s| s.path.as_path()))?;
        let volumes: Vec<_> = files
            .numbers()
            .zip(sources)
            .map(|((major, minor), s)| PhysicalVolume { major, minor, first: s.first, extents: s.extents })
            .collect();
        let devices = std::fs::read_to_string("/proc/devices")?;
        let block = devices.split("Block devices:").nth(1).unwrap_or_default();
        let dm_major = block.lines().find_map(|l| l.trim().strip_suffix(" device-mapper")?.parse().ok());
        let dm_major = dm_major.ok_or_else(|| io::Error::other("the kernel has no device-mapper"))?;
        let holds = Holds::open(table, group)?;
        holds.forget()?;
        Ok(Arc::new(Self { marker: Marker::load(&volumes, dm_major)?, sources: Arc::new(files), holds: Arc::new(holds) }))
    }

    /// The group's table and device-mapper.
    pub fn holds(&self) -> &Arc<Holds> {
        &self.holds
    }

    /// The volume with this device-mapper UUID (`LVM-` and 64 characters), for `Disk::new`.
    pub fn volume(self: &Arc<Self>, uuid: &str) -> Volume {
        Volume { host: self.clone(), uuid: uuid.into(), minor: 0, stat: None, words: Vec::new(), watched: true, claim: AtomicU64::new(0) }
    }
}

/// The kernel reads what is in flight before the sectors.
fn read_stat(file: &File) -> io::Result<Stat> {
    const INVALID: io::ErrorKind = io::ErrorKind::InvalidData;
    let mut buffer = [0; 512];
    let len = file.read_at(&mut buffer, 0)?;
    let line = std::str::from_utf8(&buffer[..len]).map_err(|_| INVALID)?;
    let mut fields = line.split_ascii_whitespace().map(|f| f.parse::<u64>());
    // Reads: 0 to 3, writes: 4 to 7 with the sectors in 6, 8 in flight; discards: 11 to 14, the sectors in 13.
    let mut field = |skip| fields.nth(skip).and_then(Result::ok).ok_or(INVALID);
    let (written, in_flight, discarded) = (field(6)?, field(1)?, field(4)?);
    Ok(Stat { in_flight, sectors: written + discarded })
}

/// The device's statistics, while the kernel counts its I/O (`queue/iostats`, looked at now).
fn stat_of(major: u32, minor: u32) -> io::Result<File> {
    let dir = format!("/sys/dev/block/{major}:{minor}");
    if std::fs::read_to_string(format!("{dir}/queue/iostats"))?.trim() != "1" {
        return Err(io::Error::other(format!("{dir}/queue/iostats is off")));
    }
    File::open(format!("{dir}/stat"))
}

/// Sectors the device wrote and discarded since it appeared, while the kernel counts them and nothing is in flight.
pub fn written_sectors(major: u32, minor: u32) -> io::Result<u64> {
    let stat = read_stat(&stat_of(major, minor)?)?;
    if stat.in_flight != 0 {
        return Err(io::Error::other("I/O in flight"));
    }
    Ok(stat.sectors)
}

pub struct Volume {
    pub(crate) host: Arc<Host>,
    uuid: String,
    pub(crate) minor: u32,
    stat: Option<File>,
    /// The marker's first word of each extent, in the order of the disk's table.
    pub(crate) words: Vec<usize>,
    /// By `ortam-resume`: false for the self-test's volume, which a start of the node resumes.
    pub(crate) watched: bool,
    /// The table's entry of the hold, while there is one.
    claim: AtomicU64,
}

impl Volume {
    fn free(&self) {
        if let Some(claim) = Claim::from_raw(self.claim.swap(0, SeqCst)) {
            self.host.holds.table.free(claim);
        }
    }
    /// `None` only for a disk whose noting failed: it is distrusted until noted again.
    /// Word `index` of the disk's marks: `EXTENT_WORDS` per extent.
    pub(crate) fn word(&self, index: usize) -> Option<&AtomicU64> {
        self.words.get(index / EXTENT_WORDS).map(|first| &self.host.marker.bits()[first + index % EXTENT_WORDS])
    }
}

impl Device for Volume {
    fn note(&mut self) -> io::Result<(Segments, Status)> {
        let status = self.status()?;
        let table = self.table()?;
        let words: Option<Vec<_>> = table.extents().map(|(major, minor, at)| self.host.marker.word(major, minor, at)).collect();
        let words = words.ok_or_else(|| io::Error::other("a disk on extents that are not marked"))?;
        let stat = stat_of(status.major, status.minor)?;
        if status.minor >= MINORS {
            return Err(io::Error::other(format!("device {}:{} has no counter", status.major, status.minor)));
        }
        // The kernel allocates for the first read of an open file.
        read_stat(&stat)?;
        (self.words, self.stat, self.minor) = (words, Some(stat), status.minor);
        Ok((table, status))
    }
    fn table(&self) -> io::Result<Segments> {
        self.host.holds.control.table(&self.uuid)
    }
    fn status(&self) -> io::Result<Status> {
        self.host.holds.control.status(&self.uuid)
    }
    fn suspend(&self) -> io::Result<()> {
        if self.watched {
            self.claim.store(self.host.holds.table.claim(&self.uuid)?.raw(), SeqCst);
        }
        self.host.holds.control.suspend(&self.uuid).map(drop).inspect_err(|_| self.free())
    }
    fn kept(&self) -> bool {
        !self.watched || Claim::from_raw(self.claim.load(SeqCst)).is_some_and(|claim| self.host.holds.table.keep(claim))
    }
    fn resume(&self) -> io::Result<()> {
        self.host.holds.control.resume(&self.uuid)?;
        self.free();
        Ok(())
    }
    fn stat(&self) -> io::Result<Stat> {
        read_stat(self.stat.as_ref().ok_or(io::ErrorKind::NotFound)?)
    }
    fn counted(&self) -> Counted {
        self.host.marker.counted(self.minor)
    }
    fn peek(&self, index: usize) -> u64 {
        self.word(index).map_or(0, |w| w.load(SeqCst))
    }
    fn take(&self, index: usize) -> u64 {
        // Most words of a disk are empty: one that reads empty is not written to, which keeps its cache line shared
        // with the program's other CPUs. A bit set after the load is a write while the disk was held, which the
        // second look of the cut finds.
        self.word(index).map_or(0, |w| if w.load(SeqCst) == 0 { 0 } else { w.swap(0, SeqCst) })
    }
    fn poller_is_awake(&self) -> bool {
        !self.watched || self.host.holds.table.is_served()
    }
    fn flush(&self) -> io::Result<()> {
        // The disk is the node's to give to LVM after this: nothing ortam-resume decided about an earlier hold may
        // reach it later.
        if self.watched {
            self.host.holds.table.retire(&self.uuid)?;
        }
        let status = self.status()?;
        File::open(format!("/dev/block/{}:{}", status.major, status.minor))?.sync_all()
    }
    fn view(&self, table: &Arc<Segments>) -> View {
        View::new(table.clone(), self.host.sources.clone())
    }
}
