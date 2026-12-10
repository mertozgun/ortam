//! Device-mapper's calls, by UUID. Nothing here but `table` makes the kernel or this process allocate.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;

use crate::table::Segments;

const DEV_SUSPEND: u32 = 6;
const DEV_STATUS: u32 = 7;
const TABLE_CLEAR: u32 = 10;
const TABLE_STATUS: u32 = 12;

const SUSPEND: u32 = 1 << 1;
const STATUS_TABLE: u32 = 1 << 4;
const INACTIVE_PRESENT: u32 = 1 << 6;
const BUFFER_FULL: u32 = 1 << 8;
const SKIP_LOCKFS: u32 = 1 << 10;
const NOFLUSH: u32 = 1 << 11;

const HEADER: usize = size_of::<Header>();
const SPEC: usize = 40;

/// `struct dm_ioctl`.
#[repr(C)]
#[derive(Clone)]
struct Header {
    version: [u32; 3],
    data_size: u32,
    data_start: u32,
    target_count: u32,
    open_count: i32,
    flags: u32,
    event_nr: u32,
    padding: u32,
    dev: u64,
    name: [u8; 128],
    uuid: [u8; 129],
    data: [u8; 7],
}
const _: () = assert!(HEADER == 312);

impl Header {
    fn new(uuid: &str, flags: u32, data_size: usize) -> io::Result<Self> {
        let mut h = Self {
            version: [4, 0, 0],
            data_size: data_size as u32,
            data_start: HEADER as u32,
            target_count: 0,
            open_count: 0,
            flags,
            event_nr: 0,
            padding: 0,
            dev: 0,
            name: [0; 128],
            uuid: [0; 129],
            data: [0; 7],
        };
        put(&mut h.uuid, uuid)?;
        Ok(h)
    }
}

fn put(field: &mut [u8], text: &str) -> io::Result<()> {
    if text.len() >= field.len() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    field[..text.len()].copy_from_slice(text.as_bytes());
    Ok(())
}

fn text(bytes: &[u8]) -> Option<&str> {
    std::str::from_utf8(&bytes[..bytes.iter().position(|b| *b == 0)?]).ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub major: u32,
    pub minor: u32,
    pub open_count: i32,
    pub suspended: bool,
    /// A table is loaded that a resume would switch to.
    pub inactive: bool,
}

impl Status {
    fn of(h: &Header) -> Self {
        Self {
            major: libc::major(h.dev as libc::dev_t) as u32,
            minor: libc::minor(h.dev as libc::dev_t) as u32,
            open_count: h.open_count,
            suspended: h.flags & SUSPEND != 0,
            inactive: h.flags & INACTIVE_PRESENT != 0,
        }
    }
}

/// `/dev/mapper/control`.
pub struct Control(File);

impl Control {
    pub fn open() -> io::Result<Self> {
        Ok(Self(OpenOptions::new().read(true).write(true).open("/dev/mapper/control")?))
    }

    /// `at` is a `Header` followed by what its `data_size` says.
    fn call(&self, command: u32, at: *mut Header) -> io::Result<()> {
        // SAFETY: the request is _IOWR(0xfd, command, struct dm_ioctl); the kernel reads and writes `data_size` bytes
        // at `at`, which the callers own.
        let r = unsafe { libc::ioctl(self.0.as_raw_fd(), (0xC138_FD00 | command) as _, at) };
        if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    /// A call without parameters. The kernel writes its answer into the same struct, flags too: each call has its own.
    fn plain(&self, command: u32, uuid: &str, flags: u32) -> io::Result<Status> {
        self.answer(command, uuid, flags).map(|h| Status::of(&h))
    }

    fn answer(&self, command: u32, uuid: &str, flags: u32) -> io::Result<Header> {
        let mut h = Header::new(uuid, flags, HEADER)?;
        self.call(command, &mut h)?;
        Ok(h)
    }

    pub fn status(&self, uuid: &str) -> io::Result<Status> {
        self.plain(DEV_STATUS, uuid, 0)
    }

    /// The status and the device's name, which `name` holds.
    pub fn named<'a>(&self, uuid: &str, name: &'a mut [u8; 128]) -> io::Result<(Status, &'a str)> {
        let h = self.answer(DEV_STATUS, uuid, 0)?;
        *name = h.name;
        Ok((Status::of(&h), text(name).unwrap_or_default()))
    }

    /// New I/O waits, what is in flight ends, then this returns. A device that is suspended already stays so.
    pub fn suspend(&self, uuid: &str) -> io::Result<Status> {
        self.plain(DEV_SUSPEND, uuid, SUSPEND | SKIP_LOCKFS)
    }

    /// Never switches tables. The clear allocates (IMA), so it is only made if there is a table to clear.
    pub fn resume(&self, uuid: &str) -> io::Result<()> {
        if self.status(uuid)?.inactive {
            self.plain(TABLE_CLEAR, uuid, 0)?;
        }
        self.plain(DEV_SUSPEND, uuid, 0).map(drop)
    }

    /// The live table.
    pub fn table(&self, uuid: &str) -> io::Result<Segments> {
        let mut buffer = vec![0u64; 8 << 10];
        let bytes = size_of_val(&buffer[..]);
        let at: *mut Header = buffer.as_mut_ptr().cast();
        // SAFETY: the buffer is larger than a Header and aligned for it.
        unsafe { at.write(Header::new(uuid, NOFLUSH | STATUS_TABLE, bytes)?) };
        self.call(TABLE_STATUS, at)?;
        // SAFETY: initialized above, the kernel wrote into it, nothing else refers to it now.
        let (header, raw) = unsafe { ((*at).clone(), std::slice::from_raw_parts(at.cast::<u8>(), bytes)) };
        let cut = || io::Error::new(io::ErrorKind::InvalidData, "a table that does not fit");
        if header.flags & BUFFER_FULL != 0 {
            return Err(cut());
        }
        let start = header.data_start as usize;
        let mut targets = Vec::new();
        let mut offset = start;
        for _ in 0..header.target_count {
            let spec = raw.get(offset..).filter(|s| s.len() > SPEC).ok_or_else(cut)?;
            let number = |range: std::ops::Range<usize>| spec[range].iter().rev().fold(0u64, |n, b| n << 8 | u64::from(*b));
            let kind = text(&spec[24..40]).ok_or_else(cut)?;
            targets.push((number(0..8), number(8..16), kind, text(&spec[SPEC..]).ok_or_else(cut)?));
            offset = start + number(20..24) as usize;
        }
        Segments::parse(targets)
    }
}
