//! A disk as it is on the physical volumes, for reading only.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Arc;

use crate::table::Segments;

/// The physical volumes, open for reading, by device number.
pub struct Sources(Vec<(u32, u32, File)>);

impl Sources {
    pub fn open<'a>(paths: impl IntoIterator<Item = &'a Path>) -> io::Result<Self> {
        let mut files = Vec::new();
        for path in paths {
            let file = OpenOptions::new().read(true).custom_flags(libc::O_DIRECT).open(path)?;
            let meta = file.metadata()?;
            if !meta.file_type().is_block_device() {
                return Err(io::Error::other(format!("{} is not a block device", path.display())));
            }
            files.push((libc::major(meta.rdev()) as u32, libc::minor(meta.rdev()) as u32, file));
        }
        Ok(Self(files))
    }
    /// Files that stand for physical volumes, as they are: for tests with a fake `Device`.
    pub fn from_files(files: Vec<(u32, u32, File)>) -> Self {
        Self(files)
    }
    pub fn numbers(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.0.iter().map(|(major, minor, _)| (*major, *minor))
    }
}

/// One disk, as its noted table names it.
#[derive(Clone)]
pub struct View {
    table: Arc<Segments>,
    sources: Arc<Sources>,
}

impl View {
    pub fn new(table: Arc<Segments>, sources: Arc<Sources>) -> Self {
        Self { table, sources }
    }
    pub fn bytes(&self) -> u64 {
        self.table.bytes()
    }
    /// The physical volume the disk's byte at `offset` is on.
    pub fn device_at(&self, offset: u64) -> io::Result<(u32, u32)> {
        self.table.device_at(offset)
    }
    /// The physical volumes the disk is on, one for each segment of its table.
    pub fn devices(&self) -> Vec<(u32, u32)> {
        self.table.devices().collect()
    }
    /// Offset, length and the buffer aligned as `O_DIRECT` wants them.
    pub fn read(&self, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
        let mut rest = buffer;
        for piece in self.table.pieces(offset, rest.len() as u64)? {
            let (now, later) = rest.split_at_mut(piece.len as usize);
            let source = self.sources.0.iter().find(|(major, minor, _)| (*major, *minor) == (piece.major, piece.minor));
            let (_, _, file) = source.ok_or_else(|| io::Error::other("a disk on an unknown physical volume"))?;
            file.read_exact_at(now, piece.at)?;
            rest = later;
        }
        Ok(())
    }
}
