//! The linear table of one volume: the only code that turns a place on a disk into a place on a
//! physical volume, for reading and for marks.

use std::io;

pub const SECTOR: u64 = 512;
/// The marks' block: 4 KiB, a guest's page (ADR 0025, point 5).
pub const BLOCK_SECTORS: u64 = 8;
pub const BLOCK: u64 = BLOCK_SECTORS * SECTOR;
/// One LVM extent: `EXTENT_WORDS` 64-bit words of marks.
pub const EXTENT_SECTORS: u64 = 8192;
pub const EXTENT: u64 = EXTENT_SECTORS * SECTOR;
pub const EXTENT_WORDS: usize = (EXTENT_SECTORS / BLOCK_SECTORS / 64) as usize;

/// In sectors. `at` is where the segment begins on the device `major:minor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    pub start: u64,
    pub len: u64,
    pub major: u32,
    pub minor: u32,
    pub at: u64,
}

/// Whole extents, from 0 without a gap. The default is a disk of no bytes, which no range is in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Segments(Vec<Segment>);

/// Part of a range of a disk: `len` bytes at byte `at` of a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Piece {
    pub major: u32,
    pub minor: u32,
    pub at: u64,
    pub len: u64,
}

fn refuse<T>(why: String) -> io::Result<T> {
    Err(io::Error::new(io::ErrorKind::InvalidData, why))
}

impl Segments {
    /// From the targets of a live table: start, length, type, parameters.
    pub fn parse<'a>(targets: impl IntoIterator<Item = (u64, u64, &'a str, &'a str)>) -> io::Result<Self> {
        let mut segments = Vec::new();
        let mut end = 0u64;
        for (start, len, kind, parameters) in targets {
            let place = parameters.split_once(' ').and_then(|(device, at)| {
                let (major, minor) = device.split_once(':')?;
                Some((major.parse().ok()?, minor.parse().ok()?, at.parse::<u64>().ok()?))
            });
            let Some((major, minor, at)) = place.filter(|_| kind == "linear") else {
                return refuse(format!("not a linear target: {kind} {parameters}"));
            };
            let whole = len > 0 && len.is_multiple_of(EXTENT_SECTORS) && start == end;
            let Some(next) = end.checked_add(len).filter(|e| whole && *e <= i64::MAX as u64 / SECTOR && at <= i64::MAX as u64 / SECTOR - len) else {
                return refuse(format!("a segment that is not whole extents in a row: {start} {len} {at}"));
            };
            end = next;
            segments.push(Segment { start, len, major, minor, at });
        }
        if segments.is_empty() { refuse("no table".into()) } else { Ok(Self(segments)) }
    }

    pub fn bytes(&self) -> u64 {
        self.0.last().map_or(0, |s| (s.start + s.len) * SECTOR)
    }

    /// The device and the sector on it where each extent of the disk begins, in order.
    pub fn extents(&self) -> impl Iterator<Item = (u32, u32, u64)> + '_ {
        self.0.iter().flat_map(|s| (0..s.len / EXTENT_SECTORS).map(|e| (s.major, s.minor, s.at + e * EXTENT_SECTORS)))
    }

    /// The physical volumes (major, minor) of its segments, in order, one for each segment.
    pub fn devices(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.0.iter().map(|s| (s.major, s.minor))
    }

    /// The physical volume (major, minor) the byte at `offset` is on.
    pub fn device_at(&self, offset: u64) -> io::Result<(u32, u32)> {
        let piece = self.pieces(offset, 1)?.next().ok_or_else(|| io::Error::other(format!("no segment at {offset}")))?;
        Ok((piece.major, piece.minor))
    }

    /// Where `len` bytes at byte `offset` of the disk are, in order. Nothing outside the disk is ever named.
    pub fn pieces(&self, offset: u64, len: u64) -> io::Result<impl Iterator<Item = Piece> + '_> {
        let Some(end) = offset.checked_add(len).filter(|e| *e <= self.bytes()) else {
            return refuse(format!("{len} bytes at {offset} of a disk of {}", self.bytes()));
        };
        Ok(self.0.iter().filter_map(move |s| {
            let (first, last) = (s.start * SECTOR, (s.start + s.len) * SECTOR);
            let (from, to) = (offset.max(first), end.min(last));
            (from < to).then(|| Piece { major: s.major, minor: s.minor, at: s.at * SECTOR + from - first, len: to - from })
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(lines: &[(u64, u64, &str)]) -> io::Result<Segments> {
        Segments::parse(lines.iter().map(|(s, l, p)| (*s, *l, "linear", *p)))
    }

    /// Each byte is on the volume of its segment, at both ends of a segment too; a byte past the
    /// disk is on none.
    #[test]
    fn a_byte_is_on_the_volume_of_its_segment() {
        let table = of(&[(0, 8192, "259:1 2048"), (8192, 16384, "9:0 8194048"), (24576, 8192, "259:1 10240")]).unwrap();
        assert_eq!(table.device_at(0).unwrap(), (259, 1));
        assert_eq!(table.device_at(EXTENT - 1).unwrap(), (259, 1));
        assert_eq!(table.device_at(EXTENT).unwrap(), (9, 0));
        assert_eq!(table.device_at(3 * EXTENT - 1).unwrap(), (9, 0));
        assert_eq!(table.device_at(3 * EXTENT).unwrap(), (259, 1));
        assert_eq!(table.device_at(4 * EXTENT - 1).unwrap(), (259, 1));
        assert!(table.device_at(4 * EXTENT).is_err());
        assert!(Segments::default().device_at(0).is_err());
    }

    #[test]
    fn only_whole_linear_extents_in_a_row_are_a_table() {
        assert!(of(&[(0, 8192, "259:1 2048"), (8192, 16384, "9:0 8194048")]).is_ok());
        for bad in [
            vec![],
            vec![(0, 0, "259:1 0")],
            vec![(0, 4096, "259:1 0")],
            vec![(8192, 8192, "259:1 0")],
            vec![(0, 8192, "259:1 0"), (16384, 8192, "259:1 0")],
            vec![(0, 8192, "259:1 0"), (0, 8192, "259:1 0")],
            vec![(0, 8192, "259:1")],
            vec![(0, 8192, "/dev/sda 0")],
            vec![(0, 8192, "259:1 -1")],
            vec![(0, 8192, "259:1 0 extra")],
            vec![(0, 8192, "259:1 18446744073709551615")],
            vec![(0, u64::MAX - 8191, "259:1 0"), (u64::MAX - 8191, 8192, "259:1 0")],
        ] {
            assert!(of(&bad).is_err(), "{bad:?}");
        }
        assert!(Segments::parse([(0, 8192, "crypt", "259:1 0")]).is_err());
    }

    #[test]
    fn a_range_is_split_where_the_table_is() {
        let t = of(&[(0, 8192, "259:1 2048"), (8192, 16384, "9:0 100000"), (24576, 8192, "259:1 10240")]).unwrap();
        assert_eq!(t.bytes(), 16 << 20);
        let p = |o, l| t.pieces(o, l).unwrap().map(|p| (p.minor, p.at, p.len)).collect::<Vec<_>>();
        assert_eq!(p(0, 512), [(1, 2048 * 512, 512)]);
        assert_eq!(p(EXTENT - 512, 1024), [(1, (2048 + 8191) * 512, 512), (0, 100_000 * 512, 512)]);
        assert_eq!(p(EXTENT, EXTENT), [(0, 100_000 * 512, EXTENT)]);
        assert_eq!(p(0, 16 << 20), [(1, 2048 * 512, EXTENT), (0, 100_000 * 512, 2 * EXTENT), (1, 10240 * 512, EXTENT)]);
        assert_eq!(p(16 << 20, 0), []);
        for (o, l) in [(16 << 20, 1), ((16 << 20) - 512, 1024), (u64::MAX, 2), (0, u64::MAX)] {
            assert!(t.pieces(o, l).is_err());
        }
        assert_eq!(t.extents().map(|(_, m, s)| (m, s)).collect::<Vec<_>>(), [(1, 2048), (0, 100_000), (0, 108_192), (1, 10240)]);
    }

    /// Against the definition, byte by byte of the sectors at the edges, over random tables.
    #[test]
    fn no_range_names_a_place_the_table_does_not() {
        let mut r = 88172645463325252u64;
        let mut random = move |n: u64| {
            r ^= r << 13;
            r ^= r >> 7;
            r ^= r << 17;
            r % n
        };
        for _ in 0..300 {
            let mut lines = Vec::new();
            let mut start = 0;
            for _ in 0..1 + random(6) {
                let len = (1 + random(4)) * EXTENT_SECTORS;
                lines.push((start, len, format!("{}:{} {}", 253 + random(3), random(300), random(1 << 30) * 8)));
                start += len;
            }
            let t = Segments::parse(lines.iter().map(|(s, l, p)| (*s, *l, "linear", p.as_str()))).unwrap();
            let place = |byte: u64| {
                let (s, _, p) = lines.iter().find(|(s, l, _)| byte / 512 >= *s && byte / 512 < s + l).unwrap();
                let (dev, at) = p.split_once(' ').unwrap();
                (dev.to_string(), at.parse::<u64>().unwrap() * 512 + byte - s * 512)
            };
            for _ in 0..50 {
                let offset = random(t.bytes() / 512) * 512;
                let len = random((t.bytes() - offset) / 512 + 1) * 512;
                let mut at = offset;
                for p in t.pieces(offset, len).unwrap() {
                    let dev = format!("{}:{}", p.major, p.minor);
                    assert_eq!(place(at), (dev.clone(), p.at));
                    assert_eq!(place(at + p.len - 512), (dev, p.at + p.len - 512));
                    at += p.len;
                }
                assert_eq!(at, offset + len);
            }
        }
    }
}
