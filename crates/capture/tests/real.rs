//! On a real kernel, as root: `cargo test -p ortam-capture --test real -- --ignored --test-threads=1`. Needs lvm2 and
//! mdadm. Everything is made in a volume group of the run's own (`captest<pid>`) on loop devices over sparse files in
//! `CAPTURE_DIR` (default `/var/tmp`), every device-mapper device and file is named after it, and the run removes what
//! it made and nothing else.
#![cfg(target_os = "linux")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, OnceLock};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

use ortam_capture::cut::{Blocks, Cut, Device, Disk, Known, LONGEST_HOLD, LastCopy, Refused, Stat};
use ortam_capture::dm::{Control, Status};
use ortam_capture::guard::{Table, boot_ms};
use ortam_capture::kernel::{Host, Source, Volume, written_sectors};
use ortam_capture::marker::Counted;
use ortam_capture::pinned::{Countdown, pin_thread};
use ortam_capture::table::{BLOCK, EXTENT_WORDS, Segments};
use ortam_capture::view::View;

const MIB: u64 = 1 << 20;
const KIB: u64 = 1 << 10;
/// The run's name: its volume group's, and the start of every name it gives. A node process it starts is told it.
fn run() -> &'static str {
    static RUN: OnceLock<String> = OnceLock::new();
    RUN.get_or_init(|| std::env::var("CAPTURE_RUN").unwrap_or_else(|_| format!("captest{}", std::process::id())))
}
/// Something a run made, recorded right after it was made.
enum Made {
    Rules(String),
    Dir(String),
    Loop(String),
    Node(String),
    Md(String),
    Pvs(Vec<String>),
    Group,
    Volume(String),
    Device(String),
}

/// What a run made, removed in the reverse order it was made, and nothing else.
#[derive(Default)]
struct Removed {
    moving: Arc<AtomicBool>,
    made: std::sync::Mutex<Vec<Made>>,
}
impl Removed {
    fn made(&self, made: Made) {
        self.made.lock().unwrap().push(made);
    }
    /// Writes a file that must not be there yet (one that is, is somebody else's).
    fn rules(&self, path: String, content: &str) {
        use std::io::Write;
        let mut file = OpenOptions::new().write(true).create_new(true).open(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        self.made(Made::Rules(path));
        file.write_all(content.as_bytes()).unwrap();
        sh("udevadm control --reload");
    }
}
impl Drop for Removed {
    fn drop(&mut self) {
        self.moving.store(false, SeqCst);
        let made = std::mem::take(&mut *self.made.lock().unwrap_or_else(|e| e.into_inner()));
        for made in made.into_iter().rev() {
            let _ = match made {
                Made::Device(name) => try_sh(&format!("dmsetup remove --noudevsync --retry {name}")),
                // A volume a test left held, or with a table that waits, is resumed as it is first.
                Made::Volume(name) => try_sh(&format!("dmsetup clear {VG}-{name}; dmsetup resume {VG}-{name}; lvremove -qq -fy {VG}/{name}")),
                // Also a volume whose lvcreate failed after it was made: the group is the run's.
                Made::Group => try_sh(&format!("vgremove -qq -fy {VG}")),
                Made::Pvs(pvs) => try_sh(&format!("pvremove -qq -ffy {}", pvs.join(" "))),
                // Something may still look into the array a moment after its label went.
                Made::Md(md) => try_sh(&format!("for i in $(seq 20); do mdadm --stop --quiet {md} && break; sleep 0.1; done")),
                Made::Loop(device) => try_sh(&format!("losetup -d {device}")),
                Made::Node(node) => std::fs::remove_file(&node).map(|()| String::new()).map_err(|e| e.to_string()),
                Made::Dir(dir) => std::fs::remove_dir_all(&dir).map(|()| String::new()).map_err(|e| e.to_string()),
                Made::Rules(path) => std::fs::remove_file(&path).map_err(|e| e.to_string()).and_then(|()| try_sh("udevadm control --reload")),
            };
        }
    }
}

/// The run's name and a suffix, in a format string.
struct Ours(&'static str);
impl std::fmt::Display for Ours {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}{}", run(), self.0)
    }
}
const VG: Ours = Ours("");
/// A device whose reads and writes wait 4 s: a drive that is slow to answer.
const DELAY: Ours = Ours("_delay");
/// These tests run on kernels that are not qualified yet, to qualify them.
const ANY_KERNEL: &[&str] = &[""];

/// Allocations of threads that asked for it, while the watched device is suspended.
struct Watching;
thread_local!(static WATCHED: Cell<bool> = const { Cell::new(false) });
static HELD_ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static HELD: AtomicBool = AtomicBool::new(false);
// SAFETY: passes everything on to the system's allocator.
unsafe impl GlobalAlloc for Watching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if WATCHED.try_with(Cell::get).unwrap_or(false) && HELD.load(SeqCst) {
            HELD_ALLOCATIONS.fetch_add(1, SeqCst);
        }
        // SAFETY: as the caller promised.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        // SAFETY: as the caller promised.
        unsafe { System.dealloc(at, layout) }
    }
}
#[global_allocator]
static ALLOCATOR: Watching = Watching;

fn try_sh(command: &str) -> Result<String, String> {
    let o = Command::new("sh").args(["-c", command]).stdin(Stdio::null()).output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
    if o.status.success() { Ok(out) } else { Err(format!("{command}: {}", String::from_utf8_lossy(&o.stderr))) }
}
fn sh(command: &str) -> String {
    try_sh(command).unwrap()
}

#[repr(align(4096))]
#[derive(Clone)]
struct Page(#[allow(dead_code)] [u8; 4096]);
struct Buffer(Vec<Page>);
impl Buffer {
    fn new(bytes: u64) -> Self {
        Self(vec![Page([0; 4096]); bytes.div_ceil(4096) as usize])
    }
    fn bytes(&mut self) -> &mut [u8] {
        // SAFETY: the pages are plain bytes.
        unsafe { std::slice::from_raw_parts_mut(self.0.as_mut_ptr().cast(), self.0.len() * 4096) }
    }
}

struct Random(u64);
impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

/// Four physical volumes: a whole device, one with a minor above 255, a partition, a mirror.
struct Group {
    dir: String,
    pvs: Vec<String>,
    /// The mirror's device, `/dev/md<n>`.
    md: String,
    host: Arc<Host>,
    /// Dropped after `host`, which holds the physical volumes open.
    removed: Removed,
}
/// Serves the table as `ortam-resume` would, except that it resumes nothing, while `moving`.
fn beat(table: &Path, group: &str, moving: Arc<AtomicBool>) {
    let table = Table::serve(table, group).unwrap();
    table.beat(boot_ms());
    std::thread::spawn(move || {
        while moving.load(SeqCst) {
            table.beat(boot_ms());
            std::thread::sleep(Duration::from_millis(50));
        }
    });
}

impl Group {
    /// With `awake`, this process serves the table, and nothing resumes a disk that stays held.
    fn new(awake: bool) -> Self {
        let removed = Removed::default();
        // As deploy/host-prepare.sh's `59-ortam-<group>.rules`: udev's `blkid` would wait on a suspended disk and hold it
        // open. Only this run's volumes. 56-lvm.rules names their group.
        removed.rules(
            format!("/run/udev/rules.d/59-{VG}.rules"),
            &format!("SUBSYSTEM==\"block\", ACTION!=\"remove\", ENV{{DM_VG_NAME}}==\"{VG}\", ENV{{DM_UDEV_DISABLE_DISK_RULES_FLAG}}=\"1\", ENV{{DM_UDEV_DISABLE_OTHER_RULES_FLAG}}=\"1\", OPTIONS:=\"nowatch\"\n"),
        );
        let dir = sh(&format!("mktemp -d ${{CAPTURE_DIR:-/var/tmp}}/{VG}.XXXXXX"));
        removed.made(Made::Dir(dir.clone()));
        let image = |name: &str| sh(&format!("truncate -s 1G {dir}/{name} && echo {dir}/{name}"));
        let device = |name: &str| {
            let device = sh(&format!("losetup --show -P -f {}", image(name)));
            removed.made(Made::Loop(device.clone()));
            device
        };
        let (whole, parted, left, right) = (device("a"), device("c"), device("d"), device("e"));
        // The first loop device above minor 255 that is free.
        // A node made here, and not used, goes at once; one used is said so.
        let found = sh(&format!(
            "for n in $(seq 300 340); do m=0; [ -b /dev/loop$n ] || {{ mknod /dev/loop$n b 7 $n && m=1; }}; if losetup /dev/loop$n {} 2>/dev/null; then echo /dev/loop$n $m; break; elif [ $m = 1 ]; then rm /dev/loop$n; fi; done; true",
            image("b")
        ));
        let (high, node) = found.split_once(' ').expect("no loop device above minor 255 is free");
        let high = high.to_string();
        if node == "1" {
            removed.made(Made::Node(high.clone()));
        }
        removed.made(Made::Loop(high.clone()));
        sh(&format!("echo 'start=2048, size=2000000' | sfdisk -q {parted} && udevadm settle"));
        // Named after the run; mdadm refuses a name that is taken.
        sh(&format!("mdadm --create --run --quiet --level=1 --raid-devices=2 --bitmap=none --metadata=1.2 --assume-clean /dev/md/{VG} {left} {right}"));
        removed.made(Made::Md(format!("/dev/md/{VG}")));
        let md = sh(&format!("udevadm settle; readlink -e /dev/md/{VG}"));
        let pvs = vec![whole.clone(), high.clone(), format!("{parted}p1"), md.clone()];
        sh(&format!("pvcreate -qffy {}", pvs.join(" ")));
        removed.made(Made::Pvs(pvs.clone()));
        sh(&format!("vgcreate -q {VG} {}", pvs.join(" ")));
        removed.made(Made::Group);
        let sources = Self::sources(&pvs);
        let table = PathBuf::from(format!("{dir}/table"));
        let host = Host::start(&sources, run(), &table).expect("the marker loads");
        removed.moving.store(awake, SeqCst);
        if awake {
            beat(&table, run(), removed.moving.clone());
        }
        Self { dir, pvs, md, host, removed }
    }
    fn sources(pvs: &[String]) -> Vec<Source> {
        let field = |pv: &str, name: &str| sh(&format!("pvs --noheadings --units s --nosuffix -o {name} {pv}")).parse().unwrap();
        pvs.iter().map(|pv| Source { path: pv.into(), first: field(pv, "pe_start"), extents: field(pv, "pv_pe_count") }).collect()
    }
    fn table(&self) -> String {
        format!("{}/table", self.dir)
    }
    /// `segments`: the physical volume and the extents on it.
    fn volume(&self, name: &str, segments: &[(usize, u64)]) -> PathBuf {
        let (pv, extents) = segments[0];
        sh(&format!("lvcreate -qq -y -Wn -Zn -l {extents} -n {name} {VG} {}", self.pvs[pv]));
        self.removed.made(Made::Volume(name.into()));
        for (pv, extents) in &segments[1..] {
            sh(&format!("lvextend -qq -l +{extents} {VG}/{name} {}", self.pvs[*pv]));
        }
        let path = PathBuf::from(format!("/dev/{VG}/{name}"));
        sh(&format!("dd if=/dev/zero of={} bs=1M oflag=direct status=none || true; udevadm settle", path.display()));
        path
    }
    fn uuid(&self, name: &str) -> String {
        sh(&format!("dmsetup info -c --noheadings -o uuid {VG}-{name}"))
    }
    fn disk(&self, name: &str) -> Disk<Volume> {
        sh("udevadm settle");
        let mut disk = Disk::new(self.host.volume(&self.uuid(name))).unwrap();
        disk.begin(Known::Base).unwrap();
        disk
    }
}
fn open(path: &Path) -> File {
    OpenOptions::new().read(true).write(true).custom_flags(libc::O_DIRECT).open(path).unwrap()
}
fn minor(path: &Path) -> u32 {
    libc::minor(std::fs::metadata(path).unwrap().rdev()) as u32
}

const BLKDISCARD: u32 = 0x1277;
const BLKZEROOUT: u32 = 0x127f;
fn range(file: &File, request: u32, offset: u64, len: u64) {
    let argument = [offset, len];
    // SAFETY: takes two u64.
    let r = unsafe { libc::ioctl(file.as_raw_fd(), request as _, argument.as_ptr()) };
    assert_eq!(r, 0, "{}", io::Error::last_os_error());
}

/// Writes of all kinds at random places until told to stop.
struct Writer {
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
    writes: Arc<AtomicU64>,
}
impl Writer {
    fn start(path: &Path, seed: u64, threads: u64, pause: Duration) -> Self {
        let (stop, writes) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicU64::new(0)));
        // Owned as each thread starts: one that fails to start ends the others.
        let mut writer = Self { threads: Vec::new(), stop: stop.clone(), writes: writes.clone() };
        for t in 0..threads {
            let (stop, writes, path) = (stop.clone(), writes.clone(), path.to_path_buf());
            writer.threads.push(std::thread::spawn(move || {
                let file = open(&path);
                let bytes = sh(&format!("blockdev --getsize64 {}", path.display())).parse::<u64>().unwrap();
                let mut random = Random(seed * 7919 + t + 1);
                let mut buffer = Buffer::new(MIB);
                while !stop.load(SeqCst) {
                    let len = match random.below(4) {
                        0 => 512 * (1 + random.below(8)),
                        1 => 512 * (1 + random.below(2048)),
                        _ => 4096,
                    };
                    let offset = random.below((bytes - len) / 512 + 1) * 512;
                    let fill = random.below(1 << 60).to_le_bytes();
                    for part in buffer.bytes()[..len as usize].as_chunks_mut::<512>().0 {
                        part[..8].copy_from_slice(&fill);
                    }
                    match random.below(20) {
                        0 => range(&file, BLKDISCARD, offset, len),
                        1 => range(&file, BLKZEROOUT, offset, len),
                        2 => file.sync_data().unwrap(),
                        _ => file.write_all_at(&buffer.bytes()[..len as usize], offset).unwrap(),
                    }
                    writes.fetch_add(1, SeqCst);
                    if !pause.is_zero() {
                        std::thread::sleep(pause);
                    }
                }
            }));
        }
        writer
    }
    fn stop(mut self) -> u64 {
        self.stop.store(true, SeqCst);
        self.threads.drain(..).for_each(|t| t.join().unwrap());
        self.writes.load(SeqCst)
    }
}
impl Drop for Writer {
    fn drop(&mut self) {
        self.stop.store(true, SeqCst);
        self.threads.drain(..).for_each(|t| drop(t.join()));
    }
}

/// Copies blocks into an image of the disk, and, if asked to, compares the whole image with the held disk.
struct Image {
    view: View,
    bytes: Vec<u8>,
    buffer: Buffer,
    /// Blocks that differed from the held disk, if compared.
    compare: bool,
    differing: Option<BTreeSet<u64>>,
    /// For each block, the copy (a count of `copy` calls) that last read it; and what differed, sector by sector.
    copied: Vec<u32>,
    copies: u32,
    detail: Vec<String>,
}
impl Image {
    fn new(view: View) -> Self {
        let bytes = vec![0; view.bytes() as usize];
        let copied = vec![0; (view.bytes() / BLOCK) as usize];
        Self { view, bytes, buffer: Buffer::new(MIB), compare: false, differing: None, copied, copies: 0, detail: Vec::new() }
    }
    /// Each run of blocks side by side, up to a MiB, in one read, as the save engine copies them.
    fn copy(&mut self, blocks: &Blocks) {
        self.copies += 1;
        let mut run: Option<(u64, u64)> = None;
        for block in blocks.iter().map(Some).chain([None]) {
            match (run, block) {
                (Some((first, n)), Some(b)) if b == first + n && (n + 1) * BLOCK <= MIB => run = Some((first, n + 1)),
                (Some((first, n)), _) => {
                    let (at, len) = ((first * BLOCK) as usize, (n * BLOCK) as usize);
                    self.view.read(first * BLOCK, &mut self.buffer.bytes()[..len]).unwrap();
                    self.bytes[at..at + len].copy_from_slice(&self.buffer.bytes()[..len]);
                    (first..first + n).for_each(|b| self.copied[b as usize] = self.copies);
                    run = block.map(|b| (b, 1));
                }
                (None, b) => run = b.map(|b| (b, 1)),
            }
        }
    }
    fn read_all(&mut self) {
        for (offset, part) in (0..).step_by(MIB as usize).zip(self.bytes.as_chunks_mut::<{ MIB as usize }>().0) {
            self.view.read(offset, self.buffer.bytes()).unwrap();
            part.copy_from_slice(self.buffer.bytes());
        }
    }
    fn check(&mut self) {
        let mut differing = BTreeSet::new();
        for offset in (0..self.view.bytes()).step_by(MIB as usize) {
            self.view.read(offset, self.buffer.bytes()).unwrap();
            for (i, part) in self.buffer.bytes().chunks(BLOCK as usize).enumerate() {
                let at = offset as usize + i * BLOCK as usize;
                if self.bytes[at..at + BLOCK as usize] != *part {
                    differing.insert(at as u64 / BLOCK);
                    let sectors: Vec<String> = (0..(BLOCK / 512) as usize)
                        .filter(|k| self.bytes[at + k * 512..at + k * 512 + 512] != part[k * 512..k * 512 + 512])
                        .map(|k| format!("{k}:{:x?}/{:x?}", &self.bytes[at + k * 512..at + k * 512 + 8], &part[k * 512..k * 512 + 8]))
                        .collect();
                    self.detail.push(format!("block {} copied at {} of {}: sectors {sectors:?}", at as u64 / BLOCK, self.copied[at / BLOCK as usize], self.copies));
                }
            }
        }
        self.differing = Some(differing);
    }
}
impl LastCopy for Image {
    fn fits(&mut self, _: &Blocks) -> bool {
        true
    }
    fn start(&mut self, blocks: &Blocks) {
        self.copy(blocks);
        if self.compare {
            self.check();
        }
    }
    fn done_by(&mut self, _: Instant) -> Option<io::Result<()>> {
        Some(Ok(()))
    }
}

/// One save: two rounds and the saved point. Returns its cut.
fn save(disk: &mut Disk<Volume>, committed: Option<[u8; 16]>, image: &mut Image) -> Result<u64, Refused> {
    let unknown = disk.dirty_since_boot_unknown();
    let mut settled = disk.settle(committed).0;
    for first in [true, false] {
        match settled.cut(first)? {
            // As a compare: everything is read after the cut that starts the marks over.
            Cut::Round { .. } if first && unknown => image.read_all(),
            Cut::Round { blocks, .. } => image.copy(&blocks),
            Cut::Final { .. } => panic!("a saved point nobody asked for"),
        }
    }
    image.compare = true;
    match settled.cut_and_copy(false, image, Duration::from_secs(60))? {
        Cut::Final { cut, .. } => Ok(cut),
        Cut::Round { .. } => panic!("no saved point"),
    }
}

/// The marks of a fresh cut of everything written since `begin`.
fn marks(disk: &mut Disk<Volume>) -> BTreeSet<u64> {
    match disk.settle(None).0.cut(true).unwrap() {
        Cut::Round { blocks, .. } => blocks.iter().collect(),
        Cut::Final { .. } => panic!(),
    }
}

#[test]
#[ignore = "root"]
fn marks_are_where_the_table_says_and_nowhere_else() {
    let group = Group::new(true);
    let layouts: [&[(usize, u64)]; 6] =
        [&[(0, 8)], &[(1, 8)], &[(2, 8)], &[(3, 8)], &[(0, 1), (1, 2), (2, 1), (3, 2), (0, 2)], &[(2, 3), (3, 3), (2, 2)]];
    let mut disks: Vec<_> = layouts
        .iter()
        .enumerate()
        .map(|(i, segments)| {
            let name = format!("sbx_{i}");
            let path = group.volume(&name, segments);
            (group.disk(&name), path)
        })
        .collect();
    const EXTENT: u64 = 4 * MIB;
    let writes = [
        (0, 512),
        (BLOCK - 512, 1024),
        (3 * BLOCK + 512, 512),
        (EXTENT - 512, 1024),
        (2 * EXTENT - 4096, 8192),
        (3 * EXTENT, EXTENT),
        (4 * EXTENT + 32 * KIB, 3 * EXTENT),
        (8 * EXTENT - 512, 512),
    ];
    let mut buffer = Buffer::new(3 * EXTENT);
    for written in 0..disks.len() {
        let file = open(&disks[written].1);
        let mut want = BTreeSet::new();
        let mut touch = |offset: u64, len: u64| want.extend(offset / BLOCK..=(offset + len - 1) / BLOCK);
        let before = disks[written].0.device().counted();
        for (offset, len) in writes {
            file.write_all_at(&buffer.bytes()[..len as usize], offset).unwrap();
            touch(offset, len);
        }
        // As they were tested at 64 KiB: a discard below the device's granularity may be dropped whole.
        range(&file, BLKDISCARD, 2 * EXTENT + 320 * KIB, 128 * KIB);
        touch(2 * EXTENT + 320 * KIB, 128 * KIB);
        range(&file, BLKZEROOUT, EXTENT + 1280 * KIB + 4096, EXTENT);
        touch(EXTENT + 1280 * KIB + 4096, EXTENT);
        let sectors = (writes.iter().map(|w| w.1).sum::<u64>() + 128 * KIB + EXTENT) / 512;
        let after = disks[written].0.device().counted();
        assert_eq!((after.sectors - before.sectors, after.lost), (sectors, 0));
        assert_eq!(marks(&mut disks[written].0), want, "{:?}", layouts[written]);
        for (other, (disk, _)) in disks.iter_mut().enumerate() {
            if other > written {
                assert!(marks(disk).is_empty(), "a write of {written} marked {other}");
            }
        }
    }
}

#[test]
#[ignore = "root"]
fn the_self_test_passes_on_every_kind_of_physical_volume_and_notices_a_wrong_one() {
    let group = Group::new(true);
    for pv in 0..4 {
        let name = format!("probe{pv}");
        group.volume(&name, &[(pv, 4)]);
        group.host.self_test(&group.uuid(&name), ANY_KERNEL).unwrap();
        group.host.self_test(&group.uuid(&name), ANY_KERNEL).unwrap();
    }
    // A kernel that is not on the list.
    assert!(group.host.self_test(&group.uuid("probe0"), &["sparc64 "]).is_err());
    // The first extent is an extent further on: marks would belong to other extents, or to none.
    let mut sources = Group::sources(&group.pvs);
    for s in &mut sources {
        s.first += 128;
    }
    let wrong = Host::start(&sources, run(), Path::new(&group.table())).unwrap();
    assert!(wrong.self_test(&group.uuid("probe0"), ANY_KERNEL).is_err());
    // A physical volume nobody named.
    let wrong = Host::start(&Group::sources(&group.pvs[1..]), run(), Path::new(&group.table())).unwrap();
    assert!(wrong.self_test(&group.uuid("probe0"), ANY_KERNEL).is_err());
}

/// 300 saves of a disk of five segments beside writers of every kind; each saved point is compared with the disk while
/// it is held. A third of the saves is not committed, and a few disks' marks are broken on purpose in between.
#[test]
#[ignore = "root"]
fn saves_are_the_disk_at_their_cut() {
    let saves: u64 = std::env::var("CAPTURE_SAVES").map_or(300, |n| n.parse().unwrap());
    let group = Group::new(true);
    // `CAPTURE_LAYOUT=pv:extents,...` for the disk under test, `CAPTURE_BESIDE=` for the other one.
    let layout = |name: &str, default: &str| -> Vec<(usize, u64)> {
        let text = std::env::var(name).unwrap_or_else(|_| default.into());
        text.split(',').map(|p| p.split_once(':').map(|(a, b)| (a.parse().unwrap(), b.parse().unwrap())).unwrap()).collect()
    };
    // No md segment by default: md's two halves differ after a write and a write-zeroes of the same place at once
    // (measured), and a read then gets either; `CAPTURE_LAYOUT=0:4,1:3,2:5,3:4,0:2` puts one in.
    let path = group.volume("sbx_a", &layout("CAPTURE_LAYOUT", "0:4,1:3,2:5,1:4,0:2"));
    let other = group.volume("sbx_b", &layout("CAPTURE_BESIDE", "0:2,2:2"));
    let mut disk = group.disk("sbx_a");
    let (writer, beside) = (Writer::start(&path, 1, 3, Duration::from_micros(300)), Writer::start(&other, 2, 1, Duration::ZERO));
    let mut image = Image::new(disk.settle(None).0.view());
    let (mut committed, mut stored) = (None, image.bytes.clone());
    for n in 1..=saves {
        image.bytes.copy_from_slice(&stored);
        let cut = match save(&mut disk, committed, &mut image) {
            // Where the kernel skips the program now and then (7.0): refused, and the next save compares.
            Err(Refused::Untrusted(why)) if std::env::var_os("CAPTURE_TOLERATE").is_some() => {
                println!("save {n}: {why}; program {:?}", program_info());
                continue;
            }
            cut => cut.unwrap(),
        };
        if image.differing != Some(BTreeSet::new()) {
            let live: Vec<_> = image.differing.iter().flatten().map(|b| disk.device().peek((b / 64) as usize) >> (b % 64) & 1).collect();
            // Do the mirror's two halves agree? md compares them, and counts the sectors that differ.
            let md = try_sh(&format!("cd /sys/block/{}/md && echo check > sync_action && sleep 1 && while [ \"$(cat sync_action)\" != idle ]; do sleep 0.2; done; echo mismatch_cnt $(cat mismatch_cnt)", group.md.trim_start_matches("/dev/"))).unwrap_or_default();
            panic!("save {n}: differing {:?}, marked now {live:?}, program {:?}, {:?}, md: {md}", image.differing, program_info(), image.detail);
        }
        let target = (u128::from(n)).to_le_bytes();
        let (settled, _) = disk.settle(committed);
        if n % 3 == 0 {
            continue;
        }
        settled.uploaded(target, cut);
        if n % 7 == 0 {
            // Uploaded, and Control names the one before.
            disk.settle(committed);
            continue;
        }
        committed = Some(target);
        stored.copy_from_slice(&image.bytes);
    }
    let writes = writer.stop() + beside.stop();
    println!("{saves} saves beside {writes} writes: no block differed");
}

#[test]
#[ignore = "root"]
fn a_mark_that_is_missing_is_found_by_the_compare_and_a_count_that_is_wrong_by_the_cut() {
    let group = Group::new(true);
    let path = group.volume("sbx_a", &[(0, 4), (3, 4)]);
    let mut disk = group.disk("sbx_a");
    let writer = Writer::start(&path, 3, 1, Duration::from_millis(1));
    let mut image = Image::new(disk.settle(None).0.view());
    // The teeth of `saves_are_the_disk_at_their_cut`: marks taken away between two rounds, counts right.
    let mut caught = 0;
    for n in 0..10u8 {
        let cut = save(&mut disk, None, &mut image).unwrap();
        assert_eq!(image.differing, Some(BTreeSet::new()));
        disk.settle(None).0.uploaded([n; 16], cut);
        std::thread::sleep(Duration::from_millis(50));
        let taken: u32 = (0..8 * EXTENT_WORDS).map(|w| disk.device().take(w).count_ones()).sum();
        assert!(taken > 0);
        save(&mut disk, Some([n; 16]), &mut image).unwrap();
        caught += usize::from(!image.differing.as_ref().unwrap().is_empty());
        disk.settle(None);
        image.read_all();
    }
    assert!(caught >= 8, "{caught} of 10");
    writer.stop();
    drop(disk);
    // An inactive table, another device number, a device that is suspended, a disk that something has open.
    let mut disk = group.disk("sbx_a");
    let device = format!("{VG}-sbx_a");
    let table = sh(&format!("dmsetup table {device}"));
    sh(&format!("dmsetup suspend {device}"));
    assert!(matches!(disk.settle(None).0.cut(true), Err(Refused::Busy(_))));
    assert!(!disk.dirty_since_boot_unknown());
    sh(&format!("dmsetup resume {device}"));
    sh(&format!("printf '%s\\n' '{table}' | dmsetup load {device}"));
    assert!(matches!(disk.settle(None).0.cut(true), Err(Refused::Untrusted(_))));
    assert!(disk.dirty_since_boot_unknown());
    assert!(disk.begin(Known::Base).is_err());
    sh(&format!("dmsetup clear {device}"));
    let held = open(&path);
    assert!(disk.begin(Known::Base).is_err());
    assert!(matches!(disk.settle(None).0.at_rest(), Err(Refused::Busy(_))));
    drop(held);
    disk.begin(Known::Base).unwrap();
    assert_eq!(disk.settle(None).0.at_rest().unwrap().unwrap().count(), 0);
}

/// What a disk wrote and discarded is read only while the kernel counts it, looked at on every read.
#[test]
#[ignore = "root"]
fn written_sectors_are_read_only_while_the_kernel_counts_them() {
    let group = Group::new(true);
    let path = group.volume("sbx_a", &[(0, 4)]);
    let rdev = std::fs::metadata(&path).unwrap().rdev();
    let (major, minor) = (libc::major(rdev) as u32, libc::minor(rdev) as u32);
    let before = written_sectors(major, minor).unwrap();
    open(&path).write_all_at(&Buffer::new(4096).bytes()[..4096], 0).unwrap();
    assert_eq!(written_sectors(major, minor).unwrap(), before + 8);
    let iostats = format!("/sys/dev/block/{major}:{minor}/queue/iostats");
    std::fs::write(&iostats, "0").unwrap();
    let uncounted = written_sectors(major, minor);
    std::fs::write(&iostats, "1").unwrap();
    assert!(uncounted.is_err(), "read while the kernel does not count");
}

#[test]
#[ignore = "root"]
fn a_disk_at_rest_gives_all_that_was_written_also_through_the_page_cache() {
    let group = Group::new(true);
    let path = group.volume("sbx_a", &[(0, 4), (1, 4)]);
    let mut disk = group.disk("sbx_a");
    let cached = OpenOptions::new().write(true).open(&path).unwrap();
    cached.write_all_at(&[1; 4096], 5 * BLOCK).unwrap();
    open(&path).write_all_at(&Buffer::new(4096).bytes()[..4096], 9 * BLOCK).unwrap();
    drop(cached);
    sh("udevadm settle");
    let blocks = disk.settle(None).0.at_rest().unwrap().unwrap();
    assert_eq!(blocks.iter().collect::<Vec<_>>(), [5, 9]);
    // Not cleared: it is known only once the save is named.
    let again = disk.settle(None).0.at_rest().unwrap().unwrap();
    assert_eq!(again.iter().collect::<Vec<_>>(), [5, 9]);
}

#[test]
#[ignore = "root"]
fn a_device_number_used_again_is_not_taken_for_the_old_disk() {
    let group = Group::new(true);
    let path = group.volume("sbx_a", &[(0, 4)]);
    let mut old = group.disk("sbx_a");
    let number = minor(&path);
    open(&path).write_all_at(&Buffer::new(BLOCK).bytes()[..BLOCK as usize], 0).unwrap();
    sh(&format!("lvremove -qq -fy {VG}/sbx_a"));
    let path = group.volume("sbx_b", &[(0, 4)]);
    assert_eq!(minor(&path), number, "the test needs the kernel to use the number again");
    let mut new = group.disk("sbx_b");
    assert!(marks(&mut new).is_empty());
    open(&path).write_all_at(&Buffer::new(BLOCK).bytes()[..BLOCK as usize], 7 * BLOCK).unwrap();
    assert!(matches!(old.settle(None).0.cut(true), Err(Refused::Io(_))));
    assert_eq!(marks(&mut new), [7].into());
    // The same volume, switched off and on: the same number and other statistics, or another number.
    sh(&format!("lvchange -an {VG}/sbx_b"));
    sh(&format!("lvchange -ay {VG}/sbx_b"));
    assert!(matches!(new.settle(None).0.cut(true), Err(Refused::Untrusted(_))));
    sh(&format!("lvchange -an {VG}/sbx_b"));
    let blocker = group.volume("sbx_c", &[(1, 1)]);
    sh(&format!("lvchange -ay {VG}/sbx_b"));
    assert_ne!(minor(&path), minor(&blocker));
    new.begin(Known::Base).unwrap();
    open(&path).write_all_at(&Buffer::new(BLOCK).bytes()[..BLOCK as usize], 8 * BLOCK).unwrap();
    assert_eq!(marks(&mut new), [8].into());
}

/// The product's `ortam-resume`, serving the group's table.
struct Helper(Child);
impl Helper {
    /// For the volume group `vg`, with its table and log in `dir`.
    fn start(vg: &str, dir: &str) -> Self {
        let helper = Self(Self::spawn(vg, dir, "log"));
        let table = Table::open(Path::new(&format!("{dir}/table")), vg).unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        while !table.is_served() {
            assert!(Instant::now() < until, "{}", std::fs::read_to_string(format!("{dir}/log")).unwrap());
            std::thread::sleep(Duration::from_millis(20));
        }
        helper
    }
    fn spawn(vg: &str, dir: &str, log: &str) -> Child {
        let program = std::env::var("ORTAM_RESUME").unwrap_or_else(|_| env!("CARGO_BIN_EXE_ortam-resume").into());
        let log = File::create(format!("{dir}/{log}")).unwrap();
        Command::new(program).args([vg, &format!("{dir}/table")]).stderr(log).spawn().unwrap()
    }
    fn signal(&self, signal: i32) {
        // SAFETY: a signal to our own child.
        unsafe { libc::kill(self.0.id() as i32, signal) };
    }
    fn resumes(dir: &str) -> usize {
        std::fs::read_to_string(format!("{dir}/log")).unwrap().matches(": resumed ").count()
    }
}
impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn resumed_within(uuid: &str, limit: Duration) -> Option<Duration> {
    let (control, began) = (Control::open().unwrap(), Instant::now());
    while began.elapsed() < limit {
        if !control.status(uuid).unwrap().suspended {
            return Some(began.elapsed());
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    None
}

/// Holds written into the table as a node writes them, of an open Sandbox disk, a closed one and an open disk that is
/// not a Sandbox's; and a Sandbox disk suspended without an entry, as LVM suspends. The two Sandbox disks are resumed
/// after a second, with the table that waited for a resume cleared; the others never. Suspended again while their
/// entries say taken (a suspend that drained late, then a cut's resume that failed), both are resumed, the closed one
/// too: no LVM command acts on a device that has an entry. A second helper of the same table does not start.
#[test]
#[ignore = "root"]
fn ortam_resume_ends_the_holds_of_its_table_and_nothing_else() {
    let group = Group::new(false);
    let path = group.volume("sbx_a", &[(0, 4)]);
    group.volume("sbx_closed", &[(0, 4)]);
    let foreign = group.volume("quar_x", &[(0, 4)]);
    let by_lvm = group.volume("sbx_lvm", &[(0, 4)]);
    let mut disk = group.disk("sbx_a");
    assert!(matches!(disk.settle(None).0.cut(true), Err(Refused::NoPoller)));
    let _open = (open(&path), open(&foreign), open(&by_lvm));
    let helper = Helper::start(run(), &group.dir);
    let mut second = Helper::spawn(run(), &group.dir, "second.log");
    assert!(!second.wait().unwrap().success());
    disk.settle(None).0.cut(true).unwrap();
    let node = Table::open(Path::new(&group.table()), run()).unwrap();
    let control = Control::open().unwrap();
    let suspend = |names: &[&str]| {
        // A resume is a uevent: udev would open a device that is suspended again before it is done with it.
        sh("udevadm settle");
        for name in names {
            sh(&format!("dmsetup suspend --nolockfs --noudevsync {VG}-{name}"));
        }
    };
    let still = |names: &[&str]| {
        for name in names {
            let status = control.status(&group.uuid(name)).unwrap();
            assert!(status.suspended, "{name} was resumed: {status:?} {}", std::fs::read_to_string(format!("{}/log", group.dir)).unwrap());
            sh(&format!("dmsetup resume --noudevsync {VG}-{name}"));
        }
    };
    let mut times = Vec::new();
    // Asked once: under memory pressure a child process can take long, and the hold is timed from its claim.
    let uuids = ["sbx_a", "sbx_closed", "quar_x"].map(|name| group.uuid(name));
    for _ in 0..20 {
        suspend(&["sbx_a", "sbx_closed", "quar_x", "sbx_lvm"]);
        // A table that shows other sectors must not become the live one.
        sh(&format!("dmsetup table {VG}-sbx_a | sed 's/ [0-9]*$/ 1048576/' | dmsetup load {VG}-sbx_a"));
        let before = sh(&format!("dmsetup table {VG}-sbx_a"));
        let claimed = Instant::now();
        let claims: Vec<_> = uuids.iter().map(|uuid| node.claim(uuid).unwrap()).collect();
        resumed_within(&uuids[0], Duration::from_secs(5)).expect("resumed");
        times.push(claimed.elapsed());
        resumed_within(&uuids[1], Duration::from_millis(500)).expect("the closed one resumed");
        assert_eq!(sh(&format!("dmsetup table {VG}-sbx_a")), before);
        assert!(!sh(&format!("dmsetup info {VG}-sbx_a")).contains("INACTIVE"));
        assert!(!node.keep(claims[0]));
        std::thread::sleep(Duration::from_millis(200));
        still(&["quar_x", "sbx_lvm"]);
        suspend(&["sbx_a", "sbx_closed"]);
        resumed_within(&uuids[0], Duration::from_millis(500)).expect("resumed again");
        resumed_within(&uuids[1], Duration::from_millis(500)).expect("the closed one resumed again");
        claims.into_iter().for_each(|claim| node.free(claim));
    }
    // Before LVM may change a volume: refused while it is suspended, its entries freed once it runs.
    let closed = &uuids[1];
    suspend(&["sbx_closed"]);
    let claim = node.claim(closed).unwrap();
    assert_eq!(group.host.holds().retire(closed).unwrap_err().kind(), io::ErrorKind::ResourceBusy);
    // No child process while the claim's second runs: one can take that long at MemAvailable 0.
    control.resume(closed).unwrap();
    group.host.holds().retire(closed).unwrap();
    assert!(!node.keep(claim));
    times.sort();
    println!("resumed after {:?} .. {:?}", times[0], times[times.len() - 1]);
    assert!(times[times.len() - 1] < Duration::from_millis(1300) && times[0] > Duration::from_millis(900));
    helper.signal(libc::SIGSTOP);
    std::thread::sleep(Duration::from_millis(1200));
    assert!(matches!(disk.settle(None).0.cut(true), Err(Refused::NoPoller)));
    helper.signal(libc::SIGCONT);
    std::thread::sleep(Duration::from_millis(200));
    // Four a round: each disk once, then again once suspended while taken (the closed one too).
    assert_eq!(Helper::resumes(&group.dir), 80);
    disk.settle(None).0.cut(true).unwrap();
}

/// A holder that takes longer than `ortam-resume` allows, beside a writer: not a saved point, and everything unknown.
#[test]
#[ignore = "root"]
fn a_hold_ortam_resume_ended_is_not_a_saved_point() {
    let group = Group::new(false);
    let path = group.volume("sbx_a", &[(0, 4), (3, 4)]);
    let mut disk = group.disk("sbx_a");
    let _helper = Helper::start(run(), &group.dir);
    struct Slow;
    impl LastCopy for Slow {
        fn fits(&mut self, _: &Blocks) -> bool {
            true
        }
        fn start(&mut self, _: &Blocks) {}
        fn done_by(&mut self, _: Instant) -> Option<io::Result<()>> {
            std::thread::sleep(Duration::from_millis(1600));
            Some(Ok(()))
        }
    }
    for busy in [true, false] {
        let writer = Writer::start(&path, 5, u64::from(busy) * 2, Duration::ZERO);
        let idle = (!busy).then(|| open(&path));
        std::thread::sleep(Duration::from_millis(100));
        disk.settle(None).0.cut(false).unwrap();
        let before = Helper::resumes(&group.dir);
        let cut = disk.settle(None).0.cut_and_copy(false, &mut Slow, Duration::from_secs(5));
        assert!(matches!(cut, Err(Refused::Untrusted(_))), "busy {busy}");
        assert!(disk.dirty_since_boot_unknown());
        assert_eq!(Helper::resumes(&group.dir), before + 1);
        let (mut settled, known) = disk.settle(None);
        assert_eq!(known, Known::Nothing);
        settled.cut(false).unwrap();
        settled.known_again(Known::Base, &mut std::iter::once(3));
        assert!(!disk.dirty_since_boot_unknown());
        assert!(marks(&mut disk).contains(&3));
        drop(idle);
        writer.stop();
    }
}

/// Reads a block of the device that answers after 4 s, in the kernel all that time.
/// Ready to read slowly: the device open and the buffer allocated.
fn slow_read() -> impl FnOnce() {
    let file = OpenOptions::new().read(true).custom_flags(libc::O_DIRECT).open(format!("/dev/mapper/{DELAY}")).unwrap();
    let mut buffer = Buffer::new(4096);
    move || file.read_exact_at(buffer.bytes(), 2 * MIB).unwrap()
}

/// A node in a process of its own for `a_node_that_dies_stops_or_wedges_holds_a_disk_for_less_than_two_seconds`: a
/// cut whose last copy never ends (it is killed or stopped there), whose cutter waits in the kernel, or whose copy
/// thread does.
#[test]
#[ignore = "root"]
fn g2_node() {
    let Ok(case) = std::env::var("CAPTURE_G2") else { return };
    let var = |name| std::env::var(name).unwrap();
    let (dir, uuid) = (var("CAPTURE_G2_DIR"), var("CAPTURE_G2_UUID"));
    let pvs: Vec<String> = var("CAPTURE_G2_PVS").split(' ').map(String::from).collect();
    let host = Host::start(&Group::sources(&pvs), run(), Path::new(&format!("{dir}/table"))).unwrap();
    let mut disk = Disk::new(host.volume(&uuid)).unwrap();
    // The disk is in use: the first cut starts its marks.
    disk.settle(None).0.cut(false).unwrap();
    // The copy thread's id; whether the hold saw it wait in the kernel. It begins its read before the cut, so that it
    // waits in the kernel all through the hold, also when the host is short of memory and slow to schedule it.
    static COPIER: AtomicU64 = AtomicU64::new(0);
    static IN_D: AtomicBool = AtomicBool::new(false);
    /// Whether the thread whose `stat` this is waits in the kernel; `line` holds what was read. Allocates nothing.
    fn in_d(stat: &File, line: &mut [u8; 512]) -> bool {
        let len = stat.read_at(line, 0).unwrap_or(0);
        line[..len].windows(2).rposition(|w| w == b") ").and_then(|at| line.get(at + 2)) == Some(&b'D')
    }
    let copier = (case == "copy_thread_in_d").then(|| {
        std::thread::spawn(move || {
            let read = slow_read();
            // SAFETY: a call without arguments.
            COPIER.store(unsafe { libc::gettid() } as u64, SeqCst);
            read();
        })
    });
    // Opened before the cut: while the disk is held nothing here allocates.
    let stat = copier.as_ref().map(|_| {
        while COPIER.load(SeqCst) == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        let stat = File::open(format!("/proc/self/task/{}/stat", COPIER.load(SeqCst))).unwrap();
        let until = Instant::now() + Duration::from_secs(3);
        while !in_d(&stat, &mut [0; 512]) {
            assert!(Instant::now() < until, "the copy thread never waited in the kernel");
            std::thread::sleep(Duration::from_millis(1));
        }
        stat
    });
    struct Wedge(String, Option<File>, Option<Box<dyn FnOnce()>>);
    impl LastCopy for Wedge {
        fn fits(&mut self, _: &Blocks) -> bool {
            true
        }
        fn start(&mut self, _: &Blocks) {}
        fn done_by(&mut self, deadline: Instant) -> Option<io::Result<()>> {
            match self.0.as_str() {
                "copy_thread_in_d" => {
                    // In the kernel when the copy is waited for, and still when the wait ends.
                    let mut line = [0u8; 512];
                    let mut blocked = || self.1.as_ref().is_some_and(|stat| in_d(stat, &mut line));
                    let first = blocked();
                    std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                    IN_D.store(first && blocked(), SeqCst);
                    None
                }
                "cutter_in_d" => {
                    self.2.take().unwrap()();
                    Some(Ok(()))
                }
                _ => loop {
                    std::thread::sleep(Duration::from_secs(60));
                },
            }
        }
    }
    std::fs::write(format!("{dir}/ready"), "").unwrap();
    let cut = disk.settle(None).0.cut_and_copy(false, &mut Wedge(case.clone(), stat, (case == "cutter_in_d").then(|| Box::new(slow_read()) as Box<dyn FnOnce()>)), Duration::from_millis(250));
    let result = match cut {
        Ok(Cut::Round { overran: true, .. }) => format!("overran (copy thread in D while held: {})", IN_D.load(SeqCst)),
        Ok(_) => "used".to_string(),
        Err(e) => format!("refused: {e}"),
    };
    // The copy thread still waits in the kernel: the next cut goes on beside it.
    let next = disk.settle(None).0.cut(false).map(drop);
    std::fs::write(format!("{dir}/result"), format!("{result}; next cut {next:?}")).unwrap();
    copier.into_iter().for_each(|c| c.join().unwrap());
}

/// G2 with the product's `ortam-resume`: a node killed or stopped while it holds a disk, a cutter that waits in the
/// kernel, and a copy thread that does, beside a writer that measures how long its writes wait. Each case
/// `CAPTURE_G2_RUNS` times (default 5); under memory pressure when the host is put under it.
#[test]
#[ignore = "root"]
fn a_node_that_dies_stops_or_wedges_holds_a_disk_for_less_than_two_seconds() {
    let runs: usize = std::env::var("CAPTURE_G2_RUNS").map_or(5, |n| n.parse().unwrap());
    let group = Group::new(false);
    let (path, slow) = (group.volume("sbx_a", &[(0, 8)]), group.volume("slow", &[(1, 2)]));
    let (vg, dir, pvs) = (run(), group.dir.clone(), group.pvs.clone());
    // Nothing of udev reads the slow device: each read waits 4 s. 55-dm.rules names it (DM_NAME).
    group.removed.rules(format!("/run/udev/rules.d/59-{DELAY}.rules"), &format!("SUBSYSTEM==\"block\", ENV{{DM_NAME}}==\"{DELAY}\", ENV{{DM_UDEV_DISABLE_DISK_RULES_FLAG}}=\"1\", ENV{{DM_UDEV_DISABLE_OTHER_RULES_FLAG}}=\"1\", ENV{{UDEV_DISABLE_PERSISTENT_STORAGE_BLKID_FLAG}}=\"1\", OPTIONS:=\"nowatch\"\n"));
    // Its first and last MiB answer at once, for whatever probes them; the rest after 4 s. Its node is made here, not
    // by udev.
    let sectors: u64 = sh(&format!("blockdev --getsz {}", slow.display())).parse().unwrap();
    let (slow, middle) = (slow.display(), sectors - 4096);
    let table = format!("0 2048 linear {slow} 0\n2048 {middle} delay {slow} 2048 4000\n{} 2048 linear {slow} {}", sectors - 2048, sectors - 2048);
    sh(&format!("printf '{table}\\n' | dmsetup create --noudevsync {DELAY}"));
    group.removed.made(Made::Device(DELAY.to_string()));
    sh(&format!("dmsetup mknodes {DELAY}"));
    let _helper = Helper::start(vg, &dir);
    let name = path.file_name().unwrap().to_string_lossy().to_string();
    let uuid = sh(&format!("dmsetup info -c --noheadings -o uuid {}-{name}", vg.replace('-', "--")));
    let control = Control::open().unwrap();
    let mut worst = BTreeMap::new();
    for case in ["kill", "stop", "cutter_in_d", "copy_thread_in_d"] {
        for n in 0..runs {
            for file in ["ready", "result"] {
                let _ = std::fs::remove_file(format!("{}/{file}", dir));
            }
            let (stop, longest) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicU64::new(0)));

            let pulse = Pulse(stop.clone(), Some({
                let (stop, longest, file) = (stop.clone(), longest.clone(), open(&path));
                std::thread::spawn(move || {
                    let mut buffer = Buffer::new(4096);
                    let mut random = Random(7);
                    while !stop.load(SeqCst) {
                        let began = Instant::now();
                        file.write_all_at(buffer.bytes(), random.below(2048) * 4096).unwrap();
                        longest.fetch_max(began.elapsed().as_micros() as u64, SeqCst);
                        std::thread::sleep(Duration::from_millis(1));
                    }
                })
            }), uuid.clone());
            let before = Helper::resumes(&dir);
            let mut node = Ends(Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", "g2_node", "--test-threads=1"])
                .env("CAPTURE_G2", case)
                .env("CAPTURE_G2_DIR", &dir)
                .env("CAPTURE_G2_UUID", &uuid)
                .env("CAPTURE_G2_PVS", pvs.join(" "))
                .env("CAPTURE_RUN", vg)
                .stdout(Stdio::null())
                .stderr(File::create(format!("{}/node.log", dir)).unwrap())
                .spawn()
                .unwrap());
            let until = Instant::now() + Duration::from_secs(30);
            while !Path::new(&format!("{}/ready", dir)).exists() {
                assert!(Instant::now() < until && node.0.try_wait().unwrap().is_none(), "{}", std::fs::read_to_string(format!("{}/node.log", dir)).unwrap());
                std::thread::sleep(Duration::from_millis(1));
            }
            // The last copy's hold is short: what its writes waited says how long it was.
            while case != "copy_thread_in_d" && !control.status(&uuid).unwrap().suspended {
                assert!(Instant::now() < until, "never held");
                std::thread::yield_now();
            }
            let seen = Instant::now();
            let signal = match case {
                "kill" => libc::SIGKILL,
                "stop" => libc::SIGSTOP,
                _ => 0,
            };
            // SAFETY: a signal to our own child.
            unsafe { libc::kill(node.0.id() as i32, signal) };
            // A thread of the node waits in the kernel while the disk is still held.
            let in_d = || std::fs::read_dir(format!("/proc/{}/task", node.0.id())).into_iter().flatten().flatten().any(|task| {
                let stat = std::fs::read_to_string(task.path().join("stat")).unwrap_or_default();
                stat.rsplit_once(") ").is_some_and(|(_, rest)| rest.starts_with('D'))
            });
            let mut cutter_in_d = false;
            while case == "cutter_in_d" && !cutter_in_d && control.status(&uuid).unwrap().suspended {
                cutter_in_d = in_d();
            }
            assert!(case != "cutter_in_d" || cutter_in_d, "the cutter was not seen waiting in the kernel while it held the disk");
            resumed_within(&uuid, Duration::from_secs(5)).expect("resumed within 5 s");
            let resumed = seen.elapsed();
            let result = if signal == 0 {
                assert!(node.0.wait().unwrap().success(), "{}", std::fs::read_to_string(format!("{}/node.log", dir)).unwrap());
                std::fs::read_to_string(format!("{}/result", dir)).unwrap()
            } else {
                node.0.kill().unwrap();
                node.0.wait().unwrap();
                String::new()
            };
            pulse.end();
            let waited = Duration::from_micros(longest.load(SeqCst));
            // The helper writes its line just after the resume.
            let until = Instant::now() + Duration::from_secs(1);
            while signal != 0 && Helper::resumes(&dir) == before && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(5));
            }
            let resumes = Helper::resumes(&dir) - before;
            println!("{case} {n}: held {resumed:?} after it was seen, writes waited up to {waited:?}, {resumes} resumed by ortam-resume; {result}");
            if case == "copy_thread_in_d" {
                assert!(result.starts_with("overran (copy thread in D while held: true); next cut Ok") && resumes == 0 && waited < LONGEST_HOLD, "{result}");
            } else {
                assert_eq!(resumes, 1);
                assert!(resumed < Duration::from_secs(2), "{resumed:?}");
                assert!(case != "cutter_in_d" || result.starts_with("refused: the marks of the disk are not trusted"), "{result}");
            }
            assert!(waited < Duration::from_secs(2));
            let longest: &mut Duration = worst.entry(case).or_default();
            *longest = (*longest).max(waited);
            sh("udevadm settle");
        }
    }
    println!("longest wait of a write, by case: {worst:?}");
}

/// Ends a node whatever ends the test.
struct Ends(Child);
impl Drop for Ends {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A writer that ends whatever ends the test: its disk is resumed if it is held, and the writer joined.
struct Pulse(Arc<AtomicBool>, Option<std::thread::JoinHandle<()>>, String);
impl Pulse {
    fn end(mut self) {
        self.0.store(true, SeqCst);
        self.1.take().unwrap().join().unwrap();
    }
}
impl Drop for Pulse {
    fn drop(&mut self) {
        self.0.store(true, SeqCst);
        if let Some(writer) = self.1.take() {
            let _ = try_sh(&format!("dmsetup resume --noudevsync -u {}", self.2));
            let _ = writer.join();
        }
    }
}

/// Says when it is suspended, for the allocations that are not allowed then.
struct Watched(Volume);
impl Device for Watched {
    fn note(&mut self) -> io::Result<(Segments, Status)> {
        self.0.note()
    }
    fn table(&self) -> io::Result<Segments> {
        self.0.table()
    }
    fn status(&self) -> io::Result<Status> {
        self.0.status()
    }
    fn suspend(&self) -> io::Result<()> {
        self.0.suspend().inspect(|()| HELD.store(true, SeqCst))
    }
    fn resume(&self) -> io::Result<()> {
        self.0.resume().inspect(|()| HELD.store(false, SeqCst))
    }
    fn stat(&self) -> io::Result<Stat> {
        self.0.stat()
    }
    fn counted(&self) -> Counted {
        self.0.counted()
    }
    fn peek(&self, index: usize) -> u64 {
        self.0.peek(index)
    }
    fn take(&self, index: usize) -> u64 {
        self.0.take(index)
    }
    fn kept(&self) -> bool {
        self.0.kept()
    }
    fn poller_is_awake(&self) -> bool {
        self.0.poller_is_awake()
    }
    fn flush(&self) -> io::Result<()> {
        self.0.flush()
    }
    fn view(&self, table: &Arc<Segments>) -> View {
        self.0.view(table)
    }
}

/// Copies with threads of its own, as a lane will.
struct Pool {
    view: View,
    jobs: Arc<(Countdown, AtomicU64, Box<[AtomicU64]>, AtomicBool)>,
    count: u64,
    late: bool,
}
impl LastCopy for Pool {
    fn fits(&mut self, blocks: &Blocks) -> bool {
        blocks.count() <= self.jobs.2.len() as u64
    }
    fn start(&mut self, blocks: &Blocks) {
        self.count = blocks.count();
        // The countdown is in place before any job is: a copy thread that takes one early counts it down after.
        self.jobs.3.store(false, SeqCst);
        self.jobs.0.set(self.count as u32);
        for (place, block) in self.jobs.2.iter().zip(blocks.iter()) {
            place.store(block, SeqCst);
        }
        self.jobs.1.store(0, SeqCst);
        self.jobs.3.store(true, SeqCst);
    }
    fn done_by(&mut self, deadline: Instant) -> Option<io::Result<()>> {
        let done = self.jobs.0.wait_until(if self.late { Instant::now() + Duration::from_micros(10) } else { deadline });
        done.then_some(Ok(()))
    }
}

/// 1,000 cuts of one disk beside its writer, with children being forked all the time and ortam-resume watching.
#[test]
#[ignore = "root"]
fn a_thousand_cuts() {
    let cuts: usize = std::env::var("CAPTURE_CUTS").map_or(1000, |n| n.parse().unwrap());
    let group = Group::new(false);
    let path = group.volume("sbx_a", &[(0, 32), (3, 32)]);
    let mut disk = Disk::new(Watched(group.host.volume(&group.uuid("sbx_a")))).unwrap();
    disk.begin(Known::Base).unwrap();
    let helper = Helper::start(run(), &group.dir);
    let refused = storm(disk, &path, cuts);
    println!("{} resumed by ortam-resume", Helper::resumes(&group.dir));
    drop(helper);
    assert_eq!((refused, Helper::resumes(&group.dir), HELD_ALLOCATIONS.load(SeqCst)), (0, 0, 0));
}

/// Cuts, every other one with a last copy by four threads, beside a writer and a process that forks all the time.
/// Prints how long the disk was held; returns the number of cuts refused.
fn storm(mut disk: Disk<Watched>, path: &Path, cuts: usize) -> usize {
    let writer = Writer::start(path, 9, 2, Duration::from_micros(500));
    let (over, stop) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    /// Threads that end, and are waited for, whatever ends the test: copy threads hold the physical volumes open.
    struct Crew(Vec<Arc<AtomicBool>>, Vec<std::thread::JoinHandle<()>>);
    impl Drop for Crew {
        fn drop(&mut self) {
            self.0.iter().for_each(|flag| flag.store(true, SeqCst));
            self.1.drain(..).for_each(|thread| drop(thread.join()));
        }
    }
    let mut crew = Crew(vec![over.clone(), stop.clone()], Vec::new());
    let forked = Arc::new(AtomicUsize::new(0));
    {
        let (over, forked) = (over.clone(), forked.clone());
        crew.1.push(std::thread::spawn(move || {
            while !over.load(SeqCst) {
                // SAFETY: the child only exits.
                unsafe {
                    let child = libc::fork();
                    if child == 0 {
                        libc::usleep(20_000);
                        libc::_exit(0);
                    }
                    // A fork that failed (memory) has no child to wait for.
                    if child < 0 {
                        libc::usleep(1_000);
                        continue;
                    }
                    libc::waitpid(child, std::ptr::null_mut(), 0);
                }
                forked.fetch_add(1, SeqCst);
            }
        }));
    }
    let view = disk.settle(None).0.view();
    let mut pool = Pool { view: view.clone(), jobs: Arc::new((Countdown::new().unwrap(), AtomicU64::new(0), (0..65_536).map(|_| AtomicU64::new(0)).collect(), AtomicBool::new(false))), count: 0, late: false };
    for _ in 0..4 {
        let (jobs, view, stop) = (pool.jobs.clone(), pool.view.clone(), stop.clone());
        crew.1.push(std::thread::spawn(move || {
                let mut buffer = Buffer::new(BLOCK);
                while !stop.load(SeqCst) {
                    if !jobs.3.load(SeqCst) {
                        std::thread::sleep(Duration::from_micros(50));
                        continue;
                    }
                    let next = jobs.1.fetch_add(1, SeqCst) as usize;
                    if next >= jobs.2.len() || jobs.2[next].load(SeqCst) == u64::MAX {
                        std::thread::sleep(Duration::from_micros(50));
                        continue;
                    }
                    let block = jobs.2[next].swap(u64::MAX, SeqCst);
                    if block != u64::MAX {
                        view.read(block * BLOCK, buffer.bytes()).unwrap();
                        jobs.0.done();
                    }
                }
        }));
    }
    let result = std::thread::spawn(move || {
        pin_thread().unwrap();
        WATCHED.set(true);
        let (mut rounds, mut finals, mut refused) = (Vec::new(), Vec::new(), 0);
        let mut overrun = 0;
        for n in 0..cuts {
            for place in &pool.jobs.2 {
                place.store(u64::MAX, SeqCst);
            }
            let (mut settled, _) = disk.settle(None);
            let cut = if n % 2 == 0 { settled.cut(false) } else { settled.cut_and_copy(false, &mut pool, Duration::from_millis(250)) };
            match cut {
                Ok(Cut::Round { held, overran, .. }) => {
                    overrun += usize::from(overran);
                    rounds.push(held);
                    if overran {
                        assert!(pool.jobs.0.wait_until(Instant::now() + Duration::from_secs(10)), "copies of cut {n} still run");
                    }
                }
                Ok(Cut::Final { held, .. }) => finals.push(held),
                Err(e) => {
                    println!("cut {n}: {e}; program: {:?}", program_info());
                    refused += 1;
                    // What a refused cut started is ours to wait for, as after an overrun.
                    assert!(pool.jobs.0.wait_until(Instant::now() + Duration::from_secs(10)), "copies of cut {n} still run");
                }
            }
        }
        (rounds, finals, overrun, refused)
    });
    // The copy threads end before a failure of the cutter goes on.
    let cutter = result.join();
    drop(crew);
    let (forked, writes) = (forked.load(SeqCst), writer.stop());
    let (mut rounds, mut finals, overrun, refused) = cutter.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
    for (what, held) in [("rounds", &mut rounds), ("with the last copy", &mut finals)] {
        if held.is_empty() {
            continue;
        }
        held.sort();
        let at = |p: f64| held[((held.len() - 1) as f64 * p) as usize];
        println!("{what}: {} cuts, held p50 {:?} p99 {:?} max {:?}", held.len(), at(0.5), at(0.99), at(1.0));
    }
    println!("{overrun} overran, {refused} refused, {forked} forks, {writes} writes, program {:?}", program_info());
    refused
}

/// The marker's `run_time_ns`, `run_cnt` and `recursion_misses`.
fn program_info() -> (u64, u64, u64) {
    let program = std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|f| f.ok())
        .find(|f| std::fs::read_link(f.path()).is_ok_and(|l| l.to_string_lossy().contains("bpf-prog")))
        .unwrap()
        .file_name();
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", program.to_string_lossy())).unwrap();
    let field = |name: &str| info.lines().find_map(|l| l.strip_prefix(name)).unwrap().trim().parse::<u64>().unwrap();
    (field("run_time_ns:"), field("run_cnt:"), field("recursion_misses:"))
}

/// The kernel's own measure of the program, over 4 KiB writes.
#[test]
#[ignore = "root"]
fn cost_per_write() {
    let group = Group::new(true);
    let path = group.volume("sbx_a", &[(0, 32)]);
    let counters = program_info;
    let file = open(&path);
    let mut buffer = Buffer::new(MIB);
    let mut random = Random(77);
    sh("sysctl -qw kernel.bpf_stats_enabled=1");
    for (what, len, n) in [("4 KiB", 4096, 50_000), ("1 MiB", MIB, 500)] {
        let before = counters();
        for _ in 0..n {
            let at = random.below(128 * MIB / len) * len;
            file.write_all_at(&buffer.bytes()[..len as usize], at).unwrap();
        }
        let after = counters();
        let runs = after.1 - before.1;
        println!("{what}: {} runs, {:.0} ns each", runs, (after.0 - before.0) as f64 / runs as f64);
    }
    sh("sysctl -qw kernel.bpf_stats_enabled=0");
}

