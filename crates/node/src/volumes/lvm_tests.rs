//! The volumes on real drives, with LVM's commands killed at every call they make to
//! device-mapper and at every write of their metadata. As root, with
//! drives whose content is of no use, `strace`, and nothing else on them:
//!
//! ```console
//! # ORTAM_TEST_DRIVES="/dev/nvme1n1 /dev/nvme2n1" ortam-node-test --ignored --test-threads 1 lvm_tests
//! ```
//!
//! How fast a volume is wiped, as the node wipes it (by discard where a discard reads back zero,
//! else by zeros; then read back whole), on a linear volume made for it whose content is of no
//! use:
//!
//! ```console
//! # ORTAM_TEST_VOLUME=ortam_vg/wipe_probe ortam-node-test --ignored --nocapture lvm_tests::a_volume_is_wiped
//! ```

use super::lvm::LvmGroup;
use super::wipe::Wiper;
use super::*;
use crate::cmd;
use crate::record::DiskRecord;
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};

const A: Uuid = Uuid::from_u128(0xa);
const B: Uuid = Uuid::from_u128(0xb);
const DISK: u64 = 64 << 20;
const PATTERN: u8 = 0x5c;

struct World {
    vg: String,
    drives: Vec<String>,
    dir: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        let drives: Vec<String> = std::env::var("ORTAM_TEST_DRIVES").expect("ORTAM_TEST_DRIVES").split_whitespace().map(str::to_owned).collect();
        let vg = format!("ortam_test_{}", std::process::id());
        let dir = tempfile::tempdir().unwrap();
        // Every command of LVM goes through here: the next one is killed at the call `kill` says.
        for program in ["lvcreate", "lvextend", "lvrename", "lvchange", "lvremove", "vgchange"] {
            let real = cmd::run("which", &[program]).unwrap_or(format!("/usr/sbin/{program}"));
            let wrapper = dir.path().join(program);
            let text = format!(
                "#!/bin/sh\nk={d}/kill\n[ -e $k ] || exec {real} \"$@\"\nn=$(cat $k); rm $k\nexec strace -f -qq -o /dev/null {paths} -e trace=ioctl,io_submit,pwrite64 -e inject=ioctl,io_submit,pwrite64:signal=SIGKILL:when=$n {real} \"$@\"\n",
                d = dir.path().display(),
                // The calls to device-mapper, and the writes of LVM's metadata: not its scan.
                paths = std::iter::once("/dev/mapper/control").chain(drives.iter().map(String::as_str)).map(|p| format!("-P {p}")).collect::<Vec<_>>().join(" "),
                real = real.trim(),
            );
            std::fs::write(&wrapper, text).unwrap();
            cmd::run("chmod", &["+x", &wrapper.display().to_string()]).unwrap();
        }
        let path = format!("{}:/usr/sbin:/usr/bin:/sbin:/bin", dir.path().display());
        // SAFETY: the tests run on one thread.
        unsafe { std::env::set_var("PATH", path) };
        let args: Vec<&str> = drives.iter().map(String::as_str).collect();
        cmd::run("pvcreate", &[&["-y", "-ff"][..], &args].concat()).unwrap();
        cmd::run("vgcreate", &[&["-s", "4m", &vg][..], &args].concat()).unwrap();
        std::fs::create_dir(dir.path().join("state")).unwrap();
        Self { vg, drives, dir }
    }

    fn state(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    fn records(&self) -> Records {
        Records::new(&self.state())
    }

    fn start(&self) -> Result<Volumes> {
        let process = File::create(self.dir.path().join("lock"))?;
        let volumes = Volumes::open(Arc::new(LvmGroup::find(&self.vg)?), &self.state(), process, 2, Arc::default())?;
        volumes.reconcile(&self.records(), &BTreeMap::new(), &|_| (0, 0))?;
        volumes.take_new_extents()?;
        Ok(volumes)
    }

    /// The next command of LVM is killed at its `call`th call.
    fn kill_at(&self, call: u32) {
        std::fs::write(self.dir.path().join("kill"), call.to_string()).unwrap();
    }

    /// No extent that is recorded and held by nobody holds anything.
    fn check_free(&self, volumes: &Volumes, when: &str) {
        let locked = volumes.locked().unwrap();
        for (uuid, free) in locked.free() {
            let pv = locked.report.pv(&uuid).unwrap();
            let drive = File::options().read(true).custom_flags(libc::O_DIRECT).open(&pv.path).unwrap();
            for (first, len) in free.runs() {
                // A part of each extent is enough: the patterns fill whole ones.
                let mut buf = Page([1; 4096]);
                for extent in first..first + len {
                    drive.read_exact_at(&mut buf.0, pv.data_start * 512 + extent * EXTENT + 8192).unwrap();
                    assert!(buf.0.iter().all(|b| *b == 0), "extent {extent} of {} is free and not zero, {when}", pv.path.display());
                }
            }
        }
    }

    fn check(&self, volumes: &Volumes, when: &str) {
        volumes.space().unwrap();
        for device in volumes.group().devices().unwrap() {
            assert!(!device.suspended && !device.inactive, "{device:?}, {when}");
        }
        for volume in volumes.list().unwrap() {
            if volume.kind != Kind::Trash {
                volumes.ready(&volume.kind).unwrap_or_else(|e| panic!("{}: {e:#}, {when}", volume.name));
            }
        }
        self.check_free(volumes, when);
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.dir.path().join("kill"));
        for name in [format!("{}-", self.vg)] {
            let devices = cmd::run("dmsetup", &["info", "-c", "--noheadings", "-o", "name"]).unwrap_or_default();
            for device in devices.lines().map(str::trim).filter(|d| d.starts_with(&name)) {
                let _ = cmd::run("dmsetup", &["clear", device]);
                let _ = cmd::run("dmsetup", &["resume", device]);
            }
        }
        let _ = cmd::run("vgremove", &["-ff", "-y", &self.vg]);
        for drive in &self.drives {
            let _ = cmd::run("pvremove", &["-ff", "-y", drive]);
        }
    }
}

#[repr(align(4096))]
struct Page([u8; 4096]);

fn fast() -> Wiper {
    Wiper { write_per_sec: u64::MAX, read_per_sec: u64::MAX, ..Wiper::new(true) }
}

fn wipe_all(volumes: &Volumes) -> Result<()> {
    while volumes.wipe_one(&fast(), &mut Vec::new())? {}
    Ok(())
}

/// Writes the pattern over all of a volume, or sees that every block of it holds `byte`.
fn fill(volumes: &Volumes, kind: &Kind) {
    let raw = volumes.group().open(&volumes.ready(kind).unwrap()).unwrap();
    let page = Page([PATTERN; 4096]);
    (0..raw.bytes() / 4096).for_each(|at| raw.write_at(at * 4096, &page.0).unwrap());
    raw.flush().unwrap();
}

fn holds(volumes: &Volumes, kind: &Kind, from: u64, to: u64, byte: u8) -> bool {
    let raw = volumes.group().open(&volumes.ready(kind).unwrap()).unwrap();
    let mut page = Page([0; 4096]);
    (from / 4096..to / 4096).step_by(16).all(|at| {
        raw.read_at(at * 4096, &mut page.0).unwrap();
        page.0.iter().all(|b| *b == byte)
    })
}

fn made<T>(room: Room<T>) -> T {
    match room {
        Room::Made(made) => made,
        Room::Clearing(_) => panic!("clearing"),
        Room::Lacking(why) => panic!("{why}"),
    }
}

fn create(world: &World, volumes: &Volumes, id: Uuid) -> Result<()> {
    let kind = Kind::Disk(id);
    if volumes.find(&kind)?.is_some_and(|v| !v.incomplete) {
        return Ok(());
    }
    let (_starting, fresh) = made(volumes.make_disk(id, DISK, "base")?);
    assert!(holds(volumes, &kind, 0, DISK, 0), "a new disk reads zero");
    fill(volumes, &kind);
    let record = DiskRecord {
        sandbox_id: id,
        lvm_uuid: fresh.0.lvm_uuid.clone(),
        cluster_epoch: 1,
        generation: 1,
        base_version: "base".into(),
        saved_as: None,
        doomed: false,
    };
    world.records().write_disk(&record)?;
    volumes.complete(fresh, None).map(drop)
}

#[test]
#[ignore = "needs root, and drives whose content is of no use"]
fn a_group_is_taken_and_its_volumes_live_and_end() {
    let world = World::new();
    let volumes = world.start().unwrap();
    assert!(matches!(volumes.make_disk(A, DISK, "base").unwrap(), Room::Clearing(_)));
    let discards = volumes.probe_discards().unwrap();
    eprintln!("discards are trusted: {discards}");
    let wiper = Wiper { write_per_sec: u64::MAX, read_per_sec: u64::MAX, ..Wiper::new(discards) };
    while volumes.wipe_one(&wiper, &mut Vec::new()).unwrap() {}
    world.check(&volumes, "taken");
    create(&world, &volumes, A).unwrap();

    // The VM cannot discard, and a wipe can.
    let device = volumes.ready(&Kind::Disk(A)).unwrap();
    assert_eq!(volumes.group().set_discard_limit(&device, 0).unwrap(), 0);
    let raw = volumes.group().open(&device).unwrap();
    assert!(!raw.discard(0, 1 << 20).unwrap(), "refused");
    // What is open is not renamed, not grown, not wiped.
    assert!(volumes.release(&Kind::Disk(A), None).is_err() && volumes.start_disk(A, 2 * DISK).is_err());
    drop(raw);
    drop(made(volumes.start_disk(A, 2 * DISK).unwrap()));
    assert!(holds(&volumes, &Kind::Disk(A), 0, DISK, PATTERN) && holds(&volumes, &Kind::Disk(A), DISK, 2 * DISK, 0));
    // A grown table has the kernel's discards again, until they are taken from it.
    let grown = volumes.ready(&Kind::Disk(A)).unwrap();
    assert_eq!(volumes.group().set_discard_limit(&grown, 0).unwrap(), 0);

    let figures = cmd::run("vgs", &["--noheadings", "--units", "m", "--nosuffix", "-o", "vg_size,vg_free", &world.vg]).unwrap();
    let figures: Vec<f64> = figures.split_whitespace().map(|f| f.parse().unwrap()).collect();
    let space = volumes.space().unwrap();
    assert_eq!((space.total_mib as f64, space.free_mib as f64), (figures[0], figures[1]));
    drop(volumes);
    let volumes = world.start().unwrap();
    volumes.release(&Kind::Disk(A), None).unwrap();
    world.records().remove_disk(A).unwrap();
    // A wipe nobody disturbs ends at its first `lvremove`.
    wipe_all(&volumes).unwrap();
    world.check(&volumes, "released");
    assert!(holds(&volumes, &Kind::Probe, 0, 16 << 20, 0) || !discards);
}

/// Every command, killed at every call it makes, while the node lives on and before a restart.
#[test]
#[ignore = "needs root, strace, and drives whose content is of no use"]
fn a_killed_command_is_put_right() {
    let world = World::new();
    let volumes = world.start().unwrap();
    wipe_all(&volumes).unwrap();
    create(&world, &volumes, A).unwrap();
    drop(volumes);

    type Step = fn(&World, &Volumes) -> Result<()>;
    let steps: [(&str, Step); 7] = [
        ("lvcreate", |w, v| create(w, v, B)),
        ("lvextend", |_, v| v.start_disk(B, 2 * DISK).map(drop)),
        ("lvcreate of a lane", |_, v| v.lane(0, DISK).map(drop)),
        ("lvextend of a lane", |_, v| v.lane(0, 2 * DISK).map(drop)),
        ("lvrename", |_, v| v.release(&Kind::Disk(B), None)),
        ("lvremove", |_, v| wipe_all(v)),
        ("lvrename of a lane", |_, v| v.release(&Kind::Lane(0), None).and_then(|()| wipe_all(v))),
    ];
    let mut kills = 0;
    for restarts in [false, true] {
        let mut volumes = Some(world.start().unwrap());
        let mut left = vec![true; steps.len()];
        for call in 1.. {
            if !left.contains(&true) {
                break;
            }
            for (n, (name, step)) in steps.iter().enumerate() {
                let when = format!("{name} killed at call {call}, restarts: {restarts}");
                let v = volumes.take().unwrap_or_else(|| world.start().unwrap_or_else(|e| panic!("{e:#}, {when}")));
                if left[n] {
                    world.kill_at(call);
                }
                let done = step(&world, &v);
                // The command went through: this is past its last call.
                let _ = std::fs::remove_file(world.dir.path().join("kill"));
                match done {
                    Ok(()) => left[n] = false,
                    Err(_) => kills += 1,
                }
                let v = if restarts {
                    drop(v);
                    world.start().unwrap_or_else(|e| panic!("{e:#}, {when}"))
                } else {
                    v
                };
                world.check(&v, &when);
                assert!(holds(&v, &Kind::Disk(A), 0, DISK, PATTERN), "{when}");
                step(&world, &v).unwrap_or_else(|e| {
                    let held = "dmsetup info -c -o name,open,suspended,tables_loaded; udevadm settle; for p in /proc/[0-9]*; do ls -l $p/fd 2>/dev/null | grep -q dm- && echo $p $(cat $p/comm) $(ls -l $p/fd | grep dm-); done; sleep 2; dmsetup info -c -o name,open; true";
                    panic!("{e:#}, {when}\n{}", cmd::run("sh", &["-c", held]).unwrap_or_default())
                });
                if *name == "lvrename" {
                    world.records().remove_disk(B).unwrap();
                }
                world.check(&v, &when);
                volumes = Some(v);
            }
        }
        drop(volumes);
    }
    eprintln!("{kills} commands were killed");
    assert!(kills > 50, "{kills}");
}

#[test]
#[ignore = "needs root, and a linear volume whose content is of no use (ORTAM_TEST_VOLUME=vg/lv)"]
fn a_volume_is_wiped_at_the_pace_the_node_wipes() {
    let volume = std::env::var("ORTAM_TEST_VOLUME").expect("ORTAM_TEST_VOLUME");
    let (vg, lv) = volume.split_once('/').expect("vg/lv");
    let group = LvmGroup::find(vg).unwrap();
    let name = group.device_name(lv);
    for discards in [true, false] {
        let device = group.devices().unwrap().into_iter().find(|d| d.name == name).expect("the volume's device");
        assert_eq!(device.open, 0, "something has {volume} open");
        let raw = group.open(&device).unwrap();
        // Not zero to begin with: a wipe that does nothing is seen to.
        let page = Page([0x5a; 4096]);
        for at in (0..raw.bytes()).step_by(1 << 30) {
            raw.write_at(at, &page.0).unwrap();
        }
        raw.flush().unwrap();
        let allowed = group.set_discard_limit(&device, 1 << 30).unwrap() > 0;
        let wiper = Wiper::new(discards);
        let started = std::time::Instant::now();
        wiper.wipe(&*raw, allowed, &|_| {}).unwrap();
        let secs = started.elapsed().as_secs_f64();
        let mode = if discards && allowed && wiper.discards.load(std::sync::atomic::Ordering::Relaxed) { "discard" } else { "zeros" };
        eprintln!(
            "WIPE {{\"volume\": \"{volume}\", \"bytes\": {}, \"asked\": \"{}\", \"mode\": \"{mode}\", \"discard_allowed\": {allowed}, \"seconds\": {secs:.1}, \"mb_per_s\": {:.0}}}",
            raw.bytes(),
            if discards { "discard" } else { "zeros" },
            raw.bytes() as f64 / secs / 1e6
        );
    }
}
