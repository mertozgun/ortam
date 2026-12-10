//! The life of a volume with a command killed, the node killed or the power cut at every step of
//! every command, and what must be true after each.

use super::fake::FakeGroup;
use super::wipe::Wiper;
use super::*;
use crate::record::DiskRecord;

const GIB: u64 = 1 << 30;
const A: Uuid = Uuid::from_u128(0xa);
const B: Uuid = Uuid::from_u128(0xb);
const DISK: u64 = 64 << 20;
/// 3 GiB on two drives: the reserve, two lanes of a disk, and some disks.
const DRIVES: [u64; 2] = [512, 256];

struct World {
    group: FakeGroup,
    dir: tempfile::TempDir,
}

/// What is left of the world a command or the node died in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum After {
    /// The command alone was killed; the node lives on.
    Command,
    /// The node was; the kernel lives on.
    Node,
    /// The power went. What was not flushed may be there, metadata and data each.
    Power { meta: bool, data: bool },
}

const AFTERS: [After; 6] = [
    After::Command,
    After::Node,
    After::Power { meta: false, data: false },
    After::Power { meta: false, data: true },
    After::Power { meta: true, data: false },
    After::Power { meta: true, data: true },
];

impl World {
    fn new() -> Self {
        Self::of(&DRIVES)
    }

    fn of(drives: &[u64]) -> Self {
        Self { group: FakeGroup::new(drives), dir: tempfile::tempdir().unwrap() }
    }

    fn records(&self) -> Records {
        Records::new(self.dir.path())
    }

    /// A node starts, as `main` does it.
    fn start(&self) -> Result<Volumes> {
        self.start_with(&BTreeMap::new())
    }

    fn start_with(&self, running: &BTreeMap<Uuid, (i64, i64)>) -> Result<Volumes> {
        let process = File::create(self.dir.path().join("lock"))?;
        let volumes = Volumes::open(Arc::new(self.group.clone()), self.dir.path(), process, 2, Arc::default())?;
        volumes.reconcile(&self.records(), running)?;
        volumes.take_new_extents()?;
        Ok(volumes)
    }

    /// A started node with every wipe done.
    pub fn settled(&self) -> Volumes {
        let volumes = self.start().unwrap();
        wipe_all(&volumes).unwrap();
        volumes
    }

    fn cut(&self, after: After) {
        self.group.revive();
        if let After::Power { meta, data } = after {
            self.group.power_cut(meta, data);
        }
    }

    /// What is true at any moment, with a node running or not.
    fn check(&self, when: &str) {
        let Some(recorded) = read_recorded(self.dir.path()).unwrap() else { return };
        // Before the tag the group is nobody's, and nothing is allocated from it.
        if !self.group.report().unwrap().tags.iter().any(|t| t == &format!("{BINDING_TAG}{}", recorded.binding)) {
            return;
        }
        let known = recorded.physical_volumes.iter().map(|(uuid, pv)| (uuid.clone(), pv.extents.clone())).collect();
        assert_eq!(self.group.free_not_zero(&known), [], "free extents that do not read zero, {when}");
    }

    /// What is true once a node has started.
    fn check_started(&self, volumes: &Volumes, when: &str) {
        self.check(when);
        assert!(self.group.suspended().is_empty(), "suspended: {:?}, {when}", self.group.suspended());
        for volume in volumes.list().unwrap() {
            if let Kind::Disk(id) = volume.kind {
                let record = self.records().disk(id).unwrap();
                assert!(record.is_some_and(|r| r.lvm_uuid == volume.lvm_uuid) && !volume.incomplete, "{} without its record, {when}", volume.name);
            }
            if let Kind::Quarantined(id) = volume.kind {
                assert!(self.records().quarantined(id).unwrap().is_some(), "{} without its record, {when}", volume.name);
            }
            if volume.kind != Kind::Trash {
                volumes.ready(&volume.kind).unwrap_or_else(|e| panic!("{}: {e:#}, {when}", volume.name));
            }
        }
        for record in self.records().disks().unwrap() {
            assert!(volumes.find(&Kind::Disk(record.sandbox_id)).unwrap().is_some(), "a record without a disk, {when}");
        }
    }

    /// Where the disk with this content is, if it is anywhere.
    fn holds(&self, content: u64) -> Option<Kind> {
        let names = self.group.names();
        let name = names.iter().find(|n| self.group.content(n).iter().all(|c| *c == content))?;
        Some(Kind::of(name))
    }
}

fn wiper() -> Wiper {
    Wiper { write_per_sec: u64::MAX, read_per_sec: u64::MAX, ..Wiper::new(true) }
}

fn wipe_all(volumes: &Volumes) -> Result<()> {
    while volumes.wipe_one(&wiper(), &mut Vec::new())? {}
    Ok(())
}

fn record(id: Uuid, volume: &Volume, doomed: bool) -> DiskRecord {
    DiskRecord {
        sandbox_id: id,
        lvm_uuid: volume.lvm_uuid.clone(),
        cluster_epoch: 1,
        generation: 1,
        base_version: "base".into(),
        saved_as: None,
        doomed,
    }
}

fn made<T>(room: Room<T>) -> T {
    match room {
        Room::Made(made) => made,
        Room::Clearing(_) => panic!("clearing"),
        Room::Lacking(why) => panic!("{why}"),
    }
}

/// Steps 1 to 6 of a cold Start, up to a disk that is ahead of storage.
fn create(world: &World, volumes: &Volumes, id: Uuid, content: u64) -> Result<Volume> {
    let (_starting, fresh) = made(volumes.make_disk(id, DISK, "base")?);
    let name = Kind::Disk(id).name();
    assert!(world.group.content(&name).iter().all(|c| *c == 0), "a new disk reads zero");
    world.group.write(&name, content);
    world.group.flush()?;
    world.records().write_disk(&record(id, &fresh.0, true))?;
    let disk = volumes.complete(Fresh(fresh.0.clone()), None)?;
    world.records().write_disk(&record(id, &disk, false))?;
    Ok(disk)
}

/// Runs `script` in a new world, over and over, with the next step of a command killed each time,
/// until it is not killed any more; checks the world after each, and again after the node (or the
/// same node) has cleaned up. Returns how many steps there were.
fn at_every_step(prepare: impl Fn(&World) -> Volumes, script: impl Fn(&World, &Volumes) -> Result<()>, check: impl Fn(&World, &Volumes, After, &str)) -> u32 {
    let mut steps = 0;
    for after in AFTERS {
        for step in 0.. {
            assert!(step < 400);
            let when = format!("killed at step {step}, then {after:?}");
            let world = World::new();
            let volumes = prepare(&world);
            world.group.kill_after(step, after != After::Command);
            let done = script(&world, &volumes);
            let killed = world.group.revive();
            if !killed {
                done.unwrap();
                steps = steps.max(step);
                break;
            }
            let volumes = if after == After::Command {
                // What was killed is asked for again.
                done.or_else(|_| script(&world, &volumes)).unwrap_or_else(|e| panic!("{e:#}, {when}"));
                // As the next heartbeat does; and then the power goes: what was done stays done.
                volumes.space().unwrap();
                drop(volumes);
                world.group.power_cut(false, false);
                world.start().unwrap_or_else(|e| panic!("{e:#}, {when}"))
            } else {
                drop(volumes);
                world.cut(after);
                world.check(&when);
                let volumes = world.start().unwrap_or_else(|e| panic!("{e:#}, {when}"));
                world.check_started(&volumes, &when);
                volumes
            };
            check(&world, &volumes, after, &when);
            wipe_all(&volumes).unwrap_or_else(|e| panic!("{e:#}, {when}"));
            world.check_started(&volumes, &when);
            assert!(volumes.list().unwrap().iter().all(|v| v.kind != Kind::Trash), "{when}");
            // And the group is as good as new.
            create(&world, &volumes, B, 22).unwrap_or_else(|e| panic!("{e:#}, {when}"));
            assert_eq!(world.holds(22), Some(Kind::Disk(B)), "{when}");
            world.check(&when);
        }
    }
    steps
}

#[test]
fn a_group_is_taken_whatever_is_killed() {
    for after in &AFTERS[1..] {
        for step in 0.. {
            let when = format!("killed at step {step}, then {after:?}");
            let world = World::new();
            world.group.kill_after(step, true);
            let started = world.start();
            if !world.group.revive() {
                assert!(started.is_ok() && step > 10, "{step}");
                break;
            }
            drop(started);
            world.cut(*after);
            let volumes = world.start().unwrap_or_else(|e| panic!("{e:#}, {when}"));
            world.check_started(&volumes, &when);
            assert!(matches!(volumes.make_disk(A, DISK, "base").unwrap(), Room::Clearing(_)), "nothing is free before it was wiped, {when}");
            wipe_all(&volumes).unwrap();
            world.check_started(&volumes, &when);
            create(&world, &volumes, A, 11).unwrap();
            assert_eq!(volumes.space().unwrap().total_mib, 768 * 4);
        }
    }
}

/// A device of the group that something holds open maps free extents of a group to be taken: the
/// group is not taken, and nothing of it is changed (whoever holds it may write there).
#[test]
fn a_group_with_a_device_held_open_is_not_taken() {
    let world = World::new();
    world.group.stray_device("pv0", 0, 8);
    let refused = world.start().err().unwrap();
    assert!(format!("{refused:#}").contains("is open"), "{refused:#}");
    assert!(world.group.names().is_empty() && read_recorded(world.dir.path()).unwrap().is_none());
    assert_eq!(world.group.with(|s| s.calls.clone()), Vec::<String>::new());
}

#[test]
fn making_filling_and_completing_a_disk_survives_every_step() {
    let script = |world: &World, volumes: &Volumes| {
        if volumes.find(&Kind::Disk(A))?.is_some_and(|v| !v.incomplete) {
            return Ok(());
        }
        create(world, volumes, A, 11).map(drop)
    };
    let steps = at_every_step(World::settled, script, |world, volumes, after, when| {
        // The disk is there whole, with its record, or not at all.
        match volumes.find(&Kind::Disk(A)).unwrap() {
            Some(disk) => {
                assert!(world.group.content(&disk.name).iter().all(|c| *c == 11), "{when}");
                assert!(world.records().disk(A).unwrap().is_some(), "{when}");
            }
            None => assert!(world.records().disk(A).unwrap().is_none() && after != After::Command, "{when}"),
        }
        // A Start that died leaves no quarantine behind.
        assert!(volumes.list().unwrap().iter().all(|v| !matches!(v.kind, Kind::Quarantined(_))), "{when}");
    });
    assert!(steps > 6, "{steps}");
}

/// A world with the disk A, ahead of storage.
fn with_disk(world: &World) -> Volumes {
    let volumes = world.settled();
    create(world, &volumes, A, 11).unwrap();
    volumes
}

#[test]
fn a_released_disk_is_wiped_and_one_that_was_not_is_kept_at_every_step() {
    let script = |world: &World, volumes: &Volumes| {
        volumes.release(&Kind::Disk(A), None)?;
        world.records().remove_disk(A)?;
        wipe_all(volumes)
    };
    let steps = at_every_step(with_disk, script, |world, volumes, after, when| match after {
        After::Command => assert_eq!(world.holds(11), None, "{when}"),
        // Not decided yet, durably: the disk is the Sandbox's as it was. Or decided.
        _ => match volumes.find(&Kind::Disk(A)).unwrap() {
            Some(disk) => assert!(world.group.content(&disk.name).iter().all(|c| *c == 11), "{when}"),
            None => assert!(world.records().disk(A).unwrap().is_none(), "{when}"),
        },
    });
    assert!(steps > 8, "{steps}");
}

#[test]
fn a_disk_moves_into_quarantine_once_at_every_step() {
    let quarantine = |world: &World, volumes: &Volumes| {
        let Some(disk) = volumes.find(&Kind::Disk(A))? else {
            // Asked for again: the rename had happened.
            return world.records().remove_disk(A);
        };
        let id = start::quarantine_id(volumes.binding(), &disk.lvm_uuid);
        let record = lost_record(id, A, &disk, 1, 1);
        volumes.quarantine(&world.records(), &record, &disk)
    };
    at_every_step(with_disk, quarantine, |world, volumes, after, when| {
        let held = world.holds(11).unwrap_or_else(|| panic!("the disk is gone, {when}"));
        let quarantined = world.records().all_quarantined().unwrap();
        match held {
            Kind::Disk(id) => {
                assert_eq!((id, quarantined.len()), (A, 0), "{when}");
                assert_ne!(after, After::Command, "{when}");
            }
            Kind::Quarantined(id) => {
                assert_eq!(quarantined.iter().map(|q| q.quarantine_id).collect::<Vec<_>>(), [id], "{when}");
                assert!(world.records().disk(A).unwrap().is_none(), "{when}");
                let name = Kind::Quarantined(id).name();
                let uuid = volumes.list().unwrap().into_iter().find(|v| v.name == name).unwrap().lvm_uuid;
                assert_eq!(id, start::quarantine_id(volumes.binding(), &uuid));
            }
            other => panic!("{other:?}, {when}"),
        }
    });
}

#[test]
fn a_disk_and_a_lane_grow_at_every_step() {
    let script = |world: &World, volumes: &Volumes| {
        let (_starting, disk) = made(volumes.start_disk(A, 2 * DISK)?);
        assert_eq!(disk.bytes, 2 * DISK);
        assert_eq!(world.group.content(&disk.name)[16..], [0; 16], "the new part reads zero");
        volumes.lane(0, DISK)?;
        world.group.write("lane_0", 77);
        let lane = volumes.lane(0, 2 * DISK)?;
        assert_eq!(lane.bytes, 2 * DISK);
        volumes.lane(1, 2 * DISK).map(drop)
    };
    at_every_step(with_disk, script, |world, volumes, _, when| {
        let disk = volumes.find(&Kind::Disk(A)).unwrap().unwrap_or_else(|| panic!("the disk is gone, {when}"));
        assert_eq!(world.group.content(&disk.name)[..16], [11; 16], "{when}");
        let (_starting, disk) = made(volumes.start_disk(A, 2 * DISK).unwrap());
        assert_eq!(disk.bytes, 2 * DISK);
        // Neither shrinks.
        assert!(volumes.start_disk(A, DISK).unwrap_err().to_string().contains("never shrinks"));
        assert_eq!(volumes.lane(1, DISK).unwrap().bytes % DISK, 0);
    });
}

/// A drive of its own for each lane, where there is room.
#[test]
fn the_second_lane_is_on_another_drive() {
    let world = World::new();
    let volumes = world.settled();
    let drive = |n| volumes.group().report().unwrap().lv(&Kind::Lane(n).name()).unwrap().places.keys().cloned().collect::<Vec<_>>();
    volumes.lane(0, DISK).unwrap();
    volumes.lane(1, DISK).unwrap();
    assert!(drive(0).len() == 1 && drive(1).len() == 1 && drive(0) != drive(1));
    assert!(volumes.lane(2, DISK).is_err());
    // A lane too many is released at the next start, the others are kept.
    world.group.operator_creates("lane_2", "pv0", 500, 4);
    drop(volumes);
    let volumes = world.start().unwrap();
    let lanes = |v: &Volumes| v.list().unwrap().into_iter().filter(|v| matches!(v.kind, Kind::Lane(_))).count();
    assert_eq!(lanes(&volumes), 2);
}

/// A disk the node finds without its record, and a quarantined disk whose record is lost, are of
/// a run nobody can name: the Sandbox's journal may be of a later one. Their records say
/// `(0, 0)`, which Control takes as possibly older than any restore point.
#[test]
fn a_disk_quarantined_without_its_record_is_of_an_unknown_run() {
    let world = World::new();
    let volumes = with_disk(&world);
    let disk = volumes.find(&Kind::Disk(A)).unwrap().unwrap();
    drop(volumes);
    world.records().remove_disk(A).unwrap();
    let volumes = world.start().unwrap();
    let id = start::quarantine_id(volumes.binding(), &disk.lvm_uuid);
    let quarantined = world.records().quarantined(id).unwrap().unwrap();
    assert_eq!((quarantined.sandbox_id, quarantined.source_epoch, quarantined.source_generation), (A, 0, 0));
    world.records().remove_quarantined(id).unwrap();
    drop(volumes);

    drop(world.start().unwrap());
    let rebuilt = world.records().quarantined(id).unwrap().unwrap();
    assert_eq!((rebuilt.sandbox_id, rebuilt.source_epoch, rebuilt.source_generation), (A, 0, 0));
}

/// What a node finds that holds a disk nothing in the state directory speaks for.
#[test]
fn a_disk_without_its_record_goes_to_quarantine_unless_its_vm_runs() {
    let world = World::new();
    let volumes = with_disk(&world);
    let disk = volumes.find(&Kind::Disk(A)).unwrap().unwrap();
    drop(volumes);

    // Its VM runs, with a journal that says so: the disk is the Sandbox's, ahead of storage.
    for lost in [true, false] {
        if lost {
            world.records().remove_disk(A).unwrap();
        } else {
            world.records().write_disk(&DiskRecord { lvm_uuid: "another".into(), saved_as: Some(B), ..record(A, &disk, false) }).unwrap();
        }
        world.group.open_count(&disk.name, 1);
        let volumes = world.start_with(&BTreeMap::from([(A, (3, 9))])).unwrap();
        world.check_started(&volumes, "rebuilt");
        let rebuilt = world.records().disk(A).unwrap().unwrap();
        assert_eq!((rebuilt.pair(), rebuilt.saved_as, rebuilt.doomed, rebuilt.base_version.as_str()), ((3, 9), None, false, "base"));
        // Not while something that is no such VM has it open.
        world.records().remove_disk(A).unwrap();
        drop(volumes);
        drop(world.start().unwrap());
        assert_eq!(world.holds(11), Some(Kind::Disk(A)));
        world.group.open_count(&disk.name, -1);
    }

    let volumes = world.start().unwrap();
    world.check_started(&volumes, "quarantined");
    let id = start::quarantine_id(volumes.binding(), &disk.lvm_uuid);
    assert_eq!(world.holds(11), Some(Kind::Quarantined(id)));
    let quarantined = world.records().quarantined(id).unwrap().unwrap();
    assert_eq!((quarantined.sandbox_id, quarantined.base_version.as_str()), (A, "base"));

    // Its record is lost too: the same id again, so that Control's row stays the row.
    world.records().remove_quarantined(id).unwrap();
    drop(volumes);
    let volumes = world.start().unwrap();
    world.check_started(&volumes, "rebuilt in quarantine");
    assert_eq!(world.records().quarantined(id).unwrap().unwrap().sandbox_id, A);
    assert_eq!(world.holds(11), Some(Kind::Quarantined(id)));
    // A record of a disk that is not there goes.
    world.records().write_disk(&record(B, &disk, false)).unwrap();
    drop(volumes);
    world.check_started(&world.start().unwrap(), "a record too many");
    assert!(world.records().disk(B).unwrap().is_none());
}

/// Wrong or lost state directory: the node does not start, and nothing is changed.
#[test]
fn a_node_changes_nothing_in_a_group_that_is_not_its_own() {
    let world = World::new();
    let volumes = with_disk(&world);
    drop(volumes);
    // Something for a hasty node to clean.
    world.group.with(|s| s.calls.clear());
    world.group.kill_after(2, true);
    let _ = world.group.rename(&Kind::Disk(A).name(), "trash_0123456789abcdef");
    world.group.revive();
    assert!(!world.group.suspended().is_empty());
    let before = (world.group.names(), world.group.suspended());
    world.group.with(|s| s.calls.clear());
    for dir in [tempfile::tempdir().unwrap(), {
        let other = World::new();
        drop(other.start().unwrap());
        other.dir
    }] {
        let process = File::create(dir.path().join("lock")).unwrap();
        let count_before = std::fs::read(dir.path().join("node_start.json")).ok();
        let refused = Volumes::open(Arc::new(world.group.clone()), dir.path(), process, 2, Arc::default()).err().unwrap().to_string();
        assert!(refused.contains("refusing to start") && refused.contains("nothing was changed"), "{refused}");
        assert_eq!(std::fs::read(dir.path().join("node_start.json")).ok(), count_before, "a refused start counts no start");
        assert_eq!((world.group.names(), world.group.suspended()), before);
        assert!(world.group.with(|s| s.calls.is_empty()));
    }
    // Unreadable is not lost.
    let json = std::fs::read(volumes_json(world.dir.path())).unwrap();
    std::fs::write(volumes_json(world.dir.path()), b"{").unwrap();
    assert!(world.start().is_err() && world.group.with(|s| s.calls.is_empty()));
    std::fs::write(volumes_json(world.dir.path()), json).unwrap();
    world.check_started(&world.start().unwrap(), "its own");
    assert_eq!(world.holds(11), Some(Kind::Disk(A)));
}

/// A group is not taken while a device of no volume of it maps one of its drives, or while a
/// drive of it cannot be told from another one; nothing of it is changed.
#[test]
fn a_group_somebody_maps_or_on_an_unknown_drive_is_not_taken() {
    let world = World::new();
    // A lane a crash left: the group is still one to take, and nothing of it is changed.
    world.group.operator_creates("lane_0", "pv0", 0, 4);
    world.group.with(|s| s.calls.clear());
    world.group.with(|s| s.others = vec![("crypt0".into(), "pv1".into())]);
    let refused = world.start().err().unwrap();
    assert!(format!("{refused:#}").contains("crypt0"), "{refused:#}");
    assert_eq!(world.group.with(|s| s.calls.clone()), Vec::<String>::new(), "nothing was changed");
    world.group.with(|s| s.others.clear());
    world.group.set_drive(0, "");
    let refused = world.start().err().unwrap();
    assert!(format!("{refused:#}").contains("cannot be told"), "{refused:#}");
    assert!(world.group.names() == ["lane_0"] && read_recorded(world.dir.path()).unwrap().is_none(), "nothing was taken");
    assert_eq!(world.group.with(|s| s.calls.clone()), Vec::<String>::new(), "nothing was changed");
    world.group.set_drive(0, "drive0");
    world.settled();
}

/// A device of no volume that maps free extents while something holds it open: whoever has it may
/// write there, so those extents are not taken for zero any more, also once it is gone.
#[test]
fn what_an_open_stray_device_maps_is_no_longer_taken_for_zero() {
    let world = World::new();
    let volumes = world.settled();
    let stray = Extents::new(500, 8);
    assert!(read_recorded(world.dir.path()).unwrap().unwrap().physical_volumes["pv0"].extents.and(&stray) == stray);
    world.group.stray_device("pv0", 500, 8);
    volumes.space().unwrap();
    assert!(read_recorded(world.dir.path()).unwrap().unwrap().physical_volumes["pv0"].extents.and(&stray).is_empty());

    // One of a name of ours that is closed again by the time the node looks: it is removed, and
    // what it mapped is not taken for zero either; also at the node's next start.
    for (look, at) in [(true, 480), (false, 490)] {
        let stray = Extents::new(at, 4);
        let name = Kind::Disk(Uuid::from_u128(at as u128)).name();
        world.group.stray_device_named(&name, &format!("gone{at}"), "pv0", at, 4, 0);
        if look {
            volumes.space().unwrap();
        } else {
            drop(volumes.clone());
            let restarted = world.start().unwrap();
            restarted.space().unwrap();
        }
        // Not free: unrecorded, or (after a start) under a volume that is wiped before its room is used.
        let unrecorded = read_recorded(world.dir.path()).unwrap().unwrap().physical_volumes["pv0"].extents.and(&stray).is_empty();
        let to_wipe = world.group.report().unwrap().lvs.iter().filter(|lv| Kind::of(&lv.name) == Kind::Trash).any(|lv| lv.places.get("pv0").is_some_and(|e| e.and(&stray) == stray));
        assert!(unrecorded || to_wipe, "{look}");
    }
}

/// What a closed stray device mapped is recorded as not zero before the device is removed: a
/// node killed at any step of putting it right does not take those extents for zero afterwards.
#[test]
fn a_stray_device_is_distrusted_before_it_is_removed_whatever_is_killed() {
    let stray = Extents::new(480, 4);
    for step in 0.. {
        let world = World::new();
        let volumes = world.settled();
        world.group.stray_device_named(&Kind::Disk(A).name(), "gone", "pv0", 480, 4, 0);
        world.group.kill_after(step, true);
        let _ = volumes.space();
        let killed = world.group.revive();
        drop(volumes);
        world.start().unwrap().space().unwrap();
        let unrecorded = read_recorded(world.dir.path()).unwrap().unwrap().physical_volumes["pv0"].extents.and(&stray).is_empty();
        let to_wipe = world.group.report().unwrap().lvs.iter().filter(|lv| Kind::of(&lv.name) == Kind::Trash).any(|lv| lv.places.get("pv0").is_some_and(|e| e.and(&stray) == stray));
        assert!(unrecorded || to_wipe, "killed at step {step}");
        if !killed {
            break;
        }
    }
}

/// A group on md, device-mapper or any stacked device is refused, changing nothing; loop files
/// only in a lab group.
#[test]
fn a_group_on_a_stacked_device_is_refused_and_loop_files_only_in_a_lab() {
    let world = World::new();
    for layer in ["md", "dm", "loop"] {
        world.group.set_layer(1, Some(layer));
        let refused = world.start().err().unwrap();
        assert!(format!("{refused:#}").contains(&format!("/dev/pv1 ({layer})")), "{refused:#}");
        assert!(world.group.names().is_empty() && read_recorded(world.dir.path()).unwrap().is_none(), "nothing was taken");
    }
    world.group.tag_group(&[LAB_TAG.into()], &[]).unwrap();
    assert!(world.start().unwrap().lab());
    world.group.set_layer(1, Some("md"));
    assert!(world.start().is_err(), "md also in a lab");
}

/// The documented procedure, with a crash at every step of it.
#[test]
fn a_group_is_taken_over_with_its_disks_in_quarantine() {
    for after in &AFTERS[1..] {
        for step in 0.. {
            let when = format!("killed at step {step}, then {after:?}");
            let mut world = World::new();
            drop(with_disk(&world));
            let tags: Vec<String> = world.group.report().unwrap().tags.into_iter().collect();
            world.group.tag_group(&[TAKE_TAG.into()], &tags).unwrap();
            world.group.flush().unwrap();
            world.dir = tempfile::tempdir().unwrap();
            // Not while a VM of the old node runs on it.
            world.group.open_count(&Kind::Disk(A).name(), 1);
            assert!(world.start().is_err());
            world.group.open_count(&Kind::Disk(A).name(), -1);

            world.group.kill_after(step, true);
            let started = world.start();
            if !world.group.revive() {
                started.unwrap();
                break;
            }
            drop(started);
            world.cut(*after);
            let volumes = world.start().unwrap_or_else(|e| panic!("{e:#}, {when}"));
            world.check_started(&volumes, &when);
            let Some(Kind::Quarantined(id)) = world.holds(11) else { panic!("{:?}, {when}", world.holds(11)) };
            assert_eq!(world.records().quarantined(id).unwrap().unwrap().sandbox_id, A, "{when}");
            assert!(!volumes.group().report().unwrap().tags.contains(TAKE_TAG), "{when}");
            wipe_all(&volumes).unwrap();
            world.check_started(&volumes, &when);
        }
    }
}

/// A drive or extents an operator added, and volumes an operator made, at every step.
#[test]
fn new_extents_are_used_once_they_were_wiped() {
    for after in &AFTERS[1..] {
        for step in 0.. {
            let when = format!("killed at step {step}, then {after:?}");
            let world = World::new();
            drop(with_disk(&world));
            world.group.operator_creates("home", "pv0", 400, 20);
            world.group.add_drive(64);
            world.group.flush().unwrap();
            world.group.kill_after(step, true);
            let started = world.start();
            if !world.group.revive() {
                started.unwrap();
                break;
            }
            drop(started);
            world.cut(*after);
            let volumes = world.start().unwrap_or_else(|e| panic!("{e:#}, {when}"));
            world.check_started(&volumes, &when);
            wipe_all(&volumes).unwrap();
            world.check_started(&volumes, &when);
            let space = volumes.space().unwrap();
            assert_eq!((space.total_mib, space.foreign_mib), ((512 + 256 + 64) * 4, 80), "{when}");
            // The operator's volume goes, with what it held: its extents stay out until a start
            // has wiped them.
            world.group.remove("home").unwrap();
            world.check(&when);
            drop(volumes);
            let volumes = world.start().unwrap();
            world.check_started(&volumes, &when);
            wipe_all(&volumes).unwrap();
            world.check_started(&volumes, &when);
            assert_eq!(volumes.space().unwrap().foreign_mib, 0);
            assert_eq!(world.holds(11), Some(Kind::Disk(A)), "{when}");
        }
    }
}

#[test]
fn while_a_drive_is_missing_whole_disks_are_served_and_nothing_is_changed() {
    let world = World::new();
    let volumes = world.settled();
    // On the drive with the most room, which is the first; then on the other.
    create(&world, &volumes, A, 11).unwrap();
    let drive_of = |name: &str| world.group.report().unwrap().lv(name).unwrap().places.keys().cloned().collect::<Vec<_>>();
    assert_eq!(drive_of(&Kind::Disk(A).name()), ["pv0"]);
    let (_s, other) = made(volumes.make_disk(B, 600 << 20, "base").unwrap());
    world.records().write_disk(&record(B, &other.0, false)).unwrap();
    volumes.complete(other, None).unwrap();
    volumes.release(&Kind::Disk(Uuid::from_u128(9)), None).unwrap();
    drop(volumes);

    let all = world.group.names();
    // A drive that cannot be told from another one is served nothing from either.
    world.group.set_drive(1, "");
    let volumes = world.start().unwrap();
    assert!(volumes.fault().unwrap().contains("cannot be told"));
    assert!(volumes.make_disk(Uuid::from_u128(3), DISK, "base").is_err());
    drop(volumes);
    world.group.set_drive(1, "drive1");
    for gone in [0, 1] {
        for replaced in [false, true] {
            if replaced { world.group.set_drive(gone, "another drive") } else { world.group.set_missing(gone, true) }
            world.group.with(|s| s.calls.clear());
            let volumes = world.start().unwrap();
            assert!(volumes.fault().unwrap().contains(if replaced { "another drive" } else { "missing" }));
            assert_eq!(world.group.names(), all, "nothing was made, renamed or removed");
            assert!(world.records().disk(A).unwrap().is_some() && world.records().disk(B).unwrap().is_some());
            let ready = |id| volumes.ready(&Kind::Disk(id)).is_ok();
            let on_gone = |id| drive_of_all(&world, id).contains(&format!("pv{gone}"));
            assert_eq!((ready(A), ready(B)), (!on_gone(A), !on_gone(B)));
            assert!(volumes.make_disk(Uuid::from_u128(3), DISK, "base").is_err());
            assert!(volumes.release(&Kind::Disk(A), None).is_err());
            assert_eq!(world.group.names(), all);
            drop(volumes);
            if replaced { world.group.set_drive(gone, &format!("drive{gone}")) } else { world.group.set_missing(gone, false) }
            let volumes = world.start().unwrap();
            assert_eq!(volumes.fault(), None);
            world.check_started(&volumes, "the drive is back");
            assert_eq!(world.holds(11), Some(Kind::Disk(A)));
        }
    }
}

fn drive_of_all(world: &World, id: Uuid) -> Vec<String> {
    world.group.with(|_| ());
    let report = Report { ..world.group.report().unwrap() };
    let lv = report.lv(&Kind::Disk(id).name()).unwrap();
    match &lv.segments {
        Some(segments) => segments.iter().map(|s| s.pv.clone()).collect(),
        // The missing one is the one that is not listed.
        None => ["pv0", "pv1"].iter().filter(|pv| !lv.places.contains_key(**pv)).map(|pv| pv.to_string()).collect(),
    }
}

/// Admission by what stays free: the reserve, and what the lanes lack.
#[test]
fn what_is_admitted_leaves_the_lanes_their_room() {
    // 8 GiB, less 16 MiB for the probe.
    let world = World::of(&[2048]);
    let volumes = world.settled();
    let made_of = |bytes: u64, id: u128| volumes.make_disk(Uuid::from_u128(id), bytes, "base").unwrap();
    // A disk of 2 GiB needs two lanes as large and the reserve: 7 GiB.
    let (first, _disk) = made(made_of(2 * GIB, 1));
    // Another: 2 + 2 × 2 + 1 = 7 GiB, and not quite 6 are free.
    assert!(matches!(made_of(2 * GIB, 2), Room::Lacking(_)));
    assert!(volumes.start_disk(Uuid::from_u128(1), 2 * GIB).is_err(), "not complete");
    // The lanes are there: their room need not be kept again.
    volumes.lane(0, 2 * GIB).unwrap();
    volumes.lane(1, 2 * GIB).unwrap();
    assert!(matches!(made_of(GIB, 3), Room::Lacking(_)), "1 GiB, the reserve, and 16 MiB too little");
    let (_third, third) = made(made_of(GIB - (16 << 20), 3));
    let space = volumes.space().unwrap();
    assert_eq!((space.total_mib, space.lane_mib.clone(), space.wipe_debt_mib), (8192, vec![2048, 2048], 0));
    // Free is the group less everything but the lanes and what starts or runs here.
    assert_eq!(space.free_mib, 8192 - 16);
    drop(first);
    assert_eq!(volumes.space().unwrap().free_mib, 8192 - 16 - 2048, "its Start has ended");

    // What is being wiped is room to come, and no room yet.
    volumes.release(&third.0.kind, None).unwrap();
    assert!(matches!(made_of(GIB - (16 << 20), 4), Room::Clearing(_)));
    assert_eq!(volumes.space().unwrap().wipe_debt_mib, 1008);
    assert!(matches!(volumes.make_base("b", GIB - (16 << 20)).unwrap(), Room::Clearing(_)));
    assert!(matches!(volumes.make_base("b", GIB).unwrap(), Room::Lacking(_)));
    wipe_all(&volumes).unwrap();
    made(made_of(GIB - (16 << 20), 4));
}

#[test]
fn a_volume_that_something_has_open_is_neither_wiped_nor_renamed() {
    let world = World::new();
    let volumes = with_disk(&world);
    let name = Kind::Disk(A).name();
    world.group.open_count(&name, 1);
    assert!(volumes.release(&Kind::Disk(A), None).is_err());
    let disk = volumes.find(&Kind::Disk(A)).unwrap().unwrap();
    assert!(volumes.quarantine(&world.records(), &lost_record(B, A, &disk, 1, 1), &disk).is_err());
    assert!(volumes.start_disk(A, 2 * DISK).is_err(), "not extended");
    world.group.open_count(&name, -1);
    // Not by the UUID of an earlier one.
    volumes.release(&Kind::Disk(A), Some("another")).unwrap();
    assert_eq!(world.holds(11), Some(Kind::Disk(A)));
    volumes.release(&Kind::Disk(A), Some(&disk.lvm_uuid)).unwrap();

    // A descriptor on the trash, before the wipe or right as it begins.
    let trash = volumes.list().unwrap().into_iter().find(|v| v.kind == Kind::Trash).unwrap().name;
    world.group.open_count(&trash, 1);
    assert!(volumes.wipe_one(&wiper(), &mut Vec::new()).is_err());
    world.group.open_count(&trash, -1);
    world.group.with(|s| s.intruder = true);
    assert!(volumes.wipe_one(&wiper(), &mut Vec::new()).is_err());
    assert!(world.group.content(&trash).iter().all(|c| *c == 11), "not a byte was wiped");
    world.group.with(|s| s.intruder = false);
    world.group.open_count(&trash, -1);

    // Something writes to it after it was read back, before it is removed: it is wiped again.
    world.group.with(|s| s.late_writer = true);
    assert!(volumes.wipe_one(&wiper(), &mut Vec::new()).is_err());
    assert!(volumes.list().unwrap().iter().any(|v| v.name == trash), "not removed");
    assert!(world.group.content(&trash).contains(&77));

    // A `lvremove` that is refused: all of it is wiped and read again.
    world.group.with(|s| s.refuse_removals = 1);
    assert!(volumes.wipe_one(&wiper(), &mut Vec::new()).is_err());
    world.group.write(&trash, 33);
    wipe_all(&volumes).unwrap();
    world.check("after a refused lvremove");
    assert_eq!(world.holds(33), None);
}

/// A drive whose discards cannot be trusted, and drives that are no NVMe ones.
#[test]
fn discards_are_used_where_they_were_seen_to_work() {
    let world = World::new();
    let volumes = with_disk(&world);
    assert!(volumes.probe_discards().unwrap());
    world.group.with(|s| s.discard_leaves_data = true);
    assert!(!volumes.probe_discards().unwrap());
    // And one that stops working: zeros, and the volume is zero all the same.
    volumes.release(&Kind::Disk(A), None).unwrap();
    wipe_all(&volumes).unwrap();
    world.check("a discard that leaves data");
}

/// One killed command after another, in one process: the same calls succeed afterwards.
#[test]
fn a_node_that_lives_on_puts_right_what_a_killed_command_left() {
    let mut rounds = 0;
    for step in 0..40 {
        let world = World::new();
        let volumes = with_disk(&world);
        let mut killed = false;
        for round in 0..3 {
            world.group.kill_after(step, false);
            let _ = volumes.start_disk(A, (2 + round) * DISK);
            let _ = volumes.lane(0, (1 + round) * DISK);
            let _ = create(&world, &volumes, B, 22 + round);
            let _ = volumes.release(&Kind::Disk(B), None);
            let _ = wipe_all(&volumes);
            killed |= world.group.revive();
        }
        rounds += u32::from(killed);
        made(volumes.start_disk(A, 4 * DISK).unwrap());
        volumes.lane(0, 4 * DISK).unwrap();
        volumes.release(&Kind::Disk(B), None).unwrap();
        world.records().remove_disk(B).unwrap();
        wipe_all(&volumes).unwrap();
        create(&world, &volumes, B, 99).unwrap();
        world.check_started(&volumes, &format!("step {step}"));
        assert_eq!(world.group.content(&Kind::Disk(A).name())[..16], [11; 16]);
    }
    assert!(rounds > 20, "{rounds}");
}

/// Every start of the node is later than the ones before it that used its state directory,
/// also when the clock went back since, and the count is written before the start reports.
#[test]
fn every_start_of_the_node_is_later_than_the_one_before() {
    let world = World::new();
    let count = world.dir.path().join("node_start.json");
    let start_of = |volumes: Volumes| volumes.next_stamp().node_start;
    let recorded = || serde_json::from_slice::<i64>(&std::fs::read(&count).unwrap()).unwrap();
    let first = start_of(world.start().unwrap());
    assert_eq!(recorded(), first);
    let second = start_of(world.start().unwrap());
    assert!(second > first, "{second} after {first}");
    assert_eq!(recorded(), second);
    // A clock behind the last start: the count goes on from it.
    let ahead = i64::MAX - 10;
    std::fs::write(&count, ahead.to_string()).unwrap();
    assert_eq!(start_of(world.start().unwrap()), ahead + 1);
    assert_eq!(recorded(), ahead + 1);
    // Unreadable is not lost: the node does not start.
    for unreadable in ["{", "-5", "\"x\"", &i64::MAX.to_string()] {
        std::fs::write(&count, unreadable).unwrap();
        assert!(world.start().is_err(), "{unreadable}");
    }
}

/// A disk of `bytes` that ended at once.
fn ended(volumes: &Volumes, id: Uuid, bytes: u64) {
    let (starting, _) = made(volumes.make_disk(id, bytes, "base").unwrap());
    drop(starting);
    volumes.release(&Kind::Disk(id), None).unwrap();
}

/// Room wiped for the first time comes in pieces of 16 GiB, wiped the smallest first: a group's
/// first Starts wait for one piece, not for the group.
#[test]
fn new_room_is_wiped_in_pieces_of_16_gib_the_smallest_first() {
    let world = World::of(&[10240]);
    let volumes = world.start().unwrap();
    let trash = || -> Vec<u64> { volumes.list().unwrap().iter().filter(|v| v.kind == Kind::Trash).map(|v| v.bytes >> 20).collect() };
    let pieces = trash();
    assert_eq!(pieces.iter().sum::<u64>(), (40 << 10) - 16, "all of it but the probe");
    assert_eq!(pieces.iter().filter(|p| **p == 16 << 10).count(), 2, "{pieces:?}");
    let smallest = *pieces.iter().min().unwrap();
    assert!(smallest < 16 << 10);
    assert!(volumes.wipe_one(&wiper(), &mut Vec::new()).unwrap());
    assert_eq!(trash(), [16 << 10, 16 << 10], "the smallest went first");
}

/// A large group's first room comes in about 64 pieces at most, each larger than 16 GiB: LVM's
/// metadata holds every volume.
#[test]
fn a_large_groups_new_room_comes_in_64_pieces_at_most() {
    // 2 TiB of 4 MiB extents on one drive, and on two.
    for drives in [&[524_288][..], &[262_144, 262_144]] {
        let world = World::of(drives);
        let volumes = world.start().unwrap();
        let pieces: Vec<u64> = volumes.list().unwrap().iter().filter(|v| v.kind == Kind::Trash).map(|v| v.bytes >> 20).collect();
        assert_eq!(pieces.iter().sum::<u64>(), (2 << 20) - 16, "all of it but the probe");
        assert!(pieces.len() <= 65 && pieces.iter().all(|p| *p > 16 << 10), "{} pieces on {} drives: {pieces:?}", pieces.len(), drives.len());
    }
}

/// A Start that lacks room that is being wiped is told how long the wipes ahead of it take on
/// drives that are not busy otherwise, 5 s to 10 minutes. The space reported says how long all
/// of them take, and that a wipe failed.
#[test]
fn a_start_that_waits_for_a_wipe_is_told_how_long() {
    let world = World::of(&[1024]);
    let volumes = world.settled();
    ended(&volumes, A, 512 << 20);
    // 0.1 µs a byte: 512 MiB in 53.7 s.
    volumes.0.wiping.looked(1e-7);
    // 900 MiB, two lanes as large and the reserve: 3,724 MiB, 156 MiB more than is free.
    let start = || volumes.make_disk(B, 900 << 20, "base").unwrap();
    assert!(matches!(start(), Room::Clearing(54)));
    let space = volumes.space().unwrap();
    assert_eq!((space.wipe_debt_mib, space.wipe_eta_secs, space.wipe_fault), (512, 54, None));
    volumes.0.wiping.failed(Some("I/O error".into()));
    assert_eq!(volumes.space().unwrap().wipe_fault.as_deref(), Some("failed: I/O error"));
    volumes.0.wiping.looked(0.0);
    assert!(matches!(start(), Room::Clearing(5)));
    volumes.0.wiping.looked(1e-5);
    assert!(matches!(start(), Room::Clearing(600)));
    wipe_all(&volumes).unwrap();
    let space = volumes.space().unwrap();
    assert_eq!((space.wipe_debt_mib, space.wipe_eta_secs, space.wipe_fault), (0, 0, None), "nothing to wipe, no fault");
    made(start());
}

/// A release that may be kept (`release_unless`) asks whether to keep the disk only once it holds
/// the group: a fence that closes while it waits for the group keeps the disk.
#[test]
fn a_release_asks_whether_to_keep_the_disk_once_it_holds_the_group() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    let world = World::new();
    let volumes = with_disk(&world);
    let pending = Arc::new(AtomicBool::new(false));
    let held = volumes.0.held.lock().unwrap();
    let releasing = std::thread::spawn({
        let (volumes, pending) = (volumes.clone(), pending.clone());
        move || volumes.release_unless(&Kind::Disk(A), None, || pending.load(SeqCst))
    });
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(!releasing.is_finished(), "the release did not wait for the group");
    pending.store(true, SeqCst);
    drop(held);
    assert!(!releasing.join().unwrap().unwrap());
    assert_eq!(world.holds(11), Some(Kind::Disk(A)));
    // Asked while the release holds the group.
    let mut asked_holding = false;
    assert!(!volumes.release_unless(&Kind::Disk(A), None, || {
        asked_holding = volumes.0.held.try_lock().is_err();
        true
    })
    .unwrap());
    assert!(asked_holding);
    pending.store(false, SeqCst);
    assert!(volumes.release_unless(&Kind::Disk(A), None, || pending.load(SeqCst)).unwrap());
    assert!(volumes.find(&Kind::Disk(A)).unwrap().is_none());
}
