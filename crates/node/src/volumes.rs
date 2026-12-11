//! The volumes of this node's group (ADR 0025): a Sandbox's disk is a linear volume of its own, as
//! large as the disk, and no volume shares an extent with another one.
//!
//! - **Every free extent the node allocates from reads zero.** A volume ends in one way
//!   ([`Volumes::release`]): renamed to `trash_*`, wiped whole and read back (`wipe`), removed.
//! - **Every change of the group is flushed** before the next step relies on it.
//! - **No volume is used whose device is not what LVM's metadata says** ([`Volumes::ready`]).
//! - The group belongs to one state directory (`start`), and a node changes nothing in another.

pub mod group;
pub mod lvm;
pub mod start;
pub mod wipe;

#[cfg(test)]
pub mod fake;
#[cfg(test)]
mod crash_tests;
#[cfg(all(test, target_os = "linux"))]
mod lvm_tests;

use crate::record::{QuarantineRecord, Records};
use crate::vm::{PersistedVm, write_json_atomic_fsync};
use anyhow::{Context, Result, bail, ensure};
use group::{Device, EXTENT, Extents, Group, Lv, Places, Pv, Report, Table};
use serde::{Deserialize, Serialize};
use start::{Action, Around, Binding, Record};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tracing::{info, warn};
use uuid::Uuid;

/// On the group: the binding, a UUID that `volumes.json` has too.
pub const BINDING_TAG: &str = "ortam.binding=";
/// On the group, set by an operator: the next node that finds no record takes it, disks and all.
pub const TAKE_TAG: &str = "ortam.take";
/// On a group that `deploy/host-prepare.sh --lab` or the lab harness made on loop files: a lab
/// group, not for production.
pub const LAB_TAG: &str = "ortam.lab";
/// On a volume whose content is not all there yet.
const INCOMPLETE_TAG: &str = "ortam.incomplete";
const SANDBOX_TAG: &str = "ortam.sandbox=";
const BASE_TAG: &str = "ortam.base=";
const SHA256_TAG: &str = "ortam.sha256=";

/// What stays free whatever is admitted.
const KEPT_FREE: u64 = 1 << 30;
/// A volume for the start's discard probe and for the capture's self-test, kept for ever.
const PROBE_BYTES: u64 = 16 << 20;
/// Room that is wiped for the first time is wiped in pieces, so that some of it can be used soon:
/// pieces of at least this much, and at most about `FIRST_WIPE_PIECES` of them (LVM's metadata
/// holds every volume; 366 volumes in 466 segments use a quarter of its default area, measured).
const FIRST_WIPE_PIECE: u64 = 16 << 30;
const FIRST_WIPE_PIECES: u64 = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Base(String),
    Disk(Uuid),
    Quarantined(Uuid),
    Lane(u8),
    Probe,
    Trash,
    /// Not a name of ours: kept, counted, reported.
    Foreign(String),
}

impl Kind {
    pub fn of(name: &str) -> Self {
        let id = |hex: &str| (hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then(|| Uuid::try_parse(hex).ok()).flatten();
        let trash = |hex: &str| hex.len() == 16 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let kind = match name.split_once('_') {
            Some(("base", version)) if !version.is_empty() && version.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) => {
                Some(Kind::Base(version.to_owned()))
            }
            Some(("sbx", hex)) => id(hex).map(Kind::Disk),
            Some(("quar", hex)) => id(hex).map(Kind::Quarantined),
            Some(("lane", n)) => n.parse().ok().filter(|lane: &u8| lane.to_string() == n).map(Kind::Lane),
            Some(("trash", hex)) if trash(hex) => Some(Kind::Trash),
            None if name == "probe" => Some(Kind::Probe),
            _ => None,
        };
        kind.unwrap_or_else(|| Kind::Foreign(name.to_owned()))
    }

    /// The volume of this kind. Trash has many names, one is made up.
    pub fn name(&self) -> String {
        match self {
            Kind::Base(version) => format!("base_{version}"),
            Kind::Disk(id) => format!("sbx_{}", id.simple()),
            Kind::Quarantined(id) => format!("quar_{}", id.simple()),
            Kind::Lane(n) => format!("lane_{n}"),
            Kind::Probe => "probe".to_owned(),
            Kind::Trash => format!("trash_{}", &Uuid::new_v4().simple().to_string()[..16]),
            Kind::Foreign(name) => name.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Volume {
    pub kind: Kind,
    pub name: String,
    pub bytes: u64,
    pub incomplete: bool,
    /// The base image a disk was filled from.
    pub base: Option<String>,
    /// The Sandbox a disk is of, by its tag.
    pub sandbox: Option<Uuid>,
    /// The hash a base image was verified as.
    pub sha256: Option<String>,
    pub lvm_uuid: String,
}

#[cfg(target_os = "linux")]
/// A volume as a save knows it.
pub struct Identity {
    pub dm_uuid: String,
    /// The physical volumes it is on, by LVM UUID.
    pub drives: BTreeSet<String>,
    pub bytes: u64,
}

impl Volume {
    fn of(lv: &Lv) -> Self {
        let tag = |prefix: &str| lv.tags.iter().find_map(|t| t.strip_prefix(prefix)).map(str::to_owned);
        Self {
            kind: Kind::of(&lv.name),
            name: lv.name.clone(),
            bytes: lv.extents * EXTENT,
            incomplete: lv.tags.contains(INCOMPLETE_TAG),
            base: tag(BASE_TAG),
            sandbox: tag(SANDBOX_TAG).and_then(|id| Uuid::try_parse(&id).ok()),
            sha256: tag(SHA256_TAG),
            lvm_uuid: lv.uuid.clone(),
        }
    }
}

/// `volumes.json`: what the node knows of its group. Written before the group's tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recorded {
    pub binding: Uuid,
    /// The LVM UUID of the group.
    pub group: String,
    /// By LVM UUID.
    pub physical_volumes: BTreeMap<String, RecordedPv>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedPv {
    /// `Pv::drive`. Another drive with this LVM UUID is not this one.
    pub drive: String,
    /// The extents that read zero while nothing holds them, and that nothing but this node's own
    /// volumes held since.
    pub extents: Extents,
}

/// The room asked for is being wiped: to be asked for again in about so many seconds.
#[derive(Debug)]
pub struct SpaceBeingCleared(pub u64);

impl std::fmt::Display for SpaceBeingCleared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("space is being cleared")
    }
}

impl std::error::Error for SpaceBeingCleared {}

/// A volume that was made for this caller and is not complete yet. All of it reads zero.
#[derive(Debug)]
pub struct Fresh(pub Volume);

/// Whether there is room.
#[derive(Debug)]
pub enum Room<T> {
    Made(T),
    /// Not yet: volumes that are being wiped have it, in about so many seconds (5 to 600).
    Clearing(u64),
    /// No: says why.
    Lacking(String),
}

/// A Start's disk among those the lanes are made for, until it is dropped: by then the disk is in
/// `running_vms`, or the Start has failed.
#[derive(Debug)]
pub struct Starting {
    sandbox: Uuid,
    starting: Arc<Mutex<BTreeMap<Uuid, u64>>>,
}

impl Drop for Starting {
    fn drop(&mut self) {
        self.starting.lock().unwrap().remove(&self.sandbox);
    }
}

/// The group as it is reported to Control, in MiB.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Space {
    pub total_mib: i64,
    /// The group less everything but the lanes and the disks that start or run here.
    pub free_mib: i64,
    /// Of each lane; 0: not made.
    pub lane_mib: Vec<i64>,
    pub wipe_debt_mib: i64,
    /// How long wiping all of it takes on drives that are not busy otherwise.
    pub wipe_eta_secs: i64,
    /// Why the wipe does not go on, while there is something to wipe.
    pub wipe_fault: Option<String>,
    pub foreign_mib: i64,
    pub stamp: ortam_proto::SpaceStamp,
}

#[derive(Clone)]
pub struct Volumes(Arc<Inner>);

struct Inner {
    /// The group is a lab group (`LAB_TAG`).
    lab: bool,
    group: Arc<Careful>,
    state_dir: PathBuf,
    lanes: u8,
    /// The group's lock among this node's threads, with what it guards.
    held: Mutex<Recorded>,
    starting: Arc<Mutex<BTreeMap<Uuid, u64>>>,
    running_vms: Arc<Mutex<BTreeMap<Uuid, PersistedVm>>>,
    wiper: wipe::Signal,
    wiping: wipe::Watch,
    faults: Mutex<BTreeMap<&'static str, String>>,
    /// Whether a cut or `ortam-resume` may hold a volume's device (its kind and device-mapper
    /// UUID): only they resume it then (ADR 0025, point 3). Set once by the saves.
    holds: std::sync::OnceLock<Holds>,
    /// The last measurement handed out (`space`).
    stamp: Mutex<ortam_proto::SpaceStamp>,
    /// The group's lock among processes, for as long as this one lives.
    _process: File,
}

/// The group as it was when its lock was taken, or was looked at again.
struct Locked<'a> {
    volumes: &'a Volumes,
    recorded: MutexGuard<'a, Recorded>,
    report: Report,
    devices: Vec<Device>,
}

/// The group's lock among processes: a second node process waits for the first, also for a
/// dead one that a drive still holds (its late write could land anywhere).
pub fn lock_group(vg: &str) -> Result<File> {
    use std::os::fd::AsRawFd as _;
    let path = Path::new("/run/lock").join(format!("ortam-group-{vg}.lock"));
    let file = std::fs::OpenOptions::new().create(true).truncate(false).read(true).write(true).open(&path).with_context(|| format!("open {}", path.display()))?;
    loop {
        // SAFETY: a plain lock of a descriptor this function holds.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(file);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error).with_context(|| format!("lock {}", path.display()));
        }
    }
}

/// Whether a cut or `ortam-resume` may hold a volume's device: its kind and device-mapper UUID.
pub type Holds = Box<dyn Fn(&Kind, &str) -> bool + Send + Sync>;

fn volumes_json(state_dir: &Path) -> PathBuf {
    state_dir.join("volumes.json")
}

fn read_recorded(state_dir: &Path) -> Result<Option<Recorded>> {
    let path = volumes_json(state_dir);
    let raw = match std::fs::read(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        raw => raw.with_context(|| format!("read {}", path.display()))?,
    };
    Ok(Some(serde_json::from_slice(&raw).with_context(|| format!("parse {}", path.display()))?))
}

fn node_start_json(state_dir: &Path) -> PathBuf {
    state_dir.join("node_start.json")
}

/// This start of the node process: later than every start before it that used this state
/// directory, whatever the clock did since, written before anything is reported. The clock only
/// counts when it is ahead, so that a start whose record was lost (a new state directory) is
/// still later than those before it unless the clock is behind as well. Runs under the group's
/// lock, so a second process of the node takes its start after the first one has ended.
fn next_node_start(state_dir: &Path) -> Result<i64> {
    let path = node_start_json(state_dir);
    let before: i64 = match std::fs::read(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        raw => serde_json::from_slice(&raw.with_context(|| format!("read {}", path.display()))?).with_context(|| format!("parse {}", path.display()))?,
    };
    ensure!(before >= 0, "{} holds {before}, not a node start", path.display());
    let clock = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| i64::try_from(since.as_micros()).unwrap_or(0));
    let start = before.checked_add(1).context("the node start count is exhausted")?.max(clock);
    write_json_atomic_fsync(&path, &start)?;
    Ok(start)
}

fn mib(bytes: u64) -> i64 {
    (bytes >> 20) as i64
}

/// The volumes that `devices` hold open.
fn is_open(devices: &[Device], lv: &Lv) -> bool {
    devices.iter().any(|d| d.lv_uuid.as_deref() == Some(&lv.uuid) && d.open > 0)
}

impl Volumes {
    /// Takes the group's lock, looks whose group it is, and only then changes anything: clears
    /// what a dead process left of its devices, and takes the group if it is nobody's.
    pub fn open(group: Arc<dyn Group>, state_dir: &Path, process: File, lanes: u8, running_vms: Arc<Mutex<BTreeMap<Uuid, PersistedVm>>>) -> Result<Self> {
        Self::open_resumed(group, state_dir, process, lanes, running_vms, &|| Ok(()))
    }

    /// As `open`; `resumed` runs right after the node's own resumes of the group's devices and
    /// before LVM changes any of them: what `ortam-resume` keeps of an earlier node goes there
    /// (ADR 0025, point 3), and an error refuses the start.
    pub fn open_resumed(
        group: Arc<dyn Group>,
        state_dir: &Path,
        process: File,
        lanes: u8,
        running_vms: Arc<Mutex<BTreeMap<Uuid, PersistedVm>>>,
        resumed: &dyn Fn() -> Result<()>,
    ) -> Result<Self> {
        let report = group.report()?;
        refuse_stacked(&report)?;
        let lab = report.tags.contains(LAB_TAG);
        let recorded = read_recorded(state_dir)?;
        let around = Around {
            recorded: recorded.as_ref(),
            disk_records: Records::new(state_dir).any_of_a_disk()?,
            any_open: group.devices()?.iter().any(|d| d.open > 0),
        };
        let binding = start::binding(&report, around);
        if let Binding::Refuse(why) = binding {
            bail!("refusing to start: {why}");
        }
        if !matches!(binding, Binding::Ours) {
            // A group that is not taken is not changed either.
            refuse_to_take(&*group, &report)?;
        }
        clean_devices(&*group);
        resumed()?;
        group.activate_all().unwrap_or_else(|e| warn!("not every volume could be activated: {e:#}"));
        let mut recorded = recorded.filter(|_| matches!(binding, Binding::Ours));
        // No cut runs before the node's: its own resumes are done (`clean_devices`).
        settled_devices(&*group, &group.report()?, &|_| false, &mut |beyond| {
            if let Some(ours) = recorded.take() {
                recorded = Some(without(ours, beyond, state_dir)?);
            }
            Ok(())
        })?;
        // What a dead process changed is durable before anything relies on it.
        group.flush()?;
        let recorded = match recorded {
            Some(recorded) => recorded,
            None => take(&*group, state_dir)?,
        };
        let node_start = next_node_start(state_dir)?;
        Ok(Self(Arc::new(Inner {
            group: Arc::new(Careful { group, unsure: AtomicBool::new(false) }),
            state_dir: state_dir.to_owned(),
            lanes,
            held: Mutex::new(recorded),
            starting: Arc::default(),
            running_vms,
            wiper: wipe::Signal::default(),
            wiping: wipe::Watch::default(),
            faults: Mutex::default(),
            holds: std::sync::OnceLock::new(),
            lab,
            stamp: Mutex::new(ortam_proto::SpaceStamp { node_start, seq: 0 }),
            _process: process,
        })))
    }

    fn locked(&self) -> Result<Locked<'_>> {
        let recorded = self.0.held.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        // A change that failed may have gone through without its flush: nothing relies on it
        // before it is flushed.
        if self.0.group.unsure.swap(false, Ordering::SeqCst) {
            self.0.group.flush().inspect_err(|_| self.0.group.unsure.store(true, Ordering::SeqCst))?;
        }
        let report = self.0.group.report()?;
        self.0.group.settle();
        let mut recorded = recorded;
        let devices = settled_devices(&*self.0.group, &report, &|device| self.held(&report, device), &mut |beyond| {
            *recorded = without(recorded.clone(), beyond, &self.0.state_dir)?;
            Ok(())
        })?;
        let mut locked = Locked { volumes: self, recorded, report, devices };
        locked.distrust_what_others_held()?;
        Ok(locked)
    }

    pub fn group(&self) -> &dyn Group {
        &*self.0.group
    }

    /// Who may hold a device suspended: the saves, once they started.
    #[cfg(target_os = "linux")]
    pub fn leave_holds_to(&self, holds: Holds) {
        let _ = self.0.holds.set(holds);
    }

    /// A cut or `ortam-resume` may hold the device: it is theirs to resume.
    fn held(&self, report: &Report, device: &Device) -> bool {
        let Some(holds) = self.0.holds.get() else { return false };
        let Some(lv) = device.lv_uuid.as_ref().and_then(|uuid| report.lvs.iter().find(|lv| &lv.uuid == uuid)) else { return false };
        holds(&Kind::of(&lv.name), &format!("LVM-{}{}", report.uuid.replace('-', ""), lv.uuid.replace('-', "")))
    }

    pub fn path(&self, kind: &Kind) -> PathBuf {
        self.0.group.path(&kind.name())
    }

    /// What every volume becomes that this node finds as it starts (`start::action`). `running`:
    /// the Sandboxes whose VM survived (`reconcile_rehydrated_vms_with`: it ran, was being
    /// stopped, or could not be stopped), with their activation.
    /// A volume that has to stay as it is does not end the start.
    pub fn reconcile(&self, records: &Records, running: &BTreeMap<Uuid, (i64, i64)>) -> Result<()> {
        let binding = self.locked()?.recorded.binding;
        if self.locked()?.absent().is_empty() {
            self.reconcile_whole(records, running, binding)?;
            let locked = self.locked()?;
            if locked.report.tags.contains(TAKE_TAG) {
                self.0.group.tag_group(&[], &[TAKE_TAG.into()])?;
                self.0.group.flush()?;
            }
        } else {
            // Nothing of the group is changed then, and nothing that is told of it.
            self.note_absent()?;
        }
        Ok(())
    }

    fn reconcile_whole(&self, records: &Records, running: &BTreeMap<Uuid, (i64, i64)>, binding: Uuid) -> Result<()> {
        let group = &*self.0.group;
        let locked = self.locked()?;
        for lv in &locked.report.lvs {
            let volume = Volume::of(lv);
            let record = match &volume.kind {
                Kind::Disk(id) => match records.disk(*id)? {
                    None => Record::None,
                    Some(r) if r.lvm_uuid == volume.lvm_uuid => Record::ThisVolume,
                    Some(_) => Record::OtherVolume,
                },
                Kind::Quarantined(id) => records.quarantined(*id)?.map_or(Record::None, |_| Record::ThisVolume),
                _ => Record::None,
            };
            let vm = match &volume.kind {
                Kind::Disk(id) => running.get(id),
                _ => None,
            };
            let action = start::action(&volume, is_open(&locked.devices, lv), record, vm.is_some(), self.0.lanes);
            let done = (|| -> Result<()> {
            match (action, &volume.kind) {
                (Action::Keep, _) => {}
                (Action::LeaveOpen, _) => warn!(volume = %volume.name, "something has this volume open; it is left as it is"),
                (Action::Release, _) => {
                    info!(volume = %volume.name, "wiping a volume that was not finished, or had ended");
                    if volume.kind != Kind::Trash {
                        group.rename(&volume.name, &Kind::Trash.name())?;
                    }
                }
                (Action::RebuildRecord, Kind::Disk(id)) => {
                    let (cluster_epoch, generation) = *vm.context("a VM that runs")?;
                    warn!(sandbox_id = %id, "the record of a running Sandbox's disk was lost; it counts as ahead of storage");
                    records.remove_disk(*id)?;
                    records.write_disk(&crate::record::DiskRecord {
                        sandbox_id: *id,
                        lvm_uuid: volume.lvm_uuid.clone(),
                        cluster_epoch,
                        generation,
                        base_version: volume.base.clone().unwrap_or_default(),
                        saved_as: None,
                        doomed: false,
                    })?;
                }
                (Action::Quarantine, Kind::Disk(id)) => {
                    warn!(sandbox_id = %id, volume = %volume.name, "a disk without its record goes to quarantine");
                    // The run it is from is not known: the Sandbox's journal may be of a later
                    // one (a Start writes it before it touches a disk). Control takes `(0, 0)` as
                    // possibly older than any restore point.
                    let qid = start::quarantine_id(binding, &volume.lvm_uuid);
                    records.write_quarantined(&lost_record(qid, *id, &volume, 0, 0))?;
                    group.rename(&volume.name, &Kind::Quarantined(qid).name())?;
                }
                (Action::RebuildQuarantine, Kind::Quarantined(named)) => {
                    let qid = start::quarantine_id(binding, &volume.lvm_uuid);
                    let sandbox = lv.tags.iter().find_map(|t| t.strip_prefix(SANDBOX_TAG)?.parse().ok()).unwrap_or_default();
                    // The run it is from is not known: the Sandbox's journal now is of whatever
                    // disk it has had since, maybe of a later run. Control takes `(0, 0)` as
                    // possibly older than any restore point.
                    warn!(volume = %volume.name, quarantine_id = %qid, "the record of a quarantined disk is written again");
                    records.write_quarantined(&lost_record(qid, sandbox, &volume, 0, 0))?;
                    if *named != qid {
                        group.rename(&volume.name, &Kind::Quarantined(qid).name())?;
                    }
                }
                (action, kind) => unreachable!("{action:?} of {kind:?}"),
            }
            Ok(())
            })();
            if let Err(e) = done {
                warn!(volume = %volume.name, "{action:?} failed; the volume stays as it is: {e:#}");
            }
        }
        group.flush()?;
        drop(locked);
        // LVM listed the group just now, whole: what it does not list is not there.
        let locked = self.locked()?;
        for record in records.disks()? {
            let volume = locked.report.lv(&Kind::Disk(record.sandbox_id).name());
            if volume.is_none_or(|lv| lv.uuid != record.lvm_uuid) {
                info!(sandbox_id = %record.sandbox_id, "removing the record of a disk that is not there");
                records.remove_disk(record.sandbox_id)?;
            }
        }
        for record in records.all_quarantined()? {
            if locked.report.lv(&Kind::Quarantined(record.quarantine_id).name()).is_none() {
                records.remove_quarantined(record.quarantine_id)?;
            }
        }
        Ok(())
    }

    /// The extents the node has not recorded and nobody holds go into `trash_*`; then they are
    /// recorded, and are used once they are wiped.
    pub fn take_new_extents(&self) -> Result<()> {
        let mut locked = self.locked()?;
        if !locked.absent().is_empty() {
            return Ok(());
        }
        let mut recorded = locked.recorded.clone();
        recorded.physical_volumes.retain(|uuid, _| locked.report.pv(uuid).is_some());
        let foreign = locked.foreign();
        let held = locked.held();
        let ours = locked.places_of(|lv| !matches!(Kind::of(&lv.name), Kind::Foreign(_)));
        // What a device that is open maps beyond its volume is not zero, wiped or not.
        let beyond = mapped_beyond(&locked.devices, &locked.report);
        for pv in &locked.report.pvs {
            if !recorded.physical_volumes.contains_key(&pv.uuid) {
                let others = self.group().others_over(&[pv.dev])?;
                if !others.is_empty() {
                    let why = format!("the devices {} map the drive of physical volume {}: it is not used", others.join(", "), pv.uuid);
                    warn!("{why}");
                    self.set_fault("others", Some(why));
                    continue;
                }
            }
            let known = recorded.physical_volumes.entry(pv.uuid.clone()).or_insert_with(|| RecordedPv { drive: pv.drive.clone(), extents: Extents::default() });
            let all = Extents::new(0, pv.extents);
            let of = |places: &Places| places.get(&pv.uuid).cloned().unwrap_or_default();
            let new = all.without(&known.extents).without(&of(&held)).without(&of(&foreign));
            cover_with_trash(self.group(), &pv.uuid, &new, first_wipe_piece(&locked.report))?;
            // Not what a device maps that no volume of ours holds: it is wiped by no one.
            known.extents = known.extents.or(&new).or(&of(&ours)).and(&all).without(&of(&foreign)).without(&of(&beyond));
        }
        if recorded != *locked.recorded {
            self.0.group.flush()?;
            locked.write(recorded)?;
        }
        Ok(())
    }

    pub fn list(&self) -> Result<Vec<Volume>> {
        Ok(self.0.group.report()?.lvs.iter().map(Volume::of).collect())
    }

    /// The volumes, once every change of the group so far is flushed (`locked`): what a change
    /// that failed after LVM made it shows only when it lasts.
    pub fn list_flushed(&self) -> Result<Vec<Volume>> {
        Ok(self.locked()?.report.lvs.iter().map(Volume::of).collect())
    }

    /// The same as `find`, once every change of the group so far is flushed (`list_flushed`).
    pub fn find_flushed(&self, kind: &Kind) -> Result<Option<Volume>> {
        Ok(self.locked()?.report.lv(&kind.name()).map(Volume::of))
    }

    pub fn find(&self, kind: &Kind) -> Result<Option<Volume>> {
        Ok(self.0.group.report()?.lv(&kind.name()).map(Volume::of))
    }

    #[cfg(target_os = "linux")]
    /// What a save needs of a volume, from one report; `None`: LVM says it is not there.
    pub fn identity(&self, kind: &Kind) -> Result<Option<Identity>> {
        let report = self.0.group.report()?;
        Ok(report.lv(&kind.name()).map(|lv| Identity {
            dm_uuid: format!("LVM-{}{}", report.uuid.replace('-', ""), lv.uuid.replace('-', "")),
            drives: lv.places.keys().cloned().collect(),
            bytes: lv.extents * EXTENT,
        }))
    }

    #[cfg(target_os = "linux")]
    /// The physical volumes that are there: path, first sector of the first extent, extents.
    pub fn physical_volumes(&self) -> Result<Vec<(PathBuf, u64, u64)>> {
        let report = self.0.group.report()?;
        Ok(report.pvs.iter().filter(|pv| !pv.missing).map(|pv| (pv.path.clone(), pv.data_start, pv.extents)).collect())
    }

    /// The device of a volume, which is what LVM's metadata says: the only way to it. A device
    /// that a killed command left otherwise is put right, if nothing has it open.
    pub fn ready(&self, kind: &Kind) -> Result<Device> {
        let locked = self.locked()?;
        let lv = locked.report.lv(&kind.name()).with_context(|| format!("there is no volume {}", kind.name()))?;
        locked.ready(lv)
    }

    /// A Sandbox's disk, made for a Start, and the Start's place among the disks here.
    pub fn make_disk(&self, sandbox: Uuid, bytes: u64, base: &str) -> Result<Room<(Starting, Fresh)>> {
        let mut locked = self.locked()?;
        let kind = Kind::Disk(sandbox);
        locked.release_unfinished(&kind)?;
        let starting = self.starting(sandbox, bytes);
        let tags = [format!("{SANDBOX_TAG}{}", sandbox.simple()), format!("{BASE_TAG}{base}")];
        Ok(match locked.make(&kind, bytes, &tags)? {
            Room::Made(fresh) => Room::Made((starting, fresh)),
            Room::Clearing(secs) => Room::Clearing(secs),
            Room::Lacking(why) => Room::Lacking(why),
        })
    }

    /// The disk of a Stop, until it is saved: the lanes are kept for it.
    pub fn stopping(&self, sandbox: Uuid, bytes: u64) -> Starting {
        self.starting(sandbox, bytes)
    }

    /// A Start of the disk that is here, at rest: grown to `bytes` if it is smaller.
    pub fn start_disk(&self, sandbox: Uuid, bytes: u64) -> Result<Room<(Starting, Volume)>> {
        let mut locked = self.locked()?;
        let kind = Kind::Disk(sandbox);
        let has = locked.report.lv(&kind.name()).map(Volume::of).context("there is no such disk")?;
        ensure!(!has.incomplete, "the disk is not complete");
        let lv = locked.report.lv(&kind.name()).context("there is no such disk")?;
        ensure!(!is_open(&locked.devices, lv), "something has {} open", has.name);
        ensure!(has.bytes <= bytes, "the disk has {} bytes, more than the {bytes} it is to have; a disk never shrinks", has.bytes);
        let starting = self.starting(sandbox, bytes);
        match locked.room_for(bytes - has.bytes)? {
            Room::Made(()) => {}
            Room::Clearing(secs) => return Ok(Room::Clearing(secs)),
            Room::Lacking(why) => return Ok(Room::Lacking(why)),
        }
        // The grown device is compared with the metadata as well.
        locked.grow(&kind, bytes, BTreeSet::new())?;
        let lv = locked.report.lv(&kind.name()).context("the disk went away")?;
        locked.ready(lv)?;
        Ok(Room::Made((starting, Volume::of(lv))))
    }

    /// A volume for a base image that is downloaded, in place of one whose download ended early.
    pub fn make_base(&self, version: &str, bytes: u64) -> Result<Room<Fresh>> {
        let mut locked = self.locked()?;
        let kind = Kind::Base(version.to_owned());
        locked.release_unfinished(&kind)?;
        locked.make(&kind, bytes, &[])
    }

    /// The volume is whole: its content was flushed before this. Once this has returned it stays.
    pub fn complete(&self, fresh: Fresh, sha256: Option<&str>) -> Result<Volume> {
        let mut locked = self.locked()?;
        let name = fresh.0.name.clone();
        let lv = locked.report.lv(&name).filter(|lv| lv.uuid == fresh.0.lvm_uuid).context("the volume went away")?;
        locked.no_drive_absent()?;
        locked.ready(lv)?;
        let tags: Vec<String> = sha256.map(|s| format!("{SHA256_TAG}{s}")).into_iter().collect();
        self.0.group.tag(&name, &tags, &[INCOMPLETE_TAG.into()])?;
        self.0.group.flush()?;
        locked.look()?;
        let volume = locked.report.lv(&name).map(Volume::of).context("the volume went away")?;
        ensure!(!volume.incomplete, "LVM did not take the tag off {name}");
        Ok(volume)
    }

    #[cfg_attr(not(any(test, target_os = "linux")), expect(dead_code, reason = "the save engine of ADR 0025 (unit C) uses it on Linux"))]
    /// A save lane of at least `bytes`, made or grown. The caller has its turn on it, and no copy
    /// into it is under way. Its content means nothing.
    pub fn lane(&self, lane: u8, bytes: u64) -> Result<Volume> {
        ensure!(lane < self.0.lanes, "there is no lane {lane}");
        let mut locked = self.locked()?;
        let kind = Kind::Lane(lane);
        if locked.report.lv(&kind.name()).is_none() {
            locked.no_drive_absent()?;
            let extents = bytes.div_ceil(EXTENT);
            let from = locked.places_for(extents, locked.drives_of_other_lanes(lane))?;
            self.0.group.create(&kind.name(), extents, &[], &from)?;
            self.0.group.flush()?;
            locked.look()?;
        }
        locked.grow(&kind, bytes, locked.drives_of_other_lanes(lane))?;
        let lv = locked.report.lv(&kind.name()).context("the lane went away")?;
        locked.ready(lv)?;
        Ok(Volume::of(lv))
    }

    /// The end of a volume: renamed, durably, then wiped whole and removed. Fine when it is gone.
    /// Refused while something has it open. `uuid`: only this one, not a later one of the name.
    pub fn release(&self, kind: &Kind, uuid: Option<&str>) -> Result<()> {
        let mut locked = self.locked()?;
        locked.release(kind, uuid)
    }

    /// The same, unless `kept`, asked under the group's lock once the group is looked at, right
    /// before the volume is renamed, says it stays. Whether it was given up.
    pub fn release_unless(&self, kind: &Kind, uuid: Option<&str>, kept: impl FnOnce() -> bool) -> Result<bool> {
        let mut locked = self.locked()?;
        if kept() {
            return Ok(false);
        }
        locked.release(kind, uuid)?;
        Ok(true)
    }

    /// Gives up a base image's volume, unless a disk here or in quarantine was filled from it.
    pub fn release_base(&self, version: &str) -> Result<()> {
        let mut locked = self.locked()?;
        let named = locked.report.lvs.iter().map(Volume::of).any(|v| matches!(v.kind, Kind::Disk(_) | Kind::Quarantined(_)) && v.base.as_deref() == Some(version));
        ensure!(!named, "a disk here was filled from base image {version}: it is kept");
        locked.release(&Kind::Base(version.to_owned()), None)
    }

    /// Gives up a volume that was never completed; fine when there is none.
    pub fn release_unfinished(&self, kind: &Kind) -> Result<()> {
        self.locked()?.release_unfinished(kind)
    }

    /// Moves a disk into quarantine under its id, with its record before and the old one after.
    pub fn quarantine(&self, records: &Records, record: &QuarantineRecord, disk: &Volume) -> Result<()> {
        let locked = self.locked()?;
        let lv = locked.report.lv(&disk.name).filter(|lv| lv.uuid == disk.lvm_uuid).context("the disk went away")?;
        ensure!(!is_open(&locked.devices, lv), "something has {} open", disk.name);
        locked.no_drive_absent()?;
        records.write_quarantined(record)?;
        self.0.group.rename(&disk.name, &Kind::Quarantined(record.quarantine_id).name())?;
        self.0.group.flush()?;
        records.remove_disk(record.sandbox_id)
    }

    /// Whether the group is a lab group (`LAB_TAG`): not for production.
    pub fn lab(&self) -> bool {
        self.0.lab
    }

    pub fn binding(&self) -> Uuid {
        self.0.held.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).binding
    }

    /// The group as Control is told of it.
    pub fn space(&self) -> Result<Space> {
        let locked = self.locked()?;
        let in_use = self.in_use();
        let sum = |matches: &dyn Fn(&Volume) -> bool| -> u64 { locked.report.lvs.iter().map(Volume::of).filter(|v| matches(v)).map(|v| v.bytes).sum() };
        let absent = locked.absent();
        let total: u64 = locked.report.pvs.iter().filter(|pv| !absent.contains_key(&pv.uuid)).map(|pv| pv.extents * EXTENT).sum();
        let lanes = self.0.lanes;
        let used_by_running = sum(&|v| matches!(v.kind, Kind::Lane(n) if n < lanes) || matches!(v.kind, Kind::Disk(id) if in_use.contains_key(&id)));
        let stamp = {
            // Under the group's lock: a later stamp is a later look.
            let mut stamp = self.0.stamp.lock().unwrap();
            stamp.seq += 1;
            *stamp
        };
        let debt = sum(&|v| v.kind == Kind::Trash);
        Ok(Space {
            stamp,
            total_mib: mib(total),
            free_mib: mib(locked.free_bytes() + used_by_running),
            lane_mib: (0..self.0.lanes).map(|n| locked.report.lv(&Kind::Lane(n).name()).map_or(0, |lv| mib(lv.extents * EXTENT))).collect(),
            wipe_debt_mib: mib(debt),
            wipe_eta_secs: self.0.wiping.secs_to_wipe(&locked.report, debt).ceil() as i64,
            wipe_fault: (debt > 0).then(|| self.0.wiping.fault()).flatten(),
            foreign_mib: mib(sum(&|v| matches!(v.kind, Kind::Foreign(_)))),
        })
    }

    /// The stamp of a measurement that could not be made: of this node start, later than any
    /// before it.
    pub fn next_stamp(&self) -> ortam_proto::SpaceStamp {
        let mut stamp = self.0.stamp.lock().unwrap();
        stamp.seq += 1;
        *stamp
    }

    /// Why this node's storage is not whole, if it is not.
    pub fn fault(&self) -> Option<String> {
        let faults = self.0.faults.lock().unwrap();
        (!faults.is_empty()).then(|| faults.values().cloned().collect::<Vec<_>>().join("; "))
    }

    /// When a wipe under way last went on (`save_clock::now_ms`), 0 while none goes on well (none
    /// under way, or one failed). In memory, no LVM.
    pub fn wipe_went_on_ms(&self) -> u64 {
        self.0.wiping.went_on_ms()
    }

    pub fn set_fault(&self, of: &'static str, fault: Option<String>) {
        let mut faults = self.0.faults.lock().unwrap();
        match fault {
            Some(fault) => faults.insert(of, fault),
            None => faults.remove(of),
        };
    }

    /// Looks whether a drive is missing or is another one.
    pub fn note_absent(&self) -> Result<()> {
        let absent = self.locked()?.absent();
        let fault = absent.values().cloned().collect::<Vec<_>>().join("; ");
        self.set_fault("drive", (!absent.is_empty()).then_some(fault));
        Ok(())
    }

    fn starting(&self, sandbox: Uuid, bytes: u64) -> Starting {
        self.0.starting.lock().unwrap().insert(sandbox, bytes);
        Starting { sandbox, starting: self.0.starting.clone() }
    }

    /// The disks that start, run or stop here, and their sizes.
    pub(crate) fn in_use(&self) -> BTreeMap<Uuid, u64> {
        let mut disks = self.0.starting.lock().unwrap().clone();
        let running = self.0.running_vms.lock().unwrap();
        disks.extend(running.values().map(|vm| (vm.sandbox_id, (vm.disk_gib.max(0) as u64) << 30)));
        disks
    }
}

/// The group, and whether a change of it failed since the last flush.
struct Careful {
    group: Arc<dyn Group>,
    unsure: AtomicBool,
}

impl Careful {
    fn noted<T>(&self, done: Result<T>) -> Result<T> {
        if done.is_err() {
            self.unsure.store(true, Ordering::SeqCst);
        }
        done
    }
}

impl Group for Careful {
    fn report(&self) -> Result<Report> {
        self.group.report()
    }
    fn settle(&self) {
        self.group.settle()
    }
    fn devices(&self) -> Result<Vec<Device>> {
        self.group.devices()
    }
    fn device_name(&self, lv: &str) -> String {
        self.group.device_name(lv)
    }
    fn path(&self, lv: &str) -> PathBuf {
        self.group.path(lv)
    }
    fn create(&self, lv: &str, extents: u64, tags: &[String], from: &Places) -> Result<()> {
        self.noted(self.group.create(lv, extents, tags, from))
    }
    fn extend(&self, lv: &str, extents: u64, from: &Places) -> Result<()> {
        self.noted(self.group.extend(lv, extents, from))
    }
    fn rename(&self, lv: &str, to: &str) -> Result<()> {
        self.noted(self.group.rename(lv, to))
    }
    fn tag(&self, lv: &str, add: &[String], del: &[String]) -> Result<()> {
        self.noted(self.group.tag(lv, add, del))
    }
    fn tag_group(&self, add: &[String], del: &[String]) -> Result<()> {
        self.noted(self.group.tag_group(add, del))
    }
    fn remove(&self, lv: &str) -> Result<()> {
        self.noted(self.group.remove(lv))
    }
    fn activate_all(&self) -> Result<()> {
        self.noted(self.group.activate_all())
    }
    fn refresh(&self, lv: &str) -> Result<()> {
        self.noted(self.group.refresh(lv))
    }
    fn flush(&self) -> Result<()> {
        self.noted(self.group.flush())
    }
    fn clear(&self, device: &Device) -> Result<()> {
        self.noted(self.group.clear(device))
    }
    fn resume(&self, device: &Device) -> Result<()> {
        self.noted(self.group.resume(device))
    }
    fn remove_device(&self, device: &Device) -> Result<()> {
        self.noted(self.group.remove_device(device))
    }
    fn open(&self, device: &Device) -> Result<Box<dyn group::Raw>> {
        self.group.open(device)
    }
    fn written(&self, device: &Device) -> Result<u64> {
        self.group.written(device)
    }
    fn others_over(&self, devs: &[(u32, u32)]) -> Result<Vec<String>> {
        self.group.others_over(devs)
    }
    fn set_discard_limit(&self, device: &Device, bytes: u64) -> Result<u64> {
        self.group.set_discard_limit(device, bytes)
    }
}

fn lost_record(id: Uuid, sandbox_id: Uuid, volume: &Volume, source_epoch: i64, source_generation: i64) -> QuarantineRecord {
    QuarantineRecord {
        quarantine_id: id,
        sandbox_id,
        restore_epoch: source_epoch,
        source_epoch,
        source_generation,
        restore_point_id: None,
        base_version: volume.base.clone().unwrap_or_default(),
        created_at: chrono::Utc::now(),
    }
}

impl Locked<'_> {
    fn group(&self) -> &dyn Group {
        &*self.volumes.0.group
    }

    fn look(&mut self) -> Result<()> {
        self.report = self.group().report()?;
        self.group().settle();
        let (group, report, state_dir) = (self.volumes.0.group.clone(), self.report.clone(), self.volumes.0.state_dir.clone());
        let (recorded, volumes) = (&mut self.recorded, self.volumes);
        self.devices = settled_devices(&*group, &report, &|device| volumes.held(&report, device), &mut |beyond| {
            **recorded = without((**recorded).clone(), beyond, &state_dir)?;
            Ok(())
        })?;
        self.distrust_what_others_held()
    }

    fn write(&mut self, recorded: Recorded) -> Result<()> {
        write_json_atomic_fsync(&volumes_json(&self.volumes.0.state_dir), &recorded)?;
        *self.recorded = recorded;
        Ok(())
    }

    /// Extents that a volume of another name holds are no longer known to read zero, for good.
    fn distrust_what_others_held(&mut self) -> Result<()> {
        let foreign = self.foreign();
        let mut recorded = self.recorded.clone();
        for (uuid, extents) in &foreign {
            if let Some(pv) = recorded.physical_volumes.get_mut(uuid) {
                pv.extents = pv.extents.without(extents);
            }
        }
        if recorded != *self.recorded { self.write(recorded) } else { Ok(()) }
    }

    /// The physical volumes that are missing, or whose LVM UUID is on another drive than it was:
    /// nothing is served from those. With why.
    fn absent(&self) -> BTreeMap<String, String> {
        let known = &self.recorded.physical_volumes;
        let why = |pv: &Pv| {
            if pv.missing {
                return Some(format!("the drive of physical volume {} is missing", pv.uuid));
            }
            if pv.drive.is_empty() {
                return Some(format!("the drive of physical volume {} cannot be told from another one (no wwid, serial or array UUID)", pv.uuid));
            }
            let recorded = known.get(&pv.uuid)?;
            (recorded.drive != pv.drive).then(|| format!("physical volume {} is on another drive ({}) than it was ({})", pv.uuid, pv.drive, recorded.drive))
        };
        self.report.pvs.iter().filter_map(|pv| Some((pv.uuid.clone(), why(pv)?))).collect()
    }

    fn no_drive_absent(&self) -> Result<()> {
        match self.absent().into_values().next() {
            Some(why) => bail!("nothing in the group is changed: {why}"),
            None => Ok(()),
        }
    }

    fn places_of(&self, matches: impl Fn(&Lv) -> bool) -> Places {
        let mut all = Places::new();
        for (uuid, extents) in self.report.lvs.iter().filter(|lv| matches(lv)).flat_map(|lv| &lv.places) {
            let held: &mut Extents = all.entry(uuid.clone()).or_default();
            *held = held.or(extents);
        }
        all
    }

    /// What volumes of other names hold.
    fn foreign(&self) -> Places {
        self.places_of(|lv| matches!(Kind::of(&lv.name), Kind::Foreign(_)))
    }

    /// What any volume holds, and what any device maps although LVM does not say so.
    fn held(&self) -> Places {
        let mut all = self.places_of(|_| true);
        for device in &self.devices {
            if let Table::Linear(table) = &device.table {
                for (uuid, extents) in self.report.places_of(table) {
                    let held = all.entry(uuid).or_default();
                    *held = held.or(&extents);
                }
            }
        }
        all
    }

    /// The extents that read zero and that nothing holds.
    fn free(&self) -> Places {
        let (held, absent) = (self.held(), self.absent());
        let of = |pv: &Pv| {
            let recorded = self.recorded.physical_volumes.get(&pv.uuid)?;
            let free = recorded.extents.and(&Extents::new(0, pv.extents));
            let free = held.get(&pv.uuid).map_or(free.clone(), |held| free.without(held));
            (!free.is_empty() && !absent.contains_key(&pv.uuid)).then(|| (pv.uuid.clone(), free))
        };
        self.report.pvs.iter().filter_map(of).collect()
    }

    fn free_bytes(&self) -> u64 {
        self.free().values().map(|e| e.count() * EXTENT).sum()
    }

    /// Where `extents` go: on the physical volume with the most free space if they fit on one, and
    /// not on one of `avoid` if they fit on others.
    fn places_for(&self, extents: u64, avoid: BTreeSet<String>) -> Result<Places> {
        let free = self.free();
        let one = |avoided: bool| {
            let fits = free.iter().filter(|(uuid, e)| avoid.contains(*uuid) == avoided && e.count() >= extents);
            fits.max_by_key(|(_, e)| e.count()).map(|(uuid, e)| Places::from([(uuid.clone(), e.clone())]))
        };
        let from = one(false).or_else(|| one(true)).unwrap_or_else(|| free.clone());
        let there: u64 = from.values().map(Extents::count).sum();
        ensure!(there >= extents, "{extents} extents are needed, {there} are free");
        Ok(from)
    }

    #[cfg_attr(not(any(test, target_os = "linux")), expect(dead_code, reason = "the save engine of ADR 0025 (unit C) uses it on Linux"))]
    fn drives_of_other_lanes(&self, lane: u8) -> BTreeSet<String> {
        self.places_of(|lv| matches!(Kind::of(&lv.name), Kind::Lane(n) if n != lane)).into_keys().collect()
    }

    /// Whether `bytes` may be taken: what stays free is the reserve, and what the lanes still lack
    /// for the largest disk that starts, runs or stops here.
    fn room_for(&self, bytes: u64) -> Result<Room<()>> {
        self.no_drive_absent_for(bytes)?;
        let largest = self.volumes.in_use().values().copied().max().unwrap_or(0).next_multiple_of(EXTENT);
        let lane_bytes = |n| self.report.lv(&Kind::Lane(n).name()).map_or(0, |lv| lv.extents * EXTENT);
        let lanes_lack: u64 = (0..self.volumes.0.lanes).map(|n| largest.saturating_sub(lane_bytes(n))).sum();
        let need = bytes.next_multiple_of(EXTENT) + lanes_lack + KEPT_FREE;
        let free = self.free_bytes();
        // Nothing is wiped while a drive is absent: no room comes then.
        let wiping = self.absent().is_empty();
        let clearing: u64 = self.report.lvs.iter().filter(|lv| wiping && Kind::of(&lv.name) == Kind::Trash).map(|lv| lv.extents * EXTENT).sum();
        Ok(if need <= free {
            Room::Made(())
        } else if need <= free + clearing {
            Room::Clearing(self.volumes.0.wiping.retry_after(&self.report, need - free))
        } else {
            Room::Lacking(format!("{} MiB of the volume group are needed and {} MiB are free", mib(need), mib(free)))
        })
    }

    /// A warm Start takes nothing, and is served from whole drives while another one is missing.
    fn no_drive_absent_for(&self, bytes: u64) -> Result<()> {
        if bytes == 0 { Ok(()) } else { self.no_drive_absent() }
    }

    /// Makes an incomplete volume.
    fn make(&mut self, kind: &Kind, bytes: u64, tags: &[String]) -> Result<Room<Fresh>> {
        let name = kind.name();
        ensure!(self.report.lv(&name).is_none(), "there is a volume {name} already");
        match self.room_for(bytes)? {
            Room::Made(()) => {}
            Room::Clearing(secs) => return Ok(Room::Clearing(secs)),
            Room::Lacking(why) => return Ok(Room::Lacking(why)),
        }
        let extents = bytes.div_ceil(EXTENT);
        let from = self.places_for(extents, BTreeSet::new())?;
        let tags: Vec<String> = [INCOMPLETE_TAG.to_owned()].into_iter().chain(tags.iter().cloned()).collect();
        let made = self.group().create(&name, extents, &tags, &from).and_then(|()| {
            self.look()?;
            self.group().flush()?;
            let lv = self.report.lv(&name).with_context(|| format!("LVM made no volume {name}"))?;
            self.ready(lv)?;
            Ok(Fresh(Volume::of(lv)))
        });
        if made.is_err() {
            let released = self.look().and_then(|()| self.release_unfinished(kind));
            released.unwrap_or_else(|e| warn!("a volume that was not made stays until it can go: {e:#}"));
        }
        made.map(Room::Made)
    }

    /// Gives up a volume that was never completed.
    fn release_unfinished(&mut self, kind: &Kind) -> Result<()> {
        if self.report.lv(&kind.name()).is_some_and(|lv| Volume::of(lv).incomplete) { self.release(kind, None) } else { Ok(()) }
    }

    fn release(&mut self, kind: &Kind, uuid: Option<&str>) -> Result<()> {
        let Some(lv) = self.report.lv(&kind.name()).filter(|lv| uuid.is_none_or(|uuid| lv.uuid == uuid)) else {
            return Ok(());
        };
        ensure!(!is_open(&self.devices, lv), "something has {} open", lv.name);
        self.no_drive_absent()?;
        self.group().rename(&lv.name, &Kind::Trash.name())?;
        self.group().flush()?;
        self.volumes.0.wiper.wake();
        self.look()
    }

    /// Makes the volume at least `bytes` large. Safe to repeat wherever it was cut off.
    fn grow(&mut self, kind: &Kind, bytes: u64, avoid: BTreeSet<String>) -> Result<()> {
        let name = kind.name();
        let lv = self.report.lv(&name).with_context(|| format!("there is no volume {name}"))?;
        let extents = bytes.div_ceil(EXTENT);
        if lv.extents >= extents {
            return Ok(());
        }
        ensure!(!is_open(&self.devices, lv), "something has {name} open");
        self.no_drive_absent()?;
        self.ready(lv)?;
        let from = self.places_for(extents - lv.extents, avoid)?;
        self.group().extend(&name, extents, &from)?;
        self.group().flush()?;
        self.look()
    }

    fn ready(&self, lv: &Lv) -> Result<Device> {
        let absent = self.absent();
        if let Some(why) = lv.places.keys().find_map(|uuid| absent.get(uuid)) {
            bail!("{} is not used: {why}", lv.name);
        }
        let table = Table::Linear(self.report.table_of(lv)?);
        let name = self.group().device_name(&lv.name);
        let right = |d: &Device| d.name == name && d.table == table && !d.suspended && !d.inactive;
        let find = |devices: &[Device]| devices.iter().find(|d| d.lv_uuid.as_deref() == Some(&lv.uuid)).cloned();
        let found = find(&self.group().devices()?);
        if let Some(device) = found.as_ref().filter(|d| right(d)) {
            return Ok(device.clone());
        }
        if let Some(device) = found {
            ensure!(device.open == 0, "the device of {} is not what LVM says, and something has it open", lv.name);
            ensure!(!self.volumes.held(&self.report, &device), "the device of {} is held by a cut or ortam-resume", lv.name);
            put_right(self.group(), &device)?;
        }
        self.group().refresh(&lv.name)?;
        self.group().flush()?;
        self.group().settle();
        let found = find(&self.group().devices()?).filter(|d| right(d));
        found.with_context(|| format!("the device of {} is not what LVM says", lv.name))
    }
}

/// Drops the inactive table, which a resume would switch to, then resumes.
fn put_right(group: &dyn Group, device: &Device) -> Result<()> {
    if device.inactive {
        group.clear(device)?;
    }
    if device.suspended {
        group.resume(device)?;
    }
    Ok(())
}

/// What a dead process left of the group's devices, of any name, open or not: inactive tables
/// are cleared and suspended devices resumed. A device that cannot be put right does not end the
/// start: its volume is not used (`ready`).
fn clean_devices(group: &dyn Group) {
    for device in group.devices().unwrap_or_default() {
        if let Err(e) = put_right(group, &device) {
            warn!(device = %device.name, "resuming a device failed: {e:#}");
        }
    }
}

/// The devices there are, once what a killed command left of those of a name of ours or of a
/// volume of ours that nothing has open is put right: one whose volume LVM does not list is
/// removed, one that is not what LVM says is made so. One that cannot be removed stays, and its
/// extents count as held.
/// What the devices mapped beyond their own volumes, whoever had one open may have written there:
/// `distrust` gets it, to record it as not zero any more, before any device is changed (a crash
/// right after would leave no other trace of it).
/// A device that `held` says a cut or `ortam-resume` may hold is left to them; any other is
/// looked at again right before it is changed.
fn settled_devices(group: &dyn Group, report: &Report, held: &dyn Fn(&Device) -> bool, distrust: &mut dyn FnMut(&Places) -> Result<()>) -> Result<Vec<Device>> {
    let prefix = group.device_name("");
    let devices = group.devices()?;
    let beyond = mapped_beyond(&devices, report);
    if beyond.values().any(|extents| !extents.is_empty()) {
        distrust(&beyond)?;
    }
    let ours = |name: &str| !matches!(Kind::of(name), Kind::Foreign(_));
    let lv_of = |d: &Device| report.lvs.iter().find(|lv| d.lv_uuid.as_ref() == Some(&lv.uuid));
    let idle = |d: &&Device| {
        let named_ours = d.name.strip_prefix(&prefix).is_some_and(|lv| ours(&lv.replace("--", "-")));
        d.open == 0 && lv_of(d).map_or(named_ours, |lv| ours(&lv.name))
    };
    let mut changed = false;
    let state = |device: &Device| {
        let lv = lv_of(device);
        let stray = device.lv_uuid.is_some() && lv.is_none();
        let wrong = lv.is_some_and(|lv| {
            let table = report.table_of(lv).map(Table::Linear);
            device.suspended || device.inactive || device.name != group.device_name(&lv.name) || table.is_ok_and(|t| t != device.table)
        });
        (lv, stray, wrong)
    };
    for listed in devices.iter().filter(idle) {
        let (_, stray, wrong) = state(listed);
        if !(stray || wrong) || held(listed) {
            continue;
        }
        // As it is now, and held by nobody now: a save may have taken it since it was listed.
        let Some(device) = &group.devices()?.into_iter().find(|d| d.dev == listed.dev && d.name == listed.name).filter(|d| idle(&d)) else {
            continue;
        };
        if held(device) {
            continue;
        }
        let (lv, stray, wrong) = state(device);
        let done = match (stray, lv) {
            (true, _) => group.remove_device(device),
            (false, Some(lv)) if wrong && lv.segments.is_some() => put_right(group, device).and_then(|()| group.refresh(&lv.name)),
            (false, Some(_)) if wrong => put_right(group, device),
            _ => continue,
        };
        changed = true;
        match done {
            Ok(()) => info!(device = %device.name, stray, "put right what a killed command left of a device"),
            Err(e) => warn!(device = %device.name, stray, "what a killed command left of a device stays: {e:#}"),
        }
    }
    if changed { group.devices() } else { Ok(devices) }
}

/// The group becomes this state directory's: every free extent of it is first put where it will be
/// wiped. A crash before the tag starts over.
fn take(group: &dyn Group, state_dir: &Path) -> Result<Recorded> {
    let report = group.report()?;
    refuse_to_take(group, &report)?;
    // What a device maps that is not its volume's: nothing records it as zero, and the probe,
    // which is written to, is not made over it.
    let mapped = stray_places(group, &report)?;
    if report.lv(&Kind::Probe.name()).is_none() {
        let free = report.pvs.iter().map(|pv| (pv.uuid.clone(), Extents::new(0, pv.extents).without(&mapped.get(&pv.uuid).cloned().unwrap_or_default())));
        group.create(&Kind::Probe.name(), PROBE_BYTES / EXTENT, &[], &free.collect())?;
    }
    let report = group.report()?;
    let mapped = stray_places(group, &report)?;
    let mut physical_volumes = BTreeMap::new();
    for pv in &report.pvs {
        let held = |foreign_only: bool| {
            let lvs = report.lvs.iter().filter(|lv| !foreign_only || matches!(Kind::of(&lv.name), Kind::Foreign(_)));
            lvs.filter_map(|lv| lv.places.get(&pv.uuid)).fold(Extents::default(), |all, e| all.or(e))
        };
        let all = Extents::new(0, pv.extents);
        let stray = mapped.get(&pv.uuid).cloned().unwrap_or_default();
        cover_with_trash(group, &pv.uuid, &all.without(&held(false)).without(&stray), first_wipe_piece(&report))?;
        physical_volumes.insert(pv.uuid.clone(), RecordedPv { drive: pv.drive.clone(), extents: all.without(&held(true)).without(&stray) });
    }
    group.flush()?;
    let recorded = Recorded { binding: Uuid::new_v4(), group: report.uuid, physical_volumes };
    write_json_atomic_fsync(&volumes_json(state_dir), &recorded)?;
    group.tag_group(&[format!("{BINDING_TAG}{}", recorded.binding)], &[])?;
    group.flush()?;
    info!(binding = %recorded.binding, "the volume group is this node's");
    Ok(recorded)
}

/// What the devices map beyond their own volumes (all of what a device of no volume maps).
fn mapped_beyond(devices: &[Device], report: &Report) -> Places {
    let mut beyond = Places::new();
    for device in devices {
        let Table::Linear(table) = &device.table else { continue };
        let own = report.lvs.iter().find(|lv| device.lv_uuid.as_ref() == Some(&lv.uuid)).map(|lv| lv.places.clone()).unwrap_or_default();
        for (uuid, extents) in report.places_of(table) {
            let more = extents.without(&own.get(&uuid).cloned().unwrap_or_default());
            let all: &mut Extents = beyond.entry(uuid).or_default();
            *all = all.or(&more);
        }
    }
    beyond
}

/// The record without `extents`, written if that changes it.
fn without(mut recorded: Recorded, extents: &Places, state_dir: &Path) -> Result<Recorded> {
    let before = recorded.clone();
    for (uuid, of) in extents {
        if let Some(pv) = recorded.physical_volumes.get_mut(uuid) {
            pv.extents = pv.extents.without(of);
        }
    }
    if recorded != before {
        write_json_atomic_fsync(&volumes_json(state_dir), &recorded)?;
    }
    Ok(recorded)
}

/// Why a group is not taken, before anything of it is changed.
fn refuse_to_take(group: &dyn Group, report: &Report) -> Result<()> {
    ensure!(report.pvs.iter().all(|pv| !pv.missing), "a drive of the group is missing: it is not taken");
    // A drive that cannot be told from another one would fault the group as soon as it is taken.
    let unknown: Vec<_> = report.pvs.iter().filter(|pv| pv.drive.is_empty()).map(|pv| pv.path.display().to_string()).collect();
    ensure!(unknown.is_empty(), "the drives of {} cannot be told from others (no wwid or serial): the group is not taken", unknown.join(", "));
    // What another device maps of the group's drives is somebody's: nothing of them is taken.
    let others = group.others_over(&report.pvs.iter().map(|pv| pv.dev).collect::<Vec<_>>())?;
    ensure!(others.is_empty(), "the devices {} map the group's drives: the group is not taken (remove them)", others.join(", "));
    Ok(())
}

/// What devices map that is not their volume's.
fn stray_places(group: &dyn Group, report: &Report) -> Result<Places> {
    Ok(mapped_beyond(&group.devices()?, report))
}

/// A physical volume on md, device-mapper or another device that sits on others is refused
/// (ADR 0025): md's halves can differ after overlapping writes, and what a layer below rewrites
/// no write count of the volume sees. Plain disks and their partitions only; loop files only in
/// a lab group.
fn refuse_stacked(report: &Report) -> Result<()> {
    let lab = report.tags.contains(LAB_TAG);
    let stacked: Vec<String> = report
        .pvs
        .iter()
        .filter_map(|pv| pv.layer.as_ref().filter(|layer| !(lab && layer.as_str() == "loop")).map(|layer| format!("{} ({layer})", pv.path.display())))
        .collect();
    ensure!(
        stacked.is_empty(),
        "refusing to start: the physical volumes {} are no plain disks or partitions; a node's group is on plain disks only (no md, device-mapper or loop)",
        stacked.join(", ")
    );
    if lab {
        warn!("the volume group is a lab group, not for production");
    }
    Ok(())
}

/// The extents of a piece of first room: at least `FIRST_WIPE_PIECE`, and at most about
/// `FIRST_WIPE_PIECES` of them over the whole group, all its physical volumes together.
fn first_wipe_piece(report: &Report) -> u64 {
    (FIRST_WIPE_PIECE / EXTENT).max(report.pvs.iter().map(|pv| pv.extents).sum::<u64>().div_ceil(FIRST_WIPE_PIECES))
}

fn cover_with_trash(group: &dyn Group, pv: &str, extents: &Extents, piece: u64) -> Result<()> {
    for piece in extents.pieces(piece) {
        group.create(&Kind::Trash.name(), piece.count(), &[], &Places::from([(pv.to_owned(), piece)]))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A suspended device that a cut or `ortam-resume` may hold is theirs to resume: the node's
    /// look at the group leaves it, and does not hand it out; once nothing holds it, it is put
    /// right like what a killed command left.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_suspended_device_that_a_cut_or_the_helper_may_hold_is_left_to_them() {
        let dir = tempfile::tempdir().unwrap();
        let group = fake::FakeGroup::new(&[16384]);
        let files = dir.path().join("volumes");
        std::fs::create_dir_all(&files).unwrap();
        group.with(|s| s.files = Some(files));
        let process = File::create(dir.path().join("group.lock")).unwrap();
        let volumes = Volumes::open(Arc::new(group.clone()), dir.path(), process, 2, Arc::default()).unwrap();
        volumes.reconcile(&Records::new(dir.path()), &BTreeMap::new()).unwrap();
        volumes.take_new_extents().unwrap();
        let wiper = wipe::Wiper { write_per_sec: u64::MAX, read_per_sec: u64::MAX, ..wipe::Wiper::new(true) };
        while volumes.wipe_one(&wiper, &mut Vec::new()).unwrap() {}
        let lane = Kind::Lane(0);
        volumes.lane(0, 64 << 20).unwrap();
        let uuid = volumes.identity(&lane).unwrap().unwrap().dm_uuid;
        let held = Arc::new(AtomicBool::new(true));
        let holds = held.clone();
        volumes.leave_holds_to(Box::new(move |kind, dm| holds.load(Ordering::SeqCst) && *kind == Kind::Lane(0) && dm == uuid));

        group.suspend(&lane.name());
        volumes.space().unwrap();
        assert_eq!(group.suspended().len(), 1, "left to the cut or the helper");
        assert!(volumes.ready(&lane).is_err());
        assert_eq!(group.suspended().len(), 1);

        held.store(false, Ordering::SeqCst);
        volumes.space().unwrap();
        assert!(group.suspended().is_empty(), "held by nobody: put right");
        assert!(volumes.ready(&lane).is_ok());
    }

    #[test]
    fn a_name_is_ours_only_in_full() {
        let id = Uuid::from_u128(0xabc);
        for kind in [Kind::Base("ubuntu-24.04-0123456789ab".into()), Kind::Disk(id), Kind::Quarantined(id), Kind::Lane(0), Kind::Lane(3), Kind::Probe, Kind::Trash] {
            assert_eq!(Kind::of(&kind.name()), kind);
        }
        for name in [
            "home",
            "thinpool",
            "probe_1",
            "probe_",
            "base_",
            "base",
            "sbx_",
            "sbx_0123456789ab",
            "n1_sbx_00000000000000000000000000000abc",
            "sbx_0000000000000000000000000000ABCD",
            "sbx_00000000-0000-0000-0000-000000000abc",
            "quar_x",
            "lane_",
            "lane_01",
            "lane_256",
            "lane_-1",
            "trash_0123456789abcde",
            "trash_0123456789abcdeg",
            "trash",
        ] {
            assert_eq!(Kind::of(name), Kind::Foreign(name.into()));
        }
    }
}
