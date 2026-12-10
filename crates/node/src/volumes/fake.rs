//! A volume group in memory, with what a killed command and a power cut leave of it: LVM's
//! metadata and the data on the drives, each as it is and as it was last flushed, and the devices
//! of the kernel, which a power cut takes away. An extent holds one number, 0 for zeros; a volume
//! opened to be wiped has 512 bytes per extent. With `files`, the path of a volume is a file of
//! its size as well, for what reads and writes volumes by path.

use super::group::*;
use anyhow::{Context, Result, bail, ensure};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const RAW_PER_EXTENT: u64 = 512;

#[derive(Debug, Clone, Default)]
struct Meta {
    tags: BTreeSet<String>,
    lvs: Vec<FakeLv>,
}

#[derive(Debug, Clone)]
struct FakeLv {
    name: String,
    uuid: String,
    tags: BTreeSet<String>,
    segments: Vec<Segment>,
}

impl FakeLv {
    fn extents(&self) -> u64 {
        self.segments.iter().map(|s| s.len).sum()
    }
}

#[derive(Debug, Clone)]
struct FakeDevice {
    name: String,
    uuid: String,
    dev: (u32, u32),
    live: Option<Vec<Segment>>,
    inactive: Option<Vec<Segment>>,
    suspended: bool,
    open: u32,
    discard_limit: u64,
}

type Data = BTreeMap<(String, u64), u64>;

#[derive(Debug, Default)]
pub struct State {
    pvs: Vec<Pv>,
    meta: Meta,
    flushed_meta: Meta,
    data: Data,
    flushed_data: Data,
    devices: Vec<FakeDevice>,
    next: u32,
    /// How many steps of commands are still made; `None`: any number.
    steps_left: Option<u32>,
    /// The process died with the command, instead of the command alone.
    dies: bool,
    killed: bool,
    /// What every command did, by its name.
    pub calls: Vec<String>,
    /// LVM refuses to remove this many times.
    pub refuse_removals: u32,
    /// LVM refuses to report this many times.
    pub refuse_reports: u32,
    /// Who opens a device right after it was opened to be wiped.
    pub intruder: bool,
    /// Who writes to a device through its own descriptor right after the last one was closed.
    pub late_writer: bool,
    pub discard_leaves_data: bool,
    /// Where the files of the volumes are, if they have files.
    pub files: Option<PathBuf>,
    /// What was written through each device.
    pub written: BTreeMap<(u32, u32), u64>,
    /// Devices of no volume of the group, by name, and the physical volume each maps.
    pub others: Vec<(String, String)>,
}

#[derive(Clone)]
pub struct FakeGroup(pub Arc<Mutex<State>>);

impl FakeGroup {
    /// A group of drives with so many extents each, which hold something.
    pub fn new(drives: &[u64]) -> Self {
        let mut state = State { next: 1, ..State::default() };
        for (n, extents) in drives.iter().enumerate() {
            let uuid = format!("pv{n}");
            state.data.extend((0..*extents).map(|e| ((uuid.clone(), e), 999)));
            state.pvs.push(Pv {
                path: format!("/dev/{uuid}").into(),
                dev: (259, n as u32),
                data_start: 2048,
                extents: *extents,
                missing: false,
                drive: format!("drive{n}"),
                nvme: true,
                layer: None,
                uuid,
            });
        }
        state.flushed_data = state.data.clone();
        Self(Arc::new(Mutex::new(state)))
    }

    pub fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.0.lock().unwrap())
    }

    /// The command that makes the step after the next `steps` is killed there, and so is the
    /// process (`dies`), or only the command.
    pub fn kill_after(&self, steps: u32, dies: bool) {
        self.with(|s| (s.steps_left, s.dies, s.killed) = (Some(steps), dies, false));
    }

    /// Nothing is killed any more. Whether something was.
    pub fn revive(&self) -> bool {
        self.with(|s| {
            s.steps_left = None;
            std::mem::take(&mut s.killed)
        })
    }

    /// The power goes and comes back: what was not flushed may be there or not.
    pub fn power_cut(&self, meta_kept: bool, data_kept: bool) {
        self.with(|s| {
            s.devices.clear();
            if !meta_kept {
                s.meta = s.flushed_meta.clone();
            }
            if !data_kept {
                s.data = s.flushed_data.clone();
            }
            s.flushed_meta = s.meta.clone();
            s.flushed_data = s.data.clone();
        });
    }

    pub fn add_drive(&self, extents: u64) {
        self.with(|s| {
            let n = s.pvs.len();
            let pv = Pv { uuid: format!("pv{n}"), path: format!("/dev/pv{n}").into(), dev: (259, n as u32), drive: format!("drive{n}"), extents, ..s.pvs[0].clone() };
            s.data.extend((0..extents).map(|e| ((pv.uuid.clone(), e), 999)));
            s.pvs.push(pv);
        });
    }

    pub fn set_missing(&self, pv: usize, missing: bool) {
        self.with(|s| s.pvs[pv].missing = missing);
    }

    pub fn set_layer(&self, pv: usize, layer: Option<&str>) {
        self.with(|s| s.pvs[pv].layer = layer.map(str::to_owned));
    }

    pub fn set_drive(&self, pv: usize, drive: &str) {
        self.with(|s| s.pvs[pv].drive = drive.into());
    }

    /// A VM (or anything else) opens the volume, whatever its device is, or closes it.
    pub fn open_count(&self, lv: &str, change: i32) {
        self.with(|s| {
            let uuid = s.lv(lv).unwrap().uuid.clone();
            let device = s.devices.iter_mut().find(|d| d.uuid == uuid).unwrap();
            device.open = device.open.checked_add_signed(change).unwrap();
        });
    }

    /// Writes `value` to all of the volume, through its device.
    pub fn write(&self, lv: &str, value: u64) {
        self.with(|s| {
            let uuid = s.lv(lv).unwrap().uuid.clone();
            let device = s.devices.iter().find(|d| d.uuid == uuid).unwrap();
            assert!(!device.suspended, "a write to a suspended device waits for ever");
            *s.written.entry(device.dev).or_default() += 1;
            let device = s.devices.iter().find(|d| d.uuid == uuid).unwrap();
            for segment in device.live.clone().unwrap() {
                for e in segment.first..segment.first + segment.len {
                    s.data.insert((segment.pv.clone(), e), value);
                }
            }
        });
    }

    /// What every extent of the volume holds, by the metadata.
    pub fn content(&self, lv: &str) -> Vec<u64> {
        self.with(|s| {
            let segments = s.lv(lv).unwrap().segments.clone();
            segments.iter().flat_map(|g| (g.first..g.first + g.len).map(|e| s.data[&(g.pv.clone(), e)])).collect()
        })
    }

    pub fn names(&self) -> Vec<String> {
        self.with(|s| s.meta.lvs.iter().map(|lv| lv.name.clone()).collect())
    }

    /// Extents held by nobody that do not read zero, of those in `known`.
    pub fn free_not_zero(&self, known: &Places) -> Vec<(String, u64)> {
        self.with(|s| {
            let held: BTreeSet<(String, u64)> = s.meta.lvs.iter().flat_map(|lv| &lv.segments).flat_map(|g| (g.first..g.first + g.len).map(|e| (g.pv.clone(), e))).collect();
            let known = known.iter().flat_map(|(pv, e)| e.runs().flat_map(|(a, l)| a..a + l).map(|e| (pv.clone(), e)).collect::<Vec<_>>());
            known.filter(|at| !held.contains(at) && s.data[at] != 0).collect()
        })
    }

    /// The device of `lv` suspended, as a cut leaves it while it holds it.
    #[cfg(target_os = "linux")]
    pub fn suspend(&self, lv: &str) {
        self.with(|s| {
            let uuid = s.lv(lv).unwrap().uuid.clone();
            s.device(&uuid).unwrap().suspended = true;
        });
    }

    pub fn suspended(&self) -> Vec<String> {
        self.with(|s| s.devices.iter().filter(|d| d.suspended).map(|d| d.name.clone()).collect())
    }

    /// A volume by an operator's hand: no node asks for it.
    /// A device of no volume, held open, over extents of a physical volume.
    pub fn stray_device(&self, pv: &str, first: u64, len: u64) {
        self.stray_device_named("stray", "stray", pv, first, len, 1);
    }

    /// A device with this name and UUID, of no volume, over extents of a physical volume.
    pub fn stray_device_named(&self, name: &str, uuid: &str, pv: &str, first: u64, len: u64, open: u32) {
        self.with(|s| {
            s.new_device(uuid, name).unwrap();
            let device = s.devices.iter_mut().find(|d| d.uuid == uuid).unwrap();
            device.live = Some(vec![Segment { pv: pv.into(), first, len }]);
            device.open = open;
        });
    }

    pub fn operator_creates(&self, lv: &str, pv: &str, first: u64, len: u64) {
        self.with(|s| {
            s.create(lv, vec![Segment { pv: pv.into(), first, len }], BTreeSet::new());
        });
        self.write(lv, 555);
    }
}

impl State {
    fn step(&mut self) -> Result<()> {
        if let Some(left) = &mut self.steps_left {
            if *left == 0 {
                self.killed = true;
                if !self.dies {
                    // The command after the killed one is not killed.
                    self.steps_left = None;
                }
                bail!("killed");
            }
            *left -= 1;
        }
        Ok(())
    }

    fn lv(&self, name: &str) -> Option<&FakeLv> {
        self.meta.lvs.iter().find(|lv| lv.name == name)
    }

    fn lv_mut(&mut self, name: &str) -> Result<&mut FakeLv> {
        self.meta.lvs.iter_mut().find(|lv| lv.name == name).with_context(|| format!("no volume {name}"))
    }

    fn dev_name(lv: &str) -> String {
        format!("vg-{}", lv.replace('-', "--"))
    }

    fn device(&mut self, uuid: &str) -> Option<&mut FakeDevice> {
        self.devices.iter_mut().find(|d| d.uuid == uuid)
    }

    fn new_device(&mut self, uuid: &str, name: &str) -> Result<()> {
        ensure!(self.devices.iter().all(|d| d.name != Self::dev_name(name)), "the device name is taken");
        self.next += 1;
        let dev = (252, self.next);
        self.devices.push(FakeDevice {
            name: Self::dev_name(name),
            uuid: uuid.into(),
            dev,
            live: None,
            inactive: None,
            suspended: false,
            open: 0,
            discard_limit: 1 << 40,
        });
        Ok(())
    }

    fn create(&mut self, lv: &str, segments: Vec<Segment>, tags: BTreeSet<String>) {
        self.next += 1;
        let uuid = format!("lv{}", self.next);
        self.meta.lvs.push(FakeLv { name: lv.into(), uuid: uuid.clone(), tags, segments: segments.clone() });
        self.new_device(&uuid, lv).unwrap();
        self.device(&uuid).unwrap().live = Some(segments);
    }

    fn free(&self, from: &Places, extents: u64) -> Result<Vec<Segment>> {
        let mut left = extents;
        let mut segments = Vec::new();
        for (pv, e) in from {
            let held = self.meta.lvs.iter().flat_map(|lv| &lv.segments).filter(|g| g.pv == *pv).fold(Extents::default(), |all, g| all.or(&Extents::new(g.first, g.len)));
            for (first, len) in e.without(&held).runs() {
                let len = len.min(left);
                if len > 0 {
                    segments.push(Segment { pv: pv.clone(), first, len });
                    left -= len;
                }
            }
        }
        ensure!(left == 0, "insufficient free extents");
        Ok(segments)
    }

    fn changeable(&self) -> Result<()> {
        ensure!(self.pvs.iter().all(|pv| !pv.missing), "cannot change the group while it is partial");
        Ok(())
    }

    fn called(&mut self, what: String) {
        self.calls.push(what);
    }
}

impl Group for FakeGroup {
    fn report(&self) -> Result<Report> {
        self.with(|s| {
            if s.refuse_reports > 0 {
                s.refuse_reports -= 1;
                bail!("the report was refused");
            }
            let missing = |pv: &str| s.pvs.iter().any(|p| p.uuid == pv && p.missing);
            let lv = |lv: &FakeLv| {
                let mut places = Places::new();
                for g in lv.segments.iter().filter(|g| !missing(&g.pv)) {
                    let held: &mut Extents = places.entry(g.pv.clone()).or_default();
                    *held = held.or(&Extents::new(g.first, g.len));
                }
                Lv {
                    name: lv.name.clone(),
                    uuid: lv.uuid.clone(),
                    tags: lv.tags.clone(),
                    extents: lv.extents(),
                    segments: (!lv.segments.iter().any(|g| missing(&g.pv))).then(|| lv.segments.clone()),
                    places,
                }
            };
            Ok(Report { uuid: "vg".into(), tags: s.meta.tags.clone(), extent_bytes: EXTENT, pvs: s.pvs.clone(), lvs: s.meta.lvs.iter().map(lv).collect() })
        })
    }

    fn settle(&self) {}

    fn devices(&self) -> Result<Vec<Device>> {
        self.with(|s| {
            let table = |segments: &Vec<Segment>| {
                let mut start = 0;
                let lines = segments.iter().map(|g| {
                    let pv = s.pvs.iter().find(|p| p.uuid == g.pv).unwrap();
                    let line = TableLine { start, len: g.len * EXTENT / 512, dev: pv.dev, offset: pv.data_start + g.first * EXTENT / 512 };
                    start += line.len;
                    line
                });
                Table::Linear(TableLine::merged(lines))
            };
            let device = |d: &FakeDevice| Device {
                name: d.name.clone(),
                lv_uuid: Some(d.uuid.clone()),
                dev: d.dev,
                open: d.open,
                suspended: d.suspended,
                inactive: d.inactive.is_some(),
                table: d.live.as_ref().map_or(Table::None, table),
            };
            Ok(s.devices.iter().map(device).collect())
        })
    }

    fn device_name(&self, lv: &str) -> String {
        State::dev_name(lv)
    }

    fn path(&self, lv: &str) -> PathBuf {
        match self.with(|s| s.files.clone()) {
            Some(dir) => dir.join(lv),
            None => format!("/dev/vg/{lv}").into(),
        }
    }

    fn create(&self, lv: &str, extents: u64, tags: &[String], from: &Places) -> Result<()> {
        self.with(|s| {
            s.called(format!("create {lv}"));
            s.changeable()?;
            ensure!(s.lv(lv).is_none(), "{lv} exists");
            ensure!(s.devices.iter().all(|d| d.name != State::dev_name(lv)), "a device of that name exists");
            let segments = s.free(from, extents)?;
            s.step()?;
            s.next += 1;
            let uuid = format!("lv{}", s.next);
            if let Some(dir) = &s.files {
                File::create(dir.join(lv))?.set_len(extents * EXTENT)?;
            }
            s.meta.lvs.push(FakeLv { name: lv.into(), uuid: uuid.clone(), tags: tags.iter().cloned().collect(), segments: segments.clone() });
            s.step()?;
            s.new_device(&uuid, lv)?;
            s.step()?;
            s.device(&uuid).unwrap().inactive = Some(segments);
            s.step()?;
            let device = s.device(&uuid).unwrap();
            device.live = device.inactive.take();
            Ok(())
        })
    }

    fn extend(&self, lv: &str, extents: u64, from: &Places) -> Result<()> {
        self.with(|s| {
            s.called(format!("extend {lv}"));
            s.changeable()?;
            let old = s.lv(lv).context("no volume")?.clone();
            let device = s.devices.iter().find(|d| d.uuid == old.uuid).context("not active")?;
            assert_eq!(device.open, 0, "no LVM extend of an open volume");
            let more = s.free(from, extents - old.extents())?;
            let segments: Vec<Segment> = old.segments.iter().cloned().chain(more).collect();
            s.step()?;
            s.device(&old.uuid).unwrap().inactive = Some(segments.clone());
            s.step()?;
            s.device(&old.uuid).unwrap().suspended = true;
            s.step()?;
            if let Some(dir) = &s.files {
                std::fs::OpenOptions::new().write(true).open(dir.join(lv))?.set_len(extents * EXTENT)?;
            }
            s.lv_mut(lv)?.segments = segments;
            s.step()?;
            let device = s.device(&old.uuid).unwrap();
            device.live = device.inactive.take().or(device.live.take());
            device.suspended = false;
            Ok(())
        })
    }

    fn rename(&self, lv: &str, to: &str) -> Result<()> {
        self.with(|s| {
            s.called(format!("rename {lv} {to}"));
            s.changeable()?;
            ensure!(s.lv(to).is_none(), "{to} exists");
            let old = s.lv(lv).with_context(|| format!("no volume {lv}"))?.clone();
            let active = s.devices.iter().find(|d| d.uuid == old.uuid).cloned();
            if let Some(device) = &active {
                assert_eq!(device.open, 0, "no LVM rename of an open volume");
            }
            if active.is_some() {
                s.step()?;
                s.device(&old.uuid).unwrap().inactive = Some(old.segments.clone());
                s.step()?;
                s.device(&old.uuid).unwrap().suspended = true;
            }
            s.step()?;
            if let Some(dir) = &s.files {
                std::fs::rename(dir.join(lv), dir.join(to))?;
            }
            s.lv_mut(lv)?.name = to.into();
            if active.is_some() {
                s.step()?;
                s.device(&old.uuid).unwrap().name = State::dev_name(to);
                s.step()?;
                let device = s.device(&old.uuid).unwrap();
                device.live = device.inactive.take().or(device.live.take());
                device.suspended = false;
            }
            Ok(())
        })
    }

    fn tag(&self, lv: &str, add: &[String], del: &[String]) -> Result<()> {
        self.with(|s| {
            s.called(format!("tag {lv}"));
            s.changeable()?;
            s.step()?;
            let lv = s.lv_mut(lv)?;
            lv.tags.extend(add.iter().cloned());
            lv.tags.retain(|t| !del.contains(t));
            Ok(())
        })
    }

    fn tag_group(&self, add: &[String], del: &[String]) -> Result<()> {
        self.with(|s| {
            s.changeable()?;
            s.step()?;
            s.meta.tags.extend(add.iter().cloned());
            s.meta.tags.retain(|t| !del.contains(t));
            Ok(())
        })
    }

    fn remove(&self, lv: &str) -> Result<()> {
        self.with(|s| {
            s.called(format!("remove {lv}"));
            s.changeable()?;
            if s.refuse_removals > 0 {
                s.refuse_removals -= 1;
                bail!("in use");
            }
            let old = s.lv(lv).with_context(|| format!("no volume {lv}"))?.clone();
            if let Some(device) = s.device(&old.uuid) {
                ensure!(device.open == 0, "{lv} is in use");
                s.step()?;
                s.devices.retain(|d| d.uuid != old.uuid);
            }
            s.step()?;
            if let Some(dir) = &s.files {
                std::fs::remove_file(dir.join(lv))?;
            }
            s.meta.lvs.retain(|l| l.uuid != old.uuid);
            Ok(())
        })
    }

    fn activate_all(&self) -> Result<()> {
        let names = self.names();
        names.iter().try_for_each(|lv| {
            let active = self.with(|s| s.lv(lv).is_some_and(|l| s.devices.iter().any(|d| d.uuid == l.uuid && d.live.is_some())));
            if active { Ok(()) } else { self.refresh(lv).or(Ok(())) }
        })
    }

    fn refresh(&self, lv: &str) -> Result<()> {
        self.with(|s| {
            s.called(format!("refresh {lv}"));
            let lv = s.lv(lv).with_context(|| format!("no volume {lv}"))?.clone();
            ensure!(!lv.segments.iter().any(|g| s.pvs.iter().any(|p| p.uuid == g.pv && p.missing)), "partial");
            if s.device(&lv.uuid).is_none() {
                s.step()?;
                s.new_device(&lv.uuid, &lv.name)?;
            }
            s.step()?;
            s.device(&lv.uuid).unwrap().inactive = Some(lv.segments.clone());
            s.step()?;
            s.device(&lv.uuid).unwrap().suspended = true;
            s.step()?;
            s.device(&lv.uuid).unwrap().name = State::dev_name(&lv.name);
            s.step()?;
            let device = s.device(&lv.uuid).unwrap();
            device.live = device.inactive.take();
            device.suspended = false;
            Ok(())
        })
    }

    fn flush(&self) -> Result<()> {
        self.with(|s| {
            s.step()?;
            s.called("flush".into());
            s.flushed_meta = s.meta.clone();
            s.flushed_data = s.data.clone();
            Ok(())
        })
    }

    fn clear(&self, device: &Device) -> Result<()> {
        self.with(|s| {
            s.step()?;
            s.devices.iter_mut().find(|d| d.dev == device.dev).context("gone")?.inactive = None;
            Ok(())
        })
    }

    fn resume(&self, device: &Device) -> Result<()> {
        self.with(|s| {
            s.step()?;
            let device = s.devices.iter_mut().find(|d| d.dev == device.dev).context("gone")?;
            assert!(device.inactive.is_none(), "a resume would switch to the inactive table");
            device.suspended = false;
            Ok(())
        })
    }

    fn remove_device(&self, device: &Device) -> Result<()> {
        self.with(|s| {
            s.step()?;
            ensure!(s.devices.iter().any(|d| d.dev == device.dev && d.open == 0), "in use");
            s.devices.retain(|d| d.dev != device.dev);
            Ok(())
        })
    }

    fn open(&self, device: &Device) -> Result<Box<dyn Raw>> {
        self.with(|s| {
            let intruder = u32::from(s.intruder);
            let found = s.devices.iter_mut().find(|d| d.dev == device.dev).context("gone")?;
            ensure!(!found.suspended, "reads of a suspended device wait for ever");
            found.open += 1 + intruder;
            let extents = found.live.iter().flatten().map(|g| g.len).sum::<u64>();
            Ok(Box::new(FakeRaw { group: self.clone(), dev: device.dev, extents, closes: 1 }) as Box<dyn Raw>)
        })
    }

    fn others_over(&self, devs: &[(u32, u32)]) -> Result<Vec<String>> {
        self.with(|s| {
            let pvs: Vec<String> = s.pvs.iter().filter(|pv| devs.contains(&pv.dev)).map(|pv| pv.uuid.clone()).collect();
            Ok(s.others.iter().filter(|(_, pv)| pvs.contains(pv)).map(|(name, _)| name.clone()).collect())
        })
    }

    fn written(&self, device: &Device) -> Result<u64> {
        self.with(|s| Ok(s.written.get(&device.dev).copied().unwrap_or(0)))
    }

    fn set_discard_limit(&self, device: &Device, bytes: u64) -> Result<u64> {
        self.with(|s| {
            let device = s.devices.iter_mut().find(|d| d.dev == device.dev).context("gone")?;
            device.discard_limit = bytes;
            Ok(bytes)
        })
    }
}

struct FakeRaw {
    group: FakeGroup,
    dev: (u32, u32),
    extents: u64,
    closes: u32,
}

impl FakeRaw {
    /// The extents below, by the table as it is now.
    fn below(&self, s: &State, offset: u64, len: u64) -> Vec<(String, u64)> {
        let device = s.devices.iter().find(|d| d.dev == self.dev).unwrap();
        let all: Vec<_> = device.live.iter().flatten().flat_map(|g| (g.first..g.first + g.len).map(|e| (g.pv.clone(), e))).collect();
        (offset / RAW_PER_EXTENT..(offset + len).div_ceil(RAW_PER_EXTENT)).map(|e| all[e as usize].clone()).collect()
    }
}

impl Raw for FakeRaw {
    fn bytes(&self) -> u64 {
        self.extents * RAW_PER_EXTENT
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.group.with(|s| {
            let below = self.below(s, offset, buf.len() as u64);
            for (at, part) in below.iter().zip(buf.chunks_mut(RAW_PER_EXTENT as usize)) {
                part.fill(u8::from(s.data[at] != 0));
            }
            Ok(())
        })
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        self.group.with(|s| {
            s.step()?;
            // Counted by the device, as the kernel does: whoever wrote through it.
            *s.written.entry(self.dev).or_default() += 1;
            for at in self.below(s, offset, buf.len() as u64) {
                s.data.insert(at, buf[0].into());
            }
            Ok(())
        })
    }

    fn discard(&self, offset: u64, len: u64) -> Result<bool> {
        self.group.with(|s| {
            s.step()?;
            let limit = s.devices.iter().find(|d| d.dev == self.dev).unwrap().discard_limit;
            if limit == 0 {
                return Ok(false);
            }
            *s.written.entry(self.dev).or_default() += 1;
            if !s.discard_leaves_data {
                for at in self.below(s, offset, len) {
                    s.data.insert(at, 0);
                }
            }
            Ok(true)
        })
    }

    fn writes(&self) -> Result<u64> {
        self.group.with(|s| Ok(s.written.get(&self.dev).copied().unwrap_or(0)))
    }

    fn flush(&self) -> Result<()> {
        self.group.with(|s| {
            s.step()?;
            for at in self.below(s, 0, self.bytes()) {
                let now = s.data[&at];
                s.flushed_data.insert(at, now);
            }
            Ok(())
        })
    }
}

impl Drop for FakeRaw {
    fn drop(&mut self) {
        if let Ok(mut s) = self.group.0.lock() {
            if std::mem::take(&mut s.late_writer) {
                for at in self.below(&s, 0, self.bytes()) {
                    s.data.insert(at, 77);
                }
                *s.written.entry(self.dev).or_default() += 1;
            }
            if let Some(device) = s.devices.iter_mut().find(|d| d.dev == self.dev) {
                device.open = device.open.saturating_sub(self.closes);
            }
        }
    }
}
