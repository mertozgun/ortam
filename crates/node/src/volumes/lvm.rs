//! The group by LVM's commands, `dmsetup`, and sysfs.

use super::group::*;
use crate::cmd;
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::File;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{FileExt as _, FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

/// LVM discards nothing by itself, writes no copies of its metadata into the host, and scans no
/// volume (it would read what a guest wrote, and wait for a suspended one).
const CONFIG: &str = "devices{issue_discards=0 scan_lvs=0} backup{backup=0 archive=0} activation{monitoring=0}";
/// `_IO(0x12, 119)`.
const BLKDISCARD: u16 = 0x1277;

#[cfg(target_os = "linux")]
const O_DIRECT: i32 = libc::O_DIRECT;
/// Not on the systems this is only compiled on.
#[cfg(not(target_os = "linux"))]
const O_DIRECT: i32 = 0;

#[allow(clippy::unnecessary_cast)]
fn numbers(rdev: u64) -> (u32, u32) {
    (libc::major(rdev as libc::dev_t) as u32, libc::minor(rdev as libc::dev_t) as u32)
}

pub struct LvmGroup {
    name: String,
    /// The dm UUIDs of the group's devices begin with it.
    uuid: String,
}

/// LVM's UUIDs as device-mapper has them.
fn plain(uuid: &str) -> String {
    uuid.replace('-', "")
}

fn escaped(name: &str) -> String {
    name.replace('-', "--")
}

impl LvmGroup {
    pub fn find(name: &str) -> Result<Self> {
        ensure!(
            !name.is_empty() && name.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_')),
            "the volume group's name {name:?} must be lower-case letters, digits and _"
        );
        let uuid = lvm("vgs", &["--noheadings", "-o", "vg_uuid", name]).with_context(|| format!("there is no volume group {name}: deploy/host-prepare.sh makes one"))?;
        let uuids: Vec<&str> = uuid.split_whitespace().collect();
        ensure!(uuids.len() == 1, "{} volume groups are named {name}: rename the one that is not the node's (vgrename by UUID)", uuids.len());
        Ok(Self { name: name.to_owned(), uuid: plain(uuids[0]) })
    }

    fn full(&self, lv: &str) -> String {
        format!("{}/{lv}", self.name)
    }

    /// The arguments that say from which extents LVM may take some.
    fn ranges(&self, from: &Places) -> Result<Vec<String>> {
        let report = self.report()?;
        let mut args = Vec::new();
        // A physical volume named without extents would let LVM take any of its free ones.
        for (uuid, extents) in from.iter().filter(|(_, extents)| !extents.is_empty()) {
            let pv = report.pv(uuid).context("a physical volume went away")?;
            let runs: String = extents.runs().map(|(first, len)| format!(":{first}-{}", first + len - 1)).collect();
            args.push(format!("{}{runs}", pv.path.display()));
        }
        ensure!(!args.is_empty(), "no extents to take any from");
        Ok(args)
    }
}

fn lvm(program: &str, args: &[&str]) -> Result<String> {
    cmd::run(program, &[&["--config", CONFIG][..], args].concat())
}

fn strings(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}

fn sysfs(dev: (u32, u32)) -> Result<PathBuf> {
    let link = PathBuf::from(format!("/sys/dev/block/{}:{}", dev.0, dev.1));
    std::fs::canonicalize(&link).with_context(|| format!("find {}", link.display()))
}

fn read_trimmed(path: PathBuf) -> Option<String> {
    Some(std::fs::read_to_string(path).ok()?.trim().to_owned()).filter(|s| !s.is_empty())
}

/// What the kernel says of the drive a physical volume is on.
#[derive(Default)]
struct Drive {
    /// What tells it from another one; empty when nothing does.
    identity: String,
    /// An NVMe namespace or a partition of one.
    nvme: bool,
    /// What it is when it is no plain disk or partition of one.
    layer: Option<String>,
}

/// Names of block devices that sit on others, or on no drive.
const LAYERS: [&str; 8] = ["md", "dm-", "loop", "nbd", "zram", "rbd", "drbd", "bcache"];

/// What the kernel says of the drive at `device` (its directory in sysfs).
fn drive_of(device: &Path) -> Drive {
    let partition = read_trimmed(device.join("partition"));
    let disk = if partition.is_some() { device.parent().unwrap_or(device) } else { device };
    let name = disk.file_name().unwrap_or_default().to_string_lossy();
    // The namespace's own name first: a controller's serial is all its namespaces'. A loop
    // device's file is told by its inode too: another file can take the name.
    let backing = read_trimmed(disk.join("loop/backing_file")).map(|file| {
        let inode = std::fs::metadata(&file).map(|m| m.ino()).unwrap_or_default();
        format!("{file} inode {inode}")
    });
    let identity = ["wwid", "device/wwid"].iter().find_map(|file| read_trimmed(disk.join(file)));
    let identity = identity.or(backing).or_else(|| read_trimmed(disk.join("serial"))).unwrap_or_default();
    // A partition of a drive that cannot be told apart cannot be either.
    let partition = partition.filter(|_| !identity.is_empty()).map(|n| format!(" partition {n}"));
    // md, device-mapper and the like list the devices below them, and no controller has them.
    let below = std::fs::read_dir(disk.join("slaves")).map(|mut d| d.next().is_some()).unwrap_or(false);
    let layer = match LAYERS.iter().find(|layer| name.starts_with(**layer)) {
        Some(layer) => Some(layer.trim_end_matches('-').to_owned()),
        None if below => Some(format!("{name}, a device on others")),
        None if !disk.join("device").exists() => Some(format!("{name}, a device of no controller")),
        None => None,
    };
    Drive { identity: format!("{identity}{}", partition.unwrap_or_default()), nvme: name.starts_with("nvme"), layer }
}

fn field<'a>(row: &'a Value, name: &str) -> Result<&'a str> {
    row[name].as_str().with_context(|| format!("LVM's report has no {name} in {row}"))
}

fn number(row: &Value, name: &str) -> Result<u64> {
    let text = field(row, name)?;
    text.parse().with_context(|| format!("{name} is {text:?} in LVM's report"))
}

fn tags(row: &Value, name: &str) -> Result<std::collections::BTreeSet<String>> {
    Ok(field(row, name)?.split(',').filter(|t| !t.is_empty()).map(str::to_owned).collect())
}

/// Hidden volumes are shown in brackets.
/// A hidden volume keeps the brackets LVM writes its name in: it is no volume of the node's.
fn lv_name(row: &Value) -> Result<String> {
    Ok(field(row, "lv_name")?.to_owned())
}

const REPORT: [(&str, &str); 5] = [
    ("vg", "vg_uuid,vg_tags,vg_extent_size"),
    ("pv", "pv_uuid,pv_name,pe_start,pv_pe_count,pv_missing"),
    ("lv", "lv_name,lv_uuid,lv_tags,lv_size"),
    ("pvseg", "pv_uuid,pvseg_start,pvseg_size,lv_name"),
    ("seg", "lv_name,segtype,seg_start_pe,seg_pe_ranges"),
];

fn parse_report(json: &str, look: impl Fn(&Path) -> Result<((u32, u32), Drive)>) -> Result<Report> {
    let json: Value = serde_json::from_str(json).context("parse LVM's report")?;
    ensure!(json["report"].as_array().is_some_and(|groups| groups.len() == 1), "LVM reports more than one group of the name");
    let section = |name: &str| -> Result<Vec<Value>> { Ok(json["report"][0][name].as_array().with_context(|| format!("LVM's report has no section {name}"))?.clone()) };
    let vg = section("vg")?;
    ensure!(vg.len() == 1, "LVM reports {} groups of the name", vg.len());
    let mut pvs = Vec::new();
    for row in section("pv")? {
        let path = PathBuf::from(field(&row, "pv_name")?);
        let mut missing = !field(&row, "pv_missing")?.is_empty();
        let (dev, Drive { identity: drive, nvme, layer }) = match look(&path) {
            Ok(found) => found,
            Err(_) => {
                missing = true;
                ((0, 0), Drive::default())
            }
        };
        pvs.push(Pv {
            uuid: plain(field(&row, "pv_uuid")?),
            path,
            dev,
            data_start: number(&row, "pe_start")? / 512,
            extents: number(&row, "pv_pe_count")?,
            missing,
            drive,
            nvme,
            layer,
        });
    }
    let mut places: BTreeMap<String, Places> = BTreeMap::new();
    for row in section("pvseg")? {
        let name = lv_name(&row)?;
        let pv = plain(field(&row, "pv_uuid")?);
        if name.is_empty() || pvs.iter().any(|p| p.uuid == pv && p.missing) {
            continue;
        }
        let held: &mut Extents = places.entry(name).or_default().entry(pv).or_default();
        *held = held.or(&Extents::new(number(&row, "pvseg_start")?, number(&row, "pvseg_size")?));
    }
    let mut segments: BTreeMap<String, Vec<(u64, Option<Segment>)>> = BTreeMap::new();
    for row in section("seg")? {
        let segment = (|| {
            let (path, range) = field(&row, "seg_pe_ranges").ok()?.rsplit_once(':')?;
            let (first, last) = range.split_once('-')?;
            let (first, last): (u64, u64) = (first.parse().ok()?, last.parse().ok()?);
            let pv = pvs.iter().find(|pv| pv.path == Path::new(path) && !pv.missing)?;
            (field(&row, "segtype").ok()? == "linear").then(|| Segment { pv: pv.uuid.clone(), first, len: last - first + 1 })
        })();
        segments.entry(lv_name(&row)?).or_default().push((number(&row, "seg_start_pe")?, segment));
    }
    let extent_bytes = number(&vg[0], "vg_extent_size")?;
    let mut lvs = Vec::new();
    for row in section("lv")? {
        let name = lv_name(&row)?;
        let mut parts = segments.remove(&name).unwrap_or_default();
        parts.sort_by_key(|(start, _)| *start);
        lvs.push(Lv {
            uuid: plain(field(&row, "lv_uuid")?),
            tags: tags(&row, "lv_tags")?,
            extents: number(&row, "lv_size")? / extent_bytes.max(1),
            segments: parts.into_iter().map(|(_, segment)| segment).collect(),
            places: places.remove(&name).unwrap_or_default(),
            name,
        });
    }
    // What holds extents and is listed as no volume holds them all the same.
    for (name, places) in places {
        lvs.push(Lv { uuid: String::new(), tags: Default::default(), extents: 0, segments: None, places, name: format!("unlisted {name}") });
    }
    Ok(Report { uuid: plain(field(&vg[0], "vg_uuid")?), tags: tags(&vg[0], "vg_tags")?, extent_bytes, pvs, lvs })
}

/// `name|uuid|major|minor|open|suspended|tables` per device, and `dmsetup table`.
fn parse_devices(info: &str, tables: &str, group: &str) -> Result<Vec<Device>> {
    let mut by_name: BTreeMap<&str, Vec<Option<TableLine>>> = BTreeMap::new();
    for line in tables.lines() {
        let Some((name, target)) = line.split_once(": ") else { continue };
        let words: Vec<&str> = target.split_whitespace().collect();
        let number = |at: usize| words.get(at).and_then(|w| w.parse::<u64>().ok());
        let parsed = (|| {
            let (major, minor) = words.get(3)?.split_once(':')?;
            let dev = (major.parse().ok()?, minor.parse().ok()?);
            (words[2] == "linear" && words.len() == 5).then_some(())?;
            Some(TableLine { start: number(0)?, len: number(1)?, dev, offset: number(4)? })
        })();
        by_name.entry(name).or_default().push(parsed);
    }
    let mut devices = Vec::new();
    for line in info.lines() {
        let fields: Vec<&str> = line.trim().split('|').collect();
        let [name, uuid, major, minor, open, suspended, loaded] = fields[..] else {
            if line.trim().is_empty() || line.starts_with("No devices found") {
                continue;
            }
            bail!("dmsetup says {line:?}");
        };
        let Some(lv_uuid) = uuid.strip_prefix("LVM-").and_then(|uuid| uuid.strip_prefix(group)) else { continue };
        let table = match by_name.get(name) {
            None => Table::None,
            Some(lines) => lines.iter().cloned().collect::<Option<Vec<_>>>().map_or(Table::Other, |lines| Table::Linear(TableLine::merged(lines))),
        };
        devices.push(Device {
            name: name.to_owned(),
            lv_uuid: (lv_uuid.len() == 32).then(|| lv_uuid.to_owned()),
            dev: (major.parse()?, minor.parse()?),
            open: open.parse()?,
            suspended: suspended.eq_ignore_ascii_case("suspended"),
            inactive: matches!(loaded, "Inactive" | "Both"),
            table,
        });
    }
    Ok(devices)
}

/// The devices in `dmsetup info` (as for `parse_devices`) that are not of the group and whose
/// table maps any of `devs`.
fn parse_others(info: &str, tables: &str, group: &str, devs: &[(u32, u32)]) -> Vec<String> {
    let maps_one = |name: &str| {
        tables.lines().filter_map(|line| line.split_once(": ")).filter(|(n, _)| *n == name).any(|(_, target)| {
            target.split_whitespace().any(|word| word.split_once(':').is_some_and(|(major, minor)| {
                devs.iter().any(|dev| major.parse() == Ok(dev.0) && minor.parse() == Ok(dev.1))
            }))
        })
    };
    info.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.trim().split('|').collect();
            let (name, uuid) = (*fields.first()?, *fields.get(1)?);
            let ours = uuid.strip_prefix("LVM-").is_some_and(|uuid| uuid.starts_with(group));
            (!ours && maps_one(name)).then(|| name.to_owned())
        })
        .collect()
}

impl Group for LvmGroup {
    fn report(&self) -> Result<Report> {
        let mut args = vec!["fullreport", "--config", CONFIG, "--reportformat", "json", "--units", "b", "--nosuffix", "-a"];
        for (section, fields) in REPORT {
            args.extend(["--configreport", section, "-o", fields]);
        }
        args.push(&self.name);
        let json = cmd::run("lvm", &args)?;
        parse_report(&json, |path| {
            let meta = std::fs::metadata(path)?;
            ensure!(meta.file_type().is_block_device(), "{} is no block device", path.display());
            let dev = numbers(meta.rdev());
            Ok((dev, drive_of(&sysfs(dev)?)))
        })
    }

    fn settle(&self) {
        let _ = cmd::run("udevadm", &["settle", "--timeout=10"]);
    }

    fn devices(&self) -> Result<Vec<Device>> {
        let info = cmd::run("dmsetup", &["info", "-c", "--noheadings", "--separator", "|", "-o", "name,uuid,major,minor,open,suspended,tables_loaded"])?;
        let tables = cmd::run("dmsetup", &["table"])?;
        parse_devices(&info, &tables, &self.uuid)
    }

    fn device_name(&self, lv: &str) -> String {
        format!("{}-{}", escaped(&self.name), escaped(lv))
    }

    fn path(&self, lv: &str) -> PathBuf {
        format!("/dev/{}/{lv}", self.name).into()
    }

    fn create(&self, lv: &str, extents: u64, tags: &[String], from: &Places) -> Result<()> {
        let (extents, ranges) = (extents.to_string(), self.ranges(from)?);
        let mut args = vec!["-y", "-Wn", "-Zn", "--type", "linear", "-l", &extents, "-n", lv];
        tags.iter().for_each(|tag| args.extend(["--addtag", tag]));
        args.push(&self.name);
        args.extend(strings(&ranges));
        lvm("lvcreate", &args).map(drop)
    }

    fn extend(&self, lv: &str, extents: u64, from: &Places) -> Result<()> {
        let (extents, full, ranges) = (extents.to_string(), self.full(lv), self.ranges(from)?);
        let mut args = vec!["-y", "-l", &extents, &full];
        args.extend(strings(&ranges));
        lvm("lvextend", &args).map(drop)
    }

    fn rename(&self, lv: &str, to: &str) -> Result<()> {
        lvm("lvrename", &[&self.name, lv, to]).map(drop)
    }

    fn tag(&self, lv: &str, add: &[String], del: &[String]) -> Result<()> {
        let full = self.full(lv);
        let mut args = Vec::new();
        add.iter().for_each(|tag| args.extend(["--addtag", tag]));
        del.iter().for_each(|tag| args.extend(["--deltag", tag]));
        args.push(&full);
        lvm("lvchange", &args).map(drop)
    }

    fn tag_group(&self, add: &[String], del: &[String]) -> Result<()> {
        let mut args = Vec::new();
        add.iter().for_each(|tag| args.extend(["--addtag", tag]));
        del.iter().for_each(|tag| args.extend(["--deltag", tag]));
        args.push(&self.name);
        lvm("vgchange", &args).map(drop)
    }

    fn remove(&self, lv: &str) -> Result<()> {
        lvm("lvremove", &["-f", &self.full(lv)]).map(drop)
    }

    fn activate_all(&self) -> Result<()> {
        lvm("vgchange", &["-ay", &self.name]).map(drop)
    }

    fn refresh(&self, lv: &str) -> Result<()> {
        // Made again as LVM has it. The kernel refuses to take away a device something has
        // open: a refresh would reload it under its holder.
        let full = self.full(lv);
        lvm("lvchange", &["-an", &full])?;
        lvm("lvchange", &["-ay", &full]).map(drop)
    }

    fn flush(&self) -> Result<()> {
        for pv in self.report()?.pvs.iter().filter(|pv| !pv.missing) {
            let device = File::open(&pv.path).with_context(|| format!("open {}", pv.path.display()))?;
            device.sync_all().with_context(|| format!("flush {}", pv.path.display()))?;
        }
        Ok(())
    }

    fn clear(&self, device: &Device) -> Result<()> {
        cmd::run("dmsetup", &["clear", &device.name]).map(drop)
    }

    fn resume(&self, device: &Device) -> Result<()> {
        cmd::run("dmsetup", &["resume", &device.name]).map(drop)
    }

    fn remove_device(&self, device: &Device) -> Result<()> {
        cmd::run("dmsetup", &["remove", &device.name]).map(drop)
    }

    fn open(&self, device: &Device) -> Result<Box<dyn Raw>> {
        let path = format!("/dev/dm-{}", device.dev.1);
        let file = File::options().read(true).write(true).custom_flags(O_DIRECT).open(&path).with_context(|| format!("open {path}"))?;
        let meta = file.metadata()?;
        let dev = numbers(meta.rdev());
        ensure!(meta.file_type().is_block_device() && dev == device.dev, "{path} is not the device of {}", device.name);
        let bytes = std::io::Seek::seek(&mut &file, std::io::SeekFrom::End(0))?;
        Ok(Box::new(Opened { file, bytes, dev }))
    }

    fn written(&self, device: &Device) -> Result<u64> {
        written(device.dev)
    }

    fn others_over(&self, devs: &[(u32, u32)]) -> Result<Vec<String>> {
        let info = cmd::run("dmsetup", &["info", "-c", "--noheadings", "--separator", "|", "-o", "name,uuid,major,minor,open,suspended,tables_loaded"])?;
        let tables = cmd::run("dmsetup", &["table"])?;
        Ok(parse_others(&info, &tables, &self.uuid, devs))
    }

    fn set_discard_limit(&self, device: &Device, bytes: u64) -> Result<u64> {
        let limit = sysfs(device.dev)?.join("queue/discard_max_bytes");
        let read = || -> Result<u64> { Ok(std::fs::read_to_string(&limit).with_context(|| format!("read {}", limit.display()))?.trim().parse()?) };
        // A device that cannot discard refuses to be told so.
        if read()? != bytes {
            let _ = std::fs::write(&limit, bytes.to_string());
        }
        read()
    }
}

/// Sectors written to a device and discarded, by the kernel's count. Refused where the kernel
/// does not count I/O for it.
fn written(dev: (u32, u32)) -> Result<u64> {
    let dir = sysfs(dev)?;
    ensure!(read_trimmed(dir.join("queue/iostats")).as_deref() == Some("1"), "the kernel does not count the I/O of {}:{}", dev.0, dev.1);
    let stat = std::fs::read_to_string(dir.join("stat"))?;
    let fields: Vec<u64> = stat.split_whitespace().map(str::parse).collect::<std::result::Result<_, _>>()?;
    ensure!(fields.len() >= 15, "the kernel does not count discards");
    Ok(fields[6] + fields[13])
}

struct Opened {
    file: File,
    bytes: u64,
    dev: (u32, u32),
}

impl Raw for Opened {
    fn bytes(&self) -> u64 {
        self.bytes
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.file.read_exact_at(buf, offset).with_context(|| format!("read at {offset}"))
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        self.file.write_all_at(buf, offset).with_context(|| format!("write at {offset}"))
    }

    fn discard(&self, offset: u64, len: u64) -> Result<bool> {
        let range = [offset, len];
        // SAFETY: the kernel reads the two numbers of `range`.
        let done = unsafe { libc::ioctl(self.file.as_raw_fd(), BLKDISCARD.into(), range.as_ptr()) };
        let error = std::io::Error::last_os_error();
        match error.raw_os_error() {
            _ if done == 0 => Ok(true),
            Some(libc::EOPNOTSUPP | libc::EINVAL) => Ok(false),
            _ => Err(error).with_context(|| format!("discard {len} bytes at {offset}")),
        }
    }

    fn flush(&self) -> Result<()> {
        Ok(self.file.sync_all()?)
    }

    fn writes(&self) -> Result<u64> {
        written(self.dev)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As LVM 2.03.16 and dmsetup print it: a disk in three parts on two drives, one with a `-`
    /// in its name, and somebody's thin pool.
    const JSON: &str = r#"{"report":[{
"vg":[{"vg_uuid":"36c3gJ-2Zch-97p5-3bTO-8Ho0-Aebu-RvMbgC","vg_tags":"ortam.binding=x,ortam.take","vg_extent_size":"4194304"}],
"pv":[{"pv_uuid":"sncwVq-s8Gg","pv_name":"/dev/nvme0n1","pe_start":"1048576","pv_pe_count":"1535","pv_missing":""},
{"pv_uuid":"lC2097-nRNw","pv_name":"/dev/nvme1n1","pe_start":"1048576","pv_pe_count":"1023","pv_missing":""}],
"lv":[{"lv_name":"[lvol0_pmspare]","lv_uuid":"hYfyU1-1wCS","lv_tags":"","lv_size":"4194304"},
{"lv_name":"base_a-b","lv_uuid":"0EkJzI-cCRi","lv_tags":"ortam.incomplete,ortam.sha256=ab","lv_size":"41943040"},
{"lv_name":"sbx_2","lv_uuid":"pdupDG-5nyq","lv_tags":"","lv_size":"6710886400"},
{"lv_name":"tp","lv_uuid":"9ax3c9-y1AC","lv_tags":"","lv_size":"104857600"},
{"lv_name":"[tp_tdata]","lv_uuid":"8WXQVi-bx38","lv_tags":"","lv_size":"104857600"}],
"pvseg":[{"pv_uuid":"lC2097-nRNw","pvseg_start":"0","pvseg_size":"75","lv_name":"sbx_2"},
{"pv_uuid":"lC2097-nRNw","pvseg_start":"75","pvseg_size":"1","lv_name":"[lvol0_pmspare]"},
{"pv_uuid":"lC2097-nRNw","pvseg_start":"76","pvseg_size":"25","lv_name":"[tp_tdata]"},
{"pv_uuid":"lC2097-nRNw","pvseg_start":"102","pvseg_size":"921","lv_name":""},
{"pv_uuid":"sncwVq-s8Gg","pvseg_start":"0","pvseg_size":"5","lv_name":"sbx_2"},
{"pv_uuid":"sncwVq-s8Gg","pvseg_start":"5","pvseg_size":"10","lv_name":"base_a-b"},
{"pv_uuid":"sncwVq-s8Gg","pvseg_start":"15","pvseg_size":"1520","lv_name":"sbx_2"}],
"seg":[{"lv_name":"base_a-b","segtype":"linear","seg_start_pe":"0","seg_pe_ranges":"/dev/nvme0n1:5-14"},
{"lv_name":"tp","segtype":"thin-pool","seg_start_pe":"0","seg_pe_ranges":"tp_tdata:0-24"},
{"lv_name":"sbx_2","segtype":"linear","seg_start_pe":"1520","seg_pe_ranges":"/dev/nvme0n1:0-4"},
{"lv_name":"sbx_2","segtype":"linear","seg_start_pe":"0","seg_pe_ranges":"/dev/nvme0n1:15-1534"},
{"lv_name":"sbx_2","segtype":"linear","seg_start_pe":"1525","seg_pe_ranges":"/dev/nvme1n1:0-74"}]}]}"#;
    const TABLES: &str = "ortam_vg-sbx_2: 0 12451840 linear 259:2 124928
ortam_vg-sbx_2: 12451840 40960 linear 259:2 2048
ortam_vg-sbx_2: 12492800 614400 linear 259:1 2048
ortam_vg-base_a--b: 0 81920 linear 259:2 43008
ortam_vg-tp-tpool: 0 204800 thin-pool 252:2 252:3 128 0 0
other: 0 8 linear 259:2 0
";

    fn drives(path: &Path) -> Result<((u32, u32), Drive)> {
        let drive = Drive { identity: format!("serial of {}", path.display()), nvme: true, layer: None };
        Ok(((259, if path.ends_with("nvme0n1") { 2 } else { 1 }), drive))
    }

    #[test]
    fn lvms_report_and_the_kernels_tables_are_read_alike() {
        let report = parse_report(JSON, drives).unwrap();
        assert_eq!((report.uuid.as_str(), report.extent_bytes), ("36c3gJ2Zch97p53bTO8Ho0AebuRvMbgC", EXTENT));
        assert_eq!(report.tags, ["ortam.binding=x".to_owned(), "ortam.take".to_owned()].into());
        let names: Vec<_> = report.lvs.iter().map(|lv| lv.name.as_str()).collect();
        assert_eq!(names, ["[lvol0_pmspare]", "base_a-b", "sbx_2", "tp", "[tp_tdata]"]);
        assert!(names.iter().all(|name| !name.starts_with('[') || matches!(crate::volumes::Kind::of(name), crate::volumes::Kind::Foreign(_))), "a hidden volume is nobody's of ours");
        assert_eq!(report.lvs[1].tags, ["ortam.incomplete".to_owned(), "ortam.sha256=ab".to_owned()].into());
        assert_eq!(report.lvs[4].places, Places::from([("lC2097nRNw".into(), Extents::new(76, 25))]));
        assert!(report.table_of(&report.lvs[3]).is_err(), "a thin pool is not linear");

        let vg = &report.uuid;
        let uuid = |of: &str| format!("LVM-{vg}{of:x<32}");
        let info = format!(
            "ortam_vg-sbx_2|{}|252|1|3|Active|Live\nortam_vg-base_a--b|{}|252|0|0|Suspended|Both\nortam_vg-tp-tpool|{}-tpool|252|4|2|Active|Live\nortam_vg-new|{}|252|9|0|Active|None\nother|LVM-other|252|7|0|Active|Live\n",
            uuid("a"),
            uuid("b"),
            uuid("c"),
            uuid("d"),
        );
        let devices = parse_devices(&info, TABLES, vg).unwrap();
        assert_eq!(devices.len(), 4);
        for (device, lv) in devices.iter().zip([&report.lvs[2], &report.lvs[1]]) {
            assert_eq!(device.table, Table::Linear(report.table_of(lv).unwrap()));
        }
        let shape = |d: &Device| (d.lv_uuid.is_some(), d.dev, d.open, d.suspended, d.inactive);
        assert_eq!(devices.iter().map(shape).collect::<Vec<_>>(), [
            (true, (252, 1), 3, false, false),
            (true, (252, 0), 0, true, true),
            (false, (252, 4), 2, false, false),
            (true, (252, 9), 0, false, false),
        ]);
        assert_eq!((&devices[2].table, &devices[3].table), (&Table::Other, &Table::None));
        assert!(parse_devices("No devices found\n", "", vg).unwrap().is_empty());
        assert!(parse_devices("a|b\n", "", vg).is_err());
        // A device of no volume of the group that maps one of its drives is somebody's.
        assert_eq!(parse_others(&info, TABLES, vg, &[(259, 2)]), ["other"]);
        assert!(parse_others(&info, TABLES, vg, &[(259, 1)]).is_empty());
    }

    #[test]
    fn what_is_missing_from_the_report_is_not_taken_for_free() {
        // A drive that is gone by LVM's word, or that the kernel does not have.
        let there = r#""pv_name":"/dev/nvme0n1","pe_start":"1048576","pv_pe_count":"1535","pv_missing":"""#;
        let missing = r#""pv_name":"[unknown]","pe_start":"1048576","pv_pe_count":"1535","pv_missing":"missing""#;
        let gone = JSON.replacen(there, missing, 1).replace("/dev/nvme0n1:", "[unknown]:");
        for json in [gone.as_str(), JSON] {
            let report = parse_report(json, |path| if path.ends_with("nvme1n1") { drives(path) } else { bail!("no such device") }).unwrap();
            assert!(report.pvs[0].missing && !report.pvs[1].missing);
            let disk = report.lv("sbx_2").unwrap();
            assert_eq!((disk.extents, &disk.segments), (1600, &None));
            assert_eq!(disk.places, Places::from([("lC2097nRNw".into(), Extents::new(0, 75))]));
        }
        // Extents of a volume that is not among the volumes.
        let unlisted = JSON.replacen(",\n{\"lv_name\":\"[tp_tdata]\",\"lv_uuid\":\"8WXQVi-bx38\",\"lv_tags\":\"\",\"lv_size\":\"104857600\"}", "", 1);
        let report = parse_report(&unlisted, drives).unwrap();
        assert_eq!(report.lv("unlisted [tp_tdata]").unwrap().places.values().map(Extents::count).sum::<u64>(), 25);
        for cut in ["\"seg\"", "\"pvseg\"", "\"lv\":", "\"pv\":", "\"vg\""] {
            assert!(parse_report(&JSON.replacen(cut, &cut.replacen('"', "\"x", 1), 1), drives).is_err(), "{cut}");
        }
    }

    #[test]
    fn a_drive_is_told_by_what_the_kernel_says_of_it() {
        let sys = tempfile::tempdir().unwrap();
        let seen = |at: &Path| {
            let drive = drive_of(at);
            (drive.identity, drive.nvme, drive.layer)
        };
        let disk = sys.path().join("nvme0n1");
        let partition = disk.join("nvme0n1p3");
        std::fs::create_dir_all(&partition).unwrap();
        std::fs::create_dir_all(disk.join("device")).unwrap();
        std::fs::create_dir_all(disk.join("slaves")).unwrap();
        std::fs::write(disk.join("wwid"), "eui.0123\n").unwrap();
        std::fs::write(partition.join("partition"), "3\n").unwrap();
        assert_eq!(seen(&disk), ("eui.0123".into(), true, None));
        assert_eq!(seen(&partition), ("eui.0123 partition 3".into(), true, None));
        // Stacked: md and device-mapper list the devices below them; a loop device has no
        // controller. Each is known by its name too.
        let array = sys.path().join("md2");
        std::fs::create_dir_all(array.join("slaves/nvme0n1p3")).unwrap();
        std::fs::create_dir_all(array.join("md")).unwrap();
        std::fs::write(array.join("md/uuid"), "aa:bb\n").unwrap();
        assert_eq!(seen(&array), (String::new(), false, Some("md".into())));
        let loop_device = sys.path().join("loop3");
        std::fs::create_dir_all(loop_device.join("loop")).unwrap();
        std::fs::write(loop_device.join("loop/backing_file"), "/srv/g.img\n").unwrap();
        assert_eq!(seen(&loop_device), ("/srv/g.img inode 0".into(), false, Some("loop".into())));
        let other = sys.path().join("xyz0");
        std::fs::create_dir_all(other.join("slaves/sda")).unwrap();
        std::fs::create_dir_all(other.join("device")).unwrap();
        assert_eq!(seen(&other).2, Some("xyz0, a device on others".into()));
        std::fs::remove_dir_all(other.join("slaves/sda")).unwrap();
        std::fs::remove_dir_all(other.join("device")).unwrap();
        assert_eq!(seen(&other).2, Some("xyz0, a device of no controller".into()));
    }

    #[test]
    fn only_a_plain_name_is_a_group() {
        for name in ["", "a-b", "Ortam", "a b", "a/b", "../x"] {
            assert!(LvmGroup::find(name).is_err(), "{name:?}");
        }
        let group = LvmGroup { name: "ortam_vg".into(), uuid: String::new() };
        assert_eq!(group.device_name("base_ubuntu-24.04-ab"), "ortam_vg-base_ubuntu--24.04--ab");
        assert_eq!(group.path("sbx_1"), Path::new("/dev/ortam_vg/sbx_1"));
    }
}
