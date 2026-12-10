//! What confines a Sandbox's Cloud Hypervisor process on the host (ADR 0020).
//!
//! Every VM runs in a systemd unit of its own, as a user of its own, with no capability, in
//! a mount namespace that holds nothing but what it boots from, and in an empty network
//! namespace. The unit also caps its memory and CPU. This module says who that user is,
//! which devices it may open, and renders the unit's properties.

use anyhow::{Context, Result, bail};
use std::collections::BTreeSet;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use crate::cmd::run as run_cmd;
use crate::kernel::BootFiles;

/// The user of the VM in network slot 0. Slot `n` runs as `VM_UID_BASE + n`: one user per
/// slot of the host, so no two VMs that run at the same time share one.
/// `deploy/host-prepare.sh` creates the users: systemd starts nothing as a user the host does
/// not know.
pub const VM_UID_BASE: u32 = 70_000;
/// The group of every VM process: the one that may open `/dev/kvm`.
const VM_GROUP: &str = "kvm";
/// The slice all VM units are in, so that their CPU weights count among VMs, and all VMs
/// together weigh as much as the host's own services together (`deploy/systemd/`).
const VM_SLICE: &str = "ortam-vm.slice";
const DEV_DIR: &str = "/dev";
/// What each VM user may have on the filesystem of the run directories: files, and KiB.
const RUN_DIR_FILES: u64 = 16;
const RUN_DIR_KIB: u64 = 64;

/// The filesystem that holds every VM's run directory: a tmpfs of the node's own, small, on
/// which each user may have `RUN_DIR_FILES` files and `RUN_DIR_KIB` KiB, sized for all of the
/// node's `slots` users and a MiB and 1024 files for the node itself. A VM's user can write to
/// its run directory; this is all it can fill, and it fills nothing of another VM's or of the
/// node's.
fn run_dirs_kib_and_files(slots: u32) -> (u64, u64) {
    let slots = u64::from(slots);
    (slots * RUN_DIR_KIB + 1024, slots * RUN_DIR_FILES + 1024)
}

fn run_dirs_mount(slots: u32) -> String {
    let (kib, files) = run_dirs_kib_and_files(slots);
    format!("size={kib}k,nr_inodes={files},mode=0700,usrquota,usrquota_block_hardlimit={RUN_DIR_KIB}k,usrquota_inode_hardlimit={RUN_DIR_FILES}")
}

/// What a run-directory filesystem has: its size and what is used of it, in KiB and files.
#[derive(Debug, Clone, Copy)]
struct RunDirsSize {
    kib: u64,
    files: u64,
    used_kib: u64,
    used_files: u64,
}

/// The remount options that make a run-directory filesystem big enough for `slots` users on top
/// of what it already holds, or `None` when it is. It never shrinks: run directories of stopped
/// VMs stay until their slot's next VM (or their users' slots are another node's now), and a
/// tmpfs cannot be made smaller than what it holds.
fn run_dirs_growth(slots: u32, now: RunDirsSize) -> Option<String> {
    let (want_kib, want_files) = run_dirs_kib_and_files(slots);
    let (kib, files) = (want_kib + now.used_kib, want_files + now.used_files);
    (now.kib < kib || now.files < files).then(|| format!("remount,size={}k,nr_inodes={}", now.kib.max(kib), now.files.max(files)))
}

/// The size of the filesystem at `dir` and what is used of it.
fn filesystem_size(dir: &Path) -> Result<RunDirsSize> {
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes())?;
    let mut fs = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `path` is a NUL-terminated string and `fs` is written by the call before it is read.
    if unsafe { libc::statvfs(path.as_ptr(), fs.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("statvfs {}", dir.display()));
    }
    // SAFETY: statvfs returned 0, so it filled `fs`.
    let fs = unsafe { fs.assume_init() };
    let kib = |blocks: u64| blocks * u64::from(fs.f_frsize) / 1024;
    Ok(RunDirsSize {
        kib: kib(u64::from(fs.f_blocks)),
        files: u64::from(fs.f_files),
        used_kib: kib(u64::from(fs.f_blocks) - u64::from(fs.f_bfree)),
        used_files: u64::from(fs.f_files) - u64::from(fs.f_ffree),
    })
}
const KSM_RUN: &str = "/sys/kernel/mm/ksm/run";

/// Threads of one VM's unit. A VM under disk load has about 80, most of them the kernel's
/// I/O workers for Cloud Hypervisor (measured, ADR 0020).
const TASKS_MAX: u32 = 1024;

pub fn vm_uid(slot_idx: u32) -> u32 {
    VM_UID_BASE + slot_idx
}

/// One VM's unit.
pub struct VmUnit<'a> {
    pub uid: u32,
    pub vcpus: u32,
    pub ram_mib: u64,
    /// The VM's own directory: Cloud Hypervisor creates its two sockets there.
    pub run_dir: &'a Path,
    pub ch_bin: &'a Path,
    pub boot: &'a BootFiles,
    /// The VM's disk, a block device.
    pub disk: &'a str,
}

impl VmUnit<'_> {
    /// The unit's properties, as `systemd-run --property` takes them.
    ///
    /// Who the process is: the slot's user, with no capability and no way to gain one.
    /// What it sees: an empty read-only root with Cloud Hypervisor, the kernel, the modules
    /// image and the guest image, its run directory, `/dev/kvm` and its own disk; no network,
    /// not even the host's abstract Unix sockets.
    /// What it may use: the guest's RAM and an allowance, no swap; as much CPU as it has vCPUs,
    /// and under contention a share in proportion to them.
    pub fn properties(&self) -> Vec<String> {
        let path = |p: &Path| p.to_string_lossy().into_owned();
        let read_only = [self.ch_bin, &self.boot.kernel, &self.boot.modules_img, &self.boot.guest_img].map(path).join(" ");
        vec![
            format!("User={}", self.uid),
            format!("Group={VM_GROUP}"),
            "NoNewPrivileges=yes".into(),
            "CapabilityBoundingSet=".into(),
            "AmbientCapabilities=".into(),
            "UMask=0077".into(),
            // An empty root, and an empty `/run` in place of the writable one systemd would
            // otherwise put there for its own use.
            "TemporaryFileSystem=/:ro /run:ro".into(),
            format!("BindReadOnlyPaths={read_only}"),
            format!("BindPaths={} /dev/kvm {}", path(self.run_dir), self.disk),
            "PrivateDevices=yes".into(),
            // The two places in a private `/dev` that any user may write to.
            "InaccessiblePaths=/dev/shm /dev/mqueue".into(),
            "DevicePolicy=closed".into(),
            "DeviceAllow=/dev/kvm rw".into(),
            format!("DeviceAllow={} rw", self.disk),
            "PrivateNetwork=yes".into(),
            "PrivateIPC=yes".into(),
            "RestrictAddressFamilies=AF_UNIX".into(),
            "RestrictNamespaces=yes".into(),
            "ProtectProc=invisible".into(),
            "ProcSubset=pid".into(),
            "ProtectKernelTunables=yes".into(),
            "ProtectKernelModules=yes".into(),
            "ProtectKernelLogs=yes".into(),
            "ProtectControlGroups=yes".into(),
            "ProtectClock=yes".into(),
            "ProtectHostname=yes".into(),
            "LockPersonality=yes".into(),
            "MemoryDenyWriteExecute=yes".into(),
            "RestrictRealtime=yes".into(),
            "RestrictSUIDSGID=yes".into(),
            "KeyringMode=private".into(),
            "SystemCallArchitectures=native".into(),
            // `@sandbox`: Cloud Hypervisor installs its own, narrower filters with `seccomp`.
            "SystemCallFilter=@system-service @sandbox".into(),
            "SystemCallFilter=~@privileged @resources".into(),
            // The host's cache of the read-only modules image also counts against the limit;
            // the kernel gives that up before it kills anything.
            format!("MemoryMax={}M", ortam_proto::sizing::vm_memory_max_mib(self.ram_mib)),
            "MemorySwapMax=0".into(),
            "OOMPolicy=kill".into(),
            format!("CPUQuota={}%", self.vcpus * 100),
            format!("CPUWeight={}", self.vcpus * 100),
            format!("TasksMax={TASKS_MAX}"),
            // A crashed VM process leaves no copy of the guest's memory on the host.
            "LimitCORE=0".into(),
            "KillMode=mixed".into(),
        ]
    }

    /// Starts Cloud Hypervisor in its unit `name`, with nothing but its API socket: the VM
    /// and its network device come over that socket (`vm::ch_create_and_boot`). Right before,
    /// the VM's run directory and disk become its user's.
    pub fn start(&self, name: &str, api_socket: &str) -> Result<()> {
        fresh_run_dir(self.run_dir, self.uid)?;
        hand_over_disk(Path::new(DEV_DIR), Path::new(self.disk), self.uid, chown)?;
        let properties: Vec<String> = self.properties().iter().map(|p| format!("--property={p}")).collect();
        let ch_bin = self.ch_bin.to_string_lossy();
        run_cmd(
            "systemd-run",
            // `exec`: a unit systemd could not set up (a missing user, a path it cannot bind)
            // fails here, with systemd's reason, and not later as a missing socket.
            &["--collect", "--service-type=exec", "--unit", name, "--slice", VM_SLICE]
                .into_iter()
                .chain(properties.iter().map(String::as_str))
                .chain(["--", &ch_bin, "--api-socket", api_socket, "--seccomp", "true"])
                .collect::<Vec<_>>(),
        )?;
        Ok(())
    }
}

fn is_mount_point(dir: &Path) -> Result<bool> {
    let parent = dir.parent().with_context(|| format!("{} has no parent", dir.display()))?;
    Ok(std::fs::metadata(dir)?.dev() != std::fs::metadata(parent)?.dev())
}

/// Puts `runs`, the directory of all run directories, on its bounded filesystem
/// (`run_dirs_mount`), or, when it is there already (after a node restart the VMs that run
/// have their sockets on it), grows it to hold `slots` users. The mount is made in the host's
/// mount namespace, where systemd binds each run directory into its VM's unit; the node may run
/// in a namespace of its own.
pub fn bound_run_dirs(runs: &Path, slots: u32) -> Result<()> {
    let dir = runs.to_string_lossy();
    if is_mount_point(runs)? {
        // Mounted by an earlier node process, perhaps for fewer slots.
        if let Some(remount) = run_dirs_growth(slots, filesystem_size(runs)?) {
            run_cmd("nsenter", &["--mount=/proc/1/ns/mnt", "mount", "-o", &remount, &dir])
                .with_context(|| format!("grow the filesystem of the VMs' run directories at {dir}"))?;
        }
        return Ok(());
    }
    run_cmd("nsenter", &["--mount=/proc/1/ns/mnt", "mount", "-t", "tmpfs", "-o", &run_dirs_mount(slots), "ortam-runs", &dir])
        .context("mount the filesystem for the VMs' run directories (it needs a kernel with tmpfs quotas, 6.6 or later)")?;
    if !is_mount_point(runs)? {
        bail!("the filesystem mounted at {dir} in the host's mount namespace does not show in the node's own");
    }
    Ok(())
}

fn chown(path: &Path, uid: u32) -> std::io::Result<()> {
    std::os::unix::fs::chown(path, Some(uid), None)
}

/// Gives `device` back to root. One that was removed meanwhile needs no taking back.
fn take_back(device: &Path, from: u32, chown: impl Fn(&Path, u32) -> std::io::Result<()>) -> Result<()> {
    match chown(device, 0) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e).with_context(|| format!("take {} back from uid {from}", device.display())),
        _ => Ok(()),
    }
}

/// A new, empty directory at `dir` that only `uid` can enter. What an earlier VM of the
/// Sandbox left there goes, and so does every run directory next to it that `uid` owns: an
/// earlier VM of the slot left it, and it counts against what the user may have.
fn fresh_run_dir(dir: &Path, uid: u32) -> Result<()> {
    let runs = dir.parent().with_context(|| format!("{} has no parent", dir.display()))?;
    // Other VMs start at the same time and remove directories of their own users: one that
    // is gone by the time it is looked at or removed is no concern of this start.
    let gone = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
    for entry in std::fs::read_dir(runs).with_context(|| format!("list {}", runs.display()))? {
        let entry = entry?;
        let stale = match entry.metadata() {
            Ok(meta) => entry.path() == dir || meta.uid() == uid,
            Err(e) if gone(&e) => false,
            Err(e) => return Err(e).with_context(|| format!("look at {}", entry.path().display())),
        };
        if stale {
            match std::fs::remove_dir_all(entry.path()) {
                Err(e) if !gone(&e) => return Err(e).with_context(|| format!("remove {}", entry.path().display())),
                _ => {}
            }
        }
    }
    std::fs::create_dir(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    chown(dir, uid).with_context(|| format!("give {} to uid {uid}", dir.display()))
}

/// The device-mapper devices in `dev_dir` that `uid` owns. A logical volume is one of them,
/// under whatever name: its owner stays through a rename, a resize and a snapshot, until the
/// volume is deactivated.
fn owned_devices(dev_dir: &Path, uid: u32) -> Result<Vec<PathBuf>> {
    let mut owned = Vec::new();
    for entry in std::fs::read_dir(dev_dir).with_context(|| format!("list {}", dev_dir.display()))? {
        let entry = entry?;
        if !entry.file_name().to_string_lossy().starts_with("dm-") {
            continue;
        }
        match entry.metadata() {
            Ok(meta) if meta.uid() == uid => owned.push(entry.path()),
            Ok(_) => {}
            // Another Sandbox's volume was removed while this one looked: nobody owns it.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("look at {}", entry.path().display())),
        }
    }
    Ok(owned)
}

/// Makes `uid` the owner of `disk` and of no other device: whatever an earlier VM in the slot
/// still owned goes back to root first. `disk` is a name of the device (`/dev/<vg>/<lv>`).
fn hand_over_disk(dev_dir: &Path, disk: &Path, uid: u32, chown: impl Fn(&Path, u32) -> std::io::Result<()>) -> Result<()> {
    let device = std::fs::canonicalize(disk).with_context(|| format!("find the device of {}", disk.display()))?;
    let dev_dir = std::fs::canonicalize(dev_dir)?;
    for other in owned_devices(&dev_dir, uid)?.into_iter().filter(|owned| *owned != device) {
        take_back(&other, uid, &chown)?;
    }
    chown(&device, uid).with_context(|| format!("give {} to uid {uid}", device.display()))
}

/// Takes back every device `uid` owns: its VM is gone.
pub fn take_back_disks(uid: u32) -> Result<()> {
    for device in owned_devices(Path::new(DEV_DIR), uid)? {
        take_back(&device, uid, chown)?;
    }
    Ok(())
}

/// Refuses a path that systemd would not read as one path. The node names these paths in the
/// properties of each VM's unit (`BindPaths=` and its like), where a space separates two
/// paths, a colon separates a path from the place it appears at, and `%` starts a specifier.
pub fn require_plain_path(what: &str, path: &Path) -> Result<()> {
    let text = path.to_string_lossy();
    let odd = |c: char| c.is_whitespace() || c.is_control() || matches!(c, ':' | '%' | '$' | '\\' | '"' | '\'');
    if !path.is_absolute() || text.chars().any(odd) {
        bail!(
            "{what} {text:?} must be an absolute path without spaces, colons, quotes, backslashes, % or $: it is named in the settings of each Sandbox VM's systemd unit"
        );
    }
    Ok(())
}

fn user_exists(uid: u32) -> std::io::Result<bool> {
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut text = vec![0; 16 * 1024];
    let mut found = std::ptr::null_mut();
    // SAFETY: every pointer is to a live buffer of the size passed.
    let rc = unsafe { libc::getpwuid_r(uid, &mut entry, text.as_mut_ptr(), text.len(), &mut found) };
    match rc {
        0 => Ok(!found.is_null()),
        errno => Err(std::io::Error::from_raw_os_error(errno)),
    }
}

/// Refuses to go on when a slot of this node has no user on the host: its VM would not start.
pub fn require_vm_users(slots: std::ops::Range<u32>) -> Result<()> {
    let missing: Vec<u32> = slots.clone().map(vm_uid).filter(|uid| !user_exists(*uid).unwrap_or(false)).collect();
    if let (Some(first), Some(last)) = (missing.first(), missing.last()) {
        bail!(
            "{} of the users the Sandbox VMs of slots {} to {} run as are missing on this host (uids {first} to {last}): create them with deploy/host-prepare.sh --vm-slots {}-{}",
            missing.len(),
            slots.start,
            slots.end - 1,
            slots.start,
            slots.end - 1,
        );
    }
    Ok(())
}

fn group_id(name: &str) -> std::io::Result<Option<u32>> {
    let c_name = std::ffi::CString::new(name).map_err(|_| std::io::ErrorKind::InvalidInput)?;
    let mut entry: libc::group = unsafe { std::mem::zeroed() };
    let mut text = vec![0; 64 * 1024];
    let mut found = std::ptr::null_mut();
    // SAFETY: every pointer is to a live buffer of the size passed; `entry` is read only
    // when the call says it filled it.
    let rc = unsafe { libc::getgrnam_r(c_name.as_ptr(), &mut entry, text.as_mut_ptr(), text.len(), &mut found) };
    match rc {
        0 => Ok((!found.is_null()).then_some(entry.gr_gid)),
        errno => Err(std::io::Error::from_raw_os_error(errno)),
    }
}

/// Whether a `/dev/kvm` of owner `uid`, group `gid` and `mode` is root's and the VM group's
/// to open, and nobody else's.
fn kvm_is_the_vm_groups(uid: u32, gid: u32, mode: u32, vm_group: Option<u32>) -> Result<()> {
    if uid == 0 && Some(gid) == vm_group && mode & 0o777 == 0o660 {
        return Ok(());
    }
    bail!(
        "/dev/kvm must belong to root and the group {VM_GROUP} with mode 0660, so that Sandbox VMs and nobody else can open it; it has owner {uid}, group id {gid} and mode {:04o} (the group {VM_GROUP} is {}). deploy/host-prepare.sh sets it right",
        mode & 0o7777,
        vm_group.map_or("missing".to_owned(), |id| format!("id {id}")),
    )
}

/// Refuses to go on when the VMs' group cannot open `/dev/kvm`, or others can: no VM would
/// start, or the device would not be the VMs' alone.
pub fn require_kvm_for_vms() -> Result<()> {
    let kvm = std::fs::metadata("/dev/kvm").context("/dev/kvm is missing: this host cannot run VMs")?;
    if !kvm.file_type().is_char_device() {
        bail!("/dev/kvm is not a device");
    }
    kvm_is_the_vm_groups(kvm.uid(), kvm.gid(), kvm.mode(), group_id(VM_GROUP)?)
}

/// The users that have a process, from `proc` (`/proc`).
fn users_with_processes(proc: &Path) -> Result<BTreeSet<u32>> {
    let mut users = BTreeSet::new();
    for process in std::fs::read_dir(proc).with_context(|| format!("list {}", proc.display()))? {
        let process = process?;
        if !process.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        // A process can end while it is looked at. `Uid:` lists the real user first.
        let Ok(status) = std::fs::read_to_string(process.path().join("status")) else {
            continue;
        };
        users.extend(status.lines().find_map(|line| line.strip_prefix("Uid:")?.split_whitespace().next()?.parse::<u32>().ok()));
    }
    Ok(users)
}

/// Refuses to go on when a process runs as the user of one of `free_slots`, slots in which
/// this node knows no VM. It is another node's VM (the same slots, another state directory):
/// a VM started in that slot would share its user, and with it its disk and its sockets.
fn refuse_slot_users(free_slots: impl Iterator<Item = u32>, running: &BTreeSet<u32>) -> Result<()> {
    for slot in free_slots {
        let uid = vm_uid(slot);
        if running.contains(&uid) {
            bail!(
                "a process runs as the user of network slot {slot} (uid {uid}), where this node knows no VM: another ortam-node's VMs (another --state-dir) use these slots; start that node, or stop its VMs, or choose another --tap-base-idx"
            );
        }
    }
    Ok(())
}

pub fn refuse_slot_users_in_use(free_slots: impl Iterator<Item = u32>) -> Result<()> {
    refuse_slot_users(free_slots, &users_with_processes(Path::new("/proc"))?)
}

/// What `/sys/kernel/mm/ksm/run` must say for the node to run VMs. With KSM on, the kernel
/// merges equal memory pages of different VMs, and one Sandbox can learn about another's
/// memory from how long a write to a page takes. A kernel without KSM has no such file.
fn ksm_is_off(run: std::io::Result<String>) -> Result<()> {
    match run {
        Ok(value) if value.trim() == "0" => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(value) => bail!(
            "KSM is on ({KSM_RUN} is {}): merged memory pages let one Sandbox learn about another's memory. Turn it off (echo 0 > {KSM_RUN}; deploy/host-prepare.sh makes that permanent) and start again",
            value.trim()
        ),
        Err(e) => Err(e).with_context(|| format!("cannot tell whether KSM is off: read {KSM_RUN}")),
    }
}

pub fn require_ksm_off() -> Result<()> {
    ksm_is_off(std::fs::read_to_string(KSM_RUN))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_run_directories_filesystem_is_sized_for_the_nodes_slots() {
        assert_eq!(
            run_dirs_mount(24),
            "size=2560k,nr_inodes=1408,mode=0700,usrquota,usrquota_block_hardlimit=64k,usrquota_inode_hardlimit=16"
        );
        assert_eq!(run_dirs_kib_and_files(144), (10240, 3328));
        // An earlier node's filesystem: grown when it is too small for the slots on top of what
        // it holds, never shrunk.
        let fs = |kib, files, used_kib, used_files| RunDirsSize { kib, files, used_kib, used_files };
        assert_eq!(run_dirs_growth(144, fs(16384, 16384, 0, 0)), None);
        assert_eq!(run_dirs_growth(144, fs(2560, 16384, 0, 1)).as_deref(), Some("remount,size=10240k,nr_inodes=16384"));
        assert_eq!(run_dirs_growth(144, fs(16384, 1408, 0, 0)).as_deref(), Some("remount,size=16384k,nr_inodes=3328"));
        // 24 users filled their allowances and left; the filesystem moves to another 24 slots.
        assert_eq!(run_dirs_growth(24, fs(2560, 1408, 1536, 384)).as_deref(), Some("remount,size=4096k,nr_inodes=1792"));
    }
    use std::cell::RefCell;

    fn boot() -> BootFiles {
        BootFiles {
            kernel: "/var/lib/ortam/platform/vmlinuz".into(),
            modules_img: "/var/lib/ortam/platform/modules-6.8.0-146-generic.ext4".into(),
            guest_img: "/var/lib/ortam/node/guest/ortam-guest.img".into(),
        }
    }

    fn properties(slot: u32, vcpus: u32, ram_mib: u64) -> String {
        let boot = boot();
        let unit = VmUnit {
            uid: vm_uid(slot),
            vcpus,
            ram_mib,
            run_dir: Path::new("/var/lib/ortam/node/runs/0123456789ab"),
            ch_bin: Path::new("/usr/local/bin/cloud-hypervisor"),
            boot: &boot,
            disk: "/dev/ortam_vg/n1_sbx_0123456789ab",
        };
        unit.properties().join("\n") + "\n"
    }

    /// The whole jail of a `small` Sandbox (2 vCPUs, 2 GiB) in slot 170. A Sandbox created
    /// `isolated` has the same unit: its only difference is that no network device is handed
    /// to its Cloud Hypervisor.
    #[test]
    fn the_unit_of_a_vm_is_the_golden_one() {
        assert_eq!(properties(170, 2, 2048), include_str!("../tests/golden/vm-unit-small.properties"));
    }

    /// The sizes differ in what the unit may use, and in nothing else.
    #[test]
    fn a_larger_vm_gets_more_memory_and_cpu_and_the_same_jail() {
        let small = properties(170, 2, 2048);
        let limits = |properties: &str| -> Vec<String> {
            properties.lines().filter(|l| l.starts_with("Memory") || l.starts_with("CPU")).map(str::to_owned).collect()
        };
        assert_eq!(limits(&small), ["MemoryDenyWriteExecute=yes", "MemoryMax=2208M", "MemorySwapMax=0", "CPUQuota=200%", "CPUWeight=200"]);
        for (vcpus, ram_mib, memory_max, cpu) in [(4, 4096, "4288M", "400"), (4, 8192, "8448M", "400")] {
            let larger = properties(170, vcpus, ram_mib);
            assert_eq!(
                limits(&larger),
                [
                    "MemoryDenyWriteExecute=yes".to_owned(),
                    format!("MemoryMax={memory_max}"),
                    "MemorySwapMax=0".to_owned(),
                    format!("CPUQuota={cpu}%"),
                    format!("CPUWeight={cpu}"),
                ]
            );
            let jail = |properties: &str| -> Vec<String> {
                properties.lines().filter(|l| !limits(properties).contains(&l.to_string())).map(str::to_owned).collect()
            };
            assert_eq!(jail(&larger), jail(&small));
        }
    }

    #[test]
    fn every_slot_has_a_user_of_its_own() {
        assert_eq!((vm_uid(0), vm_uid(170), vm_uid(229)), (70_000, 70_170, 70_229));
        assert!(properties(171, 2, 2048).starts_with("User=70171\nGroup=kvm\n"));
        // The highest slot there is (`net::POOL_SLOTS`) stays below the ids `useradd` gives
        // to users' subordinate ranges, which start at 100000.
        assert!(vm_uid(16_383) < 100_000);
    }

    fn record_nothing(_: &Path, _: u32) -> std::io::Result<()> {
        Ok(())
    }

    #[test]
    fn a_vm_user_owns_its_disk_and_no_other_device() {
        // Device nodes are stood in for by files of this user; `chown` is recorded.
        let dev = tempfile::tempdir().unwrap();
        for name in ["dm-1", "dm-2", "dm-3", "sda"] {
            std::fs::write(dev.path().join(name), b"").unwrap();
        }
        std::fs::create_dir(dev.path().join("vg")).unwrap();
        std::os::unix::fs::symlink("../dm-2", dev.path().join("vg/n1_sbx_new")).unwrap();
        let me = std::fs::metadata(dev.path()).unwrap().uid();
        let calls = RefCell::new(Vec::new());
        let record = |path: &Path, uid: u32| {
            calls.borrow_mut().push((path.file_name().unwrap().to_string_lossy().into_owned(), uid));
            Ok(())
        };

        // The slot's last VM left `dm-1` and `dm-3` owned by this user (a quarantined disk
        // keeps its owner through the rename). They go back to root before the new disk is
        // handed over; `sda` is no logical volume and is left alone.
        hand_over_disk(dev.path(), &dev.path().join("vg/n1_sbx_new"), me, record).unwrap();
        let mut calls = calls.into_inner();
        assert_eq!(calls.pop(), Some(("dm-2".to_owned(), me)));
        calls.sort();
        assert_eq!(calls, [("dm-1".to_owned(), 0), ("dm-3".to_owned(), 0)]);

        // Another user's slot owns none of them: only the hand-over happens.
        let calls = RefCell::new(Vec::new());
        let record = |path: &Path, uid: u32| {
            calls.borrow_mut().push((path.file_name().unwrap().to_string_lossy().into_owned(), uid));
            Ok(())
        };
        hand_over_disk(dev.path(), &dev.path().join("vg/n1_sbx_new"), me + 1, record).unwrap();
        assert_eq!(calls.into_inner(), [("dm-2".to_owned(), me + 1)]);

        // A device that was removed while the node looked is no reason to fail a Start.
        let gone = |path: &Path, uid: u32| -> std::io::Result<()> {
            if uid == 0 { Err(std::io::ErrorKind::NotFound.into()) } else { record_nothing(path, uid) }
        };
        hand_over_disk(dev.path(), &dev.path().join("vg/n1_sbx_new"), me, gone).unwrap();

        // A disk that is not there is an error, and nothing is given away.
        let refuse = |_: &Path, _: u32| -> std::io::Result<()> { panic!("nothing to hand over") };
        assert!(hand_over_disk(dev.path(), &dev.path().join("vg/missing"), me + 1, refuse).is_err());
    }

    #[test]
    fn a_run_directory_is_new_private_and_the_users_only_one() {
        let runs = tempfile::tempdir().unwrap();
        let dir = runs.path().join("0123456789ab");
        let me = std::fs::metadata(runs.path()).unwrap().uid();
        let names = || -> Vec<String> {
            let mut names: Vec<_> = std::fs::read_dir(runs.path()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
            names.sort();
            names
        };
        // What this user's earlier VMs left: the Sandbox's own directory, and another
        // Sandbox's that ran in the slot before.
        for left in [&dir, &runs.path().join("fedcba987654")] {
            std::fs::create_dir(left).unwrap();
            std::fs::write(left.join("api.e1.g1.sock"), b"left behind").unwrap();
        }
        // For another slot's user, the other Sandbox's directory is not its to remove. (The
        // call fails here at the end: a test cannot give a directory away.)
        fresh_run_dir(&dir, me + 1).unwrap_err();
        assert_eq!(names(), ["0123456789ab", "fedcba987654"]);
        assert!(runs.path().join("fedcba987654/api.e1.g1.sock").exists());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        fresh_run_dir(&dir, me).unwrap();
        assert_eq!(names(), ["0123456789ab"]);
        let meta = std::fs::metadata(&dir).unwrap();
        assert_eq!((meta.mode() & 0o7777, meta.uid()), (0o700, me));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        assert!(!is_mount_point(&dir).unwrap());
    }

    #[test]
    fn a_slot_whose_user_has_a_process_is_not_free() {
        let proc = tempfile::tempdir().unwrap();
        let process = |pid: &str, uid: u32| {
            std::fs::create_dir(proc.path().join(pid)).unwrap();
            std::fs::write(proc.path().join(pid).join("status"), format!("Name:\tcloud-hyperviso\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t993\t993\t993\t993\n")).unwrap();
        };
        process("1", 0);
        process("4711", 70_170);
        process("4712", 70_231);
        std::fs::create_dir(proc.path().join("4713")).unwrap();
        std::fs::create_dir(proc.path().join("self")).unwrap();
        let running = users_with_processes(proc.path()).unwrap();
        assert_eq!(running, BTreeSet::from([0, 70_170, 70_231]));
        // The node's own VM runs in slot 170; its free slots are 171 to 229.
        refuse_slot_users(171..230, &running).unwrap();
        // A node on the next slots, which knows no VM: slot 231 has an isolated VM of another
        // node, which holds no interface to be found by.
        let refused = refuse_slot_users(230..290, &running).unwrap_err().to_string();
        assert!(refused.contains("the user of network slot 231 (uid 70231)"), "{refused}");
    }

    #[test]
    fn paths_named_in_a_unit_must_read_as_one_path() {
        for plain in ["/var/lib/ortam/node", "/usr/local/bin/cloud-hypervisor", "/dev/ortam_vg/n1_sbx_0123456789ab", "/srv/ortam-spike/bin/cloud-hypervisor"] {
            require_plain_path("--state-dir", Path::new(plain)).unwrap();
        }
        // Two paths, a path bound somewhere else, a specifier, a relative path.
        for odd in ["/var/lib/ortam node", "/var/lib/ortam:/etc", "/var/lib/ortam/%u", "/var/lib/$HOME", "/var/lib/ortam\tnode", "state", "./state", "/var/lib/\"ortam\"", "/var/lib/ortam\\node"] {
            let refused = require_plain_path("--state-dir", Path::new(odd)).unwrap_err().to_string();
            assert!(refused.contains("--state-dir") && refused.contains("must be an absolute path"), "{refused}");
        }
    }

    #[test]
    fn the_node_runs_vms_only_with_ksm_off() {
        ksm_is_off(Ok("0\n".into())).unwrap();
        // A kernel built without KSM merges nothing.
        ksm_is_off(Err(std::io::ErrorKind::NotFound.into())).unwrap();
        for on in ["1\n", "2\n", ""] {
            let refused = ksm_is_off(Ok(on.into())).unwrap_err().to_string();
            assert!(refused.contains("KSM is on") && refused.contains("echo 0 > /sys/kernel/mm/ksm/run"), "{refused}");
        }
        let unknown = format!("{:#}", ksm_is_off(Err(std::io::ErrorKind::PermissionDenied.into())).unwrap_err());
        assert!(unknown.contains("cannot tell whether KSM is off"), "{unknown}");
    }

    #[test]
    fn dev_kvm_must_be_the_vm_groups_alone() {
        kvm_is_the_vm_groups(0, 993, 0o020660, Some(993)).unwrap();
        // Another group's (a base image build has left it so), open to all, closed to the
        // group, no group `kvm` on the host, or an owner who could change all that.
        for (uid, gid, mode, vm_group) in
            [(0, 995, 0o020660, Some(993)), (0, 993, 0o020666, Some(993)), (0, 993, 0o020600, Some(993)), (0, 993, 0o020660, None), (1000, 993, 0o020660, Some(993))]
        {
            let refused = kvm_is_the_vm_groups(uid, gid, mode, vm_group).unwrap_err().to_string();
            assert!(refused.contains("/dev/kvm must belong to root and the group kvm with mode 0660"), "{refused}");
        }
        assert_eq!(group_id("no-such-group-on-this-host").unwrap(), None);
    }

    #[test]
    fn a_slot_without_a_user_stops_the_node() {
        // Root exists everywhere; nobody creates users this high by accident.
        assert!(user_exists(0).unwrap());
        let refused = require_vm_users(4_000_000_000 - VM_UID_BASE..4_000_000_002 - VM_UID_BASE).unwrap_err().to_string();
        assert!(refused.contains("2 of the users") && refused.contains("uids 4000000000 to 4000000001"), "{refused}");
        assert!(refused.contains("deploy/host-prepare.sh --vm-slots"), "{refused}");
    }
}
