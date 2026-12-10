//! What the base image runs of this program while a Sandbox boots (ADR 0023). The base only
//! finds the disk this program is on; everything else a boot needs is done here, so a newer
//! node changes it for Sandboxes of every base.
//!
//! - `ortam-guest early`, before udev and before any module is loaded, mounts what the node
//!   attached and grows the Sandbox's filesystem to its disk. A disk is found by its virtio serial, and one that is not attached is not waited
//!   for: the kernel has found every disk before it starts the first process.
//! - `ortam-guest network`, before `network.target`, configures the one network interface.
//!
//! Both may run again in a Sandbox that is up.

use anyhow::{Context, Result, bail};
use ortam_proto::disks;
use std::path::{Path, PathBuf};
use std::process::Command;
use tracing::warn;

const MODULES_DIR: &str = "/lib/modules";
/// The base's `/etc/resolv.conf` is a link to this file, so the resolvers are not saved with
/// the Sandbox's disk and one that its user puts in the link's place stays.
const RESOLV_CONF: &str = "/run/ortam/resolv.conf";
/// Together less than the 15 s the base image gives a hook.
const CONFIGURE_ATTEMPTS: u32 = 50;
const CONFIGURE_PAUSE: std::time::Duration = std::time::Duration::from_millis(100);
const RESOLVERS: &str = "nameserver 1.1.1.1\nnameserver 8.8.8.8\n";

pub fn early() -> Result<()> {
    let Some(disk) = disk_with_serial(Path::new("/sys/block"), disks::KERNEL)? else {
        bail!("no disk has the serial {}", disks::KERNEL);
    };
    mount_read_only(&disk, Path::new(MODULES_DIR)).context("the kernel's modules")?;
    load_vsock();
    // Last: a filesystem smaller than its disk is usable, and a Sandbox starts with it.
    if let Err(e) = grow_root() {
        warn!("the root filesystem was not grown to its disk: {e:#}");
    }
    Ok(())
}

/// Loads what the agent's socket needs of the kernel, unless it is there. `early` does it, since
/// modules load faster then than once every other unit starts, and the agent makes sure of it
/// at each of its starts. A failure is the socket's to report.
pub fn load_vsock() {
    const TRANSPORT: &str = "vmw_vsock_virtio_transport";
    if Path::new("/sys/module").join(TRANSPORT).exists() {
        return;
    }
    if let Err(e) = run("/sbin/modprobe", &[TRANSPORT]) {
        warn!("{e:#}");
    }
}

/// Grows the mounted root filesystem to the size of its disk, the first one, as `resize2fs` does.
/// Asked to keep its size, the kernel would still write its journal out, which takes 10 to 30 ms
/// of every boot, so the size is looked at first.
#[cfg(target_os = "linux")]
fn grow_root() -> Result<()> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::FileExt as _;
    // _IOW('f', 16, __u64) of linux/ext4.h: the new size in filesystem blocks.
    const EXT4_IOC_RESIZE_FS: u32 = 0x4008_6610;
    let mut superblock = [0; 1024];
    std::fs::File::open("/dev/vda")?.read_exact_at(&mut superblock, 1024).context("read the superblock")?;
    let (block_bytes, blocks) = ext4_size(&superblock)?;
    let sectors: u64 = std::fs::read_to_string("/sys/block/vda/size").context("read the disk's size")?.trim().parse()?;
    let of_disk = sectors * 512 / block_bytes;
    if blocks >= of_disk {
        return Ok(());
    }
    let root = std::fs::File::open("/")?;
    if unsafe { libc::ioctl(root.as_raw_fd(), EXT4_IOC_RESIZE_FS as _, &of_disk) } != 0 {
        return Err(std::io::Error::last_os_error()).context("EXT4_IOC_RESIZE_FS");
    }
    Ok(())
}

/// The block size and the number of blocks an ext4 superblock names.
#[cfg(any(target_os = "linux", test))]
fn ext4_size(superblock: &[u8; 1024]) -> Result<(u64, u64)> {
    let field = |at: usize| u64::from(u32::from_le_bytes([superblock[at], superblock[at + 1], superblock[at + 2], superblock[at + 3]]));
    if superblock[56..58] != [0x53, 0xef] {
        bail!("no ext4 filesystem");
    }
    let log_block_bytes = field(24);
    if log_block_bytes > 6 {
        bail!("no block size is 1024 << {log_block_bytes}");
    }
    // The upper half of the count is there with the feature `64bit` only.
    let upper = if field(96) & 0x80 != 0 { field(336) } else { 0 };
    Ok((1024 << log_block_bytes, upper << 32 | field(4)))
}

#[cfg(not(target_os = "linux"))]
fn grow_root() -> Result<()> {
    bail!("only on Linux")
}

pub fn network() -> Result<()> {
    let resolv_conf = Path::new(RESOLV_CONF);
    std::fs::create_dir_all(resolv_conf.parent().unwrap_or(Path::new("/")))?;
    // Renamed into its place: in a Sandbox that is up, no lookup finds half a file.
    let new = resolv_conf.with_extension("conf.new");
    std::fs::write(&new, RESOLVERS).with_context(|| format!("write {}", new.display()))?;
    std::fs::rename(&new, resolv_conf).with_context(|| format!("write {RESOLV_CONF}"))?;
    let cmdline = std::fs::read_to_string("/proc/cmdline").context("read /proc/cmdline")?;
    let Some(address) = Address::of_cmdline(&cmdline) else {
        return Ok(());
    };
    // The node keeps udev from renaming the interface (`net.ifnames=0`). A link file or udev rule
    // of the user's can still rename it while this runs, so a command can name one that is gone.
    // Each attempt starts over with the name of then; the commands may be repeated.
    retried(CONFIGURE_ATTEMPTS, CONFIGURE_PAUSE, || {
        configure(&address, || first_interface(Path::new("/sys/class/net")), |args| run("/usr/sbin/ip", args))
    })
}

fn retried(attempts: u32, pause: std::time::Duration, mut attempt: impl FnMut() -> Result<()>) -> Result<()> {
    for n in 1..attempts {
        match attempt() {
            Ok(()) => return Ok(()),
            Err(e) => warn!("attempt {n} to set the network up: {e:#}"),
        }
        std::thread::sleep(pause);
    }
    attempt()
}

fn configure(
    address: &Address,
    interface: impl FnOnce() -> Result<Option<String>>,
    mut ip: impl FnMut(&[&str]) -> Result<()>,
) -> Result<()> {
    let Some(interface) = interface()? else {
        bail!("the server gave this Sandbox {} and no network interface", address.ip);
    };
    for args in address.ip_commands(&interface) {
        ip(&args)?;
    }
    Ok(())
}

fn run(program: &str, args: &[&str]) -> Result<()> {
    let status = Command::new(program).args(args).status().with_context(|| format!("run {program}"))?;
    if !status.success() {
        bail!("{program} {}: {status}", args.join(" "));
    }
    Ok(())
}

/// The device of the disk the node gave `serial`, whatever its letter is.
fn disk_with_serial(sys_block: &Path, serial: &str) -> Result<Option<PathBuf>> {
    for entry in std::fs::read_dir(sys_block).with_context(|| format!("read {}", sys_block.display()))? {
        let entry = entry?;
        // Only virtio disks have this file.
        let Ok(found) = std::fs::read_to_string(entry.path().join("serial")) else {
            continue;
        };
        if found.trim_end_matches(['\n', '\0']) == serial {
            return Ok(Some(Path::new("/dev").join(entry.file_name())));
        }
    }
    Ok(None)
}

fn mount_read_only(disk: &Path, dir: &Path) -> Result<()> {
    // `/lib` is a link to `/usr/lib`; mounts are listed by the directory they are on.
    let dir = dir.canonicalize().with_context(|| format!("look up {}", dir.display()))?;
    let mounts = std::fs::read_to_string("/proc/self/mountinfo").context("read /proc/self/mountinfo")?;
    if is_mount_point(&mounts, &dir) {
        return Ok(());
    }
    run(
        "/usr/bin/mount",
        &["-o", "ro,nosuid,nodev,noatime", &disk.to_string_lossy(), &dir.to_string_lossy()],
    )
}

/// Whether `mountinfo` (`/proc/self/mountinfo`) lists a mount at `dir`.
fn is_mount_point(mountinfo: &str, dir: &Path) -> bool {
    mountinfo.lines().any(|line| line.split(' ').nth(4).is_some_and(|at| Path::new(at) == dir))
}

/// The address the node put on the kernel command line. An `isolated` Sandbox has none.
#[derive(Debug, PartialEq, Eq)]
struct Address {
    /// `<address>/<prefix length>`.
    ip: String,
    gateway: Option<String>,
}

impl Address {
    fn of_cmdline(cmdline: &str) -> Option<Self> {
        let value = |key: &str| {
            let mut words = cmdline.split_whitespace();
            words.find_map(|word| word.strip_prefix(key).map(str::to_owned))
        };
        Some(Self {
            ip: value("ortam_ip=").filter(|ip| !ip.is_empty())?,
            gateway: value("ortam_gw=").filter(|gateway| !gateway.is_empty()),
        })
    }

    /// The arguments of the `ip` commands that give `interface` this address.
    fn ip_commands<'a>(&'a self, interface: &'a str) -> Vec<Vec<&'a str>> {
        let mut commands = vec![
            vec!["link", "set", "lo", "up"],
            vec!["addr", "flush", "dev", interface],
            vec!["addr", "add", &self.ip, "dev", interface],
            vec!["link", "set", interface, "up"],
        ];
        if let Some(gateway) = &self.gateway {
            commands.push(vec!["route", "replace", "default", "via", gateway, "dev", interface]);
        }
        commands
    }
}

/// The first network interface that is not the loopback.
fn first_interface(sys_class_net: &Path) -> Result<Option<String>> {
    let mut first: Option<(u32, String)> = None;
    for entry in std::fs::read_dir(sys_class_net).with_context(|| format!("read {}", sys_class_net.display()))? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(index) = std::fs::read_to_string(entry.path().join("ifindex")) else {
            continue;
        };
        let index: u32 = index.trim().parse().with_context(|| format!("the index of interface {name}"))?;
        if name != "lo" && first.as_ref().is_none_or(|(lowest, _)| index < *lowest) {
            first = Some((index, name));
        }
    }
    Ok(first.map(|(_, name)| name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sys(entries: &[(&str, &str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (name, file, content) in entries {
            std::fs::create_dir(dir.path().join(name)).unwrap();
            if !file.is_empty() {
                std::fs::write(dir.path().join(name).join(file), content).unwrap();
            }
        }
        dir
    }

    #[test]
    fn a_disk_is_found_by_its_serial_whatever_its_letter() {
        let with = |entries: &[(&str, &str, &str)]| {
            let dir = sys(entries);
            disk_with_serial(dir.path(), "ortam-kernel").unwrap()
        };
        let root = ("vda", "serial", "");
        let guest = |letter: &'static str| (letter, "serial", "ortam-guest");
        let kernel = |letter: &'static str| (letter, "serial", "ortam-kernel\n");
        assert_eq!(with(&[root, kernel("vdb"), guest("vdc")]), Some("/dev/vdb".into()));
        assert_eq!(with(&[root, ("vdb", "serial", "ortam-tools"), guest("vdc"), kernel("vdd")]), Some("/dev/vdd".into()));
        // A longer name and a device without a serial are other disks.
        assert_eq!(with(&[("loop0", "", ""), ("vdb", "serial", "ortam-kernel2"), kernel("vdc")]), Some("/dev/vdc".into()));
        assert_eq!(with(&[root, guest("vdb")]), None);
        assert_eq!(with(&[("vdb", "serial", "ortam-kernel2")]), None);
    }

    #[test]
    fn a_mount_point_is_told_from_a_directory_and_from_what_is_mounted_below_it() {
        let mountinfo = "22 1 254:0 / / rw,noatime shared:1 - ext4 /dev/root rw\n\
                         31 22 254:16 / /usr/lib/modules ro,nosuid shared:9 - ext4 /dev/vdb ro\n\
                         32 22 254:32 / /run/x/y ro shared:9 - ext4 /lib/modules ro\n";
        assert!(is_mount_point(mountinfo, Path::new("/usr/lib/modules")));
        assert!(!is_mount_point(mountinfo, Path::new("/lib/modules")));
        assert!(!is_mount_point(mountinfo, Path::new("/run/x")));
    }

    #[test]
    fn the_address_comes_from_the_kernel_command_line() {
        let address = |cmdline| Address::of_cmdline(cmdline);
        let given = address("console=ttyS0 root=/dev/vda rw ortam_ip=10.200.0.2/30 ortam_gw=10.200.0.1 quiet\n").unwrap();
        assert_eq!((given.ip.as_str(), given.gateway.as_deref()), ("10.200.0.2/30", Some("10.200.0.1")));
        assert_eq!(
            given.ip_commands("eth0").iter().map(|c| c.join(" ")).collect::<Vec<_>>(),
            [
                "link set lo up",
                "addr flush dev eth0",
                "addr add 10.200.0.2/30 dev eth0",
                "link set eth0 up",
                "route replace default via 10.200.0.1 dev eth0"
            ]
        );
        let no_gateway = address("ortam_ip=10.200.0.2/30").unwrap();
        assert_eq!((no_gateway.gateway.as_deref(), no_gateway.ip_commands("eth0").len()), (None, 4));
        assert_eq!(address("console=ttyS0 root=/dev/vda rw quiet"), None);
        assert_eq!(address("xortam_ip=10.200.0.2/30 ortam_ip= ortam_gw=10.200.0.1"), None);
    }

    #[test]
    fn an_interface_renamed_in_between_is_configured_under_its_new_name() {
        let address = Address::of_cmdline("ortam_ip=10.200.0.2/30 ortam_gw=10.200.0.1").unwrap();
        let mut asked = Vec::new();
        let renamed = configure(&address, || Ok(Some("eth0".into())), |args| {
            asked.push(args.join(" "));
            if asked.len() == 3 { bail!("Cannot find device \"eth0\"") }
            Ok(())
        });
        assert!(renamed.unwrap_err().to_string().contains("Cannot find device"));
        assert_eq!(asked.len(), 3, "nothing is done on an interface that is gone");
        asked.clear();
        configure(&address, || Ok(Some("ens4".into())), |args| { asked.push(args.join(" ")); Ok(()) }).unwrap();
        assert_eq!(asked, address.ip_commands("ens4").iter().map(|c| c.join(" ")).collect::<Vec<_>>());
        let none = configure(&address, || Ok(None), |_| Ok(())).unwrap_err().to_string();
        assert!(none.contains("10.200.0.2/30 and no network interface"), "{none}");
        assert!(CONFIGURE_PAUSE * CONFIGURE_ATTEMPTS < std::time::Duration::from_secs(10));
        let tried = |failures: u32| {
            let mut n = 0;
            let result = retried(3, std::time::Duration::ZERO, || {
                n += 1;
                if n <= failures { bail!("Cannot find device") }
                Ok(())
            });
            (result.is_ok(), n)
        };
        assert_eq!([tried(0), tried(2), tried(3)], [(true, 1), (true, 3), (false, 3)]);
    }

    #[test]
    fn the_size_of_the_filesystem_is_read_from_its_superblock() {
        let mut superblock = [0u8; 1024];
        assert!(ext4_size(&superblock).is_err());
        superblock[56..58].copy_from_slice(&[0x53, 0xef]);
        superblock[4..8].copy_from_slice(&5_242_880u32.to_le_bytes());
        superblock[24] = 2;
        assert_eq!(ext4_size(&superblock).unwrap(), (4096, 5_242_880));
        // 17 TiB: the count does not fit 32 bits.
        superblock[336] = 1;
        assert_eq!(ext4_size(&superblock).unwrap(), (4096, 5_242_880), "without the feature 64bit");
        superblock[96] = 0x80;
        assert_eq!(ext4_size(&superblock).unwrap(), (4096, (1 << 32) + 5_242_880));
        superblock[24] = 7;
        assert!(ext4_size(&superblock).is_err());
    }

    #[test]
    fn the_interface_is_the_first_one_that_is_not_the_loopback() {
        let with = |entries: &[(&str, &str, &str)]| {
            let dir = sys(entries);
            first_interface(dir.path()).unwrap()
        };
        assert_eq!(with(&[("docker0", "ifindex", "10\n"), ("lo", "ifindex", "1\n"), ("enp0s4", "ifindex", "2\n")]), Some("enp0s4".into()));
        // `bonding_masters` is a file of the bonding driver in this directory, not an interface.
        assert_eq!(with(&[("lo", "ifindex", "1\n"), ("bonding_masters", "", "")]), None);
    }
}
