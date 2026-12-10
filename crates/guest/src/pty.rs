//! PTYs (`openpty`, `TIOCSWINSZ`, `TIOCSCTTY`), what a child does between `fork` and `exec`,
//! and Linux cgroup v2 helpers.

use anyhow::{Context, Result, bail};
use ortam_proto::vsock::PtySpec;
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};

/// The developer: what a child becomes when ortam-guest is root and the child is not to run
/// as root.
pub const DEVELOPER_UID: libc::uid_t = 1000;
pub const DEVELOPER_GID: libc::gid_t = 1000;

pub struct PtyPair {
    pub master: OwnedFd,
    pub slave: OwnedFd,
}

pub fn open_pty(spec: &PtySpec) -> Result<PtyPair> {
    let mut master: RawFd = -1;
    let mut slave: RawFd = -1;
    let ws = libc::winsize {
        ws_row: spec.rows.min(u16::MAX as u32) as u16,
        ws_col: spec.cols.min(u16::MAX as u32) as u16,
        ws_xpixel: spec.pixel_w.min(u16::MAX as u32) as u16,
        ws_ypixel: spec.pixel_h.min(u16::MAX as u32) as u16,
    };
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &ws as *const libc::winsize as *mut libc::winsize,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("openpty failed");
    }
    let master_fd = unsafe { OwnedFd::from_raw_fd(master) };
    let slave_fd = unsafe { OwnedFd::from_raw_fd(slave) };

    set_cloexec(master_fd.as_raw_fd())?;
    set_cloexec(slave_fd.as_raw_fd())?;
    set_nonblocking(master_fd.as_raw_fd())?;
    if !spec.modes.is_empty() {
        apply_pty_modes(slave_fd.as_raw_fd(), &spec.modes)?;
    }

    Ok(PtyPair {
        master: master_fd,
        slave: slave_fd,
    })
}

/// Applies the terminal modes of an SSH `pty-req` (RFC 4254 section 8) to the slave side.
/// An opcode this does not know is skipped; one from 160 up ends the list.
fn apply_pty_modes(slave_fd: RawFd, modes: &[u8]) -> Result<()> {
    let mut tios: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(slave_fd, &mut tios) } != 0 {
        return Err(std::io::Error::last_os_error()).context("tcgetattr on PTY slave");
    }
    let mut i = 0;
    while i < modes.len() {
        let op = modes[i];
        i += 1;
        // 0 is TTY_OP_END, and RFC 4254 stops parsing at an opcode from 160 up.
        if op == 0 || op >= 160 {
            break;
        }
        if i + 4 > modes.len() {
            break;
        }
        let val = u32::from_be_bytes([modes[i], modes[i + 1], modes[i + 2], modes[i + 3]]);
        i += 4;
        let cc = (val & 0xFF) as libc::cc_t;
        let set_iflag = |t: &mut libc::termios, bit: libc::tcflag_t| {
            if val != 0 {
                t.c_iflag |= bit;
            } else {
                t.c_iflag &= !bit;
            }
        };
        let set_lflag = |t: &mut libc::termios, bit: libc::tcflag_t| {
            if val != 0 {
                t.c_lflag |= bit;
            } else {
                t.c_lflag &= !bit;
            }
        };
        let set_oflag = |t: &mut libc::termios, bit: libc::tcflag_t| {
            if val != 0 {
                t.c_oflag |= bit;
            } else {
                t.c_oflag &= !bit;
            }
        };
        match op {
            1 => tios.c_cc[libc::VINTR] = cc,
            2 => tios.c_cc[libc::VQUIT] = cc,
            3 => tios.c_cc[libc::VERASE] = cc,
            4 => tios.c_cc[libc::VKILL] = cc,
            5 => tios.c_cc[libc::VEOF] = cc,
            10 => tios.c_cc[libc::VSUSP] = cc,
            34 => set_iflag(&mut tios, libc::INLCR),
            35 => set_iflag(&mut tios, libc::IGNCR),
            36 => set_iflag(&mut tios, libc::ICRNL),
            38 => set_iflag(&mut tios, libc::IXON),
            40 => set_iflag(&mut tios, libc::IXOFF),
            50 => set_lflag(&mut tios, libc::ISIG),
            51 => set_lflag(&mut tios, libc::ICANON),
            53 => set_lflag(&mut tios, libc::ECHO),
            54 => set_lflag(&mut tios, libc::ECHOE),
            55 => set_lflag(&mut tios, libc::ECHOK),
            56 => set_lflag(&mut tios, libc::ECHONL),
            57 => set_lflag(&mut tios, libc::NOFLSH),
            59 => set_lflag(&mut tios, libc::IEXTEN),
            70 => set_oflag(&mut tios, libc::OPOST),
            72 => set_oflag(&mut tios, libc::ONLCR),
            _ => {}
        }
    }
    if unsafe { libc::tcsetattr(slave_fd, libc::TCSANOW, &tios) } != 0 {
        return Err(std::io::Error::last_os_error()).context("tcsetattr on PTY slave");
    }
    Ok(())
}

pub fn resize_pty(
    master_fd: RawFd,
    cols: u32,
    rows: u32,
    pixel_w: u32,
    pixel_h: u32,
) -> Result<()> {
    let ws = libc::winsize {
        ws_row: rows.min(u16::MAX as u32) as u16,
        ws_col: cols.min(u16::MAX as u32) as u16,
        ws_xpixel: pixel_w.min(u16::MAX as u32) as u16,
        ws_ypixel: pixel_h.min(u16::MAX as u32) as u16,
    };
    let rc = unsafe { libc::ioctl(master_fd, libc::TIOCSWINSZ as _, &ws) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("TIOCSWINSZ failed");
    }
    Ok(())
}

fn set_cloexec(fd: RawFd) -> Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error()).context("fcntl F_GETFD");
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(std::io::Error::last_os_error()).context("fcntl F_SETFD");
    }
    Ok(())
}

pub fn set_nonblocking(fd: RawFd) -> Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error()).context("fcntl F_GETFL");
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error()).context("fcntl F_SETFL O_NONBLOCK");
    }
    Ok(())
}

/// An id as one safe directory name: at most 64 characters, each a letter, digit, `-` or `_`.
pub fn safe_name(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect()
}

/// Creates the cgroup a child will run in; `None` in, `None` out, where no cgroups are used
/// (tests). A failure is an error, so a child never runs outside its cgroup unnoticed.
pub fn create_cgroup(path: Option<&Path>) -> Result<Option<PathBuf>> {
    let Some(path) = path else {
        return Ok(None);
    };
    std::fs::create_dir_all(path)
        .with_context(|| format!("create required cgroup {}", path.display()))?;
    Ok(Some(path.to_path_buf()))
}

/// What became of a `cgroup.kill`.
#[derive(Debug)]
pub enum Kill {
    /// The kill was written: every process in the cgroup gets SIGKILL.
    Sent,
    /// There is no such cgroup, so nothing runs in it.
    Gone,
    Failed(std::io::Error),
}

impl Kill {
    /// Whether nothing is left to kill, or the kill is on its way.
    pub fn done(&self) -> bool {
        !matches!(self, Kill::Failed(_))
    }
}

/// True only when the path is known not to exist. An error that leaves it open (no access,
/// an I/O error) is not "gone".
fn is_gone(path: &Path) -> bool {
    matches!(std::fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// Kills every process in the cgroup (`cgroup.kill`). The cgroup is looked for only after a
/// failed write, so one that goes away in between counts as gone, not as a failure.
pub fn kill_cgroup(path: &Path) -> Kill {
    match std::fs::write(path.join("cgroup.kill"), b"1\n") {
        Ok(()) => Kill::Sent,
        Err(_) if is_gone(path) => Kill::Gone,
        Err(e) => Kill::Failed(e),
    }
}

/// Whether no process is left in the cgroup or below it: `populated 0` in its
/// `cgroup.events`, or the cgroup is known to be gone. Anything unreadable counts as not
/// empty.
pub fn cgroup_is_empty(path: &Path) -> bool {
    match std::fs::read_to_string(path.join("cgroup.events")) {
        Ok(events) => events.lines().any(|line| line.trim() == "populated 0"),
        Err(_) => is_gone(path),
    }
}

/// Whether the kernel's OOM killer ended a process of this cgroup.
pub fn cgroup_oom_killed(path: &Path) -> bool {
    ["memory.events.local", "memory.events"]
        .iter()
        .any(|fname| {
            std::fs::read_to_string(path.join(fname)).is_ok_and(|text| {
                text.lines()
                    .filter_map(|line| line.strip_prefix("oom_kill "))
                    .any(|count| count.trim().parse::<u64>().unwrap_or(0) > 0)
            })
        })
}

/// Removes the cgroup if it is empty. One that still has processes stays.
pub fn cleanup_cgroup(path: &Path) {
    let _ = std::fs::remove_dir(path);
}

/// Everything a child needs between `fork` and `exec`, worked out before the fork. In the
/// child only async-signal-safe calls are allowed: no allocation and no user or group lookup,
/// either of which can deadlock on a lock another thread held at the fork.
pub struct PreExecPlan {
    pub oom_path: CString,
    pub cgroup_procs_path: Option<CString>,
    pub uid_gid: Option<(u32, u32)>,
    #[cfg(target_os = "linux")]
    pub supp_groups: Vec<libc::gid_t>,
}

impl PreExecPlan {
    pub fn build(cgroup_path: Option<&Path>, uid_gid: Option<(u32, u32)>) -> Result<Self> {
        let oom_path = CString::new("/proc/self/oom_score_adj")?;
        let cgroup_procs_path = match cgroup_path {
            Some(cg) => Some(CString::new(
                cg.join("cgroup.procs").to_string_lossy().as_bytes(),
            )?),
            None => None,
        };
        Ok(Self {
            oom_path,
            cgroup_procs_path,
            uid_gid,
            #[cfg(target_os = "linux")]
            supp_groups: match uid_gid {
                Some((_, gid)) => resolve_supplementary_groups("developer", gid),
                None => Vec::new(),
            },
        })
    }

    /// Applies the plan in the child, with async-signal-safe system calls only and without
    /// allocating, also where it fails.
    ///
    /// # Safety
    /// Must be called only in the child process between `fork()` and `exec()`.
    pub unsafe fn apply_in_child(&self, pty_slave: Option<RawFd>) -> std::io::Result<()> {
        let strict_linux_root = cfg!(target_os = "linux") && unsafe { libc::geteuid() } == 0;

        // 1. `oom_score_adj` back to 0: the child must not inherit the -1000 that protects
        // ortam-guest. As root on Linux the child does not start if this fails.
        let oom_res = unsafe { write_raw_file(self.oom_path.as_ptr(), b"0\n") };
        if strict_linux_root {
            oom_res?;
        }

        // 2. Join the cgroup. The PID is formatted on the stack: no allocation here.
        if let Some(ref cg_procs) = self.cgroup_procs_path {
            let mut pid_buf = [0u8; 24];
            let pid_slice = format_u32_newline(unsafe { libc::getpid() } as u32, &mut pid_buf);
            let cg_res = unsafe { write_raw_file(cg_procs.as_ptr(), pid_slice) };
            if strict_linux_root {
                cg_res?;
            }
        }

        // 3. A new session, and for a PTY channel the slave as its controlling terminal.
        if unsafe { libc::setsid() } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if let Some(slave_raw) = pty_slave {
            if unsafe { libc::ioctl(slave_raw, libc::TIOCSCTTY as _, 0) } < 0 {
                return Err(std::io::Error::last_os_error());
            }
            unsafe {
                libc::dup2(slave_raw, 0);
                libc::dup2(slave_raw, 1);
                libc::dup2(slave_raw, 2);
                if slave_raw > 2 {
                    libc::close(slave_raw);
                }
            }
        }

        // 4. Become the developer: supplementary groups, then group, then user.
        if let Some((uid, gid)) = self.uid_gid {
            #[cfg(target_os = "linux")]
            if !self.supp_groups.is_empty() {
                if unsafe { libc::setgroups(self.supp_groups.len(), self.supp_groups.as_ptr()) }
                    != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if unsafe { libc::setgid(gid) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if unsafe { libc::setuid(uid) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

unsafe fn write_raw_file(path: *const libc::c_char, data: &[u8]) -> std::io::Result<()> {
    let fd = unsafe { libc::open(path, libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let n = unsafe { libc::write(fd, data.as_ptr() as *const libc::c_void, data.len()) };
    let written = write_outcome(n, data.len());
    unsafe { libc::close(fd) };
    written
}

/// What `write(2)` returning `n` for `len` bytes means. It runs between `fork` and `exec`,
/// so its errors are built without allocating: an OS error code or a bare kind, never a
/// message.
fn write_outcome(n: isize, len: usize) -> std::io::Result<()> {
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else if n as usize != len {
        Err(std::io::ErrorKind::WriteZero.into())
    } else {
        Ok(())
    }
}

fn format_u32_newline(mut n: u32, buf: &mut [u8; 24]) -> &[u8] {
    let mut i = buf.len();
    i -= 1;
    buf[i] = b'\n';
    if n == 0 {
        i -= 1;
        buf[i] = b'0';
    } else {
        while n > 0 {
            i -= 1;
            buf[i] = b'0' + (n % 10) as u8;
            n /= 10;
        }
    }
    &buf[i..]
}

/// The groups of `user`, or only `primary_gid` when they cannot be looked up.
#[cfg(target_os = "linux")]
fn resolve_supplementary_groups(user: &str, primary_gid: u32) -> Vec<libc::gid_t> {
    let Ok(c_user) = CString::new(user) else {
        return vec![primary_gid];
    };
    let mut ngroups: libc::c_int = 32;
    let mut groups: Vec<libc::gid_t> = vec![0; ngroups as usize];
    // `getgrouplist` fails when the list does not fit and stores the size it needs, so the
    // second attempt is made with that size.
    for _ in 0..2 {
        let rc = unsafe {
            libc::getgrouplist(
                c_user.as_ptr(),
                primary_gid,
                groups.as_mut_ptr(),
                &mut ngroups,
            )
        };
        if rc >= 0 {
            groups.truncate(ngroups as usize);
            return groups;
        }
        if ngroups <= 0 || ngroups > 1024 {
            break;
        }
        groups.resize(ngroups as usize, 0);
    }
    vec![primary_gid]
}

/// The SSH name of a Unix signal (RFC 4254), without the `SIG` prefix. A signal not listed
/// here is `SIG<number>`.
pub fn signal_name(sig: i32) -> String {
    match sig {
        libc::SIGABRT => "ABRT".into(),
        libc::SIGALRM => "ALRM".into(),
        libc::SIGFPE => "FPE".into(),
        libc::SIGHUP => "HUP".into(),
        libc::SIGILL => "ILL".into(),
        libc::SIGINT => "INT".into(),
        libc::SIGKILL => "KILL".into(),
        libc::SIGPIPE => "PIPE".into(),
        libc::SIGQUIT => "QUIT".into(),
        libc::SIGSEGV => "SEGV".into(),
        libc::SIGTERM => "TERM".into(),
        libc::SIGUSR1 => "USR1".into(),
        other => format!("SIG{other}"),
    }
}

/// The identity a child switches to and its home directory. `None` means no switch: the child
/// is to run as root, or ortam-guest is not root itself (tests).
pub fn resolve_developer_identity(as_root: bool) -> Result<(Option<(u32, u32)>, String)> {
    let euid = unsafe { libc::geteuid() };
    if as_root || euid != 0 {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
        return Ok((None, home));
    }
    let dev_home = if Path::new("/home/developer").is_dir() {
        "/home/developer".to_owned()
    } else {
        "/tmp".to_owned()
    };
    Ok((Some((DEVELOPER_UID, DEVELOPER_GID)), dev_home))
}

/// A credential's path below its client directory: relative and made of plain names, so it
/// cannot leave the directory.
pub fn validate_rel_path(rel: &str) -> Result<PathBuf> {
    let p = Path::new(rel);
    if p.is_absolute() || rel.is_empty() {
        bail!("invalid credential relative path: {rel}");
    }
    for comp in p.components() {
        match comp {
            std::path::Component::Normal(_) => {}
            _ => bail!("path traversal rejected: {rel}"),
        }
    }
    Ok(p.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_modes(pairs: &[(u8, u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        for &(op, val) in pairs {
            out.push(op);
            out.extend_from_slice(&val.to_be_bytes());
        }
        out.push(0);
        out
    }

    #[test]
    fn rfc4254_pty_modes_map_inlcr_igncr_ixon_ixoff_accurately() {
        let spec = PtySpec {
            term: "xterm-256color".into(),
            cols: 80,
            rows: 24,
            pixel_w: 0,
            pixel_h: 0,
            modes: encode_modes(&[(34, 1), (35, 0), (38, 1), (40, 0)]),
        };
        let pair = open_pty(&spec).unwrap();
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::tcgetattr(pair.slave.as_raw_fd(), &mut t) },
            0
        );
        assert_ne!(t.c_iflag & libc::INLCR, 0, "opcode 34 must set INLCR");
        assert_eq!(t.c_iflag & libc::IGNCR, 0, "opcode 35 must clear IGNCR");
        assert_ne!(t.c_iflag & libc::IXON, 0, "opcode 38 must set IXON");
        assert_eq!(t.c_iflag & libc::IXOFF, 0, "opcode 40 must clear IXOFF");

        // The other way round: INLCR off, IGNCR on.
        apply_pty_modes(pair.slave.as_raw_fd(), &encode_modes(&[(34, 0), (35, 1)])).unwrap();
        assert_eq!(
            unsafe { libc::tcgetattr(pair.slave.as_raw_fd(), &mut t) },
            0
        );
        assert_eq!(t.c_iflag & libc::INLCR, 0);
        assert_ne!(t.c_iflag & libc::IGNCR, 0);
    }

    #[test]
    fn a_failed_write_between_fork_and_exec_is_reported_without_allocating() {
        use crate::tests::allocations_during;
        let (allocations, short) = allocations_during(|| write_outcome(3, 8));
        assert_eq!(short.unwrap_err().kind(), std::io::ErrorKind::WriteZero);
        assert_eq!(allocations, 0, "a short write");
        let (allocations, failed) = allocations_during(|| write_outcome(-1, 8));
        assert!(failed.is_err());
        assert_eq!(allocations, 0, "a failed write");
        assert!(write_outcome(8, 8).is_ok());
        // The counter does count.
        assert_eq!(allocations_during(|| drop(Box::new(1u8))).0, 1);
    }

    #[test]
    fn a_cgroup_counts_as_gone_or_empty_only_when_that_is_known() {
        use std::os::unix::fs::PermissionsExt as _;
        let chmod = |path: &Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap()
        };
        let dir = tempfile::tempdir().unwrap();
        let cg = dir.path().join("parent/conn-1");
        assert!(matches!(kill_cgroup(&cg), Kill::Gone));
        assert!(cgroup_is_empty(&cg));

        std::fs::create_dir_all(&cg).unwrap();
        std::fs::write(cg.join("cgroup.events"), "populated 1\n").unwrap();
        assert!(matches!(kill_cgroup(&cg), Kill::Sent));
        assert!(!cgroup_is_empty(&cg));
        std::fs::write(cg.join("cgroup.events"), "populated 0\n").unwrap();
        assert!(cgroup_is_empty(&cg));

        // It is there and cannot be looked into: neither gone nor empty.
        chmod(cg.parent().unwrap(), 0o000);
        let kill = kill_cgroup(&cg);
        let empty = cgroup_is_empty(&cg);
        chmod(cg.parent().unwrap(), 0o700);
        assert!(matches!(kill, Kill::Failed(_)), "{kill:?}");
        assert!(!empty);
    }
}
