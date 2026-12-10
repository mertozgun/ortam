use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const AF_VSOCK: libc::c_int = 40;
const VMADDR_CID_ANY: u32 = 0xFFFF_FFFF;
const GUEST_CONTROL_PORT: u32 = 500;
const FIFREEZE: libc::c_ulong = 0xC004_5877;
const FITHAW: libc::c_ulong = 0xC004_5878;

#[repr(C)]
struct SockAddrVm {
    svm_family: libc::sa_family_t,
    svm_reserved1: u16,
    svm_port: u32,
    svm_cid: u32,
    svm_flags: u8,
    svm_zero: [u8; 3],
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request {
    Ping,
    Exec {
        argv: Vec<String>,
        #[serde(default)]
        cwd: Option<String>,
        #[serde(default)]
        env: HashMap<String, String>,
        #[serde(default)]
        as_root: bool,
        #[serde(default)]
        timeout_ms: Option<u64>,
    },
    Freeze {
        #[serde(default = "default_watchdog_ms")]
        watchdog_ms: u64,
    },
    Thaw,
    PutCredential {
        client: String,
        filename: String,
        content: String,
        #[serde(default)]
        extra_settings: Option<(String, String)>,
    },
    RemoveCredential {
        client: String,
    },
    TcpProxy {
        host: String,
        port: u16,
    },
    Shutdown,
}

fn default_watchdog_ms() -> u64 {
    5000
}

#[derive(Serialize)]
struct Response {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stdout: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stderr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    info: Option<serde_json::Value>,
}

impl Response {
    fn ok_info(info: serde_json::Value) -> Self {
        Self {
            ok: true,
            error: None,
            exit_code: None,
            stdout: None,
            stderr: None,
            duration_ms: None,
            info: Some(info),
        }
    }
    fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            exit_code: None,
            stdout: None,
            stderr: None,
            duration_ms: None,
            info: None,
        }
    }
}

struct FreezeState {
    frozen: bool,
    generation: u64,
    watchdog_thawed: bool,
    last_thaw_ms: Option<u64>,
}

struct FreezeController {
    root_fd: RawFd,
    state: Mutex<FreezeState>,
    cvar: Condvar,
}

impl FreezeController {
    fn new() -> std::io::Result<Arc<Self>> {
        let root_file = File::open("/")?;
        let root_fd = root_file.as_raw_fd();
        std::mem::forget(root_file); // keep fd open for lifetime of daemon
        Ok(Arc::new(Self {
            root_fd,
            state: Mutex::new(FreezeState {
                frozen: false,
                generation: 0,
                watchdog_thawed: false,
                last_thaw_ms: None,
            }),
            cvar: Condvar::new(),
        }))
    }

    fn freeze(self: &Arc<Self>, watchdog_ms: u64) -> Result<(), String> {
        let mut st = self.state.lock().unwrap();
        if st.frozen {
            return Err("already frozen".into());
        }
        let mut arg: libc::c_int = 0;
        let rc = unsafe { libc::ioctl(self.root_fd, FIFREEZE, &mut arg) };
        if rc != 0 {
            return Err(format!("FIFREEZE failed: {}", std::io::Error::last_os_error()));
        }
        st.frozen = true;
        st.generation += 1;
        st.watchdog_thawed = false;
        let gen = st.generation;
        drop(st);

        // Watchdog thread runs purely in RAM (never touches rootfs while frozen).
        let ctrl = Arc::clone(self);
        let started = Instant::now();
        thread::spawn(move || {
            let mut st = ctrl.state.lock().unwrap();
            let timeout = Duration::from_millis(watchdog_ms);
            while st.frozen && st.generation == gen {
                let elapsed = started.elapsed();
                if elapsed >= timeout {
                    let mut thaw_arg: libc::c_int = 0;
                    unsafe {
                        libc::ioctl(ctrl.root_fd, FITHAW, &mut thaw_arg);
                    }
                    st.frozen = false;
                    st.watchdog_thawed = true;
                    st.last_thaw_ms = Some(started.elapsed().as_millis() as u64);
                    break;
                }
                let rem = timeout - elapsed;
                let (new_st, _) = ctrl.cvar.wait_timeout(st, rem).unwrap();
                st = new_st;
            }
        });
        Ok(())
    }

    fn thaw(&self) -> Result<serde_json::Value, String> {
        let mut st = self.state.lock().unwrap();
        if !st.frozen {
            return Ok(serde_json::json!({
                "already_thawed": true,
                "watchdog_thawed": st.watchdog_thawed,
                "last_thaw_ms": st.last_thaw_ms,
            }));
        }
        let mut arg: libc::c_int = 0;
        let rc = unsafe { libc::ioctl(self.root_fd, FITHAW, &mut arg) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINVAL) {
                return Err(format!("FITHAW failed: {err}"));
            }
        }
        st.frozen = false;
        self.cvar.notify_all();
        Ok(serde_json::json!({
            "already_thawed": false,
            "watchdog_thawed": false,
        }))
    }
}

fn bind_vsock(port: u32) -> std::io::Result<RawFd> {
    let fd = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let addr = SockAddrVm {
        svm_family: AF_VSOCK as libc::sa_family_t,
        svm_reserved1: 0,
        svm_port: port,
        svm_cid: VMADDR_CID_ANY,
        svm_flags: 0,
        svm_zero: [0; 3],
    };
    let rc = unsafe {
        libc::bind(
            fd,
            &addr as *const SockAddrVm as *const libc::sockaddr,
            std::mem::size_of::<SockAddrVm>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(e);
    }
    let rc = unsafe { libc::listen(fd, 128) };
    if rc != 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(e);
    }
    Ok(fd)
}

fn ensure_tmpfs_dir(path: &str, uid: u32, gid: u32) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| format!("mkdir {path}: {e}"))?;
    let mounts = fs::read_to_string("/proc/mounts").unwrap_or_default();
    let already_mounted = mounts.lines().any(|l| {
        let mut parts = l.split_whitespace();
        let _src = parts.next();
        let target = parts.next();
        let fstype = parts.next();
        target == Some(path) && fstype == Some("tmpfs")
    });
    if !already_mounted {
        let status = Command::new("mount")
            .args([
                "-t",
                "tmpfs",
                "-o",
                &format!("size=16m,mode=0700,uid={uid},gid={gid},nosuid,nodev,noexec"),
                "tmpfs",
                path,
            ])
            .status()
            .map_err(|e| format!("mount tmpfs {path}: {e}"))?;
        if !status.success() {
            return Err(format!("mount tmpfs {path} exited {status}"));
        }
    }
    Ok(())
}

fn handle_put_credential(
    client: &str,
    filename: &str,
    content: &str,
    extra_settings: Option<(String, String)>,
) -> Response {
    if !matches!(client, "claude" | "codex") {
        return Response::err("unsupported client");
    }
    if filename.contains('/') || filename.contains("..") || filename.is_empty() {
        return Response::err("invalid filename");
    }
    let base = format!("/run/ortam/{client}");
    if let Err(e) = fs::create_dir_all("/run/ortam") {
        return Response::err(format!("mkdir /run/ortam: {e}"));
    }
    let _ = fs::set_permissions("/run/ortam", fs::Permissions::from_mode(0o755));
    if let Err(e) = ensure_tmpfs_dir(&base, 1000, 1000) {
        return Response::err(e);
    }
    let target = format!("{base}/{filename}");
    let tmp = format!("{base}/.{filename}.tmp");
    if let Err(e) = fs::write(&tmp, content.as_bytes()) {
        return Response::err(format!("write {tmp}: {e}"));
    }
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    unsafe {
        let c_tmp = std::ffi::CString::new(tmp.as_str()).unwrap();
        libc::chown(c_tmp.as_ptr(), 1000, 1000);
    }
    if let Err(e) = fs::rename(&tmp, &target) {
        return Response::err(format!("rename {target}: {e}"));
    }
    if let Some((spath, scontent)) = extra_settings {
        if spath.starts_with("/run/ortam/") {
            if let Err(e) = fs::write(&spath, scontent.as_bytes()) {
                return Response::err(format!("write {spath}: {e}"));
            }
            let _ = fs::set_permissions(&spath, fs::Permissions::from_mode(0o644));
        }
    }
    Response::ok_info(serde_json::json!({ "path": target }))
}

fn handle_remove_credential(client: &str) -> Response {
    if !matches!(client, "claude" | "codex") {
        return Response::err("unsupported client");
    }
    let base = format!("/run/ortam/{client}");
    if Path::new(&base).exists() {
        if let Ok(entries) = fs::read_dir(&base) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    let _ = fs::remove_dir_all(&p);
                } else {
                    let _ = fs::remove_file(&p);
                }
            }
        }
    }
    if client == "claude" {
        let _ = fs::remove_file("/run/ortam/claude-settings.json");
    }
    Response::ok_info(serde_json::json!({ "removed": client }))
}

fn handle_exec(
    argv: Vec<String>,
    cwd: Option<String>,
    env: HashMap<String, String>,
    as_root: bool,
    timeout_ms: Option<u64>,
) -> Response {
    if argv.is_empty() {
        return Response::err("empty argv");
    }
    let started = Instant::now();
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..]);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    let default_cwd = if as_root { "/root" } else { "/home/developer" };
    cmd.current_dir(cwd.as_deref().unwrap_or(default_cwd));
    cmd.env(
        "PATH",
        "/home/developer/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/run/ortam-clients/bin",
    );
    cmd.env("HOME", if as_root { "/root" } else { "/home/developer" });
    cmd.env("USER", if as_root { "root" } else { "developer" });
    cmd.env("CLAUDE_SECURESTORAGE_CONFIG_DIR", "/run/ortam/claude");
    cmd.env("CODEX_HOME", "/run/ortam/codex");
    cmd.env("DISABLE_AUTOUPDATER", "1");
    cmd.env("DISABLE_INSTALLATION_CHECKS", "1");
    for (k, v) in env {
        cmd.env(k, v);
    }
    unsafe {
        cmd.pre_exec(move || {
            // CRITICAL: Child commands must NEVER inherit ortam-guest's -1000 OOM immunity or mlockall!
            let _ = libc::munlockall();
            let fd = libc::open(
                b"/proc/self/oom_score_adj\0".as_ptr() as *const libc::c_char,
                libc::O_WRONLY,
            );
            if fd >= 0 {
                let val = b"0\n";
                let _ = libc::write(fd, val.as_ptr() as *const libc::c_void, val.len());
                libc::close(fd);
            }
            if !as_root {
                let mut groups: [libc::gid_t; 3] = [1000, 27, 999];
                if let Ok(content) = fs::read_to_string("/etc/group") {
                    let mut gids = vec![1000u32];
                    for line in content.lines() {
                        let parts: Vec<&str> = line.split(':').collect();
                        if parts.len() >= 4 {
                            let members: Vec<&str> = parts[3].split(',').collect();
                            if members.contains(&"developer") {
                                if let Ok(g) = parts[2].parse::<u32>() {
                                    if !gids.contains(&g) {
                                        gids.push(g);
                                    }
                                }
                            }
                        }
                    }
                    libc::setgroups(gids.len(), gids.as_ptr());
                } else {
                    libc::setgroups(groups.len(), groups.as_mut_ptr());
                }
                if libc::setgid(1000) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setuid(1000) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return Response::err(format!("spawn failed: {e}")),
    };

    let mut out_pipe = child.stdout.take().unwrap();
    let mut err_pipe = child.stderr.take().unwrap();
    let t_out = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out_pipe.read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    });
    let t_err = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = err_pipe.read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    });

    let status = if let Some(ms) = timeout_ms {
        let deadline = Instant::now() + Duration::from_millis(ms);
        loop {
            match child.try_wait() {
                Ok(Some(st)) => break Ok(Some(st)),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break Ok(None);
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Err(e) => break Err(e),
            }
        }
    } else {
        child.wait().map(Some)
    };

    let stdout = t_out.join().unwrap_or_default();
    let stderr = t_err.join().unwrap_or_default();
    let duration_ms = started.elapsed().as_millis() as u64;

    match status {
        Ok(Some(st)) => Response {
            ok: true,
            error: None,
            exit_code: Some(st.code().unwrap_or(-1)),
            stdout: Some(stdout),
            stderr: Some(stderr),
            duration_ms: Some(duration_ms),
            info: None,
        },
        Ok(None) => Response {
            ok: false,
            error: Some("timed_out".into()),
            exit_code: None,
            stdout: Some(stdout),
            stderr: Some(stderr),
            duration_ms: Some(duration_ms),
            info: None,
        },
        Err(e) => Response::err(format!("wait failed: {e}")),
    }
}

fn handle_client(fd: RawFd, freeze_ctrl: Arc<FreezeController>) {
    let mut stream = unsafe { File::from_raw_fd(fd) };
    let stream_clone = match stream.try_clone() {
        Ok(f) => f,
        Err(_) => return,
    };
    let mut reader = BufReader::new(stream_clone);
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let req: Request = match serde_json::from_str(&line) {
        Ok(r) => r,
        Err(e) => {
            let resp = Response::err(format!("bad json: {e}"));
            let _ = writeln!(stream, "{}", serde_json::to_string(&resp).unwrap());
            return;
        }
    };

    match req {
        Request::TcpProxy { host, port } => {
            match std::net::TcpStream::connect((host.as_str(), port)) {
                Ok(mut tcp) => {
                    let _ = tcp.set_nodelay(true);
                    let resp = Response::ok_info(serde_json::json!({ "proxy": "ready" }));
                    if writeln!(stream, "{}", serde_json::to_string(&resp).unwrap()).is_err() {
                        return;
                    }
                    let _ = stream.flush();
                    let mut tcp_r = match tcp.try_clone() {
                        Ok(t) => t,
                        Err(_) => return,
                    };
                    let mut vsock_w = match stream.try_clone() {
                        Ok(s) => s,
                        Err(_) => return,
                    };
                    let t1 = thread::spawn(move || {
                        let _ = std::io::copy(&mut tcp_r, &mut vsock_w);
                        let _ = unsafe { libc::shutdown(vsock_w.as_raw_fd(), libc::SHUT_WR) };
                    });
                    let _ = std::io::copy(&mut reader, &mut tcp);
                    let _ = tcp.shutdown(std::net::Shutdown::Write);
                    let _ = t1.join();
                }
                Err(e) => {
                    let resp = Response::err(format!("tcp connect failed: {e}"));
                    let _ = writeln!(stream, "{}", serde_json::to_string(&resp).unwrap());
                }
            }
            return;
        }
        Request::Ping => {
            let kernel = fs::read_to_string("/proc/version").unwrap_or_default();
            let uptime = fs::read_to_string("/proc/uptime").unwrap_or_default();
            let oom_adj = fs::read_to_string("/proc/self/oom_score_adj").unwrap_or_default();
            let st = freeze_ctrl.state.lock().unwrap();
            let resp = Response::ok_info(serde_json::json!({
                "pid": std::process::id(),
                "kernel": kernel.trim(),
                "uptime": uptime.trim(),
                "oom_score_adj": oom_adj.trim(),
                "frozen": st.frozen,
                "watchdog_thawed": st.watchdog_thawed,
                "last_thaw_ms": st.last_thaw_ms,
            }));
            let _ = writeln!(stream, "{}", serde_json::to_string(&resp).unwrap());
        }
        Request::Exec {
            argv,
            cwd,
            env,
            as_root,
            timeout_ms,
        } => {
            let resp = handle_exec(argv, cwd, env, as_root, timeout_ms);
            let _ = writeln!(stream, "{}", serde_json::to_string(&resp).unwrap());
        }
        Request::Freeze { watchdog_ms } => {
            let resp = match freeze_ctrl.freeze(watchdog_ms) {
                Ok(()) => Response::ok_info(serde_json::json!({ "frozen": true, "watchdog_ms": watchdog_ms })),
                Err(e) => Response::err(e),
            };
            let _ = writeln!(stream, "{}", serde_json::to_string(&resp).unwrap());
        }
        Request::Thaw => {
            let resp = match freeze_ctrl.thaw() {
                Ok(v) => Response::ok_info(v),
                Err(e) => Response::err(e),
            };
            let _ = writeln!(stream, "{}", serde_json::to_string(&resp).unwrap());
        }
        Request::PutCredential {
            client,
            filename,
            content,
            extra_settings,
        } => {
            let resp = handle_put_credential(&client, &filename, &content, extra_settings);
            let _ = writeln!(stream, "{}", serde_json::to_string(&resp).unwrap());
        }
        Request::RemoveCredential { client } => {
            let resp = handle_remove_credential(&client);
            let _ = writeln!(stream, "{}", serde_json::to_string(&resp).unwrap());
        }
        Request::Shutdown => {
            let resp = Response::ok_info(serde_json::json!({ "shutting_down": true }));
            let _ = writeln!(stream, "{}", serde_json::to_string(&resp).unwrap());
            let _ = stream.flush();
            let _ = Command::new("/sbin/poweroff").arg("-f").status();
        }
    }
}

fn main() {
    // Protect ourselves from guest OOM and lock pages in RAM so FIFREEZE watchdog never faults on /.
    let _ = fs::write("/proc/self/oom_score_adj", "-1000\n");
    unsafe {
        libc::mlockall(libc::MCL_CURRENT);
    }

    // Prepare /run/ortam tmpfs credential root early.
    let _ = fs::create_dir_all("/run/ortam");
    let _ = fs::set_permissions("/run/ortam", fs::Permissions::from_mode(0o755));

    // If /dev/vdb is attached (read-only erofs client bundle), mount at /run/ortam-clients.
    if Path::new("/dev/vdb").exists() {
        let _ = fs::create_dir_all("/run/ortam-clients");
        let _ = Command::new("mount")
            .args(["-t", "erofs", "-o", "ro,nosuid,nodev", "/dev/vdb", "/run/ortam-clients"])
            .status();
    }

    // Also try mounting /run/ortam/claude & /run/ortam/codex tmpfs dirs upfront.
    let _ = ensure_tmpfs_dir("/run/ortam/claude", 1000, 1000);
    let _ = ensure_tmpfs_dir("/run/ortam/codex", 1000, 1000);

    // Ensure managed-settings drop-in directory and symlink for Claude API keys exist.
    let _ = fs::create_dir_all("/etc/claude-code/managed-settings.d");
    let dropin = Path::new("/etc/claude-code/managed-settings.d/ortam.json");
    if !dropin.exists() && dropin.symlink_metadata().is_err() {
        let _ = std::os::unix::fs::symlink("/run/ortam/claude-settings.json", dropin);
    }

    let freeze_ctrl = FreezeController::new().expect("open root fd");
    let listen_fd = bind_vsock(GUEST_CONTROL_PORT).expect("bind vsock port 500");

    // Touch /run/ortam-guest.ready for observability.
    let _ = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open("/run/ortam-guest.ready");

    loop {
        let client_fd = unsafe {
            libc::accept4(
                listen_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        if client_fd < 0 {
            continue;
        }
        let fc = Arc::clone(&freeze_ctrl);
        thread::spawn(move || handle_client(client_fd, fc));
    }
}
