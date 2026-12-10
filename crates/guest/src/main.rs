//! `ortam-guest`: the daemon inside a Sandbox VM. It listens on AF_VSOCK port 500, or on a
//! Unix socket (`--unix-socket`) in tests, and serves the framed protocol of
//! `ortam_proto::vsock`:
//!
//! - Executions: an argv run in `/sys/fs/cgroup/ortam-exec/exec-<id>` with
//!   `oom_score_adj = 0`, its output streamed, ended by `cgroup.kill` on cancel or timeout,
//!   and reported with its exit code or signal and whether the OOM killer ended it
//!   (`memory.events.local`).
//! - SSH channels, many per connection:
//!   * a PTY whose master has exactly one owner, so closing the channel or the connection
//!     closes it and the shell gets `SIGHUP` at once (a daemonized `tmux` survives);
//!   * `exec` and `sftp` on pipes, and `direct-tcpip` (`ssh -L`), tracked per `conn_id`;
//!   * flow control per channel in both directions, so one stalled channel blocks no other;
//!   * a cgroup per connection and per session channel, and `RevokeAck { processes_ended }`
//!     for a revoked connection.
//! - `Sync`: one `libc::sync()`. Filesystems are never frozen.
//! - Memory: when memory stays low (little available, and the guest stalls or reads files
//!   back), the user's process with the highest `oom_score` is
//!   ended before the guest thrashes (`oom`); an Execution that loses a process so ends as
//!   if the kernel's OOM killer had ended it.
//! - `ortam-guest early` and `ortam-guest network`: what the base image runs of it during boot
//!   (`boot`).
//! - Credentials: written to tmpfs (`0700` directories, `0600` files, handed to the developer
//!   when ortam-guest runs as root) and withdrawn again.

mod boot;
// Not used where there are no cgroups to pick from.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod oom;
mod pty;

/// In place of musl's allocator, which made SSH downloads a quarter slower.
#[cfg(all(target_env = "musl", not(test)))]
#[global_allocator]
static ALLOCATOR: dlmalloc::GlobalDlmalloc = dlmalloc::GlobalDlmalloc;

use anyhow::{Context, Result, bail};
use ortam_proto::vsock::{
    Frame, FrameKind, GuestReq, GuestResp, PtySpec, SshSessionMode, read_frame, write_frame,
};
use pty::{
    DEVELOPER_GID, DEVELOPER_UID, Kill, PreExecPlan, cgroup_is_empty, cgroup_oom_killed,
    cleanup_cgroup, create_cgroup, kill_cgroup, open_pty, resize_pty, resolve_developer_identity,
    safe_name, signal_name, validate_rel_path,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UnixListener};
use tokio::sync::{Notify, mpsc, watch};
use tracing::{info, warn};

#[cfg(target_os = "linux")]
const VSOCK_PORT: u32 = 500;
/// The directories every process gets on its `PATH`. The tools a node may deliver come last, so
/// a copy installed in the Sandbox wins.
const SYSTEM_PATH: &str =
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/run/ortam-tools/bin";
const CGROUP_MOUNT: &str = "/sys/fs/cgroup";
const EXEC_CGROUP_DIR: &str = "ortam-exec";
const SSH_CGROUP_DIR: &str = "ortam-ssh";
const SUBTREE_CONTROLLERS: &[u8] = b"+memory +pids +cpu\n";
/// How long a revocation waits for the killed processes to be gone before it answers that
/// their end is not confirmed. `cgroup.kill` sends SIGKILL at once, so an empty cgroup is a
/// matter of milliseconds unless a process is stuck in the kernel; `ortam-ssh` waits two
/// seconds for the answer, and this has to stay below that.
const PROCESSES_GONE_WAIT: std::time::Duration = std::time::Duration::from_secs(1);
const PROCESSES_GONE_POLL: std::time::Duration = std::time::Duration::from_millis(10);

/// The most stdin bytes queued for one channel, four times the 1 MiB SSH window `ortam-ssh`
/// gives a channel. It is a budget in bytes: a client that keeps to the window stays within
/// it however small its packets, and a push that would take the queue over it ends the
/// channel.
const MAX_CHANNEL_STDIN_BYTES: usize = 4 * 1024 * 1024;
/// How long a pipe is still read after its process exited without a timeout, while a
/// descendant may hold it open. Each read restarts the wait.
const ORPHAN_PIPE_DRAIN_GRACE_MS: u64 = 2000;
/// The same wait for a PTY, which a daemonized `tmux` keeps open.
const PTY_IDLE_GRACE: std::time::Duration = std::time::Duration::from_millis(200);
/// The output an SSH channel may send before `ortam-ssh` grants more. Without it one stalled
/// channel (such as `ssh -L`) would block every other channel on the connection.
const SSH_OUTPUT_WINDOW_INIT: usize = 256 * 1024;
/// The most bytes read from, or written to, a process in one step.
const IO_CHUNK_BYTES: usize = 32 * 1024;
/// Frames queued for the host before the tasks producing them wait.
const OUT_QUEUE_FRAMES: usize = 1024;
const DIRECT_TCPIP_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// The `PATH` of a process. The developer's own programs come first, as Ubuntu's `~/.profile` has
/// it in a login shell. `/tmp`, the home of a developer who has none, is everyone's.
fn default_path(home: &str, as_root: bool) -> String {
    if as_root || home == "/tmp" {
        SYSTEM_PATH.to_owned()
    } else {
        format!("{home}/.local/bin:{SYSTEM_PATH}")
    }
}

/// Where this guest keeps credentials and cgroups, and whom it hands credentials to. Tests
/// point it at temporary directories.
#[derive(Clone)]
struct Env {
    cred_root: PathBuf,
    /// The cgroup v2 mount, when children are put in cgroups: as root on Linux.
    cgroup_base: Option<PathBuf>,
    /// Whom credential files and directories are given to: the developer, when this process
    /// is root.
    cred_owner: Option<(libc::uid_t, libc::gid_t)>,
}

impl Env {
    fn of_this_process(cred_root: PathBuf) -> Self {
        let root = unsafe { libc::geteuid() } == 0;
        Self {
            cred_root,
            cgroup_base: (root && cfg!(target_os = "linux")).then(|| PathBuf::from(CGROUP_MOUNT)),
            cred_owner: root.then_some((DEVELOPER_UID, DEVELOPER_GID)),
        }
    }

    fn exec_cgroup(&self, exec_id: &str) -> Option<PathBuf> {
        let base = self.cgroup_base.as_ref()?;
        Some(
            base.join(EXEC_CGROUP_DIR)
                .join(format!("exec-{}", safe_name(exec_id))),
        )
    }

    fn conn_cgroup(&self, conn_id: &str) -> Option<PathBuf> {
        let base = self.cgroup_base.as_ref()?;
        Some(
            base.join(SSH_CGROUP_DIR)
                .join(format!("conn-{}", safe_name(conn_id))),
        )
    }
}

/// Looks every `PROCESSES_GONE_POLL` until `gone` says yes; false after `PROCESSES_GONE_WAIT`.
async fn processes_gone(gone: impl Fn() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + PROCESSES_GONE_WAIT;
    loop {
        if gone() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(PROCESSES_GONE_POLL).await;
    }
}

/// Registers a descriptor with the runtime.
fn async_fd(fd: OwnedFd) -> std::io::Result<AsyncFd<OwnedFd>> {
    // SAFETY: an `OwnedFd` is an open descriptor, and it stays open and the same until it is
    // dropped, which the `AsyncFd` that owns it does only when it is dropped itself.
    Ok(unsafe { AsyncFd::register(fd) }?)
}

/// Queues a control reply for the host. The send fails only when the connection is gone, and
/// then nobody is left to tell.
async fn reply(out_tx: &mpsc::Sender<Frame>, stream_id: u32, resp: GuestResp) -> Result<()> {
    let _ = out_tx.send(Frame::control(stream_id, &resp)?).await;
    Ok(())
}

async fn reply_error(out_tx: &mpsc::Sender<Frame>, stream_id: u32, message: String) -> Result<()> {
    reply(out_tx, stream_id, GuestResp::Error { message }).await
}

/// The output credit of one channel, granted by `ortam-ssh` with `FrameKind::OutputWindowAdjust`.
struct OutputCredit {
    avail: Mutex<usize>,
    notify: Notify,
}

impl OutputCredit {
    fn new(initial: usize) -> Arc<Self> {
        Arc::new(Self {
            avail: Mutex::new(initial),
            notify: Notify::new(),
        })
    }

    fn add(&self, granted: usize) {
        let mut g = self.avail.lock().unwrap();
        *g = g.saturating_add(granted);
        self.notify.notify_waiters();
    }

    fn available(&self) -> usize {
        *self.avail.lock().unwrap()
    }

    fn try_take(&self, max_bytes: usize) -> usize {
        let mut g = self.avail.lock().unwrap();
        let take = (*g).min(max_bytes);
        *g -= take;
        take
    }

    /// Waits for credit and takes up to `max_bytes` of it. `None` when the channel is cancelled.
    async fn acquire(&self, max_bytes: usize, cancel: &mut watch::Receiver<bool>) -> Option<usize> {
        loop {
            if *cancel.borrow() {
                return None;
            }
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut g = self.avail.lock().unwrap();
                if *g > 0 {
                    let take = (*g).min(max_bytes);
                    *g -= take;
                    return Some(take);
                }
            }
            tokio::select! {
                _ = cancel.changed() => return None,
                _ = notified => {}
            }
        }
    }

    /// Gives back credit that was taken and not used, as after a short read.
    fn release(&self, unused: usize) {
        if unused > 0 {
            self.add(unused);
        }
    }
}

/// The stdin bytes waiting for one channel's process: one byte queue, whatever the size of the
/// frames that filled it, bounded by `MAX_CHANNEL_STDIN_BYTES`. `recv` is cancel-safe.
struct StdinQueue {
    inner: Mutex<StdinState>,
    notify: Notify,
}

#[derive(Default)]
struct StdinState {
    bytes: std::collections::VecDeque<u8>,
    closed: bool,
}

impl StdinQueue {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::default(),
            notify: Notify::new(),
        })
    }

    /// False when the queue is closed or `data` does not fit.
    fn push(&self, data: &[u8]) -> bool {
        let mut state = self.inner.lock().unwrap();
        if state.closed || state.bytes.len().saturating_add(data.len()) > MAX_CHANNEL_STDIN_BYTES {
            return false;
        }
        state.bytes.extend(data);
        drop(state);
        self.notify.notify_one();
        true
    }

    fn close(&self) {
        self.inner.lock().unwrap().closed = true;
        self.notify.notify_waiters();
    }

    /// The next bytes, at most `IO_CHUNK_BYTES`; `None` once the queue is closed and empty.
    async fn recv(&self) -> Option<Vec<u8>> {
        loop {
            // Registered before the state is looked at, so a push in between is not missed.
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = self.inner.lock().unwrap();
                if !state.bytes.is_empty() {
                    let take = state.bytes.len().min(IO_CHUNK_BYTES);
                    return Some(state.bytes.drain(..take).collect());
                }
                if state.closed {
                    return None;
                }
            }
            notified.await;
        }
    }
}

struct ChannelHandle {
    conn_id: Option<String>,
    stdin_q: Option<Arc<StdinQueue>>,
    /// Set for SSH channels; an Execution's output is not limited by credit.
    out_credit: Option<Arc<OutputCredit>>,
    /// The PTY master. Its descriptor closes, and the shell gets `SIGHUP`, when this handle
    /// and the channel's I/O task have both let go of it.
    pty_master: Option<Arc<AsyncFd<OwnedFd>>>,
    cancel: watch::Sender<bool>,
    cgroup_path: Option<PathBuf>,
    /// The child's process group, to kill where there is no cgroup (tests outside Linux root).
    pgid: Option<i32>,
}

impl ChannelHandle {
    fn trigger_cancel(&mut self) {
        if let Some(q) = self.stdin_q.take() {
            q.close();
        }
        self.pty_master = None;
        let _ = self.cancel.send(true);
    }
}

type ChannelMap = Arc<Mutex<BTreeMap<u32, ChannelHandle>>>;

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ortam_guest=info".into()),
        )
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("early") if args.len() == 1 => return boot::early(),
        Some("network") if args.len() == 1 => return boot::network(),
        _ => {}
    }
    let mut unix_socket: Option<PathBuf> = None;
    let mut cred_root = PathBuf::from("/run/ortam");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--unix-socket" if i + 1 < args.len() => {
                unix_socket = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--cred-root" if i + 1 < args.len() => {
                cred_root = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            // A base image may call for what this build does not have. It must not take that
            // for done, and not start a second daemon either.
            other => bail!("unknown argument '{other}'"),
        }
    }
    serve(unix_socket, cred_root)
}

/// Cancels the Execution whose cgroup is `cg`: what ends now is not ended for memory
/// (`oom::killing`).
fn kill_execution(cg: &Path) -> Kill {
    match cg.strip_prefix(CGROUP_MOUNT) {
        Ok(rel) => oom::killing(&rel.to_string_lossy(), || kill_cgroup(cg), |k| matches!(k, Kill::Sent)),
        Err(_) => kill_cgroup(cg),
    }
}

#[tokio::main]
async fn serve(unix_socket: Option<PathBuf>, cred_root: PathBuf) -> Result<()> {
    let env = Env::of_this_process(cred_root);
    if let Some(base) = &env.cgroup_base {
        init_cgroup_roots(base);
        // A guest out of memory thrashes instead of killing: end the user's biggest process.
        // Only in a Sandbox (over vsock): a test run as root on a host must not end its processes.
        #[cfg(target_os = "linux")]
        if unix_socket.is_none() {
            let base = base.clone();
            if let Err(e) = std::thread::Builder::new().name("memory".into()).spawn(move || oom::watch(base)) {
                tracing::error!(error = %e, "could not start the memory watch; serving without it");
            }
        }
    }

    let Some(sock_path) = unix_socket else {
        #[cfg(target_os = "linux")]
        return serve_vsock(env).await;
        #[cfg(not(target_os = "linux"))]
        bail!("AF_VSOCK is Linux-only; pass --unix-socket <path> on macOS");
    };
    // A socket file left by an earlier run.
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("bind unix socket {}", sock_path.display()))?;
    info!(
        "ortam-guest listening on unix socket {}",
        sock_path.display()
    );
    loop {
        let (stream, _) = listener.accept().await?;
        let env = env.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, env).await {
                warn!("connection ended: {e:#}");
            }
        });
    }
}

/// Creates the two cgroup roots and enables the controllers below them. Failures are ignored
/// here; a request that needs a cgroup fails later if its directory cannot be created.
fn init_cgroup_roots(base: &Path) {
    for dir in [base.join(EXEC_CGROUP_DIR), base.join(SSH_CGROUP_DIR)] {
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(base.join("cgroup.subtree_control"), SUBTREE_CONTROLLERS);
        let _ = std::fs::write(dir.join("cgroup.subtree_control"), SUBTREE_CONTROLLERS);
    }
}

#[cfg(target_os = "linux")]
async fn serve_vsock(env: Env) -> Result<()> {
    use std::os::fd::{FromRawFd, IntoRawFd};
    use tracing::error;

    boot::load_vsock();
    let listen_fd =
        unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if listen_fd < 0 {
        return Err(std::io::Error::last_os_error()).context("socket(AF_VSOCK)");
    }
    let addr = libc::sockaddr_vm {
        svm_family: libc::AF_VSOCK as libc::sa_family_t,
        svm_reserved1: 0,
        svm_port: VSOCK_PORT,
        svm_cid: libc::VMADDR_CID_ANY,
        svm_zero: [0; 4],
    };
    let rc = unsafe {
        libc::bind(
            listen_fd,
            &addr as *const libc::sockaddr_vm as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        unsafe { libc::close(listen_fd) };
        return Err(std::io::Error::last_os_error()).context("bind(AF_VSOCK:500)");
    }
    if unsafe { libc::listen(listen_fd, 128) } < 0 {
        unsafe { libc::close(listen_fd) };
        return Err(std::io::Error::last_os_error()).context("listen(AF_VSOCK:500)");
    }
    info!("ortam-guest listening on AF_VSOCK port {VSOCK_PORT}");

    let (tx, mut rx) = mpsc::channel::<OwnedFd>(64);
    std::thread::spawn(move || {
        loop {
            let fd = unsafe {
                libc::accept4(
                    listen_fd,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                )
            };
            if fd < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                error!("vsock accept4 error: {err}");
                std::thread::sleep(std::time::Duration::from_millis(50));
                continue;
            }
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            if tx.blocking_send(owned).is_err() {
                break;
            }
        }
    });

    while let Some(conn_fd) = rx.recv().await {
        let env = env.clone();
        tokio::spawn(async move {
            let std_unix =
                unsafe { std::os::unix::net::UnixStream::from_raw_fd(conn_fd.into_raw_fd()) };
            match tokio::net::UnixStream::from_std(std_unix) {
                Ok(stream) => {
                    if let Err(e) = handle_connection(stream, env).await {
                        warn!("vsock connection ended: {e:#}");
                    }
                }
                Err(e) => warn!("wrap vsock fd failed: {e:#}"),
            }
        });
    }
    Ok(())
}

async fn handle_connection<S>(stream: S, env: Env) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    handle_connection_with_cap(stream, env, OUT_QUEUE_FRAMES).await
}

async fn handle_connection_with_cap<S>(stream: S, env: Env, out_queue_cap: usize) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (out_tx, mut out_rx) = mpsc::channel::<Frame>(out_queue_cap);

    let writer_task = tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            if write_frame(&mut writer, &frame).await.is_err() {
                break;
            }
        }
    });

    let channels: ChannelMap = Arc::new(Mutex::new(BTreeMap::new()));
    let conn_cgroups: Arc<Mutex<BTreeSet<PathBuf>>> = Arc::new(Mutex::new(BTreeSet::new()));
    let mut loop_err: Option<anyhow::Error> = None;

    loop {
        let frame = match read_frame(&mut reader).await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                loop_err = Some(e);
                break;
            }
        };
        match frame.kind {
            FrameKind::Control => {
                let req: GuestReq = match frame.decode_control() {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = reply_error(
                            &out_tx,
                            frame.stream_id,
                            format!("bad control frame: {e}"),
                        )
                        .await;
                        continue;
                    }
                };
                if let Err(e) = dispatch_control(
                    frame.stream_id,
                    req,
                    &out_tx,
                    &channels,
                    &conn_cgroups,
                    &env,
                )
                .await
                {
                    loop_err = Some(e);
                    break;
                }
            }
            FrameKind::DataIn => {
                // Queued without waiting: a process that reads slowly must not stall this loop,
                // which serves every channel of the connection.
                let q_opt = {
                    let guard = channels.lock().unwrap();
                    guard.get(&frame.stream_id).and_then(|h| h.stdin_q.clone())
                };
                if let Some(q) = q_opt {
                    if frame.payload.is_empty() {
                        continue;
                    }
                    if !q.push(&frame.payload) {
                        // The queue is full: this channel and its processes are ended. The other
                        // channels go on.
                        if let Some(mut h) = channels.lock().unwrap().remove(&frame.stream_id) {
                            h.trigger_cancel();
                            if let Some(ref cg) = h.cgroup_path {
                                kill_cgroup(cg);
                            }
                            if let Some(pgid) = h.pgid {
                                unsafe { libc::kill(-pgid, libc::SIGKILL) };
                            }
                        }
                        let _ = reply_error(
                            &out_tx,
                            frame.stream_id,
                            "channel stdin queue limit exceeded".into(),
                        )
                        .await;
                        let _ = out_tx.send(Frame::eof(frame.stream_id)).await;
                    }
                }
            }
            FrameKind::Eof => {
                if let Some(h) = channels.lock().unwrap().get_mut(&frame.stream_id)
                    && let Some(q) = h.stdin_q.take()
                {
                    q.close();
                }
            }
            FrameKind::OutputWindowAdjust => {
                if let Ok(granted) = frame.decode_window_adjust() {
                    let credit = channels
                        .lock()
                        .unwrap()
                        .get(&frame.stream_id)
                        .and_then(|h| h.out_credit.clone());
                    if let Some(c) = credit {
                        c.add(granted as usize);
                    }
                }
            }
            FrameKind::WindowAdjust | FrameKind::DataOut | FrameKind::DataErr => {}
        }
    }

    // However the connection ended, every channel is cancelled, so the PTY masters close and
    // the shells get SIGHUP (a daemonized tmux survives), and the empty `conn-*` cgroups are
    // removed.
    {
        let mut guard = channels.lock().unwrap();
        for h in guard.values_mut() {
            h.trigger_cancel();
        }
        guard.clear();
    }
    for cg in conn_cgroups.lock().unwrap().iter() {
        cleanup_cgroup(cg);
    }
    drop(out_tx);
    let writer_abort = writer_task.abort_handle();
    if tokio::time::timeout(std::time::Duration::from_secs(1), writer_task)
        .await
        .is_err()
    {
        writer_abort.abort();
    }
    if let Some(e) = loop_err {
        return Err(e);
    }
    Ok(())
}

async fn dispatch_control(
    stream_id: u32,
    req: GuestReq,
    out_tx: &mpsc::Sender<Frame>,
    channels: &ChannelMap,
    conn_cgroups: &Arc<Mutex<BTreeSet<PathBuf>>>,
    guest_env: &Env,
) -> Result<()> {
    match req {
        GuestReq::Ping => {
            let pong = GuestResp::Pong {
                version: ortam_proto::protocol::VERSION.into(),
                protocol: ortam_proto::protocol::GUEST_PROTOCOL,
            };
            reply(out_tx, stream_id, pong).await?;
        }
        GuestReq::Sync => {
            let t0 = std::time::Instant::now();
            tokio::task::spawn_blocking(|| unsafe {
                libc::sync();
            })
            .await?;
            let elapsed_ms = t0.elapsed().as_millis() as u64;
            reply(out_tx, stream_id, GuestResp::Synced { elapsed_ms }).await?;
        }
        GuestReq::ExecStart {
            exec_id,
            argv,
            cwd,
            env,
            as_root,
            timeout_ms,
        } => {
            let cg = match create_cgroup(guest_env.exec_cgroup(&exec_id).as_deref()) {
                Ok(cg) => cg,
                Err(e) => {
                    return reply_error(out_tx, stream_id, format!("cgroup setup failed: {e:#}"))
                        .await;
                }
            };
            spawn_pipe_process(
                stream_id,
                None,
                argv,
                cwd,
                env,
                as_root,
                timeout_ms,
                cg,
                out_tx.clone(),
                channels.clone(),
            )
            .await?;
        }
        GuestReq::ExecCancel { exec_id } => {
            // The answer is what happened: `Ok` only when the kill was written, or when no
            // cgroup of that Execution is left to kill.
            let resp = match guest_env.exec_cgroup(&exec_id) {
                None => GuestResp::Error {
                    message: "cancel failed: this guest runs Executions without cgroups".into(),
                },
                Some(cg) => match kill_execution(&cg) {
                    Kill::Sent => GuestResp::Ok {
                        detail: Some("cgroup.kill sent".into()),
                    },
                    Kill::Gone => GuestResp::Ok {
                        detail: Some("no such Execution is running".into()),
                    },
                    Kill::Failed(e) => GuestResp::Error {
                        message: format!("cancel failed: cgroup.kill in {}: {e}", cg.display()),
                    },
                },
            };
            reply(out_tx, stream_id, resp).await?;
        }
        GuestReq::SshOpenSession {
            conn_id,
            mode,
            pty,
            env,
        } => {
            let conn_cg = guest_env.conn_cgroup(&conn_id);
            let conn_created = match create_cgroup(conn_cg.as_deref()) {
                Ok(c) => c,
                Err(e) => {
                    return reply_error(
                        out_tx,
                        stream_id,
                        format!("connection cgroup setup failed: {e:#}"),
                    )
                    .await;
                }
            };
            if let Some(created) = conn_created {
                let _ = std::fs::write(created.join("cgroup.subtree_control"), SUBTREE_CONTROLLERS);
                conn_cgroups.lock().unwrap().insert(created);
            }
            let chan_cg_path = conn_cg.map(|cg| cg.join(format!("chan-{stream_id}")));
            let chan_cg = match create_cgroup(chan_cg_path.as_deref()) {
                Ok(cg) => cg,
                Err(e) => {
                    return reply_error(
                        out_tx,
                        stream_id,
                        format!("channel cgroup setup failed: {e:#}"),
                    )
                    .await;
                }
            };

            let argv = match mode {
                SshSessionMode::Shell => vec!["/bin/bash".into(), "-l".into()],
                SshSessionMode::Exec { command } => {
                    vec!["/bin/bash".into(), "-lc".into(), command]
                }
                SshSessionMode::Sftp => {
                    let sftp = if Path::new("/usr/lib/openssh/sftp-server").exists() {
                        "/usr/lib/openssh/sftp-server"
                    } else if Path::new("/usr/libexec/sftp-server").exists() {
                        "/usr/libexec/sftp-server"
                    } else {
                        "/usr/lib/sftp-server"
                    };
                    vec![sftp.into()]
                }
            };

            if let Some(pty_spec) = pty {
                spawn_pty_process(
                    stream_id,
                    conn_id,
                    argv,
                    env,
                    pty_spec,
                    chan_cg,
                    out_tx.clone(),
                    channels.clone(),
                )
                .await?;
            } else {
                spawn_pipe_process(
                    stream_id,
                    Some(conn_id),
                    argv,
                    None,
                    env,
                    false,
                    None,
                    chan_cg,
                    out_tx.clone(),
                    channels.clone(),
                )
                .await?;
            }
        }
        GuestReq::SshPtyResize {
            cols,
            rows,
            pixel_w,
            pixel_h,
        } => {
            // The clone keeps the descriptor open for the length of the ioctl.
            let pty_opt = channels
                .lock()
                .unwrap()
                .get(&stream_id)
                .and_then(|h| h.pty_master.clone());
            if let Some(pty) = pty_opt {
                // A failed resize leaves the old size; the request has no reply to carry it.
                let _ = resize_pty(pty.as_raw_fd(), cols, rows, pixel_w, pixel_h);
            }
        }
        GuestReq::SshOpenDirectTcpip {
            conn_id,
            host,
            port,
        } => {
            // The connect runs in its own task: an address that never answers must not hold
            // up the other channels. Its outcome reaches the host as a reply on the channel.
            let out_tx = out_tx.clone();
            let channels = channels.clone();
            tokio::spawn(async move {
                let _ = spawn_direct_tcpip(stream_id, conn_id, host, port, out_tx, channels).await;
            });
        }
        GuestReq::SshCloseChannel {
            kill_cgroup: do_kill,
        } => {
            let removed = channels.lock().unwrap().remove(&stream_id);
            if let Some(mut h) = removed {
                h.trigger_cancel();
                if do_kill && let Some(cg) = h.cgroup_path {
                    kill_cgroup(&cg);
                }
            }
        }
        GuestReq::SshRevokeConn { conn_id } => {
            let matching_handles: Vec<ChannelHandle> = {
                let mut guard = channels.lock().unwrap();
                let sids: Vec<u32> = guard
                    .iter()
                    .filter(|(_, h)| h.conn_id.as_deref() == Some(conn_id.as_str()))
                    .map(|(&sid, _)| sid)
                    .collect();
                sids.into_iter()
                    .filter_map(|sid| guard.remove(&sid))
                    .collect()
            };
            let mut groups_killed = true;
            let mut groups = Vec::new();
            for mut h in matching_handles {
                h.trigger_cancel();
                if let Some(pgid) = h.pgid {
                    groups.push(pgid);
                    let rc = unsafe { libc::kill(-pgid, libc::SIGKILL) };
                    if rc != 0
                        && std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
                    {
                        groups_killed = false;
                    }
                }
            }
            // `processes_ended` is a fact, not a hope: true only once the processes are seen
            // to be gone, within `PROCESSES_GONE_WAIT`. With cgroups that is the connection's
            // cgroup being empty after `cgroup.kill`, which also covers a process that left
            // its process group. Without them (tests) the process groups are all there is to
            // go by.
            let processes_ended = match guest_env.conn_cgroup(&conn_id) {
                Some(cg) => {
                    kill_cgroup(&cg).done() && processes_gone(|| cgroup_is_empty(&cg)).await
                }
                None => {
                    let no_group_left = || {
                        groups
                            .iter()
                            .all(|pgid| unsafe { libc::kill(-pgid, 0) } != 0)
                    };
                    groups_killed && processes_gone(no_group_left).await
                }
            };
            reply(out_tx, stream_id, GuestResp::RevokeAck { processes_ended }).await?;
        }
        GuestReq::CredDeliver { client, files } => {
            let resp = match deliver_creds_safe(
                &guest_env.cred_root,
                guest_env.cred_owner,
                &client,
                &files,
            ) {
                Ok(()) => GuestResp::Ok { detail: None },
                Err(e) => GuestResp::Error {
                    message: format!("cred_deliver failed: {e:#}"),
                },
            };
            reply(out_tx, stream_id, resp).await?;
        }
        GuestReq::CredWithdraw { client } => {
            // `Ok` means the credentials are gone. A removal that failed part of the way is
            // an error; asking again removes what is left.
            let dir = guest_env.cred_root.join(safe_name(&client));
            let resp = match std::fs::remove_dir_all(&dir) {
                Ok(()) => GuestResp::Ok { detail: None },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    GuestResp::Ok { detail: None }
                }
                Err(e) => GuestResp::Error {
                    message: format!("cred_withdraw failed: {e}"),
                },
            };
            reply(out_tx, stream_id, resp).await?;
        }
    }
    Ok(())
}

/// Writes credential files below `cred_root/<client>` so that nothing the developer controls
/// can send them to the persistent disk:
/// - As root on Linux, `cred_root` and every directory below it must be on tmpfs (`fstatfs`).
/// - Every path component is opened relative to its parent's descriptor with
///   `O_DIRECTORY | O_NOFOLLOW`, so a symlink planted by the developer is refused, not
///   followed.
/// - Each file is written to a new temporary file (`O_CREAT | O_EXCL | O_NOFOLLOW`, `0600`)
///   in the directory just opened and put in place with `renameat`.
fn deliver_creds_safe(
    cred_root: &Path,
    owner: Option<(libc::uid_t, libc::gid_t)>,
    client: &str,
    files: &BTreeMap<String, String>,
) -> Result<()> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd;

    std::fs::create_dir_all(cred_root)?;
    let root_c = CString::new(cred_root.to_string_lossy().as_bytes())?;
    let root_fd = unsafe {
        OwnedFd::from_raw_fd({
            let fd = libc::open(
                root_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            );
            if fd < 0 {
                return Err(std::io::Error::last_os_error())
                    .context("open cred_root (O_DIRECTORY|O_NOFOLLOW)");
            }
            fd
        })
    };

    #[cfg(target_os = "linux")]
    if unsafe { libc::geteuid() } == 0 {
        let mut stfs: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatfs(root_fd.as_raw_fd(), &mut stfs) } != 0 {
            return Err(std::io::Error::last_os_error()).context("fstatfs cred_root");
        }
        if stfs.f_type as i64 != libc::TMPFS_MAGIC as i64 {
            anyhow::bail!(
                "refusing credential delivery: cred_root is not tmpfs (f_type=0x{:x})",
                stfs.f_type
            );
        }
    }

    fn ensure_subdir_fd(
        parent_fd: i32,
        name: &str,
        owner: Option<(libc::uid_t, libc::gid_t)>,
    ) -> Result<OwnedFd> {
        let cname = CString::new(name)?;
        let rc = unsafe { libc::mkdirat(parent_fd, cname.as_ptr(), 0o700) };
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(e).with_context(|| format!("mkdirat {name}"));
            }
        }
        let fd = unsafe {
            libc::openat(
                parent_fd,
                cname.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("openat subdir {name} (symlink or non-dir rejected)"));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        #[cfg(target_os = "linux")]
        if unsafe { libc::geteuid() } == 0 {
            let mut stfs: libc::statfs = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstatfs(owned.as_raw_fd(), &mut stfs) } != 0 {
                return Err(std::io::Error::last_os_error()).context("fstatfs cred subdir");
            }
            if stfs.f_type as i64 != libc::TMPFS_MAGIC as i64 {
                anyhow::bail!(
                    "refusing credential delivery: subdir '{name}' is not tmpfs (f_type=0x{:x})",
                    stfs.f_type
                );
            }
        }
        if unsafe { libc::fchmod(owned.as_raw_fd(), 0o700) } != 0 {
            return Err(std::io::Error::last_os_error()).context("fchmod subdir");
        }
        chown_to(&owned, owner)?;
        Ok(owned)
    }

    /// Hands a credential directory or file to `owner`. A failure fails the delivery: a
    /// credential with the wrong owner cannot be read by the one it is for.
    fn chown_to(fd: &impl AsRawFd, owner: Option<(libc::uid_t, libc::gid_t)>) -> Result<()> {
        if let Some((uid, gid)) = owner
            && unsafe { libc::fchown(fd.as_raw_fd(), uid, gid) } != 0
        {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("chown credential to {uid}:{gid}"));
        }
        Ok(())
    }

    let client_fd = ensure_subdir_fd(root_fd.as_raw_fd(), &safe_name(client), owner)?;
    let mut seq: u64 = 0;
    for (rel, content) in files {
        let rp = validate_rel_path(rel)?;
        let comps: Vec<String> = rp
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        let (file_name, parent_comps) = comps
            .split_last()
            .ok_or_else(|| anyhow::anyhow!("empty credential path"))?;
        let mut cur_fd: OwnedFd = {
            let dup = unsafe { libc::fcntl(client_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
            if dup < 0 {
                return Err(std::io::Error::last_os_error()).context("dup client_fd");
            }
            unsafe { OwnedFd::from_raw_fd(dup) }
        };
        for dir_part in parent_comps {
            cur_fd = ensure_subdir_fd(cur_fd.as_raw_fd(), dir_part, owner)?;
        }

        seq += 1;
        let pid = std::process::id();
        let tmp_name = format!(".ortam-cred-{pid}-{seq}.tmp");
        let c_tmp = CString::new(tmp_name.as_str())?;
        let c_dst = CString::new(file_name.as_str())?;

        // A symlink at the destination is refused.
        let mut dst_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                cur_fd.as_raw_fd(),
                c_dst.as_ptr(),
                &mut dst_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0
            && (dst_st.st_mode & libc::S_IFMT) == libc::S_IFLNK
        {
            anyhow::bail!("refusing credential write over symlink '{file_name}'");
        }

        let tfd = unsafe {
            libc::openat(
                cur_fd.as_raw_fd(),
                c_tmp.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if tfd < 0 {
            return Err(std::io::Error::last_os_error()).context("openat exclusive temp cred");
        }
        let mut tfile = unsafe { std::fs::File::from_raw_fd(tfd) };
        if let Err(e) = (|| -> Result<()> {
            tfile.write_all(content.as_bytes())?;
            if unsafe { libc::fchmod(tfile.as_raw_fd(), 0o600) } != 0 {
                return Err(std::io::Error::last_os_error()).context("fchmod cred");
            }
            chown_to(&tfile, owner)?;
            Ok(())
        })() {
            drop(tfile);
            unsafe { libc::unlinkat(cur_fd.as_raw_fd(), c_tmp.as_ptr(), 0) };
            return Err(e);
        }
        drop(tfile);
        if unsafe {
            libc::renameat(
                cur_fd.as_raw_fd(),
                c_tmp.as_ptr(),
                cur_fd.as_raw_fd(),
                c_dst.as_ptr(),
            )
        } != 0
        {
            let e = std::io::Error::last_os_error();
            unsafe { libc::unlinkat(cur_fd.as_raw_fd(), c_tmp.as_ptr(), 0) };
            return Err(e).context("renameat cred file");
        }
    }
    Ok(())
}

/// Forwards a child's stdout or stderr pipe to `out_tx` until the pipe closes, the Execution
/// times out or the channel is cancelled.
///
/// Two waits are kept apart. Waiting for more bytes after the process exited without a timeout
/// ends after `ORPHAN_PIPE_DRAIN_GRACE_MS`, since a descendant may hold the pipe open for
/// ever. Waiting for `out_tx` to take bytes already read is never cut short by that grace, so
/// the end of the output is not lost and arrives before `Eof` and `StreamExit`.
#[allow(clippy::too_many_arguments)]
async fn pump_pipe_to_frames(
    fd: OwnedFd,
    kind: FrameKind,
    stream_id: u32,
    out_tx: mpsc::Sender<Frame>,
    out_credit: Option<Arc<OutputCredit>>,
    has_timeout: bool,
    mut child_exited_rx: watch::Receiver<bool>,
    mut timeout_rx: watch::Receiver<bool>,
    mut cancel_rx: watch::Receiver<bool>,
) {
    let _ = pty::set_nonblocking(fd.as_raw_fd());
    let Ok(afd) = async_fd(fd) else {
        return;
    };
    let mut buf = [0u8; IO_CHUNK_BYTES];
    let mut orphan_deadline: Option<tokio::time::Instant> = None;

    loop {
        if *timeout_rx.borrow() || *cancel_rx.borrow() {
            break;
        }
        let exited = *child_exited_rx.borrow();
        if exited && !has_timeout && orphan_deadline.is_none() {
            orphan_deadline = Some(
                tokio::time::Instant::now()
                    + std::time::Duration::from_millis(ORPHAN_PIPE_DRAIN_GRACE_MS),
            );
        }

        // The pipe must be readable before credit is taken: stdout and stderr share the
        // channel's credit, and an idle pipe holding some would starve the other.
        let ready_guard = if let Some(deadline) = orphan_deadline {
            tokio::select! {
                biased;
                res = timeout_rx.changed() => {
                    if res.is_ok() && *timeout_rx.borrow() {
                        break;
                    }
                    continue;
                }
                _ = cancel_rx.changed() => break,
                r = afd.readable() => match r {
                    Ok(g) => g,
                    Err(_) => break,
                },
                _ = tokio::time::sleep_until(deadline) => break,
            }
        } else {
            tokio::select! {
                biased;
                res = timeout_rx.changed() => {
                    if res.is_ok() && *timeout_rx.borrow() {
                        break;
                    }
                    continue;
                }
                _ = cancel_rx.changed() => break,
                r = afd.readable() => match r {
                    Ok(g) => g,
                    Err(_) => break,
                },
                _ = child_exited_rx.changed(), if !exited => continue,
            }
        };

        let allowed = if let Some(ref credit) = out_credit {
            let acquired = tokio::select! {
                biased;
                res = timeout_rx.changed() => {
                    if res.is_ok() && *timeout_rx.borrow() {
                        None
                    } else {
                        continue;
                    }
                }
                n = credit.acquire(buf.len(), &mut cancel_rx) => n,
            };
            match acquired {
                Some(n) => n,
                None => break,
            }
        } else {
            buf.len()
        };

        let mut guard = ready_guard;
        let n = unsafe {
            libc::read(
                afd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                allowed,
            )
        };
        if n == 0 {
            if let Some(ref credit) = out_credit {
                credit.release(allowed);
            }
            break;
        } else if n < 0 {
            if let Some(ref credit) = out_credit {
                credit.release(allowed);
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                guard.clear_ready();
                continue;
            }
            break;
        } else {
            let got = n as usize;
            if let Some(ref credit) = out_credit {
                credit.release(allowed.saturating_sub(got));
            }
            if orphan_deadline.is_some() {
                orphan_deadline = Some(
                    tokio::time::Instant::now()
                        + std::time::Duration::from_millis(ORPHAN_PIPE_DRAIN_GRACE_MS),
                );
            }
            drop(guard);
            let mut sent = false;
            while !sent {
                tokio::select! {
                    res = timeout_rx.changed() => {
                        if res.is_ok() && *timeout_rx.borrow() {
                            return;
                        }
                    }
                    _ = cancel_rx.changed() => return,
                    res = out_tx.send(Frame::data(kind, stream_id, buf[..got].to_vec())) => {
                        if res.is_err() {
                            return;
                        }
                        sent = true;
                    }
                }
            }
        }
    }
}

fn extract_exit_and_signal(
    status: std::io::Result<std::process::ExitStatus>,
) -> (i32, Option<String>) {
    match status {
        Ok(st) => {
            if let Some(code) = st.code() {
                (code, None)
            } else if let Some(sig) = st.signal() {
                (-1, Some(signal_name(sig)))
            } else {
                (-1, None)
            }
        }
        Err(_) => (-1, None),
    }
}

#[allow(clippy::too_many_arguments)]
async fn spawn_pipe_process(
    stream_id: u32,
    conn_id: Option<String>,
    argv: Vec<String>,
    cwd: Option<String>,
    env: BTreeMap<String, String>,
    as_root: bool,
    timeout_ms: Option<u64>,
    cgroup_path: Option<PathBuf>,
    out_tx: mpsc::Sender<Frame>,
    channels: ChannelMap,
) -> Result<()> {
    if argv.is_empty() {
        if let Some(ref cg) = cgroup_path {
            cleanup_cgroup(cg);
        }
        return reply_error(&out_tx, stream_id, "empty argv".into()).await;
    }

    let (uid_gid, dev_home) = resolve_developer_identity(as_root)?;
    let plan = Arc::new(PreExecPlan::build(cgroup_path.as_deref(), uid_gid)?);
    let work_dir = cwd.unwrap_or_else(|| dev_home.clone());

    let spawn = |program: &str, args: &[String]| {
        let mut cmd = std::process::Command::new(program);
        cmd.args(args)
            .current_dir(&work_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("HOME", &dev_home)
            .env("PATH", default_path(&dev_home, as_root));
        if !as_root {
            cmd.env("USER", "developer");
        }
        cmd.envs(&env);
        let plan = plan.clone();
        unsafe {
            cmd.pre_exec(move || plan.apply_in_child(None));
        }
        cmd.spawn()
    };
    // A script without a `#!` line is run by `/bin/sh`, as a shell and glibc's `execvp` do it.
    // The C library this program is linked with does not.
    let spawned = match spawn(&argv[0], &argv[1..]) {
        Err(e) if e.raw_os_error() == Some(libc::ENOEXEC) => {
            let mut args = vec!["-c".to_owned(), "exec \"$0\" \"$@\"".to_owned()];
            args.extend(argv.iter().cloned());
            spawn("/bin/sh", &args)
        }
        spawned => spawned,
    };
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => {
            if let Some(ref cg) = cgroup_path {
                cleanup_cgroup(cg);
            }
            return reply_error(&out_tx, stream_id, format!("spawn failed: {e}")).await;
        }
    };

    let pid = child.id() as i32;
    reply(&out_tx, stream_id, GuestResp::Ok { detail: None }).await?;

    let stdin_fd: OwnedFd = child.stdin.take().unwrap().into();
    let stdout_fd: OwnedFd = child.stdout.take().unwrap().into();
    let stderr_fd: OwnedFd = child.stderr.take().unwrap().into();

    let stdin_q = StdinQueue::new();
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let out_credit = conn_id
        .as_ref()
        .map(|_| OutputCredit::new(SSH_OUTPUT_WINDOW_INIT));
    channels.lock().unwrap().insert(
        stream_id,
        ChannelHandle {
            conn_id,
            stdin_q: Some(stdin_q.clone()),
            out_credit: out_credit.clone(),
            pty_master: None,
            cancel: cancel_tx,
            cgroup_path: cgroup_path.clone(),
            pgid: Some(pid),
        },
    );

    // Stdin is written from a task, not a blocking thread. A cancelled channel stops the
    // task where it waits for input or for the pipe.
    let tx_win = out_tx.clone();
    let mut stdin_cancel = cancel_rx.clone();
    tokio::spawn(async move {
        let _ = pty::set_nonblocking(stdin_fd.as_raw_fd());
        let Ok(afd) = async_fd(stdin_fd) else {
            return;
        };
        loop {
            let chunk = tokio::select! {
                biased;
                _ = stdin_cancel.changed() => break,
                c = stdin_q.recv() => match c {
                    Some(b) => b,
                    None => break,
                },
            };
            let mut off = 0usize;
            let mut failed = false;
            while off < chunk.len() {
                let mut guard = tokio::select! {
                    biased;
                    _ = stdin_cancel.changed() => { failed = true; break; }
                    w = afd.writable() => match w {
                        Ok(g) => g,
                        Err(_) => { failed = true; break; }
                    },
                };
                let n = unsafe {
                    libc::write(
                        afd.as_raw_fd(),
                        chunk[off..].as_ptr() as *const libc::c_void,
                        chunk.len() - off,
                    )
                };
                if n > 0 {
                    off += n as usize;
                } else if n < 0 {
                    let e = std::io::Error::last_os_error();
                    if e.kind() == std::io::ErrorKind::WouldBlock {
                        guard.clear_ready();
                    } else {
                        failed = true;
                        break;
                    }
                } else {
                    failed = true;
                    break;
                }
            }
            if failed {
                break;
            }
            if !chunk.is_empty() {
                let _ = tx_win
                    .send(Frame::window_adjust(stream_id, chunk.len() as u32))
                    .await;
            }
        }
    });

    let (child_exited_tx, child_exited_rx) = watch::channel(false);
    let (timeout_tx, timeout_rx) = watch::channel(false);

    let stdout_done = tokio::spawn(pump_pipe_to_frames(
        stdout_fd,
        FrameKind::DataOut,
        stream_id,
        out_tx.clone(),
        out_credit.clone(),
        timeout_ms.is_some(),
        child_exited_rx.clone(),
        timeout_rx.clone(),
        cancel_rx.clone(),
    ));
    let stderr_done = tokio::spawn(pump_pipe_to_frames(
        stderr_fd,
        FrameKind::DataErr,
        stream_id,
        out_tx.clone(),
        out_credit,
        timeout_ms.is_some(),
        child_exited_rx,
        timeout_rx,
        cancel_rx,
    ));

    tokio::spawn(async move {
        let cg_t = cgroup_path.clone();
        let timed_out = Arc::new(AtomicBool::new(false));
        // The timer holds this lock from its check to the end of its kill, so the kill either
        // does not happen or is over, and `timed_out` set, before the exit is reported.
        let finished = Arc::new(Mutex::new(false));
        // Without a timeout the sender is only kept alive: once it is dropped, the pumps'
        // `timeout_rx.changed()` returns at once, every time.
        let mut _keep_timeout_tx: Option<watch::Sender<bool>> = None;
        let timer_handle = if let Some(ms) = timeout_ms {
            let flag = timed_out.clone();
            let cg = cg_t.clone();
            let fin_t = finished.clone();
            Some(tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
                let guard = fin_t.lock().unwrap();
                if *guard {
                    return;
                }
                flag.store(true, Ordering::SeqCst);
                // The process group is killed too, as one step with the cgroup for the memory
                // watch: whatever ends now ends for the timeout.
                let kill_group = || unsafe { libc::kill(-pid, libc::SIGKILL) };
                match cg.as_deref().map(|p| (p, p.strip_prefix(CGROUP_MOUNT))) {
                    Some((p, Ok(rel))) => {
                        oom::killing(&rel.to_string_lossy(), || (kill_cgroup(p), kill_group()), |_| true);
                    }
                    Some((p, Err(_))) => {
                        kill_cgroup(p);
                        kill_group();
                    }
                    None => {
                        kill_group();
                    }
                }
                let _ = timeout_tx.send(true);
            }))
        } else {
            _keep_timeout_tx = Some(timeout_tx);
            None
        };

        let status = tokio::task::spawn_blocking(move || child.wait()).await;
        let _ = child_exited_tx.send(true);

        // Both pumps are joined before the timer is aborted and before `Eof` and `StreamExit`
        // are sent: descendants that still hold stdout or stderr open are killed when the
        // timeout comes, and without a timeout everything the pumps read, until the pipes
        // close or the orphan grace runs out, is delivered first.
        let _ = stdout_done.await;
        let _ = stderr_done.await;

        *finished.lock().unwrap() = true;
        if let Some(th) = timer_handle {
            th.abort();
        }

        let was_timeout = timed_out.load(Ordering::SeqCst);
        let oom = cgroup_path.as_deref().is_some_and(|path| {
            // Both are asked: `ended_below` forgets what it is asked about.
            let by_guest = path.strip_prefix(CGROUP_MOUNT).is_ok_and(|rel| oom::ended_below(&rel.to_string_lossy()));
            cgroup_oom_killed(path) || by_guest
        });
        let (exit_code, signal) = match status {
            Ok(res) => extract_exit_and_signal(res),
            Err(_) => (-1, None),
        };

        channels.lock().unwrap().remove(&stream_id);
        let _ = out_tx.send(Frame::eof(stream_id)).await;
        let exit = GuestResp::StreamExit {
            exit_code,
            oom_killed: oom,
            timed_out: was_timeout,
            signal,
        };
        let _ = reply(&out_tx, stream_id, exit).await;
        if let Some(ref cg) = cgroup_path {
            cleanup_cgroup(cg);
        }
    });

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn spawn_pty_process(
    stream_id: u32,
    conn_id: String,
    argv: Vec<String>,
    env: BTreeMap<String, String>,
    pty_spec: PtySpec,
    cgroup_path: Option<PathBuf>,
    out_tx: mpsc::Sender<Frame>,
    channels: ChannelMap,
) -> Result<()> {
    let pair = match open_pty(&pty_spec) {
        Ok(p) => p,
        Err(e) => {
            if let Some(ref cg) = cgroup_path {
                cleanup_cgroup(cg);
            }
            return reply_error(&out_tx, stream_id, format!("openpty failed: {e:#}")).await;
        }
    };
    let (uid_gid, dev_home) = resolve_developer_identity(false)?;
    let plan = PreExecPlan::build(cgroup_path.as_deref(), uid_gid)?;
    let slave_raw = pair.slave.as_raw_fd();

    let mut cmd = std::process::Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .current_dir(&dev_home)
        .env("HOME", &dev_home)
        .env("USER", "developer")
        .env(
            "TERM",
            if pty_spec.term.is_empty() {
                "xterm-256color"
            } else {
                &pty_spec.term
            },
        )
        .env("PATH", default_path(&dev_home, false));
    for (k, v) in env {
        cmd.env(k, v);
    }

    unsafe {
        cmd.pre_exec(move || plan.apply_in_child(Some(slave_raw)));
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            if let Some(ref cg) = cgroup_path {
                cleanup_cgroup(cg);
            }
            return reply_error(&out_tx, stream_id, format!("pty spawn failed: {e}")).await;
        }
    };
    let pid = child.id() as i32;
    drop(pair.slave);

    // The master is one `OwnedFd` behind an `Arc`: no thread blocks on it while it is idle, a
    // resize clones the `Arc` and so never uses a closed descriptor, and when the channel is
    // removed and the I/O task cancelled the last reference goes, the descriptor closes, and
    // the shell gets SIGHUP.
    let master_afd = Arc::new(async_fd(pair.master).context("wrap PTY master in AsyncFd")?);

    reply(&out_tx, stream_id, GuestResp::Ok { detail: None }).await?;

    let stdin_q = StdinQueue::new();
    let (cancel_tx, mut io_cancel) = watch::channel(false);
    let out_credit = OutputCredit::new(SSH_OUTPUT_WINDOW_INIT);
    channels.lock().unwrap().insert(
        stream_id,
        ChannelHandle {
            conn_id: Some(conn_id),
            stdin_q: Some(stdin_q.clone()),
            out_credit: Some(out_credit.clone()),
            pty_master: Some(master_afd.clone()),
            cancel: cancel_tx,
            cgroup_path: cgroup_path.clone(),
            pgid: Some(pid),
        },
    );

    let io_master = master_afd;
    let io_out = out_tx.clone();
    let (child_exited_tx, mut child_exited_rx) = watch::channel(false);
    let io_task = tokio::spawn(async move {
        let mut rbuf = [0u8; IO_CHUNK_BYTES];
        let mut pending_write: Vec<u8> = Vec::new();
        let mut write_off: usize = 0;
        let mut stdin_closed = false;
        let mut orphan_deadline: Option<tokio::time::Instant> = None;

        loop {
            if *io_cancel.borrow() {
                break;
            }
            let exited = *child_exited_rx.borrow();
            if exited && orphan_deadline.is_none() {
                orphan_deadline = Some(tokio::time::Instant::now() + PTY_IDLE_GRACE);
            }
            // Registered before the credit is looked at, so a grant in between is not missed.
            let credit_wait = out_credit.notify.notified();
            tokio::pin!(credit_wait);
            credit_wait.as_mut().enable();
            let has_out_credit = out_credit.available() > 0;
            tokio::select! {
                biased;
                // The channel was closed or the connection ended: leaving the loop drops the
                // master, and the shell gets SIGHUP.
                _ = io_cancel.changed() => break,
                _ = child_exited_rx.changed(), if !exited => continue,
                _ = &mut credit_wait, if !has_out_credit => continue,
                maybe_chunk = stdin_q.recv(), if pending_write.is_empty() && !stdin_closed && !exited => {
                    match maybe_chunk {
                        Some(chunk) if !chunk.is_empty() => {
                            pending_write = chunk;
                            write_off = 0;
                        }
                        Some(_) => {}
                        None => {
                            stdin_closed = true;
                        }
                    }
                }
                writable = io_master.writable(), if !pending_write.is_empty() && !exited => {
                    let Ok(mut guard) = writable else { break; };
                    let fd = io_master.as_raw_fd();
                    let slice = &pending_write[write_off..];
                    let n = unsafe { libc::write(fd, slice.as_ptr() as *const libc::c_void, slice.len()) };
                    if n > 0 {
                        let written = n as usize;
                        write_off += written;
                        tokio::select! {
                            _ = io_cancel.changed() => break,
                            res = io_out.send(Frame::window_adjust(stream_id, written as u32)) => {
                                if res.is_err() {
                                    break;
                                }
                            }
                        }
                        if write_off >= pending_write.len() {
                            pending_write.clear();
                            write_off = 0;
                        }
                    } else if n < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.kind() == std::io::ErrorKind::WouldBlock {
                            guard.clear_ready();
                        } else {
                            break;
                        }
                    }
                }
                readable = io_master.readable(), if has_out_credit => {
                    let allowed = out_credit.try_take(rbuf.len());
                    if allowed == 0 {
                        continue;
                    }
                    let Ok(mut guard) = readable else {
                        out_credit.release(allowed);
                        break;
                    };
                    let fd = io_master.as_raw_fd();
                    let n = unsafe { libc::read(fd, rbuf.as_mut_ptr() as *mut libc::c_void, allowed) };
                    if n > 0 {
                        let got = n as usize;
                        out_credit.release(allowed.saturating_sub(got));
                        drop(guard);
                        // The idle grace never cuts short the delivery of bytes already read:
                        // the frame is sent first, and only then does the grace start again.
                        tokio::select! {
                            _ = io_cancel.changed() => break,
                            res = io_out.send(Frame::data(FrameKind::DataOut, stream_id, rbuf[..got].to_vec())) => {
                                if res.is_err() {
                                    break;
                                }
                            }
                        }
                        if orphan_deadline.is_some() || *child_exited_rx.borrow() {
                            orphan_deadline = Some(tokio::time::Instant::now() + PTY_IDLE_GRACE);
                        }
                    } else if n == 0 {
                        out_credit.release(allowed);
                        break;
                    } else {
                        out_credit.release(allowed);
                        let err = std::io::Error::last_os_error();
                        if err.kind() == std::io::ErrorKind::WouldBlock {
                            guard.clear_ready();
                        } else {
                            // On Linux, EIO: the slave side is closed.
                            break;
                        }
                    }
                }
                _ = async {
                    if let Some(d) = orphan_deadline {
                        tokio::time::sleep_until(d).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }, if has_out_credit => {
                    // The child exited and the PTY stayed silent for the idle grace, as with
                    // a daemonized tmux holding it open.
                    break;
                }
            }
        }
        drop(io_master);
    });

    tokio::spawn(async move {
        let status = tokio::task::spawn_blocking(move || child.wait()).await;
        let _ = child_exited_tx.send(true);
        // The I/O task is joined before the channel is removed and `Eof` and `StreamExit` are
        // sent, so output still waiting to be delivered is not cut off.
        let _ = io_task.await;
        let (exit_code, signal) = match status {
            Ok(res) => extract_exit_and_signal(res),
            Err(_) => (-1, None),
        };
        channels.lock().unwrap().remove(&stream_id);
        let _ = out_tx.send(Frame::eof(stream_id)).await;
        let exit = GuestResp::StreamExit {
            exit_code,
            oom_killed: false,
            timed_out: false,
            signal,
        };
        let _ = reply(&out_tx, stream_id, exit).await;
        if let Some(ref cg) = cgroup_path {
            cleanup_cgroup(cg);
        }
    });

    Ok(())
}

async fn spawn_direct_tcpip(
    stream_id: u32,
    conn_id: String,
    host: String,
    port: u16,
    out_tx: mpsc::Sender<Frame>,
    channels: ChannelMap,
) -> Result<()> {
    // The channel is registered before the connect starts, so a revoke or a disconnect also
    // cancels a TCP handshake in progress.
    let in_q = StdinQueue::new();
    let (cancel_tx, mut cancel_r) = watch::channel(false);
    let mut cancel_w = cancel_r.clone();
    let out_credit = OutputCredit::new(SSH_OUTPUT_WINDOW_INIT);
    channels.lock().unwrap().insert(
        stream_id,
        ChannelHandle {
            conn_id: Some(conn_id),
            stdin_q: Some(in_q.clone()),
            out_credit: Some(out_credit.clone()),
            pty_master: None,
            cancel: cancel_tx,
            cgroup_path: None,
            pgid: None,
        },
    );

    let connect_res = tokio::select! {
        _ = cancel_r.changed() => {
            channels.lock().unwrap().remove(&stream_id);
            return reply_error(&out_tx, stream_id, "direct-tcpip cancelled during connect".into()).await;
        }
        res = tokio::time::timeout(
            DIRECT_TCPIP_CONNECT_TIMEOUT,
            TcpStream::connect((host.as_str(), port)),
        ) => res,
    };

    let tcp = match connect_res {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            channels.lock().unwrap().remove(&stream_id);
            let message = format!("direct-tcpip connect {host}:{port} failed: {e}");
            return reply_error(&out_tx, stream_id, message).await;
        }
        Err(_) => {
            channels.lock().unwrap().remove(&stream_id);
            let message = format!("direct-tcpip connect {host}:{port} timed out");
            return reply_error(&out_tx, stream_id, message).await;
        }
    };
    reply(&out_tx, stream_id, GuestResp::Ok { detail: None }).await?;

    let (mut tcp_r, mut tcp_w) = tcp.into_split();

    let win_out = out_tx.clone();
    let w_handle = tokio::spawn(async move {
        loop {
            if *cancel_w.borrow() {
                break;
            }
            tokio::select! {
                _ = cancel_w.changed() => break,
                chunk = in_q.recv() => {
                    let Some(data) = chunk else { break; };
                    let n = data.len() as u32;
                    tokio::select! {
                        _ = cancel_w.changed() => break,
                        wres = tcp_w.write_all(&data) => {
                            if wres.is_err() {
                                break;
                            }
                        }
                    }
                    if n > 0 {
                        tokio::select! {
                            _ = cancel_w.changed() => break,
                            res = win_out.send(Frame::window_adjust(stream_id, n)) => {
                                if res.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
        let _ = tcp_w.shutdown().await;
    });

    let r_handle = tokio::spawn(async move {
        let mut buf = vec![0u8; IO_CHUNK_BYTES];
        loop {
            if *cancel_r.borrow() {
                break;
            }
            let Some(allowed) = out_credit.acquire(buf.len(), &mut cancel_r).await else {
                break;
            };
            tokio::select! {
                _ = cancel_r.changed() => {
                    out_credit.release(allowed);
                    break;
                }
                res = tcp_r.read(&mut buf[..allowed]) => {
                    match res {
                        Ok(0) | Err(_) => {
                            out_credit.release(allowed);
                            break;
                        }
                        Ok(n) => {
                            out_credit.release(allowed.saturating_sub(n));
                            tokio::select! {
                                _ = cancel_r.changed() => break,
                                sres = out_tx.send(Frame::data(FrameKind::DataOut, stream_id, buf[..n].to_vec())) => {
                                    if sres.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        // Only this direction is over: the channel and the writer stay until both are done.
        let _ = out_tx.send(Frame::eof(stream_id)).await;
    });

    tokio::spawn(async move {
        let _ = tokio::join!(w_handle, r_handle);
        channels.lock().unwrap().remove(&stream_id);
    });

    Ok(())
}

#[cfg(test)]
mod tests;
