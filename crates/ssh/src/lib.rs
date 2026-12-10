//! `ortam-ssh`: the SSH server of one node. It terminates SSH itself (`russh`) and carries each
//! channel over vsock to `ortam-guest`, so no `sshd` runs in a Sandbox. Its host certificate is
//! replaced without a restart, and an open session goes on while Control cannot be reached:
//! it is closed when a check fails and none has succeeded for
//! `SshServerState::partition_grace`.

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use ortam_proto::slots::Slots;
use ortam_proto::vsock::{
    Frame, FrameKind, GuestReq, GuestResp, PtySpec, SshSessionMode, read_frame, write_frame,
};
use ortam_proto::{
    RevokeSshReq, RevokeSshResp, SshAuthorizeReq, SshVerifySessionReq, SshVerifySessionResp, local,
};
use russh::keys::ssh_key::HashAlg;
use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::{Certificate, PrivateKey, PublicKey};
use russh::server::{self, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, ChannelOpenFailure, Disconnect, Pty, Sig};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tracing::{debug, info, warn};
use uuid::Uuid;

pub const MAX_CONCURRENT_SSH_CONNS: usize = 256;
/// Of those, the most from one source (`ortam_proto::slots::source`).
pub const MAX_SSH_CONNS_PER_SOURCE: usize = 64;
/// A connection that has not authenticated after this long is closed.
pub const LOGIN_GRACE: Duration = Duration::from_secs(30);
pub const MAX_CHANNELS_PER_CONN: usize = 32;
pub const MAX_PENDING_ENV_COUNT: usize = 64;
/// The most bytes of environment (names and values) a channel may set before it starts.
pub const MAX_PENDING_ENV_BYTES: usize = 16 * 1024;
pub const GUEST_CTRL_QUEUE_CAP: usize = 128;
pub const GUEST_DATA_QUEUE_CAP: usize = 512;
/// The output a guest may send on one channel before this host grants more. It equals the
/// guest's `SSH_OUTPUT_WINDOW_INIT`, and this host enforces it.
pub const GUEST_OUTPUT_WINDOW_BYTES: usize = 256 * 1024;
pub const MAX_GUEST_DATA_FRAME_BYTES: usize = 64 * 1024;
/// The SSH receive window of a channel. It is reopened by hand, as the guest consumes input.
pub const CHANNEL_WINDOW_BYTES: u32 = 1024 * 1024;
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
pub const KEEPALIVE_MAX: usize = 4;
/// The most data events queued for one channel, after adjacent data is merged. It bounds
/// what alternating one-byte stdout and stderr frames, which do not merge, can cost.
const MAX_QUEUED_OUT_EVENTS: usize = 1024;
/// The opcode that ends a list of PTY modes (RFC 4254 section 8).
const TTY_OP_END: u8 = 0;
/// How long a recorded revocation refuses connections that were authorized before it. Far
/// longer than an admission takes (`LOGIN_GRACE`). An older entry matches nothing, and is
/// dropped when the next revocation is recorded.
const REVOCATION_MEMORY: Duration = Duration::from_secs(600);
/// How long queueing an SSH disconnect message for a client may take before its TCP
/// connection is shut down regardless.
const DISCONNECT_GRACE: Duration = Duration::from_millis(500);

struct ChanOutQueueInner {
    events: std::collections::VecDeque<ChanOutEvent>,
    /// Bytes queued here or being written to SSH; at most `GUEST_OUTPUT_WINDOW_BYTES`.
    in_flight_bytes: usize,
    eof_seen: bool,
    exit_seen: bool,
    closed: bool,
}

/// The output of one channel on its way from the guest to the SSH client.
/// - Adjacent data of the same stream is merged, so the bound is in bytes
///   (`GUEST_OUTPUT_WINDOW_BYTES`) and a burst of one-byte PTY writes is not mistaken for a
///   flood.
/// - At most one `Eof` and one `Exit` are accepted: a guest cannot fill the queue with them,
///   and the client never gets a second end of file.
struct ChanOutQueue {
    inner: Mutex<ChanOutQueueInner>,
    notify: Notify,
}

impl ChanOutQueue {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(ChanOutQueueInner {
                events: std::collections::VecDeque::new(),
                in_flight_bytes: 0,
                eof_seen: false,
                exit_seen: false,
                closed: false,
            }),
            notify: Notify::new(),
        })
    }

    /// `Err` carries the bytes already in flight when `payload` is refused: it is larger than
    /// a frame may be, would exceed the channel's credit, or would be one event too many.
    fn push_data(&self, is_err: bool, payload: Vec<u8>) -> Result<(), usize> {
        let len = payload.len();
        let mut g = self.inner.lock().unwrap();
        if g.closed || g.exit_seen {
            return Ok(());
        }
        if len > MAX_GUEST_DATA_FRAME_BYTES
            || g.in_flight_bytes.saturating_add(len) > GUEST_OUTPUT_WINDOW_BYTES
        {
            return Err(g.in_flight_bytes);
        }
        if len == 0 {
            return Ok(());
        }
        g.in_flight_bytes += len;
        let coalesced = match g.events.back_mut() {
            Some(ChanOutEvent::DataOut(buf))
                if !is_err && buf.len().saturating_add(len) <= MAX_GUEST_DATA_FRAME_BYTES =>
            {
                buf.extend_from_slice(&payload);
                true
            }
            Some(ChanOutEvent::DataErr(buf))
                if is_err && buf.len().saturating_add(len) <= MAX_GUEST_DATA_FRAME_BYTES =>
            {
                buf.extend_from_slice(&payload);
                true
            }
            _ => false,
        };
        if !coalesced {
            if g.events.len() >= MAX_QUEUED_OUT_EVENTS {
                g.in_flight_bytes = g.in_flight_bytes.saturating_sub(len);
                return Err(g.in_flight_bytes);
            }
            g.events.push_back(if is_err {
                ChanOutEvent::DataErr(payload)
            } else {
                ChanOutEvent::DataOut(payload)
            });
        }
        drop(g);
        self.notify.notify_one();
        Ok(())
    }

    fn push_eof(&self) {
        let mut g = self.inner.lock().unwrap();
        if g.closed || g.eof_seen || g.exit_seen {
            return;
        }
        g.eof_seen = true;
        g.events.push_back(ChanOutEvent::Eof);
        drop(g);
        self.notify.notify_one();
    }

    fn push_exit(&self, exit_code: i32, signal: Option<String>) {
        let mut g = self.inner.lock().unwrap();
        if g.closed || g.exit_seen {
            return;
        }
        g.exit_seen = true;
        g.events.push_back(ChanOutEvent::Exit { exit_code, signal });
        drop(g);
        self.notify.notify_one();
    }

    fn close(&self) {
        let mut g = self.inner.lock().unwrap();
        g.closed = true;
        drop(g);
        self.notify.notify_waiters();
    }

    fn release_bytes(&self, len: usize) {
        let mut g = self.inner.lock().unwrap();
        g.in_flight_bytes = g.in_flight_bytes.saturating_sub(len);
    }

    async fn pop(&self) -> Option<ChanOutEvent> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut g = self.inner.lock().unwrap();
                if let Some(ev) = g.events.pop_front() {
                    return Some(ev);
                }
                if g.closed {
                    return None;
                }
            }
            notified.await;
        }
    }
}

/// Encodes PTY modes as RFC 4254 section 8 does: `[op: u8][value: u32 BE]...` ended by 0.
pub fn encode_rfc4254_pty_modes(modes: &[(Pty, u32)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(modes.len().min(64) * 5 + 1);
    for &(op, val) in modes.iter().take(64) {
        let code = op as u8;
        if code == TTY_OP_END || code >= 160 {
            break;
        }
        out.push(code);
        out.extend_from_slice(&val.to_be_bytes());
    }
    out.push(TTY_OP_END);
    out
}

enum ChanOutEvent {
    DataOut(Vec<u8>),
    DataErr(Vec<u8>),
    Eof,
    Exit {
        exit_code: i32,
        signal: Option<String>,
    },
}

const CIPHERS: &[russh::cipher::Name] = &[russh::cipher::AES_128_GCM, russh::cipher::AES_256_GCM];
const KEX: &[russh::kex::Name] = &[
    russh::kex::MLKEM768X25519_SHA256,
    russh::kex::CURVE25519,
    russh::kex::CURVE25519_PRE_RFC_8731,
    russh::kex::EXTENSION_SUPPORT_AS_SERVER,
    russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
];

/// A new Ed25519 key, for the cluster's SSH host CA or for a node's host key.
pub fn generate_ed25519_key() -> Result<PrivateKey> {
    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
    let kp = russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&seed);
    Ok(PrivateKey::from(kp))
}

/// Signs a node's host key with the cluster's SSH host CA, for `principals`.
pub fn sign_host_cert(
    ca_key: &PrivateKey,
    node_pubkey: &PublicKey,
    key_id: &str,
    principals: &[String],
    validity: Duration,
) -> Result<Certificate> {
    let now = SystemTime::now();
    let backdate = Duration::from_secs(300);
    let secs = |t: SystemTime| -> Result<u64> { Ok(t.duration_since(UNIX_EPOCH)?.as_secs()) };
    let mut nonce = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
    let mut builder = Builder::new(
        nonce,
        node_pubkey.key_data().clone(),
        secs(now - backdate)?,
        secs(now + validity)?,
    )?;
    builder.cert_type(CertType::Host)?;
    builder.key_id(key_id)?;
    for p in principals {
        builder.valid_principal(p)?;
    }
    Ok(builder.sign(ca_key)?)
}

/// The `russh` configuration, replaceable while serving: connections accepted after a swap
/// get the renewed host certificate, and established sessions go on.
#[derive(Clone)]
pub struct DynamicSshConfig {
    inner: Arc<RwLock<Arc<server::Config>>>,
}

impl DynamicSshConfig {
    pub fn new(initial: Arc<server::Config>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(initial)),
        }
    }

    pub fn current(&self) -> Arc<server::Config> {
        self.inner.read().unwrap().clone()
    }

    pub fn swap(&self, next: Arc<server::Config>) {
        *self.inner.write().unwrap() = next;
    }
}

#[derive(Debug)]
pub enum AuthDecision {
    Allowed {
        /// An open connection to the Sandbox's guest agent. `ortam-ssh` cannot open one
        /// itself: whoever allows the key hands it over.
        guest: UnixStream,
        banner: Option<String>,
    },
    Refused {
        reason: Option<String>,
    },
}

#[async_trait]
pub trait SshAuthorizer: Send + Sync + 'static {
    async fn authorize(
        &self,
        sandbox_id: Uuid,
        key_fingerprint: &str,
        public_key_openssh: &str,
    ) -> Result<AuthDecision>;

    /// Asked periodically while a session is open: `Ok(true)` when the session is still
    /// allowed, `Ok(false)` when it is not (the key was revoked, or the Sandbox is deleted or
    /// no longer on this node), `Err` when Control could not be asked.
    async fn verify_session(&self, sandbox_id: Uuid, key_fingerprint: &str) -> Result<bool>;
}

/// The production authorizer: asks the local `ortam-node` over its Unix socket, which asks
/// Control under the node's own certificate and connects an allowed key to its Sandbox.
/// `ortam-ssh` itself holds no credential and can reach no Sandbox.
pub struct NodeSocketAuthorizer {
    node_socket: PathBuf,
    node_uid: u32,
}

impl NodeSocketAuthorizer {
    /// `node_uid` is the user the node runs as: an answer from anyone else is not taken.
    pub fn new(node_socket: &std::path::Path, node_uid: u32) -> Self {
        Self { node_socket: node_socket.to_owned(), node_uid }
    }

    async fn ask<Resp: serde::de::DeserializeOwned>(&self, request: local::NodeRequest) -> Result<(Resp, Option<OwnedFd>)> {
        local::ask(&self.node_socket, self.node_uid, &request).await.context("ask the local ortam-node")
    }
}

#[async_trait]
impl SshAuthorizer for NodeSocketAuthorizer {
    async fn authorize(
        &self,
        sandbox_id: Uuid,
        key_fingerprint: &str,
        public_key_openssh: &str,
    ) -> Result<AuthDecision> {
        let req = SshAuthorizeReq {
            sandbox_id,
            key_fingerprint: key_fingerprint.to_owned(),
            public_key: public_key_openssh.to_owned(),
        };
        let (ans, guest): (local::SshAuthorized, _) = self.ask(local::NodeRequest::SshAuthorize(req)).await?;
        if !ans.allowed {
            return Ok(AuthDecision::Refused { reason: ans.reason });
        }
        let guest = std::os::unix::net::UnixStream::from(guest.context("the node allowed the key without a connection to the guest")?);
        guest.set_nonblocking(true)?;
        Ok(AuthDecision::Allowed {
            guest: UnixStream::from_std(guest)?,
            banner: ans
                .restored_from_backup_at
                .map(|ts| format!("Note: Sandbox restored from backup captured at {ts}\r\n")),
        })
    }

    async fn verify_session(&self, sandbox_id: Uuid, key_fingerprint: &str) -> Result<bool> {
        let req = SshVerifySessionReq {
            sandbox_id,
            key_fingerprint: key_fingerprint.to_owned(),
        };
        let (ans, _): (SshVerifySessionResp, _) = self.ask(local::NodeRequest::SshVerify(req)).await?;
        Ok(ans.valid)
    }
}

/// `ortam-ssh`'s Unix socket as `axum` serves it: only connections of the socket's
/// `local::Peers`, the node's user, come through.
pub struct AdminListener(pub local::Listener);

impl axum::serve::Listener for AdminListener {
    type Io = UnixStream;
    type Addr = ();

    async fn accept(&mut self) -> (UnixStream, ()) {
        loop {
            match self.0.accept().await {
                Ok(stream) => return (stream, ()),
                Err(e) => {
                    warn!("accepting on the admin socket failed: {e}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What the local `ortam-node` may ask over `ortam-ssh`'s Unix socket: close the sessions of a
/// revoked key, and list the Sandboxes with an open session.
pub fn admin_router(active: Arc<ActiveConnections>) -> axum::Router {
    use axum::{Json, extract::State, routing};
    async fn revoke(
        State(active): State<Arc<ActiveConnections>>,
        Json(req): Json<RevokeSshReq>,
    ) -> Json<RevokeSshResp> {
        Json(
            active
                .revoke(req.sandbox_id, req.key_fingerprint.as_deref())
                .await,
        )
    }
    async fn connected(State(active): State<Arc<ActiveConnections>>) -> Json<serde_json::Value> {
        Json(serde_json::json!({ "connected_sandboxes": active.connected_sandboxes() }))
    }
    axum::Router::new()
        .route(local::SSH_REVOKE, routing::post(revoke))
        .route(local::SSH_ACTIVE, routing::get(connected))
        .with_state(active)
}

/// The open SSH connections of this node, so that a revocation can close them at once.
#[derive(Default)]
pub struct ActiveConnections {
    inner: Mutex<ActiveState>,
}

#[derive(Default)]
struct ActiveState {
    conns: BTreeMap<String, ActiveConnEntry>,
    revocation_epoch: u64,
    /// Recent revocations as `(epoch, recorded_at, sandbox_id, key_fingerprint)`. A connection
    /// authorized before a revocation and registered within `REVOCATION_MEMORY` of it finds
    /// the revocation here and is refused.
    recent_revocations: Vec<(u64, Instant, Uuid, Option<String>)>,
}

/// Ends a connection from outside its task. It shuts the TCP socket down directly
/// (`Shutdown::Both`), which works whether `russh` is polling the stream or waiting inside a
/// handler, and tells the `AbortableStream` to fail every later read, write and flush with
/// `BrokenPipe`.
#[derive(Default)]
struct TransportAbortHandle {
    std_sock: Option<std::net::TcpStream>,
    abort_tx: Option<oneshot::Sender<()>>,
}

/// The TCP stream `russh` runs on, paired with a `TransportAbortHandle`.
struct AbortableStream {
    inner: TcpStream,
    abort_rx: oneshot::Receiver<()>,
    aborted: bool,
}

impl AbortableStream {
    fn new(inner: TcpStream) -> std::io::Result<(Self, Arc<Mutex<TransportAbortHandle>>)> {
        let std_sock = inner.into_std()?;
        std_sock.set_nonblocking(true)?;
        let shutdown_clone = std_sock.try_clone()?;
        let tokio_sock = TcpStream::from_std(std_sock)?;
        let (tx, rx) = oneshot::channel();
        Ok((
            Self {
                inner: tokio_sock,
                abort_rx: rx,
                aborted: false,
            },
            Arc::new(Mutex::new(TransportAbortHandle {
                std_sock: Some(shutdown_clone),
                abort_tx: Some(tx),
            })),
        ))
    }

    fn check_aborted(&mut self, cx: &mut TaskContext<'_>) -> bool {
        if self.aborted {
            return true;
        }
        if Pin::new(&mut self.abort_rx).poll(cx).is_ready() {
            self.aborted = true;
            let _ = Pin::new(&mut self.inner).poll_shutdown(cx);
            return true;
        }
        false
    }
}

impl AsyncRead for AbortableStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.check_aborted(cx) {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "SSH transport aborted by revocation",
            )));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for AbortableStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.check_aborted(cx) {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "SSH transport aborted by revocation",
            )));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        if self.check_aborted(cx) {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "SSH transport aborted by revocation",
            )));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn trigger_transport_abort(slot: &Arc<Mutex<TransportAbortHandle>>) {
    let mut guard = slot.lock().unwrap();
    if let Some(sock) = guard.std_sock.take() {
        let _ = sock.shutdown(std::net::Shutdown::Both);
    }
    if let Some(tx) = guard.abort_tx.take() {
        let _ = tx.send(());
    }
}

/// The task that reads a connection's frames from its guest, and who ends it. Normally the
/// connection does, when it goes away. A revocation takes that over: the guest's answer comes
/// through this task, often after the client has left because its processes were killed, so
/// the task has to outlive the connection until the answer is in.
#[derive(Default)]
struct GuestReader {
    task: Mutex<Option<tokio::task::AbortHandle>>,
    kept_for_revocation: std::sync::atomic::AtomicBool,
}

impl GuestReader {
    fn end(&self) {
        if let Some(task) = self.task.lock().unwrap().take() {
            task.abort();
        }
    }
}

/// Ends the guest reader when a revocation is over, also when the revocation is dropped
/// half-way.
struct EndGuestReader(Arc<GuestReader>);

impl Drop for EndGuestReader {
    fn drop(&mut self) {
        self.0.end();
    }
}

struct ActiveConnEntry {
    sandbox_id: Uuid,
    key_fingerprint: String,
    ssh_handle: server::Handle,
    abort_tx: Arc<Mutex<TransportAbortHandle>>,
    guest_reader: Arc<GuestReader>,
    /// Frames the guest writer takes first each time it chooses what to write next.
    ctrl_tx: mpsc::UnboundedSender<Frame>,
    pending_replies: Arc<Mutex<BTreeMap<u32, oneshot::Sender<GuestResp>>>>,
    next_stream_id: Arc<AtomicU32>,
}

impl ActiveConnections {
    pub fn revocation_epoch(&self) -> u64 {
        self.inner.lock().unwrap().revocation_epoch
    }

    pub fn was_revoked_since(
        &self,
        epoch_before: u64,
        sandbox_id: Uuid,
        key_fingerprint: &str,
    ) -> bool {
        let guard = self.inner.lock().unwrap();
        Self::matches_revocation_locked(&guard, epoch_before, sandbox_id, key_fingerprint)
    }

    fn matches_revocation_locked(
        st: &ActiveState,
        epoch_before: u64,
        sandbox_id: Uuid,
        key_fingerprint: &str,
    ) -> bool {
        st.recent_revocations
            .iter()
            .any(|(ep, recorded_at, sid, fp)| {
                *ep > epoch_before
                    && recorded_at.elapsed() < REVOCATION_MEMORY
                    && *sid == sandbox_id
                    && fp.as_deref().is_none_or(|f| f == key_fingerprint)
            })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn register_if_not_revoked(
        &self,
        epoch_before: u64,
        conn_id: String,
        sandbox_id: Uuid,
        key_fingerprint: String,
        ssh_handle: server::Handle,
        abort_tx: Arc<Mutex<TransportAbortHandle>>,
        guest_reader: Arc<GuestReader>,
        ctrl_tx: mpsc::UnboundedSender<Frame>,
        pending_replies: Arc<Mutex<BTreeMap<u32, oneshot::Sender<GuestResp>>>>,
        next_stream_id: Arc<AtomicU32>,
    ) -> bool {
        let mut guard = self.inner.lock().unwrap();
        if Self::matches_revocation_locked(&guard, epoch_before, sandbox_id, &key_fingerprint) {
            return false;
        }
        guard.conns.insert(
            conn_id,
            ActiveConnEntry {
                sandbox_id,
                key_fingerprint,
                ssh_handle,
                abort_tx,
                guest_reader,
                ctrl_tx,
                pending_replies,
                next_stream_id,
            },
        );
        true
    }

    pub fn remove(&self, conn_id: &str) {
        self.inner.lock().unwrap().conns.remove(conn_id);
    }

    pub fn connected_sandboxes(&self) -> Vec<Uuid> {
        let guard = self.inner.lock().unwrap();
        let mut set: Vec<Uuid> = guard.conns.values().map(|e| e.sandbox_id).collect();
        set.sort();
        set.dedup();
        set
    }

    /// Closes every session of `sandbox_id` (of one key, or of all with `None`), all at once
    /// and each within fixed deadlines, and records the revocation for connections that are
    /// being admitted right now.
    pub async fn revoke(&self, sandbox_id: Uuid, key_fingerprint: Option<&str>) -> RevokeSshResp {
        let targets: Vec<(String, ActiveConnEntry)> = {
            let mut guard = self.inner.lock().unwrap();
            guard.revocation_epoch = guard.revocation_epoch.wrapping_add(1);
            let ep = guard.revocation_epoch;
            let now = Instant::now();
            guard
                .recent_revocations
                .retain(|(_, ts, _, _)| now.duration_since(*ts) < REVOCATION_MEMORY);
            guard.recent_revocations.push((
                ep,
                now,
                sandbox_id,
                key_fingerprint.map(str::to_owned),
            ));

            let matching_ids: Vec<String> = guard
                .conns
                .iter()
                .filter(|(_, e)| {
                    e.sandbox_id == sandbox_id
                        && key_fingerprint.is_none_or(|fp| e.key_fingerprint == fp)
                })
                .map(|(k, _)| k.clone())
                .collect();
            matching_ids
                .into_iter()
                .filter_map(|id| guard.conns.remove(&id).map(|e| (id, e)))
                // Still under the lock a departing connection takes to remove itself.
                .inspect(|(_, entry)| {
                    entry
                        .guest_reader
                        .kept_for_revocation
                        .store(true, Ordering::SeqCst)
                })
                .collect()
        };
        let count = targets.len();
        if count == 0 {
            return RevokeSshResp {
                revoked_connections: 0,
                revocation_delivered: true,
                processes_ended: true,
            };
        }

        let guests_ended = futures_util::future::join_all(targets.into_iter().map(
            |(conn_id, entry)| async move {
                let _end_reader = EndGuestReader(entry.guest_reader.clone());
                let sid = entry.next_stream_id.fetch_add(1, Ordering::Relaxed);
                let (rtx, rrx) = oneshot::channel();
                entry.pending_replies.lock().unwrap().insert(sid, rtx);

                let sent = Frame::control(sid, &GuestReq::SshRevokeConn { conn_id })
                    .ok()
                    .is_some_and(|f| entry.ctrl_tx.send(f).is_ok());

                let guest_ended = if sent {
                    match tokio::time::timeout(Duration::from_secs(2), rrx).await {
                        Ok(Ok(GuestResp::RevokeAck { processes_ended })) => processes_ended,
                        _ => false,
                    }
                } else {
                    false
                };
                entry.pending_replies.lock().unwrap().remove(&sid);

                // A disconnect message saying why is queued for the client, if that takes no
                // longer than the grace. Then the TCP connection is shut down whatever the
                // client does: one that grants no window cannot keep its session past the
                // revocation.
                let _ = tokio::time::timeout(
                    DISCONNECT_GRACE,
                    entry.ssh_handle.disconnect(
                        Disconnect::ByApplication,
                        "SSH access revoked".into(),
                        "en".into(),
                    ),
                )
                .await;
                trigger_transport_abort(&entry.abort_tx);
                guest_ended
            },
        ))
        .await;

        RevokeSshResp {
            revoked_connections: count,
            // Every matching connection was shut down above, with or without the guest.
            revocation_delivered: true,
            processes_ended: guests_ended.into_iter().all(|ended| ended),
        }
    }
}

/// The host certificate at `path` with its text, or `None` while there is no file: the node
/// writes it, in one step, when its first heartbeat is answered. A file that is there must be
/// a host certificate for `host_key`; anything else is an error, never "no certificate".
pub fn read_host_cert(
    path: &std::path::Path,
    host_key: &PrivateKey,
) -> Result<Option<(String, Certificate)>> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(e)
                .with_context(|| format!("read the SSH host certificate {}", path.display()));
        }
    };
    let cert = Certificate::from_openssh(&text)
        .with_context(|| format!("{} is not an SSH certificate", path.display()))?;
    if cert.cert_type() != CertType::Host {
        bail!("{} is not a host certificate", path.display());
    }
    if cert.public_key() != host_key.public_key().key_data() {
        bail!(
            "the certificate in {} is for another key than the host key",
            path.display()
        );
    }
    Ok(Some((text, cert)))
}

/// Waits until the host certificate is there, looking every `poll`. A server that is told to
/// present a certificate accepts no connection without one: clients could not tell it from
/// an impostor.
pub async fn wait_for_host_cert(
    path: &std::path::Path,
    host_key: &PrivateKey,
    poll: Duration,
) -> Result<(String, Certificate)> {
    let mut said = false;
    loop {
        if let Some(found) = read_host_cert(path, host_key)? {
            return Ok(found);
        }
        if !said {
            info!(
                "waiting for the SSH host certificate {}; the node writes it once Control has signed it",
                path.display()
            );
            said = true;
        }
        tokio::time::sleep(poll).await;
    }
}

/// Serves SSH (`ssh`) for as long as the admin socket (`admin`) is served. Revocations arrive
/// over the admin socket, so when that server ends, this returns an error and the process
/// stops instead of serving sessions nobody can revoke.
pub async fn serve_while_admin_serves(
    ssh: impl Future<Output = Result<()>>,
    admin: impl Future<Output = std::io::Result<()>>,
) -> Result<()> {
    tokio::select! {
        served = ssh => served,
        ended = admin => match ended {
            Ok(()) => bail!("the admin socket stopped serving; no revocation could reach this server"),
            Err(e) => Err(e).context("the admin socket stopped serving; no revocation could reach this server"),
        },
    }
}

pub fn build_russh_config(host_key: PrivateKey, cert: Option<Certificate>) -> Arc<server::Config> {
    let mut cfg = server::Config {
        keys: vec![host_key],
        certificates: cert.into_iter().collect(),
        auth_rejection_time: Duration::from_millis(500),
        auth_rejection_time_initial: Some(Duration::from_secs(0)),
        max_auth_attempts: 3,
        max_kex_before_auth: Some(2),
        automatic_window_adjustment: false,
        window_size: CHANNEL_WINDOW_BYTES,
        keepalive_interval: Some(KEEPALIVE_INTERVAL),
        keepalive_max: KEEPALIVE_MAX,
        // Longer than a login may wait for its Sandbox to start: nothing is sent meanwhile.
        inactivity_timeout: Some(local::SSH_AUTHORIZE_LIMIT + Duration::from_secs(30)),
        preferred: russh::Preferred {
            kex: std::borrow::Cow::Borrowed(KEX),
            cipher: std::borrow::Cow::Borrowed(CIPHERS),
            ..Default::default()
        },
        ..Default::default()
    };
    cfg.nodelay = true;
    Arc::new(cfg)
}

pub struct SshServerState {
    pub authorizer: Arc<dyn SshAuthorizer>,
    pub active: Arc<ActiveConnections>,
    pub verify_interval: Duration,
    pub partition_grace: Duration,
    /// How long a connection may take to authenticate ([`LOGIN_GRACE`]).
    pub login_grace: Duration,
}

/// Serves SSH on `listener` with the hot-reloaded `DynamicSshConfig`. At most
/// `MAX_CONCURRENT_SSH_CONNS` connections are open at once, `MAX_SSH_CONNS_PER_SOURCE` of them
/// from one source, and one that does not authenticate within `login_grace` is closed.
pub async fn serve_listener_dynamic(
    listener: TcpListener,
    config: DynamicSshConfig,
    state: Arc<SshServerState>,
) -> Result<()> {
    let login_grace = state.login_grace;
    let mut factory = SshFactory { state };
    let slots = Slots::new(MAX_CONCURRENT_SSH_CONNS, MAX_SSH_CONNS_PER_SOURCE);
    loop {
        let (socket, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                warn!("SSH listener accept failed (transient, retrying): {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let slot = match slots.take(peer.ip()) {
            Ok(slot) => slot,
            Err(refused) => {
                if let Some(count) = refused.report {
                    warn!(event = "connections_refused", reason = refused.reason, count, last_peer = %peer.ip());
                }
                continue;
            }
        };
        let cfg = config.current();
        let (abortable, abort_tx) = match AbortableStream::new(socket) {
            Ok(pair) => pair,
            Err(e) => {
                warn!("failed to wrap accepted SSH socket: {e}");
                continue;
            }
        };
        let (login_tx, login) = watch::channel(Login::Pending);
        let (closing_tx, closing) = watch::channel(false);
        let mut handler = factory.new_client(Some(peer));
        handler.abort_tx = abort_tx.clone();
        handler.login = Some(login_tx);
        handler.closing = Some(closing);
        tokio::spawn(async move {
            let _slot = slot;
            let session = async {
                if let Ok(running) = russh::server::run_stream(cfg, abortable, handler).await {
                    let _ = running.await;
                }
            };
            tokio::pin!(session);
            tokio::select! {
                _ = &mut session => return,
                in_time = authenticated_in_time(login, login_grace, local::SSH_AUTHORIZE_LIMIT) => if !in_time {
                    debug!(%peer, "closing an SSH connection that did not authenticate in time");
                    // Also ends a question to the node that is still open, so the slot is free.
                    let _ = closing_tx.send(true);
                    trigger_transport_abort(&abort_tx);
                },
            }
            session.await;
        });
    }
}

/// Where a connection is on its way to being authenticated.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Login {
    /// The client has yet to present a key that is allowed.
    Pending,
    /// The client proved a key and the node is being asked about it. For a Stopped Sandbox
    /// the answer comes when the Sandbox has started, which can take minutes.
    Asking,
    Authenticated,
}

/// Whether a connection authenticates in time. It has `login_grace` for everything but the
/// time the node is asked about its keys, and `asking_limit` for that, over all its keys
/// together. So a client that sends nothing, or keys that are refused at once, is closed after
/// `login_grace` as before, and no client holds a connection longer than the two together.
async fn authenticated_in_time(mut login: watch::Receiver<Login>, login_grace: Duration, asking_limit: Duration) -> bool {
    let (mut left, mut asking_left) = (login_grace, asking_limit);
    loop {
        let now = *login.borrow_and_update();
        let budget = match now {
            Login::Authenticated => return true,
            Login::Asking => &mut asking_left,
            Login::Pending => &mut left,
        };
        let waiting = Instant::now();
        match tokio::time::timeout(*budget, login.changed()).await {
            Err(_) => return false,
            // The handler is gone: the session ended, which its own task sees.
            Ok(Err(_)) => return true,
            Ok(Ok(())) => *budget = budget.saturating_sub(waiting.elapsed()),
        }
    }
}

/// [`serve_listener_dynamic`] with a configuration that never changes, for tests.
pub async fn serve_listener(
    listener: TcpListener,
    config: Arc<server::Config>,
    state: Arc<SshServerState>,
) -> Result<()> {
    serve_listener_dynamic(listener, DynamicSshConfig::new(config), state).await
}

struct SshFactory {
    state: Arc<SshServerState>,
}

impl server::Server for SshFactory {
    type Handler = SshConnHandler;

    fn new_client(&mut self, peer_addr: Option<SocketAddr>) -> Self::Handler {
        debug!(?peer_addr, "new SSH TCP connection");
        SshConnHandler {
            state: self.state.clone(),
            conn_id: Uuid::new_v4().to_string(),
            abort_tx: Arc::new(Mutex::new(TransportAbortHandle::default())),
            guest_reader: Arc::default(),
            login: None,
            closing: None,
            auth_epoch: 0,
            sandbox_id: None,
            key_fingerprint: None,
            guest: None,
            banner: None,
            banner_sent: false,
            ssh_handle: None,
            ctrl_tx: None,
            data_tx: None,
            pending_closes: Arc::new(Mutex::new(BTreeMap::new())),
            close_notify: Arc::new(Notify::new()),
            pending_resizes: Arc::new(Mutex::new(BTreeMap::new())),
            resize_notify: Arc::new(Notify::new()),
            pending_out_credits: Arc::new(Mutex::new(BTreeMap::new())),
            out_credit_notify: Arc::new(Notify::new()),
            next_stream_id: Arc::new(AtomicU32::new(1)),
            chan_to_stream: BTreeMap::new(),
            launched_channels: BTreeSet::new(),
            stream_to_chan: Arc::new(Mutex::new(BTreeMap::new())),
            chan_out_txs: Arc::new(Mutex::new(BTreeMap::new())),
            fwd_handles: Arc::new(Mutex::new(BTreeMap::new())),
            uncredited_bytes: Arc::new(Mutex::new(BTreeMap::new())),
            pending_pty: BTreeMap::new(),
            pending_env: BTreeMap::new(),
            pending_replies: Arc::new(Mutex::new(BTreeMap::new())),
            bg_tasks: Vec::new(),
        }
    }
}

pub struct SshConnHandler {
    state: Arc<SshServerState>,
    conn_id: String,
    abort_tx: Arc<Mutex<TransportAbortHandle>>,
    guest_reader: Arc<GuestReader>,
    /// Tells the accept loop where the login is, for its deadline ([`authenticated_in_time`]).
    login: Option<watch::Sender<Login>>,
    /// Turns true when the accept loop closes the connection for not authenticating in time.
    closing: Option<watch::Receiver<bool>>,
    auth_epoch: u64,
    sandbox_id: Option<Uuid>,
    key_fingerprint: Option<String>,
    /// Set when the key was allowed in.
    /// The connection to the guest that came with the key's authorization.
    guest: Option<UnixStream>,
    banner: Option<String>,
    banner_sent: bool,
    ssh_handle: Option<server::Handle>,
    /// Requests to the guest that wait for a reply. Bounded; revocations and channel closes
    /// have paths of their own and need no room in it.
    ctrl_tx: Option<mpsc::Sender<Frame>>,
    /// The client's input and end of input for the guest. Bounded, so a client cannot make
    /// this host buffer without limit.
    data_tx: Option<mpsc::Sender<Frame>>,
    /// Channel closes to send to the guest, as `stream -> kill_cgroup`: one entry per stream,
    /// so none is ever dropped for lack of room.
    pending_closes: Arc<Mutex<BTreeMap<u32, bool>>>,
    close_notify: Arc<Notify>,
    /// The latest PTY size per stream: one entry however fast the client resizes.
    pending_resizes: Arc<Mutex<BTreeMap<u32, GuestReq>>>,
    resize_notify: Arc<Notify>,
    /// Output credit to grant the guest per stream (`OutputWindowAdjust`), summed until sent.
    pending_out_credits: Arc<Mutex<BTreeMap<u32, u32>>>,
    out_credit_notify: Arc<Notify>,
    next_stream_id: Arc<AtomicU32>,
    chan_to_stream: BTreeMap<ChannelId, u32>,
    launched_channels: BTreeSet<ChannelId>,
    stream_to_chan: Arc<Mutex<BTreeMap<u32, ChannelId>>>,
    chan_out_txs: Arc<Mutex<BTreeMap<u32, Arc<ChanOutQueue>>>>,
    /// The task forwarding each stream's output to SSH, removed when the channel ends.
    fwd_handles: Arc<Mutex<BTreeMap<u32, tokio::task::AbortHandle>>>,
    /// Per stream, the input bytes sent to the guest for which the SSH window has not been
    /// reopened yet. A guest's `WindowAdjust` reopens at most this much.
    uncredited_bytes: Arc<Mutex<BTreeMap<u32, u32>>>,
    pending_pty: BTreeMap<ChannelId, PtySpec>,
    pending_env: BTreeMap<ChannelId, BTreeMap<String, String>>,
    pending_replies: Arc<Mutex<BTreeMap<u32, oneshot::Sender<GuestResp>>>>,
    bg_tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for SshConnHandler {
    fn drop(&mut self) {
        self.state.active.remove(&self.conn_id);
        for (_, q) in std::mem::take(&mut *self.chan_out_txs.lock().unwrap()) {
            q.close();
        }
        for (_, h) in std::mem::take(&mut *self.fwd_handles.lock().unwrap()) {
            h.abort();
        }
        for t in &self.bg_tasks {
            t.abort();
        }
        // `remove` above and a revocation's taking of the entry exclude each other: either
        // the revocation has the reader by now, or it never will.
        if !self.guest_reader.kept_for_revocation.load(Ordering::SeqCst) {
            self.guest_reader.end();
        }
    }
}

fn try_insert_pending_env(env_map: &mut BTreeMap<String, String>, name: &str, value: &str) -> bool {
    let existing_bytes: usize = env_map.iter().map(|(k, v)| k.len() + v.len()).sum();
    let replaced_bytes = env_map.get(name).map(|v| name.len() + v.len()).unwrap_or(0);
    let new_count = if env_map.contains_key(name) {
        env_map.len()
    } else {
        env_map.len() + 1
    };
    let new_bytes = existing_bytes - replaced_bytes + name.len() + value.len();
    if new_count > MAX_PENDING_ENV_COUNT || new_bytes > MAX_PENDING_ENV_BYTES {
        return false;
    }
    env_map.insert(name.to_owned(), value.to_owned());
    true
}

/// Adds `n` to the count kept for `sid`.
fn add_for_stream(counts: &Mutex<BTreeMap<u32, u32>>, sid: u32, n: u32) {
    let mut counts = counts.lock().unwrap();
    let count = counts.entry(sid).or_insert(0);
    *count = count.saturating_add(n);
}

fn map_ssh_signal(name: &str) -> Sig {
    match name {
        "ABRT" => Sig::ABRT,
        "ALRM" => Sig::ALRM,
        "FPE" => Sig::FPE,
        "HUP" => Sig::HUP,
        "ILL" => Sig::ILL,
        "INT" => Sig::INT,
        "KILL" => Sig::KILL,
        "PIPE" => Sig::PIPE,
        "QUIT" => Sig::QUIT,
        "SEGV" => Sig::SEGV,
        "TERM" => Sig::TERM,
        "USR1" => Sig::USR1,
        other => Sig::Custom(other.to_owned()),
    }
}

impl SshConnHandler {
    fn queue_guest_close(&self, sid: u32, kill_cgroup: bool) {
        {
            let mut g = self.pending_closes.lock().unwrap();
            let entry = g.entry(sid).or_insert(false);
            *entry = *entry || kill_cgroup;
        }
        self.close_notify.notify_one();
    }

    /// `exit_ends_output`: the stream is a command (a session channel), so its end of output
    /// is sent together with its exit status, in that order. The guest reports the end of
    /// the output a moment before the exit status, and a client with no input left (every
    /// multiplexed OpenSSH session) closes the channel as soon as it sees the end of the
    /// output: sent on its own, it would cost that client the exit status.
    fn alloc_stream(&mut self, channel: Channel<Msg>, exit_ends_output: bool) -> u32 {
        let chan_id = channel.id();
        let (_read_half, write_half) = channel.split();
        let sid = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        self.chan_to_stream.insert(chan_id, sid);
        self.stream_to_chan.lock().unwrap().insert(sid, chan_id);

        if let Some(r_handle) = self.ssh_handle.clone() {
            let out_q = ChanOutQueue::new();
            self.chan_out_txs.lock().unwrap().insert(sid, out_q.clone());
            let out_credits = self.pending_out_credits.clone();
            let out_notify = self.out_credit_notify.clone();
            let s2c = self.stream_to_chan.clone();
            let uncred = self.uncredited_bytes.clone();
            let chan_out_txs = self.chan_out_txs.clone();
            let fwd_handles = self.fwd_handles.clone();
            let fwd = tokio::spawn(async move {
                // Once the SSH channel has taken `len` bytes, the guest may send as many more.
                let grant_guest = |len: usize| {
                    if len > 0 {
                        add_for_stream(&out_credits, sid, len as u32);
                        out_notify.notify_one();
                    }
                };
                while let Some(ev) = out_q.pop().await {
                    match ev {
                        ChanOutEvent::DataOut(bytes) => {
                            // `ChannelWriteHalf::data` waits for this channel's own SSH window
                            // before it queues anything on the session, so a channel whose
                            // client does not read holds up no other channel.
                            let res = write_half.data(bytes.as_slice()).await;
                            out_q.release_bytes(bytes.len());
                            if res.is_err() {
                                break;
                            }
                            grant_guest(bytes.len());
                        }
                        ChanOutEvent::DataErr(bytes) => {
                            let res = write_half.extended_data(1, bytes.as_slice()).await;
                            out_q.release_bytes(bytes.len());
                            if res.is_err() {
                                break;
                            }
                            grant_guest(bytes.len());
                        }
                        ChanOutEvent::Eof => {
                            if !exit_ends_output {
                                let _ = write_half.eof().await;
                            }
                        }
                        ChanOutEvent::Exit { exit_code, signal } => {
                            if let Some(sig) = signal {
                                let _ = r_handle
                                    .exit_signal_request(
                                        chan_id,
                                        map_ssh_signal(&sig),
                                        false,
                                        String::new(),
                                        String::new(),
                                    )
                                    .await;
                            } else {
                                let code = if exit_code < 0 { 1 } else { exit_code as u32 };
                                let _ = write_half.exit_status(code).await;
                            }
                            let _ = write_half.eof().await;
                            let _ = write_half.close().await;
                            break;
                        }
                    }
                }
                out_q.close();
                chan_out_txs.lock().unwrap().remove(&sid);
                s2c.lock().unwrap().remove(&sid);
                uncred.lock().unwrap().remove(&sid);
                fwd_handles.lock().unwrap().remove(&sid);
            });
            self.fwd_handles
                .lock()
                .unwrap()
                .insert(sid, fwd.abort_handle());
        }
        sid
    }

    async fn send_control_and_wait(&self, sid: u32, req: &GuestReq) -> Result<GuestResp> {
        let tx = self
            .ctrl_tx
            .as_ref()
            .context("guest stream not connected")?;
        let (rtx, rrx) = oneshot::channel();
        self.pending_replies.lock().unwrap().insert(sid, rtx);
        let send_res =
            tokio::time::timeout(Duration::from_secs(5), tx.send(Frame::control(sid, req)?)).await;
        if !matches!(send_res, Ok(Ok(()))) {
            self.pending_replies.lock().unwrap().remove(&sid);
            bail!("guest control writer closed or stalled");
        }
        let res = tokio::time::timeout(Duration::from_secs(15), rrx).await;
        self.pending_replies.lock().unwrap().remove(&sid);
        let resp = res
            .context("guest control response timed out")?
            .context("guest control channel closed")?;
        Ok(resp)
    }

    async fn start_session_channel(
        &mut self,
        channel: ChannelId,
        mode: SshSessionMode,
        session: &mut Session,
    ) -> Result<()> {
        if self.launched_channels.contains(&channel) {
            session.channel_failure(channel)?;
            return Ok(());
        }
        let Some(&sid) = self.chan_to_stream.get(&channel) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        let pty = self.pending_pty.remove(&channel);
        let env = self.pending_env.remove(&channel).unwrap_or_default();
        let req = GuestReq::SshOpenSession {
            conn_id: self.conn_id.clone(),
            mode,
            pty,
            env,
        };
        match self.send_control_and_wait(sid, &req).await {
            Ok(GuestResp::Ok { .. }) => {
                self.launched_channels.insert(channel);
                session.channel_success(channel)?;
                let h = session.handle();
                tokio::spawn(async move {
                    let _ = h.channel_consumed(channel, CHANNEL_WINDOW_BYTES).await;
                });
                if !self.banner_sent
                    && let Some(b) = self.banner.as_ref()
                {
                    self.banner_sent = true;
                    let _ = session.extended_data(channel, 1, b.as_bytes().to_vec());
                }
            }
            Ok(GuestResp::Error { message }) => {
                warn!("guest refused SSH session channel: {message}");
                session.channel_failure(channel)?;
            }
            other => {
                warn!("unexpected guest response to SshOpenSession: {other:?}");
                session.channel_failure(channel)?;
            }
        }
        Ok(())
    }
}

/// Returns once the accept loop has said it is closing the connection.
async fn closed(closing: Option<watch::Receiver<bool>>) {
    match closing {
        Some(mut closing) => {
            if closing.wait_for(|closing| *closing).await.is_err() {
                std::future::pending::<()>().await;
            }
        }
        None => std::future::pending().await,
    }
}

impl SshConnHandler {
    fn login_is(&self, now: Login) {
        if let Some(login) = &self.login {
            let _ = login.send(now);
        }
    }
}

impl server::Handler for SshConnHandler {
    type Error = anyhow::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<server::Auth> {
        let Ok(sandbox_id) = Uuid::parse_str(user) else {
            return Ok(server::Auth::reject());
        };
        let fp = key.public_key.fingerprint(HashAlg::Sha256).to_string();
        let pub_openssh = key.public_key.to_openssh()?;
        let epoch_before = self.state.active.revocation_epoch();
        self.login_is(Login::Asking);
        let decision = tokio::select! {
            decision = self.state.authorizer.authorize(sandbox_id, &fp, &pub_openssh) => decision,
            () = closed(self.closing.clone()) => Err(anyhow::anyhow!("the connection ran out of time to authenticate")),
        };
        self.login_is(Login::Pending);
        match decision {
            Ok(AuthDecision::Allowed { guest, banner }) => {
                if self
                    .state
                    .active
                    .was_revoked_since(epoch_before, sandbox_id, &fp)
                {
                    return Ok(server::Auth::reject());
                }
                self.auth_epoch = epoch_before;
                self.sandbox_id = Some(sandbox_id);
                self.key_fingerprint = Some(fp);
                self.guest = Some(guest);
                self.banner = banner;
                Ok(server::Auth::Accept)
            }
            Ok(AuthDecision::Refused { reason }) => {
                debug!(%sandbox_id, reason = reason.as_deref().unwrap_or(""), "SSH key refused");
                Ok(server::Auth::reject())
            }
            Err(e) => {
                warn!("Control unavailable during SSH auth: {e:#}");
                Ok(server::Auth::reject())
            }
        }
    }

    async fn auth_succeeded(&mut self, session: &mut Session) -> Result<()> {
        self.login_is(Login::Authenticated);
        let guest_stream = self.guest.take().context("missing connection to the guest")?;
        let sandbox_id = self.sandbox_id.context("missing sandbox_id")?;
        let key_fp = self.key_fingerprint.clone().context("missing key_fp")?;

        let (mut gr, mut gw) = tokio::io::split(guest_stream);

        // What the guest writer below sends. It always takes the first of these that is ready:
        // - revocations, ahead of whatever else is waiting;
        // - output credit, summed per stream, so channels that are being read keep flowing;
        // - requests, the latest resize per stream, and client input. The two queues are
        //   bounded, so neither a client nor a guest can make this host buffer without limit;
        // - closes, one pending entry per stream.
        let (revoke_tx, mut revoke_rx) = mpsc::unbounded_channel::<Frame>();
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Frame>(GUEST_CTRL_QUEUE_CAP);
        let (data_tx, mut data_rx) = mpsc::channel::<Frame>(GUEST_DATA_QUEUE_CAP);
        self.ctrl_tx = Some(ctrl_tx);
        self.data_tx = Some(data_tx);

        let handle = session.handle();
        self.ssh_handle = Some(handle.clone());
        let registered = self.state.active.register_if_not_revoked(
            self.auth_epoch,
            self.conn_id.clone(),
            sandbox_id,
            key_fp.clone(),
            handle.clone(),
            self.abort_tx.clone(),
            self.guest_reader.clone(),
            revoke_tx,
            self.pending_replies.clone(),
            self.next_stream_id.clone(),
        );
        if !registered {
            trigger_transport_abort(&self.abort_tx);
            anyhow::bail!("SSH key revoked during connection admission");
        }

        // Flow control for the client's input, end to end:
        // - the writer counts in `uncredited_bytes` every input byte it sends to the guest;
        // - the reader reopens the SSH window only when the guest reports input consumed
        //   (`WindowAdjust`), and by no more than that count. A slow consumer in the Sandbox
        //   therefore slows its client down, and a guest cannot claim credit for input it
        //   was never sent.
        let uncred_w = self.uncredited_bytes.clone();
        let closes_w = self.pending_closes.clone();
        let close_notify_w = self.close_notify.clone();
        let resizes_w = self.pending_resizes.clone();
        let resize_notify_w = self.resize_notify.clone();
        let out_credits_w = self.pending_out_credits.clone();
        let out_credit_notify_w = self.out_credit_notify.clone();
        let w_task = tokio::spawn(async move {
            'writer: loop {
                tokio::select! {
                    biased;
                    maybe_revoke = revoke_rx.recv() => {
                        let Some(frame) = maybe_revoke else { break; };
                        if write_frame(&mut gw, &frame).await.is_err() {
                            break;
                        }
                    }
                    _ = out_credit_notify_w.notified() => {
                        let batch = std::mem::take(&mut *out_credits_w.lock().unwrap());
                        for (sid, delta) in batch {
                            if delta > 0
                                && write_frame(&mut gw, &Frame::output_window_adjust(sid, delta))
                                    .await
                                    .is_err()
                            {
                                break 'writer;
                            }
                        }
                    }
                    maybe_ctrl = ctrl_rx.recv() => {
                        let Some(frame) = maybe_ctrl else { break; };
                        if write_frame(&mut gw, &frame).await.is_err() {
                            break;
                        }
                    }
                    _ = resize_notify_w.notified() => {
                        let batch = std::mem::take(&mut *resizes_w.lock().unwrap());
                        for (sid, req) in batch {
                            if let Ok(frame) = Frame::control(sid, &req)
                                && write_frame(&mut gw, &frame).await.is_err()
                            {
                                break 'writer;
                            }
                        }
                    }
                    maybe_data = data_rx.recv() => {
                        let Some(frame) = maybe_data else { break; };
                        let n = frame.payload.len() as u32;
                        if frame.kind == FrameKind::DataIn && n > 0 {
                            add_for_stream(&uncred_w, frame.stream_id, n);
                        }
                        if write_frame(&mut gw, &frame).await.is_err() {
                            break;
                        }
                    }
                    // Closes come last: a close must not overtake the open, the input or the
                    // end of input queued before it for the same stream.
                    _ = close_notify_w.notified() => {
                        let batch = std::mem::take(&mut *closes_w.lock().unwrap());
                        for (sid, kill_cgroup) in batch {
                            if let Ok(frame) = Frame::control(sid, &GuestReq::SshCloseChannel { kill_cgroup })
                                && write_frame(&mut gw, &frame).await.is_err()
                            {
                                break 'writer;
                            }
                        }
                    }
                }
            }
        });
        self.bg_tasks.push(w_task);

        let s2c = self.stream_to_chan.clone();
        let chan_out_r = self.chan_out_txs.clone();
        let closes_r = self.pending_closes.clone();
        let close_notify_r = self.close_notify.clone();
        let uncred_r = self.uncredited_bytes.clone();
        let pending = self.pending_replies.clone();
        let r_handle = handle.clone();
        let r_abort = self.abort_tx.clone();
        let r_task = tokio::spawn(async move {
            while let Ok(Some(frame)) = read_frame(&mut gr).await {
                match frame.kind {
                    FrameKind::Control => {
                        if let Ok(resp) = frame.decode_control::<GuestResp>() {
                            if let GuestResp::StreamExit {
                                exit_code, signal, ..
                            } = resp
                            {
                                let entry_opt = chan_out_r.lock().unwrap().remove(&frame.stream_id);
                                if let Some(q) = entry_opt {
                                    q.push_exit(exit_code, signal);
                                } else {
                                    uncred_r.lock().unwrap().remove(&frame.stream_id);
                                    if let Some(ch) = s2c.lock().unwrap().remove(&frame.stream_id) {
                                        let h = r_handle.clone();
                                        tokio::spawn(async move {
                                            let _ = h.close(ch).await;
                                        });
                                    }
                                }
                                continue;
                            }
                            let tx_opt = pending.lock().unwrap().remove(&frame.stream_id);
                            if let Some(tx) = tx_opt {
                                let _ = tx.send(resp);
                            }
                        }
                    }
                    FrameKind::DataOut | FrameKind::DataErr => {
                        let is_err = frame.kind == FrameKind::DataErr;
                        let len = frame.payload.len();
                        let entry_opt = chan_out_r.lock().unwrap().get(&frame.stream_id).cloned();
                        if let Some(q) = entry_opt
                            && let Err(prev_bytes) = q.push_data(is_err, frame.payload)
                        {
                            warn!(
                                stream_id = frame.stream_id,
                                frame_bytes = len,
                                queued_bytes = prev_bytes,
                                "guest exceeded host-enforced output credit; terminating offending channel"
                            );
                            q.close();
                            chan_out_r.lock().unwrap().remove(&frame.stream_id);
                            {
                                let mut cg = closes_r.lock().unwrap();
                                cg.insert(frame.stream_id, true);
                            }
                            close_notify_r.notify_one();
                            if let Some(ch) = s2c.lock().unwrap().remove(&frame.stream_id) {
                                let h = r_handle.clone();
                                tokio::spawn(async move {
                                    let _ = h.close(ch).await;
                                });
                            }
                        }
                    }
                    FrameKind::Eof => {
                        let entry_opt = chan_out_r.lock().unwrap().get(&frame.stream_id).cloned();
                        if let Some(q) = entry_opt {
                            q.push_eof();
                        }
                    }
                    FrameKind::WindowAdjust => {
                        if frame.payload.len() == 4 {
                            let requested = u32::from_be_bytes([
                                frame.payload[0],
                                frame.payload[1],
                                frame.payload[2],
                                frame.payload[3],
                            ]);
                            let grant = {
                                let mut g = uncred_r.lock().unwrap();
                                if let Some(uncred) = g.get_mut(&frame.stream_id) {
                                    let take = requested.min(*uncred);
                                    *uncred -= take;
                                    take
                                } else {
                                    0
                                }
                            };
                            if grant > 0 {
                                let ch_opt = s2c.lock().unwrap().get(&frame.stream_id).copied();
                                if let Some(ch) = ch_opt {
                                    // In its own task: the reader must never wait on the SSH
                                    // session.
                                    let h = r_handle.clone();
                                    tokio::spawn(async move {
                                        let _ = h.channel_consumed(ch, grant).await;
                                    });
                                }
                            }
                        }
                    }
                    FrameKind::DataIn | FrameKind::OutputWindowAdjust => {}
                }
            }
            chan_out_r.lock().unwrap().clear();
            let _ = tokio::time::timeout(
                DISCONNECT_GRACE,
                r_handle.disconnect(
                    Disconnect::ByApplication,
                    "Sandbox disconnected".into(),
                    "en".into(),
                ),
            )
            .await;
            trigger_transport_abort(&r_abort);
        });
        *self.guest_reader.task.lock().unwrap() = Some(r_task.abort_handle());

        let authz = self.state.authorizer.clone();
        let active = self.state.active.clone();
        let verify_every = self.state.verify_interval;
        let grace = self.state.partition_grace;
        let v_task = tokio::spawn(async move {
            let mut last_confirmed = Instant::now();
            loop {
                tokio::time::sleep(verify_every).await;
                match authz.verify_session(sandbox_id, &key_fp).await {
                    Ok(true) => {
                        last_confirmed = Instant::now();
                    }
                    Ok(false) => {
                        info!(%sandbox_id, "SSH session revoked by Control verdict");
                        active.revoke(sandbox_id, Some(&key_fp)).await;
                        break;
                    }
                    Err(_) => {
                        if last_confirmed.elapsed() >= grace {
                            warn!(%sandbox_id, "SSH partition confirmation grace elapsed; closing session");
                            active.revoke(sandbox_id, Some(&key_fp)).await;
                            break;
                        }
                    }
                }
            }
        });
        self.bg_tasks.push(v_task);

        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<()> {
        if self.chan_to_stream.len() >= MAX_CHANNELS_PER_CONN {
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        }
        self.alloc_stream(channel, true);
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<()> {
        if self.chan_to_stream.len() >= MAX_CHANNELS_PER_CONN {
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        }
        let Ok(port) = u16::try_from(port_to_connect) else {
            reply.reject(ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        };
        let cid = channel.id();
        let sid = self.alloc_stream(channel, false);
        let req = GuestReq::SshOpenDirectTcpip {
            conn_id: self.conn_id.clone(),
            host: host_to_connect.to_owned(),
            port,
        };
        match self.send_control_and_wait(sid, &req).await {
            Ok(GuestResp::Ok { .. }) => {
                self.launched_channels.insert(cid);
                reply.accept().await;
                let h = session.handle();
                tokio::spawn(async move {
                    let _ = h.channel_consumed(cid, CHANNEL_WINDOW_BYTES).await;
                });
            }
            Ok(GuestResp::Error { message }) => {
                warn!("direct-tcpip refused by guest: {message}");
                self.chan_to_stream.remove(&cid);
                self.chan_out_txs.lock().unwrap().remove(&sid);
                self.stream_to_chan.lock().unwrap().remove(&sid);
                if let Some(h) = self.fwd_handles.lock().unwrap().remove(&sid) {
                    h.abort();
                }
                reply.reject(ChannelOpenFailure::ConnectFailed).await;
            }
            _ => {
                self.chan_to_stream.remove(&cid);
                if let Some(q) = self.chan_out_txs.lock().unwrap().remove(&sid) {
                    q.close();
                }
                self.stream_to_chan.lock().unwrap().remove(&sid);
                if let Some(h) = self.fwd_handles.lock().unwrap().remove(&sid) {
                    h.abort();
                }
                self.queue_guest_close(sid, false);
                reply.reject(ChannelOpenFailure::ConnectFailed).await;
            }
        }
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<()> {
        if !self.chan_to_stream.contains_key(&channel) || self.launched_channels.contains(&channel)
        {
            session.channel_failure(channel)?;
            return Ok(());
        }
        self.pending_pty.insert(
            channel,
            PtySpec {
                term: term.chars().take(128).collect(),
                cols: col_width,
                rows: row_height,
                pixel_w: pix_width,
                pixel_h: pix_height,
                modes: encode_rfc4254_pty_modes(modes),
            },
        );
        session.channel_success(channel)?;
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> Result<()> {
        if !self.chan_to_stream.contains_key(&channel) || self.launched_channels.contains(&channel)
        {
            session.channel_failure(channel)?;
            return Ok(());
        }
        let env_map = self.pending_env.entry(channel).or_default();
        if !try_insert_pending_env(env_map, variable_name, variable_value) {
            session.channel_failure(channel)?;
            return Ok(());
        }
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<()> {
        self.start_session_channel(channel, SshSessionMode::Shell, session)
            .await
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<()> {
        let cmd = String::from_utf8_lossy(data).into_owned();
        self.start_session_channel(channel, SshSessionMode::Exec { command: cmd }, session)
            .await
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<()> {
        if name == "sftp" {
            self.start_session_channel(channel, SshSessionMode::Sftp, session)
                .await
        } else {
            session.channel_failure(channel)?;
            Ok(())
        }
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        _: &mut Session,
    ) -> Result<()> {
        if let Some(&sid) = self.chan_to_stream.get(&channel) {
            self.pending_resizes.lock().unwrap().insert(
                sid,
                GuestReq::SshPtyResize {
                    cols: col_width,
                    rows: row_height,
                    pixel_w: pix_width,
                    pixel_h: pix_height,
                },
            );
            self.resize_notify.notify_one();
        }
        Ok(())
    }

    async fn data(&mut self, channel: ChannelId, data: &[u8], _: &mut Session) -> Result<()> {
        if let (Some(&sid), Some(tx)) = (self.chan_to_stream.get(&channel), &self.data_tx) {
            let _ = tx
                .send(Frame::data(FrameKind::DataIn, sid, data.to_vec()))
                .await;
        }
        Ok(())
    }

    async fn channel_eof(&mut self, channel: ChannelId, _: &mut Session) -> Result<()> {
        if let (Some(&sid), Some(tx)) = (self.chan_to_stream.get(&channel), &self.data_tx) {
            let _ = tx.send(Frame::eof(sid)).await;
        }
        Ok(())
    }

    async fn channel_close(&mut self, channel: ChannelId, _: &mut Session) -> Result<()> {
        self.pending_pty.remove(&channel);
        self.pending_env.remove(&channel);
        self.launched_channels.remove(&channel);
        if let Some(sid) = self.chan_to_stream.remove(&channel) {
            self.chan_out_txs.lock().unwrap().remove(&sid);
            self.stream_to_chan.lock().unwrap().remove(&sid);
            self.uncredited_bytes.lock().unwrap().remove(&sid);
            self.pending_resizes.lock().unwrap().remove(&sid);
            self.pending_out_credits.lock().unwrap().remove(&sid);
            if let Some(h) = self.fwd_handles.lock().unwrap().remove(&sid) {
                h.abort();
            }
            // Through `pending_closes`, which holds one entry per stream and so cannot be full:
            // the close is never dropped for lack of room.
            self.queue_guest_close(sid, false);
        }
        Ok(())
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        _: bool,
        _: &str,
        _: &str,
        _: u32,
        session: &mut Session,
    ) -> Result<()> {
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn tcpip_forward(&mut self, _: &str, _: &mut u32, _: &mut Session) -> Result<bool> {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_login_has_its_grace_and_one_limit_for_asking_the_node() {
        // A hundredth of the real times: 30 s of grace, 330 s for asking.
        const GRACE: Duration = Duration::from_millis(300);
        const ASKING: Duration = Duration::from_millis(3300);
        let watched = |steps: Vec<(u64, Login)>| async move {
            let (login, seen) = watch::channel(Login::Pending);
            let started = Instant::now();
            let client = tokio::spawn(async move {
                for (after_ms, now) in steps {
                    tokio::time::sleep(Duration::from_millis(after_ms)).await;
                    let _ = login.send(now);
                }
                std::future::pending::<()>().await
            });
            let in_time = authenticated_in_time(seen, GRACE, ASKING).await;
            client.abort();
            (in_time, started.elapsed().as_millis() as u64)
        };
        let about = |took: u64, expected: u64| (expected..expected + 250).contains(&took);
        // A client that offers nothing is closed at the grace.
        let (in_time, took) = watched(vec![]).await;
        assert!(!in_time && about(took, 300), "{took}");
        // A login that waits five minutes for its Sandbox to start is in time.
        let (in_time, _) = watched(vec![(20, Login::Asking), (3000, Login::Pending), (0, Login::Authenticated)]).await;
        assert!(in_time);
        // Keys that are refused at once do not stretch the grace.
        let (in_time, took) = watched(vec![(100, Login::Asking), (0, Login::Pending), (100, Login::Asking), (0, Login::Pending)]).await;
        assert!(!in_time && about(took, 300), "{took}");
        // Slow answers for key after key: closed when the one limit for asking is used up,
        // during the second question.
        let (in_time, took) = watched(vec![(10, Login::Asking), (3000, Login::Pending), (10, Login::Asking), (3000, Login::Pending)]).await;
        assert!(!in_time && about(took, 10 + 3000 + 10 + 300), "{took}");
    }

    #[tokio::test]
    async fn the_node_is_no_longer_asked_once_the_connection_is_closing() {
        let (closing_tx, closing) = watch::channel(false);
        let asked = tokio::spawn(async move {
            tokio::select! {
                () = std::future::pending::<()>() => "answered",
                () = closed(Some(closing)) => "given up",
            }
        });
        tokio::task::yield_now().await;
        assert!(!asked.is_finished());
        closing_tx.send(true).unwrap();
        assert_eq!(asked.await.unwrap(), "given up");
    }

    #[tokio::test]
    async fn revocation_between_authorize_and_registration_is_never_missed() {
        let active = ActiveConnections::default();
        let sbx = Uuid::new_v4();
        let fp = "SHA256:test-key-fp";

        // 1. Admission starts at epoch 0.
        let ep_before = active.revocation_epoch();
        assert!(!active.was_revoked_since(ep_before, sbx, fp));

        // 2. A revocation arrives while authorize() is in flight; no connection is registered yet.
        let resp = active.revoke(sbx, Some(fp)).await;
        assert_eq!(resp.revoked_connections, 0);
        assert!(resp.revocation_delivered);

        // 3. The check after authorize() finds it.
        assert!(active.was_revoked_since(ep_before, sbx, fp));
        // Another Sandbox and another key are not affected.
        assert!(!active.was_revoked_since(ep_before, Uuid::new_v4(), fp));
        assert!(!active.was_revoked_since(ep_before, sbx, "SHA256:other"));

        // 4. An admission that starts after the revocation sees the newer epoch and is allowed.
        let ep_after = active.revocation_epoch();
        assert!(!active.was_revoked_since(ep_after, sbx, fp));
    }

    #[tokio::test]
    async fn transport_abort_shuts_down_tcp_immediately_without_polling_stream() {
        use tokio::io::AsyncReadExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server_sock, _) = listener.accept().await.unwrap();

        // `_abortable` is never polled, like the stream of a russh task that waits in a handler.
        let (_abortable, abort_handle) = AbortableStream::new(server_sock).unwrap();

        trigger_transport_abort(&abort_handle);

        // The peer sees the end of the stream within 200 ms all the same.
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_millis(200), client.read(&mut buf))
            .await
            .expect("the peer did not see the shutdown")
            .unwrap();
        assert_eq!(
            n, 0,
            "expected immediate EOF after out-of-band TCP shutdown"
        );
    }

    #[test]
    fn pending_env_bounds_count_and_total_bytes_and_encodes_rfc4254_modes() {
        let mut env = BTreeMap::new();
        for i in 0..MAX_PENDING_ENV_COUNT {
            assert!(try_insert_pending_env(&mut env, &format!("K{i}"), "v"));
        }
        // One variable more than the limit is refused.
        assert!(!try_insert_pending_env(&mut env, "OVERFLOW", "v"));
        // Changing an existing variable within the byte limit is allowed.
        assert!(try_insert_pending_env(&mut env, "K0", "updated"));
        // A value that takes the total over MAX_PENDING_ENV_BYTES is refused.
        assert!(!try_insert_pending_env(
            &mut env,
            "K0",
            &"x".repeat(MAX_PENDING_ENV_BYTES)
        ));

        // RFC 4254 encoding: ECHO=0, ICANON=1, ended by TTY_OP_END (0).
        let encoded = encode_rfc4254_pty_modes(&[(Pty::ECHO, 0), (Pty::ICANON, 1)]);
        assert_eq!(encoded, vec![53, 0, 0, 0, 0, 51, 0, 0, 0, 1, 0]);
    }

    #[tokio::test]
    async fn chan_out_queue_coalesces_small_writes_deduplicates_eof_and_enforces_credit() {
        let q = ChanOutQueue::new();
        // 5000 one-byte writes are within the credit and merge into one event.
        for _ in 0..5000 {
            q.push_data(false, vec![b'a']).unwrap();
        }
        assert_eq!(q.inner.lock().unwrap().events.len(), 1);
        assert_eq!(q.inner.lock().unwrap().in_flight_bytes, 5000);

        // 1000 EOFs queue one event.
        for _ in 0..1000 {
            q.push_eof();
        }
        assert_eq!(q.inner.lock().unwrap().events.len(), 2);

        // The merged 5000 bytes come out as one event; their credit is released.
        match q.pop().await.unwrap() {
            ChanOutEvent::DataOut(b) => {
                assert_eq!(b.len(), 5000);
                q.release_bytes(b.len());
            }
            _ => panic!("expected DataOut"),
        }
        assert!(matches!(q.pop().await.unwrap(), ChanOutEvent::Eof));

        // One byte beyond GUEST_OUTPUT_WINDOW_BYTES is an error.
        let q2 = ChanOutQueue::new();
        for _ in 0..4 {
            q2.push_data(false, vec![0u8; 64 * 1024]).unwrap();
        }
        assert!(q2.push_data(false, vec![1u8]).is_err());
    }

    #[tokio::test]
    async fn a_revocation_matches_only_within_its_own_window() {
        let active = ActiveConnections::default();
        let sbx = Uuid::new_v4();
        let fp = "SHA256:test-key-fp";
        let before = active.revocation_epoch();
        active.revoke(sbx, Some(fp)).await;
        assert!(active.was_revoked_since(before, sbx, fp));

        // The same entry, recorded longer ago than the window, with no later revocation
        // to prune it.
        let long_ago = Instant::now()
            .checked_sub(REVOCATION_MEMORY + Duration::from_secs(1))
            .unwrap();
        active.inner.lock().unwrap().recent_revocations[0].1 = long_ago;
        assert!(!active.was_revoked_since(before, sbx, fp));
    }

    #[tokio::test]
    async fn ssh_stops_being_served_when_the_admin_socket_server_ends() {
        let ssh_forever = std::future::pending::<Result<()>>();
        let err = serve_while_admin_serves(ssh_forever, async { Ok(()) })
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("admin socket stopped serving"),
            "{err:#}"
        );

        let broke = async { Err(std::io::Error::other("accept failed")) };
        let err = serve_while_admin_serves(std::future::pending(), broke)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("accept failed"), "{err:#}");

        // The SSH server's own end is passed on as it is.
        let admin_forever = std::future::pending::<std::io::Result<()>>();
        assert!(
            serve_while_admin_serves(async { Ok(()) }, admin_forever)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn a_host_certificate_is_absent_or_valid_for_the_host_key_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("host-cert.pub");
        let ca = generate_ed25519_key().unwrap();
        let host_key = generate_ed25519_key().unwrap();
        let sign = |key: &PrivateKey| {
            sign_host_cert(
                &ca,
                key.public_key(),
                "node-1",
                &["127.0.0.1".into()],
                Duration::from_secs(60),
            )
            .unwrap()
            .to_openssh()
            .unwrap()
        };

        assert!(
            read_host_cert(&path, &host_key).unwrap().is_none(),
            "no file yet"
        );

        std::fs::write(&path, "not a certificate\n").unwrap();
        assert!(read_host_cert(&path, &host_key).is_err(), "garbage");
        std::fs::write(&path, "").unwrap();
        assert!(read_host_cert(&path, &host_key).is_err(), "an empty file");
        std::fs::write(&path, sign(&generate_ed25519_key().unwrap())).unwrap();
        let other = read_host_cert(&path, &host_key).unwrap_err().to_string();
        assert!(other.contains("another key"), "{other}");
        assert!(
            tokio::time::timeout(
                Duration::from_secs(1),
                wait_for_host_cert(&path, &host_key, Duration::from_millis(10))
            )
            .await
            .unwrap()
            .is_err(),
            "waiting ends with the error, it does not wait for a better file"
        );

        std::fs::remove_file(&path).unwrap();
        let waiting = wait_for_host_cert(&path, &host_key, Duration::from_millis(10));
        tokio::pin!(waiting);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut waiting)
                .await
                .is_err(),
            "it waits while there is no file"
        );
        std::fs::write(&path, sign(&host_key)).unwrap();
        let (text, _) = tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(text, std::fs::read_to_string(&path).unwrap());
    }
}
