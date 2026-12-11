//! `ortam-ssh`: the SSH server of one node. It terminates SSH itself (`russh`) and carries each
//! channel over vsock to `ortam-guest`, so no `sshd` runs in a Sandbox. Its host certificate is
//! replaced without a restart, and an open session goes on while Control cannot be reached:
//! it is closed when a check fails and none has succeeded for
//! `SshServerState::partition_grace`.

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use ortam_proto::slots::{Slot, Slots};
use ortam_proto::vsock::{
    Frame, FrameKind, GuestReq, GuestResp, PtySpec, SshSessionMode, read_frame_within, write_frame,
};
use ortam_proto::{
    RevokeSshReq, RevokeSshResp, SshAuthorizeReq, SshVerifySessionReq, SshVerifySessionResp, local,
};
use russh::keys::ssh_key::HashAlg;
use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::{Certificate, PrivateKey, PublicKey};
use russh::server::{self, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, ChannelOpenFailure, Disconnect, Pty, Sig};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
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

pub mod memory;

pub const MAX_CONCURRENT_SSH_CONNS: usize = 256;
/// Of those, the most from one source (`ortam_proto::slots::source`).
pub const MAX_SSH_CONNS_PER_SOURCE: usize = 64;
/// A connection that has not authenticated after this long is closed.
pub const LOGIN_GRACE: Duration = Duration::from_secs(30);
/// What a client may send before it has logged in. Key exchange and a login with a few keys
/// take a few KiB. A connection that sends more is ended, so a client that never logs in
/// cannot make the kernel grow a large receive buffer for it and keep it full.
pub const PRE_LOGIN_BYTES: usize = 256 * 1024;
/// Signed logins a connection may have refused; the client is then disconnected.
pub const MAX_REFUSED_LOGINS: usize = 3;
/// Keys a connection may offer, before signing with one, and have refused; the client is then
/// disconnected. Enough for an agent with many keys.
pub const MAX_REFUSED_OFFERS: usize = 32;
/// How long the answer to a refused signed login waits. A refused offer is answered at once.
const REFUSED_LOGIN_DELAY: Duration = Duration::from_millis(500);
/// Refusals of any kind a connection may have, also those `russh` gives on its own (a bad
/// signature or certificate, another method, the `none` request); the client is then
/// disconnected.
const MAX_REFUSALS: usize = MAX_REFUSED_OFFERS + MAX_REFUSED_LOGINS + 8;
pub const MAX_CHANNELS_PER_CONN: usize = 32;
pub const MAX_PENDING_ENV_COUNT: usize = 64;
/// The most bytes of environment (names and values) a channel may set before it starts.
pub const MAX_PENDING_ENV_BYTES: usize = 16 * 1024;
pub const GUEST_CTRL_QUEUE_CAP: usize = 128;
/// Client input frames (up to [`MAX_CLIENT_DATA_BYTES`] each) queued for the guest: a burst
/// buffer only, since each channel's window bounds its input.
pub const GUEST_DATA_QUEUE_CAP: usize = 16;
/// The most data a client may send in one packet. A larger one ends the connection.
pub const MAX_CLIENT_DATA_BYTES: usize = 32 * 1024;
/// The output a guest may send on one channel before this host grants more. It equals the
/// guest's `SSH_OUTPUT_WINDOW_INIT`, and this host enforces it.
pub const GUEST_OUTPUT_WINDOW_BYTES: usize = 256 * 1024;
pub const MAX_GUEST_DATA_FRAME_BYTES: usize = 64 * 1024;
/// Queued output for a connection's client that never waits for other connections: one
/// channel's whole credit, with what its queued events cost.
pub const OUTPUT_FLOOR_BYTES: usize = GUEST_OUTPUT_WINDOW_BYTES + (FLOOR_OUT_EVENTS + 2) * OUT_EVENT_COST;
/// Queued output the connections of a server share above their floors.
pub const OUTPUT_POOL_BYTES: usize = 64 * 1024 * 1024;
/// What the connections from one source (as connection slots count them, a loopback client
/// each connection on its own) may hold of each pool together is the pool divided by this.
pub const SHARE_DIVISOR: usize = 4;
/// The input window a channel has of its own. All channels of a connection together have at
/// most `MAX_CHANNELS_PER_CONN` times this: 1 MiB.
pub const INPUT_WINDOW_FLOOR: u32 = MIN_WINDOW_RETURN;
/// Input window the channels of a server share above their floors.
pub const INPUT_POOL_BYTES: usize = 64 * 1024 * 1024;
/// The SSH receive window of a channel. It is reopened by hand, as the guest consumes input.
pub const CHANNEL_WINDOW_BYTES: u32 = 1024 * 1024;
/// The least window reopened at once, or half the channel's window if that is less. Once the
/// guest has consumed its input the client has at least half its window, and a guest that
/// reports its input consumed byte by byte costs no more SSH messages than one that reports
/// it in large steps.
pub const MIN_WINDOW_RETURN: u32 = CHANNEL_WINDOW_BYTES / 32;
/// How long client input may wait for the guest to take it before the connection ends: only
/// a guest that stopped reading its connection takes none.
const GUEST_INPUT_WAIT: Duration = Duration::from_secs(60);
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
pub const KEEPALIVE_MAX: usize = 4;
/// A connection whose client sends nothing, or does not read what it is sent, for this long is
/// closed (one that does not answer keepalives is closed sooner). A login that waits for its
/// Sandbox to start does not count: the time runs from the end of the answer (`russh`'s
/// `slow-reply.patch`).
pub const INACTIVITY_LIMIT: Duration = Duration::from_secs(360);
/// Data events a connection's floor has room for beside a channel's whole credit (and the
/// event being written, and the frame being added). More events (alternating small stdout and
/// stderr frames do not merge) are not refused: what they cost is counted (`OUT_EVENT_COST`),
/// so the connection waits for room like for any output. A channel ends instead only when it
/// would have more than this many events queued without room ([`ConnOutput::reserve`]).
const FLOOR_OUT_EVENTS: usize = 1024;
/// What a queued data event costs beyond its bytes, counted against the connection's output
/// floor and the pool: its place in the queue (32 bytes; the queue keeps at most twice its
/// length) and its allocation (at least 32 bytes), so at most 1.5 times this.
const OUT_EVENT_COST: usize = 64;
const _: () = assert!(std::mem::size_of::<ChanOutEvent>() <= OUT_EVENT_COST / 2);
/// The longest signal name kept from a guest's exit report.
const MAX_SIGNAL_NAME_CHARS: usize = 32;
/// The opcode that ends a list of PTY modes (RFC 4254 section 8).
const TTY_OP_END: u8 = 0;
/// How long a recorded revocation refuses connections that were authorized before it. Far
/// longer than an admission takes (`LOGIN_GRACE`). An older entry matches nothing, and is
/// dropped when the next revocation is recorded.
const REVOCATION_MEMORY: Duration = Duration::from_secs(600);
/// How long queueing an SSH disconnect message for a client may take before its TCP
/// connection is shut down regardless.
const DISCONNECT_GRACE: Duration = Duration::from_millis(500);

/// Where a connection borrows above its floors: the same bytes from each budget, in this order:
/// its source's share of a pool, then the pool. Every borrower takes them in the same order, so
/// no two wait for each other.
#[derive(Clone)]
struct Lender(Vec<Arc<tokio::sync::Semaphore>>);

impl Lender {
    /// What can be borrowed now.
    fn available(&self) -> usize {
        self.0.iter().map(|budget| budget.available_permits()).min().unwrap_or(0)
    }

    /// Borrows `n` from every budget, or from none.
    fn try_borrow(&self, n: u32) -> bool {
        let mut taken = Vec::with_capacity(self.0.len());
        for budget in &self.0 {
            match budget.try_acquire_many(n) {
                Ok(permit) => taken.push(permit),
                Err(_) => return false,
            }
        }
        taken.into_iter().for_each(tokio::sync::SemaphorePermit::forget);
        true
    }

    /// Borrows `n` from every budget once each has it. Dropped before then, it holds nothing.
    async fn borrow(&self, n: u32) {
        let mut taken = Vec::with_capacity(self.0.len());
        for budget in &self.0 {
            taken.push(budget.acquire_many(n).await.expect("a budget is never closed"));
        }
        taken.into_iter().for_each(tokio::sync::SemaphorePermit::forget);
    }

    fn give_back(&self, n: usize) {
        for budget in &self.0 {
            budget.add_permits(n);
        }
    }
}

/// The output for a connection's client: up to [`OUTPUT_FLOOR_BYTES`] queued of its own, more
/// borrowed from its source's share and the server's pool ([`ActiveConnections`]). A
/// connection within its floor waits only for its own client; above it, its guest is read once
/// both have room. What the client takes goes back, and all of it when the connection ends.
struct ConnOutput {
    lender: Lender,
    /// Bytes queued, and bytes borrowed: what is queued above the floor.
    held: Mutex<(usize, usize)>,
    /// Signalled when this connection's client took some of its output.
    taken: Notify,
    /// The connection is being revoked: its guest is read without waiting, so that its
    /// answer to the revocation is read; the connection ends right after.
    ending: std::sync::atomic::AtomicBool,
    /// Requests whose answers the connection waits for. While there are any, the guest is read
    /// without waiting for room, up to its channels' credit: the answer may come after output
    /// that waits for room, and the SSH session, which takes output from the queues, waits for
    /// the answer.
    awaited_replies: std::sync::atomic::AtomicUsize,
}

/// A reply the connection waits for from its guest ([`ConnOutput::awaiting_reply`]).
struct AwaitingReply(Arc<ConnOutput>);

impl Drop for AwaitingReply {
    fn drop(&mut self) {
        self.0.awaited_replies.fetch_sub(1, Ordering::SeqCst);
    }
}

impl ConnOutput {
    fn new(lender: Lender) -> Arc<Self> {
        Arc::new(Self {
            lender,
            held: Mutex::new((0, 0)),
            taken: Notify::new(),
            ending: std::sync::atomic::AtomicBool::new(false),
            awaited_replies: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// Room for `len` more bytes: within the floor at once, above it once the lender has room
    /// or the connection's own client has taken enough to bring it back within the floor.
    /// The connection's guest reader alone calls it, one frame at a time. While an answer
    /// is awaited or the connection ends it does not wait: when neither the floor nor the
    /// lender has room, the bytes are taken without it and it returns false. What is queued
    /// that way is bounded by the channels' credit and by `FLOOR_OUT_EVENTS` events per
    /// channel. Later frames borrow at most their own size, never the whole excess at once:
    /// the excess is borrowed a frame at a time while the lender has room, and goes as the
    /// client takes output.
    async fn reserve(&self, len: usize) -> bool {
        loop {
            let taken = self.taken.notified();
            tokio::pin!(taken);
            taken.as_mut().enable();
            let without_room = self.ending.load(Ordering::SeqCst) || self.awaited_replies.load(Ordering::SeqCst) > 0;
            let need = {
                let held = self.held.lock().unwrap();
                (held.0 + len).saturating_sub(OUTPUT_FLOOR_BYTES).saturating_sub(held.1).min(len)
            };
            let borrowed = if need == 0 {
                Some(need)
            } else if without_room {
                self.lender.try_borrow(need as u32).then_some(need)
            } else {
                tokio::select! {
                    () = self.lender.borrow(need as u32) => Some(need),
                    () = &mut taken => continue,
                }
            };
            let mut held = self.held.lock().unwrap();
            held.0 += len;
            held.1 += borrowed.unwrap_or(0);
            self.give_back_unneeded(&mut held);
            return borrowed.is_some();
        }
    }

    /// The connection waits for a reply from its guest until the returned value is dropped.
    fn awaiting_reply(self: &Arc<Self>) -> AwaitingReply {
        self.awaited_replies.fetch_add(1, Ordering::SeqCst);
        self.taken.notify_waiters();
        AwaitingReply(self.clone())
    }

    /// The connection is being revoked: no wait for room from now on.
    fn end(&self) {
        self.ending.store(true, Ordering::SeqCst);
        self.taken.notify_waiters();
    }

    fn release(&self, len: usize) {
        let mut held = self.held.lock().unwrap();
        held.0 = held.0.saturating_sub(len);
        self.give_back_unneeded(&mut held);
        drop(held);
        self.taken.notify_waiters();
    }

    fn give_back_unneeded(&self, held: &mut (usize, usize)) {
        let needed = held.0.saturating_sub(OUTPUT_FLOOR_BYTES);
        if held.1 > needed {
            self.lender.give_back(held.1 - needed);
            held.1 = needed;
        }
    }
}

impl Drop for ConnOutput {
    fn drop(&mut self) {
        let borrowed = self.held.get_mut().unwrap().1;
        self.lender.give_back(borrowed);
    }
}

struct ChanOutQueueInner {
    events: std::collections::VecDeque<ChanOutEvent>,
    /// Bytes queued here or being written to SSH; at most `GUEST_OUTPUT_WINDOW_BYTES`.
    in_flight_bytes: usize,
    /// Data events queued or being written, each charged `OUT_EVENT_COST` to the connection.
    charged_events: usize,
    /// The places in the queue, counted from the channel's first event, of the events queued
    /// without room and not yet taken out.
    unpaid: std::collections::VecDeque<u64>,
    /// Events queued and taken out since the channel opened: an event's place is `pushed`
    /// when it is queued.
    pushed: u64,
    popped: u64,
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
    /// The connection's account of queued output, which this channel's bytes are part of.
    output: Arc<ConnOutput>,
}

impl ChanOutQueue {
    fn new(output: Arc<ConnOutput>) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(ChanOutQueueInner {
                events: std::collections::VecDeque::new(),
                in_flight_bytes: 0,
                charged_events: 0,
                unpaid: std::collections::VecDeque::new(),
                pushed: 0,
                popped: 0,
                eof_seen: false,
                exit_seen: false,
                closed: false,
            }),
            notify: Notify::new(),
            output,
        })
    }

    /// Whether `payload` was queued: not when the channel has ended or it is empty. `Err`
    /// carries the bytes already in flight when `payload` is refused: it is larger than a
    /// frame may be, would exceed the channel's credit, or (taken without room: `accounted`
    /// false) would be one event more than `FLOOR_OUT_EVENTS` queued that way. The
    /// caller has reserved its length and `OUT_EVENT_COST` on the connection's account; when
    /// it joins the event before it, the event's cost goes back.
    fn push_data(&self, is_err: bool, payload: Vec<u8>, accounted: bool) -> Result<bool, usize> {
        let len = payload.len();
        let mut g = self.inner.lock().unwrap();
        if g.closed || g.exit_seen {
            return Ok(false);
        }
        if len > MAX_GUEST_DATA_FRAME_BYTES
            || g.in_flight_bytes.saturating_add(len) > GUEST_OUTPUT_WINDOW_BYTES
        {
            return Err(g.in_flight_bytes);
        }
        if len == 0 {
            return Ok(false);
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
        if coalesced {
            drop(g);
            self.output.release(OUT_EVENT_COST);
        } else {
            if !accounted {
                if g.unpaid.len() >= FLOOR_OUT_EVENTS {
                    g.in_flight_bytes = g.in_flight_bytes.saturating_sub(len);
                    return Err(g.in_flight_bytes);
                }
                let place = g.pushed;
                g.unpaid.push_back(place);
            }
            g.charged_events += 1;
            g.pushed += 1;
            g.events.push_back(if is_err {
                ChanOutEvent::DataErr(payload)
            } else {
                ChanOutEvent::DataOut(payload)
            });
            drop(g);
        }
        self.notify.notify_one();
        Ok(true)
    }

    fn push_eof(&self) {
        let mut g = self.inner.lock().unwrap();
        if g.closed || g.eof_seen || g.exit_seen {
            return;
        }
        g.eof_seen = true;
        g.pushed += 1;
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
        // A signal's name is a few letters; a guest's longer text is cut.
        let signal = signal.map(|name| name.chars().take(MAX_SIGNAL_NAME_CHARS).collect());
        g.pushed += 1;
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

    /// A data event of `len` bytes was written to the client: its credit and its cost are free.
    fn release_event(&self, len: usize) {
        let mut g = self.inner.lock().unwrap();
        let released = len.min(g.in_flight_bytes);
        g.in_flight_bytes -= released;
        let cost = if g.charged_events > 0 {
            g.charged_events -= 1;
            OUT_EVENT_COST
        } else {
            0
        };
        drop(g);
        self.output.release(released + cost);
    }

    async fn pop(&self) -> Option<ChanOutEvent> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut g = self.inner.lock().unwrap();
                if let Some(ev) = g.events.pop_front() {
                    if g.unpaid.front() == Some(&g.popped) {
                        g.unpaid.pop_front();
                    }
                    g.popped += 1;
                    // The queue's room follows its length (at most twice it), so a queue that
                    // once held many events does not keep their room while it holds few.
                    let len = g.events.len();
                    if g.events.capacity() > 64 && 2 * len < g.events.capacity() {
                        g.events.shrink_to((len + len / 2).max(16));
                    }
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

/// What a channel still had queued when it ended, also a write cut short, leaves the
/// connection's account.
impl Drop for ChanOutQueue {
    fn drop(&mut self) {
        let inner = self.inner.get_mut().unwrap();
        self.output.release(inner.in_flight_bytes + inner.charged_events * OUT_EVENT_COST);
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

    /// Whether a key a client offers, before it signs with it, may log in: the same question
    /// as `verify_session`. A yes grants nothing; the signed login is authorized as ever.
    async fn check_key(&self, sandbox_id: Uuid, key_fingerprint: &str) -> Result<bool> {
        self.verify_session(sandbox_id, key_fingerprint).await
    }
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

    async fn check_key(&self, sandbox_id: Uuid, key_fingerprint: &str) -> Result<bool> {
        let req = SshVerifySessionReq { sandbox_id, key_fingerprint: key_fingerprint.to_owned() };
        let (ans, _): (SshVerifySessionResp, _) = self.ask(local::NodeRequest::SshCheckKey(req)).await?;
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

/// The open SSH connections of this node, so that a revocation can close them at once, and
/// the output and input window they share above their floors ([`OUTPUT_POOL_BYTES`],
/// [`INPUT_POOL_BYTES`]). The connections from one source hold at most a
/// [`SHARE_DIVISOR`]th of each pool together.
pub struct ActiveConnections {
    inner: Mutex<ActiveState>,
    output_pool: Pool,
    input_pool: Pool,
    /// Each source's share of the output pool and of the input pool, while a connection from it
    /// holds them.
    sources: Mutex<HashMap<IpAddr, Shares>>,
    /// Every open connection, logged in or not, by `conn_id`, for the memory guard.
    holders: Mutex<HashMap<String, Holder>>,
    /// The turns the checks of offered keys take ([`KeyCheckTurns`]).
    key_checks: Arc<KeyCheckTurns>,
}

/// What the memory guard needs of a connection to weigh it and to shed it ([`memory`]).
struct Holder {
    peer: SocketAddr,
    /// Its client address as connection slots count it; `None` on loopback.
    source: Option<IpAddr>,
    abort: Arc<Mutex<TransportAbortHandle>>,
    /// Tells the handler to stop waiting (for the node, the guest, room for input).
    closing: Arc<watch::Sender<bool>>,
    output: Arc<ConnOutput>,
    counts: Arc<HeldCounts>,
    channels: Arc<Mutex<BTreeMap<u32, Arc<ChanOutQueue>>>>,
    forwarders: Arc<Mutex<BTreeMap<u32, tokio::task::AbortHandle>>>,
    shed: std::sync::atomic::AtomicBool,
}

/// What a connection's handler holds for it that the memory guard counts beside its output.
#[derive(Default)]
struct HeldCounts {
    /// Client input on its way to the guest.
    input: std::sync::atomic::AtomicUsize,
    /// Requests on their way to the guest (a command may be long).
    requests: std::sync::atomic::AtomicUsize,
    /// Environment set on channels that have not started.
    env: std::sync::atomic::AtomicUsize,
}

/// Takes `n` off `count`, never below zero: a count reset when its queue went away may still
/// see the decrement of a frame that was in it.
fn count_down(count: &std::sync::atomic::AtomicUsize, n: usize) {
    let _ = count.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |held| Some(held.saturating_sub(n)));
}

impl HeldCounts {
    fn bytes(&self) -> usize {
        self.input.load(Ordering::SeqCst) + self.requests.load(Ordering::SeqCst) + self.env.load(Ordering::SeqCst)
    }

    /// The queues to the guest are gone, and what was in them with them.
    fn queues_gone(&self) {
        self.input.store(0, Ordering::SeqCst);
        self.requests.store(0, Ordering::SeqCst);
    }
}

impl Holder {
    /// What the connection holds, unless it was shed already.
    fn holding(&self, conn_id: &str) -> Option<memory::Holding> {
        if self.shed.load(Ordering::SeqCst) {
            return None;
        }
        let kernel = self.abort.lock().unwrap().std_sock.as_ref().and_then(|sock| memory::socket_memory(sock).ok());
        let user = self.output.held.lock().unwrap().0 + self.counts.bytes();
        Some(memory::Holding {
            conn_id: conn_id.to_owned(),
            peer: self.peer,
            source: self.source,
            kernel: kernel.unwrap_or(0),
            user: user as u64,
        })
    }

    /// Ends the connection and frees what it holds now: the kernel resets the TCP connection
    /// and drops its queues, also while `russh` waits in a handler; the handler stops waiting;
    /// and the output queued for its client goes with its channels and their forwarders. A
    /// revocation of the connection that is under way still reaches its guest: the guest's
    /// reader and writer stay for it ([`SshConnHandler`]'s drop).
    fn shed(&self) {
        self.shed.store(true, Ordering::SeqCst);
        if let Some(sock) = self.abort.lock().unwrap().std_sock.as_ref() {
            let _ = memory::disconnect(sock);
        }
        trigger_transport_abort(&self.abort);
        let _ = self.closing.send(true);
        for (_, forwarder) in std::mem::take(&mut *self.forwarders.lock().unwrap()) {
            forwarder.abort();
        }
        for (_, queue) in std::mem::take(&mut *self.channels.lock().unwrap()) {
            queue.close();
        }
    }
}

/// A connection registered with the memory guard; dropping it takes it off.
struct Held {
    active: Arc<ActiveConnections>,
    conn_id: String,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.active.holders.lock().unwrap().remove(&self.conn_id);
    }
}

/// A source's share of the output pool and of the input pool.
type Shares = (Arc<tokio::sync::Semaphore>, Arc<tokio::sync::Semaphore>);

impl Default for ActiveConnections {
    fn default() -> Self {
        Self::with_pools(OUTPUT_POOL_BYTES, INPUT_POOL_BYTES)
    }
}

impl ActiveConnections {
    /// Connections that share `output` bytes of queued output and `input` bytes of input
    /// window above their floors.
    pub fn with_pools(output: usize, input: usize) -> Self {
        Self {
            inner: Mutex::default(),
            output_pool: Pool::new(output),
            input_pool: Pool::new(input),
            sources: Mutex::default(),
            holders: Mutex::default(),
            key_checks: Arc::new(KeyCheckTurns::new(local::SSH_LOGIN_TURNS, KEY_CHECK_TURN_WAIT)),
        }
    }

    fn hold(self: &Arc<Self>, conn_id: &str, holder: Holder) -> Held {
        self.holders.lock().unwrap().insert(conn_id.to_owned(), holder);
        Held { active: self.clone(), conn_id: conn_id.to_owned() }
    }

    /// Sheds the connections that free `excess` bytes, as [`memory::plan_shed`] chooses them,
    /// and returns what each held.
    pub(crate) fn shed(&self, excess: u64) -> Vec<memory::Holding> {
        let holders = self.holders.lock().unwrap();
        let holdings: Vec<memory::Holding> = holders.iter().filter_map(|(conn_id, holder)| holder.holding(conn_id)).collect();
        let plan = memory::plan_shed(&holdings, excess);
        for &i in &plan {
            holders[&holdings[i].conn_id].shed();
        }
        plan.into_iter().map(|i| holdings[i].clone()).collect()
    }

    /// Where a new connection from `peer` borrows output and input window: its source's share
    /// of each pool (a share of its own for a loopback client, which is not counted by source)
    /// and the pools.
    fn lenders(&self, peer: Option<SocketAddr>) -> (Lender, Lender) {
        let share = |pool: &Pool| Arc::new(tokio::sync::Semaphore::new(pool.bytes / SHARE_DIVISOR));
        let (output_share, input_share) = match peer.and_then(|peer| ortam_proto::slots::source(peer.ip())) {
            Some(source) => {
                let mut sources = self.sources.lock().unwrap();
                // Shares no connection holds any more are dropped.
                sources.retain(|_, (output, input)| Arc::strong_count(output) > 1 || Arc::strong_count(input) > 1);
                sources.entry(source).or_insert_with(|| (share(&self.output_pool), share(&self.input_pool))).clone()
            }
            None => (share(&self.output_pool), share(&self.input_pool)),
        };
        (
            Lender(vec![output_share, self.output_pool.free.clone()]),
            Lender(vec![input_share, self.input_pool.free.clone()]),
        )
    }

    /// The bytes of the output pool no connection has borrowed.
    pub fn output_pool_free(&self) -> usize {
        self.output_pool.free.available_permits()
    }

    /// The bytes of the input pool no channel has borrowed.
    pub fn input_pool_free(&self) -> usize {
        self.input_pool.free.available_permits()
    }
}

/// A pool of bytes the connections of a server borrow from above their floors.
struct Pool {
    bytes: usize,
    free: Arc<tokio::sync::Semaphore>,
}

impl Pool {
    fn new(bytes: usize) -> Self {
        Self { bytes, free: Arc::new(tokio::sync::Semaphore::new(bytes)) }
    }
}

/// How long a check of an offered key waits for its turn ([`KeyCheckTurns`]) before the key is
/// refused: as long as the node waits for one of its login turns. When Control answers slowly
/// or not at all, the checks waiting fail in this time, as they did on the node, and do not
/// hold their connections for the much longer time a login may wait for a Start.
pub const KEY_CHECK_TURN_WAIT: Duration = Duration::from_secs(10);

/// Whose turn a check of an offered key is: a source address (an IPv6 `/64`), or, for a
/// loopback client, which is not counted by address, the connection alone.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CheckSource {
    Address(IpAddr),
    Connection(u64),
}

/// The checks of offered keys go to the node's login turns ([`local::SSH_LOGIN_TURNS`]) no
/// more than those at once, and the sources with checks waiting take turns: a turn that comes
/// free goes to the next of them in order, each source's checks in the order they came. So a
/// client from an address of its own waits for about one check of each other address that has
/// some waiting, however many connections those addresses have, and a source alone has all
/// the turns.
struct KeyCheckTurns {
    state: Mutex<TurnsState>,
    next_connection: std::sync::atomic::AtomicU64,
    /// How long a check waits for its turn ([`KEY_CHECK_TURN_WAIT`]).
    wait: Duration,
}

struct TurnsState {
    free: usize,
    /// The sources with checks waiting, in the order they take turns. Empty while a turn is
    /// free.
    waiting: std::collections::VecDeque<(CheckSource, std::collections::VecDeque<oneshot::Sender<KeyCheckTurn>>)>,
}

/// A turn of [`KeyCheckTurns`], given to the next waiting check when dropped.
struct KeyCheckTurn(Option<Arc<KeyCheckTurns>>);

impl KeyCheckTurns {
    fn new(turns: usize, wait: Duration) -> Self {
        Self {
            state: Mutex::new(TurnsState { free: turns, waiting: Default::default() }),
            next_connection: Default::default(),
            wait,
        }
    }

    /// Where a connection from `peer` waits for its checks.
    fn source(&self, peer: Option<SocketAddr>) -> CheckSource {
        match peer.and_then(|peer| ortam_proto::slots::source(peer.ip())) {
            Some(address) => CheckSource::Address(address),
            None => CheckSource::Connection(self.next_connection.fetch_add(1, Ordering::Relaxed)),
        }
    }

    /// Waits for a turn for a check from `source`, at most `wait`. Given up (dropped) while
    /// waiting, or out of time, it takes none.
    async fn turn(self: &Arc<Self>, source: CheckSource) -> Option<KeyCheckTurn> {
        let given = {
            let mut state = self.state.lock().unwrap();
            if state.free > 0 {
                state.free -= 1;
                return Some(KeyCheckTurn(Some(self.clone())));
            }
            let (give, given) = oneshot::channel();
            match state.waiting.iter_mut().find(|(waiting, _)| *waiting == source) {
                Some((_, checks)) => checks.push_back(give),
                None => state.waiting.push_back((source, [give].into())),
            }
            given
        };
        // A turn is handed over only by `give_back`, which holds `self`; it never drops a sender
        // unsent.
        let given = tokio::time::timeout(self.wait, given).await.ok()?;
        Some(given.expect("a waiting check is always given its turn"))
    }

    /// Hands a turn that came free to the next waiting check, or keeps it free. Checks given up
    /// while waiting are passed over, and their source's next check has the turn.
    fn give_back(self: &Arc<Self>) {
        let mut state = self.state.lock().unwrap();
        while let Some((source, mut checks)) = state.waiting.pop_front() {
            while let Some(give) = checks.pop_front() {
                match give.send(KeyCheckTurn(Some(self.clone()))) {
                    Ok(()) => {
                        if !checks.is_empty() {
                            state.waiting.push_back((source, checks));
                        }
                        return;
                    }
                    // Not taken: it goes back here, not through `drop`, which would lock again.
                    Err(mut unused) => drop(unused.0.take()),
                }
            }
        }
        state.free += 1;
    }
}

impl Drop for KeyCheckTurn {
    fn drop(&mut self) {
        if let Some(turns) = self.0.take() {
            turns.give_back();
        }
    }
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
/// `BrokenPipe`. Its copy of the socket is closed when the handle is dropped.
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
    /// Until the client has logged in, what it has sent is counted against `PRE_LOGIN_BYTES`.
    pre_login: Option<PreLogin>,
}

struct PreLogin {
    login: watch::Receiver<Login>,
    read: usize,
    peer: SocketAddr,
    conn_id: String,
}

impl PreLogin {
    /// Counts `n` more bytes read; false once the client has sent more than it may before
    /// logging in. True for good once it has logged in.
    fn count(&mut self, n: usize) -> bool {
        if *self.login.borrow() == Login::Authenticated {
            return true;
        }
        self.read += n;
        if self.read <= PRE_LOGIN_BYTES {
            return true;
        }
        warn!(event = "pre_login_bytes_exceeded", peer = %self.peer, conn_id = %self.conn_id, bytes = self.read);
        false
    }
}

impl AbortableStream {
    fn new(inner: TcpStream, pre_login: Option<PreLogin>) -> std::io::Result<(Self, Arc<Mutex<TransportAbortHandle>>)> {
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
                pre_login,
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
        let this = self.get_mut();
        let before = buf.filled().len();
        let read = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let (Poll::Ready(Ok(())), Some(pre_login)) = (&read, this.pre_login.as_mut()) {
            if !pre_login.count(buf.filled().len() - before) {
                this.aborted = true;
                let _ = Pin::new(&mut this.inner).poll_shutdown(cx);
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "the client sent too much before logging in",
                )));
            }
            if *pre_login.login.borrow() == Login::Authenticated {
                this.pre_login = None;
            }
        }
        read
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

/// Ends a connection whose place a newcomer took: its socket is reset at once, so it holds no
/// memory in the kernel once its slot is no longer counted.
fn reset_now(abort: &Arc<Mutex<TransportAbortHandle>>) {
    // Reset before anything else, so no FIN goes out ahead of the reset.
    if let Some(sock) = abort.lock().unwrap().std_sock.take() {
        let _ = memory::disconnect(&sock);
    }
    trigger_transport_abort(abort);
}

fn trigger_transport_abort(slot: &Arc<Mutex<TransportAbortHandle>>) {
    let mut guard = slot.lock().unwrap();
    // The copy of the socket stays open with the handle, so that the memory guard still sees
    // what the kernel holds for a connection that is shut down but not yet closed.
    if let Some(sock) = guard.std_sock.as_ref() {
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
    tasks: Mutex<GuestTasks>,
    kept_for_revocation: std::sync::atomic::AtomicBool,
}

/// The reader, and the task that writes to the guest: a revocation needs the writer as long as
/// the reader, to get its request to the guest, and ends both. Once ended, a task installed
/// later (the connection was revoked while it was being set up) is ended at once.
#[derive(Default)]
struct GuestTasks {
    reader: Option<tokio::task::AbortHandle>,
    writer: Option<tokio::task::AbortHandle>,
    ended: bool,
}

impl GuestReader {
    fn end(&self) {
        let mut tasks = self.tasks.lock().unwrap();
        tasks.ended = true;
        for task in [tasks.reader.take(), tasks.writer.take()].into_iter().flatten() {
            task.abort();
        }
    }

    fn install(&self, task: tokio::task::AbortHandle, slot: fn(&mut GuestTasks) -> &mut Option<tokio::task::AbortHandle>) {
        let mut tasks = self.tasks.lock().unwrap();
        if tasks.ended {
            task.abort();
        } else {
            *slot(&mut tasks) = Some(task);
        }
    }
}

/// Ends the guest reader and writer when a revocation is over, also when the revocation is
/// dropped half-way.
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
    output: Arc<ConnOutput>,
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
        output: Arc<ConnOutput>,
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
                output,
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
                // A reader waiting for output room would not read the guest's answer.
                entry.output.end();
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
        // The handler counts refused offers and logins and delays refused logins itself
        // (`MAX_REFUSED_OFFERS`, `MAX_REFUSED_LOGINS`, `REFUSED_LOGIN_DELAY`): an offered key
        // that is refused costs no signed attempt. `russh` bounds refusals of every kind.
        auth_rejection_time: Duration::ZERO,
        auth_rejection_time_initial: Some(Duration::ZERO),
        max_auth_attempts: MAX_REFUSALS,
        max_kex_before_auth: Some(2),
        automatic_window_adjustment: false,
        window_size: CHANNEL_WINDOW_BYTES,
        maximum_packet_size: MAX_CLIENT_DATA_BYTES as u32,
        keepalive_interval: Some(KEEPALIVE_INTERVAL),
        keepalive_max: KEEPALIVE_MAX,
        inactivity_timeout: Some(INACTIVITY_LIMIT),
        preferred: russh::Preferred {
            kex: std::borrow::Cow::Borrowed(KEX),
            cipher: std::borrow::Cow::Borrowed(CIPHERS),
            ..Default::default()
        },
        ..Default::default()
    };
    cfg.nodelay = true;
    // Keys only: no client is invited to try a password.
    cfg.methods = russh::MethodSet::from(&[russh::MethodKind::PublicKey][..]);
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
    serve_seen_as(listener, config, state, None).await
}

/// [`serve_listener`], with each connection seen from the address `seen_as` gives for the
/// address it really comes from. For tests: they run on loopback, which per-source limits never
/// apply to.
#[doc(hidden)]
pub async fn serve_listener_seen_as(
    listener: TcpListener,
    config: Arc<server::Config>,
    state: Arc<SshServerState>,
    seen_as: impl Fn(SocketAddr) -> IpAddr + Send + Sync + 'static,
) -> Result<()> {
    serve_seen_as(listener, DynamicSshConfig::new(config), state, Some(Box::new(seen_as))).await
}

type SeenAs = Box<dyn Fn(SocketAddr) -> IpAddr + Send + Sync>;

async fn serve_seen_as(listener: TcpListener, config: DynamicSshConfig, state: Arc<SshServerState>, seen_as: Option<SeenAs>) -> Result<()> {
    let login_grace = state.login_grace;
    let mut factory = SshFactory { state };
    let slots = Slots::new(MAX_CONCURRENT_SSH_CONNS, MAX_SSH_CONNS_PER_SOURCE);
    loop {
        let (socket, mut peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                warn!("SSH listener accept failed (transient, retrying): {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if let Some(seen_as) = &seen_as {
            peer.set_ip(seen_as(peer));
        }
        set_up_connection(&socket);
        let slot = match slots.take(peer.ip()) {
            Ok(slot) => Arc::new(slot),
            Err(refused) => {
                if let Some(count) = refused.report {
                    warn!(event = "connections_refused", reason = refused.reason, count, last_peer = %peer.ip());
                }
                continue;
            }
        };
        let cfg = config.current();
        let (login_tx, login) = watch::channel(Login::Pending);
        let (too_many_tx, mut too_many) = watch::channel(TooMany::No);
        let mut handler = factory.new_client(Some(peer));
        handler.too_many = Some(too_many_tx);
        let session_slot = handler.session.clone();
        let pre_login = PreLogin { login: login.clone(), read: 0, peer, conn_id: handler.conn_id.clone() };
        let (abortable, abort_tx) = match AbortableStream::new(socket, Some(pre_login)) {
            Ok(pair) => pair,
            Err(e) => {
                warn!("failed to wrap accepted SSH socket: {e}");
                continue;
            }
        };
        let (closing_tx, closing) = watch::channel(false);
        let closing_tx = Arc::new(closing_tx);
        handler.abort_tx = abort_tx.clone();
        let held = factory.state.active.hold(&handler.conn_id, Holder {
            peer,
            source: ortam_proto::slots::source(peer.ip()),
            abort: abort_tx.clone(),
            closing: closing_tx.clone(),
            output: handler.output.clone(),
            counts: handler.held_counts.clone(),
            channels: handler.chan_out_txs.clone(),
            forwarders: handler.fwd_handles.clone(),
            shed: Default::default(),
        });
        handler.login = Some(login_tx);
        handler.slot = Some(slot.clone());
        handler.closing = Some(closing);
        tokio::spawn(async move {
            let _held = held;
            let session = async {
                if let Ok(running) = russh::server::run_stream(cfg, abortable, handler).await {
                    let handle = running.handle();
                    *session_slot.lock().unwrap() = Some(handle.clone());
                    tokio::pin!(running);
                    let refused_too_often = async { too_many.wait_for(|too_many| *too_many != TooMany::No).await.map(|too_many| *too_many) };
                    tokio::select! {
                        _ = &mut running => return,
                        Ok(too_many) = refused_too_often => {
                            debug!(%peer, "disconnecting an SSH client refused too often");
                            if too_many == TooMany::NotTold {
                                // The handler had no handle yet (the session had only just
                                // started): the Disconnect is sent from here.
                                let disconnect = handle.disconnect(Disconnect::NoMoreAuthMethodsAvailable, "Too many authentication attempts".into(), String::new());
                                let _ = tokio::time::timeout(DISCONNECT_GRACE, disconnect).await;
                            }
                            // A client that does not leave, or holds the Disconnect up with a
                            // key exchange, is cut off.
                            if tokio::time::timeout(DISCONNECT_GRACE, &mut running).await.is_ok() {
                                return;
                            }
                            trigger_transport_abort(&abort_tx);
                        }
                    }
                    let _ = running.await;
                }
            };
            tokio::pin!(session);
            tokio::select! {
                biased;
                () = slot.taken_over() => {
                    debug!(%peer, "closing an SSH connection that had not logged in, for a newcomer");
                    let _ = closing_tx.send(true);
                    reset_now(&abort_tx);
                    session.await;
                }
                _ = &mut session => {}
                in_time = authenticated_in_time(login.clone(), login_grace, local::SSH_AUTHORIZE_LIMIT) => {
                    if !in_time {
                        debug!(%peer, "closing an SSH connection that did not authenticate in time");
                        // Also ends a question to the node that is still open, so the slot is free.
                        let _ = closing_tx.send(true);
                        trigger_transport_abort(&abort_tx);
                    }
                    session.await;
                }
                () = left_while_asking(login, abort_tx.clone()) => {
                    debug!(%peer, "the client went away while its login waited for the node");
                    let _ = closing_tx.send(true);
                    trigger_transport_abort(&abort_tx);
                    session.await;
                }
            }
            // However the session ended. While its socket drains, the connection serves no one:
            // it waits again, and a newcomer that takes its place has the socket reset at once.
            slot.logged_out();
            tokio::select! {
                biased;
                () = slot.taken_over() => reset_now(&abort_tx),
                () = drain_and_close(&abort_tx) => {}
            }
        });
    }
}

/// How long a connection's socket waits, after its session ended, for its client to
/// acknowledge what was sent to it.
const CLOSE_DRAIN: Duration = Duration::from_secs(10);

/// Closes a connection's socket once its client has acknowledged what was sent to it, and
/// resets it if that takes longer than [`CLOSE_DRAIN`]. Until then the connection keeps its slot
/// and the memory guard sees it, so a client that withholds acknowledgements cannot leave
/// closed sockets holding memory in the kernel after its connections are gone.
async fn drain_and_close(abort: &Arc<Mutex<TransportAbortHandle>>) {
    let until = tokio::time::Instant::now() + CLOSE_DRAIN;
    if let Some(sock) = abort.lock().unwrap().std_sock.as_ref() {
        let _ = sock.shutdown(std::net::Shutdown::Write);
    }
    loop {
        let drained = {
            let mut guard = abort.lock().unwrap();
            let drained = match guard.std_sock.as_ref() {
                Some(sock) if memory::unacknowledged(sock).unwrap_or(0) > 0 => {
                    if tokio::time::Instant::now() >= until {
                        let _ = memory::disconnect(sock);
                        true
                    } else {
                        false
                    }
                }
                _ => true,
            };
            // Closed now, also while a revocation still holds the handle: no socket outlives
            // its connection's slot.
            if drained {
                guard.std_sock.take();
            }
            drained
        };
        if drained {
            return;
        }
        tokio::time::sleep(memory::GUARD_INTERVAL).await;
    }
}

/// Output the kernel queues for a connection beyond what is in flight to its client: data
/// sent and not yet acknowledged is not counted, so a reading client's speed is untouched,
/// and a client that stops reading holds no more than this in the kernel.
pub const UNSENT_BYTES: libc::c_int = 256 * 1024;

/// A connection that carried nothing for this long gets TCP keepalive probes, this often, and
/// ends after this many go unanswered. A login that waits for its Sandbox to start sends nothing
/// for up to [`local::SSH_AUTHORIZE_LIMIT`]: `russh` sends its own keepalives only from its session
/// loop, which waits for that answer. The probes keep the connection known to NATs and firewalls
/// that drop idle ones after a few minutes; at other times `russh`'s keepalives
/// ([`KEEPALIVE_INTERVAL`]) come sooner.
pub const TCP_KEEPALIVE_IDLE_SECS: libc::c_int = 60;
pub const TCP_KEEPALIVE_INTERVAL_SECS: libc::c_int = 15;
pub const TCP_KEEPALIVE_PROBES: libc::c_int = 4;

/// The TCP option that sets how long a connection is idle before its first keepalive probe.
#[cfg(target_os = "linux")]
const TCP_KEEPALIVE_IDLE: libc::c_int = libc::TCP_KEEPIDLE;
#[cfg(not(target_os = "linux"))]
const TCP_KEEPALIVE_IDLE: libc::c_int = libc::TCP_KEEPALIVE;

/// What every accepted connection gets: its unsent output bounded ([`UNSENT_BYTES`]) and TCP
/// keepalive ([`TCP_KEEPALIVE_IDLE_SECS`]). A connection that cannot have them is served all the
/// same.
fn set_up_connection(socket: &TcpStream) {
    if let Err(e) = set_socket_option(socket, libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT, UNSENT_BYTES) {
        warn!("could not bound an SSH connection's unsent output: {e}");
    }
    if let Err(e) = keep_alive(socket) {
        warn!("could not keep an SSH connection known to what lies between with TCP keepalive: {e}");
    }
}

/// Switches TCP keepalive on for a connection ([`TCP_KEEPALIVE_IDLE_SECS`]).
fn keep_alive(socket: &impl std::os::fd::AsRawFd) -> std::io::Result<()> {
    set_socket_option(socket, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1)?;
    set_socket_option(socket, libc::IPPROTO_TCP, TCP_KEEPALIVE_IDLE, TCP_KEEPALIVE_IDLE_SECS)?;
    set_socket_option(socket, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, TCP_KEEPALIVE_INTERVAL_SECS)?;
    set_socket_option(socket, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, TCP_KEEPALIVE_PROBES)
}

fn set_socket_option(socket: &impl std::os::fd::AsRawFd, level: libc::c_int, name: libc::c_int, value: libc::c_int) -> std::io::Result<()> {
    // SAFETY: setsockopt on a descriptor the caller owns, with a value of the size given.
    let set = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (&raw const value).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if set == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

/// Whether a connection's client has had its last refusal, and whether the handler queued the
/// Disconnect for it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum TooMany {
    No,
    Told,
    NotTold,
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

/// How often a login that waits for the node looks whether its client is still there.
const CLIENT_LOOKED_AT_EVERY: Duration = Duration::from_secs(1);

/// Ends when the client closed its side of the connection while its login waits for the node's
/// answer, which for a Stopped Sandbox comes when its Start is done (up to
/// `local::SSH_AUTHORIZE_LIMIT`). Nothing reads the connection meanwhile, so its end is looked for
/// on the socket itself; the question to the node then ends, and with it the turn it holds there.
/// Never ends once the client has logged in.
async fn left_while_asking(mut login: watch::Receiver<Login>, socket: Arc<Mutex<TransportAbortHandle>>) {
    loop {
        let now = *login.borrow_and_update();
        if now == Login::Authenticated {
            return std::future::pending().await;
        }
        if now == Login::Asking && socket.lock().unwrap().std_sock.as_ref().is_none_or(client_closed) {
            return;
        }
        tokio::select! {
            changed = login.changed() => if changed.is_err() {
                // The handler is gone: the session ended, which its own task sees.
                return std::future::pending().await;
            },
            () = tokio::time::sleep(CLIENT_LOOKED_AT_EVERY), if now == Login::Asking => {}
        }
    }
}

/// Whether the other end of `socket` has closed its side, whatever it sent before that is still
/// unread.
fn client_closed(socket: &std::net::TcpStream) -> bool {
    use std::os::fd::AsRawFd as _;
    #[cfg(target_os = "linux")]
    let events = libc::POLLRDHUP;
    #[cfg(not(target_os = "linux"))]
    let events = libc::POLLIN;
    let mut poll = libc::pollfd { fd: socket.as_raw_fd(), events, revents: 0 };
    // SAFETY: one pollfd of a descriptor the caller holds open, and no wait.
    if unsafe { libc::poll(&mut poll, 1, 0) } != 1 {
        return false;
    }
    #[cfg(target_os = "linux")]
    let ended = poll.revents & libc::POLLRDHUP != 0;
    // Elsewhere only an end with nothing unread before it is seen.
    #[cfg(not(target_os = "linux"))]
    let ended = socket.peek(&mut [0u8; 1]).is_ok_and(|read| read == 0);
    ended || poll.revents & (libc::POLLHUP | libc::POLLERR) != 0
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
        let (output, input) = self.state.active.lenders(peer_addr);
        let check_source = self.state.active.key_checks.source(peer_addr);
        SshConnHandler {
            state: self.state.clone(),
            conn_id: Uuid::new_v4().to_string(),
            peer: peer_addr,
            offered: BTreeMap::new(),
            check_source,
            refused_offers: 0,
            refused_logins: 0,
            too_many: None,
            session: Arc::default(),
            abort_tx: Arc::new(Mutex::new(TransportAbortHandle::default())),
            guest_reader: Arc::default(),
            login: None,
            slot: None,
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
            output: ConnOutput::new(output),
            input,
            held_counts: Arc::default(),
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
    /// The client's address, for the log.
    peer: Option<SocketAddr>,
    /// What this connection was told about the keys its client offered: whether each may log
    /// in to a Sandbox. Kept for the connection only.
    offered: BTreeMap<(Uuid, String), bool>,
    /// Whose turn its checks of offered keys take ([`KeyCheckTurns`]).
    check_source: CheckSource,
    refused_offers: usize,
    refused_logins: usize,
    /// Set once the client has had its last refusal; the accept loop then sends the Disconnect
    /// if the handler could not queue it, and cuts off a client that does not leave.
    too_many: Option<watch::Sender<TooMany>>,
    /// The session's handle, which the accept loop puts here once `russh` runs the session.
    session: Arc<Mutex<Option<server::Handle>>>,
    abort_tx: Arc<Mutex<TransportAbortHandle>>,
    guest_reader: Arc<GuestReader>,
    /// Tells the accept loop where the login is, for its deadline ([`authenticated_in_time`]).
    login: Option<watch::Sender<Login>>,
    /// The connection's slot, marked logged in with the login so no newcomer takes its place.
    slot: Option<Arc<Slot>>,
    /// Turns true when the connection is being closed: it did not authenticate in time, its
    /// client left while its login waited, or the memory guard ended it.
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
    /// Per stream, the input the guest has not consumed and the window not reopened yet.
    uncredited_bytes: Arc<Mutex<BTreeMap<u32, InputCredit>>>,
    /// The output queued for this connection's client, over all its channels.
    output: Arc<ConnOutput>,
    /// Where this connection's channels borrow input window.
    input: Lender,
    /// The input and requests on their way to the guest and the environment of channels not
    /// started, for the memory guard.
    held_counts: Arc<HeldCounts>,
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
        // the revocation has the reader and the writer by now, or it never will.
        if !self.guest_reader.kept_for_revocation.load(Ordering::SeqCst) {
            self.guest_reader.end();
        }
        // What the handler held goes with it, the input window its channels borrowed too.
        self.uncredited_bytes.lock().unwrap().clear();
        self.held_counts.env.store(0, Ordering::SeqCst);
        self.held_counts.queues_gone();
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

/// The SSH window of one stream's input, as the guest consumes it. A channel opens with
/// [`INPUT_WINDOW_FLOOR`] of window, its own. Each time the guest has consumed a whole window
/// of its input since the window last grew, the window doubles, borrowed from its source's
/// share and the server's input pool while both have room, up to
/// [`CHANNEL_WINDOW_BYTES`]: a stream of input grows it within a few round trips, a few
/// keystrokes never do. A window granted cannot be taken back under SSH, so what a channel
/// borrowed goes back when the channel ends. What a client can have
/// sent and the guest not consumed is at most its channels' windows, wherever it waits.
struct InputCredit {
    /// Input bytes sent to the guest that it has not reported consumed. A guest's
    /// `WindowAdjust` counts at most this much.
    unconsumed: u32,
    /// Bytes the guest consumed whose window has not been reopened yet.
    unreturned: u32,
    /// The window borrowed from `lender` above the floor.
    borrowed: u32,
    /// Input consumed since the window last grew.
    since_growth: u32,
    lender: Lender,
}

impl InputCredit {
    fn new(lender: Lender) -> Self {
        Self { unconsumed: 0, unreturned: 0, borrowed: 0, since_growth: 0, lender }
    }

    fn window(&self) -> u32 {
        INPUT_WINDOW_FLOOR + self.borrowed
    }

    fn sent(&mut self, n: u32) {
        self.unconsumed = self.unconsumed.saturating_add(n);
    }

    /// Input the client sent that is dropped, never seen by the guest: its window is reopened
    /// like consumed input's, and it does not grow the window.
    fn discarded(&mut self, n: u32) -> Option<u32> {
        self.unreturned = self.unreturned.saturating_add(n);
        (self.unreturned >= MIN_WINDOW_RETURN.min(self.window() / 2)).then(|| std::mem::take(&mut self.unreturned))
    }

    /// The guest reports `requested` bytes consumed. Returns the window to reopen now, once at
    /// least [`MIN_WINDOW_RETURN`] bytes (or half the window) are owed, so however small the
    /// guest's reports, few SSH messages are sent: what the guest consumed, and double the
    /// window once a whole window was consumed since it last grew.
    fn consumed(&mut self, requested: u32) -> Option<u32> {
        let take = requested.min(self.unconsumed);
        self.unconsumed -= take;
        self.unreturned += take;
        self.since_growth = self.since_growth.saturating_add(take);
        if self.unreturned < MIN_WINDOW_RETURN.min(self.window() / 2) {
            return None;
        }
        let mut back = std::mem::take(&mut self.unreturned);
        if self.since_growth >= self.window() {
            self.since_growth = 0;
            let room = CHANNEL_WINDOW_BYTES - self.window();
            let want = self.window().min(room).min(u32::try_from(self.lender.available()).unwrap_or(u32::MAX));
            if want > 0 && self.lender.try_borrow(want) {
                self.borrowed += want;
                back += want;
            }
        }
        (back > 0).then_some(back)
    }
}

impl Drop for InputCredit {
    fn drop(&mut self) {
        self.lender.give_back(self.borrowed as usize);
    }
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
            let out_q = ChanOutQueue::new(self.output.clone());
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
                            out_q.release_event(bytes.len());
                            if res.is_err() {
                                break;
                            }
                            grant_guest(bytes.len());
                        }
                        ChanOutEvent::DataErr(bytes) => {
                            let res = write_half.extended_data(1, bytes.as_slice()).await;
                            out_q.release_event(bytes.len());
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
        let _awaiting = self.output.awaiting_reply();
        let (rtx, rrx) = oneshot::channel();
        self.pending_replies.lock().unwrap().insert(sid, rtx);
        let asked = async {
            let frame = Frame::control(sid, req)?;
            let len = frame.payload.len();
            // Counted until the guest writer has written it.
            self.held_counts.requests.fetch_add(len, Ordering::SeqCst);
            let send_res = tokio::time::timeout(Duration::from_secs(5), tx.send(frame)).await;
            if !matches!(send_res, Ok(Ok(()))) {
                count_down(&self.held_counts.requests, len);
                bail!("guest control writer closed or stalled");
            }
            Ok(tokio::time::timeout(Duration::from_secs(15), rrx).await)
        };
        let res = tokio::select! {
            asked = asked => asked,
            () = closed(self.closing.clone()) => Err(anyhow::anyhow!("the connection is being closed")),
        };
        let res = match res {
            Ok(res) => res,
            Err(e) => {
                self.pending_replies.lock().unwrap().remove(&sid);
                return Err(e);
            }
        };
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
        self.count_env();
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
                self.uncredited_bytes.lock().unwrap().insert(sid, InputCredit::new(self.input.clone()));
                let h = session.handle();
                tokio::spawn(async move {
                    let _ = h.channel_consumed(channel, INPUT_WINDOW_FLOOR).await;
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

/// The accept loop closes the connection while its login waits for the node: it ran out of time,
/// its client left, or the memory guard sheds it.
#[derive(Debug)]
struct Closing;

impl std::fmt::Display for Closing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the connection is being closed: it ran out of time to authenticate, its client left, or the server sheds it")
    }
}

impl std::error::Error for Closing {}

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
    fn count_env(&self) {
        let bytes = self.pending_env.values().flatten().map(|(k, v)| k.len() + v.len()).sum();
        self.held_counts.env.store(bytes, Ordering::SeqCst);
    }

    /// False when the login cannot succeed: a newcomer took the connection's place, and the
    /// accept loop closes it.
    fn login_is(&self, now: Login) -> bool {
        if let Some(slot) = &self.slot {
            // While the node is asked, the connection goes last among its address's.
            slot.busy(now == Login::Asking);
            if now == Login::Authenticated && !slot.logged_in() {
                return false;
            }
        }
        if let Some(login) = &self.login {
            let _ = login.send(now);
        }
        true
    }

    /// Whether the client had its last refusal: then nothing more is asked or authorized while
    /// the disconnect is on its way, also for requests it sent before it got it.
    fn refused_too_often(&self) -> bool {
        self.too_many.as_ref().is_some_and(|too_many| *too_many.borrow() != TooMany::No)
    }

    /// Counts a refusal of a login (or else of an offered key); at the cap the client is
    /// disconnected. The Disconnect is queued before the refusal is answered, so `russh` sends
    /// it before it reads the client's next request.
    async fn refused(&mut self, login: bool) -> server::Auth {
        let (count, cap) = if login {
            (&mut self.refused_logins, MAX_REFUSED_LOGINS)
        } else {
            (&mut self.refused_offers, MAX_REFUSED_OFFERS)
        };
        *count += 1;
        if *count >= cap {
            let session = self.session.lock().unwrap().clone();
            let told = match session {
                Some(session) => {
                    // Bounded: the session reads its queue only once this handler returns.
                    let disconnect = session.disconnect(Disconnect::NoMoreAuthMethodsAvailable, "Too many authentication attempts".into(), String::new());
                    match tokio::time::timeout(DISCONNECT_GRACE, disconnect).await {
                        Ok(Ok(())) => TooMany::Told,
                        _ => TooMany::NotTold,
                    }
                }
                None => TooMany::NotTold,
            };
            if let Some(too_many) = &self.too_many {
                let _ = too_many.send(told);
            }
        }
        server::Auth::reject()
    }

    /// Whether the key offered may log in to `user`'s Sandbox, as Control answers on the
    /// node's login turns, asked once per key and Sandbox on a connection, when its source's
    /// turn comes ([`KeyCheckTurns`]). `russh` asks this before it takes a signed login with a
    /// key, so only keys found listed here are ever authorized.
    async fn key_is_listed(&mut self, user: &str, key: &PublicKey) -> bool {
        let Ok(sandbox_id) = Uuid::parse_str(user) else {
            return false;
        };
        let fp = key.fingerprint(HashAlg::Sha256).to_string();
        if let Some(&listed) = self.offered.get(&(sandbox_id, fp.clone())) {
            return listed;
        }
        // Like a login, the wait for the node's answer, also for a turn to ask it, does not
        // count toward the login grace.
        self.login_is(Login::Asking);
        let turns = self.state.active.key_checks.clone();
        let turn = tokio::select! {
            biased;
            () = closed(self.closing.clone()) => None,
            turn = turns.turn(self.check_source) => {
                if turn.is_none() {
                    warn!("no turn to check an SSH key within {:?}: Control is slow or unavailable", turns.wait);
                }
                turn
            }
        };
        let Some(_turn) = turn else {
            self.login_is(Login::Pending);
            return false;
        };
        let checked = tokio::select! {
            checked = self.state.authorizer.check_key(sandbox_id, &fp) => checked,
            () = closed(self.closing.clone()) => Err(Closing.into()),
        };
        self.login_is(Login::Pending);
        match checked {
            Ok(listed) => {
                self.offered.insert((sandbox_id, fp), listed);
                listed
            }
            Err(e) if e.is::<Closing>() => {
                debug!("{e}");
                false
            }
            Err(e) => {
                warn!("Control unavailable during SSH auth: {e:#}");
                false
            }
        }
    }

    async fn authorize_login(&mut self, user: &str, key: server::VerifiedPublicKey<'_>) -> Result<server::Auth> {
        let Ok(sandbox_id) = Uuid::parse_str(user) else {
            return Ok(server::Auth::reject());
        };
        let fp = key.public_key.fingerprint(HashAlg::Sha256).to_string();
        let pub_openssh = key.public_key.to_openssh()?;
        let epoch_before = self.state.active.revocation_epoch();
        // The client signed with a key Control listed for the Sandbox (`russh` asks
        // `auth_publickey_offered` first): a credential, so the connection keeps its place
        // while its Sandbox starts, and gives way again if the login is refused.
        if self.slot.as_ref().is_some_and(|slot| !slot.logged_in()) {
            // A newcomer took the connection's place: the accept loop closes it.
            return Ok(server::Auth::reject());
        }
        self.login_is(Login::Asking);
        let decision = tokio::select! {
            decision = self.state.authorizer.authorize(sandbox_id, &fp, &pub_openssh) => decision,
            () = closed(self.closing.clone()) => Err(Closing.into()),
        };
        self.login_is(Login::Pending);
        let auth = match decision {
            Ok(AuthDecision::Allowed { guest, banner }) if !self.state.active.was_revoked_since(epoch_before, sandbox_id, &fp) => {
                self.auth_epoch = epoch_before;
                self.sandbox_id = Some(sandbox_id);
                self.key_fingerprint = Some(fp);
                self.guest = Some(guest);
                self.banner = banner;
                server::Auth::Accept
            }
            Ok(AuthDecision::Allowed { .. }) => server::Auth::reject(),
            Ok(AuthDecision::Refused { reason }) => {
                debug!(%sandbox_id, reason = reason.as_deref().unwrap_or(""), "SSH key refused");
                server::Auth::reject()
            }
            Err(e) if e.is::<Closing>() => {
                debug!("{e}");
                server::Auth::reject()
            }
            Err(e) => {
                warn!("Control unavailable during SSH auth: {e:#}");
                server::Auth::reject()
            }
        };
        if auth != server::Auth::Accept
            && let Some(slot) = &self.slot
        {
            slot.logged_out();
        }
        Ok(auth)
    }
}

impl server::Handler for SshConnHandler {
    type Error = anyhow::Error;

    async fn auth_publickey_offered(&mut self, user: &str, offer: server::PublicKeyOffer<'_>) -> Result<server::Auth> {
        if self.refused_too_often() {
            return Ok(server::Auth::reject());
        }
        if self.key_is_listed(user, offer.public_key).await {
            return Ok(server::Auth::Accept);
        }
        Ok(self.refused(false).await)
    }

    async fn auth_publickey(&mut self, user: &str, key: server::VerifiedPublicKey<'_>) -> Result<server::Auth> {
        if self.refused_too_often() {
            return Ok(server::Auth::reject());
        }
        let auth = self.authorize_login(user, key).await?;
        if auth == server::Auth::Accept {
            return Ok(auth);
        }
        tokio::time::sleep(REFUSED_LOGIN_DELAY).await;
        Ok(self.refused(true).await)
    }

    /// User certificates are not taken; one is refused like a key that is not listed, also when
    /// its key is (an agent may offer certificates of the listed key before the key itself).
    async fn auth_openssh_certificate(&mut self, _user: &str, _certificate: &Certificate) -> Result<server::Auth> {
        if self.refused_too_often() {
            return Ok(server::Auth::reject());
        }
        Ok(self.refused(false).await)
    }

    async fn auth_succeeded(&mut self, session: &mut Session) -> Result<()> {
        if !self.login_is(Login::Authenticated) {
            anyhow::bail!("a newcomer took the connection's place");
        }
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
            self.output.clone(),
        );
        if !registered {
            trigger_transport_abort(&self.abort_tx);
            anyhow::bail!("SSH key revoked during connection admission");
        }
        // Who logged in, so that an operator can find a key and take it off the list.
        info!(
            event = "ssh_login",
            %sandbox_id,
            key_fingerprint = %key_fp,
            peer = %self.peer.map_or_else(String::new, |peer| peer.to_string()),
            conn_id = %self.conn_id,
        );

        // Flow control for the client's input, end to end:
        // - the writer counts in `uncredited_bytes` every input byte it sends to the guest;
        // - the reader reopens the SSH window only when the guest reports input consumed
        //   (`WindowAdjust`), and by no more than that count. A slow consumer in the Sandbox
        //   therefore slows its client down, and a guest cannot claim credit for input it
        //   was never sent;
        // - the window is reopened in steps of at least `MIN_WINDOW_RETURN` (or half the
        //   window, if that is less), so a guest that reports input consumed in tiny steps
        //   cannot queue one SSH message per step.
        let uncred_w = self.uncredited_bytes.clone();
        let closes_w = self.pending_closes.clone();
        let close_notify_w = self.close_notify.clone();
        let resizes_w = self.pending_resizes.clone();
        let resize_notify_w = self.resize_notify.clone();
        let out_credits_w = self.pending_out_credits.clone();
        let out_credit_notify_w = self.out_credit_notify.clone();
        let counts_w = self.held_counts.clone();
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
                        let written = write_frame(&mut gw, &frame).await;
                        count_down(&counts_w.requests, frame.payload.len());
                        if written.is_err() {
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
                        if frame.kind == FrameKind::DataIn && n > 0
                            && let Some(credit) = uncred_w.lock().unwrap().get_mut(&frame.stream_id) {
                                credit.sent(n);
                        }

                        let written = write_frame(&mut gw, &frame).await;
                        if frame.kind == FrameKind::DataIn {
                            count_down(&counts_w.input, frame.payload.len());
                        }
                        if written.is_err() {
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
            // Frames still queued go with the queues; later sends fail and count nothing.
            drop((ctrl_rx, data_rx));
            counts_w.queues_gone();
            // A revocation that took the connection still gets its request to the guest, also
            // once the handler is gone; this ends when the revocation does.
            while let Some(frame) = revoke_rx.recv().await {
                if write_frame(&mut gw, &frame).await.is_err() {
                    break;
                }
            }
        });
        self.guest_reader.install(w_task.abort_handle(), |tasks| &mut tasks.writer);

        let s2c = self.stream_to_chan.clone();
        let chan_out_r = self.chan_out_txs.clone();
        let closes_r = self.pending_closes.clone();
        let close_notify_r = self.close_notify.clone();
        let uncred_r = self.uncredited_bytes.clone();
        let pending = self.pending_replies.clone();
        let r_handle = handle.clone();
        let r_abort = self.abort_tx.clone();
        let output_r = self.output.clone();
        let fwd_r = self.fwd_handles.clone();
        let r_task = tokio::spawn(async move {
            // No guest frame for SSH is larger than a data frame: a larger one ends the connection
            // before it is allocated.
            while let Ok(Some(frame)) = read_frame_within(&mut gr, MAX_GUEST_DATA_FRAME_BYTES).await {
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
                        if !chan_out_r.lock().unwrap().contains_key(&frame.stream_id) {
                            continue;
                        }
                        // Above its floor the connection reads its guest only as the pool has
                        // room or its own client takes output. The channel is looked up only
                        // after: one that ends meanwhile gives its account back.
                        let accounted = output_r.reserve(len + OUT_EVENT_COST).await;
                        let entry_opt = chan_out_r.lock().unwrap().get(&frame.stream_id).cloned();
                        let Some(q) = entry_opt else {
                            output_r.release(len + OUT_EVENT_COST);
                            continue;
                        };
                        let pushed = q.push_data(is_err, frame.payload, accounted);
                        if pushed != Ok(true) {
                            output_r.release(len + OUT_EVENT_COST);
                        }
                        if let Err(prev_bytes) = pushed {
                            warn!(
                                stream_id = frame.stream_id,
                                frame_bytes = len,
                                queued_bytes = prev_bytes,
                                "guest exceeded host-enforced output credit; terminating offending channel"
                            );
                            q.close();
                            chan_out_r.lock().unwrap().remove(&frame.stream_id);
                            if let Some(fwd) = fwd_r.lock().unwrap().remove(&frame.stream_id) {
                                fwd.abort();
                            }
                            uncred_r.lock().unwrap().remove(&frame.stream_id);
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
                        let Ok(requested) = frame.decode_window_adjust() else {
                            continue;
                        };
                        let grant = uncred_r.lock().unwrap().get_mut(&frame.stream_id).and_then(|credit| credit.consumed(requested));
                        let ch_opt = grant.and_then(|_| s2c.lock().unwrap().get(&frame.stream_id).copied());
                        if let (Some(grant), Some(ch)) = (grant, ch_opt) {
                            // `channel_consumed` puts the message on the session's unbounded
                            // priority queue (vendor/russh credit-wakeup.patch) and returns:
                            // the reader never waits on the SSH session. `MIN_WINDOW_RETURN`
                            // bounds what waits in that queue.
                            let _ = r_handle.channel_consumed(ch, grant).await;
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
        self.guest_reader.install(r_task.abort_handle(), |tasks| &mut tasks.reader);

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
        // Closes not yet sent to the guest count too, so opening and closing channels in
        // a loop cannot pile them up.
        if self.chan_to_stream.len() + self.pending_closes.lock().unwrap().len() >= MAX_CHANNELS_PER_CONN {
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
        // Closes not yet sent to the guest count too, so opening and closing channels in
        // a loop cannot pile them up.
        if self.chan_to_stream.len() + self.pending_closes.lock().unwrap().len() >= MAX_CHANNELS_PER_CONN {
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
                self.uncredited_bytes.lock().unwrap().insert(sid, InputCredit::new(self.input.clone()));
                reply.accept().await;
                let h = session.handle();
                tokio::spawn(async move {
                    let _ = h.channel_consumed(cid, INPUT_WINDOW_FLOOR).await;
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
        self.count_env();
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
        // `russh` holds a client to the window but not to the packet size it was told: a
        // larger packet would make the input queued for the guest larger than counted.
        if data.len() > MAX_CLIENT_DATA_BYTES {
            bail!("the client sent {} bytes in one packet, more than the {MAX_CLIENT_DATA_BYTES} it was allowed", data.len());
        }
        if let (Some(&sid), Some(tx)) = (self.chan_to_stream.get(&channel), &self.data_tx) {
            // Counted until the guest writer has written it.
            self.held_counts.input.fetch_add(data.len(), Ordering::SeqCst);
            let send = tx.send(Frame::data(FrameKind::DataIn, sid, data.to_vec()));
            let sent = tokio::select! {
                sent = tokio::time::timeout(GUEST_INPUT_WAIT, send) => sent,
                () = closed(self.closing.clone()) => {
                    count_down(&self.held_counts.input, data.len());
                    bail!("the connection is being closed");
                }
            };
            match sent {
                Ok(Ok(())) => {}
                // The writer is gone: the input goes nowhere, as before it was counted.
                Ok(Err(_)) => count_down(&self.held_counts.input, data.len()),
                Err(_) => {
                    count_down(&self.held_counts.input, data.len());
                    bail!("the guest took no input for {GUEST_INPUT_WAIT:?}");
                }
            }
        }
        Ok(())
    }

    /// Input on a channel's extended stream means nothing to a Sandbox and is dropped. Its
    /// window is reopened as if the guest had consumed it, so it never closes the channel's
    /// window.
    async fn extended_data(&mut self, channel: ChannelId, _code: u32, data: &[u8], session: &mut Session) -> Result<()> {
        if data.len() > MAX_CLIENT_DATA_BYTES {
            bail!("the client sent {} bytes in one packet, more than the {MAX_CLIENT_DATA_BYTES} it was allowed", data.len());
        }
        let Some(&sid) = self.chan_to_stream.get(&channel) else {
            return Ok(());
        };
        let n = data.len() as u32;
        let reopen = self.uncredited_bytes.lock().unwrap().get_mut(&sid).and_then(|credit| credit.discarded(n));
        if let Some(reopen) = reopen {
            let _ = session.handle().channel_consumed(channel, reopen).await;
        }
        Ok(())
    }

    async fn channel_eof(&mut self, channel: ChannelId, _: &mut Session) -> Result<()> {
        if let (Some(&sid), Some(tx)) = (self.chan_to_stream.get(&channel), &self.data_tx) {
            tokio::select! {
                sent = tokio::time::timeout(GUEST_INPUT_WAIT, tx.send(Frame::eof(sid))) => if sent.is_err() {
                    bail!("the guest took no input for {GUEST_INPUT_WAIT:?}");
                },
                () = closed(self.closing.clone()) => bail!("the connection is being closed"),
            }
        }

        Ok(())
    }

    async fn channel_close(&mut self, channel: ChannelId, _: &mut Session) -> Result<()> {
        self.pending_pty.remove(&channel);
        self.pending_env.remove(&channel);
        self.count_env();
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
    use std::sync::atomic::AtomicUsize;

    fn socket_option(socket: &impl std::os::fd::AsRawFd, level: libc::c_int, name: libc::c_int) -> libc::c_int {
        let mut value: libc::c_int = 0;
        let mut size = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: getsockopt on a descriptor the test holds, into a value of the size given.
        let got = unsafe { libc::getsockopt(socket.as_raw_fd(), level, name, (&raw mut value).cast(), &raw mut size) };
        assert_eq!(got, 0, "{}", std::io::Error::last_os_error());
        value
    }

    /// A login that waits for its Sandbox to start sends nothing, and `russh` sends no keepalive
    /// meanwhile: the connection keeps itself known to what lies between with TCP keepalive.
    #[tokio::test]
    async fn an_accepted_connection_has_tcp_keepalive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        assert_eq!(socket_option(&accepted, libc::SOL_SOCKET, libc::SO_KEEPALIVE), 0, "off before");
        // What the accept loop does with every connection.
        set_up_connection(&accepted);
        assert_ne!(socket_option(&accepted, libc::SOL_SOCKET, libc::SO_KEEPALIVE), 0);
        assert_eq!(socket_option(&accepted, libc::IPPROTO_TCP, TCP_KEEPALIVE_IDLE), TCP_KEEPALIVE_IDLE_SECS);
        assert_eq!(socket_option(&accepted, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL), TCP_KEEPALIVE_INTERVAL_SECS);
        assert_eq!(socket_option(&accepted, libc::IPPROTO_TCP, libc::TCP_KEEPCNT), TCP_KEEPALIVE_PROBES);
    }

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

    /// Checks of offered keys, which wait until let through, one each, and are refused. The
    /// Sandbox each was for is recorded in the order they are asked.
    struct HeldChecks {
        let_through: tokio::sync::Semaphore,
        asking: AtomicUsize,
        asked: Mutex<Vec<Uuid>>,
    }

    #[async_trait]
    impl SshAuthorizer for HeldChecks {
        async fn authorize(&self, _: Uuid, _: &str, _: &str) -> Result<AuthDecision> {
            Ok(AuthDecision::Refused { reason: None })
        }

        async fn verify_session(&self, sandbox_id: Uuid, _: &str) -> Result<bool> {
            self.asking.fetch_add(1, Ordering::SeqCst);
            self.asked.lock().unwrap().push(sandbox_id);
            self.let_through.acquire().await.unwrap().forget();
            self.asking.fetch_sub(1, Ordering::SeqCst);
            Ok(false)
        }
    }

    /// A server whose checks of offered keys wait at most `turn_wait` for a turn.
    fn held_checks(turn_wait: Duration) -> (Arc<HeldChecks>, Arc<SshServerState>) {
        let checks = Arc::new(HeldChecks {
            let_through: tokio::sync::Semaphore::new(0),
            asking: AtomicUsize::new(0),
            asked: Mutex::default(),
        });
        let active = ActiveConnections {
            key_checks: Arc::new(KeyCheckTurns::new(local::SSH_LOGIN_TURNS, turn_wait)),
            ..ActiveConnections::default()
        };
        let state = Arc::new(SshServerState {
            authorizer: checks.clone(),
            active: Arc::new(active),
            verify_interval: Duration::from_secs(60),
            partition_grace: Duration::from_secs(60),
            login_grace: LOGIN_GRACE,
        });
        (checks, state)
    }

    fn connection(state: &Arc<SshServerState>, peer: &str) -> SshConnHandler {
        server::Server::new_client(&mut SshFactory { state: state.clone() }, Some(peer.parse().unwrap()))
    }

    /// Has the connection's client offer a new key for `sandbox_id`.
    fn offer(mut conn: SshConnHandler, sandbox_id: Uuid) -> tokio::task::JoinHandle<bool> {
        tokio::spawn(async move {
            let key = generate_ed25519_key().unwrap().public_key().clone();
            conn.key_is_listed(&sandbox_id.to_string(), &key).await
        })
    }

    async fn eventually(what: impl Fn() -> bool) {
        for _ in 0..500 {
            if what() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("not reached in 5 s");
    }

    /// The checks waiting for a turn.
    fn queued(state: &SshServerState) -> usize {
        state.active.key_checks.state.lock().unwrap().waiting.iter().map(|(_, checks)| checks.len()).sum()
    }

    /// Offers one key from each of `peers`, each for a Sandbox of its own, waiting until it is
    /// asked about or queued before the next. Returns the Sandboxes and the offers.
    async fn offer_in_turn(checks: &HeldChecks, state: &Arc<SshServerState>, peers: &[String]) -> (Vec<Uuid>, Vec<tokio::task::JoinHandle<bool>>) {
        let (mut sandboxes, mut offers) = (Vec::new(), Vec::new());
        for peer in peers {
            let before = checks.asked.lock().unwrap().len() + queued(state);
            let sandbox = Uuid::new_v4();
            offers.push(offer(connection(state, peer), sandbox));
            eventually(|| checks.asked.lock().unwrap().len() + queued(state) == before + 1).await;
            sandboxes.push(sandbox);
        }
        (sandboxes, offers)
    }

    fn peers(address: &str, n: usize) -> Vec<String> {
        (0..n).map(|i| format!("{address}:{}", 40000 + i)).collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn offered_keys_are_checked_on_the_login_turns_with_the_sources_taking_turns() {
        let (checks, state) = held_checks(KEY_CHECK_TURN_WAIT);
        let asked = || checks.asked.lock().unwrap().clone();
        // Eight connections from one address: three are asked about, the rest wait. Then eight
        // from another address, which wait behind them.
        let (one, mut offers) = offer_in_turn(&checks, &state, &peers("203.0.113.7", 8)).await;
        let (other, more) = offer_in_turn(&checks, &state, &peers("198.51.100.9", 8)).await;
        offers.extend(more);
        assert_eq!(asked(), one[..local::SSH_LOGIN_TURNS]);
        assert_eq!(checks.asking.load(Ordering::SeqCst), local::SSH_LOGIN_TURNS);
        // Each check that ends gives its turn to the other address than the last one, and each
        // address's checks come in the order they were made.
        for n in 1..=10 {
            checks.let_through.add_permits(1);
            eventually(|| asked().len() == local::SSH_LOGIN_TURNS + n).await;
        }
        let expected: Vec<Uuid> = one[local::SSH_LOGIN_TURNS..].iter().zip(&other).flat_map(|(a, b)| [*a, *b]).collect();
        assert_eq!(asked()[local::SSH_LOGIN_TURNS..], expected[..]);
        checks.let_through.add_permits(offers.len());
        for refused in offers {
            assert!(!refused.await.unwrap());
        }
        assert_eq!(asked().len(), 16);
        assert_eq!(state.active.key_checks.state.lock().unwrap().free, local::SSH_LOGIN_TURNS);
    }

    #[test]
    fn each_loopback_connection_takes_turns_as_a_source_of_its_own() {
        let turns = KeyCheckTurns::new(1, KEY_CHECK_TURN_WAIT);
        let source = |peer: &str| turns.source(Some(peer.parse().unwrap()));
        assert_ne!(source("127.0.0.1:40000"), source("127.0.0.1:40000"));
        assert_eq!(source("203.0.113.7:40000"), source("203.0.113.7:40001"));
        assert_eq!(source("[2001:db8::1]:40000"), source("[2001:db8::2]:40001"));
        assert_ne!(source("[2001:db8::1]:40000"), source("[2001:db8:0:1::1]:40000"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn connections_closed_while_waiting_are_not_checked_and_their_address_keeps_its_turn() {
        let (checks, state) = held_checks(KEY_CHECK_TURN_WAIT);
        let asked = || checks.asked.lock().unwrap().clone();
        let (held, mut offers) = offer_in_turn(&checks, &state, &peers("192.0.2.1", local::SSH_LOGIN_TURNS)).await;
        // Two connections from one address that close while they wait, then one that does not,
        // then one from another address.
        let (closing_tx, closing) = watch::channel(false);
        let mut closed = Vec::new();
        for peer in peers("203.0.113.7", 2) {
            let mut conn = connection(&state, &peer);
            conn.closing = Some(closing.clone());
            let before = queued(&state);
            closed.push(offer(conn, Uuid::new_v4()));
            eventually(|| queued(&state) == before + 1).await;
        }
        let (waiting, more) = offer_in_turn(&checks, &state, &[peers("203.0.113.7", 3)[2].clone(), peers("198.51.100.9", 1)[0].clone()]).await;
        offers.extend(more);
        closing_tx.send(true).unwrap();
        for given_up in closed {
            assert!(!tokio::time::timeout(Duration::from_secs(5), given_up).await.unwrap().unwrap());
        }
        // The next turn passes over the closed connections to the next check from their address.
        checks.let_through.add_permits(1);
        eventually(|| asked().len() == local::SSH_LOGIN_TURNS + 1).await;
        checks.let_through.add_permits(1);
        eventually(|| asked().len() == local::SSH_LOGIN_TURNS + 2).await;
        assert_eq!(asked(), [held, waiting].concat());
        checks.let_through.add_permits(offers.len());
        for refused in offers {
            assert!(!refused.await.unwrap());
        }
        assert_eq!(state.active.key_checks.state.lock().unwrap().free, local::SSH_LOGIN_TURNS);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_check_that_gets_no_turn_in_time_is_refused_without_asking() {
        let (checks, state) = held_checks(Duration::from_millis(300));
        let (_, held) = offer_in_turn(&checks, &state, &peers("192.0.2.1", local::SSH_LOGIN_TURNS)).await;
        let late = offer(connection(&state, "203.0.113.7:40000"), Uuid::new_v4());
        assert!(!tokio::time::timeout(Duration::from_secs(5), late).await.unwrap().unwrap());
        assert_eq!(checks.asked.lock().unwrap().len(), local::SSH_LOGIN_TURNS);
        assert_eq!(queued(&state), 1, "its place is passed over when a turn comes free");
        checks.let_through.add_permits(held.len());
        for refused in held {
            assert!(!refused.await.unwrap());
        }
        assert_eq!(checks.asked.lock().unwrap().len(), local::SSH_LOGIN_TURNS);
        let turns = state.active.key_checks.state.lock().unwrap();
        assert_eq!((turns.free, turns.waiting.len()), (local::SSH_LOGIN_TURNS, 0));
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
        let (_abortable, abort_handle) = AbortableStream::new(server_sock, None).unwrap();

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

    #[tokio::test]
    async fn a_client_is_ended_once_it_sends_more_than_it_may_before_logging_in() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for logged_in in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            let (server_sock, peer) = listener.accept().await.unwrap();
            let (login_tx, login) = watch::channel(Login::Pending);
            let pre_login = PreLogin { login, read: 0, peer, conn_id: "c".into() };
            let (mut stream, _abort) = AbortableStream::new(server_sock, Some(pre_login)).unwrap();
            let sending = tokio::spawn(async move {
                let _ = client.write_all(&vec![0u8; 2 * PRE_LOGIN_BYTES]).await;
                client
            });
            let mut buf = vec![0u8; 1024];
            let mut read = 0;
            // What a key exchange and a login send are taken.
            while read < 16 * 1024 {
                read += stream.read(&mut buf).await.unwrap();
            }
            if logged_in {
                login_tx.send(Login::Authenticated).unwrap();
            }
            let ended = loop {
                match stream.read(&mut buf).await {
                    Ok(0) => break None,
                    Ok(n) => read += n,
                    Err(e) => break Some(e.kind()),
                }
                if read >= 2 * PRE_LOGIN_BYTES {
                    break None;
                }
            };
            if logged_in {
                assert_eq!((ended, read), (None, 2 * PRE_LOGIN_BYTES), "a logged-in client sends what it likes");
            } else {
                assert_eq!(ended, Some(std::io::ErrorKind::BrokenPipe));
                assert!(read <= PRE_LOGIN_BYTES, "{read} bytes were taken before the end");
                // The client sees the end too.
                drop(stream);
                let mut client = sending.await.unwrap();
                let mut end = [0u8; 1];
                assert!(matches!(client.read(&mut end).await, Ok(0) | Err(_)));
            }
        }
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
        let q = ChanOutQueue::new(ConnOutput::new(Lender(vec![Arc::new(tokio::sync::Semaphore::new(OUTPUT_POOL_BYTES))])));
        // 5000 one-byte writes are within the credit and merge into one event.
        for _ in 0..5000 {
            q.push_data(false, vec![b'a'], true).unwrap();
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
                q.release_event(b.len());
            }
            _ => panic!("expected DataOut"),
        }
        assert!(matches!(q.pop().await.unwrap(), ChanOutEvent::Eof));

        // One byte beyond GUEST_OUTPUT_WINDOW_BYTES is an error.
        let q2 = ChanOutQueue::new(ConnOutput::new(Lender(vec![Arc::new(tokio::sync::Semaphore::new(OUTPUT_POOL_BYTES))])));
        for _ in 0..4 {
            q2.push_data(false, vec![0u8; 64 * 1024], true).unwrap();
        }
        assert!(q2.push_data(false, vec![1u8], true).is_err());
    }

    #[test]
    fn a_channel_borrows_input_window_as_its_input_streams() {
        let pool = Arc::new(tokio::sync::Semaphore::new(100_000));
        let mut credit = InputCredit::new(Lender(vec![pool.clone()]));
        // Reported consumption of input never sent reopens nothing.
        assert_eq!(credit.consumed(10), None);
        // A whole window consumed: reopened, and doubled from the pool.
        credit.sent(INPUT_WINDOW_FLOOR);
        assert_eq!(credit.consumed(INPUT_WINDOW_FLOOR), Some(2 * INPUT_WINDOW_FLOOR));
        assert_eq!(pool.available_permits(), 100_000 - INPUT_WINDOW_FLOOR as usize);
        // Less than the window since: the window stays as it is.
        credit.sent(MIN_WINDOW_RETURN);
        assert_eq!(credit.consumed(MIN_WINDOW_RETURN), Some(MIN_WINDOW_RETURN));
        assert_eq!(credit.window(), 2 * INPUT_WINDOW_FLOOR);
        // A whole window since it grew: doubled again, as far as the pool has room.
        credit.sent(2 * INPUT_WINDOW_FLOOR);
        assert_eq!(credit.consumed(2 * INPUT_WINDOW_FLOOR), Some(4 * INPUT_WINDOW_FLOOR));
        assert_eq!(pool.available_permits(), 100_000 - 3 * INPUT_WINDOW_FLOOR as usize);
        // A few keystrokes borrow nothing.
        let mut typing = InputCredit::new(Lender(vec![pool.clone()]));
        for _ in 0..1000 {
            typing.sent(1);
            let _ = typing.consumed(1);
        }
        assert_eq!(typing.window(), INPUT_WINDOW_FLOOR);
        // What a channel borrowed goes back when it ends.
        drop(credit);
        assert_eq!(pool.available_permits(), 100_000);
    }

    /// Grows a channel's window as far as it goes: each round the guest consumes a whole window.
    fn grow_all_the_way(credit: &mut InputCredit) {
        for _ in 0..16 {
            let window = credit.window();
            credit.sent(window);
            let _ = credit.consumed(window);
        }
    }

    #[test]
    fn one_source_holds_at_most_its_share_of_the_input_pool_and_another_source_still_borrows() {
        let active = ActiveConnections::default();
        let (greedy, other) = ("203.0.113.7:40000".parse().ok(), "198.51.100.9:40000".parse().ok());
        // Four connections from one source, with 32 channels each, try to grow every window all
        // the way: more than twice the pool.
        let mut held = Vec::new();
        for _ in 0..4 {
            let (_, input) = active.lenders(greedy);
            let channels: Vec<InputCredit> = (0..MAX_CHANNELS_PER_CONN)
                .map(|_| {
                    let mut credit = InputCredit::new(input.clone());
                    grow_all_the_way(&mut credit);
                    credit
                })
                .collect();
            held.push(channels);
        }
        assert_eq!(active.input_pool_free(), INPUT_POOL_BYTES - INPUT_POOL_BYTES / SHARE_DIVISOR);
        // A channel from another source still grows all the way.
        let (_, input) = active.lenders(other);
        let mut credit = InputCredit::new(input);
        grow_all_the_way(&mut credit);
        assert_eq!(credit.window(), CHANNEL_WINDOW_BYTES);
        // Everything goes back once the channels end, and the shares are forgotten.
        drop((held, credit));
        assert_eq!(active.input_pool_free(), INPUT_POOL_BYTES);
        let _next = active.lenders(other);
        assert_eq!(active.sources.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn one_source_holds_at_most_its_share_of_the_output_pool_and_another_source_still_borrows() {
        let active = ActiveConnections::default();
        let (greedy, other) = ("203.0.113.7:40000".parse().ok(), "198.51.100.9:40000".parse().ok());
        // Three connections from one source queue output for clients that take none, as far as
        // they can without waiting.
        let mut held = Vec::new();
        for _ in 0..3 {
            let (output, _) = active.lenders(greedy);
            let output = ConnOutput::new(output);
            let awaiting = output.awaiting_reply();
            output.reserve(OUTPUT_FLOOR_BYTES).await;
            while output.reserve(MAX_GUEST_DATA_FRAME_BYTES).await {}
            held.push((output, awaiting));
        }
        assert_eq!(active.output_pool_free(), OUTPUT_POOL_BYTES - OUTPUT_POOL_BYTES / SHARE_DIVISOR);
        // Once no answer is awaited, their next frame waits, although the pool has room.
        let (last, awaiting) = held.pop().unwrap();
        drop(awaiting);
        let room = tokio::time::timeout(Duration::from_millis(200), last.reserve(MAX_GUEST_DATA_FRAME_BYTES)).await;
        assert!(room.is_err(), "a source above its share got more room");
        // A connection from another source queues above its floor without waiting.
        let (output, _) = active.lenders(other);
        let output = ConnOutput::new(output);
        output.reserve(OUTPUT_FLOOR_BYTES).await;
        let room = tokio::time::timeout(Duration::from_secs(5), output.reserve(MAX_GUEST_DATA_FRAME_BYTES)).await;
        assert_eq!(room, Ok(true));
        drop((held, last, output));
        assert_eq!(active.output_pool_free(), OUTPUT_POOL_BYTES);
    }

    #[tokio::test]
    async fn a_borrow_given_up_while_waiting_holds_nothing() {
        let free = |budgets: &[Arc<tokio::sync::Semaphore>]| budgets.iter().map(|budget| budget.available_permits()).collect::<Vec<_>>();
        for empty in 0..3 {
            let budgets: Vec<_> = (0..3).map(|i| Arc::new(tokio::sync::Semaphore::new(if i == empty { 0 } else { 10 }))).collect();
            let before = free(&budgets);
            let lender = Lender(budgets.clone());
            assert!(!lender.try_borrow(5));
            assert!(tokio::time::timeout(Duration::from_millis(50), lender.borrow(5)).await.is_err());
            assert_eq!(free(&budgets), before);
            budgets[empty].add_permits(10);
            tokio::time::timeout(Duration::from_secs(5), lender.borrow(5)).await.unwrap();
            assert_eq!(free(&budgets), [5, 5, 5]);
            lender.give_back(5);
            assert_eq!(free(&budgets), [10, 10, 10]);
        }
    }

    /// A program that interleaves small writes to stdout and stderr, which do not merge, to a
    /// client that has stopped reading: every write within the channel's credit is queued.
    #[test]
    fn interleaved_stdout_and_stderr_within_the_credit_are_all_queued() {
        let queue = ChanOutQueue::new(ConnOutput::new(Lender(vec![Arc::new(tokio::sync::Semaphore::new(OUTPUT_POOL_BYTES))])));
        for n in 0..100 * 1024 {
            assert_eq!(queue.push_data(n % 2 == 1, vec![b'x'], true), Ok(true), "write {n}");
        }
        assert_eq!(queue.inner.lock().unwrap().events.len(), 100 * 1024);
        // Taken without room (an answer awaited, the pool taken), the events queued that way
        // are bounded, not those queued before.
        for n in 0..FLOOR_OUT_EVENTS {
            assert_eq!(queue.push_data(n % 2 == 1, vec![b'x'], false), Ok(true), "unaccounted write {n}");
        }
        assert_eq!(queue.inner.lock().unwrap().events.len(), 100 * 1024 + FLOOR_OUT_EVENTS);
        assert!(queue.push_data(FLOOR_OUT_EVENTS % 2 == 1, vec![b'x'], false).is_err());
    }

    #[tokio::test]
    async fn events_queued_without_room_stop_counting_once_taken_out() {
        let queue = ChanOutQueue::new(ConnOutput::new(Lender(vec![Arc::new(tokio::sync::Semaphore::new(OUTPUT_POOL_BYTES))])));
        let mut n = 0;
        let mut push = |accounted: bool| {
            n += 1;
            queue.push_data(n % 2 == 1, vec![b'x'], accounted)
        };
        for _ in 0..FLOOR_OUT_EVENTS {
            push(false).unwrap();
        }
        // Paid events behind them, and the client takes out those queued without room.
        for _ in 0..2 * FLOOR_OUT_EVENTS {
            push(true).unwrap();
        }
        for _ in 0..FLOOR_OUT_EVENTS {
            queue.pop().await.unwrap();
            queue.release_event(1);
        }
        // Two thousand paid events are still queued; a new burst without room is taken.
        for burst in 0..FLOOR_OUT_EVENTS {
            assert_eq!(push(false), Ok(true), "unpaid event {burst} of the next burst");
        }
        assert!(push(false).is_err());
    }

    #[tokio::test]
    async fn output_is_taken_without_room_only_when_neither_floor_nor_pool_has_it() {
        let pool = Arc::new(tokio::sync::Semaphore::new(MAX_GUEST_DATA_FRAME_BYTES));
        let output = ConnOutput::new(Lender(vec![pool.clone()]));
        let _awaiting = output.awaiting_reply();
        // Within the floor.
        assert!(output.reserve(OUTPUT_FLOOR_BYTES).await);
        // Above it, from the pool.
        assert!(output.reserve(MAX_GUEST_DATA_FRAME_BYTES).await);
        assert_eq!(pool.available_permits(), 0);
        // Neither has room: taken without it, and nothing more is borrowed.
        assert!(!output.reserve(2 * MAX_GUEST_DATA_FRAME_BYTES).await);
        assert_eq!(output.held.lock().unwrap().1, MAX_GUEST_DATA_FRAME_BYTES);
        // Once the answer is in, a frame waits for room for itself only, not for the excess,
        // which is more than the whole pool.
        drop(_awaiting);
        pool.add_permits(1000);
        let room = tokio::time::timeout(Duration::from_secs(5), output.reserve(1000)).await;
        assert_eq!(room, Ok(true), "a frame after the excess gets room");
    }

    #[tokio::test]
    async fn a_queue_keeps_room_for_at_most_twice_its_events() {
        let queue = ChanOutQueue::new(ConnOutput::new(Lender(vec![Arc::new(tokio::sync::Semaphore::new(OUTPUT_POOL_BYTES))])));
        for n in 0..100_000 {
            queue.push_data(n % 2 == 1, vec![b'x'], true).unwrap();
        }
        // The client takes output while the guest keeps a few events ahead.
        for n in 0..100_000 - 100 {
            queue.pop().await.unwrap();
            queue.release_event(1);
            let (capacity, len) = {
                let g = queue.inner.lock().unwrap();
                (g.events.capacity(), g.events.len())
            };
            assert!(capacity <= 64 || capacity <= 2 * len, "pop {n}: room for {capacity} events with {len} queued");
        }
    }

    #[tokio::test]
    async fn a_connection_borrows_from_the_pool_only_above_its_floor_and_gives_it_all_back() {
        let pool = Arc::new(tokio::sync::Semaphore::new(100_000));
        let output = ConnOutput::new(Lender(vec![pool.clone()]));
        output.reserve(OUTPUT_FLOOR_BYTES).await;
        assert_eq!(pool.available_permits(), 100_000);
        output.reserve(60_000).await;
        assert_eq!(pool.available_permits(), 40_000);
        // The pool has too little for the next frame: the guest is not read until the client
        // takes some output.
        let waiting = tokio::spawn({
            let output = output.clone();
            async move { output.reserve(50_000).await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!waiting.is_finished());
        output.release(OUTPUT_FLOOR_BYTES);
        tokio::time::timeout(Duration::from_secs(5), waiting).await.unwrap().unwrap();
        // 110,000 bytes are queued, within the floor: nothing is borrowed.
        assert_eq!(pool.available_permits(), 100_000);
        // A channel that ends with output queued gives it back, and so does a connection that
        // ends with some borrowed.
        output.reserve(OUTPUT_FLOOR_BYTES - 110_000 + 30_000).await;
        assert_eq!(pool.available_permits(), 70_000);
        let queue = ChanOutQueue::new(output.clone());
        output.reserve(1000 + OUT_EVENT_COST).await;
        assert!(queue.push_data(false, vec![0u8; 1000], true).unwrap());
        assert_eq!(pool.available_permits(), 69_000 - OUT_EVENT_COST);
        drop(queue);
        assert_eq!(pool.available_permits(), 70_000);
        drop(output);
        assert_eq!(pool.available_permits(), 100_000);
    }

    /// A loopback connection registered as coming from `source`, whose server side has written
    /// to a client that does not read until the kernel holds what it may (several MiB). The
    /// server's stream stays open, as `russh`'s does while it waits in a handler.
    fn holding_connection(active: &Arc<ActiveConnections>, source: &str) -> (Held, AbortableStream, std::net::TcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        server.set_nonblocking(true).unwrap();
        let (stream, abort) = AbortableStream::new(TcpStream::from_std(server).unwrap(), None).unwrap();
        {
            let guard = abort.lock().unwrap();
            let mut sock = guard.std_sock.as_ref().unwrap();
            let chunk = vec![b'o'; 64 * 1024];
            while std::io::Write::write(&mut sock, &chunk).is_ok() {}
        }
        let peer = SocketAddr::new(source.parse().unwrap(), 40000);
        let conn_id = Uuid::new_v4().to_string();
        let held = active.hold(&conn_id, Holder {
            peer,
            source: ortam_proto::slots::source(peer.ip()),
            abort,
            closing: Arc::new(watch::channel(false).0),
            output: ConnOutput::new(Lender(vec![])),
            counts: Arc::default(),
            channels: Arc::default(),
            forwarders: Arc::default(),
            shed: Default::default(),
        });
        (held, stream, client)
    }

    fn kernel_bytes(active: &ActiveConnections, held: &Held) -> u64 {
        let holders = active.holders.lock().unwrap();
        let holder = &holders[&held.conn_id];
        holder.abort.lock().unwrap().std_sock.as_ref().map_or(0, |sock| memory::socket_memory(sock).unwrap())
    }

    #[tokio::test]
    async fn near_the_cap_the_guard_sheds_the_largest_holder_of_the_greediest_source_at_once() {
        use std::io::Read;
        let active = Arc::new(ActiveConnections::default());
        let greedy: Vec<_> = (0..2).map(|_| holding_connection(&active, "203.0.113.7")).collect();
        let other = holding_connection(&active, "198.51.100.9");
        for (held, _, _) in greedy.iter().chain([&other]) {
            assert!(kernel_bytes(&active, held) > 2 << 20, "the kernel holds {}", kernel_bytes(&active, held));
        }
        // The cgroup is at 8 of its 16 MiB: a half, 2 MiB above three eighths.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("memory.max"), (16u64 << 20).to_string()).unwrap();
        std::fs::write(dir.path().join("memory.current"), (8u64 << 20).to_string()).unwrap();
        let guard = memory::start_guard(active.clone(), memory::Cgroup::at(dir.path())).unwrap();
        let started = Instant::now();
        while greedy.iter().all(|(held, _, _)| kernel_bytes(&active, held) > 0) && started.elapsed() < Duration::from_secs(5) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Memory is back under the threshold: nothing more is shed.
        std::fs::write(dir.path().join("memory.current"), (1u64 << 20).to_string()).unwrap();
        // Past the wait after a shed, when the guard would shed at half the cap again.
        tokio::time::sleep(Duration::from_millis(400)).await;
        drop(guard);

        let remaining: Vec<u64> = greedy.iter().map(|(held, _, _)| kernel_bytes(&active, held)).collect();
        let shed: Vec<usize> = (0..2).filter(|&i| remaining[i] == 0).collect();
        assert_eq!(shed.len(), 1, "one connection of the greedy source is shed, at once: {remaining:?}");
        assert!(kernel_bytes(&active, &other.0) > memory::SHED_MIN_BYTES, "the other source keeps its connection");
        // The shed connection's client sees a reset; the others still get their data.
        let (_, _, mut shed_client) = greedy.into_iter().nth(shed[0]).unwrap();
        shed_client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = vec![0u8; 64 * 1024];
        let ended = loop {
            match shed_client.read(&mut buf) {
                Ok(0) => break None,
                Ok(_) => {}
                Err(e) => break Some(e.kind()),
            }
        };
        assert_eq!(ended, Some(std::io::ErrorKind::ConnectionReset));
        let mut byte = [0u8; 1];
        let (_, _, mut other_client) = other;
        other_client.read_exact(&mut byte).unwrap();
        assert_eq!(&byte, b"o");
    }

    #[tokio::test]
    async fn a_closed_connection_keeps_its_socket_until_the_client_has_its_data_and_is_reset_after_the_drain() {
        use std::io::Read;
        for client_reads in [true, false] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (server, _) = listener.accept().unwrap();
            server.set_nonblocking(true).unwrap();
            let (stream, abort) = AbortableStream::new(TcpStream::from_std(server).unwrap(), None).unwrap();
            {
                let guard = abort.lock().unwrap();
                let mut sock = guard.std_sock.as_ref().unwrap();
                let chunk = vec![b'o'; 64 * 1024];
                while std::io::Write::write(&mut sock, &chunk).is_ok() {}
            }
            let probe = abort.lock().unwrap().std_sock.as_ref().unwrap().try_clone().unwrap();
            // The session is over: `russh` has let go of its stream.
            drop(stream);
            let reader = std::thread::spawn(move || {
                if !client_reads {
                    // It acknowledges nothing more until the drain is over.
                    std::thread::sleep(CLOSE_DRAIN + Duration::from_secs(1));
                }
                let mut buf = vec![0u8; 64 * 1024];
                let mut got = 0;
                let end = loop {
                    match client.read(&mut buf) {
                        Ok(0) => break None,
                        Ok(n) if client_reads => got += n,
                        Ok(_) => {}
                        Err(e) => break Some(e.kind()),
                    }
                };
                (got, end)
            });
            let started = tokio::time::Instant::now();
            drain_and_close(&abort).await;
            let waited = started.elapsed();
            assert!(abort.lock().unwrap().std_sock.is_none(), "the connection's copy of the socket is closed");
            let unacked = memory::unacknowledged(&probe).unwrap();
            drop((abort, probe));
            let (got, end) = reader.join().unwrap();
            if client_reads {
                assert!(waited < CLOSE_DRAIN, "a client that reads is not held up: {waited:?}");
                assert_eq!(end, None, "it gets all of its data and the end of it");
                assert!(got > 1 << 20, "{got}");
            } else {
                assert!(waited >= CLOSE_DRAIN, "{waited:?}");
                assert_eq!(unacked, 0, "the kernel holds nothing for it any more");
                assert_eq!(end, Some(std::io::ErrorKind::ConnectionReset));
            }
        }
    }

    #[tokio::test]
    async fn a_guest_task_installed_after_the_end_is_ended_at_once() {
        let reader = GuestReader::default();
        let early = tokio::spawn(std::future::pending::<()>());
        reader.install(early.abort_handle(), |tasks| &mut tasks.writer);
        reader.end();
        // The connection was revoked, and the revocation over, before the reader was set up.
        let late = tokio::spawn(std::future::pending::<()>());
        reader.install(late.abort_handle(), |tasks| &mut tasks.reader);
        assert!(early.await.unwrap_err().is_cancelled());
        assert!(late.await.unwrap_err().is_cancelled());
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
