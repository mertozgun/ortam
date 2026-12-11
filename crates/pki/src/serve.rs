//! The one way Control and nodes serve HTTP on a TCP listener (ADR 0014), with the limits a
//! listener needs before it may face a network: a cap on open connections and on those from
//! one source, a deadline for the TLS handshake, for each request's headers and for its body,
//! and a size limit on every body.
//!
//! A connection is waiting (`ortam_proto::slots`) until it shows a credential: a client
//! certificate in its TLS handshake, or a request the router marks with [`Peer::logged_in`]
//! (and back with [`Peer::logged_out`]). While it serves a request it is busy. When a newcomer
//! takes a waiting connection's place, the connection is closed at once if it has not started a
//! request, and otherwise once the request it is serving, if any, has been answered and it has
//! sent nothing for [`TAKEN_OVER_GRACE`]; at most a quarter of the listener's limit of them
//! finish at a time (`FINISHING_SHARE`), the others are closed at once.

use crate::cert::PeerCert;
use axum::body::{Body, HttpBody};
use axum::extract::{DefaultBodyLimit, Request};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use futures_util::stream::{self, StreamExt as _};
use hyper_util::rt::{TokioIo, TokioTimer};
use ortam_proto::slots::{Slot, Slots};
use rustls::ServerConfig;
use std::convert::Infallible;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tower_service::Service as _;
use tracing::{debug, warn};

/// How long a connection whose place a newcomer took, and that is serving no request, has to
/// close: enough to send what it has already written, not to finish a request still arriving.
pub const TAKEN_OVER_GRACE: Duration = Duration::from_secs(1);

/// Of a listener's connections, how many whose place was taken may still finish what they serve,
/// a quarter of its limit: beyond that, they are closed at once, so connections no longer
/// counted cannot pile up.
const FINISHING_SHARE: usize = 4;

/// The limits of one listener.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Connections open at once, TLS handshakes included. One more is closed at once.
    pub connections: usize,
    /// Of those, the most from one source (`ortam_proto::slots::source`).
    pub connections_per_source: usize,
    /// A TLS handshake is dropped after this long.
    pub handshake: Duration,
    /// A connection is closed when a request's headers take longer than this to arrive,
    /// counted from when the connection is ready for them. An idle kept-alive connection is
    /// therefore closed after this long too.
    pub header_read: Duration,
    /// A request whose body takes longer than this to arrive, counted from its headers, is
    /// answered `408`.
    pub body_read: Duration,
    /// A request with a larger body is answered `413`, unless its route sets a limit of its
    /// own (`DefaultBodyLimit`).
    pub body_bytes: usize,
}

/// Who is on the other end of a connection: a request extension on every request [`serve`]
/// hands to the router.
#[derive(Clone)]
pub struct Peer {
    pub addr: SocketAddr,
    /// The verified client certificate, if the client presented one.
    pub cert: Option<Arc<PeerCert>>,
    /// Not owned: a request that outlives its connection does not keep the slot.
    slot: Weak<Slot>,
}

impl Peer {
    /// Marks the connection as one that showed a valid credential: a newcomer does not take
    /// its place while it stays so.
    pub fn logged_in(&self) {
        if let Some(slot) = self.slot.upgrade() {
            slot.logged_in();
        }
    }

    /// Marks the connection waiting again: its request showed no valid credential.
    pub fn logged_out(&self) {
        if let Some(slot) = self.slot.upgrade() {
            slot.logged_out();
        }
    }
}

impl fmt::Debug for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Peer").field("addr", &self.addr).field("cert", &self.cert).finish_non_exhaustive()
    }
}

/// Serves `app` on `tcp`, over TLS when `tls` is given, until the task is dropped.
pub async fn serve(
    tcp: TcpListener,
    tls: Option<Arc<ServerConfig>>,
    limits: Limits,
    app: Router,
) -> Infallible {
    serve_from(tcp, tls, limits, app, None).await
}

/// [`serve`], with every connection counted and reported as coming from `source`. For tests:
/// they run on loopback, which per-source limits never apply to, so the address a client
/// would have on a network is put in its place.
#[doc(hidden)]
pub async fn serve_seen_from(
    tcp: TcpListener,
    tls: Option<Arc<ServerConfig>>,
    limits: Limits,
    app: Router,
    source: IpAddr,
) -> Infallible {
    serve_from(tcp, tls, limits, app, Some(Arc::new(move |_| source))).await
}

/// [`serve_seen_from`], with each connection seen from the address `seen_as` gives for the
/// address it really comes from. For tests.
#[doc(hidden)]
pub async fn serve_seen_as(
    tcp: TcpListener,
    tls: Option<Arc<ServerConfig>>,
    limits: Limits,
    app: Router,
    seen_as: impl Fn(SocketAddr) -> IpAddr + Send + Sync + 'static,
) -> Infallible {
    serve_from(tcp, tls, limits, app, Some(Arc::new(seen_as))).await
}

type SeenAs = Arc<dyn Fn(SocketAddr) -> IpAddr + Send + Sync>;

async fn serve_from(
    tcp: TcpListener,
    tls: Option<Arc<ServerConfig>>,
    limits: Limits,
    app: Router,
    seen_as: Option<SeenAs>,
) -> Infallible {
    let listener = tcp.local_addr().map(|a| a.to_string()).unwrap_or_default();
    let acceptor = tls.map(TlsAcceptor::from);
    let slots = Slots::new(limits.connections, limits.connections_per_source);
    let finishing = Arc::new(Semaphore::new((limits.connections / FINISHING_SHARE).max(1)));
    let app = app
        .layer(DefaultBodyLimit::max(limits.body_bytes))
        .layer(middleware::from_fn(move |req: Request, next: Next| {
            body_deadline(limits, req, next)
        }));
    loop {
        let (stream, mut addr) = match tcp.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                debug!(%listener, "accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if let Some(seen_as) = &seen_as {
            addr.set_ip(seen_as(addr));
        }
        match slots.take(addr.ip()) {
            Ok(slot) => {
                tokio::spawn(connection(
                    stream,
                    addr,
                    slot,
                    acceptor.clone(),
                    finishing.clone(),
                    limits,
                    app.clone(),
                ));
            }
            Err(refused) => {
                if let Some(count) = refused.report {
                    warn!(event = "connections_refused", %listener, reason = refused.reason, count, last_peer = %addr.ip());
                }
            }
        }
    }
}

/// Keepalive probes on a connection: a peer gone without a word (its host lost power) is noticed
/// within about four minutes, and a request that waits long for its answer (a save, up to its
/// hour) ends with it, as when the peer closes the connection. The probes alone take longer than
/// a save's stall bound (150 s): the idle time counts from the last answer to a probe, which can
/// come right before a partition. So a partition ends a save by its stall, or by Control writing
/// it off once the server is unreachable (`--node-timeout-secs`), not by the probes.
fn keep_alive(stream: &TcpStream) {
    let probes = socket2::TcpKeepalive::new()
        .with_time(KEEPALIVE_IDLE)
        .with_interval(KEEPALIVE_INTERVAL)
        .with_retries(KEEPALIVE_PROBES);
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&probes);
}

const KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const KEEPALIVE_PROBES: u32 = 6;
const _: () = assert!(KEEPALIVE_INTERVAL.as_secs() * KEEPALIVE_PROBES as u64 > ortam_proto::PROGRESS_STALL_SECS);

/// One connection, from the handshake to its end. The slot is held throughout.
async fn connection(
    stream: TcpStream,
    addr: SocketAddr,
    slot: Slot,
    acceptor: Option<TlsAcceptor>,
    finishing: Arc<Semaphore>,
    limits: Limits,
    app: Router,
) {
    let slot = Arc::new(slot);
    let _ = stream.set_nodelay(true);
    keep_alive(&stream);
    // What the server sends, counted on the socket: also what TLS still had to send of an
    // answer when the answer itself was done.
    let written = Arc::new(AtomicU64::new(0));
    let stream = Counted { io: stream, written: written.clone() };
    let requests = Arc::new(Requests {
        slot: Arc::downgrade(&slot),
        serving: AtomicUsize::new(0),
        started: AtomicU64::new(0),
        written,
        finishing,
    });
    let Some(acceptor) = acceptor else {
        return http(stream, addr, None, slot, requests, limits, app).await;
    };
    let handshake = tokio::time::timeout(limits.handshake, acceptor.accept(stream));
    let tls = tokio::select! {
        biased;
        () = slot.taken_over() => return debug!(%addr, "closed a connection in its TLS handshake for a newcomer"),
        tls = handshake => match tls {
            Ok(Ok(tls)) => tls,
            Ok(Err(e)) => return debug!(%addr, "TLS handshake failed: {e}"),
            Err(_) => return debug!(%addr, "TLS handshake timed out"),
        },
    };
    let (_, session) = tls.get_ref();
    let presented = session.peer_certificates().and_then(|chain| chain.first());
    let cert = presented.and_then(|der| match PeerCert::parse(der) {
        Ok(cert) => Some(Arc::new(cert)),
        Err(e) => {
            debug!(%addr, "ignoring an unreadable client certificate: {e:#}");
            None
        }
    });
    // Only a certificate of the listener's own authority gets through the handshake. A
    // connection whose place was taken meanwhile is closed before it reads a request.
    if cert.is_some() && !slot.logged_in() {
        return debug!(%addr, "closed a connection after its TLS handshake for a newcomer");
    }
    http(tls, addr, cert, slot, requests, limits, app).await
}

async fn http<S>(io: S, addr: SocketAddr, cert: Option<Arc<PeerCert>>, slot: Arc<Slot>, requests: Arc<Requests>, limits: Limits, app: Router)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let peer = Peer { addr, cert, slot: Arc::downgrade(&slot) };
    let counted = requests.clone();
    let service =
        hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
            req.extensions_mut().insert(peer.clone());
            let serving = Serving::new(&counted);
            let response = app.clone().call(req.map(Body::new));
            async move {
                let response = response.await?;
                Ok::<_, Infallible>(response.map(|body| Body::new(Answer { body, _serving: serving })))
            }
        });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder.timer(TokioTimer::new()).header_read_timeout(limits.header_read);
    let mut served = std::pin::pin!(builder.serve_connection(TokioIo::new(io), service));
    let served = tokio::select! {
        // A connection whose place was taken before it got here serves no request.
        biased;
        () = slot.taken_over() => {
            debug!(%addr, "closing a connection for a newcomer");
            // One that has not started a request starts none: hyper would still serve a first
            // one after a graceful shutdown.
            if requests.started.load(Ordering::SeqCst) == 0 {
                return;
            }
            let Ok(_finishing) = requests.finishing.clone().try_acquire_owned() else {
                return debug!(%addr, "closed a connection for a newcomer at once: too many others finish");
            };
            // An idle connection closes at once, one serving a request answers it first, and
            // one in the middle of a request's headers is cut off.
            served.as_mut().graceful_shutdown();
            // Cut off once it has served no request and sent nothing for a whole grace: in the
            // middle of a request's headers, or with an answer its client does not read.
            let mut idle_from = requests.idle();
            loop {
                match tokio::time::timeout(TAKEN_OVER_GRACE, served.as_mut()).await {
                    Ok(served) => break served,
                    Err(_) => {
                        let now = requests.idle();
                        if now.is_some() && now == idle_from {
                            return;
                        }
                        idle_from = now;
                    }
                }
            }
        }
        served = served.as_mut() => served,
    };
    if let Err(e) = served {
        debug!(%addr, "connection ended: {e}");
    }
}

/// The requests of one connection.
struct Requests {
    slot: Weak<Slot>,
    serving: AtomicUsize,
    started: AtomicU64,
    /// Bytes the connection has sent.
    written: Arc<AtomicU64>,
    /// The listener's permits to finish after a take-over ([`FINISHING_SHARE`]).
    finishing: Arc<Semaphore>,
}

impl Requests {
    /// When the connection serves no request: how many it has started and how much it has
    /// sent, which tell whether it did anything between two looks.
    fn idle(&self) -> Option<(u64, u64)> {
        let done = (self.started.load(Ordering::SeqCst), self.written.load(Ordering::SeqCst));
        (self.serving.load(Ordering::SeqCst) == 0).then_some(done)
    }
}

/// A connection, counting the bytes the server sends on it.
struct Counted<S> {
    io: S,
    written: Arc<AtomicU64>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let written = Pin::new(&mut self.io).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = written {
            self.written.fetch_add(n as u64, Ordering::SeqCst);
        }
        written
    }

    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[std::io::IoSlice<'_>]) -> Poll<std::io::Result<usize>> {
        let written = Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = written {
            self.written.fetch_add(n as u64, Ordering::SeqCst);
        }
        written
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Counts a request, and keeps its connection busy, from when it arrives until its answer has
/// been sent or dropped.
struct Serving(Arc<Requests>);

impl Serving {
    fn new(requests: &Arc<Requests>) -> Self {
        requests.started.fetch_add(1, Ordering::SeqCst);
        if requests.serving.fetch_add(1, Ordering::SeqCst) == 0
            && let Some(slot) = requests.slot.upgrade()
        {
            slot.busy(true);
        }
        Self(requests.clone())
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        if self.0.serving.fetch_sub(1, Ordering::SeqCst) == 1
            && let Some(slot) = self.0.slot.upgrade()
        {
            slot.busy(false);
        }
    }
}

/// A response body, counted as [`Serving`] until it has been sent or dropped.
struct Answer {
    body: Body,
    _serving: Serving,
}

impl HttpBody for Answer {
    type Data = <Body as HttpBody>::Data;
    type Error = <Body as HttpBody>::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

/// Puts the listener's deadline on the request body. The body is read by the route, after
/// the route's access check, so a caller without credentials never gets a body buffered. When
/// the deadline passes first, the read fails and the answer is `408`.
async fn body_deadline(limits: Limits, req: Request, next: Next) -> Response {
    let (parts, body) = req.into_parts();
    let timed_out = Arc::new(AtomicBool::new(false));
    let deadline = Box::pin(tokio::time::sleep(limits.body_read));
    let chunks = stream::unfold(
        (body.into_data_stream(), deadline, timed_out.clone()),
        |(mut body, mut deadline, timed_out)| async move {
            let chunk = tokio::select! {
                // What has arrived is never refused, however late the route reads it.
                biased;
                chunk = body.next() => chunk?.map_err(std::io::Error::other),
                _ = &mut deadline => {
                    timed_out.store(true, Ordering::Relaxed);
                    Err(std::io::ErrorKind::TimedOut.into())
                }
            };
            Some((chunk, (body, deadline, timed_out)))
        },
    );
    let response = next
        .run(Request::from_parts(parts, Body::from_stream(chunks)))
        .await;
    if !timed_out.load(Ordering::Relaxed) {
        return response;
    }
    let error = format!(
        "the request body did not arrive within {} seconds",
        limits.body_read.as_secs()
    );
    // The rest of the body is not read, so the connection cannot be used again.
    (
        StatusCode::REQUEST_TIMEOUT,
        [(header::CONNECTION, "close")],
        Json(serde_json::json!({ "error": error })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_accepted_connection_probes_its_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        keep_alive(&accepted);
        let socket = socket2::SockRef::from(&accepted);
        assert!(socket.keepalive().unwrap());
        assert_eq!(socket.tcp_keepalive_time().unwrap(), KEEPALIVE_IDLE);
        assert_eq!(socket.tcp_keepalive_interval().unwrap(), KEEPALIVE_INTERVAL);
        assert_eq!(socket.tcp_keepalive_retries().unwrap(), KEEPALIVE_PROBES);
    }
}
