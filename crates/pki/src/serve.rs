//! The one way Control and nodes serve HTTP on a TCP listener (ADR 0014), with the limits a
//! listener needs before it may face a network: a cap on open connections and on those from
//! one source, a deadline for the TLS handshake, for each request's headers and for its body,
//! and a size limit on every body.

use crate::cert::PeerCert;
use axum::body::Body;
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
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tower_service::Service as _;
use tracing::{debug, warn};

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
#[derive(Clone, Debug)]
pub struct Peer {
    pub addr: SocketAddr,
    /// The verified client certificate, if the client presented one.
    pub cert: Option<Arc<PeerCert>>,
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
    serve_from(tcp, tls, limits, app, Some(source)).await
}

async fn serve_from(
    tcp: TcpListener,
    tls: Option<Arc<ServerConfig>>,
    limits: Limits,
    app: Router,
    seen_from: Option<IpAddr>,
) -> Infallible {
    let listener = tcp.local_addr().map(|a| a.to_string()).unwrap_or_default();
    let acceptor = tls.map(TlsAcceptor::from);
    let slots = Slots::new(limits.connections, limits.connections_per_source);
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
        if let Some(source) = seen_from {
            addr.set_ip(source);
        }
        match slots.take(addr.ip()) {
            Ok(slot) => {
                tokio::spawn(connection(
                    stream,
                    addr,
                    slot,
                    acceptor.clone(),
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

/// One connection, from the handshake to its end. The slot is held throughout.
async fn connection(
    stream: TcpStream,
    addr: SocketAddr,
    _slot: Slot,
    acceptor: Option<TlsAcceptor>,
    limits: Limits,
    app: Router,
) {
    let _ = stream.set_nodelay(true);
    let Some(acceptor) = acceptor else {
        return http(stream, Peer { addr, cert: None }, limits, app).await;
    };
    let tls = match tokio::time::timeout(limits.handshake, acceptor.accept(stream)).await {
        Ok(Ok(tls)) => tls,
        Ok(Err(e)) => return debug!(%addr, "TLS handshake failed: {e}"),
        Err(_) => return debug!(%addr, "TLS handshake timed out"),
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
    http(tls, Peer { addr, cert }, limits, app).await
}

async fn http<S>(io: S, peer: Peer, limits: Limits, app: Router)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let addr = peer.addr;
    let service =
        hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
            req.extensions_mut().insert(peer.clone());
            app.clone().call(req.map(Body::new))
        });
    let served = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_read)
        .serve_connection(TokioIo::new(io), service)
        .await;
    if let Err(e) = served {
        debug!(%addr, "connection ended: {e}");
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
