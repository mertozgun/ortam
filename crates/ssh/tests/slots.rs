//! Connection slots against real SSH clients: clients from a few addresses that never log in
//! cannot keep a newcomer out, and a logged-in session is never closed for one.

use anyhow::Result;
use async_trait::async_trait;
use ortam_ssh::{
    ActiveConnections, AuthDecision, MAX_CONCURRENT_SSH_CONNS, MAX_SSH_CONNS_PER_SOURCE, SshAuthorizer, SshServerState,
    build_russh_config, generate_ed25519_key, serve_listener_seen_as,
};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UnixStream};
use uuid::Uuid;

/// Every key is listed and logs in; a login to `STOPPED` waits 3 s first, as for a Sandbox
/// that starts, one to `REFUSED` is refused when signed, and the guest of `TALKATIVE` writes
/// 64 MiB to every channel.
struct AnyKey;

const STOPPED: Uuid = Uuid::from_u128(7);
const REFUSED: Uuid = Uuid::from_u128(8);
const TALKATIVE: Uuid = Uuid::from_u128(9);

#[async_trait]
impl SshAuthorizer for AnyKey {
    async fn authorize(&self, sandbox_id: Uuid, _: &str, _: &str) -> Result<AuthDecision> {
        if sandbox_id == STOPPED {
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
        if sandbox_id == REFUSED {
            return Ok(AuthDecision::Refused { reason: None });
        }
        let (host_end, guest_end) = UnixStream::pair()?;
        if sandbox_id == TALKATIVE {
            tokio::spawn(writing_guest(guest_end));
        } else {
            tokio::spawn(async move {
                let _guest = guest_end;
                std::future::pending::<()>().await;
            });
        }
        Ok(AuthDecision::Allowed { guest: host_end, banner: None })
    }

    async fn verify_session(&self, _: Uuid, _: &str) -> Result<bool> {
        Ok(true)
    }
}

/// A guest that answers every channel it is asked to open and writes 64 MiB to it, as fast as
/// the host's credit lets it.
async fn writing_guest(guest: UnixStream) {
    use ortam_proto::vsock::{Frame, FrameKind, GuestResp, read_frame, write_frame};
    let (mut from_host, to_host) = guest.into_split();
    let to_host = Arc::new(tokio::sync::Mutex::new(to_host));
    let mut credits: HashMap<u32, Arc<tokio::sync::Semaphore>> = HashMap::new();
    while let Ok(Some(frame)) = read_frame(&mut from_host).await {
        let stream_id = frame.stream_id;
        match frame.kind {
            FrameKind::Control if !credits.contains_key(&stream_id) => {
                let ok = Frame::control(stream_id, &GuestResp::Ok { detail: None }).unwrap();
                if write_frame(&mut *to_host.lock().await, &ok).await.is_err() {
                    return;
                }
                let credit = Arc::new(tokio::sync::Semaphore::new(256 * 1024));
                credits.insert(stream_id, credit.clone());
                let to_host = to_host.clone();
                tokio::spawn(async move {
                    for _ in 0..(64 << 20) / (32 << 10) {
                        credit.acquire_many(32 << 10).await.unwrap().forget();
                        let data = Frame::data(FrameKind::DataOut, stream_id, vec![b'o'; 32 << 10]);
                        if write_frame(&mut *to_host.lock().await, &data).await.is_err() {
                            return;
                        }
                    }
                });
            }
            FrameKind::OutputWindowAdjust => {
                if let (Some(credit), Ok(granted)) = (credits.get(&stream_id), frame.decode_window_adjust()) {
                    credit.add_permits(granted as usize);
                }
            }
            _ => {}
        }
    }
}

/// A client's socket that stops being read once `stalled` is set: the server's output then
/// waits unacknowledged in the kernel.
struct Stalling {
    io: TcpStream,
    stalled: Arc<std::sync::atomic::AtomicBool>,
}

impl tokio::io::AsyncRead for Stalling {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        if self.stalled.load(std::sync::atomic::Ordering::SeqCst) {
            return std::task::Poll::Pending;
        }
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Stalling {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

struct Client;

impl russh::client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &russh::keys::PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

type Sources = Arc<Mutex<HashMap<u16, IpAddr>>>;

/// A TCP connection seen from 203.0.113.`source`.
async fn connect_from(addr: SocketAddr, sources: &Sources, source: u8) -> TcpStream {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    sources.lock().unwrap().insert(socket.local_addr().unwrap().port(), IpAddr::from([203, 0, 113, source]));
    socket.connect(addr).await.unwrap()
}

/// A connection that sends its version line and nothing more, never logging in.
async fn waiting_from(addr: SocketAddr, sources: &Sources, source: u8) -> TcpStream {
    let mut stream = connect_from(addr, sources, source).await;
    stream.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await.unwrap();
    stream
}

async fn login_from(addr: SocketAddr, sources: &Sources, source: u8) -> russh::client::Handle<Client> {
    login_to(addr, sources, source, Uuid::new_v4()).await
}

async fn login_to(addr: SocketAddr, sources: &Sources, source: u8, sandbox: Uuid) -> russh::client::Handle<Client> {
    let stream = connect_from(addr, sources, source).await;
    let mut session = russh::client::connect_stream(Arc::new(russh::client::Config::default()), stream, Client).await.unwrap();
    let key = russh::keys::PrivateKeyWithHashAlg::new(Arc::new(generate_ed25519_key().unwrap()), None);
    assert!(session.authenticate_publickey(sandbox.to_string(), key).await.unwrap().success());
    session
}

/// The test server, on loopback, seeing each connection from the source its port was given.
/// Each test holds hundreds of connections at both ends, so the open-file limit is raised to
/// what the system allows.
async fn serve() -> (SocketAddr, Sources) {
    let (addr, sources, _) = serve_with_active().await;
    (addr, sources)
}

async fn serve_with_active() -> (SocketAddr, Sources, Arc<ActiveConnections>) {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: getrlimit and setrlimit with a valid rlimit.
    unsafe {
        assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
        limit.rlim_cur = limit.rlim_max.min(65536);
        assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
    }
    let active = Arc::new(ActiveConnections::default());
    let state = Arc::new(SshServerState {
        authorizer: Arc::new(AnyKey),
        active: active.clone(),
        verify_interval: Duration::from_secs(3600),
        partition_grace: Duration::from_secs(3600),
        login_grace: Duration::from_secs(30),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sources: Sources = Arc::default();
    let seen = sources.clone();
    let config = build_russh_config(generate_ed25519_key().unwrap(), None);
    tokio::spawn(serve_listener_seen_as(listener, config, state, move |peer| seen.lock().unwrap()[&peer.port()]));
    (addr, sources, active)
}

/// Whether the server closes `stream` within `within`, reading whatever it sends until then.
async fn closed_within(stream: &mut TcpStream, within: Duration) -> bool {
    tokio::time::timeout(within, async {
        let mut buf = [0u8; 4096];
        while let Ok(n) = stream.read(&mut buf).await {
            if n == 0 {
                return;
            }
        }
    })
    .await
    .is_ok()
}

#[tokio::test(flavor = "multi_thread")]
async fn clients_that_never_log_in_make_way_and_logged_in_sessions_stay() {
    let (addr, sources) = serve().await;

    // One address logs in all it may; three more fill the rest with clients that never log in.
    assert_eq!(MAX_CONCURRENT_SSH_CONNS, 4 * MAX_SSH_CONNS_PER_SOURCE);
    let mut sessions = Vec::new();
    for _ in 0..MAX_SSH_CONNS_PER_SOURCE {
        sessions.push(login_from(addr, &sources, 1).await);
    }
    let mut waiting = Vec::new();
    for (source, count) in [(2, MAX_SSH_CONNS_PER_SOURCE), (3, MAX_SSH_CONNS_PER_SOURCE), (4, MAX_SSH_CONNS_PER_SOURCE - 1), (5, 1)] {
        for _ in 0..count {
            waiting.push(waiting_from(addr, &sources, source).await);
        }
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    // One more from the address with 63 takes no place: the most any has is not two more.
    let mut more = connect_from(addr, &sources, 4).await;
    let _ = more.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await;
    assert!(closed_within(&mut more, Duration::from_secs(5)).await);

    // Newcomers from other addresses log in, each in place of one that never would.
    let mut newcomers = Vec::new();
    for source in 10..16 {
        newcomers.push(login_from(addr, &sources, source).await);
    }
    let mut closed = 0;
    for stream in &mut waiting {
        if closed_within(stream, Duration::from_millis(20)).await {
            closed += 1;
        }
    }
    assert_eq!(closed, newcomers.len());
    assert!(sessions.iter().chain(&newcomers).all(|session| !session.is_closed()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_login_waiting_for_its_sandbox_to_start_keeps_its_place() {
    let (addr, sources) = serve().await;
    // Logged-in sessions of four addresses fill all but two slots; two logins from another
    // address take those and wait for their Sandbox to start.
    let mut sessions = Vec::new();
    for (source, count) in [(2, MAX_SSH_CONNS_PER_SOURCE), (3, MAX_SSH_CONNS_PER_SOURCE), (4, MAX_SSH_CONNS_PER_SOURCE), (5, MAX_SSH_CONNS_PER_SOURCE - 2)] {
        for _ in 0..count {
            sessions.push(login_from(addr, &sources, source).await);
        }
    }
    let starting: Vec<_> = (0..2)
        .map(|_| {
            let sources = sources.clone();
            tokio::spawn(async move {
                let session = login_to(addr, &sources, 1, STOPPED).await;
                // Kept open until the check below.
                tokio::time::sleep(Duration::from_millis(500)).await;
                !session.is_closed()
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(1000)).await;
    // A newcomer takes neither's place: their keys are on the access list.
    let mut newcomer = connect_from(addr, &sources, 6).await;
    let _ = newcomer.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await;
    assert!(closed_within(&mut newcomer, Duration::from_secs(2)).await);
    for login in starting {
        assert!(login.await.unwrap());
    }
    assert!(sessions.iter().all(|session| !session.is_closed()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_login_that_is_refused_waits_again() {
    let (addr, sources) = serve().await;
    // Logged-in sessions of four addresses fill all but two slots; two connections of another
    // address take those and have a signed login refused.
    let mut sessions = Vec::new();
    for (source, count) in [(2, MAX_SSH_CONNS_PER_SOURCE), (3, MAX_SSH_CONNS_PER_SOURCE), (4, MAX_SSH_CONNS_PER_SOURCE), (5, MAX_SSH_CONNS_PER_SOURCE - 2)] {
        for _ in 0..count {
            sessions.push(login_from(addr, &sources, source).await);
        }
    }
    let mut refused = Vec::new();
    for _ in 0..2 {
        let stream = connect_from(addr, &sources, 1).await;
        let mut session = russh::client::connect_stream(Arc::new(russh::client::Config::default()), stream, Client).await.unwrap();
        let key = russh::keys::PrivateKeyWithHashAlg::new(Arc::new(generate_ed25519_key().unwrap()), None);
        assert!(!session.authenticate_publickey(REFUSED.to_string(), key).await.unwrap().success());
        refused.push(session);
    }
    // They wait again: a newcomer logs in in place of one of them.
    let _newcomer = login_from(addr, &sources, 6).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(refused.iter().filter(|session| session.is_closed()).count(), 1);
    assert!(sessions.iter().all(|session| !session.is_closed()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_whose_session_ended_gives_way_while_its_socket_drains() {
    let (addr, sources, active) = serve_with_active().await;
    // Logged-in sessions of four addresses fill all but two slots.
    let mut sessions = Vec::new();
    for (source, count) in [(2, MAX_SSH_CONNS_PER_SOURCE), (3, MAX_SSH_CONNS_PER_SOURCE), (4, MAX_SSH_CONNS_PER_SOURCE), (5, MAX_SSH_CONNS_PER_SOURCE - 2)] {
        for _ in 0..count {
            sessions.push(login_from(addr, &sources, source).await);
        }
    }
    // Two sessions of another address take those and get output their client stops reading,
    // so it waits unacknowledged in the kernel; then their sessions end, and their sockets
    // drain.
    let mut draining = Vec::new();
    let mut probes = Vec::new();
    for _ in 0..2 {
        let stalled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let socket = connect_from(addr, &sources, 1).await.into_std().unwrap();
        probes.push(socket.try_clone().unwrap());
        let stream = Stalling { io: TcpStream::from_std(socket).unwrap(), stalled: stalled.clone() };
        let mut session = russh::client::connect_stream(Arc::new(russh::client::Config::default()), stream, Client).await.unwrap();
        let key = russh::keys::PrivateKeyWithHashAlg::new(Arc::new(generate_ed25519_key().unwrap()), None);
        assert!(session.authenticate_publickey(TALKATIVE.to_string(), key).await.unwrap().success());
        let channel = session.channel_open_session().await.unwrap();
        channel.exec(true, "talk").await.unwrap();
        stalled.store(true, std::sync::atomic::Ordering::SeqCst);
        draining.push((session, channel));
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let revoked = std::time::Instant::now();
    active.revoke(TALKATIVE, None).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    // Both still hold their slots: one more from their address takes no place.
    let mut more = connect_from(addr, &sources, 1).await;
    let _ = more.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await;
    assert!(closed_within(&mut more, Duration::from_secs(2)).await);
    // A newcomer logs in in place of one of them well before its drain would end (10 s), and
    // that one's socket is reset at once; the other still drains.
    let asked = std::time::Instant::now();
    assert!(asked - revoked < Duration::from_secs(7), "{:?}", asked - revoked);
    let _newcomer = login_from(addr, &sources, 6).await;
    assert!(asked.elapsed() < Duration::from_secs(3), "{:?}", asked.elapsed());
    tokio::time::sleep(Duration::from_millis(200)).await;
    let reset = probes.iter().filter(|probe| matches!(probe.take_error(), Ok(Some(e)) if e.kind() == std::io::ErrorKind::ConnectionReset)).count();
    assert_eq!(reset, 1);
    assert!(sessions.iter().all(|session| !session.is_closed()));
}
