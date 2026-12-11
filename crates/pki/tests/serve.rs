//! The limits of a served listener, against real sockets.

use axum::{Extension, Router, routing::get, routing::post};
use ortam_pki::{Ca, Limits, Peer, PublicKeyData as _, generate_key, public_server_config};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

const LONG: Duration = Duration::from_secs(30);
const DEADLINE: Duration = Duration::from_millis(600);

fn limits() -> Limits {
    Limits {
        connections: 64,
        connections_per_source: 64,
        handshake: LONG,
        header_read: LONG,
        body_read: LONG,
        body_bytes: 1024,
    }
}

/// Serves `/who` (the peer's address) and `/echo` (the body's length).
async fn serve(tls: Option<Arc<rustls::ServerConfig>>, limits: Limits) -> SocketAddr {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let app = Router::new()
        .route(
            "/who",
            get(|Extension(peer): Extension<Peer>| async move { format!("you are {}", peer.addr) }),
        )
        .route(
            "/echo",
            post(|body: axum::body::Bytes| async move { format!("got {} bytes", body.len()) }),
        );
    tokio::spawn(ortam_pki::serve(tcp, tls, limits, app));
    addr
}

/// Reads until the server closes the connection or `within` passes: what arrived, and whether
/// the server closed.
async fn read_to_close(stream: &mut TcpStream, within: Duration) -> (String, bool) {
    let mut seen = Vec::new();
    let closed = tokio::time::timeout(within, async {
        let mut buf = [0u8; 4096];
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => seen.extend_from_slice(&buf[..n]),
            }
        }
    })
    .await
    .is_ok();
    (String::from_utf8_lossy(&seen).into_owned(), closed)
}

/// One `GET /who` on an open connection, which stays open.
async fn who(stream: &mut TcpStream) -> String {
    stream
        .write_all(b"GET /who HTTP/1.1\r\nhost: x\r\n\r\n")
        .await
        .unwrap();
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
    tokio::time::timeout(Duration::from_secs(5), async {
        while !String::from_utf8_lossy(&seen).contains("you are ") {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0, "closed before the answer");
            seen.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .expect("an answer");
    String::from_utf8_lossy(&seen).into_owned()
}

#[tokio::test]
async fn connections_beyond_the_cap_are_closed_at_once_and_open_ones_keep_working() {
    let addr = serve(
        None,
        Limits {
            connections: 3,
            ..limits()
        },
    )
    .await;
    let mut first = TcpStream::connect(addr).await.unwrap();
    let answer = who(&mut first).await;
    assert!(
        answer.contains(&format!("you are {}", first.local_addr().unwrap())),
        "{answer}"
    );
    let idle_one = TcpStream::connect(addr).await.unwrap();
    let _idle_two = TcpStream::connect(addr).await.unwrap();

    // The listener is full: one more is closed without an answer, as often as it is tried.
    for _ in 0..3 {
        let mut extra = TcpStream::connect(addr).await.unwrap();
        let _ = extra
            .write_all(b"GET /who HTTP/1.1\r\nhost: x\r\n\r\n")
            .await;
        assert_eq!(
            read_to_close(&mut extra, Duration::from_secs(5)).await,
            (String::new(), true)
        );
    }
    // The client that was connected is still served.
    assert!(who(&mut first).await.contains("you are "));

    // A closed connection gives its slot back.
    drop(idle_one);
    let mut next = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(who(&mut next).await.contains("you are "));
}

#[tokio::test]
async fn slow_headers_and_idle_connections_are_closed_at_the_deadline() {
    let addr = serve(
        None,
        Limits {
            header_read: DEADLINE,
            ..limits()
        },
    )
    .await;

    // Headers that never finish.
    let started = Instant::now();
    let mut slow = TcpStream::connect(addr).await.unwrap();
    slow.write_all(b"GET /who HTTP/1.1\r\nhost: x\r\n")
        .await
        .unwrap();
    let (_, closed) = read_to_close(&mut slow, Duration::from_secs(5)).await;
    assert!(
        closed,
        "a client that never finishes its headers must be disconnected"
    );
    assert!(
        started.elapsed() >= DEADLINE,
        "disconnected early, after {:?}",
        started.elapsed()
    );

    // Nothing sent at all.
    let mut silent = TcpStream::connect(addr).await.unwrap();
    assert!(read_to_close(&mut silent, Duration::from_secs(5)).await.1);

    // A served request, then silence.
    let mut idle = TcpStream::connect(addr).await.unwrap();
    who(&mut idle).await;
    let started = Instant::now();
    assert!(read_to_close(&mut idle, Duration::from_secs(5)).await.1);
    assert!(started.elapsed() >= DEADLINE / 2);
}

#[tokio::test]
async fn a_body_must_arrive_in_time_and_fit_the_limit() {
    let addr = serve(
        None,
        Limits {
            body_read: DEADLINE,
            ..limits()
        },
    )
    .await;
    let request = |stream: TcpStream, text: &'static str| async move {
        let mut stream = stream;
        stream.write_all(text.as_bytes()).await.unwrap();
        read_to_close(&mut stream, Duration::from_secs(5)).await
    };
    let connect = || async { TcpStream::connect(addr).await.unwrap() };

    let (answer, _) = request(
        connect().await,
        "POST /echo HTTP/1.1\r\nhost: x\r\nconnection: close\r\ncontent-length: 5\r\n\r\nhello",
    )
    .await;
    assert!(
        answer.starts_with("HTTP/1.1 200") && answer.ends_with("got 5 bytes"),
        "{answer}"
    );

    // Ten bytes promised, three sent.
    let started = Instant::now();
    let (answer, closed) = request(
        connect().await,
        "POST /echo HTTP/1.1\r\nhost: x\r\ncontent-length: 10\r\n\r\nhel",
    )
    .await;
    assert!(answer.starts_with("HTTP/1.1 408"), "{answer}");
    assert!(closed, "the connection is closed after the refusal");
    assert!(started.elapsed() >= DEADLINE);

    // Larger than the limit: by its declared length, and without one.
    let mut large = connect().await;
    let head =
        "POST /echo HTTP/1.1\r\nhost: x\r\nconnection: close\r\ncontent-length: 1025\r\n\r\n";
    large
        .write_all(format!("{head}{}", "x".repeat(1025)).as_bytes())
        .await
        .unwrap();
    let (answer, _) = read_to_close(&mut large, Duration::from_secs(5)).await;
    assert!(answer.starts_with("HTTP/1.1 413"), "{answer}");
    let mut chunked = connect().await;
    chunked.write_all(b"POST /echo HTTP/1.1\r\nhost: x\r\nconnection: close\r\ntransfer-encoding: chunked\r\n\r\n").await.unwrap();
    for _ in 0..3 {
        chunked
            .write_all(format!("190\r\n{}\r\n", "x".repeat(400)).as_bytes())
            .await
            .unwrap();
    }
    chunked.write_all(b"0\r\n\r\n").await.unwrap();
    let (answer, _) = read_to_close(&mut chunked, Duration::from_secs(5)).await;
    assert!(answer.starts_with("HTTP/1.1 413"), "{answer}");

    // A route answers before a body it does not read: nothing is buffered for it.
    let started = Instant::now();
    let (answer, _) = request(
        connect().await,
        "POST /who HTTP/1.1\r\nhost: x\r\ncontent-length: 1000\r\n\r\nhel",
    )
    .await;
    assert!(answer.starts_with("HTTP/1.1 405"), "{answer}");
    assert!(
        started.elapsed() < DEADLINE,
        "the unread body was waited for"
    );

    // Exactly the limit is served.
    let mut exact = connect().await;
    let head =
        "POST /echo HTTP/1.1\r\nhost: x\r\nconnection: close\r\ncontent-length: 1024\r\n\r\n";
    exact
        .write_all(format!("{head}{}", "x".repeat(1024)).as_bytes())
        .await
        .unwrap();
    let (answer, _) = read_to_close(&mut exact, Duration::from_secs(5)).await;
    assert!(answer.ends_with("got 1024 bytes"), "{answer}");
}

/// A certificate as an operator would supply it: its own CA, a DNS name, PEM files.
fn operator_tls(name: &str) -> (Ca, String, String) {
    let (ca, _) = Ca::create().unwrap();
    let key = generate_key().unwrap();
    let cert = ca
        .issue(
            name,
            &key.subject_public_key_info(),
            Duration::from_secs(3600),
        )
        .unwrap();
    (ca, cert.pem, key.serialize_pem())
}

#[tokio::test]
async fn the_public_listener_serves_https_and_refuses_plain_http() {
    let (ca, cert_pem, key_pem) = operator_tls("api.example.test");
    let tls = public_server_config(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
    let addr = serve(
        Some(tls),
        Limits {
            handshake: DEADLINE,
            ..limits()
        },
    )
    .await;

    let https = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_der(ca.cert_der()).unwrap())
        .resolve("api.example.test", addr)
        .build()
        .unwrap();
    let url = format!("https://api.example.test:{}/who", addr.port());
    let answer = https.get(&url).send().await.unwrap().text().await.unwrap();
    assert!(answer.starts_with("you are 127.0.0.1:"), "{answer}");

    // Plain HTTP on the same port gets no answer.
    let plain = reqwest::Client::new()
        .get(format!("http://{addr}/who"))
        .send()
        .await;
    assert!(plain.is_err(), "{plain:?}");
    let mut raw = TcpStream::connect(addr).await.unwrap();
    raw.write_all(b"GET /who HTTP/1.1\r\nhost: x\r\n\r\n")
        .await
        .unwrap();
    let (answer, closed) = read_to_close(&mut raw, Duration::from_secs(5)).await;
    assert!(closed && !answer.contains("you are"), "{answer}");

    // A client that never starts the handshake is dropped at the handshake deadline.
    let started = Instant::now();
    let mut silent = TcpStream::connect(addr).await.unwrap();
    assert!(read_to_close(&mut silent, Duration::from_secs(5)).await.1);
    assert!(started.elapsed() >= DEADLINE);

    // A client that does not trust the certificate's issuer refuses the server.
    let stranger = reqwest::Client::builder()
        .resolve("api.example.test", addr)
        .build()
        .unwrap();
    assert!(stranger.get(&url).send().await.is_err());
}

#[test]
fn a_tls_configuration_needs_a_certificate_and_its_own_key() {
    let (_, cert_pem, key_pem) = operator_tls("api.example.test");
    let (_, _, other_key_pem) = operator_tls("api.example.test");
    assert!(public_server_config(cert_pem.as_bytes(), key_pem.as_bytes()).is_ok());
    let refused = |cert: &str, key: &str| {
        format!(
            "{:#}",
            public_server_config(cert.as_bytes(), key.as_bytes()).unwrap_err()
        )
    };
    assert!(refused(&cert_pem, &other_key_pem).contains("does not belong"));
    assert!(refused("", &key_pem).contains("holds no certificate"));
    assert!(refused(&cert_pem, "").contains("private key"));
    assert!(refused(&cert_pem, &cert_pem).contains("private key"));
}

/// A listener of 8 connections, 4 from one source, that sees each connection from the source
/// its client port was given in `sources`. `/login` and `/logout` mark their connection,
/// `/pause` answers after 1.5 s,
/// `/slow` answers 16 MiB after 1.5 s, longer than the grace of a connection taken over.
async fn serve_from_sources() -> (SocketAddr, Arc<std::sync::Mutex<std::collections::HashMap<u16, std::net::IpAddr>>>) {
    let sources: Arc<std::sync::Mutex<std::collections::HashMap<u16, std::net::IpAddr>>> = Arc::default();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let app = Router::new()
        .route(
            "/who",
            get(|Extension(peer): Extension<Peer>| async move { format!("you are {}", peer.addr) }),
        )
        .route(
            "/login",
            get(|Extension(peer): Extension<Peer>| async move {
                peer.logged_in();
                format!("you are {}", peer.addr)
            }),
        )
        .route(
            "/logout",
            get(|Extension(peer): Extension<Peer>| async move {
                peer.logged_out();
                format!("you are {}", peer.addr)
            }),
        )
        .route(
            "/pause",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(1500)).await;
                "you are paused"
            }),
        )
        .route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(1500)).await;
                vec![b'x'; SLOW_BYTES]
            }),
        );
    let seen = sources.clone();
    let limits = Limits { connections: 8, connections_per_source: 4, ..limits() };
    tokio::spawn(ortam_pki::serve_seen_as(tcp, None, limits, app, move |peer| seen.lock().unwrap()[&peer.port()]));
    (addr, sources)
}

/// A connection seen from 203.0.113.`source`.
async fn connect_from(
    addr: SocketAddr,
    sources: &std::sync::Mutex<std::collections::HashMap<u16, std::net::IpAddr>>,
    source: u8,
) -> TcpStream {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let port = socket.local_addr().unwrap().port();
    sources.lock().unwrap().insert(port, std::net::IpAddr::from([203, 0, 113, source]));
    socket.connect(addr).await.unwrap()
}

/// Whether the server has closed `stream`, judged within `within`.
async fn closed_within(stream: &mut TcpStream, within: Duration) -> bool {
    read_to_close(stream, within).await.1
}

#[tokio::test]
async fn waiting_connections_make_way_for_a_newcomer_from_another_address() {
    let (addr, sources) = serve_from_sources().await;
    // Two addresses fill the listener: one with connections that never send a request, one
    // with connections stuck in the middle of their headers.
    let mut silent = Vec::new();
    for _ in 0..4 {
        silent.push(connect_from(addr, &sources, 1).await);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut slow = Vec::new();
    for _ in 0..4 {
        let mut stream = connect_from(addr, &sources, 2).await;
        stream.write_all(b"GET /who HTTP/1.1\r\nhos").await.unwrap();
        slow.push(stream);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    // A newcomer is served, in place of the connection waiting the longest: the first silent one.
    let mut newcomer = connect_from(addr, &sources, 3).await;
    assert!(who(&mut newcomer).await.contains("you are "));
    assert!(closed_within(&mut silent[0], DEADLINE).await);
    // Then of the other address, now the one with the most waiting.
    let mut second = connect_from(addr, &sources, 4).await;
    assert!(who(&mut second).await.contains("you are "));
    assert!(closed_within(&mut slow[0], DEADLINE).await);
    for stream in silent[1..].iter_mut().chain(&mut slow[1..]) {
        assert!(!closed_within(stream, Duration::from_millis(50)).await);
    }
    // An address with as many waiting as the others takes nobody's place.
    let mut more = connect_from(addr, &sources, 1).await;
    let _ = more.write_all(b"GET /who HTTP/1.1\r\nhost: x\r\n\r\n").await;
    assert_eq!(read_to_close(&mut more, Duration::from_secs(5)).await, (String::new(), true));
}

const SLOW_BYTES: usize = 16 << 20;

/// The tests that move `SLOW_BYTES` answers run one at a time: in parallel they slow each
/// other's readers down to where a pause looks like a client that stopped reading.
static HEAVY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn connections_that_logged_in_are_never_closed_for_a_newcomer_until_they_log_out() {
    let (addr, sources) = serve_from_sources().await;
    let mut held = Vec::new();
    for source in [1, 1, 1, 1, 2, 2, 2, 2] {
        let mut stream = connect_from(addr, &sources, source).await;
        stream.write_all(b"GET /login HTTP/1.1\r\nhost: x\r\n\r\n").await.unwrap();
        let mut buf = [0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).contains("you are "));
        held.push(stream);
    }
    let mut newcomer = connect_from(addr, &sources, 3).await;
    let _ = newcomer.write_all(b"GET /who HTTP/1.1\r\nhost: x\r\n\r\n").await;
    assert_eq!(read_to_close(&mut newcomer, Duration::from_secs(5)).await, (String::new(), true));
    for stream in &mut held {
        assert!(who(stream).await.contains("you are "));
    }
    // Two of the first address's log out: a newcomer takes the place of the first of them.
    for stream in &mut held[..2] {
        stream.write_all(b"GET /logout HTTP/1.1\r\nhost: x\r\n\r\n").await.unwrap();
        let mut buf = [0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).contains("you are "));
    }
    let mut newcomer = connect_from(addr, &sources, 3).await;
    assert!(who(&mut newcomer).await.contains("you are "));
    assert!(read_to_close(&mut held[0], Duration::from_secs(5)).await.1);
    for stream in &mut held[1..] {
        assert!(who(stream).await.contains("you are "));
    }
}

#[tokio::test]
async fn a_connection_closed_for_a_newcomer_answers_its_request_first_to_a_slow_reader() {
    let _heavy = HEAVY.lock().await;
    let (addr, sources) = serve_from_sources().await;
    // The address with the most waiting connections has only busy ones: one is taken over.
    let mut busy = Vec::new();
    for _ in 0..4 {
        let mut stream = connect_from(addr, &sources, 1).await;
        stream.write_all(b"GET /slow HTTP/1.1\r\nhost: x\r\n\r\n").await.unwrap();
        busy.push(stream);
    }
    let mut logged_in = Vec::new();
    for _ in 0..4 {
        let mut stream = connect_from(addr, &sources, 2).await;
        stream.write_all(b"GET /login HTTP/1.1\r\nhost: x\r\n\r\n").await.unwrap();
        logged_in.push(stream);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut newcomer = connect_from(addr, &sources, 3).await;
    assert!(who(&mut newcomer).await.contains("you are "));
    // Each answer arrives whole, read at most 1 MiB every 250 ms (seconds in all, more than
    // the grace), and the connection taken over is closed after it.
    let mut closed = 0;
    for stream in &mut busy {
        let (mut seen, mut head) = (0, Vec::new());
        let mut expected = usize::MAX;
        let mut buf = vec![0u8; 1 << 20];
        let ended = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                tokio::time::sleep(Duration::from_millis(250)).await;
                let mut this_time = 0;
                while this_time < buf.len() && seen < expected {
                    let want = (expected - seen).min(buf.len() - this_time);
                    let n = match stream.read(&mut buf[this_time..this_time + want]).await {
                        Ok(0) | Err(_) => return true,
                        Ok(n) => n,
                    };
                    if expected == usize::MAX {
                        head.extend_from_slice(&buf[this_time..this_time + n]);
                        if let Some(end) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                            expected = end + 4 + SLOW_BYTES;
                        }
                    }
                    (seen, this_time) = (seen + n, this_time + n);
                }
                if seen == expected {
                    let mut rest = [0u8; 1];
                    return matches!(tokio::time::timeout(Duration::from_millis(500), stream.read(&mut rest)).await, Ok(Ok(0) | Err(_)));
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(seen, expected, "the whole answer");
        closed += usize::from(ended);
    }
    assert_eq!(closed, 1);
}

#[tokio::test]
async fn a_connection_in_its_tls_handshake_makes_way_for_a_newcomer() {
    let (ca, cert_pem, key_pem) = operator_tls("api.example.test");
    let tls = public_server_config(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let app = Router::new().route("/who", get(|Extension(peer): Extension<Peer>| async move { format!("you are {}", peer.addr) }));
    // The first two connections are seen from one address, every later one from another.
    let accepted = std::sync::atomic::AtomicUsize::new(0);
    let seen_as = move |_| {
        let n = accepted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::net::IpAddr::from([203, 0, 113, if n < 2 { 1 } else { 2 }])
    };
    let limits = Limits { connections: 2, connections_per_source: 2, ..limits() };
    tokio::spawn(ortam_pki::serve_seen_as(tcp, Some(tls), limits, app, seen_as));
    // Two clients that never start their handshake hold the listener.
    let mut silent = [TcpStream::connect(addr).await.unwrap(), TcpStream::connect(addr).await.unwrap()];
    tokio::time::sleep(Duration::from_millis(100)).await;
    let https = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_der(ca.cert_der()).unwrap())
        .resolve("api.example.test", addr)
        .build()
        .unwrap();
    let url = format!("https://api.example.test:{}/who", addr.port());
    let answer = https.get(&url).send().await.unwrap().text().await.unwrap();
    assert!(answer.starts_with("you are 203.0.113.2:"), "{answer}");
    assert!(read_to_close(&mut silent[0], DEADLINE).await.1);
    assert!(!read_to_close(&mut silent[1], Duration::from_millis(100)).await.1);
}

#[tokio::test]
async fn a_connection_taken_over_whose_client_stops_reading_is_cut_off_after_the_grace() {
    let _heavy = HEAVY.lock().await;
    let (addr, sources) = serve_from_sources().await;
    let mut busy = Vec::new();
    for _ in 0..4 {
        let mut stream = connect_from(addr, &sources, 1).await;
        stream.write_all(b"GET /slow HTTP/1.1\r\nhost: x\r\n\r\n").await.unwrap();
        busy.push(stream);
    }
    let mut logged_in = Vec::new();
    for _ in 0..4 {
        let mut stream = connect_from(addr, &sources, 2).await;
        stream.write_all(b"GET /login HTTP/1.1\r\nhost: x\r\n\r\n").await.unwrap();
        logged_in.push(stream);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut newcomer = connect_from(addr, &sources, 3).await;
    assert!(who(&mut newcomer).await.contains("you are "));
    // Each client reads the start of its answer, then nothing for 2.5 s: the one taken over is
    // cut off meanwhile and gets less than the whole answer; the others get all of it.
    let mut short = 0;
    for stream in &mut busy {
        let mut seen = 0;
        let mut buf = vec![0u8; 64 << 10];
        tokio::time::timeout(Duration::from_secs(10), async {
            while seen < 64 << 10 {
                let n = stream.read(&mut buf).await.unwrap();
                assert!(n > 0, "closed before the start of the answer");
                seen += n;
            }
        })
        .await
        .expect("the start of the answer");
        tokio::time::sleep(Duration::from_millis(2500)).await;
        tokio::time::timeout(Duration::from_secs(20), async {
            while seen <= SLOW_BYTES {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => seen += n,
                }
            }
        })
        .await
        .unwrap();
        short += usize::from(seen <= SLOW_BYTES);
    }
    assert_eq!(short, 1);
}

#[tokio::test]
async fn only_a_quarter_of_the_listener_finishes_after_its_place_was_taken() {
    let (addr, sources) = serve_from_sources().await;
    // One address's four connections each wait for an answer; another's four are logged in.
    let mut paused = Vec::new();
    for _ in 0..4 {
        let mut stream = connect_from(addr, &sources, 1).await;
        stream.write_all(b"GET /pause HTTP/1.1\r\nhost: x\r\n\r\n").await.unwrap();
        paused.push(stream);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut logged_in = Vec::new();
    for _ in 0..4 {
        let mut stream = connect_from(addr, &sources, 2).await;
        stream.write_all(b"GET /login HTTP/1.1\r\nhost: x\r\n\r\n").await.unwrap();
        logged_in.push(stream);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Three newcomers take the places of three of them: two of those (a quarter of 8) may
    // finish, the third is closed at once; the fourth, still counted, is answered too.
    let mut newcomers = Vec::new();
    for source in 3..6 {
        let mut stream = connect_from(addr, &sources, source).await;
        assert!(who(&mut stream).await.contains("you are "));
        newcomers.push(stream);
    }
    let mut answered = 0;
    for stream in &mut paused {
        let (answer, _) = read_to_close(stream, Duration::from_secs(3)).await;
        answered += usize::from(answer.contains("you are paused"));
    }
    assert_eq!(answered, 3);
}

/// A connection the server accepted probes its peer: its side of the connection runs the
/// keepalive timer while it waits for a request (Linux: `/proc/net/tcp`).
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_accepted_connection_runs_the_keepalive_timer() {
    let addr = serve(None, limits()).await;
    let client = TcpStream::connect(addr).await.unwrap();
    let ours = client.local_addr().unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (local, remote) = (format!(":{:04X}", addr.port()), format!(":{:04X}", ours.port()));
    let table = std::fs::read_to_string("/proc/net/tcp").unwrap();
    let line = table
        .lines()
        .find(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields.len() > 5 && fields[1].ends_with(&local) && fields[2].ends_with(&remote)
        })
        .expect("the server's side of the connection");
    let timer = line.split_whitespace().nth(5).unwrap();
    assert!(timer.starts_with("02:"), "no keepalive timer runs: {line}");
    drop(client);
}
