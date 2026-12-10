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
