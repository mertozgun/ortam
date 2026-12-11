//! The API's connections give way to newcomers when the listener is full, unless their
//! requests carry a valid key (`ortam_proto::slots`).

use super::*;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpSocket, TcpStream};

type Sources = Arc<Mutex<HashMap<u16, IpAddr>>>;

/// A connection seen from 203.0.113.`source`.
async fn connect_from(addr: SocketAddr, sources: &Sources, source: u8) -> TcpStream {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    sources.lock().unwrap().insert(socket.local_addr().unwrap().port(), IpAddr::from([203, 0, 113, source]));
    socket.connect(addr).await.unwrap()
}

/// One `GET` on a kept-alive connection: the status, with the whole answer read.
async fn get(stream: &mut TcpStream, path: &str, key: Option<&str>) -> u16 {
    let auth = key.map(|key| format!("authorization: Bearer {key}\r\n")).unwrap_or_default();
    stream.write_all(format!("GET {path} HTTP/1.1\r\nhost: x\r\n{auth}\r\n").as_bytes()).await.unwrap();
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let text = String::from_utf8_lossy(&seen).into_owned();
            if let Some(end) = text.find("\r\n\r\n") {
                let length = text[..end]
                    .lines()
                    .find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                    .unwrap_or(0);
                if seen.len() >= end + 4 + length {
                    return text[9..12].parse().unwrap();
                }
            }
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0, "closed before the answer");
            seen.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .expect("an answer")
}

/// Whether the server closes `stream` within `within`.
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

#[tokio::test]
async fn api_connections_keep_their_place_while_their_requests_carry_a_valid_key() {
    let c = TestCluster::start(0, 0).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sources: Sources = Arc::default();
    let seen = sources.clone();
    let limits = ortam_pki::Limits { connections: 4, connections_per_source: 4, ..PUBLIC_LIMITS };
    let router = build_router(c.control.clone());
    tokio::spawn(ortam_pki::serve_seen_as(listener, None, limits, router, move |peer| seen.lock().unwrap()[&peer.port()]));

    // Three connections of one address whose requests carry a valid key, and one of another
    // address that sends nothing: the listener is full.
    let mut keyed = Vec::new();
    for _ in 0..3 {
        let mut stream = connect_from(addr, &sources, 1).await;
        assert_eq!(get(&mut stream, "/v1/whoami", Some(&c.bootstrap_key)).await, 200);
        keyed.push(stream);
    }
    let mut silent = connect_from(addr, &sources, 2).await;
    // A newcomer takes no place: the keyed connections are logged in, and one waiting
    // connection is not two more than the newcomer's none.
    let mut refused = connect_from(addr, &sources, 3).await;
    assert!(closed_within(&mut refused, Duration::from_secs(5)).await);

    // Two keyed connections send requests without a key, to a route that needs one and to a
    // public one: they wait again, and a newcomer takes the place of the first.
    assert_eq!(get(&mut keyed[0], "/v1/whoami", None).await, 401);
    assert_eq!(get(&mut keyed[1], "/health", None).await, 200);
    let mut newcomer = connect_from(addr, &sources, 4).await;
    assert_eq!(get(&mut newcomer, "/health", None).await, 200);
    assert!(closed_within(&mut keyed[0], Duration::from_secs(3)).await);
    for stream in keyed[1..].iter_mut().chain([&mut silent]) {
        assert!(!closed_within(stream, Duration::from_millis(100)).await);
    }

    // A path no route has logs out too: the last keyed connection waits again, and the next
    // newcomer takes the place of the one that has waited longer.
    assert_eq!(get(&mut keyed[2], "/nope", None).await, 404);
    let mut another = connect_from(addr, &sources, 5).await;
    assert_eq!(get(&mut another, "/health", None).await, 200);
    assert!(closed_within(&mut keyed[1], Duration::from_secs(3)).await);
    assert!(!closed_within(&mut keyed[2], Duration::from_millis(100)).await);
}
