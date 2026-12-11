//! A client on loopback, which is not counted by source, holds at most a source's share of the
//! input pool on each connection: a connection whose channels all grew their windows leaves
//! room for another connection's channel to grow its own.

use anyhow::Result;
use async_trait::async_trait;
use ortam_proto::vsock::{Frame, FrameKind, GuestResp, read_frame, write_frame};
use ortam_ssh::{
    ActiveConnections, AuthDecision, CHANNEL_WINDOW_BYTES, SHARE_DIVISOR, INPUT_WINDOW_FLOOR,
    OUTPUT_POOL_BYTES, SshAuthorizer, SshServerState, build_russh_config, generate_ed25519_key, serve_listener,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, UnixStream};
use uuid::Uuid;

const POOL: usize = 16 * 1024 * 1024;
/// What a channel borrows once its window has grown all the way.
const GROWN: usize = (CHANNEL_WINDOW_BYTES - INPUT_WINDOW_FLOOR) as usize;

/// Every login gets a guest that consumes its channels' input as it comes.
struct ConsumingGuests;

#[async_trait]
impl SshAuthorizer for ConsumingGuests {
    async fn authorize(&self, _: Uuid, _: &str, _: &str) -> Result<AuthDecision> {
        let (host_end, guest_end) = UnixStream::pair()?;
        tokio::spawn(consuming_guest(guest_end));
        Ok(AuthDecision::Allowed { guest: host_end, banner: None })
    }

    async fn verify_session(&self, _: Uuid, _: &str) -> Result<bool> {
        Ok(true)
    }
}

async fn consuming_guest(guest: UnixStream) {
    let (mut from_host, mut to_host) = guest.into_split();
    while let Ok(Some(frame)) = read_frame(&mut from_host).await {
        let reply = match frame.kind {
            FrameKind::Control => Frame::control(frame.stream_id, &GuestResp::Ok { detail: None }).unwrap(),
            FrameKind::DataIn => Frame::window_adjust(frame.stream_id, frame.payload.len() as u32),
            _ => continue,
        };
        if write_frame(&mut to_host, &reply).await.is_err() {
            return;
        }
    }
}

struct Client;

impl russh::client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &russh::keys::PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

async fn login(addr: std::net::SocketAddr) -> russh::client::Handle<Client> {
    let mut session = russh::client::connect(Arc::new(russh::client::Config::default()), addr, Client).await.unwrap();
    let key = russh::keys::PrivateKeyWithHashAlg::new(Arc::new(generate_ed25519_key().unwrap()), None);
    assert!(session.authenticate_publickey(Uuid::new_v4().to_string(), key).await.unwrap().success());
    session
}

/// Opens `channels` channels on `session` and sends 2 MiB on each, enough to grow its window
/// all the way; the channels stay open.
async fn grow(session: &russh::client::Handle<Client>, channels: usize) -> Vec<russh::Channel<russh::client::Msg>> {
    let mut opened = Vec::new();
    for _ in 0..channels {
        let channel = session.channel_open_session().await.unwrap();
        channel.exec(true, "cat > /dev/null").await.unwrap();
        opened.push(channel);
    }
    let input = vec![b'x'; 2 * 1024 * 1024];
    let sends = opened.iter().map(|channel| channel.data(&input[..]));
    tokio::time::timeout(Duration::from_secs(60), futures_util::future::join_all(sends)).await.expect("the input is sent");
    opened
}

async fn settled(active: &ActiveConnections, free: usize) {
    let wait = async {
        while active.input_pool_free() != free {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let reached = tokio::time::timeout(Duration::from_secs(10), wait).await;
    assert!(reached.is_ok(), "{} bytes of the input pool free, not {free}", active.input_pool_free());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_holds_at_most_its_share_of_the_input_pool() {
    let active = Arc::new(ActiveConnections::with_pools(OUTPUT_POOL_BYTES, POOL));
    let state = Arc::new(SshServerState {
        authorizer: Arc::new(ConsumingGuests),
        active: active.clone(),
        verify_interval: Duration::from_secs(3600),
        partition_grace: Duration::from_secs(3600),
        login_grace: Duration::from_secs(30),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_listener(listener, build_russh_config(generate_ed25519_key().unwrap(), None), state));

    // 24 channels that grew all the way would hold more than the whole pool; the connection
    // holds its share.
    let share = POOL / SHARE_DIVISOR;
    let greedy = login(addr).await;
    let greedy_channels = grow(&greedy, 24).await;
    settled(&active, POOL - share).await;

    // Another connection's channel still grows all the way.
    let other = login(addr).await;
    let other_channels = grow(&other, 1).await;
    settled(&active, POOL - share - GROWN).await;

    drop((greedy_channels, greedy, other_channels, other));
    settled(&active, POOL).await;
}
