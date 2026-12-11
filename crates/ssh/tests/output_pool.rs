//! Output that clients do not read is bounded for the whole server, and fairly: connections
//! whose client stops reading take the shared pool, each source up to its share, and another
//! connection's output still flows within its own floor.

use anyhow::Result;
use async_trait::async_trait;
use ortam_proto::vsock::{Frame, FrameKind, GuestReq, GuestResp, read_frame, write_frame};
use ortam_ssh::{
    ActiveConnections, AuthDecision, SHARE_DIVISOR, SshAuthorizer, SshServerState,
    build_russh_config, generate_ed25519_key, serve_listener,
};
use russh::ChannelMsg;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::Semaphore;
use uuid::Uuid;

/// The guest's credit per channel at the start, as `ortam-guest` has it.
const GUEST_CREDIT: usize = 256 * 1024;
const POOL: usize = 1024 * 1024;

/// Every login gets a new guest that writes `bytes` to each channel it opens, once
/// `channels` are open.
struct Guests {
    output: Mutex<HashMap<Uuid, (usize, usize)>>,
}

#[async_trait]
impl SshAuthorizer for Guests {
    async fn authorize(&self, sandbox_id: Uuid, _: &str, _: &str) -> Result<AuthDecision> {
        let Some((bytes, channels)) = self.output.lock().unwrap().get(&sandbox_id).copied() else {
            return Ok(AuthDecision::Refused { reason: None });
        };
        let (host_end, guest_end) = UnixStream::pair()?;
        tokio::spawn(writing_guest(guest_end, bytes, channels));
        Ok(AuthDecision::Allowed { guest: host_end, banner: None })
    }

    async fn verify_session(&self, _: Uuid, _: &str) -> Result<bool> {
        Ok(true)
    }
}

/// A guest that answers every channel it is asked to open and, once `channels` are open,
/// writes `bytes` to each as fast as the host's credit lets it. (A client that reads none of
/// its output cannot open a channel after the output started.)
async fn writing_guest(guest: UnixStream, bytes: usize, channels: usize) {
    let (mut from_host, to_host) = guest.into_split();
    let to_host = Arc::new(tokio::sync::Mutex::new(to_host));
    let (opened, all_open) = tokio::sync::watch::channel(0);
    let mut credits: HashMap<u32, Arc<Semaphore>> = HashMap::new();
    while let Ok(Some(frame)) = read_frame(&mut from_host).await {
        let stream_id = frame.stream_id;
        match frame.kind {
            FrameKind::Control if matches!(frame.decode_control::<GuestReq>(), Ok(GuestReq::SshRevokeConn { .. })) => {
                let ack = Frame::control(stream_id, &GuestResp::RevokeAck { processes_ended: true }).unwrap();
                if write_frame(&mut *to_host.lock().await, &ack).await.is_err() {
                    return;
                }
            }
            FrameKind::Control if !credits.contains_key(&stream_id) => {
                let ok = Frame::control(stream_id, &GuestResp::Ok { detail: None }).unwrap();
                if write_frame(&mut *to_host.lock().await, &ok).await.is_err() {
                    return;
                }
                let credit = Arc::new(Semaphore::new(GUEST_CREDIT));
                credits.insert(stream_id, credit.clone());
                opened.send_modify(|count| *count += 1);
                let (to_host, mut all_open) = (to_host.clone(), all_open.clone());
                tokio::spawn(async move {
                    if all_open.wait_for(|count| *count >= channels).await.is_err() {
                        return;
                    }
                    let mut left = bytes;
                    while left > 0 {
                        let chunk = left.min(32 * 1024);
                        credit.acquire_many(chunk as u32).await.unwrap().forget();
                        let data = Frame::data(FrameKind::DataOut, stream_id, vec![b'o'; chunk]);
                        if write_frame(&mut *to_host.lock().await, &data).await.is_err() {
                            return;
                        }
                        left -= chunk;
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

struct Client;

impl russh::client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &russh::keys::PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

async fn login(addr: std::net::SocketAddr, sandbox_id: Uuid, window: u32) -> russh::client::Handle<Client> {
    let config = russh::client::Config {
        window_size: window,
        ..Default::default()
    };
    let mut session = russh::client::connect(Arc::new(config), addr, Client).await.unwrap();
    let key = russh::keys::PrivateKeyWithHashAlg::new(Arc::new(generate_ed25519_key().unwrap()), None);
    assert!(session.authenticate_publickey(sandbox_id.to_string(), key).await.unwrap().success());
    session
}

/// A client on loopback, which is not counted by source, holds at most a source's share on
/// one connection whose output it does not read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_connection_that_does_not_read_holds_at_most_its_share() {
    let flooder = Uuid::new_v4();
    let guests = Guests {
        output: Mutex::new(HashMap::from([(flooder, (usize::MAX, FLOOD_CHANNELS))])),
    };
    let active = Arc::new(ActiveConnections::with_pools(POOL, ortam_ssh::INPUT_POOL_BYTES));
    let state = Arc::new(SshServerState {
        authorizer: Arc::new(guests),
        active: active.clone(),
        verify_interval: Duration::from_secs(3600),
        partition_grace: Duration::from_secs(3600),
        login_grace: Duration::from_secs(30),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_listener(listener, build_russh_config(generate_ed25519_key().unwrap(), None), state));

    let flooding = login(addr, flooder, 32 * 1024).await;
    let mut flooded = Vec::new();
    for _ in 0..FLOOD_CHANNELS {
        let channel = flooding.channel_open_session().await.unwrap();
        channel.exec(true, "yes").await.unwrap();
        flooded.push(channel);
    }
    // Its share is borrowed a frame at a time: all of it but less than a frame.
    let share = POOL / SHARE_DIVISOR;
    let share_taken = async {
        while active.output_pool_free() > POOL - share + 32 * 1024 + 64 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), share_taken).await.expect("the flooder takes its share");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(active.output_pool_free() >= POOL - share, "{} bytes of the pool free", active.output_pool_free());
    drop((flooded, flooding));
}

const FLOOD_CHANNELS: usize = 4;

/// Logs in to `sandbox_id` with a small window as often as it takes to hold the whole pool, and
/// opens `FLOOD_CHANNELS` channels on each connection, whose output it never reads. On loopback
/// each connection has a share of its own; one more than the shares that make up the pool takes
/// what the others leave of theirs, which they borrow a frame at a time.
async fn flood(
    addr: std::net::SocketAddr,
    sandbox_id: Uuid,
) -> (Vec<russh::client::Handle<Client>>, Vec<russh::Channel<russh::client::Msg>>) {
    let (mut sessions, mut channels) = (Vec::new(), Vec::new());
    for _ in 0..=SHARE_DIVISOR {
        let session = login(addr, sandbox_id, 32 * 1024).await;
        for _ in 0..FLOOD_CHANNELS {
            let channel = session.channel_open_session().await.unwrap();
            channel.exec(true, "yes").await.unwrap();
            channels.push(channel);
        }
        sessions.push(session);
    }
    (sessions, channels)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_does_not_read_takes_the_pool_and_others_still_get_their_output() {
    let (flooder, reader) = (Uuid::new_v4(), Uuid::new_v4());
    let reader_bytes = 8 * 1024 * 1024;
    let guests = Guests {
        output: Mutex::new(HashMap::from([(flooder, (usize::MAX, FLOOD_CHANNELS)), (reader, (reader_bytes, 2))])),
    };
    let active = Arc::new(ActiveConnections::with_pools(POOL, ortam_ssh::INPUT_POOL_BYTES));
    let state = Arc::new(SshServerState {
        authorizer: Arc::new(guests),
        active: active.clone(),
        verify_interval: Duration::from_secs(3600),
        partition_grace: Duration::from_secs(3600),
        login_grace: Duration::from_secs(30),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_listener(listener, build_russh_config(generate_ed25519_key().unwrap(), None), state));

    // A client with a small window that never reads, on as many connections as it takes to hold
    // the whole pool, 4 channels each: its output queues on the server until the pool is used
    // up, and its guests are then no longer read.
    let (flooding, flooded) = flood(addr, flooder).await;
    let pool_taken = async {
        while active.output_pool_free() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), pool_taken).await.expect("the flooder takes the whole pool");

    // Another connection's output flows all the same, on two channels: together they queue
    // more than its floor, and it goes on as its own client takes its output.
    let reading = login(addr, reader, 2 * 1024 * 1024).await;
    let mut channels = Vec::new();
    for _ in 0..2 {
        let channel = reading.channel_open_session().await.unwrap();
        channel.exec(true, "cat big-file").await.unwrap();
        channels.push(channel);
    }
    let read_all = |mut channel: russh::Channel<russh::client::Msg>| async move {
        let mut received = 0;
        while received < reader_bytes {
            match channel.wait().await {
                Some(ChannelMsg::Data { data }) => received += data.len(),
                Some(_) => {}
                None => panic!("the channel closed after {received} bytes"),
            }
        }
        received
    };
    let all = futures_util::future::join_all(channels.into_iter().map(read_all));
    let received = tokio::time::timeout(Duration::from_secs(30), all).await.expect("the reader's output arrives while the pool is taken");
    assert_eq!(received, vec![reader_bytes; 2]);
    assert_eq!(active.output_pool_free(), 0, "the flooder still holds the pool");

    // Revoking the flooder's key reads its guest's answer, although its guest was not being
    // read for want of room; and the pool is free again once it is gone.
    let revoked = tokio::time::timeout(Duration::from_secs(10), active.revoke(flooder, None)).await.unwrap();
    assert!(revoked.revocation_delivered && revoked.processes_ended, "{revoked:?}");
    drop(flooded);
    drop(flooding);
    let pool_back = async {
        while active.output_pool_free() < POOL {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), pool_back).await.expect("the pool comes back");
    assert_eq!(active.output_pool_free(), POOL);
}

/// While the pool is taken and two channels of a connection stream more than its floor, the
/// connection opens a third: the guest's answer is read although output waits for room.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_channel_opens_while_others_stream_and_the_pool_is_taken() {
    let (flooder, streamer) = (Uuid::new_v4(), Uuid::new_v4());
    let guests = Guests {
        output: Mutex::new(HashMap::from([(flooder, (usize::MAX, FLOOD_CHANNELS)), (streamer, (usize::MAX, 1))])),
    };
    let active = Arc::new(ActiveConnections::with_pools(POOL, ortam_ssh::INPUT_POOL_BYTES));
    let state = Arc::new(SshServerState {
        authorizer: Arc::new(guests),
        active: active.clone(),
        verify_interval: Duration::from_secs(3600),
        partition_grace: Duration::from_secs(3600),
        login_grace: Duration::from_secs(30),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_listener(listener, build_russh_config(generate_ed25519_key().unwrap(), None), state));

    let (flooding, flooded) = flood(addr, flooder).await;
    let pool_taken = async {
        while active.output_pool_free() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), pool_taken).await.expect("the flooder takes the whole pool");

    // Two channels stream to a client that reads them, slowly enough that their output queues.
    let streaming = login(addr, streamer, 64 * 1024).await;
    let mut readers = Vec::new();
    for _ in 0..2 {
        let mut channel = streaming.channel_open_session().await.unwrap();
        channel.exec(true, "yes").await.unwrap();
        readers.push(tokio::spawn(async move {
            while channel.wait().await.is_some() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }));
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    for _ in 0..5 {
        let opened = async {
            let mut channel = streaming.channel_open_session().await.unwrap();
            channel.exec(true, "true").await.unwrap();
            // The answer to the request: the guest's, read although output waits for room.
            loop {
                match channel.wait().await {
                    Some(ChannelMsg::Success) => break,
                    Some(ChannelMsg::Failure) => panic!("the guest refused the channel"),
                    Some(_) => {}
                    None => panic!("the channel closed"),
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(5), opened).await.expect("a new channel opens while output waits for room");
    }
    // Once both clients are gone the whole pool is free, no more and no less, also after
    // output was taken without room while the answers were awaited.
    for reader in readers {
        reader.abort();
    }
    drop((flooded, flooding, streaming));
    let pool_back = async {
        while active.output_pool_free() < POOL {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), pool_back).await.expect("the pool comes back");
    assert_eq!(active.output_pool_free(), POOL);
}
