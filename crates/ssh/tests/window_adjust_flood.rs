//! A guest that reports its input consumed one byte at a time, as fast as it can, against
//! `ortam-ssh`: the window it gives back to the client comes in steps of at least
//! `MIN_WINDOW_RETURN` (or half the channel's window), so what `ortam-ssh` queues for the client stays bounded however
//! small the guest's steps.

use anyhow::Result;
use async_trait::async_trait;
use ortam_proto::vsock::{Frame, FrameKind, GuestResp, read_frame, write_frame};
use ortam_ssh::{
    ActiveConnections, AuthDecision, CHANNEL_WINDOW_BYTES, INPUT_WINDOW_FLOOR, SshAuthorizer, SshServerState,
    build_russh_config, generate_ed25519_key, serve_listener,
};
use russh::ChannelMsg;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, UnixStream};
use uuid::Uuid;

/// The input the client sends: a quarter of the largest window a channel grows to.
const INPUT_BYTES: usize = CHANNEL_WINDOW_BYTES as usize / 4;

/// Hands the guest's end of one connection to the first login.
struct OneGuest(Mutex<Option<UnixStream>>);

#[async_trait]
impl SshAuthorizer for OneGuest {
    async fn authorize(&self, _: Uuid, _: &str, _: &str) -> Result<AuthDecision> {
        match self.0.lock().unwrap().take() {
            Some(guest) => Ok(AuthDecision::Allowed { guest, banner: None }),
            None => Ok(AuthDecision::Refused { reason: None }),
        }
    }

    async fn verify_session(&self, _: Uuid, _: &str) -> Result<bool> {
        Ok(true)
    }
}

/// The guest: it accepts the session, then reports every input byte consumed in a frame of
/// its own, and once all of them are reported says `done` on the channel's output.
async fn flooding_guest(guest: UnixStream, frames_sent: Arc<AtomicUsize>) {
    let (mut from_host, mut to_host) = guest.into_split();
    let mut consumed = 0;
    while let Ok(Some(frame)) = read_frame(&mut from_host).await {
        match frame.kind {
            FrameKind::Control => {
                let ok = Frame::control(frame.stream_id, &GuestResp::Ok { detail: None }).unwrap();
                write_frame(&mut to_host, &ok).await.unwrap();
            }
            FrameKind::DataIn => {
                for _ in 0..frame.payload.len() {
                    write_frame(&mut to_host, &Frame::window_adjust(frame.stream_id, 1)).await.unwrap();
                    frames_sent.fetch_add(1, Ordering::SeqCst);
                }
                consumed += frame.payload.len();
                if consumed == INPUT_BYTES {
                    let done = Frame::data(FrameKind::DataOut, frame.stream_id, b"done".to_vec());
                    write_frame(&mut to_host, &done).await.unwrap();
                }
            }
            _ => {}
        }
    }
}

/// Counts the window the server gives the client.
struct Client {
    window_adjusts: Arc<AtomicUsize>,
}

impl russh::client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &russh::keys::PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn window_adjusted(
        &mut self,
        _: russh::ChannelId,
        _: u32,
        _: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        self.window_adjusts.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test]
async fn a_guest_that_reports_input_byte_by_byte_gets_the_window_back_in_few_steps() {
    let (host_end, guest_end) = UnixStream::pair().unwrap();
    let frames_sent = Arc::new(AtomicUsize::new(0));
    tokio::spawn(flooding_guest(guest_end, frames_sent.clone()));

    let state = Arc::new(SshServerState {
        authorizer: Arc::new(OneGuest(Mutex::new(Some(host_end)))),
        active: Arc::new(ActiveConnections::default()),
        verify_interval: Duration::from_secs(3600),
        partition_grace: Duration::from_secs(3600),
        login_grace: Duration::from_secs(30),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_listener(listener, build_russh_config(generate_ed25519_key().unwrap(), None), state));

    let window_adjusts = Arc::new(AtomicUsize::new(0));
    let client = Client { window_adjusts: window_adjusts.clone() };
    let mut session = russh::client::connect(Arc::new(russh::client::Config::default()), addr, client).await.unwrap();
    let key = russh::keys::PrivateKeyWithHashAlg::new(Arc::new(generate_ed25519_key().unwrap()), None);
    let auth = session.authenticate_publickey(Uuid::new_v4().to_string(), key).await.unwrap();
    assert!(auth.success());
    let mut channel = session.channel_open_session().await.unwrap();
    channel.exec(true, "cat").await.unwrap();
    channel.data(&vec![b'x'; INPUT_BYTES][..]).await.unwrap();

    let mut output = Vec::new();
    tokio::time::timeout(Duration::from_secs(60), async {
        while !output.ends_with(b"done") {
            match channel.wait().await {
                Some(ChannelMsg::Data { data }) => output.extend_from_slice(&data),
                Some(_) => {}
                None => panic!("the channel closed"),
            }
        }
    })
    .await
    .expect("the guest's output arrives");
    // What the server still had queued for the client arrives.
    tokio::time::sleep(Duration::from_millis(500)).await;

    assert_eq!(frames_sent.load(Ordering::SeqCst), INPUT_BYTES);
    // The window the session channel opens with, then at most one reopening per half of the
    // smallest window consumed (a growth of the window comes with a reopening), whatever the
    // guest's steps were.
    let steps = INPUT_BYTES / (INPUT_WINDOW_FLOOR as usize / 2);
    let adjusts = window_adjusts.load(Ordering::SeqCst);
    assert!((2..=1 + steps).contains(&adjusts), "{adjusts} window adjusts for {steps} steps");
}

/// Input a client sends on a channel's extended stream is dropped and its window reopened:
/// it never closes the window the channel's own input needs.
#[tokio::test]
async fn input_on_the_extended_stream_does_not_close_the_window() {
    let (host_end, guest_end) = UnixStream::pair().unwrap();
    tokio::spawn(flooding_guest(guest_end, Arc::new(AtomicUsize::new(0))));
    let state = Arc::new(SshServerState {
        authorizer: Arc::new(OneGuest(Mutex::new(Some(host_end)))),
        active: Arc::new(ActiveConnections::default()),
        verify_interval: Duration::from_secs(3600),
        partition_grace: Duration::from_secs(3600),
        login_grace: Duration::from_secs(30),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_listener(listener, build_russh_config(generate_ed25519_key().unwrap(), None), state));
    let client = Client { window_adjusts: Arc::new(AtomicUsize::new(0)) };
    let mut session = russh::client::connect(Arc::new(russh::client::Config::default()), addr, client).await.unwrap();
    let key = russh::keys::PrivateKeyWithHashAlg::new(Arc::new(generate_ed25519_key().unwrap()), None);
    assert!(session.authenticate_publickey(Uuid::new_v4().to_string(), key).await.unwrap().success());
    let mut channel = session.channel_open_session().await.unwrap();
    channel.exec(true, "cat").await.unwrap();

    let sent = async {
        channel.extended_data(1, &vec![b'e'; 2 * INPUT_WINDOW_FLOOR as usize][..]).await.unwrap();
        channel.data(&vec![b'x'; INPUT_BYTES][..]).await.unwrap();
    };
    tokio::time::timeout(Duration::from_secs(30), sent).await.expect("the input goes through");
    let mut output = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), async {
        while !output.ends_with(b"done") {
            match channel.wait().await {
                Some(ChannelMsg::Data { data }) => output.extend_from_slice(&data),
                Some(_) => {}
                None => panic!("the channel closed"),
            }
        }
    })
    .await
    .expect("the guest consumed all the channel's input");
}
