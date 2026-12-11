//! A server for the memory measurement in docs/operations/capacity.md: `ortam-ssh`'s code with
//! guests that write as fast as their credit lets them, served until it is killed. It is run
//! by hand inside a memory-capped unit and driven by OpenSSH clients:
//!
//! ```console
//! $ ORTAM_SSH_PRESSURE_PORT=2299 ORTAM_SSH_PRESSURE_BYTES=268435456 \
//!   systemd-run --scope -p MemoryMax=300M <test binary> --ignored --exact serve_for_a_memory_measurement
//! $ ssh -p 2299 -o StrictHostKeyChecking=no <any uuid>@127.0.0.1 > /dev/null
//! $ ORTAM_SSH_PRESSURE_PORT=2299 ORTAM_SSH_PRESSURE_CLIENTS=120 ORTAM_SSH_PRESSURE_SECS=90 \
//!   <test binary> --ignored --exact stall_clients_for_a_memory_measurement
//! ```
//!
//! Every login is allowed, and each channel gets `ORTAM_SSH_PRESSURE_BYTES` of output. With
//! `ORTAM_SSH_PRESSURE_UPLOAD=1` a channel gets no output instead: its guest consumes its input
//! as fast as it comes and ends it when the input ends. `ORTAM_SSH_PRESSURE_ADDR` is the
//! address to listen on (`127.0.0.1` when unset).

use anyhow::Result;
use async_trait::async_trait;
use ortam_proto::vsock::{Frame, FrameKind, GuestResp, read_frame, write_frame};
use ortam_ssh::{
    ActiveConnections, AuthDecision, SshAuthorizer, SshServerState, build_russh_config, generate_ed25519_key,
    serve_listener,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::Semaphore;
use uuid::Uuid;

struct AnyLogin {
    bytes: usize,
    upload: bool,
    stall_input_after: usize,
    stall_after_bytes: usize,
}

#[async_trait]
impl SshAuthorizer for AnyLogin {
    async fn authorize(&self, _: Uuid, _: &str, _: &str) -> Result<AuthDecision> {
        let (host_end, guest_end) = UnixStream::pair()?;
        tokio::spawn(writing_guest(guest_end, self.bytes, self.upload, self.stall_input_after, self.stall_after_bytes));
        Ok(AuthDecision::Allowed { guest: host_end, banner: None })
    }

    async fn verify_session(&self, _: Uuid, _: &str) -> Result<bool> {
        Ok(true)
    }
}

/// A guest that answers every channel it is asked to open, writes `bytes` to it as fast as
/// the host's credit lets it, then ends it with exit status 0. With `stall_input_after` above
/// 0, it stops reading from the host once that many channels are open and it has consumed
/// `stall_after_bytes` of input.
async fn writing_guest(guest: UnixStream, bytes: usize, upload: bool, stall_input_after: usize, stall_after_bytes: usize) {
    let mut consumed = 0;
    let (mut from_host, to_host) = guest.into_split();
    let to_host = Arc::new(tokio::sync::Mutex::new(to_host));
    let mut credits: HashMap<u32, Arc<Semaphore>> = HashMap::new();
    while let Ok(Some(frame)) = read_frame(&mut from_host).await {
        let stream_id = frame.stream_id;
        match frame.kind {
            FrameKind::Control if !credits.contains_key(&stream_id) => {
                let ok = Frame::control(stream_id, &GuestResp::Ok { detail: None }).unwrap();
                if write_frame(&mut *to_host.lock().await, &ok).await.is_err() {
                    return;
                }
                let credit = Arc::new(Semaphore::new(256 * 1024));
                credits.insert(stream_id, credit.clone());
                if stall_input_after > 0 && credits.len() >= stall_input_after && consumed >= stall_after_bytes {
                    std::future::pending::<()>().await;
                }
                if upload {
                    continue;
                }
                let to_host = to_host.clone();
                tokio::spawn(async move {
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
                    let exit = GuestResp::StreamExit { exit_code: 0, oom_killed: false, timed_out: false, signal: None };
                    let _ = write_frame(&mut *to_host.lock().await, &Frame::eof(stream_id)).await;
                    let _ = write_frame(&mut *to_host.lock().await, &Frame::control(stream_id, &exit).unwrap()).await;
                });
            }
            FrameKind::DataIn if upload => {
                let adjust = Frame::window_adjust(stream_id, frame.payload.len() as u32);
                if write_frame(&mut *to_host.lock().await, &adjust).await.is_err() {
                    return;
                }
                consumed += frame.payload.len();
                if stall_input_after > 0 && credits.len() >= stall_input_after && consumed >= stall_after_bytes {
                    std::future::pending::<()>().await;
                }
            }
            FrameKind::Eof if upload => {
                let exit = GuestResp::StreamExit { exit_code: 0, oom_killed: false, timed_out: false, signal: None };
                let _ = write_frame(&mut *to_host.lock().await, &Frame::eof(stream_id)).await;
                let _ = write_frame(&mut *to_host.lock().await, &Frame::control(stream_id, &exit).unwrap()).await;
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

struct StalledClient;

impl russh::client::Handler for StalledClient {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &russh::keys::PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// `ORTAM_SSH_PRESSURE_CLIENTS` clients that open `ORTAM_SSH_PRESSURE_CHANNELS` sessions each
/// (1 when unset), offer the largest window there is and never read: once their own buffers
/// are full, they stop reading their TCP sockets and the server's kernel holds what it sends
/// them. Each session sends `ORTAM_SSH_PRESSURE_INPUT_BYTES` of input (none when unset). They
/// hold on for `ORTAM_SSH_PRESSURE_SECS` seconds.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "clients for a measurement by hand; see the file's comment"]
async fn stall_clients_for_a_memory_measurement() {
    let env = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set")).parse::<usize>().unwrap();
    let addr = ("127.0.0.1", env("ORTAM_SSH_PRESSURE_PORT") as u16);
    let optional = |name: &str, default: usize| std::env::var(name).map_or(default, |v| v.parse().unwrap());
    let (channels, input_bytes) = (optional("ORTAM_SSH_PRESSURE_CHANNELS", 1), optional("ORTAM_SSH_PRESSURE_INPUT_BYTES", 0));
    let mut held = Vec::new();
    for _ in 0..env("ORTAM_SSH_PRESSURE_CLIENTS") {
        let config = russh::client::Config { window_size: u32::MAX, ..Default::default() };
        let mut session = russh::client::connect(Arc::new(config), addr, StalledClient).await.unwrap();
        let key = russh::keys::PrivateKeyWithHashAlg::new(Arc::new(generate_ed25519_key().unwrap()), None);
        assert!(session.authenticate_publickey(Uuid::new_v4().to_string(), key).await.unwrap().success());
        for _ in 0..channels {
            let channel = session.channel_open_session().await.unwrap();
            channel.exec(true, "cat").await.unwrap();
            // What the server does not take stays queued here, and the task waits.
            tokio::spawn(async move {
                let _ = channel.data(&vec![b'i'; input_bytes][..]).await;
                std::future::pending::<()>().await;
                drop(channel);
            });
        }
        held.push(session);
    }
    tokio::time::sleep(Duration::from_secs(env("ORTAM_SSH_PRESSURE_SECS") as u64)).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a server for a measurement by hand; see the file's comment"]
async fn serve_for_a_memory_measurement() {
    let _ = tracing_subscriber::fmt().with_writer(std::io::stderr).try_init();
    let env = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set")).parse::<usize>().unwrap();
    let state = Arc::new(SshServerState {
        authorizer: Arc::new(AnyLogin {
            bytes: env("ORTAM_SSH_PRESSURE_BYTES"),
            upload: std::env::var("ORTAM_SSH_PRESSURE_UPLOAD").is_ok_and(|v| v == "1"),
            stall_input_after: std::env::var("ORTAM_SSH_PRESSURE_STALL_INPUT").map_or(0, |v| v.parse().unwrap()),
            stall_after_bytes: std::env::var("ORTAM_SSH_PRESSURE_STALL_AFTER_BYTES").map_or(0, |v| v.parse().unwrap()),
        }),
        active: Arc::new(ActiveConnections::default()),
        verify_interval: Duration::from_secs(3600),
        partition_grace: Duration::from_secs(3600),
        login_grace: Duration::from_secs(30),
    });
    // As in production: the memory guard watches this process's cgroup.
    let _memory_guard = ortam_ssh::memory::spawn_guard(state.active.clone());
    let host = std::env::var("ORTAM_SSH_PRESSURE_ADDR").unwrap_or_else(|_| "127.0.0.1".into());
    let listener = TcpListener::bind((host.as_str(), env("ORTAM_SSH_PRESSURE_PORT") as u16)).await.unwrap();
    serve_listener(listener, build_russh_config(generate_ed25519_key().unwrap(), None), state).await.unwrap();
}
