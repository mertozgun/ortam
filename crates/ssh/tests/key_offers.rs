//! A server for the measurement in docs/operations/capacity.md ("Logins while others offer
//! keys") without a node or Control: `ortam-ssh`'s code with an authorizer that asks its
//! questions as the node does, on its login turns taken in order, each held for
//! `ORTAM_KEY_OFFERS_HOLD_US` microseconds as Control's answer would be. It lists one key
//! (`ORTAM_KEY_OFFERS_GRANTED`, a `.pub` file) for one Sandbox (`ORTAM_KEY_OFFERS_SANDBOX`);
//! the guest of a login ends each command at once with status 0. Run by hand, until killed;
//! the clients need addresses that are not loopback, where each connection counts as an
//! address of its own (for example addresses of a dummy interface):
//!
//! ```console
//! $ ORTAM_KEY_OFFERS_ADDR=198.18.0.1 ORTAM_KEY_OFFERS_PORT=2296 ORTAM_KEY_OFFERS_HOLD_US=1400 \
//!   ORTAM_KEY_OFFERS_SANDBOX=<uuid> ORTAM_KEY_OFFERS_GRANTED=key.pub \
//!   <test binary> --ignored --exact serve_for_a_key_offer_measurement
//! ```
//!
//! It prints the checks it answered each second.

use anyhow::Result;
use async_trait::async_trait;
use ortam_proto::vsock::{Frame, FrameKind, GuestResp, read_frame, write_frame};
use ortam_ssh::{
    ActiveConnections, AuthDecision, SshAuthorizer, SshServerState, build_russh_config, generate_ed25519_key,
    serve_listener,
};
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::Semaphore;
use uuid::Uuid;

struct NodeLike {
    sandbox_id: Uuid,
    granted: String,
    turns: Semaphore,
    hold: Duration,
    checks: AtomicUsize,
}

impl NodeLike {
    /// Control's answer to whether `key_fingerprint` may enter `sandbox_id`, on one of the turns.
    async fn ask(&self, sandbox_id: Uuid, key_fingerprint: &str) -> bool {
        let _turn = self.turns.acquire().await.unwrap();
        let hold = self.hold;
        tokio::task::spawn_blocking(move || std::thread::sleep(hold)).await.unwrap();
        sandbox_id == self.sandbox_id && key_fingerprint == self.granted
    }
}

#[async_trait]
impl SshAuthorizer for NodeLike {
    async fn authorize(&self, sandbox_id: Uuid, key_fingerprint: &str, _: &str) -> Result<AuthDecision> {
        if !self.ask(sandbox_id, key_fingerprint).await {
            return Ok(AuthDecision::Refused { reason: None });
        }
        let (host_end, guest_end) = UnixStream::pair()?;
        tokio::spawn(exiting_guest(guest_end));
        Ok(AuthDecision::Allowed { guest: host_end, banner: None })
    }

    async fn verify_session(&self, sandbox_id: Uuid, key_fingerprint: &str) -> Result<bool> {
        Ok(self.ask(sandbox_id, key_fingerprint).await)
    }

    async fn check_key(&self, sandbox_id: Uuid, key_fingerprint: &str) -> Result<bool> {
        let listed = self.ask(sandbox_id, key_fingerprint).await;
        self.checks.fetch_add(1, Ordering::Relaxed);
        Ok(listed)
    }
}

/// A guest that opens every channel it is asked to and ends it at once with status 0.
async fn exiting_guest(guest: UnixStream) {
    let (mut from_host, mut to_host) = guest.into_split();
    let mut open = HashSet::new();
    while let Ok(Some(frame)) = read_frame(&mut from_host).await {
        if frame.kind != FrameKind::Control || !open.insert(frame.stream_id) {
            continue;
        }
        let exit = GuestResp::StreamExit { exit_code: 0, oom_killed: false, timed_out: false, signal: None };
        for reply in [
            Frame::control(frame.stream_id, &GuestResp::Ok { detail: None }).unwrap(),
            Frame::eof(frame.stream_id),
            Frame::control(frame.stream_id, &exit).unwrap(),
        ] {
            if write_frame(&mut to_host, &reply).await.is_err() {
                return;
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a server for a measurement by hand; see the file's comment"]
async fn serve_for_a_key_offer_measurement() {
    let env = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let granted = std::fs::read_to_string(env("ORTAM_KEY_OFFERS_GRANTED")).unwrap();
    let authorizer = Arc::new(NodeLike {
        sandbox_id: env("ORTAM_KEY_OFFERS_SANDBOX").parse().unwrap(),
        granted: russh::keys::PublicKey::from_openssh(&granted).unwrap().fingerprint(russh::keys::ssh_key::HashAlg::Sha256).to_string(),
        turns: Semaphore::new(ortam_proto::local::SSH_LOGIN_TURNS),
        hold: Duration::from_micros(env("ORTAM_KEY_OFFERS_HOLD_US").parse().unwrap()),
        checks: AtomicUsize::new(0),
    });
    let counted = authorizer.clone();
    tokio::spawn(async move {
        let mut last = 0;
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let now = counted.checks.load(Ordering::Relaxed);
            eprintln!("checks_per_second {}", now - last);
            last = now;
        }
    });
    let state = Arc::new(SshServerState {
        authorizer,
        active: Arc::new(ActiveConnections::default()),
        verify_interval: Duration::from_secs(3600),
        partition_grace: Duration::from_secs(3600),
        login_grace: Duration::from_secs(30),
    });
    let listener = TcpListener::bind((env("ORTAM_KEY_OFFERS_ADDR").as_str(), env("ORTAM_KEY_OFFERS_PORT").parse().unwrap())).await.unwrap();
    serve_listener(listener, build_russh_config(generate_ed25519_key().unwrap(), None), state).await.unwrap();
}
