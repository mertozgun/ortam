//! A login to a Stopped Sandbox waits while its Start goes on, which can take most of an hour.
//! A client that gives up meanwhile ends the question to the node at once, so that it does not
//! hold one of the node's few turns for Starts; one that waits is let in, however much longer
//! than the connection's inactivity limit the wait took.

use anyhow::Result;
use async_trait::async_trait;
use ortam_ssh::{ActiveConnections, AuthDecision, DynamicSshConfig, SshAuthorizer, SshServerState, build_russh_config, generate_ed25519_key, serve_listener_dynamic};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use uuid::Uuid;

/// Every key may log in; the answer to a login never comes. Says when a question is asked and
/// when it is given up.
struct StartsForever {
    asked: mpsc::UnboundedSender<&'static str>,
}

struct Told(mpsc::UnboundedSender<&'static str>);

impl Drop for Told {
    fn drop(&mut self) {
        let _ = self.0.send("given up");
    }
}

#[async_trait]
impl SshAuthorizer for StartsForever {
    async fn authorize(&self, _sandbox_id: Uuid, _key_fingerprint: &str, _public_key_openssh: &str) -> Result<AuthDecision> {
        let _ = self.asked.send("asked");
        let _told = Told(self.asked.clone());
        std::future::pending().await
    }

    async fn verify_session(&self, _sandbox_id: Uuid, _key_fingerprint: &str) -> Result<bool> {
        Ok(true)
    }

    async fn check_key(&self, _sandbox_id: Uuid, _key_fingerprint: &str) -> Result<bool> {
        Ok(true)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_leaves_while_its_login_waits_ends_the_question() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("key");
    assert!(Command::new("ssh-keygen").args(["-t", "ed25519", "-N", "", "-q", "-f"]).arg(&key).status().unwrap().success());
    let (asked, mut said) = mpsc::unbounded_channel();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(SshServerState {
        authorizer: Arc::new(StartsForever { asked }),
        active: Arc::new(ActiveConnections::default()),
        verify_interval: Duration::from_secs(60),
        partition_grace: Duration::from_secs(60),
        login_grace: Duration::from_secs(30),
    });
    let config = DynamicSshConfig::new(build_russh_config(generate_ed25519_key().unwrap(), None));
    tokio::spawn(serve_listener_dynamic(listener, config, state));

    let mut client = Command::new("ssh")
        .args(["-F", "/dev/null", "-p", &port.to_string(), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"])
        .args(["-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-i"])
        .arg(&key)
        .arg(format!("{}@127.0.0.1", Uuid::new_v4()))
        .arg("true")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let first = tokio::time::timeout(Duration::from_secs(20), said.recv()).await.expect("the login asked");
    assert_eq!(first, Some("asked"));
    // The question waits, and goes on waiting while the client is there.
    assert!(tokio::time::timeout(Duration::from_secs(3), said.recv()).await.is_err(), "given up while the client is there");
    client.kill().unwrap();
    client.wait().unwrap();
    let then = tokio::time::timeout(Duration::from_secs(10), said.recv()).await.expect("the question ended after the client left");
    assert_eq!(then, Some("given up"));
}

/// Every key may log in, to a guest at `guest`, once `after` has passed.
struct StartsAfter {
    after: Duration,
    guest: PathBuf,
}

#[async_trait]
impl SshAuthorizer for StartsAfter {
    async fn authorize(&self, _sandbox_id: Uuid, _key_fingerprint: &str, _public_key_openssh: &str) -> Result<AuthDecision> {
        tokio::time::sleep(self.after).await;
        Ok(AuthDecision::Allowed { guest: tokio::net::UnixStream::connect(&self.guest).await?, banner: None })
    }

    async fn verify_session(&self, _sandbox_id: Uuid, _key_fingerprint: &str) -> Result<bool> {
        Ok(true)
    }

    async fn check_key(&self, _sandbox_id: Uuid, _key_fingerprint: &str) -> Result<bool> {
        Ok(true)
    }
}

/// A child process that is ended with the test.
struct Ended(std::process::Child);

impl Drop for Ended {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn wait_for(path: &Path) {
    for _ in 0..100 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{} did not appear", path.display());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_login_answered_after_the_inactivity_limit_gets_in() {
    let dir = tempfile::tempdir().unwrap();
    let guest = dir.path().join("guest.sock");
    let _guest = Ended(
        Command::new(ortam_testkit::program("ortam-guest"))
            .arg("--unix-socket")
            .arg(&guest)
            .arg("--cred-root")
            .arg(dir.path().join("creds"))
            .spawn()
            .unwrap(),
    );
    wait_for(&guest).await;
    let key = dir.path().join("key");
    assert!(Command::new("ssh-keygen").args(["-t", "ed25519", "-N", "", "-q", "-f"]).arg(&key).status().unwrap().success());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(SshServerState {
        authorizer: Arc::new(StartsAfter { after: Duration::from_secs(4), guest }),
        active: Arc::new(ActiveConnections::default()),
        verify_interval: Duration::from_secs(60),
        partition_grace: Duration::from_secs(60),
        login_grace: Duration::from_secs(30),
    });
    // An inactivity limit of 1 s, which the 4 s answer far outlasts.
    let Ok(mut config) = Arc::try_unwrap(build_russh_config(generate_ed25519_key().unwrap(), None)) else { panic!("a config of its own") };
    config.inactivity_timeout = Some(Duration::from_secs(1));
    tokio::spawn(serve_listener_dynamic(listener, DynamicSshConfig::new(Arc::new(config)), state));

    let out = tokio::task::spawn_blocking(move || {
        Command::new("ssh")
            .args(["-F", "/dev/null", "-p", &port.to_string(), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"])
            .args(["-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-i"])
            .arg(&key)
            .arg(format!("{}@127.0.0.1", Uuid::new_v4()))
            .arg("echo LOGGED_IN")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "LOGGED_IN", "stderr={}", String::from_utf8_lossy(&out.stderr));
}
