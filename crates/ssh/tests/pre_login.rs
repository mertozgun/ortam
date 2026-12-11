//! Logins of the stock OpenSSH client with an agent, and what they may cost before login:
//! 1. An agent offers its keys one by one; refused ones cost no signed attempt, so the
//!    granted key logs in after 2 refused keys and after 29 (`MAX_REFUSED_OFFERS` is 32).
//! 2. After 32 refused keys the client is disconnected.
//! 3. A login as VS Code Remote-SSH makes it: `ssh -T -D` running `bash`, which reads its
//!    script from standard input.
//!
//! None of them is cut off for sending more than a client may before it has logged in
//! (`PRE_LOGIN_BYTES`).

use anyhow::Result;
use async_trait::async_trait;
use ortam_ssh::{
    ActiveConnections, AuthDecision, DynamicSshConfig, MAX_REFUSED_OFFERS, SshAuthorizer, SshServerState,
    build_russh_config, generate_ed25519_key, serve_listener_dynamic,
};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use uuid::Uuid;

struct Granted {
    sandbox_id: Uuid,
    keys: Mutex<BTreeSet<String>>,
    guest: PathBuf,
    /// Questions about offered keys, as the node would put them to Control.
    checks: AtomicUsize,
}

#[async_trait]
impl SshAuthorizer for Granted {
    async fn authorize(&self, sandbox_id: Uuid, key_fingerprint: &str, _public_key_openssh: &str) -> Result<AuthDecision> {
        if self.verify_session(sandbox_id, key_fingerprint).await? {
            return Ok(AuthDecision::Allowed { guest: tokio::net::UnixStream::connect(&self.guest).await?, banner: None });
        }
        Ok(AuthDecision::Refused { reason: None })
    }

    async fn verify_session(&self, sandbox_id: Uuid, key_fingerprint: &str) -> Result<bool> {
        Ok(sandbox_id == self.sandbox_id && self.keys.lock().unwrap().contains(key_fingerprint))
    }

    async fn check_key(&self, sandbox_id: Uuid, key_fingerprint: &str) -> Result<bool> {
        self.checks.fetch_add(1, Ordering::SeqCst);
        self.verify_session(sandbox_id, key_fingerprint).await
    }
}

/// A child process that is ended with the test.
struct Ended(Child);

impl Drop for Ended {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Up to 30 s: as root the guest starts in a cgroup and mount namespace of its own.
async fn wait_for(path: &Path) {
    for _ in 0..600 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{} did not appear", path.display());
}

fn new_key(path: &Path) -> String {
    assert!(Command::new("ssh-keygen").args(["-t", "ed25519", "-N", "", "-q", "-f"]).arg(path).status().unwrap().success());
    let public = std::fs::read_to_string(path.with_extension("pub")).unwrap();
    russh::keys::PublicKey::from_openssh(&public).unwrap().fingerprint(russh::keys::ssh_key::HashAlg::Sha256).to_string()
}

/// An agent that offers `refused` keys, then the granted one, whose fingerprint comes back.
async fn agent(dir: &Path, name: &str, refused: usize) -> (Ended, PathBuf, String) {
    let socket = dir.join(format!("{name}.sock"));
    let agent = Ended(Command::new("ssh-agent").arg("-D").arg("-a").arg(&socket).stdout(Stdio::null()).spawn().unwrap());
    wait_for(&socket).await;
    let mut granted = String::new();
    for n in 0..=refused {
        let path = dir.join(format!("{name}-{n}"));
        granted = new_key(&path);
        assert!(Command::new("ssh-add").arg("-q").arg(&path).env("SSH_AUTH_SOCK", &socket).status().unwrap().success());
    }
    (agent, socket, granted)
}

#[tokio::test(flavor = "multi_thread")]
async fn openssh_logins_with_refused_agent_keys_and_as_vs_code_does() {
    let dir = tempfile::tempdir().unwrap();
    let guest = dir.path().join("guest.sock");
    let _guest = ortam_testkit::Guest::spawn(
        Command::new(ortam_testkit::program("ortam-guest"))
            .arg("--unix-socket")
            .arg(&guest)
            .arg("--cred-root")
            .arg(dir.path().join("creds")),
    );
    wait_for(&guest).await;

    let (_two, two_refused, granted_after_two) = agent(dir.path(), "two", 2).await;
    let (_many, many_refused, granted_after_many) = agent(dir.path(), "many", 29).await;
    let (_too_many, too_many_refused, granted_after_too_many) = agent(dir.path(), "too-many", MAX_REFUSED_OFFERS).await;

    let sandbox_id = Uuid::new_v4();
    let authorizer = Arc::new(Granted {
        sandbox_id,
        keys: Mutex::new(BTreeSet::from([granted_after_two, granted_after_many, granted_after_too_many])),
        guest: guest.clone(),
        checks: AtomicUsize::new(0),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(SshServerState {
        authorizer: authorizer.clone(),
        active: Arc::new(ActiveConnections::default()),
        verify_interval: Duration::from_secs(60),
        partition_grace: Duration::from_secs(60),
        login_grace: Duration::from_secs(30),
    });
    let config = DynamicSshConfig::new(build_russh_config(generate_ed25519_key().unwrap(), None));
    tokio::spawn(serve_listener_dynamic(listener, config, state));

    let ssh = |agent: &Path, options: &[&str], remote: &str, stdin: &'static str| {
        let mut command = Command::new("ssh");
        command
            .args(["-F", "/dev/null", "-p", &port.to_string(), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"])
            // Only the agent's keys: with an identity file named, the user's own are not tried.
            .args(["-o", "IdentityFile=/nonexistent/ortam-test-key"])
            .args(options)
            .arg(format!("{sandbox_id}@127.0.0.1"))
            .arg(remote)
            .env("SSH_AUTH_SOCK", agent)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        tokio::task::spawn_blocking(move || -> Output {
            let mut child = command.spawn().unwrap();
            child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
            child.wait_with_output().unwrap()
        })
    };
    let said = |out: &Output| (String::from_utf8_lossy(&out.stdout).trim().to_owned(), String::from_utf8_lossy(&out.stderr).into_owned());

    let out = ssh(&two_refused, &[], "echo LOGGED_IN_AFTER_TWO", "").await.unwrap();
    assert_eq!(said(&out).0, "LOGGED_IN_AFTER_TWO", "stderr={}", said(&out).1);
    let out = ssh(&many_refused, &[], "echo LOGGED_IN_AFTER_29", "").await.unwrap();
    assert_eq!(said(&out).0, "LOGGED_IN_AFTER_29", "stderr={}", said(&out).1);

    // Each refused key was asked about, and nothing after the last refusal: neither the key
    // OpenSSH offers next nor its signed login.
    let checks_before = authorizer.checks.load(Ordering::SeqCst);
    let out = ssh(&too_many_refused, &[], "echo NOT_REACHED", "").await.unwrap();
    assert!(!out.status.success());
    assert!(said(&out).1.contains("Too many authentication attempts"), "stderr={}", said(&out).1);
    assert_eq!(authorizer.checks.load(Ordering::SeqCst) - checks_before, MAX_REFUSED_OFFERS);

    // As VS Code Remote-SSH: a dynamic forward, no PTY, and `bash` reading its script.
    let socks = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string();
    let out = ssh(&two_refused, &["-T", "-D", &socks, "-o", "ConnectTimeout=15"], "bash", "echo VS_CODE_LOGIN_OK; exit 0\n").await.unwrap();
    assert_eq!(said(&out).0, "VS_CODE_LOGIN_OK", "stderr={}", said(&out).1);
}
