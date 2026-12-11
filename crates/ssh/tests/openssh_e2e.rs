//! The stock OpenSSH client against `ortam-ssh` and a real `ortam-guest`, end to end:
//! 1. The host certificate verifies against the cluster's SSH host CA (`@cert-authority`,
//!    `StrictHostKeyChecking=yes`).
//! 2. A granted key reaches each of its Sandboxes by that Sandbox's id; a key without a grant
//!    is refused.
//! 3. `exec`, an interactive PTY (`-tt`), `sftp` and `-L` port forwarding work.
//! 4. 32 sessions started concurrently share one `ControlMaster` connection, as VS Code
//!    Remote-SSH uses it.
//! 5. Revoking a key ends its open connection within two seconds of the revocation's return.
//! 6. While Control is unreachable an open session goes on, within the grace period, and new
//!    logins are refused.

use anyhow::Result;
use async_trait::async_trait;
use ortam_ssh::{
    ActiveConnections, AuthDecision, DynamicSshConfig, SshAuthorizer,
    SshServerState, build_russh_config, generate_ed25519_key, serve_listener_dynamic,
    sign_host_cert,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

/// Short, so the test can wait it out.
const LOGIN_GRACE: Duration = Duration::from_secs(2);

struct MockControl {
    /// sandbox_id -> (the guest agent's socket, allowed_fingerprints)
    sandboxes: Mutex<BTreeMap<Uuid, (PathBuf, BTreeSet<String>)>>,
    control_down: AtomicBool,
    /// A Sandbox that is Stopped: a login starts it, and is answered when the Start is done.
    stopped: Uuid,
}

/// How long the Start of the Stopped Sandbox takes: well past the login deadline.
const START_TAKES: Duration = Duration::from_secs(5);

#[async_trait]
impl SshAuthorizer for MockControl {
    async fn authorize(
        &self,
        sandbox_id: Uuid,
        key_fingerprint: &str,
        _public_key_openssh: &str,
    ) -> Result<AuthDecision> {
        if self.control_down.load(Ordering::SeqCst) {
            anyhow::bail!("simulated Control outage");
        }
        let allowed = self.sandboxes.lock().unwrap().get(&sandbox_id).filter(|(_, keys)| keys.contains(key_fingerprint)).map(|(guest, _)| guest.clone());
        if let Some(guest) = allowed {
            if sandbox_id == self.stopped {
                tokio::time::sleep(START_TAKES).await;
            }
            return Ok(AuthDecision::Allowed {
                guest: tokio::net::UnixStream::connect(guest).await?,
                banner: None,
            });
        }
        Ok(AuthDecision::Refused {
            reason: Some("unauthorized".into()),
        })
    }

    async fn verify_session(&self, sandbox_id: Uuid, key_fingerprint: &str) -> Result<bool> {
        if self.control_down.load(Ordering::SeqCst) {
            anyhow::bail!("simulated Control outage");
        }
        let guard = self.sandboxes.lock().unwrap();
        Ok(guard
            .get(&sandbox_id)
            .is_some_and(|(_, keys)| keys.contains(key_fingerprint)))
    }
}

/// Relays guest connections from `listen` to the guest at `guest`, delivering each exit report
/// 300 ms late: long enough for a client to act on the end of the output first. The answer to
/// a revocation is 300 ms later still: by then the client whose session was killed has left.
async fn relay_with_late_exit(listen: std::path::PathBuf, guest: std::path::PathBuf) {
    use ortam_proto::vsock::{FrameKind, GuestResp, read_frame, write_frame};
    let listener = tokio::net::UnixListener::bind(&listen).unwrap();
    while let Ok((host, _)) = listener.accept().await {
        let Ok(guest) = tokio::net::UnixStream::connect(&guest).await else {
            return;
        };
        let (mut from_host, mut to_host) = host.into_split();
        let (mut from_guest, mut to_guest) = guest.into_split();
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut from_host, &mut to_guest).await;
        });
        tokio::spawn(async move {
            while let Ok(Some(frame)) = read_frame(&mut from_guest).await {
                // Exit reports and the answer to a revocation are each held back.
                let is_held_back = frame.kind == FrameKind::Control
                    && matches!(
                        frame.decode_control::<GuestResp>(),
                        Ok(GuestResp::StreamExit { .. } | GuestResp::RevokeAck { .. })
                    );
                if is_held_back {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
                if write_frame(&mut to_host, &frame).await.is_err() {
                    break;
                }
            }
        });
    }
}

#[tokio::test]
async fn real_openssh_cert_multiplex_sftp_forward_revoke_and_outage() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Start `ortam-guest --unix-socket`.
    let guest_sock = dir.path().join("guest.sock");
    let _guest = ortam_testkit::Guest::spawn(
        Command::new(ortam_testkit::program("ortam-guest"))
            .arg("--unix-socket")
            .arg(&guest_sock)
            .arg("--cred-root")
            .arg(dir.path().join("creds")),
    );

    // Wait for the guest's socket: up to 30 s, since as root the guest starts in a cgroup and mount
    // namespace of its own, and under a loaded build that once took more than 2 s.
    for _ in 0..600 {
        if guest_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(guest_sock.exists(), "ortam-guest socket did not appear");

    // 2. The cluster's host CA and a node host key, signed as Control signs it: for the host
    //    of the address users dial.
    let ca_key = generate_ed25519_key().unwrap();
    let node_key = generate_ed25519_key().unwrap();
    let host_cert = sign_host_cert(
        &ca_key,
        node_key.public_key(),
        "node-1",
        &["127.0.0.1".into()],
        Duration::from_secs(3600),
    )
    .unwrap();

    // 3. A client key that is granted access and one that is not.
    let client_key = dir.path().join("id_client");
    let rogue_key = dir.path().join("id_rogue");
    assert!(
        Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-q", "-f"])
            .arg(&client_key)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-q", "-f"])
            .arg(&rogue_key)
            .status()
            .unwrap()
            .success()
    );
    let client_pub_str = std::fs::read_to_string(dir.path().join("id_client.pub")).unwrap();
    let client_pub = russh::keys::PublicKey::from_openssh(&client_pub_str).unwrap();
    let client_fp = client_pub
        .fingerprint(russh::keys::ssh_key::HashAlg::Sha256)
        .to_string();

    let sbx_a = Uuid::new_v4();
    let mut allowed = BTreeSet::new();
    allowed.insert(client_fp.clone());
    let mut sbx_map = BTreeMap::new();
    sbx_map.insert(
        sbx_a,
        (
            guest_sock.clone(),
            allowed,
        ),
    );
    // A second Sandbox: the same guest, reached through a relay that holds back every exit
    // report for a moment.
    let sbx_late_exit = Uuid::new_v4();
    let late_exit_sock = dir.path().join("late-exit.sock");
    tokio::spawn(relay_with_late_exit(
        late_exit_sock.clone(),
        guest_sock.clone(),
    ));
    sbx_map.insert(
        sbx_late_exit,
        (
            late_exit_sock.clone(),
            BTreeSet::from([client_fp.clone()]),
        ),
    );
    let sbx_stopped = Uuid::new_v4();
    sbx_map.insert(sbx_stopped, (guest_sock.clone(), BTreeSet::from([client_fp.clone()])));
    let mock_ctrl = Arc::new(MockControl {
        sandboxes: Mutex::new(sbx_map),
        control_down: AtomicBool::new(false),
        stopped: sbx_stopped,
    });

    // 4. Start `ortam-ssh` on a free port.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // A known_hosts file with the `@cert-authority` line and the host pattern that
    // `GET /v1/cluster/ssh-host-ca` gives for this address.
    let known_hosts = dir.path().join("known_hosts");
    std::fs::write(
        &known_hosts,
        format!(
            "@cert-authority [127.0.0.1]:{port} {}\n",
            ca_key.public_key().to_openssh().unwrap()
        ),
    )
    .unwrap();
    let active = Arc::new(ActiveConnections::default());
    let state = Arc::new(SshServerState {
        authorizer: mock_ctrl.clone(),
        active: active.clone(),
        verify_interval: Duration::from_millis(250),
        partition_grace: Duration::from_secs(30),
        login_grace: LOGIN_GRACE,
    });
    let dyn_cfg = DynamicSshConfig::new(build_russh_config(node_key.clone(), Some(host_cert)));
    let srv_cfg = dyn_cfg.clone();
    let srv = tokio::spawn(async move {
        let _ = serve_listener_dynamic(listener, srv_cfg, state).await;
    });

    let base_ssh_args = |key_path: &std::path::Path| -> Vec<String> {
        vec![
            "-p".into(),
            port.to_string(),
            "-i".into(),
            key_path.to_string_lossy().into_owned(),
            "-o".into(),
            "StrictHostKeyChecking=yes".into(),
            "-o".into(),
            format!("UserKnownHostsFile={}", known_hosts.display()),
            "-o".into(),
            "BatchMode=yes".into(),
            "-o".into(),
            "IdentitiesOnly=yes".into(),
        ]
    };

    // TEST 1: the host certificate verifies and exec works.
    eprintln!(">> TEST 1: exec");
    let mut args = base_ssh_args(&client_key);
    args.push(format!("{sbx_a}@127.0.0.1"));
    args.push("echo ORTAM_SSH_CERT_OK".into());
    let out =
        tokio::task::spawn_blocking(move || Command::new("ssh").args(&args).output().unwrap())
            .await
            .unwrap();
    assert!(
        out.status.success(),
        "ssh exec failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "ORTAM_SSH_CERT_OK"
    );

    // TEST 1b: a login to a Stopped Sandbox waits for its Start, past the login deadline.
    eprintln!(">> TEST 1b: a login waits for the Sandbox to start");
    assert!(START_TAKES > LOGIN_GRACE * 2);
    let mut wargs = base_ssh_args(&client_key);
    wargs.push(format!("{sbx_stopped}@127.0.0.1"));
    wargs.push("echo STARTED_AND_LOGGED_IN".into());
    let asked = std::time::Instant::now();
    let wout = tokio::task::spawn_blocking(move || Command::new("ssh").args(&wargs).output().unwrap()).await.unwrap();
    assert_eq!(String::from_utf8_lossy(&wout.stdout).trim(), "STARTED_AND_LOGGED_IN", "stderr={}", String::from_utf8_lossy(&wout.stderr));
    assert!(asked.elapsed() >= START_TAKES, "{:?}", asked.elapsed());

    // TEST 1a: a connection that never authenticates is closed at the login deadline, and an
    // authenticated session outlives it.
    eprintln!(">> TEST 1a: login deadline");
    let connected = std::time::Instant::now();
    let mut silent = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut largs = base_ssh_args(&client_key);
    largs.push(format!("{sbx_a}@127.0.0.1"));
    largs.push(format!(
        "sleep {}; echo OUTLIVED_LOGIN_DEADLINE",
        (LOGIN_GRACE * 2).as_secs()
    ));
    let long_session =
        tokio::task::spawn_blocking(move || Command::new("ssh").args(&largs).output().unwrap());
    let closed = tokio::time::timeout(LOGIN_GRACE * 4, async {
        let mut buf = [0u8; 4096];
        // The server's identification string and key exchange offer come first.
        while silent.read(&mut buf).await.is_ok_and(|n| n > 0) {}
    })
    .await;
    assert!(
        closed.is_ok(),
        "a connection that never authenticated was left open"
    );
    assert!(
        connected.elapsed() >= LOGIN_GRACE,
        "closed early, after {:?}",
        connected.elapsed()
    );
    let lout = long_session.await.unwrap();
    assert_eq!(
        String::from_utf8_lossy(&lout.stdout).trim(),
        "OUTLIVED_LOGIN_DEADLINE",
        "stderr={}",
        String::from_utf8_lossy(&lout.stderr)
    );

    // TEST 1b: a command killed by SIGKILL does not report exit status 0.
    eprintln!(">> TEST 1b: sigkill");
    let mut kargs = base_ssh_args(&client_key);
    kargs.push(format!("{sbx_a}@127.0.0.1"));
    kargs.push("kill -9 $$".into());
    let kout =
        tokio::task::spawn_blocking(move || Command::new("ssh").args(&kargs).output().unwrap())
            .await
            .unwrap();
    assert!(
        !kout.status.success(),
        "a command killed by SIGKILL reported exit status 0"
    );

    // TEST 1c: a renewed host certificate is served without a restart.
    eprintln!(">> TEST 1c: cert hot-reload");
    let renewed_cert = sign_host_cert(
        &ca_key,
        node_key.public_key(),
        "node-1-renewed",
        &["127.0.0.1".into()],
        Duration::from_secs(7200),
    )
    .unwrap();
    dyn_cfg.swap(build_russh_config(node_key, Some(renewed_cert)));
    let mut hargs = base_ssh_args(&client_key);
    hargs.push(format!("{sbx_a}@127.0.0.1"));
    hargs.push("echo RENEWED_CERT_OK".into());
    let hout =
        tokio::task::spawn_blocking(move || Command::new("ssh").args(&hargs).output().unwrap())
            .await
            .unwrap();
    assert!(
        hout.status.success() && String::from_utf8_lossy(&hout.stdout).trim() == "RENEWED_CERT_OK",
        "hot-reloaded cert failed: {}",
        String::from_utf8_lossy(&hout.stderr)
    );

    // TEST 1d: a file transfer with `sftp -b`.
    eprintln!(">> TEST 1d: sftp");
    let sftp_src = dir.path().join("sftp_in.txt");
    // Where the session writes: as root the guest runs it as the Sandbox's developer, uid and
    // gid 1000 (crates/guest/src/pty.rs), who may not enter the test's own directory, nor a
    // TMPDIR of root's own.
    // SAFETY: no arguments.
    let as_root = unsafe { libc::geteuid() } == 0;
    let sftp_dir = if as_root { tempfile::tempdir_in("/tmp") } else { tempfile::tempdir() }.unwrap();
    if as_root {
        std::os::unix::fs::chown(sftp_dir.path(), Some(1000), Some(1000)).unwrap();
    }
    let sftp_dst = sftp_dir.path().join("sftp_out.txt");
    let sftp_batch = dir.path().join("sftp.batch");
    std::fs::write(&sftp_src, "ORTAM_SFTP_PAYLOAD_12345\n").unwrap();
    std::fs::write(
        &sftp_batch,
        format!("put {} {}\n", sftp_src.display(), sftp_dst.display()),
    )
    .unwrap();
    let sftp_key = client_key.clone();
    let sftp_kh = known_hosts.clone();
    let sftp_b = sftp_batch.clone();
    let sftp_out = tokio::task::spawn_blocking(move || {
        Command::new("sftp")
            .args([
                "-P",
                &port.to_string(),
                "-i",
                &sftp_key.to_string_lossy(),
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                &format!("UserKnownHostsFile={}", sftp_kh.display()),
                "-o",
                "BatchMode=yes",
                "-o",
                "IdentitiesOnly=yes",
                "-b",
                &sftp_b.to_string_lossy(),
                &format!("{sbx_a}@127.0.0.1"),
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        sftp_out.status.success()
            && std::fs::read_to_string(&sftp_dst).unwrap_or_default()
                == "ORTAM_SFTP_PAYLOAD_12345\n",
        "sftp put failed: stderr={}",
        String::from_utf8_lossy(&sftp_out.stderr)
    );

    // TEST 1e: a command that reads its stdin late still receives all of an input larger than
    // the SSH window, through the flow control between client and guest.
    eprintln!(">> TEST 1e: slow stdin consumer (3 MiB)");
    let mut slow_args = base_ssh_args(&client_key);
    slow_args.push(format!("{sbx_a}@127.0.0.1"));
    slow_args.push("sleep 0.4; wc -c".into());
    let slow_out = tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let mut child = Command::new("ssh")
            .args(&slow_args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        // 3 MiB, more than the 1 MiB SSH window.
        let payload = vec![b'X'; 3 * 1024 * 1024];
        stdin.write_all(&payload).unwrap();
        drop(stdin);
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    assert!(
        slow_out.status.success() && String::from_utf8_lossy(&slow_out.stdout).trim() == "3145728",
        "slow stdin consumer failed: status={:?} stdout={} stderr={}",
        slow_out.status,
        String::from_utf8_lossy(&slow_out.stdout),
        String::from_utf8_lossy(&slow_out.stderr)
    );

    // TEST 2: the key without a grant is refused.
    eprintln!(">> TEST 2: rogue key");
    let mut rargs = base_ssh_args(&rogue_key);
    rargs.push(format!("{sbx_a}@127.0.0.1"));
    rargs.push("echo SHOULD_FAIL".into());
    let rout =
        tokio::task::spawn_blocking(move || Command::new("ssh").args(&rargs).output().unwrap())
            .await
            .unwrap();
    assert!(!rout.status.success(), "the key without a grant was let in");

    // TEST 3: a PTY session (`-tt`).
    eprintln!(">> TEST 3: pty");
    let mut pargs = base_ssh_args(&client_key);
    pargs.push("-tt".into());
    pargs.push(format!("{sbx_a}@127.0.0.1"));
    pargs.push("test -t 0 && echo PTY_LIVE_OK".into());
    let pout =
        tokio::task::spawn_blocking(move || Command::new("ssh").args(&pargs).output().unwrap())
            .await
            .unwrap();
    assert!(
        pout.status.success() && String::from_utf8_lossy(&pout.stdout).contains("PTY_LIVE_OK"),
        "PTY failed: stdout={} stderr={}",
        String::from_utf8_lossy(&pout.stdout),
        String::from_utf8_lossy(&pout.stderr)
    );

    // TEST 4: `-L` local port forwarding (`direct-tcpip`).
    eprintln!(">> TEST 4: -L forward");
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = echo_listener.accept().await {
            let _ = s.write_all(b"FORWARD_OK\n").await;
            let _ = s.shutdown().await;
        }
    });
    let fwd_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_fwd_port = fwd_probe.local_addr().unwrap().port();
    drop(fwd_probe);

    let mut fargs = base_ssh_args(&client_key);
    fargs.push("-N".into());
    fargs.push("-L".into());
    fargs.push(format!("127.0.0.1:{local_fwd_port}:127.0.0.1:{echo_port}"));
    fargs.push(format!("{sbx_a}@127.0.0.1"));
    let mut fwd_proc = Command::new("ssh").args(&fargs).spawn().unwrap();
    let mut got = String::new();
    for _ in 0..40 {
        if let Ok(mut s) = tokio::net::TcpStream::connect(("127.0.0.1", local_fwd_port)).await {
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf).await;
            got = String::from_utf8_lossy(&buf).into_owned();
            if !got.is_empty() {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = fwd_proc.kill();
    let _ = fwd_proc.wait();
    echo_srv.abort();
    assert_eq!(got.trim(), "FORWARD_OK", "direct-tcpip -L forward failed");

    // TEST 5: ControlMaster multiplexing: 32 sessions started concurrently on one SSH
    // connection, as VS Code Remote-SSH opens them.
    eprintln!(">> TEST 5: 32 concurrent ControlMaster");
    let ctrl_sock = dir.path().join("cm.sock");
    let mut cm_args = base_ssh_args(&client_key);
    cm_args.extend([
        "-M".into(),
        "-N".into(),
        "-S".into(),
        ctrl_sock.to_string_lossy().into_owned(),
        format!("{sbx_a}@127.0.0.1"),
    ]);
    let mut cm_proc = Command::new("ssh").args(&cm_args).spawn().unwrap();
    for _ in 0..50 {
        if ctrl_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ctrl_sock.exists(), "ControlMaster socket did not appear");

    let mut mux_futs = Vec::new();
    for i in 0..32 {
        let cs = ctrl_sock.clone();
        let target = format!("{sbx_a}@127.0.0.1");
        let port_s = port.to_string();
        mux_futs.push(tokio::task::spawn_blocking(move || {
            let o = Command::new("ssh")
                .args([
                    "-S",
                    &cs.to_string_lossy(),
                    "-p",
                    &port_s,
                    &target,
                    &format!("sleep 0.15; echo MUX_{i}"),
                ])
                .output()
                .unwrap();
            assert!(
                o.status.success()
                    && String::from_utf8_lossy(&o.stdout).trim() == format!("MUX_{i}"),
                "mux channel {i} failed: {}",
                String::from_utf8_lossy(&o.stderr)
            );
        }));
    }
    for f in mux_futs {
        f.await.unwrap();
    }

    // TEST 5b: the exit status reaches a multiplexed client however long after the end of the
    // output the guest reports it. A multiplexed session has no input left, so the master
    // closes the channel as soon as it is told the output ended; that must not come before the
    // exit status. (With the usual gap of microseconds this failed one of the 32 channels above
    // now and then.)
    eprintln!(">> TEST 5b: exit status reported late");
    let late_ctrl_sock = dir.path().join("cm-late.sock");
    let mut late_cm_args = base_ssh_args(&client_key);
    late_cm_args.extend([
        "-M".into(),
        "-N".into(),
        "-S".into(),
        late_ctrl_sock.to_string_lossy().into_owned(),
        format!("{sbx_late_exit}@127.0.0.1"),
    ]);
    let mut late_cm_proc = Command::new("ssh").args(&late_cm_args).spawn().unwrap();
    for _ in 0..50 {
        if late_ctrl_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        late_ctrl_sock.exists(),
        "ControlMaster socket did not appear"
    );
    let late_args = [
        "-S".to_owned(),
        late_ctrl_sock.to_string_lossy().into_owned(),
        "-p".to_owned(),
        port.to_string(),
        format!("{sbx_late_exit}@127.0.0.1"),
        "echo LATE_EXIT; exit 7".to_owned(),
    ];
    let late =
        tokio::task::spawn_blocking(move || Command::new("ssh").args(&late_args).output().unwrap())
            .await
            .unwrap();
    let _ = late_cm_proc.kill();
    let _ = late_cm_proc.wait();
    assert_eq!(
        (
            late.status.code(),
            String::from_utf8_lossy(&late.stdout).trim()
        ),
        (Some(7), "LATE_EXIT"),
        "stderr={}",
        String::from_utf8_lossy(&late.stderr)
    );

    // TEST 6: with Control unreachable, the open ControlMaster session goes on and a new login
    // is refused.
    eprintln!(">> TEST 6: Control outage");
    mock_ctrl.control_down.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(400)).await;
    // The open ControlMaster still works.
    let cs_survive = ctrl_sock.clone();
    let target_s = format!("{sbx_a}@127.0.0.1");
    let port_s = port.to_string();
    let o_surv = tokio::task::spawn_blocking(move || {
        Command::new("ssh")
            .args([
                "-S",
                &cs_survive.to_string_lossy(),
                "-p",
                &port_s,
                &target_s,
                "echo SURVIVED_CONTROL_OUTAGE",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        o_surv.status.success()
            && String::from_utf8_lossy(&o_surv.stdout).trim() == "SURVIVED_CONTROL_OUTAGE",
        "the open session did not survive the Control outage"
    );
    // A new login is refused while Control is down.
    let mut dargs = base_ssh_args(&client_key);
    dargs.push(format!("{sbx_a}@127.0.0.1"));
    dargs.push("echo SHOULD_FAIL_DOWN".into());
    let o_down =
        tokio::task::spawn_blocking(move || Command::new("ssh").args(&dargs).output().unwrap())
            .await
            .unwrap();
    assert!(
        !o_down.status.success(),
        "a new SSH login succeeded during the Control outage"
    );

    // TEST 7: Control is back and revokes the key: the open ControlMaster ends within 2 s of
    // the revocation's return.
    eprintln!(">> TEST 7: revoke");
    mock_ctrl.control_down.store(false, Ordering::SeqCst);
    let t_rev = std::time::Instant::now();
    mock_ctrl
        .sandboxes
        .lock()
        .unwrap()
        .get_mut(&sbx_a)
        .unwrap()
        .1
        .clear();
    let rev = active.revoke(sbx_a, Some(&client_fp)).await;
    assert!(
        rev.revoked_connections >= 1,
        "expected at least 1 active connection revoked"
    );
    assert!(
        rev.revocation_delivered,
        "revocation_delivered must be true"
    );
    assert!(rev.processes_ended, "processes_ended must be true");

    let exited_quickly = tokio::task::spawn_blocking(move || {
        for _ in 0..40 {
            if cm_proc.try_wait().unwrap().is_some() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = cm_proc.kill();
        false
    })
    .await
    .unwrap();
    assert!(
        exited_quickly,
        "the revoked ControlMaster did not end within 2 s"
    );
    assert!(t_rev.elapsed() < Duration::from_secs(3));

    // TEST 8: a revocation is not held up by a client that reads no output.
    eprintln!(">> TEST 8: revoke under output backpressure");
    mock_ctrl
        .sandboxes
        .lock()
        .unwrap()
        .get_mut(&sbx_a)
        .unwrap()
        .1
        .insert(client_fp.clone());
    let mut bp_args = base_ssh_args(&client_key);
    bp_args.push(format!("{sbx_a}@127.0.0.1"));
    bp_args.push("yes AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into());
    let mut bp_proc = Command::new("ssh")
        .args(&bp_args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    // Wait until that client is registered, and a moment more for its output to back up.
    let mut saw_conn = false;
    for _ in 0..40 {
        if active.connected_sandboxes().contains(&sbx_a) {
            saw_conn = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(saw_conn, "backpressure SSH client never registered");
    tokio::time::sleep(Duration::from_millis(250)).await;

    let t_bp = std::time::Instant::now();
    let rev_bp = tokio::time::timeout(
        Duration::from_secs(4),
        active.revoke(sbx_a, Some(&client_fp)),
    )
    .await
    .expect("the revocation stalled behind unread output");
    assert!(rev_bp.revoked_connections >= 1);
    assert!(rev_bp.revocation_delivered);
    assert!(t_bp.elapsed() < Duration::from_secs(3));
    assert!(active.connected_sandboxes().is_empty());

    // Read ssh's stdout to its end. The server has already shut the TCP connection down, so
    // `ssh` exits at once.
    let mut bp_stdout = bp_proc.stdout.take().unwrap();
    let bp_exited = tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut sink = [0u8; 8192];
        while bp_stdout.read(&mut sink).unwrap_or(0) > 0 {}
        for _ in 0..40 {
            if bp_proc.try_wait().unwrap().is_some() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = bp_proc.kill();
        false
    })
    .await
    .unwrap();
    assert!(
        bp_exited,
        "the SSH client with unread output survived the transport abort"
    );

    // TEST 9: the guest's answer to a revocation is read although the client has left. The
    // revocation kills the session; its exit reaches the client, which goes, 300 ms before
    // the guest's answer arrives.
    eprintln!(">> TEST 9: revocation answered after the client left");
    let mut late_args = base_ssh_args(&client_key);
    late_args.push(format!("{sbx_late_exit}@127.0.0.1"));
    late_args.push("sleep 600".into());
    let mut late_proc = Command::new("ssh")
        .args(&late_args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..40 {
        if active.connected_sandboxes().contains(&sbx_late_exit) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(active.connected_sandboxes().contains(&sbx_late_exit));
    // Time for the session's command to be running in the guest.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let t_late = std::time::Instant::now();
    let rev_late = active.revoke(sbx_late_exit, Some(&client_fp)).await;
    assert_eq!(rev_late.revoked_connections, 1);
    assert!(rev_late.revocation_delivered);
    assert!(
        rev_late.processes_ended,
        "the guest's answer was lost after {:?}",
        t_late.elapsed()
    );
    assert!(
        t_late.elapsed() < Duration::from_millis(1900),
        "{:?}",
        t_late.elapsed()
    );
    let _ = late_proc.kill();
    let _ = late_proc.wait();

    srv.abort();
}
