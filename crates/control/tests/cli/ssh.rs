//! `ortam ssh-config` and `ortam ssh` with stock OpenSSH, against a real `ortam-ssh` endpoint
//! whose logins Control decides and whose sessions run in a real `ortam-guest`.

use super::*;
use ortam_proto::{SshAuthorizeReq, SshAuthorizeResp, SshVerifySessionReq, SshVerifySessionResp};

/// Asks Control whether a key may log in, as `ortam-node` does for its `ortam-ssh`, and
/// connects allowed sessions to one local `ortam-guest`.
struct AskControl {
    node: reqwest::Client,
    internal_url: String,
    guest_socket: String,
}

#[async_trait]
impl ortam_ssh::SshAuthorizer for AskControl {
    async fn authorize(
        &self,
        sandbox_id: Uuid,
        key_fingerprint: &str,
        public_key_openssh: &str,
    ) -> anyhow::Result<ortam_ssh::AuthDecision> {
        let answer: SshAuthorizeResp = self
            .node
            .post(format!("{}/internal/v1/ssh/authorize", self.internal_url))
            .json(&SshAuthorizeReq {
                sandbox_id,
                key_fingerprint: key_fingerprint.to_owned(),
                public_key: public_key_openssh.to_owned(),
            })
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(match answer.allowed {
            true => ortam_ssh::AuthDecision::Allowed {
                guest: tokio::net::UnixStream::connect(&self.guest_socket).await?,
                banner: None,
            },
            false => ortam_ssh::AuthDecision::Refused { reason: answer.reason },
        })
    }

    async fn verify_session(&self, sandbox_id: Uuid, key_fingerprint: &str) -> anyhow::Result<bool> {
        let answer: SshVerifySessionResp = self
            .node
            .post(format!("{}/internal/v1/ssh/verify", self.internal_url))
            .json(&SshVerifySessionReq { sandbox_id, key_fingerprint: key_fingerprint.to_owned() })
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(answer.valid)
    }
}

/// A child process killed when the test ends.
struct Killed(std::process::Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Runs a stock OpenSSH program with the user's `~/.ssh/config` (OpenSSH finds the home
/// directory in the user database, not in `HOME`, so the file is named).
async fn openssh(cli: &Cli, program: &str, args: &[&str]) -> Ran {
    openssh_in(cli, program, args, &[]).await
}

/// [`openssh`] with more in its environment, which the lookup OpenSSH runs inherits.
async fn openssh_in(cli: &Cli, program: &str, args: &[&str], env: &[(&str, String)]) -> Ran {
    let config = cli.home.path().join(".ssh/config");
    let out = tokio::time::timeout(
        Duration::from_secs(60),
        Tool::new(program)
            .arg("-F")
            .arg(&config)
            .args(["-o", "BatchMode=yes"])
            .args(args)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap())
            .env("HOME", cli.home.path())
            .env("USER", "tester")
            .envs(env.iter().map(|(name, value)| (name, value)))
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap_or_else(|_| panic!("{program} {args:?} did not end"))
    .unwrap();
    Ran {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

#[tokio::test]
async fn cli_ssh_config_lets_stock_openssh_reach_a_sandbox_by_name() {
    let c = TestCluster::start(0, 0).await;

    // One real SSH endpoint, as a node runs it: a host certificate signed by Control for the
    // address the node enrolled with, logins decided by Control, sessions in a real guest.
    let ssh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ssh_addr = ssh_listener.local_addr().unwrap().to_string();
    let node = CliNode::spawn(&c, "node-cli", &ssh_addr).await;
    let host_key = ortam_ssh::generate_ed25519_key().unwrap();
    let heartbeat: NodeHeartbeatResp = c
        .internal("node-cli", "/internal/v1/nodes/heartbeat")
        .json(&NodeHeartbeatReq {
            ssh_host_pubkey: Some(host_key.public_key().to_openssh().unwrap()),
            ..empty_heartbeat(1, None)
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let host_cert = russh::keys::Certificate::from_openssh(&heartbeat.signed_host_cert.expect("a host certificate")).unwrap();

    let guest_dir = tempfile::tempdir().unwrap();
    let guest_socket = guest_dir.path().join("guest.sock");
    let _guest = Killed(
        Command::new(ortam_testkit::program("ortam-guest"))
            .arg("--unix-socket")
            .arg(&guest_socket)
            .arg("--cred-root")
            .arg(guest_dir.path().join("creds"))
            .spawn()
            .unwrap(),
    );
    wait_for("the guest's socket", || async { guest_socket.exists() }).await;
    let state = Arc::new(ortam_ssh::SshServerState {
        authorizer: Arc::new(AskControl {
            node: c.creds("node-cli").http,
            internal_url: c.enroller.internal_url.clone(),
            guest_socket: guest_socket.display().to_string(),
        }),
        active: Arc::new(ortam_ssh::ActiveConnections::default()),
        verify_interval: Duration::from_secs(60),
        partition_grace: Duration::from_secs(60),
        login_grace: Duration::from_secs(30),
    });
    let ssh_config = ortam_ssh::DynamicSshConfig::new(ortam_ssh::build_russh_config(host_key, Some(host_cert)));
    tokio::spawn(async move {
        let _ = ortam_ssh::serve_listener_dynamic(ssh_listener, ssh_config, state).await;
    });

    // The user: logged in, with one SSH key, and a colleague's key already on the Sandbox.
    let cli = Cli::new();
    assert_eq!(cli.login(&c, &c.bootstrap_key).await.code, 0);
    cli.ok(&["fence-confirm", "--force", "node-1"]).await;
    cli.ok(&["fence-confirm", "--force", "node-2"]).await;
    let ssh_dir = cli.home.path().join(".ssh");
    let keygen = |name: &str| {
        let made = Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-q", "-C", name, "-f"])
            .arg(ssh_dir.join(name))
            .status()
            .unwrap();
        assert!(made.success());
        std::fs::read_to_string(ssh_dir.join(format!("{name}.pub"))).unwrap().trim().to_owned()
    };

    // Without a key, and without a terminal to ask at, nothing is generated.
    let dev = json_uuid(&cli.ok_json(&["create", "dev"]).await["id"]);
    let (_, said) = cli.refused(&["ssh", "dev", "--", "true"]).await;
    assert!(said.contains("no SSH key found") && said.contains("ssh-keygen -t ed25519"), "{said}");
    assert!(cli.refused(&["ssh-config"]).await.1.contains("no SSH key found"));
    assert!(!ssh_dir.exists(), "a key was generated without asking");

    std::fs::create_dir(&ssh_dir).unwrap();
    std::fs::set_permissions(&ssh_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mine = keygen("id_ed25519");
    let colleague = keygen("colleague");
    let access = c.url(&format!("/v1/sandboxes/{dev}/ssh-access"));
    let put = c.http.put(&access).json(&serde_json::json!({"keys": [{"user_id": "alice", "public_key": colleague}]}));
    assert_eq!(send(put).await.0, 200);

    // ssh-config writes ortam's own files and says which line ~/.ssh/config needs.
    let wrote = cli.ok(&["ssh-config"]).await;
    let managed = cli.config_dir().join("ssh/config");
    let include = format!("Include {}", managed.display());
    assert!(wrote.contains(&format!("\n  {include}\n")), "{wrote}");
    assert!(!ssh_dir.join("config").exists(), "~/.ssh/config was written without --write");
    assert_eq!(cli.ok(&["create", "hint", "--no-start"]).await.lines().last(), Some("Connect with: ortam ssh hint"));
    let wrote = cli.ok_json(&["ssh-config", "--write"]).await;
    assert_eq!((&wrote["included"], &wrote["include_line"]), (&serde_json::json!(true), &serde_json::json!(include)));
    assert_eq!(std::fs::read_to_string(ssh_dir.join("config")).unwrap(), format!("{include}\n"));
    cli.ok(&["ssh-config", "--write"]).await;
    assert_eq!(std::fs::read_to_string(ssh_dir.join("config")).unwrap(), format!("{include}\n"), "added once");
    assert_eq!(cli.ok(&["create", "hint2", "--no-start"]).await.lines().last(), Some("Connect with: ssh hint2.ortam"));

    let config = std::fs::read_to_string(&managed).unwrap();
    assert!(config.contains("Match host \"*.ortam,!*'*\" exec \"") && config.contains(" ssh-resolve --ssh-dir "), "{config}");
    assert!(config.contains("StrictHostKeyChecking yes"), "{config}");
    let (_, operator_ca) = send(c.http.get(c.url("/v1/cluster/ssh-host-ca"))).await;
    let known_hosts = cli.config_dir().join("ssh/known_hosts");
    let trusted = std::fs::read_to_string(&known_hosts).unwrap();
    let ca_key: Vec<&str> = operator_ca["public_key"].as_str().unwrap().split_whitespace().take(2).collect();
    assert!(trusted.ends_with(&format!("@cert-authority * {}\n", ca_key.join(" "))), "{trusted}");

    // Plain `ssh <name>.ortam`: OpenSSH has ortam look the Sandbox up, which registers the
    // user's key next to the colleague's; then it connects to the Sandbox's server itself
    // and verifies that server's certificate.
    let said = openssh(&cli, "ssh", &["dev.ortam", "echo", "REACHED_$((6*7))"]).await;
    assert_eq!((said.code, said.stdout.as_str()), (0, "REACHED_42\n"), "{}", said.stderr);
    let (host, port) = ssh_addr.rsplit_once(':').unwrap();
    assert_eq!(
        std::fs::read_to_string(cli.config_dir().join("ssh/hosts/dev.ortam")).unwrap(),
        format!("Host dev.ortam\n  HostName {host}\n  Port {port}\n  User {dev}\n")
    );
    let (_, granted) = send(c.http.get(&access)).await;
    let keys: Vec<(&str, &str)> = granted["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| (k["user_id"].as_str().unwrap(), k["public_key"].as_str().unwrap()))
        .collect();
    assert_eq!(keys.len(), 2, "{granted}");
    assert!(keys.contains(&("alice", colleague.as_str())) && keys.contains(&("tester", mine.as_str())), "{granted}");
    // A second login changes nothing.
    assert_eq!(openssh(&cli, "ssh", &["dev.ortam", "true"]).await.code, 0);
    assert_eq!(send(c.http.get(&access)).await.1["keys"].as_array().unwrap().len(), 2);
    // By id as well.
    assert_eq!(openssh(&cli, "ssh", &[&format!("{dev}.ortam"), "echo", "BY_ID"]).await.stdout, "BY_ID\n");

    // Files travel the same way.
    let payload = cli.home.path().join("payload.txt");
    let arrived = guest_dir.path().join("arrived.txt");
    std::fs::write(&payload, "ORTAM_SCP_PAYLOAD\n").unwrap();
    let copied = openssh(&cli, "scp", &[payload.to_str().unwrap(), &format!("dev.ortam:{}", arrived.display())]).await;
    assert_eq!(copied.code, 0, "{}", copied.stderr);
    assert_eq!(std::fs::read_to_string(&arrived).unwrap(), "ORTAM_SCP_PAYLOAD\n");

    // `ortam ssh` needs no ~/.ssh/config: it passes the same options itself.
    let direct = cli.run(&["ssh", "dev", "--", "-F", "none", "-o", "BatchMode=yes", "echo", "DIRECT"]).await;
    assert_eq!((direct.code, direct.stdout.as_str()), (0, "DIRECT\n"), "{}", direct.stderr);

    // A Stopped Sandbox is started for the login.
    cli.ok(&["stop", "dev"]).await;
    let starts = node.stub.start_calls.load(Ordering::SeqCst);
    let woken = openssh(&cli, "ssh", &["dev.ortam", "echo", "WOKEN"]).await;
    assert_eq!(woken.stdout, "WOKEN\n", "{}", woken.stderr);
    assert!(woken.stderr.contains("ortam: starting dev\n"), "{}", woken.stderr);
    assert_eq!(node.stub.start_calls.load(Ordering::SeqCst), starts + 1);
    assert_eq!(cli.ok_json(&["show", "dev"]).await["state"], "Running");

    // Several connections at once to a Stopped Sandbox (an editor opens more than one): one
    // starts it, the others wait for that start, and all of them get in.
    cli.ok(&["stop", "dev"]).await;
    node.stub.behavior.lock().unwrap().start_delay_ms = 1000;
    let by_id = format!("{dev}.ortam");
    let third = [by_id.as_str(), "echo", "THREE"];
    let together = tokio::join!(
        openssh(&cli, "ssh", &["dev.ortam", "echo", "ONE"]),
        openssh(&cli, "ssh", &["dev.ortam", "echo", "TWO"]),
        openssh(&cli, "ssh", &third),
    );
    for (reached, said) in [(&together.0, "ONE\n"), (&together.1, "TWO\n"), (&together.2, "THREE\n")] {
        assert_eq!((reached.code, reached.stdout.as_str()), (0, said), "{}", reached.stderr);
    }
    assert_eq!(node.stub.start_calls.load(Ordering::SeqCst), starts + 2, "started once");

    // When that one start fails, the connections that waited for it do not each try again. A
    // connection made after the failure does, so the start fails only once all three are seen
    // to be in it: one sent it, and the other two have asked for the Sandbox again and again
    // since. Each reaches the API by an address of its own that counts what it asks.
    cli.ok(&["stop", "dev"]).await;
    let fails = Arc::new(tokio::sync::Semaphore::new(0));
    {
        let mut behavior = node.stub.behavior.lock().unwrap();
        (behavior.start_hold, behavior.start_fail) = (Some(fails.clone()), true);
    }
    let key_file = cli.config_dir().join(format!("api-key-{}", key_id_of(&c.bootstrap_key))).display().to_string();
    let mut apis = Vec::new();
    for _ in 0..3 {
        apis.push(fakes::lossy_api(&c, |_, _| fakes::Lose::Nothing).await);
    }
    let env = |i: usize| [("ORTAM_API_URL", apis[i].0.clone()), ("ORTAM_API_KEY_FILE", key_file.clone())];
    let (env_0, env_1, env_2) = (env(0), env(1), env(2));
    let asked = |i: usize, what: String| apis[i].1.lock().unwrap().iter().filter(|(seen, _)| *seen == what).count();
    let all_in_the_start = || async {
        let waiting = (0..3).filter(|i| asked(*i, format!("GET /v1/sandboxes/{dev}")) >= 4).count();
        node.stub.start_calls.load(Ordering::SeqCst) == starts + 3 && waiting == 2
    };
    let together = tokio::join!(
        openssh_in(&cli, "ssh", &["dev.ortam", "echo", "MUST_NOT_RUN"], &env_0),
        openssh_in(&cli, "ssh", &["dev.ortam", "echo", "MUST_NOT_RUN"], &env_1),
        openssh_in(&cli, "ssh", &third, &env_2),
        async {
            wait_at_most(Duration::from_secs(45), "all three connections to be in the start", all_in_the_start).await;
            fails.add_permits(100);
        },
    );
    for refused in [&together.0, &together.1, &together.2] {
        assert!(refused.code != 0 && refused.stdout.is_empty(), "{}", refused.stderr);
    }
    assert_eq!(node.stub.start_calls.load(Ordering::SeqCst), starts + 3, "one failed start, not three");
    assert_eq!(cli.ok_json(&["show", "dev"]).await["state"], "Stopped");
    *node.stub.behavior.lock().unwrap() = StubNodeBehavior { stop_final_uploaded: true, ..Default::default() };
    cli.ok(&["start", "dev"]).await;

    // A Sandbox that never ran, and one made without ortam after the configuration was
    // written, are reached the same way at the first try.
    let fresh = json_uuid(&cli.ok_json(&["create", "fresh", "--no-start"]).await["id"]);
    let first = openssh(&cli, "ssh", &["fresh.ortam", "echo", "FRESH"]).await;
    assert_eq!((first.code, first.stdout.as_str()), (0, "FRESH\n"), "{}", first.stderr);
    assert_eq!(cli.ok_json(&["show", &fresh.to_string()]).await["state"], "Running");
    assert_eq!(c.create_sandbox(serde_json::json!({"name": "elsewhere", "size": "small"})).await.0, 201);
    assert_eq!(openssh(&cli, "ssh", &["elsewhere.ortam", "echo", "ELSEWHERE"]).await.stdout, "ELSEWHERE\n");
    // The lookup writes where the configuration's Include reads, also when its environment
    // (an editor's, say) names another configuration directory and carries the API settings.
    assert_eq!(c.create_sandbox(serde_json::json!({"name": "from-editor", "size": "small"})).await.0, 201);
    let other_dir = tempfile::tempdir().unwrap();
    let editor_env = [
        ("XDG_CONFIG_HOME", other_dir.path().display().to_string()),
        ("ORTAM_API_URL", c.base_url.clone()),
        ("ORTAM_API_KEY_FILE", cli.config_dir().join(format!("api-key-{}", key_id_of(&c.bootstrap_key))).display().to_string()),
    ];
    let reached = openssh_in(&cli, "ssh", &["from-editor.ortam", "echo", "EDITOR"], &editor_env).await;
    assert_eq!((reached.code, reached.stdout.as_str()), (0, "EDITOR\n"), "{}", reached.stderr);
    assert!(cli.config_dir().join("ssh/hosts/from-editor.ortam").exists());
    assert_eq!(std::fs::read_dir(other_dir.path()).unwrap().count(), 0, "nothing is written elsewhere");

    // `known_hosts` is written from the cluster's CA at every lookup: a file left by another
    // cluster, or changed, is put right before OpenSSH reads it.
    let other_ca_key = ortam_ssh::generate_ed25519_key().unwrap();
    let other_ca = other_ca_key.public_key().to_openssh().unwrap();
    std::fs::write(&known_hosts, format!("@cert-authority * {other_ca}\n")).unwrap();
    assert_eq!(openssh(&cli, "ssh", &["dev.ortam", "true"]).await.code, 0);
    assert_eq!(std::fs::read_to_string(&known_hosts).unwrap(), trusted);

    // A server that cannot show a certificate from the cluster's CA is refused, and nothing
    // asks to trust it anyway. Here: a second SSH endpoint at the Sandbox server's address
    // whose certificate is from another CA, and that would let the user in.
    let rogue_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rogue_port = rogue_listener.local_addr().unwrap().port().to_string();
    let rogue_key = ortam_ssh::generate_ed25519_key().unwrap();
    let rogue_cert = ortam_ssh::sign_host_cert(
        &other_ca_key,
        rogue_key.public_key(),
        "rogue",
        &["127.0.0.1".to_owned()],
        Duration::from_secs(3600),
    )
    .unwrap();
    let rogue_state = Arc::new(ortam_ssh::SshServerState {
        authorizer: Arc::new(AskControl {
            node: c.creds("node-cli").http,
            internal_url: c.enroller.internal_url.clone(),
            guest_socket: guest_socket.display().to_string(),
        }),
        active: Arc::new(ortam_ssh::ActiveConnections::default()),
        verify_interval: Duration::from_secs(60),
        partition_grace: Duration::from_secs(60),
        login_grace: Duration::from_secs(30),
    });
    let rogue_config = ortam_ssh::DynamicSshConfig::new(ortam_ssh::build_russh_config(rogue_key, Some(rogue_cert)));
    tokio::spawn(async move {
        let _ = ortam_ssh::serve_listener_dynamic(rogue_listener, rogue_config, rogue_state).await;
    });
    let to_rogue = format!("Port={rogue_port}");
    let refused = openssh(&cli, "ssh", &["-o", &to_rogue, "dev.ortam", "echo", "MUST_NOT_RUN"]).await;
    assert_ne!(refused.code, 0);
    assert_eq!(refused.stdout, "");
    assert!(refused.stderr.contains("Host key verification failed"), "{}", refused.stderr);
    // The rogue endpoint does work for a client that trusts its CA: the refusal above was
    // the host check and nothing else.
    let rogue_known_hosts = cli.home.path().join("rogue_known_hosts");
    std::fs::write(&rogue_known_hosts, format!("@cert-authority * {other_ca}\n")).unwrap();
    let trusting = format!("UserKnownHostsFile={}", rogue_known_hosts.display());
    let reached = openssh(&cli, "ssh", &["-o", &to_rogue, "-o", &trusting, "dev.ortam", "echo", "ROGUE"]).await;
    assert_eq!((reached.code, reached.stdout.as_str()), (0, "ROGUE\n"), "{}", reached.stderr);

    // A Lost Sandbox whose server is gone is not brought back by a login, a command or a
    // plain start: that would roll it back without anyone having asked. Each says what
    // bringing it back means and how to do it; only `start --recover` does it.
    cli.ok(&["stop", "fresh"]).await;
    let saved_at = cli.ok_json(&["show", "fresh"]).await["restore_point"]["captured_at"].as_str().unwrap().to_owned();
    let lost = sqlx::query(
        "UPDATE sandboxes SET state = 'Lost', recovery_state = 'rollback_to_restore_point'
         WHERE name IN ('fresh', 'hint')",
    )
    .execute(&c.db)
    .await
    .unwrap();
    assert_eq!(lost.rows_affected(), 2);
    let starts = node.stub.start_calls.load(Ordering::SeqCst);
    let explained = format!(
        "ortam: fresh is Lost: its server failed. `ortam start fresh --recover` brings it back as it was saved at {saved_at}; later changes are gone\n"
    );
    let login = openssh(&cli, "ssh", &["fresh.ortam", "echo", "MUST_NOT_RUN"]).await;
    assert!(login.code != 0 && login.stdout.is_empty() && login.stderr.contains(&explained), "{}", login.stderr);
    let (_, said) = cli.refused(&["ssh", "fresh", "--", "echo", "MUST_NOT_RUN"]).await;
    assert_eq!(said, explained);
    let (code, said) = cli.refused(&["start", "fresh"]).await;
    assert_eq!((code, said.as_str()), (1, explained.as_str()));
    let (code, said) = cli.refused(&["exec", "fresh", "true"]).await;
    assert_eq!((code, said.as_str()), (125, explained.as_str()));
    let (_, said) = cli.refused(&["start", "hint"]).await;
    assert_eq!(said, "ortam: hint is Lost: its server failed. `ortam start hint --recover` brings it back empty: it was never saved\n");
    assert_eq!(node.stub.start_calls.load(Ordering::SeqCst), starts, "nothing was started");
    assert_eq!(cli.ok_json(&["show", "fresh"]).await["state"], "Lost");
    let recovered = cli.run(&["start", "fresh", "--recover"]).await;
    assert_eq!((recovered.code, recovered.stdout.as_str()), (0, "fresh is Running\n"));
    assert_eq!(recovered.stderr, format!("ortam: fresh was Lost; it is back as it was saved at {saved_at}; later changes are gone.\n"));
    let recovered = cli.run(&["start", "hint", "--recover"]).await;
    assert_eq!(recovered.stderr, "ortam: hint was Lost; it is back empty: it was never saved.\n");
    // With --recover a Sandbox that is not Lost just starts, and says nothing more.
    let running = cli.run(&["start", "fresh", "--recover"]).await;
    assert_eq!((running.code, running.stdout.as_str(), running.stderr.as_str()), (0, "fresh is Running\n", ""));
    assert_eq!(openssh(&cli, "ssh", &["fresh.ortam", "echo", "BACK"]).await.stdout, "BACK\n");

    // A Lost Sandbox whose own disk is intact on its server loses nothing by starting: a
    // login starts it like a Stopped one, and so does a plain start, which says what it did.
    let lose_with_intact_disk = "UPDATE sandboxes SET state = 'Lost', recovery_state = 'local_disk_intact',
                                        local_ahead_of_s3 = true, local_ahead_generation = authoritative_generation
                                 WHERE name = 'fresh'";
    cli.ok(&["stop", "fresh"]).await;
    assert_eq!(sqlx::query(lose_with_intact_disk).execute(&c.db).await.unwrap().rows_affected(), 1);
    let back = openssh(&cli, "ssh", &["fresh.ortam", "echo", "INTACT"]).await;
    assert_eq!((back.code, back.stdout.as_str()), (0, "INTACT\n"), "{}", back.stderr);
    assert!(back.stderr.contains("ortam: fresh was Lost; it started from its own disk, with everything on it.\n"), "{}", back.stderr);
    cli.ok(&["stop", "fresh"]).await;
    assert_eq!(sqlx::query(lose_with_intact_disk).execute(&c.db).await.unwrap().rows_affected(), 1);
    let back = cli.run(&["start", "fresh"]).await;
    assert_eq!((back.code, back.stdout.as_str()), (0, "fresh is Running\n"), "{}", back.stderr);
    assert_eq!(back.stderr, "ortam: fresh was Lost; it started from its own disk, with everything on it.\n");

    // A name that is no Sandbox, and a Sandbox that is gone: the lookup says why, and the
    // block an earlier connection left is not used.
    let unknown = openssh(&cli, "ssh", &["nope.ortam", "true"]).await;
    assert_ne!(unknown.code, 0);
    assert!(unknown.stderr.contains("ortam: no Sandbox is named 'nope' in your organization"), "{}", unknown.stderr);
    cli.ok(&["rm", "fresh"]).await;
    assert!(cli.config_dir().join("ssh/hosts/fresh.ortam").exists());
    let gone = openssh(&cli, "ssh", &["fresh.ortam", "echo", "MUST_NOT_RUN"]).await;
    assert_ne!(gone.code, 0);
    assert_eq!(gone.stdout, "");
    assert!(gone.stderr.contains("ortam: no Sandbox is named 'fresh'"), "{}", gone.stderr);
    let gone = openssh(&cli, "ssh", &[&format!("{fresh}.ortam"), "echo", "MUST_NOT_RUN"]).await;
    assert!(gone.code != 0 && gone.stderr.contains(&format!("ortam: {fresh} is deleted")), "{}", gone.stderr);

    // Hosts that are not Sandboxes are not looked up, and are configured as before.
    let other = openssh(&cli, "ssh", &["-G", "example.com"]).await;
    assert!(other.stdout.contains("\nhostname example.com\n") && !other.stderr.contains("ortam"), "{}", other.stderr);
    assert!(!other.stdout.contains(&cli.config_dir().join("ssh/known_hosts").display().to_string()));

    // No command line of the SSH configuration, and nothing printed, holds the API key.
    let secret = secret_of(&c.bootstrap_key);
    assert!(!std::fs::read_to_string(&managed).unwrap().contains(secret));
    assert!(!cli.printed.lock().unwrap().contains(secret));
}
