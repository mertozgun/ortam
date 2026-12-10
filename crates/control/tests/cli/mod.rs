//! The `ortam` command-line tool, run as a program against the real Control router.

mod fakes;
mod output;
mod ssh;

use super::*;
use axum::extract::{Path as AxumPath, Query};
use axum::routing::get;
use std::os::unix::fs::PermissionsExt as _;
use tokio::io::AsyncReadExt as _;
use tokio::io::AsyncWriteExt as _;
use tokio::process::Command as Tool;

/// The secret part of an API key (`ortam_<id>_<secret>`); it can hold `_` itself.
fn secret_of(key: &str) -> &str {
    key.splitn(3, '_').nth(2).expect("an API key")
}

/// The `ortam` program.
fn ortam() -> PathBuf {
    ortam_testkit::program("ortam")
}

/// One Execution's output on the stub node, and whether it has ended.
#[derive(Clone, Default)]
struct Spool {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    finished: bool,
}

/// What a stub node that keeps Execution output was asked to run, and the output it serves.
#[derive(Clone, Default)]
pub(crate) struct Spools {
    requests: Arc<Mutex<Vec<NodeExecReq>>>,
    output: Arc<Mutex<BTreeMap<Uuid, Spool>>>,
    /// Signalled when output is written or an Execution ends, for the reads that wait.
    news: Arc<tokio::sync::Notify>,
    /// How many output reads the node got, how many of them are waiting right now, and the
    /// `wait_ms` of each.
    reads: Arc<AtomicUsize>,
    waiting: Arc<AtomicUsize>,
    waits: Arc<Mutex<Vec<u64>>>,
    /// While not 0, the HTTP status the node fails every output read with.
    pub(crate) failing: Arc<std::sync::atomic::AtomicU16>,
    /// While a test holds it, the node keeps back its answers that it holds nothing of an
    /// Execution, decided before the wait; and how many such answers it has decided.
    gone_held: Arc<tokio::sync::RwLock<()>>,
    gone_answers: Arc<AtomicUsize>,
    /// While set, the node keeps the output of a Sandbox it was told to stop or delete, as a
    /// node does that has not cleaned up yet.
    slow_to_clean_up: Arc<AtomicBool>,
}

impl Spools {
    pub(crate) fn write(&self, exec_id: Uuid, stdout: &str, stderr: &str) {
        let mut output = self.output.lock().unwrap();
        let spool = output.entry(exec_id).or_default();
        spool.stdout.extend_from_slice(stdout.as_bytes());
        spool.stderr.extend_from_slice(stderr.as_bytes());
        self.news.notify_waiters();
    }

    /// The node holds nothing of `exec_id` any more: its disk was removed there, or newer output
    /// took its place. A real node then answers that it holds nothing of it.
    pub(crate) fn forget(&self, exec_id: Uuid) {
        self.output.lock().unwrap().remove(&exec_id);
    }

    /// Ends the output of `exec_id`, as a real node does when the command or its VM ends.
    fn end(&self, exec_id: Uuid) {
        self.output.lock().unwrap().entry(exec_id).or_default().finished = true;
        self.news.notify_waiters();
    }

    /// Ends the output of every Execution of `sandbox_id`: its VM is gone.
    fn end_all(&self, sandbox_id: Uuid) {
        let of_sandbox: Vec<Uuid> =
            self.requests.lock().unwrap().iter().filter(|req| req.sandbox_id == sandbox_id).map(|req| req.exec_id).collect();
        of_sandbox.into_iter().for_each(|exec_id| self.end(exec_id));
    }

    /// What the node was asked to run for `exec_id`, once Control has asked it: the
    /// Execution's row exists before the node hears of it.
    async fn launched(&self, exec_id: Uuid) -> NodeExecReq {
        let asked = || self.requests.lock().unwrap().iter().find(|req| req.exec_id == exec_id).cloned();
        wait_for("the launch to reach the node", || async { asked().is_some() }).await;
        asked().unwrap()
    }
}

async fn spool_exec(State(spools): State<Spools>, Json(req): Json<NodeExecReq>) -> Json<NodeExecStatusResp> {
    let exec_id = req.exec_id;
    // A real node makes the Execution's spool when it launches it.
    spools.output.lock().unwrap().entry(exec_id).or_default();
    spools.requests.lock().unwrap().push(req);
    Json(NodeExecStatusResp {
        exec_id,
        finished: false,
        outcome: None,
        exit_code: None,
        stdout_bytes: 0,
        stderr_bytes: 0,
        stdout_truncated: false,
        stderr_truncated: false,
    })
}

#[derive(serde::Deserialize)]
struct OutputQuery {
    stdout_offset: usize,
    stderr_offset: usize,
    limit: usize,
    wait_ms: u64,
}

/// Answers as `ortam-node` does: the bytes of both streams from their offsets, and with
/// `wait_ms`, only once there is output, the Execution has ended, or the time is over. An
/// Execution it holds nothing of is answered as such, at once.
async fn spool_output(
    State(spools): State<Spools>,
    AxumPath(exec_id): AxumPath<Uuid>,
    Query(q): Query<OutputQuery>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    use base64::Engine as _;
    spools.reads.fetch_add(1, Ordering::SeqCst);
    spools.waits.lock().unwrap().push(q.wait_ms);
    match spools.failing.load(Ordering::SeqCst) {
        0 => {}
        failure => return Err(StatusCode::from_u16(failure).unwrap()),
    }
    let give_up = tokio::time::Instant::now() + Duration::from_millis(q.wait_ms);
    loop {
        let mut news = std::pin::pin!(spools.news.notified());
        news.as_mut().enable();
        let spool = spools.output.lock().unwrap().get(&exec_id).cloned();
        let Some(spool) = spool else {
            spools.gone_answers.fetch_add(1, Ordering::SeqCst);
            let _held = spools.gone_held.read().await;
            return Err(StatusCode::GONE);
        };
        let piece = |all: &[u8], offset: usize| all[offset.min(all.len())..all.len().min(offset + q.limit)].to_vec();
        let (stdout, stderr) = (piece(&spool.stdout, q.stdout_offset), piece(&spool.stderr, q.stderr_offset));
        if stdout.is_empty() && stderr.is_empty() && !spool.finished {
            spools.waiting.fetch_add(1, Ordering::SeqCst);
            let woken = tokio::time::timeout_at(give_up, news).await.is_ok();
            spools.waiting.fetch_sub(1, Ordering::SeqCst);
            if woken {
                continue;
            }
        }
        let b64 = base64::engine::general_purpose::STANDARD;
        return Ok(Json(serde_json::json!({
            "stdout_b64": b64.encode(&stdout),
            "stderr_b64": b64.encode(&stderr),
            "stdout_next_offset": q.stdout_offset + stdout.len(),
            "stderr_next_offset": q.stderr_offset + stderr.len(),
            "stdout_total_bytes": spool.stdout.len(),
            "stderr_total_bytes": spool.stderr.len(),
            "finished": spool.finished,
        })));
    }
}

/// Ends the output of a Sandbox's Executions once the node has stopped or deleted it.
async fn end_output_with_the_vm(State(spools): State<Spools>, req: Request, next: Next) -> Response {
    let ends_vm = ["/internal/v1/sandboxes/stop", "/internal/v1/sandboxes/delete"].contains(&req.uri().path());
    let (parts, body) = req.into_parts();
    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    let sandbox_id = serde_json::from_slice::<serde_json::Value>(&body).ok().map(|req| req["sandbox_id"].clone());
    let response = next.run(Request::from_parts(parts, body.into())).await;
    if let (true, Some(sandbox_id), false) = (ends_vm, sandbox_id, spools.slow_to_clean_up.load(Ordering::SeqCst)) {
        spools.end_all(json_uuid(&sandbox_id));
    }
    response
}

/// A stub node like the cluster's two, which also keeps Execution output the way a real node
/// does, so `ortam exec` has something to read. Enrolled with `ssh_addr` as its SSH address.
pub(crate) struct CliNode {
    id: &'static str,
    pub(crate) stub: StubNodeState,
    pub(crate) spools: Spools,
}

impl CliNode {
    pub(crate) async fn spawn(c: &TestCluster, id: &'static str, ssh_addr: &str) -> Self {
        let (stub, spools) = (StubNodeState::new(id), Spools::default());
        let lifecycle = Router::new()
            .route("/internal/v1/sandboxes/start", post(stub_start))
            .route("/internal/v1/sandboxes/stop", post(stub_stop))
            .route("/internal/v1/sandboxes/snapshot", post(stub_snapshot))
            .route("/internal/v1/sandboxes/delete", post(stub_delete))
            .route("/internal/v1/executions/{id}/cancel", post(stub_cancel_exec))
            .with_state(stub.clone());
        let executions = Router::new()
            .route("/internal/v1/executions/run", post(spool_exec))
            .route("/internal/v1/executions/{id}/output", get(spool_output))
            .with_state(spools.clone());
        let app = lifecycle
            .merge(executions)
            .layer(middleware::from_fn_with_state(spools.clone(), end_output_with_the_vm))
            .layer(middleware::from_fn(only_control));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rpc_addr = listener.local_addr().unwrap().to_string();
        let token = cluster_ca::create_join_token(&c.db, id, &rpc_addr, ssh_addr).await.unwrap();
        let key = Arc::new(ortam_pki::generate_key().unwrap());
        let joined = c.enroller.join(&token, &key).await;
        assert_eq!(joined.status(), 200, "join {id}");
        let creds = c.enroller.creds(key, joined.json::<NodeJoinResp>().await.unwrap().certificate_pem);
        let _ = stub.control.set((creds.http.clone(), c.enroller.internal_url.clone()));
        let tls = ortam_pki::server_config(creds.tls.clone(), &c.enroller.ca_der, ClientCerts::Required).unwrap();
        tokio::spawn(ortam_pki::serve(listener, Some(tls), INTERNAL_LIMITS, app));
        c.nodes.lock().unwrap().insert(id.to_owned(), creds);
        c.heartbeat(id, vec![], vec![]).await;
        Self { id, stub, spools }
    }

    /// The node's report that an Execution ended, after which its output has ended too.
    pub(crate) async fn complete(&self, c: &TestCluster, exec_id: Uuid, outcome: &str, exit_code: Option<i32>) {
        let done = c
            .internal(self.id, &format!("/internal/v1/executions/{exec_id}/complete"))
            .json(&NodeExecStatusResp {
                exec_id,
                finished: true,
                outcome: Some(outcome.into()),
                exit_code,
                stdout_bytes: 0,
                stderr_bytes: 0,
                stdout_truncated: false,
                stderr_truncated: false,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(done.status(), 200);
        self.spools.end(exec_id);
    }
}

struct Ran {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Ran {
    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|e| panic!("not JSON ({e}): {}", self.stdout))
    }
}

/// One user's `ortam`: its own home directory, and nothing of the test's environment.
struct Cli {
    home: TempDir,
    env: Vec<(String, String)>,
    /// Everything `ortam` printed, to check that no secret is in it.
    printed: Mutex<String>,
}

impl Cli {
    fn new() -> Self {
        // Built, if it has to be, before a test measures anything.
        ortam();
        Self { home: tempfile::tempdir().unwrap(), env: Vec::new(), printed: Mutex::new(String::new()) }
    }

    fn config_dir(&self) -> PathBuf {
        self.home.path().join(".config/ortam")
    }

    fn tool(&self, args: &[&str]) -> Tool {
        let mut tool = Tool::new(ortam());
        tool.args(args)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap())
            .env("HOME", self.home.path())
            .env("USER", "tester")
            .envs(self.env.iter().cloned())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        tool
    }

    async fn finish(&self, child: tokio::process::Child) -> Ran {
        let out = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output())
            .await
            .expect("ortam ended within a minute")
            .unwrap();
        let ran = Ran {
            code: out.status.code().expect("ortam exited by itself"),
            stdout: String::from_utf8(out.stdout).unwrap(),
            stderr: String::from_utf8(out.stderr).unwrap(),
        };
        let mut printed = self.printed.lock().unwrap();
        printed.push_str(&ran.stdout);
        printed.push_str(&ran.stderr);
        ran
    }

    async fn run(&self, args: &[&str]) -> Ran {
        self.finish(self.tool(args).spawn().unwrap()).await
    }

    async fn run_with_stdin(&self, args: &[&str], stdin: &str) -> Ran {
        let mut child = self.tool(args).stdin(Stdio::piped()).spawn().unwrap();
        let mut pipe = child.stdin.take().unwrap();
        pipe.write_all(stdin.as_bytes()).await.unwrap();
        drop(pipe);
        self.finish(child).await
    }

    /// Runs a command that must succeed and returns what it printed.
    async fn ok(&self, args: &[&str]) -> String {
        let ran = self.run(args).await;
        assert_eq!(ran.code, 0, "ortam {args:?}: {}", ran.stderr);
        ran.stdout
    }

    async fn ok_json(&self, args: &[&str]) -> serde_json::Value {
        let mut with_json = args.to_vec();
        with_json.push("--json");
        let ran = self.run(&with_json).await;
        assert_eq!(ran.code, 0, "ortam {args:?}: {}", ran.stderr);
        ran.json()
    }

    /// Runs a command that must fail and returns its exit code and what it said.
    async fn refused(&self, args: &[&str]) -> (i32, String) {
        let ran = self.run(args).await;
        assert_ne!(ran.code, 0, "ortam {args:?} succeeded: {}", ran.stdout);
        assert_eq!(ran.stdout, "", "ortam {args:?} printed a result although it failed");
        (ran.code, ran.stderr)
    }

    async fn login(&self, c: &TestCluster, key: &str) -> Ran {
        self.run_with_stdin(&["login", "--url", &c.base_url], &format!("{key}\n")).await
    }
}

/// A cluster whose only usable node keeps Execution output, and a logged-in operator.
async fn cluster_with_cli() -> (TestCluster, CliNode, Cli) {
    let c = TestCluster::start(0, 0).await;
    let node = CliNode::spawn(&c, "node-cli", "127.0.0.1:2299").await;
    let cli = Cli::new();
    assert_eq!(cli.login(&c, &c.bootstrap_key).await.code, 0);
    // The operator takes the two plain stub nodes out, so every Sandbox lands on `node-cli`.
    // They still report, so only with `--force`.
    assert_eq!(cli.ok(&["fence-confirm", "--force", "node-1"]).await, "node-1 is fenced\n");
    assert_eq!(cli.ok_json(&["fence-confirm", "--force", "node-2"]).await["status"], "fenced");
    (c, node, cli)
}

impl TestCluster {
    /// The Executions of a Sandbox, oldest first.
    async fn executions_of(&self, sandbox: Uuid) -> Vec<Uuid> {
        sqlx::query_scalar("SELECT id FROM executions WHERE sandbox_id = $1 ORDER BY created_at ASC, id ASC")
            .bind(sandbox)
            .fetch_all(&self.db)
            .await
            .unwrap()
    }

    /// Waits for the next Execution after the `seen` ones and returns its id.
    async fn next_execution(&self, sandbox: Uuid, seen: usize) -> Uuid {
        wait_for("the Execution to be launched", || async { self.executions_of(sandbox).await.len() > seen }).await;
        self.executions_of(sandbox).await[seen]
    }
}

/// Reads from `pipe` until `wanted` has arrived.
async fn read_until(pipe: &mut (impl tokio::io::AsyncRead + Unpin), wanted: &str) -> String {
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
    tokio::time::timeout(Duration::from_secs(15), async {
        while !String::from_utf8_lossy(&seen).contains(wanted) {
            let n = pipe.read(&mut buf).await.unwrap();
            assert!(n > 0, "the output ended before {wanted:?}: {:?}", String::from_utf8_lossy(&seen));
            seen.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{wanted:?} did not arrive: {:?}", String::from_utf8_lossy(&seen)));
    String::from_utf8(seen).unwrap()
}

#[tokio::test]
async fn cli_first_run_logs_in_creates_runs_stops_and_deletes_a_sandbox() {
    let c = TestCluster::start(0, 0).await;
    let node = CliNode::spawn(&c, "node-cli", "127.0.0.1:2299").await;
    let cli = Cli::new();
    let secret = secret_of(&c.bootstrap_key);

    // Before login every command says how to log in, and a key the API refuses saves nothing.
    let (code, said) = cli.refused(&["ls"]).await;
    assert_eq!(code, 1);
    assert!(said.contains("ortam login --url"), "{said}");
    let wrong = cli.login(&c, "ortam_0123456789abcdef_bm90LXRoZS1yZWFsLWtleQ").await;
    assert_eq!(
        (wrong.code, wrong.stderr),
        (1, format!("ortam: the API at {} refused this key; check the key and the address\n", c.base_url))
    );
    let not_a_key = cli.login(&c, "hunter2").await;
    assert!(not_a_key.stderr.contains("not an Ortam API key") && !not_a_key.stderr.contains("hunter2"));
    assert!(!cli.config_dir().exists(), "a failed login wrote files");

    // Login reads the key from standard input, checks it, and stores it apart from the config.
    let logged_in = cli.login(&c, &c.bootstrap_key).await;
    assert_eq!(logged_in.code, 0, "{}", logged_in.stderr);
    let key_id = key_id_of(&c.bootstrap_key);
    assert_eq!(
        logged_in.stdout,
        format!(
            "Logged in to {} with the operator key 'bootstrap' ({key_id}).\n\
             For plain `ssh <name>.ortam`, run `ortam ssh-config --write` once.\n",
            c.base_url
        )
    );
    let key_file = cli.config_dir().join(format!("api-key-{key_id}"));
    assert_eq!(std::fs::read_to_string(&key_file).unwrap().trim_end(), c.bootstrap_key);
    assert_eq!(std::fs::metadata(&key_file).unwrap().permissions().mode() & 0o7777, 0o600);
    let config = std::fs::read_to_string(cli.config_dir().join("config.toml")).unwrap();
    assert!(config.contains(&format!("api_url = \"{}\"", c.base_url)), "{config}");
    assert!(config.contains(&format!("key_file = \"{}\"", key_file.display())), "{config}");
    assert!(!config.contains(secret), "the config file holds the key");

    assert_eq!(
        cli.ok_json(&["status"]).await,
        serde_json::json!({
            "api_url": c.base_url,
            "key_id": key_id,
            "key_name": "bootstrap",
            "key_kind": "operator",
        })
    );

    // Logging in with another key stores that key and removes the earlier one; a key file
    // given by path is used where it is.
    let (_, second) = send(c.http.post(c.url("/v1/api-keys")).json(&serde_json::json!({"name": "second"}))).await;
    let second_key = second["key"].as_str().unwrap();
    assert_eq!(cli.login(&c, second_key).await.code, 0);
    let second_file = cli.config_dir().join(format!("api-key-{}", key_id_of(second_key)));
    assert!(second_file.exists() && !key_file.exists());
    assert_eq!(cli.ok_json(&["status"]).await["key_kind"], "org");
    // Even when the user keeps it in ortam's own directory, under a name like ortam's own.
    let kept = cli.config_dir().join("api-key-of-mine");
    std::fs::write(&kept, &c.bootstrap_key).unwrap();
    std::fs::set_permissions(&kept, std::fs::Permissions::from_mode(0o600)).unwrap();
    let in_place = cli.run(&["login", "--url", &c.base_url, "--key-file", kept.to_str().unwrap(), "--json"]).await;
    assert_eq!(in_place.json()["key_file"], kept.to_str().unwrap());
    assert!(kept.exists() && !second_file.exists(), "the stored key of the earlier login is removed");
    assert_eq!(cli.ok_json(&["status"]).await["key_kind"], "operator");
    assert_eq!(cli.login(&c, &c.bootstrap_key).await.code, 0);
    assert!(kept.exists(), "a key file ortam did not write is never removed");
    // Nor is the stored key removed when the next login uses it through a symlink.
    let link = cli.home.path().join("link.key");
    std::os::unix::fs::symlink(&key_file, &link).unwrap();
    assert_eq!(cli.run(&["login", "--url", &c.base_url, "--key-file", link.to_str().unwrap()]).await.code, 0);
    assert!(key_file.exists());
    assert_eq!(cli.ok_json(&["status"]).await["key_kind"], "operator");
    assert_eq!(cli.login(&c, &c.bootstrap_key).await.code, 0);

    // A key file other users can read is refused before anything is sent.
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (_, said) = cli.refused(&["--verbose", "ls"]).await;
    assert!(said.contains("chmod 600") && !said.contains("GET"), "{said}");
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();

    // Operator commands: the two plain stub nodes go, so every Sandbox lands on `node-cli`.
    let nodes = cli.ok(&["nodes"]).await;
    assert!(nodes.starts_with("ID        STATUS  SSH"), "{nodes}");
    // A server that still reports is fenced only with `--force`.
    let (_, said) = cli.refused(&["fence-confirm", "node-1"]).await;
    assert!(said.contains("node_online"), "{said}");
    assert_eq!(cli.ok(&["fence-confirm", "--force", "node-1"]).await, "node-1 is fenced\n");
    assert_eq!(cli.ok_json(&["fence-confirm", "--force", "node-2"]).await["status"], "fenced");
    let listed = cli.ok_json(&["nodes"]).await;
    let statuses: Vec<(&str, &str)> = listed["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| (n["id"].as_str().unwrap(), n["status"].as_str().unwrap()))
        .collect();
    assert_eq!(statuses, [("node-1", "fenced"), ("node-2", "fenced"), ("node-cli", "online")]);
    assert_eq!(cli.ok_json(&["cluster", "status"]).await["restore_barrier_active"], false);
    let shown = cli.ok(&["cluster", "status"]).await;
    assert!(shown.contains("restore:") && shown.contains("\nnode-cli  online"), "{shown}");
    assert_eq!(cli.ok_json(&["quarantine", "ls"]).await, serde_json::json!({"quarantined_disks": []}));
    cli.ok(&["gc", "run"]).await;

    // Create starts the Sandbox. A name is taken once: the API refuses a second one.
    let created = cli.ok_json(&["create", "dev"]).await;
    let dev = json_uuid(&created["id"]);
    assert_eq!(
        created,
        serde_json::json!({
            "id": dev,
            "name": "dev",
            "state": "Running",
            "size": "medium",
            "vcpus": 2,
            "ram_mib": 4096,
            "disk_gib": 20,
            "protected": false,
            "isolated": false,
            "idle_stop_secs": 600,
            "ssh_host": "127.0.0.1:2299",
        })
    );
    let (_, said) = cli.refused(&["create", "dev"]).await;
    assert_eq!(said, "ortam: a Sandbox named 'dev' exists already in your organization; pick another name\n");
    assert!(cli.refused(&["create", "Not_A_Host"]).await.1.contains("cannot be a Sandbox name"));
    assert!(cli.refused(&["create", "big", "--size", "huge"]).await.1.contains("unknown size 'huge'"));
    assert_eq!(c.count("SELECT count(*) FROM sandboxes").await, 1);
    let idle = cli.ok(&["create", "idle", "--no-start", "--size", "small", "--disk", "30", "--protected"]).await;
    let said: Vec<&str> = idle.lines().collect();
    assert!(said[0].starts_with("Created idle (") && said[0].ends_with("), size small (2 vCPUs, 2 GiB memory, 30 GiB disk): Stopped"), "{idle}");
    assert_eq!(said[1..], ["Connect with: ortam ssh idle"]);
    // It never ran: there is nothing of it to save, and Stop says only that it is Stopped.
    assert_eq!(cli.ok(&["stop", "idle"]).await, "idle is Stopped\n");
    // Without a name, Ortam picks one and create says which.
    let unnamed = cli.ok_json(&["create", "--no-start"]).await;
    let picked = unnamed["name"].as_str().unwrap().to_owned();
    assert!(picked.starts_with("sandbox-") && picked.len() == "sandbox-".len() + 8, "{picked}");
    assert_eq!(cli.ok_json(&["show", &picked]).await["id"], unnamed["id"]);
    // Nothing is not a name.
    for nothing in ["", ".ortam"] {
        let (_, said) = cli.refused(&["rm", nothing]).await;
        assert!(said.contains("name the Sandbox by its name or its id"), "{said}");
    }
    assert_eq!(c.count("SELECT count(*) FROM sandboxes WHERE state <> 'Deleted'").await, 3);

    // The list, as a table and as JSON, through the alias too.
    let table = cli.ok(&["ls"]).await;
    let lines: Vec<Vec<&str>> = table.lines().map(|line| line.split_whitespace().collect()).collect();
    assert_eq!(lines[0], ["NAME", "ID", "STATE", "SIZE", "DISK", "PROTECTED", "SAVED", "CREATED", "NODE"]);
    assert_eq!(lines[1][0], picked, "the Sandbox whose name Ortam picked");
    assert_eq!(lines[2][..8], ["idle", &created_id(&cli, "idle").await.to_string(), "Stopped", "small", "30", "GiB", "yes", "current"]);
    assert_eq!(lines[3][..8], ["dev", &dev.to_string(), "Running", "medium", "20", "GiB", "no", "current"]);
    assert_eq!(lines[3][9], "node-cli");
    let listed = cli.ok_json(&["list"]).await;
    assert_eq!(listed["sandboxes"].as_array().unwrap().len(), 3);
    assert_eq!(listed["sandboxes"][2]["name"], "dev");
    assert!(listed.get("next_after").is_none());

    // A Sandbox is named by its name, its host alias or its id.
    for name in ["dev", "dev.ortam", &dev.to_string()] {
        let shown = cli.ok_json(&["show", name]).await;
        assert_eq!((&shown["id"], &shown["state"], &shown["ssh_host"]), (&created["id"], &created["state"], &created["ssh_host"]));
    }
    let shown = cli.ok(&["show", "dev"]).await;
    assert!(shown.contains("name:         dev\n") && shown.contains("state:        Running\n"), "{shown}");
    assert!(shown.contains("SSH server:   127.0.0.1:2299\n"), "{shown}");
    let (_, said) = cli.refused(&["show", "nope"]).await;
    assert_eq!(said, "ortam: no Sandbox is named 'nope' in your organization; `ortam ls` lists them\n");
    // What cannot be a name is no Sandbox's name, and is not asked about.
    let (_, said) = cli.refused(&["--verbose", "show", "Not A Name?&limit=1"]).await;
    assert_eq!(said, "ortam: no Sandbox is named 'Not A Name?&limit=1' in your organization; `ortam ls` lists them\n");

    // Rename: the Sandbox answers to the new name at once, and the old one is free.
    assert_eq!(cli.ok(&["rename", &picked, "scratch"]).await, format!("{picked} is now scratch\n"));
    assert_eq!(cli.ok_json(&["show", "scratch"]).await["id"], unnamed["id"]);
    assert!(cli.refused(&["show", &picked]).await.1.contains("no Sandbox is named"));
    let (_, said) = cli.refused(&["rename", "scratch", "dev"]).await;
    assert_eq!(said, "ortam: a Sandbox named 'dev' exists already in your organization; pick another name\n");
    assert!(cli.refused(&["rename", "scratch", "Not_A_Host"]).await.1.contains("cannot be a Sandbox name"));
    assert_eq!(cli.ok_json(&["rename", "scratch", &picked]).await["name"], picked.as_str());
    let (_, said) = cli.refused(&["show", &Uuid::new_v4().to_string()]).await;
    assert_eq!(said, "ortam: sandbox not found (nothing with that id in your organization)\n");

    // Exec shows output while the command runs and ends with the command's exit code.
    let mut running = cli
        .tool(&["exec", "dev", "--cwd", "/srv", "--env", "A=1", "--timeout", "30", "--", "make", "-j4", "test"])
        .spawn()
        .unwrap();
    let exec_id = c.next_execution(dev, 0).await;
    let launched = node.spools.launched(exec_id).await;
    assert_eq!(launched.argv, ["make", "-j4", "test"]);
    assert_eq!((launched.cwd.as_str(), launched.timeout_secs, launched.stdin_b64), ("/srv", Some(30), None));
    assert_eq!(launched.env, BTreeMap::from([("A".to_owned(), "1".to_owned())]));
    node.spools.write(exec_id, "compiling\n", "");
    let mut stdout = running.stdout.take().unwrap();
    assert_eq!(read_until(&mut stdout, "compiling\n").await, "compiling\n", "output arrives before the command ends");
    node.spools.write(exec_id, "2 tests failed\n", "warning: slow\n");
    node.complete(&c, exec_id, "exited", Some(7)).await;
    let mut rest = String::new();
    stdout.read_to_string(&mut rest).await.unwrap();
    assert_eq!(rest, "2 tests failed\n");
    let ended = cli.finish(running).await;
    assert_eq!((ended.code, ended.stderr.as_str()), (7, "warning: slow\n"));

    // Standard input is passed when asked for; with --json the output is collected.
    let mut piped = cli.tool(&["exec", "dev", "--stdin", "--json", "cat"]).stdin(Stdio::piped()).spawn().unwrap();
    let mut pipe = piped.stdin.take().unwrap();
    pipe.write_all(b"from stdin").await.unwrap();
    drop(pipe);
    let exec_id = c.next_execution(dev, 1).await;
    assert_eq!(node.spools.launched(exec_id).await.stdin_b64.as_deref(), Some("ZnJvbSBzdGRpbg=="));
    node.spools.write(exec_id, "from stdin", "");
    node.complete(&c, exec_id, "exited", Some(0)).await;
    let ended = cli.finish(piped).await;
    assert_eq!((ended.code, ended.stderr.as_str()), (0, ""));
    let result = ended.json();
    assert_eq!(
        (&result["id"], &result["outcome"], &result["exit_code"], &result["stdout"], &result["stderr"]),
        (&serde_json::json!(exec_id), &serde_json::json!("exited"), &serde_json::json!(0), &serde_json::json!("from stdin"), &serde_json::json!(""))
    );

    // A detached Execution: its id, then its status and output on request.
    let detached = cli.ok(&["exec", "--detach", "dev", "sleep", "600"]).await;
    let exec_id = c.next_execution(dev, 2).await;
    assert_eq!(detached, format!("{exec_id}\n"));
    node.spools.write(exec_id, "so far\n", "");
    assert_eq!(cli.ok(&["logs", &exec_id.to_string()]).await, "so far\n");
    let status = cli.ok(&["exec-status", &exec_id.to_string()]).await;
    assert_eq!(status, format!("id:       {exec_id}\nSandbox:  {dev}\nstate:    running\n"));
    // Following it ends as exec does. One that ran into its timeout has no exit code.
    let following = cli.tool(&["logs", "--follow", &exec_id.to_string()]).spawn().unwrap();
    node.complete(&c, exec_id, "timed_out", None).await;
    let ended = cli.finish(following).await;
    assert_eq!((ended.code, ended.stdout.as_str()), (124, "so far\n"));
    assert_eq!(ended.stderr, "ortam: the Execution ran into its timeout\n");
    let status = cli.ok_json(&["exec-status", &exec_id.to_string()]).await;
    assert_eq!((&status["finished"], &status["outcome"]), (&serde_json::json!(true), &serde_json::json!("timed_out")));

    // Stop, and Exec starts it again.
    assert_eq!(cli.ok(&["stop", "dev"]).await, "dev is Stopped\n");
    assert_eq!(cli.ok_json(&["show", "dev"]).await["state"], "Stopped");
    let starts = node.stub.start_calls.load(Ordering::SeqCst);
    cli.ok(&["exec", "-d", "dev", "true"]).await;
    assert_eq!(node.stub.start_calls.load(Ordering::SeqCst), starts + 1);
    assert_eq!(cli.ok_json(&["show", "dev"]).await["state"], "Running");
    assert_eq!(cli.ok(&["stop", "dev"]).await, "dev is Stopped\n");
    assert_eq!(cli.ok(&["start", "dev"]).await, "dev is Running\n");

    // Snapshots.
    let snapshot = cli.ok_json(&["snapshot", "create", "dev"]).await;
    let snapshot_id = snapshot["id"].as_str().unwrap();
    let snapshots = cli.ok_json(&["snapshot", "ls"]).await;
    assert_eq!(snapshots["snapshots"].as_array().unwrap().len(), 1);
    assert_eq!(snapshots["snapshots"][0]["source_sandbox_id"], created["id"]);
    assert!(cli.ok(&["snapshot", "ls"]).await.contains(snapshot_id));
    let clone = cli.ok_json(&["create", "clone", "--from-snapshot", snapshot_id, "--no-start"]).await;
    assert_eq!(clone["state"], "Stopped");
    assert_eq!(cli.ok(&["snapshot", "rm", snapshot_id]).await, format!("Deleted Snapshot {snapshot_id}\n"));
    assert_eq!(cli.ok_json(&["snapshot", "ls"]).await["snapshots"], serde_json::json!([]));

    // A Stop whose disk was not saved says so, and so does a Stop of it again.
    node.stub.behavior.lock().unwrap().stop_final_uploaded = false;
    for _ in 0..2 {
        let said = cli.ok(&["stop", "dev"]).await;
        assert!(said.starts_with("dev is Stopped. Its latest changes are on its server only (save status: "), "{said}");
    }
    node.stub.behavior.lock().unwrap().stop_final_uploaded = true;
    assert_eq!(cli.ok(&["start", "dev"]).await, "dev is Running\n");

    // A protected Sandbox is not deleted, and the refusal says how to unprotect it.
    assert_eq!(cli.ok(&["protect", "dev"]).await, "dev is protected\n");
    let (code, said) = cli.refused(&["rm", "dev"]).await;
    assert_eq!((code, said.as_str()), (1, "ortam: dev is protected and was not deleted; run `ortam unprotect dev` first\n"));
    assert_eq!(cli.ok_json(&["show", "dev"]).await["state"], "Running");
    assert_eq!(cli.ok(&["unprotect", "dev"]).await, "dev is not protected\n");
    assert_eq!(cli.ok(&["rm", "dev"]).await, "Deleted dev\n");
    assert!(cli.refused(&["show", "dev"]).await.1.contains("no Sandbox is named 'dev'"));
    let all = cli.ok_json(&["ls", "--all"]).await;
    let deleted: Vec<&str> = all["sandboxes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["state"] == "Deleted")
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert_eq!(deleted, ["dev"]);

    // An error is JSON too when JSON was asked for.
    let failed = cli.run(&["--json", "rm", "idle"]).await;
    assert_eq!(failed.code, 1);
    let error: serde_json::Value = serde_json::from_str(&failed.stderr).unwrap();
    assert_eq!(error["error"], "idle is protected and was not deleted; run `ortam unprotect idle` first");
    let failed = cli.run(&["--json", "show", &Uuid::new_v4().to_string()]).await;
    assert_eq!(serde_json::from_str::<serde_json::Value>(&failed.stderr).unwrap()["http_status"], 404);

    // --verbose shows requests and statuses, never the key. Nothing printed above held it.
    let verbose = cli.run(&["--verbose", "show", "idle"]).await;
    let requests: Vec<&str> = verbose.stderr.lines().map(|line| line.split(" (").next().unwrap()).collect();
    let idle_id = created_id(&cli, "idle").await;
    // A name is looked up with one request, whatever the number of Sandboxes.
    assert_eq!(requests, ["GET /v1/sandboxes?name=idle -> 200".to_owned(), format!("GET /v1/sandboxes/{idle_id} -> 200")]);
    let printed = cli.printed.lock().unwrap();
    assert!(printed.len() > 1000, "the transcript is not empty");
    assert!(!printed.contains(secret) && !printed.contains("Bearer"), "the key was printed");
}

async fn created_id(cli: &Cli, name: &str) -> Uuid {
    let listed = cli.ok_json(&["ls"]).await;
    let row = listed["sandboxes"].as_array().unwrap().iter().find(|s| s["name"] == name).unwrap().clone();
    json_uuid(&row["id"])
}

#[tokio::test]
async fn cli_exec_exit_codes_tell_cancelled_and_lost_executions_from_the_commands_own() {
    let (c, node, cli) = cluster_with_cli().await;
    let dev = json_uuid(&cli.ok_json(&["create", "dev"]).await["id"]);

    // Ctrl-C cancels the Execution on its node and waits for the cancel to take effect.
    let mut running = cli.tool(&["exec", "dev", "sleep", "600"]).spawn().unwrap();
    let exec_id = c.next_execution(dev, 0).await;
    // Once output arrives, `ortam` is following the Execution and takes the signal.
    node.spools.write(exec_id, "started\n", "");
    read_until(running.stdout.as_mut().unwrap(), "started\n").await;
    assert_eq!(unsafe { libc::kill(running.id().unwrap() as i32, libc::SIGINT) }, 0);
    wait_for("the cancel to reach the node", || async { node.stub.cancel_calls.load(Ordering::SeqCst) == 1 }).await;
    node.complete(&c, exec_id, "cancelled", None).await;
    let ended = cli.finish(running).await;
    assert_eq!(ended.code, 130);
    assert_eq!(
        ended.stderr,
        "ortam: cancelling the Execution (Ctrl-C again to stop waiting)\nortam: the Execution was cancelled\n"
    );

    // SIGTERM, which is how a supervisor stops a tool, cancels as well.
    let mut running = cli.tool(&["exec", "dev", "sleep", "600"]).spawn().unwrap();
    let exec_id = c.next_execution(dev, 1).await;
    node.spools.write(exec_id, "started\n", "");
    read_until(running.stdout.as_mut().unwrap(), "started\n").await;
    assert_eq!(unsafe { libc::kill(running.id().unwrap() as i32, libc::SIGTERM) }, 0);
    wait_for("the cancel to reach the node", || async { node.stub.cancel_calls.load(Ordering::SeqCst) == 2 }).await;
    node.complete(&c, exec_id, "cancelled", None).await;
    assert_eq!(cli.finish(running).await.code, 130);

    // An Execution whose Sandbox was stopped under it has no exit code: 126, never 0.
    let running = cli.tool(&["exec", "dev", "sleep", "600"]).spawn().unwrap();
    c.next_execution(dev, 2).await;
    assert_eq!(c.stop_sandbox(dev).await.0, 200);
    let ended = cli.finish(running).await;
    assert_eq!(ended.code, 126, "{}", ended.stderr);
    assert!(ended.stderr.contains("ended without an exit code (interrupted)"), "{}", ended.stderr);

    // A signal while the command is still being launched (here: while the Stopped Sandbox
    // starts) does not leave the command running: it is cancelled once it is launched.
    node.stub.behavior.lock().unwrap().start_delay_ms = 1500;
    let starts = node.stub.start_calls.load(Ordering::SeqCst);
    let running = cli.tool(&["exec", "dev", "sleep", "600"]).spawn().unwrap();
    wait_for("the Sandbox to be starting", || async { node.stub.start_calls.load(Ordering::SeqCst) > starts }).await;
    assert_eq!(c.executions_of(dev).await.len(), 3, "nothing is launched yet");
    assert_eq!(unsafe { libc::kill(running.id().unwrap() as i32, libc::SIGINT) }, 0);
    let exec_id = c.next_execution(dev, 3).await;
    wait_for("the cancel to reach the node", || async { node.stub.cancel_calls.load(Ordering::SeqCst) == 3 }).await;
    node.complete(&c, exec_id, "cancelled", None).await;
    let ended = cli.finish(running).await;
    assert_eq!(ended.code, 130, "{}", ended.stderr);
    assert!(ended.stderr.starts_with("ortam: the command is being launched; it is cancelled as soon as it is"), "{}", ended.stderr);
    node.stub.behavior.lock().unwrap().start_delay_ms = 0;

    // The command's own failure is its own code, and `ortam` failing is 125.
    let running = cli.tool(&["exec", "dev", "false"]).spawn().unwrap();
    let exec_id = c.next_execution(dev, 4).await;
    node.complete(&c, exec_id, "exited", Some(1)).await;
    assert_eq!(cli.finish(running).await.code, 1);
    let (code, said) = cli.refused(&["exec", "nope", "true"]).await;
    assert_eq!(code, 125, "{said}");
    let unknown = Uuid::new_v4();
    let (code, said) = cli.refused(&["logs", "--follow", &unknown.to_string()]).await;
    assert_eq!(code, 125);
    assert!(said.starts_with(&format!("ortam: Execution {unknown}: execution not found")), "{said}");
    // Other commands fail with 1.
    assert_eq!(cli.refused(&["logs", &Uuid::new_v4().to_string()]).await.0, 1);

    // When nobody reads the output any more (`ortam exec ... | head`), the Execution is
    // cancelled, as a local command would be ended.
    let mut running = cli.tool(&["exec", "dev", "yes"]).spawn().unwrap();
    let exec_id = c.next_execution(dev, 5).await;
    node.spools.write(exec_id, "y\n", "");
    read_until(running.stdout.as_mut().unwrap(), "y\n").await;
    drop(running.stdout.take());
    node.spools.write(exec_id, "y\n", "");
    wait_for("the cancel to reach the node", || async { node.stub.cancel_calls.load(Ordering::SeqCst) == 4 }).await;
    node.complete(&c, exec_id, "cancelled", None).await;
    let ended = cli.finish(running).await;
    assert_eq!(ended.code, 125);
    assert!(ended.stderr.contains("the Execution was cancelled"), "{}", ended.stderr);
    assert!(ended.stderr.contains(&format!("Execution {exec_id}")), "{}", ended.stderr);
    // Also when stderr went with it (`ortam exec ... 2>&1 | head`): having nowhere to say so
    // does not keep ortam from cancelling.
    let mut running = cli.tool(&["exec", "dev", "yes"]).spawn().unwrap();
    let exec_id = c.next_execution(dev, 6).await;
    node.spools.write(exec_id, "y\n", "");
    read_until(running.stdout.as_mut().unwrap(), "y\n").await;
    drop((running.stdout.take(), running.stderr.take()));
    node.spools.write(exec_id, "y\n", "");
    wait_for("the cancel to reach the node", || async { node.stub.cancel_calls.load(Ordering::SeqCst) == 5 }).await;
    node.complete(&c, exec_id, "cancelled", None).await;
    assert_eq!(cli.finish(running).await.code, 125);

    // A reader that stops reading without going away (`ortam exec ... | less`) holds up the
    // output, not the signal: Ctrl-C still cancels.
    let running = cli.tool(&["exec", "dev", "yes"]).spawn().unwrap();
    let exec_id = c.next_execution(dev, 7).await;
    node.spools.write(exec_id, &"y\n".repeat(1024 * 1024), "");
    // More than a pipe holds, and nobody reads it: ortam is now waiting to write.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(unsafe { libc::kill(running.id().unwrap() as i32, libc::SIGINT) }, 0);
    wait_for("the cancel to reach the node", || async { node.stub.cancel_calls.load(Ordering::SeqCst) == 6 }).await;
    node.complete(&c, exec_id, "cancelled", None).await;
    let ended = cli.finish(running).await;
    assert_eq!((ended.code, ended.stdout.len()), (130, 2 * 1024 * 1024), "{}", ended.stderr);

    // `logs --follow` only watches. Neither its reader going away nor a signal to it ends
    // the Execution it watches.
    let watched = cli.ok(&["exec", "--detach", "dev", "serve"]).await;
    let exec_id = c.next_execution(dev, 8).await;
    assert_eq!(watched, format!("{exec_id}\n"));
    node.spools.write(exec_id, "ready\n", "");
    let mut viewer = cli.tool(&["logs", "--follow", &exec_id.to_string()]).spawn().unwrap();
    read_until(viewer.stdout.as_mut().unwrap(), "ready\n").await;
    drop(viewer.stdout.take());
    node.spools.write(exec_id, "more\n", "");
    let ended = cli.finish(viewer).await;
    assert_eq!((ended.code, ended.stderr.as_str()), (0, ""));
    let mut viewer = cli.tool(&["logs", "--follow", &exec_id.to_string()]).spawn().unwrap();
    read_until(viewer.stdout.as_mut().unwrap(), "more\n").await;
    assert_eq!(unsafe { libc::kill(viewer.id().unwrap() as i32, libc::SIGINT) }, 0);
    let ended = tokio::time::timeout(Duration::from_secs(60), viewer.wait()).await.expect("the viewer ended within a minute").unwrap();
    assert_eq!(ended.code(), None, "the signal ended the viewer");
    assert_eq!(node.stub.cancel_calls.load(Ordering::SeqCst), 6, "nothing was cancelled");
    assert_eq!(cli.ok_json(&["exec-status", &exec_id.to_string()]).await["finished"], false);

    // A Sandbox deleted under an Execution: the output is gone, the outcome is still told.
    let running = cli.tool(&["exec", "dev", "sleep", "600"]).spawn().unwrap();
    c.next_execution(dev, 9).await;
    assert_eq!(send(c.http.delete(c.url(&format!("/v1/sandboxes/{dev}")))).await.0, 200);
    let ended = cli.finish(running).await;
    assert_eq!(ended.code, 126, "{}", ended.stderr);
    assert!(ended.stderr.contains("ended without an exit code (interrupted)"), "{}", ended.stderr);
}

#[tokio::test]
async fn cli_with_an_organization_key_gets_no_operator_data() {
    let (c, _node, mut operator) = cluster_with_cli().await;
    operator.ok(&["create", "dev"]).await;

    // An organization key of the same organization, given through the environment as an
    // agent would: a key file and the address, no login.
    let (status, issued) =
        send(c.http.post(c.url("/v1/api-keys")).json(&serde_json::json!({"name": "agent"}))).await;
    assert_eq!(status, 201);
    let mut org = Cli::new();
    let key_file = org.home.path().join("agent.key");
    std::fs::write(&key_file, issued["key"].as_str().unwrap()).unwrap();
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    org.env = vec![
        ("ORTAM_API_URL".to_owned(), c.base_url.clone()),
        ("ORTAM_API_KEY_FILE".to_owned(), key_file.display().to_string()),
    ];
    assert_eq!(org.ok_json(&["status"]).await["key_kind"], "org");
    assert!(org.ok(&["status"]).await.contains("key kind:  organization\n"));
    assert!(!org.config_dir().exists(), "the environment alone was enough");

    // Every operator command is refused, with a reason and without data.
    for command in [
        &["nodes"][..],
        &["cluster", "status"],
        &["gc", "run"],
        &["quarantine", "ls"],
        &["fence-confirm", "node-cli"],
        &["quarantine", "promote", "00000000-0000-0000-0000-000000000001"],
        &["quarantine", "discard", "00000000-0000-0000-0000-000000000001"],
    ] {
        let (code, said) = org.refused(command).await;
        assert_eq!(code, 1);
        assert_eq!(said, "ortam: not allowed with this API key: this route needs an operator key\n", "{command:?}");
    }
    assert_eq!(operator.ok_json(&["nodes"]).await["nodes"][2]["status"], "online", "nothing was fenced");

    // The same Sandbox, seen by both keys: only the operator is told the server.
    let mut for_org = BTreeSet::new();
    json_keys(&org.ok_json(&["show", "dev"]).await, &mut for_org);
    json_keys(&org.ok_json(&["ls"]).await, &mut for_org);
    let mut for_operator = BTreeSet::new();
    json_keys(&operator.ok_json(&["show", "dev"]).await, &mut for_operator);
    json_keys(&operator.ok_json(&["ls"]).await, &mut for_operator);
    for host_field in auth::HOST_FIELDS {
        assert!(!for_org.contains(host_field), "{host_field}");
    }
    assert!(for_operator.contains("node_id"));
    assert!(for_org.contains("ssh_host"), "the address to connect to is the Sandbox's own");
    assert!(!org.ok(&["ls"]).await.contains("NODE"));
    assert!(!org.ok(&["show", "dev"]).await.contains("node:"));

    // The help lists operator commands for an operator key only: after a login, as that
    // login recorded it.
    let operator_help = operator.ok(&["--help"]).await;
    assert!(operator_help.contains("fence-confirm") && operator_help.contains("quarantine"), "{operator_help}");
    let org_help = org.ok(&["--help"]).await;
    assert!(org_help.contains("ssh-config") && !org_help.contains("fence-confirm") && !org_help.contains("nodes"), "{org_help}");
    assert!(!org_help.contains("ssh-resolve") && !operator_help.contains("ssh-resolve"));
    // For a key from the environment nothing is recorded, so the help asks the API, and
    // only when it is about to list the commands.
    let mut agent = Cli::new();
    let operator_key = agent.home.path().join("operator.key");
    std::fs::write(&operator_key, &c.bootstrap_key).unwrap();
    std::fs::set_permissions(&operator_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    agent.env = vec![
        ("ORTAM_API_URL".to_owned(), c.base_url.clone()),
        ("ORTAM_API_KEY_FILE".to_owned(), operator_key.display().to_string()),
    ];
    for list in [&["--help"][..], &["help"], &[]] {
        let listed = agent.run(list).await;
        let help = format!("{}{}", listed.stdout, listed.stderr);
        assert!(help.contains("fence-confirm") && help.contains("quarantine") && !help.contains("ssh-resolve"), "{list:?}: {help}");
    }
    assert!(!agent.config_dir().exists(), "asking wrote nothing");
    // The environment wins over a recorded login, for the help as for every command.
    operator.env = org.env.clone();
    assert!(!operator.ok(&["--help"]).await.contains("fence-confirm"));
    operator.env.clear();
    // An API that does not answer leaves the help as it is for everyone, without a long wait.
    let unreachable = TcpListener::bind("127.0.0.1:0").await.unwrap();
    agent.env[0].1 = format!("http://{}", unreachable.local_addr().unwrap());
    let asked = Instant::now();
    let help = agent.ok(&["--help"]).await;
    assert!(help.contains("ssh-config") && !help.contains("fence-confirm"), "{help}");
    assert!(asked.elapsed() < Duration::from_secs(10), "{:?}", asked.elapsed());
    drop(unreachable);

    // Another organization's key does not find the Sandbox by name or by id.
    let other_org = auth::create_organization(&mut *c.db.acquire().await.unwrap(), "other").await.unwrap();
    let other_key = org.home.path().join("other.key");
    auth::create_key_file(&c.db, Some(other_org), "other", &other_key).await.unwrap();
    org.env[1].1 = other_key.display().to_string();
    assert_eq!(org.ok_json(&["ls"]).await, serde_json::json!({"sandboxes": []}));
    assert!(org.refused(&["show", "dev"]).await.1.contains("no Sandbox is named 'dev' in your organization"));
    let dev = created_id(&operator, "dev").await;
    let (_, said) = org.refused(&["rm", &dev.to_string()]).await;
    assert_eq!(said, "ortam: sandbox not found (nothing with that id in your organization)\n");
    assert_eq!(operator.ok_json(&["show", "dev"]).await["state"], "Running");
}

#[tokio::test]
async fn cli_creates_isolated_sandboxes_and_sets_and_shows_the_idle_stop_time() {
    let (c, _node, cli) = cluster_with_cli().await;
    let settings = |sandbox: serde_json::Value| (sandbox["isolated"].clone(), sandbox["idle_stop_secs"].clone());
    let cluster = &c;
    let in_api = |id: &serde_json::Value| {
        let id = json_uuid(id);
        async move { settings(cluster.get_sandbox(id).await) }
    };
    let json = |value: serde_json::Value| value;

    // Both settings at create: the API holds them, and create and show say them.
    let sealed = cli.ok_json(&["create", "sealed", "--no-start", "--isolated", "--idle-stop", "30m"]).await;
    assert_eq!(settings(sealed.clone()), (json(true.into()), json(1800.into())), "{sealed}");
    assert_eq!(in_api(&sealed["id"]).await, (json(true.into()), json(1800.into())));
    let shown = cli.ok(&["show", "sealed"]).await;
    assert!(shown.contains("network:      none (isolated)\n") && shown.contains("idle stop:    30m\n"), "{shown}");

    // `never`, and a Sandbox with a network.
    let always = cli.ok_json(&["create", "always", "--no-start", "--idle-stop", "never"]).await;
    assert_eq!(in_api(&always["id"]).await, (json(false.into()), serde_json::Value::Null));
    let shown = cli.ok(&["show", "always"]).await;
    assert!(shown.contains("network:      yes\n") && shown.contains("idle stop:    never\n"), "{shown}");

    // Without the option the cluster's default applies (ten minutes in this cluster).
    let plain = cli.ok_json(&["create", "plain", "--no-start"]).await;
    assert_eq!(in_api(&plain["id"]).await, (json(false.into()), json(600.into())));
    assert!(cli.ok(&["show", "plain"]).await.contains("idle stop:    10m\n"));

    // `set` changes the idle stop time of an existing Sandbox, to a time or to never.
    assert_eq!(
        cli.ok(&["set", "plain", "--idle-stop", "2h"]).await,
        "plain is stopped after 2h without an SSH session or a running command\n"
    );
    assert_eq!(in_api(&plain["id"]).await.1, 7200);
    assert_eq!(cli.ok(&["set", "plain", "--idle-stop", "never"]).await, "plain is never stopped for being idle\n");
    assert_eq!(in_api(&plain["id"]).await.1, serde_json::Value::Null);
    assert_eq!(cli.ok_json(&["set", "plain.ortam", "--idle-stop", "90s"]).await["idle_stop_secs"], 90);
    assert!(cli.ok(&["show", "plain"]).await.contains("idle stop:    90s\n"));

    // A time below the API's minimum is refused by the API; what is not a time is refused
    // before anything is sent, and changes nothing.
    let (_, said) = cli.refused(&["set", "plain", "--idle-stop", "30s"]).await;
    assert!(said.contains("idle_stop_secs must be at least 60"), "{said}");
    for not_a_time in ["soon", "600", "10 m"] {
        let (code, said) = cli.refused(&["--verbose", "set", "plain", "--idle-stop", not_a_time]).await;
        assert_eq!(code, 2, "{said}");
        assert!(said.contains(&format!("'{not_a_time}' is not a time such as 90s, 30m, 2h or 1d")) && !said.contains("PATCH"), "{said}");
    }
    let (_, said) = cli.refused(&["create", "late", "--idle-stop", "tomorrow"]).await;
    assert!(said.contains("'tomorrow' is not a time"), "{said}");
    let (_, said) = cli.refused(&["set", "plain"]).await;
    assert!(said.contains("--idle-stop <TIME|never>"), "{said}");
    assert_eq!(in_api(&plain["id"]).await.1, 90);
    assert_eq!(c.count("SELECT count(*) FROM sandboxes").await, 3);
}

#[tokio::test]
async fn cli_set_changes_the_size_and_grows_the_disk_of_a_stopped_sandbox() {
    let (c, _node, cli) = cluster_with_cli().await;
    cli.ok(&["create", "dev", "--no-start", "--disk", "25"]).await;
    let shows = |says: &'static str| {
        let cli = &cli;
        async move {
            let shown = cli.ok(&["show", "dev"]).await;
            assert!(shown.contains(&format!("size:         {says}\n")), "{shown}");
        }
    };
    // Without --size: medium.
    shows("medium (2 vCPUs, 4 GiB memory, 25 GiB disk)").await;
    assert_eq!(cli.ok(&["set", "dev", "--disk", "30"]).await, "dev has size medium (2 vCPUs, 4 GiB memory, 30 GiB disk)\n");
    assert_eq!(
        cli.ok(&["set", "dev", "--size", "large", "--idle-stop", "never"]).await,
        "dev has size large (4 vCPUs, 8 GiB memory, 30 GiB disk)\ndev is never stopped for being idle\n"
    );
    let changed = cli.ok_json(&["set", "dev", "--size", "medium", "--disk", "31"]).await;
    assert_eq!((changed["size"].as_str(), changed["vcpus"].as_i64(), changed["ram_mib"].as_i64(), changed["disk_gib"].as_i64()), (Some("medium"), Some(2), Some(4096), Some(31)));

    let said = |args: &'static [&'static str]| {
        let cli = &cli;
        async move { cli.refused(args).await.1 }
    };
    assert_eq!(said(&["set", "dev", "--disk", "30"]).await, "ortam: disk_cannot_shrink: the disk has 31 GiB; it can grow and never shrinks\n");
    assert_eq!(said(&["set", "dev", "--disk", "51"]).await, "ortam: disk_gib must be from 10 to 50\n");
    assert_eq!(said(&["create", "tiny", "--disk", "9"]).await, "ortam: disk_gib must be from 10 to 50\n");
    assert!(said(&["set", "dev", "--size", "huge"]).await.contains("unknown size 'huge'"));
    assert!(said(&["set", "dev", "--disk", "40GB"]).await.contains("invalid value '40GB'"));

    // A Running Sandbox is not changed, and the tool says what to do.
    cli.ok(&["start", "dev"]).await;
    assert_eq!(said(&["set", "dev", "--size", "small"]).await, "ortam: dev is Running and was not changed; run `ortam stop dev` first\n");
    assert_eq!(said(&["set", "dev", "--disk", "32", "--idle-stop", "1h"]).await, "ortam: dev is Running and was not changed; run `ortam stop dev` first\n");
    shows("medium (2 vCPUs, 4 GiB memory, 31 GiB disk)").await;
    assert!(cli.ok(&["show", "dev"]).await.contains("idle stop:    never\n"));
    // A program gets the API's refusal as it is.
    let (_, refused) = cli.refused(&["--json", "set", "dev", "--size", "small"]).await;
    let refused: serde_json::Value = serde_json::from_str(&refused).unwrap();
    assert_eq!(refused["http_status"], 409);
    assert!(refused["error"].as_str().unwrap().starts_with("sandbox_not_stopped: "), "{refused}");
    // Stopping helps no other Sandbox that cannot be changed: the API's own words.
    sqlx::query("UPDATE sandboxes SET state = 'Lost'").execute(&c.db).await.unwrap();
    assert_eq!(
        said(&["set", "dev", "--size", "small"]).await,
        "ortam: sandbox_not_stopped: size and disk_gib change only while the Sandbox is Stopped, and it is Lost; nothing was changed\n"
    );
    assert_eq!(c.count("SELECT count(*) FROM sandboxes").await, 1);
}

#[tokio::test]
async fn cli_rm_says_when_the_server_has_not_confirmed_the_cleanup() {
    let (_c, node, cli) = cluster_with_cli().await;
    cli.ok(&["create", "gone"]).await;
    cli.ok(&["create", "stuck"]).await;
    assert_eq!(cli.ok(&["rm", "gone"]).await, "Deleted gone\n");
    node.stub.behavior.lock().unwrap().delete_http_500 = true;
    assert_eq!(
        cli.ok(&["rm", "stuck"]).await,
        "Deleted stuck\nIts server has not confirmed yet that the VM is stopped and the disk removed; \
         Ortam keeps telling it until it has.\n"
    );
}

/// A promote keeps the quarantined disk, and says how to discard it.
#[tokio::test]
async fn cli_promote_says_the_quarantined_copy_is_kept() {
    // On node-1, whose stub promotes.
    let c = TestCluster::start(0, 0).await;
    let cli = Cli::new();
    assert_eq!(cli.login(&c, &c.bootstrap_key).await.code, 0);
    let id = c.running_sandbox("dev", "node-1").await;
    let stopped = c.stop_sandbox(id).await.1;
    let qid = Uuid::new_v4();
    let copy = QuarantinedDiskReport {
        quarantine_id: qid,
        sandbox_id: id,
        lv_name: format!("quar_{}", qid.simple()),
        size_bytes: 1 << 30,
        restore_epoch: 1,
        source_epoch: 1,
        source_generation: 1,
        restore_point_id: Some(json_uuid(&stopped["restore_point_id"])),
        base_version: TEST_BASE.into(),
    };
    c.report_disks("node-1", vec![], vec![copy]).await;
    assert_eq!(
        cli.ok(&["quarantine", "promote", &qid.to_string()]).await,
        format!(
            "Disk {qid} is now the saved state of Sandbox {id}\nThe quarantined copy is kept; discard it with `ortam quarantine discard {qid}` when you no longer need it\n"
        )
    );
    assert_eq!(cli.ok_json(&["quarantine", "ls"]).await["quarantined_disks"][0]["status"], "promoted");
}
