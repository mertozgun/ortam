//! The node's identity in the cluster (ADR 0014): enrollment with a one-time join token, the
//! key and certificate on disk, certificate renewal, and the HTTPS client for Control.
//!
//! The identity directory holds `identity.pem` (the private key followed by the certificate)
//! and `ca.pem` (the cluster CA certificate), both mode `0400` and replaced in one step.

use anyhow::{Context, Result, bail};
use ortam_pki::{CONTROL_NAME, Hosts, Identity, JoinToken, KeyPair, PeerCert, PublicKeyData as _};
use ortam_proto::{NODE_MAX_INTERNAL_REQUESTS, NodeEnrollmentResp, NodeJoinReq, NodeJoinResp};
use ortam_proto::local::SSH_LOGIN_TURNS;
use ortam_proto::secret_file;
use sha2::{Digest as _, Sha256};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tracing::info;

const IDENTITY_FILE: &str = "identity.pem";
const CA_FILE: &str = "ca.pem";
/// The key for which Control last answered that no quarantine of the local disks is due.
const TRUSTED_FILE: &str = "trusted.json";
/// Held while `identity.pem` is replaced: a join and a running node's renewal one at a time.
const LOCK_FILE: &str = "identity.lock";
const MAX_PEM_BYTES: u64 = 64 * 1024;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(clap::Args, Clone)]
pub struct JoinArgs {
    /// Control's internal listener, `https://host:port`.
    #[arg(long, env = "ORTAM_CONTROL_URL")]
    control_url: String,
    /// A file holding the token `ortam-control node-token <node id>` printed: owned by this
    /// user, mode 0400.
    #[arg(long)]
    token_file: PathBuf,
    /// Where this node keeps its key and certificate.
    #[arg(long)]
    identity_dir: PathBuf,
}

/// `ortam-node join`: creates this node's key, checks it is talking to the cluster the token
/// names, and stores the certificate Control issues. The node's addresses are the ones the
/// operator gave `ortam-control node-token`; this command states none.
pub async fn join(args: JoinArgs) -> Result<()> {
    let token_text = secret_file::read_string(&args.token_file, 1024).context("read the join token")?;
    let token = JoinToken::parse(token_text.trim()).context("the join token file does not hold a join token")?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&args.identity_dir)
        .with_context(|| format!("create {}", args.identity_dir.display()))?;

    // Whatever this server held before, Control has not yet said it trusts it under this
    // enrollment: the node starts with its fence closed until it does. A key a join with another
    // token left goes too: this join makes its own. Both are gone on the drive before Control is
    // asked.
    let joining_key = joining_key_path(&args.identity_dir, &token.id);
    for entry in std::fs::read_dir(&args.identity_dir)? {
        let path = entry?.path();
        let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        let stale_key = name.starts_with("join.") && name.ends_with(".key") && path != joining_key;
        if name == TRUSTED_FILE || stale_key {
            std::fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
        }
    }
    std::fs::File::open(&args.identity_dir)?.sync_all()?;
    let key = if joining_key.exists() {
        let pem = secret_file::read_string(&joining_key, MAX_PEM_BYTES)?;
        ortam_pki::key_from_pem(&pem)?
    } else {
        let key = ortam_pki::generate_key()?;
        secret_file::replace(&joining_key, key.serialize_pem().as_bytes())?;
        key
    };

    let hosts = Arc::new(Hosts::default());
    let url = hosts.url(
        CONTROL_NAME,
        ortam_pki::authority_of(&args.control_url)?,
        "/internal/v1/nodes/join",
    )?;
    let resp = ortam_pki::pinned_client(token.ca_fingerprint, hosts, CONTROL_TIMEOUT)?
        .post(url)
        .json(&NodeJoinReq {
            token: token.encode().to_string(),
            csr_pem: ortam_pki::csr_pem(&key)?,
        })
        .send()
        .await
        .context("reach Control (is this the internal listener of the cluster that issued the token?)")?;
    if !resp.status().is_success() {
        let status = resp.status();
        bail!("Control refused the join ({status}): {}", resp.text().await.unwrap_or_default());
    }
    let joined: NodeJoinResp = resp.json().await.context("read Control's answer")?;

    let ca_der = single_cert(&joined.ca_certificate_pem).context("read the cluster CA certificate")?;
    if <[u8; 32]>::from(Sha256::digest(&ca_der)) != token.ca_fingerprint {
        bail!("Control answered with a CA certificate the join token does not name");
    }
    let cert_der = single_cert(&joined.certificate_pem).context("read the issued certificate")?;
    check_issued(&cert_der, &key, &joined.node_id)?;

    let _replacing = lock_identity(&args.identity_dir)?;
    secret_file::replace(&args.identity_dir.join(CA_FILE), joined.ca_certificate_pem.as_bytes())?;
    write_identity(&args.identity_dir, &key, &joined.certificate_pem)?;
    std::fs::remove_file(&joining_key)?;
    drop(_replacing);
    println!(
        "{}",
        serde_json::json!({ "node_id": joined.node_id, "identity_dir": args.identity_dir })
    );
    Ok(())
}

#[derive(clap::Args, Clone)]
pub struct EnrollmentArgs {
    /// The id this server enrolled under.
    #[arg(long)]
    node_id: String,
    /// Control's internal listener, `https://host:port`.
    #[arg(long)]
    control_url: String,
    /// Where `ortam-node join` stored this node's key and certificate.
    #[arg(long)]
    identity_dir: PathBuf,
}

/// `ortam-node enrollment`: asks Control, with this node's certificate, which address it calls
/// the node at (the `--rpc-addr` it was enrolled with), and prints it: `host:port`.
pub async fn enrollment(args: EnrollmentArgs) -> Result<()> {
    println!("{}", enrolled_rpc_addr(&args).await?);
    Ok(())
}

async fn enrolled_rpc_addr(args: &EnrollmentArgs) -> Result<String> {
    let identity = NodeIdentity::load(&args.identity_dir, &args.node_id)?;
    let resp = ControlClient::new(&args.control_url, &identity)?
        .get("/internal/v1/nodes/enrollment")
        .send()
        .await
        .context("reach Control")?;
    let status = resp.status();
    if !status.is_success() {
        bail!("Control refused ({status}): {}", resp.text().await.unwrap_or_default());
    }
    let answer: NodeEnrollmentResp = resp.json().await.context("read Control's answer")?;
    Ok(answer.rpc_addr)
}

/// The key of a join with the token `id`, kept until the join succeeds: a retry of the same
/// token, whose answer was lost, presents the same key; another token gets a new one.
fn joining_key_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("join.{id}.key"))
}

fn single_cert(pem: &str) -> Result<Vec<u8>> {
    match ortam_pki::certs_from_pem(pem)?.as_slice() {
        [cert] => Ok(cert.clone()),
        other => bail!("expected one certificate, found {}", other.len()),
    }
}

/// The certificate must be for this node's name and this node's key.
fn check_issued(cert_der: &[u8], key: &KeyPair, node_id: &str) -> Result<()> {
    let cert = PeerCert::parse(cert_der)?;
    if cert.name != ortam_pki::node_name(node_id) {
        bail!("the certificate is for '{}', not for node '{node_id}'", cert.name);
    }
    if cert.spki_der != key.subject_public_key_info() {
        bail!("the certificate is not for this node's key");
    }
    Ok(())
}

/// The identity directory's lock, held until the file returned is dropped.
fn lock_identity(dir: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::os::unix::io::AsRawFd as _;
    let file = std::fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(dir.join(LOCK_FILE)).context("open the identity's lock")?;
    loop {
        // SAFETY: flock on a descriptor this function owns; it is released when the file closes.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(file);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error).context("lock the identity");
        }
    }
}

fn write_identity(dir: &Path, key: &KeyPair, certificate_pem: &str) -> Result<()> {
    let mut pem = zeroize::Zeroizing::new(key.serialize_pem());
    pem.push_str(certificate_pem);
    secret_file::replace(&dir.join(IDENTITY_FILE), pem.as_bytes())?;
    Ok(())
}

/// The enrolled node: its key and certificate, as loaded from the identity directory and kept
/// current when Control renews the certificate.
pub struct NodeIdentity {
    dir: PathBuf,
    node_id: String,
    key: KeyPair,
    pub tls: Arc<Identity>,
    pub ca_der: Vec<u8>,
}

impl NodeIdentity {
    pub fn load(dir: &Path, node_id: &str) -> Result<Self> {
        let hint = "run `ortam-node join` first";
        let pem = secret_file::read_string(&dir.join(IDENTITY_FILE), MAX_PEM_BYTES)
            .with_context(|| format!("read this node's identity ({hint})"))?;
        let ca_pem = secret_file::read_string(&dir.join(CA_FILE), MAX_PEM_BYTES)
            .with_context(|| format!("read the cluster CA certificate ({hint})"))?;
        let key = ortam_pki::key_from_pem(&pem)?;
        let cert_der = single_cert(&pem)?;
        check_issued(&cert_der, &key, node_id).context("this node's identity does not match --node-id")?;
        Ok(Self {
            dir: dir.to_owned(),
            node_id: node_id.to_owned(),
            tls: Identity::new(vec![cert_der], &key)?,
            key,
            ca_der: single_cert(&ca_pem)?,
        })
    }

    /// The SHA-256 of this node's public key, in hex: what Control knows the enrollment by.
    fn key_sha256_hex(&self) -> String {
        use ortam_pki::PublicKeyData as _;
        ortam_pki::key_sha256(&self.key.subject_public_key_info()).iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Whether Control has answered, for this enrollment and its key, that no quarantine of the
    /// local disks is due. `ortam-node join` forgets it.
    pub fn trusted(&self) -> bool {
        let recorded = std::fs::read_to_string(self.dir.join(TRUSTED_FILE)).ok().and_then(|raw| serde_json::from_str::<String>(&raw).ok());
        recorded.is_some_and(|key| key == self.key_sha256_hex())
    }

    /// Forgets that Control trusts this enrollment, on the drive: the node's next start is closed.
    pub fn distrust(&self) -> Result<()> {
        match std::fs::remove_file(self.dir.join(TRUSTED_FILE)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        Ok(std::fs::File::open(&self.dir)?.sync_all()?)
    }

    /// Records that Control answered, for this key, that no quarantine is due.
    pub fn trust(&self) -> Result<()> {
        let recorded = serde_json::to_string(&self.key_sha256_hex())?;
        Ok(secret_file::replace(&self.dir.join(TRUSTED_FILE), recorded.as_bytes())?)
    }

    /// Stores a renewed certificate and presents it from the next request on.
    pub fn install_renewed(&self, certificate_pem: &str) -> Result<()> {
        let cert_der = single_cert(certificate_pem)?;
        check_issued(&cert_der, &self.key, &self.node_id)?;
        // Only over the identity this node loaded: a join meanwhile installed another one, which
        // the node's next start uses.
        let _replacing = lock_identity(&self.dir)?;
        let on_disk = secret_file::read_string(&self.dir.join(IDENTITY_FILE), MAX_PEM_BYTES).context("read this node's identity")?;
        if ortam_pki::key_from_pem(&on_disk)?.subject_public_key_info() != self.key.subject_public_key_info() {
            bail!("a join replaced this node's identity since it started: the renewal is not stored; restart the node to use the new one");
        }
        write_identity(&self.dir, &self.key, certificate_pem)?;
        self.tls.replace(vec![cert_der], &self.key)?;
        info!(event = "node_certificate_renewed", node_id = %self.node_id);
        Ok(())
    }
}

/// The node's HTTPS client for Control: it presents the node's current certificate and accepts
/// only the cluster's Control.
///
/// Every request is its own connection, and Control gives one source address a limited
/// number of them. The client therefore never has more than
/// [`NODE_MAX_INTERNAL_REQUESTS`] open: further requests wait their turn here, and are never
/// refused there. The turns are in five groups that never wait
/// for each other:
/// - one for the heartbeat loop, so no amount of other work can delay a heartbeat;
/// - [`SSH_LOGIN_TURNS`] for the logins `ortam-ssh` asks Control about that go to a Sandbox
///   running here, which Control answers at once. They never wait behind a Start;
/// - [`SSH_START_TURNS`] for logins to a Sandbox that does not run here. Such a login can
///   make Control start the Sandbox on this very node and wait for it, for as long as a
///   Start may take. Nobody waits for these turns: a login that finds none free is refused
///   at once and may try again, so the slow Starts of one user hold up no other user's
///   logins;
/// - [`SSH_CHECK_TURNS`] for `ortam-ssh`'s checks of open sessions, which are short and
///   many: they wait neither behind logins that wait for a Start, nor can `ortam-ssh` take
///   the node's own turns with them;
/// - the rest for what the node's own operations ask (upload links, base images, Execution
///   reports). A Start that an SSH login is waiting for needs these, so `ortam-ssh` must
///   never be able to hold them all.
#[derive(Clone)]
pub struct ControlClient {
    base: String,
    http: reqwest::Client,
    requests: Arc<Semaphore>,
    heartbeat: Arc<Semaphore>,
    ssh_logins: Arc<Semaphore>,
    ssh_starts: Arc<Semaphore>,
    ssh_checks: Arc<Semaphore>,
    /// How long a request waits for its turn before it fails.
    turn_wait: Duration,
    /// Whether a request waits for its turn at all, or fails at once when none is free.
    waits_for_turn: bool,
}

/// How many logins to a Sandbox that does not run here may wait at once for the Start they
/// may cause.
pub const SSH_START_TURNS: usize = 2;
/// Why a login is refused when all of [`SSH_START_TURNS`] are taken.
pub const SSH_STARTS_BUSY: &str = "this server is busy starting Sandboxes for other logins; connect again in a moment";
/// How many the checks of open SSH sessions have.
const SSH_CHECK_TURNS: usize = 2;

/// A request to Control that takes its turn when sent.
pub struct ControlRequest {
    request: reqwest::RequestBuilder,
    turn: Arc<Semaphore>,
    turn_wait: Duration,
    waits_for_turn: bool,
}

/// A request that was not sent because no turn was free, from a client that does not wait
/// for one ([`ControlClient::for_ssh_starts`]).
#[derive(Debug)]
pub struct NoTurnFree;

impl std::fmt::Display for NoTurnFree {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no turn is free for this request")
    }
}

impl std::error::Error for NoTurnFree {}

/// Control's whole answer, read like a `reqwest::Response`. The connection is closed and the
/// turn given back by the time the caller has it.
pub struct ControlResponse {
    status: reqwest::StatusCode,
    body: Vec<u8>,
}

impl ControlClient {
    pub fn new(control_url: &str, identity: &NodeIdentity) -> Result<Self> {
        let hosts = Arc::new(Hosts::default());
        let base = hosts.url(CONTROL_NAME, ortam_pki::authority_of(control_url)?, "")?;
        let http = ortam_pki::mtls_client(identity.tls.clone(), &identity.ca_der, hosts, CONTROL_TIMEOUT)?;
        Ok(Self::over(base, http))
    }

    /// A client that talks plain HTTP to `base`, for tests of what the node sends. Like the
    /// real one, it keeps no connection between requests.
    #[cfg(test)]
    pub fn plain(base: &str) -> Self {
        let http = reqwest::Client::builder()
            .pool_max_idle_per_host(0)
            .default_headers(ortam_pki::close_after_each_request())
            .build()
            .expect("an HTTP client");
        Self::over(base.to_owned(), http)
    }

    fn over(base: String, http: reqwest::Client) -> Self {
        Self {
            base,
            http,
            requests: Arc::new(Semaphore::new(
                NODE_MAX_INTERNAL_REQUESTS - 1 - SSH_LOGIN_TURNS - SSH_START_TURNS - SSH_CHECK_TURNS,
            )),
            heartbeat: Arc::new(Semaphore::new(1)),
            ssh_logins: Arc::new(Semaphore::new(SSH_LOGIN_TURNS)),
            ssh_starts: Arc::new(Semaphore::new(SSH_START_TURNS)),
            ssh_checks: Arc::new(Semaphore::new(SSH_CHECK_TURNS)),
            turn_wait: CONTROL_TIMEOUT,
            waits_for_turn: true,
        }
    }

    pub fn post(&self, path: &str) -> ControlRequest {
        self.request(self.http.post(format!("{}{path}", self.base)))
    }

    pub fn get(&self, path: &str) -> ControlRequest {
        self.request(self.http.get(format!("{}{path}", self.base)))
    }

    fn request(&self, request: reqwest::RequestBuilder) -> ControlRequest {
        ControlRequest {
            request,
            turn: self.requests.clone(),
            turn_wait: self.turn_wait,
            waits_for_turn: self.waits_for_turn,
        }
    }

    /// The client for the heartbeat loop, which sends one request at a time: its requests
    /// take the turn kept for it and never wait behind the node's other requests.
    pub fn for_heartbeat_loop(&self) -> Self {
        Self {
            requests: self.heartbeat.clone(),
            ..self.clone()
        }
    }

    /// The client for the logins `ortam-ssh` asks about that go to a Sandbox running here,
    /// with the turns kept for them.
    pub fn for_ssh_logins(&self) -> Self {
        Self {
            requests: self.ssh_logins.clone(),
            ..self.clone()
        }
    }

    /// The client for the logins to a Sandbox that does not run here, which may wait for its
    /// Start. Its requests never wait for a turn: with none free, `send` fails at once with
    /// [`NoTurnFree`].
    pub fn for_ssh_starts(&self) -> Self {
        Self {
            requests: self.ssh_starts.clone(),
            waits_for_turn: false,
            ..self.clone()
        }
    }

    /// The client for `ortam-ssh`'s checks of open sessions, with the turns kept for them.
    pub fn for_ssh_checks(&self) -> Self {
        Self {
            requests: self.ssh_checks.clone(),
            ..self.clone()
        }
    }
}

impl ControlRequest {
    /// Lets this request take `limit`, and wait as long for its turn, instead of the
    /// client's usual few seconds.
    pub fn timeout(self, limit: Duration) -> Self {
        Self {
            request: self.request.timeout(limit),
            turn_wait: limit,
            ..self
        }
    }

    pub fn json<T: serde::Serialize + ?Sized>(self, body: &T) -> Self {
        Self {
            request: self.request.json(body),
            ..self
        }
    }

    /// Sends the request once it has a turn. Waiting for the turn has the same limit as the
    /// request itself, so a caller hears within twice that when Control does not answer.
    pub async fn send(self) -> Result<ControlResponse> {
        let _turn = if self.waits_for_turn {
            let turn = tokio::time::timeout(self.turn_wait, self.turn.acquire()).await;
            let Ok(turn) = turn else {
                bail!("Control is slow: no turn for this request within {} s", self.turn_wait.as_secs());
            };
            turn?
        } else {
            self.turn.try_acquire().map_err(|_| NoTurnFree)?
        };
        let response = self.request.send().await?;
        Ok(ControlResponse {
            status: response.status(),
            body: response.bytes().await?.to_vec(),
        })
    }
}

impl ControlResponse {
    pub fn status(&self) -> reqwest::StatusCode {
        self.status
    }

    pub async fn json<T: serde::de::DeserializeOwned>(self) -> serde_json::Result<T> {
        serde_json::from_slice(&self.body)
    }

    pub async fn text(self) -> Result<String, std::string::FromUtf8Error> {
        String::from_utf8(self.body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ortam_pki::Ca;

    const DAY: Duration = Duration::from_secs(24 * 3600);

    /// Control's internal listener, as far as a node needs it: the join route issues a
    /// certificate for the request's key under the name `node-7`, `/whoami` answers with the
    /// name of the client certificate, and the enrollment route answers a client certificate
    /// with `10.0.0.7:9101`. The first join is recorded in `joins` and then
    /// answered with an error, like a connection that broke after Control enrolled the node.
    async fn control_stand_in(ca: Arc<Ca>, joins: Arc<std::sync::Mutex<Vec<Vec<u8>>>>) -> String {
        use axum::{Extension, Json, Router, http::StatusCode, routing::{get, post}};
        use ortam_pki::{ClientCerts, Peer};
        let key = ortam_pki::generate_key().unwrap();
        let cert = ca.issue(CONTROL_NAME, &key.subject_public_key_info(), DAY).unwrap();
        let tls = Identity::new(vec![cert.der, ca.cert_der().to_vec()], &key).unwrap();
        let join_ca = ca.clone();
        let app = Router::new()
            .route(
                "/internal/v1/nodes/join",
                post(move |Json(req): Json<NodeJoinReq>| {
                    let (ca, joins) = (join_ca.clone(), joins.clone());
                    async move {
                        let spki = ortam_pki::csr_public_key(&req.csr_pem).unwrap();
                        let mut joins = joins.lock().unwrap();
                        joins.push(spki.clone());
                        if joins.len() == 1 {
                            return Err(StatusCode::BAD_GATEWAY);
                        }
                        Ok(Json(NodeJoinResp {
                            node_id: "node-7".into(),
                            certificate_pem: ca.issue(&ortam_pki::node_name("node-7"), &spki, DAY).unwrap().pem,
                            ca_certificate_pem: ca.cert_pem(),
                        }))
                    }
                }),
            )
            .route(
                "/whoami",
                post(|Extension(peer): Extension<Peer>| async move {
                    peer.cert.map(|c| c.name.clone()).unwrap_or_default()
                }),
            )
            .route(
                "/internal/v1/nodes/enrollment",
                get(|Extension(peer): Extension<Peer>| async move {
                    let name = peer.cert.ok_or(StatusCode::FORBIDDEN)?.name.clone();
                    Ok::<_, StatusCode>(Json(NodeEnrollmentResp { node_id: name, rpc_addr: "10.0.0.7:9101".into() }))
                }),
            );
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap().to_string();
        let config = ortam_pki::server_config(tls, ca.cert_der(), ClientCerts::Optional).unwrap();
        tokio::spawn(ortam_pki::serve(tcp, Some(config), crate::RPC_LIMITS, app));
        format!("https://{addr}")
    }

    #[tokio::test]
    async fn join_stores_an_identity_that_serves_and_a_lost_answer_is_retried_with_the_same_key() {
        let dir = tempfile::tempdir().unwrap();
        let (ca, _) = Ca::create().unwrap();
        let ca = Arc::new(ca);
        let joins = Arc::new(std::sync::Mutex::new(Vec::new()));
        let control_url = control_stand_in(ca.clone(), joins.clone()).await;
        let token_file = dir.path().join("join.token");
        let write_token = |fingerprint| {
            let token = JoinToken::generate(fingerprint);
            secret_file::replace(&token_file, format!("{}\n", token.encode().as_str()).as_bytes()).unwrap();
            token.id
        };
        let args = JoinArgs {
            control_url: control_url.clone(),
            token_file: token_file.clone(),
            identity_dir: dir.path().join("identity"),
        };

        // A token for another cluster: the node does not send it anywhere.
        let (other_ca, _) = Ca::create().unwrap();
        write_token(other_ca.fingerprint());
        assert!(join(args.clone()).await.is_err());
        assert!(joins.lock().unwrap().is_empty(), "the request never reached Control");

        // The first answer is lost: nothing is installed, and the key is kept for the retry.
        let first = write_token(ca.fingerprint());
        assert!(join(args.clone()).await.is_err());
        assert!(joining_key_path(&args.identity_dir, &first).exists());
        assert!(NodeIdentity::load(&args.identity_dir, "node-7").is_err());

        // The retry asks for the same key and installs the identity.
        join(args.clone()).await.unwrap();
        let asked = joins.lock().unwrap().clone();
        assert_eq!(asked.len(), 2);
        assert_eq!(asked[0], asked[1], "the retry presented the same public key");
        assert!(!joining_key_path(&args.identity_dir, &first).exists());
        let identity = NodeIdentity::load(&args.identity_dir, "node-7").unwrap();
        assert_eq!(identity.tls.leaf().unwrap().spki_der, asked[0]);

        // With it the node reaches Control as itself, over mutual TLS.
        let control = ControlClient::new(&control_url, &identity).unwrap();
        let who = control.post("/whoami").send().await.unwrap().text().await.unwrap();
        assert_eq!(who, ortam_pki::node_name("node-7"));
        // And asks it where it is enrolled (`ortam-node enrollment`), with the same identity.
        let asking = EnrollmentArgs {
            node_id: "node-7".into(),
            control_url: control_url.clone(),
            identity_dir: args.identity_dir.clone(),
        };
        assert_eq!(enrolled_rpc_addr(&asking).await.unwrap(), "10.0.0.7:9101");
        let other = EnrollmentArgs { node_id: "node-8".into(), ..asking };
        assert!(enrolled_rpc_addr(&other).await.is_err(), "an identity that does not match --node-id is not used");
        // A renewed certificate is presented from the next request on.
        let renewed = ca.issue(&ortam_pki::node_name("node-7"), &asked[0], 2 * DAY).unwrap();
        identity.install_renewed(&renewed.pem).unwrap();
        assert_eq!(control.post("/whoami").send().await.unwrap().status(), 200);
        assert!(identity.tls.leaf().unwrap().remaining() > DAY);

        // Control's trust in the enrollment outlives a renewal. A join with another token makes a
        // new key, never one a join with an earlier token left (here as if that join had died
        // after it installed its identity), and forgets the trust.
        assert!(!identity.trusted());
        identity.trust().unwrap();
        identity.install_renewed(&ca.issue(&ortam_pki::node_name("node-7"), &asked[0], 2 * DAY).unwrap().pem).unwrap();
        assert!(NodeIdentity::load(&args.identity_dir, "node-7").unwrap().trusted());
        let left = joining_key_path(&args.identity_dir, &first);
        secret_file::replace(&left, identity.key.serialize_pem().as_bytes()).unwrap();
        write_token(ca.fingerprint());
        join(args.clone()).await.unwrap();
        assert_ne!(joins.lock().unwrap().last(), Some(&asked[0]), "the join reused an earlier token's key");
        assert!(!left.exists());
        assert!(!args.identity_dir.join(TRUSTED_FILE).exists());
        assert!(!NodeIdentity::load(&args.identity_dir, "node-7").unwrap().trusted());
        // The node that still runs with the first identity gets a renewal: it does not overwrite
        // the identity the join installed.
        let joined = NodeIdentity::load(&args.identity_dir, "node-7").unwrap().tls.leaf().unwrap().spki_der;
        let renewed = ca.issue(&ortam_pki::node_name("node-7"), &asked[0], 2 * DAY).unwrap();
        assert!(identity.install_renewed(&renewed.pem).is_err());
        assert_eq!(NodeIdentity::load(&args.identity_dir, "node-7").unwrap().tls.leaf().unwrap().spki_der, joined);
        assert_ne!(joined, asked[0]);
        // A renewal that comes while a join replaces the identity waits for it, and then finds
        // the identity replaced. Here the node runs with the join's identity and another join
        // replaces it again under the lock.
        let current = Arc::new(NodeIdentity::load(&args.identity_dir, "node-7").unwrap());
        let held = lock_identity(&args.identity_dir).unwrap();
        let renewal = ca.issue(&ortam_pki::node_name("node-7"), &joined, 2 * DAY).unwrap();
        let renewing = std::thread::spawn({
            let current = current.clone();
            move || current.install_renewed(&renewal.pem)
        });
        std::thread::sleep(Duration::from_millis(200));
        assert!(!renewing.is_finished(), "the renewal did not wait for the identity's lock");
        let other = ortam_pki::generate_key().unwrap();
        let other_cert = ca.issue(&ortam_pki::node_name("node-7"), &other.subject_public_key_info(), DAY).unwrap();
        write_identity(&args.identity_dir, &other, &other_cert.pem).unwrap();
        drop(held);
        assert!(renewing.join().unwrap().is_err());
        assert_eq!(NodeIdentity::load(&args.identity_dir, "node-7").unwrap().tls.leaf().unwrap().spki_der, other.subject_public_key_info());
        drop(lock_identity(&args.identity_dir).unwrap());

        // A join installs its identity only under the lock: one that Control answered waits
        // while a renewal holds it, and installs once it is let go.
        let before = NodeIdentity::load(&args.identity_dir, "node-7").unwrap().tls.leaf().unwrap().spki_der;
        let held = lock_identity(&args.identity_dir).unwrap();
        write_token(ca.fingerprint());
        let asked_before = joins.lock().unwrap().len();
        let joining = std::thread::spawn({
            let args = args.clone();
            move || tokio::runtime::Runtime::new().unwrap().block_on(join(args))
        });
        let asked = async {
            while joins.lock().unwrap().len() == asked_before && !joining.is_finished() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), asked).await.expect("the join never asked Control");
        assert!(!joining.is_finished(), "the join ended before it asked Control, or did not wait for the identity's lock");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!joining.is_finished(), "the join did not wait for the identity's lock");
        assert_eq!(NodeIdentity::load(&args.identity_dir, "node-7").unwrap().tls.leaf().unwrap().spki_der, before);
        drop(held);
        tokio::task::spawn_blocking(move || joining.join().unwrap()).await.unwrap().unwrap();
        assert_ne!(NodeIdentity::load(&args.identity_dir, "node-7").unwrap().tls.leaf().unwrap().spki_der, before);

        // A plain-HTTP Control URL is refused before anything is sent.
        let plain = JoinArgs { control_url: control_url.replace("https://", "http://"), ..args };
        assert!(join(plain).await.is_err());
    }

    #[test]
    fn loads_only_its_own_identity_and_installs_only_its_own_renewal() {
        let dir = tempfile::tempdir().unwrap();
        let (ca, _) = Ca::create().unwrap();
        let key = ortam_pki::generate_key().unwrap();
        let spki = key.subject_public_key_info();
        let cert = ca.issue(&ortam_pki::node_name("n1"), &spki, DAY).unwrap();
        assert!(NodeIdentity::load(dir.path(), "n1").is_err(), "not joined yet");
        secret_file::replace(&dir.path().join(CA_FILE), ca.cert_pem().as_bytes()).unwrap();
        write_identity(dir.path(), &key, &cert.pem).unwrap();

        let identity = NodeIdentity::load(dir.path(), "n1").unwrap();
        assert_eq!(identity.ca_der, ca.cert_der());
        assert!(NodeIdentity::load(dir.path(), "n2").is_err(), "another node's id");

        let renewed = ca.issue(&ortam_pki::node_name("n1"), &spki, 2 * DAY).unwrap();
        identity.install_renewed(&renewed.pem).unwrap();
        assert!(identity.tls.leaf().unwrap().remaining() > DAY);
        let reloaded = NodeIdentity::load(dir.path(), "n1").unwrap();
        assert!(reloaded.tls.leaf().unwrap().remaining() > DAY);

        // A certificate for another node or another key is not installed.
        let other_name = ca.issue(&ortam_pki::node_name("n2"), &spki, 3 * DAY).unwrap();
        assert!(identity.install_renewed(&other_name.pem).is_err());
        let other_key = ortam_pki::generate_key().unwrap().subject_public_key_info();
        let other = ca.issue(&ortam_pki::node_name("n1"), &other_key, 3 * DAY).unwrap();
        assert!(identity.install_renewed(&other.pem).is_err());
        assert!(NodeIdentity::load(dir.path(), "n1").unwrap().tls.leaf().unwrap().remaining() <= 2 * DAY);
    }

    /// A node with far more to say than Control lets one address say at once: every request
    /// is answered, at most `NODE_MAX_INTERNAL_REQUESTS` are open at any moment, SSH logins
    /// cannot take the turns a Start needs, and the heartbeat does not wait for the rest. A
    /// client without the bound is cut off at the share of one address.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_busy_node_is_never_refused_and_its_heartbeat_does_not_wait() {
        use axum::{Router, routing::post};
        use std::sync::atomic::{AtomicUsize, Ordering};

        const SOON: Duration = Duration::from_secs(20);
        // Control's internal listener as one node's address sees it.
        let one_address = 2 * NODE_MAX_INTERNAL_REQUESTS;
        let limits = ortam_pki::Limits {
            connections: 256,
            connections_per_source: one_address,
            ..crate::RPC_LIMITS
        };
        // `/held` answers only when the test lets it: `open` requests are inside it now.
        let (open, release) = (Arc::new(AtomicUsize::new(0)), Arc::new(Semaphore::new(0)));
        let held = {
            let (open, release) = (open.clone(), release.clone());
            post(move || {
                let (open, release) = (open.clone(), release.clone());
                async move {
                    open.fetch_add(1, Ordering::SeqCst);
                    release.acquire().await.unwrap().forget();
                    open.fetch_sub(1, Ordering::SeqCst);
                    "done"
                }
            })
        };
        let app = Router::new()
            .route("/held", held)
            .route("/internal/v1/nodes/heartbeat", post(|| async { "beat" }));
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", tcp.local_addr().unwrap());
        tokio::spawn(ortam_pki::serve_seen_from(tcp, None, limits, app, "203.0.113.9".parse().unwrap()));
        // Waits until exactly `count` requests are held, and checks no further one gets in.
        let held_open = |count: usize| {
            let open = open.clone();
            async move {
                let reached = async {
                    while open.load(Ordering::SeqCst) < count {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                };
                tokio::time::timeout(SOON, reached).await.expect("the requests to be open");
                tokio::time::sleep(Duration::from_millis(200)).await;
                assert_eq!(open.load(Ordering::SeqCst), count);
            }
        };
        let quick = |control: ControlClient| async move {
            let sent = control.post("/internal/v1/nodes/heartbeat").send();
            tokio::time::timeout(SOON, sent).await.expect("an answer while other requests are held").unwrap().status()
        };

        let control = ControlClient::plain(&base);
        let send_held = |control: ControlClient| {
            tokio::spawn(async move { control.post("/held").send().await.map(|r| r.status().as_u16()) })
        };
        // SSH logins to running Sandboxes take all the turns kept for them, and logins that
        // wait for Control to start a Sandbox on this node take theirs. What that Start asks
        // Control still goes through.
        let logins: Vec<_> = (0..30).map(|_| send_held(control.for_ssh_logins())).collect();
        held_open(SSH_LOGIN_TURNS).await;
        let starts: Vec<_> = (0..SSH_START_TURNS).map(|_| send_held(control.for_ssh_starts())).collect();
        held_open(SSH_LOGIN_TURNS + SSH_START_TURNS).await;
        assert_eq!(quick(control.clone()).await, 200);

        // A login that may wait for a Start never waits for a turn: with none free it is
        // refused at once, and is not sent.
        let sent = control.for_ssh_starts().post("/held").timeout(Duration::from_secs(300)).send();
        let refused = tokio::time::timeout(Duration::from_secs(1), sent).await.expect("refused at once").err().expect("no turn was free");
        assert!(refused.is::<NoTurnFree>(), "{refused:#}");

        // A request that gets no turn gives up after the wait it is allowed, with an error
        // that says why; it is not sent late.
        let mut impatient = control.for_ssh_logins();
        impatient.turn_wait = Duration::from_millis(300);
        let waited = std::time::Instant::now();
        let error = impatient.post("/held").send().await.err().expect("no turn was free").to_string();
        assert!(error.contains("no turn for this request"), "{error}");
        assert!(waited.elapsed() < SOON);
        assert_eq!(open.load(Ordering::SeqCst), SSH_LOGIN_TURNS + SSH_START_TURNS);

        // A request that may take long waits as long for its turn.
        let patient = control.post("/held").timeout(Duration::from_secs(300));
        assert_eq!(patient.turn_wait, Duration::from_secs(300));

        // 201 more requests at once: every SSH session re-checking its key, plus upload links
        // and Execution reports. The node's turns are all taken, and the heartbeat loop still
        // gets its answers.
        let busy: Vec<_> = (0..201)
            .map(|n| send_held([control.for_ssh_logins(), control.clone(), control.for_ssh_checks()][n % 3].clone()))
            .collect();
        held_open(NODE_MAX_INTERNAL_REQUESTS - 1).await;
        for _ in 0..3 {
            assert_eq!(quick(control.for_heartbeat_loop()).await, 200);
        }
        assert_eq!(open.load(Ordering::SeqCst), NODE_MAX_INTERNAL_REQUESTS - 1);
        // Every one of them is answered in the end: none was refused for the node's own load.
        release.add_permits(30 + SSH_START_TURNS + 201);
        for request in logins.into_iter().chain(starts).chain(busy) {
            let answered = tokio::time::timeout(SOON, request).await.expect("an answer");
            assert_eq!(answered.unwrap().unwrap(), 200, "a node was refused for its own load");
        }

        // The same load from a client that does not queue: the listener holds it to one
        // address's share and closes the rest.
        let unbounded = reqwest::Client::builder().pool_max_idle_per_host(0).build().unwrap();
        let refused_so_far = Arc::new(AtomicUsize::new(0));
        let flood: Vec<_> = (0..200)
            .map(|_| {
                let (sent, refused) = (unbounded.post(format!("{base}/held")).send(), refused_so_far.clone());
                tokio::spawn(async move {
                    let answer = sent.await;
                    refused.fetch_add(usize::from(answer.is_err()), Ordering::SeqCst);
                    answer
                })
            })
            .collect();
        // Its share is what gets in. (A connection the node just closed can still hold a place
        // for a moment, which is why one address gets twice what a node uses.) All 200 are
        // waited for: a connection that found the listener's queue full is tried again only
        // after a second.
        let settled = async {
            loop {
                let got_in = open.load(Ordering::SeqCst);
                if got_in + refused_so_far.load(Ordering::SeqCst) == 200 {
                    return got_in;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let got_in = tokio::time::timeout(SOON, settled).await.expect("every request of the flood to be let in or refused");
        assert!(got_in <= one_address, "{got_in} connections from one address were served at once");
        assert!(got_in > NODE_MAX_INTERNAL_REQUESTS, "only {got_in} got in: a node would have no headroom");
        release.add_permits(got_in);
        let mut refused = 0;
        for request in flood {
            if tokio::time::timeout(SOON, request).await.expect("an answer or a refusal").unwrap().is_err() {
                refused += 1;
            }
        }
        assert_eq!(refused, 200 - got_in, "everything beyond the share is closed");
    }
}
