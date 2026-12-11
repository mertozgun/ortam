//! The `/v1` client: one authenticated HTTP client, and API errors turned into short messages
//! that say what to do next.

use crate::config::Settings;
use crate::output::note;
use anyhow::{Context, Result, anyhow, bail};
use reqwest::{Method, StatusCode, header};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::time::{Duration, Instant};

/// The largest page the API serves.
const PAGE_SIZE: usize = 200;
/// A change the API answers from the database, or with one call to a server that does not save.
const CHANGE_TIMEOUT: Duration = Duration::from_secs(660);
/// A change bounded by progress: one that may start a Sandbox (Start, an Execute that wakes one),
/// which the API answers when the Sandbox runs, after a Start that goes forward up to an hour and
/// what it may do before it sends the Start (the contract's Start: 4,200 s); or one that saves a
/// disk (Stop, Snapshot, promote), which it answers once the save that goes on up to an hour is
/// committed. A minute more for the way there and back.
pub const PROGRESS_TIMEOUT: Duration = Duration::from_secs(4260);
/// Reads are answered from the database, or by one short call to a server.
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How often a change is sent again when no answer came or the API said it cannot take it
/// right now, and the pause before the first of those; each later pause is twice as long.
const RETRIES: u32 = 3;
const FIRST_RETRY_PAUSE: Duration = Duration::from_millis(500);
/// How long a change waits, from the first such answer, while the API says that no server can
/// take it right now and when to ask again (`503` with `Retry-After`). A server that wipes the
/// space a Start needs can take minutes, and says how long. This time is not counted in
/// the change's own timeout, so the try after the wait still has all of it.
const REFUSED_WAIT: Duration = Duration::from_secs(600);
/// The header that makes sending a change again safe: the API runs a request it has seen
/// under the same key at most once at a time, and answers a repeat of one that succeeded with
/// the first answer.
const IDEMPOTENCY_KEY: &str = "idempotency-key";

/// An answer from the API that is not a success.
#[derive(Debug, PartialEq)]
pub struct ApiError {
    pub status: u16,
    /// The API's own `error` text.
    pub message: String,
    pub retry_after_secs: Option<u64>,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            status,
            message,
            retry_after_secs,
        } = self;
        match status {
            401 => write!(f, "the API key was refused; run `ortam login`"),
            403 => write!(f, "not allowed with this API key: {message}"),
            // "not found" alone could mean a typo or another organization's object: say which
            // ids count. Other 404s (output that is gone) explain themselves.
            404 if message.ends_with("not found") => {
                write!(f, "{message} (nothing with that id in your organization)")
            }
            429 => match retry_after_secs {
                Some(secs) => write!(f, "too many failed attempts; retry in {secs} s"),
                None => write!(f, "too many failed attempts; retry later"),
            },
            500..=599 => write!(
                f,
                "{message} (HTTP {status}); retry, and run `ortam status` if it keeps failing"
            ),
            _ => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for ApiError {}

/// No answer came from the API: it could not be connected to, or the request failed on the
/// way. Whether the request took effect is not known.
#[derive(Debug)]
pub struct Unreachable {
    pub message: String,
    /// Whether the request may have reached the API: not when no connection was made.
    pub maybe_sent: bool,
}

impl std::fmt::Display for Unreachable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Unreachable {}

/// Put on the error of a change that failed after an earlier try of it may have reached the
/// API: the change may have taken effect all the same.
#[derive(Debug)]
pub struct MaybeDone;

impl std::fmt::Display for MaybeDone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an earlier try may have taken effect")
    }
}

/// What to do about a change that failed, when it was sent with an `Idempotency-Key`.
#[derive(Debug, PartialEq)]
enum Again {
    /// An earlier try of this very request is still running in the API: ask again for its
    /// result after this long, for as long as the request itself is given.
    StillRunning(Duration),
    /// No server can take the request right now, and the API says to ask again after this
    /// long: waited for, for up to `REFUSED_WAIT` in all.
    After(Duration),
    /// No answer, or the API cannot take the request right now: worth a few more tries.
    Retry,
    No,
}

fn again(e: &anyhow::Error) -> Again {
    if e.is::<Unreachable>() {
        return Again::Retry;
    }
    match e.downcast_ref::<ApiError>() {
        // Only the refusal of a request that is still running carries `Retry-After` on a 409;
        // every other conflict is the request's own answer.
        Some(ApiError {
            status: 409,
            retry_after_secs: Some(secs),
            ..
        }) => Again::StillRunning(Duration::from_secs((*secs).clamp(1, 10))),
        Some(ApiError {
            status: 503,
            retry_after_secs: Some(secs),
            ..
        }) => Again::After(Duration::from_secs((*secs).max(1))),
        // Without `Retry-After`: a proxy in front of an API that restarts answers so.
        Some(ApiError { status: 503, .. }) => Again::Retry,
        _ => Again::No,
    }
}

/// The answers of one change that said no server can take it right now: since when, and
/// whether the wait was said.
#[derive(Default)]
struct Refusals {
    since: Option<Instant>,
    shown: bool,
}

impl Refusals {
    /// How long to wait from `now` when the API asks for `wait`: as asked, or what is left of
    /// `REFUSED_WAIT` since the first refusal when that is less, for a last try at its end.
    /// When nothing is left, or the API alone asks for more than `REFUSED_WAIT`, says why the
    /// change gives up.
    fn wait(&mut self, now: Instant, wait: Duration) -> Result<Duration, String> {
        let since = *self.since.get_or_insert(now);
        if wait > REFUSED_WAIT {
            return Err(format!(
                "the API asks to wait {} s, longer than ortam waits ({} s)",
                wait.as_secs(),
                REFUSED_WAIT.as_secs()
            ));
        }
        // Durations, not instants: the API's number can be too large to add to an instant.
        let waited = now.saturating_duration_since(since);
        match REFUSED_WAIT.saturating_sub(waited) {
            Duration::ZERO => Err(format!("still refused after waiting {} s", waited.as_secs())),
            left => Ok(wait.min(left)),
        }
    }

    /// Whether the wait is still to be said: once per change. The reason can change from one
    /// answer to the next (an operator key's carries each server's numbers); the error after
    /// the last one says it.
    fn first_said(&mut self) -> bool {
        !std::mem::replace(&mut self.shown, true)
    }
}

/// Ends the waits of a change before it is sent again: when it turns `true`, the change stops
/// with its last failure instead of asking again, if no try may have reached the API. A
/// request on its way is still answered, and a try that may be running in the API is still
/// asked about.
pub type StopWaiting = tokio::sync::watch::Receiver<bool>;

/// The API takes a key only over TLS, or over plain HTTP on this machine, which is how
/// `ortam-control` serves it without a certificate.
pub fn check_url(raw: &str) -> Result<String> {
    let url =
        reqwest::Url::parse(raw).map_err(|e| anyhow!("the API URL '{raw}' is not a URL: {e}"))?;
    let host = url.host_str().unwrap_or_default();
    let loopback = host == "localhost"
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match url.scheme() {
        "https" => {}
        "http" if loopback => {}
        "http" => bail!("the API URL '{raw}' would send the API key unencrypted; use https://"),
        other => bail!("the API URL '{raw}' must start with https://, not {other}://"),
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        bail!("the API URL '{raw}' must be the address alone, without a path");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("the API URL must not hold a user name or password; the API key is the credential");
    }
    Ok(url.origin().ascii_serialization())
}

pub struct Api {
    http: reqwest::Client,
    base: String,
    verbose: bool,
    /// Whether a wait for room is said on stderr.
    say_waits: bool,
}

impl Api {
    pub fn new(settings: &Settings, key: &str, verbose: bool) -> Result<Self> {
        let bearer = zeroize::Zeroizing::new(format!("Bearer {key}"));
        let mut authorization = header::HeaderValue::from_str(&bearer)
            .map_err(|_| anyhow!("the API key holds characters a key cannot have"))?;
        authorization.set_sensitive(true);
        let mut builder = reqwest::Client::builder()
            .default_headers(header::HeaderMap::from_iter([(
                header::AUTHORIZATION,
                authorization,
            )]))
            .user_agent(concat!("ortam/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(CONNECT_TIMEOUT)
            // A Start can take an hour to answer: probes keep the connection known to the
            // firewalls and NATs on the way.
            .tcp_keepalive(Duration::from_secs(30))
            // The API answers from the address it was given. A redirect would carry the key
            // to wherever it points, over plain HTTP too.
            .redirect(reqwest::redirect::Policy::none());
        let ca_cert = match &settings.ca_cert {
            Some(path) => Some((
                path,
                std::fs::read(path)
                    .with_context(|| format!("read the CA certificate {}", path.display()))?,
            )),
            None => None,
        };
        let roots = trusted_roots(
            rustls_native_certs::load_native_certs().certs,
            ca_cert.as_ref().map(|(path, pem)| (path.as_path(), pem.as_slice())),
        )?;
        builder = builder.use_preconfigured_tls(tls_trusting(roots)?);
        let base = check_url(&settings.api_url)?;
        // Plain HTTP is accepted because it stays on this machine. A proxy from the
        // environment would carry the key off it, unencrypted.
        if base.starts_with("http://") {
            builder = builder.no_proxy();
        }
        Ok(Self {
            http: builder.build()?,
            base,
            verbose,
            say_waits: true,
        })
    }

    /// Without the line that says what a change waits for: under `--json` stderr holds the
    /// error object alone.
    pub fn quiet_waits(self) -> Self {
        Self {
            say_waits: false,
            ..self
        }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.call(Method::GET, path, None).await
    }

    /// A read the API may hold for up to `wait` before it answers.
    pub async fn get_held<T: DeserializeOwned>(&self, path: &str, wait: Duration) -> Result<T> {
        self.send(Method::GET, path, None, None, READ_TIMEOUT + wait)
            .await
    }

    pub async fn post<T: DeserializeOwned>(&self, path: &str, body: Option<&Value>) -> Result<T> {
        self.call(Method::POST, path, body).await
    }

    /// [`Api::post`] of a change that may start a Sandbox, given [`PROGRESS_TIMEOUT`].
    pub async fn post_start<T: DeserializeOwned>(&self, path: &str, body: Option<&Value>) -> Result<T> {
        self.call_until(Method::POST, path, body, None, PROGRESS_TIMEOUT).await
    }

    /// [`Api::post`] of a change that saves a disk (a Stop, a Snapshot, a promote): a save is
    /// bounded by its progress and the same hour as a Start, so it is given [`PROGRESS_TIMEOUT`] too.
    pub async fn post_save<T: DeserializeOwned>(&self, path: &str, body: Option<&Value>) -> Result<T> {
        self.call_until(Method::POST, path, body, None, PROGRESS_TIMEOUT).await
    }

    /// One request of a command. A read is sent once. A change is sent with a new
    /// `Idempotency-Key` and, when no answer comes or the API cannot take it right now, sent
    /// again under the same key, so it takes effect once however many tries it needs. All
    /// its tries together get the time one change is given. While the API says when to ask
    /// again, one line on stderr says what is waited for.
    pub async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T> {
        self.call_until(method, path, body, None, CHANGE_TIMEOUT).await
    }

    /// [`Api::post_start`] whose waits before sending again end when `stop` turns `true`.
    pub async fn post_start_until<T: DeserializeOwned>(
        &self,
        path: &str,
        body: Option<&Value>,
        stop: &StopWaiting,
    ) -> Result<T> {
        self.call_until(Method::POST, path, body, Some(stop), PROGRESS_TIMEOUT).await
    }

    async fn call_until<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        stop: Option<&StopWaiting>,
        timeout: Duration,
    ) -> Result<T> {
        if method == Method::GET {
            return self.send(method, path, body, None, READ_TIMEOUT).await;
        }
        let key = uuid::Uuid::new_v4().to_string();
        let mut give_up = Instant::now() + timeout;
        let (mut retries, mut pause) = (RETRIES, FIRST_RETRY_PAUSE);
        // Whether any try so far may have reached the API. No later failure takes that back
        // (a refusal can come from in front of the handler that ran the earlier try), so the
        // error then says so.
        let mut maybe_done = false;
        let mut refusals = Refusals::default();
        let gave_up = |failed: anyhow::Error, maybe_done: bool| match maybe_done {
            true => failed.context(MaybeDone),
            false => failed,
        };
        loop {
            let left = give_up.saturating_duration_since(Instant::now());
            let failed = match self
                .send(method.clone(), path, body, Some(&key), left)
                .await
            {
                Ok(answer) => return Ok(answer),
                Err(e) => e,
            };
            let next = again(&failed);
            let (wait, still_running) = match next {
                Again::StillRunning(wait) => (wait, true),
                Again::After(wait) => match refusals.wait(Instant::now(), wait) {
                    Ok(wait) => (wait, false),
                    Err(why) => return Err(gave_up(failed.context(why), maybe_done)),
                },
                Again::Retry if retries > 0 => {
                    retries -= 1;
                    pause *= 2;
                    (pause / 2, false)
                }
                _ => return Err(gave_up(failed, maybe_done)),
            };
            maybe_done |= still_running
                || failed
                    .downcast_ref::<Unreachable>()
                    .is_some_and(|sent| sent.maybe_sent);
            let refused = matches!(next, Again::After(_));
            if refused {
                give_up += wait;
            }
            if Instant::now() + wait >= give_up {
                // The API's "still running" is not the request's answer: none came in time.
                return Err(match still_running {
                    true => Unreachable {
                        message: format!(
                            "no answer in time from {}: the API is still working on the request",
                            self.base
                        ),
                        maybe_sent: true,
                    }
                    .into(),
                    false => gave_up(failed, maybe_done),
                });
            }
            // A stop ends a wait only when no try may have reached the API. After one that may
            // have, even a refusal does not say it did not run (the API can refuse a repeat for
            // its load before it looks at the key), so its answer is still asked for.
            let stop = stop.filter(|_| !maybe_done);
            if stop.is_some_and(|stop| *stop.borrow()) {
                return Err(gave_up(failed.context("stopped waiting"), maybe_done));
            }
            if let Some(api) = failed.downcast_ref::<ApiError>()
                && refused
                && self.say_waits
                && refusals.first_said()
            {
                note!(
                    "ortam: waiting: {} (asking again in {} s)",
                    api.message,
                    wait.as_secs()
                );
            }
            if self.verbose {
                note!(
                    "{method} {path}: {failed}; trying again in {} ms",
                    wait.as_millis()
                );
            }
            match stop {
                // The stop first: a timer that ran out meanwhile does not send the request again.
                Some(stop) => {
                    let mut stop = stop.clone();
                    tokio::select! {
                        biased;
                        _ = stop.wait_for(|stopped| *stopped) => {
                            return Err(gave_up(failed.context("stopped waiting"), maybe_done));
                        }
                        _ = tokio::time::sleep(wait) => {}
                    }
                }
                None => tokio::time::sleep(wait).await,
            }
        }
    }

    /// Sends one request once. With `--verbose` it prints the method, path, status and time:
    /// never a header or a body, so never the key.
    async fn send<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        idempotency_key: Option<&str>,
        timeout: Duration,
    ) -> Result<T> {
        let started = Instant::now();
        let mut request = self
            .http
            .request(method.clone(), format!("{}{path}", self.base))
            .timeout(timeout);
        if let Some(body) = body {
            request = request.json(body);
        }
        if let Some(key) = idempotency_key {
            request = request.header(IDEMPOTENCY_KEY, key);
        }
        let response = request.send().await.map_err(|e| {
            let what = if e.is_timeout() {
                "no answer in time from"
            } else if e.is_connect() {
                "could not connect to"
            } else {
                "the request failed to"
            };
            Unreachable {
                message: format!("{what} {}: {}", self.base, root_cause(&e)),
                maybe_sent: !e.is_connect(),
            }
        })?;
        let status = response.status();
        if self.verbose {
            note!(
                "{method} {path} -> {} ({} ms)",
                status.as_u16(),
                started.elapsed().as_millis()
            );
        }
        if status.is_success() {
            // An answer that breaks off is as good as none; one that is not what this
            // command reads is a mismatch between this tool and the API.
            let body = response.bytes().await.map_err(|e| Unreachable {
                message: format!(
                    "the answer from {} broke off: {}",
                    self.base,
                    root_cause(&e)
                ),
                maybe_sent: true,
            })?;
            return serde_json::from_slice(&body).with_context(|| {
                format!("{method} {path}: the answer is not the JSON this command expects")
            });
        }
        let retry_after_secs = response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok());
        let message = response
            .json::<Value>()
            .await
            .ok()
            .and_then(|body| body["error"].as_str().map(str::to_owned))
            .unwrap_or_else(|| reason(status));
        Err(ApiError {
            status: status.as_u16(),
            message,
            retry_after_secs,
        }
        .into())
    }

    /// Every object of a list route (`/v1/sandboxes`, `/v1/snapshots`), page after page.
    /// `field` is the response field that holds the page.
    pub async fn list(&self, path: &str, field: &str, include_deleted: bool) -> Result<Vec<Value>> {
        let mut all = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let mut url = format!("{path}?limit={PAGE_SIZE}");
            if include_deleted {
                url.push_str("&include_deleted=true");
            }
            if let Some(after) = &after {
                url.push_str(&format!("&after={after}"));
            }
            let mut page: Value = self.get(&url).await?;
            match page[field].take() {
                Value::Array(items) => all.extend(items),
                _ => bail!("GET {path}: the answer has no '{field}' list"),
            }
            match page["next_after"].as_str() {
                Some(next) => after = Some(next.to_owned()),
                None => return Ok(all),
            }
        }
    }
}

fn reason(status: StatusCode) -> String {
    status
        .canonical_reason()
        .unwrap_or("request failed")
        .to_lowercase()
}

/// The innermost error: reqwest's own text repeats the URL and wraps the useful part.
fn root_cause(e: &dyn std::error::Error) -> String {
    let mut cause = e;
    while let Some(inner) = cause.source() {
        cause = inner;
    }
    cause.to_string()
}

/// What the CLI trusts. With `--ca-cert`, that CA alone: the API key goes to no server another CA
/// vouches for. Without it, the public roots the CLI carries itself (it often runs where no trust
/// store is installed, in a minimal container of an agent or a CI job) and the operating system's
/// store (where a private CA goes). Control and the node trust the operating system's store alone.
pub fn trusted_roots(
    os: Vec<rustls::pki_types::CertificateDer<'static>>,
    ca_cert: Option<(&std::path::Path, &[u8])>,
) -> Result<rustls::RootCertStore> {
    use rustls::pki_types::pem::PemObject as _;
    let Some((path, pem)) = ca_cert else {
        let mut roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        roots.add_parsable_certificates(os);
        return Ok(roots);
    };
    let certs = rustls::pki_types::CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow!("parse the CA certificate {}: {e}", path.display()))?;
    if certs.is_empty() {
        bail!("{} holds no certificate", path.display());
    }
    let mut roots = rustls::RootCertStore::empty();
    for cert in certs {
        roots
            .add(cert)
            .with_context(|| format!("parse the CA certificate {}", path.display()))?;
    }
    Ok(roots)
}

/// A TLS client setting that trusts `roots`.
pub fn tls_trusting(roots: rustls::RootCertStore) -> Result<rustls::ClientConfig> {
    let mut config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    // As reqwest offers when it makes the setting itself.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A CA of a test's own, and an HTTPS server for `localhost` under it that answers `ok`.
    async fn private_ca_server() -> (rustls::pki_types::CertificateDer<'static>, u16) {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca = rcgen::CertificateParams::default();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_der = ca.self_signed(&ca_key).unwrap().der().to_vec();
        let issuer = rcgen::Issuer::from_ca_cert_der(&ca_der.clone().into(), ca_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap().signed_by(&leaf_key, &issuer).unwrap();
        let tls = ortam_pki::public_server_config(leaf.pem().as_bytes(), leaf_key.serialize_pem().as_bytes()).unwrap();
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        let limits = ortam_pki::Limits {
            connections: 8,
            connections_per_source: 8,
            handshake: Duration::from_secs(10),
            header_read: Duration::from_secs(10),
            body_read: Duration::from_secs(10),
            body_bytes: 1024,
        };
        let app = axum::Router::new().route("/", axum::routing::get(|| async { "ok" }));
        tokio::spawn(ortam_pki::serve(tcp, Some(tls), limits, app));
        (ca_der.into(), port)
    }

    async fn get(roots: rustls::RootCertStore, port: u16) -> Result<String> {
        let client = reqwest::Client::builder().use_preconfigured_tls(tls_trusting(roots)?).build()?;
        Ok(client.get(format!("https://localhost:{port}/")).send().await?.text().await?)
    }

    /// Without --ca-cert, with nothing in the operating system's store (a minimal container), the
    /// CLI still trusts the public CAs, and a private CA in that store is trusted too.
    #[tokio::test]
    async fn without_ca_cert_the_cli_trusts_public_cas_and_the_systems() {
        let public = trusted_roots(vec![], None).unwrap();
        assert!(public.len() >= 100 && public.len() == webpki_roots::TLS_SERVER_ROOTS.len(), "{}", public.len());
        let (ca, port) = private_ca_server().await;
        assert!(get(trusted_roots(vec![], None).unwrap(), port).await.is_err(), "a private CA is not a public one");
        assert_eq!(get(trusted_roots(vec![ca], None).unwrap(), port).await.unwrap(), "ok");
    }

    /// --ca-cert pins the API to that CA: neither a public CA nor one of the operating system's
    /// store can vouch for another server under the API's name.
    #[tokio::test]
    async fn with_ca_cert_the_cli_trusts_that_ca_alone() {
        let (ca, port) = private_ca_server().await;
        let (system_ca, system_port) = private_ca_server().await;
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, ca.as_ref())
        );
        let given = || trusted_roots(vec![system_ca.clone()], Some((std::path::Path::new("ca.pem"), pem.as_bytes()))).unwrap();
        assert_eq!(given().len(), 1);
        assert_eq!(get(given(), port).await.unwrap(), "ok");
        assert!(get(given(), system_port).await.is_err(), "a CA of the system's store is not the one given");
        let none = trusted_roots(vec![], Some((std::path::Path::new("empty.pem"), b"nothing here"))).unwrap_err();
        assert_eq!(format!("{none:#}"), "empty.pem holds no certificate");
    }

    fn message(status: u16, message: &str, retry_after_secs: Option<u64>) -> String {
        ApiError {
            status,
            message: message.into(),
            retry_after_secs,
        }
        .to_string()
    }

    #[test]
    fn api_errors_say_what_to_do_next() {
        assert_eq!(
            message(401, "missing or invalid API key", None),
            "the API key was refused; run `ortam login`"
        );
        assert_eq!(
            message(403, "this route needs an operator key", None),
            "not allowed with this API key: this route needs an operator key"
        );
        assert_eq!(
            message(404, "sandbox not found", None),
            "sandbox not found (nothing with that id in your organization)"
        );
        assert_eq!(
            message(404, "sandbox deleted; execution output removed", None),
            "sandbox deleted; execution output removed"
        );
        assert_eq!(
            message(409, "sandbox is Stopping", None),
            "sandbox is Stopping"
        );
        assert_eq!(
            message(400, "unknown size 'huge'", None),
            "unknown size 'huge'"
        );
        assert_eq!(
            message(429, "too many", Some(7)),
            "too many failed attempts; retry in 7 s"
        );
        assert_eq!(
            message(429, "too many", None),
            "too many failed attempts; retry later"
        );
        assert_eq!(
            message(
                503,
                "no server can take this right now; try again later",
                None
            ),
            "no server can take this right now; try again later (HTTP 503); retry, and run `ortam status` if it keeps failing"
        );
    }

    #[test]
    fn a_change_is_sent_again_only_when_that_cannot_run_it_twice_or_hide_its_answer() {
        let api = |status, retry_after_secs| {
            anyhow::Error::new(ApiError {
                status,
                message: String::new(),
                retry_after_secs,
            })
        };
        let unreachable = |maybe_sent| {
            anyhow::Error::new(Unreachable {
                message: "no answer".into(),
                maybe_sent,
            })
        };
        // No answer: the request may or may not have arrived, and the key makes either safe.
        assert_eq!(again(&unreachable(true)), Again::Retry);
        assert_eq!(again(&unreachable(false)), Again::Retry);
        // An earlier try is still running: wait for it as the API says, within bounds.
        assert_eq!(
            again(&api(409, Some(1))),
            Again::StillRunning(Duration::from_secs(1))
        );
        assert_eq!(
            again(&api(409, Some(0))),
            Again::StillRunning(Duration::from_secs(1))
        );
        assert_eq!(
            again(&api(409, Some(3600))),
            Again::StillRunning(Duration::from_secs(10))
        );
        // No server can take it right now: wait as long as the API says. Without that, a few
        // quick tries, as for no answer.
        assert_eq!(again(&api(503, None)), Again::Retry);
        assert_eq!(
            again(&api(503, Some(5))),
            Again::After(Duration::from_secs(5))
        );
        assert_eq!(
            again(&api(503, Some(0))),
            Again::After(Duration::from_secs(1))
        );
        assert_eq!(
            again(&api(503, Some(3600))),
            Again::After(Duration::from_secs(3600))
        );
        // Any other answer is the request's own: a conflict, a refusal, a failure to report.
        for status in [400, 401, 403, 404, 422, 429, 500, 502, 504, 507] {
            assert_eq!(again(&api(status, None)), Again::No, "{status}");
        }
        assert_eq!(again(&api(409, None)), Again::No);
        assert_eq!(again(&anyhow!("anything else")), Again::No);

        // The doubt is found on the error, and so is what the last try ran into.
        let in_doubt = api(503, None).context(MaybeDone);
        assert!(in_doubt.is::<MaybeDone>());
        assert_eq!(
            in_doubt.downcast_ref::<ApiError>().map(|api| api.status),
            Some(503)
        );
        assert!(format!("{in_doubt:#}").starts_with("an earlier try may have taken effect: "));
    }

    #[test]
    fn refusals_are_waited_out_for_a_bounded_time_from_the_first() {
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let five = Duration::from_secs(5);
        let mut refusals = Refusals::default();
        assert_eq!(refusals.wait(at(0), five), Ok(five));
        assert_eq!(refusals.wait(at(60), five), Ok(five));
        let s = Duration::from_secs;
        assert_eq!(refusals.wait(at(300), s(300)), Ok(s(300)), "ends at the limit");
        // A wait that would end past the limit is cut to it, for a last try then.
        assert_eq!(refusals.wait(at(590), s(30)), Ok(s(10)));
        assert_eq!(
            refusals.wait(at(600), five),
            Err("still refused after waiting 600 s".into())
        );
        // The longest wait Control asks for is waited for whole.
        assert_eq!(Refusals::default().wait(at(0), s(600)), Ok(s(600)));
        // A first answer that asks for more than the limit is not waited for at all.
        assert_eq!(
            Refusals::default().wait(at(0), Duration::from_secs(601)),
            Err("the API asks to wait 601 s, longer than ortam waits (600 s)".into())
        );
        // An answer too large to add to an instant is refused, not a panic.
        assert!(Refusals::default().wait(at(0), Duration::from_secs(u64::MAX)).is_err());
        assert_eq!(
            refusals.wait(at(10), Duration::from_secs(900)),
            Err("the API asks to wait 900 s, longer than ortam waits (600 s)".into())
        );
        assert!(refusals.wait(at(10), Duration::from_secs(u64::MAX)).is_err());
        // The wait is said once.
        assert!(refusals.first_said());
        assert!(!refusals.first_said());
    }

    #[test]
    fn the_key_only_travels_over_tls_or_to_this_machine() {
        assert_eq!(
            check_url("https://ortam.example/").unwrap(),
            "https://ortam.example"
        );
        assert_eq!(
            check_url("https://ortam.example:8443").unwrap(),
            "https://ortam.example:8443"
        );
        for local in [
            "http://127.0.0.1:8080",
            "http://localhost:8080",
            "http://[::1]:8080",
        ] {
            assert_eq!(check_url(local).unwrap(), local);
        }
        // What is used is the address as parsed, not as typed.
        assert_eq!(
            check_url("HTTPS://Ortam.Example:443/").unwrap(),
            "https://ortam.example"
        );
        for refused in [
            "https://ortam.example#fragment",
            "https://user:password@ortam.example",
            "https://user@ortam.example",
            "http://ortam.example",
            "http://10.0.0.5:8080",
            "ftp://ortam.example",
            "ortam.example",
            "https://ortam.example/v1",
            "https://ortam.example/?a=b",
        ] {
            assert!(check_url(refused).is_err(), "{refused}");
        }
    }
}
