//! Mutual TLS 1.3 between Control and nodes: one swappable identity per process, the server
//! settings for each listener, and HTTP clients that reach a peer by its certificate name.

use crate::cert::PeerCert;
use anyhow::{Context, Result, bail};
use ortam_proto::protocol::{PROTOCOL, PROTOCOL_HEADER, VERSION};
use rcgen::KeyPair;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, WebPkiServerVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// How [`os_roots`]'s error starts.
pub const NO_USABLE_CA: &str = "the operating system's trust store holds no usable CA certificate";

/// The CAs the operating system trusts: on Ubuntu /etc/ssl/certs, from ca-certificates, where an
/// operator adds a private CA with update-ca-certificates. A store that holds no certificate this
/// can use is an error that says where it was read and what to do.
pub fn os_roots() -> Result<RootCertStore> {
    let found = rustls_native_certs::load_native_certs();
    let mut roots = RootCertStore::empty();
    let (usable, _) = roots.add_parsable_certificates(found.certs);
    if usable == 0 {
        let why = found.errors.first().map(|e| format!(" ({e})")).unwrap_or_default();
        bail!(
            "{NO_USABLE_CA}{why}; it is read from $SSL_CERT_FILE and $SSL_CERT_DIR when they are set, else from \
             /etc/ssl/certs: install ca-certificates (sudo apt-get install ca-certificates), or fix the files there"
        );
    }
    Ok(roots)
}

/// A TLS client setting that trusts the operating system's store ([`os_roots`]), read once per
/// process.
pub fn os_tls() -> Result<ClientConfig> {
    static ROOTS: OnceLock<Result<Arc<RootCertStore>, String>> = OnceLock::new();
    let roots = ROOTS.get_or_init(|| os_roots().map(Arc::new).map_err(|e| format!("{e:#}"))).clone().map_err(anyhow::Error::msg)?;
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // As reqwest offers when it makes the setting itself.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

fn roots(ca_der: &[u8]) -> Result<Arc<RootCertStore>> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_der.to_vec()))
        .context("load the cluster CA certificate")?;
    Ok(Arc::new(roots))
}

/// The certificate and key this process presents, as a TLS server and as a TLS client. A
/// renewed certificate is swapped in with [`Identity::replace`] and used by every handshake
/// after that.
#[derive(Debug)]
pub struct Identity {
    current: RwLock<Arc<CertifiedKey>>,
}

impl Identity {
    /// `chain` is the leaf certificate first.
    pub fn new(chain: Vec<Vec<u8>>, key: &KeyPair) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            current: RwLock::new(certified(chain, key)?),
        }))
    }

    pub fn replace(&self, chain: Vec<Vec<u8>>, key: &KeyPair) -> Result<()> {
        *self.current.write().unwrap() = certified(chain, key)?;
        Ok(())
    }

    fn current(&self) -> Arc<CertifiedKey> {
        self.current.read().unwrap().clone()
    }

    /// The leaf certificate presented now.
    pub fn leaf(&self) -> Result<PeerCert> {
        PeerCert::parse(&self.current().cert[0])
    }
}

fn certified(chain: Vec<Vec<u8>>, key: &KeyPair) -> Result<Arc<CertifiedKey>> {
    if chain.is_empty() {
        bail!("an identity needs a certificate");
    }
    let key_der = PrivatePkcs8KeyDer::from(key.serialize_der());
    let signer = rustls::crypto::ring::sign::any_ecdsa_type(&key_der.into())
        .context("load the identity's private key")?;
    let certified = CertifiedKey::new(
        chain.into_iter().map(CertificateDer::from).collect(),
        signer,
    );
    certified
        .keys_match()
        .context("the certificate does not belong to the private key")?;
    Ok(Arc::new(certified))
}

impl ResolvesServerCert for Identity {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current())
    }
}

impl ResolvesClientCert for Identity {
    fn resolve(&self, _hints: &[&[u8]], _schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(self.current())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Whether a server insists on a client certificate.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ClientCerts {
    /// The handshake fails without a certificate from the cluster CA.
    Required,
    /// A client may connect without one; one it does present must be from the cluster CA.
    Optional,
}

/// TLS 1.3 server settings: present `identity`, verify client certificates against the cluster CA.
pub fn server_config(
    identity: Arc<Identity>,
    ca_der: &[u8],
    clients: ClientCerts,
) -> Result<Arc<ServerConfig>> {
    let verifier = WebPkiClientVerifier::builder_with_provider(roots(ca_der)?, provider());
    let verifier = match clients {
        ClientCerts::Required => verifier,
        ClientCerts::Optional => verifier.allow_unauthenticated(),
    }
    .build()
    .context("build the client certificate verifier")?;
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(identity);
    // No session resumption: a resumed session skips certificate verification, and every
    // connection here must prove its certificate again.
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

/// Maps the host part of the URLs built here to the real hosts behind them. A request to
/// `https://<name>:<port>` connects to the mapped host, and the TLS layer then requires a
/// certificate for `<name>`.
///
/// A URL from [`Hosts::url_for_key`] carries the expected key in its host part, in front of the
/// name, so what a request accepts is fixed by its own URL and by nothing that can change
/// between building the URL and the handshake.
#[derive(Debug, Default)]
pub struct Hosts {
    by_url_host: Mutex<HashMap<String, String>>,
}

impl Hosts {
    /// The URL that reaches the peer named `name` at `addr` (`host:port`).
    pub fn url(&self, name: &str, addr: &str, path: &str) -> Result<String> {
        let (host, port) = host_port(addr)?;
        let host = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        self.by_url_host
            .lock()
            .unwrap()
            .insert(name.to_owned(), host);
        Ok(format!("https://{name}:{port}{path}"))
    }

    /// Like [`Hosts::url`], and the peer must also hold the public key whose SHA-256 is
    /// `key_sha256`: a certificate for the same name over another key is refused.
    pub fn url_for_key(
        &self,
        name: &str,
        addr: &str,
        path: &str,
        key_sha256: [u8; 32],
    ) -> Result<String> {
        let (first, second) = key_sha256.split_at(16);
        self.url(
            &format!("{}.{}.{name}", hex::encode(first), hex::encode(second)),
            addr,
            path,
        )
    }
}

/// The expected key and the certificate name in the host part of a URL from [`Hosts`].
fn expected_peer(url_host: &str) -> (Option<[u8; 32]>, &str) {
    let is_half = |label: &str| {
        label.len() == 32
            && label
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    let mut labels = url_host.splitn(3, '.');
    match (labels.next(), labels.next(), labels.next()) {
        (Some(first), Some(second), Some(name)) if is_half(first) && is_half(second) => {
            let key = hex::decode(format!("{first}{second}"))
                .ok()
                .and_then(|k| k.try_into().ok());
            (key, name)
        }
        _ => (None, url_host),
    }
}

impl Resolve for Hosts {
    fn resolve(&self, name: Name) -> Resolving {
        let host = self.by_url_host.lock().unwrap().get(name.as_str()).cloned();
        Box::pin(async move {
            let host = host.ok_or_else(|| format!("no address is known for {}", name.as_str()))?;
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

/// Splits `host:port`, the one form node and Control addresses are given in. The host is a
/// DNS name or an IP address (IPv6 in brackets).
pub fn host_port(addr: &str) -> Result<(&str, u16)> {
    let parsed = addr.rsplit_once(':').and_then(|(host, port)| {
        let host_ok = !host.is_empty()
            && addr.len() <= 255
            && host.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']')
            });
        let port = port.parse::<u16>().ok()?;
        host_ok.then_some((host, port))
    });
    parsed.with_context(|| format!("address '{addr}' is not host:port"))
}

/// `host:port` of an `https://host:port` URL.
pub fn authority_of(url: &str) -> Result<&str> {
    let authority = url
        .strip_prefix("https://")
        .with_context(|| format!("'{url}' must start with https://"))?
        .trim_end_matches('/');
    if authority.is_empty() || authority.contains('/') {
        bail!("'{url}' must be https://host:port with no path");
    }
    Ok(authority)
}

/// No connection is kept between requests and no TLS session is resumed: each request is a
/// full handshake, so the peer is verified, and this side's current certificate presented,
/// every time. A renewed certificate, a revoked node or a re-enrolled key therefore takes
/// effect on the next request. A request can wait up to an hour for its answer (a Start that goes
/// on): keepalive probes keep its connection known to the firewalls and NATs on the way.
fn http_client(mut tls: ClientConfig, hosts: Arc<Hosts>) -> reqwest::ClientBuilder {
    tls.resumption = rustls::client::Resumption::disabled();
    reqwest::Client::builder()
        .tcp_keepalive(std::time::Duration::from_secs(30))
        .default_headers(sender_headers())
        .use_preconfigured_tls(tls)
        .pool_max_idle_per_host(0)
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(hosts)
}

/// What every request between Control and a node says about its sender: its protocol
/// ([`PROTOCOL_HEADER`]) and its release (`User-Agent: ortam/<version>`).
fn sender_headers() -> reqwest::header::HeaderMap {
    reqwest::header::HeaderMap::from_iter([
        (reqwest::header::HeaderName::from_static(PROTOCOL_HEADER), PROTOCOL.into()),
        (
            reqwest::header::USER_AGENT,
            reqwest::header::HeaderValue::from_str(&format!("ortam/{VERSION}")).expect("a release is a header value"),
        ),
    ])
}

/// The protocol the sender of a request between Control and a node named.
pub fn sender_protocol(headers: &axum::http::HeaderMap) -> Result<u32, String> {
    headers
        .get(PROTOCOL_HEADER)
        .and_then(|value| value.to_str().ok()?.parse().ok())
        .ok_or_else(|| {
            format!("the request names no protocol in its {PROTOCOL_HEADER} header; this side speaks protocol {PROTOCOL}")
        })
}

/// The release the sender of a request between Control and a node named, if it did.
pub fn sender_version(headers: &axum::http::HeaderMap) -> Option<String> {
    let agent = headers.get(axum::http::header::USER_AGENT)?.to_str().ok()?;
    Some(agent.strip_prefix("ortam/")?.to_owned())
}

/// The most that resolving a name, connecting and the TLS handshake take together. A server
/// that lost its power answers nothing, and the kernel alone would try for about two minutes.
/// As long as the listeners of Control and of nodes allow a handshake.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// An HTTPS client that presents `identity` and accepts only servers certified by the cluster
/// CA for the name in the URL, holding the key `hosts` expects for that name if it expects
/// one. It follows no redirects, uses no proxy, and opens a new connection for every request,
/// within [`CONNECT_TIMEOUT`].
pub fn mtls_client(
    identity: Arc<Identity>,
    ca_der: &[u8],
    hosts: Arc<Hosts>,
    timeout: Duration,
) -> Result<reqwest::Client> {
    mtls_client_builder(identity, ca_der, hosts)?
        .default_headers(close_after_each_request())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(timeout)
        .build()
        .context("build the internal HTTPS client")
}

/// `Connection: close` on every request: the server ends the connection itself, right after
/// its answer, and so frees the connection's place on its listener without first having to
/// notice that the client went away. A client that sends its next request as soon as it has an
/// answer is then not counted twice.
pub fn close_after_each_request() -> reqwest::header::HeaderMap {
    let close = reqwest::header::HeaderValue::from_static("close");
    reqwest::header::HeaderMap::from_iter([(reqwest::header::CONNECTION, close)])
}

/// [`mtls_client`] before it is built. For tests of what a server does with a client that
/// behaves differently (one that keeps its connection open); services use [`mtls_client`],
/// because a client that reuses connections gives up the verification on every request.
#[doc(hidden)]
pub fn mtls_client_builder(
    identity: Arc<Identity>,
    ca_der: &[u8],
    hosts: Arc<Hosts>,
) -> Result<reqwest::ClientBuilder> {
    let webpki = WebPkiServerVerifier::builder_with_provider(roots(ca_der)?, provider())
        .build()
        .context("build the server certificate verifier")?;
    let tls = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ExpectedPeer { webpki }))
        .with_client_cert_resolver(identity);
    Ok(http_client(tls, hosts))
}

/// The ordinary verification against the cluster CA (chain, validity, name), then the
/// expected-key check of [`Hosts::url_for_key`].
#[derive(Debug)]
struct ExpectedPeer {
    webpki: Arc<WebPkiServerVerifier>,
}

impl ServerCertVerifier for ExpectedPeer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let url_host = server_name.to_str();
        let (expected_key, name) = expected_peer(&url_host);
        let name = ServerName::try_from(name).map_err(|e| rustls::Error::General(e.to_string()))?;
        let verified =
            self.webpki
                .verify_server_cert(end_entity, intermediates, &name, ocsp_response, now)?;
        if let Some(expected) = expected_key {
            let cert = PeerCert::parse(end_entity)
                .map_err(|e| rustls::Error::General(format!("{e:#}")))?;
            if cert.key_sha256() != expected {
                return Err(rustls::Error::General(format!(
                    "{} holds a key other than the one enrolled for it",
                    name.to_str()
                )));
            }
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.webpki.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.webpki.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.webpki.supported_verify_schemes()
    }
}

/// An HTTPS client for enrollment, before the node has the CA certificate or a certificate of
/// its own: it accepts a server only when the chain it presents ends in the CA certificate
/// whose SHA-256 is `ca_fingerprint`.
pub fn pinned_client(
    ca_fingerprint: [u8; 32],
    hosts: Arc<Hosts>,
    timeout: Duration,
) -> Result<reqwest::Client> {
    let tls = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCa {
            fingerprint: ca_fingerprint,
            provider: provider(),
        }))
        .with_no_client_auth();
    http_client(tls, hosts)
        .timeout(timeout)
        .build()
        .context("build the enrollment HTTPS client")
}

/// Trusts exactly the CA certificate with the pinned fingerprint, then verifies the server's
/// certificate against it the ordinary way (chain, validity, name).
#[derive(Debug)]
struct PinnedCa {
    fingerprint: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedCa {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let ca = intermediates
            .iter()
            .find(|cert| Sha256::digest(cert.as_ref()).as_slice() == self.fingerprint)
            .ok_or_else(|| {
                rustls::Error::General(
                    "the server did not present the cluster CA this join token names".into(),
                )
            })?;
        let mut roots = RootCertStore::empty();
        roots.add(ca.clone().into_owned())?;
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
            .build()
            .map_err(|e| rustls::Error::General(e.to_string()))?
            .verify_server_cert(end_entity, &[], server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// TLS 1.3 server settings for the public `/v1` listener, from the operator's certificate
/// chain (leaf first) and private key, both PEM. No client certificate is asked for.
pub fn public_server_config(chain_pem: &[u8], key_pem: &[u8]) -> Result<Arc<ServerConfig>> {
    let chain = CertificateDer::pem_slice_iter(chain_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("read the TLS certificate: {e}"))?;
    if chain.is_empty() {
        bail!("the TLS certificate file holds no certificate");
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|e| anyhow::anyhow!("read the TLS private key: {e}"))?;
    let signer =
        rustls::crypto::ring::sign::any_supported_type(&key).context("load the TLS private key")?;
    let certified = CertifiedKey::new(chain, signer);
    certified
        .keys_match()
        .context("the TLS certificate does not belong to the TLS private key")?;
    let config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_url_for_a_key_carries_the_key_in_front_of_the_name() {
        let hosts = Hosts::default();
        let key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let url = hosts
            .url_for_key("n1.node.ortam.internal", "10.0.0.7:9101", "/p", key)
            .unwrap();
        let url_host = url
            .strip_prefix("https://")
            .unwrap()
            .split(':')
            .next()
            .unwrap();
        assert_eq!(
            expected_peer(url_host),
            (Some(key), "n1.node.ortam.internal")
        );
        assert!(url.ends_with(":9101/p"));

        // A plain name carries no key, whatever it looks like.
        for plain in [
            "control.ortam.internal",
            "n1.node.ortam.internal",
            "abc.def.node.ortam.internal",
        ] {
            assert_eq!(expected_peer(plain), (None, plain));
        }
        // A node id that looks like half a key is still one label, followed by `node`.
        let hexy = format!("{}.node.ortam.internal", "a".repeat(32));
        assert_eq!(expected_peer(&hexy), (None, hexy.as_str()));
    }

    #[test]
    fn addresses_are_host_and_port() {
        assert_eq!(host_port("10.0.0.7:9101").unwrap(), ("10.0.0.7", 9101));
        assert_eq!(
            host_port("node-3.example:1").unwrap(),
            ("node-3.example", 1)
        );
        assert_eq!(host_port("[::1]:2222").unwrap(), ("[::1]", 2222));
        for bad in [
            "",
            "no-port",
            ":9101",
            "host:",
            "host:99999",
            "http://host:1",
            "a b:1",
            "host:1/x",
        ] {
            assert!(host_port(bad).is_err(), "{bad}");
        }
    }
}
