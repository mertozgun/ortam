//! Keys, certificate requests, the cluster CA's two fixed certificate profiles, and join tokens.

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use rand::RngCore as _;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256, PublicKeyData, SanType, SerialNumber, SubjectPublicKeyInfo,
};
use sha2::{Digest, Sha256};
use std::time::Duration;
use time::OffsetDateTime;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::prelude::{FromDer as _, GeneralName, X509Certificate};
use zeroize::Zeroizing;

const CA_LIFETIME: Duration = Duration::from_secs(10 * 365 * 24 * 3600);
/// Certificates are valid from a little before they are issued, for clocks that differ.
const BACKDATE: Duration = Duration::from_secs(300);

/// A new ECDSA P-256 key.
pub fn generate_key() -> Result<KeyPair> {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).context("generate an ECDSA P-256 key")
}

pub fn key_from_pem(pem: &str) -> Result<KeyPair> {
    KeyPair::from_pem(pem).context("parse the private key")
}

/// A certificate request for `key`.
pub fn csr_pem(key: &KeyPair) -> Result<String> {
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    Ok(params.serialize_request(key)?.pem()?)
}

/// SHA-256 of a public key in its `SubjectPublicKeyInfo` form: what Control stores at
/// enrollment and compares on every request.
pub fn key_sha256(spki_der: &[u8]) -> [u8; 32] {
    Sha256::digest(spki_der).into()
}

/// The public key (`SubjectPublicKeyInfo`) of a certificate request, once its signature has
/// proven the sender holds the private key. Nothing else in a request is ever used: the name
/// and every extension of a certificate are chosen by Control. Only an ECDSA P-256 key is
/// taken, and any other is refused before the signature is checked.
pub fn csr_public_key(csr_pem: &str) -> Result<Vec<u8>> {
    let malformed = "the certificate request is malformed";
    let (_, pem) = x509_parser::pem::parse_x509_pem(csr_pem.as_bytes()).context(malformed)?;
    let (_, request) = X509CertificationRequest::from_der(&pem.contents).context(malformed)?;
    let key = SubjectPublicKeyInfo::from_der(request.certification_request_info.subject_pki.raw).context(malformed)?;
    if key.algorithm() != &PKCS_ECDSA_P256_SHA256 {
        bail!("the certificate request is not for an ECDSA P-256 key");
    }
    // The signature of the very bytes the key was read from.
    let der = rustls::pki_types::CertificateSigningRequestDer::from(pem.contents.as_slice());
    CertificateSigningRequestParams::from_der(&der).context("the certificate request is malformed or its signature is wrong")?;
    Ok(key.subject_public_key_info())
}

/// A certificate Control just issued.
pub struct Issued {
    pub der: Vec<u8>,
    pub pem: String,
}

/// The cluster CA: an ECDSA P-256 key and its ten-year self-signed certificate.
pub struct Ca {
    issuer: Issuer<'static, KeyPair>,
    cert_der: Vec<u8>,
}

impl Ca {
    /// Creates the CA. Returns it with its private key (PKCS#8) to store wrapped.
    pub fn create() -> Result<(Self, Zeroizing<Vec<u8>>)> {
        let key = generate_key()?;
        let now = OffsetDateTime::now_utc();
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, "ortam cluster CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        params.serial_number = Some(random_serial());
        params.not_before = now - BACKDATE;
        params.not_after = now + CA_LIFETIME;
        let cert_der = params.self_signed(&key)?.der().to_vec();
        let key_der = Zeroizing::new(key.serialize_der());
        Ok((Self::load(&cert_der, &key_der)?, key_der))
    }

    pub fn load(cert_der: &[u8], key_pkcs8_der: &[u8]) -> Result<Self> {
        let key = KeyPair::try_from(key_pkcs8_der).context("parse the cluster CA key")?;
        let issuer = Issuer::from_ca_cert_der(&cert_der.to_vec().into(), key)
            .context("parse the cluster CA certificate")?;
        Ok(Self {
            issuer,
            cert_der: cert_der.to_vec(),
        })
    }

    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    pub fn cert_pem(&self) -> String {
        pem("CERTIFICATE", &self.cert_der)
    }

    /// SHA-256 of the CA certificate: what a join token carries to pin this CA.
    pub fn fingerprint(&self) -> [u8; 32] {
        Sha256::digest(&self.cert_der).into()
    }

    /// Issues a certificate for the public key `spki_der` under `name`: the one profile for
    /// Control and nodes alike, a leaf valid for TLS server and client authentication under
    /// that single DNS name. The caller knows the key from [`csr_public_key`] or from a
    /// certificate this CA issued before.
    pub fn issue(&self, name: &str, spki_der: &[u8], lifetime: Duration) -> Result<Issued> {
        let key = SubjectPublicKeyInfo::from_der(spki_der).context("parse the public key")?;
        if key.algorithm() != &PKCS_ECDSA_P256_SHA256 {
            bail!("certificates are issued for ECDSA P-256 keys only");
        }
        let now = OffsetDateTime::now_utc();
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, name);
        params.subject_alt_names = vec![SanType::DnsName(name.try_into()?)];
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        params.use_authority_key_identifier_extension = true;
        params.serial_number = Some(random_serial());
        params.not_before = now - BACKDATE;
        params.not_after = now + lifetime;
        let der = params.signed_by(&key, &self.issuer)?.der().to_vec();
        Ok(Issued {
            pem: pem("CERTIFICATE", &der),
            der,
        })
    }
}

fn random_serial() -> SerialNumber {
    let mut serial = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut serial);
    serial[0] &= 0x7f;
    SerialNumber::from_slice(&serial)
}

fn pem(label: &str, der: &[u8]) -> String {
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// The certificates in a PEM text, as DER. Other PEM sections (a private key) are skipped.
pub fn certs_from_pem(pem: &str) -> Result<Vec<Vec<u8>>> {
    use rustls::pki_types::{CertificateDer, pem::PemObject as _};
    CertificateDer::pem_slice_iter(pem.as_bytes())
        .map(|cert| Ok(cert.context("parse a PEM certificate")?.to_vec()))
        .collect()
}

/// When a certificate expires, in seconds since the Unix epoch.
pub fn not_after(der: &[u8]) -> Result<i64> {
    let (_, cert) = X509Certificate::from_der(der).context("parse the certificate")?;
    Ok(cert.validity().not_after.timestamp())
}

/// What a verified peer certificate says about its holder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCert {
    /// The certificate's single DNS name.
    pub name: String,
    /// The certified public key (`SubjectPublicKeyInfo`).
    pub spki_der: Vec<u8>,
    /// Seconds since the Unix epoch.
    pub not_after: i64,
}

impl PeerCert {
    /// Reads a certificate the TLS layer has already verified against the cluster CA.
    pub fn parse(der: &[u8]) -> Result<Self> {
        let (rest, cert) = X509Certificate::from_der(der).context("parse the certificate")?;
        if !rest.is_empty() {
            bail!("trailing bytes after the certificate");
        }
        let names = cert
            .subject_alternative_name()
            .context("parse the certificate's names")?
            .map(|san| san.value.general_names.as_slice())
            .unwrap_or_default();
        let [GeneralName::DNSName(name)] = names else {
            bail!("the certificate must carry exactly one DNS name");
        };
        Ok(Self {
            name: (*name).to_owned(),
            spki_der: cert.public_key().raw.to_vec(),
            not_after: cert.validity().not_after.timestamp(),
        })
    }

    pub fn key_sha256(&self) -> [u8; 32] {
        key_sha256(&self.spki_der)
    }

    /// How long the certificate still has; zero in its last second and after.
    pub fn remaining(&self) -> Duration {
        let left = self.not_after - OffsetDateTime::now_utc().unix_timestamp();
        Duration::from_secs(left.max(0) as u64)
    }

    /// Past its last valid second, as a TLS handshake judges it.
    pub fn expired(&self) -> bool {
        OffsetDateTime::now_utc().unix_timestamp() > self.not_after
    }
}

const JOIN_TOKEN_PREFIX: &str = "ortamjoin";
const JOIN_ID_LEN: usize = 16;
const JOIN_SECRET_LEN: usize = 43;

/// A one-time enrollment token: `ortamjoin.<id>.<secret>.<CA fingerprint>`. The fingerprint
/// lets the node check it is talking to this cluster's Control before it trusts anything.
pub struct JoinToken {
    /// Names the token's row; not secret.
    pub id: String,
    secret: Zeroizing<String>,
    pub ca_fingerprint: [u8; 32],
}

impl JoinToken {
    pub fn generate(ca_fingerprint: [u8; 32]) -> Self {
        let mut id = [0u8; JOIN_ID_LEN / 2];
        rand::rngs::OsRng.fill_bytes(&mut id);
        let mut secret = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(secret.as_mut_slice());
        Self {
            id: hex::encode(id),
            secret: Zeroizing::new(
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret.as_slice()),
            ),
            ca_fingerprint,
        }
    }

    /// Accepts exactly the shape [`JoinToken::encode`] writes.
    pub fn parse(token: &str) -> Option<Self> {
        let mut parts = token.split('.');
        let (prefix, id, secret, fingerprint) =
            (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
        let id_ok =
            id.len() == JOIN_ID_LEN && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let secret_ok = secret.len() == JOIN_SECRET_LEN
            && secret
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        let fingerprint_ok = fingerprint
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if parts.next().is_some()
            || prefix != JOIN_TOKEN_PREFIX
            || !id_ok
            || !secret_ok
            || !fingerprint_ok
        {
            return None;
        }
        Some(Self {
            id: id.to_owned(),
            secret: Zeroizing::new(secret.to_owned()),
            ca_fingerprint: hex::decode(fingerprint).ok()?.try_into().ok()?,
        })
    }

    pub fn encode(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "{JOIN_TOKEN_PREFIX}.{}.{}.{}",
            self.id,
            self.secret.as_str(),
            hex::encode(self.ca_fingerprint)
        ))
    }

    /// SHA-256 of the secret part: what Control stores.
    pub fn secret_sha256(&self) -> [u8; 32] {
        Sha256::digest(self.secret.as_bytes()).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: Duration = Duration::from_secs(24 * 3600);

    #[test]
    fn issues_the_fixed_profile_whatever_the_request_asks_for() {
        let (ca, ca_key) = Ca::create().unwrap();
        let ca = Ca::load(ca.cert_der(), &ca_key).unwrap();
        let key = generate_key().unwrap();

        // A request that asks for another name and for CA rights gets neither.
        let mut greedy = CertificateParams::new(vec!["control.ortam.internal".to_owned()]).unwrap();
        greedy.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let greedy_csr = greedy.serialize_request(&key).unwrap().pem().unwrap();

        for csr in [csr_pem(&key).unwrap(), greedy_csr] {
            let spki = csr_public_key(&csr).unwrap();
            assert_eq!(spki, key.subject_public_key_info());
            let issued = ca.issue("n1.node.ortam.internal", &spki, 90 * DAY).unwrap();
            let peer = PeerCert::parse(&issued.der).unwrap();
            assert_eq!(peer.name, "n1.node.ortam.internal");
            assert_eq!(peer.spki_der, spki);
            assert!(peer.remaining() > 89 * DAY && peer.remaining() <= 90 * DAY);
            let (_, cert) = X509Certificate::from_der(&issued.der).unwrap();
            assert!(!cert.is_ca());
            assert_eq!(cert.subject().to_string(), "CN=n1.node.ortam.internal");

            let again = ca.issue(&peer.name, &peer.spki_der, DAY).unwrap();
            assert_eq!(PeerCert::parse(&again.der).unwrap().spki_der, peer.spki_der);
            assert_ne!(again.der, issued.der);
        }
    }

    #[test]
    fn refuses_a_request_whose_signature_is_wrong_and_keys_that_are_not_p256() {
        let (ca, _) = Ca::create().unwrap();
        let csr = csr_pem(&generate_key().unwrap()).unwrap();
        let body: String = csr.lines().filter(|l| !l.starts_with("-----")).collect();
        let mut der = base64::engine::general_purpose::STANDARD
            .decode(body)
            .unwrap();
        *der.last_mut().unwrap() ^= 1;
        let forged = pem("CERTIFICATE REQUEST", &der);
        assert!(csr_public_key(&csr).is_ok());
        assert!(csr_public_key(&forged).is_err());
        assert!(csr_public_key("not a request").is_err());
        // The signature checked is the one of the request the key is read from: a well-signed
        // request that only a lenient reader finds does not vouch for a forged one after it.
        let lenient_only = format!("x{}", csr_pem(&generate_key().unwrap()).unwrap());
        assert!(csr_public_key(&format!("{lenient_only}{forged}")).is_err());

        // Only P-256 keys are certified. A request for another key is refused before its
        // signature is checked: a wrong signature does not change the answer.
        let p384 = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        assert!(ca.issue("n1.node.ortam.internal", &p384.subject_public_key_info(), DAY).is_err());
        let csr = csr_pem(&p384).unwrap();
        let body: String = csr.lines().filter(|l| !l.starts_with("-----")).collect();
        let mut der = base64::engine::general_purpose::STANDARD.decode(body).unwrap();
        *der.last_mut().unwrap() ^= 1;
        for request in [csr, pem("CERTIFICATE REQUEST", &der)] {
            let refusal = format!("{:#}", csr_public_key(&request).unwrap_err());
            assert_eq!(refusal, "the certificate request is not for an ECDSA P-256 key");
        }
    }

    #[test]
    fn join_tokens_round_trip_and_only_the_issued_shape_parses() {
        let token = JoinToken::generate([7u8; 32]);
        let text = token.encode();
        let parsed = JoinToken::parse(&text).unwrap();
        assert_eq!(parsed.id, token.id);
        assert_eq!(parsed.secret_sha256(), token.secret_sha256());
        assert_eq!(parsed.ca_fingerprint, [7u8; 32]);

        for bad in [
            String::new(),
            format!("{}x", text.as_str()),
            format!("{}.extra", text.as_str()),
            text.replace("ortamjoin", "ortam"),
            text[..text.len() - 2].to_owned(),
            format!(" {}", text.as_str()),
            format!("{}\n", text.as_str()),
        ] {
            assert!(JoinToken::parse(&bad).is_none(), "{bad:?}");
        }
    }
}
