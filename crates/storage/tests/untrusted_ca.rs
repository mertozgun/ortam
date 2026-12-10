//! An object store whose certificate chains to no CA this machine trusts: the request fails, and
//! says how to add the CA. Programs trust the operating system's store; a test CA is in none.

use ortam_storage::s3::{PresignedHttpClient, UNTRUSTED_CA};
use std::sync::Arc;
use tokio::net::TcpListener;

/// A TLS server for `localhost` under a certificate of its own: every handshake it is offered fails
/// on the client's side.
async fn untrusted_server() -> u16 {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let config = ortam_pki::public_server_config(certified.cert.pem().as_bytes(), certified.signing_key.serialize_pem().as_bytes()).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&config));
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (stream, _) = tcp.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = acceptor.accept(stream).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn a_store_under_an_untrusted_ca_is_refused_with_how_to_trust_it() {
    let port = untrusted_server().await;
    let failed = PresignedHttpClient::new().unwrap().get_url(&format!("https://localhost:{port}/bucket/object?X-Amz-Signature=x")).await.unwrap_err();
    let said = format!("{failed:#}");
    assert!(said.starts_with(UNTRUSTED_CA), "{said}");
    assert!(!said.contains("X-Amz-Signature"), "the link is not shown: {said}");
}

#[tokio::test]
async fn a_delete_objects_under_an_untrusted_ca_says_how_to_trust_it() {
    use ortam_storage::BlobStore;
    use ortam_storage::s3::{S3Config, SigV4S3Store};
    let port = untrusted_server().await;
    let store = SigV4S3Store::new(S3Config {
        endpoint: format!("https://localhost:{port}"),
        region: "us-east-1".into(),
        bucket: "bucket".into(),
        access_key: "AKID".into(),
        secret_key: "secret".into(),
    })
    .unwrap();
    let failed = store.delete_batch(&["k".to_owned()]).await.unwrap_err();
    let said = format!("{failed:#}");
    assert!(said.starts_with(UNTRUSTED_CA), "{said}");
}

#[tokio::test]
async fn another_failure_does_not_mention_the_ca() {
    // Nothing listens there: the connection is refused.
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    drop(tcp);
    let failed = PresignedHttpClient::new().unwrap().get_url(&format!("https://localhost:{port}/bucket/object")).await.unwrap_err();
    assert!(!format!("{failed:#}").contains(UNTRUSTED_CA), "{failed:#}");
}

/// Only an unknown issuer is answered with how to add a CA: an expired certificate or one for
/// another name is not fixed by one. rustls's error arrives wrapped in two `io::Error`s.
#[test]
fn only_an_unknown_issuer_is_taken_for_a_missing_ca() {
    use ortam_storage::s3::certificate_refused;
    use rustls::CertificateError::{Expired, NotValidForName, UnknownIssuer};
    let wrapped = |e: rustls::CertificateError| {
        let inner = std::io::Error::new(std::io::ErrorKind::InvalidData, rustls::Error::InvalidCertificate(e));
        std::io::Error::other(inner)
    };
    assert!(certificate_refused(&wrapped(UnknownIssuer)));
    assert!(!certificate_refused(&wrapped(Expired)));
    assert!(!certificate_refused(&wrapped(NotValidForName)));
}
