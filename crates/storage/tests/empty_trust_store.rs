//! A machine whose trust store holds no usable certificate (ca-certificates not installed, or its
//! files broken): the object store clients are not made, and the error names the store and what to
//! do. Nothing panics. Its own test binary: the store is chosen through the environment, read once
//! per process.

use ortam_storage::s3::{PresignedHttpClient, S3Config, SigV4S3Store};

#[test]
fn no_usable_certificate_is_an_error_that_says_what_to_do() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("ca-certificates.crt");
    std::fs::write(&file, "-----BEGIN CERTIFICATE-----\nbroken\n-----END CERTIFICATE-----\n").unwrap();
    // SAFETY: the only test of this binary, before any thread of its own reads the environment.
    unsafe {
        std::env::set_var("SSL_CERT_FILE", &file);
        std::env::set_var("SSL_CERT_DIR", dir.path().join("none"));
    }
    let said = |e: anyhow::Error| format!("{e:#}");
    let presigned = said(PresignedHttpClient::new().err().expect("no client without a usable trust store"));
    assert!(presigned.contains("the operating system's trust store holds no usable CA certificate"), "{presigned}");
    assert!(presigned.contains("install ca-certificates"), "{presigned}");
    let config = S3Config {
        endpoint: "https://objects.example".into(),
        region: "r".into(),
        bucket: "b".into(),
        access_key: "a".into(),
        secret_key: "s".into(),
    };
    let store = said(SigV4S3Store::new(config).err().expect("no store client without a usable trust store"));
    assert!(store.contains("install ca-certificates"), "{store}");
}
