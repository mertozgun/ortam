//! Real TLS between the clients and the listener this crate builds.

use axum::{Extension, Router, routing::get};
use ortam_pki::{
    CONTROL_NAME, Ca, ClientCerts, Hosts, Identity, Limits, Peer, PublicKeyData as _, generate_key,
    mtls_client, node_name, pinned_client, server_config,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

const DAY: Duration = Duration::from_secs(24 * 3600);
const TIMEOUT: Duration = Duration::from_secs(5);

fn identity(ca: &Ca, name: &str, with_ca: bool) -> Arc<Identity> {
    let key = generate_key().unwrap();
    let cert = ca.issue(name, &key.subject_public_key_info(), DAY).unwrap();
    let mut chain = vec![cert.der];
    if with_ca {
        chain.push(ca.cert_der().to_vec());
    }
    Identity::new(chain, &key).unwrap()
}

/// Serves `/who`, which answers with the client certificate's name, as `name`.
async fn serve(ca: &Ca, name: &str, clients: ClientCerts) -> String {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap().to_string();
    let config = server_config(identity(ca, name, true), ca.cert_der(), clients).unwrap();
    let app = Router::new().route(
        "/who",
        get(|Extension(peer): Extension<Peer>| async move {
            peer.cert
                .map(|c| c.name.clone())
                .unwrap_or_else(|| "nobody".into())
        }),
    );
    let limits = Limits {
        connections: 64,
        connections_per_source: 64,
        handshake: TIMEOUT,
        header_read: TIMEOUT,
        body_read: TIMEOUT,
        body_bytes: 1024,
    };
    tokio::spawn(ortam_pki::serve(tcp, Some(config), limits, app));
    addr
}

async fn who(client: &reqwest::Client, url: &str) -> Result<String, reqwest::Error> {
    client.get(url).send().await?.text().await
}

#[tokio::test]
async fn a_peer_is_reached_only_under_its_own_name_and_ca() {
    let (ca, _) = Ca::create().unwrap();
    let (other_ca, _) = Ca::create().unwrap();
    let node_addr = serve(&ca, &node_name("n1"), ClientCerts::Required).await;

    let hosts = Arc::new(Hosts::default());
    let control = mtls_client(
        identity(&ca, CONTROL_NAME, false),
        ca.cert_der(),
        hosts.clone(),
        TIMEOUT,
    )
    .unwrap();
    let url = hosts.url(&node_name("n1"), &node_addr, "/who").unwrap();
    assert_eq!(who(&control, &url).await.unwrap(), CONTROL_NAME);

    // The same server, addressed as another node: its certificate does not carry that name.
    let as_n2 = hosts.url(&node_name("n2"), &node_addr, "/who").unwrap();
    assert!(who(&control, &as_n2).await.is_err());

    // A client certificate from another CA never completes a request.
    let stranger = mtls_client(
        identity(&other_ca, CONTROL_NAME, false),
        ca.cert_der(),
        hosts.clone(),
        TIMEOUT,
    )
    .unwrap();
    assert!(who(&stranger, &url).await.is_err());

    // A client that trusts another CA refuses this server.
    let misled = mtls_client(
        identity(&ca, CONTROL_NAME, false),
        other_ca.cert_der(),
        hosts.clone(),
        TIMEOUT,
    )
    .unwrap();
    assert!(who(&misled, &url).await.is_err());

    // No client certificate: refused where one is required.
    let anonymous = pinned_client(ca.fingerprint(), hosts.clone(), TIMEOUT).unwrap();
    assert!(who(&anonymous, &url).await.is_err());

    // Plain HTTP gets nowhere.
    let plain = reqwest::Client::builder().timeout(TIMEOUT).build().unwrap();
    assert!(
        plain
            .get(format!("http://{node_addr}/who"))
            .send()
            .await
            .is_err()
    );
}

#[tokio::test]
async fn enrollment_pins_the_ca_by_fingerprint() {
    let (ca, _) = Ca::create().unwrap();
    let (other_ca, _) = Ca::create().unwrap();
    let control_addr = serve(&ca, CONTROL_NAME, ClientCerts::Optional).await;
    let hosts = Arc::new(Hosts::default());
    let url = hosts.url(CONTROL_NAME, &control_addr, "/who").unwrap();

    let joining = pinned_client(ca.fingerprint(), hosts.clone(), TIMEOUT).unwrap();
    assert_eq!(who(&joining, &url).await.unwrap(), "nobody");

    let wrong_pin = pinned_client(other_ca.fingerprint(), hosts.clone(), TIMEOUT).unwrap();
    assert!(who(&wrong_pin, &url).await.is_err());

    // The pinned CA is not enough: the server must also be Control by name.
    let node_addr = serve(&ca, &node_name("n1"), ClientCerts::Optional).await;
    let not_control = hosts.url(CONTROL_NAME, &node_addr, "/who").unwrap();
    assert!(who(&joining, &not_control).await.is_err());
}

#[tokio::test]
async fn a_replaced_identity_is_presented_from_the_next_request_on() {
    let (ca, _) = Ca::create().unwrap();
    let addr = serve(&ca, CONTROL_NAME, ClientCerts::Optional).await;
    let hosts = Arc::new(Hosts::default());
    let url = hosts.url(CONTROL_NAME, &addr, "/who").unwrap();

    let key = generate_key().unwrap();
    let spki = key.subject_public_key_info();
    let id = Identity::new(
        vec![ca.issue(&node_name("n1"), &spki, DAY).unwrap().der],
        &key,
    )
    .unwrap();
    let first = mtls_client(id.clone(), ca.cert_der(), hosts.clone(), TIMEOUT).unwrap();
    assert_eq!(who(&first, &url).await.unwrap(), node_name("n1"));

    // The same client presents the replacement on its next request.
    id.replace(
        vec![ca.issue(&node_name("n9"), &spki, DAY).unwrap().der],
        &key,
    )
    .unwrap();
    assert_eq!(who(&first, &url).await.unwrap(), node_name("n9"));

    let other_key = generate_key().unwrap();
    assert!(
        id.replace(
            vec![ca.issue(&node_name("n1"), &spki, DAY).unwrap().der],
            &other_key
        )
        .is_err()
    );
}

#[tokio::test]
async fn an_expired_client_certificate_is_refused_and_an_expected_key_is_enforced() {
    let (ca, _) = Ca::create().unwrap();
    let addr = serve(&ca, &node_name("n1"), ClientCerts::Required).await;
    let hosts = Arc::new(Hosts::default());
    let url = hosts.url(&node_name("n1"), &addr, "/who").unwrap();

    let key = generate_key().unwrap();
    let brief = ca
        .issue(
            CONTROL_NAME,
            &key.subject_public_key_info(),
            Duration::from_secs(1),
        )
        .unwrap();
    let id = Identity::new(vec![brief.der], &key).unwrap();
    let client = mtls_client(id.clone(), ca.cert_der(), hosts.clone(), TIMEOUT).unwrap();
    assert_eq!(who(&client, &url).await.unwrap(), CONTROL_NAME);
    assert!(!id.leaf().unwrap().expired());
    // The same client later: no connection was kept, and the new handshake is refused.
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert!(id.leaf().unwrap().expired());
    assert!(who(&client, &url).await.is_err());

    // The server holds the right name; with an expected key it must hold that key too.
    let control = mtls_client(
        identity(&ca, CONTROL_NAME, false),
        ca.cert_der(),
        hosts.clone(),
        TIMEOUT,
    )
    .unwrap();
    let other_key = ortam_pki::key_sha256(&generate_key().unwrap().subject_public_key_info());
    assert_eq!(who(&control, &url).await.unwrap(), CONTROL_NAME);
    let pinned_wrong = hosts
        .url_for_key(&node_name("n1"), &addr, "/who", other_key)
        .unwrap();
    assert!(
        who(&control, &pinned_wrong).await.is_err(),
        "also right after a request to the same name"
    );
}

#[tokio::test]
async fn a_connection_with_a_client_certificate_is_logged_in_and_keeps_its_slot() {
    let (ca, _) = Ca::create().unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap().to_string();
    let config = server_config(identity(&ca, CONTROL_NAME, true), ca.cert_der(), ClientCerts::Optional).unwrap();
    let app = Router::new().route(
        "/hold",
        get(|| async {
            tokio::time::sleep(Duration::from_secs(3)).await;
            "held"
        }),
    );
    let limits = Limits {
        connections: 2,
        connections_per_source: 2,
        handshake: TIMEOUT,
        header_read: TIMEOUT,
        body_read: TIMEOUT,
        body_bytes: 1024,
    };
    // The first two connections are seen from one address, every later one from another.
    let accepted = std::sync::atomic::AtomicUsize::new(0);
    let seen_as = move |_| {
        let n = accepted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::net::IpAddr::from([203, 0, 113, if n < 2 { 1 } else { 2 }])
    };
    tokio::spawn(ortam_pki::serve_seen_as(tcp, Some(config), limits, app, seen_as));

    let hosts = Arc::new(Hosts::default());
    let node = mtls_client(identity(&ca, &node_name("n1"), false), ca.cert_der(), hosts.clone(), TIMEOUT).unwrap();
    let url = hosts.url(CONTROL_NAME, &addr, "/hold").unwrap();
    let holds: Vec<_> = (0..2)
        .map(|_| {
            let (node, url) = (node.clone(), url.clone());
            tokio::spawn(async move { who(&node, &url).await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(500)).await;
    // Both slots are held by connections that showed a certificate: a newcomer from another
    // address is closed at once instead of taking one's place.
    let started = std::time::Instant::now();
    let mut newcomer = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(TIMEOUT, tokio::io::AsyncReadExt::read(&mut newcomer, &mut buf)).await;
    assert!(matches!(read, Ok(Ok(0)) | Ok(Err(_))), "{read:?}");
    assert!(started.elapsed() < Duration::from_secs(1));
    for hold in holds {
        assert_eq!(hold.await.unwrap().unwrap(), "held");
    }
}
