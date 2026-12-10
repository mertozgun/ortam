//! A plain `http://` store on this machine: its traffic stays on it. Requests go straight to it, not
//! through a proxy from the environment, and no redirect is followed, which could send a signed
//! request or Sandbox data elsewhere. Its own test binary: it sets the proxy variables, read once
//! per process.

use ortam_storage::s3::{BlobStore, PresignedHttpClient, S3Config, SigV4S3Store};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A server on 127.0.0.1 that gives every request `answer` and counts them.
async fn serve(answer: String) -> (u16, Arc<AtomicUsize>) {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = seen.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = tcp.accept().await.unwrap();
            counter.fetch_add(1, Ordering::SeqCst);
            let answer = answer.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = stream.write_all(answer.as_bytes()).await;
            });
        }
    });
    (port, seen)
}

fn ok(body: &str) -> String {
    format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len())
}

fn store(port: u16) -> SigV4S3Store {
    SigV4S3Store::new(S3Config {
        endpoint: format!("http://127.0.0.1:{port}"),
        region: "r".into(),
        bucket: "b".into(),
        access_key: "a".into(),
        secret_key: "s".into(),
    })
    .unwrap()
}

#[tokio::test]
async fn a_store_on_this_machine_is_reached_directly_and_redirects_are_not_followed() {
    let (proxy, proxied) = serve(ok("from-the-proxy")).await;
    // SAFETY: the only test of this binary, before any client reads the environment.
    unsafe {
        for name in ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
            std::env::set_var(name, format!("http://127.0.0.1:{proxy}"));
        }
    }
    let (direct, _) = serve(ok("from-the-store")).await;
    assert_eq!(store(direct).get("k").await.unwrap(), "from-the-store");
    let presigned = PresignedHttpClient::new().unwrap();
    // Links as an endpoint may be written: a URL parser reads all of these as http://127.0.0.1.
    for link in [format!("http://127.0.0.1:{direct}/b/k"), format!("http:/127.0.0.1:{direct}/b/k"), format!(" HTTP://127.0.0.1:{direct}/b/k")] {
        assert_eq!(presigned.get_url(&link).await.unwrap(), "from-the-store", "{link}");
    }
    // Not an image: only where the request went matters here.
    let _ = presigned.fetch_base_image(&format!("http://127.0.0.1:{direct}/b/base"), &"0".repeat(64), 14, |_, _| Ok(())).await;
    assert_eq!(proxied.load(Ordering::SeqCst), 0, "a request went through the proxy");

    // A link of plain http:// to anywhere else is refused before anything is sent: neither the
    // proxy nor the address is asked.
    for link in ["http://10.0.0.5:9000/b/k?X-Amz-Signature=s", "http://objects.example/b/k?X-Amz-Signature=s", "ftp://127.0.0.1/b/k"] {
        let said = format!("{:#}", presigned.get_url(link).await.unwrap_err());
        assert!(said.contains("a presigned link must use https://"), "{said}");
        assert!(!said.contains("X-Amz-Signature"), "{said}");
    }
    let said = format!("{:#}", presigned.fetch_base_image("http://10.0.0.5:9000/b/base", &"0".repeat(64), 14, |_, _| Ok(())).await.unwrap_err());
    assert!(said.contains("a presigned link must use https://"), "{said}");
    assert_eq!(proxied.load(Ordering::SeqCst), 0, "a request went through the proxy");

    let (elsewhere, followed) = serve(ok("from-elsewhere")).await;
    let redirect = format!(
        "HTTP/1.1 307 Temporary Redirect\r\nlocation: http://127.0.0.1:{elsewhere}/b/k\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    );
    let (redirecting, _) = serve(redirect).await;
    let said = format!("{:#}", store(redirecting).get("k").await.unwrap_err());
    assert!(said.contains("307"), "{said}");
    let said = format!("{:#}", presigned.get_url(&format!("http://127.0.0.1:{redirecting}/b/k")).await.unwrap_err());
    assert!(said.contains("307"), "{said}");
    assert_eq!(followed.load(Ordering::SeqCst), 0, "a request followed the redirect");
}
