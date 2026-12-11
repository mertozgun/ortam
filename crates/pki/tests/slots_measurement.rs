//! A server for the connection-slot measurement in docs/operations/capacity.md: `serve` with
//! the limits of Control's API (without TLS), answering `GET /health`, served until it is
//! killed. It is run by hand and driven by clients from other addresses on the same host:
//!
//! ```console
//! $ ORTAM_SLOTS_ADDR=0.0.0.0 ORTAM_SLOTS_PORT=8499 <test binary> --ignored --exact serve_for_a_slots_measurement
//! ```

use axum::{Router, routing::get};
use ortam_pki::Limits;
use std::time::Duration;
use tokio::net::TcpListener;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a server for a measurement by hand; see the file's comment"]
async fn serve_for_a_slots_measurement() {
    let host = std::env::var("ORTAM_SLOTS_ADDR").unwrap_or_else(|_| "127.0.0.1".into());
    let port: u16 = std::env::var("ORTAM_SLOTS_PORT").expect("ORTAM_SLOTS_PORT is not set").parse().unwrap();
    let limits = Limits {
        connections: 256,
        connections_per_source: 64,
        handshake: Duration::from_secs(10),
        header_read: Duration::from_secs(30),
        body_read: Duration::from_secs(30),
        body_bytes: 2 * 1024 * 1024,
    };
    let tcp = TcpListener::bind((host.as_str(), port)).await.unwrap();
    let app = Router::new().route("/health", get(|| async { "ok" }));
    match ortam_pki::serve(tcp, None, limits, app).await {}
}
