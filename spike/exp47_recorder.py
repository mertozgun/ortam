"""Applies the lab-only recorder to a copy of the tree: Control writes each heartbeat request it
receives (headers and body, as received) to $ORTAM_LAB_RECORD_DIR. Never committed."""
import sys
from pathlib import Path

lib = Path(sys.argv[1]) / "crates/control/src/lib.rs"
s = lib.read_text()
old = """        .route_layer(middleware::from_fn(move |req: Request, next: Next| {
            let (db, throttle, contacts, table) = (db.clone(), throttle.clone(), contacts.clone(), table.clone());
            async move { require_node(&db, &throttle, &contacts, &table, req, next).await }
        }))
        .with_state(st)
}"""
new = """        .route_layer(middleware::from_fn(move |req: Request, next: Next| {
            let (db, throttle, contacts, table) = (db.clone(), throttle.clone(), contacts.clone(), table.clone());
            async move { require_node(&db, &throttle, &contacts, &table, req, next).await }
        }))
        .layer(middleware::from_fn(lab_record))
        .with_state(st)
}

async fn lab_record(req: Request, next: Next) -> axum::response::Response {
    let Ok(dir) = std::env::var("ORTAM_LAB_RECORD_DIR") else { return next.run(req).await };
    if req.uri().path() != "/internal/v1/nodes/heartbeat" {
        return next.run(req).await;
    }
    let (parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, 64 * 1024 * 1024).await.unwrap_or_default();
    let headers: Vec<(String, String)> = parts
        .headers
        .iter()
        .map(|(k, v)| (k.to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned()))
        .collect();
    let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_micros();
    let _ = std::fs::write(format!("{dir}/{at}.headers.json"), serde_json::to_vec(&headers).unwrap());
    let _ = std::fs::write(format!("{dir}/{at}.body.json"), &bytes);
    next.run(Request::from_parts(parts, axum::body::Body::from(bytes))).await
}"""
assert s.count(old) == 1, "the internal router changed"
lib.write_text(s.replace(old, new))
print("patched", lib)
