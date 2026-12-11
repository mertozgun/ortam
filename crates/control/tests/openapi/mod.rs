//! The OpenAPI document (`docs/openapi.json`) is the generated one, documents every public
//! route, and is true: a tour drives every operation to every status it documents, and checks
//! each answer's body and headers against the document, with every object closed to fields it
//! does not name. Every documented response field must have been seen with a value, and every
//! value of an enum. The enums whose values are a database `CHECK` constraint
//! (`DATABASE_VALUES`) are compared with the database instead of toured.

use super::cli::CliNode;
use super::*;
use futures_util::StreamExt as _;
use ortam_control::openapi::{openapi, openapi_document};
use serde_json::{Value, json};
use std::collections::HashMap;

/// The regenerate command, as the stale-document test names it.
const REGENERATE: &str = "cargo run -p ortam-control -- openapi > docs/openapi.json";

/// The status the tour cannot cause without breaking Control: `500`, on every key route.
fn fault_only(status: u16) -> bool {
    status == 500
}


/// Enums of the document whose values are a database column's `CHECK` constraint: (schema,
/// table, column). An answer's value comes from that column or is one of its values.
const DATABASE_VALUES: [(&str, &str, &str); 9] = [
    ("ApiKeyScope", "api_keys", "scope"),
    ("NodeState", "nodes", "status"),
    ("SandboxState", "sandboxes", "state"),
    ("RecoveryState", "sandboxes", "recovery_state"),
    ("SaveStatus", "sandboxes", "save_status"),
    ("StopReason", "sandboxes", "stop_reason"),
    ("SnapshotState", "snapshots", "state"),
    ("ExecutionOutcome", "executions", "outcome"),
    ("QuarantineStatus", "quarantined_disks", "status"),
];

#[tokio::test]
async fn the_documented_value_lists_are_the_databases() {
    let (_pg, url) = fresh_database().await;
    let db = PgPoolOptions::new().max_connections(1).connect(&url).await.unwrap();
    migrate(&db).await.unwrap();
    let schemas = &openapi()["components"]["schemas"];
    for (schema, table, column) in DATABASE_VALUES {
        let constraint: String = sqlx::query_scalar(
            "SELECT pg_get_constraintdef(c.oid) FROM pg_constraint c
             JOIN pg_class t ON t.oid = c.conrelid
             JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = ANY(c.conkey)
             WHERE c.contype = 'c' AND t.relname = $1 AND a.attname = $2",
        )
        .bind(table)
        .bind(column)
        .fetch_one(&db)
        .await
        .unwrap();
        let allowed: BTreeSet<&str> = constraint.split('\'').skip(1).step_by(2).collect();
        let documented: BTreeSet<&str> =
            schemas[schema]["enum"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        assert_eq!(documented, allowed, "{schema} and {table}.{column}");
    }
}

/// The body that makes a request too large for every route.
const TOO_LARGE: usize = 2 * 1024 * 1024 + 1;

#[test]
fn the_committed_document_is_the_generated_one() {
    let committed = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/openapi.json")).unwrap();
    assert!(committed.trim_end() == openapi_document(), "docs/openapi.json is stale; regenerate it with `{REGENERATE}`");
    let document = openapi();
    assert_eq!(document["openapi"], "3.1.0");
    assert_eq!(document["info"]["version"], env!("CARGO_PKG_VERSION"));
}

/// The fixed words the `Error` schema names are the words Control's refusals start with: a word
/// a refusal starts with that the document does not name fails, and so does a named word no
/// refusal starts with. A refusal starts `"<word>: `, `"<word> across`, is a capacity word
/// (`"insufficient_…"`), or is a node's `503` word Control passes on (`state::try_later`).
#[test]
fn the_documented_error_words_are_the_ones_control_sends() {
    /// Answers of the listener the nodes call, which no API key reaches.
    const NODES_ONLY: [&str; 2] = ["stale_heartbeat", "node_epoch_ahead_of_control"];
    let is_word = |w: &str| w.contains('_') && w.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    let document = openapi();
    let described = document["components"]["schemas"]["Error"]["properties"]["error"]["description"].as_str().unwrap();
    let documented: BTreeSet<&str> = described.split('`').skip(1).step_by(2).filter(|w| is_word(w)).collect();
    let mut sent: BTreeSet<String> = [ortam_proto::SPACE_BEING_CLEARED, ortam_proto::DISK_BEING_SETTLED, ortam_proto::CLUSTER_ENDPOINTS_NOT_KNOWN, ortam_proto::SERVER_SHUTTING_DOWN, ortam_proto::RESTORE_STALLED].map(String::from).into();
    for file in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/src")).unwrap() {
        let text = std::fs::read_to_string(file.unwrap().path()).unwrap();
        for (at, _) in text.match_indices('"') {
            let rest = &text[at + 1..];
            let word: String = rest.chars().take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_').collect();
            let after = &rest[word.len()..];
            let starts_refusal = after.starts_with(": ") || after.starts_with(" across") || (word.starts_with("insufficient_") && after.starts_with('"'));
            if is_word(&word) && starts_refusal && !NODES_ONLY.contains(&word.as_str()) {
                sent.insert(word);
            }
        }
    }
    let sent: BTreeSet<&str> = sent.iter().map(String::as_str).collect();
    assert!(sent.len() >= 12, "the scan found only {sent:?}");
    assert_eq!(documented, sent, "the words of the Error schema and the words Control's refusals start with");
}

#[test]
fn the_document_has_exactly_the_routes_of_the_public_table() {
    let table: BTreeSet<(String, String)> =
        public_routes().iter().map(|r| (r.method.as_str().to_lowercase(), r.path.to_owned())).collect();
    let document = openapi();
    let documented: BTreeSet<(String, String)> = document["paths"]
        .as_object()
        .unwrap()
        .iter()
        .flat_map(|(path, item)| item.as_object().unwrap().keys().map(|method| (method.clone(), path.clone())))
        .collect();
    assert_eq!(documented, table);
    let ids: Vec<&str> = document["paths"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|item| item.as_object().unwrap().values().map(|operation| operation["operationId"].as_str().unwrap()))
        .collect();
    assert_eq!(ids.iter().collect::<BTreeSet<_>>().len(), ids.len(), "operation ids repeat: {ids:?}");
}

#[test]
fn every_reference_in_the_document_resolves() {
    let document = openapi();
    let mut found = Vec::new();
    references(&document, &mut found);
    assert!(!found.is_empty());
    for reference in found {
        let pointer = reference.strip_prefix('#').unwrap();
        assert!(document.pointer(pointer).is_some(), "{reference} does not resolve");
    }
}

fn references(value: &Value, found: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            if let Some(Value::String(reference)) = map.get("$ref") {
                found.push(reference.clone());
            }
            map.values().for_each(|v| references(v, found));
        }
        Value::Array(items) => items.iter().for_each(|v| references(v, found)),
        _ => {}
    }
}

/// `document` with every object schema closed to the fields it names.
fn closed(mut document: Value) -> Value {
    fn close(schema: &mut Value) {
        match schema {
            Value::Object(fields) => {
                if fields.contains_key("properties") && !fields.contains_key("additionalProperties") {
                    fields.insert("additionalProperties".into(), false.into());
                }
                fields.values_mut().for_each(close);
            }
            Value::Array(items) => items.iter_mut().for_each(close),
            _ => {}
        }
    }
    document["components"]["schemas"].as_object_mut().unwrap().values_mut().for_each(close);
    document
}

#[derive(Clone)]
enum Listener {
    /// The cluster's own, from loopback.
    Main,
    /// From a network address whose refused keys are counted.
    Throttled,
    /// Waits one second for a request body.
    Slow,
    /// Another router, at this address.
    At(String),
}

enum Sent {
    None,
    Json(Value),
    /// Bytes with a `Content-Type`, or none.
    Raw(Vec<u8>, Option<&'static str>),
    /// A body that never finishes arriving.
    Stalled,
}

struct Call {
    operation: String,
    params: Vec<String>,
    query: String,
    key: Option<String>,
    idempotency_key: Option<String>,
    body: Sent,
    listener: Listener,
}

impl Call {
    fn query(mut self, query: &str) -> Self {
        self.query = query.to_owned();
        self
    }
    fn key(mut self, key: Option<&str>) -> Self {
        self.key = key.map(str::to_owned);
        self
    }
    fn idempotency(mut self, key: &str) -> Self {
        self.idempotency_key = Some(key.to_owned());
        self
    }
    fn json(mut self, body: Value) -> Self {
        self.body = Sent::Json(body);
        self
    }
    fn raw(mut self, body: Vec<u8>, content_type: Option<&'static str>) -> Self {
        self.body = Sent::Raw(body, content_type);
        self
    }
    fn on(mut self, listener: Listener) -> Self {
        self.listener = listener;
        self
    }
}

struct Answer {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: Value,
}

struct Tour {
    c: TestCluster,
    node: CliNode,
    http: reqwest::Client,
    throttled_url: String,
    slow_url: String,
    document: Value,
    strict: Value,
    validators: Mutex<HashMap<(bool, String), Arc<jsonschema::Validator>>>,
    /// Operation id: (method, path template).
    operations: BTreeMap<String, (Method, String)>,
    /// (operation, status, media type) answered.
    observed: Mutex<BTreeSet<(String, u16, String)>>,
    /// (schema, property) seen with a value, and (schema, value) of enums.
    seen: Mutex<BTreeSet<(String, String)>>,
    /// The operator key, and an organization key of the same organization.
    operator: String,
    org: String,
    /// Where PostgreSQL archives its WAL.
    archive: TempDir,
}

impl Tour {
    async fn new() -> Self {
        // PostgreSQL archives its WAL, so answers say whether a change is off the server.
        let archive = tempfile::tempdir().unwrap();
        let database = fresh_database_on(archiving_pg(archive.path(), "")).await;
        let c = TestCluster::start_on(database, 0, 0, 0, 300, Duration::ZERO, false, Duration::ZERO, false).await;
        let node = CliNode::spawn(&c, "node-cli", "127.0.0.1:2299").await;
        let (_, created) = send(c.http.post(c.url("/v1/api-keys")).json(&json!({"name": "tour"}))).await;
        let org = created["key"].as_str().unwrap().to_owned();
        let serve = |limits: Limits, seen_from: Option<&str>| {
            let control = c.control.clone();
            let seen_from = seen_from.map(|ip| ip.parse::<std::net::IpAddr>().unwrap());
            async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let url = format!("http://{}", listener.local_addr().unwrap());
                let router = build_router(control);
                match seen_from {
                    Some(source) => tokio::spawn(ortam_pki::serve_seen_from(listener, None, limits, router, source)),
                    None => tokio::spawn(ortam_pki::serve(listener, None, limits, router)),
                };
                url
            }
        };
        let throttled_url = serve(PUBLIC_LIMITS, Some("203.0.113.7")).await;
        let slow_url = serve(Limits { body_read: Duration::from_secs(1), ..PUBLIC_LIMITS }, None).await;
        let document = openapi();
        let operations = document["paths"]
            .as_object()
            .unwrap()
            .iter()
            .flat_map(|(path, item)| {
                item.as_object().unwrap().iter().map(|(method, operation)| {
                    let method = Method::from_bytes(method.to_uppercase().as_bytes()).unwrap();
                    (operation["operationId"].as_str().unwrap().to_owned(), (method, path.clone()))
                })
            })
            .collect();
        Self {
            operator: c.bootstrap_key.clone(),
            c,
            node,
            http: reqwest::Client::new(),
            throttled_url,
            slow_url,
            strict: closed(document.clone()),
            document,
            validators: Mutex::default(),
            operations,
            observed: Mutex::default(),
            seen: Mutex::default(),
            org,
            archive,
        }
    }

    fn call(&self, operation: &str, params: &[&str]) -> Call {
        assert!(self.operations.contains_key(operation), "no operation {operation}");
        Call {
            operation: operation.to_owned(),
            params: params.iter().map(|p| (*p).to_owned()).collect(),
            query: String::new(),
            key: Some(self.org.clone()),
            idempotency_key: None,
            body: Sent::None,
            listener: Listener::Main,
        }
    }

    /// `call` with the operator key.
    fn operator(&self, operation: &str, params: &[&str]) -> Call {
        let operator = self.operator.clone();
        self.call(operation, params).key(Some(&operator))
    }

    fn request(&self, call: &Call) -> (reqwest::RequestBuilder, Option<Value>) {
        let (method, template) = &self.operations[&call.operation];
        let mut params = call.params.iter();
        let path = template
            .split('/')
            .map(|segment| match segment.starts_with('{') {
                true => params.next().expect("a value for every path parameter").clone(),
                false => segment.to_owned(),
            })
            .collect::<Vec<_>>()
            .join("/");
        let base = match &call.listener {
            Listener::Main => &self.c.base_url,
            Listener::Throttled => &self.throttled_url,
            Listener::Slow => &self.slow_url,
            Listener::At(url) => url,
        };
        let mut request = self.http.request(method.clone(), format!("{base}{path}{}", call.query));
        if let Some(key) = &call.key {
            request = request.bearer_auth(key);
        }
        if let Some(key) = &call.idempotency_key {
            request = request.header("idempotency-key", key);
        }
        let mut sent = None;
        request = match &call.body {
            Sent::None => request,
            Sent::Json(body) => {
                sent = Some(body.clone());
                request.json(body)
            }
            Sent::Raw(bytes, content_type) => {
                let request = request.body(bytes.clone());
                match content_type {
                    Some(content_type) => request.header("content-type", *content_type),
                    None => request,
                }
            }
            Sent::Stalled => {
                let stalled = futures_util::stream::once(async { Ok::<_, std::io::Error>(Bytes::from_static(b"{")) })
                    .chain(futures_util::stream::pending());
                request.header("content-type", "application/json").body(reqwest::Body::wrap_stream(stalled))
            }
        };
        (request, sent)
    }

    async fn send(&self, call: Call) -> Answer {
        let (request, sent) = self.request(&call);
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let bytes = response.bytes().await.unwrap();
        let body = self.conforms(&call.operation, status, &headers, &bytes);
        match sent {
            Some(sent) => self.request_conforms(&call.operation, status, &sent),
            None if (200..300).contains(&status) && matches!(call.body, Sent::None) => {
                let required = &self.operation(&call.operation)["requestBody"]["required"];
                assert_ne!(required, &json!(true), "{} succeeded without the body the document requires", call.operation);
            }
            None => {}
        }
        let media = headers.get("content-type").map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned()).unwrap_or_default();
        self.observed.lock().unwrap().insert((call.operation, status, media));
        Answer { status, headers, body }
    }

    async fn status(&self, call: Call) -> u16 {
        self.send(call).await.status
    }

    /// Sends `call`, which must be answered `status`, and returns the body.
    async fn expect(&self, call: Call, status: u16) -> Value {
        let what = format!("{}{}", call.operation, call.query);
        let answer = self.send(call).await;
        assert_eq!(answer.status, status, "{what}: {}", answer.body);
        answer.body
    }

    fn operation(&self, operation: &str) -> &Value {
        let (method, path) = &self.operations[operation];
        &self.document["paths"][path][method.as_str().to_lowercase()]
    }

    fn validator(&self, strict: bool, schema: &Value) -> Arc<jsonschema::Validator> {
        let key = (strict, schema.to_string());
        if let Some(validator) = self.validators.lock().unwrap().get(&key) {
            return validator.clone();
        }
        let document = if strict { &self.strict } else { &self.document };
        let root = json!({"allOf": [schema], "components": document["components"]});
        let validator = Arc::new(jsonschema::options().should_validate_formats(true).build(&root).unwrap());
        self.validators.lock().unwrap().insert(key, validator.clone());
        validator
    }

    /// Fails unless the status is documented and the body and headers match it. Returns the
    /// body as JSON, or as a string when it is text.
    fn conforms(&self, operation: &str, status: u16, headers: &reqwest::header::HeaderMap, bytes: &[u8]) -> Value {
        let text = String::from_utf8_lossy(bytes);
        let response = &self.operation(operation)["responses"][status.to_string()];
        assert!(response.is_object(), "{operation} answered {status}, which it does not document: {text}");
        let content_type = headers.get("content-type").map(|v| v.to_str().unwrap()).unwrap_or_default();
        let media = content_type.split(';').next().unwrap();
        let content = &response["content"][media];
        assert!(content.is_object(), "{operation} {status} answered {content_type}, which it does not document: {text}");
        let body = match media {
            "application/json" => {
                let body: Value = serde_json::from_slice(bytes).unwrap();
                for strict in [false, true] {
                    if let Err(error) = self.validator(strict, &content["schema"]).validate(&body) {
                        panic!("{operation} {status} does not match its schema{}: {error}\n{body}", if strict { " closed" } else { "" });
                    }
                }
                self.observe(&content["schema"], &body, "");
                body
            }
            "text/plain" => Value::String(text.into_owned()),
            other => panic!("{operation} {status}: the tour cannot check {other}"),
        };
        for name in ["Retry-After", "WWW-Authenticate", "Idempotent-Replayed", "Connection"] {
            if headers.contains_key(name) {
                assert!(response["headers"][name].is_object(), "{operation} {status} sends {name}, which it does not document");
            }
        }
        for (name, header) in response["headers"].as_object().into_iter().flatten() {
            let Some(value) = headers.get(name.as_str()) else {
                assert_ne!(header["required"], true, "{operation} {status} lacks {name}");
                continue;
            };
            let value = value.to_str().unwrap();
            let value = match header["schema"]["type"].as_str() {
                Some("integer") => json!(value.parse::<u64>().unwrap_or_else(|_| panic!("{name}: {value}"))),
                _ => json!(value),
            };
            if let Err(error) = self.validator(true, &header["schema"]).validate(&value) {
                panic!("{operation} {status} header {name}: {error}");
            }
        }
        body
    }

    /// Fails unless a JSON body that was accepted matches the documented request.
    fn request_conforms(&self, operation: &str, status: u16, sent: &Value) {
        let schema = &self.operation(operation)["requestBody"]["content"]["application/json"]["schema"];
        if !schema.is_object() || !(200..300).contains(&status) {
            return;
        }
        if let Err(error) = self.validator(true, schema).validate(sent) {
            panic!("{operation} accepted a body the document refuses: {error}\n{sent}");
        }
    }

    /// Records which fields of `instance` had a value, and which enum values it holds.
    fn observe(&self, schema: &Value, instance: &Value, name: &str) {
        if let Some(reference) = schema["$ref"].as_str() {
            let name = reference.strip_prefix("#/components/schemas/").unwrap();
            let named = &self.document["components"]["schemas"][name];
            if named["enum"].is_array() {
                self.seen.lock().unwrap().insert((name.to_owned(), instance.as_str().unwrap().to_owned()));
            }
            return self.observe(named, instance, name);
        }
        if let Some(variants) = schema["oneOf"].as_array() {
            for variant in variants.iter().filter(|v| v["type"] != "null") {
                if !instance.is_null() {
                    self.observe(variant, instance, name);
                }
            }
            return;
        }
        match instance {
            Value::Object(fields) => {
                for (property, inner) in schema["properties"].as_object().into_iter().flatten() {
                    let Some(value) = fields.get(property) else { continue };
                    if !value.is_null() && value.as_array().is_none_or(|items| !items.is_empty()) {
                        self.seen.lock().unwrap().insert((name.to_owned(), property.clone()));
                    }
                    self.observe(inner, value, name);
                }
            }
            Value::Array(items) => items.iter().for_each(|item| self.observe(&schema["items"], item, name)),
            _ => {}
        }
    }

    /// Fails unless every documented (operation, status) was seen, except faults.
    fn every_status_was_seen(&self) {
        let observed = self.observed.lock().unwrap();
        let mut missing = Vec::new();
        for operation in self.operations.keys() {
            for (status, response) in self.operation(operation)["responses"].as_object().unwrap() {
                let code: u16 = status.parse().unwrap();
                for media in response["content"].as_object().unwrap().keys() {
                    if !fault_only(code) && !observed.contains(&(operation.clone(), code, media.clone())) {
                        missing.push(format!("{operation} {status} {media}"));
                    }
                }
            }
        }
        assert!(missing.is_empty(), "documented but never answered: {missing:?}");
    }

    /// Fails unless every field of every answer's schema was seen with a value, and every value
    /// of every enum but those of `DATABASE_VALUES`.
    fn every_field_was_seen(&self) {
        let schemas = &self.document["components"]["schemas"];
        let mut answered = BTreeSet::new();
        for operation in self.operations.keys() {
            let mut found = Vec::new();
            references(&self.operation(operation)["responses"], &mut found);
            answered.extend(found);
        }
        let mut unread: Vec<String> = answered.iter().cloned().collect();
        while let Some(reference) = unread.pop() {
            let mut found = Vec::new();
            references(self.document.pointer(reference.strip_prefix('#').unwrap()).unwrap(), &mut found);
            unread.extend(found.into_iter().filter(|r| answered.insert(r.clone())));
        }
        let seen = self.seen.lock().unwrap();
        let mut missing = Vec::new();
        for reference in &answered {
            let Some(name) = reference.strip_prefix("#/components/schemas/") else { continue };
            let schema = &schemas[name];
            let expected = schema["properties"]
                .as_object()
                .map(|p| p.keys().cloned().collect::<Vec<_>>())
                .or_else(|| schema["enum"].as_array().map(|e| e.iter().map(|v| v.as_str().unwrap().to_owned()).collect()))
                .unwrap_or_default();
            for field in expected {
                let exempt = DATABASE_VALUES.iter().any(|(s, _, _)| *s == name);
                if !exempt && !seen.contains(&(name.to_owned(), field.clone())) {
                    missing.push(format!("{name}.{field}"));
                }
            }
        }
        assert!(missing.is_empty(), "documented but never seen with a value: {missing:?}");
    }

    /// Serves the public router of `control` on a listener of its own.
    async fn serve(&self, control: ControlState) -> Listener {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(ortam_pki::serve(listener, None, PUBLIC_LIMITS, build_router(control)));
        Listener::At(url)
    }

    /// Changes how both stub servers that run Sandboxes behave.
    fn behave(&self, change: impl Fn(&mut StubNodeBehavior)) {
        change(&mut self.c.n1.behavior.lock().unwrap());
        change(&mut self.node.stub.behavior.lock().unwrap());
    }

    async fn db(&self, sql: &str, id: Uuid) {
        sqlx::query(sql).bind(id).execute(&self.c.db).await.unwrap();
    }
}

/// What every key route of `operation` answers before its handler runs: no key (`401`), an
/// organization key on an operator route (`403`), a path or query parameter that does not
/// parse, a body that is not the request (`400`), not declared JSON (`415`), too large (`413`)
/// or too slow (`408`), and a malformed or reused `Idempotency-Key` (`400`, `422`). `body` is
/// a valid body for the route and `params` its path parameters. None of these runs the
/// handler, but the first request under the reused key does: on a route with path parameters
/// it names objects that do not exist; `create_sandbox` and `run_gc` run.
async fn shared_failures(t: &Tour, operation: &str, params: &[&str], body: Option<Value>) {
    let id = Uuid::new_v4().to_string();
    let parameters: Vec<Value> = t.operation(operation)["parameters"].as_array().cloned().unwrap_or_default();
    let path_params = parameters.iter().filter(|p| p["in"] == "path").count();
    assert_eq!(params.len(), path_params, "{operation}");
    let missing: Vec<&str> = vec![id.as_str(); path_params];
    let keyed = parameters.iter().any(|p| p["$ref"] == "#/components/parameters/IdempotencyKey");
    let operator_only = t.operation(operation)["tags"] == json!(["Operator"]);
    let with_body = |call: Call| match &body {
        Some(body) => call.json(body.clone()),
        None => call,
    };

    assert_eq!(t.status(with_body(t.call(operation, params)).key(None)).await, 401, "{operation}");
    if operator_only {
        assert_eq!(t.status(with_body(t.call(operation, params))).await, 403, "{operation}");
    }
    let caller = |t: &Tour, params: &[&str]| if operator_only { t.operator(operation, params) } else { t.call(operation, params) };

    for index in 0..path_params {
        let mut call = caller(t, params);
        call.params[index] = "%FF".into();
        let answer = t.send(call).await;
        assert_eq!(answer.status, 400, "{operation}: {}", answer.body);
        assert!(answer.headers["content-type"].to_str().unwrap().starts_with("text/plain"), "{operation}");
    }
    for query in parameters.iter().filter(|p| p["in"] == "query") {
        let name = query["name"].as_str().unwrap();
        let answer = t.send(caller(t, params).query(&format!("?{name}=1&{name}=2"))).await;
        assert_eq!(answer.status, 400, "{operation}: {}", answer.body);
        assert!(answer.headers["content-type"].to_str().unwrap().starts_with("text/plain"), "{operation}");
    }
    if let Some(body) = &body {
        let call = caller(t, params).raw(body.to_string().into_bytes(), None);
        assert_eq!(t.status(call).await, 415, "{operation}");
        let mut unknown = body.clone();
        unknown["unknown_member"] = json!(1);
        assert_eq!(t.status(caller(t, params).json(unknown)).await, 400, "{operation}");
        assert_eq!(t.status(caller(t, params).raw(b"{".to_vec(), Some("application/json"))).await, 400, "{operation}");
    }
    let readers = [(keyed, true), (body.is_some(), false)];
    for under_key in readers.iter().filter(|(reads, _)| *reads).map(|(_, under_key)| *under_key) {
        let large = caller(t, params).raw(vec![b' '; TOO_LARGE], Some("application/json"));
        let large = if under_key { large.idempotency("too-large") } else { large };
        assert_eq!(t.status(large).await, 413, "{operation}");
        let mut slow = caller(t, params).on(Listener::Slow);
        slow.body = Sent::Stalled;
        let slow = if under_key { slow.idempotency("too-slow") } else { slow };
        assert_eq!(t.status(slow).await, 408, "{operation}");
    }
    if keyed {
        let call = with_body(caller(t, params)).idempotency(&"k".repeat(256));
        assert_eq!(t.status(call).await, 400, "{operation}");
        // The first use binds the key to the request, whatever it is answered.
        let key = format!("reused-{operation}");
        t.send(with_body(caller(t, &missing)).idempotency(&key)).await;
        let call = with_body(caller(t, &missing)).idempotency(&key).query("?another=request");
        assert_eq!(t.status(call).await, 422, "{operation}");
    }
}

#[tokio::test]
async fn every_operation_answers_every_status_it_documents_as_documented() {
    let t = &Tour::new().await;
    let missing = Uuid::new_v4().to_string();
    let missing = missing.as_str();

    assert_eq!(t.status(t.call("health", &[]).key(None)).await, 200);
    let db = PgPoolOptions::new().connect_lazy("postgres://nobody@127.0.0.1:9/none").unwrap();
    db.close().await;
    let unreachable = t.serve(ControlState { db, ..t.c.control.clone() }).await;
    assert_eq!(t.status(t.call("health", &[]).key(None).on(unreachable)).await, 503);

    // API keys.
    for key in [t.org.clone(), t.operator.clone()] {
        assert_eq!(t.status(t.call("whoami", &[]).key(Some(&key))).await, 200);
    }
    shared_failures(t, "whoami", &[], None).await;
    let created = t.expect(t.call("create_api_key", &[]).json(json!({"name": "second"})), 201).await;
    let second = created["id"].as_str().unwrap().to_owned();
    t.expect(t.call("create_api_key", &[]).json(json!({"name": ""})), 400).await;
    let call = t.call("create_api_key", &[]).json(json!({"name": "keyed"})).idempotency("refused");
    let refused = t.expect(call, 400).await;
    assert!(refused["error"].as_str().unwrap().contains("takes no Idempotency-Key"), "{refused}");
    shared_failures(t, "create_api_key", &[], Some(json!({"name": "x"}))).await;
    t.expect(t.call("list_api_keys", &[]), 200).await;
    shared_failures(t, "list_api_keys", &[], None).await;
    let operator_id = key_id_of(&t.operator).to_owned();
    t.expect(t.call("revoke_api_key", &[&operator_id]), 403).await;
    t.expect(t.call("revoke_api_key", &["0123456789abcdef"]), 404).await;
    t.expect(t.call("revoke_api_key", &[&second]), 200).await;
    t.expect(t.call("list_api_keys", &[]), 200).await;
    shared_failures(t, "revoke_api_key", &[&second], None).await;

    // Servers and the operator routes. A server whose key the database does not know is
    // refused, and cluster status lists it in `refused_nodes`.
    let key = Arc::new(ortam_pki::generate_key().unwrap());
    let cert = t.c.control.ca.issue(&ortam_pki::node_name("node-2"), &key.subject_public_key_info(), CERT_LIFETIME).unwrap();
    let stranger = t.c.enroller.creds(key, cert.pem);
    let beat = stranger.http.post(format!("{}/internal/v1/nodes/heartbeat", t.c.enroller.internal_url));
    assert_eq!(beat.json(&empty_heartbeat(1, None)).send().await.unwrap().status(), 403);
    for operation in ["get_ssh_host_ca", "get_cluster_status", "list_nodes", "list_quarantined_disks"] {
        t.expect(t.operator(operation, &[]), 200).await;
        shared_failures(t, operation, &[], None).await;
    }
    t.expect(t.call("get_ssh_host_ca", &[]), 200).await;
    // node-2 still reports: fenced only when the operator says `force`.
    t.expect(t.operator("confirm_node_fenced", &["node-2"]), 409).await;
    t.expect(t.operator("confirm_node_fenced", &["node-2"]).json(json!({"force": true})), 200).await;
    t.expect(t.operator("confirm_node_fenced", &["no-such-node"]), 404).await;
    shared_failures(t, "confirm_node_fenced", &["no-such-node"], Some(json!({"force": true}))).await;
    t.expect(t.operator("run_gc", &[]), 200).await;
    shared_failures(t, "run_gc", &[], None).await;

    sandboxes(t, missing).await;
    let (running, execution) = executions(t, missing).await;
    let snapshot = snapshots(t, running, missing).await;
    ssh_access(t, running, missing).await;
    bounds(t, running).await;
    let quarantined = quarantined_disks(t, missing).await;
    lists(t).await;
    held_keys(t, execution, &snapshot, &quarantined).await;
    overloaded(t).await;
    throttled(t).await;
    recoveries(t).await;
    collected(t).await;
    rarely_set(t, running, execution).await;
    // Last but one: the servers' heartbeats here forget what ran on them.
    capacity(t).await;
    deletes(t, running, execution, missing).await;

    t.every_status_was_seen();
    t.every_field_was_seen();
}

/// The bounds the document puts on request bodies are the API's: at each bound, the document
/// and the API both take the body, and just beyond it both refuse it.
async fn bounds(t: &Tour, running: Uuid) {
    let s = running.to_string();
    let key = || ortam_ssh::generate_ed25519_key().unwrap().public_key().to_openssh().unwrap();
    let keys = |n: usize| json!({"keys": (0..n).map(|i| json!({"user_id": format!("u{i}"), "public_key": key()})).collect::<Vec<_>>()});
    let cases = [
        ("create_execution", json!({"argv": vec!["x"; 1024]}), 202),
        ("create_execution", json!({"argv": vec!["x"; 1025]}), 400),
        ("create_execution", json!({"argv": ["x"], "timeout_secs": 86400}), 202),
        ("create_execution", json!({"argv": ["x"], "timeout_secs": 86401}), 400),
        ("create_execution", json!({"argv": ["x"], "timeout_secs": 0}), 400),
        ("set_ssh_access", keys(100), 200),
        ("set_ssh_access", keys(101), 400),
        ("create_sandbox", json!({"name": "a".repeat(63)}), 201),
        ("create_sandbox", json!({"name": "a".repeat(64)}), 400),
        ("create_sandbox", json!({"name": "a-"}), 400),
        ("create_sandbox", json!({"idle_stop_secs": 60}), 201),
        ("create_sandbox", json!({"idle_stop_secs": 59}), 400),
        ("update_sandbox", json!({"name": "-a"}), 400),
        ("update_sandbox", json!({"name": "b".repeat(63)}), 200),
        ("update_sandbox", json!({"name": "b".repeat(64)}), 400),
        ("update_sandbox", json!({"idle_stop_secs": 60}), 200),
        ("update_sandbox", json!({"idle_stop_secs": 59}), 400),
        ("update_sandbox", json!({"protected": null, "name": null, "idle_stop_secs": 60}), 200),
        ("update_sandbox", json!({"idle_stop_secs": null}), 200),
        // The document's most is any cluster's most; this one's is 50 (`sizes`).
        ("create_sandbox", json!({"disk_gib": 50}), 201),
        ("create_sandbox", json!({"disk_gib": 10}), 201),
        ("create_sandbox", json!({"disk_gib": 9}), 400),
        ("create_sandbox", json!({"disk_gib": null}), 201),
        ("create_sandbox", json!({"disk_gib": ortam_proto::sizing::LARGEST_DISK_GIB_ALLOWED + 1}), 400),
        ("create_sandbox", json!({"disk_gib": 20.5}), 400),
        ("create_sandbox", json!({"size": "huge"}), 400),
        ("update_sandbox", json!({"disk_gib": 20, "size": "medium"}), 200),
        ("update_sandbox", json!({"disk_gib": null, "size": null, "protected": false}), 200),
        ("update_sandbox", json!({"disk_gib": 0}), 400),
        ("update_sandbox", json!({"disk_gib": ortam_proto::sizing::LARGEST_DISK_GIB_ALLOWED + 1}), 400),
        ("update_sandbox", json!({"size": "huge"}), 400),
    ];
    for (operation, body, status) in cases {
        let params: Vec<&str> = if t.operations[operation].1.contains("{id}") { vec![&s] } else { vec![] };
        let schema = &t.operation(operation)["requestBody"]["content"]["application/json"]["schema"];
        let documented = t.validator(true, schema).is_valid(&body);
        let answered = t.status(t.call(operation, &params).json(body.clone())).await;
        assert_eq!(answered, status, "{operation} {body}");
        assert_eq!(documented, status < 300, "the document and {operation} disagree on {body}");
    }
}

/// A new Sandbox of the tour's organization, `Stopped`.
async fn new_sandbox(t: &Tour, name: &str) -> Uuid {
    let created = t.expect(t.call("create_sandbox", &[]).json(json!({"name": name})), 201).await;
    json_uuid(&created["id"])
}

/// A Sandbox running on `node`, started with the operator key.
async fn running_on(t: &Tour, name: &str, node: &str) -> Uuid {
    let id = new_sandbox(t, name).await;
    let call = t.operator("start_sandbox", &[&id.to_string()]).json(json!({"preferred_node_id": node}));
    t.expect(call, 200).await;
    id
}

async fn sandboxes(t: &Tour, missing: &str) {
    for size in ["small", "medium", "large"] {
        let body = json!({"name": format!("size-{size}"), "size": size, "isolated": true, "protected": false, "idle_stop_secs": null});
        t.expect(t.call("create_sandbox", &[]).json(body), 201).await;
    }
    t.expect(t.call("create_sandbox", &[]).json(json!({"name": "Not A Name"})), 400).await;
    t.expect(t.call("create_sandbox", &[]).json(json!({"name": "size-small"})), 409).await;
    t.expect(t.call("create_sandbox", &[]).json(json!({"snapshot_id": missing})), 404).await;
    sqlx::query("UPDATE bases SET is_default = false WHERE kind = 'base'").execute(&t.c.db).await.unwrap();
    t.expect(t.call("create_sandbox", &[]).json(json!({})), 409).await;
    sqlx::query("UPDATE bases SET is_default = true WHERE kind = 'base'").execute(&t.c.db).await.unwrap();
    shared_failures(t, "create_sandbox", &[], Some(json!({}))).await;

    let id = new_sandbox(t, "settings").await;
    let s = id.to_string();
    for key in [t.org.clone(), t.operator.clone()] {
        t.expect(t.call("get_sandbox", &[&s]).key(Some(&key)), 200).await;
    }
    t.expect(t.call("get_sandbox", &[missing]), 404).await;
    shared_failures(t, "get_sandbox", &[&s], None).await;
    let body = json!({"name": "renamed", "protected": true, "idle_stop_secs": 120});
    t.expect(t.call("update_sandbox", &[&s]).json(body.clone()), 200).await;
    t.expect(t.call("update_sandbox", &[&s]).json(json!({})), 400).await;
    t.expect(t.call("update_sandbox", &[&s]).json(json!({"name": "size-large"})), 409).await;
    t.expect(t.call("update_sandbox", &[&s]).json(json!({"size": "medium", "disk_gib": 40})), 200).await;
    t.expect(t.call("update_sandbox", &[&s]).json(json!({"disk_gib": 39})), 409).await;
    t.expect(t.call("update_sandbox", &[missing]).json(body.clone()), 404).await;
    shared_failures(t, "update_sandbox", &[&s], Some(body)).await;

    // Start, on each kind of refusal.
    t.expect(t.call("start_sandbox", &[&s]).json(json!({"preferred_node_id": "node-cli"})), 403).await;
    t.expect(t.call("start_sandbox", &[missing]), 404).await;
    t.behave(|b| b.start_fail = true);
    t.expect(t.operator("start_sandbox", &[&s]).json(json!({"preferred_node_id": "node-cli"})), 502).await;
    t.behave(|b| b.start_fail = false);
    let started = t.expect(t.operator("start_sandbox", &[&s]).json(json!({"preferred_node_id": "node-cli", "recover": false})), 200).await;
    assert_eq!(started["node_id"], "node-cli");
    let again = t.expect(t.call("start_sandbox", &[&s]), 200).await;
    assert!(again.get("node_id").is_none(), "an organization key is not told the server: {again}");
    t.expect(t.call("get_sandbox", &[&s]).key(Some(&t.operator.clone())), 200).await;
    t.expect(t.call("stop_sandbox", &[&s]), 200).await;
    t.expect(t.call("stop_sandbox", &[&s]), 200).await;
    t.expect(t.call("stop_sandbox", &[missing]), 404).await;
    t.db("UPDATE sandboxes SET state = 'Lost', recovery_state = 'rollback_to_restore_point' WHERE id = $1", id).await;
    let refused = t.expect(t.call("start_sandbox", &[&s]), 409).await;
    assert!(refused["restore_point"].is_object(), "{refused}");
    t.expect(t.call("get_sandbox", &[&s]), 200).await;
    for state in ["Starting", "Stopping"] {
        t.db(&format!("UPDATE sandboxes SET state = '{state}' WHERE id = $1"), id).await;
        t.expect(t.call("get_sandbox", &[&s]), 200).await;
        t.expect(t.call("stop_sandbox", &[&s]), 409).await;
    }
    t.db("UPDATE sandboxes SET state = 'Stopped', recovery_state = NULL WHERE id = $1", id).await;
    let started = t.expect(t.call("start_sandbox", &[&s]).json(json!({"recover": true})), 200).await;
    assert_eq!(started["state"], "Running");
    t.behave(|b| b.stop_http_500 = true);
    t.expect(t.call("stop_sandbox", &[&s]), 502).await;
    t.behave(|b| b.stop_http_500 = false);
    shared_failures(t, "start_sandbox", &[&s], Some(json!({"recover": false}))).await;
    t.expect(t.call("start_sandbox", &[&s]).raw(b"null".to_vec(), Some("application/json")), 400).await;
    shared_failures(t, "stop_sandbox", &[&s], None).await;
}

async fn executions(t: &Tour, missing: &str) -> (Uuid, Uuid) {
    let id = running_on(t, "runs", "node-cli").await;
    let s = id.to_string();
    let run = json!({"argv": ["/bin/echo", "tour"], "cwd": "/tmp", "env": {"A": "b"}, "stdin_b64": "aGk=", "timeout_secs": 60});
    let launched = t.expect(t.call("create_execution", &[&s]).json(run.clone()).idempotency("launch"), 202).await;
    let e = launched["id"].as_str().unwrap().to_owned();
    let execution = json_uuid(&launched["id"]);
    let replayed = t.send(t.call("create_execution", &[&s]).json(run.clone()).idempotency("launch")).await;
    assert_eq!((replayed.status, replayed.headers["idempotent-replayed"].to_str().unwrap()), (202, "true"));
    t.expect(t.call("create_execution", &[&s]).json(json!({"argv": []})), 400).await;
    t.expect(t.call("create_execution", &[missing]).json(run.clone()), 404).await;
    shared_failures(t, "create_execution", &[&s], Some(run.clone())).await;

    t.node.spools.write(execution, "tour\n", "warning\n");
    t.expect(t.call("read_execution_output", &[&e]).query("?limit=3&stdout_offset=1&wait_ms=10"), 200).await;
    t.expect(t.call("read_execution_output", &[missing]), 404).await;
    t.node.spools.failing.store(500, Ordering::SeqCst);
    t.expect(t.call("read_execution_output", &[&e]), 502).await;
    let crowded = t.serve(ControlState { output_waiters: ortam_proto::slots::Slots::new(0, 0), ..t.c.control.clone() }).await;
    let declined = t.send(t.call("read_execution_output", &[&e]).query("?wait_ms=10").on(crowded.clone())).await;
    assert_eq!((declined.status, declined.headers.get("connection").map(|v| v.to_str().unwrap())), (502, Some("close")));
    t.node.spools.failing.store(0, Ordering::SeqCst);
    let declined = t.send(t.call("read_execution_output", &[&e]).query("?wait_ms=10").on(crowded)).await;
    assert_eq!((declined.status, declined.headers.get("connection").map(|v| v.to_str().unwrap())), (200, Some("close")));
    shared_failures(t, "read_execution_output", &[&e], None).await;

    t.expect(t.call("get_execution", &[&e]), 200).await;
    t.expect(t.call("get_execution", &[missing]), 404).await;
    shared_failures(t, "get_execution", &[&e], None).await;
    t.expect(t.call("cancel_execution", &[missing]), 404).await;
    t.behave(|b| b.cancel_fail = true);
    t.expect(t.call("cancel_execution", &[&e]), 502).await;
    t.behave(|b| b.cancel_fail = false);
    shared_failures(t, "cancel_execution", &[&e], None).await;

    // An Execution that ended: its outcome, and its output once the server no longer holds it.
    let launch = || t.call("create_execution", &[&s]).json(json!({"argv": ["/bin/true"]})).idempotency("ends");
    let ended = t.expect(launch(), 202).await;
    let ended = json_uuid(&ended["id"]);
    t.node.complete(&t.c, ended, "exited", Some(0)).await;
    // Control stopped before it stored the answer: the retry answers with the Execution as it is.
    t.c.forget_answer_as_a_stopped_control_would("ends").await;
    let retried = t.expect(launch(), 202).await;
    assert_eq!((&retried["outcome"], &retried["exit_code"]), (&json!("exited"), &json!(0)));
    t.expect(t.call("cancel_execution", &[&ended.to_string()]), 200).await;
    t.node.spools.forget(ended);
    t.db("UPDATE executions SET finished_at = now() - interval '1 minute' WHERE id = $1", ended).await;
    let gone = t.expect(t.call("read_execution_output", &[&ended.to_string()]), 410).await;
    assert_eq!(gone["reason"], "not_kept");
    let crowded = t.serve(ControlState { output_waiters: ortam_proto::slots::Slots::new(0, 0), ..t.c.control.clone() }).await;
    let declined = t.send(t.call("read_execution_output", &[&ended.to_string()]).query("?wait_ms=10").on(crowded)).await;
    assert_eq!((declined.status, declined.headers.get("connection").map(|v| v.to_str().unwrap())), (410, Some("close")));

    // Execute starts a Stopped Sandbox, and answers as that Start does.
    let stopped = new_sandbox(t, "starts-to-run").await.to_string();
    t.behave(|b| b.start_fail = true);
    t.expect(t.call("create_execution", &[&stopped]).json(run.clone()), 502).await;
    t.behave(|b| b.start_fail = false);
    let deleted = new_sandbox(t, "deleted-before-run").await;
    t.expect(t.call("delete_sandbox", &[&deleted.to_string()]), 200).await;
    t.expect(t.call("create_execution", &[&deleted.to_string()]).json(run), 409).await;
    (id, execution)
}

async fn snapshots(t: &Tour, running: Uuid, missing: &str) -> String {
    let s = running.to_string();
    let taken = t.expect(t.call("create_snapshot", &[&s]).idempotency("snapshot"), 201).await;
    let snapshot = taken["id"].as_str().unwrap().to_owned();
    t.c.forget_answer_as_a_stopped_control_would("snapshot").await;
    let retried = t.expect(t.call("create_snapshot", &[&s]).idempotency("snapshot"), 201).await;
    assert_eq!((&retried["id"], retried.get("stall_ms")), (&taken["id"], None), "{retried}");
    t.expect(t.operator("create_snapshot", &[&s]), 201).await;
    t.expect(t.call("create_snapshot", &[missing]), 404).await;
    let stopped = new_sandbox(t, "never-ran").await.to_string();
    t.expect(t.call("create_snapshot", &[&stopped]), 409).await;
    t.behave(|b| b.snapshot_one_shot_fail = true);
    t.expect(t.call("create_snapshot", &[&s]), 502).await;
    t.behave(|b| b.snapshot_one_shot_fail = false);
    shared_failures(t, "create_snapshot", &[&s], None).await;

    let clone = json!({"name": "from-snapshot", "snapshot_id": snapshot});
    t.expect(t.call("create_sandbox", &[]).json(clone), 201).await;
    t.expect(t.call("create_sandbox", &[]).json(json!({"snapshot_id": snapshot, "size": "small"})), 201).await;
    t.expect(t.call("delete_snapshot", &[missing]), 404).await;
    let deleted = t.expect(t.operator("create_snapshot", &[&s]), 201).await;
    let deleted = deleted["id"].as_str().unwrap().to_owned();
    t.expect(t.call("delete_snapshot", &[&deleted]), 200).await;
    t.expect(t.call("delete_snapshot", &[&deleted]), 200).await;
    shared_failures(t, "delete_snapshot", &[missing], None).await;
    snapshot
}

const SSH_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea";

async fn ssh_access(t: &Tour, running: Uuid, missing: &str) {
    let s = running.to_string();
    let grant = json!({"user_id": "alice", "public_key": SSH_KEY});
    let added = t.expect(t.call("add_ssh_key", &[&s]).json(grant.clone()), 201).await;
    t.expect(t.call("add_ssh_key", &[&s]).json(grant.clone()), 200).await;
    t.expect(t.call("add_ssh_key", &[&s]).json(json!({"user_id": "alice", "public_key": "not a key"})), 400).await;
    t.expect(t.call("add_ssh_key", &[missing]).json(grant.clone()), 404).await;
    shared_failures(t, "add_ssh_key", &[&s], Some(grant.clone())).await;
    let listed = t.expect(t.call("get_ssh_access", &[&s]), 200).await;
    t.expect(t.call("get_ssh_access", &[missing]), 404).await;
    shared_failures(t, "get_ssh_access", &[&s], None).await;

    let list = json!({"keys": listed["keys"]});
    t.expect(t.call("set_ssh_access", &[&s]).json(list.clone()), 200).await;
    let bad = json!({"keys": [{"user_id": "bob", "public_key": "not a key"}]});
    t.expect(t.call("set_ssh_access", &[&s]).json(bad), 400).await;
    t.expect(t.call("set_ssh_access", &[missing]).json(list.clone()), 404).await;
    shared_failures(t, "set_ssh_access", &[&s], Some(list)).await;

    let fingerprint = added["key_fingerprint"].as_str().unwrap().replace('/', "%2F");
    t.expect(t.call("remove_ssh_key", &[&s, &fingerprint]), 200).await;
    let not_on_list = t.expect(t.call("remove_ssh_key", &[&s, &fingerprint]), 404).await;
    assert!(not_on_list.get("durable_off_server").is_some(), "{not_on_list}");
    t.expect(t.call("remove_ssh_key", &[missing, &fingerprint]), 404).await;
    shared_failures(t, "remove_ssh_key", &[&s, &fingerprint], None).await;
    t.expect(t.call("add_ssh_key", &[&s]).json(grant), 201).await;

    let deleted = new_sandbox(t, "no-ssh").await.to_string();
    t.expect(t.call("delete_sandbox", &[&deleted]), 200).await;
    t.expect(t.call("add_ssh_key", &[&deleted]).json(json!({"user_id": "a", "public_key": SSH_KEY})), 409).await;
    t.expect(t.call("set_ssh_access", &[&deleted]).json(json!({"keys": []})), 409).await;
    t.expect(t.call("remove_ssh_key", &[&deleted, "SHA256:x"]), 409).await;
    t.expect(t.call("update_sandbox", &[&deleted]).json(json!({"protected": false})), 409).await;
}

/// Returns a disk that stays quarantined.
async fn quarantined_disks(t: &Tour, missing: &str) -> String {
    let mut reports = Vec::new();
    let mut sandboxes = Vec::new();
    for name in ["kept-disk", "dropped-disk", "busy-disk"] {
        let id = running_on(t, name, "node-1").await;
        let stopped = t.expect(t.call("stop_sandbox", &[&id.to_string()]), 200).await;
        sandboxes.push(id);
        reports.push(QuarantinedDiskReport {
            quarantine_id: Uuid::new_v4(),
            sandbox_id: id,
            lv_name: format!("sbx-{id}"),
            size_bytes: 1 << 30,
            restore_epoch: 1,
            source_epoch: 1,
            source_generation: 1,
            restore_point_id: Some(json_uuid(&stopped["restore_point_id"])),
            base_version: TEST_BASE.into(),
        });
    }
    let ids: Vec<String> = reports.iter().map(|r| r.quarantine_id.to_string()).collect();
    t.c.report_disks("node-1", vec![], reports).await;
    t.expect(t.operator("get_sandbox", &[&sandboxes[0].to_string()]), 200).await;
    t.expect(t.operator("get_cluster_status", &[]), 200).await;
    t.expect(t.operator("list_quarantined_disks", &[]), 200).await;

    t.expect(t.operator("promote_quarantined_disk", &[&ids[0]]), 200).await;
    let listed = t.expect(t.operator("list_quarantined_disks", &[]), 200).await;
    assert!(listed["quarantined_disks"].as_array().unwrap().iter().any(|d| d["promoted_restore_point_id"].is_string()), "{listed}");
    t.expect(t.operator("promote_quarantined_disk", &[missing]), 404).await;
    t.db("UPDATE quarantined_disks SET status = 'promoting' WHERE id = $1", json_uuid(&json!(ids[2]))).await;
    t.expect(t.operator("discard_quarantined_disk", &[&ids[2]]), 409).await;
    t.expect(t.operator("promote_quarantined_disk", &[&ids[2]]), 409).await;
    t.db("UPDATE quarantined_disks SET status = 'quarantined' WHERE id = $1", json_uuid(&json!(ids[2]))).await;
    t.db("UPDATE quarantined_disks SET node_id = 'node-cli' WHERE id = $1", json_uuid(&json!(ids[2]))).await;
    t.expect(t.operator("promote_quarantined_disk", &[&ids[2]]), 502).await;
    shared_failures(t, "promote_quarantined_disk", &[missing], Some(json!({"force": false}))).await;
    // The server is still wiping the room for the base image: asked again later.
    t.behave(|b| b.promote_space_being_cleared = true);
    t.expect(t.operator("promote_quarantined_disk", &[&ids[1]]), 503).await;
    t.behave(|b| b.promote_space_being_cleared = false);
    t.expect(t.operator("discard_quarantined_disk", &[&ids[1]]), 200).await;
    t.expect(t.operator("discard_quarantined_disk", &[&ids[1]]), 200).await;
    t.expect(t.operator("discard_quarantined_disk", &[missing]), 404).await;
    shared_failures(t, "discard_quarantined_disk", &[missing], None).await;
    ids[2].clone()
}

/// The fields only some states of the cluster fill in. Some states are written into the
/// database as they would be after a database restore or a completion that came late.
async fn rarely_set(t: &Tour, running: Uuid, execution: Uuid) {
    // An autosave that saved, then one that failed: the Sandbox needs attention.
    let id = running_on(t, "autosaved", "node-1").await;
    let s = id.to_string();
    assert_eq!(ortam_control::autosave::autosave_sandbox(&t.c.control, id).await, "saved");
    t.expect(t.operator("get_sandbox", &[&s]), 200).await;
    t.expect(t.call("get_sandbox", &[&s]), 200).await;
    t.behave(|b| b.snapshot_storage_down = true);
    assert_eq!(ortam_control::autosave::autosave_sandbox(&t.c.control, id).await, "failed");
    t.behave(|b| b.snapshot_storage_down = false);
    t.expect(t.operator("get_sandbox", &[&s]), 200).await;
    t.expect(t.operator("get_cluster_status", &[]), 200).await;
    // The server reports nothing written since the last save: nothing is read.
    let unwritten = "UPDATE activations a SET unwritten_since = s.restore_point_id, unwritten_at = now()
                     FROM sandboxes s WHERE s.id = $1 AND a.sandbox_id = s.id AND a.ended_at IS NULL";
    t.db(unwritten, id).await;
    assert_eq!(ortam_control::autosave::autosave_sandbox(&t.c.control, id).await, "unchanged");
    t.expect(t.operator("get_sandbox", &[&s]), 200).await;
    // Its save at Stop fails, and is retried.
    t.behave(|b| b.stop_final_uploaded = false);
    t.expect(t.operator("stop_sandbox", &[&s]), 200).await;
    t.behave(|b| b.stop_final_uploaded = true);
    // An autosave of a Sandbox that no longer runs is cancelled.
    assert_eq!(ortam_control::autosave::autosave_sandbox(&t.c.control, id).await, "cancelled");
    t.db("UPDATE sandboxes SET save_retry_next_at = now() + interval '1 minute' WHERE id = $1", id).await;
    t.expect(t.operator("get_sandbox", &[&s]), 200).await;
    let seen = t.expect(t.call("get_sandbox", &[&s]), 200).await;
    assert!(seen["save_retry"].is_object() && seen["save_retry"].get("host_detail").is_none(), "{seen}");

    // The WAL archive fails: a change is answered as not yet off this server.
    let failures = || async {
        sqlx::query_scalar::<_, i64>("SELECT failed_count FROM pg_stat_archiver").fetch_one(&t.c.db).await.unwrap()
    };
    let failed_before = failures().await;
    set_archive_command(&t.c.db, "false").await;
    // The archiver reloads its command on its own; a segment it archived before that does not
    // fail, so each look ends another one.
    wait_for("the archiver to fail", || async {
        sqlx::query("UPDATE cluster_state SET restored_at = restored_at WHERE id = 1").execute(&t.c.db).await.unwrap();
        sqlx::query("SELECT pg_switch_wal()").execute(&t.c.db).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        failures().await > failed_before
    })
    .await;
    let created = t.expect(t.call("create_api_key", &[]).json(json!({"name": "not archived"})), 201).await;
    let impatient = ControlState { wal_archive: Arc::new(WalArchive::with_wait(Duration::from_millis(500))), ..t.c.control.clone() };
    let impatient = t.serve(impatient).await;
    let revoked = t.expect(t.call("revoke_api_key", &[created["id"].as_str().unwrap()]).on(impatient), 200).await;
    assert_eq!(revoked["durable_off_server"], false);
    set_archive_command(&t.c.db, &format!("cp %p {}/%f", t.archive.path().display())).await;

    // A refusal that names a server, for an operator key.
    let r = running.to_string();
    t.db("UPDATE sandboxes SET restored_from_backup_at = now() WHERE id = $1", running).await;
    t.expect(t.operator("start_sandbox", &[&r]), 200).await;
    sqlx::query("UPDATE nodes SET status = 'unreachable' WHERE id = 'node-cli'").execute(&t.c.db).await.unwrap();
    let refused = t.expect(t.operator("stop_sandbox", &[&r]), 409).await;
    assert!(refused["host_detail"].is_string(), "{refused}");
    let refused = t.expect(t.operator("start_sandbox", &[&r]), 409).await;
    assert!(refused["host_detail"].is_string(), "{refused}");
    sqlx::query("UPDATE nodes SET status = 'online' WHERE id = 'node-cli'").execute(&t.c.db).await.unwrap();
    t.expect(t.operator("get_sandbox", &[&r]), 200).await;

    // A Lost Sandbox in a list, recovered although it was never saved.
    let lost = new_sandbox(t, "lost").await;
    t.db("UPDATE sandboxes SET state = 'Lost', recovery_state = 'rollback_to_restore_point' WHERE id = $1", lost).await;
    let listed = t.expect(t.call("list_sandboxes", &[]).query("?name=lost"), 200).await;
    assert_eq!(listed["sandboxes"][0]["recovery_state"], "rollback_to_restore_point", "{listed}");
    let recovered = t.expect(t.call("start_sandbox", &[&lost.to_string()]).json(json!({"recover": true})), 200).await;
    assert_eq!(recovered["recovered_from"], "empty");

    // A launch whose outcome is `unknown` ends after all: what its server reported is kept.
    t.db("UPDATE executions SET outcome = 'unknown' WHERE id = $1", execution).await;
    t.node.complete(&t.c, execution, "exited", Some(0)).await;
    let learned = t.expect(t.call("get_execution", &[&execution.to_string()]), 200).await;
    assert_eq!(learned["learned_state"]["outcome"], "exited", "{learned}");

    // Garbage collection paused for want of a backup, after a database restore.
    sqlx::query(
        "UPDATE cluster_state SET last_backup_ok_at = now() - interval '30 days',
                                  oldest_backup_started_at = now() - interval '40 days', restored_at = now()",
    )
        .execute(&t.c.db)
        .await
        .unwrap();
    t.expect(t.operator("run_gc", &[]), 200).await;
    // A database restore is being completed: node-1 has not checked in since.
    sqlx::query("UPDATE cluster_state SET restore_barrier_active = true").execute(&t.c.db).await.unwrap();
    sqlx::query("UPDATE nodes SET barrier_cleared_epoch = barrier_cleared_epoch - 1 WHERE id = 'node-1'").execute(&t.c.db).await.unwrap();
    let waiting = t.expect(t.operator("get_cluster_status", &[]), 200).await;
    assert_eq!(waiting["waiting_nodes"], json!(["node-1"]));
    sqlx::query("UPDATE nodes SET barrier_cleared_epoch = barrier_cleared_epoch + 1 WHERE id = 'node-1'").execute(&t.c.db).await.unwrap();
    sqlx::query("UPDATE cluster_state SET restore_barrier_active = false").execute(&t.c.db).await.unwrap();

    // A server that cannot enforce its network, whose storage is not whole and whose wipe
    // stalled, and one that is no longer trusted.
    let report = NodeHeartbeatReq {
        network_fault: Some("the network table could not be set".into()),
        storage_fault: Some("the drive of physical volume x is missing".into()),
        wipe_fault: Some("stalled: the wipe did nothing for 130 s".into()),
        lab_group: true,
        ..empty_heartbeat(1, None)
    };
    let answered = t.c.internal("node-1", "/internal/v1/nodes/heartbeat").json(&report).send().await.unwrap();
    assert_eq!(answered.status(), 200);
    cluster_ca::revoke_node(&t.c.db, "node-2").await.unwrap();
    t.expect(t.operator("get_cluster_status", &[]), 200).await;
    t.expect(t.operator("list_nodes", &[]), 200).await;
    t.c.heartbeat("node-1", vec![], vec![]).await;
    let over_tls = t.serve(ControlState { api_certificate_expires_at: Some(chrono::Utc::now()), ..t.c.control.clone() }).await;
    t.expect(t.operator("get_cluster_status", &[]).on(over_tls), 200).await;

    // Garbage collection runs from its loop, and a run fails when the database does.
    ortam_control::snapshots_gc::run_deletions(&t.c.control).await.unwrap();
    t.expect(t.operator("get_cluster_status", &[]), 200).await;
    let db = PgPoolOptions::new().connect_lazy("postgres://nobody@127.0.0.1:9/none").unwrap();
    db.close().await;
    let failing = ControlState { db, gc: Arc::default(), ..t.c.control.clone() };
    assert!(ortam_control::snapshots_gc::run_gc(&failing, "manual").await.is_err());
    let failed = t.serve(ControlState { gc: failing.gc.clone(), ..t.c.control.clone() }).await;
    let status = t.expect(t.operator("get_cluster_status", &[]).on(failed), 200).await;
    assert_eq!(status["last_gc_run"]["ok"], false, "{status}");

    // The bucket at 85% and at 100% of a limit of bytes.
    let stored = ortam_control::bucket::stored(&t.c.db).await.unwrap();
    assert!(stored.bytes >= 100, "{stored:?}");
    for (max_bytes, level) in [(stored.bytes * 100 / 85, "warning"), (stored.bytes, "critical")] {
        let bucket_limits = ortam_control::bucket::BucketLimits { max_bytes: max_bytes as u64, max_objects: 0 };
        let limited = t.serve(ControlState { bucket_limits, bucket_count: Arc::default(), ..t.c.control.clone() }).await;
        let status = t.expect(t.operator("get_cluster_status", &[]).on(limited), 200).await;
        assert_eq!(status["bucket"]["level"], level, "{status}");
    }

    // Back to a cluster whose backups are current and whose database was not restored.
    sqlx::query("UPDATE cluster_state SET restored_at = NULL").execute(&t.c.db).await.unwrap();
    t.c.backup_job_runs().await;
}

/// A `Lost` Sandbox starts from its own disk when that is intact, and from its restore point
/// only when asked.
async fn recoveries(t: &Tour) {
    let intact = running_on(t, "lost-intact", "node-1").await.to_string();
    t.behave(|b| b.stop_http_500 = true);
    t.expect(t.call("stop_sandbox", &[&intact]), 502).await;
    t.behave(|b| b.stop_http_500 = false);
    t.c.heartbeat("node-1", vec![], vec![]).await;
    t.c.heartbeat("node-1", vec![], vec![]).await;
    let started = t.expect(t.call("start_sandbox", &[&intact]), 200).await;
    assert_eq!(started["recovered_from"], "local_disk", "{started}");

    let saved = running_on(t, "lost-saved", "node-cli").await;
    t.expect(t.call("stop_sandbox", &[&saved.to_string()]), 200).await;
    t.db("UPDATE sandboxes SET state = 'Lost', recovery_state = 'rollback_to_restore_point' WHERE id = $1", saved).await;
    let started = t.expect(t.call("start_sandbox", &[&saved.to_string()]).json(json!({"recover": true})), 200).await;
    assert_eq!(started["recovered_from"], "restore_point", "{started}");
}

/// Garbage collection deletes what nothing references: a base image never used, and the packs
/// and manifests of what was deleted.
async fn collected(t: &Tour) {
    let unused = BaseManifest {
        kind: bases::Kind::Base,
        version: "ubuntu-24.04-00000000beef".into(),
        sha256: "be".repeat(32),
        size_bytes: 1 << 30,
    };
    bases::register(&t.c.db, &unused, &base_object_key(&unused.version, &unused.sha256)).await.unwrap();
    t.expect(t.operator("run_gc", &[]), 200).await;
    for table in ["bases", "packs", "allocated_manifests"] {
        let expire = format!("UPDATE {table} SET unreferenced_at = now() - interval '2 hours' WHERE unreferenced_at IS NOT NULL");
        sqlx::query(&expire).execute(&t.c.db).await.unwrap();
    }
    sqlx::query("UPDATE packs SET unreferenced_seen_at = unreferenced_at").execute(&t.c.db).await.unwrap();
    t.c.backup_job_runs().await;
    let run = t.expect(t.operator("run_gc", &[]), 200).await;
    for deleted in ["deleted_bases", "deleted_packs", "deleted_manifests"] {
        assert!(!run[deleted].as_array().unwrap().is_empty(), "{run}");
    }
}

/// Start and Execute when no server can take the Sandbox.
async fn capacity(t: &Tour) {
    let id = new_sandbox(t, "no-room").await;
    let s = id.to_string();
    let run = json!({"argv": ["/bin/true"]});
    for node in ["node-1", "node-cli"] {
        t.c.heartbeat_custom(node, 100, vec![], vec![], vec![], BTreeMap::new(), 1, None, vec![]).await;
    }
    t.expect(t.call("start_sandbox", &[&s]), 507).await;
    t.expect(t.call("create_execution", &[&s]).json(run.clone()), 507).await;
    sqlx::query("UPDATE nodes SET free_ram_mib = 0").execute(&t.c.db).await.unwrap();
    // Every `503` says when to ask again (a required header), whichever key asked.
    t.expect(t.call("start_sandbox", &[&s]), 503).await;
    t.expect(t.operator("start_sandbox", &[&s]), 503).await;
    t.expect(t.call("create_execution", &[&s]).json(run), 503).await;
    for node in ["node-1", "node-cli"] {
        t.c.heartbeat(node, vec![], vec![]).await;
    }
}

async fn lists(t: &Tour) {
    for (operation, items) in [("list_sandboxes", "sandboxes"), ("list_snapshots", "snapshots")] {
        let all = t.expect(t.call(operation, &[]).query("?include_deleted=true"), 200).await;
        assert!(all[items].as_array().unwrap().len() > 1, "{operation}");
        t.expect(t.call(operation, &[]).key(Some(&t.operator.clone())), 200).await;
        let first = t.expect(t.call(operation, &[]).query("?limit=1"), 200).await;
        let next = first["next_after"].as_str().unwrap();
        t.expect(t.call(operation, &[]).query(&format!("?limit=1&after={next}")), 200).await;
        t.expect(t.call(operation, &[]).query("?limit=0"), 400).await;
        t.expect(t.call(operation, &[]).query("?limit=200"), 200).await;
        t.expect(t.call(operation, &[]).query("?limit=201"), 400).await;
        let limit = t.operation(operation)["parameters"].as_array().unwrap().iter().find(|p| p["name"] == "limit").unwrap();
        assert_eq!((&limit["schema"]["minimum"], &limit["schema"]["maximum"]), (&json!(1), &json!(200)), "{operation}");
        t.expect(t.call(operation, &[]).query(&format!("?after={}", Uuid::new_v4())), 400).await;
        shared_failures(t, operation, &[], None).await;
    }
    let named = t.expect(t.call("list_sandboxes", &[]).query("?name=size-small"), 200).await;
    let names: Vec<&Value> = named["sandboxes"].as_array().unwrap().iter().map(|s| &s["name"]).collect();
    assert_eq!(names, [&json!("size-small")], "{named}");
}

/// Waits until an attempt under `key` is running.
async fn running(t: &Tour, key: &str) {
    wait_for(&format!("an attempt under {key} to run"), || async {
        sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM idempotency_keys WHERE idem_key = $1 AND attempt IS NOT NULL)")
            .bind(key)
            .fetch_one(&t.c.db)
            .await
            .unwrap()
    })
    .await;
}

/// A request with an `Idempotency-Key` sent again while the first is still running: `409`.
async fn held_keys(t: &Tour, execution: Uuid, snapshot: &str, quarantined: &str) {
    let r = running_on(t, "held-running", "node-cli").await.to_string();
    let stopped = new_sandbox(t, "held").await.to_string();
    let deleted = new_sandbox(t, "held-delete").await.to_string();
    let grant = json!({"user_id": "held", "public_key": SSH_KEY});
    // Each of these waits for the cluster lock once its key is claimed. A waiting request holds
    // a database connection, so they go a few at a time.
    let held: Vec<(&str, Vec<&str>, Option<Value>)> = vec![
        ("run_gc", vec![], None),
        ("confirm_node_fenced", vec!["no-such-node"], None),
        ("delete_snapshot", vec![snapshot], None),
        ("create_sandbox", vec![], Some(json!({"name": "held-created"}))),
        ("update_sandbox", vec![&stopped], Some(json!({"protected": false}))),
        ("set_ssh_access", vec![&stopped], Some(json!({"keys": []}))),
        ("add_ssh_key", vec![&stopped], Some(grant)),
        ("remove_ssh_key", vec![&stopped, "SHA256:x"], None),
        ("start_sandbox", vec![&stopped], None),
        ("stop_sandbox", vec![&r], None),
        ("create_snapshot", vec![&r], None),
        ("create_execution", vec![&r], Some(json!({"argv": ["/bin/true"]}))),
        ("delete_sandbox", vec![&deleted], None),
        ("promote_quarantined_disk", vec![quarantined], None),
        ("discard_quarantined_disk", vec![quarantined], None),
    ];
    for batch in held.chunks(4) {
        let mut lock = t.c.db.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(ortam_control::state::CLUSTER_LOCK_ID)
            .execute(&mut *lock)
            .await
            .unwrap();
        let mut first = Vec::new();
        for (operation, params, body) in batch {
            let key = format!("held-{operation}");
            let call = || {
                let call = t.operator(operation, params).idempotency(&key);
                match body {
                    Some(body) => call.json(body.clone()),
                    None => call,
                }
            };
            let (request, _) = t.request(&call());
            first.push(tokio::spawn(request.send()));
            running(t, &key).await;
            let refused = t.send(call()).await;
            assert_eq!(refused.status, 409, "{operation}: {}", refused.body);
            assert!(refused.headers.contains_key("retry-after"), "{operation}");
        }
        lock.commit().await.unwrap();
        for answered in first {
            answered.await.unwrap().unwrap();
        }
    }

    // A revocation waits for the key's row.
    let created = t.expect(t.call("create_api_key", &[]).json(json!({"name": "held"})), 201).await;
    let id = created["id"].as_str().unwrap().to_owned();
    let mut lock = t.c.db.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM api_keys WHERE id = $1 FOR UPDATE").bind(&id).execute(&mut *lock).await.unwrap();
    let (request, _) = t.request(&t.call("revoke_api_key", &[&id]).idempotency("held-revoke"));
    let first = tokio::spawn(request.send());
    running(t, "held-revoke").await;
    let refused = t.send(t.call("revoke_api_key", &[&id]).idempotency("held-revoke")).await;
    assert_eq!(refused.status, 409, "{}", refused.body);
    assert!(refused.headers.contains_key("retry-after"));
    lock.commit().await.unwrap();
    first.await.unwrap().unwrap();

    // A cancel waits for the server, which waits here.
    let e = execution.to_string();
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    t.behave(|b| b.cancel_hold = Some(hold.clone()));
    let (request, _) = t.request(&t.call("cancel_execution", &[&e]).idempotency("held-cancel"));
    let first = tokio::spawn(request.send());
    running(t, "held-cancel").await;
    let refused = t.send(t.call("cancel_execution", &[&e]).idempotency("held-cancel")).await;
    assert_eq!(refused.status, 409, "{}", refused.body);
    assert!(refused.headers.contains_key("retry-after"));
    hold.add_permits(1);
    assert_eq!(first.await.unwrap().unwrap().status(), 200);
    t.behave(|b| b.cancel_hold = None);
}

/// With as many requests of one organization running as it may have, a request with an
/// `Idempotency-Key` is refused at once on every route that takes one.
async fn overloaded(t: &Tour) {
    let waiting = new_sandbox(t, "waits").await;
    let w = waiting.to_string();
    t.db("UPDATE sandboxes SET state = 'Starting' WHERE id = $1", waiting).await;
    let mut held = Vec::new();
    for n in 0..idempotency::MAX_RUNNING_PER_ORGANIZATION {
        let call = t.call("create_execution", &[&w]).json(json!({"argv": ["/bin/true"]})).idempotency(&format!("wait-{n}"));
        let (request, _) = t.request(&call);
        held.push(tokio::spawn(request.send()));
    }
    wait_for("every attempt to run", || async {
        let running: i64 = sqlx::query_scalar("SELECT count(*) FROM idempotency_keys WHERE idem_key LIKE 'wait-%' AND attempt IS NOT NULL")
            .fetch_one(&t.c.db)
            .await
            .unwrap();
        running == idempotency::MAX_RUNNING_PER_ORGANIZATION as i64
    })
    .await;
    let id = Uuid::new_v4().to_string();
    let keyed: Vec<String> = t
        .operations
        .keys()
        .filter(|operation| {
            t.operation(operation)["parameters"]
                .as_array()
                .is_some_and(|p| p.iter().any(|p| p["$ref"] == "#/components/parameters/IdempotencyKey"))
        })
        .cloned()
        .collect();
    for operation in keyed {
        let params = vec![id.as_str(); t.operations[&operation].1.matches('{').count()];
        let call = t.call(&operation, &params).idempotency("overloaded");
        let call = if t.operation(&operation)["tags"] == json!(["Operator"]) { call.key(Some(&t.operator.clone())) } else { call };
        let refused = t.send(call).await;
        assert_eq!(refused.status, 503, "{operation}: {}", refused.body);
        assert!(refused.headers.contains_key("retry-after"), "{operation}");
    }
    // `Stopping` refuses every Execute, whether it was waiting yet or not.
    t.db("UPDATE sandboxes SET state = 'Stopping' WHERE id = $1", waiting).await;
    for answered in held {
        assert_eq!(answered.await.unwrap().unwrap().status(), 409);
    }
}

/// From an address that sent too many refused keys, a refused key is answered `429`.
async fn throttled(t: &Tour) {
    let wrong = format!("ortam_{}_{}", "0".repeat(16), "A".repeat(43));
    for _ in 0..throttle::MAX_FAILURES {
        let call = t.call("whoami", &[]).key(Some(&wrong)).on(Listener::Throttled);
        assert_eq!(t.status(call).await, 401);
    }
    let id = Uuid::new_v4().to_string();
    let operations: Vec<String> = t.operations.keys().filter(|o| *o != "health").cloned().collect();
    for operation in operations {
        let params = vec![id.as_str(); t.operations[&operation].1.matches('{').count()];
        let call = t.call(&operation, &params).key(Some(&wrong)).on(Listener::Throttled);
        assert_eq!(t.status(call).await, 429, "{operation}");
    }
}

async fn deletes(t: &Tour, running: Uuid, execution: Uuid, missing: &str) {
    let protected = new_sandbox(t, "protected").await.to_string();
    t.expect(t.call("update_sandbox", &[&protected]).json(json!({"protected": true})), 200).await;
    t.expect(t.call("delete_sandbox", &[&protected]), 409).await;
    t.expect(t.call("delete_sandbox", &[missing]), 404).await;
    shared_failures(t, "delete_sandbox", &[&protected], None).await;
    // The server does not confirm that the disk is gone: an operator key is told which.
    t.behave(|b| b.delete_http_500 = true);
    let deleted = t.expect(t.operator("delete_sandbox", &[&running.to_string()]), 200).await;
    assert!(deleted["host_detail"].is_string(), "{deleted}");
    t.behave(|b| b.delete_http_500 = false);
    t.expect(t.call("delete_sandbox", &[&running.to_string()]), 200).await;
    t.expect(t.call("read_execution_output", &[&execution.to_string()]), 404).await;

    // The server an Execution ran on is gone, and its output with it.
    let other = running_on(t, "last-run", "node-cli").await;
    let launched = t.expect(t.call("create_execution", &[&other.to_string()]).json(json!({"argv": ["/bin/true"]})), 202).await;
    t.c.time_out("node-cli").await;
    t.expect(t.operator("confirm_node_fenced", &["node-cli"]), 200).await;
    let gone = t.expect(t.call("read_execution_output", &[launched["id"].as_str().unwrap()]), 410).await;
    assert_eq!(gone["reason"], "server_lost");
    t.expect(t.operator("get_cluster_status", &[]), 200).await;
    t.expect(t.operator("list_nodes", &[]), 200).await;
}
