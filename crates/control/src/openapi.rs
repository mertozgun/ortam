//! The OpenAPI document of the public listener: `GET /health` and every `/v1` route, built
//! from the route table that serves them (`public_routes`). A handler's annotation describes
//! its own answers. What the API key gate, the idempotency layer, the listener and the
//! extractors answer for every route of a kind is added here from the route's table entry,
//! so it is written once. The handlers answer with `json!` values; the response schemas are
//! the `ToSchema` structs beside them, which nothing but the tour (`tests/openapi`) holds to
//! the answers. `docs/openapi.json` is this document (`ortam-control openapi`);
//! `docs/contract.md` says what the API promises.

use crate::auth::{Access, HOST_FIELDS};
use crate::idempotency::{self, Keyed};
use axum::http::Method;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::sync::LazyLock;
use utoipa::OpenApi as _;

#[derive(utoipa::OpenApi)]
#[openapi(
    info(
        title = "Ortam API",
        description = "Every request and answer of the Ortam API: Sandboxes, Snapshots, Executions, \
SSH access and API keys, and the operator routes. docs/contract.md says what they promise.",
    ),
    components(schemas(crate::state::ErrorBody)),
    tags(
        (name = "Health", description = "Whether Control can reach its database. Needs no key."),
        (name = "API keys", description = "The caller's key and organization, and the organization's keys."),
        (name = "Sandboxes", description = "Linux environments with a persistent disk."),
        (name = "Snapshots", description = "Immutable copies of a Sandbox's disk."),
        (name = "Executions", description = "Commands run in a Sandbox, and their output."),
        (name = "SSH access", description = "The keys that may open an SSH session to a Sandbox, and how to trust its servers."),
        (name = "Operator", description = "The cluster's servers, saves, backups and storage. Every route here needs an \
operator key; an organization key gets `403`."),
    ),
)]
struct Document;

/// The method and path of each operation in `paths`, from a handler's annotation.
pub(crate) fn operations(paths: &utoipa::openapi::path::Paths) -> Vec<(Method, String)> {
    let paths = serde_json::to_value(paths).expect("an OpenAPI path serializes");
    let mut found = Vec::new();
    for (path, item) in paths.as_object().into_iter().flatten() {
        for method in item.as_object().into_iter().flat_map(|item| item.keys()) {
            let method = Method::from_bytes(method.to_uppercase().as_bytes()).expect("an HTTP method");
            found.push((method, path.clone()));
        }
    }
    found
}

/// The OpenAPI document of every route `build_router` serves.
pub fn openapi() -> Value {
    let mut document = serde_json::to_value(Document::openapi()).expect("the OpenAPI document serializes");
    document["components"]["securitySchemes"] = json!({
        "api_key": {
            "type": "http",
            "scheme": "bearer",
            "bearerFormat": "ortam_<key id>_<secret>",
            "description": "An API key, `ortam_<16 hex digits>_<43 base64url characters>`. An organization key \
                acts inside its organization; an operator key may also call the operator routes.",
        }
    });
    document["components"]["parameters"] = json!({
        "IdempotencyKey": {
            "name": "Idempotency-Key",
            "in": "header",
            "required": false,
            "description": format!(
                "Makes the request safe to send again: for 24 hours a key is bound to its first request, and \
                 the same request again gets the first success instead of running again. Only a success is \
                 kept, and not one that says `durable_off_server: false` or is over {} KiB: after any other \
                 answer the same request runs again.",
                idempotency::MAX_STORED_RESPONSE_BYTES / 1024
            ),
            "schema": {"type": "string", "minLength": 1, "maxLength": idempotency::MAX_KEY_BYTES},
        }
    });
    let mut seen_by_organizations = BTreeSet::new();
    for route in crate::public_routes() {
        let operation = route.operation.as_ref().expect("every public route is documented");
        let schemas = document["components"]["schemas"].as_object_mut().expect("components have schemas");
        for (name, schema) in &operation.schemas {
            let schema = serde_json::to_value(schema).expect("a schema serializes");
            if let Some(other) = schemas.insert(name.clone(), schema.clone()) {
                assert_eq!(other, schema, "two schemas are named {name}");
            }
        }
        let mut paths = serde_json::to_value(&operation.paths).expect("an OpenAPI path serializes");
        let method = route.method.as_str().to_lowercase();
        let mut documented = paths[route.path][&method].take();
        one_sentence_summary(&mut documented);
        body_may_be_left_out(&mut documented);
        shared_answers(&mut documented, route.access, route.keyed());
        for response in documented["responses"].as_object_mut().into_iter().flat_map(|r| r.values_mut()) {
            if let Some(connection) = response.pointer_mut("/headers/Connection") {
                connection["schema"] = json!({"type": "string", "const": "close"});
            }
        }
        if route.access != Access::Operator {
            schema_refs(&documented["responses"], &mut seen_by_organizations);
        }
        document["paths"][route.path][&method] = documented;
    }
    let schemas = document["components"]["schemas"].as_object_mut().expect("components have schemas");
    let mut unread: Vec<String> = seen_by_organizations.iter().cloned().collect();
    while let Some(name) = unread.pop() {
        let mut named = BTreeSet::new();
        schema_refs(&schemas[&name], &mut named);
        unread.extend(named.into_iter().filter(|name| seen_by_organizations.insert(name.clone())));
    }
    for name in &seen_by_organizations {
        mark_host_fields(schemas.get_mut(name).expect("a named schema exists"));
    }
    document
}

/// [`openapi`] as the JSON that `docs/openapi.json` holds.
pub fn openapi_document() -> &'static str {
    static DOCUMENT: LazyLock<String> =
        LazyLock::new(|| serde_json::to_string_pretty(&openapi()).expect("the OpenAPI document serializes"));
    &DOCUMENT
}

/// utoipa takes a handler's first doc paragraph as the summary. A client shows the summary as
/// the method's title, so it keeps the first sentence and the rest opens the description.
fn one_sentence_summary(operation: &mut Value) {
    let Some(summary) = operation["summary"].as_str() else {
        return;
    };
    let summary = summary.replace('\n', " ");
    let Some((first, rest)) = summary.split_once(". ") else {
        operation["summary"] = summary.into();
        return;
    };
    let description = match operation["description"].as_str() {
        Some(more) if !more.is_empty() => format!("{rest}\n\n{more}"),
        _ => rest.to_owned(),
    };
    operation["summary"] = format!("{first}.").into();
    operation["description"] = description.into();
}

/// A handler's `Option<JsonBody<T>>` is annotated as a body of `Option<T>`, which utoipa writes
/// as `T` or `null`. The body is left out, not sent as `null` (`state::JsonBody`): the request
/// body is not required, and its schema is `T`.
fn body_may_be_left_out(operation: &mut Value) {
    let Some(Value::Object(content)) = operation.pointer_mut("/requestBody/content") else {
        return;
    };
    let mut optional = false;
    for media in content.values_mut() {
        let Some(variants) = media["schema"]["oneOf"].as_array() else {
            continue;
        };
        let mut given = variants.iter().filter(|variant| variant["type"] != "null");
        if let (Some(schema), None, 2) = (given.next(), given.next(), variants.len()) {
            media["schema"] = schema.clone();
            optional = true;
        }
    }
    if optional {
        operation["requestBody"]["required"] = false.into();
    }
}

/// Adds the name of every component schema `value` refers to, at any depth, to `names`.
fn schema_refs(value: &Value, names: &mut BTreeSet<String>) {
    match value {
        Value::Object(fields) => {
            if let Some(name) = fields.get("$ref").and_then(Value::as_str).and_then(|r| r.strip_prefix("#/components/schemas/")) {
                names.insert(name.to_owned());
            }
            fields.values().for_each(|value| schema_refs(value, names));
        }
        Value::Array(items) => items.iter().for_each(|value| schema_refs(value, names)),
        _ => {}
    }
}

fn error() -> Value {
    json!({"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}})
}

/// `Retry-After` on the `409` the idempotency layer answers: always sent unless the handler
/// answers `409` too.
fn retry_after_still_running(operation: &Value) -> Value {
    let handler_too = operation["responses"].get("409").is_some();
    json!({"Retry-After": {
        "description": format!(
            "Seconds to wait before trying again{}",
            if handler_too { ", sent when a request with this `Idempotency-Key` is still running" } else { "" }
        ),
        "required": !handler_too,
        "schema": {"type": "integer", "minimum": 1},
    }})
}

/// Adds `status` to `operation`'s answers. When the handler documents the status itself, the
/// description is appended and media types and headers it lacks are added.
fn answer(operation: &mut Value, status: &str, description: &str, content: Value, headers: Value) {
    let response = operation["responses"]
        .as_object_mut()
        .expect("an operation has responses")
        .entry(status)
        .or_insert_with(|| json!({"description": ""}));
    let text = response["description"].as_str().unwrap_or_default();
    response["description"] = match (text, description) {
        (text, "") => text.into(),
        ("", description) => description.into(),
        (text, description) => format!("{text} {description}").into(),
    };
    for (field, added) in [("content", content), ("headers", headers)] {
        let Value::Object(added) = added else { continue };
        let present = response
            .as_object_mut()
            .expect("a response is an object")
            .entry(field)
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .expect("content and headers are objects");
        for (name, value) in added {
            present.entry(name).or_insert(value);
        }
    }
}

/// What every route of `operation`'s kind may answer besides its handler's own answers: the
/// API key gate's (`auth::require_api_key`), the idempotency layer's (`idempotency::handle`),
/// the listener's (`ortam_pki::serve`) and the extractors' (`state::JsonBody`, axum's `Path`
/// and `Query`).
fn shared_answers(operation: &mut Value, access: Access, keyed: Keyed) {
    if access == Access::Public {
        return;
    }
    operation["security"] = json!([{"api_key": []}]);
    answer(
        operation,
        "401",
        "The key is missing, malformed, unknown or revoked.",
        error(),
        json!({"WWW-Authenticate": {"description": "Always `Bearer`", "required": true, "schema": {"type": "string", "const": "Bearer"}}}),
    );
    answer(
        operation,
        "429",
        "The key is missing or was refused, and this address sent too many refused keys recently.",
        error(),
        json!({"Retry-After": {
            "description": "Seconds to wait before trying again",
            "required": true,
            "schema": {"type": "integer", "minimum": 1},
        }}),
    );
    answer(
        operation,
        "500",
        "Control failed to handle the request. An organization key gets a fixed message.",
        error(),
        Value::Null,
    );
    if access == Access::Operator {
        operation["tags"] = json!(["Operator"]);
        answer(operation, "403", "This route needs an operator key.", error(), Value::Null);
    }
    // A path can fail to decode, and a query string to parse: a value of the wrong type, or a
    // parameter given twice.
    let parameters = operation["parameters"].as_array().cloned().unwrap_or_default();
    let parses = parameters.iter().any(|p| p["in"] == "path" || p["in"] == "query");
    if parses {
        answer(
            operation,
            "400",
            "A path or query parameter does not parse: a path that is not UTF-8, an `{id}` that is not a \
             UUID where one is expected, a query value of the wrong type or given twice. The answer is \
             plain text.",
            json!({"text/plain": {"schema": {"type": "string"}}}),
            Value::Null,
        );
    }
    let body = operation.get("requestBody").is_some();
    if body {
        answer(
            operation,
            "400",
            "The body is not JSON, lacks a field, has a field of the wrong type, or has a field the request \
             does not know.",
            error(),
            Value::Null,
        );
        answer(operation, "415", "The body is not declared `Content-Type: application/json`.", error(), Value::Null);
    }
    match keyed {
        Keyed::Read => {}
        Keyed::No(why) => answer(operation, "400", &format!("{why}."), error(), Value::Null),
        Keyed::Yes => {
            let key = json!({"$ref": "#/components/parameters/IdempotencyKey"});
            match operation["parameters"].as_array_mut() {
                Some(parameters) => parameters.push(key),
                None => operation["parameters"] = json!([key]),
            }
            let succeeded: Vec<String> = operation["responses"]
                .as_object()
                .expect("an operation has responses")
                .keys()
                .filter(|status| status.starts_with('2'))
                .cloned()
                .collect();
            for status in succeeded {
                answer(
                    operation,
                    &status,
                    "",
                    Value::Null,
                    json!({"Idempotent-Replayed": {
                        "description": "`true` when this is the stored answer of an earlier request under the same \
                            `Idempotency-Key`; absent otherwise",
                        "required": false,
                        "schema": {"type": "string", "const": "true"},
                    }}),
                );
            }
            answer(
                operation,
                "400",
                &format!("The `Idempotency-Key` is not 1 to {} visible ASCII characters.", idempotency::MAX_KEY_BYTES),
                error(),
                Value::Null,
            );
            answer(
                operation,
                "409",
                "A request with this `Idempotency-Key` is still running; send it again for its result.",
                error(),
                retry_after_still_running(operation),
            );
            answer(
                operation,
                "422",
                "This `Idempotency-Key` was used for a different request; nothing ran.",
                error(),
                Value::Null,
            );
            answer(
                operation,
                "503",
                &format!(
                    "Too many requests with an `Idempotency-Key` are running ({} in all, {} of one organization); \
                     nothing ran.",
                    idempotency::MAX_RUNNING,
                    idempotency::MAX_RUNNING_PER_ORGANIZATION
                ),
                error(),
                Value::Null,
            );
        }
    }
    // The gate gives every `503` a `Retry-After` (`auth::RETRY_AFTER_SECS` unless the answer
    // says otherwise).
    if let Some(unavailable) = operation["responses"].get_mut("503") {
        unavailable["headers"]["Retry-After"] = json!({
            "description": "Seconds to wait before sending the same request again",
            "required": true,
            "schema": {"type": "integer", "minimum": 1},
        });
    }
    // The body is read by the extractor, or by the idempotency layer under a key.
    if body || keyed == Keyed::Yes {
        let limits = crate::PUBLIC_LIMITS;
        answer(
            operation,
            "408",
            &format!("The request body did not arrive within {} seconds.", limits.body_read.as_secs()),
            error(),
            json!({"Connection": {"description": "Always `close`", "required": true, "schema": {"type": "string", "const": "close"}}}),
        );
        answer(
            operation,
            "413",
            &format!("The request body is larger than {} MiB.", limits.body_bytes >> 20),
            error(),
            Value::Null,
        );
    }
}

/// Marks every property named in `auth::HOST_FIELDS`, at any depth of `schema` but not in the
/// schemas it refers to, as sent to operator keys only: the gate removes those fields from
/// every answer to an organization key.
fn mark_host_fields(schema: &mut Value) {
    let Value::Object(fields) = schema else {
        if let Value::Array(items) = schema {
            items.iter_mut().for_each(mark_host_fields);
        }
        return;
    };
    if let Some(Value::Object(properties)) = fields.get_mut("properties") {
        for name in HOST_FIELDS {
            if let Some(property) = properties.get_mut(name) {
                let text = property["description"].as_str().unwrap_or_default();
                property["description"] = format!("Operator keys only. {text}").trim_end().into();
            }
        }
        properties.values_mut().for_each(mark_host_fields);
    }
    if let Some(Value::Array(required)) = fields.get_mut("required") {
        required.retain(|name| !name.as_str().is_some_and(|name| HOST_FIELDS.contains(&name)));
    }
    for nested in ["items", "oneOf", "anyOf", "allOf", "additionalProperties"] {
        if let Some(nested) = fields.get_mut(nested) {
            mark_host_fields(nested);
        }
    }
}
