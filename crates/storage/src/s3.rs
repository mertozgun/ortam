//! An S3-compatible client with SigV4 signing, and the presigned links nodes upload and
//! download through.
//!
//! The bucket is not versioned. Nodes hold no object-storage credentials: they use short-lived
//! links signed by Control, a create-only PUT link (`If-None-Match: *`) or a GET link.

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use md5::Md5;
use ortam_proto::PresignedUploadLink;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Hard upper bound on a single object GET (64 MiB).
pub const MAX_OBJECT_GET_BYTES: usize = 64 * 1024 * 1024;
/// How long one transfer of a whole base image archive may take.
const LARGE_TRANSFER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3600);
/// Hard upper bound on an S3 XML listing response (16 MiB).
const MAX_LIST_XML_BYTES: usize = 16 * 1024 * 1024;
/// The longest validity SigV4 allows a presigned URL: seven days.
const MAX_PRESIGN_SECS: u64 = 604_800;
/// What a request says when the object store's certificate does not chain to a CA this machine
/// trusts. Programs trust the operating system's store (no bundled roots), where a private CA
/// goes the standard way.
pub const UNTRUSTED_CA: &str = "the object store's TLS certificate is not trusted on this machine: add its CA to the \
     system's trust store on Control and on every server (copy it as a .crt file to /usr/local/share/ca-certificates/ \
     and run sudo update-ca-certificates), then restart this service";

/// Whether `e` failed because the server's certificate chains to no CA this machine trusts (and
/// not, say, because it expired or names another host, which adding a CA does not fix). rustls's
/// error comes wrapped in `io::Error`s (two, from reqwest), whose `source()` skips what they
/// wrap: it is looked for inside them too.
pub fn certificate_refused(e: &(dyn std::error::Error + 'static)) -> bool {
    std::iter::successors(Some(e), |e| e.source()).any(|e| {
        let mut inner: &(dyn std::error::Error + 'static) = e;
        while let Some(wrapped) = inner.downcast_ref::<std::io::Error>().and_then(|io| io.get_ref()) {
            inner = wrapped;
        }
        matches!(inner.downcast_ref::<rustls::Error>(), Some(rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)))
    })
}

/// A request that got no answer, as `what`; with how to trust the store's CA when that is why.
fn unanswered(e: reqwest::Error, what: String) -> anyhow::Error {
    let refused = certificate_refused(&e);
    let failed = anyhow::Error::new(e.without_url()).context(what);
    if refused { failed.context(UNTRUSTED_CA) } else { failed }
}

/// A request that fails in transit or with a retryable status (a store that throttles answers
/// `503 SlowDown` or `429`) is tried this many more times.
const RETRIES: u32 = 4;
/// The most keys one DeleteObjects request names. S3 allows 1,000; RustFS deletes a request's
/// keys one after another (about 60 a second, measured), so 1,000 keys took 17 s of the 60 s
/// request timeout and 250 take about 4 s.
pub const DELETE_BATCH_KEYS: usize = 250;
/// Hard upper bound on a DeleteObjects answer (16 MiB).
const MAX_DELETE_RESULT_BYTES: usize = 16 * 1024 * 1024;
/// Links of a `LocalDirStore` start with this.
const LOCAL_SCHEME: &str = "local-s3://";

/// The wait before the retry that follows attempt `attempt` (from 0): a random time between
/// `unit` and twice `unit`, doubled `attempt` times. With the 100 ms of every client: 100 to
/// 200 ms, then 200 to 400, 400 to 800 and 800 to 1,600 (at most 3 s in all). Random, so that
/// clients a throttling store turned away together do not come back together; never below
/// `unit`, so that none comes back at once.
fn backoff_delay(unit: std::time::Duration, attempt: u32, rng: &mut impl rand::Rng) -> std::time::Duration {
    let least = unit * (1 << attempt);
    least.mul_f64(rng.gen_range(1.0..=2.0))
}

/// The wait between retries of a presigned link's request.
const RETRY_WAIT: std::time::Duration = std::time::Duration::from_millis(100);

async fn backoff(attempt: u32) {
    let wait = backoff_delay(RETRY_WAIT, attempt, &mut rand::thread_rng());
    tokio::time::sleep(wait).await;
}

/// Metadata of a stored S3 object, from a `HEAD` or a listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectMeta {
    pub key: String,
    pub size_bytes: u64,
    /// Unquoted, lower-case ETag (the MD5 in hex for an object put in one piece); empty when
    /// the store gave none.
    pub etag: String,
}

/// Outcome of a create-only presigned PUT upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutOutcome {
    Created,
    AlreadyExists,
}

/// Removes the query string, which carries the SigV4 credential and signature, from a
/// presigned URL. The errors built in this module name a link in this form.
pub fn redact_url(url: &str) -> String {
    match url.split_once('?') {
        Some((base, _)) => format!("{base}?<redacted>"),
        None => url.to_owned(),
    }
}

#[async_trait]
pub trait BlobStore: Send + Sync {
    /// Create-only PUT (`If-None-Match: *`): `Ok(())` on success and also on 412, when the key
    /// already exists.
    async fn put_create_only(&self, key: &str, body: Bytes) -> Result<()>;
    /// Create-only PUT of a file of any size up to the store's single-PUT limit, streamed from
    /// disk. `Ok(())` also when the key already exists.
    async fn put_create_only_file(&self, key: &str, path: &Path) -> Result<()>;
    /// Downloads the object at `key` (bounded to `MAX_OBJECT_GET_BYTES`).
    async fn get(&self, key: &str) -> Result<Bytes>;
    /// Issues a `HEAD` for `key`, returning `Ok(None)` on 404.
    async fn head(&self, key: &str) -> Result<Option<ObjectMeta>>;
    /// Deletes `key` (idempotent on 404).
    async fn delete(&self, key: &str) -> Result<()>;
    /// Deletes up to `DELETE_BATCH_KEYS` distinct keys in one request (S3 DeleteObjects), and
    /// returns the keys it could not confirm deleted, each with why. A key already gone counts
    /// as deleted. An error: the request failed as a whole, and no key is confirmed.
    async fn delete_batch(&self, keys: &[String]) -> Result<Vec<(String, String)>>;
    /// Lists all objects whose keys start with `prefix`, with each one's size and ETag,
    /// following continuation tokens. A listing that breaks off, or says it is truncated and
    /// gives no token, or gives an object without a size, is an error.
    async fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectMeta>>;
    /// True if `key` exists, false on 404, an error when the store could not be asked.
    async fn exists(&self, key: &str) -> Result<bool>;

    /// Signs a short-lived create-only PUT link for `key`, with `if-none-match: *` and
    /// `content-length: <content_length>` among the signed headers, so the link uploads one
    /// body of exactly that length. With `sha256_hex`, the link is also bound to that SHA-256
    /// of the body.
    fn presign_put_create_only(
        &self,
        object_index: u32,
        key: &str,
        expires_secs: u64,
        content_length: u64,
        sha256_hex: Option<&str>,
    ) -> Result<PresignedUploadLink>;

    /// Signs a short-lived GET URL for exactly the object `key`.
    fn presign_get(&self, key: &str, expires_secs: u64) -> Result<String>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct S3Config {
    /// e.g. `http://127.0.0.1:9000` (RustFS) or `https://fsn1.your-objectstorage.com` (Hetzner)
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
}

#[derive(Clone)]
pub struct SigV4S3Store {
    /// One client, one pool of connections, and one set of request turns for every handle made
    /// from it (`background`).
    turns: std::sync::Arc<RequestTurns>,
    class: RequestClass,
    /// The least wait before the first retry, doubled for each further one; each wait is up to
    /// twice that (`backoff_delay`).
    retry_wait: std::time::Duration,
    client: reqwest::Client,
    endpoint: String,
    host_header: String,
    region: String,
    bucket: String,
    access_key: String,
    secret_key: Zeroizing<String>,
}

/// RFC 3986 unreserved percent-encoding for AWS SigV4 URI path segments (preserving `/`).
fn sigv4_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for &b in path.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/');
        if unreserved {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// RFC 3986 percent-encoding for AWS SigV4 query parameter names/values (encodes `/`).
fn sigv4_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

fn is_retryable_status(code: u16) -> bool {
    code == 429 || (500..=599).contains(&code)
}

fn strip_etag_quotes(raw: &str) -> String {
    raw.trim().trim_matches('"').to_ascii_lowercase()
}

/// Decodes XML's five named entities and its numeric character references (`&#34;`,
/// `&#x22;`). Anything else after an `&` is kept as it is.
fn xml_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let decoded = rest.find(';').and_then(|end| {
            let name = &rest[1..end];
            let c = match name {
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "amp" => Some('&'),
                _ => name
                    .strip_prefix("#x")
                    .or_else(|| name.strip_prefix("#X"))
                    .map(|hex| u32::from_str_radix(hex, 16))
                    .or_else(|| name.strip_prefix('#').map(|dec| dec.parse::<u32>()))
                    .and_then(|n| n.ok())
                    .and_then(char::from_u32),
            };
            c.map(|c| (c, end))
        });
        match decoded {
            Some((c, end)) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn extract_xml_tag(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = block.find(&open)?;
    let after = &block[s + open.len()..];
    let e = after.find(&close)?;
    Some(xml_unescape(after[..e].trim()))
}

fn parse_list_v2_xml(xml: &str) -> Result<(Vec<ObjectMeta>, Option<String>)> {
    if !xml.contains("ListBucketResult") || !xml.contains("</ListBucketResult>") {
        bail!("malformed or truncated S3 ListObjectsV2 XML: missing ListBucketResult envelope");
    }
    let mut objects = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Contents>") {
        rest = &rest[start + "<Contents>".len()..];
        let Some(end) = rest.find("</Contents>") else {
            bail!("malformed S3 ListObjectsV2 XML: unclosed <Contents>");
        };
        let block = &rest[..end];
        let Some(ks) = block.find("<Key>") else {
            bail!("malformed S3 ListObjectsV2 XML: <Contents> without <Key>");
        };
        let after = &block[ks + "<Key>".len()..];
        let Some(ke) = after.find("</Key>") else {
            bail!("malformed S3 ListObjectsV2 XML: unclosed <Key>");
        };
        let key = xml_unescape(after[..ke].trim());
        let size_bytes = extract_xml_tag(block, "Size")
            .and_then(|s| s.parse::<u64>().ok())
            .with_context(|| format!("malformed S3 ListObjectsV2 XML: no size for {key}"))?;
        // No ETag settles nothing (the check downloads the object); a broken one is an error.
        let etag = match (block.contains("<ETag>"), extract_xml_tag(block, "ETag")) {
            (_, Some(etag)) => strip_etag_quotes(&etag),
            (false, None) => String::new(),
            (true, None) => bail!("malformed S3 ListObjectsV2 XML: unclosed <ETag> for {key}"),
        };
        objects.push(ObjectMeta { key, size_bytes, etag });
        rest = &rest[end + "</Contents>".len()..];
    }
    let is_truncated = match extract_xml_tag(xml, "IsTruncated") {
        Some(ref s) if s.eq_ignore_ascii_case("true") => true,
        Some(ref s) if s.eq_ignore_ascii_case("false") => false,
        Some(other) => bail!("malformed S3 ListObjectsV2 XML: invalid <IsTruncated> '{other}'"),
        // Without the flag a page that was cut short would pass for the whole listing.
        None => bail!("malformed S3 ListObjectsV2 XML: no <IsTruncated>"),
    };
    // A final page may echo a continuation token; only a truncated page's token is followed.
    let next_token = if is_truncated {
        if let Some(ts) = xml.find("<NextContinuationToken>") {
            let after = &xml[ts + "<NextContinuationToken>".len()..];
            let Some(te) = after.find("</NextContinuationToken>") else {
                bail!("malformed S3 ListObjectsV2 XML: unclosed <NextContinuationToken>");
            };
            let t = xml_unescape(after[..te].trim());
            if t.is_empty() { None } else { Some(t) }
        } else {
            None
        }
    } else {
        None
    };
    if is_truncated && next_token.is_none() {
        bail!("malformed S3 ListObjectsV2 XML: IsTruncated=true without NextContinuationToken");
    }
    Ok((objects, next_token))
}

/// Escapes the characters XML gives a meaning to.
fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// The body of a DeleteObjects request: every key, and `Quiet` off, so that the answer names
/// each key deleted as well as each that failed.
fn delete_objects_xml(keys: &[String]) -> String {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Delete xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Quiet>false</Quiet>",
    );
    for key in keys {
        xml.push_str("<Object><Key>");
        xml.push_str(&xml_escape(key));
        xml.push_str("</Key></Object>");
    }
    xml.push_str("</Delete>");
    xml
}

/// Refuses a DeleteObjects of more than `DELETE_BATCH_KEYS` keys or of a key twice.
fn check_delete_batch(keys: &[String]) -> Result<()> {
    if keys.len() > DELETE_BATCH_KEYS {
        bail!("{} keys in one DeleteObjects, at most {DELETE_BATCH_KEYS}", keys.len());
    }
    if keys.iter().collect::<std::collections::HashSet<_>>().len() < keys.len() {
        bail!("a key named twice in one DeleteObjects");
    }
    Ok(())
}

/// Reads a DeleteObjects answer for the keys `sent`: the keys not confirmed deleted, each with
/// why. A key is confirmed by a `<Deleted>` entry or by an `<Error>` entry with `NoSuchKey`,
/// unless another `<Error>` names it too; a key the answer does not name is not confirmed.
fn parse_delete_result(xml: &str, sent: &[String]) -> Result<Vec<(String, String)>> {
    if !xml.contains("<DeleteResult") || !xml.contains("</DeleteResult>") {
        bail!("malformed or truncated S3 DeleteObjects answer: missing DeleteResult envelope");
    }
    let mut deleted = std::collections::HashSet::new();
    let mut errors = std::collections::HashMap::new();
    let mut rest = xml;
    loop {
        let next = [("<Deleted>", "</Deleted>"), ("<Error>", "</Error>")]
            .into_iter()
            .filter_map(|(open, close)| rest.find(open).map(|at| (at, open, close)))
            .min();
        let Some((at, open, close)) = next else { break };
        rest = &rest[at + open.len()..];
        let Some(end) = rest.find(close) else {
            bail!("malformed S3 DeleteObjects answer: unclosed {open}");
        };
        let entry = &rest[..end];
        rest = &rest[end + close.len()..];
        let Some(key) = extract_xml_tag(entry, "Key") else {
            bail!("malformed S3 DeleteObjects answer: {open} without <Key>");
        };
        let code = extract_xml_tag(entry, "Code").unwrap_or_default();
        if open == "<Deleted>" || code == "NoSuchKey" {
            deleted.insert(key);
        } else {
            let message = extract_xml_tag(entry, "Message").unwrap_or_default();
            errors.insert(key, format!("{code}: {message}"));
        }
    }
    Ok(sent
        .iter()
        .filter_map(|key| match errors.remove(key) {
            Some(why) => Some((key.clone(), why)),
            None if deleted.contains(key) => None,
            None => Some((key.clone(), "not named in the answer".to_owned())),
        })
        .collect())
}

/// The most of a storage error body that is quoted in an error.
const ERROR_BODY_BYTES: usize = 4096;

/// Words that mark signing data in a storage answer, in lower case: a repeated request URL
/// (`X-Amz-Signature`, `X-Amz-Credential`, `sig`), or the fields of a signature error
/// (`SignatureProvided`, `AWSAccessKeyId`, `StringToSign`, `CanonicalRequest`).
const SIGNING_DATA_MARKERS: [&str; 8] = [
    "signature",
    "credential",
    "accesskeyid",
    "security-token",
    "securitytoken",
    "stringtosign",
    "canonicalrequest",
    "sig",
];

/// A storage error body as it may be quoted in an error or a log line. A body that mentions
/// signing data in any form or encoding is not quoted at all, only its error code is: storage
/// answers can repeat the request's URL and the signature they expected.
fn redact_error_body(body: &str) -> String {
    // The words are looked for in the text as a reader's software would see it: percent
    // escapes and character references undone, more than once in case they are nested.
    let mut plain = body.to_owned();
    for _ in 0..3 {
        plain = decode_escapes(&plain);
    }
    let lower = plain.to_ascii_lowercase();
    let mentions_signing_data = SIGNING_DATA_MARKERS.iter().any(|marker| {
        lower.match_indices(marker).any(|(at, _)| {
            // `sig` only as a word of its own, as in `&sig=`; the others anywhere.
            *marker != "sig"
                || (!lower[..at].ends_with(|c: char| c.is_ascii_alphanumeric())
                    && !lower[at + marker.len()..].starts_with(|c: char| c.is_ascii_alphanumeric()))
        })
    });
    if !mentions_signing_data {
        return body.to_owned();
    }
    let code = extract_xml_tag(body, "Code").filter(|code| {
        code.len() <= 64 && code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
    });
    match code {
        Some(code) => format!("{code} (body withheld: it repeats signing data)"),
        None => "(body withheld: it repeats signing data)".to_owned(),
    }
}

/// `text` with its percent escapes (`%53`) and numeric character references (`&#117;`,
/// `&#x75;`) of ASCII characters replaced by the characters they stand for.
fn decode_escapes(text: &str) -> String {
    let bytes = text.as_bytes();
    let hex = |digits: &str| u32::from_str_radix(digits, 16).ok();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while at < text.len() {
        let rest = &text[at..];
        let decoded = if bytes[at] == b'%' {
            rest.get(1..3).and_then(hex).map(|code| (code, 3))
        } else if let Some(reference) = rest.strip_prefix("&#") {
            // The digits run up to the `;`, however many leading zeros they have.
            let len = reference
                .bytes()
                .take_while(u8::is_ascii_alphanumeric)
                .count();
            let digits = &reference[..len];
            let code = match digits.strip_prefix(['x', 'X']) {
                Some(hex_digits) => hex(hex_digits),
                None => digits.parse().ok(),
            };
            code.filter(|_| reference[len..].starts_with(';'))
                .map(|code| (code, "&#".len() + len + ";".len()))
        } else {
            None
        };
        match decoded
            .and_then(|(code, len)| Some((char::from_u32(code).filter(char::is_ascii)?, len)))
        {
            Some((ch, len)) => {
                out.push(ch);
                at += len;
            }
            None => {
                let ch = rest.chars().next().expect("at is a character boundary");
                out.push(ch);
                at += ch.len_utf8();
            }
        }
    }
    out
}

/// The body of a failed request, for the error that reports it.
async fn error_body(resp: reqwest::Response) -> String {
    read_capped_text(resp, ERROR_BODY_BYTES).await
}

async fn read_capped_text(mut resp: reqwest::Response, max_bytes: usize) -> String {
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let rem = max_bytes.saturating_sub(buf.len());
        if rem == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..chunk.len().min(rem)]);
    }
    redact_error_body(&String::from_utf8_lossy(&buf))
}

async fn read_capped_text_strict(mut resp: reqwest::Response, max_bytes: usize) -> Result<String> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .context("read S3 XML response body chunk")?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            bail!("S3 XML response exceeded strict cap ({max_bytes} bytes)");
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf).context("S3 XML response was not valid UTF-8")
}

async fn read_capped_bytes_strict(mut resp: reqwest::Response, max_bytes: usize) -> Result<Bytes> {
    // Room for a pack object at once, if that is what the answer states.
    let stated = resp.content_length().unwrap_or(0).min(crate::chunk::MAX_OBJECT_BYTES as u64);
    let mut buf = Vec::with_capacity(stated as usize);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| anyhow::anyhow!("read S3 object response chunk: {}", e.without_url()))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            bail!("S3 object response exceeded hard cap ({max_bytes} bytes)");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(buf))
}

/// The HTTP client for the object store. It follows no redirect, which could send a signed
/// request or Sandbox data somewhere plain `http://`. `plain_http` is for a store on this machine:
/// a proxy from the environment would carry that traffic off it in the clear, so none is used.
fn object_store_client(plain_http: bool) -> Result<reqwest::Client> {
    let builder = reqwest::Client::builder()
        .use_preconfigured_tls(ortam_pki::os_tls()?)
        .redirect(reqwest::redirect::Policy::none())
        .pool_idle_timeout(std::time::Duration::from_secs(10))
        // Idle connections kept for later requests: no more than there are request turns (each
        // an open file).
        .pool_max_idle_per_host(REQUEST_TURNS)
        .timeout(std::time::Duration::from_secs(60));
    let builder = if plain_http { builder.no_proxy() } else { builder };
    builder.build().context("build the HTTP client for the object store")
}

/// Plain `http://` to this machine (127.0.0.1, ::1 or localhost), the only plain HTTP the object
/// store clients send: its traffic does not leave the machine. Signed requests and every byte of
/// the Sandboxes go to the object store; anywhere else, only over https://.
fn plain_http_on_this_machine(url: &reqwest::Url) -> bool {
    url.scheme() == "http"
        && url.host_str().is_some_and(|host| {
            host == "localhost"
                || host.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
        })
}

/// Requests one client has open to the store at once, each on a connection of its own: well
/// under the parallel sessions a store allows from one address (Hetzner: 256), with room for
/// what else goes out from it.
pub const REQUEST_TURNS: usize = 64;
/// How many of them background work may hold (autosaves' checks, retries of Final uploads, idle
/// Stops, garbage collection), so a requested Stop, a Snapshot or a promotion finds turns left.
pub const BACKGROUND_REQUEST_TURNS: usize = 48;

struct RequestTurns {
    all: tokio::sync::Semaphore,
    background: tokio::sync::Semaphore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestClass {
    Foreground,
    Background,
}

/// The turns one request attempt holds: given back when the attempt's response has been read
/// or dropped, before any wait for a retry.
struct RequestTurn<'a> {
    _all: tokio::sync::SemaphorePermit<'a>,
    _background: Option<tokio::sync::SemaphorePermit<'a>>,
}

/// What one attempt of a request ends in.
enum Step<T> {
    Done(Result<T>),
    /// Failed in a way another attempt may not (in transit, `429`, `5xx`, a body cut short).
    Retry(anyhow::Error),
}

impl<T> Step<T> {
    fn retry_if(retryable: bool, error: anyhow::Error) -> Self {
        if retryable { Step::Retry(error) } else { Step::Done(Err(error)) }
    }
}

impl SigV4S3Store {
    /// A handle on the same client, connections and request turns whose requests are background
    /// work: they hold at most `BACKGROUND_REQUEST_TURNS` of the turns.
    pub fn background(&self) -> Self {
        Self { class: RequestClass::Background, ..self.clone() }
    }

    async fn turn(&self) -> Result<RequestTurn<'_>> {
        // A background request takes its background turn first, then one of all: it never holds
        // one of all while waiting behind other background requests.
        let background = match self.class {
            RequestClass::Background => Some(self.turns.background.acquire().await.context("request turns closed")?),
            RequestClass::Foreground => None,
        };
        let all = self.turns.all.acquire().await.context("request turns closed")?;
        Ok(RequestTurn { _all: all, _background: background })
    }

    /// Runs `attempt` up to `RETRIES` more times while it asks for a retry, each time holding a
    /// turn, and waiting between attempts without one. An attempt signs its request after its
    /// turn is taken, so a request that waited carries a fresh signature.
    async fn attempts<T, F, Fut>(&self, mut attempt: F) -> Result<T>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Step<T>>,
    {
        let mut tried = 0;
        loop {
            let step = {
                let _turn = self.turn().await?;
                attempt().await
            };
            match step {
                Step::Done(result) => return result,
                Step::Retry(e) if tried >= RETRIES => return Err(e),
                Step::Retry(_) => {
                    let wait = backoff_delay(self.retry_wait, tried, &mut rand::thread_rng());
                    tokio::time::sleep(wait).await;
                    tried += 1;
                }
            }
        }
    }

    pub fn new(cfg: S3Config) -> Result<Self> {
        let endpoint = cfg.endpoint.trim_end_matches('/').to_owned();
        let parsed = reqwest::Url::parse(&endpoint).context("parse S3 endpoint URL")?;
        let host = parsed.host_str().context("S3 endpoint missing host")?;
        match parsed.scheme() {
            "https" => {}
            _ if plain_http_on_this_machine(&parsed) => {}
            _ => bail!(
                "the object store endpoint must use https:// (found {}://{host}); plain http:// is taken only for a store \
                 on this machine (127.0.0.1, ::1 or localhost), whose traffic does not leave it",
                parsed.scheme()
            ),
        }
        let host_header = match parsed.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_owned(),
        };
        let client = object_store_client(parsed.scheme() == "http")?;
        Ok(Self {
            turns: std::sync::Arc::new(RequestTurns {
                all: tokio::sync::Semaphore::new(REQUEST_TURNS),
                background: tokio::sync::Semaphore::new(BACKGROUND_REQUEST_TURNS),
            }),
            class: RequestClass::Foreground,
            retry_wait: RETRY_WAIT,
            client,
            endpoint,
            host_header,
            region: cfg.region,
            bucket: cfg.bucket,
            access_key: cfg.access_key,
            secret_key: Zeroizing::new(cfg.secret_key),
        })
    }

    fn canonical_uri(&self, key: &str) -> String {
        let clean = key.trim_start_matches('/');
        sigv4_encode_path(&format!("/{}/{clean}", self.bucket))
    }

    fn signing_key(&self, date_stamp: &str) -> [u8; 32] {
        let k_date = hmac_sha256(
            format!("AWS4{}", self.secret_key.as_str()).as_bytes(),
            date_stamp.as_bytes(),
        );
        let k_region = hmac_sha256(&k_date, self.region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"s3");
        hmac_sha256(&k_service, b"aws4_request")
    }

    fn sign_at(
        &self,
        now: DateTime<Utc>,
        method: &str,
        canonical_uri: &str,
        payload_hash: &str,
        extra_headers: &[(&str, &str)],
    ) -> Result<HeaderMap> {
        self.sign_with_query(now, method, canonical_uri, "", payload_hash, extra_headers)
    }

    fn sign_with_query(
        &self,
        now: DateTime<Utc>,
        method: &str,
        canonical_uri: &str,
        canonical_query: &str,
        payload_hash: &str,
        extra_headers: &[(&str, &str)],
    ) -> Result<HeaderMap> {
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();

        let mut hdrs: Vec<(String, String)> = vec![
            ("host".into(), self.host_header.clone()),
            ("x-amz-content-sha256".into(), payload_hash.to_owned()),
            ("x-amz-date".into(), amz_date.clone()),
        ];
        for (k, v) in extra_headers {
            hdrs.push((k.to_ascii_lowercase(), (*v).to_owned()));
        }
        hdrs.sort_by(|a, b| a.0.cmp(&b.0));

        let canonical_headers: String = hdrs.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
        let signed_headers: String = hdrs
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join(";");

        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );
        let req_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
        let scope = format!("{date_stamp}/{}/s3/aws4_request", self.region);
        let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");
        let k_signing = self.signing_key(&date_stamp);
        let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.access_key
        );

        let mut map = HeaderMap::new();
        for (k, v) in hdrs {
            if k == "host" {
                continue;
            }
            let hname = HeaderName::from_bytes(k.as_bytes())
                .with_context(|| format!("invalid header name {k}"))?;
            let hval = HeaderValue::from_str(&v)
                .with_context(|| format!("invalid header value for {k}"))?;
            map.insert(hname, hval);
        }
        map.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_str(&auth).context("invalid authorization header")?,
        );
        Ok(map)
    }

    /// Generates an AWS SigV4 query-signed presigned URL with exact `signed_extra_headers`
    /// included in `X-Amz-SignedHeaders` (e.g., `host;if-none-match`).
    pub fn presign_at(
        &self,
        now: DateTime<Utc>,
        method: &str,
        key: &str,
        expires_secs: u64,
        signed_extra_headers: &[(&str, &str)],
        payload_hash_override: Option<&str>,
    ) -> Result<String> {
        if expires_secs == 0 || expires_secs > MAX_PRESIGN_SECS {
            bail!("presigned expires_secs ({expires_secs}) must be in 1..={MAX_PRESIGN_SECS}");
        }
        let canonical_uri = self.canonical_uri(key);
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();
        let scope = format!("{date_stamp}/{}/s3/aws4_request", self.region);

        let mut hdrs: Vec<(String, String)> = vec![("host".into(), self.host_header.clone())];
        for (k, v) in signed_extra_headers {
            hdrs.push((k.to_ascii_lowercase(), (*v).trim().to_owned()));
        }
        hdrs.sort_by(|a, b| a.0.cmp(&b.0));

        let canonical_headers: String = hdrs.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
        let signed_headers: String = hdrs
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join(";");

        let mut query_params: Vec<(&str, String)> = vec![
            ("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_owned()),
            ("X-Amz-Credential", format!("{}/{scope}", self.access_key)),
            ("X-Amz-Date", amz_date.clone()),
            ("X-Amz-Expires", expires_secs.to_string()),
            ("X-Amz-SignedHeaders", signed_headers.clone()),
        ];
        query_params.sort_by(|a, b| a.0.cmp(b.0));
        let canonical_query = query_params
            .iter()
            .map(|(k, v)| {
                format!(
                    "{}={}",
                    sigv4_encode_component(k),
                    sigv4_encode_component(v)
                )
            })
            .collect::<Vec<_>>()
            .join("&");

        let payload_hash = payload_hash_override.unwrap_or("UNSIGNED-PAYLOAD");
        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );
        let req_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
        let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");
        let k_signing = self.signing_key(&date_stamp);
        let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

        Ok(format!(
            "{}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}",
            self.endpoint
        ))
    }
}

#[async_trait]
impl BlobStore for SigV4S3Store {
    async fn put_create_only(&self, key: &str, body: Bytes) -> Result<()> {
        let uri = self.canonical_uri(key);
        let url = format!("{}{uri}", self.endpoint);
        let payload_hash = hex::encode(Sha256::digest(&body));
        self.attempts(|| async {
            let headers = match self.sign_at(Utc::now(), "PUT", &uri, &payload_hash, &[("if-none-match", "*")]) {
                Ok(headers) => headers,
                Err(e) => return Step::Done(Err(e)),
            };
            let resp = match self.client.put(&url).headers(headers).body(body.clone()).send().await {
                Ok(resp) => resp,
                Err(e) => return Step::Retry(unanswered(e, format!("S3 PUT {key}"))),
            };
            let status = resp.status();
            if status.is_success() || status.as_u16() == 412 {
                return Step::Done(Ok(()));
            }
            let failed = anyhow::anyhow!("S3 PUT {key} failed ({status}): {}", error_body(resp).await);
            Step::retry_if(is_retryable_status(status.as_u16()), failed)
        })
        .await
    }

    async fn put_create_only_file(&self, key: &str, path: &Path) -> Result<()> {
        let owned = path.to_owned();
        let (payload_hash, len) = tokio::task::spawn_blocking(move || -> Result<(String, u64)> {
            let mut file = std::fs::File::open(&owned)?;
            let mut hasher = Sha256::new();
            let len = std::io::copy(&mut file, &mut hasher)?;
            Ok((hex::encode(hasher.finalize()), len))
        })
        .await?
        .with_context(|| format!("read {}", path.display()))?;
        let uri = self.canonical_uri(key);
        // Each attempt, under a turn of its own, reads the file again from its start.
        self.attempts(|| async {
            let mut headers = match self.sign_at(Utc::now(), "PUT", &uri, &payload_hash, &[("if-none-match", "*")]) {
                Ok(headers) => headers,
                Err(e) => return Step::Done(Err(e)),
            };
            headers.insert(reqwest::header::CONTENT_LENGTH, HeaderValue::from(len));
            let file = match tokio::fs::File::open(path).await {
                Ok(file) => file,
                Err(e) => return Step::Done(Err(e.into())),
            };
            let chunks = futures_util::stream::try_unfold(file, |mut file| async move {
                use tokio::io::AsyncReadExt;
                let mut buf = bytes::BytesMut::with_capacity(1024 * 1024);
                let n = file.read_buf(&mut buf).await?;
                Ok::<_, std::io::Error>((n > 0).then(|| (buf.freeze(), file)))
            });
            let sent = self
                .client
                .put(format!("{}{uri}", self.endpoint))
                .headers(headers)
                .timeout(LARGE_TRANSFER_TIMEOUT)
                .body(reqwest::Body::wrap_stream(chunks))
                .send()
                .await;
            let resp = match sent {
                Ok(resp) => resp,
                Err(e) => return Step::Retry(unanswered(e, format!("S3 PUT {key}"))),
            };
            let status = resp.status();
            if status.is_success() || status.as_u16() == 412 {
                return Step::Done(Ok(()));
            }
            let failed = anyhow::anyhow!("S3 PUT {key} failed ({status}): {}", error_body(resp).await);
            Step::retry_if(is_retryable_status(status.as_u16()), failed)
        })
        .await
    }

    async fn get(&self, key: &str) -> Result<Bytes> {
        let uri = self.canonical_uri(key);
        let url = format!("{}{uri}", self.endpoint);
        let payload_hash = hex::encode(Sha256::digest(b""));
        self.attempts(|| async {
            let headers = match self.sign_at(Utc::now(), "GET", &uri, &payload_hash, &[]) {
                Ok(headers) => headers,
                Err(e) => return Step::Done(Err(e)),
            };
            let resp = match self.client.get(&url).headers(headers).send().await {
                Ok(resp) => resp,
                Err(e) => return Step::Retry(unanswered(e, format!("S3 GET {key}"))),
            };
            let status = resp.status();
            if status.is_success() {
                // The turn is held until the body has been read.
                return match read_capped_bytes_strict(resp, MAX_OBJECT_GET_BYTES).await {
                    Ok(body) => Step::Done(Ok(body)),
                    Err(e) => Step::Retry(e),
                };
            }
            let failed = anyhow::anyhow!("S3 GET {key} failed ({status}): {}", error_body(resp).await);
            Step::retry_if(is_retryable_status(status.as_u16()), failed)
        })
        .await
    }

    async fn head(&self, key: &str) -> Result<Option<ObjectMeta>> {
        let uri = self.canonical_uri(key);
        let url = format!("{}{uri}", self.endpoint);
        let payload_hash = hex::encode(Sha256::digest(b""));
        self.attempts(|| async {
            let headers = match self.sign_at(Utc::now(), "HEAD", &uri, &payload_hash, &[]) {
                Ok(headers) => headers,
                Err(e) => return Step::Done(Err(e)),
            };
            let resp = match self.client.head(&url).headers(headers).send().await {
                Ok(resp) => resp,
                Err(e) => return Step::Retry(unanswered(e, format!("S3 HEAD {key}"))),
            };
            let status = resp.status();
            if status.is_success() {
                let size_bytes = resp
                    .headers()
                    .get(reqwest::header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<u64>().ok())
                    .context("S3 HEAD missing Content-Length");
                let etag = resp
                    .headers()
                    .get(reqwest::header::ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(strip_etag_quotes)
                    .unwrap_or_default();
                return Step::Done(size_bytes.map(|size_bytes| Some(ObjectMeta { key: key.to_owned(), size_bytes, etag })));
            }
            if status.as_u16() == 404 {
                return Step::Done(Ok(None));
            }
            Step::retry_if(is_retryable_status(status.as_u16()), anyhow::anyhow!("S3 HEAD {key} failed ({status})"))
        })
        .await
    }

    async fn delete(&self, key: &str) -> Result<()> {
        let uri = self.canonical_uri(key);
        let url = format!("{}{uri}", self.endpoint);
        let payload_hash = hex::encode(Sha256::digest(b""));
        self.attempts(|| async {
            let headers = match self.sign_at(Utc::now(), "DELETE", &uri, &payload_hash, &[]) {
                Ok(headers) => headers,
                Err(e) => return Step::Done(Err(e)),
            };
            let resp = match self.client.delete(&url).headers(headers).send().await {
                Ok(resp) => resp,
                Err(e) => return Step::Retry(unanswered(e, format!("S3 DELETE {key}"))),
            };
            let status = resp.status();
            if status.is_success() || status.as_u16() == 404 {
                return Step::Done(Ok(()));
            }
            let failed = anyhow::anyhow!("S3 DELETE {key} failed ({status}): {}", error_body(resp).await);
            Step::retry_if(is_retryable_status(status.as_u16()), failed)
        })
        .await
    }

    async fn delete_batch(&self, keys: &[String]) -> Result<Vec<(String, String)>> {
        check_delete_batch(keys)?;
        // S3 refuses a DeleteObjects that names no key.
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let body = Bytes::from(delete_objects_xml(keys));
        let content_md5 = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(Md5::digest(&body))
        };
        let payload_hash = hex::encode(Sha256::digest(&body));
        let uri = format!("/{}", sigv4_encode_path(&self.bucket));
        let url = format!("{}{uri}?delete=", self.endpoint);
        self.attempts(|| async {
            let headers = match self.sign_with_query(
                Utc::now(),
                "POST",
                &uri,
                "delete=",
                &payload_hash,
                &[("content-md5", &content_md5)],
            ) {
                Ok(headers) => headers,
                Err(e) => return Step::Done(Err(e)),
            };
            let resp = match self.client.post(&url).headers(headers).body(body.clone()).send().await {
                Ok(resp) => resp,
                Err(e) => {
                    return Step::Retry(unanswered(e, format!("S3 DeleteObjects of {} keys", keys.len())));
                }
            };
            let status = resp.status();
            if status.is_success() {
                // The turn is held until the answer has been read. An answer cut short or not
                // understood is asked for again: deleting a key twice confirms it twice.
                return match read_capped_text_strict(resp, MAX_DELETE_RESULT_BYTES).await {
                    Ok(xml) => match parse_delete_result(&xml, keys) {
                        Ok(failed) => Step::Done(Ok(failed)),
                        Err(e) => Step::Retry(e),
                    },
                    Err(e) => Step::Retry(e),
                };
            }
            let failed =
                anyhow::anyhow!("S3 DeleteObjects of {} keys failed ({status}): {}", keys.len(), error_body(resp).await);
            Step::retry_if(is_retryable_status(status.as_u16()), failed)
        })
        .await
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        let uri = format!("/{}", sigv4_encode_path(&self.bucket));
        let payload_hash = hex::encode(Sha256::digest(b""));
        let mut listed = Vec::new();
        let mut token: Option<String> = None;

        loop {
            let mut params: Vec<(&str, String)> =
                vec![("list-type", "2".to_owned()), ("prefix", prefix.to_owned())];
            if let Some(ref t) = token {
                params.push(("continuation-token", t.clone()));
            }
            params.sort_by(|a, b| a.0.cmp(b.0));
            let canonical_query = params
                .iter()
                .map(|(k, v)| format!("{}={}", sigv4_encode_component(k), sigv4_encode_component(v)))
                .collect::<Vec<_>>()
                .join("&");
            let url = format!("{}{uri}?{canonical_query}", self.endpoint);
            // One page per request; the turn is held until the page has been read.
            let xml = self
                .attempts(|| async {
                    let headers =
                        match self.sign_with_query(Utc::now(), "GET", &uri, &canonical_query, &payload_hash, &[]) {
                            Ok(headers) => headers,
                            Err(e) => return Step::Done(Err(e)),
                        };
                    let resp = match self.client.get(&url).headers(headers).send().await {
                        Ok(resp) => resp,
                        Err(e) => {
                            let e = unanswered(e, format!("S3 ListObjectsV2 prefix={prefix}"));
                            return Step::Retry(e);
                        }
                    };
                    let status = resp.status();
                    if status.is_success() {
                        return match read_capped_text_strict(resp, MAX_LIST_XML_BYTES).await {
                            Ok(text) => Step::Done(Ok(text)),
                            Err(e) => Step::Retry(e),
                        };
                    }
                    let failed =
                        anyhow::anyhow!("S3 ListObjectsV2 prefix={prefix} failed ({status}): {}", error_body(resp).await);
                    Step::retry_if(is_retryable_status(status.as_u16()), failed)
                })
                .await?;
            let (mut page, next) = parse_list_v2_xml(&xml)?;
            listed.append(&mut page);
            if next.is_none() {
                break;
            }
            token = next;
        }
        Ok(listed)
    }

    async fn exists(&self, key: &str) -> Result<bool> {
        Ok(self.head(key).await?.is_some())
    }

    fn presign_put_create_only(
        &self,
        object_index: u32,
        key: &str,
        expires_secs: u64,
        content_length: u64,
        sha256_hex: Option<&str>,
    ) -> Result<PresignedUploadLink> {
        let now = Utc::now();
        let length = content_length.to_string();
        let mut extra: Vec<(&str, &str)> = vec![("if-none-match", "*"), ("content-length", &length)];
        let mut req_headers = BTreeMap::new();
        req_headers.insert("if-none-match".to_owned(), "*".to_owned());
        req_headers.insert("content-length".to_owned(), length.clone());
        let payload_override = if let Some(h) = sha256_hex {
            extra.push(("x-amz-content-sha256", h));
            req_headers.insert("x-amz-content-sha256".to_owned(), h.to_owned());
            Some(h)
        } else {
            None
        };
        let put_url = self.presign_at(now, "PUT", key, expires_secs, &extra, payload_override)?;
        Ok(PresignedUploadLink {
            object_index,
            key: key.to_owned(),
            put_url,
            required_headers: req_headers,
            expires_at: now + Duration::seconds(expires_secs as i64),
            ttl_secs: expires_secs,
        })
    }

    fn presign_get(&self, key: &str, expires_secs: u64) -> Result<String> {
        self.presign_at(Utc::now(), "GET", key, expires_secs, &[], None)
    }
}

/// The HTTP client nodes upload and download with. It holds no credentials, only the
/// short-lived links Control signed, and its errors name a link by its redacted URL.
#[derive(Clone)]
pub struct PresignedHttpClient {
    /// Every request goes through [`Self::request`], which picks between these.
    proxied: reqwest::Client,
    direct: reqwest::Client,
}

impl PresignedHttpClient {
    /// A client that trusts the operating system's store; an error when that holds no usable
    /// certificate.
    pub fn new() -> Result<Self> {
        Ok(Self { proxied: object_store_client(false)?, direct: object_store_client(true)? })
    }

    /// A request for a presigned link: over https://, through the environment's proxy if any, or
    /// plain `http://` to a store on this machine, direct. Any other link is refused before it is
    /// sent. The link is read as reqwest reads it, not from its text, and is not in the error.
    pub fn request(&self, method: reqwest::Method, url: &str) -> Result<reqwest::RequestBuilder> {
        let parsed = reqwest::Url::parse(url).context("the presigned link is not a URL")?;
        match parsed.scheme() {
            "https" => Ok(self.proxied.request(method, parsed)),
            _ if plain_http_on_this_machine(&parsed) => Ok(self.direct.request(method, parsed)),
            scheme => bail!(
                "a presigned link must use https:// (found {scheme}://{}); plain http:// is taken only for a store on this machine",
                parsed.host_str().unwrap_or("")
            ),
        }
    }

    /// Uploads `body` through a create-only link. `Created` on 2xx; `AlreadyExists` on 412,
    /// which is what a retry after a lost response gets. Control verifies the stored size and
    /// hash either way. Retries are not bounded by the link's life here: a caller that knows
    /// until when its link is fresh uses [`Self::put_create_only_link_until`].
    pub async fn put_create_only_link(
        &self,
        link: &PresignedUploadLink,
        body: Bytes,
    ) -> Result<PutOutcome> {
        self.put_create_only_link_until(link, body, None).await
    }

    /// [`Self::put_create_only_link`] that retries only before `fresh_until`: a retry is never
    /// sent with a link the caller no longer counts as fresh.
    pub async fn put_create_only_link_until(
        &self,
        link: &PresignedUploadLink,
        body: Bytes,
        fresh_until: Option<std::time::Instant>,
    ) -> Result<PutOutcome> {
        if link.put_url.starts_with(LOCAL_SCHEME) {
            return local_presigned_put(&link.put_url, &link.required_headers, body);
        }
        let safe_url = redact_url(&link.put_url);
        let mut hmap = HeaderMap::new();
        for (k, v) in &link.required_headers {
            let hn = HeaderName::from_bytes(k.as_bytes())
                .with_context(|| format!("invalid required header name {k}"))?;
            let hv = HeaderValue::from_str(v)
                .with_context(|| format!("invalid required header value for {k}"))?;
            hmap.insert(hn, hv);
        }
        if !hmap.contains_key("if-none-match") {
            hmap.insert(
                HeaderName::from_static("if-none-match"),
                HeaderValue::from_static("*"),
            );
        }

        // Waits before a retry, unless the link is no longer fresh by then, or was not when the
        // wait ended: the error says so.
        let named = &safe_url;
        let stale = move |at: std::time::Instant| fresh_until.is_some_and(|until| at >= until);
        let wait = |attempt: u32| {
            let wait = backoff_delay(RETRY_WAIT, attempt, &mut rand::thread_rng());
            let stale_by_then = stale(std::time::Instant::now() + wait);
            async move {
                if !stale_by_then {
                    tokio::time::sleep(wait).await;
                }
                if stale_by_then || stale(std::time::Instant::now()) {
                    bail!("presigned PUT {named} failed and its link is no longer fresh; not retried");
                }
                Ok(())
            }
        };
        for attempt in 0..=RETRIES {
            match self
                .request(reqwest::Method::PUT, &link.put_url)?
                .headers(hmap.clone())
                .body(body.clone())
                .send()
                .await
            {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        return Ok(PutOutcome::Created);
                    }
                    if status.as_u16() == 412 {
                        return Ok(PutOutcome::AlreadyExists);
                    }
                    let err_body = error_body(resp).await;
                    if is_retryable_status(status.as_u16()) && attempt < RETRIES {
                        wait(attempt).await?;
                        continue;
                    }
                    bail!("presigned PUT {safe_url} failed ({status}): {err_body}");
                }
                Err(_) if attempt < RETRIES => wait(attempt).await?,
                Err(e) => return Err(unanswered(e, format!("presigned PUT {safe_url} transport error"))),
            }
        }
        bail!("presigned PUT {safe_url} exhausted retries")
    }

    /// One PUT attempt with exactly the caller's headers; returns the status and up to 8 KiB
    /// of the response body as text. For qualifying a storage target: a replayed link,
    /// dropped or changed headers, copy-source, another path, an expired link.
    pub async fn raw_put(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        body: Bytes,
    ) -> Result<(u16, String)> {
        if url.starts_with(LOCAL_SCHEME) {
            let mut map: BTreeMap<String, String> = headers
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), (*v).to_owned()))
                .collect();
            // An HTTP client sends the body's length when the caller gives none.
            map.entry("content-length".to_owned())
                .or_insert_with(|| body.len().to_string());
            return Ok(local_presigned_raw_put(url, &map, body));
        }
        let safe_url = redact_url(url);
        let mut hmap = HeaderMap::new();
        for (k, v) in headers {
            let hn = HeaderName::from_bytes(k.as_bytes())?;
            let hv = HeaderValue::from_str(v)?;
            hmap.insert(hn, hv);
        }
        let resp = self
            .request(reqwest::Method::PUT, url)?
            .headers(hmap)
            .body(body)
            .send()
            .await
            .map_err(|e| unanswered(e, format!("raw PUT {safe_url}")))?;
        let code = resp.status().as_u16();
        let text = read_capped_text(resp, 8192).await;
        Ok((code, text))
    }

    /// Downloads an object using a Control-signed presigned GET URL (bounded to 64 MiB).
    pub async fn get_url(&self, url: &str) -> Result<Bytes> {
        if url.starts_with(LOCAL_SCHEME) {
            return local_presigned_get(url);
        }
        let safe_url = redact_url(url);
        for attempt in 0..=RETRIES {
            match self.request(reqwest::Method::GET, url)?.send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        match read_capped_bytes_strict(resp, MAX_OBJECT_GET_BYTES).await {
                            Ok(b) => return Ok(b),
                            Err(_) if attempt < RETRIES => {
                                backoff(attempt).await;
                                continue;
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    let err_body = error_body(resp).await;
                    if is_retryable_status(status.as_u16()) && attempt < RETRIES {
                        backoff(attempt).await;
                        continue;
                    }
                    bail!("presigned GET {safe_url} failed ({status}): {err_body}");
                }
                Err(_) if attempt < RETRIES => {
                    backoff(attempt).await;
                }
                Err(e) => return Err(unanswered(e, format!("presigned GET {safe_url} transport error"))),
            }
        }
        bail!("presigned GET {safe_url} exhausted retries")
    }
}

impl PresignedHttpClient {
    /// Downloads the base image archive behind a Control-signed GET link and unpacks it with
    /// `unpack_base_image`, without holding the archive in memory. `Ok` means every byte of the
    /// raw image passed `write_at` or was zero, and the size and SHA-256 matched.
    pub async fn fetch_base_image(
        &self,
        url: &str,
        sha256_hex: &str,
        size_bytes: u64,
        write_at: impl FnMut(u64, &[u8]) -> std::io::Result<()> + Send + 'static,
    ) -> Result<()> {
        let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<Bytes>>(16);
        let sha256 = sha256_hex.to_owned();
        let unpack = tokio::task::spawn_blocking(move || {
            let chunks = ChunkReader {
                rx,
                current: Bytes::new(),
            };
            crate::unpack_base_image(chunks, &sha256, size_bytes, write_at)
        });
        let download = async {
            if url.starts_with(LOCAL_SCHEME) {
                let _ = tx.send(Ok(local_presigned_get(url)?)).await;
                return Ok(());
            }
            let safe_url = redact_url(url);
            // Retried until the answer begins: what was handed to the unpacker is not taken back.
            let mut attempt = 0;
            let mut resp = loop {
                let sent = self.request(reqwest::Method::GET, url)?.timeout(LARGE_TRANSFER_TIMEOUT).send().await;
                match sent {
                    Ok(resp) if resp.status().is_success() => break resp,
                    Ok(resp) => {
                        let status = resp.status();
                        let err_body = error_body(resp).await;
                        if !is_retryable_status(status.as_u16()) || attempt == RETRIES {
                            bail!("presigned GET {safe_url} failed ({status}): {err_body}");
                        }
                    }
                    Err(e) if attempt == RETRIES => return Err(unanswered(e, format!("presigned GET {safe_url}"))),
                    Err(_) => {}
                }
                backoff(attempt).await;
                attempt += 1;
            };
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        // The unpacker stopped early; its error is the one to report.
                        if tx.send(Ok(chunk)).await.is_err() {
                            return Ok(());
                        }
                    }
                    Ok(None) => return Ok(()),
                    Err(e) => bail!("presigned GET {safe_url} broke off: {}", e.without_url()),
                }
            }
        };
        let downloaded: Result<()> = download.await;
        if let Err(e) = &downloaded {
            let _ = tx.send(Err(std::io::Error::other(format!("{e:#}")))).await;
        }
        drop(tx);
        let unpacked = unpack.await?;
        downloaded.and(unpacked)
    }
}

/// The downloaded chunks as a blocking reader.
struct ChunkReader {
    rx: tokio::sync::mpsc::Receiver<std::io::Result<Bytes>>,
    current: Bytes,
}

impl std::io::Read for ChunkReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.current.is_empty() {
            match self.rx.blocking_recv() {
                Some(chunk) => self.current = chunk?,
                None => return Ok(0),
            }
        }
        let n = buf.len().min(self.current.len());
        buf[..n].copy_from_slice(&self.current.split_to(n));
        Ok(n)
    }
}

// `LocalDirStore` and its `local-s3://` links, signed with a key that lives in this process.

struct LocalRegistryEntry {
    root: PathBuf,
    secret: [u8; 32],
}

fn local_registry() -> &'static Mutex<BTreeMap<Uuid, LocalRegistryEntry>> {
    static REG: OnceLock<Mutex<BTreeMap<Uuid, LocalRegistryEntry>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn parse_local_url(url: &str) -> Result<(Uuid, String, BTreeMap<String, String>)> {
    let rest = url
        .strip_prefix(LOCAL_SCHEME)
        .context("not a local-s3:// URL")?;
    let (path_part, query_part) = rest.split_once('?').context("missing query string")?;
    let (id_str, key) = path_part.split_once('/').context("missing object key")?;
    let id = Uuid::parse_str(id_str).context("invalid local store id")?;
    let mut query = BTreeMap::new();
    for pair in query_part.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            query.insert(k.to_owned(), v.to_owned());
        }
    }
    Ok((id, key.to_owned(), query))
}

fn sign_local_link(
    secret: &[u8; 32],
    op: &str,
    key: &str,
    exp: i64,
    content_length: Option<u64>,
    sha256_opt: Option<&str>,
) -> String {
    let length = content_length.map(|n| n.to_string()).unwrap_or_default();
    let msg = format!("{op}\n{key}\n{exp}\n{length}\n{}", sha256_opt.unwrap_or(""));
    hex::encode(hmac_sha256(secret, msg.as_bytes()))
}

fn local_presigned_raw_put(
    url: &str,
    headers: &BTreeMap<String, String>,
    body: Bytes,
) -> (u16, String) {
    let Ok((id, key, query)) = parse_local_url(url) else {
        return (403, "InvalidLink".into());
    };
    if headers.contains_key("x-amz-copy-source") {
        return (403, "CopySourceForbidden".into());
    }
    if headers.get("if-none-match").map(String::as_str) != Some("*") {
        return (403, "SignatureDoesNotMatch".into());
    }
    let Some(op) = query.get("op").filter(|o| o.as_str() == "put") else {
        return (403, "InvalidOp".into());
    };
    let Some(exp) = query.get("exp").and_then(|s| s.parse::<i64>().ok()) else {
        return (403, "MissingExp".into());
    };
    if Utc::now().timestamp() > exp {
        return (403, "AccessDenied: Request has expired".into());
    }
    let sha_opt = query
        .get("sha256")
        .filter(|s| !s.is_empty())
        .map(String::as_str);
    let Some(length) = query.get("len").and_then(|s| s.parse::<u64>().ok()) else {
        return (403, "MissingLength".into());
    };
    let Some(sig) = query.get("sig") else {
        return (403, "MissingSig".into());
    };
    let (root, secret) = {
        let reg = local_registry().lock().unwrap();
        let Some(e) = reg.get(&id) else {
            return (403, "UnknownStore".into());
        };
        (e.root.clone(), e.secret)
    };
    let expected = sign_local_link(&secret, op, &key, exp, Some(length), sha_opt);
    if sig != &expected {
        return (403, "SignatureDoesNotMatch".into());
    }
    // As a SigV4 store does for a signed `content-length`: the header must be the signed
    // value, and the body that long.
    if headers.get("content-length").map(String::as_str) != Some(length.to_string().as_str())
        || body.len() as u64 != length
    {
        return (403, "SignatureDoesNotMatch".into());
    }
    if let Some(expected_sha) = sha_opt {
        if headers.get("x-amz-content-sha256").map(String::as_str) != Some(expected_sha) {
            return (403, "SignatureDoesNotMatch".into());
        }
        let actual_sha = hex::encode(Sha256::digest(&body));
        if !actual_sha.eq_ignore_ascii_case(expected_sha) {
            return (400, "XAmzContentSHA256Mismatch".into());
        }
    }
    let target = root.join(key.trim_start_matches('/'));
    if let Some(parent) = target.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = target.with_extension(format!("tmp.{}", Uuid::new_v4()));
    if std::fs::write(&tmp, &body).is_err() {
        return (500, "WriteFailed".into());
    }
    match link_unless_exists(&tmp, &target) {
        Ok(()) => (200, String::new()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            (412, "PreconditionFailed".into())
        }
        Err(_) => (500, "LinkFailed".into()),
    }
}

/// Gives the finished temporary file its final name unless that name is taken, which
/// `hard_link` reports as `AlreadyExists`. Removing the temporary name is attempted either
/// way.
fn link_unless_exists(tmp: &Path, target: &Path) -> std::io::Result<()> {
    let linked = std::fs::hard_link(tmp, target);
    let _ = std::fs::remove_file(tmp);
    linked
}

fn local_presigned_put(
    url: &str,
    headers: &BTreeMap<String, String>,
    body: Bytes,
) -> Result<PutOutcome> {
    let (code, msg) = local_presigned_raw_put(url, headers, body);
    match code {
        200 | 201 | 204 => Ok(PutOutcome::Created),
        412 => Ok(PutOutcome::AlreadyExists),
        _ => bail!(
            "local presigned PUT {} failed ({code}): {msg}",
            redact_url(url)
        ),
    }
}

fn local_presigned_get(url: &str) -> Result<Bytes> {
    let (id, key, query) = parse_local_url(url)?;
    let Some(op) = query.get("op").filter(|o| o.as_str() == "get") else {
        bail!("local presigned GET invalid op");
    };
    let exp = query
        .get("exp")
        .and_then(|s| s.parse::<i64>().ok())
        .context("missing exp")?;
    if Utc::now().timestamp() > exp {
        bail!("local presigned GET expired (403)");
    }
    let sig = query.get("sig").context("missing sig")?;
    let (root, secret) = {
        let reg = local_registry().lock().unwrap();
        let e = reg.get(&id).context("unknown local store")?;
        (e.root.clone(), e.secret)
    };
    let expected = sign_local_link(&secret, op, &key, exp, None, None);
    if sig != &expected {
        bail!("local presigned GET SignatureDoesNotMatch (403)");
    }
    let p = root.join(key.trim_start_matches('/'));
    let data = std::fs::read(&p).with_context(|| format!("read local object {key}"))?;
    if data.len() > MAX_OBJECT_GET_BYTES {
        bail!("local object {key} exceeds cap");
    }
    Ok(Bytes::from(data))
}

/// A `BlobStore` on a directory, for tests: atomic create-only PUT, and `local-s3://` links
/// that are signed and checked the way presigned URLs are.
pub struct LocalDirStore {
    id: Uuid,
    root: PathBuf,
    secret: [u8; 32],
}

impl LocalDirStore {
    pub fn new(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        std::fs::create_dir_all(&root)?;
        let id = Uuid::new_v4();
        let mut secret = [0u8; 32];
        secret[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        secret[16..].copy_from_slice(Uuid::new_v4().as_bytes());
        local_registry().lock().unwrap().insert(
            id,
            LocalRegistryEntry {
                root: root.clone(),
                secret,
            },
        );
        Ok(Self { id, root, secret })
    }

    fn key_path(&self, key: &str) -> PathBuf {
        self.root.join(key.trim_start_matches('/'))
    }
}

impl Drop for LocalDirStore {
    fn drop(&mut self) {
        if let Ok(mut reg) = local_registry().lock() {
            reg.remove(&self.id);
        }
    }
}

fn collect_files_recursive(base: &Path, dir: &Path, out: &mut Vec<String>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() {
            collect_files_recursive(base, &p, out)?;
        } else if p.is_file() {
            let rel = p.strip_prefix(base)?.to_string_lossy().replace('\\', "/");
            if !rel.contains(".tmp.") {
                out.push(rel);
            }
        }
    }
    Ok(())
}

#[async_trait]
impl BlobStore for LocalDirStore {
    async fn put_create_only(&self, key: &str, body: Bytes) -> Result<()> {
        let p = self.key_path(key);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = p.with_extension(format!("tmp.{}", Uuid::new_v4()));
        std::fs::write(&tmp, &body)?;
        match link_unless_exists(&tmp, &p) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => Err(e.into()),
            _ => Ok(()),
        }
    }

    async fn put_create_only_file(&self, key: &str, path: &Path) -> Result<()> {
        self.put_create_only(key, Bytes::from(std::fs::read(path)?))
            .await
    }

    async fn get(&self, key: &str) -> Result<Bytes> {
        let p = self.key_path(key);
        let data = std::fs::read(&p).with_context(|| format!("read local blob {key}"))?;
        Ok(Bytes::from(data))
    }

    async fn head(&self, key: &str) -> Result<Option<ObjectMeta>> {
        let p = self.key_path(key);
        if !p.exists() {
            return Ok(None);
        }
        let data = std::fs::read(&p)?;
        let etag = hex::encode(Md5::digest(&data));
        Ok(Some(ObjectMeta {
            key: key.to_owned(),
            size_bytes: data.len() as u64,
            etag,
        }))
    }

    async fn delete(&self, key: &str) -> Result<()> {
        let p = self.key_path(key);
        match std::fs::remove_file(&p) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    async fn delete_batch(&self, keys: &[String]) -> Result<Vec<(String, String)>> {
        check_delete_batch(keys)?;
        let mut failed = Vec::new();
        for key in keys {
            if let Err(e) = self.delete(key).await {
                failed.push((key.clone(), format!("{e:#}")));
            }
        }
        Ok(failed)
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        let mut all = Vec::new();
        let clean = prefix.trim_start_matches('/');
        // Only the directory the prefix ends in can hold keys under it.
        let dir = clean.rsplit_once('/').map_or("", |(dir, _)| dir);
        collect_files_recursive(&self.root, &self.root.join(dir), &mut all)?;
        all.retain(|k| k.starts_with(clean));
        all.sort();
        // Size and ETag as a store gives them for one PUT: the MD5 of the bytes.
        all.into_iter()
            .map(|key| {
                let data = std::fs::read(self.key_path(&key)).with_context(|| format!("read local blob {key}"))?;
                Ok(ObjectMeta { size_bytes: data.len() as u64, etag: hex::encode(Md5::digest(&data)), key })
            })
            .collect()
    }

    async fn exists(&self, key: &str) -> Result<bool> {
        Ok(self.key_path(key).exists())
    }

    fn presign_put_create_only(
        &self,
        object_index: u32,
        key: &str,
        expires_secs: u64,
        content_length: u64,
        sha256_hex: Option<&str>,
    ) -> Result<PresignedUploadLink> {
        let now = Utc::now();
        let exp = now.timestamp() + expires_secs as i64;
        let clean_key = key.trim_start_matches('/');
        let sig = sign_local_link(&self.secret, "put", clean_key, exp, Some(content_length), sha256_hex);
        let sha_q = sha256_hex.unwrap_or("");
        let put_url = format!(
            "{LOCAL_SCHEME}{}/{clean_key}?op=put&exp={exp}&len={content_length}&sha256={sha_q}&sig={sig}",
            self.id
        );
        let mut req_headers = BTreeMap::new();
        req_headers.insert("if-none-match".to_owned(), "*".to_owned());
        req_headers.insert("content-length".to_owned(), content_length.to_string());
        if let Some(h) = sha256_hex {
            req_headers.insert("x-amz-content-sha256".to_owned(), h.to_owned());
        }
        Ok(PresignedUploadLink {
            object_index,
            key: clean_key.to_owned(),
            put_url,
            required_headers: req_headers,
            expires_at: now + Duration::seconds(expires_secs as i64),
            ttl_secs: expires_secs,
        })
    }

    fn presign_get(&self, key: &str, expires_secs: u64) -> Result<String> {
        let exp = Utc::now().timestamp() + expires_secs as i64;
        let clean_key = key.trim_start_matches('/');
        let sig = sign_local_link(&self.secret, "get", clean_key, exp, None, None);
        Ok(format!(
            "{LOCAL_SCHEME}{}/{clean_key}?op=get&exp={exp}&sig={sig}",
            self.id
        ))
    }
}

/// A one-purpose HTTP server for tests: answers every request with `status`, and a body that
/// repeats the request's target, raw and XML-escaped, as storage error bodies do.
#[cfg(test)]
pub(crate) mod test_http {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Returns the server's base URL and the number of requests it has answered.
    pub(crate) async fn echo_target(status: u16) -> (String, Arc<AtomicUsize>) {
        slow_target(status, |_| std::time::Duration::ZERO).await
    }

    /// [`echo_target`] that answers the n-th request, counted from 0, after `delay(n)`.
    pub(crate) async fn slow_target(
        status: u16,
        delay: fn(usize) -> std::time::Duration,
    ) -> (String, Arc<AtomicUsize>) {
        answering(move |_| status, delay).await
    }

    /// [`echo_target`] that answers the n-th request, counted from 0, with `status(n)`.
    pub(crate) async fn changing_target(status: fn(usize) -> u16) -> (String, Arc<AtomicUsize>) {
        answering(status, |_| std::time::Duration::ZERO).await
    }

    async fn answering(
        status: impl Fn(usize) -> u16 + Copy + Send + 'static,
        delay: fn(usize) -> std::time::Duration,
    ) -> (String, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let hits = Arc::new(AtomicUsize::new(0));
        let counted = hits.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let counted = counted.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buf = [0u8; 8192];
                    let (head_end, body_len) = loop {
                        let Ok(n) = sock.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        request.extend_from_slice(&buf[..n]);
                        if let Some(at) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&request[..at]).to_ascii_lowercase();
                            let len = head
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length:"))
                                .and_then(|v| v.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            break (at + 4, len);
                        }
                    };
                    while request.len() < head_end + body_len {
                        match sock.read(&mut buf).await {
                            Ok(n) if n > 0 => request.extend_from_slice(&buf[..n]),
                            _ => return,
                        }
                    }
                    let head = String::from_utf8_lossy(&request[..head_end]).into_owned();
                    let target = head.split_whitespace().nth(1).unwrap_or("").to_owned();
                    let body = format!(
                        "<Error><Resource>{target}</Resource><Escaped>{}</Escaped></Error>",
                        target.replace('&', "&amp;")
                    );
                    let n = counted.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(delay(n)).await;
                    let status = status(n);
                    let answer = format!(
                        "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(answer.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        (base, hits)
    }
}

#[cfg(test)]
mod tests {
    /// Retries wait longer each time, never less than half the longest wait of their turn, and
    /// not all the same: clients turned away together spread out.
    #[test]
    fn retries_back_off_doubling_with_jitter() {
        use std::time::Duration;
        let mut rng = rand::thread_rng();
        for (attempt, most) in [(0, 200), (1, 400), (2, 800), (3, 1600)] {
            let waits: std::collections::BTreeSet<Duration> =
                (0..200).map(|_| super::backoff_delay(super::RETRY_WAIT, attempt, &mut rng)).collect();
            let (least, longest) = (*waits.first().unwrap(), *waits.last().unwrap());
            assert!(least >= Duration::from_millis(most / 2) && longest <= Duration::from_millis(most), "{attempt}: {waits:?}");
            assert!(waits.len() > 20, "attempt {attempt} waits only {waits:?}");
        }
        let longest_in_all: u64 = (0..super::RETRIES).map(|attempt| 200u64 << attempt).sum();
        assert_eq!(super::RETRY_WAIT, Duration::from_millis(100), "every client's unit, SigV4S3Store's retry_wait as well");
        assert_eq!(longest_in_all, 3000, "every retry together waits at most 3 s");
    }

    /// A store that throttles (`503 SlowDown`) is asked again, also by the transfers of whole
    /// files: a base image's upload and its download by a server. Another refusal is final.
    #[tokio::test]
    async fn a_throttled_transfer_is_tried_again() {
        use super::BlobStore as _;
        use std::sync::atomic::Ordering::SeqCst;
        let (base, asked) = super::test_http::changing_target(|n| if n == 0 { 503 } else { 200 }).await;
        let store = super::SigV4S3Store::new(super::S3Config {
            endpoint: base,
            region: "r".into(),
            bucket: "b".into(),
            access_key: "a".into(),
            secret_key: "s".into(),
        })
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("archive");
        std::fs::write(&file, b"an archive").unwrap();
        store.put_create_only_file("bases/v/x.img.zst", &file).await.unwrap();
        assert_eq!(asked.load(SeqCst), 2);

        let (base, asked) = super::test_http::changing_target(|n| if n == 0 { 503 } else { 403 }).await;
        let client = super::PresignedHttpClient::new().unwrap();
        let fetched = client.fetch_base_image(&format!("{base}/b/base"), &"0".repeat(64), 14, |_, _| Ok(())).await;
        let said = format!("{:#}", fetched.unwrap_err());
        assert!(said.contains("(403 Forbidden)"), "{said}");
        assert_eq!(asked.load(SeqCst), 2, "the 503 was asked again, the 403 not");
    }

    /// Signed requests and data never travel in the clear across a network: http:// only for a
    /// store on this machine.
    #[test]
    fn an_endpoint_off_this_machine_must_use_https() {
        let store = |endpoint: &str| {
            super::SigV4S3Store::new(super::S3Config {
                endpoint: endpoint.into(),
                region: "r".into(),
                bucket: "b".into(),
                access_key: "a".into(),
                secret_key: "s".into(),
            })
            .map(|_| ())
            .map_err(|e| format!("{e:#}"))
        };
        for refused in ["http://objects.example", "http://10.0.0.5:9000", "http://[2001:db8::1]", "ftp://objects.example"] {
            let said = store(refused).unwrap_err();
            assert!(said.starts_with("the object store endpoint must use https://"), "{refused}: {said}");
        }
        for taken in ["https://objects.example", "https://10.0.0.5:9000", "http://127.0.0.1:9000", "http://[::1]:9000", "http://localhost:9000"] {
            store(taken).unwrap_or_else(|e| panic!("{taken}: {e}"));
        }
    }

    use super::*;
    use chrono::TimeZone;
    use std::sync::Arc;

    #[test]
    fn sigv4_known_answer_vector_and_presigned_url_encoding() {
        let store = SigV4S3Store::new(S3Config {
            endpoint: "https://s3.us-east-1.amazonaws.com".into(),
            region: "us-east-1".into(),
            bucket: "examplebucket".into(),
            access_key: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
        })
        .unwrap();
        let now = Utc.with_ymd_and_hms(2013, 5, 24, 0, 0, 0).unwrap();
        let empty_hash = hex::encode(Sha256::digest(b""));
        let headers = store
            .sign_at(now, "GET", "/examplebucket/test.txt", &empty_hash, &[])
            .unwrap();
        assert!(
            headers
                .get("authorization")
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request")
        );

        let url = store
            .presign_at(
                now,
                "PUT",
                "packs/p1/0000",
                300,
                &[("if-none-match", "*")],
                None,
            )
            .unwrap();
        assert!(url.contains("X-Amz-SignedHeaders=host%3Bif-none-match"));
        assert!(url.contains("X-Amz-Expires=300"));
        assert!(url.contains("X-Amz-Signature="));
        assert_eq!(
            redact_url(&url),
            "https://s3.us-east-1.amazonaws.com/examplebucket/packs/p1/0000?<redacted>"
        );

        // An upload link signs the body's length, and the uploader sends it as signed.
        let link = store
            .presign_put_create_only(0, "packs/p1/0000", 300, 8_388_736, None)
            .unwrap();
        assert!(
            link.put_url
                .contains("X-Amz-SignedHeaders=content-length%3Bhost%3Bif-none-match")
        );
        assert_eq!(link.required_headers["content-length"], "8388736");
    }

    #[tokio::test]
    async fn local_dir_store_presigned_links_enforce_create_only_expiry_headers_and_copy_source() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalDirStore::new(dir.path()).unwrap();
        let client = PresignedHttpClient::new().unwrap();

        let link = store
            .presign_put_create_only(0, "packs/p1/0000000000000000", 60, 11, None)
            .unwrap();
        // A body of another length than the signed one is refused and creates nothing.
        for other in [&b"first-bytes-and-more"[..], &b"first"[..]] {
            assert!(
                client
                    .put_create_only_link(&link, Bytes::copy_from_slice(other))
                    .await
                    .is_err()
            );
        }
        assert!(!store.exists("packs/p1/0000000000000000").await.unwrap());
        assert_eq!(
            client
                .raw_put(
                    &link.put_url,
                    &[("if-none-match", "*"), ("content-length", "12")],
                    Bytes::from_static(b"first-bytes")
                )
                .await
                .unwrap()
                .0,
            403
        );
        assert_eq!(
            client
                .put_create_only_link(&link, Bytes::from_static(b"first-bytes"))
                .await
                .unwrap(),
            PutOutcome::Created
        );
        // A replay is answered 412 and changes nothing.
        assert_eq!(
            client
                .put_create_only_link(&link, Bytes::from_static(b"other-bytes"))
                .await
                .unwrap(),
            PutOutcome::AlreadyExists
        );
        // A dropped or changed header, a copy-source header and another path are all refused.
        assert_eq!(
            client
                .raw_put(&link.put_url, &[], Bytes::from_static(b"drop-bytes!"))
                .await
                .unwrap()
                .0,
            403
        );
        assert_eq!(
            client
                .raw_put(
                    &link.put_url,
                    &[("if-none-match", "\"x\"")],
                    Bytes::from_static(b"chg-bytes!!")
                )
                .await
                .unwrap()
                .0,
            403
        );
        assert_eq!(
            client
                .raw_put(
                    &link.put_url,
                    &[("if-none-match", "*"), ("x-amz-copy-source", "/b/k")],
                    Bytes::from_static(b"copy-bytes!")
                )
                .await
                .unwrap()
                .0,
            403
        );
        let wrong_path = link.put_url.replace("0000000000000000", "0000000000000008");
        assert_eq!(
            client
                .raw_put(
                    &wrong_path,
                    &[("if-none-match", "*")],
                    Bytes::from_static(b"path-bytes!")
                )
                .await
                .unwrap()
                .0,
            403
        );
        // The object still holds what the first PUT wrote.
        let get_url = store.presign_get("packs/p1/0000000000000000", 60).unwrap();
        assert_eq!(
            client.get_url(&get_url).await.unwrap().as_ref(),
            b"first-bytes"
        );
    }

    fn keys(objects: &[ObjectMeta]) -> Vec<&str> {
        objects.iter().map(|o| o.key.as_str()).collect()
    }

    #[test]
    fn list_v2_xml_rejects_truncated_envelope_or_missing_token() {
        let (objects, next) = parse_list_v2_xml(
            r#"<ListBucketResult><IsTruncated>true</IsTruncated><Contents><Key>packs/a/0</Key><Size>3</Size></Contents><NextContinuationToken>tok1</NextContinuationToken></ListBucketResult>"#,
        )
        .unwrap();
        assert_eq!(keys(&objects), vec!["packs/a/0"]);
        assert_eq!(next.as_deref(), Some("tok1"));

        assert!(
            parse_list_v2_xml(r#"<ListBucketResult><Contents><Key>a</Key><Size>3</Size></Contents>"#).is_err()
        );
        assert!(parse_list_v2_xml(
            r#"<ListBucketResult><IsTruncated>true</IsTruncated><Contents><Key>a</Key><Size>3</Size></Contents></ListBucketResult>"#
        )
        .is_err());
        // A final page's echoed continuation token is not followed.
        let (objects_done, next_done) = parse_list_v2_xml(
            r#"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>packs/a/0</Key><Size>3</Size></Contents><NextContinuationToken>stale-tok</NextContinuationToken></ListBucketResult>"#,
        )
        .unwrap();
        assert_eq!(keys(&objects_done), vec!["packs/a/0"]);
        assert_eq!(next_done, None);
    }

    /// Each listed object comes with its size, which must be there, and its ETag unquoted and in
    /// lower case, empty when the store gives none; entities are decoded once.
    #[test]
    fn a_listing_gives_size_and_etag_of_each_object() {
        let page = |contents: &str| {
            parse_list_v2_xml(&format!(
                "<ListBucketResult><IsTruncated>false</IsTruncated>{contents}</ListBucketResult>"
            ))
        };
        let md5 = "9e107d9d372bb6826bd81d3542a419d6";
        let (objects, _) = page(&format!(
            "<Contents><Key>p/0</Key><LastModified>x</LastModified><ETag>&quot;{}&quot;</ETag><Size>17</Size></Contents>\
             <Contents><Key>p/1</Key><ETag>&#34;{md5}&#34;</ETag><Size>8388736</Size></Contents>\
             <Contents><Key>p/2</Key><ETag>&#x22;{md5}-2&#x22;</ETag><Size>10485760</Size></Contents>\
             <Contents><Key>p/3</Key><Size>5</Size></Contents>\
             <Contents><Key>p/4</Key><ETag/><Size>5</Size></Contents>\
             <Contents><Key>a&amp;#34;b&lt;</Key><ETag>\"{md5}\"</ETag><Size>0</Size></Contents>",
            md5.to_ascii_uppercase()
        ))
        .unwrap();
        let got: Vec<(&str, u64, &str)> =
            objects.iter().map(|o| (o.key.as_str(), o.size_bytes, o.etag.as_str())).collect();
        let multipart = format!("{md5}-2");
        assert_eq!(
            got,
            vec![
                ("p/0", 17, md5),
                ("p/1", 8_388_736, md5),
                ("p/2", 10_485_760, multipart.as_str()),
                ("p/3", 5, ""),
                ("p/4", 5, ""),
                ("a&#34;b<", 0, md5),
            ]
        );

        for broken in [
            "<Contents><Key>p/0</Key><ETag>x</ETag></Contents>",
            "<Contents><Key>p/0</Key><Size></Size></Contents>",
            "<Contents><Key>p/0</Key><Size>-1</Size></Contents>",
            "<Contents><Key>p/0</Key><Size>12a</Size></Contents>",
            "<Contents><Key>p/0</Key><Size>5</Size><ETag>abc</Contents>",
        ] {
            assert!(page(broken).is_err(), "{broken}");
        }
    }

    #[test]
    fn xml_entities_are_decoded_once() {
        assert_eq!(xml_unescape("&lt;&gt;&quot;&apos;&amp;"), "<>\"'&");
        assert_eq!(xml_unescape("&#34;&#x22;&#X22;&#233;"), "\"\"\"é");
        assert_eq!(xml_unescape("&amp;#34; &amp;quot;"), "&#34; &quot;");
        assert_eq!(xml_unescape("a & b &unknown; &#xZZ; &#1114112; &"), "a & b &unknown; &#xZZ; &#1114112; &");
        assert_eq!(xml_unescape("tok%2B%3D"), "tok%2B%3D");
    }

    #[tokio::test]
    async fn an_error_body_that_repeats_the_link_does_not_put_its_signature_in_the_error() {
        let (base, _) = test_http::echo_target(403).await;
        let query = "X-Amz-Algorithm=AWS4-HMAC-SHA256\
            &X-Amz-Credential=AKIDEXAMPLE%2F20260101%2Fr%2Fs3%2Faws4_request\
            &X-Amz-Signature=deadbeefcafe";
        let client = PresignedHttpClient::new().unwrap();
        let url = format!("{base}/bucket/packs/p/0?{query}");

        let get = client.get_url(&url).await.unwrap_err().to_string();
        let link = PresignedUploadLink {
            object_index: 0,
            key: "packs/p/0".into(),
            put_url: url,
            required_headers: BTreeMap::new(),
            expires_at: Utc::now() + Duration::seconds(60),
            ttl_secs: 60,
        };
        let put = client
            .put_create_only_link(&link, Bytes::from_static(b"x"))
            .await
            .unwrap_err()
            .to_string();
        for err in [get, put] {
            assert!(
                err.contains("403") && err.contains("/bucket/packs/p/0"),
                "{err}"
            );
            for secret in ["deadbeefcafe", "AKIDEXAMPLE"] {
                assert!(!err.contains(secret), "{secret} is in: {err}");
            }
        }
    }

    #[test]
    fn a_body_that_mentions_signing_data_in_any_form_is_withheld() {
        for body in [
            "GET /b/k?X-Amz-Credential=AKID%2Fscope&amp;X-Amz-Signature=abc123",
            "X-Amz-Signature&#61;abc123",
            "X%2DAmz%2DSignature%3Dabc123",
            "<Error><SignatureProvided>abc123</SignatureProvided><AWSAccessKeyId>AKID</AWSAccessKeyId></Error>",
            "x-amz-security-token=abc123",
            "local-s3://id/k?op=put&exp=1&sig=abc123",
            "sig%3Dabc123",
            "<Message>X-Amz-Signat&#117;re=abc123</Message>",
            "X-Amz-%53ignature=abc123",
            "X-Amz-Signat%2575re=abc123",
            "X-Amz-&#x43;redential=AKID",
            "X-Amz-Signat&#000000000117;re=abc123",
            "X-Amz-Signat&#x0000000075;re=abc123",
        ] {
            let shown = redact_error_body(body);
            assert!(
                !shown.contains("abc123") && !shown.contains("AKID"),
                "{body} -> {shown}"
            );
        }
        // The error code is still told.
        let mismatch =
            "<Error><Code>SignatureDoesNotMatch</Code><StringToSign>AWS4 x</StringToSign></Error>";
        assert_eq!(
            redact_error_body(mismatch),
            "SignatureDoesNotMatch (body withheld: it repeats signing data)"
        );
        // A body without signing data is quoted as it is, whatever it is written in.
        for plain in [
            "<Error><Code>SlowDown</Code><Message>try later</Message></Error>",
            "design=1 X-Amz-Date=20260101T000000Z",
            "gr\u{fc}\u{df}e \u{2014} 503",
            "100% &# %zz &#12345678901; done",
            "&#a\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc} %\u{fc} %a\u{fc} 50%",
        ] {
            assert_eq!(redact_error_body(plain), plain);
        }
    }

    #[tokio::test]
    async fn a_long_error_body_is_cut() {
        let client = PresignedHttpClient::new().unwrap();
        let (base, _) = test_http::echo_target(403).await;
        // The answer repeats the 12 000 letters twice; at most 4 KiB of it may be quoted.
        let long = format!("{base}/{}", "a".repeat(12_000));
        let err = client.get_url(&long).await.unwrap_err().to_string();
        let quoted = err.matches('a').count();
        assert!(quoted > 12_000, "the URL itself is in the error: {quoted}");
        assert!(
            quoted < 12_000 + 4096 + 64,
            "more than 4 KiB of the body was quoted: {quoted}"
        );
    }

    #[test]
    fn a_listing_without_a_key_or_without_is_truncated_is_refused() {
        let no_key = "<ListBucketResult><IsTruncated>false</IsTruncated>\
            <Contents><Size>3</Size></Contents></ListBucketResult>";
        assert!(parse_list_v2_xml(no_key).is_err(), "an entry without a key");
        let no_flag = "<ListBucketResult><Contents><Key>a</Key><Size>3</Size></Contents></ListBucketResult>";
        assert!(parse_list_v2_xml(no_flag).is_err(), "no IsTruncated");
        let empty = "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>";
        assert_eq!(parse_list_v2_xml(empty).unwrap(), (Vec::new(), None));
    }

    /// A store server for the request turns: it answers at once, except that the body of a GET
    /// under `held/` waits until `release` gives it a permit (headers go first), and a GET under
    /// `flaky/` is answered 503 the first time. It counts the requests it has open, by class
    /// (`bg/` in the key) and in all, and the most seen at once.
    struct Turnstile {
        base: String,
        release: Arc<tokio::sync::Semaphore>,
        open: Arc<std::sync::Mutex<(usize, usize, usize, usize)>>,
        seen: Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl Turnstile {
        async fn start() -> Self {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let release = Arc::new(tokio::sync::Semaphore::new(0));
            // (open, open background, most open, most open background)
            let open = Arc::new(std::sync::Mutex::new((0, 0, 0, 0)));
            let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
            let (release2, open2, seen2) = (release.clone(), open.clone(), seen.clone());
            tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else { return };
                    let (release, open, seen) = (release2.clone(), open2.clone(), seen2.clone());
                    tokio::spawn(async move {
                        let mut request = Vec::new();
                        let mut buf = [0u8; 8192];
                        let (head_end, body_len) = loop {
                            let Ok(n) = sock.read(&mut buf).await else { return };
                            if n == 0 {
                                return;
                            }
                            request.extend_from_slice(&buf[..n]);
                            if let Some(at) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                                let head = String::from_utf8_lossy(&request[..at]).to_ascii_lowercase();
                                let len = head
                                    .lines()
                                    .find_map(|l| l.strip_prefix("content-length:"))
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                                    .unwrap_or(0);
                                break (at + 4, len);
                            }
                        };
                        while request.len() < head_end + body_len {
                            match sock.read(&mut buf).await {
                                Ok(n) if n > 0 => request.extend_from_slice(&buf[..n]),
                                _ => return,
                            }
                        }
                        let head = String::from_utf8_lossy(&request[..head_end]).into_owned();
                        let mut words = head.split_whitespace();
                        let (method, target) = (words.next().unwrap_or("").to_owned(), words.next().unwrap_or("").to_owned());
                        let background = target.contains("/bg/") || target.contains("prefix=bg");
                        {
                            let mut o = open.lock().unwrap();
                            o.0 += 1;
                            o.1 += usize::from(background);
                            o.2 = o.2.max(o.0);
                            o.3 = o.3.max(o.1);
                        }
                        let first = {
                            let mut s = seen.lock().unwrap();
                            s.push(format!("{method} {target}"));
                            s.iter().filter(|t| **t == format!("{method} {target}")).count() == 1
                        };
                        let body = "x".repeat(4096);
                        let answer = if target.contains("/flaky/") && first {
                            "HTTP/1.1 503 X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_owned()
                        } else if target.contains("list-type=2") {
                            // `prefix=paged`: two pages, the second naming a key of the first again;
                            // `prefix=broken`: a second page that is cut short.
                            let entry = |k: &str| format!("<Contents><Key>{k}</Key><Size>1</Size><ETag>\"e\"</ETag></Contents>");
                            let xml = if target.contains("continuation-token=t2") {
                                format!("<ListBucketResult><IsTruncated>false</IsTruncated>{}{}</ListBucketResult>", entry("paged/2"), entry("paged/3"))
                            } else if target.contains("continuation-token=t3") {
                                format!("<ListBucketResult><IsTruncated>false</IsTruncated>{}", entry("broken/2"))
                            } else if target.contains("prefix=paged") {
                                format!(
                                    "<ListBucketResult><IsTruncated>true</IsTruncated>{}{}{}<NextContinuationToken>t2</NextContinuationToken></ListBucketResult>",
                                    entry("paged/0"), entry("paged/1"), entry("paged/2")
                                )
                            } else if target.contains("prefix=broken") {
                                format!("<ListBucketResult><IsTruncated>true</IsTruncated>{}<NextContinuationToken>t3</NextContinuationToken></ListBucketResult>", entry("broken/0"))
                            } else {
                                "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>k</Key><Size>1</Size></Contents></ListBucketResult>".to_owned()
                            };
                            format!("HTTP/1.1 200 X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{xml}", xml.len())
                        } else if method == "HEAD" {
                            "HTTP/1.1 200 X\r\ncontent-length: 1\r\netag: \"e\"\r\nconnection: close\r\n\r\n".to_owned()
                        } else if method == "GET" {
                            format!("HTTP/1.1 200 X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len())
                        } else {
                            "HTTP/1.1 204 X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_owned()
                        };
                        let _ = sock.write_all(answer.as_bytes()).await;
                        let held = method == "GET" && target.contains("/held/") && answer.starts_with("HTTP/1.1 200");
                        if held {
                            let _ = sock.flush().await;
                            let _go = release.acquire().await.unwrap();
                        }
                        // Counted as open until its last bytes go out: the client holds its turn
                        // at least that long, so these counts never exceed the client's.
                        {
                            let mut o = open.lock().unwrap();
                            o.0 -= 1;
                            o.1 -= usize::from(background);
                        }
                        if method == "GET" && !target.contains("list-type=2") && answer.starts_with("HTTP/1.1 200") {
                            let _ = sock.write_all(body.as_bytes()).await;
                        }
                        let _ = sock.shutdown().await;
                    });
                }
            });
            Self { base, release, open, seen }
        }

        fn store(&self) -> SigV4S3Store {
            SigV4S3Store::new(S3Config {
                endpoint: self.base.clone(),
                region: "us-east-1".into(),
                bucket: "bucket".into(),
                access_key: "AKID".into(),
                secret_key: "secret".into(),
            })
            .unwrap()
        }

        fn open(&self) -> (usize, usize, usize, usize) {
            *self.open.lock().unwrap()
        }

        fn seen(&self, what: &str) -> usize {
            self.seen.lock().unwrap().iter().filter(|t| t.contains(what)).count()
        }

        async fn until(&self, what: &str, done: impl Fn(&Self) -> bool) {
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                while !done(self) {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{what}: {:?}", self.open()));
        }
    }

    fn spawn_gets(store: &SigV4S3Store, keys: impl Iterator<Item = String>) -> Vec<tokio::task::JoinHandle<Result<Bytes>>> {
        keys.map(|key| {
            let store = store.clone();
            tokio::spawn(async move { store.get(&key).await })
        })
        .collect()
    }

    /// A request holds its turn until its body has been read: with bodies held back after the
    /// headers, no more than `REQUEST_TURNS` GETs are open at once; background ones hold at
    /// most `BACKGROUND_REQUEST_TURNS` of them, and requests asked for now still get the rest.
    #[tokio::test]
    async fn requests_hold_turns_until_their_bodies_are_read_and_background_ones_leave_some() {
        let server = Turnstile::start().await;
        let foreground = server.store();
        let background = foreground.background();
        let bg = spawn_gets(&background, (0..100).map(|i| format!("held/bg/{i}")));
        server.until("background requests open", |s| s.open().0 == BACKGROUND_REQUEST_TURNS).await;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(server.open().1, BACKGROUND_REQUEST_TURNS, "no more background requests than their turns");
        let fg = spawn_gets(&foreground, (0..40).map(|i| format!("held/fg/{i}")));
        server.until("foreground requests beside them", |s| s.open().0 == REQUEST_TURNS).await;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let (open, open_bg, most, most_bg) = server.open();
        assert_eq!((open, open_bg), (REQUEST_TURNS, BACKGROUND_REQUEST_TURNS));
        assert_eq!((most, most_bg), (REQUEST_TURNS, BACKGROUND_REQUEST_TURNS));
        server.release.add_permits(1000);
        for get in bg.into_iter().chain(fg) {
            assert_eq!(get.await.unwrap().unwrap().len(), 4096);
        }
        assert_eq!(server.open().2, REQUEST_TURNS, "never more open than the turns");
    }

    /// Every kind of request takes a turn, once: with all turns held, each waits, and goes on
    /// when a turn is free. A request that is dropped gives its turn back.
    #[tokio::test]
    async fn every_request_takes_one_turn_and_a_dropped_one_gives_it_back() {
        let server = Turnstile::start().await;
        let store = server.store();
        let held = spawn_gets(&store, (0..REQUEST_TURNS).map(|i| format!("held/fg/{i}")));
        server.until("all turns held", |s| s.open().0 == REQUEST_TURNS).await;
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), b"abc").unwrap();
        let short = std::time::Duration::from_millis(300);
        assert!(tokio::time::timeout(short, store.head("k")).await.is_err(), "head");
        assert!(tokio::time::timeout(short, store.exists("k")).await.is_err(), "exists");
        assert!(tokio::time::timeout(short, store.delete("k")).await.is_err(), "delete");
        assert!(tokio::time::timeout(short, store.list_prefix("p/")).await.is_err(), "list");
        assert!(tokio::time::timeout(short, store.put_create_only("k", Bytes::from_static(b"a"))).await.is_err(), "put");
        assert!(tokio::time::timeout(short, store.put_create_only_file("k", file.path())).await.is_err(), "put file");
        assert!(tokio::time::timeout(short, store.get("other")).await.is_err(), "get");
        // A held request that is dropped frees its turn: the next request goes through.
        held[0].abort();
        let soon = std::time::Duration::from_secs(10);
        tokio::time::timeout(soon, store.exists("k")).await.expect("exists gets the freed turn").unwrap();
        tokio::time::timeout(soon, store.head("k")).await.expect("so does head").unwrap();
        tokio::time::timeout(soon, store.delete("k")).await.expect("and delete").unwrap();
        assert_eq!(tokio::time::timeout(soon, store.list_prefix("p/")).await.expect("and list").unwrap().len(), 1);
        tokio::time::timeout(soon, store.put_create_only("k", Bytes::from_static(b"a"))).await.expect("and put").unwrap();
        tokio::time::timeout(soon, store.put_create_only_file("k", file.path())).await.expect("and a file").unwrap();
        server.release.add_permits(1000);
        for get in held.into_iter().skip(1) {
            get.await.unwrap().unwrap();
        }
    }

    /// A listing follows its continuation token to the second page and keeps everything both
    /// pages name, a key named twice too (the check refuses it); a second page cut short fails
    /// the listing.
    #[tokio::test]
    async fn a_listing_of_two_pages_gives_both_and_a_broken_second_page_fails() {
        let server = Turnstile::start().await;
        let store = server.store();
        let listed = store.list_prefix("paged/").await.unwrap();
        let keys: Vec<&str> = listed.iter().map(|o| o.key.as_str()).collect();
        assert_eq!(keys, ["paged/0", "paged/1", "paged/2", "paged/2", "paged/3"]);
        assert!(listed.iter().all(|o| o.size_bytes == 1 && o.etag == "e"));
        let err = store.list_prefix("broken/").await.unwrap_err().to_string();
        assert!(err.contains("ListBucketResult"), "{err}");
    }

    /// A request waits for its retry without a turn: while one answered 503 waits, another
    /// takes the turn it held; the retry then waits for a turn of its own.
    #[tokio::test]
    async fn a_request_waiting_to_retry_holds_no_turn() {
        let server = Turnstile::start().await;
        let mut store = server.store();
        // A long wait, so this test sees it however its tasks are scheduled.
        store.retry_wait = std::time::Duration::from_secs(5);
        let held = spawn_gets(&store, (0..REQUEST_TURNS - 1).map(|i| format!("held/fg/{i}")));
        server.until("all turns but one held", |s| s.open().0 == REQUEST_TURNS - 1).await;
        let flaky = spawn_gets(&store, std::iter::once("held/flaky/0".to_owned()));
        server.until("the first attempt answered 503", |s| s.seen("flaky") == 1).await;
        // During the retry's wait the last turn is free: another request takes it at once.
        let began = std::time::Instant::now();
        let other = spawn_gets(&store, std::iter::once("held/fg/last".to_owned()));
        server.until("another request takes the turn", |s| s.seen("held/fg/last") == 1).await;
        assert!(began.elapsed() < std::time::Duration::from_secs(3), "it waited {:?} for the turn", began.elapsed());
        assert_eq!(server.seen("flaky"), 1, "the retry is not under way yet");
        // Past the longest wait (twice retry_wait): the retry is under way and waits for a turn.
        tokio::time::sleep(std::time::Duration::from_secs(11)).await;
        assert_eq!(server.seen("flaky"), 1, "the retry waits for a turn of its own");
        server.release.add_permits(1000);
        for get in held.into_iter().chain(flaky).chain(other) {
            assert_eq!(get.await.unwrap().unwrap().len(), 4096);
        }
        assert_eq!(server.seen("flaky"), 2);
    }

    /// A DeleteObjects waits for a request turn like any other request: with every background
    /// turn held, a background one is not sent until a turn is given back.
    #[tokio::test]
    async fn delete_batch_takes_a_request_turn() {
        let server = Turnstile::start().await;
        let background = server.store().background();
        let held = spawn_gets(&background, (0..BACKGROUND_REQUEST_TURNS).map(|i| format!("held/bg/{i}")));
        server.until("every background turn held", |s| s.open().1 == BACKGROUND_REQUEST_TURNS).await;
        let deleting = {
            let background = background.clone();
            tokio::spawn(async move { background.delete_batch(&["bg/k".to_owned()]).await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(server.seen("POST"), 0, "sent without a turn");
        server.release.add_permits(1000);
        // The turnstile answers a POST with no DeleteResult: asked again, then an error.
        assert!(deleting.await.unwrap().is_err());
        assert_eq!(server.seen("POST /bucket?delete="), RETRIES as usize + 1);
        for get in held {
            get.await.unwrap().unwrap();
        }
    }

    /// A 429 is retried like a 5xx.
    #[tokio::test]
    async fn delete_batch_retries_a_429() {
        let (store, got) = fake_store(|req, nth| match nth {
            0 => (429, String::new()),
            _ => (200, delete_result(&req.keys().iter().map(|k| deleted_entry(k)).collect::<String>())),
        })
        .await;
        assert!(store.delete_batch(&["k".to_owned()]).await.unwrap().is_empty());
        assert_eq!(got.lock().unwrap().len(), 2);
    }

    /// What a fake store got: method, request target, lower-case headers, body.
    #[derive(Clone, Debug)]
    struct Got {
        method: String,
        target: String,
        headers: Vec<(String, String)>,
        body: String,
    }

    impl Got {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
        }

        /// The keys of a DeleteObjects body, unescaped.
        fn keys(&self) -> Vec<String> {
            self.body
                .split("<Key>")
                .skip(1)
                .map(|rest| xml_unescape(&rest[..rest.find("</Key>").unwrap()]))
                .collect()
        }
    }

    /// A store that answers each request with what `answer` makes of it, and keeps every request.
    async fn fake_store(
        answer: impl Fn(&Got, usize) -> (u16, String) + Send + Sync + 'static,
    ) -> (SigV4S3Store, Arc<std::sync::Mutex<Vec<Got>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let got = Arc::new(std::sync::Mutex::new(Vec::<Got>::new()));
        let (kept, answer) = (got.clone(), Arc::new(answer));
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                let (kept, answer) = (kept.clone(), answer.clone());
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buf = [0u8; 8192];
                    let (head_end, body_len) = loop {
                        let Ok(n) = sock.read(&mut buf).await else { return };
                        if n == 0 {
                            return;
                        }
                        request.extend_from_slice(&buf[..n]);
                        if let Some(at) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&request[..at]).to_ascii_lowercase();
                            let len = head
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length:"))
                                .and_then(|v| v.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            break (at + 4, len);
                        }
                    };
                    while request.len() < head_end + body_len {
                        match sock.read(&mut buf).await {
                            Ok(n) if n > 0 => request.extend_from_slice(&buf[..n]),
                            _ => return,
                        }
                    }
                    let head = String::from_utf8_lossy(&request[..head_end - 4]).into_owned();
                    let mut lines = head.lines();
                    let mut words = lines.next().unwrap_or("").split_whitespace();
                    let (method, target) = (words.next().unwrap_or("").to_owned(), words.next().unwrap_or("").to_owned());
                    let headers = lines
                        .filter_map(|l| l.split_once(':'))
                        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
                        .collect();
                    let body = String::from_utf8_lossy(&request[head_end..]).into_owned();
                    let request = Got { method, target, headers, body };
                    let nth = {
                        let mut kept = kept.lock().unwrap();
                        kept.push(request.clone());
                        kept.len() - 1
                    };
                    let (status, body) = answer(&request, nth);
                    let reply = format!(
                        "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(reply.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        let mut store = SigV4S3Store::new(S3Config {
            endpoint: base,
            region: "us-east-1".into(),
            bucket: "bucket".into(),
            access_key: "AKID".into(),
            secret_key: "secret".into(),
        })
        .unwrap();
        store.retry_wait = std::time::Duration::from_millis(1);
        (store, got)
    }

    fn deleted_entry(key: &str) -> String {
        format!("<Deleted><Key>{}</Key></Deleted>", xml_escape(key))
    }

    fn error_entry(key: &str, code: &str) -> String {
        format!("<Error><Key>{}</Key><Code>{code}</Code><Message>m</Message></Error>", xml_escape(key))
    }

    fn delete_result(entries: &str) -> String {
        format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><DeleteResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">{entries}</DeleteResult>")
    }

    /// One POST to `?delete=` with the keys escaped, `Quiet` off, and a `Content-MD5` of the body
    /// that is among the signed headers; every key confirmed comes back as deleted.
    #[tokio::test]
    async fn delete_batch_posts_one_signed_delete_objects_with_escaped_keys() {
        let (store, got) = fake_store(|req, _| {
            let entries: String = req.keys().iter().map(|k| deleted_entry(k)).collect();
            (200, delete_result(&entries))
        })
        .await;
        let keys: Vec<String> = ["packs/a/0", "odd/&<>\"'/1", "plain"].map(String::from).to_vec();
        assert!(store.delete_batch(&keys).await.unwrap().is_empty());
        let got = got.lock().unwrap().clone();
        assert_eq!(got.len(), 1);
        let req = &got[0];
        assert_eq!((req.method.as_str(), req.target.as_str()), ("POST", "/bucket?delete="));
        assert!(req.body.contains("<Quiet>false</Quiet>"), "{}", req.body);
        assert!(req.body.contains("<Key>odd/&amp;&lt;&gt;&quot;&apos;/1</Key>"), "{}", req.body);
        assert_eq!(req.keys(), keys);
        let md5 = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(Md5::digest(req.body.as_bytes()))
        };
        assert_eq!(req.header("content-md5"), Some(md5.as_str()));
        assert_eq!(req.header("x-amz-content-sha256"), Some(hex::encode(Sha256::digest(req.body.as_bytes())).as_str()));
        let auth = req.header("authorization").unwrap();
        assert!(auth.contains("SignedHeaders=content-md5;host;x-amz-content-sha256;x-amz-date"), "{auth}");
    }

    /// Only `<Deleted>` and `NoSuchKey` confirm a key; any other error, and a key the answer
    /// leaves out, come back as not deleted. Keys in the answer are unescaped, numeric
    /// references too.
    #[tokio::test]
    async fn delete_batch_returns_the_keys_not_confirmed() {
        let (store, _) = fake_store(|_, _| {
            let entries = [
                deleted_entry("a"),
                "<Deleted><Key>b&#38;c</Key></Deleted>".to_owned(),
                error_entry("gone", "NoSuchKey"),
                error_entry("denied", "AccessDenied"),
                deleted_entry("not-asked"),
                deleted_entry("both"),
                error_entry("both", "InternalError"),
            ]
            .concat();
            (200, delete_result(&entries))
        })
        .await;
        let keys: Vec<String> = ["a", "b&c", "gone", "denied", "missing", "both"].map(String::from).to_vec();
        let failed = store.delete_batch(&keys).await.unwrap();
        assert_eq!(
            failed,
            [
                ("denied".to_owned(), "AccessDenied: m".to_owned()),
                ("missing".to_owned(), "not named in the answer".to_owned()),
                ("both".to_owned(), "InternalError: m".to_owned()),
            ]
        );
    }

    /// No request for no keys; more than `DELETE_BATCH_KEYS`, or a key twice, refused before any
    /// request. The local store refuses the same.
    #[tokio::test]
    async fn delete_batch_sends_nothing_for_no_keys_and_refuses_too_many_or_a_key_twice() {
        let (store, got) = fake_store(|_, _| (200, delete_result(""))).await;
        let dir = tempfile::tempdir().unwrap();
        let local = LocalDirStore::new(dir.path()).unwrap();
        assert!(store.delete_batch(&[]).await.unwrap().is_empty());
        let many: Vec<String> = (0..=DELETE_BATCH_KEYS).map(|i| format!("k/{i}")).collect();
        let twice = ["k/1".to_owned(), "k/1".to_owned()];
        for refused in [&many[..], &twice[..]] {
            let err = store.delete_batch(refused).await.unwrap_err().to_string();
            assert!(err.contains("at most 250") || err.contains("twice"), "{err}");
            assert_eq!(local.delete_batch(refused).await.unwrap_err().to_string(), err);
        }
        assert!(got.lock().unwrap().is_empty());
        assert!(store.delete_batch(&many[..DELETE_BATCH_KEYS]).await.unwrap().len() == DELETE_BATCH_KEYS);
    }

    /// A 503 is retried; an answer without a whole `DeleteResult` is an error, not a success
    /// that confirms nothing; a refusal of the whole request is an error.
    #[tokio::test]
    async fn delete_batch_retries_a_503_and_fails_on_a_broken_or_refused_answer() {
        let (store, got) = fake_store(|req, nth| {
            if nth == 0 {
                return (503, String::new());
            }
            let entries: String = req.keys().iter().map(|k| deleted_entry(k)).collect();
            (200, delete_result(&entries))
        })
        .await;
        assert!(store.delete_batch(&["k".to_owned()]).await.unwrap().is_empty());
        assert_eq!(got.lock().unwrap().len(), 2);

        // Answers cut short or without a whole result are asked for again, and fail when every
        // attempt gets one.
        let (store, got) = fake_store(|_, _| (200, "<DeleteResult><Deleted><Key>k</Key></Deleted>".to_owned())).await;
        let err = store.delete_batch(&["k".to_owned()]).await.unwrap_err().to_string();
        assert!(err.contains("DeleteResult"), "{err}");
        assert_eq!(got.lock().unwrap().len(), RETRIES as usize + 1);
        let (store, _) = fake_store(|_, _| (200, delete_result("<Deleted><Key>k</Key>"))).await;
        let err = store.delete_batch(&["k".to_owned()]).await.unwrap_err().to_string();
        assert!(err.contains("unclosed"), "{err}");
        let (store, _) = fake_store(|_, _| (200, delete_result("<Error><Key>k</Error>"))).await;
        let err = store.delete_batch(&["k".to_owned()]).await.unwrap_err().to_string();
        assert!(err.contains("without <Key>"), "{err}");
        let (store, got) = fake_store(|req, nth| match nth {
            0 => (200, "<Error><Code>InternalError</Code></Error>".to_owned()),
            _ => (200, delete_result(&req.keys().iter().map(|k| deleted_entry(k)).collect::<String>())),
        })
        .await;
        assert!(store.delete_batch(&["k".to_owned()]).await.unwrap().is_empty());
        assert_eq!(got.lock().unwrap().len(), 2);

        let (store, got) = fake_store(|_, _| (403, "<Error><Code>AccessDenied</Code></Error>".to_owned())).await;
        let err = store.delete_batch(&["k".to_owned()]).await.unwrap_err().to_string();
        assert!(err.contains("403"), "{err}");
        assert_eq!(got.lock().unwrap().len(), 1, "a 403 is not retried");
    }
}
