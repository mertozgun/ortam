//! Qualifies an object-storage target for create-only presigned uploads, and measures upload
//! and restore speed through presigned links. It signs with this crate's `SigV4S3Store` and
//! uploads with its `PresignedHttpClient`, the code the services run.
//!
//! Subcommands:
//!   exp15_s3_probe decision3-links <bucket>
//!     Checks everything a create-only presigned PUT must guarantee:
//!     - first PUT 200, replay 412, content unchanged
//!     - dropped or changed If-None-Match header 403, content unchanged
//!     - copy-source header 403, content unchanged
//!     - link reused on another path 403
//!     - 8 concurrent PUTs on one link -> one 200 and seven 412s
//!     - expired link fails (403)
//!     - signed ciphertext SHA-256 valid 200 vs tampered body rejected
//!     - a body longer or shorter than the signed `content-length`, or chunked without a
//!       length, is refused and creates nothing
//!     - a retry after a lost response is answered 412, and so is one with other bytes; the
//!       listing then gives the first bytes' size (required: Control checks sizes from the
//!       listing) and, reported, whether its ETag is their MD5 (else Control downloads each
//!       object to check it); `verify_pack_objects` passes on matching content and fails on a
//!       mismatch
//!     - a presigned GET reads the exact content, and every object can be deleted afterwards
//!
//!   exp15_s3_probe benchmark <bucket> [delta_mib]
//!     Uploads a delta (512 MiB by default) with `PackUploader` and restores it with
//!     `DeltaRestorer`, both through presigned links only.
//!
//!   exp15_s3_probe signature-error <bucket>
//!     Requests an object through a presigned GET link whose signature was altered, and prints
//!     the error the client reports: it must name the storage's error code and must not
//!     contain the signature or the access key.
//!
//! The endpoint and keys come from `CTRL_ENDPOINT`, `CTRL_REGION`, `CTRL_ACCESS_KEY` and
//! `CTRL_SECRET_KEY`. Each subcommand prints one JSON object. Every object it writes is under
//! `probe/`, away from an install's `packs/` and `manifests/`; `decision3-links` and
//! `benchmark` delete what they wrote.

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use md5::Md5;
use ortam_proto::{
    DEFAULT_CHUNKS_PER_OBJECT, GRANULE_BYTES, PackKey, UploadedObjectDigest, UploadedPackStats,
};
use ortam_storage::{
    BaseRef, BlobStore, BlockDeviceSource, DeltaRestorer, MAX_SEALED_CHUNK_BYTES, PackUploader, PresignedHttpClient, PutOutcome,
    S3Config, SigV4S3Store, object_key,
    verify_pack_objects,
};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Instant;
use uuid::Uuid;

fn env_store(prefix: &str, bucket: &str) -> Result<SigV4S3Store> {
    let get = |k: &str| {
        std::env::var(format!("{prefix}_{k}")).with_context(|| format!("missing env {prefix}_{k}"))
    };
    SigV4S3Store::new(S3Config {
        endpoint: get("ENDPOINT")?,
        region: get("REGION")?,
        bucket: bucket.to_owned(),
        access_key: get("ACCESS_KEY")?,
        secret_key: get("SECRET_KEY")?,
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        bail!(
            "usage: exp15_s3_probe <decision3-links|benchmark|signature-error> <bucket> [delta_mib]"
        );
    }
    match args[1].as_str() {
        "decision3-links" => run_decision3_links(&args[2]).await,
        "benchmark" => {
            let delta_mib: u32 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(512);
            run_benchmark(&args[2], delta_mib).await
        }
        "signature-error" => run_signature_error(&args[2]).await,
        other => bail!("unknown subcommand {other}"),
    }
}

async fn run_decision3_links(bucket: &str) -> Result<()> {
    let ctrl = Arc::new(env_store("CTRL", bucket)?);
    let client = PresignedHttpClient::new()?;
    let run_id = Uuid::new_v4();
    let pref = format!("probe/d3-{run_id}");
    let k0 = format!("{pref}/0000000000000000");

    // 1. First PUT 200, replay 412, dropped or changed header 403, copy-source 403, wrong path 403.
    // Every body sent with a link has the length it was signed for, so each check tests one
    // property; section 6 sends other lengths.
    let link0 = ctrl.presign_put_create_only(0, &k0, 120, 13, None)?;
    let (s1, _) = client
        .raw_put(
            &link0.put_url,
            &[("if-none-match", "*")],
            Bytes::from_static(b"first-payload"),
        )
        .await?;
    let (s2, _) = client
        .raw_put(
            &link0.put_url,
            &[("if-none-match", "*")],
            Bytes::from_static(b"other-payload"),
        )
        .await?;
    let (s_drop, _) = client
        .raw_put(&link0.put_url, &[], Bytes::from_static(b"evil-drop-xxx"))
        .await?;
    let (s_chg, _) = client
        .raw_put(
            &link0.put_url,
            &[("if-none-match", "\"other\"")],
            Bytes::from_static(b"evil-chg-xxxx"),
        )
        .await?;
    // A second object to name as the copy source: the request must not overwrite `k0` with it.
    let k_evil = format!("{pref}/00000000000000f0");
    ctrl.put_create_only(&k_evil, Bytes::from_static(b"evil-copy-payload"))
        .await?;
    let copy_src = format!("/{bucket}/{k_evil}");
    let (s_copy, _) = client
        .raw_put(
            &link0.put_url,
            &[("if-none-match", "*"), ("x-amz-copy-source", &copy_src)],
            Bytes::from_static(b"evil-copy-xxx"),
        )
        .await?;
    // Nor may a copy-source header copy that object to a key that does not exist yet.
    let k_copy_fresh = format!("{pref}/00000000000000f8");
    let link_copy_fresh = ctrl.presign_put_create_only(248, &k_copy_fresh, 120, 13, None)?;
    let (s_copy_fresh, _) = client
        .raw_put(
            &link_copy_fresh.put_url,
            &[("if-none-match", "*"), ("x-amz-copy-source", &copy_src)],
            Bytes::from_static(b"evil-copy-xxx"),
        )
        .await?;
    let copy_fresh_absent = !ctrl.exists(&k_copy_fresh).await?;
    let wrong_path_url = link0
        .put_url
        .replace("0000000000000000", "0000000000000008");
    let (s_wrong_path, _) = client
        .raw_put(
            &wrong_path_url,
            &[("if-none-match", "*")],
            Bytes::from_static(b"wrong-path-xx"),
        )
        .await?;
    let get_url0 = ctrl.presign_get(&k0, 120)?;
    let fetched0 = client.get_url(&get_url0).await?;
    let content_unchanged = fetched0.as_ref() == b"first-payload";

    // 2. Eight concurrent PUTs on one link: one 200 and seven 412s.
    let k_conc = format!("{pref}/0000000000000010");
    let link_conc = ctrl.presign_put_create_only(1, &k_conc, 120, 8, None)?;
    let mut handles = Vec::new();
    for i in 0..8u32 {
        let c = client.clone();
        let u = link_conc.put_url.clone();
        handles.push(tokio::spawn(async move {
            c.raw_put(
                &u,
                &[("if-none-match", "*")],
                Bytes::from(format!("worker-{i}")),
            )
            .await
            .map(|(code, _)| code)
        }));
    }
    let mut conc_codes = Vec::new();
    for h in handles {
        conc_codes.push(h.await??);
    }
    conc_codes.sort();
    let conc_ok = conc_codes == vec![200, 412, 412, 412, 412, 412, 412, 412];

    // 3. An expired link is refused.
    let k_exp = format!("{pref}/0000000000000018");
    let link_exp = ctrl.presign_put_create_only(2, &k_exp, 1, 4, None)?;
    tokio::time::sleep(std::time::Duration::from_millis(2200)).await;
    let (s_exp, _) = client
        .raw_put(
            &link_exp.put_url,
            &[("if-none-match", "*")],
            Bytes::from_static(b"late"),
        )
        .await?;

    // 4. A link bound to the body's SHA-256 (`x-amz-content-sha256` among the signed headers).
    let k_sha = format!("{pref}/0000000000000020");
    let good_sha_body = Bytes::from_static(b"signed-sha256-ciphertext");
    let good_sha_hex = hex::encode(Sha256::digest(&good_sha_body));
    let link_sha = ctrl.presign_put_create_only(
        3,
        &k_sha,
        120,
        good_sha_body.len() as u64,
        Some(&good_sha_hex),
    )?;
    let (s_sha_tamper, _) = client
        .raw_put(
            &link_sha.put_url,
            &[
                ("if-none-match", "*"),
                ("x-amz-content-sha256", &good_sha_hex),
            ],
            Bytes::from_static(b"tampered-sha256-body!!!!"),
        )
        .await?;
    let (s_sha_ok, _) = client
        .raw_put(
            &link_sha.put_url,
            &[
                ("if-none-match", "*"),
                ("x-amz-content-sha256", &good_sha_hex),
            ],
            good_sha_body.clone(),
        )
        .await?;

    // 5. A retry after a lost response is answered 412; Control checks the stored size and hash.
    let retry_pref = format!("probe/d3-retry-{run_id}");
    let k_retry = object_key(&retry_pref, 0);
    let retry_body = Bytes::from(vec![0x5Au8; MAX_SEALED_CHUNK_BYTES]);
    let retry_sha = hex::encode(Sha256::digest(&retry_body));
    let retry_md5 = hex::encode(Md5::digest(&retry_body));
    let link_retry =
        ctrl.presign_put_create_only(0, &k_retry, 120, MAX_SEALED_CHUNK_BYTES as u64, None)?;
    let out1 = client
        .put_create_only_link(&link_retry, retry_body.clone())
        .await?;
    let out2 = client
        .put_create_only_link(&link_retry, retry_body.clone())
        .await?;
    let out_other = client
        .put_create_only_link(&link_retry, Bytes::from(vec![0xA5u8; MAX_SEALED_CHUNK_BYTES]))
        .await?;
    // What Control's check reads: the listing, through this crate's parser.
    let listed = ctrl.list_prefix(&format!("{retry_pref}/")).await?;
    let listed_one = listed.len() == 1 && listed[0].key == k_retry;
    let listed_size_ok = listed_one && listed[0].size_bytes == MAX_SEALED_CHUNK_BYTES as u64;
    let listed_etag_is_md5 = listed_one && listed[0].etag == retry_md5;
    let good_stats = UploadedPackStats {
        chunk_count: 1,
        object_count: 1,
        packed_bytes: MAX_SEALED_CHUNK_BYTES as u64,
        objects: vec![UploadedObjectDigest {
            object_index: 0,
            size_bytes: MAX_SEALED_CHUNK_BYTES as u64,
            sha256_hex: retry_sha,
            md5_hex: retry_md5,
        }],
    };
    let retry_verify_good_ok = verify_pack_objects(ctrl.as_ref(), &retry_pref, &good_stats, DEFAULT_CHUNKS_PER_OBJECT, false)
        .await
        .is_ok();
    let bad_stats = UploadedPackStats {
        chunk_count: 1,
        object_count: 1,
        packed_bytes: MAX_SEALED_CHUNK_BYTES as u64,
        objects: vec![UploadedObjectDigest {
            object_index: 0,
            size_bytes: MAX_SEALED_CHUNK_BYTES as u64,
            sha256_hex: "00".repeat(32),
            md5_hex: "00".repeat(16),
        }],
    };
    let retry_verify_bad_rejected = verify_pack_objects(ctrl.as_ref(), &retry_pref, &bad_stats, DEFAULT_CHUNKS_PER_OBJECT, false)
        .await
        .is_err();

    // 6. A body of another length than the signed one, sent with its real length or chunked
    // without one, is refused and creates nothing.
    let mut length_codes = Vec::new();
    for (i, body) in [&b"longer-than-signed-payload"[..], &b"short"[..]].into_iter().enumerate() {
        let k_len = format!("{pref}/00000000000000{:02x}", 0x30 + i * 8);
        let link_len = ctrl.presign_put_create_only(6 + i as u32, &k_len, 120, 13, None)?;
        let (code, _) = client
            .raw_put(&link_len.put_url, &[("if-none-match", "*")], Bytes::copy_from_slice(body))
            .await?;
        length_codes.push((code, ctrl.exists(&k_len).await?));
    }
    // The same with no length at all: a chunked body (`Transfer-Encoding: chunked`). A store
    // may also answer this one 411 Length Required.
    let k_chunked = format!("{pref}/0000000000000040");
    let link_chunked = ctrl.presign_put_create_only(8, &k_chunked, 120, 13, None)?;
    let chunk: std::io::Result<Bytes> = Ok(Bytes::from_static(b"longer-than-signed-payload"));
    let code = client
        .request(reqwest::Method::PUT, &link_chunked.put_url)?
        .header("if-none-match", "*")
        .body(reqwest::Body::wrap_stream(futures_util::stream::once(async { chunk })))
        .send()
        .await
        .map_err(reqwest::Error::without_url)?
        .status()
        .as_u16();
    length_codes.push((code, ctrl.exists(&k_chunked).await?));
    let other_length_refused = length_codes
        .iter()
        .all(|&(code, exists)| matches!(code, 400..=403 | 411) && !exists);

    // Delete everything the probe created.
    for p in [format!("{pref}/"), format!("{retry_pref}/")] {
        for k in ctrl.list_prefix(&p).await? {
            ctrl.delete(&k.key).await?;
        }
    }
    let remaining = ctrl.list_prefix(&format!("{pref}/")).await?.len()
        + ctrl.list_prefix(&format!("{retry_pref}/")).await?.len();

    // The checksum is signed where the storage supports it. A target that supports a signed
    // `x-amz-content-sha256` on a presigned PUT (Hetzner) accepts the matching body with 200
    // and refuses a tampered one with 400..=403. A target that refuses the header altogether
    // (RustFS and SeaweedFS answer 403 to both) is still safe: what matters is that a tampered
    // body is never accepted.
    let signed_sha256_supported = s_sha_ok == 200 && (400..=403).contains(&s_sha_tamper);
    let signed_sha256_safe =
        (400..=403).contains(&s_sha_tamper) && (s_sha_ok == 200 || (400..=403).contains(&s_sha_ok));

    let passed = s1 == 200
        && s2 == 412
        && s_drop == 403
        && s_chg == 403
        && s_copy == 403
        && s_copy_fresh == 403
        && copy_fresh_absent
        && s_wrong_path == 403
        && content_unchanged
        && conc_ok
        && s_exp == 403
        && signed_sha256_safe
        && out1 == PutOutcome::Created
        && out2 == PutOutcome::AlreadyExists
        && out_other == PutOutcome::AlreadyExists
        && listed_size_ok
        && retry_verify_good_ok
        && retry_verify_bad_rejected
        && other_length_refused
        && remaining == 0;

    println!(
        "{}",
        serde_json::json!({
            "first_put": s1,
            "replay_put": s2,
            "dropped_header": s_drop,
            "changed_header": s_chg,
            "copy_source": s_copy,
            "copy_source_fresh_key": s_copy_fresh,
            "copy_source_fresh_absent": copy_fresh_absent,
            "other_path": s_wrong_path,
            "content_unchanged": content_unchanged,
            "concurrent_8": conc_codes,
            "concurrent_8_ok": conc_ok,
            "expired_link": s_exp,
            "signed_sha256_supported": signed_sha256_supported,
            "signed_sha256_tamper_status": s_sha_tamper,
            "signed_sha256_valid_status": s_sha_ok,
            "lost_response_retry_created_then_412": (out1 == PutOutcome::Created && out2 == PutOutcome::AlreadyExists),
            "retry_with_other_bytes_412": out_other == PutOutcome::AlreadyExists,
            "listed_size_is_the_first_bytes": listed_size_ok,
            "listed_etag_is_md5_no_download": listed_etag_is_md5,
            "lost_response_retry_control_verify_good_ok": retry_verify_good_ok,
            "lost_response_retry_control_verify_bad_rejected": retry_verify_bad_rejected,
            "other_length_status_and_created": length_codes,
            "other_length_refused": other_length_refused,
            "remaining_after_gc": remaining,
            "passed": passed,
        })
    );
    Ok(())
}

async fn run_signature_error(bucket: &str) -> Result<()> {
    let ctrl = env_store("CTRL", bucket)?;
    let access_key = std::env::var("CTRL_ACCESS_KEY")?;
    let key = format!("probe/signature-error-{}/0000000000000000", Uuid::new_v4());
    let url = ctrl.presign_get(&key, 120)?;
    let signature = url
        .rsplit_once("X-Amz-Signature=")
        .map(|(_, signature)| signature.to_owned())
        .context("the presigned URL has no signature")?;
    // The same link with the last digit of its signature changed.
    let last = if signature.ends_with('0') { '1' } else { '0' };
    let altered = format!("{}{last}", &url[..url.len() - 1]);
    let error = match PresignedHttpClient::new()?.get_url(&altered).await {
        Ok(_) => String::new(),
        Err(e) => format!("{e:#}"),
    };
    let names_code = error.contains("SignatureDoesNotMatch");
    let shows_signing_data =
        error.contains(&signature[..signature.len() - 1]) || error.contains(&access_key);
    println!(
        "{}",
        serde_json::json!({
            "error": error,
            "refused": !error.is_empty(),
            "names_code": names_code,
            "shows_signing_data": shows_signing_data,
            "passed": !error.is_empty() && names_code && !shows_signing_data,
        })
    );
    Ok(())
}

async fn run_benchmark(bucket: &str, delta_mib: u32) -> Result<()> {
    let ctrl = Arc::new(env_store("CTRL", bucket)?);

    let dir = tempfile::tempdir()?;
    let base_path = dir.path().join("base.img");
    let src_path = dir.path().join("src.img");
    let dst_path = dir.path().join("dst.img");

    let total_bytes = (delta_mib as usize) * (GRANULE_BYTES as usize);
    std::fs::write(&base_path, vec![0u8; total_bytes])?;
    let mut src_buf = vec![0u8; total_bytes];
    for (slot, chunk) in src_buf.chunks_mut(GRANULE_BYTES as usize).enumerate() {
        let mut h = Sha256::new();
        h.update((slot as u64).to_le_bytes());
        let d = h.finalize();
        for (i, b) in chunk.iter_mut().enumerate() {
            *b = d[i % 32] ^ ((i >> 8) as u8);
        }
    }
    let src_sha = hex::encode(Sha256::digest(&src_buf));
    std::fs::write(&src_path, &src_buf)?;
    std::fs::copy(&base_path, &dst_path)?;

    let pack_id = Uuid::new_v4();
    let s3_prefix = format!("probe/{pack_id}");
    let pack_key = [0x5Au8; 32];
    let base = BaseRef { version: "ubuntu-24.04-bench".into(), sha256: [0; 32] };
    let touched: Vec<u32> = (0..delta_mib).collect();
    let src = Arc::new(BlockDeviceSource::open_readonly(&src_path)?);

    let t_up = Instant::now();
    let up = PackUploader::upload_to_store(
        ctrl.clone(),
        src,
        &s3_prefix,
        &base,
        &touched,
        None,
        pack_id,
        DEFAULT_CHUNKS_PER_OBJECT,
        pack_key,
    )
    .await?;
    let upload_ms = t_up.elapsed().as_millis() as u64;
    let stats = up.uploaded_pack.context("expected uploaded_pack")?;

    verify_pack_objects(ctrl.as_ref(), &s3_prefix, &stats, DEFAULT_CHUNKS_PER_OBJECT, false).await?;

    let keys = [PackKey { pack_id, key_hex: hex::encode(pack_key) }];
    let t_res = Instant::now();
    DeltaRestorer::restore_from_store(ctrl.clone(), "probe", &dst_path, &up.manifest, &keys).await?;
    let restore_ms = t_res.elapsed().as_millis() as u64;

    let dst_sha = hex::encode(Sha256::digest(&std::fs::read(&dst_path)?));
    let sha_match = dst_sha == src_sha;

    let listed = ctrl.list_prefix(&format!("{s3_prefix}/")).await?;
    for k in &listed {
        ctrl.delete(&k.key).await?;
    }
    let remaining = ctrl.list_prefix(&format!("{s3_prefix}/")).await?.len();

    let up_mib_s = if upload_ms > 0 {
        (delta_mib as f64) * 1000.0 / (upload_ms as f64)
    } else {
        0.0
    };
    let res_mib_s = if restore_ms > 0 {
        (delta_mib as f64) * 1000.0 / (restore_ms as f64)
    } else {
        0.0
    };

    println!(
        "{}",
        serde_json::json!({
            "delta_mib": delta_mib,
            "object_count": stats.object_count,
            "packed_bytes": stats.packed_bytes,
            "upload_ms": upload_ms,
            "upload_mib_per_s": (up_mib_s * 10.0).round() / 10.0,
            "restore_ms": restore_ms,
            "restore_mib_per_s": (res_mib_s * 10.0).round() / 10.0,
            "sha256_match": sha_match,
            "control_verified_count": stats.object_count,
            "gc_listed_objects": listed.len(),
            "gc_remaining_objects": remaining,
        })
    );
    Ok(())
}
