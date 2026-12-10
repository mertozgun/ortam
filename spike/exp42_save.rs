//! exp42: the stored format (ADR 0024) for the capture gate G1. Lab only; copied to
//! crates/storage/examples of a build copy that has exp42_uploader.patch.
//!
//! Reads one JSON object per line on stdin and answers with one per line on stdout, with the request's `id`; requests
//! run at the same time, those of one disk one after the other. A save of a
//! disk is `plan` (the unchanged slots compaction would move, decided after the first cut),
//! `upload` (packs and manifest, then Control's `verify_upload`, no commit), and `commit` or
//! `forget`. Only `commit` makes a manifest the predecessor of the next save. Every restore point
//! that is committed stays restorable.
//!   {"op":"plan","disk":"d0","touched":[..]}
//!   {"op":"upload","disk":"d0","view":"/dev/..","slots":N,"required":[..],"optional":[..],"mibs":0}
//!   {"op":"commit","disk":"d0"} {"op":"forget","disk":"d0"}
//!   {"op":"restore","disk":"d0","target":"/dev/.."}
//!   {"op":"gc","disk":"d0"}   deletes everything the committed manifest does not refer to
//!   {"op":"drop"}             deletes everything under the prefix
//! Environment: CTRL_ENDPOINT, CTRL_REGION, CTRL_ACCESS_KEY, CTRL_SECRET_KEY, EXP42_BUCKET.

use anyhow::{Context, Result, bail};
use ortam_proto::{ManifestRef, PackKey, PresignRestoreResp};
use ortam_storage::{
    Asked, BaseRef, BlobStore, BlockDeviceSource, DeltaRestorer, LinksFuture,
    PackUploader, PresignedHttpClient, RootManifest, S3Config, SigV4S3Store, SlotsToSave,
    object_key, seal_manifest, slots_to_save, verify_upload,
};
use ortam_storage::verify::Allocation;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::{BufRead, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

const PREFIX: &str = "exp42";

struct Committed {
    manifest: RootManifest,
    reference: ManifestRef,
    key: [u8; 32],
}


#[derive(Default)]
struct Disk {
    committed: Option<Committed>,
    pending: Option<Committed>,
    seq: u64,
    /// Every pack that was ever uploaded, with its key (they are never reused).
    keys: HashMap<Uuid, [u8; 32]>,
    uploaded: Vec<Uuid>,
}

fn env_store() -> Result<Arc<SigV4S3Store>> {
    let get = |k: &str| std::env::var(k).with_context(|| format!("missing {k}"));
    Ok(Arc::new(SigV4S3Store::new(S3Config {
        endpoint: get("CTRL_ENDPOINT")?,
        region: get("CTRL_REGION")?,
        bucket: get("EXP42_BUCKET")?,
        access_key: get("CTRL_ACCESS_KEY")?,
        secret_key: get("CTRL_SECRET_KEY")?,
    })?))
}

fn base() -> BaseRef {
    BaseRef { version: "exp42-zero".into(), sha256: [0; 32] }
}

fn numbers(v: &Value, field: &str) -> Vec<u32> {
    v[field].as_array().map(|a| a.iter().map(|x| x.as_u64().unwrap() as u32).collect()).unwrap_or_default()
}

fn pack_prefix(disk: &str, pack: Uuid) -> String {
    format!("{PREFIX}/{disk}/{pack}")
}

async fn upload(store: &Arc<SigV4S3Store>, disk: &mut Disk, v: &Value) -> Result<Value> {
    let name = v["disk"].as_str().context("disk")?.to_owned();
    let slots = v["slots"].as_u64().context("slots")? as u32;
    let source = Arc::new(BlockDeviceSource::open_readonly(v["view"].as_str().context("view")?)?);
    let pack_id = Uuid::new_v4();
    let key: [u8; 32] = {
        let mut k = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut k);
        k
    };
    let prev = disk.committed.as_ref();
    let prefix = pack_prefix(&name, pack_id);
    let plan = SlotsToSave { required: numbers(v, "required"), optional: numbers(v, "optional") };
    let required = plan.required.len();
    disk.keys.insert(pack_id, key);
    disk.uploaded.push(pack_id); // also when the upload fails half way: gc finds it
    let mibs = v["mibs"].as_f64().unwrap_or(0.0);
    let (signer, ask_prefix, sent) = (store.clone(), prefix.clone(), Arc::new(std::sync::Mutex::new((Instant::now(), 0u64))));
    let wall = Instant::now();
    let result = PackUploader::upload_slots(
        PresignedHttpClient::new(),
        source,
        slots,
        &base(),
        plan,
        prev.map(|c| &c.manifest),
        pack_id,
        key,
        move |first, sizes| {
            let links: Result<Vec<_>> = (first..)
                .zip(sizes.iter())
                .map(|(i, &size)| signer.presign_put_create_only(i, &object_key(&ask_prefix, i), 900, size, None))
                .collect();
            // A slow uplink: the links for what was sealed are handed out no faster than the rate.
            let wait = if mibs > 0.0 {
                let mut s = sent.lock().unwrap();
                s.1 += sizes.iter().sum::<u64>();
                (s.1 as f64 / (mibs * 1048576.0) - s.0.elapsed().as_secs_f64()).max(0.0)
            } else {
                0.0
            };
            Box::pin(async move {
                tokio::time::sleep(Duration::from_secs_f64(0.002 + wait)).await;
                Ok(Asked { at: Instant::now(), links: links? })
            }) as LinksFuture<_>
        },
    )
    .await?;
    let uploaded_s = wall.elapsed().as_secs_f64();

    let manifest_id = Uuid::new_v4();
    let manifest_key = format!("{PREFIX}/{name}/manifests/{manifest_id}");
    let (sealed, stats) = seal_manifest(&result.manifest, manifest_id, &key)?;
    store.put_create_only(&manifest_key, sealed).await?;
    let reference = ManifestRef {
        manifest_id,
        s3_key: manifest_key.clone(),
        get_url: String::new(),
        disk_bytes: result.manifest.disk_bytes(),
        sha256_hex: stats.sha256_hex.clone(),
        size_bytes: stats.size_bytes,
        key_hex: hex::encode(key),
    };
    let prev = disk.committed.as_ref();
    let allocation = Allocation {
        pack_id,
        pack_prefix: &prefix,
        manifest_id,
        manifest_key: &manifest_key,
        manifest_aes_key: &key,
        base: &base(),
        max_slots: slots as usize,
        min_disk_bytes: prev.map_or(0, |p| p.reference.disk_bytes),
        prev: prev.map(|p| &p.reference),
    };
    let verified = verify_upload(store.as_ref(), &allocation, result.uploaded_pack.as_ref(), &stats).await?;
    let stored = result.uploaded_pack.as_ref().map_or(0, |p| p.packed_bytes);
    // the unchanged slots of the plan that were really stored again: the uploader stops after 30 s of them
    let optional_done = {
        let m = &verified.manifest;
        let mine = m.packs.iter().position(|p| p.id == pack_id).map(|p| p as u32);
        numbers(v, "optional")
            .iter()
            .filter(|&&s| match &m.slots[s as usize] {
                ortam_storage::manifest::Slot::Chunk(c) => Some(c.pack) == mine,
                ortam_storage::manifest::Slot::Zero => true,
                ortam_storage::manifest::Slot::Base => false,
            })
            .count()
    };
    let answer = json!({
        "ok": true, "optional_done": optional_done, "pack": pack_id.to_string(), "stored_mib": stored >> 20, "required": required,
        "upload_s": uploaded_s, "with_manifest_s": wall.elapsed().as_secs_f64(),
        "packs": verified.manifest.packs.len(),
    });
    disk.pending = Some(Committed { manifest: verified.manifest, reference, key });
    Ok(answer)
}

async fn restore(store: &Arc<SigV4S3Store>, disk: &Disk, v: &Value) -> Result<Value> {
    let name = v["disk"].as_str().context("disk")?;
    let committed = disk.committed.as_ref().context("nothing is committed")?;
    let keys: Vec<PackKey> = committed
        .manifest
        .packs
        .iter()
        .map(|p| PackKey { pack_id: p.id, key_hex: hex::encode(disk.keys[&p.id]) })
        .collect();
    let (signer, name) = (store.clone(), name.to_owned());
    let wall = Instant::now();
    DeltaRestorer::restore(PresignedHttpClient::new(), v["target"].as_str().context("target")?, &committed.manifest, &keys, move |objects| {
        let urls: Result<Vec<String>> = objects
            .iter()
            .map(|o| signer.presign_get(&object_key(&pack_prefix(&name, o.pack_id), o.object_index), 900))
            .collect();
        Box::pin(async move { Ok(Asked { at: Instant::now(), links: PresignRestoreResp { get_urls: urls?, ttl_secs: 900 } }) }) as LinksFuture<_>
    })
    .await?;
    Ok(json!({"ok": true, "restore_s": wall.elapsed().as_secs_f64()}))
}

async fn gc(store: &Arc<SigV4S3Store>, disk: &mut Disk, v: &Value) -> Result<Value> {
    let name = v["disk"].as_str().context("disk")?;
    let live: HashSet<Uuid> = disk.committed.as_ref().map(|c| c.manifest.pack_ids().collect()).unwrap_or_default();
    let mut deleted = 0;
    for id in &disk.uploaded {
        if !live.contains(id) {
            for key in store.list_prefix(&format!("{}/", pack_prefix(name, *id))).await? {
                store.delete(&key).await?;
                deleted += 1;
            }
        }
    }
    let uploaded = std::mem::take(&mut disk.uploaded);
    disk.uploaded = uploaded.into_iter().filter(|id| live.contains(id)).collect();
    Ok(json!({"ok": true, "deleted": deleted}))
}

async fn one(store: &Arc<SigV4S3Store>, disk: &mut Disk, v: &Value) -> Result<Value> {
    match v["op"].as_str().unwrap_or("") {
        "plan" => {
            let touched: BTreeSet<u32> = numbers(v, "touched").into_iter().collect();
            let (required, optional) = match &disk.committed {
                Some(c) => {
                    let all = slots_to_save(&c.manifest, &touched.iter().copied().collect::<Vec<_>>());
                    let extra: Vec<u32> = all.required.iter().filter(|s| !touched.contains(s)).copied().collect();
                    (extra, all.optional)
                }
                None => (Vec::new(), Vec::new()),
            };
            Ok(json!({"ok": true, "extra_required": required, "extra_optional": optional}))
        }
        "upload" => upload(store, disk, v).await,
        "commit" => {
            // the manifest the caller's save was built on must still be the committed one
            let expect = v["expect"].as_u64().context("expect")?;
            if expect != disk.seq {
                bail!("the head is {}, the save was built on {expect}", disk.seq);
            }
            disk.committed = Some(disk.pending.take().context("nothing is pending")?);
            disk.seq += 1;
            Ok(json!({"ok": true}))
        }
        "forget" => {
            let had = disk.pending.take().is_some();
            Ok(json!({"ok": true, "had": had}))
        }
        "restore" => restore(store, disk, v).await,
        "gc" => gc(store, disk, v).await,
        "drop" => {
            let mut deleted = 0;
            for key in store.list_prefix(&format!("{PREFIX}/")).await? {
                store.delete(&key).await?;
                deleted += 1;
            }
            Ok(json!({"ok": true, "deleted": deleted}))
        }
        other => bail!("op {other}"),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let store = env_store()?;
    let mut disks: HashMap<String, Arc<tokio::sync::Mutex<Disk>>> = HashMap::new();
    let mut running = tokio::task::JoinSet::new();
    let (lines, mut incoming) = tokio::sync::mpsc::channel(64);
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            if lines.blocking_send(line).is_err() {
                break;
            }
        }
    });
    while let Some(line) = incoming.recv().await {
        let v: Value = serde_json::from_str(&line)?;
        let disk = disks.entry(v["disk"].as_str().unwrap_or("").to_owned()).or_default().clone();
        let store = store.clone();
        running.spawn(async move {
            let mut disk = disk.lock().await;
            let mut answer = match one(&store, &mut disk, &v).await {
                Ok(a) => a,
                Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
            };
            answer["id"] = v["id"].clone();
            println!("{answer}");
            let _ = std::io::stdout().flush();
        });
    }
    while running.join_next().await.is_some() {}
    Ok(())
}
