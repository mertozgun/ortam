//! Measures the stored format (ADR 0024) on the content of a disk image. Linux only: it reads
//! CPU time and memory from `/proc`.
//!
//!   exp31_stored_format chunks <image> [<levels, such as 1,3>]
//!     Compresses, seals and opens every slot of the image that is not all zeros, on one thread
//!     and without storage: the ratio, and the CPU time per GiB of disk. Level 0 is no
//!     compression.
//!
//!   exp31_stored_format lengths <image> <out>
//!     Writes to <out> each slot's sealed length as the stored format makes it (zstd level 1,
//!     raw when that is not smaller, plus the tag), as a little-endian u32, 0 for a slot of zeros:
//!     the input of exp47's packing measurement (`crates/storage/examples/exp47_packing.rs`).
//!
//!   exp31_stored_format save-restore <bucket> <image> <MiB> <target>
//!     Saves the first <MiB> slots of the image that are not all zeros with `PackUploader`, as a
//!     node does, and restores them with `DeltaRestorer` onto <target> (a file or an empty
//!     device of the image's size, which it overwrites): wall time, CPU time, peak memory, and
//!     requests for links. Links are signed here, as Control does, after a pause of
//!     `LINK_RTT_MS` (default 2). Deletes what it stored.
//!
//! The endpoint and keys come from `CTRL_ENDPOINT`, `CTRL_REGION`, `CTRL_ACCESS_KEY` and
//! `CTRL_SECRET_KEY`. Each subcommand prints one JSON object. Objects are under `probe/`.

use anyhow::{Context, Result, bail};
use ortam_proto::{GRANULE_BYTES, PackKey, PresignRestoreResp};
use ortam_storage::{
    Asked, BaseRef, BlobStore, BlockDeviceSource, BlockDeviceTarget, DeltaRestorer, LinksFuture, PackUploader,
    PresignedHttpClient, RootManifest, S3Config, SavePlan, SigV4S3Store, SlotBuf, SlotSource, TargetHolds,
    object_key, seal_manifest,
};
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use uuid::Uuid;

fn env_store(bucket: &str) -> Result<SigV4S3Store> {
    let get = |k: &str| std::env::var(format!("CTRL_{k}")).with_context(|| format!("missing env CTRL_{k}"));
    SigV4S3Store::new(S3Config {
        endpoint: get("ENDPOINT")?,
        region: get("REGION")?,
        bucket: bucket.to_owned(),
        access_key: get("ACCESS_KEY")?,
        secret_key: get("SECRET_KEY")?,
    })
}

/// CPU time of this process so far, in seconds.
fn process_cpu() -> f64 {
    let stat = std::fs::read_to_string("/proc/self/stat").expect("/proc/self/stat");
    let fields: Vec<&str> = stat.rsplit(')').next().unwrap().split_whitespace().collect();
    let ticks: u64 = fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap();
    ticks as f64 / 100.0
}

/// CPU time of this thread so far, in seconds.
fn thread_cpu() -> f64 {
    let stat = std::fs::read_to_string("/proc/thread-self/schedstat").expect("schedstat");
    stat.split_whitespace().next().unwrap().parse::<u64>().unwrap() as f64 / 1e9
}

/// `VmRSS` or `VmHWM` of this process in MiB.
fn memory_mib(field: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("/proc/self/status");
    let line = status.lines().find(|l| l.starts_with(field)).expect("the field");
    line.split_whitespace().nth(1).unwrap().parse::<u64>().unwrap() / 1024
}

/// The first `most` slots of the image that are not all zeros.
fn written_slots(source: &BlockDeviceSource, most: usize) -> Result<Vec<u32>> {
    let mut raw = SlotBuf::default();
    let mut slots = Vec::new();
    for slot in 0..source.slot_count() {
        if slots.len() == most {
            break;
        }
        source.read_slot(slot, &mut raw)?;
        if raw.iter().any(|&b| b != 0) {
            slots.push(slot);
        }
    }
    Ok(slots)
}

fn round(value: f64, digits: i32) -> f64 {
    let scale = 10f64.powi(digits);
    (value * scale).round() / scale
}

fn lengths(image: &str, out: &str) -> Result<()> {
    let source = BlockDeviceSource::open_readonly(image)?;
    let slots = source.slot_count();
    let mut encoder = zstd::bulk::Compressor::new(1)?;
    let mut raw = SlotBuf::default();
    let mut lengths = Vec::with_capacity(slots as usize * 4);
    let (mut stored, mut written) = (0u64, 0u64);
    for slot in 0..slots {
        source.read_slot(slot, &mut raw)?;
        let length = if raw.iter().all(|&b| b == 0) {
            0
        } else {
            let compressed = encoder.compress(&raw)?;
            written += 1;
            compressed.len().min(raw.len()) as u32 + 16
        };
        stored += u64::from(length);
        lengths.extend(length.to_le_bytes());
    }
    std::fs::write(out, &lengths)?;
    println!("{}", json!({"image": image, "slots": slots, "written": written, "stored_bytes": stored}));
    Ok(())
}

fn chunks(image: &str, levels: &[i32]) -> Result<()> {
    let source = BlockDeviceSource::open_readonly(image)?;
    let slots = written_slots(&source, usize::MAX)?;
    let gib = slots.len() as f64 / 1024.0;
    let (key, nonce) = ([1u8; 32], [0u8; 12]);
    let mut results = Vec::new();
    for &level in levels {
        let mut encoder = zstd::bulk::Compressor::new(level)?;
        let mut raw = SlotBuf::default();
        let mut out = vec![0u8; GRANULE_BYTES as usize];
        let mut opened = zeroize::Zeroizing::new(Vec::new());
        let (mut stored, mut stored_raw) = (0u64, 0u64);
        let (mut encode, mut seal, mut open, mut decode) = (0.0, 0.0, 0.0, 0.0);
        for &slot in &slots {
            source.read_slot(slot, &mut raw)?;
            let timed = |spent: &mut f64, from: f64| *spent += thread_cpu() - from;
            let from = thread_cpu();
            let compressed = if level == 0 { raw.to_vec() } else { encoder.compress(&raw)? };
            timed(&mut encode, from);
            let smaller = compressed.len() < raw.len();
            let payload: &[u8] = if smaller { &compressed } else { &raw };
            let from = thread_cpu();
            let mut sealed = Vec::with_capacity(payload.len() + 16);
            ortam_seal::seal_append(&key, &nonce, b"", payload, &mut sealed).context("seal")?;
            timed(&mut seal, from);
            stored += sealed.len() as u64;
            stored_raw += u64::from(!smaller);
            let from = thread_cpu();
            ortam_seal::open_into(&key, &nonce, b"", &sealed, &mut opened).context("open")?;
            timed(&mut open, from);
            let from = thread_cpu();
            if smaller {
                let n = zstd::bulk::decompress_to_buffer(&opened, &mut out[..])?;
                assert!(n == raw.len());
            } else {
                out.copy_from_slice(&opened);
            }
            timed(&mut decode, from);
            assert!(out == *raw);
        }
        results.push(json!({
            "level": level,
            "ratio": round(slots.len() as f64 * GRANULE_BYTES as f64 / stored as f64, 3),
            "stored_mib": stored >> 20,
            "stored_raw_share": round(stored_raw as f64 / slots.len().max(1) as f64, 3),
            "cpu_s_per_gib": {
                "compress": round(encode / gib, 3),
                "seal": round(seal / gib, 3),
                "open": round(open / gib, 3),
                "decompress": round(decode / gib, 3),
            },
        }));
    }
    println!("{}", json!({ "image": image, "written_mib": slots.len(), "levels": results }));
    Ok(())
}

async fn save_restore(bucket: &str, image: &str, mib: usize, target: &str) -> Result<()> {
    let store = Arc::new(env_store(bucket)?);
    let rtt: u64 = std::env::var("LINK_RTT_MS").map_or(Ok(2), |v| v.parse())?;
    let source = Arc::new(BlockDeviceSource::open_readonly(image)?);
    let slots = written_slots(&source, mib)?;
    let base = BaseRef { version: "bench".into(), sha256: [0; 32] };
    let (pack_id, key) = (Uuid::new_v4(), [0x5Au8; 32]);
    let prefix = format!("probe/{pack_id}");
    let client = PresignedHttpClient::new()?;
    let rss_before = memory_mib("VmRSS");

    let asked = Arc::new(AtomicU64::new(0));
    let (signer, count, put_prefix) = (store.clone(), asked.clone(), prefix.clone());
    let (wall, cpu) = (Instant::now(), process_cpu());
    let up = PackUploader::upload(
        client.clone(),
        source.clone(),
        &base,
        SavePlan::of(None, &slots),
        None,
        pack_id,
        ortam_proto::DEFAULT_CHUNKS_PER_OBJECT,
        key,
        move |first, sizes| {
            count.fetch_add(1, Ordering::SeqCst);
            let links: Result<Vec<_>> = (first..)
                .zip(sizes)
                .map(|(i, size)| signer.presign_put_create_only(i, &object_key(&put_prefix, i), 600, size, None))
                .collect();
            Box::pin(async move {
                let at = Instant::now();
                tokio::time::sleep(Duration::from_millis(rtt)).await;
                Ok(Asked { at, links: links? })
            })
        },
    )
    .await?;
    let (sealed, _) = seal_manifest(&up.manifest, pack_id, &key)?;
    let (save_s, save_cpu) = (wall.elapsed().as_secs_f64(), process_cpu() - cpu);
    let save_peak = memory_mib("VmHWM");
    let stats = up.uploaded_pack.context("nothing was written")?;
    ortam_storage::verify_pack_objects(store.as_ref(), &prefix, &stats, ortam_proto::DEFAULT_CHUNKS_PER_OBJECT, false).await?;

    std::fs::write("/proc/self/clear_refs", "5").context("reset the peak of the memory use")?;
    let restored = restore(&store, &client, &up.manifest, &prefix, key, target, rtt).await?;
    let restore_peak = memory_mib("VmHWM");
    let check = BlockDeviceSource::open_readonly(target)?;
    let (mut a, mut b) = (SlotBuf::default(), SlotBuf::default());
    for &slot in &slots {
        source.read_slot(slot, &mut a)?;
        check.read_slot(slot, &mut b)?;
        if *a != *b {
            bail!("slot {slot} was not restored as it was saved");
        }
    }
    for key in store.list_prefix(&format!("{prefix}/")).await? {
        store.delete(&key.key).await?;
    }
    let mib_s = |seconds: f64| round(slots.len() as f64 / seconds, 1);
    println!(
        "{}",
        json!({
            "image": image,
            "saved_mib": slots.len(),
            "stored_mib": stats.packed_bytes >> 20,
            "ratio": round((slots.len() as u64 * GRANULE_BYTES) as f64 / stats.packed_bytes as f64, 3),
            "objects": stats.object_count,
            "manifest_bytes": sealed.len(),
            "save": {
                "wall_s": round(save_s, 2), "cpu_s": round(save_cpu, 2), "disk_mib_per_s": mib_s(save_s),
                "link_requests": asked.load(Ordering::SeqCst), "rss_before_mib": rss_before, "peak_rss_mib": save_peak,
            },
            "restore": {
                "wall_s": round(restored.0, 2), "cpu_s": round(restored.1, 2), "disk_mib_per_s": mib_s(restored.0),
                "link_requests": restored.2, "peak_rss_mib": restore_peak,
            },
        })
    );
    Ok(())
}

async fn restore(
    store: &Arc<SigV4S3Store>,
    client: &PresignedHttpClient,
    manifest: &RootManifest,
    prefix: &str,
    key: [u8; 32],
    target: &str,
    rtt: u64,
) -> Result<(f64, f64, u64)> {
    let asked = Arc::new(AtomicU64::new(0));
    let (signer, count, prefix) = (store.clone(), asked.clone(), prefix.to_owned());
    let keys = [PackKey { pack_id: manifest.packs[0].id, key_hex: hex::encode(key) }];
    let (wall, cpu) = (Instant::now(), process_cpu());
    let target = Arc::new(BlockDeviceTarget::open(target)?);
    let holds = TargetHolds::Anything;
    DeltaRestorer::restore(client.clone(), target, holds, manifest, &keys, move |objects| {
        count.fetch_add(1, Ordering::SeqCst);
        let urls: Result<Vec<String>> = objects
            .iter()
            .map(|o| signer.presign_get(&object_key(&prefix, o.object_index), 600))
            .collect();
        Box::pin(async move {
            let at = Instant::now();
            tokio::time::sleep(Duration::from_millis(rtt)).await;
            Ok(Asked { at, links: PresignRestoreResp { get_urls: urls?, ttl_secs: 600 } })
        }) as LinksFuture<_>
    }, ortam_storage::Ends::stall(Duration::from_secs(ortam_proto::PROGRESS_STALL_SECS)))
    .await?;
    Ok((wall.elapsed().as_secs_f64(), process_cpu() - cpu, asked.load(Ordering::SeqCst)))
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["chunks", image] => chunks(image, &[0, 1, 3]),
        ["chunks", image, levels] => {
            chunks(image, &levels.split(',').map(str::parse).collect::<Result<Vec<_>, _>>()?)
        }
        ["lengths", image, out] => lengths(image, out),
        ["save-restore", bucket, image, mib, target] => {
            save_restore(bucket, image, mib.parse()?, target).await
        }
        _ => bail!("see the top of exp31_stored_format.rs"),
    }
}
