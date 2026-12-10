//! Times `SigV4S3Store::delete_batch` (DeleteObjects of 250 keys) against one store, with 1, 2
//! and 4 requests in flight, on objects of realistic pack sizes. Endpoint and keys from the
//! environment only (ORTAM_S3_*), never printed. The bucket is made and removed by the caller.
//! Args: <bucket> <keys per round> <rounds per setting> <label>
use futures_util::{StreamExt, TryStreamExt, stream};
use ortam_storage::{BlobStore, DELETE_BATCH_KEYS, S3Config, SigV4S3Store};
use rand::Rng;
use std::time::Instant;

const MIB: usize = 1024 * 1024;
const SIZES: [(usize, u32); 5] = [(2 * MIB, 3), (2_936_012, 4), (3_670_016, 2), (8 * MIB + 128, 1), (4096, 1)];

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let (bucket, keys, reps, label) =
        (args[1].clone(), args[2].parse::<usize>()?, args[3].parse::<usize>()?, args[4].clone());
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    let region = match env("ORTAM_S3_REGION") {
        r if r.is_empty() => "us-east-1".to_owned(),
        r => r,
    };
    let store = SigV4S3Store::new(S3Config {
        endpoint: env("ORTAM_S3_ENDPOINT"),
        region,
        bucket,
        access_key: env("ORTAM_S3_ACCESS_KEY"),
        secret_key: env("ORTAM_S3_SECRET_KEY"),
    })?
    .background();
    let block: bytes::Bytes = (0..8 * MIB + 128).map(|_| rand::random::<u8>()).collect::<Vec<u8>>().into();
    let total: u32 = SIZES.iter().map(|s| s.1).sum();
    for conc in [1usize, 2, 4] {
        for rep in 0..reps {
            let prefix = format!("sweep/c{conc}-r{rep}/");
            let names: Vec<String> = (0..keys).map(|i| format!("{prefix}{i:06}")).collect();
            let mut bytes_total = 0usize;
            let bodies: Vec<(String, bytes::Bytes)> = names
                .iter()
                .map(|k| {
                    let mut pick = rand::thread_rng().gen_range(0..total);
                    let size = SIZES
                        .iter()
                        .find(|s| {
                            if pick < s.1 {
                                true
                            } else {
                                pick -= s.1;
                                false
                            }
                        })
                        .unwrap()
                        .0;
                    let off = rand::thread_rng().gen_range(0..=block.len() - size);
                    bytes_total += size;
                    let mut b = block.slice(off..off + size).to_vec();
                    b[..8].copy_from_slice(&rand::random::<u64>().to_le_bytes());
                    (k.clone(), b.into())
                })
                .collect();
            let put = Instant::now();
            stream::iter(bodies)
                .map(|(k, b)| {
                    let s = &store;
                    async move { s.put_create_only(&k, b).await }
                })
                .buffer_unordered(32)
                .try_collect::<Vec<_>>()
                .await?;
            let put_secs = put.elapsed().as_secs_f64();
            let began = Instant::now();
            let batches: Vec<Vec<String>> = names.chunks(DELETE_BATCH_KEYS).map(|c| c.to_vec()).collect();
            let timed: Vec<(f64, usize)> = stream::iter(batches)
                .map(|b| {
                    let s = &store;
                    async move {
                        let t = Instant::now();
                        let failed = s.delete_batch(&b).await?;
                        anyhow::Ok((t.elapsed().as_secs_f64(), failed.len()))
                    }
                })
                .buffer_unordered(conc)
                .try_collect()
                .await?;
            let secs = began.elapsed().as_secs_f64();
            let left = store.list_prefix(&prefix).await?.len();
            // The same keys again, all gone now: each must come back confirmed.
            let again = store.delete_batch(&names[..names.len().min(DELETE_BATCH_KEYS)]).await?.len();
            let failed: usize = timed.iter().map(|t| t.1).sum();
            let max = timed.iter().map(|t| t.0).fold(0.0, f64::max);
            let row = serde_json::json!({"store": label, "in_flight": conc, "keys": keys, "object_bytes": bytes_total,
                "put_secs": (put_secs * 100.0).round() / 100.0, "delete_secs": (secs * 1000.0).round() / 1000.0,
                "keys_per_sec": (keys as f64 / secs).round(), "slowest_request_secs": (max * 1000.0).round() / 1000.0,
                "keys_not_confirmed": failed, "listed_after": left, "gone_keys_not_confirmed": again});
            println!("{row}");
        }
    }
    Ok(())
}
