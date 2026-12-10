//! exp47 item 4: what a cold restore reads at 8, 16 and 32 chunks per object, over save
//! histories run through the real save planner (`SavePlan::of`, `keep_optional`,
//! `RootManifest::next`), without storage.
//!
//!   exp47_packing <lengths file> <history> <saves> <seed>
//!
//! The lengths file has one little-endian u32 per slot of a real disk image: the slot's sealed
//! length as the stored format makes it, 0 for zeros (`exp31_stored_format lengths`). A write
//! gives a slot the length of an image slot that is not zeros, taken in runs of neighbouring
//! slots, so compression and locality are the image's. Histories:
//!
//! - `heavy-fixed`: one 1 GiB region rewritten whole every save (exp40's writer).
//! - `heavy-drifting`: a different 1 GiB region every save.
//! - `developer`: each save writes as many slots as one of exp33's real-use saves changed
//!   (cycling through `EXP33_CHANGED`; at most half the disk), in runs of 1 to 64 slots and
//!   none longer than what is still to be written: 80% of them in a working set of 5% of the
//!   disk (all of it when that is fewer), the rest anywhere. The output gives the share that
//!   landed in the working set.
//! - `scattered`: each save rewrites 200 slots chosen anywhere.
//!
//! Every history starts from the image itself, saved once. Every save goes through the planner as
//! the node's does (required slots in order, then optional ones in plan order, at most 1,024
//! optional). After each save the example notes, for each object size, the objects and sealed
//! bytes a cold restore of that manifest fetches (every object that holds a chunk in use, read
//! whole) against the sealed bytes in use. It prints one JSON object.

use anyhow::{Result, bail};
use ortam_proto::DEFAULT_CHUNKS_PER_OBJECT;
use ortam_storage::chunk::SealedChunk;
use ortam_storage::manifest::ReadSlot;
use ortam_storage::{BaseRef, Codec, MAX_SEALED_CHUNK_BYTES, PackEntry, RootManifest, SavePlan, Slot};
use rand::{Rng, SeedableRng, rngs::StdRng};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use uuid::Uuid;

/// Object sizes compared, in chunks.
const SIZES: [u32; 3] = [8, 16, 32];
/// Optional slots a running save keeps (rounds.rs).
const MOST_OPTIONAL: usize = 1024;
/// A save that rewrites a region rewrites this many slots: 1 GiB.
const REGION: u32 = 1024;
/// Changed slots of each of exp33's real-use saves with any (`tick_series`, product_changed_mib),
/// in the receipt's order.
const EXP33_CHANGED: &str = include_str!("exp47_packing_exp33_changed.txt");

/// One pack's chunk lengths in the order they were stored, kept for the restore's arithmetic
/// (the manifest has only the chunks still in use).
struct Packs(HashMap<Uuid, Vec<u32>>);

fn base() -> BaseRef {
    BaseRef::new("exp47", &"00".repeat(32)).unwrap()
}

/// Lengths of the image's slots that are not zeros, in slot order.
fn image_lengths(path: &str) -> Result<(u32, Vec<u32>)> {
    let bytes = std::fs::read(path)?;
    if bytes.len() % 4 != 0 {
        bail!("{path} is not a list of u32");
    }
    let all: Vec<u32> = bytes.chunks_exact(4).map(|b| u32::from_le_bytes(b.try_into().unwrap())).collect();
    let written: Vec<u32> = all.iter().copied().filter(|&l| l > 0).collect();
    Ok((all.len() as u32, written))
}

/// The developer's working set: its first slot and its length, 5% of the disk.
fn working_set(slots: u32) -> (u32, u32) {
    (slots / 3, (slots / 20).max(64))
}

/// The slots one save of `history` writes.
fn writes(history: &str, rng: &mut StdRng, slots: u32, save: usize, changed: &[u32]) -> Vec<u32> {
    let mut out = BTreeSet::new();
    match history {
        "heavy-fixed" => out.extend(slots / 4..slots / 4 + REGION),
        "heavy-drifting" => {
            let start = rng.gen_range(0..slots - REGION);
            out.extend(start..start + REGION);
        }
        "scattered" => {
            while out.len() < 200 {
                out.insert(rng.gen_range(0..slots));
            }
        }
        "developer" => {
            let want = (changed[save % changed.len()] as usize).min(slots as usize / 2);
            let (hot_start, hot) = working_set(slots);
            let hot_want = (want * 4 / 5).min(hot as usize);
            while out.len() < hot_want {
                let run = rng.gen_range(1..=64u32).min((hot_want - out.len()) as u32);
                let start = hot_start + rng.gen_range(0..=hot - run);
                out.extend(start..start + run);
            }
            while out.len() < want {
                let run = rng.gen_range(1..=64u32).min((want - out.len()) as u32);
                let start = rng.gen_range(0..=slots - run);
                out.extend(start..start + run);
            }
        }
        _ => panic!("unknown history {history}"),
    }
    out.into_iter().collect()
}

/// A save as the node makes it: the planner's slots, each given a length (a written slot gets the
/// next image length of its run, a moved or optional one keeps its own), sealed in order into a
/// new pack of objects of the default size.
fn save(
    prev: Option<&RootManifest>,
    slots: u32,
    written: &[u32],
    lengths: &mut impl FnMut(u32) -> u32,
    current: &BTreeMap<u32, u32>,
    packs: &mut Packs,
    rng: &mut StdRng,
) -> Result<(RootManifest, usize)> {
    let mut plan = SavePlan::of(prev, written);
    plan.keep_optional(MOST_OPTIONAL);
    let order: Vec<u32> = plan.required().into_iter().chain(plan.optional()).collect();
    let id = Uuid::from_u128(rng.r#gen());
    let mut stored = Vec::with_capacity(order.len());
    let (mut offset, mut stored_bytes) = (0u32, 0u64);
    let read: Vec<ReadSlot> = order
        .iter()
        .enumerate()
        .map(|(i, &slot)| {
            let length = if written.binary_search(&slot).is_ok() { lengths(slot) } else { current[&slot] };
            if (i as u32).is_multiple_of(DEFAULT_CHUNKS_PER_OBJECT) {
                offset = 0;
            }
            let codec = if length == MAX_SEALED_CHUNK_BYTES as u32 { Codec::Raw } else { Codec::Zstd };
            let chunk = SealedChunk { slot, chunk_index: i as u32, offset, length, codec };
            offset += length;
            stored_bytes += u64::from(length);
            stored.push(length);
            ReadSlot::Chunk(chunk)
        })
        .collect();
    let entry = PackEntry { id, nonce_prefix: [0; 8], chunks_per_object: DEFAULT_CHUNKS_PER_OBJECT, stored_bytes };
    let next = RootManifest::next(&base(), slots, prev, (!read.is_empty()).then_some(entry), &read)?;
    packs.0.insert(id, stored);
    Ok((next, order.len()))
}

/// Objects and sealed bytes a restore of `manifest` fetches with objects of `k` chunks, and the
/// sealed bytes in use.
fn restore(manifest: &RootManifest, packs: &Packs, k: u32) -> (usize, u64, u64) {
    let mut needed = BTreeSet::new();
    let mut live = 0u64;
    for slot in &manifest.slots {
        if let Slot::Chunk(c) = slot {
            needed.insert((c.pack, c.chunk_index / k));
            live += u64::from(c.length);
        }
    }
    let bytes = needed
        .iter()
        .map(|&(pack, object)| {
            let lengths = &packs.0[&manifest.packs[pack as usize].id];
            let from = (object * k) as usize;
            lengths[from..(from + k as usize).min(lengths.len())].iter().map(|&l| u64::from(l)).sum::<u64>()
        })
        .sum();
    (needed.len(), bytes, live)
}

fn quantile(mut v: Vec<f64>, q: f64) -> f64 {
    v.sort_by(f64::total_cmp);
    v[((q * v.len() as f64).ceil() as usize).clamp(1, v.len()) - 1]
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [lengths_file, history, saves, seed] = &args[..] else {
        bail!("see the top of exp47_packing.rs");
    };
    let (slots, image) = image_lengths(lengths_file)?;
    let saves: usize = saves.parse()?;
    let mut rng = StdRng::seed_from_u64(seed.parse()?);
    let changed: Vec<u32> =
        EXP33_CHANGED.lines().filter(|l| !l.starts_with('#')).map(|l| l.trim().parse()).collect::<Result<_, _>>()?;
    // A written slot takes the next length of a run through the image's written slots.
    let mut cursor = 0usize;
    let mut run_left = 0u32;
    let mut next_length = |rng: &mut StdRng| {
        if run_left == 0 {
            cursor = rng.gen_range(0..image.len());
            run_left = rng.gen_range(1..=256);
        }
        run_left -= 1;
        cursor = (cursor + 1) % image.len();
        image[cursor]
    };

    let mut packs = Packs(HashMap::new());
    let mut current: BTreeMap<u32, u32> = BTreeMap::new();
    // The image itself, saved once: its written slots where they are on the disk.
    let all_lengths: Vec<u32> = {
        let bytes = std::fs::read(lengths_file)?;
        bytes.chunks_exact(4).map(|b| u32::from_le_bytes(b.try_into().unwrap())).collect()
    };
    let first: Vec<u32> = (0..slots).filter(|&s| all_lengths[s as usize] > 0).collect();
    let mut seed_rng = StdRng::seed_from_u64(1);
    let (mut manifest, _) =
        save(None, slots, &first, &mut |slot| all_lengths[slot as usize], &current, &mut packs, &mut seed_rng)?;
    for &slot in &first {
        current.insert(slot, all_lengths[slot as usize]);
    }

    let mut per_size: BTreeMap<u32, Vec<(usize, u64, u64)>> = SIZES.iter().map(|&k| (k, Vec::new())).collect();
    let mut stored_per_save = Vec::new();
    let (hot_start, hot) = working_set(slots);
    let (mut written_all, mut written_hot) = (0usize, 0usize);
    for n in 0..saves {
        let written = writes(history, &mut rng, slots, n, &changed);
        written_all += written.len();
        written_hot += written.iter().filter(|&&s| (hot_start..hot_start + hot).contains(&s)).count();
        // Each written slot's new length, decided before the save (one draw per slot).
        let mut given = BTreeMap::new();
        for &slot in &written {
            given.insert(slot, next_length(&mut rng));
        }
        let (next, count) = save(Some(&manifest), slots, &written, &mut |slot| given[&slot], &current, &mut packs, &mut rng)?;
        for (slot, length) in &given {
            current.insert(*slot, *length);
        }
        manifest = next;
        stored_per_save.push(count);
        for &k in &SIZES {
            per_size.get_mut(&k).unwrap().push(restore(&manifest, &packs, k));
        }
    }

    let summary: serde_json::Map<String, serde_json::Value> = per_size
        .iter()
        .map(|(k, rows)| {
            let amp: Vec<f64> = rows.iter().map(|&(_, bytes, live)| bytes as f64 / live.max(1) as f64).collect();
            let objects: Vec<f64> = rows.iter().map(|&(o, _, _)| o as f64).collect();
            let fetched: Vec<f64> = rows.iter().map(|&(_, b, _)| b as f64 / 1_048_576.0).collect();
            (
                format!("{k} chunks per object"),
                json!({
                    "restore_amplification": {"p50": quantile(amp.clone(), 0.5), "p90": quantile(amp.clone(), 0.9), "max": quantile(amp, 1.0)},
                    "restore_objects": {"p50": quantile(objects.clone(), 0.5), "p90": quantile(objects.clone(), 0.9), "max": quantile(objects, 1.0)},
                    "restore_mib": {"p50": quantile(fetched.clone(), 0.5), "p90": quantile(fetched.clone(), 0.9), "max": quantile(fetched, 1.0)},
                }),
            )
        })
        .collect();
    let live_mib: Vec<f64> = per_size[&32].iter().map(|&(_, _, live)| live as f64 / 1_048_576.0).collect();
    println!(
        "{}",
        json!({
            "lengths_file": lengths_file, "history": history, "saves": saves, "slots": slots,
            "written_slots_of_image": image.len(), "packs_at_end": manifest.packs.len(),
            "slots_written": written_all, "share_written_in_working_set": written_hot as f64 / written_all.max(1) as f64,
            "slots_stored_per_save": {"p50": quantile(stored_per_save.iter().map(|&c| c as f64).collect(), 0.5),
                                       "p90": quantile(stored_per_save.iter().map(|&c| c as f64).collect(), 0.9)},
            "live_mib": {"p50": quantile(live_mib.clone(), 0.5), "max": quantile(live_mib, 1.0)},
            "by_object_size": summary,
        })
    );
    Ok(())
}
