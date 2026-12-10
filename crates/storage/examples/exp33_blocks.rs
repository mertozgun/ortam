//! What exp33 (`spike/exp33_real_use.py`) computes from a block trace and from disk content.
//! Each subcommand prints one JSON object.
//!
//!   exp33_blocks tick <trace> <offset> <from ns> <to ns> <device>
//!     The writes of `blktrace -a queue` between two CLOCK_MONOTONIC times (a save's capture and the
//!     one before it), and what saving the blocks they touched would store at 64 KiB, 256 KiB and 1 MiB: read from <device>, all-zero
//!     blocks left out, zstd level 1 where that makes a block smaller, 16 bytes more per block for
//!     its seal. Reading the trace starts at <offset>; `next_offset` is where the next tick's may.
//!
//!   exp33_blocks disk <device> <base device> <free blocks>
//!     What the whole disk stores: blocks that differ from the base, with and without the 4 KiB
//!     blocks the filesystem has free. <free blocks> has one `first last` per line.
//!
//!   exp33_blocks rates <trace>
//!     The writes of the whole trace: per 10 s, the most in any 1, 10 and 60 s, and the most 64 KiB
//!     and 1 MiB blocks touched in any 300 s (tried every 5 s).
//!
//!   exp33_blocks precopy <trace> <end ns> <MiB/s> <budget ms> <from ns:at ns>...
//!     Saves by pre-copy of 64 KiB blocks, simulated: what was touched between the two times is
//!     copied at that rate while the trace goes on, round after round, until a round's rest can be
//!     copied within the budget. One that would go on past <end ns>, the end of the trace, is marked.

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::FileExt;

const SECTOR: u64 = 512;
const KIB64: u64 = 64 << 10;
const GRANULES: [u64; 3] = [KIB64, 256 << 10, 1 << 20];
const SEAL: u64 = 16;
const NS: u64 = 1_000_000_000;

#[derive(Clone, Copy)]
struct Write {
    ns: u64,
    at: u64,
    len: u64,
}

/// The queued writes of a trace from `offset` on that are later than `from` and no later than
/// `to`, and the offset of the first record later than `to` (the end of what could be read when
/// there is none).
fn writes(path: &str, offset: u64, from: u64, to: u64) -> Result<(Vec<Write>, u64)> {
    const QUEUE: u32 = 1;
    const NOTIFY: u32 = 1 << 26;
    const WRITE: u32 = 1 << 17;
    let mut file = File::open(path).with_context(|| path.to_owned())?;
    let end = file.metadata()?.len();
    file.seek(SeekFrom::Start(offset))?;
    let mut input = BufReader::with_capacity(1 << 20, file);
    let (mut at, mut resume, mut out) = (offset, None, Vec::new());
    let mut head = [0u8; 48];
    while at + 48 <= end {
        input.read_exact(&mut head)?;
        let u32_at = |i: usize| u32::from_ne_bytes(head[i..i + 4].try_into().unwrap());
        let u64_at = |i: usize| u64::from_ne_bytes(head[i..i + 8].try_into().unwrap());
        ensure!(u32_at(0) >> 8 == 0x0065_6174, "no trace record at {at} of {path}");
        let pdu = u64::from(u16::from_ne_bytes([head[46], head[47]]));
        if at + 48 + pdu > end {
            break;
        }
        std::io::copy(&mut (&mut input).take(pdu), &mut std::io::sink())?;
        let (ns, sector, bytes, action) = (u64_at(8), u64_at(16), u64::from(u32_at(24)), u32_at(28));
        let queued_write = action & NOTIFY == 0 && action & 0xffff == QUEUE && action & WRITE != 0 && bytes > 0;
        // The records of the CPUs are merged as they come, so times are only nearly in order.
        if queued_write && ns > to && resume.is_none() {
            resume = Some(at);
        }
        if queued_write && ns > from && ns <= to {
            out.push(Write { ns, at: sector * SECTOR, len: bytes });
        }
        at += 48 + pdu;
    }
    out.sort_by_key(|w| w.ns);
    Ok((out, resume.unwrap_or(at)))
}

fn touched(writes: &[Write], granule: u64) -> BTreeSet<u64> {
    writes.iter().flat_map(|w| w.at / granule..=(w.at + w.len - 1) / granule).collect()
}

/// The most bytes and the most writes in any span of `window` ns.
fn most_in(writes: &[Write], window: u64) -> (u64, u64) {
    let (mut sum, mut first, mut most) = (0, 0, (0, 0));
    for (i, w) in writes.iter().enumerate() {
        sum += w.len;
        while w.ns - writes[first].ns >= window {
            sum -= writes[first].len;
            first += 1;
        }
        most.0 = most.0.max(sum);
        most.1 = most.1.max((i - first + 1) as u64);
    }
    most
}

fn is_zero(block: &[u8]) -> bool {
    block.chunks_exact(8).all(|c| c == [0; 8])
}

#[derive(Default)]
struct Stored {
    blocks: u64,
    zero: u64,
    raw_bytes: u64,
    stored_bytes: u64,
}

impl Stored {
    fn add(&mut self, zstd: &mut zstd::bulk::Compressor, block: &[u8]) -> Result<()> {
        self.blocks += 1;
        if is_zero(block) {
            self.zero += 1;
            return Ok(());
        }
        self.raw_bytes += block.len() as u64;
        self.stored_bytes += SEAL + zstd.compress(block)?.len().min(block.len()) as u64;
        Ok(())
    }

    fn json(&self) -> Value {
        json!({ "blocks": self.blocks, "zero_blocks": self.zero, "raw_bytes": self.raw_bytes, "stored_bytes": self.stored_bytes })
    }
}

fn compressor() -> Result<zstd::bulk::Compressor<'static>> {
    Ok(zstd::bulk::Compressor::new(1)?)
}

/// `one` for every granule, each on a thread of its own.
fn per_granule(one: impl Fn(u64) -> Result<Value> + Sync) -> Result<serde_json::Map<String, Value>> {
    std::thread::scope(|s| {
        let threads = GRANULES.map(|granule| {
            let one = &one;
            s.spawn(move || Ok((format!("{}k", granule >> 10), one(granule)?)))
        });
        threads.into_iter().map(|t| t.join().expect("no panic")).collect()
    })
}

fn tick(trace: &str, offset: u64, from: u64, to: u64, device: &str) -> Result<Value> {
    let (writes, next_offset) = writes(trace, offset, from, to)?;
    let device = File::open(device)?;
    let stored = per_granule(|granule| {
        let (mut zstd, mut stored) = (compressor()?, Stored::default());
        let mut block = vec![0; granule as usize];
        for index in touched(&writes, granule) {
            device.read_exact_at(&mut block, index * granule)?;
            stored.add(&mut zstd, &block)?;
        }
        Ok(stored.json())
    })?;
    Ok(json!({
        "writes": writes.len(),
        "written_bytes": writes.iter().map(|w| w.len).sum::<u64>(),
        "touched_4k_bytes": touched(&writes, 4096).len() as u64 * 4096,
        "stored": stored,
        "next_offset": next_offset,
    }))
}

fn disk(device: &str, base: &str, free: &str) -> Result<Value> {
    let (device, base) = (File::open(device)?, File::open(base)?);
    let size_of = |mut f: &File| f.seek(SeekFrom::End(0));
    let (size, base_size) = (size_of(&device)?, size_of(&base)?);
    let mut is_free = vec![false; (size / 4096) as usize];
    for line in std::fs::read_to_string(free)?.lines().filter(|l| !l.is_empty()) {
        let (first, last) = line.split_once(' ').context("not `first last`")?;
        is_free[first.parse()?..=last.parse()?].fill(true);
    }
    let at = per_granule(|granule| {
        let (mut all, mut live) = (Stored::default(), Stored::default());
        let mut zstd = compressor()?;
        let (mut block, mut of_base) = (vec![0u8; granule as usize], vec![0u8; granule as usize]);
        let (mut free_written, mut live_changed) = (0u64, 0u64);
        for index in 0..size / granule {
            let at = index * granule;
            device.read_exact_at(&mut block, at)?;
            of_base.fill(0);
            if at < base_size {
                let have = granule.min(base_size - at) as usize;
                base.read_exact_at(&mut of_base[..have], at)?;
            }
            if block == of_base {
                continue;
            }
            all.add(&mut zstd, &block)?;
            for page in 0..granule as usize / 4096 {
                let bytes = page * 4096..(page + 1) * 4096;
                let differs = block[bytes.clone()] != of_base[bytes.clone()];
                if !is_free[(at / 4096) as usize + page] {
                    live_changed += if differs { 4096 } else { 0 };
                    continue;
                }
                free_written += if differs && !is_zero(&block[bytes.clone()]) { 4096 } else { 0 };
                // Space that is trimmed when it is freed would read as zeros.
                block[bytes].fill(0);
            }
            if block != of_base {
                live.add(&mut zstd, &block)?;
            }
        }
        Ok(json!({ "differs_from_base": all.json(), "without_free_blocks": live.json(),
                   "free_but_written_bytes": free_written, "live_changed_bytes": live_changed }))
    })?;
    Ok(json!({ "disk_bytes": size, "free_bytes": is_free.iter().filter(|f| **f).count() as u64 * 4096, "at": at }))
}

fn rates(trace: &str) -> Result<Value> {
    let (writes, _) = writes(trace, 0, 0, u64::MAX)?;
    let Some(first) = writes.first() else { return Ok(json!({ "writes": 0 })) };
    let mut per_10s: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
    for w in &writes {
        let bin = per_10s.entry((w.ns - first.ns) / (10 * NS)).or_default();
        bin.0 += w.len;
        bin.1 += 1;
    }
    let most = |secs: u64| {
        let (bytes, count) = most_in(&writes, secs * NS);
        json!({ "bytes_per_s": bytes / secs, "writes_per_s": count / secs })
    };
    let ever: BTreeMap<_, _> = GRANULES.map(|g| (format!("{}k", g >> 10), touched(&writes, g).len() as u64 * g)).into();
    let last = writes[writes.len() - 1].ns;
    let mut most_touched = [0u64; 2];
    let mut from = first.ns;
    while from <= last {
        let (a, b) = (writes.partition_point(|w| w.ns < from), writes.partition_point(|w| w.ns < from + 300 * NS));
        for (most, granule) in most_touched.iter_mut().zip([KIB64, 1 << 20]) {
            *most = (*most).max(touched(&writes[a..b], granule).len() as u64 * granule);
        }
        from += 5 * NS;
    }
    Ok(json!({
        "writes": writes.len(),
        "written_bytes": writes.iter().map(|w| w.len).sum::<u64>(),
        "ever_touched_bytes": ever,
        "most_touched_in_300s_bytes": { "64k": most_touched[0], "1024k": most_touched[1] },
        "first_ns": first.ns,
        "most_in": { "1s": most(1), "10s": most(10), "60s": most(60) },
        "per_10s_bytes_writes": per_10s.iter().map(|(bin, (bytes, count))| json!([bin, bytes, count])).collect::<Vec<_>>(),
    }))
}

fn precopy(trace: &str, end: u64, mib_per_s: u64, budget_ms: u64, saves: &[String]) -> Result<Value> {
    const MOST_ROUNDS: usize = 64;
    let (writes, _) = writes(trace, 0, 0, u64::MAX)?;
    let rate = mib_per_s << 20;
    let dirty_between = |from: u64, to: u64| {
        let (first, last) = (writes.partition_point(|w| w.ns <= from), writes.partition_point(|w| w.ns <= to));
        touched(&writes[first..last], KIB64).len() as u64 * KIB64
    };
    let mut out = Vec::new();
    for save in saves {
        let (from, at) = save.split_once(':').context("not from:at")?;
        let (from, at): (u64, u64) = (from.parse()?, at.parse()?);
        let first_set = dirty_between(from, at);
        let (mut dirty, mut now, mut rounds, mut copied) = (first_set, at, 0, 0u64);
        while dirty > rate * budget_ms / 1000 && rounds < MOST_ROUNDS {
            let took = (u128::from(dirty) * u128::from(NS) / u128::from(rate)) as u64;
            copied += dirty;
            dirty = dirty_between(now, now + took);
            now += took;
            rounds += 1;
        }
        out.push(json!({ "at_ns": at, "first_set_bytes": first_set, "copied_bytes": copied + dirty, "rounds": rounds,
                         "copy_ms": (now - at) / 1_000_000, "pause_ms": dirty as f64 * 1000.0 / rate as f64, "converged": dirty <= rate * budget_ms / 1000, "past_the_trace": now > end }));
    }
    Ok(json!({ "mib_per_s": mib_per_s, "budget_ms": budget_ms, "saves": out }))
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let text: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = match text[..] {
        ["tick", trace, offset, from, to, device] => tick(trace, offset.parse()?, from.parse()?, to.parse()?, device)?,
        ["disk", device, base, free] => disk(device, base, free)?,
        ["rates", trace] => rates(trace)?,
        ["precopy", trace, end, rate, budget, ..] => precopy(trace, end.parse()?, rate.parse()?, budget.parse()?, &args[5..])?,
        _ => bail!("see the top of exp33_blocks.rs"),
    };
    println!("{out}");
    Ok(())
}
