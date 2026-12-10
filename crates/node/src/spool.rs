//! What Executions print, on the server's disk, within a hard bound (ADR 0026).
//!
//! `<state dir>/output/<Execution id>/` holds one Execution's two streams and small files. This
//! process is the only writer there, and it counts in memory: room is taken before the bytes are
//! written and given back only after they are gone. The count is made anew from the disk at
//! every start.
//!
//! A command never waits for room to free up, is never killed and is not refused for lack of it:
//! what does not fit is dropped, and the stream is marked cut from there on. Room is made by
//! evicting output of Executions that have ended and whose end Control has recorded, the oldest
//! of a Sandbox first.

use anyhow::{Context, Result};
use ortam_proto::NodeExecStatusResp;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};
use tracing::{info, warn};
use uuid::Uuid;

/// What is kept of each stream.
const MAX_STREAM_BYTES: u64 = 64 * 1024 * 1024;

/// How much output one node keeps, of running and ended Executions together.
///
/// Up to `floor` bytes are each Sandbox's own. What a Sandbox holds beyond them comes out of
/// `shared`. So the streams are never more than `sandboxes * floor + shared`. An Execution's
/// other files and the rounding to disk blocks are under 32 KiB, and there are at most
/// `sandboxes * executions` of those.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub floor: u64,
    pub shared: u64,
    /// The most bytes one Sandbox holds.
    pub sandbox: u64,
    /// The most Executions one Sandbox has output of.
    pub executions: usize,
    /// The most Sandboxes that have output.
    pub sandboxes: usize,
    /// What output leaves free on the disk it is on, for everything else there.
    pub left_free: u64,
}

impl Limits {
    /// The limits of a node with `slots` VM slots: every VM that can run has its floor.
    pub fn for_slots(slots: u32) -> Self {
        Self {
            floor: 8 << 20,
            shared: 4 << 30,
            sandbox: 512 << 20,
            executions: 100,
            sandboxes: 256.max(slots as usize),
            left_free: 1 << 30,
        }
    }

    pub fn max_bytes(&self) -> u64 {
        self.sandboxes as u64 * self.floor + self.shared
    }
}

/// One run of a Sandbox's VM: its cluster epoch and generation.
pub type Activation = (i64, i64);

/// Whose Execution it is and in which activation it runs. `active/<Execution id>.json` while
/// this process runs it, and `unknown.json` in its spool once its end cannot be seen here.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Marker {
    exec_id: Uuid,
    sandbox_id: Uuid,
    cluster_epoch: i64,
    generation: i64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum State {
    /// Being launched or running: this process writes its output.
    Live,
    /// It may run in this activation, and this process does not see its end.
    Unknown(Activation),
    Ended(SystemTime),
}

/// What Control has yet to be told of an Execution's end.
#[derive(Debug)]
enum Report {
    Nothing,
    Completion(NodeExecStatusResp),
    /// What should say it cannot be read. It is kept, with its spool, for an operator.
    Unreadable,
}

#[derive(Debug)]
struct Entry {
    bytes: u64,
    state: State,
    report: Report,
    /// Its writer may have its files open.
    open: bool,
    /// Its files are being removed. It takes no more output, and its room is free only once
    /// they are gone and closed.
    removing: bool,
    gone: bool,
}

impl Entry {
    fn live() -> Self {
        Self { bytes: 0, state: State::Live, report: Report::Nothing, open: true, removing: false, gone: false }
    }

    /// When it ended, if it may be evicted: it does not run, and Control knows.
    fn evictable(&self) -> Option<SystemTime> {
        match (&self.state, &self.report) {
            (State::Ended(at), Report::Nothing) if !self.removing && !self.open => Some(*at),
            _ => None,
        }
    }
}

/// One Sandbox's output. `bytes` is the sum over `entries`.
#[derive(Debug, Default)]
struct Held {
    bytes: u64,
    entries: BTreeMap<Uuid, Entry>,
}

impl Held {
    /// The entry that ended first among those that may be evicted and that `only` lets through.
    fn oldest(&self, only: impl Fn(&Uuid, &Entry) -> bool) -> Option<Uuid> {
        let evictable = self.entries.iter().filter_map(|(id, e)| e.evictable().filter(|_| only(id, e)).map(|at| (at, *id)));
        evictable.min().map(|(_, id)| id)
    }

    /// The oldest output that another Sandbox may take the room of: the newest that together
    /// are within the floor stay.
    fn oldest_beyond(&self, floor: u64) -> Option<Uuid> {
        let mut ended: Vec<_> = self
            .entries
            .iter()
            .filter_map(|(id, e)| match e.state {
                State::Ended(at) if !e.removing => Some((at, *id, e.bytes)),
                _ => None,
            })
            .collect();
        ended.sort_by(|a, b| b.cmp(a));
        let mut kept = 0;
        let stay: Vec<Uuid> = ended
            .iter()
            .take_while(|(_, _, bytes)| {
                kept += bytes;
                kept <= floor
            })
            .map(|(_, id, _)| *id)
            .collect();
        self.oldest(|id, e| e.bytes > 0 && !stay.contains(id))
    }
}

#[derive(Debug, Default)]
struct Book {
    sandboxes: BTreeMap<Uuid, Held>,
    /// Ends are in the order they came, whatever the clock does.
    last_end: Option<SystemTime>,
}

impl Book {
    fn entry(&mut self, exec_id: Uuid) -> Option<&mut Entry> {
        self.sandboxes.values_mut().find_map(|held| held.entries.get_mut(&exec_id))
    }

    fn entry_of(&mut self, sandbox_id: Uuid, exec_id: Uuid) -> Option<&mut Entry> {
        self.sandboxes.get_mut(&sandbox_id)?.entries.get_mut(&exec_id)
    }

    fn insert(&mut self, sandbox_id: Uuid, exec_id: Uuid, entry: Entry) {
        let held = self.sandboxes.entry(sandbox_id).or_default();
        held.bytes += entry.bytes;
        held.entries.insert(exec_id, entry);
    }

    fn add(&mut self, sandbox_id: Uuid, exec_id: Uuid, bytes: u64) {
        if let Some(held) = self.sandboxes.get_mut(&sandbox_id) {
            if let Some(entry) = held.entries.get_mut(&exec_id) {
                entry.bytes += bytes;
                held.bytes += bytes;
            }
        }
    }

    fn give_back(&mut self, sandbox_id: Uuid, exec_id: Uuid, bytes: u64) {
        if let Some(held) = self.sandboxes.get_mut(&sandbox_id) {
            if let Some(entry) = held.entries.get_mut(&exec_id) {
                entry.bytes -= bytes;
                held.bytes -= bytes;
            }
        }
    }

    /// When an Execution that ends now has ended.
    fn next_end(&mut self) -> SystemTime {
        let now = SystemTime::now();
        // Far enough apart for any filesystem's clock.
        let at = self.last_end.map_or(now, |last| now.max(last + Duration::from_micros(1)));
        self.last_end = Some(at);
        at
    }

    fn ended(&mut self, exec_id: Uuid, at: SystemTime, status: NodeExecStatusResp) {
        if let Some(entry) = self.entry(exec_id) {
            entry.state = State::Ended(at);
            entry.report = Report::Completion(status);
        }
    }

    fn remove(&mut self, sandbox_id: Uuid, exec_id: Uuid) {
        if let Some(held) = self.sandboxes.get_mut(&sandbox_id) {
            if let Some(entry) = held.entries.remove(&exec_id) {
                held.bytes -= entry.bytes;
            }
            if held.entries.is_empty() {
                self.sandboxes.remove(&sandbox_id);
            }
        }
    }

    /// How many more bytes `sandbox_id` may hold as things are.
    fn room(&self, limits: &Limits, sandbox_id: Uuid) -> u64 {
        let own = self.sandboxes.get(&sandbox_id).map_or(0, |held| held.bytes);
        let shared: u64 = self.sandboxes.values().map(|held| held.bytes.saturating_sub(limits.floor)).sum();
        let on_the_node = limits.floor.saturating_sub(own) + limits.shared.saturating_sub(shared);
        on_the_node.min(limits.sandbox.saturating_sub(own))
    }

    /// The next spool to evict so that `sandbox_id` can hold `want` more bytes. `None`: there
    /// is the room, or there is nothing to evict for it.
    ///
    /// A Sandbox at its own limit makes the room itself. When the shared room is used up, it
    /// comes from the Sandbox that holds the most, if that is more than the Sandbox in need
    /// holds; what that one has within the floor stays. Otherwise the Sandbox in need makes it
    /// itself.
    fn byte_victim(&self, limits: &Limits, sandbox_id: Uuid, want: u64) -> Option<(Uuid, Uuid)> {
        let room = self.room(limits, sandbox_id);
        if room >= want {
            return None;
        }
        let own = self.sandboxes.get(&sandbox_id)?;
        let own_oldest = || own.oldest(|_, e| e.bytes > 0).map(|id| (sandbox_id, id));
        let own_limit = limits.sandbox.saturating_sub(own.bytes);
        if own_limit < want {
            if let Some(victim) = own_oldest() {
                return Some(victim);
            }
            if room >= own_limit {
                return None;
            }
        }
        let mut heavier: Vec<_> =
            self.sandboxes.iter().filter(|(_, held)| held.bytes > own.bytes.max(limits.floor)).collect();
        heavier.sort_by_key(|(_, held)| std::cmp::Reverse(held.bytes));
        heavier.into_iter().find_map(|(id, held)| Some((*id, held.oldest_beyond(limits.floor)?))).or_else(own_oldest)
    }

    fn may_launch(&self, limits: &Limits, sandbox_id: Uuid) -> bool {
        match self.sandboxes.get(&sandbox_id) {
            Some(held) => held.entries.len() < limits.executions,
            None => self.sandboxes.len() < limits.sandboxes,
        }
    }

    /// The next spool to evict so that an Execution of `sandbox_id` can be launched: its own
    /// oldest, or, for a Sandbox without output, that of another.
    fn launch_victim(&self, sandbox_id: Uuid) -> Option<(Uuid, Uuid)> {
        match self.sandboxes.get(&sandbox_id) {
            Some(held) => held.oldest(|_, _| true).map(|id| (sandbox_id, id)),
            None => self.unused_victim(),
        }
    }

    /// The next spool to evict so that fewer Sandboxes have output: of the one whose last
    /// Execution ended first.
    fn unused_victim(&self) -> Option<(Uuid, Uuid)> {
        let unused = self.sandboxes.iter().filter_map(|(id, held)| {
            let ends = held.entries.values().map(Entry::evictable).collect::<Option<Vec<_>>>()?;
            Some((ends.into_iter().max()?, *id))
        });
        let (_, id) = unused.min()?;
        self.sandboxes[&id].oldest(|_, _| true).map(|exec_id| (id, exec_id))
    }
}

fn ensure_dir_0700(path: &Path) -> Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true).mode(0o700);
    b.create(path).with_context(|| format!("create dir {}", path.display()))?;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    Ok(())
}

fn create_file_0600(path: &Path) -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("create 0600 file {}", path.display()))
}

/// Writes a small file whole or not at all, into a directory that is there: one that is being
/// removed is not made again.
fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().context("path has no parent")?;
    let tmp = parent.join(format!(".{}.tmp", Uuid::new_v4()));
    let write = || {
        let mut f = create_file_0600(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        anyhow::Ok(())
    };
    write().inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })?;
    sync_dir(parent);
    Ok(())
}

fn sync_dir(dir: &Path) {
    if let Ok(dir) = std::fs::File::open(dir) {
        let _ = dir.sync_all();
    }
}

/// `done`, or that there was nothing to do it to.
fn if_there(done: std::io::Result<()>, path: &Path) -> Result<()> {
    match done {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e).with_context(|| format!("remove {}", path.display())),
        _ => Ok(()),
    }
}

fn remove_file(path: &Path) -> Result<()> {
    if_there(std::fs::remove_file(path), path)
}

/// A stream's size, and whether it was cut: a stream that takes no more is made read-only.
/// That needs no room on a full disk, and outlives this process. One that is not there is empty.
fn stream_on_disk(dir: &Path, stream: &str) -> Result<(u64, bool)> {
    let path = dir.join(stream);
    match std::fs::metadata(&path) {
        Ok(m) => Ok((m.len(), m.permissions().mode() & 0o200 == 0)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((0, false)),
        Err(e) => Err(e).with_context(|| format!("look at {}", path.display())),
    }
}

/// What others may still write to the disk that `dir` is on.
fn free_on_disk(dir: &Path) -> Result<u64> {
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes())?;
    let mut fs = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `path` is a NUL-terminated string and `fs` is written by the call before it is read.
    if unsafe { libc::statvfs(path.as_ptr(), fs.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("statvfs {}", dir.display()));
    }
    // SAFETY: statvfs returned 0, so it filled `fs`.
    let fs = unsafe { fs.assume_init() };
    Ok(u64::from(fs.f_bavail) * u64::from(fs.f_frsize))
}

/// What is known of an Execution whose end this process did not see.
fn status_on_disk(dir: &Path, exec_id: Uuid, outcome: &str) -> Result<NodeExecStatusResp> {
    let (stdout_bytes, stdout_truncated) = stream_on_disk(dir, "stdout")?;
    let (stderr_bytes, stderr_truncated) = stream_on_disk(dir, "stderr")?;
    Ok(NodeExecStatusResp {
        exec_id,
        finished: true,
        outcome: Some(outcome.into()),
        exit_code: None,
        stdout_bytes,
        stderr_bytes,
        stdout_truncated,
        stderr_truncated,
    })
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

fn there(path: &Path) -> Result<bool> {
    path.try_exists().with_context(|| format!("look at {}", path.display()))
}

/// A file or directory that was being written or removed when its process died.
fn left_over(name: &std::ffi::OsStr) -> bool {
    name.as_encoded_bytes().starts_with(b".")
}

/// The node's Execution output.
pub struct Spools {
    root: PathBuf,
    limits: Limits,
    book: Mutex<Book>,
    /// Held while spools are evicted or removed, one at a time. Taken before `book`.
    evicting: Arc<tokio::sync::Mutex<()>>,
    /// Read-locked while a reader has streams open. A spool that was renamed away is open in no
    /// reader once this was write-locked.
    reading: RwLock<()>,
}

impl Spools {
    /// Counts what is on the disk. `survived`: the activations whose VMs run. An Execution that
    /// was running when the last process ended is reported to Control: `unknown` if its VM
    /// survived, so that it goes on counting as live there, and else `machine_lost`.
    pub fn open(root: PathBuf, limits: Limits, survived: &BTreeMap<Uuid, Activation>) -> Result<Arc<Self>> {
        let active = root.join("active");
        ensure_dir_0700(&root)?;
        ensure_dir_0700(&active)?;
        let spools = Arc::new(Self {
            root,
            limits,
            book: Mutex::default(),
            evicting: Arc::default(),
            reading: RwLock::default(),
        });
        for dir in [&spools.root, &active] {
            for ent in std::fs::read_dir(dir)? {
                let ent = ent?;
                if left_over(&ent.file_name()) {
                    let path = ent.path();
                    let removed = if path.is_dir() { std::fs::remove_dir_all(&path) } else { std::fs::remove_file(&path) };
                    if_there(removed, &path)?;
                }
            }
        }
        // Ends recorded from here on come after those on the disk.
        for ent in std::fs::read_dir(&spools.root)? {
            let finished = std::fs::metadata(ent?.path().join("finished")).and_then(|m| m.modified());
            let mut book = spools.book.lock().unwrap();
            book.last_end = book.last_end.max(finished.ok());
        }
        for ent in std::fs::read_dir(&active)? {
            let path = ent?.path();
            let reconciled = match read_json::<Marker>(&path) {
                Some(marker) => spools.reconcile_orphan(&path, &marker, survived),
                None => Err(anyhow::anyhow!("its marker cannot be read")),
            };
            match reconciled {
                Ok(()) => info!(marker = %path.display(), "reconciled an Execution that ran when the node stopped"),
                Err(e) => warn!(marker = %path.display(), "reconciling an Execution that ran when the node stopped failed: {e:#}"),
            }
        }
        for ent in std::fs::read_dir(&spools.root)? {
            let ent = ent?;
            let id = ent.file_name().to_str().and_then(|name| Uuid::parse_str(name).ok());
            if let Some(exec_id) = id {
                spools.count(exec_id)?;
            }
        }
        // A node with fewer VM slots than before may have the output of too many Sandboxes.
        loop {
            let victim = {
                let book = spools.book.lock().unwrap();
                (book.sandboxes.len() > limits.sandboxes).then(|| book.unused_victim()).flatten()
            };
            let Some(victim) = victim else { break };
            if spools.evict(victim, victim.0) {
                spools.book.lock().unwrap().remove(victim.0, victim.1);
            }
        }
        let (sandboxes, executions, bytes) = spools.usage();
        info!(sandboxes, executions, bytes, max_bytes = limits.max_bytes(), "Execution output on this node");
        Ok(spools)
    }

    /// Turns the marker of an Execution that ran when the last process ended into a completion
    /// for Control. Interrupted anywhere, it does the same at the next start.
    fn reconcile_orphan(&self, marker_path: &Path, marker: &Marker, survived: &BTreeMap<Uuid, Activation>) -> Result<()> {
        let dir = self.dir(marker.exec_id);
        if !there(&dir)? {
            return remove_file(marker_path);
        }
        let pending = dir.join("pending_complete.json");
        let told = read_json::<NodeExecStatusResp>(&pending);
        let end_known = told.as_ref().is_some_and(|told| told.outcome.as_deref() != Some("unknown"));
        let runs = survived.get(&marker.sandbox_id) == Some(&(marker.cluster_epoch, marker.generation));
        if !end_known && (told.is_some() || !there(&pending)?) {
            let status = status_on_disk(&dir, marker.exec_id, if runs { "unknown" } else { "machine_lost" })?;
            let at = self.book.lock().unwrap().next_end();
            self.keep_completion(&status, at)?;
        }
        if runs && !end_known {
            std::fs::rename(marker_path, dir.join("unknown.json"))?;
            sync_dir(&dir);
            return Ok(());
        }
        remove_file(marker_path)
    }

    /// Takes a spool found on the disk into the book. What may be there and cannot be looked at
    /// is not taken for absent.
    fn count(&self, exec_id: Uuid) -> Result<()> {
        let dir = self.dir(exec_id);
        let (pending, unknown, active) = (dir.join("pending_complete.json"), dir.join("unknown.json"), self.marker_path(exec_id));
        let marked = there(&unknown)? || there(&active)?;
        let marker = read_json::<Marker>(&unknown).or_else(|| read_json(&active));
        let mut report = match (there(&pending)?, read_json::<NodeExecStatusResp>(&pending)) {
            (false, _) => Report::Nothing,
            (true, Some(status)) => Report::Completion(status),
            (true, None) => Report::Unreadable,
        };
        let sandbox_id = dir.join("sandbox_id");
        if !there(&sandbox_id)? && !marked && matches!(report, Report::Nothing) {
            // A launch that was interrupted before it said whose it is: nothing is in it yet.
            return if_there(std::fs::remove_dir_all(&dir), &dir);
        }
        for ent in std::fs::read_dir(&dir)? {
            let ent = ent?;
            if left_over(&ent.file_name()) {
                remove_file(&ent.path())?;
            }
        }
        let owner = std::fs::read_to_string(&sandbox_id).ok().and_then(|id| Uuid::parse_str(id.trim()).ok());
        let owner = owner.or(marker.as_ref().map(|m| m.sandbox_id));
        if owner.is_none() || (marked && marker.is_none()) {
            report = Report::Unreadable;
        }
        let end_known = matches!(&report, Report::Completion(status) if status.outcome.as_deref() != Some("unknown"));
        let mut book = self.book.lock().unwrap();
        let state = match marker {
            Some(m) if !end_known => State::Unknown((m.cluster_epoch, m.generation)),
            _ => {
                let at = ["finished", "stdout"].iter().find_map(|f| std::fs::metadata(dir.join(f)).ok()?.modified().ok());
                State::Ended(at.unwrap_or(SystemTime::UNIX_EPOCH))
            }
        };
        let bytes = stream_on_disk(&dir, "stdout")?.0 + stream_on_disk(&dir, "stderr")?.0;
        book.insert(owner.unwrap_or_default(), exec_id, Entry { bytes, state, report, open: false, removing: false, gone: false });
        Ok(())
    }

    fn dir(&self, exec_id: Uuid) -> PathBuf {
        self.root.join(exec_id.to_string())
    }

    fn marker_path(&self, exec_id: Uuid) -> PathBuf {
        self.root.join("active").join(format!("{exec_id}.json"))
    }

    /// Sandboxes with output, Executions with output, and bytes of it.
    pub fn usage(&self) -> (usize, usize, u64) {
        let book = self.book.lock().unwrap();
        let held = || book.sandboxes.values();
        (held().count(), held().map(|h| h.entries.len()).sum(), held().map(|h| h.bytes).sum())
    }

    /// Makes the spool of an Execution that is about to be launched, and marks it as one that
    /// may run.
    pub async fn begin(self: &Arc<Self>, exec_id: Uuid, sandbox_id: Uuid, activation: Activation) -> Result<Spool> {
        let entered = self.enter(&mut self.book.lock().unwrap(), exec_id, sandbox_id)?;
        let evicting = match entered {
            true => None,
            false => Some(self.evicting.clone().lock_owned().await),
        };
        let spools = self.clone();
        tokio::task::spawn_blocking(move || {
            if evicting.is_some() {
                spools.enter_evicting(exec_id, sandbox_id)?;
            }
            drop(evicting);
            spools.make(exec_id, sandbox_id, activation)
        })
        .await?
    }

    /// Enters a new Execution into the book; `false` when there are too many of them.
    fn enter(&self, book: &mut Book, exec_id: Uuid, sandbox_id: Uuid) -> Result<bool> {
        anyhow::ensure!(book.entry(exec_id).is_none(), "Execution {exec_id} was launched before");
        let enters = book.may_launch(&self.limits, sandbox_id);
        if enters {
            book.insert(sandbox_id, exec_id, Entry::live());
        }
        Ok(enters)
    }

    fn enter_evicting(&self, exec_id: Uuid, sandbox_id: Uuid) -> Result<()> {
        let mut gone = None;
        loop {
            let victim = {
                let mut book = self.book.lock().unwrap();
                // What was evicted makes room for this one before anyone else sees it.
                if let Some((sandbox_id, exec_id)) = gone.take() {
                    book.remove(sandbox_id, exec_id);
                }
                if self.enter(&mut book, exec_id, sandbox_id)? {
                    return Ok(());
                }
                // Control has at most 30 of a Sandbox's Executions live, and every VM slot has
                // room for its Sandbox. So what cannot be evicted is here in such numbers only
                // when the answers to completions keep getting lost.
                book.launch_victim(sandbox_id).context("this node keeps the ends of too many Executions that Control has not recorded")?
            };
            gone = self.evict(victim, sandbox_id).then_some(victim);
        }
    }

    fn make(self: &Arc<Self>, exec_id: Uuid, sandbox_id: Uuid, activation: Activation) -> Result<Spool> {
        // From here on, dropping the spool removes it again.
        let mut spool =
            Spool { spools: self.clone(), exec_id, sandbox_id, activation, stage: Stage::Launching, stdout: None, stderr: None };
        let dir = self.dir(exec_id);
        std::fs::DirBuilder::new().mode(0o700).create(&dir).with_context(|| format!("create dir {}", dir.display()))?;
        write_atomic_0600(&dir.join("sandbox_id"), sandbox_id.to_string().as_bytes())?;
        let stream = |name| anyhow::Ok(Some(Stream { file: create_file_0600(&dir.join(name))?, bytes: 0, cut: false }));
        spool.stdout = stream("stdout")?;
        spool.stderr = stream("stderr")?;
        let marker = Marker { exec_id, sandbox_id, cluster_epoch: activation.0, generation: activation.1 };
        write_atomic_0600(&self.marker_path(exec_id), &serde_json::to_vec(&marker)?)?;
        Ok(spool)
    }

    /// Takes room for up to `want` more bytes of output, evicting for it, and says for how many.
    async fn take(self: &Arc<Self>, sandbox_id: Uuid, exec_id: Uuid, want: u64) -> u64 {
        if let Some(taken) = self.take_at_once(sandbox_id, exec_id, want) {
            return taken;
        }
        let evicting = self.evicting.clone().lock_owned().await;
        let spools = self.clone();
        let taken = tokio::task::spawn_blocking(move || {
            let _evicting = evicting;
            spools.take_evicting(sandbox_id, exec_id, want)
        });
        taken.await.unwrap_or(0)
    }

    /// `None` when there is not room for all of `want`.
    fn take_at_once(&self, sandbox_id: Uuid, exec_id: Uuid, want: u64) -> Option<u64> {
        let mut book = self.book.lock().unwrap();
        if book.entry_of(sandbox_id, exec_id).is_none_or(|e| e.removing) {
            return Some(0);
        }
        if book.room(&self.limits, sandbox_id) < want {
            return None;
        }
        book.add(sandbox_id, exec_id, want);
        Some(want)
    }

    fn take_evicting(&self, sandbox_id: Uuid, exec_id: Uuid, want: u64) -> u64 {
        let (mut taken, mut gone) = (0, None);
        loop {
            let victim = {
                let mut book = self.book.lock().unwrap();
                // What was evicted makes room for this one before anyone else sees it.
                if let Some((sandbox_id, exec_id)) = gone.take() {
                    book.remove(sandbox_id, exec_id);
                }
                if book.entry_of(sandbox_id, exec_id).is_none_or(|e| e.removing) {
                    book.give_back(sandbox_id, exec_id, taken);
                    return 0;
                }
                let more = (want - taken).min(book.room(&self.limits, sandbox_id));
                book.add(sandbox_id, exec_id, more);
                taken += more;
                let Some(victim) = book.byte_victim(&self.limits, sandbox_id, want - taken) else { return taken };
                victim
            };
            gone = self.evict(victim, sandbox_id).then_some(victim);
        }
    }

    /// Removes a spool to make room for `needed_by`, and says whether it is gone: the caller
    /// takes it out of the book. One that cannot be removed keeps its room and is not tried
    /// again before the next start. Only with `evicting` held.
    fn evict(&self, (sandbox_id, exec_id): (Uuid, Uuid), needed_by: Uuid) -> bool {
        let bytes = {
            let mut book = self.book.lock().unwrap();
            let Some(entry) = book.entry_of(sandbox_id, exec_id) else { return false };
            entry.removing = true;
            entry.bytes
        };
        match self.remove_spool(exec_id) {
            Ok(()) => info!(%sandbox_id, %exec_id, bytes, %needed_by, "evicted the output of an ended Execution to make room"),
            Err(e) => {
                warn!(%sandbox_id, %exec_id, bytes, "evicting the output of an ended Execution failed, its room stays taken: {e:#}");
                return false;
            }
        }
        true
    }

    /// Removes a spool's files, at once for anyone who looks. When this returns, nobody but
    /// their writer has them open.
    fn remove_spool(&self, exec_id: Uuid) -> Result<()> {
        remove_file(&self.marker_path(exec_id))?;
        let (dir, away) = (self.dir(exec_id), self.root.join(format!(".{exec_id}.gone")));
        if_there(std::fs::rename(&dir, &away), &dir)?;
        drop(self.reading.write().unwrap());
        // A writer that looked the directory up before it was renamed may still put one of its
        // small files there.
        let mut removed = std::fs::remove_dir_all(&away);
        for _ in 0..3 {
            if removed.as_ref().is_err_and(|e| e.kind() == std::io::ErrorKind::DirectoryNotEmpty) {
                removed = std::fs::remove_dir_all(&away);
            }
        }
        if_there(removed, &away)
    }

    /// Takes no more output of a Sandbox, whose output is about to be removed.
    pub fn doom(&self, sandbox_id: Uuid) {
        if let Some(held) = self.book.lock().unwrap().sandboxes.get_mut(&sandbox_id) {
            held.entries.values_mut().for_each(|e| e.removing = true);
        }
    }

    /// Removes all output of a Sandbox.
    pub async fn remove_sandbox(self: &Arc<Self>, sandbox_id: Uuid) -> Result<()> {
        self.doom(sandbox_id);
        let evicting = self.evicting.clone().lock_owned().await;
        let spools = self.clone();
        tokio::task::spawn_blocking(move || {
            let _evicting = evicting;
            spools.remove_all_of(sandbox_id)
        })
        .await?
    }

    fn remove_all_of(&self, sandbox_id: Uuid) -> Result<()> {
        let ids: Vec<Uuid> = {
            let book = self.book.lock().unwrap();
            book.sandboxes.get(&sandbox_id).map(|held| held.entries.keys().copied().collect()).unwrap_or_default()
        };
        for exec_id in ids {
            self.remove_spool(exec_id)?;
            let mut book = self.book.lock().unwrap();
            let Some(entry) = book.entry_of(sandbox_id, exec_id) else { continue };
            entry.gone = true;
            // A writer gives the room back itself, when it has closed the files.
            if !entry.open {
                book.remove(sandbox_id, exec_id);
            }
        }
        Ok(())
    }

    /// Runs `read` with an Execution's two streams; `None` when they are not there. Room is not
    /// made anywhere meanwhile, so `read` must not wait for anything but the disk.
    pub fn with_streams<T>(&self, exec_id: Uuid, read: impl FnOnce(&std::fs::File, &std::fs::File) -> Result<T>) -> Result<Option<T>> {
        let _reading = self.reading.read().unwrap();
        let open = |stream| {
            let path = self.dir(exec_id).join(stream);
            match std::fs::File::open(&path) {
                Ok(f) => Ok(Some(f)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e).with_context(|| format!("open {}", path.display())),
            }
        };
        let (Some(stdout), Some(stderr)) = (open("stdout")?, open("stderr")?) else { return Ok(None) };
        let answer = read(&stdout, &stderr);
        drop((stdout, stderr));
        answer.map(Some)
    }

    /// Whether nothing more is written to an Execution's streams.
    pub fn finished(&self, exec_id: Uuid) -> Result<bool> {
        if self.book.lock().unwrap().entry(exec_id).is_some_and(|e| matches!(e.state, State::Ended(_))) {
            return Ok(true);
        }
        there(&self.dir(exec_id).join("finished"))
    }

    /// The completions Control has yet to record.
    pub fn unreported(&self) -> Vec<NodeExecStatusResp> {
        let book = self.book.lock().unwrap();
        let entries = book.sandboxes.values().flat_map(|held| held.entries.values());
        entries
            .filter_map(|e| match &e.report {
                Report::Completion(status) if !e.removing => Some(status.clone()),
                _ => None,
            })
            .collect()
    }

    /// Control has recorded `reported`, or never will.
    pub fn reported(&self, reported: &NodeExecStatusResp) {
        let exec_id = reported.exec_id;
        // `None` when there is other news by now.
        let settles = |book: &mut Book| {
            let entry = book.entry(exec_id)?;
            let this = matches!(&entry.report, Report::Completion(status) if status.outcome == reported.outcome);
            (this && !entry.removing).then_some(entry.state)
        };
        let Some(state) = settles(&mut self.book.lock().unwrap()) else { return };
        let dir = self.dir(exec_id);
        let markers = match state {
            State::Unknown(_) => Ok(()),
            _ => remove_file(&self.marker_path(exec_id)).and_then(|()| remove_file(&dir.join("unknown.json"))),
        };
        if let Err(e) = markers.and_then(|()| remove_file(&dir.join("pending_complete.json"))) {
            warn!(%exec_id, "a completion that Control has recorded stays on the disk and is sent again: {e:#}");
            return;
        }
        let mut book = self.book.lock().unwrap();
        if settles(&mut book).is_some() {
            if let Some(entry) = book.entry(exec_id) {
                entry.report = Report::Nothing;
            }
        }
    }

    /// Ends the Executions whose end could not be seen here and whose activation does not run
    /// here any more: their VM is gone, and Control, which counts them as live, is to be told.
    /// `running` is asked after the Executions were looked up, so that none is missing from it
    /// that was started meanwhile. Waits for the disk.
    pub fn settle(&self, running: impl FnOnce() -> BTreeMap<Uuid, Activation>) {
        let (mut unknown, mut ends) = (Vec::new(), Vec::new());
        for (sandbox_id, held) in &self.book.lock().unwrap().sandboxes {
            for (exec_id, e) in held.entries.iter().filter(|(_, e)| !e.removing) {
                match (e.state, &e.report) {
                    (State::Unknown(_), Report::Unreadable) => {}
                    (State::Unknown(activation), _) => unknown.push((*sandbox_id, *exec_id, activation)),
                    (State::Ended(at), Report::Completion(status)) => ends.push((at, status.clone())),
                    _ => {}
                }
            }
        }
        // What a full disk did not take at the end of an Execution is tried again.
        for (at, status) in ends {
            let marker = self.marker_path(status.exec_id);
            if marker.exists() && self.keep_completion(&status, at).is_ok() {
                let _ = remove_file(&marker);
            }
        }
        if unknown.is_empty() {
            return;
        }
        let running = running();
        for (sandbox_id, exec_id, activation) in unknown {
            if running.get(&sandbox_id) == Some(&activation) {
                continue;
            }
            let at = self.book.lock().unwrap().next_end();
            let ended = status_on_disk(&self.dir(exec_id), exec_id, "machine_lost").and_then(|status| {
                self.keep_completion(&status, at)?;
                Ok(status)
            });
            match ended {
                Ok(status) => self.book.lock().unwrap().ended(exec_id, at, status),
                Err(e) => warn!(%exec_id, "the end of an Execution could not be written, will try again: {e:#}"),
            }
        }
    }

    fn keep_completion(&self, status: &NodeExecStatusResp, at: SystemTime) -> Result<()> {
        let dir = self.dir(status.exec_id);
        // Empty, so that it needs no room on a full disk. Its time keeps the order of ends.
        let finished = create_file_0600(&dir.join("finished")).and_then(|f| Ok(f.set_modified(at)?));
        write_atomic_0600(&dir.join("pending_complete.json"), &serde_json::to_vec(status)?)?;
        finished
    }
}

struct Stream {
    file: std::fs::File,
    bytes: u64,
    cut: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Which {
    Stdout,
    Stderr,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Stage {
    Launching,
    /// The guest may have been asked to run it.
    Sent,
    Ended,
}

/// The spool of an Execution this process launches and runs: its only writer.
///
/// Dropped before the Execution was sent to the guest, it removes what it made. Dropped after
/// that without its end, the Execution may run unseen, and its spool is kept as that.
pub struct Spool {
    spools: Arc<Spools>,
    exec_id: Uuid,
    sandbox_id: Uuid,
    activation: Activation,
    stage: Stage,
    stdout: Option<Stream>,
    stderr: Option<Stream>,
}

impl Spool {
    /// The guest may run it from here on.
    pub fn sent(&mut self) {
        self.stage = Stage::Sent;
    }

    /// Writes what there is room for; the stream's size by now, and whether it was cut. A cut
    /// stream takes no more, also when there is room again: what is kept is its beginning.
    /// What cannot be written is dropped like what there is no room for.
    pub async fn append(&mut self, which: Which, data: &[u8]) -> (u64, bool) {
        let (spools, sandbox_id, exec_id) = (&self.spools, self.sandbox_id, self.exec_id);
        let stream = match which {
            Which::Stdout => &mut self.stdout,
            Which::Stderr => &mut self.stderr,
        };
        let Some(stream) = stream else { return (0, true) };
        if stream.cut || data.is_empty() {
            return (stream.bytes, stream.cut);
        }
        let want = (data.len() as u64).min(MAX_STREAM_BYTES.saturating_sub(stream.bytes));
        let disk_is_full = want > 0 && free_on_disk(&spools.root).is_ok_and(|free| free < spools.limits.left_free + want);
        let taken = if want > 0 && !disk_is_full { spools.take(sandbox_id, exec_id, want).await } else { 0 };
        let cut = |file: &std::fs::File| file.set_permissions(std::fs::Permissions::from_mode(0o400)).is_ok();
        // Before anything is dropped: if this process dies meanwhile, the next one knows.
        let mut marked = taken < data.len() as u64 && cut(&stream.file);
        let mut written = 0;
        let mut failed = None;
        while written < taken as usize && failed.is_none() {
            match stream.file.write(&data[written..taken as usize]) {
                Ok(0) => failed = Some(std::io::ErrorKind::WriteZero.into()),
                Ok(n) => written += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => failed = Some(e),
            }
        }
        if failed.is_some() {
            spools.book.lock().unwrap().give_back(sandbox_id, exec_id, taken - written as u64);
            marked = cut(&stream.file);
        }
        stream.bytes += written as u64;
        if written < data.len() {
            stream.cut = true;
            let why = match &failed {
                Some(e) => format!("writing it failed: {e}"),
                None if stream.bytes >= MAX_STREAM_BYTES => "a stream is kept up to that size".into(),
                None if disk_is_full => "the disk is nearly full".into(),
                None => "its Sandbox has no more room for output on this node".into(),
            };
            warn!(%sandbox_id, %exec_id, stream = ?which, bytes = stream.bytes, marked, "output is cut: {why}");
        }
        (stream.bytes, stream.cut)
    }

    /// The Execution has ended. `status` is kept until Control has recorded it. Waits for the
    /// disk.
    pub fn end(mut self, status: &NodeExecStatusResp) {
        (self.stdout, self.stderr) = (None, None);
        let at = self.spools.book.lock().unwrap().next_end();
        match self.spools.keep_completion(status, at) {
            Ok(()) => {
                let _ = remove_file(&self.spools.marker_path(self.exec_id));
            }
            Err(e) => warn!(exec_id = %self.exec_id, "writing how an Execution ended failed, its marker stays: {e:#}"),
        }
        self.stage = Stage::Ended;
        self.spools.book.lock().unwrap().ended(self.exec_id, at, status.clone());
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        // Closed first: the room they take is free only then.
        (self.stdout, self.stderr) = (None, None);
        let (spools, exec_id) = (&self.spools, self.exec_id);
        let removing = {
            let mut book = spools.book.lock().unwrap();
            let Some(entry) = book.entry_of(self.sandbox_id, exec_id) else { return };
            entry.open = false;
            if self.stage == Stage::Sent {
                entry.state = State::Unknown(self.activation);
            }
            if entry.gone && self.stage != Stage::Launching {
                book.remove(self.sandbox_id, exec_id);
                return;
            }
            entry.removing
        };
        match self.stage {
            Stage::Launching => match spools.remove_spool(exec_id) {
                Ok(()) => spools.book.lock().unwrap().remove(self.sandbox_id, exec_id),
                Err(e) => warn!(%exec_id, "removing what a failed launch made failed, its room stays taken: {e:#}"),
            },
            Stage::Sent if !removing => {
                let dir = spools.dir(exec_id);
                let _ = create_file_0600(&dir.join("finished"));
                if let Err(e) = std::fs::rename(spools.marker_path(exec_id), dir.join("unknown.json")) {
                    warn!(%exec_id, "marking an Execution whose end is not seen failed: {e}");
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
impl Spools {
    /// The spool of an Execution that may have been launched.
    pub async fn begin_sent(self: &Arc<Self>, exec_id: Uuid, sandbox_id: Uuid, activation: Activation) -> Spool {
        let mut spool = self.begin(exec_id, sandbox_id, activation).await.unwrap();
        spool.sent();
        spool
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const KIB: u64 = 1024;

    /// Small enough to fill: a floor of 8 KiB, 64 KiB shared, 32 KiB for one Sandbox.
    fn small() -> Limits {
        Limits { floor: 8 * KIB, shared: 64 * KIB, sandbox: 32 * KIB, executions: 5, sandboxes: 6, left_free: 0 }
    }

    fn open(root: &Path, limits: Limits) -> Arc<Spools> {
        Spools::open(root.to_owned(), limits, &BTreeMap::new()).unwrap()
    }

    fn status(exec_id: Uuid) -> NodeExecStatusResp {
        NodeExecStatusResp {
            exec_id,
            finished: true,
            outcome: Some("exited".into()),
            exit_code: Some(0),
            stdout_bytes: 0,
            stderr_bytes: 0,
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    /// The bytes of all streams on the disk, also of spools being removed.
    fn on_disk(root: &Path) -> u64 {
        let spools = std::fs::read_dir(root).unwrap().flatten();
        let len = |s: &std::fs::DirEntry, stream| std::fs::metadata(s.path().join(stream)).map_or(0, |m| m.len());
        spools.map(|s| len(&s, "stdout") + len(&s, "stderr")).sum()
    }

    /// An Execution that printed `bytes`, ended, and whose end Control recorded.
    async fn kept(spools: &Arc<Spools>, sandbox_id: Uuid, bytes: u64) -> Uuid {
        let exec_id = unreported(spools, sandbox_id, bytes).await;
        spools.reported(&status(exec_id));
        exec_id
    }

    /// The same, before Control recorded it.
    async fn unreported(spools: &Arc<Spools>, sandbox_id: Uuid, bytes: u64) -> Uuid {
        let exec_id = Uuid::new_v4();
        let mut spool = spools.begin_sent(exec_id, sandbox_id, (1, 1)).await;
        assert_eq!(spool.append(Which::Stdout, &vec![b'x'; bytes as usize]).await, (bytes, false));
        spool.end(&status(exec_id));
        exec_id
    }

    fn is_kept(spools: &Spools, exec_id: Uuid) -> bool {
        spools.with_streams(exec_id, |_, _| Ok(())).unwrap().is_some()
    }

    /// Prints 1 KiB at a time until the output is cut; how much was kept.
    async fn fill(spool: &mut Spool, which: Which) -> u64 {
        loop {
            if let (bytes, true) = spool.append(which, &[b'y'; KIB as usize]).await {
                return bytes;
            }
        }
    }

    #[tokio::test]
    async fn what_does_not_fit_is_dropped_and_the_stream_is_cut_for_good() {
        let dir = tempfile::tempdir().unwrap();
        let spools = open(dir.path(), small());
        let (exec_id, sandbox) = (Uuid::new_v4(), Uuid::new_v4());
        let mut spool = spools.begin_sent(exec_id, sandbox, (1, 1)).await;
        // Its own 32 KiB, of which the last append gets a part.
        assert_eq!(spool.append(Which::Stdout, &vec![b'a'; 30 * KIB as usize]).await, (30 * KIB, false));
        assert_eq!(spool.append(Which::Stdout, &vec![b'b'; 30 * KIB as usize]).await, (32 * KIB, true));
        // The other stream has no room either, and the next append is dropped as a whole.
        assert_eq!(spool.append(Which::Stderr, b"c").await, (0, true));
        assert_eq!((on_disk(dir.path()), spools.usage()), (32 * KIB, (1, 1, 32 * KIB)));
        // A stream that was cut stays cut when there is room again: no hole in it.
        spools.book.lock().unwrap().give_back(sandbox, exec_id, 16 * KIB);
        assert_eq!(spool.append(Which::Stdout, b"d").await, (32 * KIB, true));
        // What was cut is on the disk, for a process that did not see it.
        assert_eq!(stream_on_disk(&spools.dir(exec_id), "stdout").unwrap(), (32 * KIB, true));
        assert_eq!(stream_on_disk(&spools.dir(exec_id), "stderr").unwrap(), (0, true));
    }

    #[tokio::test]
    async fn a_stream_is_kept_up_to_its_own_limit() {
        let dir = tempfile::tempdir().unwrap();
        let spools = open(dir.path(), Limits::for_slots(60));
        let mut spool = spools.begin_sent(Uuid::new_v4(), Uuid::new_v4(), (1, 1)).await;
        // Exactly its limit is all of it, and not cut.
        for _ in 0..32 {
            assert!(!spool.append(Which::Stdout, &vec![0; 2 << 20]).await.1);
        }
        assert_eq!(spool.append(Which::Stdout, b"").await, (MAX_STREAM_BYTES, false));
        assert_eq!(spool.append(Which::Stdout, b"x").await, (MAX_STREAM_BYTES, true));
        assert_eq!(spool.append(Which::Stderr, b"x").await, (1, false));
    }

    #[tokio::test]
    async fn a_write_that_fails_cuts_the_stream_and_takes_no_room() {
        let dir = tempfile::tempdir().unwrap();
        let spools = open(dir.path(), small());
        let exec_id = Uuid::new_v4();
        let mut spool = spools.begin_sent(exec_id, Uuid::new_v4(), (1, 1)).await;
        assert_eq!(spool.append(Which::Stdout, b"kept").await, (4, false));
        // Stands in for a full disk: a file that cannot be written to.
        let stdout = spools.dir(exec_id).join("stdout");
        spool.stdout.as_mut().unwrap().file = std::fs::File::open(stdout).unwrap();
        assert_eq!(spool.append(Which::Stdout, b"lost").await, (4, true));
        assert_eq!(spool.append(Which::Stderr, b"err").await, (3, false));
        assert_eq!(spools.usage(), (1, 1, 7));
        assert_eq!(stream_on_disk(&spools.dir(exec_id), "stdout").unwrap(), (4, true));
        spool.end(&status(exec_id));
        assert_eq!(on_disk(dir.path()), 7);
    }

    /// A Sandbox at its own limit makes room itself, the oldest first, and only of what has
    /// ended and is reported.
    #[tokio::test]
    async fn a_sandbox_evicts_its_own_oldest_output_at_its_limit() {
        let dir = tempfile::tempdir().unwrap();
        let spools = open(dir.path(), small());
        let sandbox = Uuid::new_v4();
        let unreported = unreported(&spools, sandbox, 4 * KIB).await;
        let oldest = kept(&spools, sandbox, 8 * KIB).await;
        let middle = kept(&spools, sandbox, 8 * KIB).await;
        let newest = kept(&spools, sandbox, 8 * KIB).await;
        let mut live = spools.begin_sent(Uuid::new_v4(), sandbox, (1, 1)).await;
        assert_eq!(live.append(Which::Stdout, &vec![0; 8 * KIB as usize]).await, (8 * KIB, false));
        assert_eq!([oldest, middle, newest, unreported].map(|id| is_kept(&spools, id)), [false, true, true, true]);
        assert_eq!(on_disk(dir.path()), spools.usage().2);
        // It may take all of its own, and nothing more: not what Control does not know of yet.
        assert_eq!(fill(&mut live, Which::Stdout).await, 28 * KIB);
        assert_eq!([middle, newest, unreported].map(|id| is_kept(&spools, id)), [false, false, true]);
        assert_eq!(on_disk(dir.path()), 32 * KIB);
    }

    /// The shared room comes from the Sandbox that holds the most, never from one that holds
    /// no more than the one in need, and never from what a Sandbox has within the floor.
    #[tokio::test]
    async fn a_noisy_sandbox_takes_room_only_from_those_that_hold_more() {
        let dir = tempfile::tempdir().unwrap();
        let spools = open(dir.path(), Limits { sandbox: 48 * KIB, ..small() });
        let (quiet, big, small_one, noisy) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        // 40 KiB, of which 32 shared; the newest are within the floor.
        let big_oldest = kept(&spools, big, 16 * KIB).await;
        let big_older = kept(&spools, big, 16 * KIB).await;
        let big_newest = [kept(&spools, big, 4 * KIB).await, kept(&spools, big, 4 * KIB).await];
        // 24 KiB, of which 16 shared, and older than all of `big`'s newest.
        let middle = kept(&spools, quiet, 24 * KIB).await;
        let floor = kept(&spools, small_one, 8 * KIB).await;
        let mut live = spools.begin_sent(Uuid::new_v4(), noisy, (1, 1)).await;
        assert_eq!(fill(&mut live, Which::Stdout).await, 40 * KIB);
        // At 24 KiB the shared room was used up: the one that held 40 KiB gave way, oldest
        // first. With 24 KiB left it held no more than the one in need.
        assert_eq!([big_oldest, big_older, middle].map(|id| is_kept(&spools, id)), [false, true, true]);
        assert!(big_newest.iter().chain([&floor]).all(|id| is_kept(&spools, *id)));
        assert_eq!(on_disk(dir.path()), spools.usage().2);
    }

    /// Of those that hold more, the one that holds the most gives way, also when its output is
    /// the newer. What one has within its floor stays, also when the Sandbox holds far more.
    #[tokio::test]
    async fn the_heaviest_gives_way_and_keeps_its_floor() {
        let dir = tempfile::tempdir().unwrap();
        let spools = open(dir.path(), small());
        let (heavy, heavier, with_live) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let of_heavy = kept(&spools, heavy, 26 * KIB).await;
        let mut of_heavier = [kept(&spools, heavier, 14 * KIB).await, kept(&spools, heavier, 14 * KIB).await];
        let within_floor = [kept(&spools, with_live, 4 * KIB).await, kept(&spools, with_live, 4 * KIB).await];
        let mut live = spools.begin_sent(Uuid::new_v4(), with_live, (1, 1)).await;
        assert_eq!(live.append(Which::Stdout, &vec![0; 24 * KIB as usize]).await, (24 * KIB, false));
        // 18 + 20 + 24 of the 64 KiB shared are used up.
        let mut needy = spools.begin_sent(Uuid::new_v4(), Uuid::new_v4(), (1, 1)).await;
        assert_eq!(needy.append(Which::Stdout, &vec![0; 11 * KIB as usize]).await, (11 * KIB, false));
        of_heavier.reverse();
        assert_eq!(of_heavier.map(|id| is_kept(&spools, id)), [true, false]);
        assert!(is_kept(&spools, of_heavy));
        // Now `heavy` is the heaviest that has something to give. `with_live` never does.
        assert_eq!(fill(&mut needy, Which::Stdout).await, 32 * KIB);
        assert!(!is_kept(&spools, of_heavy));
        assert!(within_floor.iter().all(|id| is_kept(&spools, *id)));
        assert_eq!(on_disk(dir.path()), spools.usage().2);
    }

    /// The room that one eviction after another makes for a Sandbox is taken by no other.
    #[tokio::test(flavor = "multi_thread")]
    async fn room_that_is_being_made_is_not_taken_by_others() {
        let dir = tempfile::tempdir().unwrap();
        let spools = open(dir.path(), Limits { executions: 100, ..small() });
        let (heavy, noisy) = (Uuid::new_v4(), Uuid::new_v4());
        for _ in 0..32 {
            kept(&spools, heavy, KIB).await;
        }
        let mut live = spools.begin_sent(Uuid::new_v4(), noisy, (1, 1)).await;
        live.append(Which::Stdout, &vec![0; 28 * KIB as usize]).await;
        let mut other = spools.begin_sent(Uuid::new_v4(), Uuid::new_v4(), (1, 1)).await;
        other.append(Which::Stdout, &vec![0; 28 * KIB as usize]).await;
        // All of the shared room is used up, and `noisy` is always ready to take some.
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let thief = std::thread::spawn({
            let (spools, stop, exec_id) = (spools.clone(), stop.clone(), live.exec_id);
            move || {
                let mut stolen = 0;
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    stolen += spools.take_at_once(noisy, exec_id, 512).unwrap_or(0);
                }
                stolen
            }
        });
        // Twelve evictions from `heavy`.
        let mut needy = spools.begin_sent(Uuid::new_v4(), Uuid::new_v4(), (1, 1)).await;
        let got = needy.append(Which::Stdout, &vec![0; 20 * KIB as usize]).await;
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!((got, thief.join().unwrap()), ((20 * KIB, false), 0));
    }

    /// What others hold beyond the floor can be evicted down to what is within the floor, and
    /// a Sandbox always has its floor.
    #[tokio::test]
    async fn every_sandbox_has_its_floor_whatever_the_others_hold() {
        let dir = tempfile::tempdir().unwrap();
        let spools = open(dir.path(), small());
        // Live output is never evicted: three Sandboxes fill what is shared.
        let mut hogs = Vec::new();
        for _ in 0..3 {
            let mut hog = spools.begin_sent(Uuid::new_v4(), Uuid::new_v4(), (1, 1)).await;
            fill(&mut hog, Which::Stdout).await;
            hogs.push(hog);
        }
        assert_eq!(spools.usage().2, 64 * KIB + 24 * KIB);
        let sandbox = Uuid::new_v4();
        let mut live = spools.begin_sent(Uuid::new_v4(), sandbox, (1, 1)).await;
        assert_eq!(fill(&mut live, Which::Stdout).await, 8 * KIB);
        // Its own older output gives way to its newer, once Control has recorded its end.
        let first = live.exec_id;
        live.end(&status(first));
        let mut second = spools.begin_sent(Uuid::new_v4(), sandbox, (1, 1)).await;
        assert_eq!(fill(&mut second, Which::Stdout).await, 0, "the first is not reported");
        spools.reported(&status(first));
        let mut third = spools.begin_sent(Uuid::new_v4(), sandbox, (1, 1)).await;
        assert_eq!(fill(&mut third, Which::Stdout).await, 8 * KIB);
        assert!(!is_kept(&spools, first));
    }

    #[tokio::test]
    async fn executions_and_sandboxes_are_bounded_and_the_least_recent_go() {
        let dir = tempfile::tempdir().unwrap();
        let spools = open(dir.path(), small());
        let first = Uuid::new_v4();
        let mut ids = Vec::new();
        for _ in 0..6 {
            ids.push(kept(&spools, first, 10).await);
        }
        assert_eq!(spools.usage(), (1, 5, 50));
        assert!(!is_kept(&spools, ids[0]) && is_kept(&spools, ids[1]));
        // Six Sandboxes have output. The seventh takes the place of the one whose last
        // Execution ended first, though another one's first ended before that.
        let second = Uuid::new_v4();
        let of_second = kept(&spools, second, 10).await;
        for _ in 0..4 {
            kept(&spools, Uuid::new_v4(), 10).await;
        }
        let last_of_first = kept(&spools, first, 10).await;
        kept(&spools, Uuid::new_v4(), 10).await;
        assert_eq!(spools.usage().0, 6);
        assert!(!is_kept(&spools, of_second) && is_kept(&spools, last_of_first));
        // Not one that still runs something, and when all do, nothing is launched, and nothing
        // is left of the attempt.
        let dir = tempfile::tempdir().unwrap();
        let spools = open(dir.path(), Limits { sandboxes: 1, executions: 1, ..small() });
        let live = spools.begin_sent(Uuid::new_v4(), first, (1, 1)).await;
        assert!(spools.begin(Uuid::new_v4(), second, (1, 1)).await.is_err());
        assert!(spools.begin(Uuid::new_v4(), first, (1, 1)).await.is_err());
        assert_eq!((spools.usage().1, std::fs::read_dir(dir.path()).unwrap().count()), (1, 2));
        drop(live);
    }

    /// Nothing that a launching, live, unknown or unreported Execution needs is evicted.
    #[tokio::test]
    async fn only_ended_and_reported_executions_are_evicted() {
        let dir = tempfile::tempdir().unwrap();
        let spools = open(dir.path(), Limits { executions: 4, ..small() });
        let sandbox = Uuid::new_v4();
        let launching = spools.begin(Uuid::new_v4(), sandbox, (1, 1)).await.unwrap();
        let mut live = spools.begin_sent(Uuid::new_v4(), sandbox, (1, 1)).await;
        live.append(Which::Stdout, b"live").await;
        // Its launch went out and its stream was lost: it may run.
        let unknown = Uuid::new_v4();
        drop(spools.begin_sent(unknown, sandbox, (1, 1)).await);
        let pending = unreported(&spools, sandbox, 10).await;
        assert!(spools.begin(Uuid::new_v4(), sandbox, (1, 1)).await.is_err());
        // While its VM runs, it may run.
        spools.settle(|| BTreeMap::from([(sandbox, (1, 1))]));
        assert_eq!(spools.unreported().len(), 1);
        // Its VM ended: Control is told, and only then may it be evicted.
        spools.settle(|| BTreeMap::from([(sandbox, (1, 2))]));
        let ends = spools.unreported();
        let end = ends.iter().find(|s| s.exec_id == unknown).unwrap();
        assert_eq!((ends.len(), end.outcome.as_deref()), (2, Some("machine_lost")));
        assert!(spools.begin(Uuid::new_v4(), sandbox, (1, 1)).await.is_err());
        spools.reported(end);
        let next = spools.begin(Uuid::new_v4(), sandbox, (1, 1)).await.unwrap();
        assert!(!is_kept(&spools, unknown) && is_kept(&spools, pending));
        // A launch that went no further leaves nothing.
        let made = launching.exec_id;
        drop((launching, next));
        assert!(!is_kept(&spools, made));
        assert_eq!((spools.usage(), std::fs::read_dir(dir.path()).unwrap().count()), ((1, 2, 14), 3));
        live.append(Which::Stdout, b"!").await;
        assert_eq!(on_disk(dir.path()), 15);
    }

    /// The room of removed output is free only once its writer has closed it.
    #[tokio::test]
    async fn the_room_of_removed_live_output_is_free_when_its_writer_is_done() {
        let dir = tempfile::tempdir().unwrap();
        let spools = open(dir.path(), small());
        let (sandbox, exec_id) = (Uuid::new_v4(), Uuid::new_v4());
        let mut live = spools.begin_sent(exec_id, sandbox, (1, 1)).await;
        live.append(Which::Stdout, b"1234").await;
        kept(&spools, sandbox, 100).await;
        spools.remove_sandbox(sandbox).await.unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1, "only active/");
        assert_eq!(spools.usage(), (1, 1, 4));
        assert_eq!(live.append(Which::Stdout, b"5678").await, (4, true));
        assert_eq!(spools.usage(), (1, 1, 4));
        live.end(&status(exec_id));
        assert_eq!(spools.usage(), (0, 0, 0));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        assert_eq!(std::fs::read_dir(dir.path().join("active")).unwrap().count(), 0);
    }

    /// A runner that loses its VM while its Sandbox's output waits to be removed leaves nothing
    /// that could be reported or kept.
    #[tokio::test]
    async fn a_doomed_live_spool_is_not_one_that_may_run() {
        let dir = tempfile::tempdir().unwrap();
        let spools = open(dir.path(), small());
        let sandbox = Uuid::new_v4();
        let live = spools.begin_sent(Uuid::new_v4(), sandbox, (1, 1)).await;
        let others_turn = spools.evicting.clone().lock_owned().await;
        let removal = tokio::spawn({
            let spools = spools.clone();
            spools.doom(sandbox);
            async move { spools.remove_sandbox(sandbox).await }
        });
        drop(live);
        spools.settle(BTreeMap::new);
        assert!(spools.unreported().is_empty());
        drop(others_turn);
        removal.await.unwrap().unwrap();
        assert_eq!((spools.usage(), std::fs::read_dir(dir.path()).unwrap().count()), ((0, 0, 0), 1));
    }

    /// Output leaves room on the disk for everything else there.
    #[tokio::test]
    async fn output_does_not_take_the_last_of_the_disk() {
        let dir = tempfile::tempdir().unwrap();
        let spools = open(dir.path(), Limits { left_free: 1 << 60, ..small() });
        let exec_id = Uuid::new_v4();
        let mut spool = spools.begin_sent(exec_id, Uuid::new_v4(), (1, 1)).await;
        assert_eq!(spool.append(Which::Stdout, b"x").await, (0, true));
        spool.end(&status(exec_id));
        assert!(spools.finished(exec_id).unwrap() && on_disk(dir.path()) == 0);
    }

    /// What cannot be read at a start is not taken for something that has ended.
    #[tokio::test]
    async fn a_spool_whose_state_cannot_be_read_is_not_evicted() {
        let dir = tempfile::tempdir().unwrap();
        let spools = open(dir.path(), small());
        let sandbox = Uuid::new_v4();
        let [no_marker, no_owner, no_report] = [(); 3].map(|()| Uuid::new_v4());
        for exec_id in [no_marker, no_owner, no_report] {
            drop(spools.begin_sent(exec_id, sandbox, (1, 1)).await);
        }
        file(&spools.dir(no_report), "pending_complete.json", b"{truncated");
        file(&spools.dir(no_marker), "unknown.json", b"");
        std::fs::remove_file(spools.dir(no_owner).join("sandbox_id")).unwrap();
        drop(spools);
        let spools = open(dir.path(), Limits { executions: 3, ..small() });
        assert!(spools.begin(Uuid::new_v4(), sandbox, (1, 1)).await.is_err());
        // Its marker says whose it is.
        spools.settle(|| BTreeMap::from([(sandbox, (1, 1))]));
        assert!(spools.unreported().is_empty());
        spools.settle(BTreeMap::new);
        assert_eq!(spools.unreported().iter().map(|s| s.exec_id).collect::<Vec<_>>(), [no_owner]);
        assert!(is_kept(&spools, no_marker) && is_kept(&spools, no_owner));
        assert_eq!(std::fs::read(spools.dir(no_report).join("pending_complete.json")).unwrap(), b"{truncated");
        // Nor is a stream that cannot be looked at taken for an empty one.
        drop(spools);
        std::fs::remove_file(dir.path().join(no_owner.to_string()).join("stdout")).unwrap();
        std::os::unix::fs::symlink("stdout", dir.path().join(no_owner.to_string()).join("stdout")).unwrap();
        assert!(Spools::open(dir.path().to_owned(), small(), &BTreeMap::new()).is_err());
    }

    /// An end that could not be written, as on a full disk, is written when it can be.
    #[tokio::test]
    async fn an_end_that_could_not_be_written_is_written_later() {
        let dir = tempfile::tempdir().unwrap();
        let spools = open(dir.path(), small());
        let exec_id = Uuid::new_v4();
        let spool = spools.begin_sent(exec_id, Uuid::new_v4(), (1, 1)).await;
        let pending = spools.dir(exec_id).join("pending_complete.json");
        std::fs::create_dir(&pending).unwrap();
        spool.end(&status(exec_id));
        assert!(spools.marker_path(exec_id).exists() && spools.unreported().len() == 1);
        std::fs::remove_dir(&pending).unwrap();
        spools.settle(BTreeMap::new);
        drop(spools);
        let spools = open(dir.path(), small());
        assert_eq!(spools.unreported()[0].outcome.as_deref(), Some("exited"));
    }

    /// An Execution that came to be unknown while the running VMs were looked up is not ended
    /// by a look from before it was launched.
    #[tokio::test]
    async fn the_running_vms_are_looked_up_after_the_unknown_executions() {
        let dir = tempfile::tempdir().unwrap();
        let spools = open(dir.path(), small());
        let (sandbox, before) = (Uuid::new_v4(), Uuid::new_v4());
        drop(spools.begin_sent(Uuid::new_v4(), sandbox, (1, 1)).await);
        let late = spools.begin_sent(before, sandbox, (1, 2)).await;
        spools.settle(|| {
            drop(late);
            BTreeMap::new()
        });
        assert!(spools.unreported().iter().all(|s| s.exec_id != before) && spools.unreported().len() == 1);
    }

    /// Ends stay in the order they came over a start, whatever the clock did.
    #[tokio::test]
    async fn the_order_of_ends_outlives_the_process_and_the_clock() {
        let dir = tempfile::tempdir().unwrap();
        let spools = open(dir.path(), small());
        let sandbox = Uuid::new_v4();
        let first = kept(&spools, sandbox, 8 * KIB).await;
        let ran = Uuid::new_v4();
        let runner = spools.begin_sent(ran, sandbox, (1, 1)).await;
        // It ended at this time tomorrow, and then the clock was set back a day.
        let tomorrow = SystemTime::now() + Duration::from_secs(86_400);
        std::fs::File::open(spools.dir(first).join("finished")).unwrap().set_modified(tomorrow).unwrap();
        {
            let mut book = spools.book.lock().unwrap();
            book.last_end = Some(tomorrow);
            book.entry(first).unwrap().state = State::Ended(tomorrow);
        }
        let second = kept(&spools, sandbox, 8 * KIB).await;
        // The process dies: before it has removed the marker of one that ended, while another runs.
        let third = unreported(&spools, sandbox, 8 * KIB).await;
        let marker = Marker { exec_id: third, sandbox_id: sandbox, cluster_epoch: 1, generation: 1 };
        file(&dir.path().join("active"), &format!("{third}.json"), &serde_json::to_vec(&marker).unwrap());
        std::mem::forget(runner);
        drop(spools);
        let spools = open(dir.path(), small());
        spools.unreported().iter().for_each(|s| spools.reported(s));
        let fourth = kept(&spools, sandbox, 8).await;
        let book = spools.book.lock().unwrap();
        let mut ends: Vec<_> = book.sandboxes[&sandbox].entries.iter().map(|(id, e)| (e.evictable().unwrap(), *id)).collect();
        ends.sort();
        assert_eq!(ends.into_iter().map(|(_, id)| id).collect::<Vec<_>>(), [first, second, third, ran, fourth]);
    }

    #[tokio::test]
    async fn a_node_with_fewer_slots_keeps_the_output_of_fewer_sandboxes() {
        let dir = tempfile::tempdir().unwrap();
        let spools = open(dir.path(), small());
        let mut ids = Vec::new();
        for _ in 0..4 {
            ids.push(kept(&spools, Uuid::new_v4(), 10).await);
        }
        let nobodys = kept(&spools, Uuid::new_v4(), 10).await;
        let last = kept(&spools, Uuid::new_v4(), 10).await;
        file(&spools.dir(nobodys), "sandbox_id", b"?");
        drop(spools);
        let spools = open(dir.path(), Limits { sandboxes: 3, ..small() });
        assert_eq!(spools.usage(), (3, 3, 30));
        assert!(is_kept(&spools, nobodys));
        assert!(is_kept(&spools, last) && is_kept(&spools, ids[3]));
    }

    /// Output is not evicted from under a reader: its room is free when the reader is done.
    #[tokio::test(flavor = "multi_thread")]
    async fn room_is_not_made_under_a_reader() {
        let dir = tempfile::tempdir().unwrap();
        let spools = open(dir.path(), small());
        let sandbox = Uuid::new_v4();
        let old = kept(&spools, sandbox, 32 * KIB).await;
        let mut live = spools.begin_sent(Uuid::new_v4(), sandbox, (1, 1)).await;
        let (reading, read) = std::sync::mpsc::channel::<()>();
        let (opened, is_open) = tokio::sync::oneshot::channel();
        let reader = std::thread::spawn({
            let spools = spools.clone();
            move || {
                spools.with_streams(old, |_, _| {
                    opened.send(()).unwrap();
                    read.recv().unwrap();
                    Ok(())
                })
            }
        });
        is_open.await.unwrap();
        let append = tokio::spawn(async move { live.append(Which::Stdout, b"new").await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!append.is_finished() && spools.usage().2 == 32 * KIB);
        reading.send(()).unwrap();
        reader.join().unwrap().unwrap().unwrap();
        assert_eq!(append.await.unwrap(), (3, false));
        assert!(!is_kept(&spools, old));
    }

    /// Many Executions of many Sandboxes print at once, end, are reported and begin again,
    /// while output is read and Sandboxes are removed: the bound holds throughout, and what is
    /// counted in the end is what is on the disk. (That the disk never holds more than is
    /// counted is measured on a filesystem of its own, by `spike/exp34_output_bound.py`.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn concurrent_writers_stay_within_the_bound() {
        let dir = tempfile::tempdir().unwrap();
        let limits = Limits { floor: 16 * KIB, shared: 256 * KIB, sandbox: 128 * KIB, executions: 12, sandboxes: 12, left_free: 0 };
        let spools = open(dir.path(), limits);
        let quiet = Uuid::new_v4();
        let floor = kept(&spools, quiet, 16 * KIB).await;
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let watch = std::thread::spawn({
            let (spools, stop) = (spools.clone(), stop.clone());
            move || {
                let mut most = 0;
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    let counted = spools.usage();
                    assert!(counted.0 <= limits.sandboxes && counted.2 <= limits.max_bytes(), "{counted:?}");
                    most = most.max(counted.2);
                    std::thread::yield_now();
                }
                most
            }
        });
        // A Sandbox's output is not removed while one of its Executions is launched: the node's
        // lock of the Sandbox stands for that.
        let sandboxes: Vec<_> = (0..8).map(|_| (Uuid::new_v4(), Arc::new(tokio::sync::RwLock::new(())))).collect();
        let mut writers = Vec::new();
        for n in 0..32 {
            let (spools, (sandbox, lock)) = (spools.clone(), sandboxes[n % 8].clone());
            writers.push(tokio::spawn(async move {
                for round in 0..10 {
                    let exec_id = Uuid::new_v4();
                    let launching = lock.read().await;
                    let mut spool = spools.begin_sent(exec_id, sandbox, (1, 1)).await;
                    drop(launching);
                    let chunk = vec![b'z'; 1000 + 700 * n];
                    for _ in 0..n % 9 * 4 {
                        spool.append(Which::Stdout, &chunk).await;
                        spool.append(Which::Stderr, &chunk[..100]).await;
                    }
                    let _ = spools.with_streams(exec_id, |_, _| Ok(()));
                    spool.end(&status(exec_id));
                    spools.reported(&status(exec_id));
                    if n == 5 && round % 5 == 4 {
                        let _removing = lock.write().await;
                        spools.remove_sandbox(sandbox).await.unwrap();
                    }
                }
            }));
        }
        for writer in writers {
            writer.await.unwrap();
        }
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let most = watch.join().unwrap();
        assert!(most > 256 * KIB, "the test fills what is shared: {most}");
        assert!(is_kept(&spools, floor), "a Sandbox within the floor lost its output");
        // What is counted is what is there, and a new process counts the same.
        assert_eq!(on_disk(dir.path()), spools.usage().2);
        let counted = spools.usage();
        drop(spools);
        assert_eq!(open(dir.path(), limits).usage(), counted);
    }

    fn file(dir: &Path, name: &str, content: &[u8]) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(name), content).unwrap();
    }

    /// A process dies anywhere; the next one counts what is there, reports the Executions that
    /// ran, and removes what was half made or half removed.
    #[tokio::test]
    async fn a_restart_counts_anew_and_reports_what_ran() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let spools = open(root, small());
        let [ran_on, stopped, other_run, crashed] = [(); 4].map(|()| Uuid::new_v4());
        let mut ids = BTreeMap::new();
        for sandbox in [ran_on, stopped, other_run] {
            let exec_id = Uuid::new_v4();
            let mut spool = spools.begin_sent(exec_id, sandbox, (3, 7)).await;
            spool.append(Which::Stdout, b"before").await;
            fill(&mut spool, Which::Stderr).await;
            // The process dies: nothing of it runs any more.
            std::mem::forget(spool);
            ids.insert(sandbox, exec_id);
        }
        let ended = unreported(&spools, crashed, 100).await;
        let reported = kept(&spools, crashed, 50).await;
        file(&root.join(format!(".{}.gone", Uuid::new_v4())), "stdout", b"half removed");
        file(&root.join("active"), ".tmp-of-a-marker.tmp", b"{");
        file(&spools.dir(reported), ".x.tmp", b"{");
        let interrupted = Uuid::new_v4();
        std::fs::create_dir(spools.dir(interrupted)).unwrap();
        // Dead between the completion and the removal of the marker: its end is known.
        let marker = Marker { exec_id: ended, sandbox_id: crashed, cluster_epoch: 3, generation: 7 };
        file(&root.join("active"), &format!("{ended}.json"), &serde_json::to_vec(&marker).unwrap());
        drop(spools);

        let survived = BTreeMap::from([(ran_on, (3, 7)), (other_run, (3, 8)), (crashed, (3, 7))]);
        let outcomes = |spools: &Spools| -> BTreeMap<Uuid, String> {
            spools.unreported().into_iter().map(|s| (s.exec_id, s.outcome.unwrap())).collect()
        };
        for _ in 0..2 {
            // Reported at every start until Control has recorded it.
            let spools = Spools::open(root.to_owned(), small(), &survived).unwrap();
            assert_eq!(
                outcomes(&spools),
                BTreeMap::from([
                    (ids[&ran_on], "unknown".into()),
                    (ids[&stopped], "machine_lost".into()),
                    (ids[&other_run], "machine_lost".into()),
                    (ended, "exited".into()),
                ])
            );
            let told = spools.unreported().into_iter().find(|s| s.exec_id == ids[&stopped]).unwrap();
            assert_eq!((told.stdout_bytes, told.stdout_truncated, told.stderr_truncated), (6, false, true));
            assert_eq!(on_disk(root), spools.usage().2);
            assert!(!spools.dir(interrupted).exists() && !spools.dir(reported).join(".x.tmp").exists());
            assert_eq!(std::fs::read_dir(root.join("active")).unwrap().count(), 0);
            assert_eq!(std::fs::read_dir(root).unwrap().count(), 6);
            assert!(ids.values().all(|id| spools.finished(*id).unwrap()));
        }

        // Control has recorded that it does not know the end: it counts as live there, so it is
        // kept, also over the next start, until its VM ends.
        let spools = Spools::open(root.to_owned(), small(), &survived).unwrap();
        spools.unreported().iter().for_each(|s| spools.reported(s));
        drop(spools);
        let spools = Spools::open(root.to_owned(), small(), &survived).unwrap();
        assert!(outcomes(&spools).is_empty());
        let evictable = |spools: &Spools, id| spools.book.lock().unwrap().entry(id).unwrap().evictable().is_some();
        assert!(!evictable(&spools, ids[&ran_on]) && evictable(&spools, ids[&stopped]) && evictable(&spools, ended));
        spools.settle(|| survived.clone());
        assert!(outcomes(&spools).is_empty());
        spools.settle(BTreeMap::new);
        assert_eq!(outcomes(&spools), BTreeMap::from([(ids[&ran_on], "machine_lost".into())]));
        drop(spools);
        let spools = Spools::open(root.to_owned(), small(), &BTreeMap::new()).unwrap();
        assert_eq!(outcomes(&spools), BTreeMap::from([(ids[&ran_on], "machine_lost".into())]));
        spools.unreported().iter().for_each(|s| spools.reported(s));
        assert!(evictable(&spools, ids[&ran_on]));
        drop(spools);
        let spools = open(root, small());
        assert!(outcomes(&spools).is_empty() && evictable(&spools, ids[&ran_on]));
    }

    /// A completion that cannot be read is an operator's: its spool is not evicted.
    #[tokio::test]
    async fn a_spool_whose_completion_cannot_be_read_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let spools = open(dir.path(), Limits { executions: 1, ..small() });
        let sandbox = Uuid::new_v4();
        let exec_id = kept(&spools, sandbox, 10).await;
        file(&spools.dir(exec_id), "pending_complete.json", b"{truncated");
        drop(spools);
        let spools = open(dir.path(), Limits { executions: 1, ..small() });
        assert!(spools.begin(Uuid::new_v4(), sandbox, (1, 1)).await.is_err());
        assert!(is_kept(&spools, exec_id));
    }

    /// Over the bound, as after a start with lower limits, nothing more is taken until what
    /// may be evicted is gone.
    #[tokio::test]
    async fn over_the_bound_nothing_more_is_taken() {
        let dir = tempfile::tempdir().unwrap();
        let sandbox = Uuid::new_v4();
        let spools = open(dir.path(), small());
        let pending = unreported(&spools, sandbox, 24 * KIB).await;
        let old = kept(&spools, sandbox, 8 * KIB).await;
        drop(spools);
        let spools = open(dir.path(), Limits { sandbox: 16 * KIB, ..small() });
        let mut live = spools.begin_sent(Uuid::new_v4(), sandbox, (1, 1)).await;
        assert_eq!(live.append(Which::Stdout, b"x").await, (0, true));
        assert!(is_kept(&spools, pending) && !is_kept(&spools, old));
    }
}
