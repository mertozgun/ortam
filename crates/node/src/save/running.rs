//! The running disks of a node and who has each one's marks (ADR 0025, point 6). A disk's entry
//! stays in the map while a save or a Stop's look at it at rest has its marks (a `Lease`), so the
//! node's look at the group leaves the disk alone; the lease gives them back when it is dropped.
//! Nothing here does I/O while the map is locked.

use super::copy::{Cancel, Wake};
use ortam_capture::cut::{Device, Disk, Known};
use ortam_capture::kernel::Volume;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use uuid::Uuid;

/// What the disk's marks are probably relative to: how a save is queued before it settles.
#[derive(Clone, Copy)]
pub struct Hint {
    pub known: Known,
    /// Uploaded, and not yet named by Control as far as this node knows.
    pub pending: Option<Uuid>,
}

/// A running disk: its marks, and what is known of it.
pub struct Running<D: Device = Volume> {
    /// `None` while a lease has them.
    capture: Mutex<Option<Disk<D>>>,
    pub drives: BTreeSet<String>,
    pub dev: (u32, u32),
    pub bytes: u64,
    pub audit_at: Mutex<Instant>,
    /// Beside the marks' own `known`: a save is queued (whether it compares) without waiting for
    /// a lease, which a save may have for its whole run or a stuck drive for ever.
    pub hint: Mutex<Hint>,
    /// The disk's marks, only looked at: none since the last cut, and the write counter as it
    /// was then, say nothing was written. A handle of its own, never noted again, so that the
    /// heartbeat looks without a lease and shares nothing a cut changes.
    pub marks: D,
    /// The restore point the last save made or found unchanged, and the sectors the disk had
    /// written right before that save's last cut.
    pub saved: Mutex<Option<(Uuid, u64)>>,
    /// The node let go of the disk while a lease had its marks: the lease's return takes the
    /// entry out.
    ended: AtomicBool,
    /// When its last save had its turn on a lane (`Turned`), in milliseconds since the epoch:
    /// the Sandbox is not older than that in the queue.
    pub served_ms: AtomicI64,
}

impl<D: Device> Running<D> {
    /// `known`: what `capture`'s marks are relative to.
    pub fn new(capture: Disk<D>, known: Known, marks: D, drives: BTreeSet<String>, dev: (u32, u32), bytes: u64, audit_at: Instant) -> Self {
        Self {
            capture: Mutex::new(Some(capture)),
            drives,
            dev,
            bytes,
            audit_at: Mutex::new(audit_at),
            hint: Mutex::new(Hint { known, pending: None }),
            marks,
            saved: Mutex::new(None),
            ended: AtomicBool::new(false),
            served_ms: AtomicI64::new(i64::MIN),
        }
    }
}

/// Why a lease was not had.
#[derive(Debug, PartialEq, Eq)]
pub enum Out {
    /// The entry is not the disk's any more: a save of an earlier run never cuts a later one's.
    Ended,
    /// Another lease has the marks.
    Held,
    Cancelled,
}

/// Each change of the map or of who has a disk's marks wakes who waits for one (`wake`).
pub struct Disks<D: Device = Volume> {
    map: Mutex<BTreeMap<Uuid, Arc<Running<D>>>>,
    wake: Arc<Wake>,
}

impl<D: Device> Default for Disks<D> {
    fn default() -> Self {
        Self { map: Mutex::default(), wake: Arc::default() }
    }
}

impl<D: Device> Disks<D> {
    /// For the cancel of a save, which may wait for a disk's marks.
    pub fn wake(&self) -> Arc<Wake> {
        self.wake.clone()
    }

    pub fn get(&self, id: Uuid) -> Option<Arc<Running<D>>> {
        self.map.lock().unwrap().get(&id).cloned()
    }

    pub fn insert(&self, id: Uuid, running: Running<D>) {
        let replaced = self.map.lock().unwrap().insert(id, Arc::new(running));
        self.wake.changed();
        drop(replaced);
    }

    /// The disk has an entry: a cut may come at any time.
    pub fn holds(&self, id: Uuid) -> bool {
        self.map.lock().unwrap().contains_key(&id)
    }

    /// `running` is the disk's entry now.
    pub fn current(&self, id: Uuid, running: &Arc<Running<D>>) -> bool {
        self.map.lock().unwrap().get(&id).is_some_and(|now| Arc::ptr_eq(now, running))
    }

    pub fn values(&self) -> Vec<Arc<Running<D>>> {
        self.map.lock().unwrap().values().cloned().collect()
    }

    /// The marks of `running`, while it is the disk's entry, waited for until `until` or a
    /// cancel. `end`: if another lease still has them then, its return takes the entry out.
    pub fn lease(&self, id: Uuid, running: &Arc<Running<D>>, until: Instant, cancel: Option<&Cancel>, end: bool) -> Result<Lease<'_, D>, Out> {
        loop {
            let seen = self.wake.seen();
            {
                let disks = self.map.lock().unwrap();
                if !disks.get(&id).is_some_and(|now| Arc::ptr_eq(now, running)) {
                    return Err(Out::Ended);
                }
                if let Some(disk) = running.capture.lock().unwrap().take() {
                    return Ok(Lease { disks: self, id, running: running.clone(), disk: Some(disk) });
                }
                if cancel.is_some_and(Cancel::is_set) {
                    return Err(Out::Cancelled);
                }
                if Instant::now() >= until {
                    if end {
                        // Under the map's lock, as the lease's return looks at it: one of the two
                        // takes the entry out.
                        running.ended.store(true, SeqCst);
                    }
                    return Err(Out::Held);
                }
            }
            self.wake.wait(seen, until);
        }
    }

    /// The disk's entry goes, at once if no lease has its marks, else by the lease's return if
    /// that has not come by `until`. False: a lease still has them.
    pub fn let_go(&self, id: Uuid, until: Instant) -> bool {
        loop {
            let seen = self.wake.seen();
            let gone = {
                let mut disks = self.map.lock().unwrap();
                let Some(running) = disks.get(&id) else { return true };
                if running.capture.lock().unwrap().is_some() {
                    disks.remove(&id)
                } else if Instant::now() >= until {
                    running.ended.store(true, SeqCst);
                    return false;
                } else {
                    None
                }
            };
            if gone.is_some() {
                self.wake.changed();
                return true;
            }
            self.wake.wait(seen, until);
        }
    }

    /// The entry goes if no lease has its marks.
    pub fn drop_unleased(&self, id: Uuid) {
        let gone = {
            let mut disks = self.map.lock().unwrap();
            let unleased = disks.get(&id).is_some_and(|running| running.capture.lock().unwrap().is_some());
            unleased.then(|| disks.remove(&id)).flatten()
        };
        self.wake.changed();
        drop(gone);
    }
}

/// The marks of a disk, out of its entry. Dropped, it gives them back, or, if the node let go
/// of the disk meanwhile, takes the entry out of the map.
pub struct Lease<'a, D: Device = Volume> {
    disks: &'a Disks<D>,
    id: Uuid,
    running: Arc<Running<D>>,
    disk: Option<Disk<D>>,
}

impl<D: Device> Lease<'_, D> {
    /// The lease's return takes the entry out.
    pub fn end(&self) {
        self.running.ended.store(true, SeqCst);
    }
}

impl<D: Device> std::ops::Deref for Lease<'_, D> {
    type Target = Disk<D>;
    fn deref(&self) -> &Disk<D> {
        self.disk.as_ref().expect("a lease has its marks until it is dropped")
    }
}

impl<D: Device> std::ops::DerefMut for Lease<'_, D> {
    fn deref_mut(&mut self) -> &mut Disk<D> {
        self.disk.as_mut().expect("a lease has its marks until it is dropped")
    }
}

impl<D: Device> Drop for Lease<'_, D> {
    fn drop(&mut self) {
        let mut disk = self.disk.take();
        let gone = {
            let mut disks = self.disks.map.lock().unwrap();
            if self.running.ended.load(SeqCst) {
                let current = disks.get(&self.id).is_some_and(|now| Arc::ptr_eq(now, &self.running));
                current.then(|| disks.remove(&self.id)).flatten()
            } else {
                *self.running.capture.lock().unwrap() = disk.take();
                None
            }
        };
        self.disks.wake.changed();
        drop((gone, disk));
    }
}
