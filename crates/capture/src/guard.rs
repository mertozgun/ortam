//! What the node and `ortam-resume` share: a table of the holds of the node's cuts, in a file in tmpfs, one per volume
//! group and bound to it (ADR 0025, point 6).
//!
//! A cut writes an entry before it suspends a disk. `ortam-resume` takes over an entry that is a second old and resumes
//! its disk. Every change of an entry's state is a compare-and-swap of one word that holds the cut's incarnation and the
//! state, so a cut whose hold was taken over cannot keep it, and a helper that was delayed cannot act on a newer cut.
//! The table's clock is when the helper last looked at every entry; the node makes no cut while it stands still.
//!
//! | State | Set by | Means |
//! |---|---|---|
//! | `FREE` | node | nothing |
//! | `SETUP` | node | the entry is being written; nothing is suspended |
//! | `HELD` | node | the suspend follows or is in place |
//! | `ENDED` | node | the cut kept its hold; its own resume follows |
//! | `TAKEN` | helper | the helper resumed the disk, or tried to and tries again: the cut is not used |
//! | `BUSY` | helper | the helper is acting on it; nobody else changes it |

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

use crate::dm::Control;

/// A hold this old is the helper's to end, in milliseconds.
pub const TAKE_OVER_MS: u64 = 1000;
/// A clock that stands still for longer allows no cut.
const FRESH_MS: u64 = 1000;
/// How long a cut waits for the helper to end its work on an earlier hold of the disk.
const PATIENCE_MS: u64 = 100;
/// How long the end of a cut waits for the helper to end its work on the cut's hold.
const FREE_WITHIN_MS: u64 = 1000;
/// Far more than the holds a node has at once: one per lane.
const ENTRIES: usize = 64;
/// A device-mapper UUID, `LVM-` and 64 characters, padded with zeroes.
const UUID_WORDS: usize = 9;
/// The group's name as device-mapper writes it, and a `-`.
const GROUP_WORDS: usize = 16;

const FREE: u64 = 0;
const SETUP: u64 = 1;
const HELD: u64 = 2;
const ENDED: u64 = 3;
const TAKEN: u64 = 4;
const BUSY: u64 = 5;
const STATE: u64 = 255;

/// Milliseconds since boot, sleep included.
pub fn boot_ms() -> u64 {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: fills a timespec; this clock exists on every kernel in use.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) };
    t.tv_sec as u64 * 1000 + t.tv_nsec as u64 / 1_000_000
}

#[repr(C)]
struct Entry {
    /// Incarnation << 8 | state.
    word: AtomicU64,
    /// When the hold began, in boot milliseconds; written before the word says `HELD`.
    since: AtomicU64,
    uuid: [AtomicU64; UUID_WORDS],
}

#[repr(C)]
struct Layout {
    /// When the helper began its last pass that ended without a failure.
    clock: AtomicU64,
    /// The group the table is bound to: the length of its name, then the name.
    group_len: AtomicU64,
    group: [AtomicU64; GROUP_WORDS],
    entries: [Entry; ENTRIES],
}

type Words<const N: usize> = [u64; N];

fn pack<const N: usize>(text: &[u8]) -> io::Result<Words<N>> {
    if text.len() > N * 8 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut words = [0; N];
    for (word, chunk) in words.iter_mut().zip(text.chunks(8)) {
        let mut bytes = [0; 8];
        bytes[..chunk.len()].copy_from_slice(chunk);
        *word = u64::from_le_bytes(bytes);
    }
    Ok(words)
}

/// A device-mapper UUID as the table holds it: not empty, no zero byte.
fn uuid_words(uuid: &str) -> io::Result<Words<UUID_WORDS>> {
    if uuid.is_empty() || uuid.contains('\0') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    pack(uuid.as_bytes())
}

/// A UUID as it was packed, the bytes before the first zero; `into` holds it.
fn text<'a>(words: &Words<UUID_WORDS>, into: &'a mut [u8; UUID_WORDS * 8]) -> Option<&'a str> {
    for (chunk, word) in into.chunks_mut(8).zip(words) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    let len = into.iter().position(|b| *b == 0).unwrap_or(into.len());
    std::str::from_utf8(&into[..len]).ok()
}

fn load<const N: usize>(words: &[AtomicU64; N]) -> Words<N> {
    std::array::from_fn(|i| words[i].load(SeqCst))
}

fn busy() -> io::Error {
    io::ErrorKind::ResourceBusy.into()
}

/// A state this build does not know (a helper or node of another build wrote it): nothing acts on the entry.
fn unknown(state: u64) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("an entry of the table of holds is in state {state}, which this build does not know"))
}

/// The hold of one cut: its entry and its incarnation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Claim(u64);

impl Claim {
    fn entry(self) -> usize {
        (self.0 & STATE) as usize
    }
    fn word(self, state: u64) -> u64 {
        self.0 & !STATE | state
    }
    /// For an `AtomicU64` of the caller: never 0.
    pub fn raw(self) -> u64 {
        self.0
    }
    pub fn from_raw(raw: u64) -> Option<Self> {
        (raw & !STATE != 0 && ((raw & STATE) as usize) < ENTRIES).then_some(Self(raw))
    }
}

/// The table, mapped and locked in memory while the value lives.
pub struct Table {
    at: std::ptr::NonNull<Layout>,
    file: File,
}
// SAFETY: the mapping is reached through atomics only.
unsafe impl Send for Table {}
// SAFETY: as above.
unsafe impl Sync for Table {}

impl Drop for Table {
    fn drop(&mut self) {
        // SAFETY: the mapping `open` made; nothing borrows it once the table is gone.
        unsafe { libc::munmap(self.at.as_ptr().cast(), size_of::<Layout>()) };
    }
}

impl Table {
    fn at(&self) -> &Layout {
        // SAFETY: mapped while `self` lives.
        unsafe { self.at.as_ref() }
    }

    /// The table of the volume group `group`, made by whichever of the node and the helper comes first, which binds it
    /// to the group. Another group's table is refused before anything in it is read or changed.
    pub fn open(path: &Path, group: &str) -> io::Result<Self> {
        // The name as device-mapper writes it, and its length: two names of one length differ in a word that is not
        // zero in either.
        if group.is_empty() || group.contains('\0') {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let name = format!("{}-", group.replace('-', "--"));
        let words = pack::<GROUP_WORDS>(name.as_bytes())?;
        let file = OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(path)?;
        let size = size_of::<Layout>();
        if file.metadata()?.len() < size as u64 {
            file.set_len(size as u64)?;
        }
        // SAFETY: a shared mapping of a file at least as large; the table unmaps it.
        let table = unsafe {
            let flags = libc::MAP_SHARED | libc::MAP_POPULATE;
            let at = libc::mmap(std::ptr::null_mut(), size, libc::PROT_READ | libc::PROT_WRITE, flags, file.as_raw_fd(), 0);
            if at == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            let table = Self { at: std::ptr::NonNull::new_unchecked(at.cast()), file };
            if libc::mlock(at, size) != 0 {
                return Err(io::Error::last_os_error());
            }
            table
        };
        let bound = |word: &AtomicU64, value| word.compare_exchange(0, value, SeqCst, SeqCst).map_or_else(|found| found == value, |_| true);
        let at = table.at();
        if !bound(&at.group_len, name.len() as u64) || !at.group.iter().zip(words).all(|(word, value)| bound(word, value)) {
            return Err(io::Error::other(format!("{} is the table of another volume group", path.display())));
        }
        Ok(table)
    }

    /// The helper's: one per table.
    pub fn serve(path: &Path, group: &str) -> io::Result<Self> {
        let table = Self::open(path, group)?;
        // SAFETY: a call without pointers.
        if unsafe { libc::flock(table.file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::other(format!("another ortam-resume serves {}: {}", path.display(), io::Error::last_os_error())));
        }
        Ok(table)
    }

    pub fn beat(&self, ms: u64) {
        self.at().clock.store(ms, SeqCst);
    }

    /// The helper has looked at every entry within the last second.
    pub fn is_served(&self) -> bool {
        let set = self.at().clock.load(SeqCst);
        set != 0 && boot_ms().checked_sub(set).is_some_and(|age| age <= FRESH_MS)
    }

    /// The UUID of an entry that is not free, read between two equal reads of its word.
    fn uuid_of(entry: &Entry, word: u64) -> Option<Words<UUID_WORDS>> {
        let uuid = load(&entry.uuid);
        (entry.word.load(SeqCst) == word).then_some(uuid)
    }

    /// Whether a cut or the helper may hold the device `uuid`: an entry of it is not free (or was being changed while it
    /// was read). Only they resume such a device.
    pub fn holds(&self, uuid: &str) -> bool {
        let Ok(id) = uuid_words(uuid) else { return false };
        self.at().entries.iter().any(|entry| {
            let word = entry.word.load(SeqCst);
            // An entry in a state this build does not know may hold any device.
            word & STATE > BUSY || (word & STATE != FREE && Self::uuid_of(entry, word).is_none_or(|held| held == id))
        })
    }

    /// The state of an entry that this build does not know, if one is.
    pub fn unknown(&self) -> Option<u64> {
        self.at().entries.iter().map(|entry| entry.word.load(SeqCst) & STATE).find(|state| *state > BUSY)
    }

    /// Whether any entry is not free.
    pub fn holds_any(&self) -> bool {
        self.at().entries.iter().any(|entry| entry.word.load(SeqCst) & STATE != FREE)
    }

    /// Entries that earlier cuts of the device `uuid` left are freed: before a cut, and before the node lets anything
    /// else (LVM) have the device. Busy (`ResourceBusy`): the helper has acted on one of them for 100 ms and still does.
    pub fn retire(&self, uuid: &str) -> io::Result<()> {
        let id = uuid_words(uuid)?;
        // Before anything is changed; and again per entry, for one written meanwhile.
        if let Some(state) = self.unknown() {
            return Err(unknown(state));
        }
        for entry in &self.at().entries {
            for waited in 0.. {
                let word = entry.word.load(SeqCst);
                if matches!(word & STATE, FREE | SETUP) {
                    break;
                }
                if word & STATE > BUSY {
                    return Err(unknown(word & STATE));
                }
                // A word that changed while the UUID was read is read again.
                match Self::uuid_of(entry, word) {
                    Some(uuid) if uuid != id => break,
                    Some(_) if word & STATE != BUSY && entry.word.compare_exchange(word, word & !STATE | FREE, SeqCst, SeqCst).is_ok() => break,
                    _ => {}
                }
                if waited == PATIENCE_MS {
                    return Err(busy());
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
        Ok(())
    }

    /// Before a suspend of the device `uuid`, which its caller found running and nobody else suspends: what earlier
    /// cuts of it left is retired, and a free entry is claimed. Busy (`ResourceBusy`): as `retire`, or no entry is free.
    pub fn claim(&self, uuid: &str) -> io::Result<Claim> {
        let id = uuid_words(uuid)?;
        self.retire(uuid)?;
        for (i, entry) in self.at().entries.iter().enumerate() {
            let word = entry.word.load(SeqCst);
            let mine = (word & !STATE) + (STATE + 1);
            // Written by another build since `retire` looked: refused as `retire` refuses it.
            if word & STATE > BUSY {
                return Err(unknown(word & STATE));
            }
            if word & STATE != FREE || entry.word.compare_exchange(word, mine | SETUP, SeqCst, SeqCst).is_err() {
                continue;
            }
            for (to, value) in entry.uuid.iter().zip(id) {
                to.store(value, SeqCst);
            }
            entry.since.store(boot_ms(), SeqCst);
            if entry.word.compare_exchange(mine | SETUP, mine | HELD, SeqCst, SeqCst).is_ok() {
                return Ok(Claim(mine | i as u64));
            }
        }
        Err(io::Error::new(io::ErrorKind::ResourceBusy, "the table of holds is full"))
    }

    /// While the device is still suspended: the hold is the cut's, and stays so (the helper may still resume the
    /// device later, which changes nothing that was checked). False: the helper took it over.
    pub fn keep(&self, claim: Claim) -> bool {
        let entry = &self.at().entries[claim.entry()];
        entry.word.compare_exchange(claim.word(HELD), claim.word(ENDED), SeqCst, SeqCst).is_ok()
    }

    /// Once the device runs again, by the cut's resume, or the suspend failed. The helper's work on the entry ends
    /// first, so that nothing it decided is done later to a disk the node has given to LVM; if that takes longer than
    /// a second, the entry stays, for the next cut of the device or the next start of the node.
    pub fn free(&self, claim: Claim) {
        let entry = &self.at().entries[claim.entry()];
        for waited in 0.. {
            let word = entry.word.load(SeqCst);
            if word & !STATE != claim.word(0) || !matches!(word & STATE, HELD | ENDED | TAKEN | BUSY) {
                return;
            }
            if word & STATE != BUSY && entry.word.compare_exchange(word, claim.word(FREE), SeqCst, SeqCst).is_ok() {
                return;
            }
            if waited == FREE_WITHIN_MS {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    /// When a node starts, after it took its group's lock (so no cut of an earlier node of the group goes on), and
    /// before it lets LVM change any of the group's volumes: what an earlier node left is freed, once the helper is
    /// done with it, unless its device is still suspended, which the helper ends. Busy (`ResourceBusy`): the helper has
    /// acted on an entry for a second and still does.
    pub fn forget(&self, mut suspended: impl FnMut(&str) -> bool) -> io::Result<()> {
        // Before anything is changed; and again per entry, for one written meanwhile.
        if let Some(state) = self.unknown() {
            return Err(unknown(state));
        }
        let mut left = Ok(());
        for entry in &self.at().entries {
            for waited in 0.. {
                let word = entry.word.load(SeqCst);
                let gone = match word & STATE {
                    SETUP => true,
                    HELD | ENDED | TAKEN => match Self::uuid_of(entry, word) {
                        Some(uuid) => text(&uuid, &mut [0; UUID_WORDS * 8]).is_none_or(|uuid| !suspended(uuid)),
                        None => continue,
                    },
                    BUSY if waited < FREE_WITHIN_MS => {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                        continue;
                    }
                    BUSY => {
                        left = Err(busy());
                        break;
                    }
                    FREE => false,
                    state => return Err(unknown(state)),
                };
                if !gone || entry.word.compare_exchange(word, word & !STATE | FREE, SeqCst, SeqCst).is_ok() {
                    break;
                }
            }
        }
        left
    }

    /// The helper's pass, at `now`: `act` is given the UUID of each hold to end and how long it has lasted, and resumes
    /// its device if that is suspended. Holds that are older than a second, holds taken over before (a suspend that was
    /// still draining when the helper looked first ends later, and one whose resume failed is tried again), and entries
    /// a helper that died was acting on. A device that is gone (`ENXIO`) frees its entry. An entry in a state this
    /// build does not know is left as it is (`unknown`). Whether no `act` failed and no entry was unknown.
    pub fn look(&self, now: u64, mut act: impl FnMut(&str, u64) -> io::Result<()>) -> bool {
        let mut complete = true;
        for entry in &self.at().entries {
            let word = entry.word.load(SeqCst);
            if word & STATE > BUSY {
                complete = false;
                continue;
            }
            let age = now.saturating_sub(entry.since.load(SeqCst));
            let due = match word & STATE {
                HELD | ENDED => age >= TAKE_OVER_MS,
                // Only one helper has the table's lock: a `BUSY` entry is a dead one's.
                TAKEN | BUSY => true,
                _ => false,
            };
            if !due || entry.word.compare_exchange(word, word & !STATE | BUSY, SeqCst, SeqCst).is_err() {
                continue;
            }
            let mut bytes = [0; UUID_WORDS * 8];
            let result = match text(&load(&entry.uuid), &mut bytes) {
                Some(uuid) if !uuid.is_empty() => act(uuid, age),
                // Never claimed so: nothing to resume.
                _ => Err(io::Error::from_raw_os_error(libc::ENXIO)),
            };
            let gone = result.as_ref().is_err_and(|e| e.raw_os_error() == Some(libc::ENXIO));
            // Taken also if it failed (what it did before the failure may have changed the device): the next pass tries
            // again.
            let to = if gone { FREE } else { TAKEN };
            let _ = entry.word.compare_exchange(word & !STATE | BUSY, word & !STATE | to, SeqCst, SeqCst);
            complete &= result.is_ok() || gone;
        }
        complete
    }
}

/// The table as a node uses it, with device-mapper: a device that is still suspended keeps its entries, for the helper
/// to resume.
pub struct Holds {
    pub table: Table,
    pub(crate) control: Control,
}

impl Holds {
    pub fn open(path: &Path, group: &str) -> io::Result<Self> {
        Ok(Self { control: Control::open()?, table: Table::open(path, group)? })
    }

    /// `Table::forget`, keeping the entries of a device that is suspended or cannot be asked.
    pub fn forget(&self) -> io::Result<()> {
        self.table.forget(|uuid| self.control.status(uuid).map_or_else(|e| e.raw_os_error() != Some(libc::ENXIO), |s| s.suspended))
    }

    /// Before the node lets LVM change a volume that was not taken at rest (`Settled::at_rest` does this itself):
    /// `ortam-resume` is done with every earlier hold of it. `ResourceBusy`: it still acts on one; try again later.
    /// A suspended volume is refused (`ResourceBusy`): its hold is still the helper's to end.
    pub fn retire(&self, uuid: &str) -> io::Result<()> {
        match self.control.status(uuid) {
            Ok(status) if status.suspended => Err(busy()),
            Err(e) if e.raw_os_error() != Some(libc::ENXIO) => Err(e),
            _ => self.table.retire(uuid),
        }
    }
}

#[cfg(test)]
#[path = "guard_tests.rs"]
mod tests;
