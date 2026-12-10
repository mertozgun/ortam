//! What a cut needs in memory while a disk is held: present, locked, and not copied on a write after a `fork`.

use std::io;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::time::Instant;

const PAGE: usize = 4096;

fn check(r: libc::c_int) -> io::Result<()> {
    if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// Zeroed words on pages of their own.
pub struct Pinned {
    at: *mut u64,
    len: usize,
}
// SAFETY: owns its mapping; shared access is plain shared access to u64.
unsafe impl Send for Pinned {}
// SAFETY: as above.
unsafe impl Sync for Pinned {}

impl Pinned {
    pub fn new(len: usize) -> io::Result<Self> {
        let bytes = len.checked_mul(8).filter(|b| *b <= isize::MAX as usize - PAGE).ok_or(io::ErrorKind::OutOfMemory)?;
        let bytes = bytes.next_multiple_of(PAGE).max(PAGE);
        // SAFETY: a new anonymous mapping, checked, owned by the value from here on.
        let at = unsafe {
            libc::mmap(std::ptr::null_mut(), bytes, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0)
        };
        if at == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let pinned = Self { at: at.cast(), len };
        // SAFETY: the mapping made above. Not shared with a child first, then made present and locked.
        unsafe {
            check(libc::madvise(at, bytes, libc::MADV_DONTFORK))?;
            check(libc::mlock(at, bytes))?;
        }
        Ok(pinned)
    }
}
impl Drop for Pinned {
    fn drop(&mut self) {
        // SAFETY: unmaps exactly what `new` mapped.
        unsafe { libc::munmap(self.at.cast(), (self.len * 8).next_multiple_of(PAGE).max(PAGE)) };
    }
}
impl Deref for Pinned {
    type Target = [u64];
    fn deref(&self) -> &[u64] {
        // SAFETY: `len` initialized words, owned.
        unsafe { std::slice::from_raw_parts(self.at, self.len) }
    }
}
impl DerefMut for Pinned {
    fn deref_mut(&mut self) -> &mut [u64] {
        // SAFETY: as above, and `&mut self` is the only access.
        unsafe { std::slice::from_raw_parts_mut(self.at, self.len) }
    }
}

/// Makes the calling thread able to hold a disk: its stack and the program's files in memory stay there. A child
/// the thread itself forks has no stack. The rest of the heap a cut reads stays only because the host has no swap
/// (ADR 0025, point 10).
pub fn pin_thread() -> io::Result<()> {
    let mut start = std::ptr::null_mut();
    let mut len = 0;
    // SAFETY: pthread calls on the calling thread, with an attribute object they initialize; the range they name is
    // the thread's own stack.
    unsafe {
        let mut attr = std::mem::zeroed();
        let mut r = libc::pthread_getattr_np(libc::pthread_self(), &mut attr);
        if r == 0 {
            r = libc::pthread_attr_getstack(&attr, &mut start, &mut len);
            libc::pthread_attr_destroy(&mut attr);
        }
        if r != 0 {
            return Err(io::Error::from_raw_os_error(r));
        }
        check(libc::madvise(start, len, libc::MADV_DONTFORK))?;
        check(libc::mlock(start, len))?;
    }
    lock_program_files()
}

/// The program's files are locked once for the process: a lock of a mapping holds for every thread, and locking them
/// again for each thread holds the process's memory map for as long as it reads them (with a large program, long
/// enough to stall every page fault meanwhile). A forked child, which inherits no locks, locks them again. Files
/// mapped after the first call are not locked by a later one (the node maps its program's files before its first
/// lane or copy thread starts).
fn lock_program_files() -> io::Result<()> {
    static LOCKED_BY: std::sync::Mutex<Option<u32>> = std::sync::Mutex::new(None);
    let mut locked_by = LOCKED_BY.lock().unwrap_or_else(|e| e.into_inner());
    if *locked_by == Some(std::process::id()) {
        return Ok(());
    }
    for line in std::fs::read_to_string("/proc/self/maps")?.lines() {
        let mut fields = line.split_whitespace();
        let (Some(range), Some(access), Some(_), Some(_), Some(inode)) = (fields.next(), fields.next(), fields.next(), fields.next(), fields.next()) else {
            continue;
        };
        let bounds = range.split_once('-').and_then(|(a, b)| Some((usize::from_str_radix(a, 16).ok()?, usize::from_str_radix(b, 16).ok()?)));
        if let Some((from, to)) = bounds.filter(|_| access.starts_with('r') && inode != "0" && !line.contains("anon_inode")) {
            // SAFETY: locks pages; a range that is gone by now is an error.
            check(unsafe { libc::mlock(from as *const _, to - from) })?;
        }
    }
    *locked_by = Some(std::process::id());
    Ok(())
}

/// Counts down to 0 and can be waited for with a limit, without a lock: how a cutter waits for copy threads. On a
/// page of its own, like `Pinned`.
pub struct Countdown(Pinned);

impl Countdown {
    pub fn new() -> io::Result<Self> {
        Pinned::new(1).map(Self)
    }
    fn count(&self) -> &AtomicU32 {
        // SAFETY: the word is pinned memory of this value, reached only as this atomic.
        unsafe { AtomicU32::from_ptr(self.0.at.cast()) }
    }
    pub fn set(&self, jobs: u32) {
        self.count().store(jobs, SeqCst);
    }
    pub fn done(&self) {
        if self.count().fetch_sub(1, SeqCst) == 1 {
            // SAFETY: wakes waiters on the address of a live atomic.
            unsafe { libc::syscall(libc::SYS_futex, self.count(), libc::FUTEX_WAKE | libc::FUTEX_PRIVATE_FLAG, i32::MAX) };
        }
    }
    /// Whether it is 0, now or at the latest at `deadline`.
    pub fn wait_until(&self, deadline: Instant) -> bool {
        loop {
            let left = self.count().load(SeqCst);
            let rest = deadline.saturating_duration_since(Instant::now());
            if left == 0 || rest.is_zero() {
                return left == 0;
            }
            let limit = libc::timespec { tv_sec: rest.as_secs() as _, tv_nsec: rest.subsec_nanos() as _ };
            // SAFETY: waits on the address of a live atomic; every way it can return ends in another look.
            unsafe { libc::syscall(libc::SYS_futex, self.count(), libc::FUTEX_WAIT | libc::FUTEX_PRIVATE_FLAG, left, &limit) };
        }
    }
}
