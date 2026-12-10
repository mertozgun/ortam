//! The local socket under a permissive umask. Alone in this file: the umask belongs to the
//! whole process.

use ortam_proto::local;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Everything in `dir` another local user could reach: a socket with any mode but `0600`, or a
/// directory that is not `0700`.
fn reachable_by_others(dir: &Path, staging_seen: &AtomicUsize) -> Vec<String> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        // An entry can vanish between the listing and the look.
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        let mode = meta.permissions().mode() & 0o7777;
        if meta.is_dir() {
            staging_seen.fetch_add(1, Ordering::Relaxed);
            if mode != 0o700 {
                found.push(format!(
                    "directory {:?} with mode {mode:04o}",
                    entry.file_name()
                ));
            }
        } else if !meta.file_type().is_socket() || mode != 0o600 {
            found.push(format!("{:?} with mode {mode:04o}", entry.file_name()));
        }
    }
    found
}

#[tokio::test(flavor = "multi_thread")]
async fn the_socket_is_never_reachable_by_another_user_under_umask_zero() {
    unsafe { libc::umask(0) };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.sock");

    let stop = Arc::new(AtomicBool::new(false));
    let staging_seen = Arc::new(AtomicUsize::new(0));
    let watcher = std::thread::spawn({
        let (dir, stop, staging_seen) = (dir.path().to_owned(), stop.clone(), staging_seen.clone());
        move || {
            let mut found = Vec::new();
            while !stop.load(Ordering::Relaxed) {
                found.extend(reachable_by_others(&dir, &staging_seen));
            }
            found
        }
    });

    // Bind again and again until the watcher has looked while the socket was being staged
    // often enough to have caught a wrong mode there.
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut binds = 0;
    while staging_seen.load(Ordering::Relaxed) < 50 {
        assert!(
            Instant::now() < deadline,
            "the watcher saw the staging directory too rarely"
        );
        let _listener = local::bind(&path, None, local::Peers::new([])).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
            0o600
        );
        binds += 1;
    }
    stop.store(true, Ordering::Relaxed);
    let found = watcher.join().unwrap();
    assert!(found.is_empty(), "after {binds} binds: {found:?}");
    // Nothing but the socket is left.
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}
