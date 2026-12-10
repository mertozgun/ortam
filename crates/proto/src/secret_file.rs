//! The one rule for every secret a binary reads from disk (ADR 0014): a regular file, not a
//! symlink, owned by the user the service runs as, with mode `0400` or stricter.

use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;
use zeroize::Zeroizing;

fn refuse(path: &Path, why: impl std::fmt::Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("secret file {}: {why}", path.display()),
    )
}

/// Reads a secret of at most `max_bytes`. The checks run on the opened descriptor, so the file
/// cannot be swapped between the check and the read.
pub fn read(path: &Path, max_bytes: u64) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "open secret file {} (it must exist and not be a symlink): {e}",
                    path.display()
                ),
            )
        })?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(refuse(path, "not a regular file"));
    }
    let my_uid = unsafe { libc::geteuid() };
    if meta.uid() != my_uid {
        return Err(refuse(
            path,
            format!(
                "owned by uid {}, expected the service uid {my_uid}",
                meta.uid()
            ),
        ));
    }
    let mode = meta.mode() & 0o7777;
    if mode & !0o400 != 0 {
        return Err(refuse(
            path,
            format!("unsafe mode {mode:04o}; must be 0400 or stricter"),
        ));
    }
    if meta.len() > max_bytes {
        return Err(refuse(
            path,
            format!("too large ({} bytes, at most {max_bytes})", meta.len()),
        ));
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    file.read_to_end(&mut raw)?;
    Ok(raw)
}

/// [`read`] for a secret that is text.
pub fn read_string(path: &Path, max_bytes: u64) -> io::Result<Zeroizing<String>> {
    let raw = read(path, max_bytes)?;
    match std::str::from_utf8(&raw) {
        Ok(text) => Ok(Zeroizing::new(text.to_owned())),
        Err(_) => Err(refuse(path, "not UTF-8 text")),
    }
}

/// Writes `secret` to `path` with mode `0400`, replacing what is there in one step: a reader
/// sees the old file or the new one, and a crash leaves one of the two.
pub fn replace(path: &Path, secret: &[u8]) -> io::Result<()> {
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let name = path
        .file_name()
        .ok_or_else(|| refuse(path, "not a file path"))?
        .to_string_lossy();
    let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let written = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(&tmp)?;
        file.write_all(secret)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)?;
        File::open(dir)?.sync_all()
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    fn chmod(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn reads_only_an_owner_read_only_regular_file() {
        let dir = std::env::temp_dir().join(format!("ortam-secret-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("secret");
        replace(&file, b"first").unwrap();
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o7777,
            0o400
        );
        replace(&file, b"second").unwrap();
        assert_eq!(read(&file, 16).unwrap().as_slice(), b"second");
        assert_eq!(read_string(&file, 16).unwrap().as_str(), "second");
        assert!(read(&file, 5).is_err(), "longer than the limit");

        for loose in [0o600, 0o440, 0o404, 0o500] {
            chmod(&file, loose);
            assert!(read(&file, 16).is_err(), "mode {loose:o}");
        }
        chmod(&file, 0o400);

        let link = dir.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(read(&link, 16).is_err(), "symlink");
        assert!(read(&dir, 16).is_err(), "directory");
        assert!(read(&dir.join("missing"), 16).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
