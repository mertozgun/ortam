//! The kernels this node holds (ADR 0017). A Sandbox boots the kernel Control names for it,
//! never the host's: a stock Ubuntu `vmlinuz` without an initrd, and a read-only ext4 image of
//! that kernel's modules, which the guest mounts at `/lib/modules`. Both come in one image
//! built by `images/build-kernel.sh`: its filesystem holds `/vmlinuz` next to the modules
//! directory.
//!
//! A kernel is downloaded and verified like a base image (`base::Bases`), into files instead
//! of a volume. For version `v` the directory holds `v.img` (the image the VMs attach),
//! `v.vmlinuz` (copied out of it, because the hypervisor wants a file) and `v.sha256`, which is
//! written last: a version with that file is a verified kernel, whatever was interrupted
//! before.

use anyhow::{Context, Result, bail};
use ortam_proto::HeldBase;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::base::BaseVolumes;

pub struct KernelDir {
    dir: PathBuf,
    /// Copies `/vmlinuz` out of the image `(image, to)`.
    extract_vmlinuz: fn(&Path, &Path) -> Result<()>,
}

/// What a VM is launched with: the two files of its kernel and the node's guest image. Each
/// VM's unit binds the three files into its jail, and its user reads them: they are
/// world-readable, in directories anyone may enter.
#[derive(Clone)]
pub struct BootFiles {
    pub kernel: PathBuf,
    pub modules_img: PathBuf,
    pub guest_img: PathBuf,
}

impl KernelDir {
    pub fn new(dir: PathBuf) -> Result<Self> {
        Self::with_extractor(dir, vmlinuz_from_ext4)
    }

    /// Opens the directory, which belongs to this node alone, and removes what an interrupted
    /// download or commit left in it: every file that is not part of a verified kernel.
    fn with_extractor(dir: PathBuf, extract_vmlinuz: fn(&Path, &Path) -> Result<()>) -> Result<Self> {
        std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
        // Whatever the node's umask: the VMs' users enter the directory and read the files.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))?;
        let kernels = Self { dir, extract_vmlinuz };
        for entry in std::fs::read_dir(&kernels.dir)? {
            let path = entry?.path();
            let finished = matches!(path.extension().and_then(|e| e.to_str()), Some("img" | "vmlinuz" | "sha256"));
            let verified = path.file_stem().is_some_and(|version| kernels.complete(&version.to_string_lossy()));
            if !(finished && verified) {
                std::fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
            }
        }
        Ok(kernels)
    }

    /// A verified kernel is its mark and both files; a mark without them names nothing.
    fn complete(&self, version: &str) -> bool {
        ["sha256", "img", "vmlinuz"].iter().all(|extension| self.file(version, extension).is_file())
    }

    fn file(&self, version: &str, extension: &str) -> PathBuf {
        self.dir.join(format!("{version}.{extension}"))
    }

    /// The files to boot a held kernel with the guest image `guest_img`. The caller has made
    /// sure the kernel is held (`Bases::ensure`).
    pub fn boot_files(&self, version: &str, guest_img: &Path) -> BootFiles {
        BootFiles {
            kernel: self.file(version, "vmlinuz"),
            modules_img: self.file(version, "img"),
            guest_img: guest_img.to_owned(),
        }
    }
}

/// `debugfs` exits 0 also when the file is not in the image or could not be read or written
/// in full; it then says so on its error output, where otherwise only its version line goes.
fn vmlinuz_from_ext4(image: &Path, to: &Path) -> Result<()> {
    // `debugfs` splits its command at spaces, so both files, which lie in the kernel
    // directory, are named without it: the directory may hold spaces, a version holds none.
    let (dir, name) = (to.parent().context("no directory")?, to.file_name().context("no file name")?);
    let dump = format!("dump /vmlinuz {}", name.to_string_lossy());
    let out = std::process::Command::new("debugfs")
        .current_dir(dir)
        .args(["-R", &dump])
        .arg(image.file_name().context("no file name")?)
        .output()
        .context("run debugfs")?;
    let said = String::from_utf8_lossy(&out.stderr);
    let complaints: Vec<&str> = said.lines().filter(|line| !line.starts_with("debugfs ") && !line.trim().is_empty()).collect();
    if !out.status.success() || !complaints.is_empty() || std::fs::metadata(to).map_or(0, |m| m.len()) == 0 {
        bail!("copying /vmlinuz out of the kernel image {} failed: {}", image.display(), complaints.join("; "));
    }
    Ok(())
}

fn write_synced(path: &Path, contents: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut file = std::fs::File::create(path)?;
    file.write_all(contents)?;
    Ok(file.sync_all()?)
}

impl BaseVolumes for KernelDir {
    fn held(&self) -> Result<Vec<HeldBase>> {
        let mut held = Vec::new();
        for entry in std::fs::read_dir(&self.dir)? {
            let path = entry?.path();
            let version = path.file_stem().unwrap_or_default().to_string_lossy().into_owned();
            if path.extension().is_none_or(|e| e != "sha256") {
                continue;
            }
            // Read before the files are checked: a kernel removed in between has no mark
            // left, one committed in between is complete. Either way the answer is right.
            let sha256 = match std::fs::read_to_string(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                read => read?,
            };
            if self.complete(&version) {
                held.push(HeldBase { version, sha256 });
            }
        }
        Ok(held)
    }

    fn create_staging(&self, version: &str, size_bytes: u64) -> Result<PathBuf> {
        let staging = self.file(version, "staging");
        std::fs::File::create(&staging)?.set_len(size_bytes)?;
        Ok(staging)
    }

    fn commit(&self, version: &str, sha256: &str) -> Result<()> {
        let (staging, image, vmlinuz) = (self.file(version, "staging"), self.file(version, "img"), self.file(version, "vmlinuz"));
        let (unfinished, mark) = (self.file(version, "vmlinuz-staging"), self.file(version, "sha256-staging"));
        let committed = (|| -> Result<()> {
            (self.extract_vmlinuz)(&staging, &unfinished)?;
            for readable_by_vms in [&staging, &unfinished] {
                std::fs::set_permissions(readable_by_vms, std::fs::Permissions::from_mode(0o644))?;
            }
            std::fs::File::open(&unfinished)?.sync_all()?;
            std::fs::rename(&unfinished, &vmlinuz)?;
            std::fs::rename(&staging, &image)?;
            // The hash is the mark of a verified kernel: on disk only after both files are,
            // under its name only when complete.
            write_synced(&mark, sha256.as_bytes())?;
            std::fs::File::open(&self.dir)?.sync_all()?;
            std::fs::rename(&mark, self.file(version, "sha256"))?;
            Ok(std::fs::File::open(&self.dir)?.sync_all()?)
        })();
        if committed.is_err() {
            // Nothing of a kernel that did not get its mark stays: the next Start downloads again.
            // The mark goes first: it may be under its name already when the last sync fails.
            for left in [&self.file(version, "sha256"), &staging, &unfinished, &mark, &image, &vmlinuz] {
                let _ = std::fs::remove_file(left);
            }
        }
        committed
    }

    fn discard_staging(&self, version: &str) -> Result<()> {
        let _ = std::fs::remove_file(self.file(version, "vmlinuz-staging"));
        Ok(std::fs::remove_file(self.file(version, "staging"))?)
    }

    /// A VM that runs on the kernel keeps its files open; they go when it stops.
    fn remove(&self, version: &str) -> Result<()> {
        for extension in ["sha256", "vmlinuz", "img"] {
            match std::fs::remove_file(self.file(version, extension)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Stands in for `debugfs`: the "kernel" is the image's first four bytes.
    fn first_bytes(image: &Path, to: &Path) -> Result<()> {
        let image = std::fs::read(image)?;
        if image.len() < 4 {
            bail!("no /vmlinuz");
        }
        Ok(std::fs::write(to, &image[..4])?)
    }

    pub fn test_dir(dir: PathBuf) -> KernelDir {
        KernelDir::with_extractor(dir, first_bytes).unwrap()
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    #[test]
    fn a_kernel_is_held_only_once_its_image_and_vmlinuz_are_in_place() {
        let tmp = tempfile::tempdir().unwrap();
        let kernels = test_dir(tmp.path().join("kernels"));
        assert!(kernels.held().unwrap().is_empty());

        let staging = kernels.create_staging("linux-6.8.0-1", 8).unwrap();
        std::fs::write(&staging, b"KERNmods").unwrap();
        assert!(kernels.held().unwrap().is_empty(), "a download in progress is not a kernel");
        kernels.commit("linux-6.8.0-1", "abc").unwrap();
        assert_eq!(kernels.held().unwrap(), vec![HeldBase { version: "linux-6.8.0-1".into(), sha256: "abc".into() }]);
        let boot = kernels.boot_files("linux-6.8.0-1", Path::new("/guest.img"));
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&boot.kernel), mode(&boot.modules_img), mode(tmp.path().join("kernels").as_path())), (0o644, 0o644, 0o755));
        assert_eq!(std::fs::read(&boot.kernel).unwrap(), b"KERN");
        assert_eq!(std::fs::read(&boot.modules_img).unwrap(), b"KERNmods");
        assert_eq!(names(tmp.path().join("kernels").as_path()), ["linux-6.8.0-1.img", "linux-6.8.0-1.sha256", "linux-6.8.0-1.vmlinuz"]);

        // A second version beside it; removing one leaves the other.
        let staging = kernels.create_staging("linux-6.8.0-2", 8).unwrap();
        std::fs::write(&staging, b"NEWKmods").unwrap();
        kernels.commit("linux-6.8.0-2", "def").unwrap();
        kernels.remove("linux-6.8.0-1").unwrap();
        kernels.remove("linux-6.8.0-1").unwrap();
        assert_eq!(kernels.held().unwrap(), vec![HeldBase { version: "linux-6.8.0-2".into(), sha256: "def".into() }]);
        assert_eq!(std::fs::read(kernels.boot_files("linux-6.8.0-2", Path::new("/guest.img")).kernel).unwrap(), b"NEWK");
    }

    /// The whole way a Start takes: the archive is downloaded, checked against the registered
    /// hash, and only then held with its kernel copied out.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_missing_kernel_is_downloaded_verified_and_held_and_a_wrong_one_is_refused() {
        use crate::base::tests::Fixture;
        let f = Fixture::over(None, |dir| std::sync::Arc::new(test_dir(dir))).await;
        f.ensure(Some(&f.sha256)).await.unwrap();
        assert_eq!(f.bases.held().await.unwrap(), vec![HeldBase { version: f.version.clone(), sha256: f.sha256.clone() }]);
        assert_eq!(std::fs::read(f.volume("img")).unwrap(), f.raw);
        assert_eq!(std::fs::read(f.volume("vmlinuz")).unwrap(), &f.raw[..4]);
        // Held under one hash, asked for under another: refused, not replaced.
        let registered = "f".repeat(64);
        let err = f.ensure(Some(&registered)).await.unwrap_err().to_string();
        assert!(err.contains("was verified as SHA-256") && err.contains(&registered), "{err}");

        // An archive that unpacks to other bytes than registered leaves no kernel behind.
        let mut other = vec![0u8; 4 << 20];
        other[0] = 1;
        let f = Fixture::over(Some(other), |dir| std::sync::Arc::new(test_dir(dir))).await;
        let err = format!("{:#}", f.ensure(Some(&f.sha256)).await.unwrap_err());
        assert!(err.contains("not to its registered SHA-256"), "{err}");
        assert!(f.bases.held().await.unwrap().is_empty());
        assert!(!f.volume("img").exists() && !f.volume("vmlinuz").exists() && !f.volume("staging").exists());
    }

    /// A kernel removed (or a failed commit cleaned up) while the directory is listed is not
    /// held; it does not make the listing, and with it a Start on another kernel, fail.
    #[test]
    fn listing_the_kernels_while_another_one_is_removed_lists_the_rest() {
        let tmp = tempfile::tempdir().unwrap();
        let kernels = std::sync::Arc::new(test_dir(tmp.path().to_owned()));
        std::fs::write(kernels.create_staging("linux-6.8.0-2", 8).unwrap(), b"KEPTmods").unwrap();
        kernels.commit("linux-6.8.0-2", "kept").unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let removed = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let churn = {
            let (kernels, stop, removed) = (kernels.clone(), stop.clone(), removed.clone());
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    std::fs::write(kernels.create_staging("linux-6.8.0-1", 8).unwrap(), b"GONEmods").unwrap();
                    kernels.commit("linux-6.8.0-1", "gone").unwrap();
                    kernels.remove("linux-6.8.0-1").unwrap();
                    removed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            })
        };
        // Listed over and over until kernels were removed meanwhile, many times.
        let mut listed = Vec::new();
        while listed.len() < 20_000 || removed.load(std::sync::atomic::Ordering::Relaxed) < 50 {
            listed.push(kernels.held());
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        churn.join().unwrap();
        for held in listed {
            let held = held.expect("listing the kernels");
            assert!(held.contains(&HeldBase { version: "linux-6.8.0-2".into(), sha256: "kept".into() }), "{held:?}");
        }
    }

    #[test]
    fn a_node_that_starts_removes_what_an_interrupted_download_left_and_keeps_verified_kernels() {
        let tmp = tempfile::tempdir().unwrap();
        let kernels = test_dir(tmp.path().to_owned());
        std::fs::write(kernels.create_staging("linux-6.8.0-1", 8).unwrap(), b"KERNmods").unwrap();
        kernels.commit("linux-6.8.0-1", "abc").unwrap();
        // A download cut short, a commit cut short before and after its renames.
        // And a mark whose files a failed commit removed, alone and beside one of the two.
        for left in [
            "linux-6.8.0-2.staging", "linux-6.8.0-3.vmlinuz-staging", "linux-6.8.0-3.img", "linux-6.8.0-3.vmlinuz", "linux-6.8.0-3.sha256-staging",
            "linux-6.8.0-4.sha256", "linux-6.8.0-5.sha256", "linux-6.8.0-5.img",
        ] {
            std::fs::write(tmp.path().join(left), b"half").unwrap();
        }
        // The running node does not take a mark without its files for a kernel.
        assert_eq!(kernels.held().unwrap(), vec![HeldBase { version: "linux-6.8.0-1".into(), sha256: "abc".into() }]);
        let kernels = test_dir(tmp.path().to_owned());
        assert_eq!(names(tmp.path()), ["linux-6.8.0-1.img", "linux-6.8.0-1.sha256", "linux-6.8.0-1.vmlinuz"]);
        assert_eq!(kernels.held().unwrap().len(), 1);
    }

    #[test]
    fn an_image_without_a_kernel_is_not_committed_and_a_discarded_download_leaves_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let kernels = test_dir(tmp.path().to_owned());
        let staging = kernels.create_staging("linux-6.8.0-1", 2).unwrap();
        std::fs::write(&staging, b"no").unwrap();
        assert!(kernels.commit("linux-6.8.0-1", "abc").is_err());
        assert!(kernels.held().unwrap().is_empty());
        assert!(names(tmp.path()).is_empty(), "a commit that failed leaves nothing");
        // A download given up before its commit leaves nothing either.
        std::fs::write(kernels.create_staging("linux-6.8.0-1", 2).unwrap(), b"no").unwrap();
        kernels.discard_staging("linux-6.8.0-1").unwrap();
        assert!(names(tmp.path()).is_empty());
    }
}
