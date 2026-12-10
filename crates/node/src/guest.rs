//! The guest program every VM runs, `ortam-guest`, comes from the node at each Start and not
//! from the Sandbox's disk. The node is installed with its own `ortam-guest`; at startup it
//! puts that program into a small read-only filesystem image (ext2, which the guest mounts
//! with its ext4 driver), which every VM attaches as a disk with the serial `ortam-guest`. The
//! base image finds that disk by its serial, mounts it at `/run/ortam-guest` and starts the
//! guest from it.
//!
//! The program must be statically linked: it runs on every base image a Sandbox was ever created
//! from, whatever C library that base has.
//!
//! So a Sandbox runs the guest of the node it was last started on, and an upgraded node gives
//! every Sandbox the new guest at its next Start.
//!
//! The directory holds `ortam-guest.img` and nothing else between startups. A new image is
//! renamed over the last one. A VM keeps the image it booted with: its unit binds the file into
//! its jail and Cloud Hypervisor holds it open, so the image a restarted node writes in its place
//! reaches only the VMs started after.

use anyhow::{Context, Result, bail};
use sha2::{Digest as _, Sha256};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

/// The guest program as this node delivers it.
#[derive(Debug, Clone)]
pub struct GuestImage {
    /// The image every VM attaches read-only.
    pub path: PathBuf,
    /// The SHA-256 of the program in it, as hexadecimal.
    pub program_sha256: String,
}

/// Makes a filesystem image of `size_bytes` at `image` that holds the files of the directory `tree`.
type MakeImage = fn(tree: &Path, image: &Path, size_bytes: u64) -> Result<()>;

impl GuestImage {
    /// Puts `program` into a new image in `dir`, which belongs to this node alone, and renames
    /// it over the last one. Anything else an earlier node left there is removed first.
    pub fn build(program: &Path, dir: &Path) -> Result<Self> {
        Self::build_with(program, dir, mke2fs)
    }

    fn build_with(program: &Path, dir: &Path, make: MakeImage) -> Result<Self> {
        let bytes = std::fs::read(program).with_context(|| format!("read the guest program {}", program.display()))?;
        if !bytes.starts_with(b"\x7fELF") {
            bail!("{} is not a program (no ELF header); --guest-bin names the ortam-guest to deliver", program.display());
        }
        if needs_a_loader(&bytes).with_context(|| format!("read the ELF headers of {}", program.display()))? {
            bail!(
                "{} is not statically linked, so it would run on the C library of each Sandbox; build it with --target x86_64-unknown-linux-musl",
                program.display()
            );
        }
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        // Whatever the node's umask: systemd binds the image into each VM's jail, and the VM's
        // user reads it.
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
        let path = dir.join("ortam-guest.img");
        for entry in std::fs::read_dir(dir)? {
            let left = entry?.path();
            if left == path {
                continue;
            }
            if left.is_dir() {
                std::fs::remove_dir_all(&left)
            } else {
                std::fs::remove_file(&left)
            }
            .with_context(|| format!("remove {}", left.display()))?;
        }

        let tree = dir.join("tree");
        std::fs::create_dir(&tree)?;
        std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(0o755))?;
        let in_tree = tree.join("ortam-guest");
        std::fs::write(&in_tree, &bytes)?;
        std::fs::set_permissions(&in_tree, std::fs::Permissions::from_mode(0o755))?;

        let staging = dir.join("ortam-guest.img.staging");
        make(&tree, &staging, image_size(bytes.len() as u64))?;
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o644))?;
        std::fs::File::open(&staging)?.sync_all()?;
        std::fs::rename(&staging, &path)?;
        std::fs::File::open(dir)?.sync_all()?;
        std::fs::remove_dir_all(&tree)?;
        Ok(Self {
            path,
            program_sha256: format!("{:x}", Sha256::digest(&bytes)),
        })
    }
}

/// Whether the x86-64 ELF program has a program header of type `PT_INTERP`, which names the
/// dynamic loader that starts it.
fn needs_a_loader(elf: &[u8]) -> Result<bool> {
    const PT_INTERP: u64 = 3;
    const ET_EXEC: u64 = 2;
    const ET_DYN: u64 = 3;
    const EM_X86_64: u64 = 62;
    let field = |at: usize, len: usize| -> Result<u64> {
        let bytes = at.checked_add(len).and_then(|end| elf.get(at..end)).context("the file ends in its headers")?;
        Ok(bytes.iter().rev().fold(0, |value, byte| value << 8 | u64::from(*byte)))
    };
    if elf.get(4..6) != Some(&[2, 1]) || !matches!(field(16, 2)?, ET_EXEC | ET_DYN) || field(18, 2)? != EM_X86_64 {
        bail!("not a program for x86-64");
    }
    let (headers, size, count) = (field(32, 8)?, field(54, 2)?, field(56, 2)?);
    for n in 0..count {
        let at = headers.checked_add(n * size).context("the program headers are not in the file")?;
        if field(usize::try_from(at)?, 4)? == PT_INTERP {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Room for the program and for the filesystem's own blocks, in whole MiB.
fn image_size(program_bytes: u64) -> u64 {
    const MIB: u64 = 1 << 20;
    (program_bytes + program_bytes / 8 + MIB).div_ceil(MIB) * MIB
}

/// `mke2fs -d`, from the host's e2fsprogs. The host's `/etc/mke2fs.conf` is not read
/// (`MKE2FS_CONFIG=/dev/null`), so the filesystem is ext2 with e2fsprogs' built-in features
/// only, which any kernel's ext4 driver mounts, whatever defaults the host's e2fsprogs has.
fn mke2fs(tree: &Path, image: &Path, size_bytes: u64) -> Result<()> {
    let out = std::process::Command::new("mke2fs")
        .env("MKE2FS_CONFIG", "/dev/null")
        .args(["-q", "-F", "-m", "0", "-L", "ortam-guest", "-d"])
        .arg(tree)
        .arg(image)
        .arg(format!("{}k", size_bytes / 1024))
        .output()
        .context("run mke2fs")?;
    if !out.status.success() {
        bail!("mke2fs for the guest image failed ({}): {}", out.status, String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PT_LOAD: u32 = 1;
    const PT_INTERP: u32 = 3;

    /// A program with these program headers, and `content` behind them.
    fn elf(headers: &[u32], content: &[u8]) -> Vec<u8> {
        let mut bytes = b"\x7fELF\x02\x01".to_vec();
        bytes.resize(64, 0);
        bytes[16] = 3;
        bytes[18] = 62;
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&(headers.len() as u16).to_le_bytes());
        for header in headers {
            bytes.extend(header.to_le_bytes());
            bytes.extend([0; 52]);
        }
        bytes.extend(content);
        bytes
    }

    fn guest(version: &str) -> Vec<u8> {
        elf(&[PT_LOAD], version.as_bytes())
    }

    /// Stands in for `mke2fs`: the "image" is the program's bytes, padded to the size.
    fn copy_of_program(tree: &Path, image: &Path, size_bytes: u64) -> Result<()> {
        let mut bytes = std::fs::read(tree.join("ortam-guest"))?;
        assert!(bytes.len() as u64 <= size_bytes);
        bytes.resize(size_bytes as usize, 0);
        Ok(std::fs::write(image, bytes)?)
    }

    fn failing(_: &Path, _: &Path, _: u64) -> Result<()> {
        bail!("no room")
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    fn program(dir: &Path, bytes: &[u8]) -> PathBuf {
        let path = dir.join("ortam-guest-bin");
        std::fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn the_image_holds_the_program_readable_by_the_vms_and_names_its_hash() {
        let tmp = tempfile::tempdir().unwrap();
        let program = program(tmp.path(), &guest("v1"));
        let dir = tmp.path().join("guest");
        let image = GuestImage::build_with(&program, &dir, copy_of_program).unwrap();
        assert_eq!(image.path, dir.join("ortam-guest.img"));
        assert_eq!(image.program_sha256, format!("{:x}", Sha256::digest(guest("v1"))));
        assert!(std::fs::read(&image.path).unwrap().starts_with(&guest("v1")));
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&dir), mode(&image.path)), (0o755, 0o644));
        assert_eq!(names(&dir), ["ortam-guest.img"]);
    }

    #[test]
    fn a_new_program_replaces_the_image_and_what_an_interrupted_startup_left() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("guest");
        let old = GuestImage::build_with(&program(tmp.path(), &guest("v1")), &dir, copy_of_program).unwrap();
        // A VM still running on the old image keeps the file it opened.
        let held = std::fs::File::open(&old.path).unwrap();
        std::fs::create_dir_all(dir.join("tree")).unwrap();
        std::fs::write(dir.join("tree/ortam-guest"), b"half").unwrap();
        std::fs::write(dir.join("ortam-guest.img.staging"), b"half").unwrap();

        let new = GuestImage::build_with(&program(tmp.path(), &guest("v2")), &dir, copy_of_program).unwrap();
        assert_ne!(new.program_sha256, old.program_sha256);
        assert!(std::fs::read(&new.path).unwrap().starts_with(&guest("v2")));
        assert_eq!(names(&dir), ["ortam-guest.img"]);
        let mut kept = Vec::new();
        std::io::Read::read_to_end(&mut &held, &mut kept).unwrap();
        assert!(kept.starts_with(&guest("v1")), "the running VM's image is not changed under it");
    }

    #[test]
    fn a_file_that_is_not_a_program_is_refused_and_an_image_that_cannot_be_made_leaves_the_last() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("guest");
        let err = GuestImage::build_with(&program(tmp.path(), b"#!/bin/sh\n"), &dir, copy_of_program).unwrap_err().to_string();
        assert!(err.contains("not a program"), "{err}");
        let err = GuestImage::build_with(&tmp.path().join("missing"), &dir, copy_of_program).unwrap_err().to_string();
        assert!(err.contains("read the guest program"), "{err}");

        GuestImage::build_with(&program(tmp.path(), &guest("v1")), &dir, copy_of_program).unwrap();
        let err = GuestImage::build_with(&program(tmp.path(), &guest("v2")), &dir, failing).unwrap_err().to_string();
        assert!(err.contains("no room"), "{err}");
        // The node does not start then; the last image stays until a new one replaces it.
        assert!(std::fs::read(dir.join("ortam-guest.img")).unwrap().starts_with(&guest("v1")));
    }

    #[test]
    fn a_program_that_needs_the_sandboxes_c_library_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let build = |bytes: &[u8]| {
            GuestImage::build_with(&program(tmp.path(), bytes), &tmp.path().join("guest"), copy_of_program)
                .map(|_| ())
                .map_err(|e| format!("{e:#}"))
        };
        build(&elf(&[PT_LOAD, PT_LOAD], b"static")).unwrap();
        for headers in [&[PT_INTERP, PT_LOAD][..], &[PT_LOAD, PT_LOAD, PT_INTERP]] {
            let err = build(&elf(headers, b"dynamic")).unwrap_err();
            assert!(err.contains("not statically linked") && err.contains("x86_64-unknown-linux-musl"), "{err}");
        }
        let whole = elf(&[PT_LOAD, PT_LOAD], b"");
        for cut in [4, 19, 40, 60, whole.len() - 56] {
            let err = build(&whole[..cut]).unwrap_err();
            assert!(err.contains("read the ELF headers"), "{cut}: {err}");
        }
        // For another processor; an object file.
        for (at, value) in [(18, 183), (16, 1)] {
            let mut other = whole.clone();
            other[at] = value;
            assert!(build(&other).unwrap_err().contains("not a program for x86-64"));
        }
    }

    #[test]
    fn the_image_has_room_for_the_program_and_the_filesystem() {
        const MIB: u64 = 1 << 20;
        assert_eq!(image_size(0), MIB);
        assert_eq!(image_size(2_445_424), 4 * MIB);
        assert_eq!(image_size(10 * MIB), 13 * MIB);
    }
}
