//! The Sandbox base image as it is archived in object storage: one zstd-compressed raw disk
//! image. Its version ends in the first 12 hex digits of the SHA-256 of the raw bytes, so a
//! version names exactly one image and anyone holding the bytes can check them.

use anyhow::{Context, Result, bail};
use ortam_proto::GRANULE_BYTES;
use sha2::{Digest, Sha256};
use std::io::Read;

/// Whether `version` is a well-formed name for the image with this SHA-256: lowercase letters,
/// digits, `.` and `-`, ending in `-<first 12 hex digits of the hash>`.
pub fn base_version_matches(version: &str, sha256_hex: &str) -> bool {
    let well_formed_hash = sha256_hex.len() == 64
        && sha256_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    well_formed_hash
        && version
            .strip_suffix(&sha256_hex[..12])
            .and_then(|rest| rest.strip_suffix('-'))
            .is_some_and(|name| {
                name.starts_with(|c: char| c.is_ascii_lowercase())
                    && name.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-'
                    })
            })
}

/// Where the archive of this image lives in the bucket.
pub fn base_object_key(version: &str, sha256_hex: &str) -> String {
    format!("bases/{version}/{sha256_hex}.img.zst")
}

/// Decompresses `archive` and passes every 1 MiB block that is not all zeros to `write_at`
/// (offset, bytes), so writing into a new thin volume keeps it sparse. Fails unless the raw
/// image is exactly `size_bytes` long and hashes to `sha256_hex`; whatever was written before a
/// failure must be thrown away by the caller.
pub fn unpack_base_image(
    archive: impl Read,
    sha256_hex: &str,
    size_bytes: u64,
    mut write_at: impl FnMut(u64, &[u8]) -> std::io::Result<()>,
) -> Result<()> {
    let mut raw =
        zstd::stream::read::Decoder::new(archive).context("open the base image archive")?;
    let mut hasher = Sha256::new();
    let mut block = vec![0u8; GRANULE_BYTES as usize];
    let mut offset = 0u64;
    loop {
        let mut filled = 0;
        while filled < block.len() {
            match raw
                .read(&mut block[filled..])
                .context("decompress the base image")?
            {
                0 => break,
                n => filled += n,
            }
        }
        if filled == 0 {
            break;
        }
        if offset + filled as u64 > size_bytes {
            bail!("the base image is larger than its registered size of {size_bytes} bytes");
        }
        let data = &block[..filled];
        hasher.update(data);
        if data.iter().any(|&b| b != 0) {
            write_at(offset, data).context("write the base image")?;
        }
        offset += filled as u64;
    }
    if offset != size_bytes {
        bail!("the base image is {offset} bytes, its registered size is {size_bytes}");
    }
    let actual = hex::encode(hasher.finalize());
    if actual != sha256_hex {
        bail!("the base image hashes to {actual}, not to its registered SHA-256 {sha256_hex}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image() -> Vec<u8> {
        let mut raw = vec![0u8; 3 * GRANULE_BYTES as usize];
        raw[GRANULE_BYTES as usize + 7] = 0xab;
        raw
    }

    fn unpack(archive: &[u8], sha256: &str, size: u64) -> Result<Vec<(u64, usize)>> {
        let mut writes = Vec::new();
        unpack_base_image(archive, sha256, size, |offset, data| {
            writes.push((offset, data.len()));
            Ok(())
        })?;
        Ok(writes)
    }

    #[test]
    fn unpack_writes_only_non_zero_blocks_of_a_matching_image() {
        let raw = image();
        let sha = hex::encode(Sha256::digest(&raw));
        let archive = zstd::encode_all(&raw[..], 3).unwrap();
        let writes = unpack(&archive, &sha, raw.len() as u64).unwrap();
        assert_eq!(writes, vec![(GRANULE_BYTES, GRANULE_BYTES as usize)]);
    }

    #[test]
    fn unpack_refuses_a_wrong_hash_a_wrong_size_and_a_cut_archive() {
        let raw = image();
        let size = raw.len() as u64;
        let sha = hex::encode(Sha256::digest(&raw));
        let archive = zstd::encode_all(&raw[..], 3).unwrap();

        let mut flipped = raw.clone();
        flipped[0] ^= 1;
        let other = zstd::encode_all(&flipped[..], 3).unwrap();
        let err = unpack(&other, &sha, size).unwrap_err().to_string();
        assert!(err.contains("not to its registered SHA-256"), "{err}");

        assert!(
            unpack(&archive, &sha, size - GRANULE_BYTES)
                .unwrap_err()
                .to_string()
                .contains("larger than")
        );
        assert!(
            unpack(&archive, &sha, size + 1)
                .unwrap_err()
                .to_string()
                .contains("registered size")
        );
        assert!(unpack(&archive[..archive.len() - 4], &sha, size).is_err());
        assert!(unpack(b"not zstd", &sha, size).is_err());
    }

    #[test]
    fn a_version_must_end_in_the_first_twelve_digits_of_its_hash() {
        let sha = "0123456789abcdef".repeat(4);
        assert!(base_version_matches("ubuntu-24.04-0123456789ab", &sha));
        assert!(!base_version_matches("ubuntu-24.04-0123456789ac", &sha));
        assert!(!base_version_matches("0123456789ab", &sha));
        assert!(!base_version_matches("-0123456789ab", &sha));
        assert!(!base_version_matches("Ubuntu/24.04-0123456789ab", &sha));
        assert!(!base_version_matches(
            "ubuntu-24.04-0123456789ab",
            &sha[..40]
        ));
        assert!(!base_version_matches(
            "ubuntu-24.04-0123456789AB",
            &sha.to_uppercase()
        ));
        assert_eq!(
            base_object_key("ubuntu-24.04-0123456789ab", &sha),
            format!("bases/ubuntu-24.04-0123456789ab/{sha}.img.zst")
        );
    }
}
