//! AES-256-GCM seal and open, for save chunks and the vault, through ring, whose AES-NI and
//! carry-less multiply path is already linked for TLS. The output is the ciphertext followed by
//! the 16-byte tag, byte-identical to that of the crate `aes-gcm`.

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use zeroize::{Zeroize, Zeroizing};

/// Bytes the tag adds to every sealed message.
pub const TAG_BYTES: usize = 16;

fn key(key: &[u8; 32]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).expect("a 32-byte AES-256 key"))
}

/// `plaintext` sealed under `key`, `nonce` and `aad`: the ciphertext followed by the 16-byte tag.
pub fn seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Option<Vec<u8>> {
    let mut sealed = Vec::with_capacity(plaintext.len() + TAG_BYTES);
    seal_append(key, nonce, aad, plaintext, &mut sealed)?;
    Some(sealed)
}

/// Appends `plaintext` sealed under `key`, `nonce` and `aad` to `out`, the same bytes [`seal`]
/// returns, without an allocation of its own.
pub fn seal_append(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> Option<()> {
    let start = out.len();
    out.extend_from_slice(plaintext);
    let Ok(tag) = self::key(key).seal_in_place_separate_tag(
        Nonce::assume_unique_for_key(*nonce),
        Aad::from(aad),
        &mut out[start..],
    ) else {
        // Never leave the copied plaintext behind in the caller's buffer.
        out[start..].zeroize();
        out.truncate(start);
        return None;
    };
    out.extend_from_slice(tag.as_ref());
    Some(())
}

/// The plaintext of `sealed`, or `None` when it does not authenticate under `key`, `nonce` and
/// `aad`.
pub fn open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    sealed: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let mut buffer = Zeroizing::new(Vec::new());
    open_into(key, nonce, aad, sealed, &mut buffer)?;
    Some(buffer)
}

/// Opens `sealed` into `buffer`, which it reuses: on success `buffer` holds exactly the
/// plaintext. Returns `None`, with `buffer`'s contents unspecified, when it does not authenticate.
/// A buffer too small for `sealed` is wiped before it is replaced, and `buffer` wipes itself when
/// dropped, so no plaintext goes back to the allocator unwiped.
pub fn open_into(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    sealed: &[u8],
    buffer: &mut Zeroizing<Vec<u8>>,
) -> Option<()> {
    if sealed.len() < TAG_BYTES {
        return None;
    }
    if buffer.capacity() < sealed.len() {
        buffer.zeroize();
        **buffer = Vec::with_capacity(sealed.len());
    }
    buffer.clear();
    buffer.extend_from_slice(sealed);
    let plaintext = self::key(key)
        .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), buffer)
        .ok()?
        .len();
    buffer.truncate(plaintext);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The AES-256 test case with associated data from the GCM specification (McGrew and Viega,
    /// "The Galois/Counter Mode of Operation", test case 16).
    #[test]
    fn known_answer() {
        let key: [u8; 32] = hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
            .try_into()
            .unwrap();
        let nonce: [u8; 12] = hex("cafebabefacedbaddecaf888").try_into().unwrap();
        let aad = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let plaintext = hex(concat!(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72",
            "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
        ));
        let expected = hex(concat!(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa",
            "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
            "76fc6ece0f4e1768cddf8853bb2d551b"
        ));
        assert_eq!(seal(&key, &nonce, &aad, &plaintext).unwrap(), expected);
        assert_eq!(
            open(&key, &nonce, &aad, &expected).unwrap().as_slice(),
            plaintext.as_slice()
        );
    }

    /// Another implementation of AES-256-GCM, `aes-gcm`, produces and opens the same bytes, for several keys and nonces, AAD lengths (a pack chunk's AAD is 41 bytes) and
    /// plaintext lengths up to a whole chunk.
    #[test]
    fn sealed_bytes_match_aes_gcm_both_ways() {
        use aes_gcm::{
            Aes256Gcm, KeyInit,
            aead::{Aead, Payload},
        };
        for (round, aad_len) in [0usize, 1, 16, 17, 41, 64].into_iter().enumerate() {
            let key = [0x42u8 ^ round as u8; 32];
            let nonce = [0x24u8 ^ ((round as u8) << 1); 12];
            let aad: Vec<u8> = (0..aad_len).map(|i| (i * 13 + round) as u8).collect();
            let previous = Aes256Gcm::new((&key).into());
            for len in [0usize, 1, 15, 16, 17, 4095, 4096, 65_537, 1 << 20] {
                let plaintext: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
                let theirs = previous
                    .encrypt(
                        (&nonce).into(),
                        Payload {
                            msg: &plaintext,
                            aad: &aad,
                        },
                    )
                    .unwrap();
                let ours = seal(&key, &nonce, &aad, &plaintext).unwrap();
                assert_eq!(ours, theirs, "seal of {len} bytes, {aad_len} bytes of aad");
                let mut appended = vec![9u8; 3];
                seal_append(&key, &nonce, &aad, &plaintext, &mut appended).unwrap();
                assert_eq!(
                    &appended[3..],
                    theirs.as_slice(),
                    "seal_append of {len} bytes"
                );
                assert_eq!(
                    open(&key, &nonce, &aad, &theirs).unwrap().as_slice(),
                    plaintext.as_slice()
                );
                assert_eq!(
                    previous
                        .decrypt(
                            (&nonce).into(),
                            Payload {
                                msg: &ours,
                                aad: &aad
                            }
                        )
                        .unwrap(),
                    plaintext
                );
            }
        }
    }

    #[test]
    fn a_flipped_byte_wrong_key_nonce_or_aad_does_not_open() {
        let (key, nonce, aad) = ([7u8; 32], [9u8; 12], b"context".as_slice());
        let plaintext = vec![5u8; 1 << 20];
        let sealed = seal(&key, &nonce, aad, &plaintext).unwrap();
        assert_eq!(sealed.len(), plaintext.len() + 16);
        assert_eq!(
            open(&key, &nonce, aad, &sealed).unwrap().as_slice(),
            plaintext.as_slice()
        );
        for at in [0, sealed.len() / 2, sealed.len() - 1] {
            let mut flipped = sealed.clone();
            flipped[at] ^= 1;
            assert!(open(&key, &nonce, aad, &flipped).is_none(), "byte {at}");
        }
        assert!(open(&[8; 32], &nonce, aad, &sealed).is_none());
        assert!(open(&key, &[0; 12], aad, &sealed).is_none());
        assert!(open(&key, &nonce, b"other", &sealed).is_none());
        assert!(open(&key, &nonce, aad, &sealed[..sealed.len() - 1]).is_none());
        assert!(open(&key, &nonce, aad, &sealed[..15]).is_none());
    }

    #[test]
    fn open_into_reuses_its_buffer_and_holds_exactly_the_plaintext() {
        let (key, nonce, aad) = ([3u8; 32], [4u8; 12], b"a".as_slice());
        let mut buffer = Zeroizing::new(Vec::new());
        // Shrinking keeps the allocation; growing past it replaces the buffer.
        for len in [10, 1 << 20, 10, 2 << 20] {
            let plaintext = vec![(len % 251) as u8 | 1; len];
            let sealed = seal(&key, &nonce, aad, &plaintext).unwrap();
            let before = (buffer.as_ptr(), buffer.capacity());
            open_into(&key, &nonce, aad, &sealed, &mut buffer).unwrap();
            assert_eq!(*buffer, plaintext);
            if before.1 >= sealed.len() {
                assert_eq!(buffer.as_ptr(), before.0, "reused at {len} bytes");
            }
        }
    }

    /// The buffer an open replaces goes back to the allocator wiped, though it held the last
    /// plaintext (checked by the test allocator below, on this thread only).
    #[test]
    fn a_buffer_too_small_is_wiped_before_it_is_freed() {
        let (key, nonce, aad) = ([3u8; 32], [4u8; 12], b"a".as_slice());
        let small = seal(&key, &nonce, aad, &vec![0x77u8; 1 << 20]).unwrap();
        let large = seal(&key, &nonce, aad, &vec![0x55u8; 2 << 20]).unwrap();
        let mut buffer = Zeroizing::new(Vec::with_capacity(small.len()));
        open_into(&key, &nonce, aad, &small, &mut buffer).unwrap();
        assert!(buffer.iter().all(|&byte| byte == 0x77));
        let dirty = freed::watch(|| open_into(&key, &nonce, aad, &large, &mut buffer).unwrap());
        assert_eq!(dirty, 0, "a freed buffer still held plaintext");
        assert!(buffer.iter().all(|&byte| byte == 0x55));
    }

    /// Counts large blocks freed with a nonzero byte while a closure runs.
    mod freed {
        use std::alloc::{GlobalAlloc, Layout, System};
        use std::cell::Cell;

        thread_local! {
            static WATCHING: Cell<bool> = const { Cell::new(false) };
            static DIRTY: Cell<usize> = const { Cell::new(0) };
        }

        struct Checking;

        unsafe impl GlobalAlloc for Checking {
            unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
                unsafe { System.alloc(layout) }
            }
            unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
                if layout.size() >= 1 << 16 && WATCHING.with(Cell::get) {
                    let bytes = unsafe { std::slice::from_raw_parts(block, layout.size()) };
                    if bytes.iter().any(|&byte| byte != 0) {
                        DIRTY.with(|dirty| dirty.set(dirty.get() + 1));
                    }
                }
                unsafe { System.dealloc(block, layout) }
            }
        }

        #[global_allocator]
        static ALLOCATOR: Checking = Checking;

        pub fn watch(run: impl FnOnce()) -> usize {
            DIRTY.with(|dirty| dirty.set(0));
            WATCHING.with(|watching| watching.set(true));
            run();
            WATCHING.with(|watching| watching.set(false));
            DIRTY.with(Cell::get)
        }
    }
}
