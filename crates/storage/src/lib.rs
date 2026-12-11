//! The storage layer of Ortam Bare-Metal:
//! - `block_source`: a disk in 1 MiB slots: a Linux block device (`O_DIRECT`) or a regular file.
//! - `s3`: a SigV4 S3 client that also signs create-only links (`If-None-Match: *`), the
//!   credential-free `PresignedHttpClient` nodes use, and `LocalDirStore` for tests.
//! - `base_image`: the archived Sandbox base image: its version, object key, and verified unpacking.
//! - `chunk`: one stored granule: compressed, sealed with AES-256-GCM, opened within bounds.
//! - `manifest`: what a disk consists of, its stored form, and how a save changes it.
//! - `compact`: the plan of a save: what changed, and which unchanged granules it stores again to
//!   release old packs.
//! - `digests`: what every granule of a disk held, to compare the disk with a restore point.
//! - `pack`: uploads changed granules as a pack and restores a disk from a manifest.
//! - `verify`: Control's checks of what a node uploaded.

pub mod base_image;
pub mod block_source;
pub mod chunk;
pub mod compact;
pub mod digests;
pub mod manifest;
pub mod pack;
pub mod s3;
pub mod verify;

pub use base_image::{base_object_key, base_version_matches, unpack_base_image};
pub use block_source::{BlockDeviceSource, BlockDeviceTarget, SlotBuf, SlotSource, SlotTarget};
pub use chunk::{Codec, MAX_OBJECT_BYTES, MAX_SEALED_CHUNK_BYTES, MIN_SEALED_CHUNK_BYTES, max_object_bytes};
pub use compact::SavePlan;
pub use digests::{Digests, SlotDigest};
pub use manifest::{
    BaseRef, ChunkRef, MAX_PACKS, MAX_SLOTS, PackEntry, RootManifest, Slot, max_manifest_bytes,
    open_manifest, seal_manifest,
};
pub use pack::{Asked, DeltaRestorer, Ends, LinksFuture, PackUploader, RestoreGivenUp, RestoreStalled, TargetHolds, UploadResult, object_key};
pub use s3::{
    BACKGROUND_REQUEST_TURNS, BlobStore, DELETE_BATCH_KEYS, LocalDirStore, MAX_OBJECT_GET_BYTES, ObjectMeta, PresignedHttpClient,
    PutOutcome, REQUEST_TURNS,
    S3Config, SigV4S3Store, redact_url,
};
pub use verify::{VerifiedUpload, verify_pack_objects, verify_upload};
