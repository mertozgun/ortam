//! The disks a VM has besides the Sandbox's own, which is its first. Each has a virtio serial,
//! set by the node, and is found in the VM by that serial and never by its letter: a letter
//! changes when a disk is added before it (ADR 0023).
//!
//! The names are kept for ever. `GUEST` is written into every base image, and a Sandbox keeps
//! its base image for life.

/// The modules of the kernel the VM boots. `ortam-guest early` mounts it at `/lib/modules`.
pub const KERNEL: &str = "ortam-kernel";
/// The `ortam-guest` the node delivers. The base image mounts it at `/run/ortam-guest`.
pub const GUEST: &str = "ortam-guest";

/// The longest serial a virtio disk can have.
pub const MAX_SERIAL_BYTES: usize = 20;
