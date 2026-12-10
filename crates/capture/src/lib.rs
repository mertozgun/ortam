//! Which blocks of a running disk were written, and the cut that makes a saved point of it (ADR 0025, points 5 and 6).
//!
//! A program in the kernel marks the 4 KiB blocks that writes through device-mapper touch, one bitmap per physical
//! volume. A cut suspends one disk for a moment, checks that the marks stand for everything that was written, and
//! takes them. `ortam-resume`, a process of its own, resumes a disk whose node died, stopped or got stuck in that
//! moment, and the cut is then not used.
#![cfg(target_os = "linux")]

pub mod cut;
pub mod dm;
pub mod guard;
pub mod kernel;
pub mod marker;
pub mod pinned;
pub mod selftest;
pub mod table;
pub mod view;

pub type Uuid = [u8; 16];
