//! Programs of the host.

use anyhow::{Context, Result, bail};
use std::process::Command;

/// What `program` prints, or its failure with what it said.
pub fn run(program: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(program).args(args).env("LC_ALL", "C").output();
    let out = out.with_context(|| format!("spawn {program} {args:?}"))?;
    if !out.status.success() {
        bail!("{program} {args:?} failed ({}): {}", out.status, String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
