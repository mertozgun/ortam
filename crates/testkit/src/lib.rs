//! What the tests of several crates share. A dev-dependency, and part of no program.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once, OnceLock};

/// The path of `program`, built now by Cargo: for the programs of other packages than the
/// test's own, which Cargo neither builds for a test nor names to it (`CARGO_BIN_EXE_<program>`
/// is set for a package's own integration tests only). Cargo says where the program is,
/// wherever this version keeps its output, and what is tested is never an old build.
///
/// Built once for each test binary, as `cargo build --workspace` builds it (after that command
/// there is nothing left to compile), into the target directory Cargo's configuration and
/// environment give. Options of the `cargo test` command line (`--target-dir`, `--release`) are
/// not seen here. Blocks while it builds: a test calls it before it measures any time.
pub fn program(program: &str) -> PathBuf {
    type Build = Arc<OnceLock<PathBuf>>;
    static BUILDS: Mutex<BTreeMap<String, Build>> = Mutex::new(BTreeMap::new());
    start_programs_with_default_signals();
    let build = BUILDS.lock().unwrap().entry(program.to_owned()).or_default().clone();
    // Without the lock of `BUILDS`: a program that is built is not waited for.
    build.get_or_init(|| cargo_build(program)).clone()
}

fn cargo_build(program: &str) -> PathBuf {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut cargo = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    cargo
        .current_dir(&workspace)
        .args(["build", "--locked", "--message-format=json-render-diagnostics", "--workspace", "--bin", program])
        .stdin(Stdio::null())
        .stderr(Stdio::inherit());
    // What Cargo says about the test's own package is not about the packages built here: a
    // build script that reads it (`ring`'s does) would run again, and so for every next build.
    for (name, _) in std::env::vars_os() {
        let about_the_test = ["CARGO_PKG_", "CARGO_MANIFEST_", "CARGO_BIN_", "CARGO_CRATE_NAME", "CARGO_PRIMARY_PACKAGE", "CARGO_TARGET_TMPDIR", "OUT_DIR"];
        if about_the_test.iter().any(|prefix| name.to_string_lossy().starts_with(prefix)) {
            cargo.env_remove(name);
        }
    }
    let out = cargo.output().unwrap_or_else(|e| panic!("run cargo to build {program}: {e}"));
    assert!(out.status.success(), "cargo build --workspace --bin {program} failed ({})", out.status);
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|message| message["reason"] == "compiler-artifact" && message["target"]["name"] == program)
        .find_map(|message| Some(PathBuf::from(message["executable"].as_str()?)))
        .unwrap_or_else(|| panic!("cargo built no executable {program}"))
}

/// The programs this process starts from now on get the default action of SIGHUP, SIGINT and
/// SIGQUIT, also when this process ignores them (it was started with `nohup`, or in the
/// background of a shell). An ignored signal stays ignored through `exec`, and a program that
/// a test ends with one would never end. A handled signal does not, so the ignored ones get a
/// handler that does nothing: this process still survives them.
pub fn start_programs_with_default_signals() {
    static ONCE: Once = Once::new();
    ONCE.call_once(handle_ignored_signals);
}

fn handle_ignored_signals() {
    extern "C" fn survive(_: libc::c_int) {}
    for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT] {
        // SAFETY: both calls get valid pointers, and the handler does nothing at all.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            assert_eq!(libc::sigaction(signal, std::ptr::null(), &mut action), 0);
            if action.sa_sigaction == libc::SIG_IGN {
                action.sa_sigaction = survive as *const () as libc::sighandler_t;
                action.sa_flags = libc::SA_RESTART;
                assert_eq!(libc::sigaction(signal, &action, std::ptr::null_mut()), 0);
            }
        }
    }
}

/// Writes an executable file that can be run at once. Another process writes it: while this
/// one has it open for writing, another thread's `fork` copies the descriptor, and Linux
/// refuses to run the file ("Text file busy") until that child has reached its `exec`.
pub fn write_executable(path: &Path, content: &str) {
    let mut writer = Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    writer.stdin.take().unwrap().write_all(content.as_bytes()).unwrap();
    assert!(writer.wait().unwrap().success(), "write {}", path.display());
}

/// Runs `body` while other threads of this process start one process after the other.
pub fn while_processes_start<T>(body: impl FnOnce() -> T) -> T {
    struct Done<'a>(&'a AtomicBool);
    impl Drop for Done<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let done = AtomicBool::new(false);
    std::thread::scope(|threads| {
        for _ in 0..4 {
            threads.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    let _ = Command::new("true").status();
                }
            });
        }
        let _done = Done(&done);
        body()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt as _;

    #[test]
    fn a_written_executable_runs_at_once_also_while_other_threads_start_processes() {
        let dir = tempfile::tempdir().unwrap();
        while_processes_start(|| {
            for i in 0..60 {
                let path = dir.path().join(i.to_string());
                write_executable(&path, "#!/bin/sh\nexit 7\n");
                assert_eq!(Command::new(&path).status().unwrap().code(), Some(7));
            }
        });
    }

    #[test]
    fn a_started_program_is_ended_by_a_signal_this_process_ignores() {
        // SAFETY: no handler is installed.
        unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) };
        let hang_up_on_itself = || Command::new("/bin/sh").args(["-c", "kill -HUP $$; exit 3"]).status().unwrap();
        assert_eq!(hang_up_on_itself().code(), Some(3));
        handle_ignored_signals();
        assert_eq!(hang_up_on_itself().signal(), Some(libc::SIGHUP));
    }
}
