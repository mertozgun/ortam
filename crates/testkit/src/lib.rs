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

/// An `ortam-guest` a test started. Dropping it, also when the test fails, ends the guest: one
/// left running would hold the test's output pipe, and Cargo would wait for it.
///
/// As root, `ortam-guest` makes its cgroups below `/sys/fs/cgroup` and enables controllers
/// there. On Linux this one sees a cgroup made for it as `/sys/fs/cgroup`, through a cgroup
/// namespace and a mount namespace of its own; dropping it ends every process in that cgroup and
/// removes it, so the host's cgroups are left as they were. The host's root cgroup must already
/// enable the memory controller below it, as systemd does.
pub struct Guest {
    child: std::process::Child,
    #[cfg(target_os = "linux")]
    cgroup: Option<PathBuf>,
}

impl Guest {
    /// Starts `command`, an `ortam-guest` with its arguments.
    pub fn spawn(command: &mut Command) -> Guest {
        #[cfg(target_os = "linux")]
        if cgroup::wanted() {
            let (dir, mut wrapped) = cgroup::make(command);
            let child = wrapped.spawn().map_err(|e| e.to_string()).and_then(|child| match cgroup::enter(&dir, child.id()) {
                Ok(()) => Ok(child),
                Err(e) => {
                    let mut child = child;
                    let _ = child.kill();
                    let _ = child.wait();
                    Err(e)
                }
            });
            match child {
                Ok(child) => return Guest { child, cgroup: Some(dir) },
                Err(e) => {
                    let _ = cgroup::remove(&dir);
                    panic!("start ortam-guest: {e}")
                }
            }
        }
        #[cfg(target_os = "linux")]
        {
            Guest { child: command.spawn().expect("start ortam-guest"), cgroup: None }
        }
        #[cfg(not(target_os = "linux"))]
        Guest { child: command.spawn().expect("start ortam-guest") }
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(dir) = &self.cgroup {
            cgroup::kill(dir);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        #[cfg(target_os = "linux")]
        if let Some(dir) = self.cgroup.take()
            && let Err(e) = cgroup::remove(&dir)
        {
            // A second panic, while the test fails already, would abort the test program.
            if std::thread::panicking() {
                let _ = writeln!(std::io::stderr(), "{e}");
            } else {
                panic!("{e}");
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod cgroup {
    use std::io::ErrorKind;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    const MOUNT: &str = "/sys/fs/cgroup";
    /// `ortam-test-<pid>-<start time>-<n>`: the test process, also after its pid is used again.
    const PREFIX: &str = "ortam-test-";
    /// Where the guest runs, below its cgroup: a cgroup that enables controllers can hold no
    /// process of its own.
    const LEAF: &str = "guest";

    /// As root on cgroup v2: where a guest would change the host's cgroups.
    pub fn wanted() -> bool {
        // SAFETY: no arguments.
        let root = unsafe { libc::geteuid() } == 0;
        root && Path::new(MOUNT).join("cgroup.controllers").exists()
    }

    /// When process `pid` started, in clock ticks since boot (`/proc/<pid>/stat`, field 22):
    /// `Ok(None)` when there is no such process.
    fn started(pid: &str) -> std::io::Result<Option<String>> {
        let stat = match std::fs::read(Path::new("/proc").join(pid).join("stat")) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            read => read?,
        };
        // The name, field 2, is in parentheses and may hold any byte.
        let after_name = stat.iter().rposition(|&b| b == b')').map(|end| &stat[end + 1..]);
        let start = after_name.and_then(|rest| rest.split(|b| b.is_ascii_whitespace()).filter(|f| !f.is_empty()).nth(19));
        match start {
            Some(start) if start.iter().all(u8::is_ascii_digit) => Ok(Some(String::from_utf8_lossy(start).into_owned())),
            _ => Err(std::io::Error::other(format!("/proc/{pid}/stat has no start time"))),
        }
    }

    /// What runs `command` in its cgroup. It waits until the test has moved it into the cgroup
    /// (`enter`), then takes a cgroup namespace, whose root is that cgroup, and a mount namespace
    /// of its own with cgroup2 mounted again at /sys/fs/cgroup, moves into the leaf, and runs
    /// `command`, all in the one process: the guest's pid is the child's. A shell and `unshare`
    /// do it rather than code between fork and exec, so the child is started with posix_spawn,
    /// never with fork: a child forked while a thread of the test has a stack that a child does
    /// not get (`MADV_DONTFORK`, as ortam-capture's pinned threads have) dies in the C library
    /// before it reaches exec. It gives up after about ten seconds unmoved (the test ended first), and
    /// names its tools by path, whatever `PATH` the guest is given.
    const WRAPPER: &str = r#"cgroup=$1; shift
moved() {
    while read -r line; do [ "$line" != "0::/$cgroup" ] || return 0; done < /proc/$$/cgroup
    return 1
}
tries=0
until moved; do
    tries=$((tries + 1))
    [ "$tries" -lt 1000 ] || { echo "ortam-testkit: not moved into $cgroup" >&2; exit 1; }
    /bin/sleep 0.01 || exit 1
done
exec /usr/bin/unshare --cgroup --mount --propagation private /bin/sh -c '
    /bin/umount -l /sys/fs/cgroup &&
    /bin/mount -t cgroup2 -o nosuid,nodev,noexec cgroup2 /sys/fs/cgroup &&
    echo 0 > /sys/fs/cgroup/guest/cgroup.procs &&
    exec "$@"' sh "$@""#;

    /// A new cgroup below the host's root, and what runs `command` there, seeing it as
    /// `/sys/fs/cgroup`, once `enter` has moved it in. `command`'s program, arguments,
    /// environment changes and directory are taken over; `env_clear` and standard streams set on
    /// it are not (`Command` does not tell them): the guest inherits the test's.
    pub fn make(command: &Command) -> (PathBuf, Command) {
        remove_left_by_ended_tests();
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id().to_string();
        let owner = format!("{PREFIX}{pid}-{}-", started(&pid).ok().flatten().expect("this process's start time"));
        let name = format!("{owner}{}", NEXT.fetch_add(1, Ordering::Relaxed));
        let dir = Path::new(MOUNT).join(&name);
        std::fs::create_dir(&dir).unwrap_or_else(|e| panic!("make {}: {e}", dir.display()));
        if let Err(e) = std::fs::create_dir(dir.join(LEAF)) {
            let _ = std::fs::remove_dir(&dir);
            panic!("make {}/{LEAF}: {e}", dir.display());
        }
        // Without it nothing ends what the guest started: no cgroup is made then.
        if !dir.join("cgroup.kill").exists() {
            let _ = remove(&dir);
            panic!("a guest of a test that runs as root needs cgroup.kill (Linux 5.14 or later)");
        }
        let mut wrapped = Command::new("/bin/sh");
        wrapped.args(["-c", WRAPPER, "sh", &name]).arg(command.get_program()).args(command.get_args());
        for (key, value) in command.get_envs() {
            match value {
                Some(value) => wrapped.env(key, value),
                None => wrapped.env_remove(key),
            };
        }
        if let Some(cwd) = command.get_current_dir() {
            wrapped.current_dir(cwd);
        }
        (dir, wrapped)
    }

    /// Moves process `pid`, started by `make`'s command, into the cgroup `dir`.
    pub fn enter(dir: &Path, pid: u32) -> Result<(), String> {
        std::fs::write(dir.join("cgroup.procs"), pid.to_string()).map_err(|e| format!("move {pid} into {}: {e}", dir.display()))
    }

    /// `dir` and the cgroups below it, each before those below it.
    fn tree(dir: &Path) -> Vec<PathBuf> {
        let mut dirs = vec![dir.to_owned()];
        let mut i = 0;
        while let Some(parent) = dirs.get(i).cloned() {
            for entry in std::fs::read_dir(&parent).into_iter().flatten().flatten() {
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    dirs.push(entry.path());
                }
            }
            i += 1;
        }
        dirs
    }

    /// Ends every process in `dir` and below.
    pub fn kill(dir: &Path) {
        let _ = std::fs::write(dir.join("cgroup.kill"), "1");
    }

    /// Ends every process in `dir` and removes it with the cgroups below it. A cgroup that is
    /// already gone (another test removed it) is not an error.
    pub fn remove(dir: &Path) -> Result<(), String> {
        kill(dir);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match std::fs::read_to_string(dir.join("cgroup.events")) {
                Ok(events) if events.lines().any(|line| line == "populated 1") => {}
                Err(e) if e.kind() != ErrorKind::NotFound => return Err(format!("read {}/cgroup.events: {e}", dir.display())),
                _ => break,
            }
            if Instant::now() > deadline {
                return Err(format!("the processes in {} did not end", dir.display()));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        for d in tree(dir).iter().rev() {
            match std::fs::remove_dir(d) {
                Err(e) if e.kind() != ErrorKind::NotFound => return Err(format!("remove {}: {e}", d.display())),
                _ => {}
            }
        }
        Ok(())
    }

    /// The cgroups that tests which no longer run (killed, so they dropped nothing) left: their
    /// process is gone, or its pid has another process now. A cgroup this fails to remove, or
    /// whose owner cannot be read, stays for a later test to try.
    fn remove_left_by_ended_tests() {
        for entry in std::fs::read_dir(MOUNT).into_iter().flatten().flatten() {
            let name = entry.file_name();
            let owner: Vec<&str> = name.to_str().and_then(|n| n.strip_prefix(PREFIX)).map(|rest| rest.split('-').collect()).unwrap_or_default();
            let [pid, start, _] = owner[..] else {
                continue;
            };
            if !owner.iter().all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())) {
                continue;
            }
            if started(pid).is_ok_and(|now| now.as_deref() != Some(start)) {
                let _ = remove(&entry.path());
            }
        }
    }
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

    /// Waits up to ten seconds for `path` to exist.
    fn appears(path: &Path) -> bool {
        (0..1000).any(|_| path.exists() || {
            std::thread::sleep(std::time::Duration::from_millis(10));
            false
        })
    }

    #[test]
    fn a_guest_is_ended_when_the_test_that_started_it_fails() {
        let dir = tempfile::tempdir().unwrap();
        let pid = dir.path().join("pid");
        let failed = std::panic::catch_unwind(|| {
            let _guest = Guest::spawn(Command::new("/bin/sh").args(["-c", "echo $$ > \"$1.new\" && mv \"$1.new\" \"$1\" && exec sleep 100", "sh"]).arg(&pid));
            assert!(appears(&pid));
            panic!("the test fails");
        });
        assert!(failed.is_err());
        let pid: libc::pid_t = std::fs::read_to_string(&pid).unwrap().trim().parse().unwrap();
        // SAFETY: signal 0 only asks whether the process is there.
        let there = unsafe { libc::kill(pid, 0) } == 0;
        assert!(!there, "process {pid} still runs");
    }

    /// A guest starts while another thread of the test has a stack that a forked child does not
    /// get, as ortam-capture's pinned threads have (`MADV_DONTFORK`): a child forked then dies in
    /// the C library before it reaches exec. As root, where the guest gets a cgroup of its own.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_guest_starts_while_a_thread_has_a_stack_no_child_gets() {
        if !cgroup::wanted() {
            // Without a cgroup to enter, a guest has always been started with posix_spawn.
            eprintln!("skipped: needs root and cgroup v2");
            return;
        }
        let (pinned, stop) = (std::sync::mpsc::channel(), std::sync::mpsc::channel::<()>());
        let (ready, stopped) = (pinned.0, stop.1);
        let thread = std::thread::spawn(move || {
            // SAFETY: pthread calls on the calling thread, with an attribute object they
            // initialize; the range they name is the thread's own stack.
            unsafe {
                let (mut attr, mut at, mut len) = (std::mem::zeroed(), std::ptr::null_mut(), 0);
                assert_eq!(libc::pthread_getattr_np(libc::pthread_self(), &mut attr), 0);
                assert_eq!(libc::pthread_attr_getstack(&attr, &mut at, &mut len), 0);
                libc::pthread_attr_destroy(&mut attr);
                assert_eq!(libc::madvise(at, len, libc::MADV_DONTFORK), 0);
            }
            ready.send(()).unwrap();
            let _ = stopped.recv();
        });
        pinned.1.recv().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let ran = dir.path().join("ran");
        let guest = Guest::spawn(Command::new("/bin/sh").args(["-c", "echo ran > \"$1.new\" && mv \"$1.new\" \"$1\" && exec sleep 100", "sh"]).arg(&ran));
        assert!(appears(&ran), "the guest did not start");
        drop(guest);
        stop.0.send(()).unwrap();
        thread.join().unwrap();
    }

    /// As root on Linux only: elsewhere a guest makes no cgroups.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_guest_s_cgroups_are_its_own_and_gone_with_it() {
        if !cgroup::wanted() {
            eprintln!("skipped: needs root and cgroup v2");
            return;
        }
        // Left by a test that was killed and whose pid this process now has: swept.
        let left = Path::new("/sys/fs/cgroup").join(format!("ortam-test-{}-1-0", std::process::id()));
        std::fs::create_dir(&left).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let name = format!("ortam-testkit-probe-{}", std::process::id());
        let ready = dir.path().join("ready");
        let script = "mkdir /sys/fs/cgroup/$1 || exit 1
            echo +memory > /sys/fs/cgroup/cgroup.subtree_control || exit 1
            sleep 100 &
            echo $! > \"$2.sleep\"
            cat /proc/self/cgroup > \"$2.new\" && mv \"$2.new\" \"$2\"
            wait";
        let guest = Guest::spawn(Command::new("/bin/sh").args(["-c", script, "sh", &name]).arg(&ready));
        assert!(appears(&ready));
        // In its namespace it is at the root of /sys/fs/cgroup; on the host it is below it.
        assert_eq!(std::fs::read_to_string(&ready).unwrap(), "0::/guest\n");
        let own = guest.cgroup.clone().unwrap();
        assert!(!left.exists());
        assert!(own.join(&name).is_dir());
        assert!(!Path::new("/sys/fs/cgroup").join(&name).exists());
        assert!(std::fs::read_to_string(own.join("cgroup.subtree_control")).unwrap().contains("memory"));
        let sleep: libc::pid_t = std::fs::read_to_string(dir.path().join("ready.sleep")).unwrap().trim().parse().unwrap();
        drop(guest);
        assert!(!own.exists(), "{} is left", own.display());
        // Ended: gone, or a zombie until whoever it was handed to reaps it.
        let gone = || {
            let stat = std::fs::read_to_string(format!("/proc/{sleep}/stat")).unwrap_or_default();
            stat.rsplit_once(')').is_none_or(|(_, fields)| fields.trim_start().starts_with('Z'))
        };
        assert!((0..100).any(|_| gone() || {
            std::thread::sleep(std::time::Duration::from_millis(10));
            false
        }), "what the guest started, {sleep}, still runs");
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
