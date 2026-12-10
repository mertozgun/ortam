//! Resumes Sandbox disks that a cut holds for too long: `ortam-resume <volume group> <table file>` (ADR 0025, point 6).
//!
//! A cut holds a disk suspended for milliseconds and writes an entry into the table it shares with this process before
//! it suspends (`ortam_capture::guard`). If the node ends, stops or is stuck in one, nothing else would let the VM's
//! writes go on: here an entry a second old is taken over and its disk resumed, its inactive table cleared first. The
//! cut then finds its hold taken and is not used. Only a disk of the group's Sandboxes (`<group>-sbx_…`) is resumed,
//! also after the first look, whatever has it open: no LVM command acts on a device that has an entry.
//!
//! After the start it allocates nothing and runs nothing else. A pass over the table without a failure moves its
//! clock; the node makes no cut while the clock stands still. Any step of the start that fails ends the process.
//!
//! What it cannot do: end a suspend that still drains (the kernel does not call the device suspended, and only the
//! drive or the death of the caller ends it); resume while another suspend or resume of the same device is stuck in
//! the kernel (its clock stands still then); act while `/dev/mapper/control` is blocked by another call that holds
//! device-mapper's lock.
#[cfg(target_os = "linux")]
fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [group, table] = &arguments[..] else {
        eprintln!("usage: ortam-resume <volume group> <table file>");
        std::process::exit(2);
    };
    if let Err(e) = linux::run(group, std::path::Path::new(table)) {
        eprintln!("ortam-resume: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
mod linux {
    use std::fmt::Write;
    use std::io;
    use std::path::Path;
    use std::time::Duration;

    use ortam_capture::dm::Control;
    use ortam_capture::guard::{Table, boot_ms};

    const PASS_MS: u64 = 50;
    /// Between two lines about failures.
    const QUIET_MS: u64 = 1000;

    /// One line on standard error, without an allocation. A log that does not take it loses it.
    fn say(line: std::fmt::Arguments<'_>) {
        struct Line([u8; 200], usize);
        impl Write for Line {
            fn write_str(&mut self, s: &str) -> std::fmt::Result {
                let n = s.len().min(self.0.len() - self.1);
                self.0[self.1..self.1 + n].copy_from_slice(&s.as_bytes()[..n]);
                self.1 += n;
                Ok(())
            }
        }
        let mut text = Line([0; 200], 0);
        let _ = writeln!(text, "{line}");
        // SAFETY: writes initialized bytes.
        unsafe { libc::write(2, text.0.as_ptr().cast(), text.1) };
    }

    /// The stack a resume and its log line need, below this frame, is touched before the process locks itself.
    #[inline(never)]
    fn touch_stack() {
        let mut stack = [0u8; 64 << 10];
        std::hint::black_box(&mut stack);
    }

    fn check(what: &str, ok: bool) -> io::Result<()> {
        if ok { Ok(()) } else { Err(io::Error::other(format!("{what}: {}", io::Error::last_os_error()))) }
    }

    /// Resumes the device if it is a Sandbox's of the group and suspended, also one taken over before and suspended
    /// since (a suspend that still drained, then a cut's resume that failed), whatever has it open: no LVM command acts
    /// on a device that has an entry (ADR 0025, point 6). A device that is gone is `ENXIO`.
    fn resume(control: &Control, sandboxes: &[u8], uuid: &str, held_ms: u64) -> io::Result<()> {
        let mut name = [0; 128];
        let (status, name) = control.named(uuid, &mut name)?;
        if !name.as_bytes().starts_with(sandboxes) || !status.suspended {
            return Ok(());
        }
        control.resume(uuid)?;
        say(format_args!("ortam-resume: resumed {name}, held for {held_ms} ms"));
        Ok(())
    }

    pub fn run(group: &str, table: &Path) -> io::Result<()> {
        std::fs::write("/proc/self/oom_score_adj", "-1000")?;
        let table = Table::serve(table, group)?;
        let control = Control::open()?;
        let sandboxes = format!("{}-sbx_", group.replace('-', "--")).into_bytes();
        // SAFETY: calls without pointers, or with a valid sched_param; all are checked.
        unsafe {
            let flags = libc::fcntl(2, libc::F_GETFL);
            check("the log", flags >= 0 && libc::fcntl(2, libc::F_SETFL, flags | libc::O_NONBLOCK) == 0)?;
            touch_stack();
            check("mlockall", libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) == 0)?;
            let mut scheduling: libc::sched_param = std::mem::zeroed();
            scheduling.sched_priority = 5;
            // musl's own function does nothing.
            check("SCHED_FIFO", libc::syscall(libc::SYS_sched_setscheduler, 0, libc::SCHED_FIFO, &scheduling) == 0)?;
        }
        let (mut said, mut said_unknown) = (0, 0);
        loop {
            let began = boot_ms();
            let complete = table.look(began, |uuid, held_ms| {
                resume(&control, &sandboxes, uuid, held_ms).inspect_err(|e| {
                    if began >= said + QUIET_MS && e.raw_os_error() != Some(libc::ENXIO) {
                        said = began;
                        say(format_args!("ortam-resume: cannot resume {uuid}: {:?}", e.kind()));
                    }
                })
            });
            // A hold this process cannot end keeps the clock still: no new cut is made. So does an entry in a state
            // this build does not know, which nothing touches.
            if complete {
                table.beat(began);
            } else if let Some(state) = table.unknown()
                && began >= said_unknown + QUIET_MS
            {
                said_unknown = began;
                say(format_args!("ortam-resume: an entry of the table is in state {state}, which this build does not know: no cut is made until it is gone (the table is in /run; a restart of the server clears it)"));
            }
            std::thread::sleep(Duration::from_millis(PASS_MS));
        }
    }
}
