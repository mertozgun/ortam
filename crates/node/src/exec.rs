//! Async background Execution runner with live byte-offset output spooling and Control callbacks.

use crate::identity::ControlClient;
use crate::spool::{Spools, Which};
use anyhow::{Context, Result};
use base64::Engine;
use ortam_proto::vsock::{
    Frame, FrameKind, GuestReq, GuestResp, read_frame, write_frame,
};
use ortam_proto::{NodeExecReq, NodeExecStatusResp};
use std::collections::BTreeMap;
use std::os::unix::fs::FileExt;
use std::sync::{Arc, Mutex};
use tracing::warn;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct ExecRecord {
    pub sandbox_id: Uuid,
    /// Control asked for this Execution to be killed (see `exit_outcome`).
    pub cancel_requested: bool,
    pub finished: bool,
    pub outcome: Option<String>,
    pub exit_code: Option<i32>,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    /// Signalled when output was written to the spool, and when the Execution ended or its
    /// record was removed: what an output read that waits for news waits on.
    pub changed: Arc<tokio::sync::Notify>,
}

impl ExecRecord {
    pub fn to_status(&self, exec_id: Uuid) -> NodeExecStatusResp {
        NodeExecStatusResp {
            exec_id,
            finished: self.finished,
            outcome: self.outcome.clone(),
            exit_code: self.exit_code,
            stdout_bytes: self.stdout_bytes,
            stderr_bytes: self.stderr_bytes,
            stdout_truncated: self.stdout_truncated,
            stderr_truncated: self.stderr_truncated,
        }
    }
}

pub type ExecMap = Arc<Mutex<BTreeMap<Uuid, ExecRecord>>>;

/// How long after an Execution's timeout the node waits for the guest to report its end
/// before it closes the connection itself. The guest kills the command at the timeout and
/// reports at once; a guest that does not would hold the node's connection for good.
pub const HOST_DEADLINE_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// An exchange with the guest that was cut off at the Execution's deadline.
#[derive(Debug)]
struct PastHostDeadline;

impl std::fmt::Display for PastHostDeadline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the guest did not report the end of the Execution by its deadline")
    }
}

impl std::error::Error for PastHostDeadline {}

/// `io` with the guest, cut off at `deadline` if there is one. The deadline is checked before
/// `io` starts as well: `timeout_at` gives an `io` that is ready at once its answer, so a
/// guest that always has a frame ready would otherwise never be cut off.
async fn by_deadline<T>(deadline: Option<tokio::time::Instant>, io: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    match deadline {
        Some(at) if tokio::time::Instant::now() >= at => Err(PastHostDeadline.into()),
        Some(at) => tokio::time::timeout_at(at, io).await.map_err(|_| anyhow::Error::new(PastHostDeadline))?,
        None => io.await,
    }
}

/// The outcome of a command the guest reports as ended. An Execution counts as `cancelled` only
/// when a cancel was asked for and a signal ended the command: one that finished by itself just
/// before the kill keeps its own exit.
pub fn exit_outcome(oom_killed: bool, timed_out: bool, cancel_requested: bool, signalled: bool) -> &'static str {
    if oom_killed {
        "resource_exhausted"
    } else if timed_out {
        "timed_out"
    } else if cancel_requested && signalled {
        "cancelled"
    } else {
        "exited"
    }
}

/// Classifies execution launch failures so Control knows whether the command definitely never
/// reached the guest (`PreLaunch` -> 409/launch_failed, immediately frees 30-exec cap slot) vs.
/// failed ambiguously while writing `ExecStart` (`Ambiguous` -> 500/unknown, stays live).
#[derive(Debug)]
pub enum ExecLaunchError {
    PreLaunch(anyhow::Error),
    Ambiguous(anyhow::Error),
}

impl std::fmt::Display for ExecLaunchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PreLaunch(e) | Self::Ambiguous(e) => write!(f, "{e:#}"),
        }
    }
}

/// Starts an Execution by connecting to the activation-bound `vsock` socket and writing `ExecStart`
/// (under the caller's per-sandbox lifecycle lock so Stop/Start cannot race launch — #2), then
/// spawns a detached background task to stream output & notify Control on completion.
/// What the command prints goes to a spool of `spools`, within the node's bound.
pub async fn spawn_exec_background(
    executions: ExecMap,
    spools: Arc<Spools>,
    vsock: crate::vm::VmSocket<'_>,
    req: NodeExecReq,
    control: ControlClient,
) -> std::result::Result<NodeExecStatusResp, ExecLaunchError> {
    let decoded_stdin: Option<Vec<u8>> = if let Some(b64) = &req.stdin_b64 {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .context("invalid stdin_b64")
            .map_err(ExecLaunchError::PreLaunch)?;
        if raw.is_empty() {
            None
        } else {
            Some(raw)
        }
    } else {
        None
    };

    let exec_id = req.exec_id;
    let start_frame = Frame::control(
        1,
        &GuestReq::ExecStart {
            exec_id: exec_id.to_string(),
            argv: req.argv.clone(),
            cwd: Some(req.cwd.clone()),
            env: req.env.clone(),
            as_root: false,
            timeout_ms: req.timeout_secs.map(|s| s * 1000),
        },
    )
    .map_err(ExecLaunchError::PreLaunch)?;
    if start_frame.payload.len() > ortam_proto::vsock::MAX_FRAME_LEN {
        return Err(ExecLaunchError::PreLaunch(anyhow::anyhow!(
            "serialized ExecStart frame ({}B) exceeds MAX_FRAME_LEN ({}B)",
            start_frame.payload.len(),
            ortam_proto::vsock::MAX_FRAME_LEN
        )));
    }

    // Step 1: Connect BEFORE making the spool / sending ExecStart. Any connect error or
    // timeout here is DEFINITELY pre-launch (the guest never saw ExecStart), so Control can safely
    // mark `launch_failed` + `is_live = false` without stranding 30-exec cap slots!
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        vsock.connect_guest(),
    )
    .await
    .map_err(|_| ExecLaunchError::PreLaunch(anyhow::anyhow!("guest connect timed out before ExecStart")))?
    .map_err(ExecLaunchError::PreLaunch)?;

    // From `sent` on, dropping the spool leaves it as one of an Execution that may run; before,
    // it leaves nothing.
    let activation = (req.cluster_epoch.max(1), req.generation);
    let mut spool = spools.begin(exec_id, req.sandbox_id, activation).await.map_err(ExecLaunchError::PreLaunch)?;
    spool.sent();

    // Step 2: Write `ExecStart`. Failures during `write_frame` are genuinely AMBIGUOUS -> 500.
    match tokio::time::timeout(
        std::time::Duration::from_secs(5),
        write_frame(&mut stream, &start_frame),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            return Err(ExecLaunchError::Ambiguous(e));
        }
        Err(_) => {
            return Err(ExecLaunchError::Ambiguous(anyhow::anyhow!(
                "guest ExecStart write timed out"
            )));
        }
    }

    let initial = ExecRecord {
        sandbox_id: req.sandbox_id,
        cancel_requested: false,
        finished: false,
        outcome: None,
        exit_code: None,
        stdout_bytes: 0,
        stderr_bytes: 0,
        stdout_truncated: false,
        stderr_truncated: false,
        changed: Arc::default(),
    };
    let status_resp = initial.to_status(req.exec_id);
    executions.lock().unwrap().insert(req.exec_id, initial);
    // The guest ends the command at its timeout. A guest that has not reported the end by
    // this deadline loses the connection, and the Execution ends here as timed out. Only the
    // exchange with the guest is cut off: output already read is always spooled in full.
    let deadline = req.timeout_secs.map(|secs| tokio::time::Instant::now() + std::time::Duration::from_secs(secs) + HOST_DEADLINE_GRACE);

    tokio::spawn(async move {
        let run = async {
            // Blind R9 P2-2: A fast-exiting command may close stdin before host finishes writing
            // `DataIn`/`Eof`; ignore BrokenPipe/ConnectionReset on stdin writes and drain `StreamExit`!
            let is_closed_pipe = |e: &anyhow::Error| {
                e.downcast_ref::<std::io::Error>().is_some_and(|ioe| {
                    matches!(
                        ioe.kind(),
                        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                    )
                })
            };
            if let Some(raw) = decoded_stdin {
                if let Err(e) = by_deadline(deadline, write_frame(&mut stream, &Frame::data(FrameKind::DataIn, 1, raw))).await {
                    if !is_closed_pipe(&e) {
                        return Err(e);
                    }
                }
            }
            if let Err(e) = by_deadline(deadline, write_frame(&mut stream, &Frame::eof(1))).await {
                if !is_closed_pipe(&e) {
                    return Err(e);
                }
            }

            let mut stdout_bytes: u64 = 0;
            let mut stderr_bytes: u64 = 0;
            let mut stdout_trunc = false;
            let mut stderr_trunc = false;
            // Clean EOF without `StreamExit` (e.g. guest agent crash) is definite `machine_lost`
            // (NOT `"unknown"`), so Control frees the 30-exec cap slot cleanly!
            let mut outcome = "machine_lost".to_owned();
            let mut exit_code: Option<i32> = None;

            while let Some(frame) = by_deadline(deadline, read_frame(&mut stream)).await? {
                match frame.kind {
                    FrameKind::DataOut => {
                        let before = (stdout_bytes, stdout_trunc);
                        (stdout_bytes, stdout_trunc) = spool.append(Which::Stdout, &frame.payload).await;
                        // Output that is dropped is no news for a read that waits.
                        if before != (stdout_bytes, stdout_trunc) {
                            if let Some(rec) = executions.lock().unwrap().get_mut(&exec_id) {
                                rec.stdout_bytes = stdout_bytes;
                                rec.stdout_truncated = stdout_trunc;
                                rec.changed.notify_waiters();
                            }
                        }
                    }
                    FrameKind::DataErr => {
                        let before = (stderr_bytes, stderr_trunc);
                        (stderr_bytes, stderr_trunc) = spool.append(Which::Stderr, &frame.payload).await;
                        // Output that is dropped is no news for a read that waits.
                        if before != (stderr_bytes, stderr_trunc) {
                            if let Some(rec) = executions.lock().unwrap().get_mut(&exec_id) {
                                rec.stderr_bytes = stderr_bytes;
                                rec.stderr_truncated = stderr_trunc;
                                rec.changed.notify_waiters();
                            }
                        }
                    }
                    FrameKind::Control => {
                        if let Ok(resp) = frame.decode_control::<GuestResp>() {
                            match resp {
                                GuestResp::StreamExit {
                                    exit_code: code,
                                    oom_killed,
                                    timed_out,
                                    signal,
                                } => {
                                    let cancel_requested = executions
                                        .lock()
                                        .unwrap()
                                        .get(&exec_id)
                                        .is_some_and(|rec| rec.cancel_requested);
                                    outcome =
                                        exit_outcome(oom_killed, timed_out, cancel_requested, signal.is_some())
                                            .into();
                                    exit_code = Some(code);
                                    break;
                                }
                                GuestResp::Error { .. } => {
                                    outcome = "launch_failed".into();
                                    break;
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
            Ok::<_, anyhow::Error>((outcome, exit_code, stdout_bytes, stderr_bytes, stdout_trunc, stderr_trunc))
        };
        let run_res = match run.await {
            // With the output counted so far, which the record holds.
            Err(e) if e.is::<PastHostDeadline>() => {
                warn!(%exec_id, "the guest did not report the end of the Execution in time; its connection is closed");
                let rec = executions.lock().unwrap().get(&exec_id).cloned();
                Ok(rec.map_or(("timed_out".to_owned(), None, 0, 0, false, false), |rec| {
                    ("timed_out".to_owned(), None, rec.stdout_bytes, rec.stderr_bytes, rec.stdout_truncated, rec.stderr_truncated)
                }))
            }
            run_res => run_res,
        };
        drop(stream);

        let final_status_opt = {
            let mut guard = executions.lock().unwrap();
            // Safe if Sandbox was deleted while this Execution was still finishing (never panic/poison!).
            guard.get_mut(&exec_id).map(|rec| {
                match run_res {
                    Ok((outcome, exit_code, ob, eb, ot, et)) => {
                        rec.finished = true;
                        rec.outcome = Some(outcome);
                        rec.exit_code = exit_code;
                        rec.stdout_bytes = ob;
                        rec.stderr_bytes = eb;
                        rec.stdout_truncated = ot;
                        rec.stderr_truncated = et;
                    }
                    Err(e) => {
                        warn!(%exec_id, "execution stream failed: {e:#}");
                        rec.finished = true;
                        rec.outcome = Some("machine_lost".into());
                    }
                }
                rec.changed.notify_waiters();
                rec.to_status(exec_id)
            })
        };

        // None: the Sandbox's disk was removed here. Dropping the spool removes what is left of it.
        let Some(final_status) = final_status_opt else {
            return;
        };

        // The completion is durable before it is sent, and kept until Control has recorded it
        // (`flush_pending_completions` goes on sending it). That the output has ended is marked
        // on disk too, so reads still say `finished: true` after `ExecMap` eviction.
        let ended = final_status.clone();
        let _ = tokio::task::spawn_blocking(move || spool.end(&ended)).await;

        let path = format!("/internal/v1/executions/{exec_id}/complete");
        for attempt in 0..5 {
            match control
                .post(&path)
                .json(&final_status)
                .send()
                .await
            {
                Ok(r) if completion_settled(r.status()) => {
                    spools.reported(&final_status);
                    break;
                }
                _ => tokio::time::sleep(std::time::Duration::from_millis(250 * (attempt + 1))).await,
            }
        }
        // Blind R7 P2-4: Always evict finished entry from `ExecMap` even if Control was
        // unreachable (the completion is kept in the spool!).
        executions.lock().unwrap().remove(&exec_id);
    });

    Ok(status_resp)
}

/// Whether Control's answer to a completion ends its delivery: it recorded it, or it has no
/// such Execution (its row went with a database restore), so asking again changes nothing.
fn completion_settled(status: reqwest::StatusCode) -> bool {
    status.is_success() || status == reqwest::StatusCode::NOT_FOUND
}

/// Replays any persisted execution completions that failed during a Control outage, and reports
/// the end of the Executions whose VM ended while nobody saw their own end. `running` says which
/// activations' VMs run here.
pub async fn flush_pending_completions(
    spools: &Arc<Spools>,
    control: &ControlClient,
    running: impl FnOnce() -> BTreeMap<Uuid, crate::spool::Activation> + Send + 'static,
) {
    let of_the_disk = spools.clone();
    let _ = tokio::task::spawn_blocking(move || of_the_disk.settle(running)).await;
    for status in spools.unreported() {
        let path = format!("/internal/v1/executions/{}/complete", status.exec_id);
        if let Ok(r) = control
            .post(&path)
            .json(&status)
            .send()
            .await
        {
            if completion_settled(r.status()) {
                spools.reported(&status);
            }
        }
    }
}

/// At most `limit` bytes of an opened stream from `offset`, and the stream's size.
pub fn read_slice(f: &std::fs::File, offset: u64, limit: usize) -> Result<(Vec<u8>, u64)> {
    let total = f.metadata()?.len();
    if offset >= total {
        return Ok((Vec::new(), total));
    }
    let want = ((total - offset) as usize).min(limit);
    let mut buf = vec![0u8; want];
    f.read_exact_at(&mut buf, offset)?;
    Ok((buf, total))
}

/// Removes all execution spools belonging to `sandbox_id`, and the `executions` records of those
/// that this process runs.
pub async fn cleanup_sandbox_execs(
    executions: &ExecMap,
    spools: &Arc<Spools>,
    sandbox_id: Uuid,
) -> Result<()> {
    // First: a runner that finds its record gone must find its spool doomed.
    spools.doom(sandbox_id);
    executions.lock().unwrap().retain(|_, rec| {
        if rec.sandbox_id == sandbox_id {
            rec.changed.notify_waiters();
        }
        rec.sandbox_id != sandbox_id
    });
    spools.remove_sandbox(sandbox_id).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spool::Limits;
    use std::path::Path;
    use std::process::Command;

    /// The guest agent, on a Unix socket.
    async fn start_guest(dir: &Path) -> (std::path::PathBuf, ortam_testkit::Guest) {
        let sock = dir.join("guest.sock");
        let guest = ortam_testkit::Guest::spawn(Command::new(ortam_testkit::program("ortam-guest")).args(["--unix-socket", sock.to_str().unwrap()]));
        // Up to 30 s: as root the guest starts in a cgroup and mount namespace of its own, and a
        // test run that builds it under full load once took more than 2 s to listen.
        for _ in 0..600 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(sock.exists(), "ortam-guest did not listen on {} within 30 s", sock.display());
        (sock, guest)
    }

    fn open_spools(root: &Path) -> Arc<Spools> {
        Spools::open(root.to_owned(), Limits::for_slots(60), &BTreeMap::new()).unwrap()
    }

    /// A stream's bytes from `offset`, none when it is not there.
    fn read_spool_slice(spools: &Spools, exec_id: Uuid, stream: &str, offset: u64, limit: usize) -> Result<(Vec<u8>, u64)> {
        let read = spools.with_streams(exec_id, |stdout, stderr| {
            read_slice(if stream == "stdout" { stdout } else { stderr }, offset, limit)
        })?;
        Ok(read.unwrap_or_default())
    }

    #[test]
    fn an_execution_is_cancelled_only_when_a_requested_kill_ended_it() {
        assert_eq!(exit_outcome(false, false, true, true), "cancelled");
        // It finished by itself just before the kill arrived.
        assert_eq!(exit_outcome(false, false, true, false), "exited");
        // Nobody asked: a command that dies of a signal has exited.
        assert_eq!(exit_outcome(false, false, false, true), "exited");
        assert_eq!(exit_outcome(false, false, false, false), "exited");
        // What the guest itself did to the command comes first.
        assert_eq!(exit_outcome(false, true, true, true), "timed_out");
        assert_eq!(exit_outcome(true, false, true, true), "resource_exhausted");
    }

    #[tokio::test]
    async fn cleanup_sandbox_execs_removes_spools_after_node_restart() {
        let dir = tempfile::tempdir().unwrap();
        let out_root = dir.path();
        let sbx_a = Uuid::new_v4();
        let sbx_b = Uuid::new_v4();
        let exec_a1 = Uuid::new_v4();
        let exec_a2 = Uuid::new_v4();
        let exec_b1 = Uuid::new_v4();

        // Simulate spools written before an `ortam-node` restart
        for (exec, sbx, stdout) in [(exec_a1, sbx_a, "secret-a1"), (exec_a2, sbx_a, "secret-a2"), (exec_b1, sbx_b, "keep-b1")] {
            let spool = out_root.join(exec.to_string());
            std::fs::create_dir_all(&spool).unwrap();
            std::fs::write(spool.join("stdout"), stdout).unwrap();
            std::fs::write(spool.join("sandbox_id"), sbx.to_string()).unwrap();
        }

        // Fresh empty in-memory ExecMap (simulating post-restart ortam-node)
        let fresh_execs: ExecMap = Arc::new(Mutex::new(BTreeMap::new()));
        let spools = open_spools(out_root);
        assert_eq!(spools.usage(), (2, 3, 25));
        cleanup_sandbox_execs(&fresh_execs, &spools, sbx_a).await.unwrap();

        assert!(!out_root.join(exec_a1.to_string()).exists());
        assert!(!out_root.join(exec_a2.to_string()).exists());
        assert!(out_root.join(exec_b1.to_string()).join("stdout").exists());
        assert_eq!(spools.usage(), (1, 1, 7));
    }

    #[tokio::test]
    async fn async_exec_streams_live_output_before_completion() {
        let dir = tempfile::tempdir().unwrap();
        let (sock, _guest) = start_guest(dir.path()).await;
        let execs: ExecMap = Arc::new(Mutex::new(BTreeMap::new()));
        let spools = open_spools(&dir.path().join("out"));
        let exec_id = Uuid::new_v4();
        let req = NodeExecReq {
            exec_id,
            sandbox_id: Uuid::new_v4(),
            cluster_epoch: 1,
            barrier_token: None,
            generation: 1,
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "echo FIRST_CHUNK; sleep 0.6; echo SECOND_CHUNK; sleep 0.6".into(),
            ],
            cwd: "/tmp".into(),
            env: BTreeMap::new(),
            stdin_b64: None,
            timeout_secs: Some(10),
        };
        let initial = spawn_exec_background(
            execs.clone(),
            spools.clone(),
            // SAFETY: `geteuid` has no preconditions. The guest agent of this test is this user's.
            crate::vm::VmSocket { path: &format!("unix://{}", sock.display()), uid: unsafe { libc::geteuid() } },
            req,
            ControlClient::plain("http://127.0.0.1:1"),
        )
        .await
        .unwrap();
        // MUST return immediately while still running!
        assert!(!initial.finished);

        // Read FIRST_CHUNK live BEFORE the command finishes!
        let mut saw_first_live = false;
        for _ in 0..20 {
            let (chunk, _) =
                read_spool_slice(&spools, exec_id, "stdout", 0, 1024).unwrap();
            if String::from_utf8_lossy(&chunk).contains("FIRST_CHUNK")
                && !execs.lock().unwrap().get(&exec_id).unwrap().finished
            {
                saw_first_live = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        }
        assert!(saw_first_live, "expected live FIRST_CHUNK before command finished");

        // The runner signals new output, which is what a waiting output read wakes on: the
        // second chunk is seen through the signal, while the command still runs.
        let changed = execs.lock().unwrap().get(&exec_id).unwrap().changed.clone();
        loop {
            let mut news = std::pin::pin!(changed.notified());
            news.as_mut().enable();
            let (tail, _) =
                read_spool_slice(&spools, exec_id, "stdout", "FIRST_CHUNK\n".len() as u64, 1024)
                    .unwrap();
            if !tail.is_empty() {
                break;
            }
            tokio::time::timeout(std::time::Duration::from_secs(5), news)
                .await
                .expect("the runner signals new output");
        }
        assert!(!execs.lock().unwrap().get(&exec_id).unwrap().finished, "woken by the output, not by the end");
        // And it signals the end.
        let mut ended = std::pin::pin!(changed.notified());
        ended.as_mut().enable();
        if !execs.lock().unwrap().get(&exec_id).unwrap().finished {
            tokio::time::timeout(std::time::Duration::from_secs(5), ended)
                .await
                .expect("the runner signals the end");
        }
        assert!(execs.lock().unwrap().get(&exec_id).unwrap().finished);

        // Wait for completion and verify byte-offset slice reads SECOND_CHUNK cleanly!
        for _ in 0..40 {
            if execs.lock().unwrap().get(&exec_id).unwrap().finished {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let rec = execs.lock().unwrap().get(&exec_id).unwrap().clone();
        assert!(rec.finished);
        assert_eq!(rec.outcome.as_deref(), Some("exited"));
        assert_eq!(rec.exit_code, Some(0));
        let (tail, total) = read_spool_slice(
            &spools,
            exec_id,
            "stdout",
            "FIRST_CHUNK\n".len() as u64,
            1024,
        )
        .unwrap();
        assert_eq!(String::from_utf8_lossy(&tail), "SECOND_CHUNK\n");
        assert_eq!(total, "FIRST_CHUNK\nSECOND_CHUNK\n".len() as u64);
    }

    /// A guest that never reports the end of an Execution: the node closes the connection
    /// `HOST_DEADLINE_GRACE` after the timeout, and the Execution ends as timed out. Also when
    /// the guest keeps a frame ready all the time, on as many threads as the node has.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_node_ends_an_execution_the_guest_does_not_end_in_time() {
        for floods in [false, true] {
            ends_in_time_against_a_guest_that(floods).await;
        }
    }

    async fn ends_in_time_against_a_guest_that(floods: bool) {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("guest.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        // It takes the request and never reports an end: it reads until the node closes, or
        // sends frames that end nothing as fast as it can until the node closes.
        let guest = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let started = std::time::Instant::now();
            if floods {
                while write_frame(&mut conn, &Frame::data(FrameKind::DataIn, 1, Vec::new())).await.is_ok() {}
            } else {
                while read_frame(&mut conn).await.is_ok_and(|frame| frame.is_some()) {}
            }
            started.elapsed()
        });
        let execs: ExecMap = Arc::new(Mutex::new(BTreeMap::new()));
        let spools = open_spools(&dir.path().join("out"));
        let exec_id = Uuid::new_v4();
        let req = NodeExecReq {
            exec_id,
            sandbox_id: Uuid::new_v4(),
            cluster_epoch: 1,
            barrier_token: None,
            generation: 1,
            argv: vec!["/bin/true".into()],
            cwd: "/tmp".into(),
            env: BTreeMap::new(),
            stdin_b64: None,
            timeout_secs: Some(1),
        };
        // SAFETY: `geteuid` has no preconditions. The socket of this test is this user's.
        let vsock = crate::vm::VmSocket { path: &format!("unix://{}", sock.display()), uid: unsafe { libc::geteuid() } };
        spawn_exec_background(execs.clone(), spools.clone(), vsock, req, ControlClient::plain("http://127.0.0.1:1")).await.unwrap();

        let limit = std::time::Duration::from_secs(1) + HOST_DEADLINE_GRACE;
        let open_for = tokio::time::timeout(limit + std::time::Duration::from_secs(5), guest)
            .await
            .expect("the node closed the guest's connection")
            .unwrap();
        assert!(open_for >= limit - std::time::Duration::from_millis(200), "{open_for:?}");
        let mut ended = Vec::new();
        for _ in 0..100 {
            ended = spools.unreported();
            if !ended.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let end = ended.pop().expect("the Execution ended");
        assert_eq!((end.finished, end.outcome.as_deref(), end.exit_code), (true, Some("timed_out"), None));
    }

    /// A command that prints more than is kept runs to its own end, and its output is cut.
    #[tokio::test]
    async fn a_command_that_prints_more_than_is_kept_is_not_held_up() {
        let dir = tempfile::tempdir().unwrap();
        let (sock, _guest) = start_guest(dir.path()).await;
        let execs: ExecMap = Arc::new(Mutex::new(BTreeMap::new()));
        let limits = Limits { floor: 4096, shared: 4096, sandbox: 8192, ..Limits::for_slots(1) };
        let spools = Spools::open(dir.path().join("out"), limits, &BTreeMap::new()).unwrap();
        let exec_id = Uuid::new_v4();
        let req = NodeExecReq {
            exec_id,
            sandbox_id: Uuid::new_v4(),
            cluster_epoch: 1,
            barrier_token: None,
            generation: 1,
            argv: vec!["/bin/sh".into(), "-c".into(), "head -c 20000000 /dev/zero; sleep 1; head -c 20000000 /dev/zero; sleep 2; echo done >&2; exit 3".into()],
            cwd: "/tmp".into(),
            env: BTreeMap::new(),
            stdin_b64: None,
            timeout_secs: Some(30),
        };
        // SAFETY: `geteuid` has no preconditions. The guest agent of this test is this user's.
        let vsock = crate::vm::VmSocket { path: &format!("unix://{}", sock.display()), uid: unsafe { libc::geteuid() } };
        spawn_exec_background(execs.clone(), spools.clone(), vsock, req, ControlClient::plain("http://127.0.0.1:1")).await.unwrap();
        // A read that waits for news is not woken by what is dropped.
        let record = || execs.lock().unwrap().get(&exec_id).cloned();
        while !record().expect("it runs").stdout_truncated {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let changed = record().expect("it runs").changed;
        let news = tokio::time::timeout(std::time::Duration::from_millis(1500), changed.notified()).await;
        assert!(news.is_err() && !record().expect("it runs").finished);
        let mut ended = Vec::new();
        for _ in 0..600 {
            ended = spools.unreported();
            if !ended.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let end = ended.pop().expect("the command ends");
        assert_eq!((end.outcome.as_deref(), end.exit_code), (Some("exited"), Some(3)));
        assert_eq!((end.stdout_bytes, end.stdout_truncated, end.stderr_bytes, end.stderr_truncated), (8192, true, 0, true));
        assert_eq!(spools.usage(), (1, 1, 8192));
    }

    #[tokio::test]
    async fn outbox_preserves_malformed_files_and_replays_valid_completions() {
        use axum::{Router, routing::post};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let out_root = dir.path();

        // 1. Corrupt/partial entry MUST NOT be silently unlinked by flush_pending_completions!
        let bad_id = Uuid::new_v4();
        let bad_dir = out_root.join(bad_id.to_string());
        std::fs::create_dir_all(&bad_dir).unwrap();
        std::fs::write(bad_dir.join("sandbox_id"), Uuid::new_v4().to_string()).unwrap();
        let bad_file = bad_dir.join("pending_complete.json");
        std::fs::write(&bad_file, b"{truncated").unwrap();

        // 2. Valid entry replays and is removed ONLY after HTTP 200 ACK
        let ok_id = Uuid::new_v4();
        let ok_dir = out_root.join(ok_id.to_string());
        std::fs::create_dir_all(&ok_dir).unwrap();
        std::fs::write(ok_dir.join("sandbox_id"), Uuid::new_v4().to_string()).unwrap();
        let ok_file = ok_dir.join("pending_complete.json");
        let rec = NodeExecStatusResp {
            exec_id: ok_id,
            finished: true,
            outcome: Some("exited".into()),
            exit_code: Some(0),
            stdout_bytes: 5,
            stderr_bytes: 0,
            stdout_truncated: false,
            stderr_truncated: false,
        };
        std::fs::write(&ok_file, serde_json::to_vec(&rec).unwrap()).unwrap();
        // 2b. An entry Control has no Execution for (404) is dropped; one Control refuses for
        //     another reason (403: this node is not accepted right now) is kept for later.
        let pending = |exec_id: Uuid| {
            let dir = out_root.join(exec_id.to_string());
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("sandbox_id"), Uuid::new_v4().to_string()).unwrap();
            let file = dir.join("pending_complete.json");
            let entry = NodeExecStatusResp { exec_id, ..rec.clone() };
            std::fs::write(&file, serde_json::to_vec(&entry).unwrap()).unwrap();
            file
        };
        let (gone_id, refused_id) = (Uuid::new_v4(), Uuid::new_v4());
        let (gone_file, refused_file) = (pending(gone_id), pending(refused_id));

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = hits.clone();
        let app = Router::new().route(
            "/internal/v1/executions/{id}/complete",
            post(move |axum::extract::Path(id): axum::extract::Path<Uuid>| {
                let h = hits_c.clone();
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    match id {
                        id if id == gone_id => axum::http::StatusCode::NOT_FOUND,
                        id if id == refused_id => axum::http::StatusCode::FORBIDDEN,
                        _ => axum::http::StatusCode::OK,
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let spools = open_spools(out_root);
        flush_pending_completions(&spools, &ControlClient::plain(&addr), BTreeMap::new).await;
        assert_eq!(hits.load(Ordering::SeqCst), 3);
        assert!(!ok_file.exists(), "valid completion should be removed after 200 ACK");
        assert!(!gone_file.exists(), "a completion Control has no Execution for is dropped");
        assert!(refused_file.exists(), "a refused completion is kept for the next try");
        assert!(bad_file.exists(), "malformed outbox entry must be preserved, not deleted");

        // 3. Raw spool slicing preserves split multibyte UTF-8 & arbitrary binary bytes losslessly
        let bin_id = Uuid::new_v4();
        let bin_dir = out_root.join(bin_id.to_string());
        std::fs::create_dir_all(&bin_dir).unwrap();
        let raw_payload: Vec<u8> = vec![0xF0, 0x9F, 0x9A, 0x80, 0xFF, 0x00, 0xFE]; // rocket emoji + raw bytes
        std::fs::write(bin_dir.join("stdout"), &raw_payload).unwrap();
        std::fs::write(bin_dir.join("stderr"), b"").unwrap();
        let (p1, t1) = read_spool_slice(&spools, bin_id, "stdout", 0, 2).unwrap();
        let (p2, t2) = read_spool_slice(&spools, bin_id, "stdout", 2, 10).unwrap();
        assert_eq!(t1, raw_payload.len() as u64);
        assert_eq!(t2, raw_payload.len() as u64);
        let mut combined = p1;
        combined.extend_from_slice(&p2);
        assert_eq!(combined, raw_payload);
    }
}
