//! Executions: start a command in a Sandbox, show its output while it runs, and end with its
//! exit code.

use crate::api::{Api, ApiError, MaybeDone, Unreachable};
use crate::output::note;
use anyhow::{Context, Result, bail};
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt as _;
use tokio::signal::unix::{Signal, SignalKind, signal};
use uuid::Uuid;

/// The Execution ran into its `--timeout`. The code `timeout(1)` uses.
pub const EXIT_TIMED_OUT: u8 = 124;
/// `ortam` itself failed: the command may not have run, or its outcome is not known here.
pub const EXIT_ORTAM_FAILED: u8 = 125;
/// The Execution ended without an exit code: its Sandbox was stopped or lost under it, or it
/// could not be started.
pub const EXIT_NO_EXIT_CODE: u8 = 126;
/// The Execution was cancelled. The code a shell gives a command ended by Ctrl-C.
pub const EXIT_CANCELLED: u8 = 130;

/// How much of each stream one request asks for. The answer carries both streams as base64,
/// so this keeps one answer under a megabyte.
const READ_BYTES: usize = 256 * 1024;
/// How long the API is asked to hold a read that finds nothing new: the longest it holds one.
const WAIT_FOR_OUTPUT: Duration = Duration::from_secs(30);
/// How long after an Execution ended its output may go on without its server saying that it is
/// at its end. The server marks the end a moment after the API learns of it.
const END_OF_OUTPUT_WITHIN: Duration = Duration::from_secs(15);
/// The API takes at most this much standard input.
pub const MAX_STDIN_BYTES: usize = 1024 * 1024;
const POLL_MIN: Duration = Duration::from_millis(100);
const POLL_MAX: Duration = Duration::from_secs(1);
/// How long following goes on while the API cannot be reached or answers with a server
/// error: long enough for a restart of the API, short enough not to hang a script.
const UNREACHABLE_FOR: Duration = Duration::from_secs(60);

/// `GET /v1/executions/{id}`, as far as this tool reads it.
#[derive(Debug, Deserialize)]
pub struct Status {
    pub outcome: Option<String>,
    pub exit_code: Option<i64>,
    #[serde(default)]
    pub stdout_truncated: bool,
    #[serde(default)]
    pub stderr_truncated: bool,
}

/// The exit code `ortam exec` ends with for a finished Execution: the command's own code when
/// it has one, and otherwise a code that says why it has none.
pub fn exit_code(outcome: Option<&str>, exit_code: Option<i64>) -> u8 {
    match (outcome, exit_code) {
        (Some("exited"), Some(code)) => u8::try_from(code).unwrap_or(EXIT_NO_EXIT_CODE),
        (Some("timed_out"), _) => EXIT_TIMED_OUT,
        (Some("cancelled"), _) => EXIT_CANCELLED,
        _ => EXIT_NO_EXIT_CODE,
    }
}

/// `GET /v1/executions/{id}/output`: the next bytes of both streams, and whether the output has
/// ended: nothing follows what is there by now.
#[derive(Debug, Deserialize)]
struct Chunk {
    stdout_b64: String,
    stderr_b64: String,
    finished: bool,
}

/// What a read found.
#[derive(Debug, PartialEq)]
pub enum Piece {
    Output,
    /// Both streams were at their current ends.
    Nothing,
    /// Both streams were at their ends, and nothing follows.
    End,
}

#[derive(Clone, Copy)]
enum Stream {
    Stdout,
    Stderr,
}

/// The output could not be passed on: nobody reads it any more (`ortam exec ... | head`), or
/// the disk it goes to is full.
#[derive(Debug)]
pub struct NotWritten(std::io::Error);

impl std::fmt::Display for NotWritten {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the output could not be written: {}", self.0)
    }
}

impl std::error::Error for NotWritten {}

/// Whether `e` is output that nobody reads any more, as after `ortam logs ... | head`.
pub fn reader_went_away(e: &anyhow::Error) -> bool {
    e.downcast_ref::<NotWritten>()
        .is_some_and(|NotWritten(io)| io.kind() == std::io::ErrorKind::BrokenPipe)
}

/// Where output goes: straight to the terminal, or kept to print as JSON at the end.
///
/// The terminal is written to through tokio, off the thread that also waits for signals: a
/// reader that has stopped reading (`ortam exec ... | less`) holds up the output and nothing
/// else, so Ctrl-C still cancels the Execution.
pub enum Sink {
    Live {
        stdout: tokio::io::Stdout,
        stderr: tokio::io::Stderr,
    },
    Collect {
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    },
}

impl Sink {
    pub fn new(json: bool) -> Self {
        match json {
            true => Sink::Collect {
                stdout: Vec::new(),
                stderr: Vec::new(),
            },
            false => Sink::Live {
                stdout: tokio::io::stdout(),
                stderr: tokio::io::stderr(),
            },
        }
    }

    /// Takes `bytes`. They may reach the terminal only with [`Sink::flush`].
    async fn write(&mut self, stream: Stream, bytes: &[u8]) -> Result<(), NotWritten> {
        let written = match (self, stream) {
            (Sink::Live { stdout, .. }, Stream::Stdout) => stdout.write_all(bytes).await,
            (Sink::Live { stderr, .. }, Stream::Stderr) => stderr.write_all(bytes).await,
            (Sink::Collect { stdout: kept, .. }, Stream::Stdout)
            | (Sink::Collect { stderr: kept, .. }, Stream::Stderr) => {
                kept.extend_from_slice(bytes);
                Ok(())
            }
        };
        written.map_err(NotWritten)
    }

    /// Waits until everything taken so far is written.
    async fn flush(&mut self) -> Result<(), NotWritten> {
        if let Sink::Live { stdout, stderr } = self {
            stdout.flush().await.map_err(NotWritten)?;
            stderr.flush().await.map_err(NotWritten)?;
        }
        Ok(())
    }

    /// With `--json`: `result` with the collected output in it.
    pub fn into_json(self, mut result: Value) -> Option<Value> {
        let Sink::Collect { stdout, stderr } = self else {
            return None;
        };
        result["stdout"] = json!(String::from_utf8_lossy(&stdout));
        result["stderr"] = json!(String::from_utf8_lossy(&stderr));
        Some(result)
    }
}

/// Reads an Execution's output from where the last read ended.
pub struct Reader<'a> {
    api: &'a Api,
    id: Uuid,
    stdout_offset: u64,
    stderr_offset: u64,
    at_the_end: bool,
}

impl<'a> Reader<'a> {
    pub fn new(api: &'a Api, id: Uuid) -> Self {
        Self {
            api,
            id,
            stdout_offset: 0,
            stderr_offset: 0,
            at_the_end: false,
        }
    }

    /// Reads the next piece of each stream, at most `READ_BYTES` of it, with one request.
    /// When there is nothing new, the API holds the request for up to `wait`, until there is
    /// output or the Execution has ended. Once the output was read to its end, nothing more is
    /// asked for: it may be gone by then.
    pub async fn read(&mut self, sink: &mut Sink, wait: Duration) -> Result<Piece> {
        if self.at_the_end {
            return Ok(Piece::End);
        }
        let chunk: Chunk = self
            .api
            .get_held(
                &format!(
                    "/v1/executions/{}/output?stdout_offset={}&stderr_offset={}&limit={READ_BYTES}&wait_ms={}",
                    self.id,
                    self.stdout_offset,
                    self.stderr_offset,
                    wait.as_millis()
                ),
                wait,
            )
            .await?;
        let mut total = 0;
        for (stream, data, offset) in [
            (Stream::Stdout, &chunk.stdout_b64, &mut self.stdout_offset),
            (Stream::Stderr, &chunk.stderr_b64, &mut self.stderr_offset),
        ] {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(data)
                .context("the output is not valid base64")?;
            // The offset moves once the sink has taken the bytes: if a signal ends this read
            // while they are still on their way out, they are not read and shown twice.
            sink.write(stream, &bytes).await?;
            *offset += bytes.len() as u64;
            total += bytes.len();
        }
        sink.flush().await?;
        Ok(match (total, chunk.finished) {
            (0, true) => {
                self.at_the_end = true;
                Piece::End
            }
            (0, false) => Piece::Nothing,
            _ => Piece::Output,
        })
    }

    /// Reads both streams up to their current ends.
    pub async fn drain(&mut self, sink: &mut Sink) -> Result<()> {
        while self.read(sink, Duration::ZERO).await? == Piece::Output {}
        Ok(())
    }

    /// Reads both streams of an ended Execution to their ends. Fails when its server does not
    /// say that these are the ends.
    async fn drain_to_end(&mut self, sink: &mut Sink) -> Result<()> {
        let mut give_up = Instant::now() + END_OF_OUTPUT_WITHIN;
        let mut pause = POLL_MIN;
        loop {
            match self.read(sink, give_up.saturating_duration_since(Instant::now())).await? {
                Piece::End => return Ok(()),
                Piece::Output => {
                    give_up = Instant::now() + END_OF_OUTPUT_WITHIN;
                    pause = POLL_MIN;
                }
                Piece::Nothing if Instant::now() >= give_up => {
                    bail!("its server does not say that the output has ended")
                }
                Piece::Nothing => {
                    tokio::time::sleep(pause).await;
                    pause = (pause * 2).min(POLL_MAX);
                }
            }
        }
    }
}

pub async fn status(api: &Api, id: Uuid) -> Result<Value> {
    api.get(&format!("/v1/executions/{id}")).await
}

/// Ctrl-C, SIGTERM and SIGHUP (the terminal went away), from the moment this exists. Until
/// then they end `ortam` as they end any program.
pub struct Signals {
    interrupt: Signal,
    terminate: Signal,
    hangup: Signal,
}

impl Signals {
    pub fn new() -> Result<Self> {
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
            hangup: signal(SignalKind::hangup())?,
        })
    }

    pub async fn recv(&mut self) {
        tokio::select! {
            _ = self.interrupt.recv() => {}
            _ = self.terminate.recv() => {}
            _ = self.hangup.recv() => {}
        }
    }

    /// Ctrl-C alone: what stops the wait for a cancel that is under way. A closing terminal
    /// or a supervisor sends several signals in a row; those must not call the cancel off.
    async fn again(&mut self) {
        self.interrupt.recv().await;
    }
}

/// Starts an Execution and returns the API's answer, which carries its `id`, and whether a
/// signal arrived meanwhile. A signal does not abandon the request: the command may have been
/// launched already, and only the answer says which Execution to cancel.
pub async fn start(
    api: &Api,
    sandbox: Uuid,
    body: &Value,
    signals: &mut Signals,
) -> Result<(Value, bool)> {
    let path = format!("/v1/sandboxes/{sandbox}/executions");
    // A signal ends a wait for a server to take the Sandbox: nothing is launched after it.
    let (stop_waiting, stop) = tokio::sync::watch::channel(false);
    let launch = async {
        api.post_start_until::<Value>(&path, Some(body), &stop).await.map_err(|e| match launch_in_doubt(&e) {
            true => e.context("the command may have been launched and may be running; `ortam show` and the Sandbox itself tell"),
            false => e,
        })
    };
    tokio::pin!(launch);
    tokio::select! {
        biased;
        _ = signals.recv() => {}
        started = &mut launch => return Ok((started?, false)),
    }
    let _ = stop_waiting.send(true);
    // A launch that was only waiting for room ends at once; one whose request is out is waited for.
    tokio::select! {
        biased;
        started = &mut launch => return Ok((started?, true)),
        _ = std::future::ready(()) => {}
    }
    note!(
        "ortam: the command is being launched; it is cancelled as soon as it is (Ctrl-C again to stop waiting)"
    );
    tokio::select! {
        biased;
        _ = signals.again() => bail!("stopped waiting; the command may have been launched and may still run"),
        started = &mut launch => Ok((started?, true)),
    }
}

/// The request body for `argv` with the options the user gave.
pub fn request(
    argv: &[String],
    cwd: Option<&str>,
    env: &[String],
    timeout_secs: Option<u64>,
    stdin: Option<&[u8]>,
) -> Result<Value> {
    let mut body = json!({ "argv": argv });
    if let Some(cwd) = cwd {
        body["cwd"] = json!(cwd);
    }
    let mut vars = serde_json::Map::new();
    for pair in env {
        let Some((name, value)) = pair.split_once('=').filter(|(name, _)| !name.is_empty()) else {
            bail!("--env takes NAME=VALUE, not '{pair}'");
        };
        vars.insert(name.to_owned(), json!(value));
    }
    if !vars.is_empty() {
        body["env"] = Value::Object(vars);
    }
    if let Some(secs) = timeout_secs {
        body["timeout_secs"] = json!(secs);
    }
    if let Some(stdin) = stdin {
        if stdin.len() > MAX_STDIN_BYTES {
            bail!(
                "standard input is {} bytes; an Execution takes at most {MAX_STDIN_BYTES}",
                stdin.len()
            );
        }
        body["stdin_b64"] = json!(base64::engine::general_purpose::STANDARD.encode(stdin));
    }
    Ok(body)
}

/// Who follows an Execution decides what can end it.
pub enum Follower<'a> {
    /// `ortam exec`: the Execution is this command's own. A signal, or output nobody reads
    /// any more, cancels it, as it would end a local command. `cancel_now` when a signal
    /// arrived while the command was being launched.
    Owner {
        signals: &'a mut Signals,
        cancel_now: bool,
    },
    /// `ortam logs --follow`: someone else's Execution. Nothing this command does ends it,
    /// and a signal ends only this command.
    Viewer,
}

impl Follower<'_> {
    /// The owner's next signal: any that asks to end the command, and once the cancel is
    /// sent, the Ctrl-C that stops the wait for it. A viewer takes none.
    async fn signal(&mut self, cancel_sent: bool) {
        match self {
            Follower::Owner { signals, .. } if cancel_sent => signals.again().await,
            Follower::Owner { signals, .. } => signals.recv().await,
            Follower::Viewer => std::future::pending().await,
        }
    }
}

/// How following an Execution ended.
pub struct Followed {
    /// The Execution's final status.
    pub status: Value,
    /// Why the end of the output is missing, when it is.
    pub lost_output: Option<anyhow::Error>,
}

fn still_running(id: Uuid) -> String {
    format!("the Execution may still be running: `ortam exec-status {id}`")
}

/// Asks the API to cancel the Execution, and asks again while that fails for a reason that
/// can pass (the API restarts, the Sandbox's server does not answer). All of it takes at most
/// as long as such failures are waited out elsewhere; a signal stops the wait. Returns the
/// Execution as the API shows it after the cancel.
async fn cancel(api: &Api, id: Uuid, signals: &mut Signals) -> Result<Value> {
    note!("ortam: cancelling the Execution (Ctrl-C again to stop waiting)");
    let path = format!("/v1/executions/{id}/cancel");
    let not_cancelled = || format!("the cancel did not go through; {}", still_running(id));
    let give_up = tokio::time::Instant::now() + UNREACHABLE_FOR;
    loop {
        let sent = tokio::select! {
            biased;
            _ = signals.again() => bail!("stopped waiting; {}", still_running(id)),
            sent = tokio::time::timeout_at(give_up, api.post::<Value>(&path, None)) => sent,
        };
        match sent {
            Ok(Ok(now)) => return Ok(now),
            Ok(Err(e)) if passing(&e) && tokio::time::Instant::now() < give_up => tokio::select! {
                biased;
                _ = signals.again() => bail!("stopped waiting; {}", still_running(id)),
                _ = tokio::time::sleep(POLL_MAX) => {}
            },
            Ok(Err(e)) => return Err(e.context(not_cancelled())),
            Err(_no_answer_in_time) => bail!("the API did not answer in time: {}", not_cancelled()),
        }
    }
}

/// Whether a failed launch request may have launched the command all the same: the request
/// went out and no answer came, in this try or an earlier one, or the API could not tell
/// (`500`, `502`, `504`). Not when no connection was ever made, and not when the API refused
/// before launching (`503` and `507` are Start's "no server can take it"). The error says so
/// then, since running a command a second time is not always harmless.
fn launch_in_doubt(e: &anyhow::Error) -> bool {
    e.is::<MaybeDone>()
        || e.downcast_ref::<Unreachable>()
            .is_some_and(|unreachable| unreachable.maybe_sent)
        || e.downcast_ref::<ApiError>()
            .is_some_and(|api| matches!(api.status, 500 | 502 | 504))
}

/// The API could not be reached, or failed on its side: worth another try.
fn passing(e: &anyhow::Error) -> bool {
    e.is::<Unreachable>()
        || e.downcast_ref::<ApiError>()
            .is_some_and(|api| api.status >= 500)
}

/// How long failures that can pass have gone on without a look that worked in between.
#[derive(Default)]
struct Outage(Option<Instant>);

impl Outage {
    /// Notes a failed look at `now`; true once the failures have lasted `UNREACHABLE_FOR`.
    fn too_long(&mut self, now: Instant) -> bool {
        now.duration_since(*self.0.get_or_insert(now)) > UNREACHABLE_FOR
    }

    fn over(&mut self) {
        self.0 = None;
    }
}

enum Step {
    /// The Execution is over. `lost` is why the end of its output could not be shown.
    Finished {
        status: Value,
        lost: Option<anyhow::Error>,
    },
    Output,
    Idle,
    /// Nothing was learned this time, for a reason that can pass.
    Unreachable(anyhow::Error),
}

/// One look at the Execution: its next output, waited for, or, when none came, whether it is
/// over.
async fn step(api: &Api, id: Uuid, reader: &mut Reader<'_>, sink: &mut Sink) -> Result<Step> {
    // The output can be out of reach while the API still knows how the Execution ended: its
    // server does not answer, or its Sandbox was deleted. So the status is asked either way.
    let unread = match reader.read(sink, WAIT_FOR_OUTPUT).await {
        Ok(Piece::Output) => return Ok(Step::Output),
        Ok(Piece::Nothing | Piece::End) => None,
        Err(e) if e.is::<ApiError>() || e.is::<Unreachable>() => Some(e),
        Err(e) => return Err(e),
    };
    let now = match status(api, id).await {
        Ok(now) => now,
        Err(e) if passing(&e) => return Ok(Step::Unreachable(e)),
        Err(e) => return Err(e),
    };
    if now["finished"].as_bool() == Some(true) {
        // Once more to the end: output can arrive between the last read and the end, and a
        // read that failed a moment ago may work now.
        let lost = reader
            .drain_to_end(sink)
            .await
            .err()
            .filter(|e| !reader_went_away(e));
        return Ok(Step::Finished { status: now, lost });
    }
    match unread {
        None => Ok(Step::Idle),
        Some(e) if passing(&e) => Ok(Step::Unreachable(e)),
        Some(e) => Err(e),
    }
}

/// Shows the Execution's output until it finishes, or returns `None` when a viewer's reader
/// went away.
///
/// For an owner, a signal cancels the Execution and the wait goes on until the cancel has
/// taken effect; a second signal stops waiting.
pub async fn follow(
    api: &Api,
    id: Uuid,
    sink: &mut Sink,
    mut follower: Follower<'_>,
) -> Result<Option<Followed>> {
    let mut reader = Reader::new(api, id);
    let mut cancel_sent = false;
    if let Follower::Owner {
        signals,
        cancel_now: true,
    } = &mut follower
    {
        cancel(api, id, signals).await?;
        cancel_sent = true;
    }
    // Looks that find nothing new are at least a pause apart, longer each time. A read the
    // API held while it waited for news has taken that time already, so one such read
    // follows the other at once. The pause is for the reads that come back with nothing right
    // away: the API holds no more reads just now, or it knows the output is at its end a
    // moment before it knows how the Execution ended.
    let (mut pause, mut next_idle_pause) = (Duration::ZERO, POLL_MIN);
    let mut outage = Outage::default();
    loop {
        let mut looking_since = Instant::now();
        let looked = tokio::select! {
            biased;
            _ = follower.signal(cancel_sent) => None,
            looked = async {
                tokio::time::sleep(pause).await;
                looking_since = Instant::now();
                step(api, id, &mut reader, sink).await
            } => Some(looked),
        };
        let idle = |next: &mut Duration| (*next, (*next * 2).min(POLL_MAX));
        match (looked, &mut follower) {
            (None, Follower::Owner { signals, .. }) if !cancel_sent => {
                cancel(api, id, signals).await?;
                cancel_sent = true;
                (pause, next_idle_pause) = (Duration::ZERO, POLL_MIN);
            }
            (None, _) => bail!("stopped waiting; {}", still_running(id)),
            (Some(Ok(Step::Finished { status, lost })), _) => {
                return Ok(Some(Followed {
                    status,
                    lost_output: lost,
                }));
            }
            (Some(Ok(Step::Output)), _) => {
                (pause, next_idle_pause) = (Duration::ZERO, POLL_MIN);
                outage.over();
            }
            (Some(Ok(Step::Idle)), _) => {
                pause = next_idle_pause.saturating_sub(looking_since.elapsed());
                next_idle_pause = if pause.is_zero() {
                    POLL_MIN
                } else {
                    (next_idle_pause * 2).min(POLL_MAX)
                };
                outage.over();
            }
            (Some(Ok(Step::Unreachable(e))), _) => {
                if outage.too_long(Instant::now()) {
                    return Err(e.context(format!(
                        "gave up following; {}, and `ortam logs --follow {id}` follows it again",
                        still_running(id)
                    )));
                }
                (pause, next_idle_pause) = idle(&mut next_idle_pause);
            }
            (Some(Err(e)), Follower::Viewer) if reader_went_away(&e) => return Ok(None),
            (Some(Err(e)), Follower::Owner { signals, .. }) if e.is::<NotWritten>() => {
                return Err(match cancel(api, id, signals).await {
                    // A cancel changes nothing for an Execution that had ended by itself.
                    Ok(now) if now["finished"] == true && now["outcome"] != "cancelled" => {
                        e.context("the Execution had already finished")
                    }
                    Ok(_) => e.context("the Execution was cancelled"),
                    Err(_) => e.context(still_running(id)),
                });
            }
            // An owner that stops following for any other reason leaves the Execution as it
            // is, and says so: it is not to be run again as if it had not started.
            (Some(Err(e)), Follower::Owner { .. }) => return Err(e.context(still_running(id))),
            (Some(Err(e)), Follower::Viewer) => return Err(e),
        }
    }
}

/// Says on stderr why a finished Execution has no exit code of its own, and returns the code
/// to exit with.
pub fn finish(id: Uuid, final_status: &Value, quiet: bool) -> Result<u8> {
    let status: Status = serde_json::from_value(final_status.clone())?;
    let code = exit_code(status.outcome.as_deref(), status.exit_code);
    if !quiet {
        if status.stdout_truncated || status.stderr_truncated {
            note!("ortam: the output was cut short: its server had no room for more of it");
        }
        match status.outcome.as_deref() {
            Some("exited") if status.exit_code.is_some() => {}
            Some("timed_out") => note!("ortam: the Execution ran into its timeout"),
            Some("cancelled") => note!("ortam: the Execution was cancelled"),
            other => note!(
                "ortam: the Execution ended without an exit code ({}): `ortam exec-status {id}`",
                other.unwrap_or("no outcome")
            ),
        }
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_exit_code_is_the_commands_own_or_says_why_there_is_none() {
        assert_eq!(exit_code(Some("exited"), Some(0)), 0);
        assert_eq!(exit_code(Some("exited"), Some(7)), 7);
        assert_eq!(exit_code(Some("exited"), Some(255)), 255);
        assert_eq!(exit_code(Some("timed_out"), None), EXIT_TIMED_OUT);
        assert_eq!(exit_code(Some("cancelled"), None), EXIT_CANCELLED);
        // A kill can leave an exit code behind; the outcome decides.
        assert_eq!(exit_code(Some("cancelled"), Some(137)), EXIT_CANCELLED);
        assert_eq!(exit_code(Some("timed_out"), Some(137)), EXIT_TIMED_OUT);
        for lost in [
            "machine_lost",
            "interrupted",
            "unknown",
            "launch_failed",
            "failed",
            "resource_exhausted",
            "new",
        ] {
            assert_eq!(exit_code(Some(lost), None), EXIT_NO_EXIT_CODE, "{lost}");
        }
        assert_eq!(exit_code(None, None), EXIT_NO_EXIT_CODE);
        // Never a success, and never another command's code, without an exit code in range.
        assert_eq!(exit_code(Some("exited"), None), EXIT_NO_EXIT_CODE);
        assert_eq!(exit_code(Some("exited"), Some(-1)), EXIT_NO_EXIT_CODE);
        assert_eq!(exit_code(Some("exited"), Some(256)), EXIT_NO_EXIT_CODE);
        assert_eq!(exit_code(Some("failed"), Some(0)), EXIT_NO_EXIT_CODE);
    }

    #[test]
    fn the_request_carries_only_what_was_given() {
        let argv = ["echo".to_owned(), "hi".to_owned()];
        assert_eq!(
            request(&argv, None, &[], None, None).unwrap(),
            json!({"argv": ["echo", "hi"]})
        );
        assert_eq!(
            request(
                &argv,
                Some("/srv"),
                &["A=1".into(), "B=x=y".into(), "C=".into()],
                Some(30),
                Some(b"in")
            )
            .unwrap(),
            json!({
                "argv": ["echo", "hi"],
                "cwd": "/srv",
                "env": {"A": "1", "B": "x=y", "C": ""},
                "timeout_secs": 30,
                "stdin_b64": "aW4=",
            })
        );
        assert!(request(&argv, None, &["NOVALUE".into()], None, None).is_err());
        assert!(request(&argv, None, &["=x".into()], None, None).is_err());
        assert!(request(&argv, None, &[], None, Some(&vec![0; MAX_STDIN_BYTES + 1])).is_err());
    }

    #[test]
    fn only_failures_that_can_pass_are_waited_out_and_leave_a_launch_in_doubt() {
        let api = |status| {
            anyhow::Error::new(ApiError {
                status,
                message: String::new(),
                retry_after_secs: None,
            })
        };
        let unreachable = |maybe_sent| {
            anyhow::Error::new(Unreachable {
                message: "no answer".into(),
                maybe_sent,
            })
        };
        assert!(passing(&unreachable(true)) && passing(&unreachable(false)));
        // A launch is in doubt only when the request may have arrived and was not refused.
        assert!(launch_in_doubt(&unreachable(true)) && !launch_in_doubt(&unreachable(false)));
        assert!(
            launch_in_doubt(&api(500)) && launch_in_doubt(&api(502)) && launch_in_doubt(&api(504))
        );
        assert!(
            !launch_in_doubt(&api(503))
                && !launch_in_doubt(&api(507))
                && !launch_in_doubt(&api(409))
        );
        // Unless an earlier try of the same launch may have arrived.
        assert!(
            launch_in_doubt(&api(503).context(MaybeDone))
                && launch_in_doubt(&unreachable(false).context(MaybeDone))
        );
        assert!(
            passing(&api(503).context(MaybeDone))
                && passing(&unreachable(false).context(MaybeDone))
        );
        assert!(passing(&api(502)) && passing(&api(503)) && passing(&api(500)));
        assert!(!passing(&api(404)) && !passing(&api(401)) && !passing(&api(409)));
        assert!(!passing(&anyhow::anyhow!("anything else")));
    }

    #[test]
    fn failures_are_waited_out_for_a_minute_since_the_last_look_that_worked() {
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let mut outage = Outage::default();
        assert!(!outage.too_long(at(0)));
        assert!(!outage.too_long(at(59)));
        assert!(!outage.too_long(at(60)));
        assert!(outage.too_long(at(61)));
        // A look that worked starts the count again.
        outage.over();
        assert!(!outage.too_long(at(100)));
        assert!(!outage.too_long(at(160)));
        assert!(outage.too_long(at(161)));
    }

    #[test]
    fn collected_output_is_added_to_the_result_only_with_json() {
        let mut sink = Sink::Collect {
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        if let Sink::Collect { stdout, stderr } = &mut sink {
            stdout.extend_from_slice(b"out");
            stderr.extend_from_slice(b"err");
        }
        assert_eq!(
            sink.into_json(json!({"id": 1})),
            Some(json!({"id": 1, "stdout": "out", "stderr": "err"}))
        );
        let live = Sink::Live {
            stdout: tokio::io::stdout(),
            stderr: tokio::io::stderr(),
        };
        assert_eq!(live.into_json(json!({})), None);
    }
}
