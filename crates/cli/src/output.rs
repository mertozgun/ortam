//! Plain-text output: aligned columns, no colour.

use serde_json::Value;
use std::io::Write as _;
use std::sync::{OnceLock, mpsc};
use std::time::Duration;

/// Prints a result on standard output. A reader that went away (`ortam ls | head -1`) is not
/// an error; a result that could not be written for another reason is.
pub fn print(text: &str) -> std::io::Result<()> {
    let mut out = std::io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => Err(e),
        _ => Ok(()),
    }
}

/// What the thread that writes stderr is asked to do.
enum Stderr {
    Line(String),
    /// Answer once everything before this is written.
    Written(mpsc::Sender<()>),
}

/// The thread that writes stderr. Everything `ortam` says goes through it, so that a stderr
/// whose reader has stopped reading (or is gone: `ortam exec ... 2>&1 | head`) never holds up
/// the thread that does the work: cancelling an Execution matters more than saying so.
fn stderr_writer() -> &'static mpsc::Sender<Stderr> {
    static WRITER: OnceLock<mpsc::Sender<Stderr>> = OnceLock::new();
    WRITER.get_or_init(|| {
        let (lines, queued) = mpsc::channel();
        std::thread::spawn(move || {
            for asked in queued {
                match asked {
                    Stderr::Line(text) => drop(writeln!(std::io::stderr().lock(), "{text}")),
                    Stderr::Written(answer) => drop(answer.send(())),
                }
            }
        });
        lines
    })
}

/// Says something on stderr, without waiting for it to be written.
pub fn stderr_line(text: &str) {
    let _ = stderr_writer().send(Stderr::Line(text.to_owned()));
}

/// Waits until what was said so far is written, but not for long: called before `ortam`
/// ends, hands the terminal to another program, or asks a question.
pub fn stderr_written() {
    let (answer, written) = mpsc::channel();
    if stderr_writer().send(Stderr::Written(answer)).is_ok() {
        let _ = written.recv_timeout(Duration::from_secs(2));
    }
}

/// [`stderr_line`] with `format!` arguments. Used for everything `ortam` says on stderr.
macro_rules! note {
    ($($arg:tt)*) => { $crate::output::stderr_line(&format!($($arg)*)) };
}
pub(crate) use note;

/// Asks on stderr, without ending the line, after what was said before.
pub fn prompt(text: &str) {
    stderr_written();
    let mut err = std::io::stderr().lock();
    let _ = err.write_all(text.as_bytes()).and_then(|()| err.flush());
}

/// A table with a header row. Columns are as wide as their widest cell; the last one is not
/// padded.
pub fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let line = |cells: &mut dyn Iterator<Item = &str>| {
        let mut text = String::new();
        for (at, cell) in cells.enumerate() {
            if at > 0 {
                text.push_str("  ");
            }
            text.push_str(cell);
            if at + 1 < widths.len() {
                text.extend(std::iter::repeat_n(' ', widths[at] - cell.chars().count()));
            }
        }
        text.push('\n');
        text
    };
    let mut text = line(&mut headers.iter().copied());
    for row in rows {
        text.push_str(&line(&mut row.iter().map(String::as_str)));
    }
    text
}

/// `name: value` lines with the values aligned. Pairs without a value are left out.
pub fn fields(pairs: &[(&str, Option<String>)]) -> String {
    let shown: Vec<(&str, &String)> = pairs
        .iter()
        .filter_map(|(name, value)| Some((*name, value.as_ref()?)))
        .collect();
    let width = shown.iter().map(|(name, _)| name.len()).max().unwrap_or(0);
    shown
        .iter()
        .map(|(name, value)| {
            format!(
                "{:<width$}  {value}\n",
                format!("{name}:"),
                width = width + 1
            )
        })
        .collect()
}

/// A JSON value as a table cell or field: `null` as `-`, and text without control
/// characters, since a name another member of the organization chose must not be able to
/// drive the terminal.
pub fn cell(value: &Value) -> String {
    match value {
        Value::Null => "-".into(),
        Value::String(text) if text.is_empty() => "-".into(),
        Value::String(text) => text
            .chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect(),
        Value::Bool(true) => "yes".into(),
        Value::Bool(false) => "no".into(),
        other => other.to_string(),
    }
}

/// [`cell`] for a field that is only shown when it has a value.
pub fn optional(value: &Value) -> Option<String> {
    (!value.is_null()).then(|| cell(value))
}

/// A Sandbox's size and disk as the API gives them: `medium (2 vCPUs, 4 GiB memory, 20 GiB disk)`.
pub fn compute_and_disk(view: &Value) -> String {
    let memory = match view["ram_mib"].as_u64() {
        Some(mib) if mib % 1024 == 0 => format!("{} GiB", mib / 1024),
        _ => format!("{} MiB", cell(&view["ram_mib"])),
    };
    format!(
        "{} ({} vCPUs, {memory} memory, {} GiB disk)",
        cell(&view["size"]),
        cell(&view["vcpus"]),
        cell(&view["disk_gib"])
    )
}

/// `--idle-stop`: how long a Sandbox may be idle before it is stopped. `None` is never.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdleStop(pub Option<u32>);

/// The units of an idle time, largest first.
const TIME_UNITS: [(&str, u32); 4] = [("d", 86_400), ("h", 3_600), ("m", 60), ("s", 1)];

impl std::str::FromStr for IdleStop {
    type Err = String;

    fn from_str(arg: &str) -> Result<Self, String> {
        if arg == "never" {
            return Ok(Self(None));
        }
        let (number, unit) = arg.split_at(arg.find(|c: char| !c.is_ascii_digit()).unwrap_or(arg.len()));
        let seconds = TIME_UNITS
            .iter()
            .find(|(name, _)| *name == unit)
            .and_then(|(_, seconds)| number.parse::<u32>().ok()?.checked_mul(*seconds))
            // The API holds it as a 32-bit signed number of seconds.
            .filter(|seconds| i32::try_from(*seconds).is_ok())
            .ok_or_else(|| format!("'{arg}' is not a time such as 90s, 30m, 2h or 1d, nor `never`"))?;
        Ok(Self(Some(seconds)))
    }
}

impl IdleStop {
    /// The API's `idle_stop_secs`.
    pub fn json(self) -> Value {
        self.0.map_or(Value::Null, Value::from)
    }
}

/// An `idle_stop_secs` from the API, as `--idle-stop` takes it: `30m`, `never`.
pub fn idle_stop(value: &Value) -> String {
    let Some(seconds) = value.as_u64() else {
        return "never".to_owned();
    };
    let (unit, per) = TIME_UNITS
        .iter()
        .find(|(_, per)| seconds % u64::from(*per) == 0)
        .expect("every number is whole seconds");
    format!("{}{unit}", seconds / u64::from(*per))
}

/// A timestamp cut to the second: `2026-12-02T10:11:12Z`.
pub fn time(value: &Value) -> String {
    match value.as_str() {
        Some(text) if text.len() > 19 && text.as_bytes()[19] == b'.' => format!("{}Z", &text[..19]),
        _ => cell(value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tables_align_columns_and_do_not_pad_the_last() {
        let rows = vec![
            vec!["dev".to_owned(), "Running".to_owned()],
            vec!["a-long-name".to_owned(), "Stopped".to_owned()],
        ];
        assert_eq!(
            table(&["NAME", "STATE"], &rows),
            "NAME         STATE\ndev          Running\na-long-name  Stopped\n"
        );
        assert_eq!(table(&["NAME", "STATE"], &[]), "NAME  STATE\n");
    }

    #[test]
    fn fields_align_values_and_skip_missing_ones() {
        assert_eq!(
            fields(&[
                ("id", Some("1".into())),
                ("ssh host", None),
                ("state", Some("Running".into()))
            ]),
            "id:     1\nstate:  Running\n"
        );
    }

    #[test]
    fn a_size_is_shown_with_what_it_has() {
        let view = |ram_mib: u64| serde_json::json!({"size": "medium", "vcpus": 2, "ram_mib": ram_mib, "disk_gib": 40});
        assert_eq!(compute_and_disk(&view(4096)), "medium (2 vCPUs, 4 GiB memory, 40 GiB disk)");
        assert_eq!(compute_and_disk(&view(1536)), "medium (2 vCPUs, 1536 MiB memory, 40 GiB disk)");
    }

    #[test]
    fn idle_stop_times_are_read_and_shown_the_same_way() {
        let secs = |arg: &str| arg.parse::<IdleStop>().map(|parsed| parsed.0);
        assert_eq!(secs("never"), Ok(None));
        assert_eq!(secs("90s"), Ok(Some(90)));
        assert_eq!(secs("30m"), Ok(Some(1800)));
        assert_eq!(secs("2h"), Ok(Some(7200)));
        assert_eq!(secs("1d"), Ok(Some(86_400)));
        for bad in ["", "30", "m", "30 m", "1.5h", "-5m", "30min", "Never", "99999999999s", "30000d"] {
            let error = secs(bad).unwrap_err();
            assert!(error.contains(&format!("'{bad}' is not a time")), "{error}");
        }
        for (seconds, shown) in [(90, "90s"), (1800, "30m"), (5400, "90m"), (7200, "2h"), (86_400, "1d"), (60, "1m")] {
            assert_eq!(idle_stop(&serde_json::json!(seconds)), shown);
            assert_eq!(secs(shown), Ok(Some(seconds)));
        }
        assert_eq!(idle_stop(&Value::Null), "never");
        assert_eq!(IdleStop(None).json(), Value::Null);
        assert_eq!(IdleStop(Some(600)).json(), serde_json::json!(600));
    }

    #[test]
    fn cells_show_json_plainly() {
        assert_eq!(cell(&json!(null)), "-");
        assert_eq!(cell(&json!("")), "-");
        assert_eq!(cell(&json!("x")), "x");
        assert_eq!(cell(&json!("a\u{1b}[2Jb\nc")), "a?[2Jb?c");
        assert_eq!(cell(&json!(true)), "yes");
        assert_eq!(cell(&json!(20)), "20");
        assert_eq!(
            time(&json!("2026-12-02T10:11:12.345678Z")),
            "2026-12-02T10:11:12Z"
        );
        assert_eq!(time(&json!("2026-12-02T10:11:12Z")), "2026-12-02T10:11:12Z");
        assert_eq!(time(&json!(null)), "-");
    }
}
