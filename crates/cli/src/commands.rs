//! What each command does: its API calls and what it prints.

use crate::api::{Api, ApiError, check_url};
use crate::config::{self, ConfigFile, Settings};
use crate::exec::{self, Follower, Signals};
use crate::output::{self, cell, fields, note, optional, table, time};
use crate::resolve::{self, SandboxRef};
use crate::ssh::{self, Identity};
use crate::{
    Cli, ClusterCommand, Command, CreateArgs, ExecArgs, GcCommand, LoginArgs, QuarantineCommand,
    SetArgs, SnapshotCommand,
};
use anyhow::{Context, Result, anyhow, bail};
use reqwest::Method;
use serde_json::{Value, json};
use std::ffi::OsString;
use std::io::{IsTerminal as _, Read as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use uuid::Uuid;
use zeroize::Zeroizing;

/// What a command works with once the user is logged in.
struct Ctx {
    api: Api,
    /// The public id inside the API key.
    key_id: String,
    json: bool,
    /// Where the config file and the SSH files are; none when neither `XDG_CONFIG_HOME` nor
    /// `HOME` is set, which the environment variables for agents do not need.
    config_dir: Option<PathBuf>,
}

impl Ctx {
    fn open(json: bool, verbose: bool) -> Result<Self> {
        let env = &config::process_env;
        let config_dir = config::config_dir(env).ok();
        // A config file that cannot be read matters only when something is needed from it.
        let from_env = env(config::ENV_API_URL).is_some() && env(config::ENV_KEY_FILE).is_some();
        let file = match config_dir.as_deref().map(ConfigFile::load).transpose() {
            Ok(file) => file.unwrap_or_default(),
            Err(_) if from_env => ConfigFile::default(),
            Err(e) => return Err(e),
        };
        let settings = Settings::resolve(&file, env)?;
        let key = config::read_key(&settings.key_file)?;
        let api = Api::new(&settings, &key, verbose)?;
        Ok(Self {
            api: if json { api.quiet_waits() } else { api },
            key_id: key_id_of(&key),
            json,
            config_dir,
        })
    }

    /// The user's home directory, where their SSH keys and `~/.ssh/config` are.
    fn home(&self) -> Result<PathBuf> {
        config::home_dir(&config::process_env)
    }

    /// The files `ortam` writes for OpenSSH.
    fn ssh_files(&self) -> Result<ssh::Files> {
        let config_dir = self.config_dir.as_deref().context("HOME is not set")?;
        Ok(ssh::Files::new(config_dir, ortam_path()?))
    }

    /// Prints a result: the JSON as it is with `--json`, and otherwise the text.
    fn print(&self, value: &Value, text: impl FnOnce() -> String) -> Result<()> {
        let printed = if self.json {
            format!("{value:#}\n")
        } else {
            text()
        };
        output::print(&printed).context("write the result")
    }

    async fn sandbox(&self, arg: &str) -> Result<SandboxRef> {
        resolve::resolve(&self.api, arg).await
    }

    /// Whether plain `ssh <name>.ortam` is set up: the configuration is written and
    /// `~/.ssh/config` includes it.
    fn plain_ssh(&self) -> bool {
        let (Ok(home), Ok(files)) = (self.home(), self.ssh_files()) else {
            return false;
        };
        files.config().exists()
            && std::fs::read_to_string(home.join(".ssh").join("config"))
                .is_ok_and(|text| ssh::has_include(&text, &files))
    }
}

fn ortam_path() -> Result<PathBuf> {
    own_path(std::env::args_os().next(), std::env::var_os("PATH"))
        .map_or_else(std::env::current_exe, Ok)
        .context("find the path of ortam itself")
}

/// This program under the name it was called by: the command line's path, or where `PATH`
/// finds it. The written SSH configuration names it, and an install behind a stable symlink
/// (`/usr/local/bin/ortam`) must keep working when the file behind the link moves.
fn own_path(arg0: Option<OsString>, path_var: Option<OsString>) -> Option<PathBuf> {
    let arg0 = PathBuf::from(arg0?);
    let found = match arg0.components().count() {
        1 => std::env::split_paths(&path_var?)
            .map(|dir| dir.join(&arg0))
            .find(|file| file.is_file())?,
        _ => arg0,
    };
    std::path::absolute(found)
        .ok()
        .filter(|file| file.is_file())
}

fn key_id_of(key: &str) -> String {
    config::key_id(key)
        .expect("a parsed key has an id")
        .to_owned()
}

/// Prints why a command failed, on stderr.
pub fn report(error: &anyhow::Error, json: bool) {
    if json {
        let status = error.downcast_ref::<ApiError>().map(|api| api.status);
        note!(
            "{}",
            json!({ "error": format!("{error:#}"), "http_status": status })
        );
    } else {
        note!("ortam: {error:#}");
    }
}

pub async fn run(cli: Cli) -> Result<u8> {
    let Cli {
        json,
        verbose,
        command,
    } = cli;
    match command {
        Command::Login(args) => login(json, verbose, args).await.map(|()| 0),
        command => logged_in(&Ctx::open(json, verbose)?, command).await,
    }
}

async fn logged_in(ctx: &Ctx, command: Command) -> Result<u8> {
    match command {
        Command::Login(_) => unreachable!("login runs before there is a key"),
        Command::Status => status(ctx).await?,
        Command::Create(args) => create(ctx, args).await?,
        Command::Ls { all } => ls(ctx, all).await?,
        Command::Show { sandbox } => show(ctx, &sandbox).await?,
        Command::Start { sandbox, recover } => start(ctx, &sandbox, recover).await?,
        Command::Stop { sandbox } => stop(ctx, &sandbox).await?,
        Command::Rm { sandbox } => rm(ctx, &sandbox).await?,
        Command::Protect { sandbox } => protect(ctx, &sandbox, true).await?,
        Command::Unprotect { sandbox } => protect(ctx, &sandbox, false).await?,
        Command::Rename { sandbox, name } => rename(ctx, &sandbox, &name).await?,
        Command::Set(args) => set(ctx, args).await?,
        Command::Exec(args) => return run_exec(ctx, args).await,
        Command::ExecStatus { execution } => exec_status(ctx, execution).await?,
        Command::Logs { execution, follow } => return logs(ctx, execution, follow).await,
        Command::Snapshot(SnapshotCommand::Create { sandbox }) => {
            snapshot_create(ctx, &sandbox).await?
        }
        Command::Snapshot(SnapshotCommand::Ls { all }) => snapshot_ls(ctx, all).await?,
        Command::Snapshot(SnapshotCommand::Rm { snapshot }) => {
            let deleted: Value = ctx
                .api
                .call(Method::DELETE, &format!("/v1/snapshots/{snapshot}"), None)
                .await?;
            ctx.print(&deleted, || format!("Deleted Snapshot {snapshot}\n"))?;
        }
        Command::Ssh {
            sandbox,
            identity,
            args,
        } => ssh_session(ctx, &sandbox, identity, args).await?,
        Command::SshConfig { write, identity } => ssh_config(ctx, write, identity).await?,
        Command::SshResolve {
            host,
            identity,
            ssh_dir,
        } => ssh_resolve(ctx, &host, identity, ssh_dir).await?,
        Command::Nodes => nodes(ctx).await?,
        Command::Cluster(ClusterCommand::Status) => cluster_status(ctx).await?,
        Command::Gc(GcCommand::Run) => gc_run(ctx).await?,
        Command::FenceConfirm { node, force } => {
            let fenced: Value = ctx
                .api
                .post(&format!("/v1/nodes/{node}/fence-confirm"), Some(&json!({ "force": force })))
                .await?;
            ctx.print(&fenced, || format!("{node} is fenced\n"))?;
        }
        Command::Quarantine(QuarantineCommand::Ls) => quarantine_ls(ctx).await?,
        Command::Quarantine(QuarantineCommand::Promote { id, force }) => {
            let promoted: Value = ctx
                .api
                .post_save(&format!("/v1/quarantined-disks/{id}/promote"), Some(&json!({ "force": force })))
                .await?;
            ctx.print(&promoted, || {
                format!(
                    "Disk {id} is now the saved state of Sandbox {}\nThe quarantined copy is kept; discard it with `ortam quarantine discard {id}` when you no longer need it\n",
                    cell(&promoted["sandbox_id"])
                )
            })?;
        }
        Command::Quarantine(QuarantineCommand::Discard { id }) => {
            let discarded: Value = ctx
                .api
                .call(Method::DELETE, &format!("/v1/quarantined-disks/{id}"), None)
                .await?;
            ctx.print(&discarded, || format!("Discarded disk {id}\n"))?;
        }
    }
    Ok(0)
}

/// The terminal settings to go back to if a signal ends `ortam` at the hidden prompt.
static SHOWN: std::sync::OnceLock<libc::termios> = std::sync::OnceLock::new();

/// Ends `ortam` on Ctrl-C or SIGTERM at the hidden prompt, with the terminal showing input
/// again. Only what a signal handler may do: one read of a value set before, two system calls.
extern "C" fn show_input_and_exit(_signal: libc::c_int) {
    if let Some(shown) = SHOWN.get() {
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, shown) };
    }
    unsafe { libc::_exit(exec::EXIT_CANCELLED.into()) }
}

/// Reads a line from the terminal without showing it. A signal meanwhile ends `ortam` and
/// leaves the terminal showing input; afterwards signals act as they did before.
fn read_hidden(prompt: &str) -> Result<Zeroizing<String>> {
    let fd = libc::STDIN_FILENO;
    let mut shown: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut shown) } != 0 {
        bail!(
            "read the terminal settings: {}",
            std::io::Error::last_os_error()
        );
    }
    let shown = *SHOWN.get_or_init(|| shown);
    let mut hidden = shown;
    hidden.c_lflag &= !libc::ECHO;
    output::prompt(prompt);
    let handler = show_input_and_exit as extern "C" fn(libc::c_int) as libc::sighandler_t;
    let before = [libc::SIGINT, libc::SIGTERM]
        .map(|signal| (signal, unsafe { libc::signal(signal, handler) }));
    // Nothing is read unless the terminal really stopped showing input.
    let hidden_now = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &hidden) } == 0;
    let hide_failed = std::io::Error::last_os_error();
    let mut line = Zeroizing::new(String::new());
    let read = if hidden_now {
        std::io::stdin().read_line(&mut line)
    } else {
        Ok(0)
    };
    unsafe { libc::tcsetattr(fd, libc::TCSANOW, &shown) };
    for (signal, action) in before {
        unsafe { libc::signal(signal, action) };
    }
    note!("");
    if !hidden_now {
        bail!(
            "the terminal could not be told to hide the key ({hide_failed}); pass it with --key-file or on standard input"
        );
    }
    read?;
    Ok(line)
}

fn absolute(path: &Path) -> Result<PathBuf> {
    std::path::absolute(path).with_context(|| format!("resolve {}", path.display()))
}

/// The name and kind (`operator` or `org`) of the key the API is called with.
async fn whoami(api: &Api) -> Result<(Value, Value)> {
    let me: Value = api.get("/v1/whoami").await?;
    Ok((me["key"]["name"].clone(), me["key"]["scope"].clone()))
}

/// How long the help waits for the API to say which kind of key is in use.
const HELP_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

/// Whether the key in use is an operator key, asked from the API. For the help of a key that
/// no login recorded the kind of; anything that goes wrong means no.
pub async fn key_is_operator() -> bool {
    let Ok(ctx) = Ctx::open(false, false) else {
        return false;
    };
    matches!(
        tokio::time::timeout(HELP_WAIT, whoami(&ctx.api)).await,
        Ok(Ok((_, kind))) if kind == "operator"
    )
}

fn kind_name(kind: &Value) -> &str {
    match kind.as_str() {
        Some("operator") => "operator",
        Some("org") => "organization",
        _ => "unknown",
    }
}

/// Asks a yes/no question at the terminal. Enter alone means `default`; input that ends
/// without an answer means no.
fn confirm(question: &str, default: bool) -> Result<bool> {
    output::prompt(&format!(
        "{question} {} ",
        if default { "[Y/n]" } else { "[y/N]" }
    ));
    let mut answer = String::new();
    if std::io::stdin().read_line(&mut answer)? == 0 {
        note!("");
        return Ok(false);
    }
    Ok(match answer.trim() {
        "" => default,
        answer => matches!(answer, "y" | "Y" | "yes"),
    })
}

fn at_a_terminal() -> bool {
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

/// How `login` names the key file it writes, in the config directory: `api-key-<key id>`.
const STORED_KEY_PREFIX: &str = "api-key-";

async fn login(json: bool, verbose: bool, args: LoginArgs) -> Result<()> {
    let dir = config::config_dir(&config::process_env)?;
    // The address is checked before the key is asked for.
    let api_url = check_url(&args.url)?;
    let ca_cert = args.ca_cert.as_deref().map(absolute).transpose()?;
    // A key that was typed or piped is stored; a key file is used where it is.
    let (key, given_file) = match args.key_file {
        Some(path) => {
            let path = absolute(&path)?;
            (config::read_key(&path)?, Some(path))
        }
        None => {
            let typed = if std::io::stdin().is_terminal() {
                read_hidden("API key: ")?
            } else {
                let mut piped = Zeroizing::new(String::new());
                std::io::stdin()
                    .read_to_string(&mut piped)
                    .context("read the API key from standard input")?;
                piped
            };
            (config::parse_key(&typed)?, None)
        }
    };
    let key_id = key_id_of(&key);
    // A stored key gets a file of its own. The config file names it and is replaced in one
    // step, so no command ever pairs this key with the address of an earlier login.
    let key_file = given_file
        .clone()
        .unwrap_or_else(|| dir.join(format!("{STORED_KEY_PREFIX}{key_id}")));
    let settings = Settings {
        api_url,
        key_file,
        ca_cert,
    };
    let api = Api::new(&settings, &key, verbose)?;
    let (name, kind) = whoami(&api)
        .await
        .map_err(|e| match e.downcast_ref::<ApiError>() {
            Some(refused) if refused.status == 401 => {
                anyhow!(
                    "the API at {} refused this key; check the key and the address",
                    settings.api_url
                )
            }
            Some(missing) if missing.status == 404 => {
                anyhow!(
                    "{} does not answer as an Ortam API; check the address",
                    settings.api_url
                )
            }
            _ => e,
        })?;

    {
        let _lock = config::lock(&dir)?;
        let earlier = ConfigFile::load(&dir).unwrap_or_default();
        match &given_file {
            None => {
                config::write_private(&settings.key_file, format!("{}\n", key.as_str()).as_bytes())?
            }
            // The file was read before the key was checked with the API. Another login may
            // have removed it meanwhile: the config must not come to name a file that is gone
            // or holds another key.
            Some(file) if config::read_key(file).is_ok_and(|now| *now == *key) => {}
            Some(file) => bail!(
                "{} changed while the key was being checked; nothing was saved",
                file.display()
            ),
        }
        ConfigFile {
            api_url: Some(settings.api_url.clone()),
            key_file: Some(settings.key_file.clone()),
            key_file_written_by_login: given_file.is_none(),
            ca_cert: settings.ca_cert.clone(),
            key_kind: kind.as_str().map(str::to_owned),
        }
        .save(&dir)?;
        // The key file an earlier login wrote is of no use any more. A key file the user gave
        // is theirs and stays, wherever it is.
        // Nor does a file go that the new key file is, by another name (a symlink to it).
        let same_file = |a: &Path, b: &Path| {
            a == b || std::fs::canonicalize(a).ok() == std::fs::canonicalize(b).ok()
        };
        if let Some(stored) = earlier.key_file.filter(|file| {
            earlier.key_file_written_by_login && !same_file(file, &settings.key_file)
        }) {
            match std::fs::remove_file(&stored) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                // The login itself worked. The old key is still valid until it is revoked,
                // so the user is told where it still lies.
                Err(e) => note!(
                    "ortam: the key file of the earlier login could not be removed and still holds that key: {}: {e}. Delete it yourself.",
                    stored.display()
                ),
            }
        }
    }

    let result = json!({
        "api_url": settings.api_url,
        "key_id": key_id,
        "key_name": name,
        "key_kind": kind,
        "key_file": settings.key_file,
        "config_file": ConfigFile::path(&dir),
    });
    if json {
        return Ok(output::print(&format!("{result:#}\n"))?);
    }
    output::print(&format!(
        "Logged in to {} with the {} key '{}' ({key_id}).\n",
        settings.api_url,
        kind_name(&kind),
        cell(&name)
    ))?;

    // Plain `ssh <name>.ortam` needs one line in the user's own ~/.ssh/config: offered to a
    // person, never done unasked.
    let ctx = Ctx {
        api,
        key_id,
        json,
        config_dir: Some(dir),
    };
    if ctx.plain_ssh() {
        return Ok(());
    }
    let has_key = ctx
        .home()
        .and_then(|home| Identity::find(&home, None))
        .is_ok_and(|found| found.is_some());
    if at_a_terminal()
        && has_key
        && confirm(
            "Set up `ssh <name>.ortam` too? It adds one Include line to ~/.ssh/config.",
            true,
        )?
    {
        if let Err(e) = ssh_config(&ctx, true, None).await {
            note!(
                "ortam: the SSH configuration was not written: {e:#}. `ortam ssh-config --write` tries again."
            );
        }
    } else {
        output::print("For plain `ssh <name>.ortam`, run `ortam ssh-config --write` once.\n")?;
    }
    Ok(())
}

async fn status(ctx: &Ctx) -> Result<()> {
    let _: Value = ctx.api.get("/health").await?;
    let (name, kind) = whoami(&ctx.api).await?;
    let result = json!({
        "api_url": ctx.api.base(),
        "key_id": ctx.key_id,
        "key_name": name,
        "key_kind": kind,
    });
    ctx.print(&result, || {
        fields(&[
            ("API", Some(format!("{} (reachable)", ctx.api.base()))),
            ("key", Some(format!("{} '{}'", ctx.key_id, cell(&name)))),
            ("key kind", Some(kind_name(&kind).to_owned())),
        ])
    })
}

async fn create(ctx: &Ctx, args: CreateArgs) -> Result<()> {
    let CreateArgs {
        name,
        size,
        disk,
        from_snapshot,
        protected,
        isolated,
        idle_stop,
        no_start,
    } = args;
    let mut body = json!({ "protected": protected, "isolated": isolated });
    // What is left out, the API decides.
    if let Some(size) = size {
        body["size"] = json!(size);
    }
    if let Some(disk) = disk {
        body["disk_gib"] = json!(disk);
    }
    if let Some(idle_stop) = idle_stop {
        body["idle_stop_secs"] = idle_stop.json();
    }
    // Without a name the API picks one. It also decides whether a name is free: of two
    // creates at once with the same name, one is refused.
    if let Some(name) = &name {
        resolve::check_new_name(name)?;
        body["name"] = json!(name);
    }
    if let Some(snapshot) = from_snapshot {
        body["snapshot_id"] = json!(snapshot);
    }
    let created: Value = ctx.api.post("/v1/sandboxes", Some(&body)).await?;
    let id: Uuid = serde_json::from_value(created["id"].clone())
        .context("the API did not return the new Sandbox's id")?;
    // From here the Sandbox is its id. The answer to a create that had to be sent again can
    // be the one the first try got, and the Sandbox can have been renamed since, with its
    // old name given to another one.
    let path = format!("/v1/sandboxes/{id}");
    if !no_start {
        let _: Value = ctx
            .api
            .post_start(&format!("{path}/start"), None)
            .await
            .with_context(|| {
                format!("Sandbox {id} was created but did not start; try `ortam start {id}`")
            })?;
    }
    let now: Value = ctx.api.get(&path).await?;
    let name = now["name"]
        .as_str()
        .context("the API did not return the new Sandbox's name")?
        .to_owned();
    let result = json!({
        "id": id,
        "name": name,
        "state": now["state"],
        "size": now["size"],
        "vcpus": now["vcpus"],
        "ram_mib": now["ram_mib"],
        "disk_gib": now["disk_gib"],
        "protected": now["protected"],
        "isolated": now["isolated"],
        "idle_stop_secs": now["idle_stop_secs"],
        "ssh_host": now["ssh_host"],
    });
    ctx.print(&result, || {
        let connect = match ctx.plain_ssh() {
            true => format!("ssh {name}{}", resolve::HOST_SUFFIX),
            false => format!("ortam ssh {name}"),
        };
        format!(
            "Created {name} ({id}), size {}: {}\nConnect with: {connect}\n",
            output::compute_and_disk(&result),
            cell(&result["state"])
        )
    })
}

async fn ls(ctx: &Ctx, all: bool) -> Result<()> {
    let rows = ctx.api.list("/v1/sandboxes", "sandboxes", all).await?;
    // Only an operator key is told which server a Sandbox is on.
    let with_node = rows.iter().any(|row| row.get("node_id").is_some());
    ctx.print(&json!({ "sandboxes": rows }), || {
        let mut headers = vec![
            "NAME",
            "ID",
            "STATE",
            "SIZE",
            "DISK",
            "PROTECTED",
            "SAVED",
            "CREATED",
        ];
        if with_node {
            headers.push("NODE");
        }
        let lines: Vec<Vec<String>> = rows
            .iter()
            .map(|row| {
                let mut line = vec![
                    cell(&row["name"]),
                    cell(&row["id"]),
                    cell(&row["state"]),
                    cell(&row["size"]),
                    format!("{} GiB", cell(&row["disk_gib"])),
                    cell(&row["protected"]),
                    cell(&row["save_status"]),
                    time(&row["created_at"]),
                ];
                if with_node {
                    line.push(cell(&row["node_id"]));
                }
                line
            })
            .collect();
        table(&headers, &lines)
    })
}

async fn show(ctx: &Ctx, arg: &str) -> Result<()> {
    let sandbox = ctx.sandbox(arg).await?;
    let view: Value = ctx
        .api
        .get(&format!("/v1/sandboxes/{}", sandbox.id))
        .await?;
    ctx.print(&view, || {
        let state = match view["recovery_state"].as_str() {
            Some(recovery) => format!("{} ({recovery})", cell(&view["state"])),
            None => cell(&view["state"]),
        };
        fields(&[
            ("name", optional(&view["name"])),
            ("id", Some(cell(&view["id"]))),
            ("state", Some(state)),
            ("size", Some(output::compute_and_disk(&view))),
            ("protected", Some(cell(&view["protected"]))),
            ("network", Some(if view["isolated"] == true { "none (isolated)" } else { "yes" }.to_owned())),
            ("idle stop", Some(output::idle_stop(&view["idle_stop_secs"]))),
            ("SSH server", optional(&view["ssh_host"])),
            ("node", optional(&view["node_id"])),
            ("save status", Some(cell(&view["save_status"]))),
            (
                "last saved",
                view["last_saved_at"]
                    .as_str()
                    .map(|_| time(&view["last_saved_at"])),
            ),
            (
                "restored to",
                view["restored_from_backup_at"]
                    .as_str()
                    .map(|_| time(&view["restored_from_backup_at"])),
            ),
        ])
    })
}

async fn start(ctx: &Ctx, arg: &str, recover: bool) -> Result<()> {
    let sandbox = ctx.sandbox(arg).await?;
    let label = sandbox.label();
    let path = format!("/v1/sandboxes/{}", sandbox.id);
    let started: Value = match ctx
        .api
        .post_start(
            &format!("{path}/start"),
            Some(&json!({ "recover": recover })),
        )
        .await
    {
        Ok(started) => started,
        // The API rolls a Lost Sandbox back only when told to. What that would bring back is
        // asked after the refusal.
        Err(e) if ssh::refused_to_roll_back(&e) => {
            let recovery: ssh::Recovery = ctx.api.get(&path).await?;
            bail!(recovery.hint(&label));
        }
        Err(e) => return Err(e),
    };
    // Start says whether it recovered the Sandbox, from what, and when that was saved.
    if let Some(from) = started["recovered_from"].as_str() {
        note!(
            "ortam: {}.",
            ssh::recovered(&label, from, started["restored_from_backup_at"].as_str())
        );
    }
    ctx.print(&started, || {
        format!("{label} is {}\n", cell(&started["state"]))
    })
}

async fn stop(ctx: &Ctx, arg: &str) -> Result<()> {
    let sandbox = ctx.sandbox(arg).await?;
    let label = sandbox.label();
    let stopped: Value = ctx
        .api
        .post_save(&format!("/v1/sandboxes/{}/stop", sandbox.id), None)
        .await?;
    // Only a disk ahead of storage has changes to lose: one never started has none.
    ctx.print(&stopped, || match stopped["local_ahead_of_s3"].as_bool() {
        Some(true) => format!(
            "{label} is Stopped. Its latest changes are on its server only (save status: {}); Ortam keeps trying to save them.\n",
            cell(&stopped["save_status"])
        ),
        _ => format!("{label} is Stopped\n"),
    })
}

async fn rm(ctx: &Ctx, arg: &str) -> Result<()> {
    let sandbox = ctx.sandbox(arg).await?;
    let label = sandbox.label();
    let deleted: Value = ctx
        .api
        .call(
            Method::DELETE,
            &format!("/v1/sandboxes/{}", sandbox.id),
            None,
        )
        .await
        .map_err(|e| match e.downcast_ref::<ApiError>() {
            Some(api) if api.status == 409 && api.message.starts_with("sandbox_protected") => {
                anyhow!(
                    "{label} is protected and was not deleted; run `ortam unprotect {label}` first"
                )
            }
            _ => e,
        })?;
    ctx.print(&deleted, || {
        // The Sandbox is gone from Ortam either way; its server may still have to hear of it.
        let pending = match deleted["node_cleanup_confirmed"] == false {
            true => "Its server has not confirmed yet that the VM is stopped and the disk removed; Ortam keeps telling it until it has.\n",
            false => "",
        };
        format!("Deleted {label}\n{pending}")
    })
}

async fn protect(ctx: &Ctx, arg: &str, protected: bool) -> Result<()> {
    let sandbox = ctx.sandbox(arg).await?;
    let updated: Value = ctx
        .api
        .call(
            Method::PATCH,
            &format!("/v1/sandboxes/{}", sandbox.id),
            Some(&json!({ "protected": protected })),
        )
        .await?;
    ctx.print(&updated, || {
        format!(
            "{} is {}\n",
            sandbox.label(),
            if protected {
                "protected"
            } else {
                "not protected"
            }
        )
    })
}

async fn set(ctx: &Ctx, args: SetArgs) -> Result<()> {
    let SetArgs { sandbox, size, disk, idle_stop } = args;
    let sandbox = ctx.sandbox(&sandbox).await?;
    let label = sandbox.label();
    let mut body = json!({});
    if let Some(size) = &size {
        body["size"] = json!(size);
    }
    if let Some(disk) = disk {
        body["disk_gib"] = json!(disk);
    }
    if let Some(idle_stop) = &idle_stop {
        body["idle_stop_secs"] = idle_stop.json();
    }
    let updated: Value = ctx
        .api
        .call(Method::PATCH, &format!("/v1/sandboxes/{}", sandbox.id), Some(&body))
        .await
        .map_err(|e| match e.downcast_ref::<ApiError>() {
            Some(api) if !ctx.json && api.message.starts_with("sandbox_not_stopped") && api.message.contains("it is Running") => {
                anyhow!("{label} is Running and was not changed; run `ortam stop {label}` first")
            }
            _ => e,
        })?;
    ctx.print(&updated, || {
        let mut said = String::new();
        if size.is_some() || disk.is_some() {
            said += &format!("{label} has size {}\n", output::compute_and_disk(&updated));
        }
        if let Some(idle_stop) = &idle_stop {
            said += &match idle_stop.0 {
                Some(_) => format!(
                    "{label} is stopped after {} without an SSH session or a running command\n",
                    output::idle_stop(&updated["idle_stop_secs"])
                ),
                None => format!("{label} is never stopped for being idle\n"),
            };
        }
        said
    })
}

async fn rename(ctx: &Ctx, arg: &str, name: &str) -> Result<()> {
    resolve::check_new_name(name)?;
    let sandbox = ctx.sandbox(arg).await?;
    let renamed: Value = ctx
        .api
        .call(
            Method::PATCH,
            &format!("/v1/sandboxes/{}", sandbox.id),
            Some(&json!({ "name": name })),
        )
        .await?;
    ctx.print(&renamed, || format!("{} is now {name}\n", sandbox.label()))
}

async fn run_exec(ctx: &Ctx, args: ExecArgs) -> Result<u8> {
    let input = if args.stdin {
        let mut input = Vec::new();
        // One byte more than the limit is enough to know it is too much.
        std::io::stdin()
            .take(exec::MAX_STDIN_BYTES as u64 + 1)
            .read_to_end(&mut input)?;
        Some(input)
    } else {
        None
    };
    let body = exec::request(
        &args.command,
        args.cwd.as_deref(),
        &args.env,
        args.timeout,
        input.as_deref(),
    )?;
    let sandbox = ctx.sandbox(&args.sandbox).await?;
    // From here a signal no longer just ends `ortam`: the command it launched would run on.
    let mut signals = Signals::new()?;
    let (started, cancel_now) = match exec::start(&ctx.api, sandbox.id, &body, &mut signals).await {
        Ok(started) => started,
        // Lost, and starting it would roll it back: nothing ran. Said as `start` says it.
        Err(e) if ssh::refused_to_roll_back(&e) => {
            let recovery: ssh::Recovery = ctx.api.get(&format!("/v1/sandboxes/{}", sandbox.id)).await?;
            bail!(recovery.hint(&sandbox.label()));
        }
        Err(e) => return Err(e),
    };
    let id: Uuid = serde_json::from_value(started["id"].clone())
        .context("the API did not return the Execution's id")?;
    if args.detach && !cancel_now {
        ctx.print(&started, || format!("{id}\n"))?;
        return Ok(0);
    }
    follow(
        ctx,
        id,
        Follower::Owner {
            signals: &mut signals,
            cancel_now,
        },
    )
    .await
}

/// Shows an Execution's output until it finishes and returns the exit code to end with.
async fn follow(ctx: &Ctx, id: Uuid, follower: Follower<'_>) -> Result<u8> {
    let mut sink = exec::Sink::new(ctx.json);
    // The id is in every failure: it is how the Execution is found again.
    let named = || format!("Execution {id}");
    let Some(followed) = exec::follow(&ctx.api, id, &mut sink, follower)
        .await
        .with_context(named)?
    else {
        return Ok(0);
    };
    let code = exec::finish(id, &followed.status, ctx.json)?;
    let mut result = sink.into_json(followed.status);
    if let Some(lost) = followed.lost_output {
        // The command ran and its exit code stands, but what was printed is not all of it.
        // Output that could not be written here (a full disk) fails the command instead.
        if lost.is::<exec::NotWritten>() {
            return Err(lost.context(named()));
        }
        match &mut result {
            Some(result) => result["output_error"] = json!(format!("{lost:#}")),
            None => note!("ortam: the end of the output could not be read: {lost:#}"),
        }
    }
    if let Some(result) = result {
        output::print(&format!("{result:#}\n"))?;
    }
    Ok(code)
}

async fn exec_status(ctx: &Ctx, id: Uuid) -> Result<()> {
    let status = exec::status(&ctx.api, id).await?;
    ctx.print(&status, || {
        fields(&[
            ("id", Some(cell(&status["id"]))),
            ("Sandbox", Some(cell(&status["sandbox_id"]))),
            (
                "state",
                Some(
                    if status["finished"] == true {
                        "finished"
                    } else {
                        "running"
                    }
                    .to_owned(),
                ),
            ),
            ("outcome", optional(&status["outcome"])),
            ("exit code", optional(&status["exit_code"])),
        ])
    })
}

async fn logs(ctx: &Ctx, id: Uuid, follow_it: bool) -> Result<u8> {
    if follow_it {
        return follow(ctx, id, Follower::Viewer).await;
    }
    let mut sink = exec::Sink::new(ctx.json);
    match exec::Reader::new(&ctx.api, id).drain(&mut sink).await {
        Err(e) if !exec::reader_went_away(&e) => return Err(e),
        _ => {}
    }
    if let Some(collected) = sink.into_json(json!({ "id": id })) {
        output::print(&format!("{collected:#}\n"))?;
    }
    Ok(0)
}

async fn snapshot_create(ctx: &Ctx, arg: &str) -> Result<()> {
    let sandbox = ctx.sandbox(arg).await?;
    let snapshot: Value = ctx
        .api
        .post_save(&format!("/v1/sandboxes/{}/snapshots", sandbox.id), None)
        .await?;
    ctx.print(&snapshot, || {
        format!(
            "Snapshot {} of {}\n",
            cell(&snapshot["id"]),
            sandbox.label()
        )
    })
}

const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

fn gib_from_bytes(value: &Value) -> String {
    value
        .as_f64()
        .map_or("-".into(), |bytes| format!("{:.1} GiB", bytes / GIB))
}

fn gib_from_mib(value: &Value) -> String {
    value
        .as_f64()
        .map_or("-".into(), |mib| format!("{:.1} GiB", mib / 1024.0))
}

async fn snapshot_ls(ctx: &Ctx, all: bool) -> Result<()> {
    let rows = ctx.api.list("/v1/snapshots", "snapshots", all).await?;
    ctx.print(&json!({ "snapshots": rows }), || {
        let lines: Vec<Vec<String>> = rows
            .iter()
            .map(|row| {
                vec![
                    cell(&row["id"]),
                    cell(&row["source_sandbox_id"]),
                    cell(&row["state"]),
                    gib_from_bytes(&row["disk_bytes"]),
                    time(&row["created_at"]),
                ]
            })
            .collect();
        table(&["ID", "FROM SANDBOX", "STATE", "DISK", "CREATED"], &lines)
    })
}

/// Whose key it is, on the Sandbox's SSH access list.
fn user_id() -> String {
    config::process_env("USER").unwrap_or_else(|| "ortam".into())
}

/// The user's SSH key. With none, a person at a terminal is offered a new one; nothing is
/// created without their yes.
fn identity_or_offer(home: &Path, explicit: Option<&Path>) -> Result<Identity> {
    if let Some(found) = Identity::find(home, explicit)? {
        return Ok(found);
    }
    let new_key = home.join(".ssh").join("id_ed25519");
    if !at_a_terminal()
        || !confirm(
            &format!("No SSH key found. Create {} now?", new_key.display()),
            false,
        )?
    {
        return Err(ssh::no_identity(home));
    }
    config::create_private_dir(&home.join(".ssh"))?;
    // ssh-keygen asks for the passphrase itself.
    output::stderr_written();
    let made = std::process::Command::new("ssh-keygen")
        .args(["-t", "ed25519", "-f"])
        .arg(&new_key)
        .status()
        .context("run ssh-keygen")?;
    if !made.success() {
        bail!("ssh-keygen did not create a key");
    }
    Identity::load(&new_key)
}

async fn ssh_session(
    ctx: &Ctx,
    arg: &str,
    identity: Option<PathBuf>,
    args: Vec<String>,
) -> Result<()> {
    let sandbox = ctx.sandbox(arg).await?;
    let files = ctx.ssh_files()?;
    let identity = identity_or_offer(&ctx.home()?, identity.as_deref())?;
    let server = ssh::prepare(&ctx.api, &files, &sandbox, &identity, &user_id()).await?;
    // `ssh` takes this process's place: what ortam said so far is written first.
    output::stderr_written();
    let failed = std::process::Command::new("ssh")
        .args(ssh::ssh_args(sandbox.id, &server, &identity, &files))
        .args(args)
        .exec();
    Err(anyhow!("run ssh: {failed}"))
}

async fn ssh_config(ctx: &Ctx, write: bool, identity: Option<PathBuf>) -> Result<()> {
    let (home, files) = (ctx.home()?, &ctx.ssh_files()?);
    let identity =
        Identity::find(&home, identity.as_deref())?.ok_or_else(|| ssh::no_identity(&home))?;
    ssh::write_config(&ctx.api, files, &identity).await?;

    let user_config = home.join(".ssh").join("config");
    let mut included = ctx.plain_ssh();
    if write && !included {
        ssh::write_include(&home, files)?;
        included = true;
    }
    let result = json!({
        "config": files.config(),
        "known_hosts": files.known_hosts(),
        "identity": identity.public_path,
        "include_line": ssh::include_line(files)?,
        "included": included,
    });
    ctx.print(&result, || {
        let mut text = format!("Wrote {}.\n", files.config().display());
        if included {
            text.push_str(&format!(
                "{} includes it. Connect with: ssh <name>.ortam\n",
                user_config.display()
            ));
        } else {
            text.push_str(&format!(
                "Add this line at the top of {} (`ortam ssh-config --write` does it):\n\n  {}\n",
                user_config.display(),
                ssh::include_line(files)
                    .expect("the configuration with this path was just written")
            ));
        }
        text
    })
}

/// Run by OpenSSH for `ssh <name>.ortam`, before it reads where to connect. A failure here
/// (exit 1, the reason on stderr) makes OpenSSH skip the host's block.
async fn ssh_resolve(
    ctx: &Ctx,
    host: &str,
    identity: Option<PathBuf>,
    ssh_dir: Option<PathBuf>,
) -> Result<()> {
    let alias = ssh::alias(host)?;
    let files = match ssh_dir {
        Some(dir) => ssh::Files::at(dir, ortam_path()?),
        None => ctx.ssh_files()?,
    };
    let home = ctx.home()?;
    let sandbox = ctx.sandbox(host).await?;
    let identity =
        Identity::find(&home, identity.as_deref())?.ok_or_else(|| ssh::no_identity(&home))?;
    let server = ssh::prepare(&ctx.api, &files, &sandbox, &identity, &user_id()).await?;
    ssh::write_host(&files, &alias, sandbox.id, &server)
}

async fn nodes(ctx: &Ctx) -> Result<()> {
    let listed: Value = ctx.api.get("/v1/nodes").await?;
    ctx.print(&listed, || nodes_text(&listed))
}

/// `ortam nodes` for a person. Free disk is what the capacity rule leaves for further Starts.
fn nodes_text(listed: &Value) -> String {
    let lines: Vec<Vec<String>> = listed["nodes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|node| {
            vec![
                cell(&node["id"]),
                cell(&node["status"]),
                cell(&node["ssh_addr"]),
                gib_from_mib(&node["free_ram_mib"]),
                gib_from_mib(&node["available_disk_mib"]),
                gib_from_mib(&node["reserved_disk_mib"]),
            ]
        })
        .collect();
    table(
        &[
            "ID",
            "STATUS",
            "SSH",
            "FREE RAM",
            "FREE DISK",
            "RESERVED DISK",
        ],
        &lines,
    )
}

fn count(list: &Value) -> usize {
    list.as_array().map_or(0, Vec::len)
}

async fn cluster_status(ctx: &Ctx) -> Result<()> {
    let status: Value = ctx.api.get("/v1/cluster/status").await?;
    ctx.print(&status, || cluster_status_text(&status))
}

/// `ortam cluster status` for a person: the cluster first, then one line per server and one
/// per Sandbox whose saves need attention.
fn cluster_status_text(status: &Value) -> String {
    let control = &status["control"];
    let wal = &status["wal_archive"];
    let certificates = &status["certificates"];
    let mut text = fields(&[
        (
            "control",
            Some(format!(
                "{}, protocol {}, PostgreSQL {}",
                cell(&control["version"]),
                cell(&control["protocol"]),
                cell(&control["database_version"])
            )),
        ),
        (
            "restore",
            Some(match status["restore_barrier_active"].as_bool() {
                Some(true) => format!("waiting for {} servers to report", count(&status["waiting_nodes"])),
                _ => "none in progress".into(),
            }),
        ),
        (
            "refused servers",
            status["refused_nodes"].as_array().filter(|refused| !refused.is_empty()).map(|refused| {
                refused
                    .iter()
                    .map(|node| format!("{} ({}, {} ago)", cell(&node["node_id"]), cell(&node["reason"]), ago(node["refused_age_secs"].as_i64().unwrap_or(0))))
                    .collect::<Vec<_>>()
                    .join(", ")
            }),
        ),
        (
            "last backup",
            Some(format!(
                "{}{}",
                match status["last_backup_age_secs"].as_i64() {
                    Some(age) => format!("{} ({} ago)", time(&status["last_backup_ok_at"]), ago(age)),
                    None => "none reported".into(),
                },
                if status["backup_late"] == true { ", LATE" } else { "" }
            )),
        ),
        (
            "oldest backup",
            Some(match status["oldest_backup_age_secs"].as_i64() {
                Some(age) => format!(
                    "{} ({} ago){}",
                    time(&status["oldest_backup_started_at"]),
                    ago(age),
                    if status["oldest_backup_too_old"] == true { ", TOO OLD" } else { "" }
                ),
                None => "none reported".into(),
            }),
        ),
        (
            "WAL archive",
            Some(format!(
                "{}; last archived {}; {} failures{}",
                cell(&wal["archive_mode"]),
                time(&wal["last_archived_at"]),
                cell(&wal["failed_count"]),
                if wal["failing"] == true { ", FAILING" } else { "" }
            )),
        ),
        ("newest restore point", Some(time(&status["saves"]["newest_restore_point_at"]))),
        ("bucket", Some(bucket_text(&status["bucket"]))),
        (
            "certificates",
            Some(format!(
                "cluster CA {}, Control {}, API {}",
                time(&certificates["cluster_ca_expires_at"]),
                time(&certificates["control_expires_at"]),
                time(&certificates["api_expires_at"])
            )),
        ),
        ("quarantined disks", Some(count(&status["quarantined_disks"]).to_string())),
        (
            "garbage collection",
            Some(match status["gc_paused_reason"].as_str() {
                Some(reason) => format!("paused: {reason}"),
                None => "running".into(),
            }),
        ),
    ]);
    let nodes: Vec<Vec<String>> = status["nodes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|node| {
            vec![
                cell(&node["node_id"]),
                {
                    let faults = match (node["network_fault"].is_null(), node["storage_fault"].is_null()) {
                        (true, true) => cell(&node["status"]),
                        (false, true) => format!("{}, network fault", cell(&node["status"])),
                        (true, false) => format!("{}, storage fault", cell(&node["status"])),
                        (false, false) => format!("{}, network and storage fault", cell(&node["status"])),
                    };
                    if node["lab_group"] == true { format!("{faults}, lab group (not for production)") } else { faults }
                },
                // A server that never reported has a heartbeat of 1970-01-01.
                match node["last_heartbeat_at"].as_str() {
                    Some(at) if at.starts_with("1970-01-01") => "never".into(),
                    _ => node["heartbeat_age_secs"].as_i64().map_or("-".into(), |age| format!("{} ago", ago(age))),
                },
                cell(&node["version"]),
                match node["protocol_supported"].as_bool() {
                    Some(false) => format!("{} (not served)", cell(&node["protocol"])),
                    _ => cell(&node["protocol"]),
                },
                cell(&node["running_sandboxes"]),
                gib_from_mib(&node["available_disk_mib"]),
                gib_from_mib(&node["wipe_debt_mib"]),
                time(&node["certificate_expires_at"]),
            ]
        })
        .collect();
    text.push('\n');
    text.push_str(&table(
        &["SERVER", "STATUS", "HEARTBEAT", "VERSION", "PROTOCOL", "RUNNING", "FREE DISK", "BEING WIPED", "CERTIFICATE EXPIRES"],
        &nodes,
    ));
    let attention: Vec<Vec<String>> = status["saves"]["attention"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|sandbox| {
            let problems: Vec<&str> = [
                ("autosave_failing", "autosave failing"),
                ("save_behind", "behind"),
                ("newest_data_only_on_server", "only on its server"),
            ]
                .into_iter()
                .filter(|(field, _)| sandbox[*field] == true)
                .map(|(_, shown)| shown)
                .collect();
            vec![
                cell(&sandbox["name"]),
                cell(&sandbox["state"]),
                cell(&sandbox["node_id"]),
                problems.join(", "),
                time(&sandbox["last_saved_at"]),
                cell(&sandbox["error"]),
            ]
        })
        .collect();
    if !attention.is_empty() {
        text.push_str("\nSaves that need attention:\n");
        text.push_str(&table(&["SANDBOX", "STATE", "SERVER", "PROBLEM", "LAST SAVED", "ERROR"], &attention));
    }
    text
}

/// How full the Sandbox bucket is: each figure with its share of the limit, and the level when it
/// is not `ok`.
fn bucket_text(bucket: &Value) -> String {
    let figure = |what: &str, used: &str, pct: &str| match bucket[pct].as_f64() {
        Some(pct) => format!("{} {what} ({pct}%)", cell(&bucket[used])),
        None => format!("{} {what}", cell(&bucket[used])),
    };
    let level = match bucket["level"].as_str() {
        Some("ok") | None => String::new(),
        Some(level) => format!(", {}", level.to_uppercase()),
    };
    format!(
        "{}, {}{level}",
        figure("objects", "stored_objects", "objects_used_pct"),
        figure("bytes", "stored_bytes", "bytes_used_pct")
    )
}

/// A number of seconds as the largest whole unit: `40s`, `3m`, `5h`, `2d`.
fn ago(secs: i64) -> String {
    match secs {
        ..120 => format!("{secs}s"),
        120..7200 => format!("{}m", secs / 60),
        7200..172_800 => format!("{}h", secs / 3600),
        _ => format!("{}d", secs / 86_400),
    }
}

async fn gc_run(ctx: &Ctx) -> Result<()> {
    let run: Value = ctx.api.post("/v1/gc/run", None).await?;
    ctx.print(&run, || match run["paused_reason"].as_str() {
        Some(reason) => format!("Garbage collection is paused: {reason}\n"),
        None => format!(
            "Deleted {} packs and {} manifests\n",
            count(&run["deleted_packs"]),
            count(&run["deleted_manifests"])
        ),
    })
}

async fn quarantine_ls(ctx: &Ctx) -> Result<()> {
    let listed: Value = ctx.api.get("/v1/quarantined-disks").await?;
    ctx.print(&listed, || {
        let lines: Vec<Vec<String>> = listed["quarantined_disks"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|disk| {
                vec![
                    cell(&disk["id"]),
                    cell(&disk["sandbox_id"]),
                    cell(&disk["node_id"]),
                    cell(&disk["status"]),
                    gib_from_bytes(&disk["size_bytes"]),
                    time(&disk["detected_at"]),
                ]
            })
            .collect();
        table(
            &["ID", "SANDBOX", "NODE", "STATUS", "SIZE", "DETECTED"],
            &lines,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cluster_status_shows_servers_and_the_saves_that_need_attention() {
        let status = json!({
            "control": { "version": "0.1.0", "protocol": 1, "database_version": "16.4" },
            "restore_barrier_active": false,
            "last_backup_ok_at": "2026-12-02T10:00:00.5Z",
            "last_backup_age_secs": 5400,
            "backup_late": false,
            "oldest_backup_started_at": "2026-11-23T02:30:00Z",
            "oldest_backup_age_secs": 777600,
            "oldest_backup_too_old": true,
            "bucket": { "stored_objects": 41000000, "stored_bytes": 12000, "objects_used_pct": 82.0, "bytes_used_pct": 0.0, "level": "warning" },
            "wal_archive": { "archive_mode": "on", "last_archived_at": "2026-12-02T11:29:50Z", "failed_count": 2, "failing": true },
            "saves": {
                "newest_restore_point_at": "2026-12-02T11:29:00Z",
                "attention": [{ "name": "dev", "state": "Running", "node_id": "node-1", "newest_data_only_on_server": false,
                                "autosave_failing": true, "save_behind": true, "last_saved_at": null, "error": "storage down" }],
            },
            "certificates": { "cluster_ca_expires_at": "2036-12-01T00:00:00Z", "control_expires_at": "2026-12-05T00:00:00Z", "api_expires_at": null },
            "quarantined_disks": [],
            "gc_paused_reason": null,
            "nodes": [
                { "node_id": "node-1", "status": "online", "heartbeat_age_secs": 2, "version": "0.1.0", "protocol": 1,
                  "protocol_supported": true, "running_sandboxes": 3, "available_disk_mib": 102400,
                  "wipe_debt_mib": 20480, "storage_fault": null, "certificate_expires_at": "2027-03-01T00:00:00Z" },
                { "node_id": "node-2", "status": "unreachable", "network_fault": "nft failed", "heartbeat_age_secs": 7300, "version": null, "protocol": 3,
                  "protocol_supported": false, "running_sandboxes": 0, "available_disk_mib": 0,
                  "wipe_debt_mib": 0, "storage_fault": "a drive is missing", "lab_group": true, "certificate_expires_at": null },
                { "node_id": "node-3", "status": "unreachable", "last_heartbeat_at": "1970-01-01T00:00:00Z", "heartbeat_age_secs": 1796876600,
                  "version": null, "protocol": null, "protocol_supported": true, "running_sandboxes": 0, "available_disk_mib": 0,
                  "wipe_debt_mib": 0, "storage_fault": null, "certificate_expires_at": null },
            ],
            "refused_nodes": [{ "node_id": "node-9", "reason": "not_the_enrolled_key", "refused_age_secs": 12 }],
        });
        let text = cluster_status_text(&status);
        assert!(text.contains("control:               0.1.0, protocol 1, PostgreSQL 16.4\n"), "{text}");
        assert!(text.contains("last backup:           2026-12-02T10:00:00Z (90m ago)\n"), "{text}");
        assert!(text.contains("oldest backup:         2026-11-23T02:30:00Z (9d ago), TOO OLD\n"), "{text}");
        assert!(text.contains("bucket:                41000000 objects (82%), 12000 bytes (0%), WARNING\n"), "{text}");
        assert!(text.contains("WAL archive:           on; last archived 2026-12-02T11:29:50Z; 2 failures, FAILING\n"), "{text}");
        assert!(text.contains("API -\n"), "{text}");
        assert!(text.contains("node-1  online                                                                  2s ago     0.1.0    1               3        100.0 GiB  20.0 GiB     2027-03-01T00:00:00Z\n"), "{text}");
        assert!(text.contains("node-2  unreachable, network and storage fault, lab group (not for production)  2h ago     -        3 (not served)  0        0.0 GiB"), "{text}");
        assert!(text.contains("dev      Running  node-1  autosave failing, behind  -           storage down\n"), "{text}");
        let never = text.lines().find(|l| l.starts_with("node-3")).unwrap_or_else(|| panic!("{text}"));
        assert!(never.contains(" never ") && !never.contains("ago"), "{text}");
        assert!(text.contains("refused servers:") && text.contains("node-9 (not_the_enrolled_key, 12s ago)\n"), "{text}");
    }

    #[test]
    fn nodes_show_as_free_disk_what_is_left_for_starts() {
        let listed = json!({ "nodes": [
            { "id": "node-1", "status": "online", "ssh_addr": "10.0.0.1:22", "free_ram_mib": 8192,
              "free_disk_mib": 409600, "available_disk_mib": 222208, "reserved_disk_mib": 61440 },
        ]});
        let text = nodes_text(&listed);
        let line = text.lines().find(|l| l.starts_with("node-1")).unwrap_or_else(|| panic!("{text}"));
        let shown = |mib: u64| gib_from_mib(&json!(mib));
        assert!(line.contains(&shown(222208)) && !line.contains(&shown(409600)), "{text}");
    }

    #[test]
    fn ortam_is_named_as_it_was_called_not_as_its_symlink_resolves() {
        let dir = tempfile::tempdir().unwrap();
        let (versioned, bin) = (dir.path().join("opt/ortam-1.2"), dir.path().join("bin"));
        std::fs::create_dir_all(&versioned).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(versioned.join("ortam"), "").unwrap();
        std::os::unix::fs::symlink(versioned.join("ortam"), bin.join("ortam")).unwrap();
        let path_var = std::env::join_paths([dir.path().join("empty"), bin.clone()]).unwrap();

        // Called by name: where PATH finds it, the symlink kept.
        assert_eq!(
            own_path(Some("ortam".into()), Some(path_var.clone())),
            Some(bin.join("ortam"))
        );
        // Called by path: that path.
        assert_eq!(
            own_path(Some(bin.join("ortam").into()), None),
            Some(bin.join("ortam"))
        );
        // Not found this way: the caller falls back to the running executable.
        assert_eq!(own_path(Some("other".into()), Some(path_var)), None);
        assert_eq!(own_path(Some("ortam".into()), None), None);
        assert_eq!(own_path(None, None), None);
    }
}
