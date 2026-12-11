//! SSH to a Sandbox with the system's OpenSSH.
//!
//! A Sandbox is reached at the SSH endpoint of the server that holds it, as user `<its id>`,
//! and that server proves itself with a certificate from the cluster's host CA that names the
//! server's own address. Which server that is can change, and is not known before the Sandbox
//! has run. So the user, the address and the port of `<name>.ortam` are looked up when a
//! connection is made, not kept in a file that goes stale:
//!
//! - `ortam ssh <sandbox>` looks them up and runs `ssh` with them.
//! - For plain `ssh <name>.ortam`, the configuration `ortam ssh-config` writes has OpenSSH
//!   run `ortam ssh-resolve <name>.ortam` first (`Match ... exec`). That writes the host's
//!   block to its own file, which the next line of the configuration includes.
//!
//! Either way the lookup also makes the Sandbox ready: it registers the user's public key on
//! it and starts it if it is Stopped.

use crate::api::{Api, ApiError};
use crate::config::{create_private_dir, write_atomic, write_private};
use crate::output::note;
use crate::resolve::{HOST_SUFFIX, SandboxRef, Target, check_new_name, parse_target};
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// How long a lookup waits for a start someone else began: as long as the API gives a start.
/// Counted from when the start is first seen, not from the lookup: the lookup's own start can
/// first wait minutes for room.
const START_WAIT: Duration = crate::api::PROGRESS_TIMEOUT;
const START_POLL: Duration = Duration::from_millis(500);
/// A host's block is written at every connection to it. One not written for this long is
/// of a Sandbox nobody connects to any more, and is removed.
const HOST_BLOCK_KEPT: Duration = Duration::from_secs(30 * 24 * 3600);

/// The key files looked for in `~/.ssh`, in this order.
const DEFAULT_KEYS: [&str; 3] = ["id_ed25519", "id_ecdsa", "id_rsa"];

/// An OpenSSH public key: what identifies it is the algorithm and the key itself, not the
/// comment after them.
#[derive(Debug, Clone, PartialEq)]
pub struct PublicKey {
    algorithm: String,
    blob: String,
}

impl PublicKey {
    pub fn parse(line: &str) -> Option<Self> {
        let mut fields = line.split_whitespace();
        let (algorithm, blob) = (fields.next()?, fields.next()?);
        let known = ["ssh-", "ecdsa-", "sk-"]
            .iter()
            .any(|prefix| algorithm.starts_with(prefix));
        let decodes = base64::engine::general_purpose::STANDARD
            .decode(blob)
            .is_ok_and(|raw| !raw.is_empty());
        (known && decodes).then(|| Self {
            algorithm: algorithm.to_owned(),
            blob: blob.to_owned(),
        })
    }
}

/// The SSH key pair the user connects with. Only the public half is ever read.
#[derive(Debug, Clone)]
pub struct Identity {
    /// The `.pub` file; the private key is the file next to it without `.pub`.
    pub public_path: PathBuf,
    /// The public key file's line, as it is registered on a Sandbox.
    pub line: String,
    pub key: PublicKey,
}

impl Identity {
    /// `path` is the private key or its `.pub` file.
    pub fn load(path: &Path) -> Result<Self> {
        // Absolute, because the written configuration names it and is read from anywhere.
        let path =
            std::path::absolute(path).with_context(|| format!("resolve {}", path.display()))?;
        let public_path = match path.extension().is_some_and(|ext| ext == "pub") {
            true => path,
            false => PathBuf::from(format!("{}.pub", path.display())),
        };
        let text = std::fs::read_to_string(&public_path)
            .with_context(|| format!("read the SSH public key {}", public_path.display()))?;
        let line = text
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty() && !line.starts_with('#'));
        let key = line
            .and_then(PublicKey::parse)
            .with_context(|| format!("{} is not an OpenSSH public key", public_path.display()))?;
        Ok(Self {
            public_path,
            line: line.unwrap_or_default().to_owned(),
            key,
        })
    }

    /// The key given with `--identity`, or the first default key in `~/.ssh` that exists.
    /// Never creates one.
    pub fn find(home: &Path, explicit: Option<&Path>) -> Result<Option<Self>> {
        if let Some(path) = explicit {
            return Self::load(path).map(Some);
        }
        for name in DEFAULT_KEYS {
            let public = home.join(".ssh").join(format!("{name}.pub"));
            if public.exists() {
                return Self::load(&public).map(Some);
            }
        }
        Ok(None)
    }

    fn private_path(&self) -> PathBuf {
        self.public_path.with_extension("")
    }
}

pub fn no_identity(home: &Path) -> anyhow::Error {
    anyhow!(
        "no SSH key found in {}: create one with `ssh-keygen -t ed25519`, or pass --identity <key file>",
        home.join(".ssh").display()
    )
}

/// Whether `mine` is on a Sandbox's SSH access list (`GET .../ssh-access`), whoever's key it
/// is listed as and whatever its comment.
pub fn has_key(access: &Value, mine: &Identity) -> bool {
    let listed = access["keys"].as_array().into_iter().flatten();
    listed
        .filter_map(|grant| PublicKey::parse(grant["public_key"].as_str()?))
        .any(|key| key == mine.key)
}

/// The SSH address of a server, as the API gives it (`host:port`). The host is how the
/// server's certificate names it: lower case, an IPv6 address without brackets. It goes into
/// files OpenSSH reads, so nothing but a name or an address is accepted.
#[derive(Debug, Clone, PartialEq)]
pub struct Server {
    host: String,
    port: u16,
}

impl Server {
    pub fn parse(addr: &str) -> Result<Self> {
        let not_an_address = || {
            anyhow!(
                "the API gave '{}' as the Sandbox's SSH address, which is not host:port",
                addr.escape_debug()
            )
        };
        let (host, port) = addr.rsplit_once(':').ok_or_else(not_an_address)?;
        let host = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        // Not `-` first either: `ssh` would read the host as an option.
        if host.is_empty()
            || host.starts_with('-')
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-:_".contains(&b))
        {
            return Err(not_an_address());
        }
        Ok(Self {
            host,
            port: port.parse().map_err(|_| not_an_address())?,
        })
    }
}

/// The files `ortam` writes for OpenSSH, in `<config dir>/ssh/`.
pub struct Files {
    dir: PathBuf,
    /// This program, as the written configuration calls it.
    ortam: PathBuf,
}

impl Files {
    pub fn new(config_dir: &Path, ortam: PathBuf) -> Self {
        Self::at(config_dir.join("ssh"), ortam)
    }

    /// The files in `dir` itself: the directory the written configuration names, for the
    /// lookup that configuration runs.
    pub fn at(dir: PathBuf, ortam: PathBuf) -> Self {
        Self { dir, ortam }
    }

    /// What `~/.ssh/config` includes.
    pub fn config(&self) -> PathBuf {
        self.dir.join("config")
    }

    pub fn known_hosts(&self) -> PathBuf {
        self.dir.join("known_hosts")
    }

    /// One file per host alias, written when a connection to it is made.
    fn hosts(&self) -> PathBuf {
        self.dir.join("hosts")
    }
}

/// A path as the argument of `IdentityFile` or `UserKnownHostsFile`, in which `ssh` expands
/// `%` tokens: a `%` is doubled.
fn config_arg(path: &Path) -> String {
    let text = path.display().to_string().replace('%', "%%");
    if text.contains(char::is_whitespace) {
        format!("\"{text}\"")
    } else {
        text
    }
}

/// A path as the argument of `Include`. OpenSSH expands `%` there since 9.9 and takes it as
/// it is before, so no way of writing a `%` is right for both: such a path is refused.
fn include_arg(path: &Path) -> Result<String> {
    if path.display().to_string().contains('%') {
        bail!(
            "{} cannot be named in an SSH configuration: it holds a %",
            path.display()
        );
    }
    Ok(config_arg(path))
}

/// A path as a word of the `Match exec` command: `ssh` expands its `%` tokens, takes the
/// command out of double quotes with its own rules for quotes and backslashes, and gives it
/// to the user's shell. A path with a quote or a backslash does not survive all three, so
/// it is refused.
fn exec_arg(path: &Path) -> Result<String> {
    let text = path.display().to_string();
    if text.contains(['"', '\'', '\\', '\n']) {
        bail!(
            "{} cannot be named in an SSH configuration: it holds a quote, a backslash or a line break",
            text.escape_debug()
        );
    }
    let text = text.replace('%', "%%");
    let plain = text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/._-+:@%".contains(&b));
    Ok(if plain { text } else { format!("'{text}'") })
}

/// The options that make OpenSSH verify the server and offer the user's key, and nothing
/// else. Host key checking is strict: a server without a valid certificate from the cluster's
/// CA is refused, never asked about.
fn common_options(identity: &Identity, files: &Files) -> [(&'static str, String); 4] {
    [
        ("IdentityFile", config_arg(&identity.private_path())),
        ("IdentitiesOnly", "yes".into()),
        ("UserKnownHostsFile", config_arg(&files.known_hosts())),
        ("StrictHostKeyChecking", "yes".into()),
    ]
}

/// The file `~/.ssh/config` includes. For a `*.ortam` host, OpenSSH first runs
/// `ortam ssh-resolve`, which writes that host's block into `hosts/`; the `Include` on the
/// next line then reads it. When the lookup fails the `Include` is skipped, so a block left
/// from an earlier connection is never used unchecked. The lookup is told the directory, so
/// it writes where the `Include` reads whatever its environment says.
///
/// `%n` is the host name as typed, and it reaches a shell. Current OpenSSH refuses names
/// with shell characters. For versions that do not, the name is in single quotes, and the
/// host pattern leaves out names with a single quote, the one character that ends them.
pub fn render_config(identity: &Identity, files: &Files) -> Result<String> {
    let mut text = format!(
        "# Written by `ortam ssh-config`. Changes are overwritten.\n\
         # Connect to a Sandbox with: ssh <name>{HOST_SUFFIX}\n\
         \n\
         Match host \"*{HOST_SUFFIX},!*'*\" exec \"{} ssh-resolve --ssh-dir {} --identity {} '%n'\"\n  \
         Include {}\n\
         \n\
         Host *{HOST_SUFFIX}\n",
        exec_arg(&files.ortam)?,
        exec_arg(&files.dir)?,
        exec_arg(&identity.public_path)?,
        include_arg(&files.hosts().join("*"))?,
    );
    for (option, value) in common_options(identity, files) {
        text.push_str(&format!("  {option} {value}\n"));
    }
    Ok(text)
}

/// Trusts the cluster's host CA, and nothing else, for the hosts this configuration reaches.
/// The pattern is `*` because the name OpenSSH verifies is not the alias but the server's
/// address from the API (`HostName`), and a certificate is only accepted when it names that
/// address.
pub fn render_known_hosts(host_ca: &str) -> String {
    format!(
        "# Written by `ortam ssh-config`. Changes are overwritten.\n@cert-authority * {host_ca}\n"
    )
}

/// What `ssh <alias>` connects to.
pub fn render_host(alias: &str, id: Uuid, server: &Server) -> String {
    format!(
        "Host {alias}\n  HostName {}\n  Port {}\n  User {id}\n",
        server.host, server.port
    )
}

/// The arguments `ortam ssh` gives `ssh` to reach a Sandbox on `server`: what the written
/// configuration would give it.
pub fn ssh_args(id: Uuid, server: &Server, identity: &Identity, files: &Files) -> Vec<String> {
    let mut args = Vec::new();
    for (option, value) in common_options(identity, files) {
        args.extend(["-o".to_owned(), format!("{option}={value}")]);
    }
    args.extend([
        "-p".to_owned(),
        server.port.to_string(),
        "-l".to_owned(),
        id.to_string(),
        server.host.clone(),
    ]);
    args
}

/// The host alias for the name OpenSSH gave the lookup: `<name>.ortam` or `<id>.ortam`. It
/// becomes a file name and a `Host` line, which OpenSSH matches against that name letter for
/// letter. So the name must be one `create` accepts, or an id written the usual way, and the
/// alias is exactly what was given.
pub fn alias(typed: &str) -> Result<String> {
    let alias = match parse_target(typed)? {
        Target::Id(id) => format!("{id}{HOST_SUFFIX}"),
        Target::Name(name) => {
            check_new_name(&name)
                .with_context(|| format!("use the Sandbox's id: ssh <id>{HOST_SUFFIX}"))?;
            format!("{name}{HOST_SUFFIX}")
        }
    };
    if typed != alias {
        bail!("OpenSSH would not find the Sandbox under '{typed}'; write it as: ssh {alias}");
    }
    Ok(alias)
}

async fn host_ca(api: &Api) -> Result<String> {
    let ca: Value = api.get("/v1/cluster/ssh-host-ca").await?;
    // Written to `known_hosts` as the key alone: one line, whatever came with it.
    ca["public_key"]
        .as_str()
        .and_then(PublicKey::parse)
        .map(|key| format!("{} {}", key.algorithm, key.blob))
        .context("the API did not return the cluster's SSH host CA")
}

/// Makes `known_hosts` hold `host_ca`, the CA of the cluster the API key is for.
fn write_known_hosts(files: &Files, host_ca: &str) -> Result<()> {
    let wanted = render_known_hosts(host_ca);
    if std::fs::read_to_string(files.known_hosts()).is_ok_and(|found| found == wanted) {
        return Ok(());
    }
    write_private(&files.known_hosts(), wanted.as_bytes())
}

/// Writes the configuration `~/.ssh/config` includes, and `known_hosts`.
pub async fn write_config(api: &Api, files: &Files, identity: &Identity) -> Result<()> {
    let config = render_config(identity, files)?;
    write_known_hosts(files, &host_ca(api).await?)?;
    create_private_dir(&files.hosts())?;
    write_private(&files.config(), config.as_bytes())
}

/// Writes the block of one host alias, for the `Include` of the written configuration, and
/// removes the blocks no connection has renewed for `HOST_BLOCK_KEPT`.
pub fn write_host(files: &Files, alias: &str, id: Uuid, server: &Server) -> Result<()> {
    write_private(
        &files.hosts().join(alias),
        render_host(alias, id, server).as_bytes(),
    )?;
    let Some(old) = std::time::SystemTime::now().checked_sub(HOST_BLOCK_KEPT) else {
        return Ok(());
    };
    for entry in std::fs::read_dir(files.hosts())?.flatten() {
        if entry
            .metadata()
            .and_then(|meta| meta.modified())
            .is_ok_and(|written| written < old)
        {
            let _ = std::fs::remove_file(entry.path());
        }
    }
    Ok(())
}

/// What rolling a Lost Sandbox back would start it from, as `GET /v1/sandboxes/{id}` tells.
#[derive(Deserialize)]
pub struct Recovery {
    restore_point: Option<RestorePoint>,
}

#[derive(Deserialize)]
struct RestorePoint {
    captured_at: String,
}

#[derive(Deserialize)]
struct SandboxView {
    state: String,
    ssh_host: Option<String>,
    #[serde(flatten)]
    recovery: Recovery,
}

impl Recovery {
    /// Why a Lost Sandbox was not started, and what `ortam start --recover` would do.
    pub fn hint(&self, label: &str) -> String {
        let saved = match &self.restore_point {
            Some(saved) => format!(
                "as it was saved at {}; later changes are gone",
                saved.captured_at
            ),
            None => "empty: it was never saved".to_owned(),
        };
        format!(
            "{label} is Lost: its server failed. `ortam start {label} --recover` brings it back {saved}"
        )
    }
}

/// Whether `e` is the API's refusal to start a Lost Sandbox that would come back without its
/// latest changes. A Lost Sandbox whose own disk is intact on its server is not refused: it
/// loses nothing by starting.
pub fn refused_to_roll_back(e: &anyhow::Error) -> bool {
    e.downcast_ref::<ApiError>()
        .is_some_and(|api| api.status == 409 && api.message.starts_with("sandbox is Lost"))
}

/// What a recovery that has happened did, as Start's answer tells: `from` is its
/// `recovered_from`, `saved_at` its `restored_from_backup_at`.
pub fn recovered(label: &str, from: &str, saved_at: Option<&str>) -> String {
    match (from, saved_at) {
        ("local_disk", _) => {
            format!("{label} was Lost; it started from its own disk, with everything on it")
        }
        ("empty", _) => format!("{label} was Lost; it is back empty: it was never saved"),
        (_, Some(at)) => {
            format!("{label} was Lost; it is back as it was saved at {at}; later changes are gone")
        }
        (_, None) => {
            format!("{label} was Lost; it is back as it was last saved; later changes are gone")
        }
    }
}

/// Makes a Sandbox ready for an SSH login with `identity` and returns the server to connect
/// to. Adds the key to the Sandbox's SSH access list if it is not on it, and starts a Stopped
/// Sandbox through the API, which picks a server that can take it and says why when none can.
/// A Lost Sandbox is started the same way when its own disk is intact on its server. One that
/// would be rolled back is not: the API refuses that start, and only `ortam start --recover`
/// does it.
///
/// Also writes `known_hosts` from the cluster's host CA as it is now, so the next connection
/// verifies the server against the cluster this API key is for, whichever was used before.
pub async fn prepare(
    api: &Api,
    files: &Files,
    sandbox: &SandboxRef,
    identity: &Identity,
    user_id: &str,
) -> Result<Server> {
    let label = sandbox.label();
    let path = format!("/v1/sandboxes/{}", sandbox.id);
    let access = format!("{path}/ssh-access");
    let (mut view, current, host_ca) = tokio::try_join!(
        api.get::<SandboxView>(&path),
        api.get::<Value>(&access),
        host_ca(api)
    )?;
    // Judged again for every later view: a Sandbox can be deleted while its start is waited
    // for.
    let still_there = |view: &SandboxView| match view.state.as_str() {
        "Deleted" => Err(anyhow!("{label} is deleted")),
        _ => Ok(()),
    };
    still_there(&view)?;
    write_known_hosts(files, &host_ca)?;
    // One key is added; the list is not rewritten, so keys others add meanwhile stay.
    if !has_key(&current, identity) {
        let mine = json!({ "user_id": user_id, "public_key": identity.line });
        let _: Value = api.post(&format!("{access}/keys"), Some(&mine)).await?;
    }
    // Several connections can ask at once (an editor opens more than one): one of them
    // starts the Sandbox and the others wait for that start. A start that was waited for and
    // did not bring the Sandbox up is not tried again by every one of them.
    let mut give_up: Option<Instant> = None;
    let mut waited = false;
    // Seen down again once: a start that did not reach its server is tried on another at once.
    let mut down_again = false;
    let server = loop {
        still_there(&view)?;
        match view.state.as_str() {
            "Running" => break view.ssh_host,
            "Stopped" | "Lost" if waited && !down_again => {
                down_again = true;
                tokio::time::sleep(START_POLL).await;
                view = api.get(&path).await?;
            }
            "Stopped" | "Lost" if waited => {
                bail!(
                    "{label} was being started and is {} again; `ortam start {label}` says why",
                    view.state
                )
            }
            "Stopped" | "Lost" => {
                if view.state == "Stopped" {
                    note!("ortam: starting {label}");
                }
                match api.post_start::<Value>(&format!("{path}/start"), None).await {
                    Ok(started) => {
                        if let Some(from) = started["recovered_from"].as_str() {
                            note!(
                                "ortam: {}.",
                                recovered(
                                    &label,
                                    from,
                                    started["restored_from_backup_at"].as_str()
                                )
                            );
                        }
                        break started["ssh_host"].as_str().map(str::to_owned);
                    }
                    // Lost, and starting it would roll it back: said with what that brings back.
                    Err(e) if refused_to_roll_back(&e) => {
                        bail!(api.get::<SandboxView>(&path).await?.recovery.hint(&label))
                    }
                    // Refused because it is as it was: the refusal is the answer. Otherwise
                    // someone else started it meanwhile.
                    Err(e)
                        if e.downcast_ref::<ApiError>()
                            .is_some_and(|api| api.status == 409) =>
                    {
                        let was = std::mem::replace(&mut view, api.get(&path).await?).state;
                        if view.state == was {
                            return Err(e);
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
            "Starting"
                if Instant::now() < *give_up.get_or_insert_with(|| Instant::now() + START_WAIT) =>
            {
                waited = true;
                down_again = false;
                tokio::time::sleep(START_POLL).await;
                view = api.get(&path).await?;
            }
            state => bail!("{label} is {state}; try again shortly"),
        }
    };
    Server::parse(
        &server.with_context(|| format!("the API did not say which server {label} is on"))?,
    )
}

/// The line `~/.ssh/config` needs.
pub fn include_line(files: &Files) -> Result<String> {
    Ok(format!("Include {}", include_arg(&files.config())?))
}

/// Whether `~/.ssh/config` includes the written configuration for every host: the line must
/// name exactly that file and stand before the first `Host` or `Match`, since after one it
/// only applies to those hosts.
pub fn has_include(user_config: &str, files: &Files) -> bool {
    let Ok(written) = include_arg(&files.config()) else {
        return false;
    };
    let (quoted, plain) = (written.as_str(), written.trim_matches('"'));
    let separator = |c: char| c.is_whitespace() || c == '=';
    for line in user_config.lines() {
        let line = line.trim();
        let (keyword, rest) = line.split_once(separator).unwrap_or((line, ""));
        let rest = rest.trim_start_matches(separator);
        match keyword.to_ascii_lowercase().as_str() {
            "host" | "match" => return false,
            // A `#` word starts a comment: what follows names no file.
            "include"
                if rest.trim_end() == quoted
                    || rest
                        .split_whitespace()
                        .take_while(|word| !word.starts_with('#'))
                        .any(|file| file == plain) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

/// Puts the `Include` line at the top of `~/.ssh/config`, where it applies to every host.
/// The rest of the file is kept as it is, and the file is replaced in one step, with its
/// mode; a symlinked file is replaced where it really is. A missing file is created private.
pub fn write_include(home: &Path, files: &Files) -> Result<()> {
    let path = home.join(".ssh").join("config");
    match std::fs::read_to_string(&path) {
        Ok(existing) => {
            use std::os::unix::fs::PermissionsExt as _;
            let real = std::fs::canonicalize(&path)
                .with_context(|| format!("resolve {}", path.display()))?;
            let mode = std::fs::metadata(&real)?.permissions().mode() & 0o7777;
            write_atomic(
                &real,
                format!("{}\n\n{existing}", include_line(files)?).as_bytes(),
                mode,
            )
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            write_private(&path, format!("{}\n", include_line(files)?).as_bytes())
        }
        Err(e) => Err(anyhow!("read {}: {e}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED25519: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMu+BOQ6paRJcYEqrykf8s89JbXSBqAefIntAOe1H+hq";
    const OTHER: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJNw5FNw4zNqE0RpNjcJDuOmV3Ln/cLJ8Hm8M7ep3vRk";
    const CA: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF+olN2hTf48Z1JyHpjRUAcPCfNHTjqxvEDELGngbS2l";

    fn identity_at(public_path: &str, line: &str) -> Identity {
        Identity {
            public_path: public_path.into(),
            line: line.to_owned(),
            key: PublicKey::parse(line).unwrap(),
        }
    }

    fn identity(line: &str) -> Identity {
        identity_at("/home/u/.ssh/id_ed25519.pub", line)
    }

    fn files() -> Files {
        Files::new(
            Path::new("/home/u/.config/ortam"),
            "/usr/local/bin/ortam".into(),
        )
    }

    fn id(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    #[test]
    fn the_written_configuration_matches_the_golden_files() {
        assert_eq!(
            render_config(&identity(ED25519), &files()).unwrap(),
            include_str!("../tests/golden/ssh_config")
        );
        assert_eq!(
            render_known_hosts(CA),
            include_str!("../tests/golden/known_hosts")
        );
        let server = Server::parse("Node1.Example.com:2222").unwrap();
        assert_eq!(
            render_host("dev.ortam", id(1), &server),
            include_str!("../tests/golden/ssh_host")
        );
    }

    #[test]
    fn host_key_checking_is_strict_in_the_file_and_on_the_command_line() {
        let config = render_config(&identity(ED25519), &files()).unwrap();
        assert_eq!(config.matches("StrictHostKeyChecking yes").count(), 1);
        assert_eq!(config.matches("StrictHostKeyChecking").count(), 1);
        assert!(config.contains("UserKnownHostsFile /home/u/.config/ortam/ssh/known_hosts"));
        // The shared block comes after the looked-up one and covers every Sandbox.
        assert!(config.find("Host *.ortam").unwrap() > config.find("Include").unwrap());
        // A looked-up block cannot switch the checks off: it only names where to connect.
        let host = render_host(
            "dev.ortam",
            id(1),
            &Server::parse("node1.example.com:22").unwrap(),
        );
        assert!(!host.contains("KnownHosts") && !host.contains("Strict"));

        let server = Server::parse("Node1.Example.com:2222").unwrap();
        assert_eq!(
            ssh_args(id(1), &server, &identity(ED25519), &files()),
            [
                "-o",
                "IdentityFile=/home/u/.ssh/id_ed25519",
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "UserKnownHostsFile=/home/u/.config/ortam/ssh/known_hosts",
                "-o",
                "StrictHostKeyChecking=yes",
                "-p",
                "2222",
                "-l",
                "00000000-0000-0000-0000-000000000001",
                "node1.example.com",
            ]
        );
    }

    #[test]
    fn paths_with_spaces_and_shell_characters_are_quoted() {
        let files = Files::new(
            Path::new("/home/a b/.config/ortam"),
            "/opt/100%/ortam".into(),
        );
        let config =
            render_config(&identity_at("/home/a b/50%/my key.pub", ED25519), &files).unwrap();
        // `ssh` expands % in the exec command and in IdentityFile: a % in a path is doubled.
        assert!(
            config.contains(
                "exec \"/opt/100%%/ortam ssh-resolve --ssh-dir '/home/a b/.config/ortam/ssh' --identity '/home/a b/50%%/my key.pub' '%n'\"\n"
            ),
            "{config}"
        );
        assert!(config.contains("IdentityFile \"/home/a b/50%%/my key\"\n"));
        assert!(config.contains("  Include \"/home/a b/.config/ortam/ssh/hosts/*\"\n"));
        assert!(
            config.contains("UserKnownHostsFile \"/home/a b/.config/ortam/ssh/known_hosts\"\n")
        );
        // In Include, OpenSSH versions read a % differently: a configuration directory with
        // one is refused instead of written in a way some of them cannot read.
        let percent = Files::new(
            Path::new("/home/u/50%/ortam"),
            "/usr/local/bin/ortam".into(),
        );
        assert!(render_config(&identity(ED25519), &percent).is_err());
        assert!(include_line(&percent).is_err());
        assert!(!has_include(
            "Include /home/u/50%/ortam/ssh/config\n",
            &percent
        ));
        // A quote or a backslash does not survive ssh's and the shell's parsing of the exec
        // command: such a path is refused, for the program and for the key.
        let plain = super::tests::files();
        for bad in [
            "/opt/or\"tam",
            "/opt/or'tam",
            "/opt/or\\tam",
            "/opt/or\ntam",
        ] {
            let program = Files::new(Path::new("/home/u/.config/ortam"), bad.into());
            assert!(
                render_config(&identity(ED25519), &program).is_err(),
                "{bad:?}"
            );
            assert!(
                render_config(&identity_at(bad, ED25519), &plain).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_key_that_is_there_is_not_added_again_whatever_its_comment_or_owner() {
        let listed = json!({"keys": [
            {"user_id": "alice", "public_key": format!("{OTHER} alice@laptop"), "key_fingerprint": "SHA256:x"},
            {"user_id": "bob", "public_key": format!("{ED25519} bob@desk")},
        ]});
        assert!(has_key(
            &listed,
            &identity(&format!("{ED25519} me@elsewhere"))
        ));
        assert!(!has_key(
            &json!({"keys": [listed["keys"][0]]}),
            &identity(ED25519)
        ));
        assert!(!has_key(&json!({"keys": []}), &identity(ED25519)));
        // An entry that is not a key is not this key.
        assert!(!has_key(
            &json!({"keys": [{"public_key": "not a key"}, {"user_id": "x"}]}),
            &identity(ED25519)
        ));
    }

    #[test]
    fn public_keys_are_compared_without_their_comment() {
        assert_eq!(
            PublicKey::parse(&format!("{ED25519} a")),
            PublicKey::parse(&format!("  {ED25519}   b c"))
        );
        assert_ne!(PublicKey::parse(ED25519), PublicKey::parse(OTHER));
        for bad in [
            "",
            "ssh-ed25519",
            "ssh-ed25519 not*base64",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "rsa AAAA",
        ] {
            assert_eq!(PublicKey::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_identity_is_found_from_either_file_of_the_pair_and_never_made() {
        let home = tempfile::tempdir().unwrap();
        assert!(Identity::find(home.path(), None).unwrap().is_none());
        let ssh = home.path().join(".ssh");
        std::fs::create_dir(&ssh).unwrap();
        std::fs::write(ssh.join("id_rsa.pub"), "ssh-rsa AAAAB3NzaC1yc2E= old\n").unwrap();
        std::fs::write(
            ssh.join("id_ed25519.pub"),
            format!("# mine\n{ED25519} me\n"),
        )
        .unwrap();

        let found = Identity::find(home.path(), None).unwrap().unwrap();
        assert_eq!(found.public_path, ssh.join("id_ed25519.pub"));
        assert_eq!(found.private_path(), ssh.join("id_ed25519"));
        assert_eq!(found.line, format!("{ED25519} me"));

        for given in [ssh.join("id_rsa"), ssh.join("id_rsa.pub")] {
            let explicit = Identity::find(home.path(), Some(&given)).unwrap().unwrap();
            assert_eq!(explicit.public_path, ssh.join("id_rsa.pub"));
            assert_eq!(explicit.private_path(), ssh.join("id_rsa"));
        }
        assert!(Identity::find(home.path(), Some(&ssh.join("missing"))).is_err());
        std::fs::write(ssh.join("bad.pub"), "not a key\n").unwrap();
        assert!(Identity::find(home.path(), Some(&ssh.join("bad"))).is_err());
        assert_eq!(
            std::fs::read_dir(&ssh).unwrap().count(),
            3,
            "nothing was created"
        );
    }

    #[test]
    fn an_alias_is_a_name_create_accepts_or_an_id() {
        assert_eq!(alias("dev.ortam").unwrap(), "dev.ortam");
        assert_eq!(
            alias(&format!("{}.ortam", id(0xabc))).unwrap(),
            format!("{}.ortam", id(0xabc))
        );
        // OpenSSH matches the Host line against the name letter for letter. A name that means
        // the same Sandbox to ortam but is written another way would be looked up, and its
        // block then not found: it is refused, with the way to write it.
        let other_ways = [
            "dev".to_owned(),
            id(0xabc).to_string(),
            format!("{}.ortam", id(0xabc).to_string().to_uppercase()),
            "00000000000000000000000000000abc.ortam".to_owned(),
        ];
        for typed in other_ways {
            let refused = alias(&typed).unwrap_err().to_string();
            assert!(
                refused.starts_with("OpenSSH would not find the Sandbox under")
                    && refused.contains("ssh "),
                "{refused}"
            );
        }
        assert!(
            alias(&format!("{}.ortam", id(0xabc).to_string().to_uppercase()))
                .unwrap_err()
                .to_string()
                .ends_with(&format!("ssh {}.ortam", id(0xabc)))
        );
        // Nothing else becomes a file name or a Host line.
        for refused in [
            "",
            ".ortam",
            "../x.ortam",
            "a/b.ortam",
            "My Box.ortam",
            "*.ortam",
            "a\nHost *.ortam",
            "x'y.ortam",
        ] {
            assert!(alias(refused).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn the_include_line_is_found_and_added_once_at_the_top() {
        use std::os::unix::fs::PermissionsExt as _;
        let home = tempfile::tempdir().unwrap();
        let files = Files::new(
            &home.path().join(".config/ortam"),
            "/usr/local/bin/ortam".into(),
        );
        let line = include_line(&files).unwrap();
        assert_eq!(line, format!("Include {}", files.config().display()));

        // No ~/.ssh at all: created private, with the line alone.
        write_include(home.path(), &files).unwrap();
        let user_config = home.path().join(".ssh/config");
        assert_eq!(
            std::fs::read_to_string(&user_config).unwrap(),
            format!("{line}\n")
        );
        assert_eq!(
            std::fs::metadata(&user_config)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(has_include(
            &std::fs::read_to_string(&user_config).unwrap(),
            &files
        ));

        // An existing file keeps its contents below the line, and its mode.
        std::fs::write(&user_config, "Host old\n  User me\n").unwrap();
        std::fs::set_permissions(&user_config, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!has_include("Host old\n  User me\n", &files));
        write_include(home.path(), &files).unwrap();
        let written = std::fs::read_to_string(&user_config).unwrap();
        assert_eq!(written, format!("{line}\n\nHost old\n  User me\n"));
        assert_eq!(
            std::fs::metadata(&user_config)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert!(has_include(&written, &files));
        assert!(has_include(
            &format!("  include   {}  ", files.config().display()),
            &files
        ));
        assert!(has_include(
            &format!(
                "Include=~/.ssh/other {}\nHost a\n",
                files.config().display()
            ),
            &files
        ));
        assert!(!has_include(
            &format!("# Include {}", files.config().display()),
            &files
        ));
        assert!(!has_include(
            &format!("Include ~/.ssh/conf.d/* # {}", files.config().display()),
            &files
        ));
        assert!(has_include(
            &format!("Include {} # ortam", files.config().display()),
            &files
        ));
        assert!(!has_include("Include ~/.ssh/other", &files));
        // Another file whose name starts the same is not it.
        assert!(!has_include(
            &format!("Include {}.old", files.config().display()),
            &files
        ));

        // After a Host or Match line an Include only applies to those hosts: the line is
        // added at the top although the file names it further down.
        let scoped = format!("Host unrelated\n  Include {}\n", files.config().display());
        assert!(!has_include(&scoped, &files));
        std::fs::write(&user_config, &scoped).unwrap();
        write_include(home.path(), &files).unwrap();
        assert_eq!(
            std::fs::read_to_string(&user_config).unwrap(),
            format!("{line}\n\n{scoped}")
        );

        // A symlinked ~/.ssh/config (dotfiles) stays a symlink; the file it names is changed.
        let dotfiles = home.path().join("dotfiles-ssh-config");
        std::fs::write(&dotfiles, "Host old\n").unwrap();
        std::fs::remove_file(&user_config).unwrap();
        std::os::unix::fs::symlink(&dotfiles, &user_config).unwrap();
        write_include(home.path(), &files).unwrap();
        assert!(
            std::fs::symlink_metadata(&user_config)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read_to_string(&dotfiles).unwrap(),
            format!("{line}\n\nHost old\n")
        );
        assert_eq!(
            std::fs::read_dir(home.path().join(".ssh")).unwrap().count(),
            1,
            "no temporary file is left"
        );

        // A path with a space is written quoted and found again.
        let spaced = Files::new(
            &home.path().join("my config/ortam"),
            "/usr/local/bin/ortam".into(),
        );
        assert_eq!(
            include_line(&spaced).unwrap(),
            format!("Include \"{}\"", spaced.config().display())
        );
        assert!(has_include(
            &format!("{}\n", include_line(&spaced).unwrap()),
            &spaced
        ));
    }

    #[test]
    fn a_host_block_is_kept_while_connections_renew_it() {
        let dir = tempfile::tempdir().unwrap();
        let files = Files::new(dir.path(), "/usr/local/bin/ortam".into());
        let server = Server::parse("node1.example.com:2222").unwrap();
        write_host(&files, "old.ortam", id(1), &server).unwrap();
        write_host(&files, "recent.ortam", id(2), &server).unwrap();
        let age = |alias: &str, days: u64| {
            let written = std::time::SystemTime::now() - Duration::from_secs(days * 24 * 3600);
            std::fs::File::options()
                .write(true)
                .open(files.hosts().join(alias))
                .unwrap()
                .set_modified(written)
                .unwrap();
        };
        age("old.ortam", 31);
        age("recent.ortam", 29);

        write_host(&files, "dev.ortam", id(3), &server).unwrap();
        let mut left: Vec<String> = std::fs::read_dir(files.hosts())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, ["dev.ortam", "recent.ortam"]);
        assert_eq!(
            std::fs::read_to_string(files.hosts().join("dev.ortam")).unwrap(),
            render_host("dev.ortam", id(3), &server)
        );
    }

    #[test]
    fn a_lost_sandbox_is_explained_with_what_recovering_it_brings_back() {
        let recovery = |view: Value| serde_json::from_value::<Recovery>(view).unwrap();
        let rolled_back = recovery(json!({
            "recovery_state": "rollback_to_restore_point",
            "restore_point": {"id": "x", "captured_at": "2026-12-01T10:00:00Z"},
        }));
        assert_eq!(
            rolled_back.hint("dev"),
            "dev is Lost: its server failed. `ortam start dev --recover` brings it back as it was saved at 2026-12-01T10:00:00Z; later changes are gone"
        );
        let never_saved =
            recovery(json!({"recovery_state": "rollback_to_restore_point", "restore_point": null}));
        assert_eq!(
            never_saved.hint("dev"),
            "dev is Lost: its server failed. `ortam start dev --recover` brings it back empty: it was never saved"
        );

        // Only the API's refusal to roll a Lost Sandbox back asks for --recover.
        let api = |status, message: &str| {
            anyhow::Error::new(ApiError {
                status,
                message: message.into(),
                retry_after_secs: None,
            })
        };
        assert!(refused_to_roll_back(&api(
            409,
            "sandbox is Lost and is recovered only when asked to: ..."
        )));
        assert!(!refused_to_roll_back(&api(
            409,
            "the server holding the Sandbox's newer local disk is offline"
        )));
        assert!(
            !refused_to_roll_back(&api(500, "sandbox is Lost"))
                && !refused_to_roll_back(&anyhow!("sandbox is Lost"))
        );

        // What a recovery did is what Start says it did.
        assert_eq!(
            recovered("dev", "local_disk", None),
            "dev was Lost; it started from its own disk, with everything on it"
        );
        assert_eq!(
            recovered("dev", "restore_point", Some("2026-12-01T10:00:00Z")),
            "dev was Lost; it is back as it was saved at 2026-12-01T10:00:00Z; later changes are gone"
        );
        assert_eq!(
            recovered("dev", "restore_point", None),
            "dev was Lost; it is back as it was last saved; later changes are gone"
        );
        assert_eq!(
            recovered("dev", "empty", None),
            "dev was Lost; it is back empty: it was never saved"
        );
    }

    #[test]
    fn a_server_address_is_a_certificate_name_and_a_port_and_nothing_else() {
        let parse = |addr: &str| Server::parse(addr).map(|server| (server.host, server.port));
        assert_eq!(
            parse("Node1.Example.com:2222").unwrap(),
            ("node1.example.com".into(), 2222)
        );
        assert_eq!(
            parse("[2001:DB8::7]:22").unwrap(),
            ("2001:db8::7".into(), 22)
        );
        assert_eq!(parse("127.0.0.1:2221").unwrap(), ("127.0.0.1".into(), 2221));
        for not_an_address in [
            "node1",
            "node1:ssh",
            ":22",
            "a b:22",
            "node1\n  ProxyCommand evil:22",
            "*:22",
            "a,b:22",
            "node1:70000",
            "-node1:22",
            "-4:22",
        ] {
            assert!(parse(not_an_address).is_err(), "{not_an_address:?}");
        }
    }
}
