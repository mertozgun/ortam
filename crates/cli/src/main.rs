//! `ortam`: the command-line client of the Ortam API.

mod api;
mod commands;
mod config;
mod exec;
mod output;
mod resolve;
mod ssh;

use clap::{Args, CommandFactory as _, FromArgMatches as _, Parser, Subcommand};
use std::path::PathBuf;
use uuid::Uuid;

/// Create Sandboxes, run commands in them and connect to them over SSH.
///
/// Start with `ortam login --url <API URL>`. A Sandbox is named by its name or its id.
#[derive(Parser)]
#[command(name = "ortam", version, max_term_width = 100)]
struct Cli {
    /// Print the result as JSON
    #[arg(long, global = true)]
    json: bool,
    /// Show each API request and its status on stderr
    #[arg(long, short, global = true)]
    verbose: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Save the API address and key for later commands
    ///
    /// The key is read from standard input, or from --key-file. It is checked with the API
    /// before anything is written.
    Login(LoginArgs),
    /// Show the API address, whether it answers, and which key is in use
    Status,
    /// Create a Sandbox and start it
    Create(CreateArgs),
    /// List your organization's Sandboxes
    #[command(alias = "list")]
    Ls {
        /// Also list deleted Sandboxes
        #[arg(long)]
        all: bool,
    },
    /// Show one Sandbox
    Show { sandbox: String },
    /// Start a Sandbox
    Start {
        sandbox: String,
        /// Also bring back a Lost Sandbox whose server is gone: as it was last saved, without
        /// later changes
        #[arg(long)]
        recover: bool,
    },
    /// Stop a Sandbox; its disk is kept
    Stop { sandbox: String },
    /// Delete a Sandbox and its disk
    Rm { sandbox: String },
    /// Make a Sandbox refuse to be deleted
    Protect { sandbox: String },
    /// Allow a Sandbox to be deleted again
    Unprotect { sandbox: String },
    /// Give a Sandbox another name
    Rename { sandbox: String, name: String },
    /// Change a Sandbox's size, its disk or when it is stopped
    ///
    /// Size and disk change while the Sandbox is Stopped, and it has them from its next start
    /// on. A disk only grows.
    Set(SetArgs),
    /// Run a command in a Sandbox and show its output as it runs
    ///
    /// Exits with the command's exit code. Without one: 124 it ran into --timeout, 130 it was
    /// cancelled (Ctrl-C cancels it), 126 it ended another way (the Sandbox stopped or was
    /// lost), 125 ortam itself failed. A Stopped Sandbox is started first.
    Exec(ExecArgs),
    /// Show whether an Execution has finished, and how
    ExecStatus { execution: Uuid },
    /// Print an Execution's output so far
    Logs {
        execution: Uuid,
        /// Keep printing until it finishes, then exit as `ortam exec` does. Ctrl-C stops the
        /// printing, not the Execution
        #[arg(long, short)]
        follow: bool,
    },
    /// Create, list and delete Snapshots
    #[command(subcommand)]
    Snapshot(SnapshotCommand),
    /// Open an SSH session in a Sandbox
    ///
    /// Arguments after `--` go to ssh: options first, then a command to run.
    Ssh {
        sandbox: String,
        /// The SSH key to connect with (default: the first of ~/.ssh/id_ed25519, id_ecdsa, id_rsa)
        #[arg(long, short, value_name = "KEY_FILE")]
        identity: Option<PathBuf>,
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Write the SSH configuration that makes `ssh <name>.ortam` work
    ///
    /// Also for scp, rsync and VS Code Remote-SSH. Writes files under ortam's own
    /// configuration directory and prints the one line ~/.ssh/config needs. Run once; the
    /// Sandbox behind a name is looked up each time a connection is made.
    SshConfig {
        /// Add that line to ~/.ssh/config
        #[arg(long)]
        write: bool,
        /// The SSH key to connect with (default: the first of ~/.ssh/id_ed25519, id_ecdsa, id_rsa)
        #[arg(long, short, value_name = "KEY_FILE")]
        identity: Option<PathBuf>,
    },
    /// What the written SSH configuration runs before a connection: makes the Sandbox ready
    /// and writes where to connect
    #[command(hide = true)]
    SshResolve {
        host: String,
        #[arg(long, short)]
        identity: Option<PathBuf>,
        /// The directory the configuration's Include reads from
        #[arg(long)]
        ssh_dir: Option<PathBuf>,
    },
    /// List the cluster's servers (operator key)
    Nodes,
    /// Cluster state (operator key)
    #[command(subcommand)]
    Cluster(ClusterCommand),
    /// Garbage collection of stored disks (operator key)
    #[command(subcommand)]
    Gc(GcCommand),
    /// Confirm that an unreachable server is powered off (operator key)
    ///
    /// Its Sandboxes can then be started on other servers from their last saved state. Only
    /// confirm a server that is really off.
    FenceConfirm {
        node: String,
        /// Also fence a server that still reports: its heartbeats arrive, but you know it
        /// runs nothing
        #[arg(long)]
        force: bool,
    },
    /// Disks set aside after a database restore (operator key)
    #[command(subcommand)]
    Quarantine(QuarantineCommand),
}

#[derive(Args)]
struct LoginArgs {
    /// The API address, for example https://ortam.example.com
    #[arg(long)]
    url: String,
    /// Use the key in this file where it is, instead of reading one from standard input
    #[arg(long)]
    key_file: Option<PathBuf>,
    /// Trust this CA certificate (PEM) for the API
    #[arg(long)]
    ca_cert: Option<PathBuf>,
}

#[derive(Args)]
struct CreateArgs {
    /// 1-63 lower-case letters, digits and '-'; unique in your organization. Without one,
    /// Ortam picks a name
    name: Option<String>,
    /// Its vCPUs and memory: small (2 vCPUs, 2 GiB) for work without an editor, such as an agent,
    /// builds and tests; medium (2 vCPUs, 4 GiB) for VS Code; large (4 vCPUs, 8 GiB) for VS Code
    /// with an agent beside it. Without this, medium
    #[arg(long)]
    size: Option<String>,
    /// Its disk, in GiB; it can grow later. Without this, the Snapshot's disk or the cluster's
    /// default
    #[arg(long, value_name = "GIB")]
    disk: Option<i32>,
    /// Start from this Snapshot's disk instead of an empty one
    #[arg(long, value_name = "SNAPSHOT_ID")]
    from_snapshot: Option<Uuid>,
    /// Refuse to delete it until it is unprotected
    #[arg(long)]
    protected: bool,
    /// Give it no network: nothing leaves it or reaches it, except SSH and commands run
    /// through Ortam. Cannot be changed later
    #[arg(long)]
    isolated: bool,
    /// Stop it once it has had no SSH session and no running command for this long: a time
    /// such as 90s, 30m, 2h or 1d (at least 60s), or `never`. Without this, the cluster's
    /// default
    #[arg(long, value_name = "TIME|never")]
    idle_stop: Option<output::IdleStop>,
    /// Leave it Stopped; it starts with the first exec or SSH login
    #[arg(long)]
    no_start: bool,
}

#[derive(Args)]
#[command(group(clap::ArgGroup::new("setting").args(["size", "disk", "idle_stop"]).required(true).multiple(true)))]
struct SetArgs {
    sandbox: String,
    /// Its vCPUs and memory: small (2 vCPUs, 2 GiB), medium (2 vCPUs, 4 GiB) or large (4 vCPUs,
    /// 8 GiB)
    #[arg(long)]
    size: Option<String>,
    /// Its disk, in GiB: larger than it is
    #[arg(long, value_name = "GIB")]
    disk: Option<i32>,
    /// Stop it once it has had no SSH session and no running command for this long: a
    /// time such as 90s, 30m, 2h or 1d (at least 60s), or `never`
    #[arg(long, value_name = "TIME|never")]
    idle_stop: Option<output::IdleStop>,
}

#[derive(Args)]
struct ExecArgs {
    sandbox: String,
    /// Print the Execution's id and return; see `ortam logs` and `ortam exec-status`
    #[arg(long, short)]
    detach: bool,
    /// Pass this command's standard input (at most 1 MiB, read to its end first)
    #[arg(long)]
    stdin: bool,
    /// The directory to run in
    #[arg(long, value_name = "DIR")]
    cwd: Option<String>,
    /// Set an environment variable; may be repeated
    #[arg(long, short, value_name = "NAME=VALUE")]
    env: Vec<String>,
    /// End the command after this many seconds
    #[arg(long, value_name = "SECONDS")]
    timeout: Option<u64>,
    /// The command and its arguments, run as given, without a shell
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
    command: Vec<String>,
}

#[derive(Subcommand)]
enum SnapshotCommand {
    /// Save a Sandbox's disk as a Snapshot
    Create { sandbox: String },
    /// List your organization's Snapshots
    #[command(alias = "list")]
    Ls {
        /// Also list deleted Snapshots
        #[arg(long)]
        all: bool,
    },
    /// Delete a Snapshot
    Rm { snapshot: Uuid },
}

#[derive(Subcommand)]
enum ClusterCommand {
    /// Show restore, capacity, backup and garbage collection state
    Status,
}

#[derive(Subcommand)]
enum GcCommand {
    /// Run garbage collection now
    Run,
}

#[derive(Subcommand)]
enum QuarantineCommand {
    /// List quarantined disks
    #[command(alias = "list")]
    Ls,
    /// Make a quarantined disk its Sandbox's saved state
    Promote {
        id: Uuid,
        /// Also replace a saved state that may be newer than the disk; garbage collection
        /// then deletes it
        #[arg(long)]
        force: bool,
    },
    /// Delete a quarantined disk
    Discard { id: Uuid },
}

const OPERATOR_COMMANDS: [&str; 5] = ["nodes", "cluster", "gc", "fence-confirm", "quarantine"];

/// Whether what clap is about to print is the help that lists the commands, and not the help
/// of one command or an error.
fn lists_commands(e: &clap::Error) -> bool {
    use clap::error::ErrorKind::{DisplayHelp, DisplayHelpOnMissingArgumentOrSubcommand};
    matches!(
        e.kind(),
        DisplayHelp | DisplayHelpOnMissingArgumentOrSubcommand
    ) && e
        .render()
        .to_string()
        .contains("Usage: ortam [OPTIONS] <COMMAND>")
}

/// Parses the command line. The help lists the operator commands only for an operator key;
/// they are accepted either way, and the API decides. `login` records which kind its key is.
/// For a key given through the environment nothing is recorded, so the API is asked, and only
/// when the list of commands is about to be shown.
async fn parse() -> Cli {
    let env = &config::process_env;
    let recorded = match env(config::ENV_API_URL).or_else(|| env(config::ENV_KEY_FILE)) {
        Some(_) => None,
        None => config::config_dir(env)
            .and_then(|dir| config::ConfigFile::load(&dir))
            .ok()
            .and_then(|file| file.key_kind),
    };
    let command = |operator: bool| {
        let mut command = Cli::command();
        if !operator {
            for name in OPERATOR_COMMANDS {
                command = command.mut_subcommand(name, |sub| sub.hide(true));
            }
        }
        command
    };
    let matches = match command(recorded.as_deref() == Some("operator")).try_get_matches() {
        Ok(matches) => matches,
        Err(e) if recorded.is_none() && lists_commands(&e) && commands::key_is_operator().await => {
            command(true).get_matches()
        }
        Err(e) => e.exit(),
    };
    Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit())
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let cli = parse().await;
    let json = cli.json;
    // What `ortam` exits with when it fails itself: for commands that pass an Execution's
    // exit code on, a code no command uses by convention.
    let failed = match &cli.command {
        Command::Exec(_) | Command::Logs { follow: true, .. } => exec::EXIT_ORTAM_FAILED,
        _ => 1,
    };
    let code = match commands::run(cli).await {
        Ok(code) => code,
        Err(e) => {
            commands::report(&e, json);
            failed
        }
    };
    output::stderr_written();
    // Not a return: dropping the runtime waits for blocking tasks that are still running, such
    // as a name lookup that outlived its request's deadline, and would hold the exit up.
    std::process::exit(code.into());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_line_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn every_operator_command_exists() {
        let command = Cli::command();
        for name in OPERATOR_COMMANDS {
            assert!(command.find_subcommand(name).is_some(), "{name}");
        }
    }

    #[test]
    fn only_the_help_that_lists_the_commands_is_told_apart_for_operators() {
        let listed =
            |args: &[&str]| lists_commands(&Cli::command().try_get_matches_from(args).unwrap_err());
        for list in [
            &["ortam", "--help"][..],
            &["ortam", "-h"],
            &["ortam", "help"],
            &["ortam"],
        ] {
            assert!(listed(list), "{list:?}");
        }
        for other in [
            &["ortam", "exec", "--help"][..],
            &["ortam", "snapshot"],
            &["ortam", "help", "ls"],
            &["ortam", "nope"],
            &["ortam", "--version"],
        ] {
            assert!(!listed(other), "{other:?}");
        }
    }

    #[test]
    fn no_command_takes_the_api_key_as_an_argument() {
        fn arguments(command: &clap::Command, found: &mut Vec<String>) {
            for arg in command.get_arguments() {
                found.push(format!("{} {}", command.get_name(), arg.get_id()));
            }
            for sub in command.get_subcommands() {
                arguments(sub, found);
            }
        }
        let mut found = Vec::new();
        arguments(&Cli::command(), &mut found);
        let key_like: Vec<&String> = found
            .iter()
            .filter(|arg| {
                ["key", "token", "secret", "password"]
                    .iter()
                    .any(|word| arg.contains(word))
            })
            .collect();
        // The only key arguments name files.
        assert_eq!(key_like, ["login key_file"]);
        // And the one hidden command is the one the SSH configuration runs.
        let command = Cli::command();
        let hidden: Vec<&str> = command
            .get_subcommands()
            .filter(|sub| sub.is_hide_set())
            .map(|sub| sub.get_name())
            .collect();
        assert_eq!(hidden, ["ssh-resolve"]);
    }

    #[test]
    fn exec_takes_the_command_as_given() {
        let parse = |args: &[&str]| match Cli::try_parse_from(args).map(|cli| cli.command) {
            Ok(Command::Exec(ExecArgs {
                sandbox,
                detach,
                command,
                ..
            })) => (sandbox, detach, command),
            _ => panic!("{args:?} is not an exec"),
        };
        assert_eq!(
            parse(&["ortam", "exec", "dev", "--", "ls", "-la"]),
            ("dev".into(), false, vec!["ls".into(), "-la".into()])
        );
        assert_eq!(
            parse(&["ortam", "exec", "dev", "ls", "-la"]),
            ("dev".into(), false, vec!["ls".into(), "-la".into()])
        );
        assert_eq!(
            parse(&[
                "ortam",
                "exec",
                "--detach",
                "dev",
                "sh",
                "-c",
                "echo --detach"
            ]),
            (
                "dev".into(),
                true,
                vec!["sh".into(), "-c".into(), "echo --detach".into()]
            )
        );
        // Options of exec are taken up to the command's first word, and none after it.
        assert_eq!(
            parse(&[
                "ortam", "exec", "dev", "--detach", "--", "./job.sh", "--detach"
            ]),
            (
                "dev".into(),
                true,
                vec!["./job.sh".into(), "--detach".into()]
            )
        );
        assert_eq!(
            parse(&["ortam", "exec", "dev", "--detach", "sleep", "600"]),
            ("dev".into(), true, vec!["sleep".into(), "600".into()])
        );
        assert_eq!(
            parse(&["ortam", "exec", "dev", "ls", "--json"]),
            ("dev".into(), false, vec!["ls".into(), "--json".into()])
        );
        assert!(
            Cli::try_parse_from(["ortam", "exec", "dev"]).is_err(),
            "a command is required"
        );
    }
}
