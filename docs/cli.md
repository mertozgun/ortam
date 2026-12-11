# The `ortam` command-line tool

`ortam` is one program that calls the `/v1` API. It is for people at a terminal and for coding
agents and scripts: every command takes `--json`, and every failure ends with a non-zero exit
code and one line on stderr that says what to do.

The release archive that `deploy/build-release.sh` builds holds `ortam`. To build it alone, run
`cargo build --release -p ortam-cli`; the binary is `target/release/ortam`.

What the API promises is in the [contract](contract.md). This page describes the tool.

## First run

You need the API address and an API key. On the Control host, `ortam-control bootstrap` and
`ortam-control create-key` write a key to a file; `POST /v1/api-keys` issues further keys for an
organization. [Expose Control](operations/expose-control.md) covers serving the API over TLS.
Setup serves the API on port 8443 with a certificate of its own CA; copy that CA certificate as
[install](operations/install.md#5-connect-from-your-computer) shows, or leave out `--ca-cert` for a public certificate.
With `--ca-cert`, `ortam` trusts that certificate authority alone for the API. Without it, `ortam`
trusts the public certificate authorities it carries and those of the operating system's trust store.

```console
$ ortam login --url https://ortam.example.com:8443 --ca-cert ortam-api-ca.crt
API key:                                  # typed or pasted; not shown
Logged in to https://ortam.example.com:8443 with the organization key 'laptop' (3f9c…).
Set up `ssh <name>.ortam` too? It adds one Include line to ~/.ssh/config. [Y/n]
Wrote /home/you/.config/ortam/ssh/config.
/home/you/.ssh/config includes it. Connect with: ssh <name>.ortam

$ ortam create dev                        # without a name, Ortam picks one
Created dev (7b0e…), size medium (2 vCPUs, 4 GiB memory, 20 GiB disk): Running
Connect with: ssh dev.ortam

$ ssh dev.ortam                           # a shell in the Sandbox; scp, rsync, VS Code too
$ ortam exec dev -- make test             # or one command; exits with its exit code
```

`login` asks the SSH question only at a terminal, only when you have an SSH key, and only when
plain `ssh` is not set up yet. Without it, `login` prints how to set it up later:
`ortam ssh-config --write`. `ortam ssh dev` opens a shell without any of that.

## Commands

A Sandbox is named by its name, by `<name>.ortam`, or by its id. A name is unique among your
organization's Sandboxes that are not deleted, so it always means one Sandbox; the API looks it
up. What a name may be is in the contract, under [Names](contract.md#names); `create` and
`rename` check a new name before they send it.

| Command | What it does |
|---|---|
| `login --url <URL> [--key-file <file>] [--ca-cert <file>]` | Checks the key with the API (`GET /v1/whoami`), then saves the settings. Without `--key-file`, the key is read from standard input, hidden at a terminal, and stored in a file of its own. With `--key-file`, the key is used from that file where it is. `--ca-cert` trusts that CA certificate (PEM), and no other, for the API. |
| `status` | The API address and which key is in use: its id, name and kind (operator or organization). It fails (exit 1) when `GET /health` does not answer `200`. |
| `create [<name>] [--size small\|medium\|large] [--disk <GiB>] [--from-snapshot <id>] [--protected] [--isolated] [--idle-stop <time>\|never] [--no-start]` | Creates a Sandbox and starts it. A name in use is refused. Without a name, Ortam picks one (`sandbox-3f9c2a1b`) and the command prints it. Without `--size`, `medium`; without `--disk`, the Snapshot's disk or the cluster's default. `--isolated` gives it no network, for good. `--no-start` leaves it Stopped; it starts with the first `exec`, `ortam ssh` or `ssh <name>.ortam`. |
| `ls [--all]` (alias `list`) | Lists Sandboxes: name, id, state, size, disk, protection, save status, creation time, and the server for an operator key. `--all` includes deleted ones. |
| `show <sandbox>` | One Sandbox: state, size and disk, protection, network, idle stop time, SSH server, save status, and when it was last saved. After the Sandbox came back from a restore point (a `start --recover`, or a database restore), it also shows when that restore point was saved, as "restored to". |
| `start <sandbox> [--recover]` | Starts a Sandbox. A Lost Sandbox that would come back without its latest changes starts only with `--recover`; see [Lost Sandboxes](#lost-sandboxes). |
| `stop <sandbox>` | Stops a Sandbox; its disk is kept. When its disk holds changes that are not in storage yet (the save at Stop failed), it says that the latest changes are on the server only and that Ortam keeps trying to save them. |
| `rm <sandbox>` | Deletes a Sandbox and its disk. A protected Sandbox is refused, with the command that unprotects it. When the Sandbox's server did not confirm that the VM is stopped and the disk removed, `rm` says so: the Sandbox is deleted in Ortam, and its server is told again until it confirms. |
| `protect <sandbox>`, `unprotect <sandbox>` | Turns delete protection on and off. |
| `rename <sandbox> <new name>` | Gives a Sandbox another name. It answers to the new name at once, also for `ssh <name>.ortam`. |
| `set <sandbox> [--size small\|medium\|large] [--disk <GiB>] [--idle-stop <time>\|never]` | Changes the size or the disk of a Stopped Sandbox, from its next start on, or its idle stop time in any state but Deleted. Give at least one option. All of them happen together or none does. A disk only grows. A new size or a larger disk is refused in every other state; for a Running Sandbox the error names the command that stops it (with `--json`, the API's `sandbox_not_stopped` error comes as it is). A size and a disk it has already are no change. |
| `exec <sandbox> [options] [--] <command>…` | Runs a command and shows its output as it runs. See [Running commands](#running-commands). |
| `exec-status <execution>` | Whether an Execution has finished, its outcome and its exit code. |
| `logs <execution> [--follow\|-f]` | Prints an Execution's output so far. With `--follow`, it keeps printing until the Execution ends and then exits as `exec` does. Ctrl-C stops the printing, not the Execution. |
| `snapshot create <sandbox>` | Takes a Snapshot of a Running Sandbox. |
| `snapshot ls [--all]` (alias `list`) | Lists Snapshots; `--all` includes deleted ones. |
| `snapshot rm <id>` | Deletes a Snapshot. |
| `ssh <sandbox> [--identity\|-i <key>] [-- <ssh arguments>]` | Opens an SSH session with the system's `ssh`. Arguments after `--` go to `ssh`: options first, then a command to run. See [SSH](#ssh). |
| `ssh-config [--write] [--identity\|-i <key>]` | Writes the SSH configuration for `ssh <name>.ortam` and prints the `Include` line `~/.ssh/config` needs. `--write` adds that line. Run it once. |

`--idle-stop` is how long a Sandbox may be idle before Ortam stops it: a time such as `90s`,
`30m`, `2h` or `1d` (at least `60s`), or `never`. Without it at `create`, the cluster's default
applies, which is `never` unless the operator set one. What counts as idle is in the contract,
under [Idle auto-stop](contract.md#idle-auto-stop).

### Operator commands

These need an operator key; the API refuses them for an organization key.

| Command | What it does |
|---|---|
| `nodes` | Lists the servers. |
| `cluster status` | The cluster's state: servers, saves that need attention, the restore barrier, servers whose requests Control refuses, backups, how full the Sandboxes' bucket is, and garbage collection. [Watch a cluster](operations/monitoring.md) says what to watch. |
| `gc run` | Runs garbage collection now. |
| `fence-confirm <node> [--force]` | Confirms that an unreachable server is off. Its Sandboxes can then start on other servers from their last restore point. Confirm only a server that is really off. A server that still reports (online, or heard from within `--node-timeout-secs`) is refused unless you add `--force`. |
| `quarantine ls` (alias `list`), `quarantine promote <id> [--force]`, `quarantine discard <id>` | Lists quarantined disks, makes one its Sandbox's restore point, or deletes one. A promoted disk is kept on its server; `promote` prints the `discard` command that frees its room. `promote` refuses a disk when the Sandbox's restore point may be newer (saved or promoted after the disk's run, or that run is not known) unless you add `--force`. |

The help lists these commands only for an operator key. After `ortam login`, the help knows the
kind of key from the login. For a key from the environment, it asks the API (`GET /v1/whoami`)
when it is about to list the commands, and waits at most 3 seconds for the answer. The commands
are accepted with any key; the API decides.

### Options for every command

| Option | Effect |
|---|---|
| `--json` | Prints the result as JSON on stdout: for most commands the API's answer, and for a list every page. An error is printed on stderr as `{"error": …, "http_status": …}`. [What `--json` prints](#what---json-prints) lists the exceptions. |
| `--verbose`, `-v` | Prints each request's method, path, status and time on stderr, and before a retry the error that caused it. It never prints a header, a request body or the key. |

## Settings

| File | Holds |
|---|---|
| `~/.config/ortam/config.toml` | `api_url`, `key_file`, whether `login` wrote that key file, optionally `ca_cert`, and `key_kind` (`operator` or `org`, as seen at login; it only decides which commands the help lists). Never the key. |
| `~/.config/ortam/api-key-<key id>` | The API key, mode `0600`. `ortam login` writes it when the key came from standard input, and removes the key file an earlier login wrote. A file given with `--key-file` is never removed. |
| `~/.config/ortam/ssh/` | The SSH configuration `ortam` writes: `config`, `known_hosts`, and `hosts/` with one small file per Sandbox name you reached with plain `ssh <name>.ortam`. |

`ortam` uses `$XDG_CONFIG_HOME/ortam` instead of `~/.config/ortam` when `XDG_CONFIG_HOME` is set.

The key file must be a regular file owned by the user who runs `ortam`, with no permissions for
group or others (such as mode `0600`). A symbolic link is followed, and the file it names must
pass these checks. `ortam` refuses any other key file. The key is never taken from the command
line or the environment, and is never printed.

### Environment variables

For agents and CI, these replace `ortam login`. Each one overrides the matching setting in
`config.toml`.

| Variable | Holds |
|---|---|
| `ORTAM_API_URL` | The API address. |
| `ORTAM_API_KEY_FILE` | The path of the key file, with the ownership and mode above. |
| `ORTAM_CA_CERT` | A CA certificate (PEM) to trust instead of the public and the system's ones, for a private CA. |
| `XDG_CONFIG_HOME` | Where the settings directory is (see above). |

```sh
export ORTAM_API_URL=https://ortam.example.com:8443
export ORTAM_API_KEY_FILE=/run/secrets/ortam-key      # owned by this user, mode 0600
export ORTAM_CA_CERT=$HOME/ortam-api-ca.crt          # setup's CA; leave out for a public certificate
```

The API address must start with `https://` and hold no path, user name or password. Plain
`http://` is accepted only for this machine (`localhost` or a loopback address), which is how
`ortam-control` serves without a certificate; such requests never go through a proxy. Redirects
are not followed.

## Running commands

```console
$ ortam exec dev -- cargo test
$ ortam exec dev --cwd /srv/app --env CI=1 --timeout 600 -- ./run.sh
$ echo 'select 1' | ortam exec dev --stdin -- psql
$ ortam exec dev --detach -- ./long-job.sh        # prints the Execution's id
$ ortam logs --follow <execution>
```

| `exec` option | Effect |
|---|---|
| `--detach`, `-d` | Prints the Execution's id and returns. Follow it with `ortam logs` and `ortam exec-status`. |
| `--stdin` | Passes standard input to the command. `ortam` reads it to its end (at most 1 MiB) before the command starts, so you cannot type input to a running command. |
| `--cwd <dir>` | The directory to run in. |
| `--env`, `-e <NAME=VALUE>` | Sets an environment variable; may be repeated. |
| `--timeout <seconds>` | Ends the command after this many seconds. |

The command runs as given, without a shell; use `sh -c '…'` for shell syntax. Options of `exec`
are read up to the command's first word, and none after it. A Stopped Sandbox is started first.

While the command runs, `ortam` keeps one request open that the API answers as soon as there is
output or the command has ended. A quiet command costs two requests every 30 seconds: that
read, and a read of the Execution's status. When an
answer comes back empty at once (the API holds no more such requests just now), `ortam` pauses
before it asks again: 100 ms at first, doubling up to a second.

With `--json`, the output is not shown live. At the end, `ortam` prints one object: the
Execution's status, with `stdout` and `stderr` added. Lines such as `ortam: cancelling the
Execution` still go to stderr as plain text.

### Exit codes

`exec` and `logs --follow` exit with the command's own exit code. When there is none, or `ortam` stopped first:

| Exit code | Meaning |
|---|---|
| 124 | The Execution ran into `--timeout`. |
| 125 | `ortam` itself failed: not logged in, an API error, the Sandbox was not found, `exec`'s output was closed (`ortam exec dev -- yes \| head`, which cancels the Execution), or a signal ended one of its waits. The command may not have run; when it may be running all the same, the error says so. |
| 126 | The Execution ended without an exit code it can pass on: a signal killed the command, its Sandbox was stopped or lost under it, the command ran out of memory or could not be launched, or Ortam does not know how it ended. |
| 130 | The Execution was cancelled, and `ortam` waited for its end. |

`exec --detach` exits 0 once it has printed the Execution's id; a signal before that cancels the Execution, as without `--detach`. `logs --follow` exits 0 when its output is closed; Ctrl-C ends it at once, by the signal itself, and leaves the Execution running.

`ortam ssh` runs the system's `ssh` in its own place, so it exits with `ssh`'s exit code: the
remote command's code, or 255 when `ssh` itself fails. It exits 1 when it fails before it runs
`ssh`, for example when the Sandbox is not found.

Ctrl-C or SIGTERM at the hidden `API key:` prompt of `ortam login` exits 130.

Every other command exits 0 on success and 1 on failure. A wrong command line exits 2, and its error is plain text also with `--json`.

### What `--json` prints

Most commands print the API's answer. These differ:

- `login` prints `api_url`, `key_id`, `key_name`, `key_kind`, `key_file` and `config_file`.
- `status` prints `api_url`, `key_id`, `key_name` and `key_kind`.
- `create` prints `id`, `name`, `state`, `size`, `vcpus`, `ram_mib`, `disk_gib`, `protected`,
  `isolated`, `idle_stop_secs` and `ssh_host`, not the whole Sandbox.
- `ls` and `snapshot ls` print every page as one list, `{"sandboxes": [...]}` or `{"snapshots": [...]}`, without `next_after`.
- `logs` without `--follow` prints `{"id": …, "stdout": …, "stderr": …}`.
- `exec` and `logs --follow` print the Execution's status with `stdout` and `stderr` added.
  `exec --detach` prints the API's answer to the launch, without `stdout` and `stderr`.
- `ssh-config` prints `config`, `known_hosts`, `identity`, `include_line` and `included`.
- `ssh` runs `ssh` and prints no JSON.

Notes that `ortam` writes on stderr, such as `ortam: dev was Lost; it started from its own
disk, with everything on it` or `ortam: cancelling the Execution`, stay plain text. An error
carries the API's status in `http_status` when an answer of the API caused it. An error that
`ortam` itself writes carries `"http_status": null`, for example: not logged in, no Sandbox of
that name (a Sandbox id that does not exist gives the API's `404`), a protected Sandbox at `rm`,
a Lost Sandbox that `start`, `ssh` or `exec` will not roll back, and a key or address that `login` found
wrong.

### Cancelling and lost answers

Ctrl-C, SIGTERM, or the terminal closing cancels the Execution, and `ortam` waits until it has
ended; a second Ctrl-C stops the wait. Closing the output also cancels the Execution
(`ortam exec dev -- yes | head`).

When `exec` cannot learn whether the command was launched (no answer came to a try that may have
arrived, or the API answered `500`, `502` or `504`), the error says that the command may be
running, also when later tries were refused.

When the Execution has finished but the end of its output cannot be read, the exit code is still
the Execution's, and a line on stderr says that output is missing; with `--json`, `output_error`
does.

Once the command is launched, `exec` and `logs --follow` keep following it for a minute while the
API cannot be reached or answers with a `5xx` error, and a cancel keeps trying as long. Sending the
launch itself is retried as under [Retries](#retries). When following gives up, the error names the
Execution, which may still be running: `ortam logs --follow <execution>` follows it again. When a
cancel gives up, the error says so and names `ortam exec-status <execution>`.

## Retries

Every command that changes something (`create`, `start`, `stop`, `rm`, `exec`, `snapshot create`,
`rename` and the others) sends its request with an `Idempotency-Key` made for that one request.
The API answers a repeat of a request that succeeded with the first answer, and never creates an
object or launches a command twice under one key. So a `create` whose answer was lost still makes
one Sandbox and prints it, and an `exec` launches its command at most once. A change such as
`start` or `stop` can run again on a retry; the contract says when, under
[Safe retries with `Idempotency-Key`](contract.md#safe-retries-with-idempotency-key). Reads are
sent once. `--verbose` shows every try.

`ortam` sends the same request again, under the same key, in these cases:

- **No answer came** (the connection could not be made, broke, or timed out), or the API answered
  `503` without `Retry-After`: up to three more times, after 0.5, 1 and 2 seconds.
- **The API answered `503` with `Retry-After`:** the request cannot be served right now
  ([why](contract.md#what-each-state-accepts)). `ortam` prints `ortam: waiting: <the API's
  reason> (asking again in <N> s)` once on stderr (not with `--json`) and asks again after that
  many seconds. The reason is the API's text; [Errors](contract.md#errors) says which texts an
  organization key gets. It keeps
  doing so for up to 10 minutes from the first such answer; a wait that would end later is cut
  short for one last try at 10 minutes. Then it stops with the API's reason and how long it
  waited. An answer that alone asks for more than 10 minutes stops it at once. In `ortam exec`,
  Ctrl-C ends the wait, and the command is not launched after it. When an earlier try may have
  reached the API, the command may be running already, so `ortam` still asks for its answer, to
  cancel it.
- **The API says an earlier try is still running** (`409` with `Retry-After`; a start can take
  minutes): `ortam` asks again after the `Retry-After` time, from 1 to 10 seconds (the API sends
  1), until the result is there.

All tries of one change together get 11 minutes, and 71 minutes for one that may start a
Sandbox (`start`, `create`, `exec`, `ssh`), which the API answers when the Sandbox runs, or that
saves its disk (`stop`, `snapshot`, `quarantine promote`), which it answers when the disk is
saved; either can take up to an hour. The waits that a `503` with `Retry-After` asked for are
not counted.

## SSH

`ortam ssh <sandbox>` and `ssh <name>.ortam` both use your own OpenSSH and your own key: the first
of `~/.ssh/id_ed25519`, `id_ecdsa` and `id_rsa`, or the key given with `--identity`. `ortam`
reads only the `.pub` file. With no key, `ortam ssh` at a terminal offers to run `ssh-keygen`;
nothing is generated without your yes, and never when there is no terminal.

Before each connection, `ortam` looks the Sandbox up and then:

1. adds your public key to the Sandbox's SSH access list if it is not there under any `user_id`,
   under your login name (`$USER`) as `user_id`. Only that key is added; the list is not rewritten, so keys that
   others add at the same moment stay;
2. starts the Sandbox if it is Stopped, and waits up to 71 minutes for a start that is under way;
3. tells OpenSSH where to connect: the server that runs the Sandbox, as user `<Sandbox id>`.

OpenSSH then connects to that server itself and verifies it with the cluster's SSH host CA,
which the lookup writes to `~/.config/ortam/ssh/known_hosts` each time. `StrictHostKeyChecking`
is `yes`: a server without a valid certificate for its address is refused, and you are never
asked to trust a key.

### The configuration `ssh-config` writes

`~/.config/ortam/ssh/config`:

```text
# Written by `ortam ssh-config`. Changes are overwritten.
# Connect to a Sandbox with: ssh <name>.ortam

Match host "*.ortam,!*'*" exec "/usr/local/bin/ortam ssh-resolve --ssh-dir /home/you/.config/ortam/ssh --identity /home/you/.ssh/id_ed25519.pub '%n'"
  Include /home/you/.config/ortam/ssh/hosts/*

Host *.ortam
  IdentityFile /home/you/.ssh/id_ed25519
  IdentitiesOnly yes
  UserKnownHostsFile /home/you/.config/ortam/ssh/known_hosts
  StrictHostKeyChecking yes
```

`~/.config/ortam/ssh/known_hosts` holds a comment line and one line, `@cert-authority *
<the cluster's SSH host CA key>`. OpenSSH still accepts a certificate only when it names the server address the lookup gave
it.

`~/.ssh/config` needs one line at the top, before any `Host` or `Match`:
`Include /home/you/.config/ortam/ssh/config`. `ortam ssh-config` prints it; `--write` adds it.

The configuration does not list Sandboxes. For any host named `<name>.ortam` or `<id>.ortam`,
OpenSSH first runs `ortam ssh-resolve` (a hidden command), which does the three steps above and
writes a block for that host into `hosts/`:

```text
Host dev.ortam
  HostName <server address>
  Port <SSH port>
  User <Sandbox id>
```

When the lookup fails, OpenSSH skips the `Include`, so an old block is never used unchecked. A
Sandbox created a moment ago, by someone else, or moved to another server is reached at the first
try. `scp`, `rsync` and VS Code Remote-SSH work the same way; in VS Code, type `<name>.ortam` as
the host.

Things to know:

- The lookup runs whenever OpenSSH reads the configuration for a `*.ortam` host, also for
  `ssh -G <name>.ortam`. It can start a Stopped Sandbox.
- Run `ortam ssh-config` again after you move the `ortam` binary or your SSH key. Neither path,
  nor the path of `~/.config/ortam`, may hold a quote, a backslash or a line break, and the path
  of `~/.config/ortam` may not hold a `%`.
- A file in `hosts/` that no connection has renewed for 30 days is removed.
- The host name you type reaches a shell on your machine. OpenSSH 9.6 and later, and older
  versions with the fix for CVE-2023-51385 (which distributions ship), refuse names with shell
  characters. For other versions, the configuration quotes the name and leaves out names with a
  single quote.

### Lost Sandboxes

`ortam ssh`, plain `ssh <name>.ortam` and `ortam start` follow the API's rule for a Lost Sandbox
([contract](contract.md#a-lost-sandbox-is-rolled-back-only-when-asked)):

- When the Sandbox's own disk is intact on its server, nothing is lost. These commands start it
  from that disk, as they start a Stopped one, and say `dev was Lost; it started from its own
  disk, with everything on it`.
- When starting it would bring it back as it was last saved, these commands stop with an
  explanation instead:

  ```console
  $ ortam ssh dev
  ortam: dev is Lost: its server failed. `ortam start dev --recover` brings it back as it was saved at 2026-12-01T10:00:00Z; later changes are gone
  ```

  `ortam start <sandbox> --recover` recovers it and says what it came back from. With
  `--recover`, a Sandbox that is not Lost just starts.

`ortam exec` follows the same rule. It starts a Lost Sandbox from its own intact disk without a
word about it. When starting it would roll the Sandbox back, it runs nothing and stops with the
same explanation as `ortam ssh`.

## Errors

| The API said | `ortam` says |
|---|---|
| `401` | the API key was refused; run `ortam login` |
| `403` | not allowed with this API key: … |
| `404` | the API's message; for "not found", with "(nothing with that id in your organization)" |
| `429` | too many failed attempts; retry in N s, or retry later when the API sent no `Retry-After` |
| `5xx` | the API's message, the status, and to retry and run `ortam status` if it keeps failing |
| anything else | the API's own message |

`ortam login` says it in its own words: for a `401`, that the API refused the key and to check
the key and the address; for a `404`, that the address does not answer as an Ortam API.
