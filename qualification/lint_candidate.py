#!/usr/bin/env python3
"""The release candidate's lints, before any bare-metal item of the release checklist: the
clippy commands of ci.yml's `msrv` job, read from the candidate's ci.yml, with the Rust version
that job pins and the environment ci.yml gives them (so that a new Rust release brings no new
lints; newest-stable clippy is not a gate, and CI checks no formatting, CONTRIBUTING.md). v0.1.1
found a clippy failure after its qualification, which cost the candidates after it
(docs/releases/v0.1.1.md).

    lint_candidate.py <commit> --host root@<host>

ci.yml is read with Ruby's YAML parser (Psych, in Ruby's standard library on macOS and Ubuntu):
whatever in the job it cannot reproduce exactly is refused rather than left out. Runs as root on a Linux
server (a lab server: the workspace does not build on macOS), installing the build tools and rustup
there if missing, in a fresh `git
archive` of the commit with a target directory of its own, all removed afterwards. Prints each
step's result; exit 0 only when every step passed.
"""

import argparse
import json
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# ci.yml as JSON, through Ruby's YAML parser, every scalar as its text. A plain scalar keeps it when
# YAML 1.1 (Ruby) and 1.2 (GitHub) read it alike: a decimal integer written as one (0, 42), or text
# that does not start like a number, a date or .inf (a digit, + - . ~) and is no boolean or null
# word of either; any other is marked AMBIGUOUS (010, 0o10, 1.5e3, -1, yes, on, null, a date).
# Quoted and block scalars are text in both. A tag or an alias stops the reading.
AMBIGUOUS = "\u0000ambiguous:"
TO_JSON = r'''
require "yaml"; require "json"
WORDS = %w[y n yes no on off true false null]
def conv(n)
  raise "a tag" if n.respond_to?(:tag) && n.tag
  case n
  when Psych::Nodes::Document then conv(n.root)
  when Psych::Nodes::Mapping then n.children.each_slice(2).to_h { |k, v| [conv(k), conv(v)] }
  when Psych::Nodes::Sequence then n.children.map { |c| conv(c) }
  when Psych::Nodes::Scalar
    v = n.value
    return v unless n.style == Psych::Nodes::Scalar::PLAIN
    return v if v =~ /\A(0|[1-9][0-9]*)\z/
    return v unless v.empty? || v =~ /\A[-+.0-9~]/ || WORDS.include?(v.downcase)
    "\u0000ambiguous:" + v
  else raise "an alias"
  end
end
print JSON.generate(conv(YAML.parse(STDIN.read)))
'''
STEP_KEYS = {"name", "uses", "with", "run", "env"}
COMMAND = re.compile(r"cargo clippy [A-Za-z0-9 ._=-]+")
# The steps a msrv job may have before its clippy commands, in this order: what they do is
# reproduced here (checkout: the archive; the toolchain: rustup with clippy) or has no effect on a
# lint (the cache, after the toolchain). It runs on the system of the lab servers.
RUNNER = "ubuntu-24.04"
CHECKOUT, TOOLCHAIN, CACHE = "actions/checkout@v4", "dtolnay/rust-toolchain", "Swatinem/rust-cache@v2"
# The env a step may set: Cargo's and rustc's own settings, but not those this script sets itself.
ENV_NAME = re.compile(r"(CARGO_[A-Z0-9_]+|RUSTFLAGS|RUSTDOCFLAGS)")
RESERVED_ENV = {"CARGO_TARGET_DIR", "CARGO_HOME"}


def parse_ci(text):
    done = subprocess.run(["ruby", "-e", TO_JSON], input=text, capture_output=True, text=True)
    if done.returncode != 0:
        raise ValueError("ci.yml could not be read as YAML")
    return json.loads(done.stdout)


def environment(*maps):
    """The env as a step sees it. Refused: a name outside ENV_NAME or one this script sets, a value
    GitHub would expand (`${{ }}`), one YAML 1.1 and 1.2 may read apart."""
    found = {}
    for m in maps:
        if m is None:
            continue
        if not isinstance(m, dict):
            raise ValueError("ci.yml: an env it cannot reproduce")
        for k, v in m.items():
            if not ENV_NAME.fullmatch(k) or k in RESERVED_ENV or not isinstance(v, str) or v.startswith(AMBIGUOUS) or "${{" in v:
                raise ValueError(f"ci.yml: an env it cannot reproduce: {k[:40]}")
            found[k] = v
    return found


def msrv_job(ci):
    """(the Rust version, [the clippy command lines, each with the env ci.yml gives it]) of the
    `msrv` job, in its order. The job must check out, set up one pinned toolchain with clippy,
    maybe restore the cache, and then only run plain `cargo clippy` commands; anything else (other
    actions or inputs, defaults, a container, shell, working-directory, if, continue-on-error, a
    step out of that order) is refused."""
    workflow = parse_ci(ci)
    try:
        return read_msrv(workflow)
    except (AttributeError, TypeError, KeyError) as e:
        raise ValueError(f"ci.yml's msrv job has a shape it cannot read ({type(e).__name__})") from None


def read_msrv(workflow):
    job = (workflow.get("jobs") or {}).get("msrv")
    if not isinstance(job, dict):
        raise ValueError("ci.yml has no msrv job")
    if "defaults" in workflow or set(job) - {"name", "runs-on", "timeout-minutes", "steps", "env"}:
        raise ValueError("ci.yml's msrv job has settings it cannot reproduce")
    if job.get("runs-on") != RUNNER:
        raise ValueError(f"ci.yml's msrv job runs on {str(job.get('runs-on'))[:40]}, not the lab servers' {RUNNER}")
    setup, versions, commands = [], [], []
    for step in job["steps"]:
        if not isinstance(step, dict) or set(step) - STEP_KEYS or ("uses" in step) == ("run" in step):
            raise ValueError(f"ci.yml's msrv job: a step it cannot reproduce: {sorted(step) if isinstance(step, dict) else step}")
        if "uses" in step:
            uses, inputs = step["uses"], step.get("with", {})
            action, _, version = uses.partition("@")
            if commands or "env" in step or not isinstance(inputs, dict):
                raise ValueError(f"ci.yml's msrv job: {uses} after a lint, or with an env or inputs it cannot reproduce")
            if action == TOOLCHAIN:
                if not re.fullmatch(r"[0-9]+\.[0-9]+(\.[0-9]+)?", version) or inputs != {"components": "clippy"}:
                    raise ValueError(f"ci.yml's msrv job: a toolchain other than a pinned version with clippy: {uses}")
                versions.append(version)
            elif uses not in (CHECKOUT, CACHE) or inputs:
                raise ValueError(f"ci.yml's msrv job: an action or input it cannot reproduce: {uses}")
            setup.append(TOOLCHAIN if action == TOOLCHAIN else uses)
            continue
        if "with" in step:
            raise ValueError("ci.yml's msrv job: a run step with inputs")
        run = step["run"]
        if not isinstance(run, str) or not COMMAND.fullmatch(run.strip()):
            raise ValueError(f"ci.yml's msrv job: a step that is not one plain cargo clippy command: {str(run)[:80]}")
        env = environment(workflow.get("env"), job.get("env"), step.get("env"))
        commands.append(" ".join(["env", *(shlex.quote(f"{k}={v}") for k, v in sorted(env.items())), run.strip()]))
    if setup not in ([CHECKOUT, TOOLCHAIN], [CHECKOUT, TOOLCHAIN, CACHE]) or not commands:
        raise ValueError("ci.yml's msrv job: not checkout, then one pinned toolchain, then cargo clippy commands")
    return versions[0], commands


# Run with bash on the server, the archive on its input; $1 the msrv job's Rust version, then its clippy commands.
REMOTE = r'''
set -uo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
msrv=$1
dir=$(mktemp -d /var/tmp/ortam-lint-XXXXXX) && [ -d "$dir" ] || { echo "STEP workdir failed"; exit 1; }
trap 'rm -rf "${dir:?}"' EXIT
mkdir "$dir/tree" && tar -x -C "$dir/tree" || { echo "STEP archive failed"; exit 1; }
# What install.md step 1 installs for a build: a server reinstalled for the qualification has none.
if ! command -v cc >/dev/null || ! command -v pkg-config >/dev/null || ! command -v curl >/dev/null; then
    { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq build-essential pkg-config curl; } >"$dir/apt.log" 2>&1 \
        || { tail -n 20 "$dir/apt.log"; echo "STEP build tools failed (run it as root)"; exit 1; }
fi
if ! command -v rustup >/dev/null; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none \
        >"$dir/rustup.log" 2>&1 || { tail -n 20 "$dir/rustup.log"; echo "STEP rustup failed"; exit 1; }
fi
rustup toolchain install "$msrv" --profile minimal -c clippy >"$dir/rustup.log" 2>&1 \
    || { tail -n 20 "$dir/rustup.log"; echo "STEP toolchains failed"; exit 1; }
# Cargo reads a config.toml in every directory above the tree, and in CARGO_HOME: none may change
# the lint here that does not on CI's runner. CARGO_HOME is one of its own below.
# Clippy reads a clippy.toml or .clippy.toml in the crate's directory and those above it.
for d in /var/tmp /var ""; do
    for f in "$d/.cargo/config" "$d/.cargo/config.toml" "$d/clippy.toml" "$d/.clippy.toml"; do
        if [ -e "$f" ]; then echo "STEP $f would apply: remove it"; exit 1; fi
    done
done
cd "$dir/tree"
failed=0
n=0
for command in "${@:2}"; do
    n=$((n + 1))
    # A line msrv_job built: env with its quoted settings, then ci.yml's plain words.
    if env -i HOME="$HOME" PATH="$PATH" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" CARGO_HOME="$dir/cargo" \
            CARGO_TARGET_DIR="$dir/target" RUSTUP_TOOLCHAIN="$msrv" bash -c "$command" >"$dir/step.log" 2>&1; then
        echo "STEP clippy $msrv, ci.yml msrv step $n ok"
    else
        tail -n 60 "$dir/step.log"; echo "STEP clippy $msrv, ci.yml msrv step $n failed"; failed=1
    fi
done
exit $failed
'''


def show(commit, path):
    return subprocess.run(["git", "-C", str(REPO), "show", f"{commit}:{path}"], capture_output=True, text=True, check=True).stdout


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("commit")
    parser.add_argument("--host", required=True, help="root@host of a Linux server")
    args = parser.parse_args(argv)
    commit = subprocess.run(["git", "-C", str(REPO), "rev-parse", "--verify", f"{args.commit}^{{commit}}"],
                            capture_output=True, text=True, check=True).stdout.strip()
    try:
        version, clippy = msrv_job(show(commit, ".github/workflows/ci.yml"))
    except ValueError as e:
        sys.exit(str(e))
    print(f"candidate {commit}, ci.yml msrv job: Rust {version}, {len(clippy)} clippy commands", flush=True)
    archive = subprocess.Popen(["git", "-C", str(REPO), "archive", "--format=tar", commit], stdout=subprocess.PIPE)
    with tempfile.TemporaryDirectory() as d:  # a lab server's host key changes at each reinstall
        done = subprocess.run(ssh_command(args.host, Path(d) / "known_hosts")
                              + [f"bash -c {shlex.quote(REMOTE)} _ {shlex.quote(version)} " + " ".join(shlex.quote(c) for c in clippy)],
                              stdin=archive.stdout)
    archive.stdout.close()
    archived = archive.wait()
    if done.returncode == 255:
        sys.exit(f"lint: SSH to {args.host} failed; nothing was checked")
    if done.returncode == 0 and archived != 0:
        sys.exit("git archive failed")
    print("lint: " + ("every step passed" if done.returncode == 0 else "REFUSED: a step failed (above)"))
    return 0 if done.returncode == 0 else 1


def ssh_command(host, known_hosts):
    return ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4",
            "-o", f"UserKnownHostsFile={known_hosts}", "-o", "StrictHostKeyChecking=accept-new", host]


if __name__ == "__main__":
    sys.exit(main())
