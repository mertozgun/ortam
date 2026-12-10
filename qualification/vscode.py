"""Item E's VS Code part, without a person: exp33's driver (spike/exp33_workloads/vscode_driver.py)
uses a VS Code window from this computer, as a person would, while the window's server, its
extension host and rust-analyzer run in the Sandbox, as they do for a desktop VS Code over
Remote-SSH.

    run(cluster, name, run_dir, python=<Playwright's Python>) -> {CHECKLIST name: True, False or None}

The Sandbox gets ripgrep and the Rust toolchain at exp33's versions, and VS Code's server at exp33's
commit with rust-analyzer. The server listens on the Sandbox's 127.0.0.1 only and asks for a
connection token, which is made in the Sandbox, read over SSH into this process's memory and
handed to the browsers on their input: never on a command line, in run.log or a receipt. This
computer reaches the server through `ssh -N -L` to `<name>.ortam` with the configuration
`ortam ssh-config` writes, the way VS Code Remote-SSH connects.

Two browsers, both Playwright's Chromium on this computer:
- the driver, unchanged, on the ripgrep folder: open it, open a file, go to a definition, type a
  line and save, again and again, then leave the window open;
- a second, empty window (so no second rust-analyzer starts) that opens VS Code's terminal and
  types there a command that writes a nonce, then `cargo build`, each into a file the Sandbox
  keeps. What the terminal did is read from those files, not from the screen.

`e_agent_task` is not scripted: an agent CLI logged in needs the operator's credentials, which
this code does not handle. It is None, for the person to answer.

Run with the Python of a virtual environment that has Playwright and its Chromium (`python=`):
    python3 -m venv ~/.ortam-qual/pw
    ~/.ortam-qual/pw/bin/pip install playwright==1.65.3
    ~/.ortam-qual/pw/bin/python -m playwright install chromium

What the driver and the terminal window print goes to `run_dir`, with the token taken out;
`answers` reduces it to yes or no.
"""

import json
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from common import REPO, Stop, q, wait_until

DRIVER = REPO / "spike" / "exp33_workloads" / "vscode_driver.py"
# exp33's versions (spike/exp33_real_use.py, spike/exp33_workloads/work.sh).
VSCODE_COMMIT = "fd90a6deb021003d28f232fd2199a70348aa3d28"
VSCODE_SHA256 = "189fa59b447fdea26f9764fb6511ef173ce512046eb15d38f3651f1c5715c306"
EXTENSIONS = ("rust-lang.rust-analyzer",)
RUST = "1.100.1"
RIPGREP = "15.2.0"
FOLDER = "/home/developer/src/ripgrep"
FILE, SYMBOL = "crates/core/main.rs", "HiArgs"
STATE = "/home/developer/.qual-vscode"
SERVER = "/home/developer/.vscode-server/bin"
PORT = 8123
SCRIPTED = ("e_connected", "e_opened_workspace", "e_edited_saved", "e_terminal", "e_language_server",
            "e_build_ran", "e_stayed_connected")
NOT_SCRIPTED = ("e_agent_task",)

# VS Code in a browser takes its keys from the user agent: on a Mac's it opens Quick Open with
# Cmd+P, and the driver, written for Linux, presses Control+P. Both windows say they run on Linux.
LINUX_UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/140.0 Safari/537.36")

# Runs the driver unchanged, with the token from its input in its arguments, so that the token
# is on no command line, and with the Linux user agent.
LAUNCH = f"""import runpy, sys
from playwright.sync_api import Browser
new_context = Browser.new_context
Browser.new_context = lambda self, **kw: new_context(self, **{{"user_agent": {LINUX_UA!r}, **kw}})
token = sys.stdin.readline().strip()
path, url, *rest = sys.argv[1:]
sys.argv = [path, url, token, *rest]
runpy.run_path(path, run_name="__main__")
"""

SETUP = f"""
mkdir -p ~/src {STATE} {SERVER}
chmod 700 {STATE}
[ -d {FOLDER} ] || git clone -q --branch {RIPGREP} https://github.com/BurntSushi/ripgrep {FOLDER}
[ -x ~/.cargo/bin/cargo ] || curl -fsSL https://static.rust-lang.org/rustup/rustup-init.sh | sh -s -- -y -q --profile minimal --default-toolchain {RUST} -c rust-src
if [ ! -x {SERVER}/bin/code-server ]; then
  curl -fsSLo /tmp/vs.tgz https://update.code.visualstudio.com/commit:{VSCODE_COMMIT}/server-linux-x64-web/stable
  echo '{VSCODE_SHA256}  /tmp/vs.tgz' | sha256sum -c >/dev/null
  tar -xzf /tmp/vs.tgz -C {SERVER} --strip-components 1
  rm /tmp/vs.tgz
fi
mkdir -p ~/.vscode-server/data/Machine
echo '{{"security.workspace.trust.enabled":false}}' > ~/.vscode-server/data/Machine/settings.json
{SERVER}/bin/code-server --accept-server-license-terms --server-data-dir ~/.vscode-server {' '.join(f'--install-extension {e}' for e in EXTENSIONS)} >/dev/null
rm -f {STATE}/terminal {STATE}/build-exit {STATE}/build.log
(umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \\n' > {STATE}/token)
PATH="$HOME/.cargo/bin:$PATH" setsid -f {SERVER}/bin/code-server --start-server --accept-server-license-terms --server-data-dir ~/.vscode-server \
  --host 127.0.0.1 --port {PORT} --connection-token-file {STATE}/token >{STATE}/server.log 2>&1 </dev/null
for i in $(seq 60); do curl -s -o /dev/null http://127.0.0.1:{PORT}/ && exit 0; sleep 1; done
exit 1
"""

# The server's session; `[f]` keeps pgrep from finding the shell that runs this.
STOP_SERVER = (f"pid=$(pgrep -of -- '--connection-token-[f]ile' || true); "
               f"[ -z \"$pid\" ] || pkill -s \"$pid\" || true; rm -f {STATE}/token")


def answers(driver_lines, *, folder, file, saved_on_disk, nonce, terminal_said, build_exit, driver_exit, tunnel_alive):
    """One answer per CHECKLIST name from what the driver printed and what the Sandbox holds:
    True or False where scripted, None for the person. `e_stayed_connected` is the SSH connection
    staying up and the driver seeing no failed or hung window; VS Code's own reconnecting notice
    over a connection that stayed up is not looked for."""
    events = []
    garbled = False
    for line in driver_lines:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            garbled = garbled or bool(line.strip())
            continue
        if isinstance(event, dict):
            events.append(event)
        else:
            garbled = True
    by = lambda action: [e for e in events if e.get("action") == action]
    opened = [e for e in by("open_folder") if e.get("folder") == folder]
    trusted = any(e.get("state") in ("trusted", "trusted now") for e in by("trust"))
    name = file.rsplit("/", 1)[-1]
    tab = any(isinstance(e.get("tab"), str) and e["tab"].startswith(name) for e in by("open_file"))
    trouble = bool(by("failed") or by("hung")) or garbled
    return {
        "e_connected": bool(opened),
        "e_opened_workspace": bool(opened) and trusted and tab,
        "e_edited_saved": bool(by("edit")) and saved_on_disk,
        "e_terminal": terminal_said == nonce,
        "e_language_server": any(e.get("moved") is True for e in by("definition")),
        "e_agent_task": None,
        "e_build_ran": build_exit == 0,
        "e_stayed_connected": bool(opened) and bool(by("closed")) and not trouble and driver_exit == 0 and tunnel_alive,
    }


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def reachable(url):
    """The server answers at `url` (with or without the token it asks for)."""
    try:
        urllib.request.urlopen(url, timeout=5).close()
        return True
    except urllib.error.HTTPError:
        return True
    except (urllib.error.URLError, OSError):
        return False


class Browser:
    """A browser process, `python` with `argv`, the token on its input. Its output and its errors
    go, token taken out, to `out` and `err`; the output is also kept in `lines`."""

    def __init__(self, python, argv, token, out, err):
        self.token, self.lines = token, []
        self.proc = subprocess.Popen([str(python), *argv], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, encoding="utf-8", errors="replace")
        self.proc.stdin.write(token + "\n")
        self.proc.stdin.flush()
        self.threads = [threading.Thread(target=self.copy, args=(stream, path, keep), daemon=True)
                        for stream, path, keep in ((self.proc.stdout, out, self.lines), (self.proc.stderr, err, []))]
        for thread in self.threads:
            thread.start()

    def copy(self, stream, path, keep):
        with stream, open(path, "w") as f:
            for line in stream:
                line = re.sub(r"(?<=tkn=)[0-9A-Za-z_-]+", "<token>", line.replace(self.token, "<token>"))
                keep.append(line)
                f.write(line)
                f.flush()

    def said(self, action):
        return any(f'"action": "{action}"' in line for line in self.lines)

    def end(self, timeout):
        """Closes its input (the terminal window then closes) and waits; the exit status."""
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        for thread in self.threads:
            thread.join(timeout=10)
        return self.proc.returncode


def browse(python, url, token, run_dir, *, folder=FOLDER, file=FILE, symbol=SYMBOL, seconds=600, looking=60,
           read=None, state=STATE, cargo="~/.cargo/bin/cargo", wait_terminal=60, wait_build=1500):
    """The two browsers against a server at `url`. `read(path)` returns a file of the machine the
    server runs on, or None. Returns answers' arguments, all but `tunnel_alive`."""
    shots = run_dir / "e-vscode-shots"
    shots.mkdir(parents=True, exist_ok=True)
    nonce = secrets.token_hex(8)
    command = f"echo {nonce} > {state}/terminal; cd {folder} && {cargo} build > {state}/build.log 2>&1; echo $? > {state}/build-exit"
    started = []
    try:
        driver = Browser(python, ["-I", "-c", LAUNCH, str(DRIVER), url, str(shots), str(seconds), str(looking), folder, file, symbol],
                         token, run_dir / "e-vscode-driver.jsonl", run_dir / "e-vscode-driver.err")
        started.append(driver)
        # The terminal and the build once the editor is in use: the language server has indexed.
        wait_until("the driver's first edit", lambda: driver.said("edit") or driver.said("failed") or driver.proc.poll() is not None,
                   timeout=900, interval=2)
        window = Browser(python, [str(Path(__file__).resolve()), "terminal", url, str(shots), command],
                         token, run_dir / "e-vscode-terminal.jsonl", run_dir / "e-vscode-terminal.err")
        started.append(window)
        # The second window opens, loads over the tunnel and types its command before the wait.
        wait_until("the terminal window to type", lambda: window.said("typed") or window.said("failed")
                   or window.proc.poll() is not None, timeout=420, interval=2)
        said = poll(lambda: read(f"{state}/terminal"), wait_terminal)
        build = poll(lambda: read(f"{state}/build-exit"), wait_build) if said else None
        window.end(timeout=60)
        driver_exit = driver.end(timeout=seconds + looking + 900)
    finally:
        for browser in started:
            if browser.proc.poll() is None:
                browser.proc.kill()
                browser.proc.wait()
    return {"driver_lines": driver.lines, "folder": folder, "file": file, "nonce": nonce,
            "terminal_said": (said or "").strip(), "build_exit": int(build) if build and build.strip().isdigit() else None,
            "driver_exit": driver_exit}


def poll(read, timeout, interval=5):
    deadline = time.monotonic() + timeout
    while True:
        found = read()
        if found:
            return found
        if time.monotonic() >= deadline:
            return None
        time.sleep(interval)


def run(cluster, name, run_dir, *, python=sys.executable, seconds=600, looking=60):
    """Item E's VS Code part in the running Sandbox `name` of `cluster`; what it printed goes to
    `run_dir`. Returns {CHECKLIST name: True, False, or None where a person answers}."""
    run_dir = Path(run_dir)
    began = time.time()
    try:
        cluster.sh(name, SETUP, timeout=1800)
        seen, alive = connect_and_browse(cluster, name, run_dir, python, seconds, looking)
        saved = saved_since(cluster.sh(name, f"tail -n1 {q(FOLDER + '/' + FILE)}"), began)
    finally:
        try:
            cluster.sh(name, STOP_SERVER)
        except Stop as e:
            cluster.inv.log(f"{name}: stopping VS Code's server: {e}")
    cluster.inv.log(f"{name}: VS Code driver exit {seen['driver_exit']}, terminal {'ran' if seen['terminal_said'] else 'not seen'}, "
                    f"build exit {seen['build_exit']}, tunnel {'up' if alive else 'ended'}, saved {saved}")
    return answers(saved_on_disk=saved, tunnel_alive=alive, **seen)


def saved_since(last_line, began):
    """The file's last line is one the driver typed and saved after `began`: `// exp33 <round>
    <time on this computer>`."""
    words = last_line.split()
    return len(words) == 4 and words[1] == "exp33" and words[3].isdigit() and int(words[3]) >= began


def connect_and_browse(cluster, name, run_dir, python, seconds, looking):
    """The tunnel and both browsers; (browse's facts, whether the tunnel stayed up)."""
    done = cluster.cli("--json", "ssh-config", "--identity", cluster.ssh_key)
    if done.returncode != 0:
        raise Stop("ortam ssh-config", "refused")
    config = json.loads(done.stdout)["config"]
    ssh = ["ssh", "-F", config, "-o", "BatchMode=yes", "-o", "ServerAliveInterval=15"]
    got = subprocess.run([*ssh, f"{name}.ortam", f"cat {STATE}/token"], env=cluster.env, capture_output=True, encoding="utf-8", errors="replace",
                         stdin=subprocess.DEVNULL, timeout=300)
    token = got.stdout.strip()
    if got.returncode != 0 or len(token) != 64:
        raise Stop(f"ssh {name}.ortam: exit {got.returncode}, no token", "command_failed")
    port = free_port()
    url = f"http://127.0.0.1:{port}"
    with open(run_dir / "e-vscode-tunnel.log", "w") as log:
        tunnel = subprocess.Popen([*ssh, "-N", "-o", "ExitOnForwardFailure=yes", "-L", f"127.0.0.1:{port}:127.0.0.1:{PORT}", f"{name}.ortam"],
                                  env=cluster.env, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
    try:
        wait_until("the tunnel to VS Code's server", lambda: tunnel.poll() is not None or reachable(url), timeout=120, interval=2)
        if tunnel.poll() is not None:
            raise Stop("the SSH tunnel to VS Code's server ended", "command_failed")

        def read(path):
            out = cluster.sh(name, f"cat {q(path)} 2>/dev/null || true")
            return out or None

        seen = browse(python, url, token, run_dir, seconds=seconds, looking=looking, read=read)
        alive = tunnel.poll() is None
    finally:
        tunnel.terminate()
        try:
            tunnel.wait(timeout=10)
        except subprocess.TimeoutExpired:
            tunnel.kill()
    return seen, alive


def terminal_window(url, shots, command):
    """The second window: VS Code with no folder, its terminal, `command` typed there. Stays
    open until its input closes."""
    from playwright.sync_api import sync_playwright

    token = sys.stdin.readline().strip()

    def say(**what):
        print(json.dumps({"t": round(time.time(), 1), **what}), flush=True)

    with sync_playwright() as p:
        browser = p.chromium.launch(args=["--no-sandbox", "--disable-dev-shm-usage"])
        page = browser.new_context(viewport={"width": 1400, "height": 900}, user_agent=LINUX_UA).new_page()
        page.on("dialog", lambda dialog: dialog.accept())
        try:
            page.goto(f"{url}/?tkn={token}&ew=true", timeout=120000)
            page.wait_for_selector(".monaco-workbench", timeout=120000)
            page.wait_for_timeout(4000)
            say(action="window")
            page.keyboard.press("F1")
            page.wait_for_selector(".quick-input-widget input", timeout=15000)
            page.keyboard.type("Terminal: Create New Terminal", delay=20)
            page.wait_for_timeout(1500)
            page.keyboard.press("Enter")
            page.wait_for_selector(".terminal-wrapper .xterm", timeout=60000)
            page.wait_for_timeout(5000)
            page.click(".terminal-wrapper .xterm")
            page.keyboard.type(command, delay=20)
            page.keyboard.press("Enter")
            say(action="typed")
            page.wait_for_timeout(3000)
            page.screenshot(path=f"{shots}/terminal.png", timeout=10000)
        except Exception as e:
            say(action="failed", error=str(e)[:300])
        sys.stdin.read()
        page.screenshot(path=f"{shots}/terminal-end.png", timeout=10000)
        say(action="closed")
        browser.close()


if __name__ == "__main__" and sys.argv[1:2] == ["terminal"]:
    terminal_window(*sys.argv[2:5])
