"""exp30: how fast `ortam-guest` moves bytes over SSH, and how fast it starts commands: what its C
library and its allocator can change (ADR 0023). One `small` Sandbox, disk limits and all.

  python3 spike/exp30_guest_throughput.py --git-commit <sha> --label <label> [--guest <a guest's path below target/>]
"""

import argparse
import statistics
import subprocess
import time
from pathlib import Path

import lab_stack
from lab_stack import API, SSH_PORT, STATE_ROOT, Stack, http_json, run_cmd

import exp14_vertical_slice_2node as slice

GIB = 1 << 30


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--git-commit", required=True)
    ap.add_argument("--label", required=True)
    ap.add_argument("--guest", default=None)
    args = ap.parse_args()
    if args.guest:
        slice.GUEST_BIN = slice.BIN_DIR.parent / args.guest
    with Stack(args.git_commit, control_args=["--idle-stop-default-secs", "0"]) as stack:
        sandbox = stack.create("throughput")
        key = STATE_ROOT / "exp30_key"
        run_cmd(["ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-f", str(key)])
        http_json("PUT", f"{API}/v1/sandboxes/{sandbox}/ssh-access", {"keys": [{"user_id": "exp30", "public_key": Path(f"{key}.pub").read_text().strip()}]})
        stack.start(sandbox)
        ssh = ["ssh", "-p", str(SSH_PORT), "-i", str(key), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
               "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", f"{sandbox}@127.0.0.1"]

        def seconds(run):
            began = time.monotonic()
            run()
            return time.monotonic() - began

        def down(sessions):
            running = [subprocess.Popen([*ssh, f"head -c {GIB} /dev/zero"], stdout=subprocess.DEVNULL) for _ in range(sessions)]
            assert [p.wait() for p in running] == [0] * sessions

        def up():
            with subprocess.Popen(["head", "-c", str(GIB), "/dev/zero"], stdout=subprocess.PIPE) as zeros:
                subprocess.run([*ssh, "cat >/dev/null"], stdin=zeros.stdout, check=True)

        def commands():
            for _ in range(20):
                subprocess.run([*ssh, "true"], check=True)

        mib_per_s = {
            "download_1_session": [round(1024 / seconds(lambda: down(1))) for _ in range(5)],
            "download_4_sessions_together": [round(4096 / seconds(lambda: down(4))) for _ in range(5)],
            "upload_1_session": [round(1024 / seconds(up)) for _ in range(5)],
        }
        report = {
            "experiment": "exp30-guest-throughput",
            "git_commit": args.git_commit,
            "label": args.label,
            "host_kernel": run_cmd(["uname", "-r"]).stdout.strip(),
            "base": stack.base_version,
            "guest": stack.sh(sandbox, "file -bL /run/ortam-guest/ortam-guest | cut -d, -f2,4,5; sha256sum /run/ortam-guest/ortam-guest | cut -c1-12")[1].split("\n")[:2],
            "mib_per_s": mib_per_s,
            "mib_per_s_median": {name: statistics.median(of) for name, of in mib_per_s.items()},
            "twenty_ssh_commands_s": [round(seconds(commands), 2) for _ in range(3)],
            "guest_rss_kib": int(stack.sh(sandbox, "awk '/VmRSS/ {print $2}' /proc/$(systemctl show -P MainPID ortam-guest)/status")[1]),
        }
    lab_stack.write_receipt(f"exp30-guest-throughput-{args.label}", args.git_commit, report)
    print(report)


if __name__ == "__main__":
    main()
