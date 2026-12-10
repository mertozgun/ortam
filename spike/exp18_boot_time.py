"""exp18: how long a Sandbox takes to boot, as the node measures it (`boot_ms`: from launching
the VM to the guest agent's first answer). One Sandbox, one first boot and N warm Starts.
Run before and after a change to what Sandboxes boot and compare the receipts.

  python3 spike/exp18_boot_time.py --git-commit <sha> [--label kernel-artifact] [--kernel-abi 6.8.0-149]
"""

import argparse
import statistics

import lab_stack
from lab_stack import Stack, run_cmd


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--git-commit", required=True)
    ap.add_argument("--label", default="")
    ap.add_argument("--starts", type=int, default=20)
    ap.add_argument("--kernel-abi", default=None, help="boot this Ubuntu kernel instead of the pinned one, for example 6.8.0-149")
    args = ap.parse_args()
    with Stack(args.git_commit, control_args=["--idle-stop-default-secs", "0"], kernel_abi=args.kernel_abi) as stack:
        sbx = stack.create("boot-time")
        first = stack.start(sbx)
        _, guest_kernel = stack.sh(sbx, "uname -r")
        _, modules = stack.sh(sbx, "sudo modprobe wireguard && lsmod | grep -c '^wireguard'; findmnt -no OPTIONS /lib/modules | cut -d, -f1")
        warm = []
        for _ in range(args.starts):
            stack.stop(sbx)
            warm.append(stack.start(sbx)["boot_ms"])
        report = {
            "experiment": "exp18-boot-time",
            "git_commit": args.git_commit,
            "label": args.label,
            "host_kernel": run_cmd(["uname", "-r"]).stdout.strip(),
            "guest_kernel": guest_kernel.strip(),
            "kernel_artifact": stack.kernel["version"],
            "guest_loaded_a_module__modules_mount": modules.split(),
            "first_boot_ms": first["boot_ms"],
            "warm_boot_ms": warm,
            "warm_boot_ms_median": statistics.median(warm),
            "warm_boot_ms_min_max": [min(warm), max(warm)],
        }
        lab_stack.write_receipt(f"exp18-boot-time{'-' + args.label if args.label else ''}", args.git_commit, report)
        print(report)


if __name__ == "__main__":
    main()
