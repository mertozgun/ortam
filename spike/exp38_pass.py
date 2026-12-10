#!/usr/bin/env python3
"""exp38 G4: what a Cloud Hypervisor jail (crates/node/src/jail.rs properties) may send as passthrough ioctls to its own LV, compared with root.
READ COMMANDS ONLY (exp38_pass.c). The LV must be a single linear segment that is not the whole parent device. Lab host, root.
Cases: root on the LV, root on the raw NVMe namespace (positive control), the jail opening the LV itself, the jail with a read-write fd that root
opened. One JSON document."""
import json
import os
import subprocess
import sys

VG = os.environ.get("EXP42_VG", "x27vg")
BIN = os.environ.get("EXP38_BIN", "/tmp/exp38_pass")
UID = 70170  # a VM slot user of the host (ortam-vm170), as the node's jail uses


def sh(c, check=True):
    p = subprocess.run(c, shell=isinstance(c, str), capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(f"{c}: {p.stderr[-400:]}")
    return p.stdout.strip()


def jail(extra, cmd, lv):
    """the properties of the node's VM unit, except the paths that only a VM has"""
    props = [f"User={UID}", "NoNewPrivileges=yes", "CapabilityBoundingSet=", "AmbientCapabilities=", "UMask=0077", "PrivateDevices=yes", "DevicePolicy=closed", f"DeviceAllow={lv} rw", "PrivateNetwork=yes",
             "PrivateIPC=yes", "RestrictAddressFamilies=AF_UNIX", "RestrictNamespaces=yes", "ProtectProc=invisible", "ProcSubset=pid", "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes",
             "ProtectControlGroups=yes", "ProtectClock=yes", "ProtectHostname=yes", "LockPersonality=yes", "MemoryDenyWriteExecute=yes", "RestrictRealtime=yes", "RestrictSUIDSGID=yes", "KeyringMode=private",
             "SystemCallArchitectures=native", "SystemCallFilter=@system-service @sandbox", "SystemCallFilter=~@privileged @resources", "LimitCORE=0", f"BindPaths={lv}", f"BindReadOnlyPaths={BIN}"] + extra
    a = ["systemd-run", "--wait", "--pipe", "--collect", "-q"] + [f"--property={p}" for p in props] + cmd
    p = subprocess.run(a, capture_output=True, text=True)
    return p.stdout, p.stderr[-400:], p.returncode


REFUSED = ("EPERM", "EACCES", "ENOTTY", "EOPNOTSUPP", "ENOSYS", "ENODEV", "EINVAL")


def calls(r):
    return {k: v for k, v in r.items() if isinstance(v, dict) and "rc" in v}


def verdict(out):
    """a call counts only when root is answered on the same LV (its control); the jail passes when it is refused every such call and none of the six answers"""
    v = {"root_answered_on_lv": sorted(k for k, c in calls(out["root_on_lv"]).items() if c["rc"] == 0),
         "root_answered_on_raw_namespace": sorted(k for k, c in calls(out["root_on_raw_namespace"]).items() if c["rc"] == 0)}
    for who in ("jail_opens_the_lv", "jail_with_roots_fd"):
        c = calls(out[who])
        v[who] = {k: x.get("error") for k, x in c.items()}
        v[who + "_refused_where_root_answered"] = len(c) == 6 and bool(v["root_answered_on_lv"]) and all(c[k]["rc"] == -1 and c[k]["error"] in REFUSED for k in v["root_answered_on_lv"]) \
            and all(x["rc"] == -1 for x in c.values())
    return v


def main():
    out = {"kernel": os.uname().release}
    ns = sys.argv[1]  # the raw NVMe namespace, e.g. /dev/nvme1n1
    nsid = sys.argv[2]
    sh(["lvcreate", "-q", "-y", "-Wn", "-Zn", "-L", "64m", "-n", "exp38_pass", VG])
    lv = f"/dev/{VG}/exp38_pass"
    try:
        dm = os.path.realpath(lv)
        table = sh(["dmsetup", "table", f"{VG}-exp38_pass"]).split()
        out["lv_table"] = {"linear_targets": table.count("linear"), "start": int(table[4]), "segments": len(sh(["dmsetup", "table", f"{VG}-exp38_pass"]).splitlines())}
        assert out["lv_table"]["segments"] == 1 and out["lv_table"]["linear_targets"] == 1, out["lv_table"]
        os.chown(dm, UID, 6)
        out["root_on_lv"] = json.loads(sh([BIN, lv, nsid]))
        out["root_on_raw_namespace"] = json.loads(sh([BIN, ns, nsid]))
        o, e, rc = jail([], [BIN, lv, nsid], lv)
        out["jail_opens_the_lv"] = json.loads(o) if o.startswith("{") else {"stdout": o, "stderr": e, "rc": rc}
        # root opens the LV read-write and gives it to the jail as fd 3 (systemd OpenFile=)
        o, e, rc = jail(["OpenFile=" + dm + ":x"], [BIN, "fd:3", nsid], lv)
        out["jail_with_roots_fd"] = json.loads(o) if o.startswith("{") else {"stdout": o, "stderr": e, "rc": rc}
        out["verdict"] = verdict(out)
    finally:
        sh(["lvremove", "-q", "-f", f"{VG}/exp38_pass"], check=False)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
