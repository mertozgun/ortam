#!/usr/bin/env python3
"""exp39 G3: wiping a thick volume whose written part is 10 GiB in 64 KiB pieces (disjoint: 163,840 even granules of a 20 GiB LV), with 40 neighbours that
fsync: one whole-volume BLKDISCARD, then a read-back of the written ranges limited to 400 MB/s in 4 threads (exp39_wipe.c, where a short or failed
read is an error). A planted single byte after the discard must be found. The marker's conservation check runs over the discard and over
BLKZEROOUT. Lab host, root; LVs exp39_* in $EXP42_VG; the marker object in $EXP42_BIN. One JSON document."""
import json
import os
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
VG = os.environ.get("EXP42_VG", "x27vg")
W = "/var/tmp/exp39"
N = 163840
LVOPT = ["--config", "backup { backup = 0 archive = 0 } activation { monitoring = 0 }"]
now = time.monotonic


def sh(c, check=True, **k):
    p = subprocess.run(c, shell=isinstance(c, str), capture_output=True, text=True, **k)
    if check and p.returncode:
        raise RuntimeError(f"{c}: {p.stderr[-300:]}")
    return p.stdout.strip()


class Neighbours:
    def __init__(self):
        self.devs = []

    def create(self, n=40):
        for i in range(n):
            sh(["lvcreate", "-q", "-y", "-Wn", "-Zn", *LVOPT, "-L", "4g", "-n", f"exp39_n{i}", VG])
            self.devs.append(f"/dev/{VG}/exp39_n{i}")
        errors = []

        def fill(d):
            try:
                sh(f"dd if=/dev/urandom of={d} bs=4M count=1024 oflag=direct status=none")
            except Exception as e:
                errors.append(f"{d}: {e}")
        th = [threading.Thread(target=fill, args=(d,)) for d in self.devs]
        for k in range(0, n, 8):
            [t.start() for t in th[k:k + 8]]
            [t.join() for t in th[k:k + 8]]
        if errors:
            raise RuntimeError(f"neighbour fill failed: {errors}")

    def start(self):
        a = ["fio", "--direct=1", "--ioengine=io_uring", "--rw=randwrite", "--bs=4k", "--iodepth=1", "--rate_iops=200", "--fdatasync=16", "--runtime=3600", "--time_based", "--norandommap", "--group_reporting", "--thread", "--output-format=json"]
        for i, d in enumerate(self.devs):
            a += [f"--name=w{i}", f"--filename={d}"]
        self.p = subprocess.Popen(a, stdout=subprocess.PIPE, text=True)
        time.sleep(3)

    def stop(self):
        self.p.send_signal(2)
        t = self.p.communicate()[0]
        prefix = t[:t.index("{")].strip()
        j = json.loads(t[t.index("{"):])["jobs"][0]
        # fio exits 128 when it stops on the SIGINT sent above; the job's error field (the first error of the group) carries any I/O error
        if j["error"] or not (self.p.returncode == 0 or (self.p.returncode == 128 and "terminating on signal" in prefix)):
            raise RuntimeError(f"neighbour fio failed: exit {self.p.returncode}, error {j['error']}, {prefix[:200]}")
        w, s = j["write"]["clat_ns"], j["sync"]["lat_ns"]
        return {"write_p50_us": round(w["percentile"]["50.000000"] / 1e3), "write_p99_us": round(w["percentile"]["99.000000"] / 1e3), "fsync_p50_ms": round(s["percentile"]["50.000000"] / 1e6, 1),
                "fsync_p99_ms": round(s["percentile"]["99.000000"] / 1e6, 1), "fsync_p99_ns": s["percentile"]["99.000000"], "fsync_max_ms": round(s["max"] / 1e6, 1), "iops": round(j["write"]["iops"]),
                "fio_exit": self.p.returncode, "fio_error": j["error"], "fio_said": prefix[:200]}

    def close(self):
        for i in range(len(self.devs)):
            sh(["lvremove", "-q", "-f", *LVOPT, f"{VG}/exp39_n{i}"], check=False)


def main():
    os.makedirs(W, exist_ok=True)
    sh(f"gcc -O2 -pthread -o {W}/wipe {HERE}/exp39_wipe.c")
    import exp42_bpf
    out = {"host": os.uname().release, "drives": sh("lsblk -d -o NAME,MODEL,SIZE -n | grep nvme"), "granules": N, "rows": []}
    nb = None
    m = None
    try:
        sh(["lvcreate", "-q", "-y", "-Wn", "-Zn", *LVOPT, "-L", "20g", "-n", "exp39_d", VG])
        dev = f"/dev/{VG}/exp39_d"
        st = os.stat(dev)
        minor = os.minor(st.st_rdev)
        out["queue"] = {k: open(f"/sys/block/dm-{minor}/queue/{k}").read().strip() for k in ("discard_max_bytes", "write_zeroes_max_bytes")}
        pvs = sh(["lvs", "--noheadings", "-o", "devices", f"{VG}/exp39_d"]).split()
        out["under"] = []
        for pv in sorted({x.split("(")[0] for d in pvs for x in d.split(",")}):
            disk = sh(["lsblk", "-n", "-d", "-o", "PKNAME", pv]) or os.path.basename(pv)
            q = f"/sys/block/{disk}/queue"
            out["under"].append({"pv": pv, "disk": disk, "model": sh(["lsblk", "-n", "-d", "-o", "MODEL", f"/dev/{disk}"]),
                                 **{k: open(f"{q}/{k}").read().strip() for k in ("write_cache", "discard_max_bytes", "write_zeroes_max_bytes")}})
        words = (20 << 30) // 65536 // 64
        words = (words + 511) // 512 * 512
        m = exp42_bpf.Marker(words, os.environ.get("EXP42_BIN", "/tmp") + "/exp42_mark.bpf.o")
        m.attach(0, os.major(st.st_rdev), minor, 7, (20 << 30) // 65536)
        sect = lambda: sum(int(open(f"/sys/block/dm-{minor}/stat").read().split()[k]) for k in (6, 13))  # noqa: E731
        fd = os.open(dev, os.O_RDWR | os.O_DIRECT)
        # write path of the marker: zero ranges, discards (whole volume), each over exact bits
        for how in ("discard_whole", "zeroout_whole"):
            s0, k0 = sect(), m.counters(0)
            c0 = k0["sectors"]
            m.bits[0:words * 8 * 2] = bytes(words * 8 * 2)
            if how == "discard_whole":
                sh(f"blkdiscard -f {dev}")
            else:
                sh(f"blkdiscard -f -z {dev}")
            live = k0["gen"] & 1
            got = [sum(bin(b).count("1") for b in bytes(m.bits[g * words * 8:(g + 1) * words * 8])) for g in (0, 1)]
            k1 = m.counters(0)
            out[f"marker_{how}"] = {"device_sectors": sect() - s0, "program_sectors": k1["sectors"] - c0, "conserved": sect() - s0 == k1["sectors"] - c0, "granules_marked": got[live], "granules_marked_other_generation": got[1 - live],
                                    "granules_expected": (20 << 30) // 65536, "lost": k1["lost"] - k0["lost"], "write_zeroes_bios": k1["wz"] - k0["wz"], "discard_bios": k1["dis"] - k0["dis"]}
        os.close(fd)
        m.detach(minor)
        nb = Neighbours()
        nb.create()
        nb.start()
        time.sleep(20)
        out["neighbours_idle"] = nb.stop()
        for case in ("plain", "plant"):
            row = {"case": case}
            sh(f"{W}/wipe fill {dev} {N} 7")
            nb.start()
            t = now()
            sh(f"blkdiscard -f {dev}")
            row["discard_s"] = round(now() - t, 3)
            if case == "plant":
                sh(f"{W}/wipe plant {dev} {N - 1} 90")  # the last granule of the last written range
            t = now()
            p = subprocess.run([f"{W}/wipe", "check", dev, str(N), "400", "4"], capture_output=True, text=True)
            row["readback_s"] = round(now() - t, 2)
            row["result"] = json.loads(p.stdout) if p.stdout.startswith("{") else {"error": p.stderr[-200:]}
            row["neighbours"] = nb.stop()
            row["ok"] = row["result"].get("errors") == 0 and (row["result"].get("nonzero_bytes") == 0 if case == "plain" else row["result"].get("nonzero_bytes") == 1)
            out["rows"].append(row)
            print(row, file=sys.stderr, flush=True)
        # sensitivity of the read-back: without a discard the written data must be seen
        sh(f"{W}/wipe fill {dev} {N} 7")
        p = subprocess.run([f"{W}/wipe", "check", dev, str(N), "0", "16"], capture_output=True, text=True)
        out["control_not_wiped"] = json.loads(p.stdout)
        idle = out["neighbours_idle"]["fsync_p99_ns"]
        mk = [out[k] for k in ("marker_discard_whole", "marker_zeroout_whole")]
        out["gate"] = {"not_zero_bytes_0": out["rows"][0]["ok"], "planted_byte_found": out["rows"][1]["ok"], "control_sees_data": out["control_not_wiped"]["errors"] == 0 and out["control_not_wiped"]["nonzero_bytes"] > 0,
                       "conserved": all(x["conserved"] and x["lost"] == 0 for x in mk),
                       "exact_bits": all(x["granules_marked"] == x["granules_expected"] and x["granules_marked_other_generation"] == 0 for x in mk), "fsync_p99_ns_idle_and_worst": [idle, max(r["neighbours"]["fsync_p99_ns"] for r in out["rows"])],
                       "fsync_p99_within_2x": all(r["neighbours"]["fsync_p99_ns"] <= 2 * idle for r in out["rows"])}
    finally:
        if nb:
            nb.close()
        if m:
            m.close()
        sh(["lvremove", "-q", "-f", *LVOPT, f"{VG}/exp39_d"], check=False)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    os.chdir("/")
    main()
