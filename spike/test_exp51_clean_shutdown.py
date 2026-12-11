"""How exp51 judges a writer's files after a reboot or a Stop:
python3 -m unittest discover -s spike -p 'test_exp51_clean_shutdown.py'. Needs python3 only, no
server."""

import base64
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import exp51_clean_shutdown as exp51

SEED = 12345
SIZE = 4 << 20


def want(i):
    return random.Random(SEED * 1_000_003 + i).randbytes(SIZE)


def line(i, t):
    return f"{i} {t:.6f}".ljust(63).encode() + b"\n"


def times(indices):
    return {str(i): float(i) for i in indices}


class CheckWriter(unittest.TestCase):
    def check(self, files, manifest):
        with tempfile.TemporaryDirectory() as d:
            for name, data in files.items():
                with open(os.path.join(d, name), "wb") as f:
                    f.write(data)
            with open(os.path.join(d, "manifest"), "wb") as f:
                f.write(manifest)
            out = subprocess.run([sys.executable, "-c", exp51.CHECK_WRITER, str(SEED), d], capture_output=True, text=True,
                                 check=True).stdout
        return json.loads(out.strip().splitlines()[-1])

    def test_each_kind_of_file(self):
        half = want(1)[:SIZE // 2] + bytes(SIZE // 2)
        holed = bytearray(want(5))
        holed[8192:12288] = bytes(4096)
        damaged = bytearray(want(3))
        damaged[4096:4100] = b"\xff\xfe\xfd\xfc"
        files = {"f-0": want(0), "f-1": half, "f-2": want(2)[:5000], "f-3": bytes(damaged), "f-5": bytes(holed),
                 "f-6": bytes(SIZE), "f-7": want(7) + b"x"}
        # Record 2 reads as zeros, record 3 is damaged, record 4 holds index 9 (damaged too), record 6
        # is cut off at the end.
        manifest = (line(0, 10) + line(1, 11) + bytes(64) + b"3 13.0 garbage".ljust(63) + b"\n" + line(9, 14) + line(5, 15)
                    + b"6 16")
        found = self.check(files, manifest)
        self.assertEqual(found["counts"], {"ok": 1, "partial": 4, "missing": 1, "mismatch": 2})
        self.assertEqual(found["not_ok"], {"1": "partial", "2": "partial", "3": "mismatch", "4": "missing", "5": "partial",
                                           "6": "partial", "7": "mismatch"})
        self.assertEqual(found["manifest_lines"], {"ok": 3, "cut_off_last": 1, "cut_off_in_block": 0, "zeros": 1, "damaged": 2})
        self.assertEqual(found["times"], {"0": 10.0, "1": 11.0, "5": 15.0})
        self.assertTrue(exp51.writer_damaged(found))

    def test_unsynced_loss_is_not_damage(self):
        found = self.check({"f-0": want(0), "f-1": b"", "f-2": want(2)[:4096] + bytes(4096)},
                           line(0, 1) + line(1, 2) + line(2, 3) + bytes(30))
        self.assertEqual(found["counts"], {"ok": 1, "partial": 2})
        self.assertFalse(exp51.writer_damaged(found))

    def test_a_damaged_last_record_is_not_cut_off(self):
        for tail, kind in ((b"6 16.25", "cut_off_last"), (b"6", "cut_off_last"), (b"999 16", "damaged"),
                           (b"\xff\xfe\xfd", "damaged"), (b"6 16 garbage", "damaged")):
            found = self.check({}, b"".join(line(i, i) for i in range(6)) + tail)
            self.assertEqual(found["manifest_lines"][kind], 1, tail)

    def test_a_record_cut_off_inside_a_block(self):
        # Record 2 was copied in half when its block was written back; zeros follow to the block's end.
        raw = line(0, 0) + line(1, 1) + b"2 2.5".ljust(20) + bytes(44) + bytes(64)
        found = self.check({}, raw)
        self.assertEqual(found["manifest_lines"], {"ok": 2, "cut_off_last": 0, "cut_off_in_block": 1, "zeros": 1, "damaged": 0})
        # The same record with data after it in the block is damage.
        found = self.check({}, raw[:128] + b"2 2.5".ljust(20) + bytes(44) + line(3, 3))
        self.assertEqual(found["manifest_lines"]["damaged"], 1)

    def test_no_directory(self):
        out = subprocess.run([sys.executable, "-c", exp51.CHECK_WRITER, str(SEED), "/nonexistent/exp51"], capture_output=True,
                             text=True, check=True).stdout
        self.assertEqual(json.loads(out), {"present": False})


class JudgeWriter(unittest.TestCase):
    def test_a_lost_manifest_record_is_a_lost_write(self):
        found = {"present": True, "files": 6, "not_ok": {}, "times": {"0": 1.0, "1": 2.0, "3": 4.0}}
        exp51.judge_writer(found, {"progress": 3, "guest_time": 5.0})
        # Record 2 is gone though f-2 is whole: aged from the newest record kept before it.
        self.assertEqual((found["lost_before"], found["manifest_lost_before"], found["oldest_lost_age_secs"]), (0, 1, 3.0))

    def test_kept_after_the_moment(self):
        found = {"present": True, "files": 9, "not_ok": {"8": "partial"}, "times": times(range(9))}
        exp51.judge_writer(found, {"progress": 5, "guest_time": 1.0})
        self.assertEqual((found["lost_before"], found["kept_after_moment"]), (0, 2))

    def test_lost_counts_every_file_up_to_the_moment(self):
        # f-0..f-2 exist (f-2 partial); f-3 and f-4 were never found, though written before the
        # moment, nor their manifest records.
        found = {"present": True, "files": 3, "not_ok": {"2": "partial"}, "times": {"0": 10.0, "1": 11.0, "2": 12.5}}
        exp51.judge_writer(found, {"progress": 4, "guest_time": 20.5})
        self.assertEqual((found["files_at_moment"], found["lost_before"], found["manifest_lost_before"],
                          found["oldest_lost_age_secs"]), (5, 3, 2, 8.0))
        self.assertNotIn("times", found)

    def test_lost_file_without_time_takes_the_newest_before(self):
        # The manifest records of f-2 to f-5 read as zeros; f-3 and f-4 are partial. The oldest
        # lost write is record 2, aged from record 1's time.
        found = {"present": True, "files": 6, "not_ok": {"3": "partial", "4": "partial"}, "times": {"0": 10.0, "1": 11.0}}
        exp51.judge_writer(found, {"progress": 5, "guest_time": 20.0})
        self.assertEqual((found["lost_before"], found["manifest_lost_before"], found["oldest_lost_age_secs"]), (2, 4, 9.0))

    def test_nothing_lost_when_only_later_files_are(self):
        found = {"present": True, "files": 7, "not_ok": {"6": "partial"}, "times": times(range(6))}
        exp51.judge_writer(found, {"progress": 5, "guest_time": 15.2})
        self.assertEqual((found["lost_before"], found["oldest_lost_age_secs"]), (0, None))

    def test_no_directory_loses_everything(self):
        found = exp51.judge_writer({"present": False}, {"progress": 9, "guest_time": 1.0})
        self.assertEqual((found["lost_before"], found["manifest_lost_before"]), (10, 10))
        self.assertTrue(exp51.writer_damaged(found))


class FakeApi(exp51.Api):
    """Answers an Execution's reads from a list, as Control would."""

    def __init__(self, pages, infos):
        self.pages, self.infos, self.read_at = list(pages), list(infos), []

    def call(self, method, path, body=None, timeout=120):
        if method == "POST":
            return 202, {"id": "e"}
        if "/output" in path:
            self.read_at.append(int(path.split("stdout_offset=")[1].split("&")[0]))
            return 200, self.pages.pop(0)
        return 200, self.infos.pop(0) if len(self.infos) > 1 else self.infos[0]


def page(data, offset, total, finished):
    return {"stdout_b64": base64.b64encode(data).decode(), "stdout_next_offset": offset + len(data),
            "stdout_total_bytes": total, "finished": finished}


class Output(unittest.TestCase):
    def test_an_empty_read_after_the_end_is_read_again(self):
        api = FakeApi([page(b"", 0, 0, False), page(b"ab", 0, 2, False), page(b"c\n", 2, 4, True)],
                      [{"finished": True, "exit_code": 0}])
        self.assertEqual(api.sh("s", "true"), (0, "abc\n"))
        self.assertEqual(api.read_at, [0, 0, 2])

    def test_output_whole_before_the_exit_code(self):
        api = FakeApi([page(b"x", 0, 1, True)], [{"finished": False}, {"finished": True, "exit_code": 3}])
        self.assertEqual(api.sh("s", "true"), (3, "x"))


class SavedBeforeShutdown(unittest.TestCase):
    STOPPED = {"state": "Stopped", "save_status": "current", "local_ahead_of_s3": False}
    FAILED = {"state": "Stopped", "save_status": "failed", "local_ahead_of_s3": True}
    STOPPING = {"state": "Stopping", "save_status": "saving", "local_ahead_of_s3": False}

    def samples(self, last_before, first_after, later):
        return [{"t": 1, "event": "sampler_started", "boot_id": "old"}, {"t": 2, "seen": {"a": {"state": "Running"}}},
                {"t": 3, "seen": {"a": last_before}}, {"t": 4, "seen": {"api": "URLError"}},
                {"t": 10, "event": "sampler_started", "boot_id": "new"}, {"t": 11, "seen": {"api": "URLError"}},
                {"t": 12, "seen": {"a": first_after}}, {"t": 20, "seen": {"a": later}}]

    def judge(self, last_before, first_after, later, node_started_at=15):
        return exp51.saved_before_shutdown(self.samples(last_before, first_after, later), "new", ["a"], node_started_at)

    def test_a_save_retried_after_the_boot_fails(self):
        self.assertFalse(self.judge(self.FAILED, self.FAILED, self.STOPPED))

    def test_a_stop_cut_off_by_the_reboot_fails(self):
        self.assertFalse(self.judge(self.STOPPING, self.STOPPING, self.STOPPED))

    def test_a_save_committed_after_the_last_poll_passes(self):
        self.assertTrue(self.judge(self.STOPPING, self.STOPPED, self.STOPPED))

    def test_a_first_answer_after_the_node_started_proves_nothing(self):
        # The retry may already have saved it: only an answer before the node started counts.
        self.assertFalse(self.judge(self.FAILED, self.STOPPED, self.STOPPED, node_started_at=12))

    def test_a_sweep_cut_short_counts_for_what_it_read(self):
        samples = [{"t": 1, "event": "sampler_started", "boot_id": "old"},
                   {"t": 2, "seen": {"a": self.STOPPED, "b": self.STOPPING}},
                   {"t": 3, "seen": {"b": self.STOPPED, "a": {"api": "URLError"}}},
                   {"t": 10, "event": "sampler_started", "boot_id": "new"}]
        self.assertTrue(exp51.saved_before_shutdown(samples, "new", ["a", "b"], 0))
        self.assertFalse(exp51.saved_before_shutdown(samples[:2] + samples[3:], "new", ["a", "b"], 0))

    def test_a_save_seen_before_the_reboot_passes(self):
        self.assertTrue(self.judge(self.STOPPED, self.STOPPED, self.STOPPED, node_started_at=0))


class VmEnds(unittest.TestCase):
    def test_each_sandbox_by_its_unit(self):
        log = [[0.1, "u", "Stopping ortam-vm-ortam_vg-aaaaaaaaaaaa.service - x"],
               [1.8, "u", "Stopped ortam-vm-ortam_vg-aaaaaaaaaaaa.service - x"],
               [6.0, "u", "Stopped ortam-vm-ortam_vg-bbbbbbbbbbbb.service - x"]]
        ends = exp51.vm_ends(log, {"w-1": "aaaaaaaa-aaaa-1111-2222-333333333333", "w-2": "bbbbbbbb-bbbb-1111-2222-333333333333",
                                   "idle": "cccccccc-cccc-1111-2222-333333333333"})
        self.assertEqual(ends, {"w-1": 1.8, "w-2": 6.0, "idle": None})


class Cleanup(unittest.TestCase):
    def test_the_runs_snapshot_without_its_id(self):
        calls = []

        class Api(exp51.Api):
            def __init__(self):
                pass

            def call(self, method, path, body=None, timeout=120):
                calls.append((method, path))
                if method == "GET":
                    return 200, {"snapshots": [{"id": "s1", "source_sandbox_id": "a"}, {"id": "s2", "source_sandbox_id": "x"}],
                                 "next_after": None}
                return 200, {}
        with mock.patch.object(exp51, "remove_sampler"):
            exp51.cleanup(Api(), {"ids": {"w": "a"}})
        self.assertEqual([c for c in calls if c[0] == "DELETE"], [("DELETE", "/v1/sandboxes/a"), ("DELETE", "/v1/snapshots/s1")])


class Redact(unittest.TestCase):
    def test_store_and_buckets(self):
        env = {"ORTAM_S3_ENDPOINT": "https://store.example.net", "ORTAM_S3_BUCKET": "sbx-one"}
        got = exp51.redact({"a": ["PUT https://store.example.net/sbx-one/x failed", "ortam-bm-v012-b2-bak"], "n": 3}, env)
        self.assertEqual(got, {"a": ["PUT https://<s3-endpoint>/<bucket>/x failed", "<bucket>"], "n": 3})

    def test_public_addresses(self):
        got = exp51.redact("peer 8.8.8.8:8443 and 10.0.0.2, 192.0.2.1, 2606:4700:4700::1111 and ::1, ORTAM-BM-Test.x-y", {})
        self.assertEqual(got, "peer <public-address>:8443 and 10.0.0.2, 192.0.2.1, <public-address> and ::1, <bucket>")

    def test_addresses_among_other_labels(self):
        got = exp51.redact("ns1.8.8.8.8 8.8.8.8.2nd host-10-8-8-8-8 ip-8-8-8-8.443 v 1.2.3.4.5", {})
        self.assertEqual(got, "ns1.<public-address> <public-address>.2nd host-10-<public-address> "
                              "ip-<public-address>.443 v 1.2.3.4.5")

    def test_overlapping_and_escaped_addresses(self):
        got = exp51.redact("ip-1-1-1-1-1 8-8-8-8.8.8.8 err\\n8.8.8.8 err\\n2606:4700:4700::1111", {})
        self.assertEqual(got, "ip-<public-address> <public-address> err\\n<public-address> err\\n<public-address>")

    def test_log_lines_and_local_addresses_stay(self):
        text = ("WARN ortam_node::vm: x ortam_control::drain std::io::Error fe80::1 fc00::1 2001:db8::1 ::1 "
                "de:: 20:13:51")
        self.assertEqual(exp51.redact(text, {}), text)

    def test_addresses_inside_names_and_next_to_colons(self):
        got = exp51.redact("static.8.8.8.8.clients ip-1-1-1-1 1.2.3.4.5 2606:4700:4700::1111: reset peer:2606:4700:4700::1111 "
                           "at 20:13:51.744 mac 52:54:00:12:34:56", {})
        self.assertEqual(got, "static.<public-address>.clients ip-<public-address> 1.2.3.4.5 <public-address>: reset "
                              "peer:<public-address> at 20:13:51.744 mac 52:54:00:12:34:56")


if __name__ == "__main__":
    unittest.main()
