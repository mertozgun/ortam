"""Checks of the qualification scripts that need no server.

    python3 -m unittest discover -s qualification -p 'test_*.py'
"""

import inspect
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import common
import items
import qual
import receipt
import reinstall
from common import Inventory, Stop, status_problems
from receipt import FACTS, Receipt, check_text, short_name

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
COMMIT = "0123456789abcdef0123456789abcdef01234567"
PRIVATE = ["ubuntu@198.51.100.7", "198.51.100.7", "qual-bucket-one", "https://fsn1.example.invalid"]
# What the repository's check refuses, put together here so that this file does not hold it.
PUBLIC_ADDRESS = ".".join(["203", "0", "114", "9"])
HOME_DIR = "/" + "Users/someone"
LAB_MACHINE = "ortam-bm-" + "fresh-2"


class FakeMachine:
    """Records what an item runs on a machine; every command succeeds and prints the answer for
    the first `answers` key it contains, or nothing."""

    def __init__(self, label, answers=()):
        self.label, self.ran, self.answers = label, [], dict(answers)

    def run(self, script, sudo=False, check=True, **kwargs):
        self.ran.append(script)
        out = next((answer for key, answer in self.answers.items() if key in script), "")
        return out if check else (0, out)

    def doctor(self):
        self.ran.append("doctor")
        return True, []


def inventory(directory, **changes):
    data = {
        "state_dir": str(Path(directory) / "state"),
        "release_commit": COMMIT,
        "attempt": 1,
        "ortam_cli": "/usr/local/bin/ortam",
        "artifacts_url": "https://downloads.example.invalid/rc",
        "previous_release": {"repository": "https://git.example.invalid/ortam", "tag": "v0.0.9", "commit": "c" * 40},
        "s3": {"endpoint": "https://fsn1.example.invalid", "region": "fsn1",
               "bucket_layout3": "qual-bucket-three", "bucket_layout1": "qual-bucket-one",
               "backup_layout3": "qual-backup-three", "backup_layout1": "qual-backup-one"},
        "machines": {
            "fresh-1": {"ssh": "ubuntu@198.51.100.7", "pool_devices": ["/dev/nvme1n1p3"],
                        "raid": {"array": "/dev/md1", "member": "/dev/nvme1n1p3"}},
            "fresh-2": {"ssh": "ubuntu@198.51.100.8", "pool_devices": ["/dev/nvme1n1p3"]},
            "dr-1": {"ssh": "ubuntu@198.51.100.9"},
            # Layout 3's Control is the machine that is dr-1 later.
            "l3-control": {"ssh": "ubuntu@198.51.100.9"},
        },
    }
    data.update(changes)
    path = Path(directory) / "inventory.json"
    path.write_text(json.dumps(data))
    return path


class ReceiptFiltering(unittest.TestCase):
    def receipt(self):
        return Receipt("t", COMMIT, 1, PRIVATE)

    def test_a_name_outside_the_allow_list_is_a_programming_error(self):
        with self.assertRaises(KeyError):
            self.receipt().fact("stderr", "anything")

    def test_values_of_the_wrong_kind_are_dropped_and_named(self):
        r = self.receipt()
        r.fact("a_ssh_exit", "0")
        r.fact("a_start_same_bytes", 1)
        r.fact("h_drive_model", "disk; rm -rf / \n")
        r.fact("machine_kernel", "6.8.0-151-generic")
        r.fact("a_stop_save_status", "current")
        r.fact("d_saved_after_upgrade", "maybe", of="d-1")
        r.fact("a_doctor_failed", ["ok name", "bad\nname"], of="fresh-1")
        r.fact("d_cold_start_seconds", float("nan"), of="d-1")
        r.fact("a_build_minutes", True)
        r.fact("d_moved_to_other", "node-9", of="d-1")
        self.assertEqual(r.facts["a_ssh_exit"], None)
        self.assertEqual(r.facts["a_start_same_bytes"], None)
        self.assertEqual(r.facts["h_drive_model"], None)
        self.assertEqual(r.facts["machine_kernel"], "6.8.0-151-generic")
        self.assertEqual(r.facts["a_stop_save_status"], "current")
        self.assertEqual(r.facts["a_doctor_failed"], {"fresh-1": None})
        self.assertEqual(sorted(set(r.rejected)), ["a_build_minutes", "a_doctor_failed", "a_ssh_exit", "a_start_same_bytes",
                                                   "d_cold_start_seconds", "d_moved_to_other", "d_saved_after_upgrade", "h_drive_model"])
        for kind, value in (("int", 10**12), ("int", False), ("version", "1.2"), ("names", ["x"] * 65)):
            self.assertIsNone(receipt.valid(kind, value), (kind, value))

    def test_a_fact_is_qualified_always_or_never(self):
        r = self.receipt()
        r.fact("a_ssh_exit", 0)
        with self.assertRaises(ValueError):
            r.fact("a_ssh_exit", 0, of="fresh-1")

    def test_text_with_punctuation_has_no_kind_that_takes_it(self):
        # A sentence fits only the bounded kinds read from fixed product strings (a CPU or drive
        # model, a doctor check's name); there the private-details check stands behind it.
        sentence = "error: connection to 198.51.100.7 closed; see /var/log/x"
        for name, (kind, _) in FACTS.items():
            self.assertIsNone(receipt.valid(kind, sentence), name)
        self.assertIsNotNone(check_text(json.dumps({"x": f"Connection to {PUBLIC_ADDRESS} closed."}) + "\n", []))

    def test_unexpected_lists_facts_that_differ_from_their_expectation_or_were_rejected(self):
        r = self.receipt()
        r.fact("a_start_same_bytes", True)
        r.fact("h_markers_left_on_device", 0, of="fresh-1")
        r.fact("h_markers_left_on_device", 3, of="fresh-2")
        r.fact("d_cold_start_seconds", 999.0, of="d-1")
        r.fact("h_drive_model", None, of="fresh-1")
        r.fact("a_ssh_exit", None)
        self.assertEqual(r.unexpected(), ["a_ssh_exit", "h_markers_left_on_device"])

    def test_a_qualifier_is_a_label_or_a_sandbox_name(self):
        r = self.receipt()
        r.fact("a_ssh_exit", 0, of="fresh-1")
        r.fact("c_same_bytes", True, of="c-stopped")
        for bad in ("198.51.100.7", "ubuntu@host", HOME_DIR):
            with self.assertRaises(ValueError):
                r.fact("a_ssh_exit", 0, of=bad)

    def test_a_stopped_receipt_names_its_step_and_an_error_kind_only(self):
        r = self.receipt()
        r.step("build")
        r.stop("an error message with 198.51.100.7")
        body = r.body([])
        self.assertEqual((body["outcome"], body["stopped_at"], body["error"]), ("stopped", "build", "unexpected_answer"))

    def test_a_receipt_is_written_once(self):
        with tempfile.TemporaryDirectory() as d:
            r = self.receipt()
            r.path = Path(d) / "qual-t.json"
            r.fact("a_ssh_exit", 0)
            r.write()
            json.loads(r.path.read_text())
            with self.assertRaises(FileExistsError):
                self.receipt().__class__.write(r)

    def test_short_names_keep_doctor_checks_readable(self):
        self.assertEqual(short_name("kernel x86_64 6.8.0-151 is one the marker was qualified on (6.8.0-, 6.11.0-)"),
                         "kernel x86_64 6.8.0-151 is one the marker was qualified on (6.8.0-_ 6.11.0-)")
        self.assertTrue(receipt.PATTERNS["name"].match(short_name("$VG is <bad>")))
        self.assertLessEqual(len(short_name("x" * 200)), 80)


class PrivateDetailsCheck(unittest.TestCase):
    def test_a_clean_receipt_passes(self):
        r = Receipt("t", COMMIT, 1, PRIVATE)
        r.fact("machine_cpu", "AMD EPYC 8024P 8-Core Processor", of="fresh-1")
        r.fact("a_status_problems", ["node_unreachable:node-2"])
        self.assertIsNone(check_text(json.dumps(r.body(r.unexpected()), indent=1) + "\n", PRIVATE))

    def test_the_repositorys_check_refuses_addresses_and_home_directories(self):
        self.assertIn("public address", check_text(json.dumps({"x": PUBLIC_ADDRESS}) + "\n", []))
        self.assertIn("home directory", check_text(json.dumps({"x": HOME_DIR + "/x"}) + "\n", []))
        self.assertIn("lab machine", check_text(json.dumps({"x": LAB_MACHINE}) + "\n", []))

    def test_inventory_values_are_refused_even_where_the_check_allows_them(self):
        self.assertEqual(check_text('{"x": "qual-bucket-one"}\n', PRIVATE), "a value of the inventory")

    def test_a_receipt_the_check_refuses_is_written_without_what_it_refused(self):
        with tempfile.TemporaryDirectory() as d:
            r = Receipt("t", COMMIT, 1, PRIVATE + ["kernel modules"])
            r.path = Path(d) / "qual-t.json"
            r.fact("a_ssh_exit", 0)
            r.fact("a_doctor_failed", ["kernel modules loaded"], of="fresh-1")
            self.assertEqual(r.write(), ["a_doctor_failed"])
            body = json.loads(r.path.read_text())
            self.assertEqual(body["facts"], {"a_ssh_exit": 0, "a_doctor_failed": {"fresh-1": None}})
            self.assertIn("a_doctor_failed", body["rejected"])
            self.assertEqual(body["unexpected"], ["a_doctor_failed"])

    def test_a_validated_value_that_matches_the_inventory_empties_the_facts(self):
        with tempfile.TemporaryDirectory() as d:
            r = Receipt("t", COMMIT, 1, ["6.8.0-151-generic"])
            r.path = Path(d) / "qual-t.json"
            r.fact("machine_kernel", "6.8.0-151-generic", of="fresh-1")
            r.fact("a_ssh_exit", 0)
            r.fact("a_doctor_ok", True, of="fresh-1")
            self.assertEqual(r.write(), ["a_doctor_ok", "a_ssh_exit"])
            body = json.loads(r.path.read_text())
            self.assertEqual((body["facts"], body["unexpected"]), ({}, ["a_doctor_ok", "a_ssh_exit"]))

    def test_a_private_detail_the_inventory_does_not_hold_is_left_out_at_writing(self):
        with tempfile.TemporaryDirectory() as d:
            r = Receipt("t", COMMIT, 1, PRIVATE)
            r.path = Path(d) / "qual-t.json"
            r.fact("machine_cpu", f"EPYC {PUBLIC_ADDRESS}", of="fresh-1")
            r.fact("a_ssh_exit", 0)
            r.write()
            text = r.path.read_text()
            self.assertNotIn(PUBLIC_ADDRESS, text)
            self.assertIsNone(check_text(text, PRIVATE))
            self.assertEqual(json.loads(text)["unexpected"], ["a_ssh_exit"])


class ScriptsAgree(unittest.TestCase):
    def source_of_items(self):
        return (HERE / "items.py").read_text()

    def test_every_fact_the_items_record_is_allowed(self):
        names = set(re.findall(r'fact\("([a-z0-9_]+)"', self.source_of_items()))
        names |= {f"e_{k}" for k in items.E_SAMPLES}
        names |= {"machine_kernel", "machine_cpu", "machine_threads", "machine_memory_gib"}
        names |= {name for name, _ in items.CHECKLIST}
        for prefix in ("a", "d", "d_upgraded", "f", "c"):
            names |= {f"{prefix}_doctor_ok", f"{prefix}_doctor_failed"}
        self.assertEqual(sorted(n for n in names if n not in FACTS), [])

    def test_each_item_takes_its_steps_in_the_planned_order(self):
        for item, fn in items.ITEMS.items():
            source = inspect.getsource(fn)
            taken = re.findall(r'ctx\.step\("([a-z0-9-]+)"\)', source)
            self.assertEqual(taken, [name for name, _, _ in items.STEPS[item]], item)

    def test_every_item_has_steps_a_receipt_and_an_order(self):
        self.assertEqual(set(items.ITEMS), set(items.STEPS))
        self.assertEqual(set(items.ITEMS), set(items.ORDER))
        for item in items.ITEMS:
            self.assertTrue(items.RECEIPT[item] or items.CARRIES[item], item)


class Runner(unittest.TestCase):
    """qual.py's one-shot rules and the parsing the items rely on, with no machine."""

    real_check = staticmethod(qual.fresh_machines_problem)
    real_machines_problem = staticmethod(qual.machines_problem)

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.evidence = Path(self.dir.name) / "evidence"
        self.evidence.mkdir()
        self.patches = [mock.patch.object(receipt, "EVIDENCE", self.evidence), mock.patch.object(qual, "EVIDENCE", self.evidence),
                        mock.patch.object(qual, "head_is_release", lambda inv: None),
                        mock.patch.object(qual, "fresh_machines_problem", lambda inv, item: None),
                        mock.patch.object(qual, "machines_problem", lambda inv, item: None),
                        mock.patch.object(qual, "attempt_problem", lambda inv, item: None),
                        mock.patch.object(qual, "fixed_release_problem", lambda inv: None),
                        mock.patch.object(qual, "installed_problem", lambda inv, item: None)]
        for p in self.patches:
            p.start()
        self.inv = Inventory(inventory(self.dir.name))

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.dir.cleanup()

    def receipt(self, name, outcome="completed", unexpected=()):
        (self.evidence / f"qual-{name}-{COMMIT[:7]}-1.json").write_text(
            json.dumps({"outcome": outcome, "unexpected": list(unexpected)}))

    def test_an_install_item_checks_its_own_machines_as_reinstalled(self):
        seen = []
        with mock.patch.object(qual, "machine_problems", lambda inv, label: seen.append(label) or [f"{label}: not ready"]):
            self.assertEqual(self.real_machines_problem(self.inv, "c-prepare"), "dr-1: not ready")
            self.assertIsNone(self.real_machines_problem(self.inv, "d"))
            self.real_machines_problem(self.inv, "a-layout1")
            self.real_machines_problem(self.inv, "b")
            self.real_machines_problem(self.inv, "a-layout3")
        self.assertEqual(seen, ["dr-1", "fresh-1", "fresh-2", "l3-control", "fresh-2"])

    def test_an_item_waits_for_every_one_it_needs(self):
        with mock.patch.object(qual, "fresh_install_problem", lambda inv: None):
            self.assertIsNone(qual.prerequisite_problem(self.inv, "a-fresh-fixed"))  # needs no other item
        self.assertIn("does not exist", qual.prerequisite_problem(self.inv, "d"))
        self.receipt("b", unexpected=["a_doctor_ok"])
        self.assertIn("unexpected", qual.prerequisite_problem(self.inv, "d"))
        self.receipt("b", outcome="stopped")
        self.assertIn("stopped", qual.prerequisite_problem(self.inv, "d"))
        self.receipt("b")
        self.assertIsNone(qual.prerequisite_problem(self.inv, "d"))
        # After D, one at a time on layout 2; P powers fresh-2 off: it runs last there.
        self.receipt("d")
        for before, after in (("b-fixed", "n-fixed"), ("n-fixed", "x-fixed"), ("x-fixed", "g"), ("g", "e-start")):
            self.assertIn(f"qual-{before}-", qual.prerequisite_problem(self.inv, after))
            self.assertIn("does not exist", qual.prerequisite_problem(self.inv, "p"))
            self.receipt(before)
            self.assertIsNone(qual.prerequisite_problem(self.inv, after))
        self.assertIn("does not exist", qual.prerequisite_problem(self.inv, "p"))  # e too
        self.receipt("e")
        self.assertIsNone(qual.prerequisite_problem(self.inv, "p"))
        # Layout 3 is installed on the machines C leaves.
        self.assertIn("does not exist", qual.prerequisite_problem(self.inv, "a-layout3"))
        self.receipt("c")
        self.assertIsNone(qual.prerequisite_problem(self.inv, "a-layout3"))
        # The fresh install runs on dr-1's server before C, which then needs it reinstalled; its other
        # condition, fresh-1 reinstalled in this attempt, is fresh_install_problem's.
        with mock.patch.object(qual, "fresh_install_problem", lambda inv: None):
            self.assertIsNone(qual.prerequisite_problem(self.inv, "a-fresh-fixed"))
        self.receipt("p")
        self.assertIn("qual-a-fresh-fixed-", qual.prerequisite_problem(self.inv, "c-prepare"))
        self.receipt("a-fresh-fixed")
        self.assertIsNone(qual.prerequisite_problem(self.inv, "c-prepare"))
        self.assertIsNone(qual.prerequisite_problem(self.inv, "a-layout1"))

    def test_what_runs_the_fixed_release_needs_its_commit_named_and_here(self):
        self.patches.pop(-2).stop()  # the real fixed_release_problem
        self.inv.fixed_commit = None
        self.assertIn("names no fixed_commit", qual.prerequisite_problem(self.inv, "d"))
        self.inv.fixed_commit = "0" * 40
        self.assertIn("no branch or tag", qual.prerequisite_problem(self.inv, "n-fixed"))
        self.inv.fixed_commit = subprocess.run(["git", "-C", str(REPO), "for-each-ref", "--count=1", "--format=%(objectname)",
                                                "refs/heads"], capture_output=True, text=True, check=True).stdout.strip()
        self.assertIn("does not exist", qual.prerequisite_problem(self.inv, "n-fixed"))  # now only d is missing
        self.assertIsNone(qual.fixed_release_problem(self.inv))

    def test_a_command_whose_output_is_not_utf8_is_read(self):
        self.inv.prepare()
        done = subprocess.CompletedProcess([], 0, stdout=b"setup \xbb done\n", stderr=b"")
        seen = {}
        def fake(*a, **k):
            seen.update(k)
            return done
        with mock.patch.object(common.subprocess, "run", fake):
            self.assertEqual(self.inv.machine("fresh-1").run("true"), "setup \ufffd done\n")
            self.inv.machine("fresh-1").run("cat", stdin="answer\n")
        self.assertEqual(seen["input"], b"answer\n")
        self.assertNotIn("text", seen)

    def test_an_item_refuses_what_one_shot_asks_before_it(self):
        real = [x for x in self.patches if getattr(x, "attribute", "") == "attempt_problem"][0]
        real.stop()
        self.patches.remove(real)
        self.inv.prepare()
        cli, key = Path(self.dir.name) / "ortam", Path(self.dir.name) / "id"
        self.inv.cli, self.inv.identity = cli, key
        delayed = "md1 : active raid1 nvme1n1p3[0] nvme0n1p3[1]\n      465370432 blocks [2/2] [UU]\n      \tresync=DELAYED\n\n"
        answers = {"mdstat": (0, delayed), "test -s": (1, ""), "empty": (1, "")}
        def run(machine, script, **k):
            return next(v for needle, v in answers.items() if needle in script)
        with mock.patch("common.Machine.run", run):
            found = qual.attempt_problem(self.inv, "a-layout1")
            self.assertIn("ortam_cli does not exist", found)
            self.assertIn("ssh_identity does not exist", found)
            self.assertIn("fresh-1 is not marked reinstalled in this attempt", found)
            self.assertIn("not empty", found)
            cli.write_text(""), key.write_text("")
            (self.inv.run_dir / qual.REINSTALLED.format(label="fresh-1")).write_text("x\n")
            found = qual.attempt_problem(self.inv, "a-layout1")
            self.assertIn("/dev/md1 resync DELAYED", found)
            self.assertIn("c-prepare" and "holds no /root/qual-keys-layout1.env", qual.attempt_problem(self.inv, "c-prepare"))
            running = "md1 : active raid1 nvme1n1p3[0] nvme0n1p3[1]\n      [=>....]  resync =  5.1% (1/2) finish=35.7min\n"
            answers.update({"mdstat": (0, running), "test -s": (0, ""), "empty": (0, "")})
            self.assertIsNone(qual.attempt_problem(self.inv, "a-layout1"))
            self.assertIsNone(qual.attempt_problem(self.inv, "d"))

    def test_only_a_waiting_resync_holds_the_take_out(self):
        mdstat = ("md0 : active raid1 nvme1n1p1[0] nvme0n1p1[1]\n      33520640 blocks [2/2] [UU]\n      \tresync=DELAYED\n\n"
                  "md2 : active raid1 nvme0n1p3[1] nvme1n1p3[0]\n      [=>...]  resync =  5.1% (24007552/465370432)\n\n")
        self.assertIsNone(qual.resync_waits(mdstat, "md2"))  # running: failing the member ends it
        self.assertEqual(qual.resync_waits(mdstat, "md0"), "DELAYED")
        self.assertEqual(qual.resync_waits(mdstat.replace("DELAYED", "PENDING"), "md0"), "PENDING")
        self.assertIsNone(qual.resync_waits("md2 : active raid1 a[0] b[1]\n      1 blocks [2/2] [UU]\n", "md2"))
        self.assertIsNone(qual.resync_waits(mdstat, "md20"))

    def test_b_fixed_reads_the_revoked_node_from_the_node_list(self):
        # Cluster status leaves revoked servers out (monitoring.md): b-fixed follows node-2 in /v1/nodes.
        states = iter(["online", "unreachable", "unreachable", "online"])
        cluster = mock.Mock()
        cluster.node_status.return_value = None  # as cluster status answers for a revoked node
        cluster.api.side_effect = lambda method, path, *a, **k: (200, {"nodes": [{"id": "node-2", "status": next(states, "online"),
                                                                              "rejoin_quarantine_pending": False}]})
        ctx = mock.Mock(inv=self.inv)
        ctx.step.side_effect = lambda name: None if name != "move" else (_ for _ in ()).throw(StopIteration)
        with mock.patch.object(items, "Cluster", lambda inv, name: cluster), mock.patch.object(items, "record_installed"), \
                mock.patch.object(items, "pipe"), mock.patch("common.Machine.run", lambda *a, **k: ""):
            with self.assertRaises(StopIteration):  # it got past the revoke and the join to the moves
                items.b_fixed(ctx)
        facts = {c.args[0]: c.args[1] for c in ctx.fact.call_args_list}
        self.assertTrue(facts["b_revoked_unreachable"])
        self.assertTrue(facts["b_online_after_rejoin"])

    def test_a_rerun_after_a_harness_void_says_so_in_its_receipt(self):
        def ends(ctx):
            pass
        self.receipt("d")
        with mock.patch.dict(items.ITEMS, {"b-fixed": ends}):
            self.assertEqual(qual.run_item(self.inv, "b-fixed", "f" * 40), 0)
        body = json.loads((self.evidence / f"qual-b-fixed-{COMMIT[:7]}-1.json").read_text())
        self.assertEqual(body["facts"]["rerun_after_harness_void"], "f" * 40)
        with mock.patch.object(qual, "Inventory", lambda path: self.inv), self.assertRaises(SystemExit):
            qual.main(["b-fixed", "--inventory", "x", "--rerun-after-void", "abc"])

    def test_reinstalled_marks_the_machine_in_this_attempt(self):
        self.inv.prepare()
        done = mock.Mock(returncode=0, stdout="")
        with mock.patch.object(qual.subprocess, "run", lambda *a, **k: done):
            qual.reinstalled(self.inv, "fresh-1")
        self.assertTrue((self.inv.run_dir / qual.REINSTALLED.format(label="fresh-1")).exists())

    def test_the_fresh_install_waits_for_its_buckets_and_fresh_1(self):
        self.assertIn("no bucket_fresh", qual.fresh_install_problem(self.inv))
        self.inv.buckets["fresh"], self.inv.backup_buckets["fresh"] = "qual-sbxf-1", "qual-bakf-1"
        self.inv.prepare()
        self.assertIn("not marked reinstalled in this attempt", qual.fresh_install_problem(self.inv))
        (self.inv.run_dir / qual.REINSTALLED.format(label="fresh-1")).write_text("2026-12-10T10:00:00Z\n")
        with mock.patch.object(self.inv.machine("fresh-1"), "run", lambda *a, **k: (255, "")):
            self.assertIn("does not answer", qual.fresh_install_problem(self.inv))
        with mock.patch.object(self.inv.machine("fresh-1"), "run", lambda *a, **k: (0, "")):
            self.assertIsNone(qual.fresh_install_problem(self.inv))

    def test_what_runs_on_the_fixed_release_names_the_commit_layout_2_runs(self):
        self.patches.pop(-1).stop()  # the real installed_problem
        (self.evidence / f"qual-d-{COMMIT[:7]}-1.json").write_text(json.dumps({"facts": {"fixed_commit": "a" * 40}}))
        self.inv.fixed_commit = "b" * 40
        self.assertIn("layout 2 runs aaaaaaaaaaaa", qual.installed_problem(self.inv, "n-fixed"))
        self.assertIsNone(qual.installed_problem(self.inv, "d"))  # the upgrade to it
        self.inv.fixed_commit = "a" * 40
        self.assertIsNone(qual.installed_problem(self.inv, "x-fixed"))
        self.inv.prepare()
        (self.inv.run_dir / "layout1-releases.json").write_text(json.dumps({"fixed": "ortam-" + "b" * 12 + "-x86_64-linux"}))
        self.assertIn("built last is not", qual.installed_problem(self.inv, "c-prepare"))
        (self.inv.run_dir / "layout1-releases.json").write_text(json.dumps({"fixed": "ortam-" + "a" * 12 + "-x86_64-linux"}))
        self.assertIsNone(qual.installed_problem(self.inv, "c-prepare"))

    def test_an_install_names_what_an_earlier_install_left_on_its_machines(self):
        answers = {"fresh-1": (0, ""), "fresh-2": (0, "/etc/ortam\nuser ortam-ssh\n")}
        with mock.patch("common.Machine.run", lambda m, *a, **k: answers[m.label]):
            said = self.real_check(self.inv, "b")
        self.assertEqual(said, "not as reinstalled, reinstall: fresh-2: /etc/ortam; fresh-2: user ortam-ssh")
        answers["fresh-2"] = (0, "")
        with mock.patch("common.Machine.run", lambda m, *a, **k: answers[m.label]):
            self.assertIsNone(self.real_check(self.inv, "b"))
            self.assertIsNone(self.real_check(self.inv, "d"))  # not an install: its machines hold one
        answers["fresh-2"] = (1, "")  # the check itself failed: never taken as clean
        with mock.patch("common.Machine.run", lambda m, *a, **k: answers[m.label]):
            with self.assertRaises(qual.Void):
                self.real_check(self.inv, "b")

    def leftovers(self, **tools):
        """The scan with stand-ins for the Linux tools: {name: (exit status, output)}."""
        bin_dir = Path(self.dir.name) / f"bin-{len(list(Path(self.dir.name).glob('bin-*')))}"
        bin_dir.mkdir()
        for name, (code, out) in tools.items():
            (bin_dir / f"{name}.out").write_text(out)
            (bin_dir / name).write_text(f"#!/bin/sh\ncat '{bin_dir}/{name}.out'\nexit {code}\n")
            (bin_dir / name).chmod(0o755)
        return subprocess.run(["/bin/bash", "-c", qual.LEFTOVERS], capture_output=True, text=True,
                              env={"PATH": f"{bin_dir}:/usr/bin:/bin", "SUDO_USER": "nobody-here"})

    def test_the_leftover_scan_names_what_it_finds_and_fails_when_it_cannot_look(self):
        # The file checks look at this computer's own paths (it may hold an ortam CLI): only the
        # lines from the stand-in tools are compared.
        def found(out):
            return [line for line in out.stdout.splitlines() if not line.startswith("/")]
        ubuntu = {"getent": (0, "root:x:0:0::/nonexistent-root:/bin/sh\nortam-ssh:x:999:999::/nonexistent:/bin/false\n"),
                  "systemctl": (0, "-.mount generated -\nortam-lab-egress-guard.service enabled enabled\n"
                                   "ortam-node.service enabled enabled\nssh.service enabled enabled\n")}
        out = self.leftovers(**ubuntu)
        self.assertEqual((out.returncode, found(out)), (0, ["user ortam-ssh", "unit ortam-node.service"]))
        clean = dict(ubuntu, getent=(0, "root:x:0:0::/nonexistent-root:/bin/sh\n"),
                     systemctl=(0, "-.mount generated -\nortam-lab-egress-guard.service enabled enabled\n"
                                   "ssh.service enabled enabled\n"))
        self.assertEqual((self.leftovers(**clean).returncode, found(self.leftovers(**clean))), (0, []))
        self.assertNotEqual(self.leftovers(**dict(clean, systemctl=(1, ""))).returncode, 0)
        self.assertNotEqual(self.leftovers(**dict(clean, getent=(2, ""))).returncode, 0)

    def test_an_item_that_is_left_any_other_way_is_void_and_writes_nothing(self):
        def interrupted(ctx):
            ctx.step("build")
            raise KeyboardInterrupt
        with mock.patch.dict(items.ITEMS, {"a-layout1": interrupted}), mock.patch.object(qual, "Inventory", lambda path: self.inv):
            self.assertEqual(qual.main(["a-layout1", "--inventory", "x"]), 2)
        self.assertEqual(list(self.evidence.iterdir()), [])

    def test_run_item_refuses_an_item_whose_receipt_exists_or_whose_predecessor_did_not_end_well(self):
        def must_not_run(ctx):
            raise AssertionError("ran")
        with mock.patch.dict(items.ITEMS, {"g": must_not_run, "d": must_not_run}):
            self.receipt("a-layout1")
            self.receipt("g")
            with self.assertRaises(qual.Blocked):
                qual.run_item(self.inv, "g")
            self.receipt("b", unexpected=["a_doctor_ok"])
            with self.assertRaises(qual.Blocked):
                qual.run_item(self.inv, "d")

    def test_preflight_needs_setup_sh_upgrade_and_the_page_naming_it(self):
        root = Path(self.dir.name)
        (root / "deploy").mkdir()
        (root / "docs" / "operations").mkdir(parents=True)
        setup, page = root / "deploy" / "setup.sh", root / "docs" / "operations" / "upgrade.md"
        with mock.patch.object(qual, "REPO", root):
            setup.write_text('case "${1:-}" in\n    control) shift; control_main "$@" ;;\n    *) usage ;;\nesac\n')
            page.write_text("Stop ortam-node, replace the programs.\n")
            self.assertEqual(qual.upgrade_problems(), ["deploy/setup.sh has no `upgrade` mode, which item D runs",
                                                       "docs/operations/upgrade.md does not name `setup.sh upgrade`, which item D runs"])
            setup.write_text(setup.read_text().replace("    *) usage", '    upgrade) shift; upgrade_main "$@" ;;\n    *) usage'))
            page.write_text("In the new release's directory, run `sudo deploy/setup.sh upgrade`.\n")
            self.assertEqual(qual.upgrade_problems(), [])

    def test_a_machine_is_upgraded_by_setup_sh_upgrade_after_the_host_check_then_checked(self):
        machine = FakeMachine("fresh-2")
        heartbeats = iter(range(100))
        cluster = mock.Mock()
        cluster.node_status.side_effect = lambda nid: {"status": "online", "version": "1.0.0", "last_heartbeat_at": next(heartbeats)}
        rec = Receipt("d", COMMIT, 1, [])
        ctx = mock.Mock(fact=rec.fact)
        items.host_check(machine, "ortam-rc")
        items.upgrade_machine(ctx, machine, "ortam-rc")
        items.server_upgraded(ctx, cluster, machine, "node-2", "1.0.0")
        self.assertEqual(machine.ran, ["cd ortam-rc && sudo deploy/host-prepare.sh --check",
                                       "cd ortam-rc && sudo deploy/setup.sh upgrade",
                                       "systemctl is-active --quiet ortam-resume@ortam_vg.service", "doctor"])
        self.assertEqual(rec.unexpected(), [])
        self.assertEqual(rec.facts["d_upgraded_doctor_ok"], {"fresh-2": True})

    def test_d_waits_for_a_moved_disk_on_the_machine_it_left_only(self):
        id1, id2 = "11111111-2222-3333-4444-555555555555", "66666666-7777-8888-9999-000000000000"
        disk1, disk2 = "sbx_" + id1.replace("-", ""), "sbx_" + id2.replace("-", "")

        def once(what, check, timeout, interval=3.0):
            if not check():
                raise Stop(f"timed out waiting for {what}", "timed_out")
        # After the moves each live disk is on the other machine: d-1's on fresh-2, d-2's on fresh-1.
        one, two = FakeMachine("fresh-1", {"lvs": disk2 + "\n"}), FakeMachine("fresh-2", {"lvs": disk1 + "\n"})
        with mock.patch.object(items, "wait_until", once):
            items.old_disks_wiped([one, two], [(one, id1), (two, id2)])
            one.answers["lvs"] = f"{disk1}\n{disk2}\n"  # d-1's old disk still on fresh-1
            with self.assertRaises(Stop):
                items.old_disks_wiped([one, two], [(one, id1), (two, id2)])
            one.answers["lvs"] = f"{disk2}\ntrash_0001\n"  # a wipe still going on
            with self.assertRaises(Stop):
                items.old_disks_wiped([one, two], [(one, id1), (two, id2)])
            one.answers["lvs"] = f"{disk1}\n{disk2}\n"  # d-1 did not move: its disk stays where it is
            items.old_disks_wiped([one, two], [(two, id2)])

    def test_preflight_needs_the_recovery_pages_steps_as_item_c_prints_them(self):
        root = Path(self.dir.name)
        (root / "docs" / "operations").mkdir(parents=True)
        page = root / "docs" / "operations" / "disaster-recovery.md"
        headings = "".join(f"\n### {n}. {title}\n\ntext\n" for n, title, _ in items.DR_STEPS)
        with mock.patch.object(qual, "REPO", root):
            page.write_text(headings)
            self.assertEqual(qual.recovery_problems(), [])
            page.write_text(headings.replace("### 8. Point the servers", "### 7. Point the servers"))
            self.assertEqual(qual.recovery_problems(), ["docs/operations/disaster-recovery.md has no heading "
                                                        "'### 8. Point the servers at the new Control', which item C prints as step 8"])

    def test_c_gives_the_disaster_recovery_steps_in_the_pages_order(self):
        self.assertEqual([n for n, _, _ in items.DR_STEPS], list(range(1, 12)))
        before = items.dr_steps(1, 9, release="ortam-rc")
        self.assertIn("~/ortam-rc.tar.gz", before)
        self.assertEqual(re.findall(r"step (\d+):", before), [str(n) for n in range(1, 10)])
        self.assertIn("c-login", before.splitlines()[-1])

    def c_login(self, status):
        """c-login after c-prepare ended well, against a restored Control that answers `status`."""
        self.receipt("e")
        self.inv.prepare()
        (self.inv.run_dir / "c-carried.json").write_text(json.dumps(
            {"facts": [], "steps": [], "values": {}, "commands": ["c-prepare"]}))
        cluster = mock.Mock()
        cluster.status.return_value = status
        cluster.settings.return_value = {"api_url": "https://api.example.invalid:8443", "key_file": "k", "ca_cert": "c"}
        def once(what, check, timeout, interval=3.0):
            if not check():
                raise Stop(f"timed out waiting for {what}", "timed_out")
            return True
        self.printed = mock.Mock()
        with mock.patch.object(items, "Cluster", lambda inv, name: cluster), mock.patch("builtins.print", self.printed), \
                mock.patch.object(items, "wait_until", once):
            return qual.run_item(self.inv, "c-login")

    def test_c_login_comes_after_the_pages_new_full_backup_and_the_server_pointed_at_the_new_control(self):
        nodes = [{"node_id": "node-1", "status": "unreachable"}, {"node_id": "node-2", "status": "online"}]
        self.assertEqual(self.c_login({"restored_at": "2026-12-05T10:00:00Z", "last_backup_ok_at": "2026-12-05T10:05:00Z",
                                       "nodes": nodes}), 0)
        carried = json.loads((self.inv.run_dir / "c-carried.json").read_text())
        self.assertEqual(carried["facts"], [["c_backup_after_restore", True, None], ["c_surviving_node_online", True, None]])

    def test_c_login_before_the_backup_or_before_the_server_reports_ends_c(self):
        nodes = [{"node_id": "node-1", "status": "unreachable"}, {"node_id": "node-2", "status": "unreachable"}]
        self.assertEqual(self.c_login({"restored_at": "2026-12-05T10:00:00Z", "last_backup_ok_at": "2026-12-04T23:00:00Z",
                                       "nodes": nodes}), 1)
        body = json.loads((self.evidence / f"qual-c-{COMMIT[:7]}-1.json").read_text())
        self.assertEqual((body["stopped_at"], body["unexpected"]), ("order", ["c_backup_after_restore", "c_surviving_node_online"]))

    def test_a_carried_command_runs_once_and_only_after_its_predecessor(self):
        for name in items.NEEDS["c-prepare"]:
            self.receipt(name)
        self.assertIsNone(qual.prerequisite_problem(self.inv, "c-prepare"))
        self.assertIn("has not run", qual.prerequisite_problem(self.inv, "c-login"))
        self.inv.prepare()
        (self.inv.run_dir / "c-carried.json").write_text(json.dumps(
            {"facts": [], "steps": [], "values": {}, "commands": ["c-prepare"]}))
        self.assertIn("ran in this attempt", qual.prerequisite_problem(self.inv, "c-prepare"))
        self.assertIsNone(qual.prerequisite_problem(self.inv, "c-login"))

    def test_a_carried_command_with_an_unexpected_fact_ends_its_item(self):
        for name in items.NEEDS["c-prepare"]:
            self.receipt(name)

        def prepare(ctx):
            ctx.step("target")
            ctx.fact("c_archived_after_last_change", False)
        with mock.patch.dict(items.ITEMS, {"c-prepare": prepare}):
            self.assertEqual(qual.run_item(self.inv, "c-prepare"), 1)
        body = json.loads((self.evidence / f"qual-c-{COMMIT[:7]}-1.json").read_text())
        self.assertEqual((body["outcome"], body["stopped_at"], body["unexpected"]), ("stopped", "target", ["c_archived_after_last_change"]))
        with self.assertRaises(qual.Blocked):
            qual.run_item(self.inv, "c-login")

    def test_a_carried_command_that_ends_well_writes_no_receipt_and_carries_its_facts(self):
        for name in items.NEEDS["c-prepare"]:
            self.receipt(name)

        def prepare(ctx):
            ctx.step("target")
            ctx.fact("c_archived_after_last_change", True)
            ctx.carry["c-stopped"] = "digest"
        with mock.patch.dict(items.ITEMS, {"c-prepare": prepare}):
            self.assertEqual(qual.run_item(self.inv, "c-prepare"), 0)
        self.assertEqual(list(self.evidence.glob("qual-c-*")), [])
        carried = json.loads((self.inv.run_dir / "c-carried.json").read_text())
        self.assertEqual((carried["commands"], carried["facts"], carried["values"]),
                         (["c-prepare"], [["c_archived_after_last_change", True, None]], {"c-stopped": "digest"}))

    def test_an_inventory_value_inside_a_receipt_word_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            for word in ("control", "layout3", "generic"):
                s3 = {"endpoint": "https://fsn1.example.invalid", "region": "fsn1", "bucket_layout3": word,
                      "bucket_layout1": "qual-bucket-one", "backup_layout3": "qual-backup-three", "backup_layout1": "qual-backup-one"}
                self.assertIsNotNone(qual.vocabulary_problem(Inventory(inventory(d, s3=s3))), word)
        self.assertIsNone(qual.vocabulary_problem(self.inv))

    def test_the_tarball_is_the_path_line_not_the_checksum_line(self):
        out = ("Compiling...\n/home/u/ortam/target/ortam-0123456789ab-x86_64-linux.tar.gz\n"
               "e3b0c442  target/ortam-0123456789ab-x86_64-linux.tar.gz\n")
        self.assertEqual(items.tarball(out), "/home/u/ortam/target/ortam-0123456789ab-x86_64-linux.tar.gz")
        with self.assertRaises(Stop):
            items.tarball("e3b0c442  target/ortam-0123456789ab-x86_64-linux.tar.gz\n")

    def test_status_problems_ignore_promoted_disks_and_name_the_rest(self):
        st = {"nodes": [{"node_id": "node-1", "status": "fenced"},
                        {"node_id": "node-2", "status": "online", "protocol_supported": True, "network_fault": None,
                         "storage_fault": None, "wipe_debt_mib": 512}],
              "saves": {"attention": []}, "wal_archive": {"failing": False}, "last_backup_age_secs": 60,
              "backup_late": False, "oldest_backup_too_old": False, "bucket": {"level": "ok"},
              "gc_paused_reason": None, "restore_barrier_active": False,
              "quarantined_disks": [{"status": "promoted"}, {"status": "discarding"}]}
        self.assertEqual(status_problems(st, fenced=("node-1",)), ["wipe_debt:node-2"])
        st["nodes"][1]["wipe_fault"] = "the wipe failed"
        self.assertEqual(status_problems(st, fenced=("node-1",)), ["wipe_fault:node-2", "wipe_debt:node-2"])
        del st["nodes"][1]["wipe_fault"]
        st["quarantined_disks"].append({"status": "quarantined"})
        self.assertEqual(status_problems(st), ["node_fenced:node-1", "wipe_debt:node-2", "quarantined_disks"])
        st.update(backup_late=True, oldest_backup_too_old=True, bucket={"level": "warning"})
        self.assertEqual(status_problems(st, fenced=("node-1",))[1:4], ["backup_late", "oldest_backup_too_old", "bucket_warning"])


class Inventories(unittest.TestCase):
    def test_a_good_inventory_loads(self):
        with tempfile.TemporaryDirectory() as d:
            inv = Inventory(inventory(d))
            self.assertEqual(set(inv.machines), {"fresh-1", "fresh-2", "dr-1", "l3-control"})
            self.assertIn("qual-bucket-one", inv.private_values())

    def test_bad_inventories_are_refused(self):
        with tempfile.TemporaryDirectory() as d:
            for change in ({"release_commit": "abc"}, {"attempt": 0}, {"state_dir": str(REPO / "x")},
                           {"machines": {"fresh-1": {"ssh": "ubuntu@a"}}},
                           {"machines": {"fresh-1": {"ssh": "u@a"}, "fresh-2": {"ssh": "u@b", "pool_devices": ["sdb"]},
                                         "dr-1": {"ssh": "u@c"}, "l3-control": {"ssh": "u@c"}}},
                           {"artifacts_url": "http://example.invalid"},
                           # layout 3 runs the release commit after C: it must be the release shipped
                           {"fixed_commit": "a" * 40},
                           {"previous_release": {"repository": "https://git.example.invalid/ortam", "tag": "0.0.9", "commit": "c" * 40}},
                           {"previous_release": {"repository": "https://git.example.invalid/ortam", "tag": "v0.0.9", "commit": "c"}},
                           {"machines": {"fresh-1": {"ssh": "u@a", "pool_devices": ["/dev/nvme1n1p3"],
                                                     "raid": {"array": "/dev/md1", "member": "/dev/nvme0n1p4"}},
                                         "fresh-2": {"ssh": "u@b"}, "dr-1": {"ssh": "u@c"}, "l3-control": {"ssh": "u@c"}}},
                           # every machine is in the inventory from the start: dr-1 too
                           {"machines": {"fresh-1": {"ssh": "u@a", "pool_devices": ["/dev/nvme1n1p3"]},
                                         "fresh-2": {"ssh": "u@b", "pool_devices": ["/dev/nvme1n1p3"]}}}):
                with self.assertRaises((ValueError, KeyError), msg=change):
                    Inventory(inventory(d, **change))


class NetProbe(unittest.TestCase):
    def test_what_each_port_should_answer_from_a_sandbox(self):
        own, other = mock.Mock(address="198.51.100.8"), mock.Mock(address="198.51.100.7")
        apart = {p["name"]: e for p, e in items.n_probes("n3", own, other, {"control"})}
        self.assertEqual(apart["n3-own-8443"], ("no_answer",))
        self.assertEqual(apart["n3-own-8081"], ("no_answer",))
        self.assertEqual(apart["n3-gw-5432"], ("no_answer",))
        self.assertEqual(apart["n3-other-8443"], ("served",))
        # The cluster's internal endpoints must not be reached, also where they run.
        self.assertEqual(apart["n3-other-8081"], items.NOT_REACHED)
        self.assertEqual(apart["n3-other-9101"], items.NOT_REACHED)
        self.assertEqual(apart["n3-other-2222"], items.NOT_REACHED)
        self.assertEqual(apart["n3-other-5432"], items.NOT_REACHED)
        node = {p["name"]: e for p, e in items.n_probes("n2-1", own, other, {"node"})}
        self.assertEqual(node["n2-1-other-9101"], items.NOT_REACHED)
        self.assertEqual(node["n2-1-other-2222"], ("ssh",))
        self.assertEqual(node["n2-1-other-8443"], items.NOT_REACHED)
        both = {p["name"]: p for p, _ in items.n_probes("n2-2", own, other, {"control", "node"})}
        self.assertEqual(both["n2-2-other-8081"]["kind"], "heartbeat")
        self.assertEqual(len(both), 15)
        for name in list(both) + list(node) + list(apart):
            self.assertTrue(receipt.QUALIFIER.match(name), name)

    def test_an_internal_port_that_answers_is_unexpected(self):
        own, other = mock.Mock(address="198.51.100.8"), mock.Mock(address="198.51.100.7")
        answers = {p["name"]: "no_answer" for p, _ in items.n_probes("n2-2", own, other, {"control", "node"})}
        answers.update({"n2-2-other-8081": "http_401", "n2-2-other-9101": "tls_refused", "n2-2-other-8443": "served",
                        "n2-2-other-2222": "ssh", "n2-2-own-9101": "tls_refused"})
        ctx, cluster = mock.Mock(), mock.Mock()
        cluster.sh.return_value = json.dumps(answers)
        items.n_probe(ctx, cluster, "n-22", "n2-2", own, other, {"control", "node"})
        facts = {(c.args[0], c.kwargs["of"]): c.args[1] for c in ctx.fact.call_args_list}
        self.assertEqual(facts[("n_as_expected", "n2-2-own-9101")], False)
        self.assertEqual(facts[("n_as_expected", "n2-2-other-8443")], True)
        self.assertEqual(facts[("n_as_expected", "n2-2-other-2222")], True)
        self.assertEqual(facts[("n_as_expected", "n2-2-other-8081")], False)
        self.assertEqual(facts[("n_as_expected", "n2-2-other-9101")], False)
        self.assertEqual(facts[("n_answer", "n2-2-other-8081")], "http_401")

    def test_the_probe_tells_refused_ssh_and_tls_apart(self):
        import socket
        import threading

        def serve(reply):
            listener = socket.socket()
            listener.bind(("127.0.0.1", 0))
            listener.listen()

            def run():
                conn, _ = listener.accept()
                conn.sendall(reply)
                conn.close()
            threading.Thread(target=run, daemon=True).start()
            return listener.getsockname()[1]
        sys.path.insert(0, str(HERE / "remote"))
        try:
            import netprobe
        finally:
            sys.path.remove(str(HERE / "remote"))
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        self.assertEqual(netprobe.answer("127.0.0.1", port, "tcp"), "refused")
        self.assertEqual(netprobe.answer("127.0.0.1", serve(b"SSH-2.0-test\r\n"), "ssh"), "ssh")
        self.assertEqual(netprobe.answer("127.0.0.1", serve(b"not tls"), "tls"), "tls_refused")


class AnswerSetup(unittest.TestCase):
    """remote/answer_setup.py's reading of what setup shows, fed in pieces as a terminal gives it."""

    def test_a_value_cut_across_reads_is_taken_whole_and_answered_in_order(self):
        sys.path.insert(0, str(HERE / "remote"))
        try:
            import answer_setup
        finally:
            sys.path.remove(str(HERE / "remote"))
        with tempfile.TemporaryDirectory() as d:
            answers = answer_setup.Answers(str(Path(d) / "copy"))
            replies = [answers.replies(piece) for piece in (
                b"      Master Key:         0123456789ab", b"cdef\r\n      Backup passphrase:  pass", b"word-77\r\n\r\n",
                b"    Press Enter once both are stored outside this server. ", b"    Paste the Master Key from your copy: ",
                b"\r\n    Paste the backup passphrase from your copy: ")]
            self.assertEqual(replies, [b"", b"", b"", b"\n", b"0123456789abcdef\n", b"password-77\n"])
            self.assertEqual((Path(d) / "copy").read_bytes(), b"master_key=0123456789abcdef\npassphrase=password-77\n")
            self.assertEqual(answers.redact(b"a 0123456789abcdef and password-77"), b"a <master key> and <passphrase>")


class Release(unittest.TestCase):
    def test_the_scripts_may_be_later_than_the_release_only_outside_what_it_builds(self):
        with tempfile.TemporaryDirectory() as d:
            def git(*args):
                return subprocess.run(["git", "-C", d, "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
                                      capture_output=True, text=True, check=True).stdout.strip()

            def commit(path, text):
                (Path(d) / path).parent.mkdir(parents=True, exist_ok=True)
                (Path(d) / path).write_text(text)
                git("add", path)
                git("commit", "-qm", path)
                return git("rev-parse", "HEAD")
            git("init", "-q")
            release = commit("deploy/setup.sh", "1")
            inv = mock.Mock(commit=release)
            with mock.patch.object(qual, "REPO", Path(d)):
                self.assertEqual(qual.head_is_release(inv), release)
                for path in ("qualification/items.py", "spike/x.py", "docs/qualification.md", "README.md"):
                    head = commit(path, "later")
                    self.assertEqual(qual.head_is_release(inv), head)
                (Path(d) / "qualification/items.py").write_text("uncommitted")
                with self.assertRaises(qual.Blocked):
                    qual.head_is_release(inv)
                git("checkout", "-q", "--", "qualification/items.py")
                commit("deploy/setup.sh", "2")
                with self.assertRaises(qual.Blocked):
                    qual.head_is_release(inv)
                inv.commit = "0" * 40  # not in this history
                with self.assertRaises(qual.Blocked):
                    qual.head_is_release(inv)


class Reinstall(unittest.TestCase):
    """qualification/reinstall.py without a server or the Robot API."""

    S3 = {"S3_ENDPOINT": "https://nbg1.example.invalid", "S3_REGION": "nbg1", "S3_ACCESS_KEY_ID": "AKEXAMPLE",
          "S3_SECRET_ACCESS_KEY": "secret-example", "S3_BUCKET": "unused", "HCLOUD_TOKEN": "unused"}

    def test_the_storage_keys_go_under_the_names_the_lab_reads(self):
        self.assertEqual(reinstall.s3_env(self.S3), "ORTAM_S3_ENDPOINT=https://nbg1.example.invalid\nORTAM_S3_REGION=nbg1\n"
                                                    "ORTAM_S3_ACCESS_KEY=AKEXAMPLE\nORTAM_S3_SECRET_KEY=secret-example\n")

    def test_installimage_puts_every_partition_in_a_mirror_as_hetzner_does(self):
        lines = reinstall.installimage_config("fresh-1").splitlines()
        self.assertEqual([x for x in lines if x.startswith("PART")], ["PART swap swap 32G", "PART /boot ext3 1024M", "PART / ext4 all"])
        self.assertIn("SWRAIDLEVEL 1", lines)
        self.assertIn("HOSTNAME fresh-1", lines)

    def test_the_drives_are_emptied_before_installimage_once_old_arrays_and_groups_are_off(self):
        steps = reinstall.EMPTY
        self.assertLess(steps.index(reinstall.DEACTIVATE), steps.index("mdadm --stop --scan"))
        self.assertLess(steps.index("mdadm --stop --scan"), steps.index("wipefs -a"))
        self.assertLess(steps.index("wipefs -a"), steps.index("blkdiscard"))

    def test_a_secret_file_without_a_key_is_refused_without_its_values(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "c.json"
            path.write_text(json.dumps({"username": "someone", "password": "pa\nss"}))
            with self.assertRaises(SystemExit) as e:
                reinstall.load(str(path), ("username", "password", "ssh_fingerprint"))
            self.assertIn("password, ssh_fingerprint", str(e.exception))
            self.assertNotIn("someone", str(e.exception))

    def test_a_dry_run_reads_only(self):
        calls, scripts = [], []
        robot = mock.Mock()
        robot.server_number.return_value = 7
        robot.call.side_effect = lambda method, path, form=None: calls.append((method, path)) or {"rescue": {"active": False}}

        def fake_ssh(address, script, known_hosts=None, stdin=None, check=True, timeout=600):
            scripts.append(script)
            self.assertNotIn(b"secret-example", stdin or b"")  # the dry run sends no secret
            return 0, "absent\n"
        args = mock.Mock(address="198.51.100.7", hostname="fresh-1", deploy_from="HEAD")
        with mock.patch.object(reinstall, "ssh", fake_ssh), mock.patch("builtins.print"):
            reinstall.dry_run(args, robot, self.S3, b"")
        self.assertEqual([m for m, _ in calls], ["GET"])
        for script in scripts:
            for change in ("installimage", "wipefs", "blkdiscard", "mdadm", "reboot", "useradd", "lab_egress_guard\"", "mv "):
                self.assertNotIn(change, script)


class Helpers(unittest.TestCase):
    def test_marker_is_written_at_every_gib_and_found_again(self):
        sys.path.insert(0, str(HERE / "remote"))
        try:
            import marker
        finally:
            sys.path.pop(0)
        with tempfile.TemporaryDirectory() as d:
            device = Path(d) / "device"
            with open(device, "wb") as f:
                f.truncate(3 * marker.GIB + 4096)
            seed = "0123456789abcdef"
            run = [sys.executable, str(HERE / "remote" / "marker.py")]
            # 1 and 2 GiB; not 3 GiB, in the last GiB, where LVM's tail after its last extent lies.
            self.assertEqual(subprocess.run(run + ["read", str(device), seed], capture_output=True, text=True).stdout.strip(),
                             '{"offsets": 2, "marker": 0, "zero": 2}')
            self.assertEqual(subprocess.run(run + ["write", str(device), seed], capture_output=True, text=True).stdout.strip(), "2")
            self.assertEqual(json.loads(subprocess.run(run + ["read", str(device), seed], capture_output=True, text=True).stdout),
                             {"offsets": 2, "marker": 2, "zero": 0})
            self.assertNotIn(b"MARKER-" + seed.encode(), (HERE / "remote" / "marker.py").read_bytes())

    def test_memwatch_summary(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "samples.jsonl"
            rows = [{"t": 1, "total_mib": 4000, "available_mib": 3000, "psi_full_us": 100, "oom_kill": 0, "pss_mib": {"agent": 300}},
                    {"t": 2, "total_mib": 4000, "available_mib": 500, "psi_full_us": 2100, "oom_kill": 1,
                     "pss_mib": {"agent": 200, "language-servers": 900}}]
            path.write_text("".join(json.dumps(r) + "\n" for r in rows))
            # The guest's journal of ortam-guest, as journalctl -o cat prints it: two terms, one kill.
            journal = Path(d) / "journalctl"
            journal.write_text("#!/bin/sh\nprintf '%s\\n' 'started' 'WARN memory_low_term pid=5' 'WARN memory_low_term pid=6' "
                               "'WARN memory_low_kill pid=6' 'INFO memory_low_ended'\n")
            journal.chmod(0o755)
            out = json.loads(subprocess.run([sys.executable, str(HERE / "remote" / "memwatch.py"), "summary", str(path)],
                                            capture_output=True, text=True, check=True,
                                            env={**os.environ, "PATH": f"{d}:{os.environ['PATH']}"}).stdout)
            self.assertEqual(out, {"samples": 2, "memory_total_mib": 4000, "min_available_mib": 500, "max_used_mib": 3500,
                                   "psi_full_ms": 2.0, "oom_kills": 1, "memory_low_terms": 2, "memory_low_kills": 1,
                                   "peak_pss_mib": {"agent": 300, "language-servers": 900}})


class DryRun(unittest.TestCase):
    """Every command's plan and arguments print on this computer without reaching a machine."""

    def run_qual(self, *args):
        return subprocess.run([sys.executable, str(HERE / "qual.py"), *args], capture_output=True, text=True,
                              env=dict(os.environ, PATH="/usr/bin:/bin"))

    def test_plan_prints_every_step(self):
        out = self.run_qual("plan")
        self.assertEqual(out.returncode, 0, out.stderr)
        for item in items.ORDER:
            self.assertIn(f"{item}: receipt", out.stdout)
            for name, _, _ in items.STEPS[item]:
                self.assertIn(f". {name} [", out.stdout)

    def test_every_item_dry_runs_without_touching_anything(self):
        with tempfile.TemporaryDirectory() as d:
            inv = inventory(d)
            for command in (*items.ORDER, "preflight", "reinstalled"):
                out = self.run_qual(command, "fresh-1", "--inventory", str(inv), "--dry-run") if command == "reinstalled" \
                    else self.run_qual(command, "--inventory", str(inv), "--dry-run")
                self.assertEqual(out.returncode, 0, f"{command}: {out.stderr}")
                for value in PRIVATE[:3]:
                    self.assertNotIn(value, out.stdout + out.stderr)
            self.assertFalse((Path(d) / "state").exists())

    def test_a_bad_inventory_is_refused_before_anything_runs(self):
        with tempfile.TemporaryDirectory() as d:
            out = self.run_qual("d", "--inventory", str(inventory(d, attempt="one")), "--dry-run")
            self.assertEqual(out.returncode, 2)


if __name__ == "__main__":
    unittest.main()
