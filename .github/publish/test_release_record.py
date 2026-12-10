#!/usr/bin/env python3
"""Tests of check-release-record.py: python3 -m unittest discover -s .github/publish"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
CHECKLIST = ("# Release checklist\n\n## Code\n\n- [ ] Not copied: CI is green.\n\n## Bare metal\n\n"
             "- [ ] `spike/exp14_vertical_slice_2node.py`: every gate passes.\n"
             "- [ ] `spike/exp16_restore_drill.py`: every item passes.\n"
             "- [ ] Gate G1 of [ADR 0025](decisions/0025.md) passes (`g1_gate`), and so does the heavy writer's (`heavy_gate`).\n"
             "- [ ] A person installs Ortam.\n"
             "- [ ] The drill passes with the loop on: `spike/exp16_restore_drill.py --gc-interval-secs <seconds>`, more than 0.\n"
             "\n## Publication\n\n- [ ] Not copied either.\n")
# An exp14 of three gates.
EXP14_SPIKE = 'GATES = "ABC"\n'
QUALIFIED, CANDIDATE, OTHER = "a" * 40, "b" * 40, "c" * 40
HEAD = f"# v0.1.1\n\nQualified commit: {QUALIFIED}\nEarlier candidate: {CANDIDATE}: only docs/ differs\n\n"
# Two runs that together pass the three gates.
EXP14 = ("- [x] `spike/exp14_vertical_slice_2node.py`: every gate passes. "
         "Receipts: `docs/evidence/exp14-ab.json`, `docs/evidence/exp14-c.json`.")
DRILL = "- [x] `spike/exp16_restore_drill.py`: every item passes. Receipt: `docs/evidence/exp16.json`."
G1 = ("- [x] Gate G1 of [ADR 0025](../decisions/0025.md) passes (`g1_gate`), and so does the heavy writer's (`heavy_gate`). "
      "Receipts: [`exp40-g1`](../evidence/exp40-g1.json), [`exp40-heavy`](../evidence/exp40-heavy.json).")
PERSON = "- [x] A person installs Ortam. waived: nobody outside wrote a receipt; approved by The Owner 2026-12-10."
GC_ON = ("- [x] The drill passes with the loop on: `spike/exp16_restore_drill.py --gc-interval-secs <seconds>`, more than 0. "
         "Receipt: `docs/evidence/exp16-gc-on.json`.")
RECORD = f"{HEAD}{EXP14}\n{DRILL}\n{G1}\n{PERSON}\n{GC_ON}\n"
RECORD_WAIVERS = "waived: A person installs Ortam. (nobody outside wrote a receipt; approved by The Owner 2026-12-10)\n"
RECEIPTS = {
    "exp14-ab.json": {"provenance": {"git_commit": QUALIFIED}, "gates_requested": ["14A", "14B", "14C"], "all_passed": False,
                      "gates": {"14a_ssh": {"passed": True}, "14b_save": {"passed": True}, "14c_timing": {"passed": False}}},
    "exp14-c.json": {"provenance": {"git_commit": QUALIFIED}, "gates_requested": ["14C"], "all_passed": True,
                     "gates": {"14c_timing": {"passed": True}}},
    "exp14-left.json": {"provenance": {"git_commit": QUALIFIED}, "gates_requested": ["14C"], "all_passed": False,
                        "gates": {"14c_timing": {"passed": True}}, "volume_groups_left": {"volume_groups": ["vg"]}},
    # An exp14 receipt from before `gates_requested`: it cannot say which gates passed.
    "exp14-old.json": {"provenance": {"git_commit": QUALIFIED}, "all_passed": True},
    # Each kind of receipt keeps its commit in its own place; a short name counts.
    "exp16.json": {"experiment": "exp16-restore-drill", "provenance": {"git_commit": QUALIFIED[:7]}, "all_passed": True},
    "exp40-g1.json": {"git_commit": CANDIDATE, "passed": True, "g1_gate": True},
    "exp40-heavy.json": {"git_commit": CANDIDATE, "passed": True, "g1_gate": False,
                         "heavy_gate": {"passed": True, "adr_scale": True, "latency": "no worse"}},
    # Light cuts passed, but not G1 itself.
    "exp40-not-g1.json": {"git_commit": CANDIDATE, "passed": True, "g1_gate": False},
    # Passed, but at a smaller scale; and passed by an older exp40 without the sandwich's latency.
    "exp40-heavy-small.json": {"git_commit": CANDIDATE, "passed": True, "g1_gate": False,
                               "heavy_gate": {"passed": True, "adr_scale": False, "latency": "no worse"}},
    "exp40-heavy-unjudged.json": {"git_commit": CANDIDATE, "passed": True, "g1_gate": False,
                                  "heavy_gate": {"passed": True, "adr_scale": True, "latency": "undecidable"}},
    # A qualification receipt: started from an earlier build, it ran the release it names.
    "qual-c.json": {"git_commit": OTHER, "facts": {"fixed_commit": QUALIFIED}},
    "qual-d.json": {"git_commit": QUALIFIED, "facts": {"fixed_commit": OTHER}},
    "exp15.json": {"commit": QUALIFIED[:9]},
    # The drill with Control's GC loop on, off, on but failed, and from before it recorded the loop.
    "exp16-gc-on.json": {"experiment": "exp16-restore-drill", "all_passed": True,
                         "provenance": {"git_commit": QUALIFIED, "control_flags": {"gc_grace_secs": 0, "gc_interval_secs": 30}}},
    "exp16-gc-off.json": {"experiment": "exp16-restore-drill", "all_passed": True,
                          "provenance": {"git_commit": QUALIFIED, "control_flags": {"gc_grace_secs": 0, "gc_interval_secs": 0}}},
    "exp16-gc-on-failed.json": {"experiment": "exp16-restore-drill", "all_passed": False,
                                "provenance": {"git_commit": QUALIFIED, "control_flags": {"gc_interval_secs": 30}}},
    "exp16-off-no-result.json": {"experiment": "exp16-restore-drill",
                                 "provenance": {"git_commit": QUALIFIED, "control_flags": {"gc_interval_secs": 0}}},
    "exp16-unrecorded.json": {"experiment": "exp16-restore-drill", "all_passed": True,
                              "provenance": {"git_commit": QUALIFIED, "control_flags": {"gc_grace_secs": 0}}},
    # No result at all: it says nothing failed, but nothing passed either.
    "exp16-gc-on-no-result.json": {"experiment": "exp16-restore-drill",
                                   "provenance": {"git_commit": QUALIFIED, "control_flags": {"gc_interval_secs": 30}}},
    # Another experiment that happens to record such a flag is not the drill.
    "other-gc-on.json": {"experiment": "exp99", "all_passed": True,
                         "provenance": {"git_commit": QUALIFIED, "control_flags": {"gc_interval_secs": 30}}},
    "old.json": {"git_commit": OTHER},
    "nameless.json": {"experiment": "x"},
    "failed.json": {"provenance": {"git_commit": QUALIFIED}, "all_passed": False},
    "stopped.json": {"git_commit": QUALIFIED, "outcome": "stopped"},
    "passed.json": {"git_commit": QUALIFIED, "outcome": "completed", "all_passed": True},
    # exp40: a light run, then a heavy-writer run whose own gate failed.
    "light-failed.json": {"provenance": {"git_commit": QUALIFIED}, "passed": False, "g1_gate": False},
    "heavy-failed.json": {"provenance": {"git_commit": QUALIFIED}, "passed": True, "heavy_gate": {"passed": False}},
    "measured.json": {"provenance": {"git_commit": QUALIFIED}, "passed": None, "heavy_gate": {"passed": None}},
}


class ReleaseRecord(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.write("docs/release-checklist.md", CHECKLIST)
        self.write("spike/exp14_vertical_slice_2node.py", EXP14_SPIKE)
        for name, receipt in RECEIPTS.items():
            self.write(f"docs/evidence/{name}", json.dumps(receipt))

    def write(self, path, text):
        os.makedirs(os.path.dirname(os.path.join(self.dir, path)), exist_ok=True)
        with open(os.path.join(self.dir, path), "w") as f:
            f.write(text)

    def check(self, record):
        if record is not None:
            self.write("docs/releases/v0.1.1.md", record)
        return subprocess.run([sys.executable, "-I", os.path.join(HERE, "check-release-record.py"), "v0.1.1"],
                              capture_output=True, text=True, cwd=self.dir)

    def test_every_item_ticked_with_receipts_of_the_qualified_commit_or_a_candidate_passes_and_waivers_are_listed(self):
        result = self.check(RECORD)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(result.stdout, RECORD_WAIVERS)
        # A note after an item that names a gate is no part of the item: no gate is asked for.
        result = self.check(RECORD.replace("Receipt: `docs/evidence/exp16-gc-on.json`.", "Receipt: `docs/evidence/exp16-gc-on.json`. Not `g1_gate`."))
        self.assertEqual((result.returncode, result.stdout), (0, RECORD_WAIVERS))
        # A drill run with the loop off says so, or predates the field; any other kind of receipt
        # may stand beside it.
        for receipt in ("exp16-gc-off.json", "exp16.json, `docs/evidence/qual-c.json", "exp16.json, `docs/evidence/exp15.json",
                        "exp16.json, `docs/evidence/passed.json", "exp16.json, `docs/evidence/measured.json",
                        # On another item an exp14 receipt is judged as a whole, like any other.
                        "exp16.json, `docs/evidence/exp14-c.json"):
            result = self.check(RECORD.replace("exp16.json", receipt, 1))
            self.assertEqual(result.returncode, 0, (receipt, result.stdout))

    def test_refuses_what_is_not_met(self):
        r = "docs/releases/v0.1.1.md"
        for record, problem in (
                (None, f"{r} does not exist"),
                (RECORD.replace("- [x] `spike/exp16", "- [ ] `spike/exp16"), f"{r}:7: not ticked"),
                (RECORD.replace(" Receipt: `docs/evidence/exp16.json`", ""), f"{r}:7: names no receipt"),
                (RECORD.replace("exp16.json", "exp16-gone.json"), f"{r}:7: docs/evidence/exp16-gone.json does not exist"),
                (RECORD.replace("exp40-g1.json", "README.md").replace("exp40-heavy.json", "README.md"), f"{r}:8: names no receipt"),
                (RECORD.replace("exp40-g1.json", "exp40-not-g1.json"), f"{r}:8: no receipt shows that g1_gate passed"),
                (RECORD.replace(", [`exp40-heavy`](../evidence/exp40-heavy.json)", ""), f"{r}:8: no receipt shows that heavy_gate passed"),
                (RECORD.replace("exp40-heavy.json", "exp40-heavy-small.json"), f"{r}:8: no receipt shows that heavy_gate passed"),
                (RECORD.replace("exp40-heavy.json", "exp40-heavy-unjudged.json"), f"{r}:8: no receipt shows that heavy_gate passed"),
                (RECORD.replace("exp16.json", "old.json"), f"{r}:7: docs/evidence/old.json was made at {OTHER}, neither"),
                # The plain drill item needs a run with the loop off: its checks are the stricter.
                (RECORD.replace("exp16.json", "exp16-gc-on.json", 1), f"{r}:7: no receipt is of the restore drill with the GC loop off"),
                (RECORD.replace("exp16.json", "passed.json", 1), f"{r}:7: no receipt is of the restore drill with the GC loop off"),
                (RECORD.replace("exp16.json", "exp16-off-no-result.json", 1), f"{r}:7: no receipt is of the restore drill with the GC loop off"),
                # A note after the item that names the flag does not make it the loop-on item.
                (RECORD.replace("every item passes. Receipt: `docs/evidence/exp16.json`",
                                "every item passes. Run with `--gc-interval-secs 30`. Receipt: `docs/evidence/exp16-gc-on.json`"),
                 f"{r}:7: no receipt is of the restore drill with the GC loop off"),
                (RECORD.replace("Receipt: `docs/evidence/exp16-gc-on.json`", "Receipt: `docs/evidence/exp16-gc-off.json`, `g1_gate`"),
                 f"{r}:10: no receipt is of the restore drill with the GC loop on"),
                (RECORD.replace("exp16.json", "nameless.json"), f"{r}:7: docs/evidence/nameless.json names no commit"),
                (RECORD.replace("exp16.json", "failed.json"), f"{r}:7: docs/evidence/failed.json says it failed: all_passed is false"),
                (RECORD.replace("exp16.json", "light-failed.json"), f"{r}:7: docs/evidence/light-failed.json says it failed: passed is false"),
                (RECORD.replace("exp16.json", "heavy-failed.json"), f"{r}:7: docs/evidence/heavy-failed.json says it failed: heavy_gate.passed"),
                (RECORD.replace("exp16.json", "stopped.json"), f'{r}:7: docs/evidence/stopped.json says it failed: outcome is "stopped"'),
                (RECORD.replace("exp16.json", "qual-d.json"), f"{r}:7: docs/evidence/qual-d.json was made at {OTHER}"),
                # Off exp14's item, the partial run is judged as a whole: it did not pass.
                (RECORD.replace("exp16.json", "exp14-ab.json"), f"{r}:7: docs/evidence/exp14-ab.json says it failed: all_passed is false"),
                # On exp14's item, the receipts together must pass every gate.
                (RECORD.replace(", `docs/evidence/exp14-c.json`", ""), f"{r}:6: no receipt shows that exp14's 14C passed"),
                (RECORD.replace("exp14-c.json", "exp14-left.json"), f"{r}:6: docs/evidence/exp14-left.json says it failed: it left volume groups behind"),
                (RECORD.replace("`docs/evidence/exp14-ab.json`, `docs/evidence/exp14-c.json`", "`docs/evidence/exp14-old.json`"),
                 f"{r}:6: no receipt shows that exp14's 14A, 14B, 14C passed"),
                (RECORD.replace("`docs/evidence/exp14-ab.json`, `docs/evidence/exp14-c.json`", "`docs/evidence/exp16.json`"),
                 f"{r}:6: no receipt shows that exp14's 14A, 14B, 14C passed"),
                (RECORD.replace(f"Earlier candidate: {CANDIDATE}: only docs/ differs\n", ""),
                 f"{r}:7: docs/evidence/exp40-g1.json was made at {CANDIDATE}"),  # one line up
                (RECORD.replace(f"Earlier candidate: {CANDIDATE}: only docs/ differs", f"Earlier candidate: {CANDIDATE}"),
                 "docs/evidence/exp40-g1.json was made at"),
                (RECORD.replace(f"Qualified commit: {QUALIFIED}", f"Qualified commit: {QUALIFIED[:7]}"),
                 "names no single qualified commit"),
                (RECORD.replace("; approved by The Owner 2026-12-10", ""), f"{r}:9: names no receipt"),
                (RECORD.replace(" 2026-12-10", ""), f"{r}:9: names no receipt"),
                (RECORD.replace("2026-12-10", "2026-13-45"), f"{r}:9: the waiver's date 2026-13-45 is not a date"),
                (f"{HEAD}{EXP14}\n{DRILL}\n{PERSON}\n{GC_ON}\n", f"{r} leaves out the checklist item: Gate G1 of ADR 0025 passes"),
                (RECORD.replace("exp16-gc-on.json", "exp16-gc-off.json"), f"{r}:10: no receipt is of the restore drill with the GC loop on"),
                (RECORD.replace("exp16-gc-on.json", "exp16-unrecorded.json"), f"{r}:10: no receipt is of the restore drill with the GC loop on"),
                (RECORD.replace("exp16-gc-on.json", "other-gc-on.json"), f"{r}:10: no receipt is of the restore drill with the GC loop on"),
                (RECORD.replace("exp16-gc-on.json", "exp16-gc-on-no-result.json"), f"{r}:10: no receipt is of the restore drill with the GC loop on"),
                (RECORD.replace("exp16-gc-on.json", "exp16-gc-on-failed.json"),
                 f"{r}:10: docs/evidence/exp16-gc-on-failed.json says it failed: all_passed is false"),
                (RECORD.replace("Gate G1 of", "Gate G1, of"), f"{r} leaves out the checklist item: Gate G1")):
            result = self.check(record)
            self.assertEqual(result.returncode, 1, record)
            self.assertIn(problem, result.stdout)

    def test_without_exp14_s_gates_the_item_cannot_be_judged(self):
        os.remove(os.path.join(self.dir, "spike/exp14_vertical_slice_2node.py"))
        result = self.check(RECORD)
        self.assertEqual(result.returncode, 1)
        self.assertIn("docs/releases/v0.1.1.md:6: cannot read the gates of exp14 from spike/exp14_vertical_slice_2node.py",
                      result.stdout)

    def test_a_checklist_without_bare_metal_items_is_refused(self):
        self.write("docs/release-checklist.md", "# Release checklist\n\n- [ ] One.\n")
        result = self.check(RECORD)
        self.assertEqual(result.returncode, 1)
        self.assertIn('no items under "## Bare metal"', result.stdout)


if __name__ == "__main__":
    unittest.main()
