"""Checks of vscode.py that need no Sandbox and no browser.

    python3 -m unittest discover -s qualification -p 'test_*.py'
"""

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

import items
import vscode

FOLDER = "/home/developer/src/ripgrep"
# What the driver printed in a run against a local VS Code server (2026-12-09), with item E's
# folder and files in place of that run's.
PASSED = [
    {"action": "open_folder", "folder": FOLDER, "seconds": 1.6},
    {"action": "trust", "state": "trusted"},
    {"action": "open_file", "tab": "main.rs"},
    {"action": "definition", "moved": True, "seconds": 0.32, "to": ["args.rs, preview", "Ln 4, Col 20"]},
    {"action": "edit", "tab": "main.rs"},
    {"action": "definition", "moved": True, "seconds": 0.26, "to": ["args.rs, preview", "Ln 4, Col 20"]},
    {"action": "edit", "tab": "main.rs"},
    {"action": "reload", "round": 1},
    {"action": "looking"},
    {"action": "closed"},
]


def lines(events):
    return [json.dumps({"t": 1.0, **e}) + "\n" for e in events]


def answer(events=PASSED, raw=None, **over):
    given = {"folder": FOLDER, "file": "crates/core/main.rs", "saved_on_disk": True, "nonce": "ab12",
             "terminal_said": "ab12", "build_exit": 0, "driver_exit": 0, "tunnel_alive": True, **over}
    return vscode.answers(raw if raw is not None else lines(events), **given)


def without(action):
    return [e for e in PASSED if e["action"] != action]


class Answers(unittest.TestCase):
    def test_every_checklist_name_is_answered_and_only_those(self):
        names = {name for name, _ in items.CHECKLIST}
        self.assertEqual(set(answer()), names)
        self.assertEqual(set(vscode.SCRIPTED) | set(vscode.NOT_SCRIPTED), names)
        self.assertFalse(set(vscode.SCRIPTED) & set(vscode.NOT_SCRIPTED))

    def test_a_good_run_answers_yes_to_all_it_scripts_and_leaves_the_agent_to_the_person(self):
        got = answer()
        self.assertEqual({n for n, v in got.items() if v is True}, set(vscode.SCRIPTED))
        self.assertEqual({n for n, v in got.items() if v is None}, set(vscode.NOT_SCRIPTED))

    def test_no_window_on_the_folder_is_not_connected(self):
        got = answer(without("open_folder"))
        self.assertFalse(got["e_connected"])
        self.assertFalse(got["e_opened_workspace"])
        self.assertFalse(got["e_stayed_connected"])
        other = [dict(e, folder="/home/developer/other") if e["action"] == "open_folder" else e for e in PASSED]
        self.assertFalse(answer(other)["e_connected"])

    def test_the_workspace_needs_trust_and_the_file_open(self):
        restricted = [dict(e, state="restricted") if e["action"] == "trust" else e for e in PASSED]
        self.assertFalse(answer(restricted)["e_opened_workspace"])
        self.assertFalse(answer(without("open_file"))["e_opened_workspace"])
        other_tab = [dict(e, tab="Welcome") if e["action"] == "open_file" else e for e in PASSED]
        self.assertFalse(answer(other_tab)["e_opened_workspace"])
        no_tab = [dict(e, tab=None) if e["action"] == "open_file" else e for e in PASSED]
        self.assertFalse(answer(no_tab)["e_opened_workspace"])
        now = [dict(e, state="trusted now") if e["action"] == "trust" else e for e in PASSED]
        self.assertTrue(answer(now)["e_opened_workspace"])

    def test_an_edit_counts_only_when_the_file_on_disk_has_it(self):
        self.assertFalse(answer(saved_on_disk=False)["e_edited_saved"])
        self.assertFalse(answer(without("edit"))["e_edited_saved"])

    def test_a_save_counts_only_from_this_run(self):
        self.assertTrue(vscode.saved_since("// exp33 0 1796833114\n", 1796833000))
        self.assertFalse(vscode.saved_since("// exp33 0 1796833114\n", 1796833200))
        self.assertFalse(vscode.saved_since("}\n", 0))
        self.assertFalse(vscode.saved_since("", 0))

    def test_the_language_server_answered_only_when_a_definition_moved_the_editor(self):
        stuck = [{"action": "definition", "moved": False, "at": ["main.rs", "Ln 1, Col 1"]} if e["action"] == "definition" else e
                 for e in PASSED]
        self.assertFalse(answer(stuck)["e_language_server"])
        self.assertFalse(answer(without("definition"))["e_language_server"])

    def test_terminal_and_build_come_from_the_sandbox_files(self):
        self.assertFalse(answer(terminal_said="")["e_terminal"])
        self.assertFalse(answer(terminal_said="other")["e_terminal"])
        self.assertFalse(answer(build_exit=101)["e_build_ran"])
        self.assertFalse(answer(build_exit=None)["e_build_ran"])

    def test_any_trouble_means_not_connected_the_whole_time(self):
        for events in ([*PASSED[:4], {"action": "failed", "folder": FOLDER, "error": "Timeout"}, *PASSED[4:]],
                       [*PASSED, {"action": "hung"}], without("closed")):
            self.assertFalse(answer(events)["e_stayed_connected"], events)
        self.assertFalse(answer(raw=[*lines(PASSED), "Traceback (most recent call last):\n"])["e_stayed_connected"])
        self.assertFalse(answer(raw=[*lines(PASSED), "[1, 2]\n"])["e_stayed_connected"])
        self.assertFalse(answer(driver_exit=1)["e_stayed_connected"])
        self.assertFalse(answer(tunnel_alive=False)["e_stayed_connected"])
        self.assertTrue(answer(raw=[*lines(PASSED), "\n"])["e_stayed_connected"])


class Token(unittest.TestCase):
    def test_the_token_goes_on_input_and_never_into_the_output_file(self):
        token = "f" * 64
        with tempfile.TemporaryDirectory() as d:
            out, err = Path(d) / "out.jsonl", Path(d) / "err"
            echo = ("import json, sys; t = sys.stdin.readline().strip(); print(json.dumps({'action': 'x', 'url': '/?tkn=' + t})); "
                    "sys.stderr.write('Error: /?tkn=' + t + '\\n')")
            b = vscode.Browser(sys.executable, ["-I", "-c", echo], token, out, err)
            self.assertEqual(b.end(timeout=30), 0)
            self.assertNotIn(token, " ".join(map(str, b.proc.args)))
            for path in (out, err):
                self.assertNotIn(token, path.read_text())
                self.assertIn("<token>", path.read_text())
            self.assertTrue(b.said("x"))

    def test_the_server_stop_does_not_match_its_own_shell(self):
        pattern = re.search(r"pgrep -of -- '([^']+)'", vscode.STOP_SERVER).group(1)
        self.assertIsNone(re.search(pattern, vscode.STOP_SERVER))
        self.assertIsNotNone(re.search(pattern, vscode.SETUP))


if __name__ == "__main__":
    unittest.main()
