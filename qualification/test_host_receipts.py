"""host_receipts.py and reinstall.py's refusal to lose receipts, with no server.

    python3 -m unittest discover -s qualification -p 'test_*.py'
"""

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import host_receipts
import reinstall


def git(repo, *args, data=None):
    return subprocess.run(["git", "-C", str(repo), *args], input=data, capture_output=True, check=True).stdout


class Receipts(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.root = Path(self.dir.name)
        self.repo = self.root / "repo"
        (self.repo / "docs" / "evidence").mkdir(parents=True)
        git(self.repo, "init", "-q")
        (self.repo / "docs" / "evidence" / "committed.json").write_text('{"a": 1}\n')
        git(self.repo, "add", ".")
        git(self.repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "x")
        # A receipt removed from the working tree stays held: its blob is in the repository.
        (self.repo / "docs" / "evidence" / "committed.json").unlink()
        (self.repo / "docs" / "evidence" / "copied.json").write_text('{"b": 2}\n')

    def server(self):
        """A server's receipt directories, as LIST reads them (run here, on this computer)."""
        srv = self.root / "srv"
        for rel, text in (("slice/docs/evidence/committed.json", '{"a": 1}\n'), ("slice/docs/evidence/copied.json", '{"b": 2}\n'),
                          ("spike/evidence/new.json", '{"c": 3}\n'), ("spike/evidence/sub/deeper.log", "log\n"),
                          ("root-q-evidence/kept.json", '{"d": 4}\n')):
            (srv / rel).parent.mkdir(parents=True, exist_ok=True)
            (srv / rel).write_text(text)
        (srv / "root-loose-evidence.json").write_text('{"e": 5}\n')  # a file the pattern names, not a directory
        (srv / "spike/evidence/link.json").symlink_to(srv / "spike/evidence/new.json")
        dirs = [str(srv / "slice/docs/evidence"), str(srv / "spike/evidence"), str(srv / "root-*evidence*"), str(srv / "absent")]

        def run(command, stdin):
            self.assertTrue(command.startswith("python3 - "))
            done = subprocess.run([sys.executable, "-", *dirs], input=stdin, capture_output=True)
            return done.returncode, done.stdout
        return srv, run

    def test_only_receipts_held_nowhere_here_are_named(self):
        srv, run = self.server()
        found = host_receipts.listing(run)
        self.assertEqual(sorted(Path(r["path"]).name for r in found),
                         ["committed.json", "copied.json", "deeper.log", "kept.json", "new.json", "root-loose-evidence.json"])
        for r in found:  # the blob id is git's
            self.assertEqual(r["blob"], git(self.repo, "hash-object", r["path"]).decode().strip())
            self.assertEqual(r["sha256"], hashlib.sha256(Path(r["path"]).read_bytes()).hexdigest())
        kept = self.root / "kept"
        kept.mkdir()
        (kept / "renamed.json").write_text('{"d": 4}\n')  # held by its bytes, under any name
        missing = host_receipts.unkept(found, [kept], repo=self.repo)
        self.assertEqual(sorted(Path(r["path"]).name for r in missing), ["deeper.log", "new.json", "root-loose-evidence.json"])

    def test_a_listing_that_fails_is_never_taken_as_empty(self):
        with self.assertRaises(RuntimeError):
            host_receipts.listing(lambda command, stdin: (127, b""))
        srv, run = self.server()
        # A directory below, the parent of a wildcard pattern, and the parent of a plain one.
        for locked in (srv / "spike/evidence/sub", srv, srv / "spike"):
            locked.chmod(0)
            try:
                with self.assertRaises(RuntimeError, msg=locked):
                    host_receipts.listing(run)
            finally:
                locked.chmod(0o755)
        (srv / "spike/evidence/sub").chmod(0o444)  # its names readable, its files not reachable
        try:
            with self.assertRaises(RuntimeError):
                host_receipts.listing(run)
        finally:
            (srv / "spike/evidence/sub").chmod(0o755)

    def test_an_object_no_commit_reaches_is_not_held(self):
        data = b'{"dangling": 1}\n'
        blob = git(self.repo, "hash-object", "-w", "--stdin", data=data).decode().strip()
        receipt = {"path": "/x/dangling.json", "sha256": hashlib.sha256(data).hexdigest(), "blob": blob}
        self.assertEqual(host_receipts.unkept([receipt], repo=self.repo), [receipt])

    def test_fetch_copies_and_never_replaces_other_bytes(self):
        srv, run = self.server()
        found = [r for r in host_receipts.listing(run) if r["path"].endswith("new.json")]
        into = self.root / "into"
        cat = lambda command: (0, Path(command.split("-- ", 1)[1].strip("'")).read_bytes())
        host_receipts.fetch(cat, found, into)
        self.assertEqual((into / "new.json").read_text(), '{"c": 3}\n')
        host_receipts.fetch(cat, found, into)  # the same bytes: nothing to do
        (into / "new.json").write_text("other")
        with self.assertRaises(SystemExit):
            host_receipts.fetch(cat, found, into)
        (into / "new.json").unlink()
        (into / "new.json").symlink_to(self.root / "elsewhere.json")  # never written through
        with self.assertRaises(SystemExit):
            host_receipts.fetch(cat, found, into)
        self.assertFalse((self.root / "elsewhere.json").exists())
        with self.assertRaises(SystemExit):
            host_receipts.fetch(lambda command: (1, b""), [{**found[0], "path": "/gone/other.json"}], into)
        with self.assertRaises(SystemExit):
            host_receipts.fetch(lambda command: (0, b"changed"), [{**found[0], "path": "/x/third.json"}], into)
        with mock.patch.object(host_receipts, "ssh_runner") as runner, self.assertRaises(SystemExit) as refused:
            host_receipts.main(["check", "root@192.0.2.1", str(into)])  # check takes its directories with --kept
        self.assertEqual(refused.exception.code, 2)
        runner.assert_not_called()
        with mock.patch.object(host_receipts, "ssh_runner") as runner, self.assertRaises(SystemExit) as refused:
            host_receipts.main(["fetch", "root@192.0.2.1"])  # fetch needs its directory
        self.assertEqual(refused.exception.code, 2)
        runner.assert_not_called()


class Reinstall(unittest.TestCase):
    def test_a_server_whose_receipts_are_not_held_or_cannot_be_read_is_refused(self):
        self.assertIn("does not answer", reinstall.receipts_problem("192.0.2.1", None, None))
        self.assertIn("does not answer", reinstall.receipts_problem("192.0.2.1", None, ("rescue", "b")))
        one = {"path": "/srv/ortam-spike/evidence/x.json", "sha256": "0" * 64, "blob": "0" * 40}
        with mock.patch.object(reinstall, "ssh", lambda *a, **k: (0, json.dumps(one) + "\n")), \
                mock.patch.object(host_receipts, "unkept", lambda found, kept: found):
            self.assertIn("1 receipts this computer does not", reinstall.receipts_problem("192.0.2.1", None, ("system", "b")))
        with mock.patch.object(reinstall, "ssh", lambda *a, **k: (0, "")):
            self.assertIsNone(reinstall.receipts_problem("192.0.2.1", None, ("system", "b")))
        with mock.patch.object(reinstall, "ssh", lambda *a, **k: (1, "")):
            self.assertIn("could not be checked", reinstall.receipts_problem("192.0.2.1", None, ("system", "b")))

    def test_the_kept_directories_count_at_a_reinstall(self):
        seen = []
        with mock.patch.object(reinstall, "ssh", lambda *a, **k: (0, "")), \
                mock.patch.object(host_receipts, "unkept", lambda found, kept: seen.append(kept) or []):
            self.assertIsNone(reinstall.receipts_problem("192.0.2.1", None, ("system", "b"), ["/kept"]))
        self.assertEqual(seen, [[Path("/kept")]])
        args = SimpleNamespace(address="192.0.2.1", discard_receipts=False, reset_type="hw", kept=["/kept"])
        passed = []
        robot = mock.Mock()
        robot.server_number.side_effect = RuntimeError("Robot reached")
        with mock.patch.object(reinstall, "answer", lambda *a: ("system", "b")), \
                mock.patch.object(reinstall, "receipts_problem", lambda *a: passed.append(a[3]) or "1 receipts"):
            with self.assertRaises(SystemExit):
                reinstall.reinstall(args, robot, {"ssh_fingerprint": "f"}, {}, b"")
        self.assertEqual(passed, [["/kept"]])
        robot.server_number.assert_not_called()

    def test_it_stops_before_robot_unless_told_to_discard(self):
        robot = mock.Mock()
        robot.server_number.return_value = 1
        args = SimpleNamespace(address="192.0.2.1", discard_receipts=False, reset_type="hw", kept=[])
        with mock.patch.object(reinstall, "answer", lambda *a: None):
            with self.assertRaises(SystemExit):
                reinstall.reinstall(args, robot, {"ssh_fingerprint": "f"}, {}, b"")
            robot.call.assert_not_called()
            robot.server_number.assert_not_called()  # not even Robot's server list
            args.discard_receipts = True
            robot.call.side_effect = RuntimeError("Robot reached")
            with self.assertRaises(RuntimeError):
                reinstall.reinstall(args, robot, {"ssh_fingerprint": "f"}, {}, b"")


if __name__ == "__main__":
    unittest.main()
