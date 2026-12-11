#!/usr/bin/env python3
"""Tests of release-check.sh: python3 -m unittest discover -s .github/publish

Each test builds a small private repository with the publication scripts, two image archives
pinned in deploy/artifacts/, and an export of it, in a temporary directory.
"""
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from test_publish import GIT_ENV, HERE, LAB, LABELS, SCRIPTS, run, write

# Written in two parts, so that this file does not hold the marker release-check.sh looks for.
MARKER = "<!-- " + "pending:"
LABEL_ONLY = "pinecone" + "-box"
PASSING_TEST = "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_ok(self):\n        pass\n"
# A test of the release commit that makes a directory while the checks run, when asked to.
MAKES_A_DIRECTORY = ("import os\nimport unittest\n\n\nclass T(unittest.TestCase):\n    def test_ok(self):\n"
                     "        if os.environ.get('MAKE_DIR'):\n            os.mkdir(os.environ['MAKE_DIR'])\n")
REPO = "github.com/example-owner/ortam"
ITEM = "`spike/exp14_vertical_slice_2node.py`: every gate passes."
# Stand-ins for gh and cargo: each logs its arguments; gh answers from the files the test names,
# cargo exits as CARGO_EXIT says.
FAKE_GH = ('#!/bin/sh\nprintf "%s\\n" "$@" >>"$GH_ARGS"\n'
           'case "$1" in "$GH_FAILS") echo "gh: HTTP 404" >&2; exit 1 ;; run) cat "$GH_RUNS" ;; '
           'release) cat "$GH_RELEASE" ;; api) cat "$GH_REF" ;; esac\n')
FAKE_CARGO = '#!/bin/sh\nprintf "%s\\n" "$@" >>"$CARGO_ARGS"\nexit "${CARGO_EXIT:-0}"\n'


class ReleaseCheck(unittest.TestCase):
    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        # The script's own temporary directory, to see that nothing is left in it.
        self.tmp = os.path.join(self.dir, "tmp")
        os.mkdir(self.tmp)
        self.src = os.path.join(self.dir, "src")
        for name in ("release-check.sh", "export.sh", "scrub.py", "release-assets.py", "check-release-record.py"):
            target = os.path.join(self.src, ".github/publish", name)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            shutil.copy2(os.path.join(HERE, name), target)
        os.makedirs(os.path.join(self.src, ".github/scripts"))
        for name in ("check-private-details.py", "check-links.py", "cargo-audit.sh"):
            shutil.copy2(os.path.join(SCRIPTS, name), os.path.join(self.src, ".github/scripts"))
        write(os.path.join(self.src, ".github/audit-ignore"), "# none\n")
        write(os.path.join(self.src, ".github/publish/labels.tsv"), LABELS + f"{LABEL_ONLY}\tlab-8\n")
        write(os.path.join(self.src, ".gitattributes"), ".github/publish/labels.tsv export-ignore\n")
        write(os.path.join(self.src, "docs/evidence/r.json"), json.dumps({"addr": LAB}) + "\n")
        write(os.path.join(self.src, "docs/release-checklist.md"), f"- [ ] No marker: `git grep -n '{MARKER}'`\n\n"
                                                                   f"## Bare metal\n\n- [ ] {ITEM}\n")
        write(os.path.join(self.src, "README.md"), "Ortam. See [the checklist](docs/release-checklist.md).\n"
                                                   "$ git clone --branch v0.1.0 https://example.com/ortam ortam\n"
                                                   "$ git clone \\\n    --branch v0.1.0 https://example.com/ortam\n")
        write(os.path.join(self.src, "docs/operations/install.md"), "$ git clone -b 'v0.1.0' https://example.com/ortam\n"
                                                                    "$ git clone -bv0.1.0 https://example.com/ortam\n")
        for suite in (".github/publish", "images"):
            write(os.path.join(self.src, suite, "test_ok.py"), PASSING_TEST)
        write(os.path.join(self.src, "deploy/test_ok.py"), MAKES_A_DIRECTORY)
        write(os.path.join(self.src, "vendor/russh/verify.py"), "print('verified')\n")
        write(os.path.join(self.src, "spike/exp14_vertical_slice_2node.py"), 'GATES = "A"\n')
        self.archives = {}
        for kind, raw in (("base", b"B" * 5000), ("kernel", b"K" * 3000)):
            name = f"{kind}-1.img.zst"
            path = os.path.join(self.dir, name)
            subprocess.run(["zstd", "-q", "-o", path], input=raw, check=True)
            with open(path, "rb") as f:
                archive = f.read()
            manifest = {"kind": kind, "sha256": hashlib.sha256(raw).hexdigest(), "size_bytes": len(raw),
                        "archive": name, "archive_bytes": len(archive),
                        "archive_sha256": hashlib.sha256(archive).hexdigest()}
            write(os.path.join(self.src, f"deploy/artifacts/{kind}.json"), json.dumps(manifest, indent=2) + "\n")
            self.archives[kind] = path
        write(os.path.join(self.src, "deploy/artifacts/url"), "# placeholder\n")
        self.git("init", "-q", "-b", "main")
        self.commit("private history")
        # The bare-metal run at the qualified commit, and the release's record of it.
        qualified = self.git("rev-parse", "HEAD")
        write(os.path.join(self.src, "docs/evidence/exp14.json"),
              json.dumps({"provenance": {"git_commit": qualified}, "gates_requested": ["14A"], "all_passed": True,
                          "gates": {"14a_ssh": {"passed": True}}}) + "\n")
        write(os.path.join(self.src, "docs/releases/v0.1.0.md"),
              f"Qualified commit: {qualified}\n\n- [x] {ITEM} [`exp14.json`](../evidence/exp14.json)\n")
        self.commit("the release's record")
        self.record = self.export()
        self.bin = os.path.join(self.dir, "bin")
        write(os.path.join(self.bin, "gh"), FAKE_GH, 0o755)
        write(os.path.join(self.bin, "cargo"), FAKE_CARGO, 0o755)
        self.runs = os.path.join(self.dir, "runs.json")
        # Until a test says otherwise, CI passed on the published commit of the record checked.
        self.runs_given = False
        self.notes = os.path.join(self.dir, "notes.md")
        write(self.notes, "Ortam v0.1.0, the first release. See <https://example.com/notes>.\n")
        self.stage = os.path.join(self.dir, "stage")

    def git(self, *args, cwd=None):
        result = run(["git", *args], cwd=cwd or self.src)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def commit(self, message="change"):
        self.git("add", "--force", "--", ".")
        self.git("commit", "-q", "-m", message)

    def export(self):
        out = tempfile.mkdtemp(dir=self.dir)
        os.rmdir(out)
        result = run([os.path.join(self.src, ".github/publish/export.sh"), "--repository", "example-owner/ortam",
                      "--tag", "v0.1.0", "HEAD", out], cwd=self.src)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return os.path.join(out, "export-record.txt")

    def published_commit(self, record=None):
        with open(record or self.record) as f:
            return ([line.split()[1] for line in f if line.startswith("published_commit ")] + [None])[0]

    def ci_runs(self, *runs):
        write(self.runs, json.dumps(list(runs)))
        self.runs_given = True

    def fakes_env(self):
        for log in ("gh-args", "cargo-args"):
            if os.path.exists(os.path.join(self.dir, log)):
                os.remove(os.path.join(self.dir, log))
        return dict(PATH=f"{self.bin}:{os.environ['PATH']}", GH_ARGS=os.path.join(self.dir, "gh-args"),
                    GH_RUNS=self.runs, GH_FAILS="none", CARGO_ARGS=os.path.join(self.dir, "cargo-args"))

    def logged(self, name):
        with open(os.path.join(self.dir, name)) as f:
            return f.read().split("\n")[:-1]

    def release_check(self, commit="HEAD", record=None, stage=None, **env):
        if not self.runs_given:
            write(self.runs, json.dumps([{"status": "completed", "conclusion": "success", "event": "push",
                                          "url": "https://example.com/run/1",
                                          "headSha": self.published_commit(record and os.path.join(self.src, record))}]))
        env = dict(self.fakes_env(), **env)
        env.setdefault("TMPDIR", self.tmp)
        return subprocess.run([os.path.join(self.src, ".github/publish/release-check.sh"), "--notes", self.notes,
                               "--record", record or self.record, "--stage", stage or self.stage, commit,
                               self.archives["base"], self.archives["kernel"]],
                              capture_output=True, text=True, cwd=self.src, env=dict(GIT_ENV, **env))

    def assert_clean(self):
        self.assertEqual([n for n in os.listdir(self.dir) if n.startswith(".ortam-release")], [])
        self.assertEqual(os.listdir(self.tmp), [])
        # The temporary checkout is gone, from the disk and from the repository.
        self.assertEqual(len(self.git("worktree", "list", "--porcelain").split("\n\n")), 1)

    def assert_refused(self, result, message):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(message, result.stderr)
        self.assertFalse(os.path.exists(self.stage))
        self.assert_clean()

    def test_checks_the_commit_stages_the_assets_and_prints_the_command(self):
        # Uncommitted changes are not in the release commit: the working tree is not checked.
        write(os.path.join(self.src, "README.md"), f"{MARKER} later -->\n[gone](nowhere.md)\n")
        write(os.path.join(self.src, "images/test_ok.py"), PASSING_TEST.replace("pass", "self.fail('working tree')"))
        write(os.path.join(self.src, "vendor/russh/verify.py"), "raise SystemExit(1)\n")
        result = self.release_check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        for check in ("no pending marker", "check-links.py", f"export.sh --check {self.git('rev-parse', 'HEAD')}",
                      "the tests of .github/publish", "the tests of deploy", "the tests of images",
                      "vendor/russh/verify.py", "cargo audit", "README.md and install.md clone v0.1.0",
                      "docs/releases/v0.1.0.md: every bare-metal item ticked, with its receipts or waived",
                      "the release commit is the qualified product"):
            self.assertIn(f"release-check: ok: {check}\n", result.stdout)
        self.assertIn(f"release-check: ok: CI passed on {self.published_commit()} in {REPO}: https://example.com/run/1\n",
                      result.stdout)
        self.assertEqual(self.logged("gh-args"), ["run", "list", "--repo", REPO, "--workflow", "ci.yml", "--commit",
                                                  self.published_commit(), "--event", "push", "--branch", "main",
                                                  "--limit", "20", "--json", "status,conclusion,headSha,event,url"])
        self.assertEqual(self.logged("cargo-args")[0], "audit")
        self.assertIn("release-check: no bare-metal item is waived\n", result.stdout)
        self.assertEqual(sorted(os.listdir(self.stage)),
                         ["SHA256SUMS", "base-1.img.zst", "kernel-1.img.zst", "release-notes.md"])
        sums = []
        for kind in ("base", "kernel"):
            with open(self.archives[kind], "rb") as f:
                sums.append(f"{hashlib.sha256(f.read()).hexdigest()}  {kind}-1.img.zst\n")
            with open(self.archives[kind], "rb") as f, open(os.path.join(self.stage, f"{kind}-1.img.zst"), "rb") as g:
                self.assertEqual(f.read(), g.read())
        with open(os.path.join(self.stage, "SHA256SUMS")) as f:
            self.assertEqual(f.read(), "".join(sums))
        with open(self.notes) as f, open(os.path.join(self.stage, "release-notes.md")) as g:
            self.assertEqual(f.read(), g.read())
        self.assertIn(f"  gh release create v0.1.0 --repo {REPO} --target {self.published_commit()} "
                      f"--title v0.1.0 --notes-file {self.stage}/release-notes.md "
                      f"{self.stage}/base-1.img.zst {self.stage}/kernel-1.img.zst\n", result.stdout)
        self.assertEqual(self.git("rev-parse", "main", cwd=os.path.join(os.path.dirname(self.record), "ortam")),
                         self.published_commit())
        self.assert_clean()

    def test_checks_the_commit_given_not_head(self):
        first = self.git("rev-parse", "HEAD")
        write(os.path.join(self.src, "docs/contract.md"), f"{MARKER} later -->\n")
        write(os.path.join(self.src, "images/test_ok.py"), PASSING_TEST.replace("pass", "self.fail('head')"))
        self.commit()
        result = self.release_check(commit=first)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"release-check: ok: export.sh --check {first}\n", result.stdout)

    def test_a_checkout_that_is_not_the_commits_bytes_stops_it(self):
        self.git("config", "core.autocrlf", "true")
        self.assert_refused(self.release_check(), "is not byte for byte its blobs")

    def test_a_pending_marker_in_the_commit_stops_it(self):
        write(os.path.join(self.src, "docs/contract.md"), f"Text. {MARKER} the price -->\n")
        self.commit()
        result = self.release_check(record=self.export())
        self.assert_refused(result, "1 checks of")
        self.assertIn("FAILED: no pending marker", result.stderr)
        self.assertIn(":docs/contract.md:1:", result.stdout)
        self.assertIn("release-check: ok: check-links.py\n", result.stdout)

    def test_a_page_that_clones_another_tag_or_none_stops_it(self):
        base = self.git("rev-parse", "HEAD")
        for readme, install, reported in (
                ("$ git clone --branch v0.0.9 https://example.com/ortam ortam\n", None, ":1: $ git clone --branch v0.0.9"),
                ("$ git clone --branch=v0.1.0-rc.1 https://example.com/ortam\n", None, ":1: $ git clone --branch=v0.1.0-rc.1"),
                ('$ git clone -b "v0.0.9" https://example.com/ortam\n', None, ':1: $ git clone -b "v0.0.9"'),
                ("$ git clone --branch v0.1.0 --branch v0.0.9 https://example.com/ortam\n", None,
                 ":1: $ git clone --branch v0.1.0 --branch v0.0.9"),
                ("$ git clone --branch v0.1.0 -bv0.0.9 https://example.com/ortam\n", None,
                 ":1: $ git clone --branch v0.1.0 -bv0.0.9"),
                ("Ortam.\n$ git clone --branch v0.1.0 \\\n    --branch v0.0.9 https://example.com/ortam\n", None,
                 ":2: $ git clone --branch v0.1.0      --branch v0.0.9"),
                ("$ git clone https://example.com/ortam\n", None, ":1: $ git clone https://example.com/ortam"),
                ("Ortam.\n", None, "README.md: no git clone"),
                (None, "", "docs/operations/install.md: not in the release commit")):
            with self.subTest(reported=reported):
                # Each case starts from the fixture, whatever the one before it left.
                self.git("reset", "-q", "--hard", base)
                shutil.rmtree(self.stage, ignore_errors=True)
                if readme is not None:
                    write(os.path.join(self.src, "README.md"), readme)
                if install == "":
                    self.git("rm", "-q", "docs/operations/install.md")
                self.commit()
                result = self.release_check(record=self.export())
                self.assert_refused(result, "1 checks of")
                self.assertIn("FAILED: README.md and install.md clone v0.1.0", result.stderr)
                self.assertIn(reported, result.stdout)

    def test_a_failing_test_suite_stops_it(self):
        write(os.path.join(self.src, "deploy/test_ok.py"), PASSING_TEST.replace("pass", "self.fail('broken')"))
        self.commit()
        result = self.release_check(record=self.export())
        # deploy/ changed after the qualified commit, which fails the product check too.
        self.assert_refused(result, "2 checks of")
        self.assertIn("FAILED: the tests of deploy", result.stderr)
        self.assertIn("FAILED: the release commit is the qualified product", result.stderr)
        self.assertIn("AssertionError: broken", result.stdout)

    def test_a_placeholder_in_the_notes_stops_it_before_the_checks(self):
        write(self.notes, "Ortam <vX.Y.Z>\n\nFrom <owner>/<repository>, see <https://example.com/a>.\nvX.Y.Z\n"
                          f"{MARKER} finish -->\n<https://example.com/download/vX.Y.Z>\n"
                          "<insert https://example.com/b> <...>\n"
                          f"Text {MARKER} over two lines\n-->\n{MARKER} never closed\n")
        result = self.release_check()
        self.assert_refused(result, "placeholders are left in the release notes")
        self.assertEqual(result.stdout.splitlines(), [
            "release-notes.md:1:<vX.Y.Z>", "release-notes.md:3:<owner>", "release-notes.md:3:<repository>",
            "release-notes.md:4:vX.Y.Z", f"release-notes.md:5:{MARKER}",
            "release-notes.md:6:<https://example.com/download/vX.Y.Z>",
            "release-notes.md:7:<insert https://example.com/b>", "release-notes.md:7:<...>",
            f"release-notes.md:8:{MARKER}", f"release-notes.md:10:{MARKER}"])

    def test_a_relative_record_and_tmpdir_are_made_absolute(self):
        # The printed command must work from <directory>/ortam, and the checks run in other directories.
        result = self.release_check(record=os.path.relpath(self.record, self.src),
                                    TMPDIR=os.path.relpath(self.tmp, self.src))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"--verify-published {self.record}\n", result.stdout)
        self.assert_clean()

    def test_a_private_detail_in_the_notes_stops_it_and_is_not_printed(self):
        write(self.notes, f"Tested on {LAB}, <{LAB}>.\n")
        result = self.release_check()
        self.assert_refused(result, "private details in the release notes")
        self.assertIn("release-notes.md:1:11: public address", result.stdout)
        self.assertNotIn(LAB, result.stdout + result.stderr)
        # A value only the labels list, which the checker alone does not know.
        write(self.notes, f"Tested on {LABEL_ONLY}, <{LABEL_ONLY}>.\n")
        result = self.release_check()
        self.assert_refused(result, "values the labels list are in the release notes")
        self.assertIn("release-notes.md:1: listed private value", result.stdout)
        self.assertNotIn(LABEL_ONLY, result.stdout + result.stderr)

    def test_the_record_must_be_an_export_of_the_commit_in_the_form_export_writes(self):
        first = self.git("rev-parse", "HEAD")
        write(os.path.join(self.src, "docs/contract.md"), "More.\n")
        self.commit()
        self.assert_refused(self.release_check(), f"the record is of an export of {first}, not of")
        with open(self.record) as f:
            text = f.read()
        url = [line for line in text.splitlines() if line.startswith("release_url ")][0]
        for broken, message in (
                (text.replace("published_commit ", "published "), "no single published_commit line"),
                (text.replace(url, f"{url}\n{url}"), "no single release_url line"),
                (text.replace("example-owner/ortam", "example_owner/ortam"), "another form than export.sh writes"),
                (text.replace("/v0.1.0", "/v0.1"), "another form than export.sh writes"),
                (text.replace("# Private record", "# A record"), "is not an export record"),
                (text + f"source_commit {first}\n", None)):
            record = os.path.join(self.dir, "record.txt")
            write(record, broken)
            result = self.release_check(commit=first, record=record)
            if message is None:
                # Lines after the first empty one are the replacements, not the record's keys.
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                shutil.rmtree(self.stage)
            else:
                self.assert_refused(result, message)

    def test_refuses_a_stage_that_exists_or_cannot_be_used_before_any_check(self):
        os.makedirs(self.stage)
        write(os.path.join(self.stage, "kept"), "x")
        a_file = os.path.join(self.dir, "a-file")
        write(a_file, "x")
        for stage, message in ((self.stage, "exists: give a new directory"),
                               (a_file + "/", "exists: give a new directory"),
                               (os.path.join(self.dir, "rc#1"), "has a #"),
                               (os.path.join(self.src, "stage"), "stage outside the checkout")):
            result = self.release_check(stage=stage)
            self.assertEqual(result.returncode, 1)
            self.assertIn(message, result.stderr)
            self.assertEqual(result.stdout, "")
        self.assertEqual(os.listdir(self.stage), ["kept"])
        self.assertEqual(os.listdir(self.tmp), [])

    def test_a_stage_that_appears_while_the_checks_run_is_not_replaced(self):
        # An empty directory, which a rename would replace without a word.
        result = self.release_check(MAKE_DIR=self.stage)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(f"{self.stage} appeared while the checks ran", result.stderr)
        self.assertEqual(os.listdir(self.stage), [])
        self.assert_clean()

    def test_an_archive_that_is_not_the_pinned_one_stops_it(self):
        with open(self.archives["kernel"], "ab") as f:
            f.write(b"x")
        result = self.release_check()
        self.assert_refused(result, "the archives are not the ones")
        self.assertIn("error: kernel-1.img.zst: SHA-256 ", result.stdout)
        self.assertNotIn("gh release create", result.stdout)

    def test_refuses_unless_the_newest_ci_run_on_the_published_commit_passed(self):
        published, source = self.published_commit(), self.git("rev-parse", "HEAD")
        green = {"status": "completed", "conclusion": "success", "event": "push", "url": "https://example.com/run/2"}
        failed = dict(green, conclusion="failure")
        for runs in ([], [dict(failed, headSha=published), dict(green, headSha=published)],
                     [dict(green, headSha=published, status="in_progress", conclusion="")],
                     [dict(green, headSha="0" * 40)],
                     # The source commit is not what is published.
                     [dict(green, headSha=source)],
                     # A pull request's run tested its merge with the base, another tree.
                     [dict(green, headSha=published, event="pull_request")]):
            self.ci_runs(*runs)
            result = self.release_check()
            self.assert_refused(result, f"CI has not passed on {published}")
            # Before the push, everything else is checked and shown first.
            self.assertIn("release-check: ok: the archives are the ones deploy/artifacts/ pins\n", result.stdout)
            self.assertIn("release-check: no bare-metal item is waived\n", result.stdout)
        result = self.release_check(GH_FAILS="run")
        self.assert_refused(result, "gh run list --repo")
        self.assertIn("every other check passed: if the exported commit is not pushed yet", result.stderr)

    def test_a_product_change_after_the_qualified_commit_stops_it(self):
        write(os.path.join(self.src, "src.txt"), "changed after the bare-metal runs\n")
        write(os.path.join(self.src, "docs/later.md"), "Docs may change.\n")
        self.commit()
        result = self.release_check(record=self.export())
        self.assert_refused(result, "1 checks of")
        self.assertIn("FAILED: the release commit is the qualified product", result.stderr)
        self.assertIn("src.txt", result.stdout)
        self.assertNotIn("docs/later.md", result.stdout)

    def test_a_migration_not_in_released_stops_it(self):
        write(os.path.join(self.src, "migrations/0001_init.sql"), "SELECT 1;\n")
        write(os.path.join(self.src, "migrations/0002_new.sql"), "SELECT 2;\n")
        write(os.path.join(self.src, "migrations/RELEASED"), "0001_init.sql\n")
        self.commit()
        result = self.release_check(record=self.export())
        # migrations/ changed after the qualified commit, which fails the product check too.
        self.assert_refused(result, "2 checks of")
        self.assertIn("FAILED: every migration is in migrations/RELEASED", result.stderr)
        self.assertIn("not in migrations/RELEASED: 0002_new.sql\n", result.stdout)
        self.assertNotIn("not in migrations/RELEASED: 0001_init.sql", result.stdout)

    def test_a_last_line_without_a_newline_is_not_counted_as_ci_does_not_read_it(self):
        write(os.path.join(self.src, "migrations/0001_init.sql"), "SELECT 1;\n")
        write(os.path.join(self.src, "migrations/0002_new.sql"), "SELECT 2;\n")
        write(os.path.join(self.src, "migrations/RELEASED"), "0001_init.sql\n0002_new.sql")
        self.commit()
        result = self.release_check(record=self.export())
        self.assertIn("FAILED: every migration is in migrations/RELEASED", result.stderr)
        self.assertIn("not in migrations/RELEASED: 0002_new.sql\n", result.stdout)

    def test_a_migration_in_released_passes_that_check(self):
        write(os.path.join(self.src, "migrations/0001_init.sql"), "SELECT 1;\n")
        # A directory is not a migration.
        write(os.path.join(self.src, "migrations/old.sql/README"), "kept\n")
        write(os.path.join(self.src, "migrations/RELEASED"), "0001_init.sql\n")
        self.commit()
        result = self.release_check(record=self.export())
        self.assert_refused(result, "1 checks of")
        self.assertIn("FAILED: the release commit is the qualified product", result.stderr)
        self.assertIn("ok: every migration is in migrations/RELEASED", result.stdout)

    def test_a_record_that_names_a_commit_not_before_the_release_stops_it(self):
        # A real commit, on a branch the release does not contain.
        self.git("checkout", "-q", "-b", "elsewhere")
        write(os.path.join(self.src, "src.txt"), "another line of work\n")
        self.commit()
        elsewhere = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "main")
        path = os.path.join(self.src, "docs/releases/v0.1.0.md")
        with open(path) as f:
            record = f.read()
        qualified = record.split("Qualified commit: ")[1].split("\n")[0]
        # As a candidate the product is unchanged, so its commit alone is refused; as the qualified
        # commit, the receipts of the real one no longer count either.
        for broken, failed in ((record.replace("\n\n", f"\nEarlier candidate: {elsewhere}: another line of work\n\n", 1), 1),
                               (record.replace(qualified, elsewhere), 2)):
            write(path, broken)
            self.commit()
            result = self.release_check(record=self.export())
            self.assert_refused(result, f"{failed} checks of")
            self.assertIn("FAILED: the release commit is the qualified product", result.stderr)
            self.assertIn(f"names {elsewhere}, which is not", result.stdout)

    def test_a_change_of_mode_alone_after_the_qualified_commit_stops_it(self):
        os.chmod(os.path.join(self.src, ".gitattributes"), 0o755)
        self.commit()
        result = self.release_check(record=self.export())
        self.assert_refused(result, "1 checks of")
        self.assertIn("mode change 100644 => 100755 .gitattributes", result.stdout)

    def test_a_failing_cargo_audit_stops_it(self):
        result = self.release_check(CARGO_EXIT="1")
        self.assert_refused(result, "1 checks of")
        self.assertIn("FAILED: cargo audit", result.stderr)

    def test_a_record_with_an_item_not_met_stops_it_and_a_waiver_is_shown(self):
        path = os.path.join(self.src, "docs/releases/v0.1.0.md")
        with open(path) as f:
            record = f.read()
        write(path, record.replace("- [x]", "- [ ]"))
        self.commit()
        result = self.release_check(record=self.export())
        self.assert_refused(result, "1 checks of")
        self.assertIn("FAILED: docs/releases/v0.1.0.md", result.stderr)
        self.assertIn("docs/releases/v0.1.0.md:3: not ticked", result.stdout)
        write(path, record.replace("[`exp14.json`](../evidence/exp14.json)",
                                   "waived: the lab was down; approved by The Owner 2026-12-10"))
        self.commit()
        result = self.release_check(record=self.export())
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("release-check: WAIVED, shown by no receipt (docs/releases/v0.1.0.md):\n"
                      f"release-check:   waived: {ITEM} (the lab was down; approved by The Owner 2026-12-10)\n",
                      result.stdout)

    def gh(self, release, ref, fails="", script=None):
        write(os.path.join(self.dir, "release.json"), json.dumps(release))
        write(os.path.join(self.dir, "ref.json"), json.dumps(ref))
        env = dict(GIT_ENV, **dict(self.fakes_env(), GH_FAILS=fails or "none", TMPDIR=self.tmp,
                                   GH_RELEASE=os.path.join(self.dir, "release.json"),
                                   GH_REF=os.path.join(self.dir, "ref.json")))
        return subprocess.run([script or os.path.join(self.src, ".github/publish/release-check.sh"), "--verify-published",
                               self.record], capture_output=True, text=True, env=env, cwd=self.dir)

    def test_verify_published_compares_the_release_and_its_tag_with_the_record_and_the_pins(self):
        assets, digests = [], []
        for kind in ("base", "kernel"):
            with open(self.archives[kind], "rb") as f:
                data = f.read()
            assets.append({"name": f"{kind}-1.img.zst", "size": len(data)})
            digests.append(dict(assets[-1], digest="sha256:" + hashlib.sha256(data).hexdigest()))
        commit = self.published_commit()
        good = {"tagName": "v0.1.0", "targetCommitish": commit, "isDraft": False, "assets": assets}
        tag = {"ref": "refs/tags/v0.1.0", "object": {"type": "commit", "sha": commit}}
        result = self.gh(good, tag)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("is a plain tag on", result.stdout)
        self.assertIn("gh gives no digest for base-1.img.zst, kernel-1.img.zst, so their bytes are not checked here",
                      result.stdout)
        with open(os.path.join(self.dir, "gh-args")) as f:
            self.assertEqual(f.read().split("\n")[:-1], [
                "release", "view", "v0.1.0", "--repo", REPO, "--json", "tagName,targetCommitish,isDraft,assets",
                "api", "--hostname", "github.com", "repos/example-owner/ortam/git/ref/tags/v0.1.0"])
        result = self.gh(dict(good, assets=digests), tag)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("the two pinned archives, by name, size and SHA-256", result.stdout)
        # A digest gh gives is checked on its own, whatever the other asset has.
        result = self.gh(dict(good, assets=[digests[0], assets[1]]), tag)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("gh gives no digest for kernel-1.img.zst, so their bytes are not checked here", result.stdout)
        # From the export's repository, which holds the published commit and not the source.
        exported = os.path.join(os.path.dirname(self.record), "ortam/.github/publish/release-check.sh")
        self.assertEqual(self.gh(good, tag, script=exported).returncode, 0)
        wrong_digest = [digests[0], dict(digests[1], digest="sha256:" + "0" * 64)]
        for release, ref, message in (
                (dict(good, targetCommitish="main"), tag, "the target is 'main'"),
                (dict(good, tagName="v0.1.1"), tag, "the release tag is 'v0.1.1'"),
                (dict(good, isDraft=True), tag, "the release is a draft"),
                (dict(good, assets=assets[:1]), tag, "the assets are"),
                (dict(good, assets=assets + [{"name": "SHA256SUMS", "size": 10}]), tag, "the assets are"),
                (dict(good, assets=[assets[0], dict(assets[1], size=1)]), tag, "the assets are"),
                (dict(good, assets=wrong_digest), tag, "kernel-1.img.zst: digest sha256:000"),
                (dict(good, assets=[assets[0], wrong_digest[1]]), tag, "kernel-1.img.zst: digest sha256:000"),
                (good, dict(tag, object={"type": "commit", "sha": "0" * 40}), "the tag points at a 'commit'"),
                # An annotated tag, made where it could carry a name and an e-mail address.
                (good, dict(tag, object={"type": "tag", "sha": commit}), "the tag points at a 'tag'")):
            result = self.gh(release, ref)
            self.assertEqual(result.returncode, 1, message)
            self.assertIn(message, result.stderr)
            self.assertIn("is not the one the record and the pins describe", result.stderr)
        for fails, message in (("release", "gh release view v0.1.0"), ("api", "gh api could not read the tag")):
            result = self.gh(good, tag, fails=fails)
            self.assertEqual(result.returncode, 1)
            self.assertIn(message, result.stderr)
        self.assertEqual(os.listdir(self.tmp), [])


if __name__ == "__main__":
    unittest.main()
