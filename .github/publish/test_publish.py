#!/usr/bin/env python3
"""Tests of the publication scripts: python3 -m unittest discover -s .github/publish

Each test builds its own small tree or repository in a temporary directory. The private-looking
values are assembled at run time, so that this file passes check-private-details.py itself.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
LAB = "51.158" + ".9.20"
LAB_GW = "51.158" + ".9.2"
LAB_NAME = "ortam-bm-" + "lab-7"
PROJECT = "p" + "1234567"
# No repository, index or configuration of the caller's (a hook's GIT_DIR, say) reaches the fixtures.
GIT_ENV = dict({k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
               GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1",
               GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t.invalid",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t.invalid")
RELEASE = "https://github.com/example-owner/ortam/releases/download/v0.1.0"
LABELS = f"# test\n{LAB}\tlab-7\n{LAB_GW}\tlab-7-gateway\n{LAB_NAME}\tlab-7\n{PROJECT}\ttest-project\n"


def run(args, **kw):
    return subprocess.run(args, capture_output=True, text=True, env=GIT_ENV, **kw)


def write(path, text, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    if mode:
        os.chmod(path, mode)


class Temp(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)


class Scrub(Temp):
    def scrub(self, labels=LABELS):
        write(os.path.join(self.dir, "labels.tsv"), labels)
        return run([sys.executable, "-I", os.path.join(HERE, "scrub.py"),
                    os.path.join(self.dir, "labels.tsv"), os.path.join(self.dir, "tree")])

    def read(self, relative):
        with open(os.path.join(self.dir, "tree", relative)) as f:
            return f.read()

    def test_replaces_literals_in_any_case_but_not_inside_a_longer_number(self):
        receipt = {"public_addr": LAB, "lan_gateway": LAB_GW, "near": LAB_GW + "5", "later": LAB_NAME + "0",
                   "uname": f"Linux {LAB_NAME} 6.8", "ssh": f"root@{LAB}:22", "n": 3,
                   "list": [LAB_GW + ".", "x" + LAB_NAME, LAB + "/32", LAB_NAME + "-2", f"route:\n{LAB} dev eth0",
                            LAB_NAME.upper(), f"{LAB_GW}-{LAB}", f"IP {LAB}.22 > 10.0.0.1.443"]}
        write(os.path.join(self.dir, "tree/docs/evidence/r.json"), json.dumps(receipt, indent=1))
        write(os.path.join(self.dir, "tree/docs/evidence/reviews/a/out.md"), f"host {LAB_NAME}, at {LAB}.\n")
        write(os.path.join(self.dir, "tree/spike/x.py"), f"HOST = '{LAB}'\n")
        result = self.scrub()
        self.assertEqual(result.returncode, 0, result.stderr)
        after = json.loads(self.read("docs/evidence/r.json"))
        self.assertEqual(after, {"public_addr": "lab-7", "lan_gateway": "lab-7-gateway", "near": LAB_GW + "5",
                                 "later": LAB_NAME + "0", "uname": "Linux lab-7 6.8", "ssh": "root@lab-7:22", "n": 3,
                                 "list": ["lab-7-gateway.", "xlab-7", "lab-7/32", "lab-7-2",
                                          "route:\nlab-7 dev eth0", "lab-7", "lab-7-gateway-lab-7",
                                          "IP lab-7.22 > 10.0.0.1.443"]})
        self.assertEqual(self.read("docs/evidence/reviews/a/out.md"), "host lab-7, at lab-7.\n")
        self.assertEqual(self.read("spike/x.py"), f"HOST = '{LAB}'\n")
        self.assertEqual(result.stdout.splitlines(), [
            "docs/evidence/r.json\tlab-7\t10",
            "docs/evidence/r.json\tlab-7-gateway\t3",
            "docs/evidence/reviews/a/out.md\tlab-7\t2",
            "scrub: 15 replacements in 2 of 2 files under docs/evidence",
        ])
        again = self.scrub()
        self.assertEqual(again.stdout, "scrub: 0 replacements in 0 of 2 files under docs/evidence\n")
        filtered = run([sys.executable, "-I", os.path.join(HERE, "scrub.py"), "--filter",
                        os.path.join(self.dir, "labels.tsv")], input=f"at {LAB}\n")
        self.assertEqual(filtered.stdout, "at lab-7\n")
        verified = run([sys.executable, "-I", os.path.join(HERE, "scrub.py"), "--verify",
                        os.path.join(self.dir, "labels.tsv"), os.path.join(self.dir, "tree")])
        self.assertEqual(verified.returncode, 1)
        self.assertIn("spike/x.py:1: listed private value", verified.stdout)
        self.assertNotIn(LAB, verified.stdout + verified.stderr)

    def test_verify_refuses_what_the_scrub_leaves_and_masks_every_finding_in_a_path(self):
        unlisted = "62-210" + "-1-1"
        write(os.path.join(self.dir, f"tree/spike/notes-{unlisted}-{LAB}.md"), f"oid 1.{LAB}\n")
        os.makedirs(os.path.join(self.dir, "tree/docs/evidence"))
        write(os.path.join(self.dir, "labels.tsv"), LABELS)
        verified = run([sys.executable, "-I", os.path.join(HERE, "scrub.py"), "--verify",
                        os.path.join(self.dir, "labels.tsv"), os.path.join(self.dir, "tree")])
        self.assertEqual(verified.returncode, 1)
        self.assertIn("spike/notes-<private>.md:1: listed private value", verified.stdout)
        self.assertNotIn(unlisted, verified.stdout + verified.stderr)
        self.assertNotIn(LAB, verified.stdout + verified.stderr)

    def test_refuses_a_scrub_that_would_merge_two_keys_and_writes_nothing(self):
        text = json.dumps({LAB: 1, "lab-7": 2})
        write(os.path.join(self.dir, "tree/docs/evidence/r.json"), text)
        write(os.path.join(self.dir, "tree/docs/evidence/a.md"), LAB)
        result = self.scrub()
        self.assertEqual(result.returncode, 1)
        self.assertIn("lost or gained a key", result.stderr)
        self.assertNotIn(LAB, result.stderr)
        self.assertEqual(self.read("docs/evidence/r.json"), text)
        self.assertEqual(self.read("docs/evidence/a.md"), LAB)

    def test_refuses_labels_that_a_second_run_would_change(self):
        write(os.path.join(self.dir, "tree/docs/evidence/a.md"), f"{LAB}.ccc\n")
        result = self.scrub(f"{LAB}\tbbb\nbbb.ccc\tddd\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn("scrubbing it twice gives another result", result.stderr)
        self.assertEqual(self.read("docs/evidence/a.md"), f"{LAB}.ccc\n")

    def test_refuses_a_scope_that_is_a_symlink(self):
        outside = os.path.join(self.dir, "outside")
        write(os.path.join(outside, "a.md"), LAB)
        os.makedirs(os.path.join(self.dir, "tree/docs"))
        os.symlink(outside, os.path.join(self.dir, "tree/docs/evidence"))
        result = self.scrub()
        self.assertEqual(result.returncode, 1)
        with open(os.path.join(outside, "a.md")) as f:
            self.assertEqual(f.read(), LAB)


class Check(Temp):
    def check(self, text, name="docs/notes.md"):
        write(os.path.join(self.dir, name), text)
        return run([sys.executable, "-I", os.path.join(SCRIPTS, "check-private-details.py"), self.dir])

    def test_refuses_each_kind_and_never_prints_what_it_found(self):
        home = "/Us" + "ers/someone/x"
        mail = "someone" + "@mail.example.org"
        v6 = "2001:" + "bc8:1::5"
        for text, kind in [(f"addr {LAB}", "public address"), ("ip-" + LAB.replace(".", "-") + ".rev", "public address"),
                           ("ec2-" + LAB.replace(".", "-") + ".compute.amazonaws.com", "public address"),
                           (f"ip daddr {LAB_GW}-{LAB}", "public address"), ("src:" + "2001:" + "bc8:1::5", "public address"),
                           ("ortam-bm-" + "test-x1y2z3", "test bucket"), ("ortam-bm-" + "test-x1y2z3_backup", "test bucket"),
                           ("exp14-" + LAB.replace(".", "-") + "-20261203.json", "public address"),
                           ("ip-" + LAB.replace(".", "-") + "-8443", "public address"),
                           ("ec2-" + LAB.replace(".", "-") + "-2.compute", "public address"),
                           ("ns1." + LAB, "public address"), ("ping: " + "2001:" + "bc8:1::5: unreachable", "public address"),
                           ("static." + ".".join(reversed(LAB.split("."))) + ".clients", "public address"),
                           (f"\\n{LAB}", "public address"), ("\\u001b" + LAB, "public address"),
                           (f"addr {v6}", "public address"),
                           (LAB_NAME, "lab machine"), (LAB_NAME.upper(), "lab machine"),
                           ("ortam-bm-" + "test-packs-abcd", "test bucket"),
                           (f'"project_id": "{PROJECT}"', "hosting project id"), (home, "home directory"),
                           (mail, "e-mail address"), ("ortam-le" + "an", "private repository")]:
            with self.subTest(kind=kind, text=text):
                result = self.check(text + "\n")
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("docs/notes.md:1:", result.stdout)
                self.assertTrue(result.stdout.rstrip().endswith(f": {kind}"), result.stdout)
                for secret in (LAB, LAB.replace(".", "-"), LAB_GW, LAB_NAME, v6, PROJECT, home, mail, "ortam-le" + "an"):
                    self.assertNotIn(secret.lower(), (result.stdout + result.stderr).lower())

    def test_two_ipv6_addresses_in_one_run_are_both_masked(self):
        first, second = "2001:" + "bc8:1::5", "2a01:" + "4f8::2"
        result = self.check("x\n", f"docs/{first}:{second}.md")
        self.assertIn("docs/<private>.md: path", result.stdout)
        self.assertNotIn(second, result.stdout)

    def test_escapes_separate_at_any_depth_of_nesting(self):
        # A JSON body or repr() kept inside a JSON string doubles its backslashes once per level.
        for depth in (1, 2, 4):
            slashes = "\\" * depth
            for escape in ("n", "t", "r", "b", "f", '"', "u001b"):
                with self.subTest(depth=depth, escape=escape):
                    result = self.check(f"failed{slashes}{escape}{LAB}:8081 {slashes}{escape}{PROJECT}\n")
                    self.assertEqual(result.stdout.count(": public address"), 1, result.stdout)
                    self.assertEqual(result.stdout.count(": hosting project id"), 1, result.stdout)
        # A receipt as tools write it: an error body, encoded twice.
        inner = json.dumps({"error": f"failed\n{LAB}"})
        result = self.check(json.dumps({"answer": inner}) + "\n", "docs/evidence/r.json")
        self.assertIn("docs/evidence/r.json:1:", result.stdout)
        self.assertNotIn(LAB, result.stdout)
        shutil.rmtree(os.path.join(self.dir, "docs"))
        # The cost: a letter that only looks like an escape is lost (the n of C:\new), and only that.
        self.assertIn(": public address", self.check(f"C:\\new {LAB}\n").stdout)
        self.assertIn("home directory", self.check("cd \\\\/Us" + "ers/someone/x\n").stdout)

    def test_a_range_is_two_addresses(self):
        result = self.check(f"ip daddr {LAB_GW}-{LAB}\n")
        self.assertEqual(result.stdout.count(": public address"), 2, result.stdout)

    def test_refuses_what_it_cannot_read(self):
        result = run([sys.executable, "-I", os.path.join(SCRIPTS, "check-private-details.py"), os.path.join(self.dir, "none")])
        self.assertEqual(result.returncode, 2)
        result = run([sys.executable, "-I", os.path.join(SCRIPTS, "check-private-details.py"), "--also", self.dir])
        self.assertEqual(result.returncode, 2)

    def test_docs_evidence_holds_plain_json_receipts_and_its_readme(self):
        cases = [
            ("docs/evidence/r.json", '{"addr": "' + LAB.replace(".", "\\u002e") + '"}\n', "as a \\u escape"),
            ("docs/evidence/r.json", '\ufeff{"a": 1}\n', "byte order mark"),
            ("docs/evidence/r.json", '{"addr": "x", "addr": "lab-4"}\n', "repeats a key"),
            ("docs/evidence/r.json", '{"a": \n', "does not parse"),
            ("docs/evidence/r.JSON", '{"a": 1}\n', "neither a .json receipt nor README.md"),
            ("docs/evidence/r.txt", 'a\n', "neither a .json receipt nor README.md"),
            ("docs/evidence/reviews/r.md", 'a\n', "neither a .json receipt nor README.md"),
            # Markdown renders 62\.210 as 62.210, and JSON decodes \/ as /: not in the README either.
            ("docs/evidence/README.md", "Lab: " + LAB.replace(".", "\\.") + "\n", "escapes a printable character"),
            ("docs/evidence/README.md", "Lab: " + LAB.replace(".", "\\u002e") + "\n", "as a \\u escape"),
            ("docs/evidence/r.json", '{"cwd": "\\/Us' + 'ers\\/someone"}\n', "escapes a printable character"),
            ("docs/evidence/r.json", '{"a": "C:\\\\\\u002e"}\n', "as a \\u escape"),
        ]
        for name, text, problem in cases:
            with self.subTest(name=name, problem=problem):
                result = self.check(text, name)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(problem, result.stdout)
                self.assertNotIn(LAB, result.stdout + result.stderr)
                shutil.rmtree(os.path.join(self.dir, "docs"))
        with open(os.path.join(self.dir, "x"), "wb"):
            pass
        os.makedirs(os.path.join(self.dir, "docs/evidence"))
        with open(os.path.join(self.dir, "docs/evidence/r.json"), "wb") as f:
            f.write(b'{"a": "\xff"}\n')
        self.assertIn("not UTF-8", run([sys.executable, "-I", os.path.join(SCRIPTS, "check-private-details.py"), self.dir]).stdout)
        shutil.rmtree(os.path.join(self.dir, "docs"))
        # A backslash written as \\ before u is text, not an escape; and a receipt outside these rules
        # is only one under docs/evidence/.
        self.assertEqual(self.check('{"a": "C:\\\\u002e", "b": "x\\ny\\t\\"z"}\n', "docs/evidence/r.json").returncode, 0)
        self.assertEqual(self.check("| a \\| b |\n", "docs/evidence/README.md").returncode, 0)
        # The README is read like any page: an address in it is found.
        self.assertIn("docs/evidence/README.md:1:", self.check(f"lab at {LAB}\n", "docs/evidence/README.md").stdout)
        shutil.rmtree(os.path.join(self.dir, "docs"))
        self.assertEqual(self.check("a\n", "docs/notes.txt").returncode, 0)
        self.assertIn("home directory", self.check("cd \\/Us" + "ers/someone/x\n", "docs/notes.txt").stdout)

    def test_no_symlink_in_or_on_docs_evidence(self):
        checker = os.path.join(SCRIPTS, "check-private-details.py")
        escaped = '{"addr": "' + LAB.replace(".", "\\u002e") + '"}\n'
        for link, target in [("docs/evidence/r.json", "../raw.json"), ("docs/evidence", "other"), ("docs", "elsewhere")]:
            with self.subTest(link=link):
                shutil.rmtree(os.path.join(self.dir, "docs"), ignore_errors=True)
                for name in ("docs/raw.json", "docs/other/r.json", "elsewhere/evidence/r.json"):
                    write(os.path.join(self.dir, name), escaped)
                os.makedirs(os.path.dirname(os.path.join(self.dir, link)), exist_ok=True)
                if os.path.lexists(os.path.join(self.dir, link)):
                    shutil.rmtree(os.path.join(self.dir, link))
                os.symlink(target, os.path.join(self.dir, link))
                result = run([sys.executable, "-I", checker, self.dir])
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(f"{link}: a symlink in or on docs/evidence/", result.stdout)
                self.assertNotIn(LAB, result.stdout + result.stderr)
                os.remove(os.path.join(self.dir, link))
        shutil.rmtree(os.path.join(self.dir, "elsewhere"), ignore_errors=True)

    def test_reads_paths_symlink_targets_and_refuses_binaries(self):
        named = self.check("x\n", f"docs/evidence/exp14-{LAB_NAME}.json").stdout
        self.assertIn("docs/evidence/exp14-<private>.json: path, column 21: lab machine", named)
        self.assertNotIn(LAB_NAME, named)
        shutil.rmtree(os.path.join(self.dir, "docs"))
        os.makedirs(os.path.join(self.dir, "docs"))
        os.symlink("/Us" + "ers/someone/notes", os.path.join(self.dir, "docs/link"))
        self.assertIn("docs/link: symlink target, column 1: home directory", self.check("x\n", "docs/x.md").stdout)
        os.remove(os.path.join(self.dir, "docs/link"))
        result = self.check("a\0b\n", "docs/evidence/r.bin")
        self.assertEqual(result.returncode, 1)
        self.assertIn("docs/evidence/r.bin: binary file", result.stdout)
        os.remove(os.path.join(self.dir, "docs/evidence/r.bin"))
        self.assertEqual(self.check("a\0b\n", "vendor/lab-dump.bin").returncode, 1)
        os.remove(os.path.join(self.dir, "vendor/lab-dump.bin"))
        # The russh archive only with the bytes PROVENANCE.json pins.
        write(os.path.join(self.dir, "vendor/russh/PROVENANCE.json"),
              json.dumps({"archive": "upstream/russh-0.65.1.crate", "sha256": hashlib.sha256(b"a\0b\n").hexdigest()}))
        self.assertEqual(self.check("a\0b\n", "vendor/russh/upstream/russh-0.65.1.crate").returncode, 0)
        self.assertEqual(self.check("a\0c\n", "vendor/russh/upstream/russh-0.65.1.crate").returncode, 1)
        # A pin that names another path does not make that path's binary readable.
        shutil.rmtree(os.path.join(self.dir, "vendor"))
        write(os.path.join(self.dir, "vendor/russh/PROVENANCE.json"),
              json.dumps({"archive": "../../docs/capture.pcap", "sha256": hashlib.sha256(b"a\0b\n").hexdigest()}))
        self.assertEqual(self.check("a\0b\n", "docs/capture.pcap").returncode, 1)
        os.remove(os.path.join(self.dir, "docs/capture.pcap"))
        # The marker's object, read for its strings.
        self.assertEqual(self.check("\0\0./mark.bpf.c\0license\0", "crates/capture/bpf/mark.bpf.o").returncode, 0)
        result = self.check("\0\0/Us" + "ers/someone/x.c\0", "crates/capture/bpf/mark.bpf.o")
        self.assertIn("crates/capture/bpf/mark.bpf.o:1:1: home directory", result.stdout)
        os.remove(os.path.join(self.dir, "crates/capture/bpf/mark.bpf.o"))
        self.assertEqual(self.check("a\0b\n", "crates/capture/bpf/other.o").returncode, 1)

    def test_allows_what_the_product_and_tests_use(self):
        text = ("10.200.2.170/30 203.0.113.7 192.0.2.1 1.1.1.1 100.64.0.1 172.17.0.1 127.0.0.1 "
                "0.24.04.1 1.2.3.4.5 6.8.0.151.2 ortam-backup@full.service ortam-backup-diff@x.timer postgres@127.0.0.1 "
                "a@b.example actions/checkout@v4.2.2 claude-code@2.1.334-beta.1 chacha20-poly1305@openssh.com "
                "/home/developer /Users/a b /Users/Shared /srv/ortam-bm-slice ortam-bm-test-d3-{x} "
                "2001:db8::1 2001:db8:2123::1 fd7a:115c:a1e0:2a00::1 ::1 fe80::1 2606:4700:4700::1111 "
                "std::fs::File 12:30:45 2026-12-01T00:58:37Z ip-10-200-2-170 x86_64-linux-gnu\n")
        result = self.check(text)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stdout, "no private details found\n")


class Export(Temp):
    def setUp(self):
        super().setUp()
        self.src = os.path.join(self.dir, "src")
        for name in ("export.sh", "scrub.py", "check-commits.sh"):
            target = os.path.join(self.src, ".github/publish", name)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            shutil.copy2(os.path.join(HERE, name), target)
        os.makedirs(os.path.join(self.src, ".github/scripts"))
        shutil.copy2(os.path.join(SCRIPTS, "check-private-details.py"), os.path.join(self.src, ".github/scripts"))
        write(os.path.join(self.src, ".github/publish/labels.tsv"), LABELS)
        write(os.path.join(self.src, ".gitattributes"), ".github/publish/labels.tsv export-ignore\n")
        write(os.path.join(self.src, "docs/evidence/r.json"), json.dumps({"host": LAB_NAME, "addr": LAB}) + "\n")
        write(os.path.join(self.src, "docs/evidence/plain.json"), '{"gates": 15}\n')
        # Scrubbed files whose blobs sort differently before and after the scrub.
        for i in range(12):
            write(os.path.join(self.src, f"docs/evidence/history/{i:02}.json"), f'{{"receipt": {i}, "host": "{LAB_NAME}"}}\n')
        write(os.path.join(self.src, "deploy/setup.sh"), "#!/bin/sh\necho hi\n", 0o755)
        write(os.path.join(self.src, "deploy/artifacts/url"), "# placeholder\n")
        write(os.path.join(self.src, ".gitignore"), "*.log\n")
        write(os.path.join(self.src, "kept.log"), "tracked although ignored\n")
        self.git("init", "-q", "-b", "main")
        self.git("add", "--force", "--", ".")
        self.git("commit", "-q", "-m", "private history")

    def git(self, *args, cwd=None):
        result = run(["git", *args], cwd=cwd or self.src)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def export(self, *args, release=("example-owner/ortam", "v0.1.0")):
        if args and args[0] != "--check" and release:
            args = ("--repository", release[0], "--tag", release[1], *args)
        return run([os.path.join(self.src, ".github/publish/export.sh"), *args], cwd=self.src)

    def test_makes_one_scrubbed_commit_that_matches_the_source_elsewhere(self):
        out = os.path.join(self.dir, "out")
        result = self.export("HEAD", out)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        repo = os.path.join(out, "ortam")
        self.assertEqual(self.git("rev-list", "--count", "main", cwd=repo), "1")
        self.assertEqual(self.git("log", "-1", "--format=%an <%ae>|%cn <%ce>|%ad", "--date=raw", cwd=repo),
                         f"The Ortam Authors <authors@ortam.invalid>|The Ortam Authors <authors@ortam.invalid>|"
                         f"{self.git('log', '-1', '--format=%ct')} +0000")
        self.assertEqual(self.git("remote", cwd=repo), "")
        # The message is exactly this: no trailer, no attribution.
        self.assertEqual(self.git("cat-file", "commit", "main", cwd=repo).split("\n\n", 1)[1], "Initial commit")
        files = self.git("ls-tree", "-r", "main", cwd=repo).splitlines()
        self.assertEqual(sorted(f.split("\t")[1] for f in files), sorted([f"docs/evidence/history/{i:02}.json" for i in range(12)] + [
            ".gitattributes", ".gitignore", ".github/publish/check-commits.sh", ".github/publish/export.sh", ".github/publish/scrub.py",
            ".github/scripts/check-private-details.py", "deploy/artifacts/url", "deploy/setup.sh", "docs/evidence/plain.json",
            "docs/evidence/r.json", "kept.log"]))
        self.assertIn("100755 blob", [f for f in files if f.endswith("deploy/setup.sh")][0])
        self.assertEqual(json.loads(self.git("show", "main:docs/evidence/r.json", cwd=repo)), {"host": "lab-7", "addr": "lab-7"})
        url = self.git("show", "main:deploy/artifacts/url", cwd=repo).splitlines()
        self.assertEqual([line for line in url if not line.startswith("#")], [RELEASE])
        with open(os.path.join(out, "export-record.txt")) as f:
            record = f.read()
        self.assertIn(f"source_commit {self.git('rev-parse', 'HEAD')}\n", record)
        self.assertIn(f"source_tree {self.git('rev-parse', 'HEAD^{tree}')}\n", record)
        self.assertIn("left_out .github/publish/labels.tsv \n", record)
        self.assertIn("files_scrubbed 13\n", record)
        self.assertIn(f"release_url {RELEASE}\n", record)
        # The same commit exports to the same published commit.
        again = os.path.join(self.dir, "again")
        self.assertEqual(self.export("HEAD", again).returncode, 0)
        self.assertEqual(self.git("rev-parse", "main", cwd=os.path.join(again, "ortam")), self.git("rev-parse", "main", cwd=repo))

    def test_check_fails_on_an_address_the_labels_do_not_list(self):
        self.assertEqual(self.export("--check").returncode, 0)
        new_lab = "62.210" + ".1.1"
        write(os.path.join(self.src, "docs/evidence/new.json"), json.dumps({"addr": new_lab}))
        self.git("add", "--", "docs/evidence/new.json")
        self.git("commit", "-q", "-m", "a new lab")
        result = self.export("--check")
        self.assertEqual(result.returncode, 1)
        self.assertIn("docs/evidence/new.json:1:11: public address", result.stdout)
        self.assertNotIn(new_lab, result.stdout + result.stderr)
        result = self.export("HEAD", os.path.join(self.dir, "out"))
        self.assertEqual(result.returncode, 1)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "out")))
        self.assertEqual([n for n in os.listdir(self.dir) if n.startswith(".ortam-export")], [])

    def commit(self, message="change"):
        self.git("add", "--force", "--", ".")
        self.git("commit", "-q", "-m", message)

    def assert_refused(self, message, *args):
        out = os.path.join(self.dir, "out")
        result = self.export(*(args or ("HEAD", out)))
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(message, result.stderr)
        self.assertFalse(os.path.exists(out))
        return result

    def test_refuses_a_listed_value_anywhere_without_printing_it(self):
        write(os.path.join(self.src, "spike/x.py"), f"HOST = '{LAB}'\n")
        self.commit()
        result = self.assert_refused("values the labels list remain")
        self.assertIn("spike/x.py:1: listed private value", result.stdout)
        self.assertNotIn(LAB, result.stdout + result.stderr)

    def test_refuses_a_receipt_whose_published_bytes_are_not_the_scrubbed_source(self):
        # Committed with CRLF, then marked text: adding it to the new repository turns CRLF into
        # LF, a change beyond the scrub in a file the scrub also changed.
        with open(os.path.join(self.src, "docs/evidence/crlf.json"), "wb") as f:
            f.write(f'{{"on": "{LAB}",\r\n "end": 1}}\r\n'.encode())
        self.commit()
        write(os.path.join(self.src, ".gitattributes"),
              ".github/publish/labels.tsv export-ignore\ndocs/evidence/crlf.json text\n")
        self.git("add", "--", ".gitattributes")
        self.git("commit", "-q", "-m", "text")
        self.assert_refused("docs/evidence/crlf.json is not the source's with labels put in")
        self.assert_refused("docs/evidence/crlf.json is not the source's with labels put in", "--check")

    def test_refuses_uncommitted_changes_to_its_own_tooling(self):
        with open(os.path.join(self.src, ".github/publish/scrub.py"), "a") as f:
            f.write("\n")
        self.assert_refused("commit or undo the changes", "--check")

    def test_refuses_an_archive_that_leaves_out_more_than_the_labels(self):
        write(os.path.join(self.src, ".gitattributes"),
              ".github/publish/labels.tsv export-ignore\ndeploy/setup.sh export-ignore\n")
        self.commit()
        self.assert_refused("only the labels may be left out", "--check")

    def test_the_users_attributes_do_not_change_the_export(self):
        config = os.path.join(self.dir, "config")
        write(os.path.join(config, "git/attributes"), "deploy/** export-ignore\n")
        env = dict(GIT_ENV, XDG_CONFIG_HOME=config)
        result = subprocess.run([os.path.join(self.src, ".github/publish/export.sh"), "--check"],
                                cwd=self.src, capture_output=True, text=True, env=env)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_refuses_paths_that_differ_only_in_case_or_need_quoting(self):
        blob = self.git("hash-object", "-w", "--", "kept.log")
        for name in ("docs/Notes.md", "docs/notes.md"):
            self.git("update-index", "--add", "--cacheinfo", f"100644,{blob},{name}")
        self.git("commit", "-q", "-m", "case")
        self.assert_refused("1 paths differ from another only in case", "--check")
        self.git("rm", "-q", "--cached", "--", "docs/Notes.md", "docs/notes.md")
        self.git("update-index", "--add", "--cacheinfo", f"100644,{blob},docs/a\tb.md")
        self.git("commit", "-q", "-m", "tab")
        self.assert_refused("1 paths with a tab, newline, quote or backslash", "--check")

    def test_a_scrubbed_receipt_with_a_name_beyond_ascii(self):
        write(os.path.join(self.src, "docs/evidence/ölçüm.json"), f'{{"on": "{LAB}"}}\n')
        self.commit()
        out = os.path.join(self.dir, "out")
        result = self.export("HEAD", out)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.git("show", "main:docs/evidence/ölçüm.json", cwd=os.path.join(out, "ortam")), '{"on": "lab-7"}')

    def test_author(self):
        out = os.path.join(self.dir, "first")
        self.assertEqual(self.export("--author", "Ortam Release <ortam@example.com>", "HEAD", out).returncode, 0)
        self.assertEqual(self.git("log", "-1", "--format=%an <%ae>|%cn <%ce>", cwd=os.path.join(out, "ortam")),
                         "Ortam Release <ortam@example.com>|Ortam Release <ortam@example.com>")
        # Only the option names an author, never the caller's environment.
        out = os.path.join(self.dir, "ambient")
        result = subprocess.run([os.path.join(self.src, ".github/publish/export.sh"), "--repository", "example-owner/ortam",
                                 "--tag", "v0.1.0", "HEAD", out], capture_output=True, text=True, cwd=self.src,
                                env=dict(GIT_ENV, AUTHOR="Some One <ortam@example.com>"))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.git("log", "-1", "--format=%an <%ae>", cwd=os.path.join(out, "ortam")),
                         "The Ortam Authors <authors@ortam.invalid>")
        self.assert_refused("not an e-mail address", "--author", "Ab <b@c>", "HEAD", os.path.join(self.dir, "out2"))
        self.assert_refused('not "NAME <EMAIL>"', "--author", "ortam@example.com", "HEAD", os.path.join(self.dir, "out2"))
        personal = "someone" + "@mail.example.org"
        result = self.assert_refused("it would be published", "--author", f"Some One <{personal}>", "HEAD",
                                     os.path.join(self.dir, "out3"))
        self.assertNotIn("out3", os.listdir(self.dir))
        # GitHub's no-reply form is published as it is; a near miss is checked like any address.
        noreply = "12345+some-one" + "@users.noreply.github.com"
        out = os.path.join(self.dir, "noreply")
        self.assertEqual(self.export("--author", f"Some One <{noreply}>", "HEAD", out).returncode, 0)
        self.assertEqual(self.git("log", "-1", "--format=%an <%ae>", cwd=os.path.join(out, "ortam")),
                         f"Some One <{noreply}>")
        near = "some-one" + "@users.noreply.github.com"
        self.assert_refused("it would be published", "--author", f"Some One <{near}>", "HEAD",
                            os.path.join(self.dir, "out4"))

    def test_a_later_release_is_a_child_of_the_public_main_and_pushes_as_a_fast_forward(self):
        first = os.path.join(self.dir, "first")
        self.assertEqual(self.export("HEAD", first).returncode, 0)
        public = os.path.join(self.dir, "public.git")
        self.git("init", "-q", "--bare", public)
        self.git("push", "-q", public, "main", cwd=os.path.join(first, "ortam"))
        main = self.git("rev-parse", "main", cwd=public)
        write(os.path.join(self.src, "docs/later.md"), "A later release.\n")
        self.commit()
        out = os.path.join(self.dir, "second")
        result = self.export("--parent", main, "--remote", public, "HEAD", out, release=("example-owner/ortam", "v0.1.1"))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"a child of main at {public}, {main}", result.stdout)
        repo = os.path.join(out, "ortam")
        self.assertEqual(self.git("show", "-s", "--format=%P|%B", "main", cwd=repo), f"{main}|Release v0.1.1")
        self.assertEqual(self.git("show", "main:docs/later.md", cwd=repo), "A later release.")
        with open(os.path.join(out, "export-record.txt")) as f:
            self.assertIn(f"parent_commit {main}\n", f.read())
        # A plain push, no force: main fast-forwards.
        self.git("push", "-q", public, "main", cwd=repo)
        self.assertEqual(self.git("rev-parse", "main", cwd=public), self.git("rev-parse", "main", cwd=repo))
        with open(os.path.join(first, "export-record.txt")) as f:
            self.assertIn("parent_commit none\n", f.read())
        for args, message in (
                # The public main moved on: the export would not fast-forward it.
                (("--parent", main, "--remote", public), f"not --parent {main}: give its tip"),
                (("--parent", main[:12], "--remote", public), "--parent: not a full object name"),
                (("--parent", main, "--remote", os.path.join(self.dir, "nowhere.git")), "could not fetch main from"),
                (("--remote", public), "--remote goes with --parent")):
            self.assert_refused(message, *args, "HEAD", os.path.join(self.dir, "out"))

    def test_docs_between_releases_may_change_only_what_no_release_ships(self):
        first = os.path.join(self.dir, "first")
        self.assertEqual(self.export("HEAD", first).returncode, 0)
        public = os.path.join(self.dir, "public.git")
        self.git("init", "-q", "--bare", public)
        self.git("push", "-q", public, "main", cwd=os.path.join(first, "ortam"))
        main = self.git("rev-parse", "main", cwd=public)
        write(os.path.join(self.src, "docs/later.md"), "A fix to the docs.\n")
        write(os.path.join(self.src, "CONTRIBUTING.md"), "How to help.\n")
        self.commit()
        out = os.path.join(self.dir, "docs")
        result = self.export("--parent", main, "--remote", public, "--docs", "HEAD", out)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.git("show", "-s", "--format=%P|%B", "main", cwd=os.path.join(out, "ortam")),
                         f"{main}|Docs and tools for v0.1.0")
        write(os.path.join(self.src, "deploy/setup.sh"), "#!/bin/sh\necho changed\n")
        self.commit()
        self.assert_refused("--docs: the commit changes what a release ships: deploy/setup.sh",
                            "--parent", main, "--remote", public, "--docs", "HEAD", os.path.join(self.dir, "out"))
        self.assert_refused("--docs goes with --parent", "--docs", "HEAD", os.path.join(self.dir, "out2"))
        # A product file moved into docs/ removes it from what the release ships.
        self.git("reset", "-q", "--hard", "HEAD~1", cwd=self.src)
        self.git("mv", "deploy/setup.sh", "docs/setup.sh", cwd=self.src)
        self.commit()
        self.assert_refused("--docs: the commit changes what a release ships: deploy/setup.sh",
                            "--parent", main, "--remote", public, "--docs", "HEAD", os.path.join(self.dir, "out3"))

    def test_a_private_value_in_a_receipt_name_is_never_printed(self):
        write(os.path.join(self.src, f"docs/evidence/exp14-{LAB_NAME}-retry.json"), json.dumps({"addr": LAB}))
        self.commit()
        result = self.assert_refused("values the labels list remain")
        self.assertIn("docs/evidence/exp14-<private>-retry.json: path", result.stdout)
        self.assertNotIn(LAB_NAME, result.stdout + result.stderr)
        self.assertNotIn(LAB, result.stdout + result.stderr)

    def test_refuses_directories_that_differ_only_in_case(self):
        blob = self.git("hash-object", "-w", "--", "kept.log")
        for name in ("Docs/a.md", "docs/b.md"):
            self.git("update-index", "--add", "--cacheinfo", f"100644,{blob},{name}")
        self.git("commit", "-q", "-m", "case")
        self.assert_refused("1 paths differ from another only in case", "--check")

    def check_commits(self, *args):
        return run([os.path.join(self.src, ".github/publish/check-commits.sh"), *args], cwd=self.src)

    def test_check_commits_reads_every_new_commit_not_only_the_last(self):
        base = self.git("rev-parse", "HEAD")
        new_lab = "62.210" + ".1.1"
        write(os.path.join(self.src, "docs/evidence/new.json"), f'{{"on": "{new_lab}"}}\n')
        self.commit("add")
        os.remove(os.path.join(self.src, "docs/evidence/new.json"))
        self.git("rm", "-q", "--cached", "--", "docs/evidence/new.json")
        self.git("commit", "-q", "-m", "remove")
        self.assertEqual(self.export("--check").returncode, 0)
        result = self.check_commits(f"{base}..HEAD")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(f"check-commits: {self.git('rev-parse', 'HEAD~1')} does not pass", result.stderr)
        self.assertNotIn(new_lab, result.stdout + result.stderr)

    def make_public(self):
        """The fixture as the published repository holds it: no labels, scrubbed receipts."""
        self.git("rm", "-q", "--", ".github/publish/labels.tsv", "docs/evidence/r.json")
        for i in range(12):
            write(os.path.join(self.src, f"docs/evidence/history/{i:02}.json"), f'{{"receipt": {i}, "host": "lab-7"}}\n')
        self.commit("public")

    def clone(self):
        """A clone of the fixture as CI has it: origin/* for every branch."""
        ci = os.path.join(self.dir, "ci")
        self.assertEqual(run(["git", "clone", "-q", self.src, ci]).returncode, 0)
        return ci

    def github(self, ci, **event):
        env = dict(GIT_ENV, EVENT="push", DEFAULT_BRANCH="main")
        env.update(event)
        return subprocess.run([os.path.join(ci, ".github/publish/check-commits.sh"), "--no-labels", "--github"],
                              cwd=ci, capture_output=True, text=True, env=env)

    def test_github_new_branches_pushed_together_do_not_hide_each_other(self):
        self.make_public()
        new_lab = "62.210" + ".1.1"
        self.git("switch", "-q", "-c", "a")
        write(os.path.join(self.src, "docs/evidence/new.json"), f'{{"on": "{new_lab}"}}\n')
        self.commit("add")
        self.git("rm", "-q", "--", "docs/evidence/new.json")
        self.git("commit", "-q", "-m", "remove")
        self.git("switch", "-q", "-c", "b")
        self.git("commit", "-q", "--allow-empty", "-m", "b")
        ci = self.clone()
        zero = "0" * 40
        for branch in ("a", "b"):
            result = self.github(ci, BEFORE=zero, SHA=self.git("rev-parse", branch), REF=f"refs/heads/{branch}")
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn(f"{self.git('rev-parse', 'a~1')} does not pass", result.stderr)
            self.assertNotIn(new_lab, result.stdout + result.stderr)
        # A push to b of only its last commit checks that commit alone.
        result = self.github(ci, BEFORE=self.git("rev-parse", "a"), SHA=self.git("rev-parse", "b"), REF="refs/heads/b")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 commits pass", result.stdout)

    def test_check_commits_fails_when_it_cannot_list_the_commits(self):
        result = self.check_commits("no-such-ref..HEAD")
        self.assertEqual(result.returncode, 1)
        self.assertIn("git rev-list no-such-ref..HEAD failed", result.stderr)
        self.assertNotIn("pass", result.stdout)
        # A new branch with no default branch to compare with: no clone, no origin.
        env = dict(GIT_ENV, EVENT="push", DEFAULT_BRANCH="main", BEFORE="0" * 40,
                   SHA=self.git("rev-parse", "HEAD"), REF="refs/heads/x")
        result = subprocess.run([os.path.join(self.src, ".github/publish/check-commits.sh"), "--github"],
                                cwd=self.src, capture_output=True, text=True, env=env)
        self.assertEqual(result.returncode, 1)
        self.assertIn("no refs/remotes/origin/main", result.stderr)

    def test_github_pull_request_and_a_forced_default_branch(self):
        self.make_public()
        base = self.git("rev-parse", "HEAD")
        self.git("commit", "-q", "--allow-empty", "-m", "one")
        self.git("commit", "-q", "--allow-empty", "-m", "two")
        ci = self.clone()
        result = self.github(ci, EVENT="pull_request", PR_BASE=base, PR_HEAD=self.git("rev-parse", "HEAD"),
                             SHA=self.git("rev-parse", "HEAD"), REF="refs/pull/1/merge")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("2 commits pass", result.stdout)
        # BEFORE is not in the clone (a force-push replaced it): the whole branch is checked.
        env = dict(GIT_ENV, EVENT="push", DEFAULT_BRANCH="main", BEFORE="1" * 40,
                   SHA=self.git("rev-parse", "HEAD"), REF="refs/heads/main")
        result = subprocess.run([os.path.join(ci, ".github/publish/check-commits.sh"), "--github"],
                                cwd=ci, capture_output=True, text=True, env=env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"{self.git('rev-list', '--count', 'HEAD')} commits pass", result.stdout)

    def test_needs_a_repository_and_a_tag_of_fixed_forms_and_never_repeats_them(self):
        out = os.path.join(self.dir, "out")
        result = self.export("HEAD", out, release=None)
        self.assertEqual(result.returncode, 1)
        self.assertIn("--repository and --tag are required", result.stderr)
        marker = "zq9"
        for repository, tag, problem in [
                (f"{marker}", "v1.0.0", "--repository: not OWNER/REPOSITORY"),
                (f"-{marker}/ortam", "v1.0.0", "--repository: not OWNER/REPOSITORY"),
                (f"{marker}/..", "v1.0.0", "--repository: not OWNER/REPOSITORY"),
                (f"a/{marker}/b", "v1.0.0", "--repository: not OWNER/REPOSITORY"),
                (f"{marker}.x/ortam", "v1.0.0", "--repository: not OWNER/REPOSITORY"),
                ("a/ortam", f"v1.0.0.lock{marker}", "--tag: not vX.Y.Z"),
                ("a/ortam", f"{marker}1.0.0", "--tag: not vX.Y.Z"),
                ("a/ortam", "v1.0", "--tag: not vX.Y.Z"),
                ("a/ortam", f"v1.0.0-{marker}", "--tag: not vX.Y.Z")]:
            with self.subTest(repository=repository, tag=tag):
                result = self.export("HEAD", out, release=(repository, tag))
                self.assertEqual(result.returncode, 1)
                self.assertIn(problem, result.stderr)
                self.assertNotIn(marker, result.stdout + result.stderr)
        self.assertFalse(os.path.exists(out))

    def test_the_release_url_is_checked_like_the_rest_of_the_tree(self):
        result = self.export("HEAD", os.path.join(self.dir, "out"), release=(f"{LAB_NAME}/ortam", "v1.0.0"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("deploy/artifacts/url:3: listed private value", result.stdout)
        self.assertNotIn(LAB_NAME, result.stdout + result.stderr)

    def test_a_url_file_that_already_names_the_release_is_not_a_change(self):
        write(os.path.join(self.src, "deploy/artifacts/url"),
              "# Where setup downloads the base image and kernel archives that base.json and kernel.json pin:\n"
              f"# the release's assets on GitHub.\n{RELEASE}\n")
        self.commit()
        out = os.path.join(self.dir, "out")
        self.assertEqual(self.export("HEAD", out).returncode, 0)
        files = len(self.git("ls-tree", "-r", "--name-only", "main", cwd=os.path.join(out, "ortam")).splitlines())
        with open(os.path.join(out, "export-record.txt")) as f:
            # The receipts the scrub changed are the only files that differ: the url file is not one.
            self.assertIn(f"files_identical {files - 13}\n", f.read())

    def test_refuses_a_missing_url_file_and_a_symlink_on_its_way(self):
        self.git("rm", "-q", "--", "deploy/artifacts/url")
        self.commit()
        self.assert_refused("has no deploy/artifacts/url", "--check")
        os.makedirs(os.path.join(self.src, "deploy/artifacts"), exist_ok=True)
        os.symlink("/dev/null", os.path.join(self.src, "deploy/artifacts/url"))
        self.commit()
        self.assert_refused("has a symlink at deploy/artifacts/url")

    def test_github_a_new_tag_on_the_default_branch_brings_no_commit(self):
        self.make_public()
        self.git("tag", "v1")
        ci = self.clone()
        result = self.github(ci, BEFORE="0" * 40, SHA=self.git("rev-parse", "HEAD"), REF="refs/tags/v1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("0 commits pass", result.stdout)

    def test_check_commits_refuses_labels_in_the_published_repository(self):
        head = self.git("rev-parse", "HEAD")
        self.assertIn("never published", self.check_commits("--no-labels", head).stderr)
        self.make_public()
        self.assertEqual(self.check_commits("--no-labels", "HEAD^!").returncode, 0)

    def test_refuses_an_output_directory_that_exists(self):
        out = os.path.join(self.dir, "out")
        os.makedirs(out)
        result = self.export("HEAD", out)
        self.assertEqual(result.returncode, 1)
        self.assertIn("exists", result.stderr)

    def test_a_caller_git_dir_does_not_redirect_the_new_repository(self):
        before = self.git("rev-parse", "main")
        env = dict(GIT_ENV, GIT_DIR=os.path.join(self.src, ".git"), GIT_INDEX_FILE=os.path.join(self.dir, "index"))
        result = subprocess.run([os.path.join(self.src, ".github/publish/export.sh"), "--repository", "example-owner/ortam",
                                 "--tag", "v0.1.0", "HEAD", os.path.join(self.dir, "out")],
                                cwd=self.src, capture_output=True, text=True, env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.git("rev-parse", "main"), before)
        self.assertEqual(self.git("rev-list", "--count", "main", cwd=os.path.join(self.dir, "out", "ortam")), "1")

    def test_a_tree_without_labels_is_checked_as_it_is(self):
        self.git("rm", "-q", "--", ".github/publish/labels.tsv", "docs/evidence/r.json")
        for i in range(12):
            write(os.path.join(self.src, f"docs/evidence/history/{i:02}.json"), f'{{"receipt": {i}, "host": "lab-7"}}\n')
        self.git("add", "--", "docs/evidence/history")
        self.git("commit", "-q", "-m", "public")
        result = self.export("--check")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("the receipts are checked as they are", result.stdout)
        self.assertEqual(self.export("HEAD", os.path.join(self.dir, "out")).returncode, 0)


class ReleaseAssets(Temp):
    def setUp(self):
        super().setUp()
        self.root = os.path.join(self.dir, "repo")
        os.makedirs(os.path.join(self.root, ".github/publish"))
        shutil.copy2(os.path.join(HERE, "release-assets.py"), os.path.join(self.root, ".github/publish"))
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
            write(os.path.join(self.root, f"deploy/artifacts/{kind}.json"), json.dumps(manifest, indent=2) + "\n")
            self.archives[kind] = path
        write(os.path.join(self.root, "deploy/artifacts/url"), "# placeholder\n")
        self.script = os.path.join(self.root, ".github/publish/release-assets.py")

    def assets(self):
        return run([self.script, self.archives["base"], self.archives["kernel"]])

    def test_lists_assets_that_match_the_pins(self):
        result = self.assets()
        self.assertEqual(result.returncode, 0, result.stderr)
        with open(self.archives["base"], "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        self.assertIn(f"{digest}  base-1.img.zst\n", result.stdout)

    def test_refuses_an_archive_that_is_not_the_pinned_one(self):
        with open(self.archives["kernel"], "ab") as f:
            f.write(b"x")
        result = self.assets()
        self.assertEqual(result.returncode, 1)
        self.assertIn("error: kernel-1.img.zst: SHA-256 ", result.stderr)
        self.assertIn("error: kernel-1.img.zst: zstd could not decompress it", result.stderr)
        self.assertNotIn("SHA256SUMS", result.stdout)

    def test_refuses_an_archive_whose_image_is_not_the_pinned_one(self):
        # A valid archive with the pinned name and its own size and hash pinned, of another image.
        subprocess.run(["zstd", "-q", "-f", "-o", self.archives["base"]], input=b"another image", check=True)
        with open(self.archives["base"], "rb") as f:
            archive = f.read()
        path = os.path.join(self.root, "deploy/artifacts/base.json")
        with open(path) as f:
            pinned = json.load(f)
        pinned.update(archive_bytes=len(archive), archive_sha256=hashlib.sha256(archive).hexdigest())
        write(path, json.dumps(pinned))
        result = self.assets()
        self.assertEqual(result.returncode, 1)
        self.assertIn("base-1.img.zst: decompresses to 13 bytes", result.stderr)
        renamed = os.path.join(self.dir, "other.img.zst")
        os.rename(self.archives["kernel"], renamed)
        result = run([self.script, self.archives["base"], renamed])
        self.assertEqual(result.returncode, 1)
        self.assertIn("kernel.json names the archive kernel-1.img.zst", result.stderr)

    def test_download_checks_each_archive_fetched_without_credentials(self):
        import http.server
        import threading

        class Quiet(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *args):
                pass

        handler = lambda *a, **k: Quiet(*a, directory=self.dir, **k)
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        url = f"http://127.0.0.1:{server.server_address[1]}"
        self.assertIn("deploy/artifacts/url names no URL", run([self.script, "--download"]).stderr)
        empty = run([self.script, "--download", ""])
        self.assertEqual(empty.returncode, 1)
        self.assertIn("the URL given is empty", empty.stderr)
        missing = run([self.script, "--download", url + "/no-such-release"])
        self.assertEqual(missing.returncode, 1)
        self.assertIn("404", missing.stderr)
        # By default from deploy/artifacts/url, as in the published repository.
        write(os.path.join(self.root, "deploy/artifacts/url"), f"# comment\n{url}\n")
        result = run([self.script, "--download"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"{url}/kernel-1.img.zst: downloaded without credentials", result.stdout)
        with open(self.archives["base"], "ab") as f:
            f.write(b"x")
        result = run([self.script, "--download", url])
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"{url}/base-1.img.zst:", result.stderr)


if __name__ == "__main__":
    unittest.main()
