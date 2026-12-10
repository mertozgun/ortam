"""How lab_images.py takes the pinned archives: python3 -m unittest discover -s spike -p 'test_lab_images.py'.
Root, the lab host and the network are not needed; the tree's inputs are checked on Linux only."""

import argparse
import hashlib
import http.server
import json
import os
import platform
import shutil
import socket
import ssl
import tempfile
import threading
import unittest
import urllib.error
from pathlib import Path

import lab_images

REPO = Path(__file__).resolve().parent.parent


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.repo, self.out, self.src = self.tmp / "repo", self.tmp / "out", self.tmp / "src"
        (self.repo / "deploy/artifacts").mkdir(parents=True)
        (self.repo / "spike/lab-artifacts").mkdir(parents=True)
        (self.repo / "images").mkdir()
        self.src.mkdir()
        # More than one read of 1 MiB.
        self.data = b"pinned archive bytes" * 150_000
        self.pin = self.write_pin("deploy/artifacts/base.json", "base", self.data, "ubuntu-24.04-aaaaaaaaaaaa")
        self.write_pin("deploy/artifacts/kernel.json", "kernel", b"k", "linux-6.8.0-151-generic-bbbbbbbbbbbb", kernel_release="6.8.0-151-generic")
        (self.src / self.pin["archive"]).write_bytes(self.data)
        self.addCleanup(setattr, lab_images, "settings", lab_images.settings)
        lab_images.settings = lab_images.Settings(repo=self.repo, out=self.out)
        lab_images._record.clear()
        self.builds = []
        self.inputs = self.pin["inputs_sha256"]
        self.patch("tree_inputs", lambda script, abi=None: self.inputs)
        self.patch("_build", self.fake_build)

    def patch(self, name, value):
        self.addCleanup(setattr, lab_images, name, getattr(lab_images, name))
        setattr(lab_images, name, value)

    def write_pin(self, where, kind, data, version, **extra):
        pin = {"kind": kind, "version": version, "sha256": "0" * 64, "archive": f"{version}.img.zst", "archive_bytes": len(data),
            "archive_sha256": hashlib.sha256(data).hexdigest(), "inputs_sha256": "1" * 64, **extra}
        (self.repo / where).write_text(json.dumps(pin))
        return pin

    def fake_build(self, script, extra, archive_sha256=None):
        self.builds.append((script, extra))
        built = b"built here"
        self.out.mkdir(exist_ok=True)
        (self.out / "built.img.zst").write_bytes(built)
        manifest = {"version": "built", "sha256": "2" * 64, "archive": "built.img.zst", "archive_sha256": archive_sha256 or hashlib.sha256(built).hexdigest()}
        (self.out / "built.json").write_text(json.dumps(manifest))
        return manifest, self.out / "built.json", self.out / "built.img.zst", False

    def serve(self, handler):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}"


class PinnedArchive(Base):
    def test_reuses_the_cached_archive_with_the_pinned_hash(self):
        self.out.mkdir()
        (self.out / self.pin["archive"]).write_bytes(self.data)
        manifest, manifest_path, image = lab_images.base_image()
        self.assertEqual((manifest["version"], manifest_path, image), (self.pin["version"], self.repo / "deploy/artifacts/base.json", self.out / self.pin["archive"]))
        self.assertEqual(self.builds, [])
        entry = lab_images.record()[0]
        self.assertEqual((entry["how"], entry["matches_pin"], entry["pin"]), ("reused", True, "deploy/artifacts/base.json"))

    def test_a_lab_only_pin_names_a_kernel(self):
        pin = self.write_pin("spike/lab-artifacts/k149.json", "kernel", b"k149", "linux-6.8.0-149-generic-cccccccccccc", kernel_release="6.8.0-149-generic")
        self.out.mkdir()
        (self.out / pin["archive"]).write_bytes(b"k149")
        manifest, _, _ = lab_images.kernel_image("6.8.0-149")
        self.assertEqual((manifest["version"], lab_images.record()[0]["pin"]), (pin["version"], "spike/lab-artifacts/k149.json"))

    def test_refuses_other_bytes_in_the_cache_and_builds_nothing(self):
        self.out.mkdir()
        (self.out / self.pin["archive"]).write_bytes(b"other")
        lab_images.settings.source = str(self.src)
        with self.assertRaisesRegex(lab_images.Refused, "is not the pinned archive"):
            lab_images.base_image()
        self.assertEqual(self.builds, [])

    def test_fetches_from_a_directory(self):
        lab_images.settings.source = str(self.src)
        _, _, image = lab_images.base_image()
        self.assertEqual(image.read_bytes(), self.data)
        self.assertEqual(lab_images.record()[0]["how"], "fetched from --artifacts")
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), [self.pin["archive"]])

    def test_a_relative_directory_is_taken_before_the_script_changes_directory(self):
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        os.chdir(self.tmp)
        lab_images.configure(argparse.Namespace(artifacts="src", rebuild_images=False))
        os.chdir("/")
        lab_images.base_image()
        self.assertEqual((lab_images.record()[0]["how"], self.builds), ("fetched from --artifacts", []))

    def test_a_directory_without_the_archive_is_nowhere_and_the_reason_names_no_path(self):
        (self.src / self.pin["archive"]).unlink()
        lab_images.settings.source = str(self.src)
        lab_images.base_image()
        reason = lab_images.record()[0]["reason"]
        self.assertIn("could not be fetched from --artifacts: No such file or directory", reason)
        self.assertNotIn(str(self.src), json.dumps(lab_images.record()))

    def test_refuses_a_fetched_archive_with_other_bytes_and_keeps_nothing(self):
        (self.src / self.pin["archive"]).write_bytes(b"x" * len(self.data))
        lab_images.settings.source = str(self.src)
        with self.assertRaisesRegex(lab_images.Refused, "is not the pinned archive") as refused:
            lab_images.base_image()
        self.assertNotIn(str(self.src), str(refused.exception))
        self.assertEqual((list(self.out.iterdir()), self.builds), ([], []))

    def test_refuses_more_than_the_pinned_size(self):
        (self.src / self.pin["archive"]).write_bytes(self.data + b"more")
        lab_images.settings.source = str(self.src)
        with self.assertRaisesRegex(lab_images.Refused, "larger than the pinned"):
            lab_images.base_image()
        self.assertEqual(list(self.out.iterdir()), [])

    def test_fetches_from_a_url_and_builds_when_the_url_lacks_it(self):
        src = self.src

        class Handler(Quiet):
            def __init__(self, *a, **kw):
                super().__init__(*a, directory=str(src), **kw)

        url = self.serve(Handler)
        # The release URL of deploy/artifacts/url is the default source.
        (self.repo / "deploy/artifacts/url").write_text(f"# where\n{url}/\n")
        _, _, image = lab_images.base_image()
        self.assertEqual(image.read_bytes(), self.data)
        self.assertEqual(lab_images.record()[0]["how"], "fetched from deploy/artifacts/url")
        # The kernel's archive is not there: a 404 is "nowhere", and the build says why.
        (self.repo / "images/build-kernel.sh").write_text("KERNEL_ABI=6.8.0-151\n")
        lab_images.kernel_image()
        self.assertEqual(self.builds, [("build-kernel.sh", ["--abi", "6.8.0-151"])])
        self.assertIn("could not be fetched from deploy/artifacts/url: HTTP 404", lab_images.record()[1]["reason"])
        self.assertFalse(lab_images.record()[1]["matches_pin"])
        self.assertNotIn(url, json.dumps(lab_images.record()))

    def test_what_went_wrong_names_no_host_or_path(self):
        cases = [
            (urllib.error.URLError(ssl.SSLCertVerificationError(1, "certificate verify failed: certificate is not valid for '203.0.113.5'")), "SSLCertVerificationError"),
            (urllib.error.URLError(socket.gaierror(-2, "Name or service not known for private.example")), "gaierror"),
            (FileNotFoundError(2, "No such file or directory", "/home/someone/archives/x.img.zst"), "No such file or directory"),
            (urllib.error.URLError("unknown url type: private.example"), "URLError"),
        ]
        for error, said in cases:
            got = lab_images._what_went_wrong(error)
            self.assertTrue(got.startswith(said), got)
            self.assertNotRegex(got, "203.0.113.5|private.example|/home/")

    def test_a_download_cut_off_is_not_other_bytes(self):
        data = self.data

        class Cut(Quiet):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data[: len(data) // 2])
                self.close_connection = True

        lab_images.settings.source = self.serve(Cut)
        lab_images.base_image()
        self.assertIn("the download ended after", lab_images.record()[0]["reason"])
        self.assertEqual(len(self.builds), 1)
        self.assertEqual(list(self.out.glob(".*.part")), [])

    def test_builds_and_says_why_when_the_archive_is_nowhere(self):
        lab_images.base_image()
        entry = lab_images.record()[0]
        self.assertEqual((entry["how"], entry["version"], entry["matches_pin"]), ("built", "built", False))
        self.assertIn("no --artifacts is given", entry["reason"])

    def test_a_build_whose_archive_is_not_its_manifests_is_refused(self):
        self.patch("_build", lambda script, extra: self.fake_build(script, extra, archive_sha256="9" * 64))
        with self.assertRaisesRegex(lab_images.Refused, "is not the archive its manifest names"):
            lab_images.base_image()

    def test_builds_when_the_tree_has_other_inputs(self):
        self.out.mkdir()
        (self.out / self.pin["archive"]).write_bytes(self.data)
        self.inputs = "3" * 64
        lab_images.base_image()
        self.assertIn("are not the pin's", lab_images.record()[0]["reason"])
        self.assertEqual(len(self.builds), 1)

    def test_a_kernel_without_a_pin_is_built(self):
        lab_images.kernel_image("6.8.0-147")
        self.assertEqual(lab_images.record()[0]["reason"], "no pin names the kernel 6.8.0-147")


class BuildScript(Base):
    """`_build` runs the script itself: here one that says what it was given."""

    def setUp(self):
        super().setUp()
        self.patch("_build", BuildScript.real_build)
        script = self.repo / "images/build-base.sh"
        script.write_text(
            "#!/bin/bash\nset -eu\nout=$2\necho \"$*\" > \"$out/args\"\n"
            "case \" $* \" in *' --rebuild '*) echo '== built' ;; *) echo '== reusing built, built from the same inputs' ;; esac\n"
            "printf 'built here' > \"$out/built.img.zst\"\n"
            "echo '{\"version\": \"built\", \"sha256\": \"" + "2" * 64 + "\", \"archive\": \"built.img.zst\", \"archive_sha256\": \""
            + hashlib.sha256(b"built here").hexdigest() + "\"}' > \"$out/built.json\"\necho \"$out/built.json\"\n")
        script.chmod(0o755)
        self.out.mkdir()

    real_build = staticmethod(lab_images._build)

    def test_rebuild_images_builds_over_other_bytes_in_the_cache(self):
        (self.out / self.pin["archive"]).write_bytes(b"other")
        lab_images.settings.rebuild = True
        lab_images.base_image()
        entry = lab_images.record()[0]
        self.assertEqual((entry["how"], entry["reason"]), ("built", "--rebuild-images"))
        self.assertIn("--rebuild", (self.out / "args").read_text().split())

    def test_an_earlier_build_of_the_same_inputs_is_reported_as_reused(self):
        self.inputs = "3" * 64
        lab_images.base_image()
        self.assertEqual(lab_images.record()[0]["how"], "reused_build")
        self.assertNotIn("--rebuild", (self.out / "args").read_text().split())


@unittest.skipUnless(platform.system() == "Linux" and shutil.which("depmod"), "the build scripts' inputs are computed with GNU tools and depmod")
class TreeInputs(unittest.TestCase):
    def test_every_pin_has_the_inputs_of_this_tree(self):
        self.addCleanup(setattr, lab_images, "settings", lab_images.settings)
        lab_images.settings = lab_images.Settings(repo=REPO)
        pins = lab_images._pins()
        self.assertEqual([p.name for p in pins], ["base.json", "kernel.json", "linux-6.8.0-149-generic-a3c3653032d5.json"])
        for path in pins:
            pin = json.loads(path.read_text())
            script, abi = ("build-base.sh", None) if pin["kind"] == "base" else ("build-kernel.sh", pin["kernel_release"].removesuffix("-generic"))
            self.assertEqual(lab_images.tree_inputs(script, abi), pin["inputs_sha256"], path)
        # The default kernel is the one deploy/artifacts pins.
        self.assertEqual(lab_images._pin_of("kernel", f"{lab_images._default_abi()}-generic"), REPO / "deploy/artifacts/kernel.json")


if __name__ == "__main__":
    unittest.main()
