"""Checks of crosscheck.py (item X) that need no server.

    python3 -m unittest discover -s qualification -p 'test_*.py'
"""

import inspect
import json
import re
import shlex
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import crosscheck
import receipt
from common import Stop

COMMIT = "0123456789abcdef0123456789abcdef01234567"
RECEIPT_FACTS = dict(receipt.FACTS)  # before setUpModule adds X's


class FakeCtx:
    def __init__(self, inv=None):
        self.inv = inv
        self.steps = []
        self.rec = receipt.Receipt("x", COMMIT, 1, [])

    def step(self, name):
        self.steps.append(name)

    def fact(self, name, value, of=None):
        return self.rec.fact(name, value, of)


class FakeMachine:
    def __init__(self, label, address, cert_name, status):
        self.label, self.address, self.cert_name, self.status = label, address, cert_name, status
        self.ran = []

    def run(self, script, sudo=False, check=True, **_):
        self.ran.append((script, sudo))
        if script.startswith("openssl x509"):
            return f"X509v3 Subject Alternative Name: \n    DNS:{self.cert_name}\n"
        return (0 if self.status != "000" else 7, self.status)


class FakeInv:
    def __init__(self, machines=(), cli=None, run_dir=None):
        self.machines = {m.label: m for m in machines}
        self.cli, self.run_dir = cli, run_dir

    def machine(self, label):
        return self.machines[label]


class Parsing(unittest.TestCase):
    def test_http_status(self):
        self.assertEqual(crosscheck.http_status("403"), 403)
        self.assertEqual(crosscheck.http_status("200\n"), 200)
        self.assertEqual(crosscheck.http_status("000"), 0)
        self.assertEqual(crosscheck.http_status(""), 0)
        self.assertEqual(crosscheck.http_status(None), 0)
        self.assertEqual(crosscheck.http_status("curl: (7) Failed"), 0)

    def test_certificate_names(self):
        out = "X509v3 Subject Alternative Name: \n    DNS:node-1.node.ortam.internal\n"
        self.assertEqual(crosscheck.certificate_names(out), ["node-1.node.ortam.internal"])
        self.assertEqual(crosscheck.certificate_names(""), [])

    def test_fingerprint_of_compares_type_and_key_only(self):
        access = {"keys": [{"public_key": "ssh-ed25519 AAAAother x", "key_fingerprint": "SHA256:other"},
                           {"public_key": "ssh-ed25519 AAAAmine user@laptop", "key_fingerprint": "SHA256:a/b+c"}]}
        self.assertEqual(crosscheck.fingerprint_of(access, "ssh-ed25519 AAAAmine ortam-qualification-x\n"), "SHA256:a/b+c")
        self.assertIsNone(crosscheck.fingerprint_of(access, "ssh-ed25519 AAAAnone"))
        self.assertIsNone(crosscheck.fingerprint_of(None, "ssh-ed25519 AAAAmine"))


class CurlCommand(unittest.TestCase):
    def test_get_uses_the_node_identity_and_the_peer_name(self):
        argv = shlex.split(crosscheck.curl_command("node-2", "198.51.100.8", "GET", "/health"))
        self.assertEqual(argv[0], "curl")
        self.assertEqual(argv[argv.index("--cert") + 1], "/var/lib/ortam/identity/identity.pem")
        self.assertEqual(argv[argv.index("--key") + 1], "/var/lib/ortam/identity/identity.pem")
        self.assertEqual(argv[argv.index("--cacert") + 1], "/var/lib/ortam/identity/ca.pem")
        self.assertEqual(argv[argv.index("--connect-to") + 1], "node-2.node.ortam.internal:9101:198.51.100.8:9101")
        self.assertEqual(argv[argv.index("-w") + 1], "%{http_code}")
        self.assertEqual(argv[-1], "https://node-2.node.ortam.internal:9101/health")
        self.assertNotIn("-X", argv)
        self.assertNotIn("-k", argv)
        self.assertNotIn("--insecure", argv)

    def test_post_sends_an_empty_json_body(self):
        argv = shlex.split(crosscheck.curl_command("node-1", "198.51.100.7", "POST", "/internal/v1/executions/run"))
        self.assertEqual(argv[argv.index("-X") + 1], "POST")
        self.assertEqual(argv[argv.index("--data") + 1], "{}")
        self.assertEqual(argv[-1], "https://node-1.node.ortam.internal:9101/internal/v1/executions/run")


class CrossNodeMtls(unittest.TestCase):
    def run_with(self, one_cert, one_status, two_status):
        one = FakeMachine("fresh-1", "198.51.100.7", one_cert, one_status)
        two = FakeMachine("fresh-2", "198.51.100.8", "node-2.node.ortam.internal", two_status)
        ctx = FakeCtx()
        crosscheck.cross_node_mtls(ctx, FakeInv([one, two]))
        return ctx, one, two

    def test_each_node_calls_the_other_as_root(self):
        ctx, one, two = self.run_with("node-1.node.ortam.internal", "403", "403")
        self.assertEqual(ctx.rec.facts["x_peer_node_status"], {"x-node1-to-node2": 403, "x-node2-to-node1": 403})
        self.assertEqual(ctx.rec.facts["x_peer_own_certificate"], {"x-node1-to-node2": True, "x-node2-to-node1": True})
        self.assertEqual(ctx.rec.unexpected(), [])
        self.assertTrue(all(sudo for _, sudo in one.ran + two.ran))
        self.assertIn("198.51.100.8:9101 ", one.ran[-1][0])
        self.assertIn("/health", one.ran[-1][0])
        self.assertIn("198.51.100.7:9101 ", two.ran[-1][0])
        self.assertIn("/internal/v1/executions/run", two.ran[-1][0])

    def test_an_answer_other_than_403_or_none_is_unexpected(self):
        ctx, _, _ = self.run_with("node-1.node.ortam.internal", "200", "000")
        self.assertEqual(ctx.rec.facts["x_peer_node_status"], {"x-node1-to-node2": 200, "x-node2-to-node1": 0})
        self.assertEqual(ctx.rec.unexpected(), ["x_peer_node_status"])

    def test_a_certificate_of_another_name_is_unexpected(self):
        ctx, _, _ = self.run_with("control.ortam.internal", "403", "403")
        self.assertEqual(ctx.rec.facts["x_peer_own_certificate"]["x-node1-to-node2"], False)
        self.assertEqual(ctx.rec.unexpected(), ["x_peer_own_certificate"])


# Stands in for `ortam ssh ...`: prints 1, 2, ... until the removal's marker file exists, then
# exits 255 as ssh does on a disconnect; after 200 lines it ends by itself.
FAKE_ORTAM = """\
import os, sys, time
marker = os.path.join(os.environ["FAKE_DIR"], "revoked")
for i in range(1, 201):
    if os.path.exists(marker):
        sys.exit(255)
    print(i, flush=True)
    time.sleep(0.05)
"""


class FakeCluster:
    """Cluster's interface as ssh_revocation uses it."""
    revokes = True

    def __init__(self, inv, name):
        self.dir = Path(inv.run_dir) / name
        self.dir.mkdir(parents=True, exist_ok=True)
        self.env = {"FAKE_DIR": str(self.dir), "PATH": "/usr/bin:/bin"}
        self.calls = []
        FakeCluster.last = self

    def create(self, name, node=None, size="medium"):
        self.calls.append(("create", name, node))

    def show(self, name):
        return {"id": "00000000-0000-0000-0000-000000000001", "state": "Running"}

    def delete(self, name):
        self.calls.append(("delete", name))

    def api(self, method, path, body=None, timeout=120):
        self.calls.append((method, path))
        if method == "GET":
            pub = (self.dir / "x_session_ed25519.pub").read_text()
            return 200, {"keys": [{"user_id": "u", "public_key": pub.strip(), "key_fingerprint": "SHA256:ab/c+d="}]}
        if self.revokes:
            (self.dir / "revoked").touch()
        return 200, {"key_fingerprint": "SHA256:ab/c+d=", "durable_off_server": None, "revoked_connections": 1,
                     "revocation_delivered": True, "processes_ended": True}


class SshRevocation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        cli = Path(self.tmp.name) / "ortam"
        cli.write_text(f"#!{sys.executable}\n" + FAKE_ORTAM)
        cli.chmod(0o755)
        self.inv = FakeInv(cli=cli, run_dir=self.tmp.name)

    def run_item(self, revokes):
        ctx = FakeCtx(self.inv)
        with mock.patch.object(crosscheck, "Cluster", FakeCluster), mock.patch.object(FakeCluster, "revokes", revokes), \
                mock.patch.object(crosscheck, "SESSION_WAIT_SECS", 2):
            began = time.monotonic()
            crosscheck.ssh_revocation(ctx, self.inv)
        return ctx, time.monotonic() - began, FakeCluster.last

    def test_a_session_that_ends_after_the_removal(self):
        ctx, _, cluster = self.run_item(True)
        facts = ctx.rec.facts
        self.assertEqual(facts["x_revoke_status"], 200)
        self.assertEqual(facts["x_revoked_connections"], 1)
        self.assertIs(facts["x_session_ended"], True)
        self.assertIs(facts["x_session_ended_in_time"], True)
        self.assertLess(facts["x_session_end_seconds"], 1.0)
        self.assertGreaterEqual(facts["x_session_end_seconds"], 0.0)
        self.assertEqual(facts["x_session_exit"], 255)
        self.assertEqual(ctx.rec.unexpected(), [])
        # The fingerprint's / and + go percent-encoded; the Sandbox is created on node-2 and deleted.
        delete = next(call[1] for call in cluster.calls if call[0] == "DELETE")
        self.assertTrue(delete.endswith("/ssh-access/keys/SHA256%3Aab%2Fc%2Bd%3D"), delete)
        self.assertEqual(cluster.calls[0], ("create", "x-1", "node-2"))
        self.assertEqual(cluster.calls[-1], ("delete", "x-1"))

    def test_a_session_that_does_not_end_is_recorded_and_killed(self):
        ctx, took, cluster = self.run_item(False)
        facts = ctx.rec.facts
        self.assertIs(facts["x_session_ended"], False)
        self.assertEqual(facts["x_session_end_seconds"], -1.0)
        self.assertIs(facts["x_session_ended_in_time"], False)
        self.assertNotIn("x_session_exit", facts)
        self.assertEqual(ctx.rec.unexpected(), ["x_session_ended", "x_session_ended_in_time"])
        self.assertLess(took, 8)  # waited SESSION_WAIT_SECS, then killed, not the fake's 10 s
        self.assertEqual(cluster.calls[-1], ("delete", "x-1"))

    def test_a_session_that_ends_late_is_not_in_time(self):
        with mock.patch.object(crosscheck, "REVOCATION_LIMIT_SECS", 0):
            ctx, _, _ = self.run_item(True)
        self.assertIs(ctx.rec.facts["x_session_ended"], True)
        self.assertIs(ctx.rec.facts["x_session_ended_in_time"], False)

    def test_a_session_that_never_starts_stops_the_item(self):
        (Path(self.tmp.name) / "ortam").write_text(f"#!{sys.executable}\nprint('no')\n")
        with self.assertRaises(Stop):
            self.run_item(True)


class Agrees(unittest.TestCase):
    def test_every_fact_recorded_is_listed_and_every_listed_fact_recorded(self):
        source = inspect.getsource(crosscheck)
        names = set(re.findall(r'fact\("([a-z0-9_]+)"', source))
        self.assertEqual(names - {"fixed_commit"}, set(crosscheck.FACTS))  # fixed_commit: one fact of several items

    def test_expected_values_are_of_their_kind(self):
        for name, (kind, expected) in crosscheck.FACTS.items():
            if expected is not None:
                self.assertEqual(receipt.valid(kind, expected), expected, name)

    def test_names_are_new_to_the_receipt_or_the_same(self):
        for name, spec in crosscheck.FACTS.items():
            self.assertEqual(RECEIPT_FACTS.get(name, spec), spec, name)

    def test_run_takes_its_steps_in_order(self):
        taken = re.findall(r'ctx\.step\("([a-z0-9-]+)"\)', inspect.getsource(crosscheck.run))
        self.assertEqual(taken, [name for name, _, _ in crosscheck.STEPS["x"]])

    def test_step_descriptions_and_facts_pass_the_receipt_check(self):
        self.assertIsNone(receipt.check_text(json.dumps({"steps": crosscheck.STEPS, "facts": list(crosscheck.FACTS)}), []))


# FakeCtx records into a real Receipt, which accepts only receipt.FACTS: until the block is pasted
# there, the tests add it for their run.
def setUpModule():
    patcher = mock.patch.dict(receipt.FACTS, crosscheck.FACTS)
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)


if __name__ == "__main__":
    unittest.main()
