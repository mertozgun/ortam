"""Checks of item P (partition.py) that need no server: the drill's firewall table, the order of
its steps against a simulated cluster with Robot's power button, and that the table is deleted
however the drill ends.

    python3 -m unittest discover -s qualification -p 'test_*.py'
"""

import re
import unittest
from types import SimpleNamespace
from unittest import mock

import partition
import receipt
from common import Stop

ONE, TWO = "198.51.100.7", "198.51.100.8"
FIXED = "0123456789abcdef0123456789abcdef01234567"


class Clock:
    """time.monotonic for the simulation: each look is 7 seconds later, so waits time out."""

    def __init__(self):
        self.now = 0.0

    def __call__(self):
        self.now += 7
        return self.now


class World:
    """A layout-2 cluster as the product docs describe it, moved forward by each look at it."""

    def __init__(self, fence_exit=0, lift_fails=0, snapshot_status=201, fail_on=None, stays_on=False, never_boots=False):
        self.cut, self.timer, self.events = False, False, []
        self.fence_exit, self.lift_fails, self.snapshot_status = fence_exit, lift_fails, snapshot_status
        self.fail_on, self.stays_on, self.never_boots = fail_on, stays_on, never_boots
        self.off, self.boot = False, 1
        self.node2 = {"status": "online", "beats": 0, "quarantined_mib": 0, "pending": False, "joined": False}
        self.missed = 0
        self.sandboxes, self.disks, self.next_id = {}, [], 0

    def new_id(self):
        self.next_id += 1
        return f"00000000-0000-0000-0000-{self.next_id:012d}"

    def press(self, machine, kind):
        assert machine.label == "fresh-2"
        if kind == "power_long" and not self.stays_on:
            # Runtime state goes with the power: the table, the timer, the VM.
            self.off, self.cut, self.timer = True, False, False
            self.events.append("off")
        elif kind == "power" and not self.never_boots:
            self.off, self.boot = False, self.boot + 1
            self.events.append("on")

    def tick(self):
        n = self.node2
        if self.cut or self.off:
            self.missed += 1
            if n["status"] == "online" and self.missed >= 2:
                n["status"] = "unreachable"
                for s in self.sandboxes.values():
                    if s["node_id"] == "node-2" and s["state"] == "Running":
                        s.update(state="Lost", recovery_state="rollback_to_restore_point")
            return
        n["beats"] += 1
        if n["status"] == "fenced" and not n["pending"] and not n["joined"]:
            # The fenced server's VM stopped and its disk moved into quarantine.
            n["quarantined_mib"] = 1024
        elif n["pending"] and n.get("restarted"):
            n.update(pending=False, status="online")
            p2 = self.sandboxes["p-2"]
            self.disks.append({"id": self.new_id(), "sandbox_id": p2["id"], "node_id": "node-2", "status": "quarantined",
                               "data": p2["node2_copy"]})

    def nodes(self):
        n = self.node2
        return [{"node_id": "node-1", "status": "online", "heartbeat_age_secs": 1, "last_heartbeat_at": "t0",
                 "quarantined_disk_mib": 0, "protocol_supported": True},
                {"node_id": "node-2", "status": n["status"], "heartbeat_age_secs": 61 if self.cut else 1,
                 "last_heartbeat_at": f"t{n['beats']}", "quarantined_disk_mib": n["quarantined_mib"],
                 "protocol_supported": True}]


class FakeMachine:
    def __init__(self, world, label, address):
        self.world, self.label, self.address, self.ran = world, label, address, []

    def run(self, script, sudo=False, stdin=None, check=True, **kwargs):
        w = self.world
        self.ran.append((script, stdin))
        code, out = 0, ""
        if self.label == "fresh-2" and w.off:
            code = 255
        elif script == "cat /proc/sys/kernel/random/boot_id":
            out = f"boot-{w.boot}\n"
        elif script == "timedatectl show -p NTPSynchronized --value":
            out = "yes\n"
        elif script.startswith("getent ahosts "):
            addr = script.split()[-1].strip("'")
            out = f"{addr}       STREAM {addr}\n{addr}       DGRAM\n"
        elif "systemd-run" in script:
            w.timer = True
            w.events.append("timer")
        elif script == partition.LIFT:
            if w.lift_fails:
                w.lift_fails -= 1
                code = 255
            else:
                w.cut = w.timer = False
                w.events.append("lift")
        elif script.startswith("nft -f -"):
            assert stdin and "chain output" in stdin
            w.cut = True
            w.events.append("cut")
        elif script == "nft list tables":
            out = "table inet qual_partition\n" if w.cut else ""
        elif "/dev/tcp/" in script:
            port = int(re.search(r"/dev/tcp/[^/]+/(\d+)", script).group(1))
            code = 124 if w.cut and port in (partition.CONTROL_PORT, partition.NODE_PORT) else 0
        elif "node-token" in script:
            w.events.append("token")
        elif "ortam-node join" in script:
            w.node2.update(joined=True, pending=True)
            w.events.append("join")
        elif script == "systemctl restart ortam-node":
            w.node2["restarted"] = True
        if check and code != 0:
            raise Stop(f"{self.label}: exit {code}", "command_failed")
        return out if check else (code, out)

    def doctor(self):
        return True, []


class FakeCluster:
    def __init__(self, world):
        self.w = world

    def create(self, name, node=None, size="medium"):
        if self.w.fail_on and self.w.fail_on[0] == f"create {name}":
            raise self.w.fail_on[1]
        self.w.sandboxes[name] = {"id": self.w.new_id(), "state": "Running", "node_id": node or "node-1", "data": [],
                                  "saved": [], "restore_point_id": None, "recovery_state": None}

    def write_data(self, name, mib, tag):
        s = self.w.sandboxes[name]
        s["data"] = s["data"] + [tag]
        if s["node_id"] == "node-2":
            s["node2_copy"] = list(s["data"])

    def digest(self, name):
        return "+".join(self.w.sandboxes[name]["data"])

    def snapshot(self, name):
        s = self.w.sandboxes[name]
        if self.w.snapshot_status == 201:
            s.update(saved=list(s["data"]), restore_point_id=self.w.new_id())
        return self.w.snapshot_status, {}

    def show(self, name):
        s = self.w.sandboxes[name]
        return {k: s[k] for k in ("id", "state", "node_id", "restore_point_id", "recovery_state")}

    def status(self):
        self.w.tick()
        return {"nodes": self.w.nodes()}

    def node_status(self, node_id):
        return next(n for n in self.status()["nodes"] if n["node_id"] == node_id)

    def settled_status(self):
        return {"nodes": self.w.nodes(), "saves": {"attention": []}, "wal_archive": {"failing": False}, "backup_late": False,
                "oldest_backup_too_old": False, "bucket": {"level": "ok"}, "gc_paused_reason": None,
                "restore_barrier_active": False,
                "quarantined_disks": [{"status": d["status"]} for d in self.w.disks]}

    def cli(self, *args, **kwargs):
        if args == ("--json", "fence-confirm", "node-2"):
            if self.w.fence_exit == 0:
                self.w.node2["status"] = "fenced"
                self.w.events.append("fence")
            return SimpleNamespace(returncode=self.w.fence_exit, stdout="{}", stderr="")
        raise AssertionError(args)

    def start(self, name, node=None, recover=False, check=True, timeout=600):
        s = self.w.sandboxes[name]
        if s["state"] == "Lost":
            if self.w.node2["status"] != "fenced" or not recover:
                return 409, None, {}
            s.update(state="Running", node_id="node-1", data=list(s["saved"]), recovery_state=None)
            self.w.events.append("recover")
            return 200, 30.0, {"restored_from_s3": True, "recovered_from": "restore_point"}
        if s["state"] == "Stopped":
            s.update(state="Running", data=list(s["saved"]))
            return 200, 10.0, {"restored_from_s3": True, "recovered_from": None}
        return 200, 0.0, {}

    def stop(self, name):
        s = self.w.sandboxes[name]
        s.update(state="Stopped", saved=list(s["data"]))
        return {"state": "Stopped", "save_status": "current"}

    def delete(self, name):
        del self.w.sandboxes[name]

    def api(self, method, path, body=None, timeout=120):
        w = self.w
        if (method, path) == ("GET", "/v1/nodes"):
            self.status()
            return 200, {"nodes": [{"id": "node-2", "status": w.node2["status"], "rejoin_quarantine_pending": w.node2["pending"]}]}
        if (method, path) == ("GET", "/v1/quarantined-disks"):
            return 200, {"quarantined_disks": [{k: d[k] for k in ("id", "sandbox_id", "node_id", "status")} for d in w.disks]}
        disk = next(d for d in w.disks if d["id"] in path)
        if method == "POST" and path.endswith("/promote"):
            # The Sandbox was saved on node-1 after the run of this copy: only `force` promotes it.
            if body != {"force": True}:
                return 409, {"error": "newer_restore_point_exists: the Sandbox's restore point was saved or promoted after the run this disk is from"}
            s = next(s for s in w.sandboxes.values() if s["id"] == disk["sandbox_id"])
            assert s["state"] == "Stopped" and w.node2["status"] == "online"
            disk["status"] = "promoted"
            s["saved"] = list(disk["data"])
            w.events.append("promote")
            return 200, {}
        if method == "DELETE":
            disk["status"] = "discarded"
            return 200, {}
        raise AssertionError((method, path))


class FakeCtx:
    def __init__(self, inv):
        self.inv, self.steps, self.facts = inv, [], {}

    def step(self, name):
        planned = [n for n, _, _ in partition.STEPS]
        assert planned[len(self.steps)] == name, (self.steps, name)
        self.steps.append(name)

    def fact(self, name, value, of=None):
        kind, _ = receipt.FACTS[name]
        kept = receipt.valid(kind, value)
        assert kept is not None, (name, value)
        if of is None:
            self.facts[name] = kept
        else:
            assert receipt.QUALIFIER.match(of)
            self.facts.setdefault(name, {})[of] = kept
        return kept


class Drill(unittest.TestCase):
    def run_drill(self, **world_args):
        world = World(**world_args)
        one, two = FakeMachine(world, "fresh-1", ONE), FakeMachine(world, "fresh-2", TWO)
        inv = SimpleNamespace(machine=lambda label: {"fresh-1": one, "fresh-2": two}[label], fixed_commit=FIXED)
        ctx = FakeCtx(inv)
        self.said = []
        with mock.patch.object(partition, "Cluster", lambda inv, name: FakeCluster(world)), \
                mock.patch.object(partition, "pipe", lambda *a: world.events.append("pipe")), \
                mock.patch.object(partition, "say", self.said.append), mock.patch.object(partition, "press", world.press), \
                mock.patch("time.sleep"), mock.patch("time.monotonic", Clock()):
            try:
                partition.partition(ctx)
            finally:
                self.world, self.ctx, self.two = world, ctx, two
        return ctx

    def unexpected(self, ctx):
        found = []
        for name, value in ctx.facts.items():
            expected = receipt.FACTS[name][1]
            values = value.values() if isinstance(value, dict) else [value]
            if expected is not None and any(v != expected for v in values):
                found.append(name)
        return found

    def test_the_drill_runs_its_steps_in_order_and_finds_what_the_docs_say(self):
        ctx = self.run_drill()
        self.assertEqual(ctx.steps, [n for n, _, _ in partition.STEPS])
        self.assertEqual(self.unexpected(ctx), [])
        expected = {name for name, (_, value) in partition.FACTS.items() if value is not None}
        self.assertEqual(expected - set(ctx.facts), set())
        self.assertEqual(ctx.facts["fixed_commit"], FIXED)  # P runs after D, on the fixed release
        # Off before the fence: never two copies of p-2 running.
        self.assertEqual(self.world.events,
                         ["timer", "cut", "off", "fence", "recover", "on", "lift", "token", "pipe", "join", "promote"])
        self.assertFalse(self.world.cut)
        self.assertFalse(self.world.timer)

    def test_only_the_drills_table_is_touched(self):
        self.run_drill()
        nft = [s for s, _ in self.two.ran if "nft" in s]
        self.assertTrue(nft)
        for script in nft:
            self.assertNotIn("ruleset", script)
            self.assertNotIn("flush", script)
            for table in re.findall(r"table (\w+ \w+)", script):
                self.assertEqual(table, "inet qual_partition", script)
        loaded = [stdin for s, stdin in self.two.ran if s.startswith("nft -f -")]
        self.assertEqual(loaded, [partition.drop_rules([ONE])])

    def lifts(self):
        return [s for s, _ in self.two.ran if s == partition.LIFT]

    def test_the_table_is_deleted_when_a_step_fails_before_the_power_off(self):
        with self.assertRaises(Stop):
            self.run_drill(fail_on=("create p-1", Stop("refused", "refused")))
        self.assertEqual(self.world.events[-1], "lift")
        self.assertFalse(self.world.cut)
        self.assertEqual(self.ctx.steps[-1], "place-new")

    def test_the_table_is_deleted_on_an_interruption(self):
        with self.assertRaises(KeyboardInterrupt):
            self.run_drill(fail_on=("create p-1", KeyboardInterrupt()))
        self.assertFalse(self.world.cut)

    def test_a_failure_while_fresh_2_is_off_says_to_power_it_on_and_tries_no_ssh(self):
        with self.assertRaisesRegex(Stop, "fence-confirm"):
            self.run_drill(fence_exit=1)
        self.assertEqual(self.world.events, ["timer", "cut", "off"])
        self.assertFalse(self.world.cut)  # gone with the power
        self.assertEqual(self.lifts(), [])
        self.assertTrue(any("reset type power" in s for s in self.said))

    def test_a_server_that_does_not_go_off_is_never_fenced_and_its_table_is_deleted(self):
        with self.assertRaisesRegex(Stop, "stop answering"):
            self.run_drill(stays_on=True)
        self.assertFalse(self.ctx.facts["p_off_confirmed"])
        self.assertNotIn("fence", self.world.events)
        self.assertEqual(self.world.events[-1], "lift")
        self.assertFalse(self.world.cut)

    def test_a_server_that_does_not_boot_again_stops_the_drill(self):
        with self.assertRaisesRegex(Stop, "new boot"):
            self.run_drill(never_boots=True)
        self.assertNotIn("token", self.world.events)
        self.assertTrue(any("power it on" in s for s in self.said))

    def test_a_lift_that_keeps_failing_leaves_the_first_error_and_says_so(self):
        with self.assertRaisesRegex(Stop, "refused"):
            self.run_drill(fail_on=("create p-1", Stop("refused", "refused")), lift_fails=99)
        self.assertTrue(self.world.cut)  # the undo timer is what remains
        self.assertTrue(self.world.timer)
        self.assertTrue(any("nft delete table inet qual_partition" in s for s in self.said))

    def test_the_table_is_gone_after_the_boot_and_a_failed_check_is_tried_again(self):
        self.run_drill(lift_fails=1)
        self.assertTrue(self.ctx.facts["p_table_gone_after_boot"])
        self.assertFalse(self.world.cut)
        self.assertEqual(self.unexpected(self.ctx), [])

    def test_nothing_is_cut_when_the_drill_fails_before(self):
        with self.assertRaises(Stop):
            self.run_drill(snapshot_status=502)
        self.assertEqual(self.world.events, [])
        self.assertFalse(any("nft" in s for s, _ in self.two.ran))


class Press(unittest.TestCase):
    """Robot's answers to a press: only an explicit refusal is tried again."""

    def press(self, *outcomes):
        calls = []

        def call(method, path, form=None):
            calls.append(form)
            outcome = outcomes[len(calls) - 1]
            if outcome is not None:
                raise outcome
            return {}
        robot = mock.Mock(call=call, server_number=lambda address: 7)
        with mock.patch.object(partition.reinstall, "Robot", lambda credentials: robot), \
                mock.patch.object(partition.reinstall, "load", lambda path, keys: {}), \
                mock.patch.object(partition.time, "sleep", lambda seconds: None):
            try:
                partition.press(SimpleNamespace(address="198.51.100.9"), "power")
                return calls, None
            except Stop as e:
                return calls, e

    def test_a_refusal_is_tried_again(self):
        calls, error = self.press(partition.reinstall.Refused("HTTP 409"), None)
        self.assertEqual((len(calls), error), (2, None))

    def test_a_lost_answer_is_never_pressed_again(self):
        for lost in (SystemExit("Robot POST /reset/7: timed out"), OSError("reset"), TimeoutError()):
            calls, error = self.press(lost, None)
            self.assertEqual(len(calls), 1, lost)
            self.assertIn("no answer", str(error))


class Rules(unittest.TestCase):
    def test_the_rules_drop_only_controls_two_ports(self):
        self.assertEqual(partition.drop_rules(["198.51.100.7"]), (
            "table inet qual_partition\n"
            "delete table inet qual_partition\n"
            "table inet qual_partition {\n"
            "\tchain output {\n"
            "\t\ttype filter hook output priority 0; policy accept;\n"
            "\t\tip daddr 198.51.100.7 tcp dport 8081 drop\n"
            "\t\tip daddr 198.51.100.7 tcp sport 9101 drop\n"
            "\t}\n"
            "\tchain input {\n"
            "\t\ttype filter hook input priority 0; policy accept;\n"
            "\t\tip saddr 198.51.100.7 tcp dport 9101 drop\n"
            "\t\tip saddr 198.51.100.7 tcp sport 8081 drop\n"
            "\t}\n"
            "}\n"))

    def test_an_ipv6_address_gets_ip6_rules(self):
        rules = partition.drop_rules(["2001:db8::7"])
        self.assertIn("ip6 daddr 2001:db8::7 tcp dport 8081 drop", rules)
        self.assertNotIn("\tip ", rules)

    def test_no_address_no_rules(self):
        with self.assertRaises(ValueError):
            partition.drop_rules([])

    def test_getent_output_gives_addresses_and_refuses_anything_else(self):
        self.assertEqual(partition.addresses("198.51.100.7   STREAM host\n198.51.100.7   DGRAM\n"), ["198.51.100.7"])
        with self.assertRaises(Stop):
            partition.addresses("host.example STREAM\n")

    def test_lift_deletes_the_table_whether_or_not_it_exists(self):
        self.assertTrue(partition.LIFT.startswith(
            "printf 'table inet qual_partition\\ndelete table inet qual_partition\\n' | nft -f -\n"))


class Facts(unittest.TestCase):
    def test_facts_are_of_known_kinds_and_agree_with_the_receipt(self):
        for name, (kind, expected) in partition.FACTS.items():
            self.assertTrue(name.startswith("p_"))
            self.assertTrue(isinstance(kind, tuple) or kind in ("bool", "int", "num", "names"), name)
            if expected is not None:
                self.assertEqual(receipt.valid(kind, expected), expected, name)
            if name in receipt.FACTS:
                self.assertEqual(receipt.FACTS[name], (kind, expected), name)

    def test_step_names_are_unique(self):
        names = [n for n, _, _ in partition.STEPS]
        self.assertEqual(len(names), len(set(names)))


if __name__ == "__main__":
    unittest.main()
