"""Receipts of the qualification: facts from an allow-list, nothing else.

A receipt holds the item, the commit, the attempt, the steps that ran, and facts. Every fact has
a name listed in FACTS and a value of the kind listed there: a boolean, a number, one of a fixed
set of words, a version, a machine's model, or a list of short names (doctor checks, status
problems).
There is no free text: no command, output, error message or stderr ever reaches a receipt, so
there is nothing to scrub. A value of the wrong kind is dropped and its name listed under
`rejected`; for a fact with an expected value that counts as unexpected. Before the file is
written its text goes through the repository's own check for private details and is searched
for every value of the inventory (addresses, bucket names, paths); what fails is left out.
"""

import importlib.util
import json
import math
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
EVIDENCE = REPO / "docs" / "evidence"

LABELS = ("fresh-1", "fresh-2", "dr-1", "l3-control", "node-1", "node-2")
STATES = ("Stopped", "Starting", "Running", "Stopping", "Lost", "Deleted")
SAVE_STATES = ("current", "saving", "failed")

PATTERNS = {
    "version": re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]{1,40})?$"),
    "kernel": re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-[a-z]+$"),
    "model": re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ()@.,_/-]{0,63}$"),
    "name": re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _:./()=-]{0,79}$"),
    "sha256": re.compile(r"^[0-9a-f]{64}$"),
    "commit": re.compile(r"^[0-9a-f]{40}$"),
    "tag": re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+$"),
}

# name: (kind, expected value or None). Kinds: bool, int, num, version, kernel, model
# (a CPU or drive model as the machine reports it), names (a list of at most 64 `name`s), or a
# tuple of words. A fact whose value is not the expected one, or was rejected, is listed under
# `unexpected`; facts without an expected value are for a person to read.
FACTS = {
    # Machines.
    "machine_kernel": ("kernel", None),
    "machine_cpu": ("model", None),
    "machine_threads": ("int", None),
    "machine_memory_gib": ("int", None),
    # A: install.md as written.
    "a_release_version": ("version", None),
    "a_build_minutes": ("num", None),
    "a_ssh_exit": ("int", 0),
    "a_stop_save_status": (SAVE_STATES, "current"),
    # What an item built or ran, so that a later release can be shown to hold the same bytes: the
    # SHA-256 of each program (`p-<name>`) and release tarball (`t-release`, `t-previous`, `t-fixed`).
    "program_sha256": ("sha256", None),
    # N: from inside a Sandbox, one TCP connection to each port of the other machine and of its own
    # host (n3-: layout 3's server; n2-: node-2 of layout 2), what it answered, and whether that is
    # what the contract and networking.md say.
    "n_answer": (("no_answer", "refused", "unreachable", "served", "http_401", "http_403", "http_other", "tls_refused",
                  "ssh", "open"), None),
    "n_as_expected": ("bool", True),
    # X: from each node's machine, with that node's own certificate, a request to the other node
    # (`x-node1-to-node2`, `x-node2-to-node1`): the HTTP status (0: no HTTP answer), and that the
    # certificate presented names the calling node.
    "x_peer_node_status": ("int", 403),
    "x_peer_own_certificate": ("bool", True),
    # X: an `ortam ssh` session into x-1 on node-2, its key removed through the API. The
    # connections the push ended: 1, or 0 when ortam-ssh's own check every 4 s ended the session
    # between the removal's commit and the push.
    "x_revoke_status": ("int", 200),
    "x_revoked_connections": ("int", None),
    "x_revocation_delivered": ("bool", True),
    "x_processes_ended": ("bool", True),
    "x_session_ended": ("bool", True),
    "x_session_end_seconds": ("num", None),
    "x_session_ended_in_time": ("bool", True),
    "x_session_exit": ("int", None),
    # P: node-2 cut off from Control by the drill, powered off, fenced, recovered elsewhere, powered on and enrolled again.
    "p_snapshot_status": ("int", 201),
    "p_ports_open_before": ("bool", True),
    "p_ports_dropped": ("bool", True),
    "p_other_port_open": ("bool", True),
    "p_seconds_to_unreachable": ("num", None),
    "p_heartbeat_age_when_unreachable": ("int", None),
    "p_state_when_unreachable": (STATES, "Lost"),
    "p_recovery_state": (("local_disk_intact", "rollback_to_restore_point"), "rollback_to_restore_point"),
    "p_unfenced_recover_status": ("int", 409),
    "p_new_sandbox_node": (("node-1", "node-2"), "node-1"),
    "p_restore_point_is_snapshot": ("bool", True),
    "p_fence_exit": ("int", 0),
    "p_recover_status": ("int", 200),
    "p_recover_seconds": ("num", None),
    "p_recover_node": (("node-1", "node-2"), "node-1"),
    "p_recover_from_storage": ("bool", True),
    "p_recovered_from": (("local_disk", "restore_point", "empty"), "restore_point"),
    "p_recovered_bytes": (("last_save", "newer_writes", "other"), "last_save"),
    "p_off_confirmed": ("bool", True),
    "p_seconds_to_off": ("num", None),
    "p_seconds_to_boot": ("num", None),
    "p_table_gone_after_boot": ("bool", True),
    "p_fenced_after_power_on": ("bool", True),
    "p_quarantined_while_fenced": ("bool", True),
    "p_seconds_to_quarantine": ("num", None),
    "p_rejoin_pending_seen": ("bool", None),
    "p_online_after_rejoin": ("bool", True),
    "p_seconds_to_online": ("num", None),
    "p_quarantined_copy": ("bool", True),
    "p_plain_promote_refused": ("bool", True),
    "p_promote_status": ("int", 200),
    "p_promote_seconds": ("num", None),
    "p_promoted_start_status": ("int", 200),
    "p_promoted_same_bytes": ("bool", True),
    "p_discarded": ("bool", True),
    "p_doctor_ok": ("bool", True),
    "p_doctor_failed": ("names", []),
    "p_status_problems": ("names", []),
    # The fixed release's commit (inventory fixed_commit), in the receipts of what ran on it: D
    # and everything after it. git_commit stays the commit the run started from.
    "fixed_commit": ("commit", None),
    # post-publish: the tag installed from the public repository, the commit the checkout is, that
    # the tag names it and it is the commit announced, and that its files are the release commit's
    # (git_commit) as export.sh changes them.
    "published_tag": ("tag", None),
    "published_commit": ("commit", None),
    "published_tag_as_announced": ("bool", True),
    "published_tree_is_release": ("bool", True),
    # post-publish: `ortam --version` of this computer's CLI is the published tag's.
    "published_cli_is_tag": ("bool", True),
    # a-layout1: the previous release's commit, the public repository's tag (inventory previous_release).
    "previous_commit": ("commit", None),
    # The item ran again in its attempt after a void the harness alone caused (One shot): the
    # commit of the harness fix. The release record names the deviation.
    "rerun_after_harness_void": ("commit", None),
    # C: the old Control machine confirmed off (power_off returns once SSH says nothing answers).
    "c_old_control_off": ("bool", True),
    # D: every program a machine had before the upgrade is the fixed release's build after it.
    "d_installed_is_build": ("bool", True),
    "d_record_is_release": ("bool", True),
    # H, install.md step 2: the pool partition taken out of the root mirror, which still runs.
    "h_taken_out_of_mirror": ("bool", True),
    # F: the largest gap between two heartbeats Control recorded for the rebooted node.
    "f_max_heartbeat_gap_secs": ("num", None),
    "tarball_sha256": ("sha256", None),
    # B: node-1 had the less free memory when b-1 started with no server named.
    "b_node1_less_free_memory": ("bool", True),
    # b-fixed: node-2 revoked, enrolled again with a new token, then B's moves from storage.
    "b_revoked_unreachable": ("bool", True),
    "b_online_after_rejoin": ("bool", True),
    "b_seconds_to_online": ("num", None),
    "b_saved_at_stop": (SAVE_STATES, "current"),
    "b_move_start_status": ("int", 200),
    "b_moved_to_other": ("bool", True),
    "b_moved_from_storage": ("bool", True),
    "b_cold_start_seconds": ("num", None),
    "b_moved_same_bytes": ("bool", True),
    "b_doctor_ok": ("bool", True),
    "b_doctor_failed": ("names", []),
    "b_status_problems": ("names", []),
    # Where the plan had a person: those steps ran from a script that follows the documentation.
    "operator_steps": (("scripted from the docs",), "scripted from the docs"),
    "a_restarted_where_its_disk_is": ("bool", True),
    "a_start_same_bytes": ("bool", True),
    "a_doctor_ok": ("bool", True),
    "a_doctor_failed": ("names", []),
    "a_status_problems": ("names", []),
    # ortam-resume@<group> runs: after the install (A), each server's upgrade (D), the reboot (F).
    "resume_active": ("bool", True),
    # H: wipe and group setup on the fresh drives (install.md step 2 and the node's first start).
    "h_drive_model": ("model", None),
    "h_markers_written": ("int", None),
    "h_wipe_minutes": ("num", None),
    "h_group_gib": ("num", None),
    "h_lab_group": ("bool", False),
    "h_markers_left_on_device": ("int", 0),
    "h_markers_in_sandbox_disk": ("int", 0),
    # G: the object-storage policy and the probe, with Control's key.
    "g_probe_passed": ("bool", True),
    "g_copy_source_status": ("int", 403),
    "g_copy_source_fresh_status": ("int", 403),
    "g_copy_source_fresh_absent": ("bool", True),
    # D: upgrade from the previous release to the release candidate with Sandboxes running, and
    # B's move: each Sandbox saved after the upgrade and started on the other server.
    "d_previous_version": ("version", None),
    "d_release_version": ("version", None),
    "d_control_reports_release": ("bool", True),
    "d_servers_served": ("bool", True),
    "d_open_across_upgrade": ("bool", True),
    "d_session_outlasts_grace": ("bool", True),
    "d_ssh_session_lines": ("int", 420),
    "d_ssh_session_exit": ("int", 0),
    "d_execution_lines": ("int", 270),
    "d_execution_exit": ("int", 0),
    "d_upgrade_seconds": ("num", None),
    "d_server_reports_release": ("bool", True),
    "d_upgraded_doctor_ok": ("bool", True),
    "d_upgraded_doctor_failed": ("names", []),
    "d_same_vm": ("bool", True),
    "d_same_bytes": ("bool", True),
    "d_snapshot_status": ("int", 201),
    "d_saved_after_upgrade": (SAVE_STATES, "current"),
    "d_move_start_status": ("int", 200),
    "d_moved_to_other": ("bool", True),
    "d_moved_from_storage": ("bool", True),
    "d_cold_start_seconds": ("num", None),
    "d_moved_same_bytes": ("bool", True),
    "d_doctor_ok": ("bool", True),
    "d_doctor_failed": ("names", []),
    "d_status_problems": ("names", []),
    # E: VS Code and an agent CLI in a large Sandbox, by hand. The answers are the person's.
    "e_connected": ("bool", None),
    "e_opened_workspace": ("bool", None),
    "e_edited_saved": ("bool", None),
    "e_terminal": ("bool", None),
    "e_language_server": ("bool", None),
    "e_agent_task": ("bool", None),
    "e_build_ran": ("bool", None),
    "e_stayed_connected": ("bool", None),
    "e_samples": ("int", None),
    "e_memory_total_mib": ("num", None),
    "e_min_available_mib": ("num", None),
    "e_max_used_mib": ("num", None),
    "e_psi_full_ms": ("num", None),
    "e_oom_kills": ("int", None),
    "e_memory_low_terms": ("int", None),
    "e_memory_low_kills": ("int", None),
    "e_peak_pss_mib": ("num", None),
    "e_state_after": (STATES, None),
    "e_same_vm": ("bool", None),
    # F: a server rebooted: what the operator sees while it does not report, and after.
    "f_seconds_to_unreachable": ("num", None),
    "f_heartbeat_age_when_unreachable": ("int", None),
    "f_seconds_to_online": ("num", None),
    "f_health_200_throughout": ("bool", True),
    "f_state_after_reboot": (STATES, None),
    # f-reset: the documented path after a reset or a power cut (contract.md): Lost with
    # local_disk_intact, then Stopped with stop_reason vm_lost once Control's save ends.
    "f_recovery_state_after_reboot": (("local_disk_intact", "rollback_to_restore_point", "none"), None),
    "f_stopped_after_save": ("bool", True),
    "f_save_retry_error_seen": ("bool", False),
    "f_stop_reason": (("vm_lost", "server_shutdown", "stopped", "idle", "none"), "vm_lost"),
    "f_save_status_when_stopped": (("current", "saving", "failed", "none"), "current"),
    # f: a reboot through systemd (reboot-a-server.md): Control stopped f-1 before the server went
    # down, its save current at the first Stopped read, and no read showed it Lost.
    "f_lost_through_planned_reboot": ("bool", False),
    "f_planned_stop_reason": (("server_shutdown", "vm_lost", "stopped", "idle", "none"), "server_shutdown"),
    "f_planned_save_status": (("current", "saving", "failed", "none"), "current"),
    "f_start_status": ("int", 200),
    "f_started_from_own_disk": ("bool", True),
    "f_same_bytes": ("bool", True),
    "f_snapshot_status": ("int", 201),
    "f_doctor_ok": ("bool", True),
    "f_doctor_failed": ("names", []),
    "f_status_problems": ("names", []),
    # C: disaster recovery onto a clean machine.
    "c_archived_after_last_change": ("bool", True),
    "c_backup_after_restore": ("bool", True),
    "c_surviving_node_online": ("bool", True),
    "c_lost_node_fenced": ("bool", True),
    "c_running_disk_promoted": ("bool", True),
    "c_quarantine_discarded": ("bool", True),
    "c_status_problems": ("names", []),
    "c_gc_ok": ("bool", True),
    "c_ssh_exit": ("int", 0),
    "c_start_status": ("int", 200),
    "c_same_bytes": ("bool", True),
    "c_doctor_ok": ("bool", True),
    "c_doctor_failed": ("names", []),
}

# Per-machine and per-Sandbox facts are stored under a qualifier: {"fresh-2": 14.2}.
QUALIFIER = re.compile(r"^(fresh-[12]|dr-1|l3-control|node-[12]|n[23](-[12])?-[a-z0-9-]{1,30}|[a-z]-[a-z0-9-]{1,30})$")
ERRORS = ("command_failed", "timed_out", "unexpected_answer", "refused")
KEYS = ("experiment", "git_commit", "harness_commit", "attempt", "outcome", "stopped_at", "error", "steps", "facts", "rejected",
        "unexpected", "completed", "stopped", "start", "qual-", "true", "false", "null", "generic", "previous")


def _private_details_check():
    path = REPO / ".github" / "scripts" / "check-private-details.py"
    spec = importlib.util.spec_from_file_location("check_private_details", path)
    module = importlib.util.module_from_spec(spec)
    before, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = before
    return module


PRIVATE_DETAILS = _private_details_check()


def valid(kind, value):
    """`value` if it is of `kind`, else None."""
    if kind == "bool":
        return value if isinstance(value, bool) else None
    if kind == "int":
        return value if isinstance(value, int) and not isinstance(value, bool) and abs(value) < 10**12 else None
    if kind == "num":
        if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and abs(value) < 10**12:
            return round(float(value), 1)
        return None
    if kind == "names":
        if isinstance(value, list) and len(value) <= 64 and all(isinstance(v, str) and PATTERNS["name"].match(v) for v in value):
            return sorted(value)
        return None
    if isinstance(kind, tuple):
        return value if isinstance(value, str) and value in kind else None
    return value if isinstance(value, str) and PATTERNS[kind].match(value) else None


def vocabulary(items=()):
    """Every fixed word a receipt can hold: an inventory value inside one of them could never
    be left out of a receipt, so the inventory refuses it."""
    words = [*KEYS, *FACTS, *LABELS, *ERRORS, *items]
    words += [w for kind, _ in FACTS.values() if isinstance(kind, tuple) for w in kind]
    return "\n".join(words)


class Receipt:
    """The receipt of one item of one attempt; written once, by `write`."""

    def __init__(self, item, commit, attempt, private_values, harness=None):
        # `commit` is the release the item qualifies; `harness`, the commit of the scripts it ran with,
        # which may be later than the release in qualification/, spike/, docs/ and README.md only.
        self.item, self.commit, self.attempt, self.harness = item, commit, attempt, harness or commit
        self.private_values = [v for v in private_values if v]
        self.steps, self.facts, self.rejected, self.stopped_at, self.error = [], {}, [], None, None
        self.path = EVIDENCE / f"qual-{item}-{commit[:7]}-{attempt}.json"

    def step(self, name):
        self.steps.append(name)

    def fact(self, name, value, of=None):
        """Records a fact; `of` names the machine or Sandbox it is about. Returns the value kept."""
        if name not in FACTS:
            raise KeyError(f"{name} is not in receipt.FACTS")
        if of is not None and not QUALIFIER.match(of):
            raise ValueError(f"{of!r} cannot qualify a fact")
        if name in self.facts and isinstance(self.facts[name], dict) != (of is not None):
            raise ValueError(f"{name} is recorded both with and without a machine or Sandbox")
        kept = valid(FACTS[name][0], value)
        if kept is None:
            self.rejected.append(name)
        if of is None:
            self.facts[name] = kept
        else:
            self.facts.setdefault(name, {})[of] = kept
        return kept

    def unexpected(self):
        """Facts with an expected value that hold another, or none."""
        found = []
        for name, value in self.facts.items():
            expected = FACTS[name][1]
            values = value.values() if isinstance(value, dict) else [value]
            if expected is not None and any(v != expected for v in values):
                found.append(name)
        return sorted(found)

    def stop(self, error):
        self.stopped_at = self.steps[-1] if self.steps else "start"
        self.error = error if error in ERRORS else "unexpected_answer"

    def body(self, unexpected):
        return {
            "experiment": f"qual-{self.item}",
            "git_commit": self.commit,
            "harness_commit": self.harness,
            "attempt": self.attempt,
            "outcome": "stopped" if self.stopped_at else "completed",
            "stopped_at": self.stopped_at,
            "error": self.error,
            "steps": self.steps,
            "facts": self.facts,
            "rejected": sorted(set(self.rejected)),
            "unexpected": unexpected,
        }

    def write(self):
        """Writes the receipt, never replacing one (an attempt runs an item once), and returns
        the facts found unexpected. If the check refuses it, the lists of names go first, then
        every fact; a fact left out this way counts as unexpected if it had an expected value."""
        unexpected = set(self.unexpected())
        for attempt in ("whole", "without names", "without facts"):
            if attempt == "without names":
                for name, value in self.facts.items():
                    if FACTS[name][0] == "names":
                        self.facts[name] = dict.fromkeys(value) if isinstance(value, dict) else None
                        self.rejected.append(name)
            elif attempt == "without facts":
                self.rejected += list(self.facts)
                unexpected |= {name for name in self.facts if FACTS[name][1] is not None}
                self.facts = {}
            unexpected |= set(self.unexpected())
            text = json.dumps(self.body(sorted(unexpected)), indent=1) + "\n"
            if check_text(text, self.private_values) is None:
                break
        else:
            raise ValueError("the receipt would hold a private detail even without its facts")
        with open(self.path, "x") as f:
            f.write(text)
        return sorted(unexpected)


def short_name(text):
    """A name the receipt can hold, from a fixed string of the product such as a doctor check:
    other characters become `_`, at most 80 of them."""
    text = re.sub(r"[^A-Za-z0-9 _:./()=-]", "_", str(text)).strip() or "_"
    return ("x" + text if not text[0].isalnum() else text)[:80]


def check_text(text, private_values):
    """What a receipt's text would leak, or None: the repository's check, then the inventory's
    own values (addresses, bucket names, paths)."""
    problem = PRIVATE_DETAILS.receipt_form("docs/evidence/receipt.json", text.encode())
    if problem:
        return problem
    for line in text.splitlines():
        for _, _, kind in PRIVATE_DETAILS.findings(line):
            return f"a private detail ({kind})"
    for value in private_values:
        if value in text:
            return "a value of the inventory"
    return None
