"""lint_candidate.py reads its clippy commands from ci.yml's msrv job, with no server.

    python3 -m unittest discover -s qualification -p 'test_*.py'
"""

import unittest
from pathlib import Path
from unittest import mock

import lint_candidate

CI = """name: CI
on:
  push:
env:
  CARGO_TERM_COLOR: always
jobs:
  test:
    runs-on: ubuntu-24.04
    steps:
      - uses: dtolnay/rust-toolchain@stable
      - run: echo not this job
  msrv:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@1.89
        with:
          components: clippy
      # a comment
      - name: Check
        run: cargo clippy --workspace --all-targets --locked

      - name: Stay without
        run: >-
          cargo clippy --workspace --all-targets --locked
          --exclude ortam-control
          -- -D warnings
  audit:
    runs-on: ubuntu-24.04
    steps:
      - run: cargo clippy --never-this
"""
ENV = "env CARGO_TERM_COLOR=always "


class MsrvJob(unittest.TestCase):
    def test_the_msrv_jobs_version_and_clippy_commands_in_order_with_their_env(self):
        self.assertEqual(lint_candidate.msrv_job(CI), ("1.89", [
            ENV + "cargo clippy --workspace --all-targets --locked",
            ENV + "cargo clippy --workspace --all-targets --locked --exclude ortam-control -- -D warnings"]))
        stepped = CI.replace("        run: cargo clippy --workspace --all-targets --locked\n",
                             "        run: cargo clippy --workspace --all-targets --locked\n        env:\n          RUSTFLAGS: \"-D warnings x\"\n"
                             "          CARGO_BUILD_JOBS: 4\n")
        self.assertEqual(lint_candidate.msrv_job(stepped)[1][0],
                         "env CARGO_BUILD_JOBS=4 CARGO_TERM_COLOR=always 'RUSTFLAGS=-D warnings x' cargo clippy --workspace --all-targets --locked")

    def test_the_repositorys_ci_yml_reads(self):
        version, commands = lint_candidate.msrv_job((Path(__file__).resolve().parent.parent / ".github/workflows/ci.yml").read_text())
        self.assertRegex(version, r"^1\.[0-9]+$")
        self.assertEqual(len(commands), 2)
        self.assertTrue(all("cargo clippy --workspace --all-targets --locked" in c for c in commands))
        self.assertTrue(commands[-1].endswith("-- -D warnings"))

    def test_other_spellings_of_the_same_steps_read_the_same(self):
        same = (CI.replace("run: >-", "run : >-"),
                CI.replace("      - name: Check\n        run: cargo clippy --workspace --all-targets --locked\n",
                           "      - { name: Check, run: cargo clippy --workspace --all-targets --locked }\n"),
                CI.replace("        run: >-\n          cargo clippy", "        run:\n          cargo clippy"),
                CI.replace("        with:\n          components: clippy\n", "        with:\n          components: clippy\n      - uses: Swatinem/rust-cache@v2\n"),
                CI.replace("  CARGO_TERM_COLOR: always", "  CARGO_TERM_COLOR: \"always\""))
        for text in same:
            self.assertEqual(lint_candidate.msrv_job(text), lint_candidate.msrv_job(CI), text)

    def test_what_it_cannot_reproduce_is_refused(self):
        for broken in (CI.replace("@1.89", "@stable"),
                       CI.replace("cargo clippy --workspace --all-targets --locked\n\n", "cargo clippy \"$X\"\n\n"),
                       CI.replace("  msrv:", "  other:"),
                       CI.replace("run: >-", "run: |"),  # two lines: two commands in CI
                       CI.replace("          --exclude ortam-control\n", "            --exclude ortam-control\n"),  # kept apart
                       CI.replace("          --exclude ortam-control\n", "          # --exclude ortam-control\n"),  # a shell comment
                       CI.replace("        run: cargo clippy --workspace --all-targets --locked",
                                  "        run: RUSTFLAGS=x cargo clippy --workspace --all-targets --locked"),
                       CI.replace("        run: cargo clippy --workspace --all-targets --locked",
                                  "        run: cargo clippy --workspace --all-targets --locked\n        working-directory: x"),
                       CI.replace("        run: cargo clippy --workspace --all-targets --locked",
                                  "        run: cargo clippy --workspace --all-targets --locked\n        continue-on-error: true"),
                       CI.replace("  msrv:\n    runs-on", "  msrv:\n    defaults:\n      run:\n        shell: sh\n    runs-on"),
                       CI.replace("env:\n  CARGO", "defaults:\n  run:\n    working-directory: x\nenv:\n  CARGO"),
                       CI.replace("      - name: Check\n", "      - run: echo RUSTFLAGS=x >> $GITHUB_ENV\n      - name: Check\n"),
                       CI.replace("        with:", "      - uses: dtolnay/rust-toolchain@1.90\n        with:"),
                       "msrv: [unclosed",
                       CI.replace("      - uses: actions/checkout@v4\n", "      - uses: ./.github/actions/setup\n"),
                       CI.replace("      - uses: actions/checkout@v4\n", "      - uses: actions/checkout@v4\n        with:\n          submodules: true\n"),
                       CI.replace("          components: clippy\n", "          components: clippy\n          targets: x86_64-unknown-linux-musl\n"),
                       CI.replace("  CARGO_TERM_COLOR: always", "  RUSTFLAGS: ${{ vars.FLAGS }}"),
                       CI.replace("  CARGO_TERM_COLOR: always", "  RUSTUP_TOOLCHAIN: stable"),
                       CI.replace("  CARGO_TERM_COLOR: always", "  CARGO_INCREMENTAL: no"),  # false in YAML 1.1, "no" in 1.2
                       CI.replace("  CARGO_TERM_COLOR: always", "  CARGO_BUILD_JOBS: 010"),  # 8 in YAML 1.1
                       CI.replace("  CARGO_TERM_COLOR: always", "  CARGO_BUILD_JOBS: 0_0"),
                       CI.replace("  CARGO_TERM_COLOR: always", "  BASH_ENV: /etc/x"),  # not Cargo's or rustc's
                       CI.replace("  CARGO_TERM_COLOR: always", "  CARGO_HOME: /x"),
                       CI.replace("      - uses: actions/checkout@v4\n", ""),  # no checkout
                       CI.replace("      - uses: dtolnay/rust-toolchain@1.89\n        with:\n          components: clippy\n", "")
                       .replace("  audit:", "      - uses: dtolnay/rust-toolchain@1.89\n        with:\n          components: clippy\n  audit:"),
                       CI.replace("        with:\n          components: clippy\n", ""),  # no clippy asked for
                       CI.replace("        run: cargo clippy --workspace --all-targets --locked\n",
                                  "        run: cargo clippy --workspace --all-targets --locked\n        with:\n          x: y\n"),
                       CI.replace("  msrv:\n    runs-on: ubuntu-24.04", "  msrv:\n    runs-on: macos-14"),
                       CI.replace("      - uses: actions/checkout@v4\n", "      - uses: Swatinem/rust-cache@v2\n      - uses: actions/checkout@v4\n"),
                       CI.replace("  CARGO_TERM_COLOR: always", "  CARGO_TERM_COLOR: !!str always"),
                       CI.replace("  CARGO_TERM_COLOR: always", "  CARGO_BUILD_JOBS: 1.5e1"),
                       CI.replace("  CARGO_TERM_COLOR: always", "  CARGO_BUILD_JOBS: 0o10"),
                       CI.replace("  CARGO_TERM_COLOR: always", "  CARGO_TERM_COLOR: null"),
                       CI.replace("  CARGO_TERM_COLOR: always", "  RUSTFLAGS: -D warnings"),  # plain, starts like a number
                       "jobs: 3\n", "jobs:\n  msrv:\n    steps: 5\n", "jobs:\n  msrv:\n    steps:\n      - uses: 123\n"):
            with self.assertRaises(ValueError, msg=broken):
                lint_candidate.msrv_job(broken)


class Main(unittest.TestCase):
    def test_ssh_learns_a_reinstalled_servers_key_and_its_failure_is_not_a_lint_failure(self):
        command = lint_candidate.ssh_command("root@192.0.2.1", Path("/tmp/k"))
        self.assertIn("StrictHostKeyChecking=accept-new", command)
        self.assertIn("UserKnownHostsFile=/tmp/k", command)
        def fake(args, **kwargs):
            return mock.Mock(returncode=255) if args[0] == "ssh" else mock.Mock(returncode=0, stdout="c" * 40 + "\n")
        with mock.patch.object(lint_candidate, "msrv_job", lambda ci: ("1.89", ["cargo clippy --x"])), \
                mock.patch.object(lint_candidate, "show", lambda c, p: CI), mock.patch.object(lint_candidate.subprocess, "Popen") as popen, \
                mock.patch.object(lint_candidate.subprocess, "run", fake), self.assertRaises(SystemExit) as stopped:
            popen.return_value.wait.return_value = 0
            lint_candidate.main(["HEAD", "--host", "root@192.0.2.1"])
        self.assertIn("SSH", str(stopped.exception.code))


if __name__ == "__main__":
    unittest.main()
