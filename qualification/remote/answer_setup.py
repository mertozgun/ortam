#!/usr/bin/env python3
"""Runs deploy/setup.sh at a terminal of its own and answers what it asks a person, as install.md
step 3 has the operator do: it reads the Master Key and the backup passphrase setup shows once,
keeps them in <copy> (root's alone: the copy the operator keeps outside the server), presses Enter
and pastes both back. Run as root:

    answer_setup.py <copy> <setup.sh> <its arguments...>

What setup prints passes through with the two values replaced by <master key> and <passphrase>;
neither is printed or put on a command line. The same redacted text also goes to <copy>.setup.log
(root's alone, on this machine), so that a failed setup can be read. Exits with setup's status."""

import os
import pty
import re
import select
import sys
import termios
import time

# A value is taken only with the end of its line: a read can end in the middle of it.
KEY = re.compile(rb"Master Key:[ \t]+(\S+)[ \t]*\r?\n")
PASS = re.compile(rb"Backup passphrase:[ \t]+(\S+)[ \t]*\r?\n")
ENTER = b"Press Enter once both are stored"
PASTE_KEY = b"Paste the Master Key from your copy:"
PASTE_PASS = b"Paste the backup passphrase from your copy:"


class Answers:
    """What setup has shown and asked so far, and what was answered."""

    def __init__(self, copy):
        self.copy, self.tail = copy, b""
        self.key = self.passphrase = None
        self.entered = self.key_sent = self.pass_sent = False

    def redact(self, data):
        for value, name in ((self.key, b"<master key>"), (self.passphrase, b"<passphrase>")):
            if value:
                data = data.replace(value, name)
        return data

    def replies(self, data):
        """The bytes to type after setup printed `data`."""
        self.tail = (self.tail + data)[-8192:]
        if self.key is None and (m := KEY.search(self.tail)):
            self.key = m.group(1)
        if self.passphrase is None and (m := PASS.search(self.tail)):
            self.passphrase = m.group(1)
        if not self.entered and ENTER in self.tail and self.key and self.passphrase:
            with open(os.open(self.copy, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
                f.write(b"master_key=" + self.key + b"\npassphrase=" + self.passphrase + b"\n")
            self.entered, self.tail = True, b""
            return b"\n"
        if self.entered and not self.key_sent and PASTE_KEY in self.tail:
            self.key_sent, self.tail = True, b""
            return self.key + b"\n"
        if self.key_sent and not self.pass_sent and PASTE_PASS in self.tail:
            self.pass_sent, self.tail = True, b""
            return self.passphrase + b"\n"
        return b""


class Tee:
    def __init__(self, *outs):
        self.outs = outs

    def write(self, data):
        for o in self.outs:
            o.write(data)

    def flush(self):
        for o in self.outs:
            o.flush()


def main(copy, command):
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(command[0], command)
    answers, held = Answers(copy), b""
    out = Tee(sys.stdout.buffer, open(os.open(copy + ".setup.log", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb"))
    while True:
        ready, _, _ = select.select([fd], [], [], 900)
        if not ready:
            os.killpg(pid, 9)  # setup and what it started: pty.fork made it a session leader
            sys.exit("answer_setup: setup was silent for 15 minutes")
        try:
            data = os.read(fd, 4096)
        except OSError:  # the terminal closes when setup ends
            break
        if not data:
            break
        reply = answers.replies(data)
        # Only whole lines are printed, each once the values in it are known and replaced; a line
        # that names a value is held until both are known.
        held += data
        cut = held.rfind(b"\n") + 1
        if not (answers.key and answers.passphrase) and b"Master Key:" in held[:cut]:
            cut = held.find(b"Master Key:")
        out.write(answers.redact(held[:cut]))
        out.flush()
        held = held[cut:]
        if reply:
            if reply.strip():  # a value: only once setup's `read -s` has turned the echo off
                deadline = time.monotonic() + 5
                try:
                    while termios.tcgetattr(fd)[3] & termios.ECHO and time.monotonic() < deadline:
                        time.sleep(0.05)
                    if termios.tcgetattr(fd)[3] & termios.ECHO:  # never typed where it would show
                        os.killpg(pid, 9)
                        sys.exit("answer_setup: setup asked for a value without turning the echo off")
                    os.write(fd, reply)
                except (termios.error, OSError):
                    break  # setup ended: its status is what counts
            else:
                try:
                    os.write(fd, reply)
                except OSError:
                    break  # setup ended: its status is what counts
    for label in (b"Master Key:", b"Backup passphrase:"):  # cut off before its line ended: not printed
        if label in held and not (answers.key and answers.passphrase):
            held = held[:held.find(label)] + label + b" (cut off, not shown)\n"
    out.write(answers.redact(held))
    out.flush()
    _, status = os.waitpid(pid, 0)
    sys.exit(os.waitstatus_to_exitcode(status))


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2:])
