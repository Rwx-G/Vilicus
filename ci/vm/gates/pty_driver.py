#!/usr/bin/env python3
"""Plays the person at a terminal, for the tests and the release gates of the host's CLI (Story 5.6).

Usage: pty_driver.py [STEP ARGUMENT]... -- COMMAND [ARGUMENT]...

COMMAND runs on a new pseudo-terminal, in the foreground of a session whose leader does what bash does:
it notices a stop, gives the terminal its own settings, with the echo on, before it continues the command,
and looks at the terminal once the command ended. The steps run in order:

  expect TEXT        TEXT comes, after what the step before took
  send TEXT          TEXT is typed; \\n and \\x03 are read as in Python
  answer COMMAND     what COMMAND prints is typed; it reads what the terminal showed until then
  repeat COUNT,TEXT  TEXT is typed that many times at once
  echo on|off        the terminal comes to that state
  signal NAME        the command gets SIG<NAME>
  sleep SECONDS      nothing is typed for that long
  stopped on|off     the command is stopped, with the echo in that state
  resume -           the command is continued in the foreground
  background -       the command is continued in the background, while the shell edits a line of its own
  unread SECONDS     nothing the command shows is read for that long
  ended -            the command ends, while nothing it shows is read

Once the command ended, everything the terminal showed is written to standard output, then one line:
`-- exited CODE, echo on` or `-- killed SIGNAL, echo on`, with `, input left` behind it when the shell would
read what was typed for the command, and with `, settings changed` when the command took the terminal from
a shell that edits a line. A step that does not come within a bound fails,
with what was shown until then. Standard library only.
"""

import os
import pty
import select
import signal
import subprocess
import sys
import termios
import time

BOUND = 30.0


def echo_is_on(descriptor):
    return bool(termios.tcgetattr(descriptor)[3] & termios.ECHO)


def input_is_left():
    """Whether the shell would read something, a line without its end included."""
    settings = termios.tcgetattr(0)
    settings[3] &= ~termios.ICANON
    termios.tcsetattr(0, termios.TCSANOW, settings)
    return bool(select.select([0], [], [], 0.1)[0])


def lead(command, orders, reports):
    """The session leader: runs `command` as a job, and follows the orders of the driver."""
    signal.signal(signal.SIGTTOU, signal.SIG_IGN)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    own = os.getpgrp()
    settings = termios.tcgetattr(0)
    ready, go = os.pipe()
    job = os.fork()
    if job == 0:
        signal.signal(signal.SIGTTOU, signal.SIG_DFL)
        signal.signal(signal.SIGHUP, signal.SIG_DFL)
        os.close(go)
        os.read(ready, 1)
        try:
            os.execvp(command[0], command)
        except OSError as error:
            print(f"not started: {error}", file=sys.stderr, flush=True)
            os._exit(127)
    os.setpgid(job, job)
    os.tcsetpgrp(0, job)
    os.close(ready)
    os.close(go)

    def report(text):
        os.write(reports, text.encode() + b"\n")

    editing = None
    report(f"job {job}")
    while True:
        _, status = os.waitpid(job, os.WUNTRACED)
        echo = "on" if echo_is_on(0) else "off"
        os.tcsetpgrp(0, own)
        if os.WIFSTOPPED(status):
            report(f"stopped, echo {echo}")
            order = os.read(orders, 1)
            termios.tcsetattr(0, termios.TCSANOW, settings)
            if order == b"f":
                os.tcsetpgrp(0, job)
            else:
                editing = termios.tcgetattr(0)
                editing[3] &= ~termios.ICANON
                termios.tcsetattr(0, termios.TCSANOW, editing)
            os.killpg(job, signal.SIGCONT)
            continue
        end = f"echo {echo}"
        if editing and termios.tcgetattr(0)[3] != editing[3]:
            end += ", settings changed"
        if input_is_left():
            end += ", input left"
        if os.WIFEXITED(status):
            report(f"exited {os.WEXITSTATUS(status)}, {end}")
        else:
            report(f"killed {signal.Signals(os.WTERMSIG(status)).name}, {end}")
        os.read(orders, 1)
        os._exit(0)


class Person:
    def __init__(self, command):
        order_reader, self.orders = os.pipe()
        self.reports, report_writer = os.pipe()
        leader, self.terminal = pty.fork()
        if leader == 0:
            os.close(self.orders)
            os.close(self.reports)
            lead(command, order_reader, report_writer)
        os.close(order_reader)
        os.close(report_writer)
        os.set_blocking(self.terminal, False)
        self.shown = b""
        self.taken = 0
        self.told = b""
        self.job = int(self.report().split()[1])

    def fail(self, why):
        sys.stdout.buffer.write(self.shown)
        sys.exit(f"\npty_driver: {why}")

    def look(self, seconds, sources=None):
        """Takes what comes within `seconds`, from the terminal and from the leader."""
        ready, _, _ = select.select(sources or [self.terminal, self.reports], [], [], seconds)
        if self.terminal in ready:
            self.shown += os.read(self.terminal, 65536)
        if self.reports in ready:
            self.told += os.read(self.reports, 4096)

    def until(self, what, come, sources=None):
        deadline = time.monotonic() + BOUND
        while not come():
            if time.monotonic() > deadline:
                self.fail(f"{what} did not come")
            self.look(0.02, sources)

    def report(self):
        self.until("a word of the leader", lambda: b"\n" in self.told)
        line, self.told = self.told.split(b"\n", 1)
        return line.decode()

    def expect(self, text):
        text = text.encode()
        self.until(repr(text), lambda: self.shown.find(text, self.taken) >= 0)
        self.taken = self.shown.find(text, self.taken) + len(text)

    def answer(self, command):
        said = subprocess.run(command, shell=True, input=self.shown, stdout=subprocess.PIPE)
        if said.returncode != 0:
            self.fail(f"nothing to type: {command} ended with {said.returncode}")
        self.send(said.stdout.decode())

    def repeat(self, argument):
        count, text = argument.split(",", 1)
        self.send(text * int(count))

    def send(self, text):
        left = text.encode().decode("unicode_escape").encode("latin-1")

        def typed():
            nonlocal left
            try:
                left = left[os.write(self.terminal, left):]
            except BlockingIOError:
                pass
            return not left

        self.until("room for what is typed", typed)

    def echo(self, state):
        self.until(f"echo {state}", lambda: echo_is_on(self.terminal) == (state == "on"))

    def signal(self, name):
        os.kill(self.job, getattr(signal, f"SIG{name}"))

    def sleep(self, seconds):
        until = time.monotonic() + float(seconds)
        while (left := until - time.monotonic()) > 0:
            self.look(left)

    def stopped(self, state):
        report = self.report()
        if report != f"stopped, echo {state}":
            self.fail(f"not stopped with the echo {state}: {report}")

    def resume(self, _):
        os.write(self.orders, b"f")

    def background(self, _):
        os.write(self.orders, b"b")

    def unread(self, seconds):
        time.sleep(float(seconds))

    def ended(self, _):
        self.until("the end", lambda: b"\n" in self.told, [self.reports])


def main():
    arguments = sys.argv[1:]
    split = arguments.index("--")
    steps, command = arguments[:split], arguments[split + 1:]
    if len(steps) % 2 or not command:
        sys.exit(__doc__)
    person = Person(command)
    for step, argument in zip(steps[::2], steps[1::2]):
        getattr(person, step)(argument)
    end = person.report()
    person.sleep(0.1)
    os.write(person.orders, b"e")
    sys.stdout.buffer.write(person.shown)
    print(f"\n-- {end}")


if __name__ == "__main__":
    main()
