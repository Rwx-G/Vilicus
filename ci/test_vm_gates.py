"""Tests for what the scripts of ci/vm/gates/ share, as far as they run outside the guest.

Run from the repository root: python3 -m unittest discover -s ci
"""

from __future__ import annotations

import shutil
import subprocess
import unittest
from pathlib import Path

import vm_harness

GATES = Path(__file__).resolve().parent / "vm" / "gates"
ERASE_LINE = "\x1b[2K"


class LogsTest(unittest.TestCase):
    """Story 5.5, AC11 (gate E14-5)."""

    def read(self, text: str) -> str:
        script = f'{(GATES / "logs.sh").read_text(encoding="utf-8")}\nwithout_erase'
        command = [vm_harness._bash(), "-c", script]
        return subprocess.run(command, input=text.encode(), capture_output=True, check=True).stdout.decode()

    def test_the_sequence_that_erases_a_line_is_taken_off(self) -> None:
        self.assertEqual(self.read(f"{ERASE_LINE}first\n{ERASE_LINE}{ERASE_LINE}second\nthird\n"), "first\nsecond\nthird\n")

    def test_nothing_else_of_a_line_is(self) -> None:
        for text in ("[2K stays\n", "\x1b[1m stays\n", "stays 2K\n"):
            self.assertEqual(self.read(text), text)

    def test_the_gates_on_the_egress_proxy_read_logs_through_the_helper_alone(self) -> None:
        scripts = [path for path in GATES.glob("egress*") if path.is_file()]
        self.assertGreaterEqual(len(scripts), 3)
        for path in scripts:
            text = path.read_text(encoding="utf-8")
            for reader in ("journalctl", "docker", "compose"):
                self.assertNotIn(reader, text, path.name)

    def test_said_reads_through_the_helper(self) -> None:
        common = (GATES / "common.sh").read_text(encoding="utf-8")
        said = next(line for line in common.splitlines() if line.startswith("said() "))
        self.assertIn("journal_of", said)
        self.assertNotIn("journalctl", said)


class SyntaxTest(unittest.TestCase):
    @unittest.skipIf(shutil.which("bash") is None and not vm_harness._bash(), "no bash")
    def test_every_script_parses(self) -> None:
        for path in GATES.glob("*.sh"):
            with self.subTest(script=path.name):
                text = path.read_text(encoding="utf-8").encode()
                parsed = subprocess.run([vm_harness._bash(), "-n"], input=text, capture_output=True, check=False)
                self.assertEqual(parsed.returncode, 0, parsed.stderr.decode())


if __name__ == "__main__":
    unittest.main()
