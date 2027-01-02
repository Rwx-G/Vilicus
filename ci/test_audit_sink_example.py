"""The example receiver that the package documents (Story 11.6) keeps each record before it says so, and only adds."""

import http.client
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parent.parent
EXAMPLE = REPOSITORY / "packaging" / "examples" / "audit-sink.py"
COMMAND = REPOSITORY / "crates" / "vilicus" / "src" / "cli" / "audit_sink.rs"
URL_PATH = "/a-long-random-path"
LINE = re.compile(rb"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z ([0-9a-f]+)\n")


def free_port() -> int:
    with socket.socket() as one:
        one.bind(("127.0.0.1", 0))
        return one.getsockname()[1]


@unittest.skipUnless(sys.platform == "linux", "the receiver is for the operator's Linux host")
class TestExample(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.file = Path(directory.name) / "records.txt"
        self.path_file = Path(directory.name) / "path.txt"
        self.path_file.write_text(URL_PATH + "\n")

    def start(self, file) -> None:
        self.port = free_port()
        sink = subprocess.Popen(
            [sys.executable, EXAMPLE, str(file), str(self.port), str(self.path_file)],
            stderr=subprocess.PIPE,
        )
        self.addCleanup(sink.stderr.close)
        self.addCleanup(sink.wait)
        self.addCleanup(sink.kill)
        end = time.monotonic() + 30
        while time.monotonic() < end:
            try:
                self.ask("GET", b"")
                return
            except ConnectionRefusedError:
                time.sleep(0.05)
        self.fail("it does not listen")

    def ask(self, method: str, body, path: str = URL_PATH) -> int:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            try:
                connection.request(method, path, body)
            except (BrokenPipeError, ConnectionResetError):
                pass  # It refused before it had the body, and closed, as it may. The answer is there to read.
            return connection.getresponse().status
        finally:
            connection.close()

    def test_each_record_is_added(self):
        self.start(self.file)
        records = [b"\x00first", b"second\n", b"x" * 512]
        for record in records:
            before = self.file.read_bytes() if self.file.exists() else b""
            self.assertEqual(self.ask("POST", record), 204)
            self.assertTrue(self.file.read_bytes().startswith(before))
        lines = self.file.read_bytes().splitlines(keepends=True)
        kept = [bytes.fromhex(LINE.fullmatch(line)[1].decode()) for line in lines]
        self.assertEqual(kept, records)
        self.assertEqual(self.file.stat().st_mode & 0o777, 0o600)

    def test_nothing_else_is_taken_or_told(self):
        self.file.write_bytes(b"")
        self.start(self.file)
        self.assertEqual(self.ask("POST", b"record", "/another"), 404)
        self.assertEqual(self.ask("POST", b""), 413)
        self.assertEqual(self.ask("POST", b"x" * 513), 413)

        def late():
            time.sleep(0.2)
            yield b"chunked"

        self.assertEqual(self.ask("POST", late()), 411)
        for method in ("GET", "PUT", "DELETE"):
            self.assertEqual(self.ask(method, b""), 501)
        self.assertEqual(self.file.read_bytes(), b"")

    def test_a_line_that_was_cut_short_spoils_no_other(self):
        self.file.write_bytes(b"2026-01-01T00:00:00.000Z 00\n2026-01-01T00:15:0")
        self.start(self.file)
        self.assertEqual(self.ask("POST", b"next"), 204)
        lines = self.file.read_bytes().splitlines(keepends=True)
        self.assertEqual(lines[1], b"2026-01-01T00:15:0\n")
        self.assertEqual(LINE.fullmatch(lines[2])[1], b"next".hex().encode())

    def test_a_slow_request_does_not_hold_the_next_one(self):
        self.start(self.file)
        answered = threading.Event()

        def trickle():
            with socket.create_connection(("127.0.0.1", self.port)) as slow:
                connected.set()
                try:
                    while not answered.wait(0.5):
                        slow.sendall(b"P")
                except OSError:
                    pass  # It was given up.

        connected = threading.Event()
        slow = threading.Thread(target=trickle)
        slow.start()
        self.addCleanup(slow.join)
        self.addCleanup(answered.set)
        connected.wait()
        self.assertEqual(self.ask("POST", b"record"), 204)

    def test_a_file_without_a_path_is_refused(self):
        for content in ("", "\n", "/", "a-path", "/a path", "/a?b"):
            self.path_file.write_text(content)
            sink = subprocess.run(
                [sys.executable, EXAMPLE, str(self.file), str(free_port()), str(self.path_file)],
                capture_output=True,
                timeout=60,
            )
            self.assertEqual(sink.returncode, 1, content)
            self.assertIn(b"has none that Vilicus takes", sink.stderr)

    def test_the_file_grows_no_larger_than_the_command_reads(self):
        bound = re.compile(r"\bFILE_MAX(?:: u64)? = 1 << (\d+)")
        bounds = [bound.search(file.read_text())[1] for file in (EXAMPLE, COMMAND)]
        self.assertEqual(bounds[0], bounds[1])

    def test_a_full_disk_is_no_success(self):
        self.start("/dev/full")
        self.assertEqual(self.ask("POST", b"record"), 507)


if __name__ == "__main__":
    unittest.main()
