"""An example of a remote audit sink for Vilicus (see "The remote audit sink" in the README beside this directory).

It takes the records that a Vilicus sends, on another host than that of Vilicus, and adds each to one file:

    python3 audit-sink.py /var/lib/audit-sink/records.txt 8080 /var/lib/audit-sink/path.txt

The third file has the path of the URL and nothing else, such as /a-long-random-path. It is no argument, since every user
of this host sees those: let the user of the receiver alone read the file.

A line of the file has the time at which the record was taken, by the clock of this host, a space, and the record in
hexadecimal. `vilicus audit compare-sink` reads such a file. What the records say only the instance can read.

It only ever adds to the file, and offers nothing that reads, changes or removes a line. It answers 204 once the record
is on the disk, and never before. When the disk is full it answers 507, and Vilicus tries again. A line that was cut
short by that stays as it is, and the next record begins a new one.

It speaks plain HTTP on 127.0.0.1 alone. Vilicus connects over TLS 1.3 only, so a web server with a certificate stands
in front and passes that one path on. The path is what keeps others from adding lines: treat it as a password, and keep
it out of the access log of that server.

It needs Python 3.11 or later and nothing else. Run it as a user of its own, that owns the directory of the file.
"""

import datetime
import hmac
import http.server
import os
import re
import socket
import sys
import threading

RECORD_MAX = 512  # What Vilicus sends is of one length, and shorter.
FILE_MAX = 1 << 28  # `vilicus audit compare-sink` reads no larger file: begin a new one before that, and keep both.
SECONDS = 5  # For a whole request, however slowly it comes: the next one waits, and Vilicus gives up after ten.


def add(path, line):
    """Adds `line` to the file at `path`, and returns once it is on the disk."""
    is_new = not os.path.exists(path)
    file = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        size = os.fstat(file).st_size
        if size + len(line) > FILE_MAX:
            raise OSError("the file is full")
        if size > 0 and os.pread(file, 1, size - 1) != b"\n":
            line = b"\n" + line
        while line:
            line = line[os.write(file, line) :]
        os.fsync(file)
    finally:
        os.close(file)
    if is_new:
        directory = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


class Sink(http.server.BaseHTTPRequestHandler):
    def handle(self):
        end = threading.Timer(SECONDS, self.give_up)
        end.daemon = True
        end.start()
        try:
            super().handle()
        except OSError:
            pass  # Whoever asked is gone, or was given up.
        finally:
            end.cancel()

    def give_up(self):
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass  # It is over already.

    def do_POST(self):
        self.send_response_only(self.take())
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

    def take(self):
        """The status of the answer. 204 says that the record is kept."""
        if not hmac.compare_digest(self.path.encode(), self.server.secret_path.encode()):
            return 404
        length = self.headers.get("Content-Length", "")
        if not (length.isascii() and length.isdigit() and len(length) < 5):
            return 411
        if not 1 <= int(length) <= RECORD_MAX:
            return 413
        record = self.rfile.read(int(length))
        if len(record) != int(length):
            return 400
        now = datetime.datetime.now(datetime.timezone.utc)
        time = now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03}Z"
        try:
            add(self.server.file, f"{time} {record.hex()}\n".encode())
        except OSError as error:
            print(f"a record was not kept: {error.strerror or error}", file=sys.stderr, flush=True)
            return 507
        return 204

    def log_message(self, *_):
        """Says nothing: the path is a secret, and the file says when a record came."""


def main():
    if len(sys.argv) != 4 or not sys.argv[2].isdigit():
        sys.exit("usage: python3 audit-sink.py <file> <port> <file with the path of the URL>")
    with open(sys.argv[3], encoding="utf-8") as file:
        secret_path = file.read().strip()
    if not re.fullmatch(r"/[A-Za-z0-9._~/-]+", secret_path):
        sys.exit("the file with the path of the URL has none that Vilicus takes, such as /a-long-random-path")
    # One request at a time, so that no two add to the file at once.
    server = http.server.HTTPServer(("127.0.0.1", int(sys.argv[2])), Sink)
    server.file, server.secret_path = sys.argv[1], secret_path
    server.serve_forever()


if __name__ == "__main__":
    main()
