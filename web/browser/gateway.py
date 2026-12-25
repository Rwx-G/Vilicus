#!/usr/bin/env python3
"""Runs `vilicus gateway` for the browser tests as its units do: with the sockets and the certificate systemd gives it.

One listener is that of browsers, with a certificate of a CA made here for the run, and one that of a reverse proxy.
With a testbed, its Core holds external content (Story 7.5), and there are the listeners of its origin too; else there
is no Core. Usage: gateway.py <path of vilicus> <name of the instance> <directory for the certificates>
[<path of vilicus-testbed> <JSON file of the contents>]
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
from pathlib import Path

# FIRST is the first descriptor systemd passes (sd_listen_fds(3)).
FIRST = 3
LISTENERS = (("https", ("127.0.0.1", 443)), ("proxy", ("127.0.0.1", 8080)))
# The address of the content is one that web/browser/external/network.mjs has the client on.
CONTENT_LISTENERS = (("content", ("127.0.1.1", 8443)), ("proxy-content", ("127.0.0.1", 8081)))
CORE_SOCKET = Path("/run/vilicus/peer/core.sock")
ATTACKER = "attacker.example"
CREDENTIALS = Path("/run/credentials/vilicus-gateway.service")


def certificates(name: str, tls: Path) -> None:
    """A CA and a certificate of it for `name`, whose key the test's own servers use too: that of the attacker's names
    has it as well."""

    new_key = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-noenc")

    def request(*options: str) -> None:
        subprocess.run(["openssl", "req", "-x509", "-days", "2", *options], check=True, capture_output=True)

    def certificate(of: str, file: str, *key: str) -> None:
        request(
            *("-CA", str(tls / "ca.pem"), "-CAkey", "/run/ca.key", "-subj", f"/CN={of}"),
            *("-addext", f"subjectAltName=DNS:{of}", "-addext", "basicConstraints=critical,CA:FALSE"),
            *("-addext", "extendedKeyUsage=serverAuth", "-out", str(tls / file)),
            *key,
        )

    request("-subj", "/CN=Vilicus test CA", *new_key, "-keyout", "/run/ca.key", "-out", str(tls / "ca.pem"))
    certificate(name, "certificate.pem", *new_key, "-keyout", str(tls / "key.pem"))
    certificate(f"*.{ATTACKER}", "attacker.pem", "-key", str(tls / "key.pem"))
    (tls / "key.pem").chmod(0o644)
    CREDENTIALS.mkdir(parents=True)
    for credential, file in (("vilicus.tls-certificate", "certificate.pem"), ("vilicus.tls-key", "key.pem")):
        (CREDENTIALS / credential).write_bytes((tls / file).read_bytes())


def core(testbed: str, contents: str, tls: Path) -> None:
    """Starts the Core of the testbed, and leaves the ids of its records beside the certificates."""
    CORE_SOCKET.parent.mkdir(parents=True)
    files = Path("/run/core")
    files.mkdir()
    subprocess.run([testbed, "core", "--create-core-db", str(files)], check=True)
    command = [testbed, "core", "--external-content", str(files), contents, str(CORE_SOCKET)]
    process = subprocess.Popen(command, stdout=subprocess.PIPE, text=True)
    for line in process.stdout:
        print(line, end="", file=sys.stderr)
        if line.startswith("{"):
            (tls / "ids.json").write_text(line)
            return
    sys.exit("the testbed's Core has no records")


def main() -> None:
    vilicus, name, tls, *with_core = sys.argv[1:]
    certificates(name, Path(tls))
    listeners = LISTENERS
    if with_core:
        core(*with_core, Path(tls))
        listeners += CONTENT_LISTENERS
    sockets = [socket.create_server(address) for _, address in listeners]
    # Out of the way first: one of them may have a number another is to get.
    copies = [os.dup2(one.fileno(), 100 + index, inheritable=False) for index, one in enumerate(sockets)]
    for index, copy in enumerate(copies):
        os.dup2(copy, FIRST + index, inheritable=True)
    passed = {
        "LISTEN_PID": str(os.getpid()),
        "LISTEN_FDS": str(len(listeners)),
        "LISTEN_FDNAMES": ":".join(listener for listener, _ in listeners),
    }
    os.execve(vilicus, [vilicus, "gateway"], {**os.environ, **passed})


if __name__ == "__main__":
    main()
