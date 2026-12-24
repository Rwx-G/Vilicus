#!/usr/bin/env python3
"""Runs `vilicus gateway` for the browser tests as its units do: with the sockets and the certificate systemd gives it.

One listener is that of browsers, with a certificate of a CA made here for the run, and one that of a reverse proxy.
There is no Core. Usage: gateway.py <path of vilicus> <name of the instance> <directory for the certificates>
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
from pathlib import Path

# FIRST is the first descriptor systemd passes (sd_listen_fds(3)).
FIRST = 3
LISTENERS = (("https", 443), ("proxy", 8080))
CREDENTIALS = Path("/run/credentials/vilicus-gateway.service")


def certificates(name: str, tls: Path) -> None:
    """A CA and a certificate of it for `name`, whose key the test's own server uses too."""

    def request(*options: str) -> None:
        command = ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-noenc"]
        subprocess.run([*command, "-days", "2", *options], check=True, capture_output=True)

    request("-subj", "/CN=Vilicus test CA", "-keyout", "/run/ca.key", "-out", str(tls / "ca.pem"))
    request(
        *("-CA", str(tls / "ca.pem"), "-CAkey", "/run/ca.key", "-subj", f"/CN={name}"),
        *("-addext", f"subjectAltName=DNS:{name}", "-addext", "basicConstraints=critical,CA:FALSE"),
        *("-addext", "extendedKeyUsage=serverAuth"),
        *("-keyout", str(tls / "key.pem"), "-out", str(tls / "certificate.pem")),
    )
    (tls / "key.pem").chmod(0o644)
    CREDENTIALS.mkdir(parents=True)
    for credential, file in (("vilicus.tls-certificate", "certificate.pem"), ("vilicus.tls-key", "key.pem")):
        (CREDENTIALS / credential).write_bytes((tls / file).read_bytes())


def main() -> None:
    vilicus, name, tls = sys.argv[1:]
    certificates(name, Path(tls))
    sockets = [socket.create_server(("127.0.0.1", port)) for _, port in LISTENERS]
    # Out of the way first: one of them may have a number another is to get.
    copies = [os.dup2(one.fileno(), 100 + index, inheritable=False) for index, one in enumerate(sockets)]
    for index, copy in enumerate(copies):
        os.dup2(copy, FIRST + index, inheritable=True)
    passed = {
        "LISTEN_PID": str(os.getpid()),
        "LISTEN_FDS": str(len(LISTENERS)),
        "LISTEN_FDNAMES": ":".join(listener for listener, _ in LISTENERS),
    }
    os.execve(vilicus, [vilicus, "gateway"], {**os.environ, **passed})


if __name__ == "__main__":
    main()
