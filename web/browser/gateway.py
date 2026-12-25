#!/usr/bin/env python3
"""Runs `vilicus gateway` for the browser tests as its units do: with the sockets and the certificate systemd gives it.

One listener is that of browsers, with a certificate of a CA made here for the run, and one that of a reverse proxy.
There is no Core, unless a vilicus-testbed is given, whose Core then has members with passkeys (Story 7.6).
Usage: gateway.py <path of vilicus> <name of the instance> <directory for the certificates> [<vilicus-testbed>]
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from pathlib import Path

# FIRST is the first descriptor systemd passes (sd_listen_fds(3)).
FIRST = 3
LISTENERS = (("https", 443), ("proxy", 8080))
UNIT = "vilicus-gateway.service"
# Where the Core of the testbed is told what to do (testing/vilicus-testbed/src/access.rs).
CORE_PORT = 7600
CREDENTIALS = Path("/run/credentials") / UNIT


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


def core(testbed: str, name: str) -> None:
    """The Core of `testbed`, which serves this process as systemd would have it: the unit is the cgroup this one is
    listed in, on a file system the container has in the place of that of the kernel."""
    group = Path("/sys/fs/cgroup") / UNIT
    group.mkdir()
    (group / "cgroup.procs").write_text(f"{os.getpid()}\n", encoding="ascii")
    own = Path("/run/vilicus/peer") / UNIT
    own.mkdir(parents=True, mode=0o755)
    Path("/run/vilicus/core").mkdir(mode=0o700)
    # Systemd mounts the directory of the unit there.
    Path("/run/vilicus/peer/core.sock").symlink_to(own / "core.sock")
    data = Path("/run/core")
    data.mkdir(mode=0o700)
    subprocess.run([testbed, "core", "--create-core-db", str(data)], check=True)
    running = subprocess.Popen([testbed, "core", "--access", str(data), name])
    # It serves the tests once the instance has its name. A Gateway that asks before answers for no name yet.
    while not ((own / "core.sock").exists() and is_served(CORE_PORT)):
        if running.poll() is not None:
            sys.exit(f"the Core ended: {running.returncode}")
        time.sleep(0.05)


def is_served(port: int) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port)).close()
    except ConnectionRefusedError:
        return False
    return True


def main() -> None:
    vilicus, name, tls, *testbed = sys.argv[1:]
    certificates(name, Path(tls))
    for one in testbed:
        core(one, name)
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
