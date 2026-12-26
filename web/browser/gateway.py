#!/usr/bin/env python3
"""Runs `vilicus gateway` for the browser tests as its units do: with the sockets and the certificate systemd gives it.

One listener is that of browsers, with a certificate of a CA made here for the run, and one that of a reverse proxy.
There is no Core, unless a vilicus-testbed is given. Its Core then has members with passkeys (Story 7.6), or, with a
JSON file of contents, external content (Story 7.5), and there are the listeners of its origin too.
Usage: gateway.py <path of vilicus> <name of the instance> <directory for the certificates>
[<path of vilicus-testbed> [setup | <JSON file of the contents>]]

With `setup`, the instance of the Core has its name and no administrator yet (Story 8.4).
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
LISTENERS = (("https", ("127.0.0.1", 443)), ("proxy", ("127.0.0.1", 8080)))
# The address of the content is one that web/browser/external/network.mjs has the client on.
CONTENT_LISTENERS = (("content", ("127.0.1.1", 8443)), ("proxy-content", ("127.0.0.1", 8081)))
UNIT = "vilicus-gateway.service"
PEERS = Path("/run/vilicus/peer")
CORE_SOCKET = PEERS / "core.sock"
# Where the Core of the testbed is told what to do (testing/vilicus-testbed/src/access.rs).
CORE_PORT = 7600
ATTACKER = "attacker.example"
CREDENTIALS = Path("/run/credentials") / UNIT


def certificates(name: str, tls: Path) -> None:
    """A CA and a certificate of it for `name`, whose key the test's own servers use too: that of the attacker's names
    has it as well.

    Somebody installs this CA on their own phone (`external.sh --phone`). So it is good for the names of the test
    alone and for a short time, and its key is gone before anything is served."""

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

    # An address is no name, and has to be left out by itself.
    names = f"critical,permitted;DNS:{name},permitted;DNS:{ATTACKER},excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:::/::"
    request(
        *("-subj", "/CN=Vilicus test CA", *new_key, "-keyout", "/run/ca.key", "-out", str(tls / "ca.pem")),
        *("-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,keyCertSign"),
        *("-addext", "extendedKeyUsage=serverAuth", "-addext", f"nameConstraints={names}"),
    )
    certificate(name, "certificate.pem", *new_key, "-keyout", str(tls / "key.pem"))
    certificate(f"*.{ATTACKER}", "attacker.pem", "-key", str(tls / "key.pem"))
    Path("/run/ca.key").unlink()
    (tls / "key.pem").chmod(0o644)
    CREDENTIALS.mkdir(parents=True)
    for credential, file in (("vilicus.tls-certificate", "certificate.pem"), ("vilicus.tls-key", "key.pem")):
        (CREDENTIALS / credential).write_bytes((tls / file).read_bytes())


def files_of_core(testbed: str) -> Path:
    """The directory of a Core of `testbed` that has not run yet."""
    data = Path("/run/core")
    data.mkdir(mode=0o700)
    subprocess.run([testbed, "core", "--create-core-db", str(data)], check=True)
    return data


def core_with_members(testbed: str, name: str, how: str = "--access") -> None:
    """The Core of `testbed`, which serves this process as systemd would have it: the unit is the cgroup this one is
    listed in, on a file system the container has in the place of that of the kernel."""
    group = Path("/sys/fs/cgroup") / UNIT
    group.mkdir()
    (group / "cgroup.procs").write_text(f"{os.getpid()}\n", encoding="ascii")
    own = PEERS / UNIT
    own.mkdir(parents=True, mode=0o755)
    Path("/run/vilicus/core").mkdir(mode=0o700)
    # Systemd mounts the directory of the unit there.
    CORE_SOCKET.symlink_to(own / "core.sock")
    running = subprocess.Popen([testbed, "core", how, str(files_of_core(testbed)), name])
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


def core_with_contents(testbed: str, contents: str, name: str, tls: Path) -> None:
    """Starts the Core of the testbed, and leaves the ids of its records beside the certificates."""
    PEERS.mkdir(parents=True)
    files = str(files_of_core(testbed))
    command = [testbed, "core", "--external-content", files, contents, str(CORE_SOCKET), name]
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
    match with_core:
        case [testbed]:
            core_with_members(testbed, name)
        case [testbed, "setup"]:
            core_with_members(testbed, name, "--setup")
        case [testbed, contents]:
            core_with_contents(testbed, contents, name, Path(tls))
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
