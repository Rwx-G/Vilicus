#!/usr/bin/env python3
"""What a process can reach, for the gates on the shipped units (Story 5.4, AC2, AC5 and AC8).

A gate runs it in the place of a unit's executable, and once more outside any sandbox: a probe that fails in
both places would prove nothing. Each argument is one probe, and prints one line, `<probe>: yes` or
`<probe>: no (<errno>)`:

  connect:PATH    connects to a socket; `@` first makes the name an abstract one
  user-namespace  makes a user namespace
  exec:PATH       runs a program
  write:PATH      makes a file, and removes it
  list:PATH       lists a directory
  families        `families: ` and the number of every address family a socket can be made of

`listen NAME` accepts connections until it is killed. `record SOCKET FILE` plays the audit writer: it writes
each line it receives to FILE, on the disk, then acknowledges it. `time PORT RATE` is a time server on the loopback
whose clock runs faster than this host's by RATE. `rate SECONDS` prints how much faster the clock a delay is
counted on runs than the one no time daemon changes, in millionths.
"""

import errno
import os
import socket
import struct
import subprocess
import sys
import time

CLONE_NEWUSER = 0x10000000
# Above the highest number of an address family the kernel knows.
FAMILIES = range(1, 64)


def address(name: str) -> str:
    return "\0" + name[1:] if name.startswith("@") else name


def families() -> str:
    found = []
    for family in FAMILIES:
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM, socket.SOCK_RAW, socket.SOCK_SEQPACKET):
            try:
                socket.socket(family, kind).close()
            except OSError:
                continue
            found.append(str(family))
            break
    return " ".join(found)


def attempt(probe: str) -> None:
    name, _, argument = probe.partition(":")
    match name:
        case "connect":
            socket.socket(socket.AF_UNIX, socket.SOCK_STREAM).connect(address(argument))
        case "user-namespace":
            # In a child: a process that enters one loses what it could do outside.
            child = os.fork()
            if child == 0:
                try:
                    os.unshare(CLONE_NEWUSER)
                except OSError as error:
                    os._exit(error.errno or 0)
                os._exit(0)
            if status := os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]):
                raise OSError(status, "refused")
        case "exec":
            subprocess.run([argument], check=False)
        case "write":
            os.close(os.open(argument, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
            os.unlink(argument)
        case "list":
            os.listdir(argument)
        case _:
            sys.exit(f"no probe {probe}")


def listener(name: str) -> socket.socket:
    listening = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listening.bind(address(name))
    if not name.startswith("@"):
        os.chmod(name, 0o666)
    listening.listen()
    print("listening", flush=True)
    return listening


def time_server(port: int, rate: float) -> None:
    epoch = 2208988800
    begun, steady = time.time(), time.clock_gettime(time.CLOCK_MONOTONIC_RAW)
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", port))
    print("listening", flush=True)
    while True:
        request, client = server.recvfrom(512)
        now = begun + epoch + (time.clock_gettime(time.CLOCK_MONOTONIC_RAW) - steady) * (1 + rate)
        stamp = struct.pack(">II", int(now), int(now % 1 * 2**32))
        # RFC 5905: version 4, a server of the first stratum with a clock of its own.
        header = struct.pack(">BBbbII4s", 0x24, 1, 0, -20, 0, 0, b"GPS")
        server.sendto(header + stamp + request[40:48] + stamp + stamp, client)


def rate(seconds: float) -> int:
    counted, steady = time.clock_gettime(time.CLOCK_BOOTTIME), time.clock_gettime(time.CLOCK_MONOTONIC_RAW)
    time.sleep(seconds)
    counted = time.clock_gettime(time.CLOCK_BOOTTIME) - counted
    return round((counted / (time.clock_gettime(time.CLOCK_MONOTONIC_RAW) - steady) - 1) * 1e6)


def main(arguments: list[str]) -> None:
    match arguments:
        case ["listen", name]:
            listening = listener(name)
            while True:
                listening.accept()[0].close()
        case ["time", port, faster]:
            time_server(int(port), float(faster))
        case ["rate", seconds]:
            print(rate(float(seconds)))
        case ["record", name, path]:
            listening = listener(name)
            while True:
                stream = listening.accept()[0]
                line = stream.makefile("rb").readline()
                with open(path, "ab") as entries:
                    entries.write(line)
                    entries.flush()
                    os.fsync(entries.fileno())
                stream.sendall(b"recorded\n")
                print("recorded", flush=True)
        case _:
            for probe in arguments:
                if probe == "families":
                    print(f"families: {families()}")
                    continue
                try:
                    attempt(probe)
                    print(f"{probe}: yes")
                except OSError as error:
                    print(f"{probe}: no ({errno.errorcode.get(error.errno, error.errno)})")
            print("probed")


if __name__ == "__main__":
    main(sys.argv[1:])
