#!/usr/bin/env python3
"""The parts the gate on the egress proxy plays (Story 5.5): the hosts of a network, the Core that gives the
rules, and callers. The proxy is the shipped one.

  network ZONE          a DNS server on port 53 and hosts on ports 443 and 8443, on every address of this
                        network namespace. ZONE is a JSON file, from a name to its addresses, or to a list of
                        such lists, one for each lookup of an A record and the last for all later ones
  host                  a host on port 8443 alone
  core RULES PROBE...   gives the rules of a JSON file, says `configured` or `refused`, and tries the probes
  PROBE...              tries each probe

Each probe prints one line, `<probe>: <what came>`:

  tunnel:SOCKET:HOST:PORT      a tunnel that begins with a TLS ClientHello for HOST
  front:SOCKET:HOST:PORT:SNI   the same, for the server name SNI
  leave:SOCKET:HOST:PORT       a tunnel whose process ends and leaves it to a child, which waits for its end
  tcp:PORT:ADDRESS             a direct connection
  dns:SERVER:NAME              a direct lookup
"""

import errno
import json
import os
import socket
import ssl
import struct
import sys
import threading

PATIENCE = 5
DATA = "/run/vilicus/egress/data"
CONTROL = "/run/vilicus/egress/control.sock"
A, AAAA = 1, 28


# --- The network -----------------------------------------------------------------------------------


def serve_host(port: int) -> None:
    listening = socket.create_server(("::", port), family=socket.AF_INET6, dualstack_ipv6=True)
    print(f"listening {port}", flush=True)

    def answer(client: socket.socket) -> None:
        with client:
            client.settimeout(PATIENCE)
            try:
                own = client.getsockname()[0].removeprefix("::ffff:")
                received = client.recv(4096)
                print(f"host {own} received {len(received)}", flush=True)
                client.sendall(f"reached {own}\n".encode())
                while client.recv(4096):
                    pass
            except OSError:
                pass

    while True:
        threading.Thread(target=answer, args=(listening.accept()[0],), daemon=True).start()


def question(query: bytes) -> tuple[str, int, int]:
    """The name and the type asked, and where the question ends."""
    labels, at = [], 12
    while length := query[at]:
        labels.append(query[at + 1 : at + 1 + length].decode("ascii"))
        at += 1 + length
    return ".".join(labels), struct.unpack_from(">H", query, at + 1)[0], at + 5


def serve_names(zone: dict[str, list]) -> None:
    asked: dict[str, int] = {}
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("0.0.0.0", 53))
    print("listening 53", flush=True)
    while True:
        query, client = server.recvfrom(512)
        name, kind, end = question(query)
        print(f"query {name} type {kind} from {client[0]}", flush=True)
        addresses = zone.get(name, [])
        if addresses and isinstance(addresses[0], list):
            turn = asked.get(name, 0)
            asked[name] = turn + (kind == A)
            addresses = addresses[min(turn, len(addresses) - 1)]
        family = {A: socket.AF_INET, AAAA: socket.AF_INET6}.get(kind)
        records = [socket.inet_pton(family, one) for one in addresses if (":" in one) == (kind == AAAA)] if family else []
        header = query[:2] + struct.pack(">HHHHH", 0x8180, 1, len(records), 0, 0)
        answers = b"".join(b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, 0, len(one)) + one for one in records)
        server.sendto(header + query[12:end] + answers, client)


# --- The Core --------------------------------------------------------------------------------------


def cbor(value: object) -> bytes:
    """The canonical form vilicus-proto reads."""

    def head(major: int, count: int) -> bytes:
        if count < 24:
            return bytes([major << 5 | count])
        for limit, extra, form in ((1 << 8, 24, ">B"), (1 << 16, 25, ">H"), (1 << 32, 26, ">I")):
            if count < limit:
                return bytes([major << 5 | extra]) + struct.pack(form, count)
        raise ValueError(count)

    match value:
        case bool():
            return b"\xf5" if value else b"\xf4"
        case int():
            return head(0, value)
        case bytes():
            return head(2, len(value)) + value
        case str():
            return head(3, len(value.encode())) + value.encode()
        case list():
            return head(4, len(value)) + b"".join(map(cbor, value))
        case dict():
            entries = sorted((cbor(key), cbor(item)) for key, item in value.items())
            return head(5, len(value)) + b"".join(key + item for key, item in entries)
    raise TypeError(type(value))


def ask(stream: socket.socket, message: object) -> bytes:
    encoded = cbor(message)
    stream.sendall(struct.pack(">I", len(encoded)) + encoded)
    answers = stream.makefile("rb")
    return answers.read(struct.unpack(">I", answers.read(4))[0])


def core(rules: str, probes: list[str]) -> None:
    stream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stream.connect(CONTROL)
    ask(stream, {"protocol": "vilicus.egress", "versions": [1], "unit": "vilicus-core.service", "build": "gate"})
    with open(rules, encoding="utf-8") as file:
        body = {"configure": json.load(file)}
    request_id = bytes(6) + b"\x70\x01\x80" + bytes(7)
    answer = ask(stream, {"request": {"request_id": request_id, "body": body}})
    print("configured" if b"configured" in answer else "refused", flush=True)
    attempt(probes)
    # The rules last as long as this connection.
    threading.Event().wait()


# --- The callers -----------------------------------------------------------------------------------


def client_hello(name: str) -> bytes:
    outgoing = ssl.MemoryBIO()
    client = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), outgoing, server_hostname=name)
    try:
        client.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()


def tunnel(caller: str, host: str, port: str) -> tuple[socket.socket, str]:
    """The connection, and why it is refused."""
    stream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stream.settimeout(4 * PATIENCE)
    stream.connect(f"{DATA}/{caller}.sock")
    try:
        stream.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\n\r\n".encode())
    except BrokenPipeError:
        # The proxy refuses a stranger before it reads: its answer is there, and the connection closed.
        pass
    header = b""
    while not header.endswith(b"\r\n\r\n") and (byte := stream.recv(1)):
        header += byte
    lines = header.decode("ascii").split("\r\n")
    status = lines[0].split(" ")[1] if lines[0] else "closed"
    reason = next((line.partition(": ")[2] for line in lines if line.startswith("x-egress-refusal: ")), "")
    return stream, "" if status == "200" else f"{status} {reason}"


def through(caller: str, host: str, port: str, name: str) -> str:
    stream, refused = tunnel(caller, host, port)
    if refused:
        return refused
    stream.sendall(client_hello(name))
    return f"200 {stream.recv(4096).decode('ascii').strip() or 'closed'}"


def leave(caller: str, host: str, port: str) -> str:
    stream, refused = tunnel(caller, host, port)
    if refused:
        return refused
    stream.sendall(client_hello(host))
    stream.recv(4096)
    if os.fork():
        os._exit(0)
    return "the child saw the end" if stream.recv(4096) == b"" else "the child goes on"


def direct(port: str, address: str) -> str:
    with socket.create_connection((address, int(port)), timeout=PATIENCE) as stream:
        stream.sendall(b"x")
        return stream.recv(4096).decode("ascii").strip()


def lookup(server: str, name: str) -> str:
    asking = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    asking.settimeout(PATIENCE)
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    header = struct.pack(">HHHHHH", 7, 0x100, 1, 0, 0, 0)
    asking.sendto(header + labels + b"\0" + struct.pack(">HH", A, 1), (server, 53))
    return socket.inet_ntoa(asking.recv(512)[-4:])


def attempt(probes: list[str]) -> None:
    for probe in probes:
        kind, *parts = probe.split(":", 2 if probe.startswith("tcp:") else -1)
        try:
            match kind:
                case "tunnel":
                    came = through(*parts, parts[1])
                case "front":
                    came = through(*parts)
                case "leave":
                    came = leave(*parts)
                case "tcp":
                    came = direct(*parts)
                case "dns":
                    came = lookup(*parts)
                case _:
                    sys.exit(f"no probe {probe}")
        except TimeoutError:
            came = "no (timeout)"
        except OSError as error:
            came = f"no ({errno.errorcode.get(error.errno, error.errno)})"
        print(f"{probe}: {came}", flush=True)
    print("probed", flush=True)


def main(arguments: list[str]) -> None:
    match arguments:
        case ["network", zone]:
            for port in (443, 8443):
                threading.Thread(target=serve_host, args=(port,), daemon=True).start()
            with open(zone, encoding="utf-8") as file:
                serve_names(json.load(file))
        case ["host"]:
            serve_host(8443)
        case ["core", rules, *probes]:
            core(rules, probes)
        case probes:
            attempt(probes)


if __name__ == "__main__":
    main(sys.argv[1:])
