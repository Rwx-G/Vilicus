#!/usr/bin/env python3
"""The browser of the operator, and a push server at home, for the gate on the administrator (Stories 8.4, 8.5) and on the
first member (Stories 9.1, 9.2, 9.3), whose browser has a DIRECTORY of its own.

  network ZONE CHAIN KEY     the names of ZONE on port 53 as egress_probe.py has them, and a push server on port 443
  front CHAIN KEY PORT TO    a web server on PORT with that certificate, which passes what it gets on to TO of its own host
  group                      reads what a terminal showed, and prints the group of the code that was asked for last
  DIRECTORY BASE AUTHORITY STEP...
                             one step of the browser that keeps what it has in DIRECTORY, at the origin BASE, whose
                             certificate is of the file AUTHORITY. The name of BASE leads to this host

  ask PATH [JSON]            a request of no session; with JSON, a call with that body
  passkey                    makes the passkey and the key of the browser
  recover                    reads what a terminal showed, brings the token on it and makes another passkey; prints an
                             empty line, for the Enter that the terminal waits for
  enroll FROM JSON           has the administrator, whose browser is that of the directory FROM, confirm the enrollment of
                             the member JSON, and makes the passkey and the key of the member in this one
  enroll-from-host           reads what a terminal showed, brings the enrollment token on it and makes the passkey of the member;
                             prints an empty line
  pair                       reads what a terminal showed, brings the pairing code on it with the key of the browser, and prints
                             the number of that key alone
  paired                     asks what became of that key, and keeps whose it is
  enter-paired               does that and signs in, and prints an empty line
  sign-in                    signs in with both
  check                      has the passkey checked, and prints the number alone if there is one
  enter                      signs in, and prints an empty line
  number                     signs in, and prints the number the page then shows alone
  signed METHOD PATH [JSON]  a request of the session
  confirm JSON               confirms the prompt JSON with the passkey
  time-of-unlocks JSON       unlocks with JSON and locks, 20 times, and prints how long the unlocks took and no status

A step prints the status and the body of the last answer. It is a browser and an authenticator in software: what a real
one does with the page is tested in web/browser. Standard library and openssl only.
"""

import base64
import hashlib
import hmac
import http.client
import http.server
import json
import os
import re
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

import egress_probe

PATIENCE = 60
USER_PRESENT, USER_VERIFIED, NEW_CREDENTIAL = 1 << 0, 1 << 2, 1 << 6


# --- The push server, and what reads the terminal --------------------------------------------------


class PushServer(http.server.BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        said = self.rfile.read(int(self.headers["Content-Length"])).decode()
        print(f"pushed {self.path} {said}", flush=True)
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_: object) -> None:
        pass


def network(zone: str, chain: str, key: str) -> None:
    names = json.loads(Path(zone).read_text(encoding="utf-8"))
    threading.Thread(target=egress_probe.serve_names, args=(names,), daemon=True).start()
    server = http.server.HTTPServer(("0.0.0.0", 443), PushServer)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(chain, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    print("listening 443", flush=True)
    server.serve_forever()


def carry(source: socket.socket, sink: socket.socket) -> None:
    """Passes on what comes, until it ends or whoever it is for is gone."""
    try:
        while part := source.recv(1 << 16):
            sink.sendall(part)
        sink.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def front(chain: str, key: str, port: str, to: str) -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(chain, key)
    listener = context.wrap_socket(socket.create_server(("0.0.0.0", int(port))), server_side=True)
    print(f"listening {port}", flush=True)
    while True:
        try:
            client, _ = listener.accept()
        except OSError:
            continue  # It spoke no TLS.
        with client, socket.create_connection(("127.0.0.1", int(to)), PATIENCE) as behind:
            asking = threading.Thread(target=carry, args=(client, behind), daemon=True)
            asking.start()
            carry(behind, client)


def group_asked_for(shown: str) -> str:
    code = re.findall(r"\b(?:[0-9A-Z]{5}-)+[0-9A-Z]{5}\b", shown)[-1]
    return code.split("-")[int(re.findall(r"Read group (\d+)", shown)[-1]) - 1]


# --- The browser -----------------------------------------------------------------------------------


def text(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def raw(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def sized(part: bytes) -> bytes:
    return struct.pack(">I", len(part)) + part


def sized_short(part: bytes) -> bytes:
    return struct.pack(">H", len(part)) + part


class Key:
    """A key pair of P-256, made when it is not there yet."""

    def __init__(self, path: Path):
        self.path = path
        if not path.exists():
            made = ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(path)]
            subprocess.run(made, check=True)

    def public(self) -> bytes:
        """The uncompressed point, which ends its DER."""
        asked = ["openssl", "ec", "-in", str(self.path), "-pubout", "-outform", "DER"]
        return subprocess.run(asked, check=True, capture_output=True).stdout[-65:]

    def sign(self, message: bytes) -> bytes:
        """In DER, as a passkey signs."""
        asked = ["openssl", "dgst", "-sha256", "-sign", str(self.path)]
        return subprocess.run(asked, check=True, capture_output=True, input=message).stdout

    def sign_plain(self, message: bytes) -> str:
        """The two integers one after the other, as a browser signs."""
        der = self.sign(message)
        parts, at = [], 2
        for _ in range(2):
            length = der[at + 1]
            parts.append(int.from_bytes(der[at + 2 : at + 2 + length], "big").to_bytes(32, "big"))
            at += 2 + length
        return text(b"".join(parts))


class Browser:
    def __init__(self, directory: str, base: str, authority: str):
        self.directory, self.base = Path(directory), base
        self.directory.mkdir(exist_ok=True)
        self.host, _, port = base.removeprefix("https://").partition(":")
        self.port = int(port or 443)
        self.authority = authority
        self.trust = ssl.create_default_context(cafile=authority)
        self.kept_in = self.directory / "kept.json"
        self.kept = json.loads(self.kept_in.read_text()) if self.kept_in.exists() else {"cookies": {}}
        self.passkey, self.device = Key(self.directory / "passkey"), Key(self.directory / "device")

    def credential_id(self) -> bytes:
        """Each passkey has its own, or the second one of this instance is refused."""
        return hashlib.sha256(self.passkey.public()).digest()

    def keep(self, **what: object) -> None:
        self.kept.update(what)
        self.kept_in.write_text(json.dumps(self.kept))

    def send(self, method: str, path: str, body: str = "", headers: dict[str, str] | None = None) -> tuple[int, dict]:
        connection = http.client.HTTPSConnection(self.host, self.port, timeout=PATIENCE, context=self.trust)
        plain = socket.create_connection(("127.0.0.1", self.port), PATIENCE)
        connection.sock = self.trust.wrap_socket(plain, server_hostname=self.host)
        cookies = "; ".join(f"{name}={value}" for name, value in self.kept["cookies"].items())
        sent = {"Origin": self.base, "Sec-Fetch-Site": "same-origin", **(headers or {})}
        sent |= {"Cookie": cookies} if cookies else {}
        sent |= {"Content-Type": "application/json"} if body else {}
        connection.request(method, path, body or None, sent)
        answer = connection.getresponse()
        for cookie in answer.headers.get_all("Set-Cookie") or []:
            name, _, value = cookie.split(";")[0].partition("=")
            self.kept["cookies"][name] = value
        self.keep()
        return answer.status, json.loads(answer.read())

    def ask(self, path: str, body: str | None = None, method: str = "") -> tuple[int, dict]:
        return self.send(method or ("POST" if body else "GET"), path, called(body))

    def signed(self, method: str, path: str, body: str | None = None) -> tuple[int, dict]:
        json_sent = called(body)
        status, answer = self.sign_and_send(method, path, json_sent)
        if answer.get("code") == "session.renewed":
            _, told = self.sign_and_send("GET", "/api/v1/session/id", "")
            self.keep(session=told["session"], counter=0)
            status, answer = self.sign_and_send(method, path, json_sent)
        return status, answer

    def sign_and_send(self, method: str, path: str, body: str) -> tuple[int, dict]:
        counter = self.kept["counter"] + 1
        self.keep(counter=counter)
        signed = b"vilicus/v1/req" + raw(self.kept["session"]) + struct.pack(">Q", counter)
        signed += sized(method.encode()) + sized(path.encode()) + hashlib.sha256(body.encode()).digest()
        signature = self.device.sign_plain(signed)
        return self.send(method, path, body, {"X-Vilicus-Counter": str(counter), "X-Vilicus-Signature": signature})

    def client_data(self, ceremony: str, challenge: str) -> bytes:
        return json.dumps(
            {"type": ceremony, "challenge": challenge, "origin": self.base, "crossOrigin": False},
            separators=(",", ":"),
        ).encode()

    def authenticator_data(self, flags: int) -> bytes:
        return hashlib.sha256(self.host.encode()).digest() + bytes([USER_PRESENT | USER_VERIFIED | flags]) + bytes(4)

    def recover(self, shown: str) -> tuple[int, dict]:
        status, answer = self.bring("/api/v1/admin/recovery/open", shown)
        return self.make_passkey("/api/v1/admin/recovery") if status == 200 else (status, answer)

    def bring(self, path: str, shown: str) -> tuple[int, dict]:
        token = re.findall(r"\b(?:[0-9A-Z]{4}-){6}[0-9A-Z]{4}\b", shown)[-1]
        return self.ask(path, json.dumps({"code": token}))

    def enroll_from_host(self, shown: str) -> tuple[int, dict]:
        status, answer = self.bring("/api/v1/enrollment/host/open", shown)
        if status == 200:
            status, answer = self.make_passkey("/api/v1/enrollment/host")
        if status == 200:
            self.keep(session=answer["session"], counter=0)
        return status, answer

    def pair(self, shown: str) -> str:
        code = re.findall(r"\b\d{3}-\d{4}-\d{4}\b", shown)[-1]
        digits, key = code.replace("-", "").encode(), self.device.public()
        sent = digits[:7]
        proof = self.device.sign_plain(b"vilicus/v1/device-pop" + sized(sent) + key)
        brought = {"code": sent.decode(), "device_key": text(key), "device_proof": proof}
        status, answer = self.ask("/api/v1/pairing/open", json.dumps(brought))
        if status != 200:
            sys.exit(f"{status} {answer}")
        self.keep(device=answer["device"])
        mac = hmac.digest(digits, b"vilicus/v1/pair-number" + key, "sha256")
        number = f"{int.from_bytes(mac[:8], 'big') % 10**12:012}"
        return f"{number[:4]} {number[4:8]} {number[8:]}"

    def paired(self) -> tuple[int, dict]:
        status, answer = self.ask(f"/api/v1/pairing/{self.kept['device']}")
        if answer.get("kind") == "paired":
            self.keep(user_handle=answer["value"]["user_handle"])
        return status, answer

    def make_passkey(self, path: str = "/api/v1/setup/administrator") -> tuple[int, dict]:
        status, asked = self.ask(f"{path}/challenge", method="POST")
        if status != 200:
            return status, asked
        return self.ask(path, json.dumps(self.made(asked)))

    def enroll(self, administration: str, member: str) -> tuple[int, dict]:
        administrator = Browser(administration, self.base, self.authority)
        status, asked = administrator.signed("POST", "/api/v1/enrollment", member)
        if status != 200:
            return status, asked
        status, answer = administrator.confirm(json.dumps(asked))
        if status != 200:
            return status, answer
        status, asked = administrator.signed("POST", "/api/v1/enrollment/passkey/begin")
        if status != 200:
            return status, asked
        status, answer = administrator.signed("POST", "/api/v1/enrollment/passkey", json.dumps(self.made(asked)))
        if status == 200:
            self.keep(session=answer["session"], counter=0, cookies=administrator.kept["cookies"])
        return status, answer

    def made(self, asked: dict) -> dict[str, str]:
        """The passkey and the key of this browser, made for what was asked."""
        self.keep(device=asked["device"], user_handle=asked["user_handle"])
        point = self.passkey.public()
        cose = b"\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20" + point[1:33] + b"\x22\x58\x20" + point[33:]
        data = self.authenticator_data(NEW_CREDENTIAL) + bytes(16) + sized_short(self.credential_id()) + cose
        attestation = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58" + bytes([len(data)]) + data
        key = self.device.public()
        return {
            "registration": asked["registration"],
            "client_data": text(self.client_data("webauthn.create", asked["challenge"])),
            "attestation_object": text(attestation),
            "device_key": text(key),
            "device_proof": self.device.sign_plain(b"vilicus/v1/device-pop" + sized(raw(asked["registration"])) + key),
        }

    def assertion(self, challenge: str) -> dict[str, str]:
        client_data, data = self.client_data("webauthn.get", challenge), self.authenticator_data(0)
        return {
            "credential_id": text(self.credential_id()),
            "client_data": text(client_data),
            "authenticator_data": text(data),
            "signature": text(self.passkey.sign(data + hashlib.sha256(client_data).digest())),
            "user_handle": self.kept["user_handle"],
        }

    def sign_in(self) -> tuple[int, dict]:
        status, asked = self.ask("/api/v1/login/challenge", method="POST")
        if status != 200:
            return status, asked
        status, nonce = self.ask(f"/api/v1/login/device/{self.kept['device']}")
        if status != 200:
            return status, nonce
        opening = b"vilicus/v1/session" + uuid.UUID(self.kept["device"]).bytes + raw(nonce["nonce"])
        proof = {"device": self.kept["device"], "token": nonce["token"], "signature": self.device.sign_plain(opening)}
        login = {"token": asked["token"], "assertion": self.assertion(asked["challenge"]), "device": proof}
        status, answer = self.ask("/api/v1/login", json.dumps(login))
        if status == 200:
            self.keep(session=answer["session"], counter=0)
        return status, answer

    def check(self) -> tuple[int, dict]:
        """As in a private window: with the passkey, and without the key of the browser."""
        status, asked = self.ask("/api/v1/check/challenge", method="POST")
        if status != 200:
            return status, asked
        return self.ask("/api/v1/check", json.dumps({"token": asked["token"], "assertion": self.assertion(asked["challenge"])}))

    def confirm(self, prompt: str) -> tuple[int, dict]:
        asked = json.loads(prompt)
        step_up = {
            "request_id": asked["request_id"],
            "request_hash": text(hashlib.sha256(raw(asked["request"])).digest()),
            "assertion": self.assertion(asked["challenge"]),
        }
        return self.signed("POST", "/api/v1/step-up", json.dumps(step_up))


def called(body: str | None) -> str:
    """A call with that body. Its id is a UUIDv7 in its form, and random in the rest."""
    if not body:
        return ""
    drawn = bytearray(os.urandom(16))
    drawn[6], drawn[8] = drawn[6] & 0x0F | 0x70, drawn[8] & 0x3F | 0x80
    return json.dumps({"call_id": str(uuid.UUID(bytes=bytes(drawn))), "body": json.loads(body)})


def time_of_unlocks(browser: Browser, asked: str) -> str:
    """How long a member waits for 20 unlocks, one after the other, with a lock after each: from the request of the
    browser to its answer."""
    times = []
    for _ in range(20):
        start = time.monotonic()
        status, answer = browser.signed("POST", "/api/v1/unlock", asked)
        times.append(1000 * (time.monotonic() - start))
        if status == 200:
            status, answer = browser.signed("POST", "/api/v1/lock", '{"kind":"own_data"}')
        if status != 200:
            sys.exit(f"{status} {answer}")
    return f"20 unlocks: median {statistics.median(times):.0f} ms, shortest {min(times):.0f} ms, longest {max(times):.0f} ms"


def main() -> None:
    match sys.argv[1:]:
        case ["network", zone, chain, key]:
            network(zone, chain, key)
        case ["front", chain, key, port, to]:
            front(chain, key, port, to)
        case ["group"]:
            print(group_asked_for(sys.stdin.read()))
        case [directory, base, authority, "number"]:
            status, answer = Browser(directory, base, authority).sign_in()
            if status != 200:
                sys.exit(f"{status} {answer}")
            print(answer["state"]["setup"]["value"]["number"])
        case [directory, base, authority, "enter"]:
            status, answer = Browser(directory, base, authority).sign_in()
            if status != 200:
                sys.exit(f"{status} {answer}")
            print()
        case [directory, base, authority, "check"]:
            status, answer = Browser(directory, base, authority).check()
            print(answer["number"] if status == 200 else f"{status} {json.dumps(answer)}")
        case [directory, base, authority, ("recover" | "enroll-from-host") as step]:
            browser = Browser(directory, base, authority)
            by_token = browser.recover if step == "recover" else browser.enroll_from_host
            status, answer = by_token(sys.stdin.read())
            if status != 200:
                sys.exit(f"{status} {answer}")
            print()
        case [directory, base, authority, "enter-paired"]:
            browser = Browser(directory, base, authority)
            for step in (browser.paired, browser.sign_in):
                status, answer = step()
                if status != 200:
                    sys.exit(f"{status} {answer}")
            print()
        case [directory, base, authority, "pair"]:
            print(Browser(directory, base, authority).pair(sys.stdin.read()))
        case [directory, base, authority, "time-of-unlocks", asked]:
            print(time_of_unlocks(Browser(directory, base, authority), asked))
        case [directory, base, authority, step, *arguments]:
            browser = Browser(directory, base, authority)
            steps = {
                "ask": browser.ask,
                "passkey": browser.make_passkey,
                "enroll": browser.enroll,
                "paired": browser.paired,
                "sign-in": browser.sign_in,
                "signed": browser.signed,
                "confirm": browser.confirm,
            }
            status, answer = steps[step](*arguments)
            print(status, json.dumps(answer, separators=(",", ":")))
        case _:
            sys.exit(__doc__)


if __name__ == "__main__":
    main()
