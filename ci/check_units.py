#!/usr/bin/env python3
"""Sandbox profile check of the unit files (doc/architecture.md section 4; FR-2, D18, D125, D166; Story 5.4).

ci/unit_profiles.toml declares every unit file the package ships, line by line. Without an option, this
check fails when

- a file under packaging/systemd/ is not declared, a declared one is missing, or anything there is no unit
  file, a directory of drop-ins included;
- a unit file lacks a declared line, holds another value for it, or holds a line that is not declared;
- anything under packaging/ is a drop-in of a unit or a polkit rule, wherever it lies;
- a declaration is not that of `rule_violations`: for a service, the profile the spike of E10 measured and the
  lines of its own table here; for another unit, its table. A line more, a line less or another value fails, so
  a unit weakened with its declaration does not pass. Two things are left to the review of a change:
  `Description=`, and how large the numbers written `*` in the tables are, the limits of the helper's sockets
  apart (`flood_violations`). A change of these tables is a change of policy.

With `--security`, `systemd-analyze security` must give each service an exposure of 2.0 at most.

With `--loaded`, in a guest where the units are installed, what systemd loaded is compared with the same
declarations, each line of them (`systemctl show`). A template is read as the instance `check`; units named
after the option are read instead. `--except KEY` leaves a key out, for a gate that starts a probe in the
place of a unit's executable.

Standard library only, Python 3.11 or later. Exits 1 and prints every violation when the check fails.
"""

from __future__ import annotations

import sys

if sys.version_info < (3, 11):
    sys.exit(f"ci/check_units.py needs Python 3.11 or later (tomllib); this is {sys.version.split()[0]}")

import argparse
import ipaddress
import math
import re
import subprocess
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PROFILES_FILE = REPO_ROOT / "ci" / "unit_profiles.toml"
PACKAGING_DIR = REPO_ROOT / "packaging"
UNITS_DIR = PACKAGING_DIR / "systemd"
ARCHITECTURE = REPO_ROOT / "doc" / "architecture.md"
REFERENCE_FILE = REPO_ROOT / "spikes" / "sandbox-profile" / "units" / "vilicus-plugin@.service"

# (section, key) -> its values, in the order of the file: the order counts for a list such as
# SystemCallFilter=, and between keys it does not.
Lines = dict[tuple[str, str], list[str]]

SECTION = re.compile(r"\[([A-Z][A-Za-z]*)\]")
DIRECTIVE = re.compile(r"([A-Z][A-Za-z]*)=(.*)")
UNIT_FILE = re.compile(r"vilicus-[a-z-]+@?\.(service|socket)|vilicus-[a-z-]+\.slice|vilicus\.target|run-vilicus-[a-z]+\.mount")
# Any text: it grants nothing. crates/vilicus/tests/units.rs checks what it says of a role not built.
FREE_KEYS = {("Unit", "Description")}
UNIT_KEYS = frozenset({"lines", "profile", "replaces"})
PROFILE_KEYS = frozenset({"lines", "extends"})

# The highest exposure of `systemd-analyze security` (PRD assumption), in tenths as its option takes it.
MAX_EXPOSURE_TENTHS = 20

CORE = "vilicus-core.service"
HELPER = "vilicus-units@.service"
HELPER_SOCKET = "vilicus-units.socket"
EGRESS_HELPER = "vilicus-units-egress@.service"
EGRESS_HELPER_SOCKET = "vilicus-units-egress.socket"
AUDIT_HELPER = "vilicus-units-audit@.service"
AUDIT_HELPER_SOCKET = "vilicus-units-audit.socket"
WITNESS = "vilicus-filter-witness.service"
PROBE = "vilicus-filter-probe.service"
HOST_SECRET = "vilicus-host-secret.service"
SWAP_LOOK = "vilicus-swap-look.service"
EGRESS = "vilicus-egress.service"
AUDIT = "vilicus-audit.service"
GATEWAY_SOCKET = "vilicus-gateway.socket"
CONTENT_SOCKET = "vilicus-gateway-content.socket"
SETUP_SOCKET = "vilicus-gateway-setup.socket"
# Those that listen on the private addresses of the host.
PRIVATE_SOCKETS = (GATEWAY_SOCKET, CONTENT_SOCKET, SETUP_SOCKET)
PEER_DIRECTORY = "vilicus-peer-directory@.service"
PEERS_MOUNT = "run-vilicus-peer.mount"
INSTANCES = "vilicus-instances.slice"
GATEWAY_DIRECTORY = "vilicus-gateway-directory.service"
TARGET = "vilicus.target"
# What the loaded filter must refuse and allow (AC6).
REFUSED_CALLS = frozenset({"io_uring_setup", "io_uring_enter", "io_uring_register", "mount", "setuid"})
ALLOWED_CALLS = frozenset({"pidfd_open"})


class Malformed(Exception):
    """A text that is not in the plain syntax this check reads."""


def parse(text: str, section: str | None = None) -> Lines:
    """The directives of a unit file. Only the plain syntax is read: what systemd would take in another
    way than a reader of the file, a continued line first, is refused."""
    lines: Lines = {}
    for number, line in enumerate(text.splitlines(), start=1):
        if not line or line.startswith("#"):
            continue
        if line != line.strip() or line.endswith("\\"):
            raise Malformed(f"line {number} begins or ends with a blank, or is continued")
        if found := SECTION.fullmatch(line):
            section = found.group(1)
        elif (found := DIRECTIVE.fullmatch(line)) and section is not None:
            lines.setdefault((section, found.group(1)), []).append(found.group(2))
        else:
            raise Malformed(f"line {number} is no section, no directive of one and no comment")
    return lines


@dataclass(frozen=True)
class Declarations:
    """Every declared unit, with the lines its file must hold."""

    units: dict[str, Lines]
    violations: list[str]


def profile_lines(profiles: dict, name: str, seen: tuple[str, ...] = ()) -> Lines:
    table = profiles.get(name)
    if not isinstance(table, dict) or name in seen:
        raise Malformed(f"profile {name!r} is not declared, or extends itself")
    if unknown := set(table) - PROFILE_KEYS:
        raise Malformed(f"profile {name} has unknown keys {sorted(unknown)}")
    lines = profile_lines(profiles, table["extends"], (*seen, name)) if "extends" in table else {}
    own = parse(table.get("lines", ""), "Service")
    if twice := sorted(key for _, key in set(own) & set(lines)):
        raise Malformed(f"profile {name} gives {', '.join(twice)} again")
    return {**lines, **own}


def unit_lines(profiles: dict, name: str, table: dict) -> Lines:
    if unknown := set(table) - UNIT_KEYS:
        raise Malformed(f"unknown keys {sorted(unknown)}")
    if name.endswith(".service") and "profile" not in table:
        raise Malformed("a service has a profile")
    shared = profile_lines(profiles, table["profile"]) if "profile" in table else {}
    replaces = table.get("replaces", {})
    for key, reason in replaces.items():
        if ("Service", key) not in shared:
            raise Malformed(f"replaces {key}, which its profile does not hold")
        if not isinstance(reason, str) or not reason.strip():
            raise Malformed(f"replaces {key} without a reason")
    kept = {key: values for key, values in shared.items() if key[1] not in replaces}
    own = parse(table.get("lines", ""))
    if twice := sorted(key for _, key in set(own) & set(kept)):
        raise Malformed(f"gives {', '.join(twice)} of its profile again, without naming it in `replaces`")
    return {**kept, **own}


def load(config: dict) -> Declarations:
    violations = [f"units: unknown table {key!r}" for key in sorted(set(config) - {"profile", "unit"})]
    units = {}
    for name, table in config.get("unit", {}).items():
        try:
            if not UNIT_FILE.fullmatch(name):
                raise Malformed("not the name of a Vilicus unit file")
            units[name] = unit_lines(config.get("profile", {}), name, table)
        except Malformed as error:
            violations.append(f"units: {name}: declared wrongly: {error}")
    if not units:
        violations.append("units: no unit is declared")
    return Declarations(units, violations)


# --- The rules no declaration may break ------------------------------------------------------------


def documented_directives(architecture: str) -> list[tuple[str, str | None]]:
    """The directives section 4 of the architecture document gives every sandboxed service, with their
    value where it states one. The list ends where the document says what it leaves open."""
    start = architecture.index("- Every sandboxed service gets a fixed unit profile")
    text = architecture[start : architecture.index("Without further options", start)]
    found = [DIRECTIVE.fullmatch(token) or re.fullmatch(r"([A-Z][a-z][A-Za-z]*)()", token) for token in re.findall(r"`([^`]+)`", text)]
    # LoadCredential= is for the services that own a secret, and none does (D175).
    return [(match.group(1), match.group(2) or None) for match in found if match and match.group(1) != "LoadCredential"]


def reference_lines(template: str) -> Lines:
    """The fixed profile measured by the spike of E10 (D125), less what each unit sets for itself."""
    block = parse(template.partition("# Fixed profile")[2].partition("\n")[2], "Service")
    return {key: values for key, values in block.items() if key[1] not in SET_BY_EACH_UNIT}


# Lines of the reference that the tables below give.
SET_BY_EACH_UNIT = frozenset({"TemporaryFileSystem", "BindPaths", "PrivateUsers", "MemoryMax", "TasksMax"})

# `*` is one number above zero, with its unit: no list, no percentage, and no `infinity`.
NUMBER = re.compile(r"[1-9][0-9]*[sM]?")

SERVICE = """
[Service]
NoExecPaths=/
TemporaryFileSystem=/run:ro
KeyringMode=private
MemorySwapMax=0
MemoryMax=*
TasksMax=*
"""
# Stopped and restarted with the target (D167).
MEMBER = """
[Unit]
PartOf=vilicus.target
[Install]
WantedBy=vilicus.target
"""
RESTARTED = """
[Service]
Restart=on-failure
RestartSec=*
RestartSteps=*
RestartMaxDelaySec=*
ExecPaths=/usr/bin/vilicus /usr/lib
"""
# The Core must run and is never started (D167). systemd alone makes what is mounted, one slice bounds them all,
# and a secret comes over the socket: no credential, and no group (D175).
INSTANCE = """
[Unit]
Requisite=vilicus-core.service
Requires=vilicus-peer-directory@%N.service
After=vilicus-core.service vilicus-peer-directory@%N.service
CollectMode=inactive-or-failed
[Service]
Type=exec
Slice=vilicus-instances.slice
TimeoutStopSec=*
DynamicUser=yes
PrivateUsers=yes
ExecPaths=/usr
BindPaths=/run/vilicus/peer/%n:/run/vilicus/peer
"""

# The sockets of the units helper, and what answers there.
ASKED = """
[Unit]
After=vilicus.target
[Socket]
DirectoryMode=0755
SocketMode=0600
RemoveOnStop=yes
Accept=yes
Backlog=*
MaxConnections=*
PollLimitIntervalSec=*
PollLimitBurst=*
TriggerLimitIntervalSec=*
TriggerLimitBurst=*
"""
# No User=: systemd obeys root alone on its private socket (D166).
ANSWERS = """
[Unit]
CollectMode=inactive-or-failed
[Service]
Type=simple
StandardInput=socket
StandardOutput=null
StandardError=journal
RuntimeMaxSec=*
TimeoutStopSec=*
UMask=0777
TemporaryFileSystem=/run:ro /var:ro /etc:ro /root:ro
BindReadOnlyPaths=/run/systemd/private /run/systemd/system /run/vilicus/units
PrivateMounts=yes
ExecPaths=/usr/bin/systemctl /usr/lib
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources @aio
SystemCallFilter=~io_uring_setup io_uring_enter io_uring_register
LimitNOFILE=*
"""

# The sockets on the private addresses of the host (FR-6): those that vilicus-gateway-addresses.service finds.
PRIVATE_ADDRESSES = "127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 ::1/128 fc00::/7 fe80::/10"
PRIVATE = f"""
[Unit]
DefaultDependencies=no
Requires=sysinit.target
Wants=vilicus-gateway-addresses.service
After=sysinit.target vilicus.target vilicus-gateway-addresses.service
Conflicts=shutdown.target
Before=shutdown.target
[Socket]
IPAddressDeny=any
IPAddressAllow={PRIVATE_ADDRESSES}
"""

# Each unit: the shared tables it takes, and its own lines, which replace those of the profile.
UNITS: dict[str, tuple[str, ...]] = {
    TARGET: ("""
[Install]
WantedBy=multi-user.target
""",),
    # PrivateUsers= is absent: the Core checks who its peers are (D125), and so do the egress proxy and
    # the audit writer.
    CORE: (SERVICE, MEMBER, RESTARTED, """
[Unit]
Wants=vilicus-audit.service vilicus-units.socket vilicus-clock-wait.service run-vilicus-peer.mount vilicus-gateway-directory.service
Requires=vilicus-filter-probe.service vilicus-host-secret.service vilicus-swap.service
After=vilicus.target vilicus-audit.service vilicus-egress.service vilicus-units.socket vilicus-clock-wait.service run-vilicus-peer.mount vilicus-gateway-directory.service vilicus-filter-probe.service vilicus-host-secret.service vilicus-swap.service time-sync.target
[Service]
Type=notify
User=vilicus-core
Group=vilicus-core
SupplementaryGroups=vilicus-egress vilicus-audit
ExecStart=/usr/bin/vilicus core
ImportCredential=vilicus.instance-key
DeviceAllow=char-tpm rw
ExecStopPost=-/usr/bin/vilicus core-ended ${EXIT_STATUS}
WatchdogSec=*
TimeoutStopSec=*
RuntimeDirectory=vilicus/core
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
BindReadOnlyPaths=/run/vilicus /run/systemd/notify
BindPaths=/run/vilicus/core /run/vilicus/peer
ReadWritePaths=/var/lib/vilicus
InaccessiblePaths=/var/lib/vilicus/audit
LimitMEMLOCK=*
"""),
    "vilicus-gateway.service": (SERVICE, MEMBER, RESTARTED, """
[Unit]
Requires=vilicus-gateway.socket vilicus-host-secret.service
Wants=vilicus-gateway-content.socket vilicus-gateway-setup.socket vilicus-gateway-directory.service
After=vilicus.target vilicus-core.service vilicus-gateway.socket vilicus-gateway-content.socket vilicus-gateway-setup.socket vilicus-gateway-directory.service vilicus-host-secret.service
[Service]
Type=notify
User=vilicus-gateway
Group=vilicus-gateway
ExecStart=/usr/bin/vilicus gateway
ImportCredential=vilicus.tls-certificate
ImportCredential=vilicus.tls-key
WatchdogSec=*
BindPaths=-/run/vilicus/peer/%n:/run/vilicus/peer
BindReadOnlyPaths=/run/systemd/notify
PrivateUsers=yes
LimitNOFILE=*
"""),
    # The files say the loopback alone; the drop-ins of vilicus-gateway-addresses.service say the rest.
    GATEWAY_SOCKET: (MEMBER, PRIVATE, """
[Socket]
ListenStream=127.0.0.1:443
FileDescriptorName=https
"""),
    CONTENT_SOCKET: (MEMBER, PRIVATE, """
[Socket]
Service=vilicus-gateway.service
ListenStream=127.0.0.1:8443
FileDescriptorName=content
"""),
    SETUP_SOCKET: (MEMBER, PRIVATE, """
[Unit]
ConditionPathExists=!/var/lib/vilicus/setup-ended
[Socket]
Service=vilicus-gateway.service
ListenStream=127.0.0.1:8444
FileDescriptorName=setup
"""),
    # No User=: it writes units, and systemd obeys root alone (D166).
    "vilicus-gateway-addresses.service": (SERVICE, """
[Unit]
Wants=network-online.target
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/bin/vilicus gateway-addresses
ExecStartPost=/usr/bin/systemctl daemon-reload
TimeoutStartSec=*
BindPaths=/run/systemd/system
BindReadOnlyPaths=/run/systemd/private
PrivateNetwork=no
ExecPaths=/usr/bin/vilicus /usr/bin/systemctl /usr/lib
"""),
    AUDIT: (SERVICE, MEMBER, RESTARTED, """
[Unit]
Wants=vilicus-units-audit.socket
Requires=vilicus-host-secret.service
After=vilicus.target vilicus-units-audit.socket vilicus-host-secret.service
[Service]
Type=notify
User=vilicus-audit
Group=vilicus-audit
ExecStart=/usr/bin/vilicus audit
ImportCredential=vilicus.audit-key
DeviceAllow=char-tpm rw
ExecStopPost=-/usr/bin/vilicus audit-ended ${EXIT_STATUS}
TimeoutStopSec=*
RuntimeDirectory=vilicus/audit
RuntimeDirectoryMode=0750
BindReadOnlyPaths=/run/vilicus /run/systemd/notify
BindPaths=/run/vilicus/audit
ReadWritePaths=/var/lib/vilicus/audit
"""),
    EGRESS: (SERVICE, MEMBER, RESTARTED, """
[Unit]
Wants=vilicus-units-egress.socket
After=vilicus.target vilicus-units-egress.socket network.target
[Service]
Type=notify
User=vilicus-egress
Group=vilicus-egress
ExecStart=/usr/bin/vilicus egress
TimeoutStartSec=15
RuntimeDirectory=vilicus/egress
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes
BindReadOnlyPaths=/run/vilicus /run/systemd/notify -/run/systemd/resolve -/run/resolvconf -/run/NetworkManager
BindPaths=/run/vilicus/egress
PrivateNetwork=no
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
IPAddressDeny=localhost link-local multicast
LimitNOFILE=*
"""),
    "vilicus-ai@.service": (SERVICE, INSTANCE, """
[Service]
User=va-%i
ExecStart=/usr/bin/vilicus ai %i
"""),
    "vilicus-plugin@.service": (SERVICE, INSTANCE, """
[Service]
User=vp-%i
ExecStart=/usr/lib/vilicus/plugins/%i
"""),
    # What the Core puts in the directories below is systemd's to remove, so it has a bound (D175). Every option is
    # asked for as it is: a mode, a group or a bound that is another needs a change here.
    PEERS_MOUNT: ("""
[Unit]
DefaultDependencies=no
Conflicts=umount.target
Before=umount.target
After=vilicus.target
PartOf=vilicus.target
[Mount]
What=tmpfs
Where=/run/vilicus/peer
Type=tmpfs
Options=mode=0710,uid=0,gid=vilicus-core,nr_inodes=1024,size=1M,nosuid,nodev,noexec
""",),
    # The directory above is root's, so the Core puts nothing in the place of this one (R57, D175). No User=:
    # a directory of the Core's user would be one it can replace what is in, and give to others.
    PEER_DIRECTORY: (SERVICE, """
[Unit]
Requires=run-vilicus-peer.mount
After=run-vilicus-peer.mount
StopWhenUnneeded=yes
PartOf=%i.service
CollectMode=inactive-or-failed
[Service]
Type=oneshot
RemainAfterExit=yes
Slice=vilicus-instances.slice
Group=vilicus-core
RuntimeDirectory=vilicus/peer/%i.service
RuntimeDirectoryMode=0775
ExecStart=/usr/bin/true
TimeoutStartSec=*
BindPaths=/run/vilicus/peer/%i.service
ExecPaths=/usr/bin/true /usr/lib
"""),
    # Not in the slice of the instances, and not of the Gateway's unit: the Core makes the socket as it starts.
    GATEWAY_DIRECTORY: (SERVICE, """
[Unit]
Requires=run-vilicus-peer.mount
After=run-vilicus-peer.mount
PartOf=vilicus.target
[Service]
Type=oneshot
RemainAfterExit=yes
Group=vilicus-core
RuntimeDirectory=vilicus/peer/vilicus-gateway.service
RuntimeDirectoryMode=0775
ExecStart=/usr/bin/true
TimeoutStartSec=*
BindPaths=/run/vilicus/peer/vilicus-gateway.service
ExecPaths=/usr/bin/true /usr/lib
"""),
    INSTANCES: ("""
[Slice]
MemoryMax=*
TasksMax=*
""",),
    HELPER_SOCKET: (MEMBER, ASKED, """
[Socket]
ListenStream=/run/vilicus/units/units.sock
SocketUser=vilicus-core
"""),
    HELPER: (SERVICE, ANSWERS, """
[Service]
ExecStart=/usr/lib/vilicus/vilicus-units answer %i
"""),
    # For the user of the proxy alone, and a command that knows one question (D168).
    EGRESS_HELPER_SOCKET: (MEMBER, ASKED, """
[Socket]
ListenStream=/run/vilicus/units/egress.sock
SocketUser=vilicus-egress
"""),
    EGRESS_HELPER: (SERVICE, ANSWERS, """
[Service]
ExecStart=/usr/lib/vilicus/vilicus-units answer-egress %i
"""),
    # The same for the user of the audit writer (D171).
    AUDIT_HELPER_SOCKET: (MEMBER, ASKED, """
[Socket]
ListenStream=/run/vilicus/units/audit.sock
SocketUser=vilicus-audit
"""),
    AUDIT_HELPER: (SERVICE, ANSWERS, """
[Service]
ExecStart=/usr/lib/vilicus/vilicus-units answer-audit %i
"""),
    # The check of the address filter before the Core (AD-16, D168). The witness has no such filter (WITHOUT),
    # and the probe has nothing else that could refuse its datagram.
    WITNESS: (SERVICE, """
[Unit]
PartOf=vilicus.target
[Service]
Type=exec
ExecStart=/usr/lib/vilicus/vilicus-units filter-witness
TimeoutStartSec=*
RuntimeMaxSec=*
RuntimeDirectory=vilicus/filter
RuntimeDirectoryMode=0700
BindPaths=/run/vilicus/filter
PrivateNetwork=no
RestrictAddressFamilies=AF_UNIX AF_INET
ExecPaths=/usr/lib
"""),
    PROBE: (SERVICE, """
[Unit]
Wants=vilicus-filter-witness.service
After=vilicus-filter-witness.service
PartOf=vilicus.target
[Service]
Type=oneshot
ExecStart=/usr/lib/vilicus/vilicus-units filter-probe
TimeoutStartSec=*
Restart=on-failure
RestartMode=direct
RestartSec=*
RestartSteps=*
RestartMaxDelaySec=*
BindReadOnlyPaths=/run/vilicus/filter
PrivateNetwork=no
RestrictAddressFamilies=AF_UNIX AF_INET
ExecPaths=/usr/lib
"""),
    # Before every unit with a credential (D197, `credential_violations`), and without one itself.
    HOST_SECRET: (SERVICE, """
[Unit]
PartOf=vilicus.target
[Service]
Type=oneshot
ExecStart=/usr/bin/vilicus host-secret-check
TimeoutStartSec=*
ReadWritePaths=-/var/lib/vilicus-host
InaccessiblePaths=-/var/lib/vilicus
BindReadOnlyPaths=-/run/credstore.encrypted
PrivateUsers=yes
ExecPaths=/usr/bin/vilicus /usr/bin/systemd-creds /usr/bin/systemd-id128 /usr/lib
"""),
    # Before the Core (D202).
    SWAP_LOOK: (SERVICE, """
[Unit]
After=swap.target
[Service]
Type=oneshot
ExecStart=/usr/bin/vilicus swap-look
TimeoutStartSec=*
SyslogLevel=warning
LogLevelMax=notice
RuntimeDirectory=vilicus/swap
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
InaccessiblePaths=-/var/lib/vilicus -/var/lib/vilicus-host
BindPaths=/run/vilicus/swap
PrivateUsers=yes
ProtectHome=read-only
ProcSubset=all
ExecPaths=/usr/bin/vilicus /usr/lib
"""),
    "vilicus-swap.service": (SERVICE, """
[Unit]
Requires=vilicus-swap-look.service
After=vilicus-swap-look.service
PartOf=vilicus.target
[Service]
Type=oneshot
ExecStart=/usr/bin/vilicus swap-check
TimeoutStartSec=*
InaccessiblePaths=-/var/lib/vilicus
BindReadOnlyPaths=/run/vilicus/swap
RuntimeDirectory=vilicus/swap-accepted
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes
BindPaths=/run/vilicus/swap-accepted
PrivateUsers=yes
ExecPaths=/usr/bin/vilicus /usr/lib
"""),
    "vilicus-clock-wait.service": (SERVICE, """
[Unit]
Wants=time-sync.target
After=chrony.service
Before=time-sync.target
[Service]
Type=oneshot
RemainAfterExit=yes
User=_chrony
Group=_chrony
ExecStart=-/usr/bin/timeout 60 /usr/bin/chronyc -n -h /run/chrony/chronyd.sock waitsync 0 1 0 1
TimeoutStartSec=*
BindPaths=/run/chrony
PrivateUsers=yes
ExecPaths=/usr/bin/timeout /usr/bin/chronyc /usr/lib
"""),
}


# What the architecture document asks of every service and one has not: at all, or with that value (D168).
WITHOUT = {(WITNESS, "IPAddressDeny")}
OTHERWISE = {(EGRESS, "IPAddressDeny"), (SWAP_LOOK, "ProtectHome")}


# By default systemd leaves such a unit failed after five starts in ten seconds, whoever asked for them. No start
# of Vilicus is given up (D167). It counts none of these two kinds.
STARTS_ARE_NOT_COUNTED = (".target", ".slice")


def rule_violations(name: str, lines: Lines, documented: list[tuple[str, str | None]], reference: Lines) -> list[str]:
    """Where `lines`, those of the unit `name`, are not what this check asks of it."""
    if name not in UNITS:
        return [f"units: {name}: has no table in ci/check_units.py"]
    service = name.endswith(".service")
    expected = dict(reference) if service else {}
    # Asked of each unit here, not in its table, so that no new one can forget it.
    if not name.endswith(STARTS_ARE_NOT_COUNTED):
        expected["Unit", "StartLimitIntervalSec"] = ["0"]
    for table in UNITS[name]:
        expected |= parse(table)
    expected = {key: values for key, values in expected.items() if (name, key[1]) not in WITHOUT}

    broken = []
    for section, key in sorted(expected.keys() | lines.keys() - FREE_KEYS):
        asked, found = expected.get((section, key)), lines.get((section, key))
        if asked == ["*"]:
            holds = found is not None and len(found) == 1 and NUMBER.fullmatch(found[0]) is not None
        else:
            holds = found == asked
        if not holds:
            broken.append(f"units: {name}: [{section}] {key}= is {found}, and ci/check_units.py asks for {asked}")
    for key, value in documented if service else []:
        if (name, key) in WITHOUT | OTHERWISE:
            continue
        found = lines.get(("Service", key), [])
        if not found or (value is not None and value not in found):
            broken.append(f"units: {name}: lacks {key}={value or ''} of doc/architecture.md section 4")
    return broken


HELPER_SOCKET_BOUNDS = frozenset(
    "MaxConnections PollLimitIntervalSec PollLimitBurst TriggerLimitIntervalSec TriggerLimitBurst".split()
)


def flood_violations(units: dict[str, Lines], socket_name: str, helper_name: str) -> list[str]:
    """The limits of a socket of the helper: systemd must never close a connection itself, nor stop the socket for
    good (D166). So more may be open than the poll limit lets in while the longest instance lives."""
    socket, helper = units.get(socket_name), units.get(helper_name)
    if socket is None or helper is None:
        return [f"units: {helper_name} or {socket_name} is not declared"]
    try:
        bound = {key: float(socket["Socket", key][0].removesuffix("s")) for key in HELPER_SOCKET_BOUNDS}
        life = sum(float(helper["Service", key][0]) for key in ("RuntimeMaxSec", "TimeoutStopSec"))
        most = bound["PollLimitBurst"] * (2 + life // bound["PollLimitIntervalSec"])
        triggers = bound["PollLimitBurst"] * (2 + bound["TriggerLimitIntervalSec"] // bound["PollLimitIntervalSec"])
    except (KeyError, ValueError, ZeroDivisionError) as error:
        return [f"units: {socket_name}: no usable limits: {error!r}"]
    violations = []
    if bound["MaxConnections"] <= most:
        violations.append(f"units: {socket_name}: MaxConnections= is not above the {most:.0f} that can be open")
    if bound["TriggerLimitBurst"] <= triggers:
        violations.append(f"units: {socket_name}: TriggerLimitBurst= is not above the {triggers:.0f} that can come")
    return violations


def credential_violations(units: dict[str, Lines]) -> list[str]:
    """systemd deletes the secret of a host whose machine id changed as it opens a credential for a unit (D197). So each
    unit that has one starts after the check, and not without it."""
    violations = []
    for name, lines in units.items():
        if not any(key.endswith(("Credential", "CredentialEncrypted")) for _, key in lines):
            continue
        for key in ("Requires", "After"):
            if HOST_SECRET not in " ".join(lines.get(("Unit", key), [])).split():
                violations.append(f"units: {name}: takes a credential, and {key}= does not name {HOST_SECRET}")
    return violations


def users_violations(units: dict[str, Lines]) -> list[str]:
    """Two services under one user could read each other's memory (D131)."""
    owners: dict[str, list[str]] = {}
    for name, lines in units.items():
        for user in lines.get(("Service", "User"), []):
            owners.setdefault(user, []).append(name)
    return [f"units: {', '.join(names)} run under one user, {user}" for user, names in owners.items() if len(names) > 1]


# --- The files -------------------------------------------------------------------------------------


def differences(name: str, declared: Lines, found: Lines) -> list[str]:
    violations = []
    for key in sorted(set(declared) | set(found) - FREE_KEYS):
        expected, actual = declared.get(key, []), found.get(key, [])
        if expected == actual:
            continue
        section, directive = key
        label = f"units: {name}: [{section}]"
        violations.extend(f"{label} lacks {directive}={value}" for value in expected if value not in actual)
        violations.extend(f"{label} holds {directive}={value}, which is not declared" for value in actual if value not in expected)
        if sorted(expected) == sorted(actual) or set(expected) == set(actual):
            violations.append(f"{label} gives {directive}= in another order, or another number of times")
    return violations


def check_files(directory: Path, declared: dict[str, Lines]) -> list[str]:
    violations = []
    present = {path.name for path in directory.iterdir()}
    violations.extend(f"units: {name} is declared and is not in {directory.name}/" for name in sorted(set(declared) - present))
    for path in sorted(directory.iterdir()):
        if path.name not in declared:
            kind = "a directory, of drop-ins perhaps" if path.is_dir() else "a file"
            violations.append(f"units: {path.name} is {kind} that ci/unit_profiles.toml does not declare")
            continue
        try:
            found = parse(path.read_text(encoding="utf-8"))
        except (Malformed, OSError) as error:
            violations.append(f"units: {path.name}: {error}")
            continue
        violations.extend(differences(path.name, declared[path.name], found))
        if ("Unit", "Description") not in found:
            violations.append(f"units: {path.name}: has no Description=")
    return violations


def check_packaging(directory: Path) -> list[str]:
    """No drop-in can change a unit from elsewhere in the package, and no polkit rule gives the Core orders
    over systemd (D166)."""
    violations = []
    for path in sorted(directory.rglob("*")):
        name = path.relative_to(directory).as_posix()
        if re.search(r"\.(service|socket|slice|target|mount|timer|path|scope)\.d$|(^|/)(service|socket|slice|system\.conf)\.d$", name):
            violations.append(f"units: packaging/{name} holds drop-ins")
        if "polkit" in name or name.endswith((".rules", ".pkla")):
            violations.append(f"units: packaging/{name} looks like a polkit rule")
    return violations


def check(directory: Path, config: dict, architecture: str, reference: Lines) -> list[str]:
    declarations = load(config)
    documented = documented_directives(architecture)
    rules = [broken for name, lines in declarations.units.items() for broken in rule_violations(name, lines, documented, reference)]
    missing = [f"units: {name} has a table in ci/check_units.py and is not declared" for name in UNITS if name not in declarations.units]
    pairs = [(HELPER_SOCKET, HELPER), (EGRESS_HELPER_SOCKET, EGRESS_HELPER), (AUDIT_HELPER_SOCKET, AUDIT_HELPER)]
    floods = [broken for pair in pairs for broken in flood_violations(declarations.units, *pair)]
    return [*declarations.violations, *missing, *rules, *users_violations(declarations.units), *credential_violations(declarations.units), *floods, *check_files(directory, declarations.units)]


# --- systemd ---------------------------------------------------------------------------------------


def run(command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, capture_output=True, encoding="utf-8", check=False)


def check_security(directory: Path, names: list[str], run: Callable = run) -> list[str]:
    violations = []
    for name in names:
        command = ["systemd-analyze", "security", "--no-pager", "--offline=yes", f"--threshold={MAX_EXPOSURE_TENTHS}", str(directory / name)]
        result = run(command)
        level = re.search(r"Overall exposure level for .*: ([0-9.]+)", result.stdout)
        if level is None:
            violations.append(f"units: {name}: systemd-analyze gave no exposure: {result.stderr.strip()}")
            continue
        print(f"INFO {name}: exposure {level.group(1)}")
        if result.returncode != 0 or float(level.group(1)) * 10 > MAX_EXPOSURE_TENTHS:
            violations.append(f"units: {name}: exposure {level.group(1)} is above {MAX_EXPOSURE_TENTHS / 10}")
    return violations


SECONDS = {"us": 1e-6, "ms": 1e-3, "s": 1, "min": 60, "h": 3600}
# systemd adds dependencies of its own to these.
GROWING = frozenset({"After", "Before", "Conflicts", "Requires", "Wants"})
# Sets, which systemd prints in an order of its own.
UNORDERED = frozenset({"IPAddressAllow", "IPAddressDeny", "ImportCredential", "RestrictAddressFamilies"})


# What the names of IPAddressDeny= stand for (systemd.resource-control(5)).
ADDRESSES = {
    "any": {"0.0.0.0/0", "::/0"},
    "localhost": {"127.0.0.0/8", "::1/128"},
    "link-local": {"169.254.0.0/16", "fe80::/64"},
    "multicast": {"224.0.0.0/4", "ff00::/8"},
}


def generated_drop_in(unit: str) -> str:
    """What vilicus-gateway-addresses.service writes for `unit`, one of the sockets on private addresses."""
    return f"/run/systemd/system/{unit}.d/addresses.conf"


def private_listen_violations(unit: str, text: str, declared: str) -> list[str]:
    """Where `unit` listens on another port than `declared` says, or on an address that is not private."""
    networks = [ipaddress.ip_network(network) for network in PRIVATE_ADDRESSES.split()]
    port = declared.rpartition(":")[2]
    violations = []
    for listen in text.splitlines():
        found = re.fullmatch(r"\[?([0-9a-f.:]+?)\]?:([0-9]+) \(Stream\)", listen)
        try:
            address = ipaddress.ip_address(found.group(1)) if found else None
        except ValueError:
            address = None
        private = address is not None and any(address in network for network in networks if network.version == address.version)
        if not private or found.group(2) != port:
            violations.append(f"units: {unit}: listens on {listen!r}, which is not port {port} of a private address")
    if f"{declared} (Stream)" not in text.splitlines():
        violations.append(f"units: {unit}: does not listen on {declared}")
    return violations


def seconds(text: str) -> float:
    if text == "infinity":
        return math.inf
    if text.isdigit():
        return int(text)
    if not re.fullmatch(r"([0-9.]+(us|ms|s|min|h) ?)+", text):
        return math.nan
    return sum(float(number) * SECONDS[unit] for number, unit in re.findall(r"([0-9.]+)(us|ms|s|min|h)\b", text))


def mount_options(text: str) -> frozenset[str]:
    """The options of a mount as the kernel names them, which systemd shows once it is there: a size in KiB, a mode
    without its first zero, a group by its number, and no user where it is root."""
    options = set()
    for option in text.split(","):
        key, _, value = option.partition("=")
        if key == "size" and (found := re.fullmatch(r"([0-9]+)M", value)):
            value = f"{int(found.group(1)) * 1024}k"
        elif key == "mode":
            value = value.lstrip("0")
        elif key == "gid" and not value.isdigit():
            value = group_id(value)
        elif option == "uid=0":
            continue
        options.add(f"{key}={value}" if value else key)
    return frozenset(options)


def group_id(name: str) -> str:
    """The number of the group on this host, or the name where it has none."""
    try:
        import grp

        return str(grp.getgrnam(name).gr_gid)
    except (ImportError, KeyError):
        return name


# What systemd adds to DeviceAllow= for ProtectClock=.
CLOCK_DEVICE = "char-rtc r"


def shown(key: str, values: list[str]) -> tuple[str, object]:
    """The property `systemctl show` gives for the declared `key`, and its value in comparable form. That of
    WatchdogSec= is there while the unit runs only."""
    value = " ".join(values)
    if key.endswith("Sec"):
        return f"{key[:-3]}USec", seconds(value)
    if found := re.fullmatch(r"([0-9]+)([KMG])", value):
        return key, str(int(found.group(1)) << {"K": 10, "M": 20, "G": 30}[found.group(2)])
    match key:
        case "IPAddressDeny":
            return key, set().union(*(ADDRESSES[name] for name in value.split()))
        case "SystemCallErrorNumber" if value == "EPERM":
            return key, "1"
        case "BindPaths" | "BindReadOnlyPaths":
            return key, " ".join(f"{path}:rbind" if ":" in path else f"{path}:{path.removeprefix('-')}:rbind" for path in value.split())
        case "DeviceAllow":
            return key, set(values)
        case "Options":
            return key, mount_options(value)
        case "ListenStream":
            return "Listen", f"{value} (Stream)"
        case "Service":
            return "Triggers", value
        case "ExecStart" | "ExecStartPost" | "ExecStopPost":
            command = value.removeprefix("-")
            return f"{key}Ex", (command, "ignore-failure" if value.startswith("-") else "")
    return key, set(value.split()) if key in UNORDERED or key in GROWING else value


def loaded(key: str, text: str) -> object:
    if key.endswith("USec"):
        return seconds(text)
    if key == "DeviceAllow":
        return set(text.splitlines()) - {CLOCK_DEVICE}
    if key == "Options":
        return mount_options(text)
    if key in ("ExecStartEx", "ExecStartPostEx", "ExecStopPostEx"):
        found = re.fullmatch(r"\{ path=(\S+) ; argv\[\]=(.*?) ; flags=(.*?) ; start_time=.*\}", text)
        return (found.group(2), found.group(3)) if found and found.group(2).split()[0] == found.group(1) else text
    return set(text.split()) if key in UNORDERED or key in GROWING else text


def loaded_violations(unit: str, declared: Lines, show: dict[str, str], ignored: frozenset[str] = frozenset()) -> list[str]:
    """What differs between the declared lines and what systemd shows of `unit`, one of its instances where
    it is a template. [Install] is not of the loaded unit."""
    instance = unit.partition("@")[2].rpartition(".")[0]
    violations = []
    for (section, key), values in declared.items():
        if section == "Install" or key in ignored:
            continue
        if key == "SystemCallFilter":
            calls = set(show.get(key, "").split())
            violations.extend(f"units: {unit}: the loaded filter allows {call}" for call in sorted(REFUSED_CALLS & calls))
            violations.extend(f"units: {unit}: the loaded filter refuses {call}" for call in sorted(ALLOWED_CALLS - calls))
            continue
        name, expected = shown(key, [value.replace("%n", unit).replace("%N", unit.rpartition(".")[0]).replace("%i", instance) for value in values])
        if name not in show:
            violations.append(f"units: {unit}: systemd shows no {name}")
            continue
        if key == "ListenStream" and unit in PRIVATE_SOCKETS:
            violations.extend(private_listen_violations(unit, show[name], *values))
            continue
        actual = loaded(name, show[name])
        # The kernel shows options of its own beside those of the mount, rw and relatime first.
        same = expected <= actual if key in GROWING or key == "Options" else expected == actual
        if not same:
            violations.append(f"units: {unit}: {name} is loaded as {show[name]!r}, declared as {key}={' '.join(values)}")
    if show.get("LoadState") != "loaded" or show.get("NeedDaemonReload") != "no":
        violations.append(f"units: {unit}: not loaded, or changed on the disk since")
    if show.get("Delegate", "no") != "no":
        violations.append(f"units: {unit}: Delegate= is set")
    generated = generated_drop_in(unit) if unit in PRIVATE_SOCKETS else ""
    if show.get("DropInPaths") not in (None, "", generated) and not ignored:
        violations.append(f"units: {unit}: changed by {show['DropInPaths']}")
    return violations


def bus_property(unit: str, interface: str, name: str, run: Callable) -> str:
    """A property of `unit` that `systemctl show` does not print, as busctl does."""
    manager = "org.freedesktop.systemd1"
    root = "/org/freedesktop/systemd1"
    found = run(["busctl", "call", manager, root, f"{manager}.Manager", "LoadUnit", "s", unit]).stdout.split()
    path = found[1].strip('"') if len(found) == 2 else root
    return run(["busctl", "get-property", manager, path, f"{manager}.{interface}", name]).stdout


def load_credential(unit: str, run: Callable) -> str:
    return ":".join(re.findall(r'"([^"]*)"', bus_property(unit, "Service", "LoadCredential", run)))


def path_condition(unit: str, run: Callable) -> str:
    """The ConditionPathExists= of `unit`; everything systemd says, where its only condition is another."""
    answer = bus_property(unit, "Unit", "Conditions", run)
    found = re.fullmatch(r'a\(sbbsi\) 1 "ConditionPathExists" false (true|false) "([^"]*)" -?[0-9]+', answer.strip())
    return f"{'!' if found[1] == 'true' else ''}{found[2]}" if found else answer


def file_of(unit: str) -> str:
    """The file that declares `unit`: that of its template, whose instance may be the name of a unit itself."""
    return re.sub(r"@.*\.", "@.", unit)


def check_loaded(units: list[str], declared: dict[str, Lines], ignored: frozenset[str], run: Callable = run) -> list[str]:
    violations = []
    for unit in units or [name.replace("@.", "@check.") for name in declared]:
        file = file_of(unit)
        if file not in declared:
            violations.append(f"units: {unit} is not declared")
            continue
        # --all, for the properties that are empty.
        text = run(["systemctl", "show", "--all", "--", unit]).stdout
        show: dict[str, str] = {}
        for name, value in (line.split("=", 1) for line in text.splitlines() if "=" in line):
            # A property of several values has a line for each.
            show[name] = f"{show[name]}\n{value}" if name in show else value
        if ("Service", "LoadCredential") in declared[file]:
            show["LoadCredential"] = load_credential(unit, run)
        if ("Unit", "ConditionPathExists") in declared[file]:
            show["ConditionPathExists"] = path_condition(unit, run)
        violations.extend(loaded_violations(unit, declared[file], show, ignored))
        print(f"INFO {unit}: {sum(map(len, declared[file].values()))} declared lines")
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--security", action="store_true", help="also bound the exposure systemd-analyze gives")
    parser.add_argument("--loaded", nargs="*", metavar="UNIT", help="check what systemd loaded, not the files")
    parser.add_argument("--except", dest="ignored", action="append", default=[], metavar="KEY")
    args = parser.parse_args(argv)

    config = tomllib.loads(PROFILES_FILE.read_text(encoding="utf-8"))
    declarations = load(config)
    if args.loaded is not None:
        violations = [*declarations.violations, *check_loaded(args.loaded, declarations.units, frozenset(args.ignored))]
    else:
        violations = [
            *check(
                UNITS_DIR,
                config,
                ARCHITECTURE.read_text(encoding="utf-8"),
                reference_lines(REFERENCE_FILE.read_text(encoding="utf-8")),
            ),
            *check_packaging(PACKAGING_DIR),
        ]
    if args.security:
        services = [name for name in declarations.units if name.endswith(".service")]
        violations.extend(check_security(UNITS_DIR, services))
    for violation in violations:
        print(violation)
    if violations:
        return 1
    print(f"unit profile check passed: {len(declarations.units)} units")
    return 0


if __name__ == "__main__":
    sys.exit(main())
