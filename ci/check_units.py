#!/usr/bin/env python3
"""Sandbox profile check of the unit files (doc/architecture.md section 4; FR-2, D18, D125, D166; Story 5.4).

ci/unit_profiles.toml declares every unit file the package ships, line by line. Without an option, this
check fails when

- a file under packaging/systemd/ is not declared, a declared one is missing, or anything there is no unit
  file, a directory of drop-ins included;
- a unit file lacks a declared line, holds another value for it, or holds a line that is not declared;
- anything under packaging/ is a drop-in of a unit or a polkit rule, wherever it lies;
- a declaration breaks a rule (`rule_violations`). A service has each line of the profile the spike of E10
  measured, but for the departures named here; every other key is refused unless a rule allows its value; and
  no key is repeated or emptied. So a weaker declaration does not pass by being declared, except in the keys
  of `UNJUDGED_KEYS`, the numbers of `MemoryMax=` and `TasksMax=`, the command of `ExecStart=` within its two
  directories, and `Description=`, which only the review of a change judges.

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
UNIT_FILE = re.compile(r"vilicus-[a-z-]+@?\.(service|socket)|vilicus\.target")
# Any text: it grants nothing. crates/vilicus/tests/units.rs checks what it says of a role not built.
FREE_KEYS = {("Unit", "Description")}
UNIT_KEYS = frozenset({"lines", "profile", "replaces"})
PROFILE_KEYS = frozenset({"lines", "extends"})

# The highest exposure of `systemd-analyze security` (PRD assumption), in tenths as its option takes it.
MAX_EXPOSURE_TENTHS = 20

CORE = "vilicus-core.service"
HELPER = "vilicus-units@.service"
HELPER_SOCKET = "vilicus-units.socket"
EGRESS = "vilicus-egress.service"
AUDIT = "vilicus-audit.service"
CLOCK_WAIT = "vilicus-clock-wait.service"
TARGET = "vilicus.target"
TEMPLATES = frozenset({"vilicus-ai@.service", "vilicus-plugin@.service"})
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
    # LoadCredential= is for the services that own a secret, and names it.
    return [(match.group(1), match.group(2) or None) for match in found if match and match.group(1) != "LoadCredential"]


def reference_lines(template: str) -> Lines:
    """The fixed profile measured by the spike of E10 (D125), less what each unit sets for itself."""
    block = parse(template.partition("# Fixed profile")[2].partition("\n")[2], "Service")
    return {key: values for key, values in block.items() if key[1] not in SET_BY_EACH_UNIT}


# Lines of the reference that a rule of their own judges.
SET_BY_EACH_UNIT = frozenset({"TemporaryFileSystem", "BindPaths", "PrivateUsers", "MemoryMax", "TasksMax"})
# The units that depart from the reference, and to what.
DEPARTURES = {
    (EGRESS, "PrivateNetwork"): ["no"],
    (EGRESS, "RestrictAddressFamilies"): ["AF_UNIX AF_INET AF_INET6"],
    (HELPER, "UMask"): ["0777"],
    (HELPER, "SystemCallFilter"): [
        "@system-service",
        "~@privileged @resources @aio",
        "~io_uring_setup io_uring_enter io_uring_register",
    ],
}

# An empty value empties these on purpose. Everywhere else it takes back what an earlier line gave.
EMPTY_KEYS = frozenset({"CapabilityBoundingSet", "AmbientCapabilities"})
# The one key whose lines add up here. Of any other a second line replaces the first or adds to it unseen.
REPEATED_KEYS = frozenset({"SystemCallFilter"})
# Keys a rule cannot judge, or that only take something away: a person reads them in the review.
UNJUDGED_KEYS = frozenset(
    "Type RemainAfterExit Restart RestartSec RestartSteps RestartMaxDelaySec TimeoutStartSec TimeoutStopSec "
    "WatchdogSec RuntimeMaxSec InaccessiblePaths LimitNOFILE".split()
)
UNIT_NAMES = r"(vilicus(-[a-z-]+@?)?\.(service|socket|target)|chrony\.service|time-sync\.target)"
HELPER_SOCKET_LINES = {
    "ListenStream": "/run/vilicus/units/units.sock",
    "DirectoryMode": "0755",
    "SocketUser": "vilicus-core",
    "SocketMode": "0600",
    "RemoveOnStop": "yes",
    "Accept": "yes",
}
HELPER_SOCKET_BOUNDS = frozenset(
    "Backlog MaxConnections PollLimitIntervalSec PollLimitBurst TriggerLimitIntervalSec TriggerLimitBurst".split()
)


def may_hold(name: str, key: str, value: str) -> bool:
    """Whether the service `name` may have `value` for `key`, one the reference does not hold. A key without a
    rule is refused, so a new one comes with its rule."""
    each = value.split()
    template = name in TEMPLATES

    def all_match(pattern: str) -> bool:
        return bool(each) and all(re.fullmatch(pattern, one) for one in each)

    match key:
        case "ExecStart":
            # A `+` or a `!` has systemd run the command outside the sandbox.
            return re.match(r"-?/usr/(bin|lib/vilicus)/", value) is not None
        case "User" | "Group":
            if template:
                return key == "User" and re.fullmatch(r"v[ap]-%i", value) is not None
            # systemd obeys root alone on its private socket (D166).
            return name != HELPER and re.fullmatch(r"vilicus-[a-z]+" if name != CLOCK_WAIT else "_chrony", value) is not None
        case "DynamicUser":
            return template and value == "yes"
        case "PrivateUsers":
            # The Core and those that will check a peer need the real users (D125).
            return name not in (CORE, HELPER) and value == "yes"
        case "MemoryMax":
            return re.fullmatch(r"[1-9][0-9]*M", value) is not None
        case "TasksMax":
            return re.fullmatch(r"[1-9][0-9]*", value) is not None
        case "MemorySwapMax":
            return value == "0"
        case "LimitMEMLOCK":
            # Its value is computed by crates/vilicus-core/src/process/unit_file.rs.
            return name == CORE
        case "KeyringMode":
            return value == "private"
        case "NoExecPaths":
            return value == "/"
        case "PrivateMounts":
            return value == "yes"
        case "ExecPaths":
            return value == "/usr" if template else all_match(r"/usr/lib|/usr/bin/[a-z]+")
        case "TemporaryFileSystem":
            return each[:1] == ["/run:ro"] and all_match(r"/[a-z]+:ro")
        case "ReadWritePaths":
            return not template and all_match(r"/var/lib/vilicus(/[a-z]+)?")
        case "BindPaths":
            if template:
                return value == "/run/vilicus/core/peer/%n:/run/vilicus/peer"
            return value == "/run/chrony" if name == CLOCK_WAIT else all_match(r"/run/vilicus/[a-z]+")
        case "BindReadOnlyPaths":
            if name == HELPER:
                return value == "/run/systemd/private /run/systemd/system /run/vilicus/units"
            return not template and all_match(r"/run/vilicus|/run/systemd/notify")
        case "RuntimeDirectory":
            return not template and all_match(r"vilicus/[a-z]+")
        case "RuntimeDirectoryMode":
            return value == "0700"
        case "RuntimeDirectoryPreserve":
            return value == "yes"
        case "ImportCredential":
            return name == CORE and value == "vilicus.instance-key:instance-key"
        case "LoadCredential":
            return template and value == f"secret:{name.removesuffix('@.service')}.%i"
        case "StandardInput" | "StandardOutput" | "StandardError":
            return name == HELPER and value == {"StandardInput": "socket", "StandardOutput": "null", "StandardError": "journal"}[key]
    return key in UNJUDGED_KEYS


def unit_section_may_hold(name: str, key: str, value: str) -> bool:
    """The same for [Unit] and [Install], of every kind of unit."""
    each = value.split()
    match key:
        case "Wants" | "PartOf" | "Requisite" | "After" | "Before":
            # A template that wants or requires a unit has its start start that unit too.
            return (key != "Wants" or name not in TEMPLATES) and bool(each) and all(re.fullmatch(UNIT_NAMES, one) for one in each)
        case "CollectMode":
            return value == "inactive-or-failed"
        case "StartLimitIntervalSec":
            return value == "0"
        case "WantedBy":
            return value == ("multi-user.target" if name == TARGET else TARGET)
    return False


def rule_violations(name: str, lines: Lines, documented: list[tuple[str, str | None]], reference: Lines) -> list[str]:
    """The rules `lines`, those of the unit `name`, break."""

    def values(key: str, section: str = "Service") -> list[str]:
        return lines.get((section, key), [])

    broken = []

    def rule(holds: bool, text: str) -> None:
        if not holds:
            broken.append(f"units: {name}: {text}")

    service = name.endswith(".service")
    expected = {key: DEPARTURES.get((name, key[1]), found) for key, found in reference.items()} if service else {}
    for key, found in expected.items():
        rule(lines.get(key) == found, f"{key[1]}= is not that of the measured profile, {found} (D125)")
    for (section, key), found in lines.items():
        rule(len(found) == 1 or key in REPEATED_KEYS, f"{key}= has {len(found)} lines, of which systemd may keep the last")
        rule(all(found) or key in EMPTY_KEYS, f"{key}= is given an empty value, which takes back what is before it")
        if (section, key) in expected or (section, key) in FREE_KEYS:
            continue
        for value in found:
            if section in ("Unit", "Install"):
                holds = unit_section_may_hold(name, key, value)
            elif section == "Service":
                holds = service and may_hold(name, key, value)
            elif name == HELPER_SOCKET:
                holds = section == "Socket" and (HELPER_SOCKET_LINES.get(key) == value or (key in HELPER_SOCKET_BOUNDS and value.removesuffix("s").isdigit()))
            else:
                # The loopback alone until Story 7.1.
                holds = section == "Socket" and (key, value) == ("ListenStream", "127.0.0.1:443")
            rule(holds, f"no rule allows [{section}] {key}={value}")
    if name == HELPER_SOCKET:
        for key in (*HELPER_SOCKET_LINES, *sorted(HELPER_SOCKET_BOUNDS)):
            rule(values(key, "Socket") != [], f"lacks {key}=")
    if name not in (*TEMPLATES, TARGET, HELPER, CLOCK_WAIT):
        rule(
            values("PartOf", "Unit") == [TARGET]
            and values("WantedBy", "Install") == [TARGET]
            and TARGET in " ".join(values("After", "Unit")).split(),
            f"is not started and stopped with {TARGET}, which waits for its end (AD-17)",
        )
    if not service:
        return broken

    for key, value in documented:
        rule(values(key) != [] and (value is None or value in values(key)), f"lacks {key}={value or ''} of doc/architecture.md section 4")
    for key in ("ExecStart", "NoExecPaths", "ExecPaths", "TemporaryFileSystem", "MemoryMax", "TasksMax", "MemorySwapMax", "KeyringMode"):
        rule(values(key) != [], f"lacks {key}=")
    if name in TEMPLATES:
        rule(values("DynamicUser") == ["yes"], "is a template without DynamicUser=yes (AD-24)")
        rule(values("User") != [], "gives its instances one user")
        rule(values("PrivateUsers") == ["yes"] and values("BindPaths") != [], "is not under the default template profile (D125)")
        rule(values("Requisite", "Unit") == [CORE] and CORE in " ".join(values("After", "Unit")).split(), "does not depend on a Core that runs")
    elif name != HELPER:
        rule(values("User") != [], "has no static user of its own (AD-24)")
        rule(values("Group") in ([], values("User")), "has the group of another user")
    if name == CORE:
        after = " ".join(values("After", "Unit")).split()
        rule(AUDIT in after, "does not stop before the audit writer (AD-17)")
        rule("time-sync.target" in after, "does not wait for the clock (AD-30)")
        rule(values("LimitMEMLOCK") != [], "lacks LimitMEMLOCK= (D131)")
    if name in (CORE, AUDIT):
        rule(values("StartLimitIntervalSec", "Unit") == ["0"] and values("Restart") == ["on-failure"], "stays down after a few failures")
    return broken


def flood_violations(units: dict[str, Lines]) -> list[str]:
    """The limits of the helper's socket: systemd must never close a connection itself, nor stop the socket for
    good (D166). So more may be open than the poll limit lets in while the longest instance lives."""
    socket, helper = units.get(HELPER_SOCKET), units.get(HELPER)
    if socket is None or helper is None:
        return ["units: the helper or its socket is not declared"]
    try:
        bound = {key: float(socket["Socket", key][0].removesuffix("s")) for key in HELPER_SOCKET_BOUNDS}
        life = sum(float(helper["Service", key][0]) for key in ("RuntimeMaxSec", "TimeoutStopSec"))
        most = bound["PollLimitBurst"] * (2 + life // bound["PollLimitIntervalSec"])
        triggers = bound["PollLimitBurst"] * (2 + bound["TriggerLimitIntervalSec"] // bound["PollLimitIntervalSec"])
    except (KeyError, ValueError, ZeroDivisionError) as error:
        return [f"units: {HELPER_SOCKET}: no usable limits: {error!r}"]
    violations = []
    if bound["MaxConnections"] <= most:
        violations.append(f"units: {HELPER_SOCKET}: MaxConnections= is not above the {most:.0f} that can be open")
    if bound["TriggerLimitBurst"] <= triggers:
        violations.append(f"units: {HELPER_SOCKET}: TriggerLimitBurst= is not above the {triggers:.0f} that can come")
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
    return [*declarations.violations, *rules, *users_violations(declarations.units), *flood_violations(declarations.units), *check_files(directory, declarations.units)]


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
GROWING = frozenset({"After", "Before", "Wants"})
# Sets, which systemd prints in an order of its own.
UNORDERED = frozenset({"IPAddressDeny", "RestrictAddressFamilies"})


def seconds(text: str) -> float:
    if text == "infinity":
        return math.inf
    if text.isdigit():
        return int(text)
    if not re.fullmatch(r"([0-9.]+(us|ms|s|min|h) ?)+", text):
        return math.nan
    return sum(float(number) * SECONDS[unit] for number, unit in re.findall(r"([0-9.]+)(us|ms|s|min|h)\b", text))


def shown(key: str, values: list[str]) -> tuple[str, object]:
    """The property `systemctl show` gives for the declared `key`, and its value in comparable form. That of
    WatchdogSec= is there while the unit runs only."""
    value = " ".join(values)
    if key.endswith("Sec"):
        return f"{key[:-3]}USec", seconds(value)
    if found := re.fullmatch(r"([0-9]+)([KMG])", value):
        return key, str(int(found.group(1)) << {"K": 10, "M": 20, "G": 30}[found.group(2)])
    match key:
        case "IPAddressDeny" if value == "any":
            return key, {"0.0.0.0/0", "::/0"}
        case "SystemCallErrorNumber" if value == "EPERM":
            return key, "1"
        case "BindPaths" | "BindReadOnlyPaths":
            return key, " ".join(f"{path}:rbind" if ":" in path else f"{path}:{path}:rbind" for path in value.split())
        case "ImportCredential":
            # systemd does not show the name it gives the credential.
            return key, value.partition(":")[0]
        case "ListenStream":
            return "Listen", f"{value} (Stream)"
        case "ExecStart":
            command = value.removeprefix("-")
            return "ExecStartEx", (command, "ignore-failure" if value.startswith("-") else "")
    return key, set(value.split()) if key in UNORDERED or key in GROWING else value


def loaded(key: str, text: str) -> object:
    if key.endswith("USec"):
        return seconds(text)
    if key == "ExecStartEx":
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
        name, expected = shown(key, [value.replace("%n", unit).replace("%i", instance) for value in values])
        if name not in show:
            violations.append(f"units: {unit}: systemd shows no {name}")
            continue
        actual = loaded(name, show[name])
        same = expected <= actual if key in GROWING else expected == actual
        if not same:
            violations.append(f"units: {unit}: {name} is loaded as {show[name]!r}, declared as {key}={' '.join(values)}")
    if show.get("LoadState") != "loaded" or show.get("NeedDaemonReload") != "no":
        violations.append(f"units: {unit}: not loaded, or changed on the disk since")
    if show.get("Delegate", "no") != "no":
        violations.append(f"units: {unit}: Delegate= is set")
    if show.get("DropInPaths") and not ignored:
        violations.append(f"units: {unit}: changed by {show['DropInPaths']}")
    return violations


def load_credential(unit: str, run: Callable) -> str:
    """The LoadCredential= of `unit`, which `systemctl show` does not print."""
    manager = "org.freedesktop.systemd1"
    root = "/org/freedesktop/systemd1"
    found = run(["busctl", "call", manager, root, f"{manager}.Manager", "LoadUnit", "s", unit]).stdout.split()
    path = found[1].strip('"') if len(found) == 2 else root
    answer = run(["busctl", "get-property", manager, path, f"{manager}.Service", "LoadCredential"]).stdout
    return ":".join(re.findall(r'"([^"]*)"', answer))


def check_loaded(units: list[str], declared: dict[str, Lines], ignored: frozenset[str], run: Callable = run) -> list[str]:
    violations = []
    for unit in units or [name.replace("@.", "@check.") for name in declared]:
        file = re.sub(r"@[^.]*\.", "@.", unit)
        if file not in declared:
            violations.append(f"units: {unit} is not declared")
            continue
        # --all, for the properties that are empty.
        text = run(["systemctl", "show", "--all", "--", unit]).stdout
        show = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
        if ("Service", "LoadCredential") in declared[file]:
            show["LoadCredential"] = load_credential(unit, run)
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
