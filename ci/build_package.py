#!/usr/bin/env python3
"""Builds the Debian package (doc/prd.md FR-1, FR-109; D170; Story 5.7).

  build_package.py --executables DIR --out DIR

puts what CONTENTS and the artefacts of ci/release_artefacts.toml name into a tree, has dpkg-shlibdeps find the
libraries the executables need, and dpkg-deb write `vilicus_<version>_amd64.deb`. Both come with dpkg-dev,
which the pinned build image holds; nothing else is used. The maintainer scripts are the files of
packaging/debian/.

The executables come from a release build of cargo (`ci/release_gates.py build` makes both). The same
executables and SOURCE_DATE_EPOCH, the time of the last commit unless it is set, give the same bytes.

It must run on Linux, with the libraries of the host the package is for: the build image is Debian 13.
Standard library only, Python 3.11 or later.
"""

from __future__ import annotations

import sys

if sys.version_info < (3, 11):
    sys.exit(f"ci/build_package.py needs Python 3.11 or later (tomllib); this is {sys.version.split()[0]}")

import argparse
import io
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

import check_packaging as cp
import check_workspace as cw

PACKAGING = cw.REPO_ROOT / "packaging"
DEBIAN = PACKAGING / "debian"
ARCHITECTURE = "amd64"
MAINTAINER_SCRIPTS = ("postinst", "prerm", "postrm")
SIGN = "@"


@dataclass(frozen=True)
class Entry:
    source: Path
    # Without the first slash.
    destination: str
    mode: int = 0o644
    # Whether dpkg keeps the operator's changes to it.
    is_settings: bool = False


DOCUMENTS = "usr/share/doc/vilicus"
CONTENTS = (
    *(Entry(path, f"usr/lib/systemd/system/{path.name}") for path in sorted((PACKAGING / "systemd").iterdir())),
    Entry(PACKAGING / "sysusers.d" / "vilicus.conf", "usr/lib/sysusers.d/vilicus.conf"),
    Entry(PACKAGING / "tmpfiles.d" / "vilicus.conf", "usr/lib/tmpfiles.d/vilicus.conf"),
    Entry(PACKAGING / "lib" / "clock-check", "usr/lib/vilicus/clock-check", 0o755),
    Entry(PACKAGING / "chrony" / "vilicus.conf", "etc/chrony/conf.d/vilicus.conf", is_settings=True),
    Entry(PACKAGING / "etc" / "vilicus.toml", "etc/vilicus/vilicus.toml", is_settings=True),
    Entry(PACKAGING / "README.md", f"{DOCUMENTS}/README.md"),
    Entry(PACKAGING / "examples" / "audit-sink.py", f"{DOCUMENTS}/examples/audit-sink.py"),
    Entry(DEBIAN / "copyright", f"{DOCUMENTS}/copyright"),
    Entry(cw.REPO_ROOT / "crates/vilicus-storage/sqlcipher/LICENSE.md", f"{DOCUMENTS}/LICENSE.SQLCipher.md"),
    Entry(cw.REPO_ROOT / "crates/vilicus-storage/sqlcipher/SQLITE_LICENSE.md", f"{DOCUMENTS}/LICENSE.SQLite.md"),
    Entry(cw.REPO_ROOT / "crates/vilicus-core/wordlists/LICENSE-ZXCVBN.txt", f"{DOCUMENTS}/LICENSE.zxcvbn.txt"),
    Entry(cw.REPO_ROOT / "web/LICENSE-LIT.txt", f"{DOCUMENTS}/LICENSE.Lit.txt"),
)
# Where each executable of ci/release_artefacts.toml goes.
EXECUTABLES = {"vilicus": "usr/bin/vilicus", "vilicus-units": "usr/lib/vilicus/vilicus-units"}


def load(path: Path) -> dict:
    return tomllib.loads(path.read_text(encoding="utf-8"))


def version() -> str:
    return load(cw.REPO_ROOT / "Cargo.toml")["workspace"]["package"]["version"]


def contents(executables: Path, artefacts: dict) -> list[Entry]:
    """Everything the package installs. An artefact without a place, or a place without one, fails."""
    binaries = {artefact.binary for artefact in cp.load_artefacts(artefacts)}
    if binaries != set(EXECUTABLES):
        raise SystemExit(f"error: the release artefacts are {sorted(binaries)}, and the package places {sorted(EXECUTABLES)}")
    placed = [Entry(executables / binary, place, 0o755) for binary, place in EXECUTABLES.items()]
    return sorted([*placed, *CONTENTS], key=lambda entry: entry.destination)


def stage(entries: list[Entry], root: Path) -> None:
    """Writes the tree of the package, each directory for everybody to read."""
    for entry in entries:
        target = root / entry.destination
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(entry.source, target)
        target.chmod(entry.mode)
    for directory in (path for path in root.rglob("*") if path.is_dir()):
        directory.chmod(0o755)
    root.chmod(0o755)


def shared_libraries(executables: list[Path]) -> str:
    """The Debian packages of the libraries the executables link, as dpkg-shlibdeps finds them."""
    with tempfile.TemporaryDirectory() as directory:
        # It reads the architecture there.
        control = Path(directory) / "debian" / "control"
        control.parent.mkdir()
        control.write_text(f"Source: vilicus\n\nPackage: vilicus\nArchitecture: {ARCHITECTURE}\n", encoding="utf-8")
        command = ["dpkg-shlibdeps", "-O", *(f"-e{path.resolve()}" for path in executables)]
        said = subprocess.run(command, cwd=directory, check=True, stdout=subprocess.PIPE, text=True).stdout
    name, _, found = said.strip().partition("=")
    if name != "shlibs:Depends" or not found:
        raise SystemExit(f"error: dpkg-shlibdeps found no library: {said!r}")
    return found


def control_file(template: str, values: dict[str, str]) -> str:
    for name, value in values.items():
        template = template.replace(f"{SIGN}{name}{SIGN}", value)
    if SIGN in template:
        raise SystemExit("error: packaging/debian/control has a field nothing fills")
    return template


def stage_control(entries: list[Entry], root: Path, libraries: str) -> None:
    directory = root / "DEBIAN"
    directory.mkdir()
    directory.chmod(0o755)
    values = {
        "VERSION": version(),
        "ARCHITECTURE": ARCHITECTURE,
        # In kibibytes, each file rounded up.
        "INSTALLED_SIZE": str(sum(-(-entry.source.stat().st_size // 1024) for entry in entries)),
        "SHLIBS": libraries,
    }
    files = {
        "control": control_file((DEBIAN / "control").read_text(encoding="utf-8"), values),
        "conffiles": "".join(f"/{entry.destination}\n" for entry in entries if entry.is_settings),
        **{name: (DEBIAN / name).read_text(encoding="utf-8") for name in MAINTAINER_SCRIPTS},
    }
    for name, text in files.items():
        path = directory / name
        path.write_text(text, encoding="utf-8", newline="\n")
        path.chmod(0o755 if name in MAINTAINER_SCRIPTS else 0o644)


def source_date() -> int:
    given = os.environ.get("SOURCE_DATE_EPOCH")
    if given:
        return int(given)
    command = ["git", "log", "-1", "--format=%ct"]
    return int(subprocess.run(command, cwd=cw.REPO_ROOT, check=True, stdout=subprocess.PIPE, text=True).stdout)


def build(executables: Path, out: Path) -> Path:
    date = source_date()
    entries = contents(executables, load(cp.ARTEFACTS_FILE))
    out.mkdir(parents=True, exist_ok=True)
    # One package lies there, never one of an earlier version beside it.
    for old in out.glob("*.deb"):
        old.unlink()
    package = out / f"vilicus_{version()}_{ARCHITECTURE}.deb"
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory) / "root"
        root.mkdir()
        stage(entries, root)
        stage_control(entries, root, shared_libraries([root / place for place in EXECUTABLES.values()]))
        for path in [root, *root.rglob("*")]:
            os.utime(path, (date, date))
        subprocess.run(
            ["dpkg-deb", "--root-owner-group", "--build", str(root), str(package)],
            env={**os.environ, "SOURCE_DATE_EPOCH": str(date)},
            check=True,
        )
    return package


def check_built(package: Path, executables: Path) -> list[str]:
    """Where the package is not what the list gives: each path, its mode and its bytes, the scripts dpkg runs as root
    and the other files it reads included. The libraries in `Depends` are for dpkg-shlibdeps to say."""
    libraries = "<libraries>"

    def parts(option: str) -> dict[str, tuple[int, bytes | None]]:
        written = subprocess.run(["dpkg-deb", option, str(package)], check=True, stdout=subprocess.PIPE).stdout
        with tarfile.open(fileobj=io.BytesIO(written)) as tree:
            return {
                str(PurePosixPath(member.name)): (member.mode, tree.extractfile(member).read() if member.isfile() else None)
                for member in tree.getmembers()
            }

    def staged(top: Path, paths: list[Path]) -> dict[str, tuple[int, bytes | None]]:
        return {
            path.relative_to(top).as_posix(): (path.stat().st_mode & 0o7777, path.read_bytes() if path.is_file() else None)
            for path in paths
        }

    violations = []

    def compare(what: str, found: dict, listed: dict) -> None:
        for path in sorted({*found, *listed}):
            if path not in listed:
                violations.append(f"packaging: {what}{path} is not in the list of the package")
            elif path not in found:
                violations.append(f"packaging: {what}{path} of the list is not in the package")
            elif found[path] != listed[path]:
                violations.append(f"packaging: {what}{path} is not as in the list: another mode or content")

    entries = contents(executables, load(cp.ARTEFACTS_FILE))
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory) / "root"
        root.mkdir()
        stage(entries, root)
        files = staged(root, [root, *root.rglob("*")])
        stage_control(entries, root, libraries)
        control = root / "DEBIAN"
        scripts = staged(control, [control, *control.rglob("*")])
    compare("", parts("--fsys-tarfile"), files)
    read = parts("--ctrl-tarfile")
    mode, fields = scripts.pop("control")
    wanted = re.escape(fields.decode()).replace(re.escape(libraries), r"[^\n]+")
    given = read.pop("control", (None, b""))
    if given[0] != mode or not re.fullmatch(wanted, given[1].decode()):
        violations.append("packaging: the control file is not that of the list")
    compare("the control file ", read, scripts)
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--executables", type=Path, required=True, help="where cargo wrote the release executables")
    parser.add_argument("--out", type=Path, required=True, help="the directory that gets the package, and holds no other")
    args = parser.parse_args(argv)
    print(build(args.executables, args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
