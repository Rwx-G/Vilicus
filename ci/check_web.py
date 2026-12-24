#!/usr/bin/env python3
"""Supply-chain checks of the npm packages of web/ that need neither Node nor the network (Story 7.2, D179;
Story 7.3, D180).

- web/package.json asks for approved packages only (`[approved]` of ci/web_packages.toml, each with a reason),
  each at one exact version, and every approved package is asked for.
- web/package-lock.json, from which `npm ci` installs, asks for the same, and holds only packages of the npm
  registry, each with its SHA-512 and a licence of the `[licenses] allow` list of deny.toml, which is the one
  list of licences compatible with Apache-2.0 (D29).
- A locked package with an install script is named in `[install_scripts]`, with why the script is not needed, and
  every script of web/ has npm run none.

The licence is the one the registry gave when the lockfile was written. Advisories and signatures need the
network: web/check.sh asks npm for them.

Standard library only, Python 3.11 or later. Exits 1 and prints every violation when a check fails.
"""

from __future__ import annotations

import sys

if sys.version_info < (3, 11):
    sys.exit(f"ci/check_web.py needs Python 3.11 or later (tomllib); this is {sys.version.split()[0]}")

import json
import re
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
EXACT_VERSION = re.compile(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?")
SHA512 = re.compile(r"sha512-[A-Za-z0-9+/]{86}==")
REGISTRY = "https://registry.npmjs.org/"
LOCKFILE_VERSION = 3
NPM_INSTALL = re.compile(r"\bnpm (?:ci|i|install|add|update|rebuild|exec)\b|\bnpx\b")
DEPENDENCY_TABLES = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
# Fields of package.json that make npm take a package from elsewhere, or run something.
REFUSED_FIELDS = ("overrides", "bundleDependencies", "bundledDependencies", "workspaces")


def asked_for(manifest: dict) -> dict[str, str]:
    return {name: version for table in DEPENDENCY_TABLES for name, version in manifest.get(table, {}).items()}


def check_manifest(manifest: dict, approved: dict[str, str]) -> list[str]:
    asked = asked_for(manifest)
    violations = [f"package.json: {field} is not used here" for field in REFUSED_FIELDS if field in manifest]
    for name, version in sorted(asked.items()):
        if name not in approved:
            violations.append(f"package.json: {name} is not in [approved] of ci/web_packages.toml")
        if not EXACT_VERSION.fullmatch(version):
            violations.append(f"package.json: {name} is asked for as {version!r}, not at one exact version")
    for name, reason in sorted(approved.items()):
        if not isinstance(reason, str) or not reason.strip():
            violations.append(f"ci/web_packages.toml: {name} has no reason")
        if name not in asked:
            violations.append(f"ci/web_packages.toml: {name} is approved and not asked for")
    return violations


def check_lockfile(lockfile: dict, manifest: dict, licences: frozenset[str]) -> list[str]:
    if lockfile.get("lockfileVersion") != LOCKFILE_VERSION:
        return [f"package-lock.json: lockfileVersion is not {LOCKFILE_VERSION}"]
    packages = dict(lockfile.get("packages", {}))
    violations = []
    if asked_for(packages.pop("", {})) != asked_for(manifest):
        violations.append("package-lock.json: does not ask for what package.json asks for")
    for name in sorted(asked_for(manifest)):
        if f"node_modules/{name}" not in packages:
            violations.append(f"package-lock.json: {name} is not locked")
    for path, package in sorted(packages.items()):
        name = path.rpartition("node_modules/")[2]
        version = package.get("version", "")
        file = f"{name.rpartition('/')[2]}-{version}.tgz"
        if package.get("resolved") != f"{REGISTRY}{name}/-/{file}":
            violations.append(f"package-lock.json: {path} is not {name} {version} of the npm registry")
        if not SHA512.fullmatch(package.get("integrity", "")):
            violations.append(f"package-lock.json: {path} has no SHA-512")
        if package.get("license") not in licences:
            violations.append(f"package-lock.json: {path} has the licence {package.get('license')!r}, not one deny.toml allows")
    return violations


def check_install_scripts(lockfile: dict, explained: dict[str, str], scripts: dict[str, str]) -> list[str]:
    """`scripts` are the shell scripts of web/, by their paths."""
    with_script = {
        path.rpartition("node_modules/")[2]
        for path, package in lockfile.get("packages", {}).items()
        if package.get("hasInstallScript")
    }
    violations = [f"package-lock.json: {name} has an install script, and [install_scripts] does not say why it is not needed" for name in sorted(with_script - explained.keys())]
    violations += [f"ci/web_packages.toml: {name} is in [install_scripts] and has none" for name in sorted(explained.keys() - with_script)]
    violations += [f"ci/web_packages.toml: {name} has no reason" for name, reason in sorted(explained.items()) if not reason.strip()]
    for path, text in sorted(scripts.items()):
        for line in text.splitlines():
            if NPM_INSTALL.search(line) and "--ignore-scripts" not in line:
                violations.append(f"{path}: npm would run the scripts of packages: {line.strip()}")
    return violations


def main() -> int:
    web = REPO_ROOT / "web"
    manifest = json.loads((web / "package.json").read_text(encoding="utf-8"))
    lockfile = json.loads((web / "package-lock.json").read_text(encoding="utf-8"))
    packages = tomllib.loads((REPO_ROOT / "ci" / "web_packages.toml").read_text(encoding="utf-8"))
    scripts = {
        path.relative_to(REPO_ROOT).as_posix(): path.read_text(encoding="utf-8")
        for path in [*web.glob("*.sh"), *web.glob("browser/*.sh"), *web.glob("browser/Dockerfile")]
    }
    deny = tomllib.loads((REPO_ROOT / "deny.toml").read_text(encoding="utf-8"))
    violations = [
        *check_manifest(manifest, packages["approved"]),
        *check_lockfile(lockfile, manifest, frozenset(deny["licenses"]["allow"])),
        *check_install_scripts(lockfile, packages["install_scripts"], scripts),
    ]
    for violation in violations:
        print(violation, file=sys.stderr)
    if violations:
        return 1
    print(f"web/: {len(lockfile['packages']) - 1} locked packages, all of the npm registry, hashed and licensed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
