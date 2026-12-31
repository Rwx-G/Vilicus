"""Tests for ci/build_package.py and the maintainer scripts of packaging/debian/ (Story 5.7). What the package
does on a host is for the release gates.

Run from the repository root: python3 -m unittest discover -s ci
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock

import build_package as bp
import check_packaging as cp

SCRIPTS = {name: (bp.DEBIAN / name).read_text(encoding="utf-8") for name in bp.MAINTAINER_SCRIPTS}
UNITS = {path.name: path.read_text(encoding="utf-8") for path in (bp.PACKAGING / "systemd").iterdir()}
ARTEFACTS = bp.load(cp.ARTEFACTS_FILE)


def commands(script: str) -> str:
    """The script without its comments and what it says, its long lines joined."""
    text = script.replace("\\\n", " ")
    return "\n".join(line for line in text.splitlines() if not re.match(r"\s*(#|echo )", line))


class ContentsTest(unittest.TestCase):
    def test_every_file_of_packaging_is_installed_or_makes_the_package(self) -> None:
        sources = {entry.source for entry in bp.CONTENTS} | {bp.DEBIAN / name for name in ("control", *SCRIPTS)}
        self.assertEqual({path for path in bp.PACKAGING.rglob("*") if path.is_file()} - sources, set())

    def test_every_release_artefact_has_its_place(self) -> None:
        destinations = [entry.destination for entry in bp.contents(Path("built"), ARTEFACTS)]
        self.assertEqual(len(destinations), len(set(destinations)))
        for place in bp.EXECUTABLES.values():
            self.assertIn(place, destinations)
        with self.assertRaisesRegex(SystemExit, "the release artefacts are"):
            bp.contents(Path("built"), {"artefact": {"other": {"package": "other", "binary": "other"}}})

    def test_the_settings_of_the_operator_are_kept_by_dpkg(self) -> None:
        for entry in bp.CONTENTS:
            self.assertEqual(entry.is_settings, entry.destination.startswith("etc/"), entry.destination)

    def test_a_field_nothing_fills_fails(self) -> None:
        self.assertEqual(bp.control_file("Version: @VERSION@\n", {"VERSION": "1"}), "Version: 1\n")
        with self.assertRaises(SystemExit):
            bp.control_file("Version: @VERSION@\n", {})


class MaintainerScriptsTest(unittest.TestCase):
    def test_each_stops_at_its_first_error(self) -> None:
        for name, script in SCRIPTS.items():
            with self.subTest(name):
                self.assertTrue(script.startswith("#!/bin/sh\n"))
                self.assertIn("\nset -e\n", script)

    def test_only_the_target_is_started_and_stopped(self) -> None:
        """AC7. chrony is not of Vilicus (AC8). A purge ends what systemd kept of units that are gone. The check of the
        swap starts nothing else: it is asked for its verdict, which the installation tells (Story 11.4)."""
        acts = []
        for script in SCRIPTS.values():
            script = re.sub(r"\$\(systemctl list-units .*? --state=not-found [^)]*\)", "", script)
            acts += re.findall(r"(deb-systemd-invoke|systemctl)( --system)? ([a-z-]+)([^>|\n]*)", commands(script))
        units = {(verb, re.sub(r" 2$", "", unit).strip()) for _, _, verb, unit in acts}
        self.assertEqual(
            units,
            {
                ("daemon-reload", ""),
                ("restart", "chrony.service"),
                ("start", "vilicus.target"),
                ("start", "vilicus-swap.service"),
                ("stop", "vilicus.target"),
                ("stop", '"$unit"'),
                ("reset-failed", '"$unit"'),
            },
        )

    def test_the_units_that_have_something_to_run_are_enabled(self) -> None:
        installable = {name for name, text in UNITS.items() if "\n[Install]\n" in text}
        loop = re.search(r"for unit in (.*); do", commands(SCRIPTS["postinst"]))
        self.assertEqual(set(loop.group(1).split()), installable)
        purged = re.search(r"deb-systemd-helper purge (.*) >", commands(SCRIPTS["postrm"]))
        self.assertEqual(set(purged.group(1).split()), installable)

    CHANGES = r"\brm\b|\brmdir\b|\bmv\b|\bcp\b|\bfind\b|-R|--recursive|userdel|groupdel|deluser"

    def test_nothing_of_the_household_is_removed_or_changed_unconfirmed(self) -> None:
        """AC3, AC4 and AC11. The gates compare the files."""
        unconfirmed, question, confirmed = SCRIPTS["postrm"].partition("\nif ! confirmed; then\n")
        self.assertTrue(question)
        for name, script in {**SCRIPTS, "postrm": unconfirmed}.items():
            with self.subTest(name):
                # The copy of the settings, which a purge would lose.
                script = script.replace("cp --preserve --remove-destination --no-target-directory $settings $settings.kept", "")
                self.assertNotRegex(commands(script), self.CHANGES)
        self.assertRegex(commands(confirmed), self.CHANGES)

    def test_no_command_that_goes_through_a_mount_is_given_to_the_operator(self) -> None:
        """AC11. `rm` empties what is bind mounted in a directory, with --one-file-system too."""
        readme = (bp.PACKAGING / "README.md").read_text(encoding="utf-8")
        said = "\n".join(line for line in SCRIPTS["postrm"].splitlines() if "echo " in line)
        for text in (readme, said):
            self.assertNotRegex(text, r"\brm -")

    def test_a_purge_knows_every_user_of_the_package(self) -> None:
        made = re.findall(r"^u!? (\S+)", (bp.PACKAGING / "sysusers.d" / "vilicus.conf").read_text(encoding="utf-8"), re.MULTILINE)
        self.assertEqual(re.search(r'^users="(.*)"$', SCRIPTS["postrm"], re.MULTILINE).group(1).split(), made)

    @unittest.skipUnless(shutil.which("sh"), "sh is needed")
    def test_each_is_a_script(self) -> None:
        for name, script in SCRIPTS.items():
            with self.subTest(name):
                subprocess.run(["sh", "-n"], input=script.encode(), check=True)


@unittest.skipUnless(shutil.which("dpkg-deb") and shutil.which("dpkg-shlibdeps"), "dpkg-dev is needed")
class BuildTest(unittest.TestCase):
    """The package itself, around an executable of the host."""

    def build(self, root: Path, date: str = "1700000000") -> Path:
        built = root / "built"
        built.mkdir(exist_ok=True)
        for name in bp.EXECUTABLES:
            shutil.copyfile("/usr/bin/env", built / name)
        with mock.patch.dict(bp.os.environ, {"SOURCE_DATE_EPOCH": date}):
            return bp.build(built, root / "out")

    def test_the_package_holds_what_was_named_and_passes_its_check(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            package = self.build(Path(temp))
            architecture, tree = cp.open_package(package)
            self.assertEqual(cp.check_package(architecture, tree, set(), {}), [])
            files = {member.name.removeprefix("./"): member.mode for member in tree.getmembers() if member.isfile()}
            entries = bp.contents(Path(temp) / "built", ARTEFACTS)
            self.assertEqual(files, {entry.destination: entry.mode for entry in entries})
            fields = subprocess.run(["dpkg-deb", "--field", package], check=True, capture_output=True, text=True).stdout
            self.assertIn(f"Version: {bp.version()}\n", fields)
            for needed in ("libc6", "ca-certificates", "chrony", "systemd (>= 257)"):
                self.assertRegex(fields, rf"Depends: .*{re.escape(needed)}")
            conffiles = subprocess.run(["dpkg-deb", "--info", package, "conffiles"], check=True, capture_output=True, text=True).stdout
            self.assertEqual(conffiles.split(), [f"/{entry.destination}" for entry in entries if entry.is_settings])

    def test_a_package_that_is_not_the_list_fails(self) -> None:
        """Each of these was once let through: the other check knows what may never be there, not what should."""
        def adds(tree: Path) -> None:
            shutil.copyfile("/usr/bin/env", tree / "usr/bin/extra")

        def edits(name: str, old: str, new: str) -> Callable[[Path], None]:
            def edit(tree: Path) -> None:
                text = (tree / name).read_text(encoding="utf-8")
                self.assertIn(old, text)
                (tree / name).write_text(text.replace(old, new), encoding="utf-8")
            return edit

        def triggers(tree: Path) -> None:
            (tree / "DEBIAN/triggers").write_text("interest-noawait /etc\n", encoding="utf-8")

        audit = "usr/lib/systemd/system/vilicus-audit.service"
        cases: dict[str, tuple[Callable[[Path], object], str]] = {
            "a file more": (adds, "usr/bin/extra is not in the list"),
            "a file less": (lambda tree: (tree / audit).unlink(), f"{audit} of the list is not in"),
            "another user": (edits(audit, "User=vilicus-audit", "User=vilicus-core"), f"{audit} is not as in the list"),
            "another executable": (lambda tree: shutil.copyfile("/usr/bin/true", tree / "usr/bin/vilicus"), "usr/bin/vilicus is not as"),
            "another mode": (lambda tree: (tree / audit).chmod(0o600), f"{audit} is not as in the list"),
            "a script": (edits("DEBIAN/postinst", "set -e", "set -e; rm -r /var/lib/vilicus"), "control file postinst is not as"),
            "a script more": (triggers, "control file triggers is not in the list"),
            "a setting dpkg forgets": (edits("DEBIAN/conffiles", "/etc/vilicus/vilicus.toml\n", ""), "control file conffiles is not as"),
            "a field": (edits("DEBIAN/control", "Maintainer: ", "Essential: yes\nMaintainer: "), "the control file is not that"),
        }
        with tempfile.TemporaryDirectory() as temp:
            package = self.build(Path(temp))
            self.assertEqual(bp.check_built(package, Path(temp) / "built"), [])
            for label, (change, expected) in cases.items():
                with self.subTest(label):
                    tree, changed = Path(temp) / label, Path(temp) / f"{label}.deb"
                    subprocess.run(["dpkg-deb", "--raw-extract", package, tree], check=True)
                    change(tree)
                    command = ["dpkg-deb", "--root-owner-group", "--build", tree, changed]
                    subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
                    violations = bp.check_built(changed, Path(temp) / "built")
                    self.assertEqual(len(violations), 1, violations)
                    self.assertIn(expected, violations[0])

    def test_the_same_sources_give_the_same_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as one, tempfile.TemporaryDirectory() as other:
            first = self.build(Path(one)).read_bytes()
            self.assertEqual(first, self.build(Path(other)).read_bytes())
            self.assertNotEqual(first, self.build(Path(other), "1700000001").read_bytes())

    def test_an_older_package_does_not_stay_beside(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            old = Path(temp) / "out" / "vilicus_0_amd64.deb"
            old.parent.mkdir()
            old.touch()
            package = self.build(Path(temp))
            self.assertEqual(list(old.parent.iterdir()), [package])


if __name__ == "__main__":
    unittest.main()
