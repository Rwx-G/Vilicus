"""Tests for ci/release_gates.py: the gate declarations, the artefact of each target tag, and the
runner on a fake guest.

Run from the repository root: python3 -m unittest discover -s ci
"""

from __future__ import annotations

import copy
import io
import re
import tempfile
import tomllib
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import check_workspace as cw
import release_gates as rg
import test_check_packaging as tcp
import vm_harness

GATES = tomllib.loads(rg.GATES_FILE.read_text(encoding="utf-8"))
CORE_PATTERN = f"{vm_harness.GUEST_CORE_PATTERN_PREFIX} %P %u %g %s %t %c %h"


def gate(target: str | None, **extra: str) -> dict:
    table = {"checks": "what it checks", "command": "true", **extra}
    if target is not None:
        table["target"] = target
    return table


class FakeGuest:
    """Records what the runner does in the guest; a gate's command exits with `statuses`."""

    def __init__(self, statuses: dict[str, int] | None = None, pattern_after: str | None = None, copied: int = 0) -> None:
        self.events: list[tuple] = []
        self.statuses = statuses or {}
        self.pattern_after = pattern_after
        self.pattern_reads = 0
        self.copied = copied

    def output(self, command: str) -> str:
        self.events.append(("output", command))
        return ""

    def copy(self, paths: list[Path], destination: str) -> int:
        self.events.append(("copy", destination, [path.name for path in paths]))
        return self.copied

    def stream(self, command: str, log: Path | None) -> int:
        self.events.append(("stream", command))
        return next((status for marker, status in self.statuses.items() if marker in command), 0)

    def core_pattern(self) -> str:
        self.pattern_reads += 1
        if self.pattern_after is not None and self.pattern_reads % 2 == 0:
            return self.pattern_after
        return CORE_PATTERN


class DeclarationTest(unittest.TestCase):
    def test_repository_gates_are_well_formed_and_cover_both_targets(self) -> None:
        gates, violations = rg.load_gates(GATES)
        self.assertEqual(violations, [])
        for target in rg.TARGETS:
            with self.subTest(target=target):
                self.assertTrue(any(declared.target == target for declared in gates))

    def test_untagged_gate_fails_naming_it(self) -> None:
        config = copy.deepcopy(GATES)
        config["gate"]["untagged-gate"] = gate(None)
        gates, violations = rg.load_gates(config)
        self.assertEqual(len(violations), 1, violations)
        self.assertIn("gate untagged-gate: it has no target tag", violations[0])
        self.assertNotIn("untagged-gate", {declared.name for declared in gates})

    def test_malformed_gates_fail(self) -> None:
        cases = {
            "unknown target": ({"g": gate("vm")}, "its target is 'vm', not one of"),
            "tag under another key": ({"g": {**gate(None), "tag": "testbed"}}, "unknown key 'tag'"),
            "extra key": ({"g": gate("package", retries="5")}, "unknown key 'retries'"),
            "timeout as text": ({"g": {**gate("package"), "timeout": "60"}}, "`timeout` must be a positive whole number"),
            "zero timeout": ({"g": {**gate("package"), "timeout": 0}}, "`timeout` must be a positive whole number"),
            "boolean timeout": ({"g": {**gate("package"), "timeout": True}}, "`timeout` must be a positive whole number"),
            "without_tpm as text": ({"g": gate("package", without_tpm="yes")}, "`without_tpm` must be true or false"),
            "empty command": ({"g": gate("package", command=" ")}, "`command` must be a non-empty string"),
            "no checks": ({"g": {"target": "package", "command": "true"}}, "`checks` must be a non-empty string"),
            "bad name": ({"Bad_Name": gate("package")}, "its name must be lower case"),
            "not a table": ({"g": "package"}, "gate g is not a table"),
        }
        for label, (tables, fragment) in cases.items():
            with self.subTest(case=label):
                gates, violations = rg.load_gates({"gate": tables})
                self.assertEqual(gates, [])
                self.assertTrue(any(fragment in violation for violation in violations), violations)

    def test_no_gate_or_another_table_fails(self) -> None:
        self.assertIn("declares no [gate.<name>]", rg.load_gates({})[1][0])
        self.assertIn("unknown table 'gates'", rg.load_gates({**GATES, "gates": {}})[1][0])

    def test_untagged_gate_fails_every_command_before_anything_runs(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "gates.toml"
            path.write_text(
                rg.GATES_FILE.read_text(encoding="utf-8") + '\n[gate.untagged-gate]\nchecks = "x"\ncommand = "true"\n',
                encoding="utf-8",
            )
            for command in (["check"], ["build"], ["run", "--out", temp]):
                with self.subTest(command=command[0]):
                    output = io.StringIO()
                    with (
                        mock.patch.object(rg.vm_harness, "Guest") as guest,
                        mock.patch.object(rg.cw, "cargo_metadata") as metadata,
                        mock.patch.object(rg.subprocess, "run") as run,
                        redirect_stdout(output),
                    ):
                        status = rg.main(["--gates", str(path), *command])
                    self.assertEqual(status, 1)
                    self.assertIn("gate untagged-gate: it has no target tag", output.getvalue())
                    self.assertIn("RESULT FAIL: no gate was run", output.getvalue())
                    guest.assert_not_called()
                    metadata.assert_not_called()
                    run.assert_not_called()


class WithoutTpmTest(unittest.TestCase):
    def run_without_tpm(self, answer: str) -> tuple[int, list[str], str]:
        """`run --without-tpm` on a guest that answers `answer` when asked for a TPM: the status, and the gates that ran."""
        guest, ran, output = mock.Mock(), [], io.StringIO()
        guest.output.return_value = answer
        with (
            tempfile.TemporaryDirectory() as temp,
            mock.patch.object(rg.vm_harness, "Guest", return_value=guest),
            mock.patch.object(rg.cw, "cargo_metadata"),
            mock.patch.object(rg.cp, "check_artefacts", return_value=[]),
            mock.patch.object(rg, "artefact_files", return_value={}),
            mock.patch.object(rg, "run_gates", side_effect=lambda _, gates, *__: ran.extend(gates) or 0),
            redirect_stdout(output),
        ):
            status = rg.main(["run", "--without-tpm", "--out", temp])
        return status, [gate.name for gate in ran], output.getvalue()

    def test_only_the_gates_marked_for_it_run(self) -> None:
        marked = [name for name, table in GATES["gate"].items() if table.get("without_tpm")]
        self.assertTrue(marked)
        self.assertEqual(self.run_without_tpm("no\n")[:2], (0, marked))

    def test_the_gates_that_differ_there_are_marked(self) -> None:
        """In a guest with a TPM these two pass and leave out what they are for."""
        for script in ("host_secret", "purge"):
            tables = [table for table in GATES["gate"].values() if table["command"].endswith(f"/{script}.sh")]
            self.assertEqual([table.get("without_tpm") for table in tables], [True], script)

    def test_a_guest_with_a_tpm_is_refused(self) -> None:
        for answer in ("yes\n", ""):
            with self.subTest(answer=answer):
                status, ran, output = self.run_without_tpm(answer)
                self.assertEqual((status, ran), (1, []))
                self.assertIn("RESULT FAIL: the guest has a TPM", output)

    def test_the_ci_boots_a_guest_without_a_tpm_for_them(self) -> None:
        workflow = (cw.REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        booted = workflow.index('VM_TPM: "0"')
        self.assertIn("vm_harness.py up", workflow[booted:])
        self.assertIn("release_gates.py run --without-tpm", workflow[booted:])


class ArtefactTest(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.metadata = tcp.Metadata(Path(temp.name)).document()

    def test_each_target_names_its_artefact(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            files = rg.artefact_files(self.metadata, tcp.GRAPH, tcp.CONFIG, target)
            self.assertEqual(files["package"], [])
            package = target / rg.ARTEFACT_DIRS["package"] / "vilicus_1_amd64.deb"
            package.parent.mkdir()
            package.touch()
            files = rg.artefact_files(self.metadata, tcp.GRAPH, tcp.CONFIG, target)
        self.assertEqual(files["package"], [package])
        names = [path.name for path in files["testbed"]]
        self.assertEqual(names, tcp.cp.testbed_binaries(self.metadata, tcp.GRAPH, tcp.CONFIG))
        self.assertIn(tcp.DOUBLE, names)

    def test_each_artefact_is_built_alone_from_vendored_sources(self) -> None:
        packages = rg.artefact_packages(self.metadata, tcp.GRAPH, tcp.CONFIG)
        commands = rg.cargo_build_commands(packages)
        self.assertEqual(len(commands), len(rg.TARGETS))
        never_packaged = set(tcp.cp.never_packaged_crates(self.metadata, tcp.GRAPH, tcp.CONFIG))
        for target, command in zip(rg.TARGETS, commands):
            with self.subTest(target=target):
                self.assertEqual(command[:5], ["cargo", "build", "--frozen", "--config", str(cw.VENDORED_CONFIG_FILE)])
                # Review of Story 3.10: a workspace build unifies the features test crates enable,
                # `testing` of vilicus-core among them, into the shipped binary; each artefact is
                # built from its own packages only, with no feature flag.
                # What ships has the profile of a release; the testbed keeps the checks of a debug build.
                self.assertEqual(command[5:6] == ["--release"], target == "package")
                arguments = command[6:] if target == "package" else command[5:]
                self.assertEqual(arguments[::2], ["--package"] * len(packages[target]))
                for unified in ("--workspace", "--all", "--all-features", "--features", "-F"):
                    self.assertNotIn(unified, command)
                built = set(arguments[1::2])
                self.assertEqual(built, set(packages[target]))
                if target == "package":
                    self.assertFalse(built & never_packaged)
                else:
                    self.assertLessEqual(built, never_packaged)


class RunnerTest(unittest.TestCase):
    FILES = {"package": [Path("package/shipped.deb")], "testbed": [Path("debug/testbed"), Path("debug/double")]}

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.out = Path(temp.name)
        self.lines: list[str] = []

    def run_gates(self, gates: list[rg.Gate], guest: FakeGuest, files: dict | None = None) -> int:
        return rg.run_gates(guest, gates, files or self.FILES, self.out, self.lines.append)

    @staticmethod
    def gates(*targets: str) -> list[rg.Gate]:
        return [rg.Gate(f"{target}-{index}", target, "checks", f"gate-{target}-{index}") for index, target in enumerate(targets)]

    def test_package_gates_run_before_the_testbed_artefact_is_copied(self) -> None:
        guest = FakeGuest()
        self.assertEqual(self.run_gates(self.gates("testbed", "package", "testbed", "package"), guest), 0)
        kinds = [(event[0], event[1].split("/")[-1] if event[0] == "copy" else event[1]) for event in guest.events]
        testbed_copy = kinds.index(("copy", "testbed"))
        package_streams = [i for i, (kind, value) in enumerate(kinds) if kind == "stream" and "gate-package" in value]
        self.assertEqual(len(package_streams), 2)
        self.assertLess(max(package_streams), testbed_copy)
        self.assertEqual(guest.events[0], ("output", f"rm -rf {rg.GUEST_GATES_DIR}"))

    def test_each_gate_runs_in_its_target_directory_against_its_target_artefact(self) -> None:
        guest = FakeGuest()
        self.run_gates(self.gates("package", "testbed"), guest)
        copies = {event[1]: event[2] for event in guest.events if event[0] == "copy"}
        for target in rg.TARGETS:
            with self.subTest(target=target):
                directory = f"{rg.GUEST_GATES_DIR}/{target}"
                self.assertEqual(copies[directory], [path.name for path in self.FILES[target]])
                streams = [event[1] for event in guest.events if event[0] == "stream" and f"gate-{target}" in event[1]]
                self.assertEqual(len(streams), 1)
                self.assertTrue(streams[0].startswith(f"cd {directory} || exit 1; "))

    def test_target_without_gates_is_not_copied(self) -> None:
        guest = FakeGuest()
        self.run_gates(self.gates("package"), guest)
        copies = [event[1] for event in guest.events if event[0] == "copy"]
        files = [f"{rg.GUEST_GATES_DIR}/{directory}" for directory in rg.GUEST_FILES]
        self.assertEqual(copies, [*files, f"{rg.GUEST_GATES_DIR}/package"])

    def test_no_gate_runs_without_the_files_it_needs(self) -> None:
        guest = FakeGuest(copied=2)
        self.assertEqual(self.run_gates(self.gates("package"), guest), 1)
        self.assertFalse(any(event[0] == "stream" for event in guest.events))
        self.assertTrue(any(line.startswith("FAIL gate_files_copied") for line in self.lines))

    def test_a_gate_script_exists_where_the_guest_gets_it(self) -> None:
        self.assertTrue(all(path.exists() for paths in rg.GUEST_FILES.values() for path in paths))
        scripts = {path.stem for path in (rg.cw.CI_DIR / "vm" / "gates").glob("*.sh")} - {"common", "instance", "logs"}
        commands = [table["command"] for table in GATES["gate"].values()]
        started = {found for command in commands for found in re.findall(r"\.\./files/ci/gates/([a-z_]+)\.sh", command)}
        self.assertEqual(started, scripts)

    def test_failing_gate_fails_the_run_and_the_others_still_run(self) -> None:
        guest = FakeGuest(statuses={"gate-package-0": 3})
        self.assertEqual(self.run_gates(self.gates("package", "package", "testbed"), guest), 1)
        self.assertEqual(sum(event[0] == "stream" for event in guest.events), 3)
        self.assertTrue(any(line.startswith("FAIL gate package-0: target package, exited 3") for line in self.lines))
        self.assertTrue(any(line.startswith("PASS gate testbed-2:") for line in self.lines))

    def test_target_with_gates_and_no_executable_fails_without_running_them(self) -> None:
        guest = FakeGuest()
        status = self.run_gates(self.gates("package", "testbed"), guest, {**self.FILES, "testbed": []})
        self.assertEqual(status, 1)
        self.assertFalse(any(event[0] == "stream" and "gate-testbed" in event[1] for event in guest.events))
        self.assertTrue(any(line.startswith("FAIL testbed_artefact_defined") for line in self.lines))

    def test_every_gate_runs_under_its_timeout_or_the_default(self) -> None:
        self.assertEqual(rg.load_gates({"gate": {"g": gate("package")}})[0][0].timeout, rg.DEFAULT_GATE_TIMEOUT)
        self.assertEqual(rg.load_gates({"gate": {"g": {**gate("package"), "timeout": 30}}})[0][0].timeout, 30)
        guest = FakeGuest()
        gates = [rg.Gate("quick", "package", "checks", "true; echo 'quoted'", 30), *self.gates("testbed")]
        self.run_gates(gates, guest)
        streams = [event[1] for event in guest.events if event[0] == "stream"]
        self.assertEqual(
            streams[0],
            f"cd {rg.GUEST_GATES_DIR}/package || exit 1; "
            f"timeout --kill-after={rg.TIMEOUT_KILL_AFTER} 30 bash -c 'true; echo '\"'\"'quoted'\"'\"''",
        )
        self.assertIn(f"timeout --kill-after={rg.TIMEOUT_KILL_AFTER} {rg.DEFAULT_GATE_TIMEOUT} bash -c", streams[1])

    def test_timed_out_gate_fails_naming_the_timeout_and_the_next_gates_run(self) -> None:
        guest = FakeGuest(statuses={"gate-package-0": rg.TIMED_OUT})
        self.assertEqual(self.run_gates(self.gates("package", "package", "testbed"), guest), 1)
        self.assertEqual(sum(event[0] == "stream" for event in guest.events), 3)
        self.assertTrue(
            any(line.startswith(f"FAIL gate package-0: target package, timed out after {rg.DEFAULT_GATE_TIMEOUT} s") for line in self.lines),
            self.lines,
        )
        self.assertTrue(any(line.startswith("PASS gate package-1:") for line in self.lines))

    def test_gate_that_changes_kernel_core_pattern_fails(self) -> None:
        guest = FakeGuest(pattern_after="core")
        self.assertEqual(self.run_gates(self.gates("package"), guest), 1)
        self.assertTrue(any(line.startswith("FAIL core_pattern_unchanged") for line in self.lines))


if __name__ == "__main__":
    unittest.main()
