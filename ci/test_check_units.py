"""Tests for ci/check_units.py, over the repository's own unit files and declarations, changed one way at a
time.

Run from the repository root: python3 -m unittest discover -s ci
"""

from __future__ import annotations

import copy
import math
import re
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

import check_units as cu

CONFIG = tomllib.loads(cu.PROFILES_FILE.read_text(encoding="utf-8"))
ARCHITECTURE = cu.ARCHITECTURE.read_text(encoding="utf-8")
DECLARED = cu.load(CONFIG).units
SERVICES = [name for name in DECLARED if name.endswith(".service")]
SPIKE_TEMPLATE = cu.REFERENCE_FILE
REFERENCE = cu.reference_lines(SPIKE_TEMPLATE.read_text(encoding="utf-8"))
PLUGIN = "vilicus-plugin@.service"
CORE = "vilicus-core.service"
GATEWAY = "vilicus-gateway.service"
CLOCK_WAIT = "vilicus-clock-wait.service"


class FilesTest(unittest.TestCase):
    """The files against the declarations."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name) / "systemd"
        shutil.copytree(cu.UNITS_DIR, self.directory)

    def check(self) -> list[str]:
        return cu.check(self.directory, CONFIG, ARCHITECTURE, REFERENCE)

    def change(self, name: str, old: str, new: str) -> None:
        path = self.directory / name
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, 1), encoding="utf-8", newline="\n")

    def assert_refused(self, *words: str) -> None:
        violations = self.check()
        self.assertTrue(violations)
        for word in words:
            self.assertTrue(any(word in violation for violation in violations), f"{word}: {violations}")

    def test_the_shipped_files_pass(self) -> None:
        self.assertEqual(self.check(), [])

    def test_each_removed_line_of_each_unit_is_found(self) -> None:
        for name, lines in DECLARED.items():
            path = self.directory / name
            text = path.read_text(encoding="utf-8")
            for (_, key), values in lines.items():
                for value in values:
                    with self.subTest(unit=name, line=f"{key}={value}"):
                        without = text.replace(f"\n{key}={value}\n", "\n", 1)
                        self.assertNotEqual(without, text)
                        path.write_text(without, encoding="utf-8", newline="\n")
                        self.assert_refused(name, f"{key}={value}")
            path.write_text(text, encoding="utf-8", newline="\n")
        self.assertEqual(self.check(), [])

    def test_a_weakened_line_is_found(self) -> None:
        for name, old, new in (
            ("vilicus-core.service", "\nProtectSystem=strict\n", "\nProtectSystem=full\n"),
            ("vilicus-core.service", "\nRestrictAddressFamilies=AF_UNIX\n", "\nRestrictAddressFamilies=AF_UNIX AF_INET\n"),
            ("vilicus-core.service", "\nMemoryMax=1536M\n", "\nMemoryMax=infinity\n"),
            ("vilicus-core.service", "\nExecStart=/usr", "\nExecStart=+/usr"),
            (PLUGIN, "\nExecPaths=/usr\n", "\nExecPaths=/\n"),
            ("vilicus-units.socket", "\nSocketMode=0600\n", "\nSocketMode=0666\n"),
        ):
            with self.subTest(unit=name, line=new.strip()):
                self.change(name, old, new)
                self.assert_refused(name, f"lacks {old.strip()[:10]}", "is not declared")
                self.change(name, new, old)

    def test_an_added_line_is_found(self) -> None:
        for name in DECLARED:
            kind = name.rpartition(".")[2].capitalize()
            section = kind if kind in ("Service", "Socket", "Slice", "Mount") else "Install"
            for line in ("AmbientCapabilities=CAP_NET_ADMIN", "ExecStartPre=+/bin/true", "IPAddressAllow=localhost", "UnknownKey=1"):
                with self.subTest(unit=name, line=line):
                    self.change(name, f"[{section}]\n", f"[{section}]\n{line}\n")
                    self.assert_refused(f"[{section}] holds {line}")
                    self.change(name, f"[{section}]\n{line}\n", f"[{section}]\n")

    def test_a_line_that_empties_a_list_is_found(self) -> None:
        self.change("vilicus-core.service", "SystemCallErrorNumber=", "SystemCallFilter=\nSystemCallErrorNumber=")
        self.assert_refused("holds SystemCallFilter=,")

    def test_the_order_of_a_list_counts(self) -> None:
        allow, deny = "SystemCallFilter=@system-service\n", "SystemCallFilter=~@privileged @resources\n"
        self.change("vilicus-core.service", allow + deny, deny + allow)
        self.assert_refused("gives SystemCallFilter= in another order")

    def test_a_line_given_twice_is_found(self) -> None:
        self.change("vilicus-core.service", "NoNewPrivileges=yes\n", "NoNewPrivileges=yes\nNoNewPrivileges=yes\n")
        self.assert_refused("gives NoNewPrivileges= in another order, or another number of times")

    def test_a_line_moved_to_another_section_is_found(self) -> None:
        self.change("vilicus-core.service", "NoNewPrivileges=yes\n", "")
        self.change("vilicus-core.service", "[Install]\n", "[Install]\nNoNewPrivileges=yes\n")
        self.assert_refused("[Service] lacks NoNewPrivileges=yes", "[Install] holds NoNewPrivileges=yes")

    def test_what_a_reader_and_systemd_could_read_differently_is_refused(self) -> None:
        for text in ("ProtectHome=yes \\\n", " Delegate=yes\n", "Delegate =yes\n", "Delegate\n", ".include /x\n"):
            with self.subTest(text=text):
                self.change("vilicus-core.service", "[Service]\n", f"[Service]\n{text}")
                self.assert_refused("vilicus-core.service: line ")
                self.change("vilicus-core.service", f"[Service]\n{text}", "[Service]\n")

    def test_a_drop_in_is_found(self) -> None:
        drop_ins = self.directory / "vilicus-core.service.d"
        drop_ins.mkdir()
        (drop_ins / "local.conf").write_text("[Service]\nProtectHome=no\n", encoding="utf-8")
        self.assert_refused("vilicus-core.service.d is a directory")

    def test_a_unit_nobody_declared_is_found(self) -> None:
        for name in ("vilicus-new.service", "vilicus-new.timer", "vilicus-plugin@tasks.service"):
            with self.subTest(name=name):
                shutil.copy(self.directory / "vilicus-core.service", self.directory / name)
                self.assert_refused(f"{name} is a file that")
                (self.directory / name).unlink()

    def test_a_missing_unit_is_found(self) -> None:
        (self.directory / "vilicus-audit.service").unlink()
        self.assert_refused("vilicus-audit.service is declared and is not in")


    def test_no_drop_in_and_no_polkit_rule_hides_elsewhere_in_the_package(self) -> None:
        self.assertEqual(cu.check_packaging(cu.PACKAGING_DIR), [])
        packaging = self.directory.parent
        for name in (
            "debian/vilicus-core.service.d/x.conf",
            "etc/systemd/system/service.d/x.conf",
            "systemd/vilicus-units.socket.d/x.conf",
            "polkit-1/rules.d/x",
            "debian/50-vilicus.rules",
        ):
            with self.subTest(name=name):
                path = packaging / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("", encoding="utf-8")
                self.assertTrue(cu.check_packaging(packaging))
                shutil.rmtree(packaging / Path(name).parts[0], ignore_errors=True)
                self.directory.mkdir(exist_ok=True)


class RulesTest(unittest.TestCase):
    """A weaker declaration does not pass because file and declaration agree."""

    DOCUMENTED = cu.documented_directives(ARCHITECTURE)

    def broken(self, name: str, key: str, values: list[str], section: str = "Service") -> list[str]:
        lines = copy.deepcopy(DECLARED[name])
        lines[(section, key)] = values
        if not values:
            del lines[(section, key)]
        return cu.rule_violations(name, lines, self.DOCUMENTED, REFERENCE)

    def test_the_architecture_document_gives_its_list(self) -> None:
        self.assertIn(("ProtectSystem", "strict"), self.DOCUMENTED)
        self.assertIn(("SystemCallFilter", "@system-service"), self.DOCUMENTED)
        self.assertIn(("MemoryMax", None), self.DOCUMENTED)
        self.assertGreaterEqual(len(self.DOCUMENTED), 10)

    def test_every_service_holds_what_the_document_lists(self) -> None:
        for name in SERVICES:
            for key, _ in self.DOCUMENTED:
                with self.subTest(unit=name, key=key):
                    self.assertEqual(bool(self.broken(name, key, [])), (name, key) not in cu.WITHOUT)

    def test_only_these_are_unlike_the_document(self) -> None:
        """One is not filtered at all, one less, and one sees the names in the home directories: no other service or line."""
        self.assertEqual(cu.WITHOUT, {(cu.WITNESS, "IPAddressDeny")})
        self.assertEqual(cu.OTHERWISE, {(cu.EGRESS, "IPAddressDeny"), (cu.SWAP_LOOK, "ProtectHome")})
        for name in SERVICES:
            asked = {cu.WITNESS: None, cu.EGRESS: ["localhost link-local multicast"]}.get(name, ["any"])
            with self.subTest(unit=name):
                self.assertEqual(DECLARED[name].get(("Service", "IPAddressDeny")), asked)
                self.assertTrue(self.broken(name, "IPAddressDeny", ["localhost"]))
                self.assertTrue(self.broken(name, "IPAddressAllow", ["any"]))

    def test_the_reference_is_the_measured_profile(self) -> None:
        self.assertGreater(len(REFERENCE), 25)
        for key, value in (("ProtectSystem", "strict"), ("PrivateNetwork", "yes"), ("RestrictNamespaces", "yes")):
            self.assertEqual(REFERENCE["Service", key], [value])

    def test_no_line_can_be_left_out_repeated_emptied_or_changed(self) -> None:
        """A declaration weakened together with its unit, for every line of every unit."""
        opposite = {"yes": "no", "no": "yes"}
        for name, lines in DECLARED.items():
            for (section, key), found in lines.items():
                changes = {
                    "left out": [],
                    "emptied after": [*found, ""],
                    "repeated": [*found, found[-1]],
                    "unlimited": ["infinity"],
                    "negated": [opposite.get(found[0], "no")],
                    "longer": [*found[:-1], f"{found[-1]} /"],
                }
                if found != [""]:
                    changes["emptied"] = [""]
                for change, values in changes.items():
                    with self.subTest(unit=name, key=key, change=change):
                        self.assertTrue(self.broken(name, key, values, section))

    def test_a_number_left_to_the_review_is_a_number_above_zero(self) -> None:
        self.assertEqual(self.broken(CORE, "MemoryMax", ["2048M"]), [])
        self.assertEqual(self.broken(CORE, "WatchdogSec", ["40s"]), [])
        for value in ("0", "0M", "100%", "50%", "-1", "1 infinity", "1G", "*"):
            with self.subTest(value=value):
                self.assertTrue(self.broken(CORE, "MemoryMax", [value]))

    def test_a_unit_dropped_with_its_declaration_is_found(self) -> None:
        config = copy.deepcopy(CONFIG)
        del config["unit"][CLOCK_WAIT]
        violations = cu.check(cu.UNITS_DIR, config, ARCHITECTURE, REFERENCE)
        self.assertTrue(any(CLOCK_WAIT in violation and "has a table" in violation for violation in violations))

    def test_a_unit_without_a_table_is_refused(self) -> None:
        self.assertTrue(cu.rule_violations("vilicus-new.service", DECLARED[CORE], self.DOCUMENTED, REFERENCE))

    def test_each_rule_refuses_its_case(self) -> None:
        helper, audit, egress = cu.HELPER, cu.AUDIT, cu.EGRESS
        calls = DECLARED[CORE]["Service", "SystemCallFilter"]
        for name, key, values in (
            (CORE, "IPAddressAllow", ["localhost"]),
            (CORE, "RestrictAddressFamilies", ["AF_UNIX AF_INET"]),
            (helper, "RestrictAddressFamilies", ["AF_UNIX AF_NETLINK"]),
            (egress, "RestrictAddressFamilies", ["AF_UNIX AF_INET AF_INET6 AF_PACKET"]),
            (egress, "IPAddressDeny", ["link-local multicast"]),
            (egress, "IPAddressDeny", []),
            (egress, "RuntimeDirectoryMode", ["0777"]),
            (egress, "BindPaths", ["/run/vilicus"]),
            (egress, "PrivateUsers", ["yes"]),
            (cu.PROBE, "IPAddressDeny", []),
            (cu.PROBE, "PrivateNetwork", ["yes"]),
            (cu.PROBE, "RestrictAddressFamilies", ["AF_UNIX"]),
            (cu.PROBE, "ExecStart", ["-/usr/lib/vilicus/vilicus-units filter-probe"]),
            (cu.PROBE, "SuccessExitStatus", ["1"]),
            (cu.PROBE, "RemainAfterExit", ["yes"]),
            (cu.PROBE, "Restart", []),
            (cu.PROBE, "RestartMode", []),
            (CORE, "SupplementaryGroups", ["vilicus-egress vilicus-audit adm"]),
            (audit, "SupplementaryGroups", ["vilicus-core"]),
            (GATEWAY, "SupplementaryGroups", ["vilicus-audit"]),
            (PLUGIN, "SupplementaryGroups", ["vilicus-egress"]),
            (PLUGIN, "Slice", []),
            (PLUGIN, "Slice", ["system.slice"]),
            (PLUGIN, "TimeoutStopSec", []),
            (PLUGIN, "BindPaths", ["/run/vilicus/core/peer/%n:/run/vilicus/peer"]),
            (PLUGIN, "RuntimeDirectory", ["vilicus/peer/%n"]),
            (cu.PEER_DIRECTORY, "RuntimeDirectory", ["vilicus/peer"]),
            (cu.GATEWAY_DIRECTORY, "RuntimeDirectory", ["vilicus/peer"]),
            (cu.GATEWAY_DIRECTORY, "Slice", [cu.INSTANCES]),
            (cu.GATEWAY_DIRECTORY, "User", ["vilicus-core"]),
            (GATEWAY, "BindPaths", ["/run/vilicus/core/peer/%n:/run/vilicus/peer"]),
            (GATEWAY, "BindPaths", ["/run/vilicus/peer/%n:/run/vilicus/peer"]),
            (cu.PEER_DIRECTORY, "BindPaths", ["/run/vilicus/peer"]),
            (cu.PEER_DIRECTORY, "RuntimeDirectoryMode", ["0777"]),
            (cu.PEER_DIRECTORY, "RuntimeDirectoryPreserve", ["yes"]),
            (cu.PEER_DIRECTORY, "User", ["vilicus-core"]),
            (cu.PEER_DIRECTORY, "Group", []),
            (cu.PEER_DIRECTORY, "ExecStart", ["/usr/bin/vilicus core"]),
            (cu.PEER_DIRECTORY, "Slice", []),
            (audit, "RuntimeDirectoryMode", ["0755"]),
            (audit, "BindPaths", ["/run/vilicus"]),
            (audit, "ReadWritePaths", ["/var/lib/vilicus"]),
            (audit, "PrivateUsers", ["yes"]),
            (egress, "SupplementaryGroups", ["vilicus-core"]),
            (PLUGIN, "SupplementaryGroups", ["vilicus-core"]),
            (cu.WITNESS, "IPAddressDeny", ["any"]),
            (cu.EGRESS_HELPER, "ExecStart", ["/usr/lib/vilicus/vilicus-units answer %i"]),
            (cu.AUDIT_HELPER, "ExecStart", ["/usr/lib/vilicus/vilicus-units answer %i"]),
            (CORE, "PrivateNetwork", ["no"]),
            (audit, "PrivateNetwork", ["no"]),
            (CORE, "MemoryMax", ["infinity"]),
            (CORE, "MemoryMax", ["100%"]),
            (CORE, "TasksMax", ["infinity"]),
            (CORE, "MemorySwapMax", ["1G"]),
            (CORE, "LimitCORE", ["infinity"]),
            (audit, "LimitMEMLOCK", ["infinity"]),
            (CORE, "SystemCallFilter", ["@system-service", "~io_uring_setup io_uring_enter"]),
            (CORE, "SystemCallFilter", ["@system-service @mount", *calls[1:]]),
            (CORE, "SystemCallFilter", [*calls, "@mount"]),
            (CORE, "Delegate", ["yes"]),
            (CORE, "CapabilityBoundingSet", ["CAP_IPC_LOCK"]),
            (CORE, "AmbientCapabilities", ["CAP_IPC_LOCK"]),
            (CORE, "KillMode", ["process"]),
            (CORE, "NoExecPaths", ["/usr"]),
            (CORE, "ExecPaths", ["/"]),
            (CORE, "ExecPaths", ["/usr"]),
            (CORE, "ExecPaths", ["/usr/bin/vilicus /usr/lib /var"]),
            (CORE, "ReadWritePaths", ["/"]),
            (CORE, "ReadWritePaths", ["/var/lib"]),
            (CORE, "ReadWritePaths", ["/var/lib/vilicus/../.."]),
            (CORE, "BindPaths", ["/run"]),
            (CORE, "BindPaths", ["/run/vilicus/core:/opt"]),
            (CORE, "BindReadOnlyPaths", ["/run/vilicus /run/systemd/private"]),
            (CORE, "TemporaryFileSystem", ["/run"]),
            (CORE, "TemporaryFileSystem", ["/opt:ro"]),
            (CORE, "ExecStartPre", ["/usr/bin/true"]),
            (CORE, "ExecStopPost", ["+/usr/bin/true"]),
            (CORE, "ExecStart", ["+/usr/bin/vilicus core"]),
            (CORE, "ExecStart", ["!/usr/bin/vilicus core"]),
            (CORE, "ExecStart", ["/tmp/vilicus core"]),
            (CORE, "PermissionsStartOnly", ["yes"]),
            (CORE, "SupplementaryGroups", ["adm"]),
            (CORE, "EnvironmentFile", ["/opt/x"]),
            (CORE, "ImportCredential", ["*"]),
            (CORE, "DeviceAllow", ["char-* rw"]),
            (CORE, "ExecStopPost", ["-+/usr/bin/vilicus core-ended ${EXIT_STATUS}"]),
            (audit, "ExecStopPost", []),
            (audit, "ExecStopPost", ["-/usr/bin/vilicus core-ended ${EXIT_STATUS}"]),
            ("vilicus-gateway.service", "ImportCredential", ["vilicus.instance-key"]),
            ("vilicus-gateway.service", "DeviceAllow", ["char-tpm rw"]),
            (CORE, "LoadCredential", ["x:/var/lib/other/key"]),
            (CORE, "RuntimeDirectoryMode", ["0777"]),
            (CORE, "RuntimeDirectory", ["systemd"]),
            (CORE, "KeyringMode", ["shared"]),
            (CORE, "StandardOutput", ["file:/var/lib/vilicus/log"]),
            (helper, "StandardError", ["socket"]),
            (CORE, "PrivateUsers", ["yes"]),
            (CORE, "User", ["root"]),
            (CORE, "User", ["0"]),
            (CORE, "Group", ["root"]),
            (CORE, "Group", ["vilicus-audit"]),
            (CORE, "DynamicUser", ["yes"]),
            (CORE, "Restart", ["no"]),
            (helper, "User", ["vilicus-core"]),
            (helper, "BindReadOnlyPaths", ["/run"]),
            (PLUGIN, "User", ["vilicus-plugin"]),
            (PLUGIN, "User", ["root"]),
            (PLUGIN, "ExecPaths", ["/usr /opt"]),
            (PLUGIN, "BindPaths", ["/run/vilicus"]),
            (PLUGIN, "ReadWritePaths", ["/var/lib/vilicus"]),
            (PLUGIN, "LoadCredential", ["secret:vilicus.instance-key"]),
            (PLUGIN, "LoadCredential", ["secret:vilicus-plugin.%i"]),
            (GATEWAY, "BindPaths", ["/run/vilicus/core"]),
            (GATEWAY, "PrivateNetwork", ["no"]),
            (GATEWAY, "RestrictAddressFamilies", ["AF_UNIX AF_INET"]),
            ("vilicus-gateway-addresses.service", "RestrictAddressFamilies", ["AF_UNIX AF_INET"]),
            ("vilicus-gateway-addresses.service", "ExecStartPost", ["/usr/bin/systemctl start x"]),
            (GATEWAY, "RuntimeDirectory", ["vilicus/core"]),
            (GATEWAY, "BindReadOnlyPaths", ["/run/vilicus"]),
            (GATEWAY, "ReadWritePaths", ["/var/lib/vilicus"]),
            (GATEWAY, "PrivateUsers", []),
            (GATEWAY, "ExecStart", ["/usr/bin/../../tmp/x"]),
            (GATEWAY, "Restart", []),
            (egress, "Restart", []),
            (CLOCK_WAIT, "PrivateUsers", []),
            (CORE, "ExecPaths", ["/usr/bin/vilicus /usr/bin/bash /usr/lib"]),
            (CORE, "RuntimeDirectory", []),
            (CORE, "RuntimeDirectoryPreserve", []),
            (CORE, "ImportCredential", []),
            (helper, "TemporaryFileSystem", ["/run:ro"]),
            (helper, "PrivateMounts", []),
        ):
            with self.subTest(unit=name, key=key, values=values):
                self.assertTrue(self.broken(name, key, values))

    def test_what_the_architecture_lists_is_asked_of_each_service(self) -> None:
        for documented in (("ProtectSystem", "full"), ("SecureBits", None)):
            self.assertTrue(cu.rule_violations(CORE, DECLARED[CORE], [documented], REFERENCE), documented)

    def test_the_dependencies_between_units_are_bound(self) -> None:
        for name, key, values, section in (
            (CORE, "After", [f"{cu.TARGET} time-sync.target"], "Unit"),
            (CORE, "After", [f"{cu.TARGET} {cu.AUDIT}"], "Unit"),
            (CORE, "After", [f"{cu.AUDIT} time-sync.target"], "Unit"),
            (cu.HELPER_SOCKET, "After", [], "Unit"),
            ("vilicus-gateway.socket", "PartOf", [], "Unit"),
            (CORE, "PartOf", [], "Unit"),
            (cu.AUDIT, "PartOf", [], "Unit"),
            (CORE, "WantedBy", ["multi-user.target"], "Install"),
            (cu.AUDIT, "WantedBy", [], "Install"),
            (CORE, "PropagatesStopTo", [cu.AUDIT], "Unit"),
            (CORE, "OnFailure", ["reboot.target"], "Unit"),
            (cu.HELPER, "CollectMode", ["inactive"], "Unit"),
            (cu.HELPER, "CollectMode", [], "Unit"),
            (CORE, "Wants", [], "Unit"),
            (CORE, "Wants", [cu.AUDIT], "Unit"),
            (CORE, "Requires", [], "Unit"),
            (cu.PROBE, "Wants", [], "Unit"),
            (cu.PROBE, "Requires", [cu.WITNESS], "Unit"),
            (cu.PROBE, "PartOf", [], "Unit"),
            (cu.WITNESS, "PartOf", [], "Unit"),
            (CLOCK_WAIT, "Before", [], "Unit"),
            (GATEWAY, "Requires", [], "Unit"),
            (cu.GATEWAY_SOCKET, "DefaultDependencies", [], "Unit"),
            (cu.GATEWAY_SOCKET, "After", [f"sysinit.target {cu.TARGET}"], "Unit"),
            (cu.TARGET, "WantedBy", [], "Install"),
            (PLUGIN, "Requisite", [], "Unit"),
            (PLUGIN, "Requires", [CORE], "Unit"),
            (PLUGIN, "Requires", [], "Unit"),
            (PLUGIN, "After", [CORE], "Unit"),
            (cu.PEER_DIRECTORY, "StopWhenUnneeded", [], "Unit"),
            (cu.GATEWAY_DIRECTORY, "StartLimitIntervalSec", [], "Unit"),
            (cu.GATEWAY_DIRECTORY, "PartOf", [f"{GATEWAY}"], "Unit"),
            (cu.GATEWAY_DIRECTORY, "Requires", [], "Unit"),
            (cu.GATEWAY_SOCKET, "StartLimitIntervalSec", [], "Unit"),
            (cu.SETUP_SOCKET, "StartLimitIntervalSec", [], "Unit"),
            (GATEWAY, "Requires", [f"{cu.GATEWAY_SOCKET} {cu.GATEWAY_DIRECTORY}"], "Unit"),
            (GATEWAY, "Wants", [cu.SETUP_SOCKET], "Unit"),
            (cu.PEER_DIRECTORY, "PartOf", [], "Unit"),
            (cu.PEER_DIRECTORY, "Requires", [], "Unit"),
            (cu.PEER_DIRECTORY, "After", [], "Unit"),
            (cu.PEERS_MOUNT, "PartOf", [], "Unit"),
            (cu.PEERS_MOUNT, "Where", ["/run/vilicus"], "Mount"),
            (cu.PEERS_MOUNT, "Type", ["ramfs"], "Mount"),
            (cu.PEERS_MOUNT, "ExecStart", ["/usr/bin/true"], "Service"),
            (CORE, "After", ["vilicus.target"], "Unit"),
            (PLUGIN, "Wants", [CORE], "Unit"),
            (PLUGIN, "After", ["time-sync.target"], "Unit"),
            (cu.TARGET, "WantedBy", ["graphical.target"], "Install"),
            (cu.TARGET, "ExecStart", ["/usr/bin/true"], "Service"),
        ):
            with self.subTest(unit=name, key=key, values=values):
                self.assertTrue(self.broken(name, key, values, section))

    def test_no_unit_whose_starts_systemd_counts_has_a_limit_of_them(self) -> None:
        counted = [name for name in DECLARED if not name.endswith(cu.STARTS_ARE_NOT_COUNTED)]
        self.assertIn(cu.AUDIT_HELPER_SOCKET, counted)
        for name in counted:
            for values in ([], ["10"], ["0", "10"]):
                with self.subTest(unit=name, values=values):
                    self.assertTrue(self.broken(name, "StartLimitIntervalSec", values, "Unit"))

    def test_a_new_unit_is_asked_for_it_without_a_line_in_its_table(self) -> None:
        for name in ("vilicus-new.socket", "vilicus-new.timer"):
            with self.subTest(unit=name), mock.patch.dict(cu.UNITS, {name: ()}):
                self.assertIn("StartLimitIntervalSec", cu.rule_violations(name, {}, [], REFERENCE)[0])

    def test_the_slice_of_the_instances_bounds_memory_and_tasks(self) -> None:
        for key, values in (
            ("MemoryMax", []),
            ("MemoryMax", ["infinity"]),
            ("MemoryMax", ["50%"]),
            ("TasksMax", []),
            ("TasksMax", ["infinity"]),
            ("MemoryHigh", ["1M"]),
        ):
            with self.subTest(key=key, values=values):
                self.assertTrue(self.broken(cu.INSTANCES, key, values, "Slice"))

    def test_the_directories_of_the_instances_are_bounded_and_root_s(self) -> None:
        options = DECLARED[cu.PEERS_MOUNT]["Mount", "Options"][0].split(",")
        for option in options:
            with self.subTest(without=option):
                left = ",".join(other for other in options if other != option)
                self.assertTrue(self.broken(cu.PEERS_MOUNT, "Options", [left], "Mount"))
        for option in ("mode=0770", "gid=vilicus-egress", "nr_inodes=0", "nr_inodes=1000000", "size=50%", "exec"):
            with self.subTest(option=option):
                key = option.partition("=")[0]
                others = [other for other in options if other.partition("=")[0] != key]
                self.assertTrue(self.broken(cu.PEERS_MOUNT, "Options", [",".join([*others, option])], "Mount"))

    def test_a_socket_holds_what_its_rules_allow(self) -> None:
        gateway = "vilicus-gateway.socket"
        for name, key, value in (
            (cu.HELPER_SOCKET, "SocketMode", "0666"),
            (cu.HELPER_SOCKET, "SocketUser", "vilicus-gateway"),
            (cu.HELPER_SOCKET, "SocketGroup", "adm"),
            (cu.HELPER_SOCKET, "DirectoryMode", "0777"),
            (cu.HELPER_SOCKET, "Accept", "no"),
            (cu.HELPER_SOCKET, "ListenStream", "0.0.0.0:1"),
            (cu.HELPER_SOCKET, "ListenFIFO", "/run/x"),
            (cu.HELPER_SOCKET, "ExecStartPre", "/bin/sh -c x"),
            (cu.HELPER_SOCKET, "MaxConnections", "infinity"),
            (cu.EGRESS_HELPER_SOCKET, "SocketUser", "vilicus-core"),
            (cu.EGRESS_HELPER_SOCKET, "SocketMode", "0666"),
            (cu.EGRESS_HELPER_SOCKET, "ListenStream", "/run/vilicus/units/units.sock"),
            (gateway, "ListenStream", "0.0.0.0:443"),
            (gateway, "ListenStream", "[::]:443"),
            (gateway, "IPAddressAllow", "any"),
            (gateway, "IPAddressAllow", f"{cu.PRIVATE_ADDRESSES} 100.64.0.0/10"),
            (gateway, "IPAddressDeny", ""),
            (gateway, "FileDescriptorName", "proxy"),
            (gateway, "BindToDevice", "eth0"),
            (cu.CONTENT_SOCKET, "IPAddressAllow", "any"),
            (cu.CONTENT_SOCKET, "ListenStream", "0.0.0.0:8443"),
            (cu.CONTENT_SOCKET, "ListenStream", "127.0.0.1:443"),
            (cu.CONTENT_SOCKET, "FileDescriptorName", "https"),
            (cu.CONTENT_SOCKET, "Service", "vilicus-core.service"),
            (cu.SETUP_SOCKET, "IPAddressAllow", "any"),
            (cu.SETUP_SOCKET, "ListenStream", "0.0.0.0:8444"),
            (cu.SETUP_SOCKET, "Service", "vilicus-core.service"),
            (gateway, "ExecStartPre", "/bin/sh -c x"),
        ):
            with self.subTest(unit=name, key=key, value=value):
                self.assertTrue(self.broken(name, key, [value], "Socket"))
        for (section, key), found in DECLARED[cu.HELPER_SOCKET].items():
            if section == "Socket":
                with self.subTest(key=key):
                    self.assertTrue(self.broken(cu.HELPER_SOCKET, key, [], section))
                    self.assertTrue(self.broken(cu.HELPER_SOCKET, key, [*found, ""], section))

    def test_the_limits_of_the_helper_outlast_a_flood(self) -> None:
        for socket, helper in ((cu.HELPER_SOCKET, cu.HELPER), (cu.EGRESS_HELPER_SOCKET, cu.EGRESS_HELPER)):
            self.assertEqual(cu.flood_violations(DECLARED, socket, helper), [])
            self.assertIn("not declared", cu.flood_violations({}, socket, helper)[0])
            for unit, section, key, value in (
                (socket, "Socket", "MaxConnections", "80"),
                (socket, "Socket", "PollLimitBurst", "60"),
                (socket, "Socket", "TriggerLimitBurst", "50"),
                (helper, "Service", "RuntimeMaxSec", "30"),
            ):
                with self.subTest(unit=unit, key=key):
                    units = copy.deepcopy(DECLARED)
                    units[unit][section, key] = [value]
                    self.assertTrue(cu.flood_violations(units, socket, helper))
            units[helper]["Service", "RuntimeMaxSec"] = ["long"]
            self.assertIn("no usable limits", cu.flood_violations(units, socket, helper)[0])

    def test_the_whole_check_bounds_every_socket_of_the_helper(self) -> None:
        for name in (cu.HELPER_SOCKET, cu.EGRESS_HELPER_SOCKET, cu.AUDIT_HELPER_SOCKET):
            config = copy.deepcopy(CONFIG)
            lines = config["unit"][name]["lines"]
            config["unit"][name]["lines"] = lines.replace("MaxConnections=128", "MaxConnections=80")
            violations = cu.check(cu.UNITS_DIR, config, ARCHITECTURE, REFERENCE)
            self.assertTrue(any(f"{name}: MaxConnections=" in violation for violation in violations), name)

    def test_a_unit_with_a_credential_waits_for_the_check_of_the_host_secret(self) -> None:
        """D197: also one whose table was changed with it, or that is new."""
        with_one = [name for name, lines in DECLARED.items() if cu.credential_violations({name: {**lines, ("Unit", "Requires"): []}})]
        self.assertEqual(sorted(with_one), ["vilicus-audit.service", CORE, GATEWAY])
        for name in with_one:
            for key in ("Requires", "After"):
                units = copy.deepcopy(DECLARED)
                units[name][("Unit", key)] = [value.replace(cu.HOST_SECRET, "") for value in units[name][("Unit", key)]]
                [violation] = cu.credential_violations(units)
                self.assertIn(name, violation)
                self.assertIn(f"{key}=", violation)
        for key in ("LoadCredential", "LoadCredentialEncrypted", "SetCredentialEncrypted", "ImportCredential"):
            self.assertEqual(len(cu.credential_violations({"new.service": {("Service", key): ["key"]}})), 2, key)

    def test_the_check_of_the_units_asks_for_the_check_of_the_host_secret(self) -> None:
        with mock.patch.object(cu, "credential_violations", return_value=["units: said"]):
            self.assertIn("units: said", cu.check(cu.UNITS_DIR, CONFIG, ARCHITECTURE, {}))

    def test_two_services_never_share_a_user(self) -> None:
        units = copy.deepcopy(DECLARED)
        self.assertEqual(cu.users_violations(units), [])
        units["vilicus-audit.service"][("Service", "User")] = ["vilicus-core"]
        self.assertEqual(len(cu.users_violations(units)), 1)

    def test_a_declaration_in_another_shape_is_refused(self) -> None:
        def refused(change) -> list[str]:
            config = copy.deepcopy(CONFIG)
            change(config)
            return cu.load(config).violations

        self.assertEqual(refused(lambda config: None), [])
        core = "vilicus-core.service"
        for change in (
            lambda config: config.update(extra={}),
            lambda config: config["unit"][core].update(extra=1),
            lambda config: config["unit"][core].pop("profile"),
            lambda config: config["unit"][core].update(profile="none"),
            lambda config: config["profile"]["service"].update(extends="service"),
            lambda config: config["profile"]["service"].update(extra=1),
            lambda config: config["profile"]["template"].update(lines="ProtectHome=no"),
            lambda config: config["unit"][core].update(replaces={"Unknown": "a reason"}),
            lambda config: config["unit"]["vilicus-egress.service"]["replaces"].update(PrivateNetwork=" "),
            lambda config: config["unit"][core].update(lines="[Service]\nProtectHome=no"),
            lambda config: config["unit"].update({"ssh.service": {"profile": "service"}}),
            lambda config: config.update(unit={}),
        ):
            self.assertTrue(refused(change))

    def test_the_template_profile_holds_the_block_the_spike_measured(self) -> None:
        """Until now that block was the reference (D125): the shipped templates are no weaker."""
        block = SPIKE_TEMPLATE.read_text(encoding="utf-8").partition("# Fixed profile")[2].partition("\n")[2]
        measured = cu.parse(block, "Service")
        self.assertGreater(len(measured), 30)
        # The same directory, read-only here.
        self.assertEqual(measured.pop(("Service", "TemporaryFileSystem")), ["/run"])
        # The same place in the unit, of a directory the Core cannot replace (D175).
        self.assertEqual(measured.pop(("Service", "BindPaths")), ["/run/vilicus/core/peer/%n:/run/vilicus/peer"])
        for name in ("vilicus-ai@.service", PLUGIN):
            self.assertEqual(DECLARED[name][("Service", "TemporaryFileSystem")], ["/run:ro"])
            for key, values in measured.items():
                with self.subTest(unit=name, key=key[1]):
                    self.assertEqual(DECLARED[name].get(key), values)


class SystemdTest(unittest.TestCase):
    """What is read from systemd, played here; the release gates read a real one."""

    def test_an_exposure_above_the_limit_is_refused(self) -> None:
        def answers(level: str, status: int):
            return lambda command: subprocess.CompletedProcess(command, status, f"→ Overall exposure level for x: {level} OK\n", "")

        self.assertEqual(cu.check_security(Path(), ["x.service"], answers("2.0", 0)), [])
        self.assertTrue(cu.check_security(Path(), ["x.service"], answers("2.1", 0)))
        self.assertTrue(cu.check_security(Path(), ["x.service"], answers("1.0", 1)))
        silent = lambda command: subprocess.CompletedProcess(command, 1, "", "no such option")
        self.assertIn("no such option", cu.check_security(Path(), ["x.service"], silent)[0])

    def shown(self, name: str) -> dict[str, str]:
        """What systemd shows of a unit that holds what is declared."""
        show = {"LoadState": "loaded", "NeedDaemonReload": "no", "Delegate": "no", "DropInPaths": ""}
        for (section, key), values in DECLARED[name].items():
            value = " ".join(values)
            if section == "Install":
                continue
            if key == "SystemCallFilter":
                value = "read pidfd_open write"
            elif key == "IPAddressDeny":
                value = {
                    "any": "::/0 0.0.0.0/0",
                    "localhost link-local multicast": "ff00::/8 ::1/128 fe80::/64 127.0.0.0/8 169.254.0.0/16 224.0.0.0/4",
                }[value]
            elif key == "SystemCallErrorNumber":
                value = "1"
            elif key in ("BindPaths", "BindReadOnlyPaths"):
                paths = value.replace("%n", name).split()
                value = " ".join(f"{path}:rbind" if ":" in path else f"{path}:{path.removeprefix('-')}:rbind" for path in paths)
            elif key.endswith("Sec"):
                key, value = f"{key[:-3]}USec", f"{value}s"
            elif found := re.fullmatch(r"([0-9]+)M", value):
                value = str(int(found.group(1)) * 1024 * 1024)
            elif key == "ListenStream":
                key, value = "Listen", f"{value} (Stream)"
            elif key == "Service":
                key = "Triggers"
            elif key in ("ExecStart", "ExecStartPost", "ExecStopPost"):
                flags = "ignore-failure" if value.startswith("-") else ""
                value = value.removeprefix("-")
                key, value = f"{key}Ex", f"{{ path={value.split()[0]} ; argv[]={value} ; flags={flags} ; start_time=[n/a] ; pid=0 }}"
            elif key == "DeviceAllow":
                value = f"{cu.CLOCK_DEVICE}\n{value}"
            elif key in cu.GROWING:
                value += " sysinit.target"
            show[key] = value
        return show

    def test_what_systemd_loaded_is_compared_line_by_line(self) -> None:
        gateway = (GATEWAY, cu.GATEWAY_SOCKET, cu.SETUP_SOCKET, "vilicus-gateway-addresses.service")
        for name in (CORE, cu.EGRESS, cu.PROBE, cu.WITNESS, cu.INSTANCES, cu.PEERS_MOUNT, *gateway):
            whole = self.shown(name)
            self.assertEqual(cu.loaded_violations(name, DECLARED[name], whole), [])
            for key in whole:
                with self.subTest(unit=name, key=key):
                    self.assertTrue(cu.loaded_violations(name, DECLARED[name], {**whole, key: "changed"}))

    def test_the_sockets_of_the_gateway_may_have_private_addresses_only(self) -> None:
        """Story 7.1, AC3: what the drop-in of vilicus-gateway-addresses.service may say."""
        for name, port in zip(cu.PRIVATE_SOCKETS, (443, 8443, 8444), strict=True):
            own = f"127.0.0.1:{port} (Stream)"
            drop_in = f"/run/systemd/system/{name}.d/addresses.conf"

            def violations(listens: list[str], drop_in: str = drop_in, name: str = name) -> list[str]:
                show = {**self.shown(name), "Listen": "\n".join(listens), "DropInPaths": drop_in}
                return cu.loaded_violations(name, DECLARED[name], show)

            private = [f"10.0.0.10:{port} (Stream)", f"[::1]:{port} (Stream)", f"[fd00::10]:{port} (Stream)"]
            self.assertEqual(violations([own, *private]), [])
            for other in (
                f"0.0.0.0:{port} (Stream)",
                f"[::]:{port} (Stream)",
                f"192.0.2.10:{port} (Stream)",
                f"100.64.0.7:{port} (Stream)",
                f"[2001:db8::10]:{port} (Stream)",
                f"{port} (Stream)",
                "10.0.0.10:80 (Stream)",
                f"10.0.0.10:{port} (Datagram)",
                "/run/x (Stream)",
            ):
                with self.subTest(unit=name, other=other):
                    self.assertTrue(violations([own, other]))
            self.assertTrue(violations(private))
            for changed in (f"/etc/systemd/system/{name}.d/addresses.conf", f"{drop_in} /etc/systemd/system/{name}.d/x.conf"):
                self.assertTrue(violations([own], changed))
        self.assertTrue(cu.loaded_violations(CORE, DECLARED[CORE], {**self.shown(CORE), "DropInPaths": cu.generated_drop_in(CORE)}))

    def test_the_condition_systemd_loaded_is_read_from_the_bus(self) -> None:
        def condition(answer: str) -> str:
            def run(command: list[str]) -> subprocess.CompletedProcess:
                return subprocess.CompletedProcess(command, 0, 'o "/a/unit"\n' if command[1] == "call" else answer, "")

            return cu.path_condition(cu.SETUP_SOCKET, run)

        [declared] = DECLARED[cu.SETUP_SOCKET][("Unit", "ConditionPathExists")]
        path = declared.removeprefix("!")
        self.assertEqual(condition(f'a(sbbsi) 1 "ConditionPathExists" false true "{path}" 0\n'), declared)
        for other in (
            "a(sbbsi) 0\n",
            f'a(sbbsi) 1 "ConditionPathExists" false false "{path}" 0\n',
            f'a(sbbsi) 1 "ConditionPathExists" true true "{path}" 0\n',
            f'a(sbbsi) 1 "ConditionPathIsDirectory" false true "{path}" 0\n',
            f'a(sbbsi) 2 "ConditionPathExists" false true "{path}" 0 "ConditionPathExists" false true "/x" 0\n',
        ):
            with self.subTest(other):
                self.assertNotEqual(condition(other), declared)

    def test_the_options_of_a_mount_are_read_as_the_kernel_shows_them(self) -> None:
        name = cu.PEERS_MOUNT
        shown = "rw,nosuid,nodev,noexec,relatime,size=1024k,nr_inodes=1024,mode=710,gid=998"
        with mock.patch.object(cu, "group_id", lambda group: {"vilicus-core": "998"}[group]):
            whole = {**self.shown(name), "Options": shown}
            self.assertEqual(cu.loaded_violations(name, DECLARED[name], whole), [])
            for change in (("size=1024k", "size=2048k"), (",nr_inodes=1024", ""), ("mode=710", "mode=770"), ("gid=998", "gid=0"), (",nodev", "")):
                with self.subTest(change=change):
                    changed = {**whole, "Options": shown.replace(*change)}
                    self.assertTrue(cu.loaded_violations(name, DECLARED[name], changed))

    def test_an_instance_is_held_to_the_file_of_its_template(self) -> None:
        for unit, file in {
            CORE: CORE,
            "vilicus-plugin@tasks.service": "vilicus-plugin@.service",
            "vilicus-peer-directory@vilicus-plugin@tasks.service": "vilicus-peer-directory@.service",
        }.items():
            with self.subTest(unit):
                self.assertEqual(cu.file_of(unit), file)

    def test_the_loaded_filter_is_read_call_by_call(self) -> None:
        name = "vilicus-core.service"
        whole = self.shown(name)
        for calls in ("read", *(f"pidfd_open {call}" for call in cu.REFUSED_CALLS)):
            with self.subTest(calls=calls):
                self.assertTrue(cu.loaded_violations(name, DECLARED[name], {**whole, "SystemCallFilter": calls}))

    def test_a_device_the_unit_does_not_declare_is_seen(self) -> None:
        name = "vilicus-core.service"
        for devices in ("char-tpm rw\n/dev/kvm rw", "char-tpm r", cu.CLOCK_DEVICE):
            with self.subTest(devices):
                self.assertTrue(cu.loaded_violations(name, DECLARED[name], {**self.shown(name), "DeviceAllow": devices}))

    def test_a_flag_of_the_command_is_seen(self) -> None:
        name = "vilicus-core.service"
        show = self.shown(name)
        show["ExecStartEx"] = show["ExecStartEx"].replace("flags=", "flags=privileged")
        self.assertTrue(cu.loaded_violations(name, DECLARED[name], show))

    def test_times_are_read_as_systemd_prints_them(self) -> None:
        for text, value in (("1min 30s", 90), ("5s", 5), ("100ms", 0.1), ("0", 0), ("infinity", math.inf)):
            self.assertAlmostEqual(cu.seconds(text), value)


if __name__ == "__main__":
    unittest.main()
