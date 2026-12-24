"""Tests of ci/check_web.py: each rule refuses what it is there for."""

import copy
import unittest

import check_web as cw

LICENCES = frozenset({"MIT", "Apache-2.0"})
MANIFEST = {"devDependencies": {"tool": "1.2.3"}, "dependencies": {"@scope/shown": "2.0.0-rc.1"}}
APPROVED = {"tool": "builds it", "@scope/shown": "is shown"}


def locked(name: str, version: str, licence: str = "MIT") -> dict:
    file = name.rpartition("/")[2]
    return {
        "version": version,
        "resolved": f"https://registry.npmjs.org/{name}/-/{file}-{version}.tgz",
        "integrity": f"sha512-{'A' * 86}==",
        "license": licence,
    }


LOCKFILE = {
    "lockfileVersion": 3,
    "packages": {
        "": MANIFEST,
        "node_modules/tool": locked("tool", "1.2.3"),
        "node_modules/@scope/shown": locked("@scope/shown", "2.0.0-rc.1", "Apache-2.0"),
        "node_modules/tool/node_modules/below": locked("below", "0.1.0"),
    },
}


class Manifest(unittest.TestCase):
    def test_approved_packages_at_exact_versions_pass(self) -> None:
        self.assertEqual(cw.check_manifest(MANIFEST, APPROVED), [])

    def test_a_package_nobody_approved_is_refused_in_every_table(self) -> None:
        for table in cw.DEPENDENCY_TABLES:
            manifest = copy.deepcopy(MANIFEST)
            manifest.setdefault(table, {})["other"] = "1.0.0"
            self.assertEqual(len(cw.check_manifest(manifest, APPROVED)), 1, table)

    def test_a_range_a_tag_or_another_source_is_refused(self) -> None:
        for version in ["^1.2.3", "~1.2.3", "1.2", "latest", "*", "", "file:../x", "npm:other@1.2.3", "1.2.3 || 2.0.0"]:
            manifest = {**MANIFEST, "devDependencies": {"tool": version}}
            self.assertEqual(len(cw.check_manifest(manifest, APPROVED)), 1, version)

    def test_an_approval_needs_a_reason_and_a_use(self) -> None:
        self.assertEqual(len(cw.check_manifest(MANIFEST, {**APPROVED, "tool": " "})), 1)
        self.assertEqual(len(cw.check_manifest(MANIFEST, {**APPROVED, "unused": "once"})), 1)

    def test_fields_that_change_what_is_installed_are_refused(self) -> None:
        for field in cw.REFUSED_FIELDS:
            self.assertEqual(len(cw.check_manifest({**MANIFEST, field: {}}, APPROVED)), 1, field)


class Lockfile(unittest.TestCase):
    def violations(self, path: str, **changes: object) -> list[str]:
        lockfile = copy.deepcopy(LOCKFILE)
        lockfile["packages"][path].update(changes)
        return cw.check_lockfile(lockfile, MANIFEST, LICENCES)

    def test_hashed_packages_of_the_registry_pass(self) -> None:
        self.assertEqual(cw.check_lockfile(LOCKFILE, MANIFEST, LICENCES), [])

    def test_each_package_needs_its_place_its_hash_and_its_licence(self) -> None:
        for path in list(LOCKFILE["packages"])[1:]:
            for changes in [
                {"resolved": "https://example.com/tool/-/tool-1.2.3.tgz"},
                {"resolved": "https://registry.npmjs.org/toool/-/toool-1.2.3.tgz"},
                {"resolved": None},
                {"version": "9.9.9"},
                {"integrity": ""},
                {"integrity": "sha1-AAAA"},
                {"license": "MPL-2.0"},
                {"license": None},
            ]:
                self.assertEqual(len(self.violations(path, **changes)), 1, (path, changes))

    def test_a_lockfile_of_another_manifest_is_refused(self) -> None:
        other = {"devDependencies": {"tool": "1.2.4"}, "dependencies": MANIFEST["dependencies"]}
        self.assertEqual(len(cw.check_lockfile(LOCKFILE, other, LICENCES)), 1)
        lockfile = copy.deepcopy(LOCKFILE)
        del lockfile["packages"]["node_modules/tool"]
        self.assertEqual(len(cw.check_lockfile(lockfile, MANIFEST, LICENCES)), 1)

    def test_another_format_is_refused(self) -> None:
        self.assertEqual(len(cw.check_lockfile({**LOCKFILE, "lockfileVersion": 1}, MANIFEST, LICENCES)), 1)


class InstallScripts(unittest.TestCase):
    SCRIPTS = {"web/check.sh": "npm ci --ignore-scripts\nnpm audit signatures\n"}

    def with_script(self) -> dict:
        lockfile = copy.deepcopy(LOCKFILE)
        lockfile["packages"]["node_modules/tool"]["hasInstallScript"] = True
        return lockfile

    def test_one_that_is_explained_passes(self) -> None:
        self.assertEqual(cw.check_install_scripts(self.with_script(), {"tool": "not needed"}, self.SCRIPTS), [])
        self.assertEqual(cw.check_install_scripts(LOCKFILE, {}, self.SCRIPTS), [])

    def test_one_that_is_not_explained_is_refused(self) -> None:
        self.assertEqual(len(cw.check_install_scripts(self.with_script(), {}, self.SCRIPTS)), 1)
        self.assertEqual(len(cw.check_install_scripts(self.with_script(), {"tool": " "}, self.SCRIPTS)), 1)
        self.assertEqual(len(cw.check_install_scripts(LOCKFILE, {"tool": "not needed"}, self.SCRIPTS)), 1)

    def test_an_install_that_runs_scripts_is_refused(self) -> None:
        for line in ["npm ci", "    npm install --no-audit", "x && npm i", "npm rebuild", "npx tool"]:
            self.assertEqual(len(cw.check_install_scripts(LOCKFILE, {}, {"web/check.sh": line})), 1, line)


class Bundle(unittest.TestCase):
    def test_its_changes_are_shown_in_a_pull_request(self) -> None:
        attributes = (cw.REPO_ROOT / ".gitattributes").read_text(encoding="utf-8")
        lines = [line.split() for line in attributes.splitlines() if line.startswith("crates/vilicus-gateway/")]
        self.assertTrue(lines)
        for _, *given in lines:
            self.assertFalse({"linguist-generated", "linguist-generated=true", "-diff", "binary"} & set(given), given)


if __name__ == "__main__":
    unittest.main()
