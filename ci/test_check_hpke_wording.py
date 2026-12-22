"""Tests for ci/check_hpke_wording.py (Story 4.6, AC4)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import check_hpke_wording as wording

REFUSED = (
    "The `hpke` crate is audited.",
    "HPKE comes from an audited crate.",
    "We use hpke 0.15.3, an independently audited implementation of RFC 9180.",
    "The hpke crate passed an external security audit in 2025.",
    "hpke is not experimental, and was audited.",
    "hpke is audited, not experimental.",
    "Primitives come from audited libraries such as hpke.",
    "HPKE comes from the `hpke` crate. It was audited in 2026.",
    "HPKE comes from the `hpke` crate. The crate has received a security audit.",
)
ACCEPTED = (
    "The `hpke` crate is not audited.",
    "Nothing in this file may call the hpke crate audited.",
    "No audited Rust implementation of HPKE exists.",
    "HPKE comes from a crate without an audit.",
    "Primitives come from audited libraries, with one recorded exception: HPKE, from the `hpke` crate.",
    "The job runs cargo audit on the lockfile of the HPKE oracle.",
    "aws-lc-rs is audited. HPKE comes from another crate.",
    "It never calls the `hpke`, `argon2` or `opaque-ke` crates audited.",
    "None of `hpke`, `argon2` and `opaque-ke` has a published audit.",
    "The audit log records it.",
    "HPKE comes from the `hpke` crate. It is not audited.",
    "HPKE comes from the `hpke` crate. The other primitives come from audited libraries.",
)


class SentenceTest(unittest.TestCase):
    def test_a_claim_that_hpke_is_audited_is_refused(self) -> None:
        for sentence in REFUSED:
            with self.subTest(sentence=sentence):
                self.assertEqual(len(wording.check_text("x.md", sentence)), 1)

    def test_a_denial_an_exception_and_another_subject_pass(self) -> None:
        for sentence in ACCEPTED:
            with self.subTest(sentence=sentence):
                self.assertEqual(wording.check_text("x.md", sentence), [])

    def test_a_claim_split_over_comment_lines_is_refused(self) -> None:
        for marker in ("//!", "///", "//", "#", ">", ""):
            text = f"code\n\n{marker} HPKE comes from the `hpke` crate, which is\n{marker} audited.\n"
            with self.subTest(marker=marker):
                (violation,) = wording.check_text("x.rs", text)
                self.assertIn("paragraph at line 3", violation)

    def test_a_denial_split_over_comment_lines_passes(self) -> None:
        self.assertEqual(wording.check_text("x.rs", "/// The `hpke` crate is not\n/// audited.\n"), [])


    def test_table_rows_and_list_items_are_read_apart(self) -> None:
        for text in ("| `vet` | Audited crates |\n| `hpke` | Vectors |", "- audited libraries\n- HPKE"):
            with self.subTest(text=text):
                self.assertEqual(wording.check_text("x.md", text), [])
        self.assertEqual(len(wording.check_text("x.md", "| a | b |\n| hpke | audited |")), 1)


class RepositoryTest(unittest.TestCase):
    def test_the_repository_never_calls_hpke_audited(self) -> None:
        violations, naming = wording.check(wording.REPO_ROOT)
        self.assertEqual(violations, [])
        self.assertGreater(naming, 0)

    def test_a_claim_anywhere_but_in_a_skipped_directory_is_found(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("crates/a/src/lib.rs", "doc/a.md", "vendor/hpke/README.md"):
                (root / name).parent.mkdir(parents=True)
                (root / name).write_text(f"// {REFUSED[0]}\n", encoding="utf-8")
            violations, naming = wording.check(root)
            self.assertEqual(naming, 2)
            self.assertEqual(len(violations), 2)


if __name__ == "__main__":
    unittest.main()
