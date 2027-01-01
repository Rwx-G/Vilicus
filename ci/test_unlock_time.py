"""Tests of ci/unlock_time.py: how it reads and judges what the measurement prints, and that the measurement is there."""

from __future__ import annotations

import unittest

import unlock_time as ut

MEASUREMENT = ut.key_memory.REPO_ROOT / "crates/vilicus-core/src/passkeys/access/tests/unlocking.rs"


class UnlockTimeTest(unittest.TestCase):
    def test_the_times_are_read_from_the_output_of_the_test(self) -> None:
        self.assertEqual(ut.times_in("running 1 test\nunlock-milliseconds: [900, 500, 510]\ntest x ... ok\n"), [900, 500, 510])
        self.assertEqual(ut.times_in("running 0 tests\n"), [])

    def test_one_unlock_that_is_too_long_fails(self) -> None:
        self.assertEqual(
            ut.verdict([900, 500, 520, 510]),
            (True, "PASS unlock-under-2000-ms: 3 unlocks, median 510 ms, shortest 500 ms, longest 520 ms; the first one 900 ms"),
        )
        self.assertFalse(ut.verdict([2000, 500, 510])[0])
        self.assertFalse(ut.verdict([500, 510, 2000])[0])

    def test_the_measurement_exists(self) -> None:
        self.assertIn(f"fn {ut.TEST.rsplit('::', 1)[1]}()", MEASUREMENT.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
