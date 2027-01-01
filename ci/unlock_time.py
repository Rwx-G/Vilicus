#!/usr/bin/env python3
"""How long an unlock takes on this host (Story 9.3, AC1; PRD FR-11): under 2 seconds on the reference host.

Builds the tests of `vilicus-core` on the release profile in the pinned Debian 13 image and runs one of them,
`the_time_of_an_unlock`: 21 unlocks one after the other with the Argon2id cost of the product, each from the request in
the Core to its answer, with the keys, the open files, `core.db` and the audit entry. The browser, the network and the
Gateway are not in it. The first unlock makes the files and is told apart.

Run it on an idle host. Needs Docker, and network access once for the toolchain that rust-toolchain.toml names. What it
prints are the times and the verdict, and nothing of the host.
"""

from __future__ import annotations

import os
import re
import statistics
import subprocess
import sys
import time

import key_memory

LIMIT_MS = 2000
TEST = "passkeys::access::tests::unlocking::the_time_of_an_unlock"
RUN = (
    "cargo test --release --frozen --config ci/cargo-vendored.toml -p vilicus-core --lib -- "
    f"--exact {TEST} --ignored --nocapture"
)


def times_in(output: str) -> list[int]:
    """The milliseconds of each unlock, in their order; none when the test said nothing."""
    found = re.search(r"unlock-milliseconds: \[([0-9, ]+)\]", output)
    return [int(one) for one in found[1].split(",")] if found else []


def verdict(times: list[int]) -> tuple[bool, str]:
    first, rest = times[0], sorted(times[1:])
    is_met = max(times) < LIMIT_MS
    return is_met, (
        f"{'PASS' if is_met else 'FAIL'} unlock-under-{LIMIT_MS}-ms: {len(rest)} unlocks, median "
        f"{statistics.median(rest):.0f} ms, shortest {rest[0]} ms, longest {rest[-1]} ms; the first one {first} ms"
    )


def main() -> int:
    run_id = f"{os.getpid()}-{int(time.time())}"
    volume, rustup = f"vilicus-unlock-time-target-{run_id}", f"vilicus-unlock-time-rustup-{run_id}"
    try:
        # The working memory of Argon2id is locked, as LimitMEMLOCK= of the unit allows the Core.
        ran = key_memory.docker(volume, rustup, ["--ulimit", "memlock=-1:-1"], ["bash", "-c", RUN])
    finally:
        for name in (volume, rustup):
            subprocess.run(["docker", "volume", "rm", "--force", name], capture_output=True, check=False)
    times = times_in(ran.stdout)
    if ran.returncode != 0 or len(times) < 2:
        print(ran.stdout + ran.stderr)
        print(f"FAIL unlock-time: exit status {ran.returncode}")
        return 1
    is_met, line = verdict(times)
    print(line)
    return 0 if is_met else 1


if __name__ == "__main__":
    sys.exit(main())
