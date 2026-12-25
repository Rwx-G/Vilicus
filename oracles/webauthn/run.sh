#!/usr/bin/env bash
# The cross-test of Story 7.6, in a container of the pinned image: the Core's verification of passkeys against
# webauthn-rs-core (src/main.rs lists the checks). Prints one `PASS <name>` or `FAIL <name>` line per check and
# exits non-zero if any fails.
#
# The network serves the toolchain and the oracle's crates, from crates.io at its lockfile's checksums (webauthn-rs stays
# out of the workspace's lockfile and vendor/). The run itself is offline.
#
# Usage: bash oracles/webauthn/run.sh           (from any directory, Docker required)
set -u

IMAGE="rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a"

if [ "${1:-}" != "--inside" ]; then
    repo="$(cd "$(dirname "$0")/../.." && (pwd -W 2>/dev/null || pwd))"
    # MSYS_NO_PATHCONV keeps Git Bash on Windows from rewriting the container paths.
    MSYS_NO_PATHCONV=1 exec docker run --rm \
        --tmpfs /target:exec \
        -e CARGO_TARGET_DIR=/target \
        -e CARGO_TERM_COLOR=never \
        -v "${repo}:/w:ro" \
        -w /w/oracles/webauthn \
        "${IMAGE}" bash /w/oracles/webauthn/run.sh --inside
fi

failures=0
logs="$(mktemp -d)"

check() {
    local name="$1"
    shift
    if "$@" >"${logs}/${name}.log" 2>&1; then
        echo "PASS ${name}"
    else
        echo "FAIL ${name}"
        tail -n 40 "${logs}/${name}.log" | sed 's/^/    /'
        failures=$((failures + 1))
    fi
}

echo "image ${IMAGE}, Debian $(cat /etc/debian_version)"
check toolchain rustup component add clippy rustfmt
check fetch cargo fetch --locked
check fmt cargo fmt --check
check clippy cargo clippy --frozen -- -D warnings
check oracle cargo run --frozen
grep -h -E '^(PASS|FAIL) ' "${logs}/oracle.log" | sed 's/^/  /'

if [ "${failures}" -ne 0 ]; then
    echo "${failures} check(s) failed"
    exit 1
fi
echo "all WebAuthn checks passed"
