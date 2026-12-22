#!/usr/bin/env bash
# The HPKE cross-test of Story 4.6 (D61, D153), in a container of the pinned image: the Core's HPKE
# profile and its stored household key wraps against hpke-rs 0.8.0, on its RustCrypto and libcrux
# providers, and both against the RFC 9180 vector (src/main.rs lists the checks). The oracle runs
# twice: with both providers, and as `core-features`, with libcrux alone, because the RustCrypto
# provider switches on features of the crates below `hpke` that the Core does not ship. The
# `core-features-resolved` check compares those features with the workspace's. Prints one
# `PASS <name>` or `FAIL <name>` line per check and exits non-zero if any fails.
#
# The network serves the toolchain, the oracle's crates, from crates.io at its lockfile's checksums
# (hpke-rs stays out of the workspace's lockfile and vendor/), and the published vector file, which
# no crate of the tree ships and whose SHA-256 the oracle checks. The run itself is offline.
#
# Usage: bash oracles/hpke/run.sh           (from any directory, Docker required)
set -u

IMAGE="rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a"

if [ "${1:-}" != "--inside" ]; then
    repo="$(cd "$(dirname "$0")/../.." && (pwd -W 2>/dev/null || pwd))"
    # MSYS_NO_PATHCONV keeps Git Bash on Windows from rewriting the container paths.
    MSYS_NO_PATHCONV=1 exec docker run --rm \
        --ulimit memlock=8388608:8388608 \
        --tmpfs /target:exec \
        -e CARGO_TARGET_DIR=/target \
        -e CARGO_TERM_COLOR=never \
        -e HPKE_CROSS_TEST_SEED \
        -v "${repo}:/w:ro" \
        -w /w/oracles/hpke \
        "${IMAGE}" bash /w/oracles/hpke/run.sh --inside
fi

# crates/vilicus-crypto/tests/data/hpke/SOURCE.txt records this file.
VECTORS_URL="https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hpke/5f503c564da00b0687b3de75f1dfbdfc4079ad31/test-vectors.json"

failures=0
logs="$(mktemp -d)"
export HPKE_UPSTREAM_VECTORS="${logs}/upstream-vectors.json"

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
check fetch-vectors curl -fsSL --retry 3 -o "${HPKE_UPSTREAM_VECTORS}" "${VECTORS_URL}"
# The crates below hpke, their versions and their features, as cargo resolves them in the current
# directory for the arguments given.
features_below_hpke() {
    cargo tree --frozen -e normal --no-dedupe --prefix depth -f ' {p} [{f}]' "$@" |
        awk '{ depth = $1 + 0 }
             $2 == "hpke" { below = depth; inside = 1; print $2, $3, $4; next }
             inside && depth <= below { inside = 0 }
             inside { sub(/^[0-9]+ /, ""); print }' | sort -u
}
core_features_resolved() {
    features_below_hpke --no-default-features >"${logs}/oracle.features" || return 1
    (cd ../.. && features_below_hpke -p vilicus-crypto --config ci/cargo-vendored.toml) >"${logs}/core.features" || return 1
    grep -q '^x25519-dalek ' "${logs}/core.features" || return 1
    diff "${logs}/core.features" "${logs}/oracle.features"
}

check fmt cargo fmt --check
check clippy cargo clippy --release --frozen -- -D warnings
check clippy-core-features cargo clippy --release --frozen --no-default-features -- -D warnings
check core-features-resolved core_features_resolved
check oracle cargo run --release --frozen
grep -h -E '^(PASS|FAIL) ' "${logs}/oracle.log" | sed 's/^/  /'
check core-features cargo run --release --frozen --no-default-features
grep -h -E '^(PASS|FAIL) ' "${logs}/core-features.log" | sed 's/^/  /'

if [ "${failures}" -ne 0 ]; then
    echo "${failures} check(s) failed"
    exit 1
fi
echo "all HPKE checks passed"
