#!/usr/bin/env bash
# Checks the web client in containers of the pinned Node image (Story 7.2, D179; Story 7.3, D180): the packages of
# package-lock.json at its hashes, their advisories and registry signatures, then the catalogs, the types, the lint
# and the tests, and the bundle that vilicus-gateway embeds against what its sources give. Only the first container has a
# network, and none runs a script of a package.
#
# The generated types are compared with vilicus-proto by its own tests, without Node; the lockfile is judged by
# ci/check_web.py. No build of a release artefact runs any of this: cargo embeds the bundle as it is committed.
#
# Usage: bash web/check.sh           (from any directory, Docker required)
#        bash web/check.sh --write   writes the bundle first, after a change of the client
set -euo pipefail

# node:26-trixie-slim, Node 26.15.1.
IMAGE="node@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e"

case "${1:-}" in
    "" | --write) ;;
    *) echo "usage: bash web/check.sh [--write]" >&2; exit 2 ;;
esac
root="$(cd "$(dirname "$0")/.." && (pwd -W 2>/dev/null || pwd))"
bundle="${root}/crates/vilicus-gateway/client"
# Of the canonical encoding, which the client reads too.
vectors="crates/vilicus-proto/tests/data/canonical-cbor"
# How long the Gateway waits, which the client has to outlast.
waits="crates/vilicus-gateway/src/client.rs"
# Keeps Git Bash on Windows from rewriting the container paths.
export MSYS_NO_PATHCONV=1
work="$(docker volume create)"
trap 'docker volume rm "${work}" >/dev/null' EXIT

in_container() {
    docker run --rm --cap-drop ALL --security-opt no-new-privileges \
        -v "${root}/web:/repo/web:ro" -v "${root}/doc/assets:/repo/doc/assets:ro" -v "${bundle}:/repo/bundle:ro" \
        -v "${root}/${vectors}:/repo/vectors:ro" -v "${root}/${waits}:/repo/waits.rs:ro" \
        -v "${work}:/work" -w /work "$@"
}

in_container "${IMAGE}" sh -euc '
    cp /repo/web/package.json /repo/web/package-lock.json .
    npm ci --ignore-scripts --no-audit --no-fund --no-update-notifier
    npm audit --no-update-notifier
    npm audit signatures --no-update-notifier
'
in_container --network none --env "VECTORS=${vectors}" --env "WAITS=${waits}" "${IMAGE}" sh -euc '
    mkdir -p web "${VECTORS}" "$(dirname "${WAITS}")"
    cp -r /repo/doc doc
    cp /repo/vectors/* "${VECTORS}"
    cp /repo/waits.rs "${WAITS}"
    for each in build.mjs catalogs.mjs lint.mjs words.mjs LICENSE-LIT.txt tsconfig.json package.json src test browser; do cp -r "/repo/web/$each" web; done
    mv node_modules web
    cd web
    node catalogs.mjs
    node_modules/.bin/tsc --project .
    node lint.mjs
    node --test "test/*.test.mjs"
    node build.mjs /work/dist
'
if [ "${1:-}" = --write ]; then
    # What is no longer built goes: the crate embeds the whole of the directory.
    find "${bundle}" -type f -delete
    in_container --network none "${IMAGE}" tar -cf - -C /work/dist . | tar -xf - -C "${bundle}"
fi
in_container --network none "${IMAGE}" diff -r /work/dist /repo/bundle || {
    echo "crates/vilicus-gateway/client/ is not what web/src gives: bash web/check.sh --write" >&2
    exit 1
}
