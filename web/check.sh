#!/usr/bin/env bash
# Checks the web client in containers of the pinned Node image (Story 7.2, D179): the packages of
# package-lock.json at its hashes, their advisories and registry signatures, then the types and the tests. The
# second container has no network, and neither runs a script of a package.
#
# The generated types are compared with vilicus-proto by its own tests, without Node; the lockfile is judged by
# ci/check_web.py. No build of a release artefact runs any of this.
#
# Usage: bash web/check.sh           (from any directory, Docker required)
set -euo pipefail

# node:26-trixie-slim, Node 26.15.1.
IMAGE="node@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e"

web="$(cd "$(dirname "$0")" && (pwd -W 2>/dev/null || pwd))"
# Keeps Git Bash on Windows from rewriting the container paths.
export MSYS_NO_PATHCONV=1
work="$(docker volume create)"
trap 'docker volume rm "${work}" >/dev/null' EXIT

in_container() {
    docker run --rm --cap-drop ALL --security-opt no-new-privileges \
        -v "${web}:/web:ro" -v "${work}:/work" -w /work "$@"
}

in_container "${IMAGE}" sh -euc '
    cp /web/package.json /web/package-lock.json .
    npm ci --ignore-scripts --no-audit --no-fund --no-update-notifier
    npm audit --no-update-notifier
    npm audit signatures --no-update-notifier
'
in_container --network none "${IMAGE}" sh -euc '
    cp -r /web/tsconfig.json /web/src /web/test .
    node_modules/.bin/tsc --project .
    node --test test/
'
