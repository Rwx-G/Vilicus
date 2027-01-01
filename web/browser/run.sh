#!/usr/bin/env bash
# The browser tests of the web client (Story 7.3, AC4 to AC7): the shipped executable serves the client it embeds
# to the current and the previous release of Chrome and Firefox, on a desktop and as on a phone. Nothing here has a
# network once the packages and the browsers are installed. Then the sign-in and the confirmation of an action, with
# virtual authenticators and before a Core of the testbed (Story 7.6), and the whole setup of an instance (Story 8.4).
#
# Usage: bash web/browser/run.sh [--only pages|setup] <path of vilicus> <path of vilicus-testbed>
#        [<directory for screenshots and for what the authenticators signed> [<one file of tests> [<one browser>]]],
#        both built for Debian 13 (from any directory, Docker required). With --only, the setup of an instance alone, or
#        all but that.
set -euo pipefail

only=""
if [ "${1:-}" = --only ]; then
    only="${2:?pages or setup}"
    shift 2
    case "${only}" in pages | setup) ;; *) echo "--only pages or --only setup" >&2; exit 2 ;; esac
fi

vilicus="${1:?the path of vilicus}"
testbed="${2:?the path of vilicus-testbed}"
shots="${3:-}"
chosen="${4:-}"
one="${5:-}"
NAME=vilicus.test

here="$(cd "$(dirname "$0")" && pwd)"
windows_path() { (cd "$1" && (pwd -W 2>/dev/null || pwd)); }
web="$(windows_path "${here}/..")"
doc="$(windows_path "${here}/../../doc")"
rust="$(sed -n 's/^FROM \(rust:[^ ]*\) AS fetch$/\1/p' "${here}/Dockerfile")"
node="$(sed -n 's/^IMAGE="\(.*\)"$/\1/p' "${here}/../check.sh")"
test -n "${rust}" && test -n "${node}"

names="$(sed -n 's/^  { name: "\([a-z-]*\)", engine: .*/\1/p' "${here}/browsers.mjs")"
test -n "${names}"
[ -z "${one}" ] || grep -qxF -- "${one}" <<<"${names}" || { echo "web/browser/browsers.mjs has no ${one}" >&2; exit 1; }

docker build --quiet --tag vilicus-web-browsers "$(windows_path "${here}")" >/dev/null
# Keeps Git Bash on Windows from rewriting the container paths.
export MSYS_NO_PATHCONV=1
work="$(docker volume create)"
tls="$(docker volume create)"
gateway=""
browsers=""
cleanup() {
    [ -z "${browsers}${gateway}" ] || docker rm --force ${browsers} ${gateway} >/dev/null
    docker volume rm "${work}" "${tls}" >/dev/null
}
trap cleanup EXIT
sandbox=(--cap-drop ALL --security-opt no-new-privileges)
# Of the Core, which locks the working memory of Argon2id: LimitMEMLOCK of vilicus-core.service.
memlock=$((1040 * 1024 * 1024))

docker run --rm "${sandbox[@]}" -v "${web}:/repo/web:ro" -v "${work}:/work" -w /work "${node}" sh -euc '
    cp /repo/web/package.json /repo/web/package-lock.json .
    npm ci --ignore-scripts --no-audit --no-fund --no-update-notifier
'

# Runs the tests of a file against a Gateway of their own, with what else its container and gateway.py are given.
tests_of() {
    local file="$1" testbed="$2" status=0
    shift 2
    [ -z "${chosen}" ] || [ "${chosen}" = "${file}" ] || return 0
    ran=1
    gateway="$(docker create "${sandbox[@]}" "$@" --ulimit "memlock=${memlock}:${memlock}" --network none --add-host "${NAME}:127.0.0.1" -v "${tls}:/run/tls" \
        -v "${web}/browser/gateway.py:/gateway.py:ro" "${rust}" python3 /gateway.py /vilicus "${NAME}" /run/tls \
        ${testbed:+/vilicus-testbed} ${stage})"
    # `set -e` has no effect in here, where the caller asks how it ended.
    docker cp --quiet "${vilicus}" "${gateway}:/vilicus" || return 1
    [ -z "${testbed}" ] || docker cp --quiet "${testbed}" "${gateway}:/vilicus-testbed" || return 1
    docker start "${gateway}" >/dev/null
    if ! timeout 60 bash -c "until docker logs ${gateway} 2>&1 | grep -q 'ready, with its instance certificate'; do sleep 0.2; done"; then
        docker logs "${gateway}"
        return 1
    fi
    browsers="$(docker create "${sandbox[@]}" --network "container:${gateway}" --shm-size 1g --cpus 3 --memory 4g --env "NAME=${NAME}" \
        --env "BROWSER=${browser}" \
        -v "${web}:/repo/web:ro" -v "${doc}:/repo/doc:ro" -v "${work}:/work:ro" -v "${tls}:/run/tls:ro" \
        vilicus-web-browsers sh -euc '
            mkdir -p /tmp/repo/web /tmp/shots
            cp -r /repo/doc /tmp/repo/doc
            cd /tmp/repo/web
            for each in src browser build.mjs catalogs.mjs package.json tsconfig.json; do cp -r "/repo/web/$each" .; done
            ln -s /work/node_modules node_modules
            # Chrome takes the certificate by its key: its store is no file one could mount.
            export SPKI="$(openssl x509 -in /run/tls/certificate.pem -noout -pubkey | openssl pkey -pubin -outform DER \
                | openssl dgst -sha256 -binary | base64)"
            node --test --test-reporter=spec "browser/$1"
        ' sh "${file}")"
    docker start --attach "${browsers}" || status=$?
    [ -z "${shots}" ] || docker cp --quiet "${browsers}:/tmp/shots/." "${shots}"
    [ "${status}" -eq 0 ] || docker logs "${gateway}"
    docker rm --force "${browsers}" "${gateway}" >/dev/null
    browsers="" gateway=""
    return "${status}"
}

# What gateway.py makes of the instance of the testbed, and the one browser of a file that has one.
stage=""
browser="${one}"
failed=0
ran=""
if [ "${only}" != setup ]; then
    tests_of client.test.mjs "" || failed=1
    # The Core finds the unit of its client in this directory.
    tests_of passkeys.test.mjs "${testbed}" --mount type=tmpfs,destination=/sys/fs/cgroup,tmpfs-mode=0755 || failed=1
fi
# An instance is set up once (Story 8.4).
stage=setup
for browser in ${one:-${names}}; do
    [ "${only}" != pages ] || break
    tests_of setup.test.mjs "${testbed}" --mount type=tmpfs,destination=/sys/fs/cgroup,tmpfs-mode=0755 || failed=1
done
[ -n "${ran}" ] || { echo "no file of tests is called ${chosen}" >&2; failed=1; }
exit "${failed}"
