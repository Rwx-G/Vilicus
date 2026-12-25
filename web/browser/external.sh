#!/usr/bin/env bash
# The browser tests of external content (Story 7.5, AC1 to AC3 and AC5 to AC8): the shipped `vilicus gateway` serves
# hostile content that the testbed's Core holds as records, to the browsers of web/browser/Dockerfile, directly and
# behind Caddy and nginx. Everything is in one network namespace that reaches nothing: the names, the attacker and the
# proxies are on its loopback addresses (web/browser/external/).
#
# Usage: bash web/browser/external.sh <path of vilicus> <path of vilicus-testbed> [<directory for screenshots>]
#        bash web/browser/external.sh --phone <address> <path of vilicus> <path of vilicus-testbed>
#        (both built for Debian 13, from any directory, Docker required)
#
# With --phone, it serves a phone of the same network instead, on the address of this host that is given, until it is
# interrupted: AC4, whose steps are in the story.
set -euo pipefail

phone=""
if [ "${1:-}" = --phone ]; then
    phone="${2:?the address of this host on the network of the phone}"
    shift 2
fi

vilicus="${1:?the path of vilicus}"
testbed="${2:?the path of vilicus-testbed}"
shots="${3:-}"

# caddy:2-alpine and nginx:1-alpine, those of spikes/separate-origin.
CADDY=caddy@sha256:d8542f48d34a9cf4e4c11a478865229840e87e4c96ea3f439101f31a5d35f75f
NGINX=nginx@sha256:892bb2152464f0c5d8972593a5f5afaf8054552580b699d95f8ff4af08c2d33d

here="$(cd "$(dirname "$0")" && pwd)"
windows_path() { (cd "$1" && (pwd -W 2>/dev/null || pwd)); }
web="$(windows_path "${here}/..")"
rust="$(sed -n 's/^FROM \(rust:[^ ]*\) AS fetch$/\1/p' "${here}/Dockerfile")"
node="$(sed -n 's/^IMAGE="\(.*\)"$/\1/p' "${here}/../check.sh")"
test -n "${rust}" && test -n "${node}"

docker build --quiet --tag vilicus-web-browsers "$(windows_path "${here}")" >/dev/null
# Keeps Git Bash on Windows from rewriting the container paths.
export MSYS_NO_PATHCONV=1
work="$(docker volume create)"
tls="$(docker volume create)"
containers=()
cleanup() {
    [ "${#containers[@]}" -eq 0 ] || docker rm --force "${containers[@]}" >/dev/null
    docker volume rm "${work}" "${tls}" >/dev/null
}
trap cleanup EXIT
sandbox=(--cap-drop ALL --security-opt no-new-privileges)

docker run --rm "${sandbox[@]}" -v "${web}:/repo/web:ro" -v "${work}:/work" -w /work "${node}" sh -euc '
    cp /repo/web/package.json /repo/web/package-lock.json .
    npm ci --ignore-scripts --no-audit --no-fund --no-update-notifier
    node /repo/web/browser/external/contents.mjs > contents.json
'
network=(--network none --dns 127.0.0.1)
[ -z "${phone}" ] || network=(-p "${phone}:53:53/udp" -p "${phone}:443:443" -p "${phone}:8443:8443" -p "${phone}:8088:8088")
gateway="$(docker create "${sandbox[@]}" "${network[@]}" -v "${tls}:/run/tls" -v "${work}:/work:ro" \
    -v "${web}/browser/gateway.py:/gateway.py:ro" "${rust}" \
    python3 /gateway.py /vilicus vilicus.test /run/tls /vilicus-testbed /work/contents.json)"
containers+=("${gateway}")
docker cp --quiet "${vilicus}" "${gateway}:/vilicus"
docker cp --quiet "${testbed}" "${gateway}:/vilicus-testbed"
docker start "${gateway}" >/dev/null
if ! timeout 60 bash -c "until docker logs ${gateway} 2>&1 | grep -q 'ready, with its instance certificate'; do sleep 0.2; done"; then
    docker logs "${gateway}"
    exit 1
fi

beside=("${sandbox[@]}" --network "container:${gateway}" -v "${tls}:/run/tls:ro" -v "${web}/browser/external:/proxies:ro")
# The client's sources, in a place where node may find the packages beside them.
prepare='mkdir -p /tmp/repo/web /tmp/shots
    cd /tmp/repo/web
    for each in src browser build.mjs package.json tsconfig.json; do cp -r "/repo/web/$each" .; done
    ln -s /work/node_modules node_modules'
sources=(-v "${web}:/repo/web:ro" -v "${work}:/work:ro")
if [ -n "${phone}" ]; then
    docker run --rm --interactive --init "${beside[@]}" "${sources[@]}" --env "PHONE_ADDRESS=${phone}" vilicus-web-browsers \
        sh -euc "${prepare}; exec node browser/external/phone.mjs"
    exit
fi
# The capability is on the file of the program, which does not start without it.
containers+=("$(docker run --detach "${beside[@]}" --cap-add NET_BIND_SERVICE --user 1000 --env HOME=/tmp \
    --env XDG_DATA_HOME=/tmp --env XDG_CONFIG_HOME=/tmp "${CADDY}" caddy run --config /proxies/Caddyfile --adapter caddyfile)")
containers+=("$(docker run --detach "${beside[@]}" --user 1000 --entrypoint nginx "${NGINX}" \
    -c /proxies/nginx.conf -g 'daemon off;')")

browsers="$(docker create "${beside[@]}" "${sources[@]}" --shm-size 1g --cpus 3 --memory 4g \
    vilicus-web-browsers sh -euc "${prepare}"'
        # Chrome takes the certificates by their key: its store is no file one could mount.
        export SPKI="$(openssl x509 -in /run/tls/certificate.pem -noout -pubkey | openssl pkey -pubin -outform DER \
            | openssl dgst -sha256 -binary | base64)"
        node --test --test-reporter=spec browser/external/external.test.mjs
    ')"
containers+=("${browsers}")
status=0
docker start --attach "${browsers}" || status=$?
[ -z "${shots}" ] || docker cp --quiet "${browsers}:/tmp/shots/." "${shots}"
if [ "${status}" -ne 0 ]; then
    for each in "${containers[@]:0:3}"; do docker logs --tail 20 "${each}"; done
fi
exit "${status}"
