# The browsers of the client's tests (Story 7.3, AC4): the official Playwright image, for the system libraries and
# Node, with stock builds added, so that a result is about Chrome and Firefox and not about Playwright's own builds.
#
# The supported browsers are the current and the previous release (PRD FR-50), on 2026-12-24 these. Mozilla signs a
# list of hashes, from which those of Firefox come. Google publishes none for Chrome for Testing: those of Chrome
# were taken at the first download, whose MD5 was that of Google's storage, so they hold the files to that day's.
# web/browser/client.test.mjs has the same versions, and fails when a browser says another.
FROM rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a AS fetch
WORKDIR /fetch
# Four downloads from two sites: one connection that drops is no reason to fail, and the hashes hold what comes.
RUN get='curl -fsSL --retry 5 --retry-all-errors --connect-timeout 20' \
 && chrome=https://storage.googleapis.com/chrome-for-testing-public \
 && firefox=https://archive.mozilla.org/pub/firefox/releases \
 && $get -o chrome-current.zip "$chrome/159.0.8154.112/linux64/chrome-linux64.zip" \
 && $get -o chrome-previous.zip "$chrome/158.0.8127.107/linux64/chrome-linux64.zip" \
 && $get -o firefox-current.tar.xz "$firefox/162.0.2/linux-x86_64/en-US/firefox-162.0.2.tar.xz" \
 && $get -o firefox-previous.tar.xz "$firefox/161.0.1/linux-x86_64/en-US/firefox-161.0.1.tar.xz" \
 && printf '%s\n' \
    '6b10f4a9d82f26bff4c2ad4884f3ff955245de7cd8c9ec0745eee485fdd2f4eb  chrome-current.zip' \
    '6cd5523dce2a8fe69e1578f36602afcee2ddda3d89ca8030abe25d60929353f7  chrome-previous.zip' \
    '3d49013a713e8b3d17782bfc691fc1990f8a29b95c6548b6916b9c7a15106a31  firefox-current.tar.xz' \
    '9ea2b36e5d7e5d2b73893d632dee3a74a6d3f35216a2f609b938cb1a8f5f91e9  firefox-previous.tar.xz' \
    | sha256sum --check --strict \
 && for release in current previous; do \
      mkdir -p /browsers/chrome-$release /browsers/firefox-$release \
      && unzip -q chrome-$release.zip -d /browsers/chrome-$release \
      && tar -xJf firefox-$release.tar.xz -C /browsers/firefox-$release || exit 1; \
    done

# mcr.microsoft.com/playwright:v1.66.1-noble, of the version in web/package.json.
FROM mcr.microsoft.com/playwright@sha256:6e51ecafc37cbc4a35e851b5610767561f89e7f0de7d2e91032b74a24f854199
LABEL org.opencontainers.image.title="vilicus-web-browsers" \
      org.opencontainers.image.description="Browsers of the tests of the Vilicus web client (not published)" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/Rwx-G/Vilicus"
COPY --from=fetch /browsers /browsers
COPY firefox-policies.json /browsers/firefox-current/firefox/distribution/policies.json
COPY firefox-policies.json /browsers/firefox-previous/firefox/distribution/policies.json
USER pwuser
