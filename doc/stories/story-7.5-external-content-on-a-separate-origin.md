---
title: 'External content on a separate origin'
epic: 7
story: 5
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-17, FR-52, AD-19, E26, UX-DR3, D139, D182, DC-77]
---

# Story 7.5: External content on a separate origin

As a member,
I want content that came from outside the household rendered away from the client's origin,
So that hostile markup in an external record can neither run script nor reach my session.

**Acceptance Criteria:**

**AC1 (FR-17, AD-19, UX-DR3, D139)**
**Given** E26 passed on desktop with the sanitizer (D139) and a reference-module record with `external` free text in the testbed
**When** the member opens it
**Then** it renders in an iframe with an empty `sandbox` attribute served from the same instance name on port 8443, a named constant
**And** that origin's CSP forbids every subresource and every form: `default-src 'none'` with every fetch directive, `form-action` and `base-uri` set to `'none'`, `frame-ancestors https://<instance name>` and the `sandbox` directive, with `X-DNS-Prefetch-Control: off` and no `report-uri`

**AC2 (AD-19)**
**Given** the separate origin is same-site with the client, so the session cookie can accompany its requests
**When** a test issues every GET endpoint from that origin
**Then** no GET endpoint has a side effect

**AC3 (AD-19, D139)**
**Given** a link inside external content
**When** it is displayed
**Then** its full destination is shown by the client outside the iframe, and no link is clickable in place: the sanitizer strips `href` and `xlink:href`, and the client's `frame-src` (Story 7.3 AC7) blocks every navigation of the iframe

**AC4 (E26, UX-DR3, D139)**
**Given** D139 kept the port-based origin, so the E26 fallback (sanitized plain text, no separate-origin listener) is not taken, while E26 is not passed until Android runs
**When** the manual Android procedure of Story 1.14 (Implementation Notes, "Not run here") runs on Chrome and Firefox for Android (gate E26-1)
**Then** its result is recorded in the E26 entry of `doc/research-notes.md`
**And** if it fails there, the fallback is recorded as a decision before V0.1 ships and external content is then shown as sanitized plain text, never as HTML, with no separate-origin listener opened.

**AC5 (D139, DC-77)**
**Given** external HTML (head and body together, as a mail body arrives)
**When** the Gateway serves it
**Then** it first sanitizes it with `ammonia` pinned exactly (4.2.4 when E26 ran, MIT OR Apache-2.0, reviewed under D28 like any dependency) with the allowlist of D139: inert presentational elements only (text structure, lists, tables, inline emphasis, `a`), the attributes `lang`, `dir`, `colspan`, `rowspan` and `scope` only, no URL scheme, so no `href`, `xlink:href`, `src`, `srcset`, `poster`, `background`, `style` or event-handler attribute; `script`, `style`, `template` and `noscript` dropped with their content; `link`, `meta`, `base`, forms, frames, `object`, `embed`, media, images and SVG dropped; comments stripped
**And** it places the sanitized fragment in its own document shell; a unit test runs every fixture and vector of `spikes/separate-origin/src/fixtures.rs` through the sanitizer and finds no URL, resource element, style or handler in the output.

**AC6 (D139, E26)**
**Given** the browser tests of the content origin
**When** they run in production mode (sanitizer, CSP, sandbox) and in the unsanitized control (CSP and sandbox only)
**Then** in production no script, form, popup, navigation, subresource, preconnect or DNS prefetch reaches any server, each hostile URL naming its run and vector (`<run>-<vector>.attacker.example`) so DNS queries, handshakes and requests are attributed
**And** the unsanitized control is kept: Firefox 157 and 158 resolve the host of a `<link rel=preconnect>` despite the CSP and `X-DNS-Prefetch-Control: off`, which shows the sanitizer, not CSP, closes it (gate E26-2); the harness fails when a listed known finding passes, is not run, or when any other check fails.

**AC7 (D139, AD-19)**
**Given** the iframe and the session cookie
**When** requests reach the Gateway
**Then** the iframe's own document request, started by the client page, carries the `SameSite=Strict` cookie as same-site, while every request the sandboxed content starts itself (frame navigation, credentialed fetch, no-cors POST, form POST) is cross-site and carries no cookie
**And** no response of the content origin carries `Set-Cookie` or relays an upstream response header, checked over every mode and fixture, since cookies ignore ports.

**AC8 (D139, FR-65)**
**Given** a deployment behind a reverse proxy
**When** the content origin is reached
**Then** the externally visible ports are exactly 443 and 8443 on every access path, the proxy terminates TLS on both and forwards the Host header with its port (nginx `proxy_set_header Host $http_host`, not `$host`), and the Gateway's plain listeners bind to loopback or accept only the configured proxy
**And** the tests of AC6 pass directly, behind Caddy and behind nginx, with the client's headers and the content CSP unchanged.

**Dependencies:**
- Story 7.3 (web client shell and CSP)
- Story 7.1 (Gateway listeners and reverse-proxy mode)
- Story 1.14 (E26 result; D139)
- Story 3.10 (reference module providing an external record)

**References:**
- `doc/prd.md` FR-17, FR-52, FR-65, DC-77
- `doc/architecture-spine.md` AD-19, Stack (ammonia)
- `doc/decisions.md` D26, D139
- `doc/research-notes.md` E26
- `doc/architecture.md` section 6
- `spikes/separate-origin/` (`src/sanitize.rs`, `src/fixtures.rs`, `harness/`, `known-findings.txt`)
- `doc/qa/gates/1.14-e26-separate-origin-by-port-for-external-content.yml` (E26-1, E26-2)

## Implementation Notes

**What it is.** The origin on port 8443, the reader that writes external HTML anew before it is served there, and the component of the client that shows it with its links beside it. An installed instance shows no external content yet: the Core refuses every record until there are sessions.

| Where | What it holds |
|---|---|
| `crates/vilicus-gateway/src/external.rs`, `external/` | The reader: `tags.rs` has the closed types, `tree.rs` writes, `check.rs` says what holds of every output, for the tests and the fuzz target |
| `crates/vilicus-gateway/src/content.rs` | The service of the content origin, its policy and its headers |
| `crates/vilicus-proto/src/gateway.rs`, `client/` | `ExternalContent` between Gateway and Core; `external_links` for the client; the port and the path, which the client gets as generated constants |
| `packaging/` | `vilicus-gateway-content.socket`, and what an operator adds for an overlay network and for a proxy |
| `web/src/external-content.ts`, `links.ts` | The component, and what it says of an address |
| `web/browser/external-content/` | The vectors, all those of `spikes/separate-origin/src/fixtures.rs` and more, which the tests in Rust, the fuzz target and the browsers share |
| `testing/vilicus-testbed/src/external.rs` | A Core that answers for records which its reference module holds as external |
| `web/browser/external.sh`, `external/` | The browsers, the attacker, the proxies, and the mode for a phone |

**The reader.** `html5gum` cuts, and nothing it cuts is copied: what is served is made of closed types and of escaped text (D182, point 1). What a tokenizer does not see is decided in the reader: which elements hold text that is no HTML, what ends inside SVG and MathML, `template`, tags that are never closed or closed in another order, a table with something else in it, an attribute given twice (the first counts), NUL and bytes that are no UTF-8.

**Written and read are the same.** The reader's own rules are those under which a browser closes, moves or adds an element, so that none is left to apply. Three checks hold it, which do not rest on one another: `check.rs` reads the output with a small reader of its own; the output read again is the same; and each pinned browser, asked for the HTML it made of a vector, gives back what was written.

**Against `ammonia`.** `it_does_as_the_sanitizer_of_the_spike_did` compares with the results the spike recorded. The crate is not in the workspace.

**Two origins on one name.** The kind of the listener decides which service answers, and each service refuses the port of the other in `Host`. A proxy that drops the port or mixes the two gets 400 at the first request.

**HSTS** came with the merge of the epic. Its one function adds the header to the answers of the content origin too, since the rule is of the name. This origin needs nothing more, and has to stay on HTTPS with the certificate of the instance.

## What Story 7.6 has to connect

1. The Gateway puts the session of the request on `GatewayRequest::ExternalContent`. It comes from the `SameSite=Strict` cookie, which the document request of the frame carries (AC7, seen in the four browsers), and from that of the client's request for the links.
2. The Core decides whether that session may read that record, in the place of the refusal in `crates/vilicus-core/src/gateway.rs`, and answers "not found" for one it may not. It gives the text in NFC (`vilicus_proto::client::normalized`): the protocol refuses another form, and the member would get "unavailable".
3. A page of the client mounts `<vilicus-external-content>`, which is in no build today.

An id in an address stays what it is: no right to read.

## Deviations

- *AC5, `ammonia`.* `html5gum` 0.9.2 and an allowlist of our own, as the owner decided on 2026-12-24. The edits of AC5, D139, AD-19, the Stack and DC-77 come with D182.
- *AC1, "the member opens it".* No member can open anything before Story 7.6. The browsers show the records of the testbed, through the shipped Gateway and in the shipped component.
- *AC2, "every GET endpoint".* The table of routes does not compile with a GET that changes something, and in the browsers sandboxed content asks every GET route there is.
- *AC6, "Firefox 157 and 158".* The pinned browsers are newer. Firefox 161 and 162 do the same.
- *AC6, `<run>-<vector>.attacker.example`.* As asked. The names resolve inside the test network alone.

## Choices made without the owner

They are drafted as D182, Proposed.

| Choice | Alternatives | What each costs |
|---|---|---|
| The Core of the product refuses every record | A setting that opens it; a reference record in the product | Nothing to see before Story 7.6. The others would open content to whoever knows an id |
| The Gateway takes out the links | The Core does; the browser does | The Gateway reads a content twice, once for the frame and once for the links. The Core would have to read HTML |
| What is too long is cut, and the member is told | It is refused | The end of a very long mail is not seen |
| The limits: 512 KiB read, 1 MiB written, 100 deep, 500 links of 4096 bytes | Other values | Assumptions, marked in the code |
| The content socket is wanted, not required | Required | When port 8443 is taken, the household has the client without external content, and has to look in the journal for why |
| A refusal is an empty document with its status | A text in the frame | The client has to say what happened, which it does by the route of the links |
| SVG and MathML go with their content | Their text stays | A formula in a mail is gone. Their rules are others than those of HTML |
| A host with letters of another alphabet always has a warning, in its `xn--` form | Only when it resembles a known name | An honest name of another alphabet has it too |
| No click opens a link, and the client has no button for it | A button that opens the address | A member copies the address |
| The reader runs on the threads of the server | A thread of its own | A request can wait as long as one reading: see Result |

## AC4: the procedure on a phone

**Open.** It needs an Android phone. The mode was tried from a container with Firefox 162 and Chrome 159 in the place of the phone, by the name server and the ports a phone would use: both end with PASS. That says the procedure works, and nothing about Android.

A computer with Docker and a phone on the same network. On the computer, ports 53 (UDP), 443, 8443 and 8088 have to be free, and its firewall has to let the phone in. Nothing listens there once the script ends.

1. Build both executables for Debian 13, from the root of the repository:

   ```bash
   docker run --rm -v "$PWD:/w" -w /w -e CARGO_PROFILE_DEV_DEBUG=none rust:1.99-trixie cargo build -p vilicus -p vilicus-testbed --frozen --config ci/cargo-vendored.toml
   ```

2. Start it with the address of the computer on that network, `192.0.2.10` here, and wait for the line `ready`:

   ```bash
   bash web/browser/external.sh --phone 192.0.2.10 target/debug/vilicus target/debug/vilicus-testbed
   ```

3. On the phone, in the settings of the Wi-Fi network, set the IP settings to static and the first DNS server to `192.0.2.10`, with no second one. Turn "Private DNS" off. Mobile data off.
4. Open `http://192.0.2.10:8088/ca.crt` and install it as a CA certificate (Settings, Security, Encryption and credentials). Its key exists for this run alone.
5. In **Chrome**, current version, open `https://vilicus.test/` and do what the page says at each step: wait, tap in the frame where it asks for it, Next. Nothing may open. The last page says PASS or FAIL, and the terminal says why.
6. In **Firefox**, current version: Settings, About Firefox, tap the logo five times, then Secret settings, "Use third party CA certificates". Then as in 5.
7. Put the DNS and Private DNS back, and remove the certificate from the phone. End the script with Ctrl+C.
8. Write the versions, the results and what the terminal notes to E26 in `doc/research-notes.md`. What it "notes" is what the browser does with content that did not go through the reader: names and handshakes alone. A request is a FAIL.

If it fails in the part named `product`, the fallback of AC4 is to be decided before V0.1 ships.

## Open points

- **For the owner:** D182, R106 to R108, and AC4 on a phone.
- **7.4:** the texts of the component are in `web/src/text.ts`, in English, and move to the catalogs.
- **7.6:** the three things above.
- **Safari** was not run, here or in E26.
- **CI:** the job `web-external-content` has never run on GitHub. It took 16 minutes here, and its limit of 60 is an estimate.

## Decision

**D182**, Proposed, is drafted with its row and its edits, for whoever merges this branch. The risks R106 to R108 are in `doc/architecture.md`, the threats T115 to T118 in `doc/threat-model.md`, and the new findings on Chrome in E26 of `doc/research-notes.md`. The story stays in `review` until the owner has read it.

## Result

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass** with the testbed's record (Deviations) | `the_headers_are_these_and_no_other`; in the browsers "links are told beside the frame, and none can be followed", "the headers of the content are the same everywhere, and none sets a cookie"; the record comes from the reference module as an import, and the testbed checks that its text is external |
| AC2 | **Pass** | A GET route that changes something does not compile (`client/route.rs`); in the browsers "what content asks of the client comes from another site, without the session" |
| AC3 | **Pass** | `the_links_are_told_and_not_written`, `an_address_is_told_as_a_browser_reads_it`; `web/test/links.test.mjs`; in the browsers, a click on each link, in the frame and beside it, leads nowhere |
| AC4 | **Open** | Needs a phone; the procedure is above |
| AC5 | **Pass**, with `html5gum` (Deviations) | `the_vectors_are_those_of_the_spike`, `every_vector_comes_out_inert_and_stays_as_it_is`, `any_three_tags_are_written_as_they_are_read`, `tags_in_any_order_are_written_as_they_are_read`; the fuzz target `external_html`; in the browsers "the browser reads what was written, and nothing else" |
| AC6 | **Pass** | "<vector> reaches nobody" for each vector, by the log of the attacker; the control without the reader, whose known findings are in `web/browser/external/known-findings.txt` and fail the run when one goes; a second control, without sandbox and policy, where the same content does reach the attacker |
| AC7 | **Pass** | The document request of the frame has the cookie, as same-site; what content starts has none, as cross-site; `no_content_and_no_refusal_adds_a_header` |
| AC8 | **Pass** | All of AC6 directly, behind Caddy and behind nginx in pinned images; in the VM gate, each listener of the content origin and its addresses |

**What the control showed,** which E26 did not have: Chrome 159 and 158 resolve the host of a frame that the policy forbids, and open a TLS connection to it, before they refuse it. They do so for a clicked link too. Firefox 162 and 161 resolve the host of a clicked link. All of it is without the reader. With it, no name was asked for.

**Merged** with the epic at `5c32609b`, which has HSTS and the end of the audit log, as `c7af8727`. The figures below are those of `0361b54a`. After it came one line of the VM gate, and this file.

**Gates,** from an LF export in `rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a`, all exit 0: `cargo fmt`, `clippy -D warnings`, `cargo build`, `cargo test --workspace` (1978 passed, 8 ignored), the CI unit tests, `check_workspace.py`, `check_supply_chain.py` with and without `--vendor`, `check_packaging.py`, `check_sqlcipher_source.py`, `check_hpke_wording.py`, `check_units.py`, `release_gates.py check`, `check_web.py`, `web/check.sh`. Since the lockfile has a new crate, also `cargo deny` 0.20.2, `cargo vet` 0.10.2, `cargo audit` 0.22.2 with `check_audit_report.py`, `ci/key_memory.py`, and the oracles of HPKE, MCP and Argon2id. `key_memory.py` failed once, unable to read a vendored file from the mounted directory of a busy host ("Cannot allocate memory"), and passed when run again. The Argon2id oracle failed twice, with nothing kept of why, then passed five times in a row; this story touches nothing it reads.

**Browsers,** Chrome 159.0.8154.112 and 158.0.8127.107, Firefox 162.0.2 and 161.0.1: `web/browser/external.sh` 187 tests, all pass, in each of three full runs, and `web/browser/run.sh` 120 tests, all pass, on `c7af8727`.

**Fuzzing,** `external_html` with the nightly of CI: 3.5 million texts in 15 minutes, of up to 3.7 kB each, without a finding; `check_fuzz_coverage.py` passes. Longer ones are only in the tests.

**The time of a reading,** in a release build on the development host while other builds ran: 34 hostile texts of the full 512 KiB, such as one tag repeated, 90 open elements with a link in each, or an attribute given tens of thousands of times. The longest took 12 ms.

**Each commit** up to the merge was checked alone: format, clippy, the checks of `ci/`, `web/check.sh` and the tests of the crates it touches.

**Mutations:** 23, all refused in the end. In the reader: `<` not escaped, no limit to the depth, to what is read or to what is written, text and blocks left where a browser would move them, a link in a link, `noscript`, `plaintext` and SVG read as HTML, missing links not told, direction marks kept in the text of a link. In the service: no port asked for in `Host`, no sandbox, images allowed, a cookie, DNS prefetch, no reader at all, the client on the port of the content, content on the setup listener, no HSTS. In the Core, another answer than "not found"; in the package, the content socket under another name. The one on SVG passed at first: no vector told the difference, and `svg-style-comment` now does. The control without the reader is the mutation of the browser tests.

**Found on the way:** two tests of Story 7.1, on the Core's client, failed at random under load. The Core of the tests noted a request before it began to answer it, so a later one could be the first. They now wait for the answer; 100 runs under load all pass.

**In the Debian 13 VM,** with the package built from `bbdf6564`, whose shipped files are those of the last commit: `package-gateway`, `package-installs-upgrades-and-goes`, `package-purge-erases-once-confirmed`, `package-units-hold-their-profile`, `package-units-are-confined`, `package-core-ready-and-stopped` and `testbed-units-helper` pass. `package-gateway` failed in the first turn on a wrong expectation of the gate: the setup listener, still open there, answers 404 for external content, and the gate wanted no answer. It passed in a second turn, on a fresh guest.

**Not run:** the other gates of the VM, which this story does not touch; the fuzz targets other than `external_html`; the jobs on GitHub.
