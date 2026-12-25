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
**Then** it first writes it anew over `html5gum`, pinned exactly (D182, in the place of `ammonia`), with the allowlist of D139: inert presentational elements only (text structure, lists, tables, inline emphasis, `a`), the attributes `lang`, `dir`, `colspan`, `rowspan` and `scope` only, no URL scheme, so no `href`, `xlink:href`, `src`, `srcset`, `poster`, `background`, `style` or event-handler attribute; `script`, `style`, `template` and `noscript` dropped with their content; `link`, `meta`, `base`, forms, frames, `object`, `embed`, media, images and SVG dropped; comments stripped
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
- `doc/architecture-spine.md` AD-19, Stack (html5gum)
- `doc/decisions.md` D26, D139
- `doc/research-notes.md` E26
- `doc/architecture.md` section 6
- `spikes/separate-origin/` (`src/sanitize.rs`, `src/fixtures.rs`, `harness/`, `known-findings.txt`)
- `doc/qa/gates/1.14-e26-separate-origin-by-port-for-external-content.yml` (E26-1, E26-2)

## Implementation Notes

**What it is.** The origin on port 8443, the reader that writes external HTML anew before it is served there, and the component of the client that shows it with its links beside it. An installed instance shows no external content yet: the Core refuses every record until there are sessions.

| Where | What it holds |
|---|---|
| `crates/vilicus-gateway/src/external.rs`, `external/` | The reader: `tags.rs` has the closed types, `foreign.rs` where SVG and MathML end, `tree.rs` writes, `check.rs` says what holds of every output, for the tests and the fuzz target |
| `crates/vilicus-gateway/src/content.rs` | The service of the content origin, its policy and its headers |
| `crates/vilicus-proto/src/gateway.rs`, `client/` | `ExternalContent` between Gateway and Core; `external_links` for the client; the port and the path, which the client gets as generated constants |
| `packaging/` | `vilicus-gateway-content.socket`, and what an operator adds for an overlay network and for a proxy |
| `web/src/external-content.ts`, `links.ts` | The component, and what it says of an address. Its texts are in both catalogs, under `content.` |
| `crates/vilicus-proto/src/session.rs`, `crates/vilicus-gateway/src/cookie.rs` | The session on the request, and how it is read from the cookie, as Story 7.6 has them |
| `web/browser/external-content/` | The vectors, all those of `spikes/separate-origin/src/fixtures.rs` and more, which the tests in Rust, the fuzz target and the browsers share |
| `testing/vilicus-testbed/src/external.rs` | A Core that answers for records which its reference module holds as external |
| `web/browser/external.sh`, `external/` | The browsers, the attacker, the proxies, and the mode for a phone |

**The reader.** `html5gum` cuts, and nothing it cuts is copied: what is served is made of closed types and of escaped text (D182, point 1). What a tokenizer does not see is decided in the reader: which elements hold text that is no HTML, what ends inside SVG and MathML, `template`, tags that are never closed or closed in another order, a table with something else in it, an attribute given twice (the first counts), NUL and bytes that are no UTF-8.

**Written and read are the same.** The reader's own rules are those under which a browser closes, moves or adds an element, so that none is left to apply. Three checks hold it, which do not rest on one another: `check.rs` reads the output with a small reader of its own; the output read again is the same; and each pinned browser, asked for the HTML it made of a vector, gives back what was written.

**Against `ammonia`.** `it_does_as_the_sanitizer_of_the_spike_did` compares with the results the spike recorded. The crate is not in the workspace.

**Two origins on one name.** The kind of the listener decides which service answers, and each service refuses the port of the other in `Host`. A proxy that drops the port or mixes the two gets 400 at the first request.

**HSTS** came with the merge of the epic. Its one function adds the header to the answers of the content origin too, since the rule is of the name. This origin needs nothing more, and has to stay on HTTPS with the certificate of the instance.

## With Story 7.6, and what is left to connect

The epic at `0b3430d0`, which has Story 7.6, is merged. The Core judges the session and the record (`crates/vilicus-core/src/gateway/external.rs`), and the content origin answers under the name of the instance alone. The place for a large answer is taken after that judgement, and counted for the member whom the Core names with the content.

For the story with the first record that has external content:

1. The Core looks for that record; today it finds none. It gives the text in NFC (`vilicus_proto::client::normalized`): the protocol refuses another form, and the member would get "unavailable". When it cuts a text that is too long for a message, it says so with `is_cut`.
2. A page of the client mounts `<vilicus-external-content>`, which is in no build today.

An id in an address stays what it is: no right to read.

## Deviations

- *AC5, `ammonia`.* `html5gum` 0.9.2 and an allowlist of our own, as the owner decided on 2026-12-24. The edits of AC5, D139, AD-19, the Stack and DC-77 come with D182.
- *AC1, "the member opens it".* No member can open anything before Story 7.6. The browsers show the records of the testbed, through the shipped Gateway and in the shipped component.
- *AC2, "every GET endpoint".* The table of routes does not compile with a GET that changes something, and in the browsers sandboxed content asks every GET route there is.
- *AC6, "Firefox 157 and 158".* The pinned browsers are newer. Firefox 161 and 162 do the same.
- *AC6, `<run>-<vector>.attacker.example`.* As asked. The names resolve inside the test network alone.

## Choices made without the owner

They are recorded as D182, Proposed. That no click opens a link, and that a member copies the address, is no longer among them: the owner decided it on 2026-12-25.

| Choice | Alternatives | What each costs |
|---|---|---|
| The Core of the product refuses every record | A setting that opens it; a reference record in the product | Nothing to see before Story 7.6. The others would open content to whoever knows an id |
| The Gateway takes out the links | The Core does; the browser does | The Gateway reads a content twice, once for the frame and once for the links. The Core would have to read HTML |
| What is too long is cut, and the member is told | It is refused | The end of a very long mail is not seen |
| The limits: 512 KiB read, 1 MiB written, 100 deep, 500 links of 4096 bytes | Other values | Assumptions, marked in the code |
| The content socket is wanted, not required | Required | When port 8443 is taken, the household has the client without external content, and has to look in the journal for why |
| A refusal is an empty document with its status | A text in the frame | The client has to say what happened, which it does by the route of the links |
| Port 8443 without a listener of the Gateway is told by the API, in the answer of the links | The client asks port 8443 itself, which its policy forbids; a word from the frame, which the content could feign | A proxy that does not serve port 8443 is not known: the frame then has the error of the browser |
| 32 answers made of external content on their way at once, 8 for one address and 4 for one member, given after the Core judged and not waited for | A place before the Core is asked, which any cookie then takes; a wait, during which each request holds the content | The fifth of a member, in whatever session, is told at once that Vilicus is busy. The Core names the member with the content |
| Of a long host the last three parts stand out | A list of public suffixes, which is a dependency | One part more than the registered name may stand out |
| SVG and MathML go with their content, and the member is told of a cut when it had text | Their text stays | A formula in a mail is gone. Their rules are others than those of HTML |
| A host with letters of another alphabet always has a warning, in its `xn--` form | Only when it resembles a known name | An honest name of another alphabet has it too |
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
4. Open `http://192.0.2.10:8088/ca.crt` and install it as a CA certificate (Settings, Security, Encryption and credentials). It is good for the names of the test alone, by a critical name constraint, and for two days. Its key is deleted before the script says `ready`.
5. In **Chrome**, current version, open `https://vilicus.test/` and do what the page says at each step: wait, tap in the frame where it asks for it, Next. Nothing may open. The last page says PASS or FAIL, and the terminal says why.
6. In **Firefox**, current version: Settings, About Firefox, tap the logo five times, then Secret settings, "Use third party CA certificates". Then as in 5.
7. Put the DNS and Private DNS back, and remove the certificate from the phone. End the script with Ctrl+C.
8. Write the versions, the results and what the terminal notes to E26 in `doc/research-notes.md`. What it "notes" is what the browser does with content that did not go through the reader: names and handshakes alone. A request is a FAIL.

If it fails in the part named `product`, the fallback of AC4 is to be decided before V0.1 ships.

## Open points

- **For the owner:** what of D182 is Proposed, R106 to R109, and AC4 on a phone.
- **The first record with external content:** the two things above.
- **A comment or a tag that never ends** hides what follows it, as in a browser, and is not told as a cut.
- **Touch** was tried in Chrome. Playwright gives a desktop Firefox no touch that clicks.
- **Safari** was not run, here or in E26.
- **CI:** the job `web-external-content` has never run on GitHub. It took 14 to 16 minutes here, and its limit of 60 is an estimate. It frees disk space first, since its images take more than 8 GB of the 14 a runner promises.

## Review

An independent review of `61eb3b46` found no way for content to run, load, navigate, or tell its sender that it was read, and said to merge once three findings are settled. All are, with the lesser ones.

| Finding | What was done | Test |
|---|---|---|
| M1. An SVG, MathML, `noscript` or `template` that never ends hid the rest, told as whole | SVG and MathML end where a browser ends them (`foreign.rs`), and `noscript` leaves its text. What a `template`, or another element that is dropped, still takes away at the end is told as a cut | 16 vectors of `markup.json`; `what_an_unclosed_element_takes_away_is_told`; in the browsers, no character that a browser shows of a vector is missing without a word |
| M2. Nothing visible said that the frame holds a stranger's words | A line of the client above the frame, outside it; the heading of the list says whose links they are, and a sentence who made the list | Its place in the page, right above the frame, in each browser |
| M3. No answer on port 8443, and the client said nothing | The answer of the links says whether the Gateway has the listener of the content for the way the client came. Without it, a sentence and no frame. The content has no part in it | `a_client_is_told_whether_the_content_is_served_beside_it`; the component with faked answers |
| L1. The text of a link too deep was told under another address | It has its own text | `a_link_too_deep_to_be_written_has_its_own_text` |
| L2. Missing links were told as a text too long | Two flags and two sentences. A link without text to an address already told takes no place | `links_beyond_the_limit_are_told_as_missing`, `what_the_core_left_out_is_told` |
| L3. The list helped a member little | "The content says:" before its words; the end of a long host stands out, with "Read this name from its end"; warnings for a script, and for a user name in any address with a host; a true sentence for accents; the characters that show nothing are taken for none | `links.test.mjs`; the component with faked answers |
| L4. Who holds port 8443 gets the cookie | R109, and `packaging/README.md` with ports below 1024. R108 names long hosts | |
| L5. The Core could not say that it cut | `is_cut` | `what_the_core_left_out_is_told` |
| L6. The session could be forgotten | A required field, of the type of 7.6 | `external_content_is_asked_for_in_a_session_alone`, `content_is_asked_for_in_a_session_alone` |
| L7. Large answers and the memory of the unit | 32 at once, 8 for one address. A body leaves in pieces of 16 KiB, so that no copy of it waits in hyper, and gives its place back with the last | `large_answers_have_so_many_places`, 100 times under load; a test holds the sum to half of `MemoryMax` |
| L8. Numbers a phone turns into links | `format-detection` in the document. Not seen on an iPhone | `a_browser_is_asked_to_make_no_links_of_its_own` |
| Mutations that no test caught | A test for each that the review names as mattering, and for most of the others | See Result |

**Copying,** the only way to follow a link, was made easy: a button copies the whole address, by keyboard, mouse or touch, and says whether it did; one click on the address selects all of it. The browser tests paste what was copied. An address that can run something, or that is not complete, has no button.

### Second round

On `ad709b53`: nothing breaks the isolation; one finding of the first round remained in a narrower form, with lesser ones. All are settled, after the merge, on `fix/external-content`.

| Finding | What was done | Test |
|---|---|---|
| R2-M1. An end tag of HTML around an `svg` or `math` ends it in a browser, and here it did not: what followed was lost, told as whole | It ends it here too, elements that are not written included, `noscript` among them. Where the reader cannot be sure of what a browser does, and where a picture, a formula or the HTML in them has text, the member is told of a cut | 22 more vectors of `markup.json`; `what_goes_with_another_language_is_told_where_a_browser_shows_it`; in the browsers, 198 combinations of an element around, a root and what is in it, whose text and links are there or told as cut |
| R2-L1. CDATA in the HTML in an `svg` | Read as a comment there, as a browser does | `svg-html-cdata` of `markup.json`, and the combinations |
| R2-L2. Addresses that start a program were offered for copying | A button for a website, a mail address and a phone number alone. Every other scheme has the warning | `links.test.mjs`; the component with faked answers |
| R2-L3. A place for a large answer was taken before the Core judged the session | It is taken after, and one member has 4 of them at most, in all their sessions together | `large_answers_have_so_many_places` |
| R2-L4. Four tests missing | Written | `an_area_is_told_as_a_link`, `the_tag_of_a_language_is_no_longer_than_one_may_be`, vectors `table-end-of-*` and `svg-empty-*` |
| R2-L5. Spaces of an address, a renamed check, a wait too short | `pre-wrap`; `page_stays` again; the check that the content shows waits up to 15 s. Why `form-get.is_shown` failed once was not found, and it was not seen again | The browser tests |
| Texts | The sentences of the review, in both languages. That on an address not to use speaks of programs too. `www` alone before a name gives no warning, so `www.example.co.uk` has none; `mail.example.co.uk` has one, whose sentence is true for it | `links.test.mjs` |

**A larger comparison,** not kept in the repository: 355,300 random texts, 55,300 by the generator of the review with another seed and 300,000 heavy in elements around an `svg`, read by the reader, by Chrome 159 and by Firefox 162, each as a body and as a whole document. The first runs showed three more ways to lose text, all settled above. In the last, no text and no link that a browser shows was missing from a content told as whole, and all that was written came back the same.

## Decision

**D182** is recorded in `doc/decisions.md`, with the edits it asked of D139, of the spine and of the PRD. The risks R106 to R109 are in `doc/architecture.md`, the threats T115 to T118 in `doc/threat-model.md`, and the new findings on Chrome in E26 of `doc/research-notes.md`. The story stays in `review` until the owner has read it.

## Result

**After the merge of Story 7.6,** at `ea673e35`: the gates below, all exit 0, 2127 tests passed and 8 ignored (the workspace at `d9d24fbb`, whose sources differ in one line of a test; `clippy` and the Gateway again after it); `web/check.sh` 242; `web/browser/external.sh` 199 of 199; `web/browser/run.sh` 244 of 244 in its second run. In its first, ten tests of Firefox 161 failed, nine of them on a wait of 30 seconds and one on the clock of Playwright, while the phone mode and other work ran on the host. With the key of the test CA kept for the trial, `openssl verify` refuses a certificate of it for another name or for an address. Whether Android keeps to that constraint was not tried. No fuzzing: the reader did not change.

**After the second round,** at `11613bd3`: the gates below, all exit 0, 2007 tests passed and 8 ignored (the whole workspace at `fe9bc52b`, before a last commit of tests alone; the Gateway again after it); `web/check.sh` 229; `web/browser/external.sh` 199 of 199; `external_html` 600 s, 1,584,559 inputs, no finding, and `check_fuzz_coverage.py`. 38 mutations of what is new: 35 refused at first, the other three after a test for each. The longest of 15 hostile readings took 31 ms in a release build, while the browser tests ran. No VM: nothing of the packaging changed. What follows is of the first round.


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

**Merged** with the epic at `47b26416`, which has the catalogs of Story 7.4, as `b665ed34`. The figures are those of `80dae794`; after it came this file alone.

**Gates,** from an LF export in `rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a`, all exit 0: `cargo fmt`, `clippy -D warnings`, `cargo build`, `cargo test --workspace` (2003 passed, 8 ignored), the CI unit tests, `check_workspace.py`, `check_supply_chain.py` with and without `--vendor`, `check_packaging.py`, `check_sqlcipher_source.py`, `check_hpke_wording.py`, `check_units.py`, `release_gates.py check`, `check_web.py`, `web/check.sh` (229 tests). In two earlier full runs, on a host with a load above 20, one test each failed that this story does not touch: `an_entry_in_the_spool_outlives_the_core` and `a_connection_that_cannot_be_closed_keeps_its_place`. Alone, they passed three and five times in a row. The lockfile is that of the first round, where `cargo deny`, `cargo vet`, `cargo audit`, `ci/key_memory.py` and the oracles passed.

**Browsers,** Chrome 159.0.8154.112 and 158.0.8127.107, Firefox 162.0.2 and 161.0.1: `web/browser/external.sh` 199 tests and `web/browser/run.sh` 208, all pass. A run of the first before that ended early in the last browser, when other work had filled the disk of the host. In the pinned Firefox the paste after a copy is checked without touch.

**Fuzzing,** with the nightly of CI, 600 s each and no finding: `closed_types` 12,724,187 inputs, `client_json` 4,765,463, `external_html` 1,624,957. `check_fuzz_coverage.py` passes.

**The time of a reading,** in a release build on the development host while other builds ran: 34 hostile texts of the full 512 KiB, such as one tag repeated, 90 open elements with a link in each, or an attribute given tens of thousands of times. The longest took 12 ms. Measured in the first round, before SVG and MathML were given their end.

**Mutations:** 23 in the first round and 37 after the review, all refused in the end. Of the review: the last of two `href`, SVG that does not end before HTML or at `br`, a nested SVG, CDATA, the text of a `template`, a cut or missing links not told, a frame without a listener, content without a session or with a body, a large answer without its place, no share for one address, no `format-detection`; in the client, each warning, the kind of an address, a refusal, a late answer, the line above the frame, the sandbox, what is copied, a copy that failed, an address that is not selected whole; in `links.ts`, `xn--` in the first label alone, `blob:`, `sms:`, an address told as given, and the missing `has_frame`. Three passed at first (the nested SVG, missing links, `format-detection`) and have a test now.

**Under load:** `large_answers_have_so_many_places` passed 100 times in a row beside twelve busy loops.

**Found on the way:** two tests of Story 7.1, on the Core's client, failed at random under load. The Core of the tests noted a request before it began to answer it, so a later one could be the first. They now wait for the answer; 100 runs under load all pass.

**In the Debian 13 VM,** with the package built from these sources: `package-gateway`, `package-installs-upgrades-and-goes` and `package-units-are-confined` pass. The others that touch this story passed in the first round.

**Not run:** the other gates of the VM; the other fuzz targets; the jobs on GitHub, the step that frees disk space included.
