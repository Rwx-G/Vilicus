---
title: 'Web client shell under strict CSP'
epic: 7
story: 3
status: done
author: Rwx-G
created: 2026-10-16
implements: [FR-52, FR-17, AD-19, UX-DR2, NFR-9, E22, D122, D139, D180]
---

# Story 7.3: Web client shell under strict CSP

As a member,
I want the web client to run under a strict content security policy with Trusted Types,
So that injected markup or script cannot run in the primary channel.

**Acceptance Criteria:**

**AC1 (AD-19, FR-52)**
**Given** the web client built with Lit and bundled with esbuild (D180)
**When** the binary is built
**Then** the client is embedded and served by the Gateway as static files, with no server-side rendering

**AC2 (FR-17, AD-19, UX-DR2)**
**Given** any page of the web client
**When** it is served
**Then** the CSP is `default-src 'none'`, `script-src 'self'` alone, without a nonce (D180), `frame-ancestors 'none'`, `base-uri 'none'`, Trusted Types enforced with the `lit-html` policy only, and `connect-src` limited to the client's own API and change stream
**And** `img-src`, `style-src` and `connect-src` allow no remote origin

**AC3 (AD-19, UX-DR2)**
**Given** the front-end source
**When** lint runs in CI
**Then** any use of `unsafeHTML`, `unsafeSVG` or another HTML-from-string path fails the merge

**AC4 (AD-19, NFR-9)**
**Given** the production CSP header
**When** the CI browser test loads every page on the current and previous releases of Chrome and Firefox, desktop and Android (emulated)
**Then** any CSP or Trusted Types violation report fails the build

**AC5 (FR-17)**
**Given** the web client running in a browser
**When** its storage is inspected after login
**Then** no secret is held in `localStorage`

**AC6 (AD-19, E22, D122)**
**Given** the CI browser test of AC4
**When** it checks the policy of a page
**Then** the probes (`eval`, WebAssembly compilation, `innerHTML` from a string, a Trusted Types policy under a name other than `lit-html`) run from the page's own module at load, never through `page.evaluate` or another DevTools-protocol call, because Chrome lets code evaluated through the DevTools protocol run `eval` despite the CSP (Story 1.3, finding 2)
**And** a test-only control page that allows what the others forbid shows the same probes reporting `allowed`, so a blocked result is not an artefact of the probe
**And** Lit's module is loaded before any other script, because `trusted-types lit-html` lets the first script that creates a `lit-html` policy own it (Story 1.3, finding 3).

**AC7 (D139, AD-19)**
**Given** the client's CSP of AC2
**When** `frame-src` is read
**Then** it lists only the external-content origin, the instance name on port 8443 (Story 7.5), which also keeps the iframe from navigating anywhere else (Story 1.14, finding 3)
**And** CSP violation reports are treated as monitoring only, never as the evidence that a load was blocked, since browsers miss reports for some blocked loads (Story 1.14, finding 5); the browser test asserts the block itself.

**Dependencies:**
- Story 7.2 (generated client API types)

**References:**
- `doc/prd.md` FR-17, FR-52, FR-50 (supported browsers)
- `doc/architecture-spine.md` AD-19
- `doc/architecture.md` section 6
- `doc/decisions.md` D26, D107, D122, D139
- `spikes/browser-device-key/web/` (pages, `static/common.js` probes, `control.html`)

## Implementation Notes

**What it is.** One page of Lit components, `<vilicus-shell>`, that says in what state the instance is: not set up, not signed in, not available, or not reached. It asks the one GET there is, `/api/v1/instance`, and has no page beyond the first and the one for an address that has none. The sign-in, the catalogs and the wizard come with their stories.

| Where | What it holds |
|---|---|
| `web/src/` | The client: `shell.ts`, `instance.ts`, `text.ts`, `pages.ts`, `api/request.ts`, `client.css`, `index.html` |
| `web/build.mjs` | Writes the bundle, and the table of its files in Rust, to `crates/vilicus-gateway/client/` |
| `web/lint.mjs` | The lint of AC3, a list of what the client may use |
| `web/words.mjs` | What a script is made of, to hold the bundle to its sources |
| `web/check.sh` | Types, lint, tests, and the bundle built again and compared |
| `crates/vilicus-gateway/src/pages.rs` | The files in the executable, the headers and the policy |
| `web/browser/` | The tests in Chrome and Firefox |

**The bundle is committed.** cargo embeds it with `include_bytes!`, so no build of the executable or of the package needs Node or a network. It is in the crate of the Gateway, since a shipped crate compiles its own files alone (`ci/check_workspace.py`, D102). The client's part is not minified, so a change of it can be read; Lit comes minified, as it is published. A test holds the bundle to its sources without the word of esbuild (R102). The build refuses a source with a carriage return, which a checkout on Windows can leave and which would give another bundle.

**What is served.** A page is found by its path, another file by its path and query. The policy of a document follows from the request, and the document is never stored. The other files have the hash of their content in their name. Every listener serves the client: the one of the setup is where an instance that is not set up is seen.

**The policy** is one function, `policy`. It has no nonce (Review). The content origin is the host name of the request on port 8443.

**An answer is checked in the browser too,** which settles what Story 7.2 left open: one of another shape is no answer. An error the client does not know is told by its retry class.

**The browser tests** run the executable itself, with a certificate of an authority made for the run. A small proxy of the tests stands before it where a test needs an answer of the Core, the probes, or a page without its policy. Nothing of that is in the product. That a load was stopped is read where it would have arrived, not in the reports of the browser.

## Deviations

- *AC1, "Vite".* esbuild, as the owner decided on 2026-12-24. The edits of AC1, D26, AD-19 and the PRD come with D180.
- *AC4, "loads every page".* The pages are those of the table, and an address that has none. The page of external content is Story 7.5.
- *AC4, Android.* Emulated, as the criterion says: the desktop builds with the screen, the touch (Chrome alone) and the name of a phone.
- *AC5, "after login".* There is no login. The storage is inspected after each state of the shell, and all of it is empty: `localStorage`, `sessionStorage`, cookies, IndexedDB and caches. Story 7.6 has to run it again with a session.
- *AC7, "the instance name".* The Gateway does not know that name before Story 8.3. It takes the name the request gave (R103).
- *AC2, "with a nonce".* There is none, which is stricter: a script of the page could read it and load a module of another origin with it (Review). The edits of AC2 and AD-19 come with D180.
- *AC2, "its change stream".* `connect-src 'self'` is the whole origin of the client, which serves nothing but the client, the API and later the stream.

## Choices made without the owner

They are recorded in D180, which the owner accepted on 2026-12-25, but for HSTS, which they wanted.

| Choice | Alternatives | What each costs |
|---|---|---|
| The bundle is committed and compared in CI | A build step before cargo | Each change is committed twice. A step would put Node, npm and a native executable of npm in the build of the package |
| Not minified | Minified | More bytes on a local network, in exchange for a bundle a review can read |
| The setup listener serves the client | The API alone there | One more thing before the bootstrap. Without it, nobody sees that the instance waits for its setup |
| An unknown address gives a page with 404 to a browser, and JSON to others | The page with 200; JSON for all | It rests on `Accept` naming HTML |
| `form-action 'none'`, and `same-origin` for the opener and resource policies | The criterion's list alone | A story that needs a form post has to amend it |
| No HSTS, until the owner decided otherwise (D180, point 7) | HSTS | A first visit over HTTP is not protected, though nothing listens there. With HSTS, a lost certificate locks the household out |
| The lint lists what the client may use, and refuses the rest | A list of what is refused, as AC3 has it | Each story adds what it needs, in the open. A list of refusals missed ways to HTML (Review) |
| No nonce in the policy | One for each answer, as AC2 had it | None for this client, whose one script is allowed by its origin. A page with an inline script would need another way |
| The state is asked for on the home page alone, and not while the page is hidden | On every page | None seen |
| The bundle is `linguist-vendored` | `linguist-generated`, folded in a pull request | Left out of the language statistics, and its changes are shown |
| The state is asked again every 10 seconds, only while the instance is not ready; an answer may take 30 seconds | Other values | Assumptions, marked in the code |
| Stock browsers, pinned by version and hash | The builds of Playwright | Somebody moves the pins with each release |

## Open points

- **The browsers age.** "Current and previous" was true on 2026-12-24. The versions are in `web/browser/Dockerfile` and in the tests, which fail when the two differ, but nothing says that a newer release is out.
- **7.4:** the texts are in `web/src/text.ts`. The language of the document, its title and the text shown until the client runs are written into `index.html` by the build, in English.
- **7.5:** nothing listens on 8443 yet.
- **7.6:** the names a request may give, and AC5 with a session.
- **7.8:** a `Worker` is refused by Trusted Types under this policy.
- **CI:** the job of the browsers has never run on GitHub. It downloads several gigabytes and builds `vilicus` without a cache; its limit of 30 minutes is an estimate.

## Review

### First round

An independent review of `5c77449c` found the client sound as it is served, with two findings to settle before the merge. All thirteen are settled.

| Finding | What was done | Test |
|---|---|---|
| 1. The lint missed ways to HTML and script. One, a template of Lit made by hand, passes Trusted Types too | The lint allows what the client uses and refuses the rest. T112 and D180 say what it alone holds and what it does not see | Each way of the review is a case of `lint.test.mjs`; "what is allowed and used by nothing is refused" |
| 2. The changes of the bundle were folded in a pull request, and its check rested on esbuild | `linguist-vendored` in the place of `linguist-generated`. The files are found, and the names and texts counted, with the TypeScript compiler. The development build of Lit is not meant to be served, so R102 states that limit | `test_its_changes_are_shown_in_a_pull_request`; `bundle.test.mjs` |
| 3. `/?a=1` was a 404 that showed the home page | A page is found by its path | `nothing_but_a_plain_read_is_for_the_client`; the page `/?a=1` in the browsers |
| 4. HEAD got a 404 | As GET. Another method on a page or a file gets 405 | `a_page_is_there_for_a_head_and_refuses_what_does_not_read` |
| 5. The focus was lost when "Try again" succeeds | It goes to the title, as it does after going back | The keyboard test, and "forth and back" |
| 6. Three sentences said too much | D180 and T112 corrected | |
| 7. The answers of the API had no policy | `default-src 'none'; frame-ancestors 'none'`, and `same-origin` for resources | Each answer of `api/tests.rs` |
| 8. An unknown address asked for the state for ever | Asked on the home page alone, and not while hidden | "the state is asked for where somebody sees it, and nowhere else" |
| 9. A blank page when the script does not load | A sentence stands in for the client until it runs | "a client that does not load says so" |
| 10. Lit without its licence | `LICENSE.Lit.txt` in the package | "the licence of Lit that the package ships..." |
| 11. No probe for a WebSocket or a module of `blob:` | Both, with `data:` and another origin | The probes |
| 12. Names that are none in the policy | The lengths of the DNS, no hyphen at an end of a label, no number at the end. The README says that a proxy passes on `Host` | `a_name_has_the_lengths_of_the_dns`, `frames_come_from_the_content_origin_alone` |
| 13. A heavy job | No debug information, and a limit of 30 minutes | |

**Found while settling 11:** the page gave its script the nonce, and such a script hands it to each module it imports as it runs. The probes loaded modules from another origin, from `blob:` and from `data:` under the policy, in all four browsers. The page had no nonce any more after that, and they were refused; the second round took it out of the policy too.

### Second round

On `674b02c7`: two findings to fix before the merge, and four lesser ones. All are settled.

| Finding | What was done | Test |
|---|---|---|
| 1. The browser tells a page its own policy, nonce included, in the report of a refused load. With it, both versions of Firefox ran a module of another origin that a link had loaded, and both of Chrome sent the request | No nonce at all. The function that made it and the answer 500 are gone | The probe `module_loaded_before`. Against the executable of `c3c40ff4`, which had the nonce, it fails in the four browsers as the review says |
| 2. `unsafeHTML` passed by a relative path | A relative path leads to `web/src/` or to an SVG of `doc/assets/`. The bundle test names the six files of Lit it expects | Six cases of `lint.test.mjs`; "the imports lead to nothing but the client, the logo and Lit" |
| 3. The lint knew names by module, and not by scope | A module may not give the name of a global to something of its own, and a table is a constant declared once | Four cases of `lint.test.mjs` |
| 4. What a bundler takes out was not seen | The client's part is compared both ways. R102 names what is still not seen | "the client's part of the script has each name and text as often as its sources" |
| 5. One dropped connection failed the job | Each download is tried again, up to five times; the hashes are pinned | |
| 6. A sentence of D180 | Corrected | |

## Decision

**D180** is recorded in `doc/decisions.md`, with the edits it asked of D26, of the spine and of the PRD. The risks R102 and R103 are in `doc/architecture.md` and the threat T112 in `doc/threat-model.md`. The owner accepted it on 2026-12-25 and asked for HSTS, which came after this story, with the risk R118.

## Result

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass** | `every_built_file_is_embedded`, `what_the_document_asks_for_is_served`, `every_listener_serves_the_client`, `a_path_is_looked_up_and_never_opened`, `bundle.test.mjs`; `web/check.sh` fails on one byte of difference |
| AC2 | **Pass**, without a nonce (Deviations) | `a_page_has_the_policy_of_the_client`, `every_file_of_the_client_has_the_same_guards`; in browsers, the probes and "no page of another origin holds the client in a frame" |
| AC3 | **Pass** | `web/lint.mjs` in `web/check.sh`; `web/test/lint.test.mjs`, a case for each refusal |
| AC4 | **Pass**, Android emulated | Each page of the Gateway in the four browsers, twice, without a violation, a console message of the policy or a request elsewhere. The same watcher sees the violations of the probes |
| AC5 | **Pass** without a login (Deviations) | `assertNothingKept`, after each page and each state |
| AC6 | **Pass** | The probes in the module of the page; the control page, where all of them succeed; "Lit makes its policy before a line of the client runs"; the probe `second_lit_policy` |
| AC7 | **Pass** for the policy | `frames_come_from_the_content_origin_alone`; in browsers, a frame from elsewhere and one that sends itself elsewhere reach nothing, by the log of that origin |

**Merged** with the epic at `31b218ef`, as `5b0ed1e7`, and at `1186b9ec`, which has Story 10.1, as `c3c40ff4`. The second had conflicts in `ci.yml` and `release_gates.toml`; both sides are kept. `ca0078de` then took one more fix of a test of the Core. The figures below are those of `12495e13`, the last commit before this file, after the second round.

**Gates,** from an LF export in `rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a`, all exit 0: `cargo fmt`, `clippy -D warnings`, `cargo build`, `cargo test --workspace` (1895 passed, 8 ignored), the CI unit tests, `check_workspace.py`, `check_supply_chain.py` with and without `--vendor`, `check_packaging.py`, `check_sqlcipher_source.py`, `check_hpke_wording.py`, `check_units.py`, `release_gates.py check`, `check_web.py`. Also `web/check.sh`, the argon2id, HPKE and MCP oracles, and `ci/key_memory.py`. This story changes no Cargo manifest or lockfile, so `cargo deny`, `vet` and `audit` were not run.

**Browsers,** by `web/browser/run.sh`: Chrome 159.0.8154.112 and 158.0.8127.107, Firefox 162.0.2 and 161.0.1, each as a desktop and as an Android phone: 120 tests, all pass.

**Each commit** of both rounds was checked alone, by `web/check.sh`, the lint and the checks above, and the tests of `vilicus-gateway` and `vilicus`. The browser tests ran on the last one of each round.

**Mutations,** all refused. In the executable, against the browsers: remote images, styles and requests with inline styles; frames and forms to anywhere; no Trusted Types; a second policy; no styles; no `frame-ancestors`; a client that writes to `localStorage`; one that sets an inline style; since the review, `connect-src` with `wss:`, `script-src` with `blob:` and `data:`, a client that asks on every page, one that asks while hidden, and one that leaves the focus where it was, after "Try again" and after going back; a policy with a nonce, by its attack. In `web/`: a line more in the bundle, a source changed without it, a logo with other line ends, `innerHTML`, a colour too pale, a module before Lit; the tests of the lint and of the bundle hold their own.

**Found by the checks on the way:** the first bundle came from logos with the line ends of Windows, so CI would have built another; the build refuses that now. The first place of the bundle, `web/dist/`, is one that no shipped crate may include from (D102), so it moved into the crate.

**In the Debian 13 VM,** `package-gateway` passed with the package built from `12495e13`: it asks the setup listener for the client, its policy and each file it names. The six other package gates ran before the second round, with the package of `c3c40ff4`: `package-executables-start`, `package-installs-upgrades-and-goes`, `package-purge-erases-once-confirmed`, `package-core-ready-and-stopped` and `package-units-are-confined` passed. `package-units-hold-their-profile` failed: it connected to the Gateway right after a start of the target, before its sockets listened. The gate waits for the socket now (`7b3cb220`), and passed twice.

**Not run:** the other release gates; the jobs on GitHub's runners, since nothing was pushed; a real Android phone.
