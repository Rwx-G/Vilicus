---
title: 'Passkey authentication and action-bound step-up'
epic: 7
story: 6
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-10, FR-50, D71, D33, D117, I33, AD-8, E2, E24, D124, D138, D183, DC-79]
---

# Story 7.6: Passkey authentication and action-bound step-up

As a member,
I want to log in with a passkey and confirm sensitive actions with a step-up bound to exactly that action,
So that one assertion can never be spent on a different action, a second execution or a time window.

**Acceptance Criteria:**

**AC1 (FR-10, E2, E24)**
**Given** an instance name with a valid certificate
**When** a member registers and later asserts a passkey, which the Core verifies itself (D183)
**Then** registration and login succeed on the instance name on every supported browser
**And** every login, success or failure, is audited

**AC2 (D71, AD-8, I33)**
**Given** an H action that needs a step-up
**When** the member requests it
**Then** the Core first creates a pending action and derives the WebAuthn challenge from its canonical hash (AD-13)
**And** the assertion authorizes that pending action only

**AC3 (I33)**
**Given** a valid assertion for pending action A
**When** it is presented for action B, for A a second time, after A expired or completed, or against a challenge not derived from a pending action's hash
**Then** each is refused, verified by a property test

**AC4 (FR-10, D33)**
**Given** any step-up, pairing or recovery request
**When** a TOTP code is offered as the factor
**Then** it is refused

**AC5 (FR-10, FR-50, D117)**
**Given** the FR-50 surface table
**When** the routes are enumerated
**Then** no V0.1 route enrolls a TOTP factor, unless the E2 login fallback of D117 has been taken, which adds the enrolment surface with its FR-50 row

**AC6 (D124, D71, AD-13)**
**Given** an H action that needs a step-up
**When** the Core prepares the step-up
**Then** the pending request carries a 128-bit identifier from the Core's CSPRNG, the Core stores its canonical bytes and executes only those after approval, and the challenge is `SHA-256("vilicus/v1/step-up" || session handle || request hash)`, the session handle being `SHA-256("vilicus/v1/session-handle" || session identifier)`, so the bearer secret of the cookie never enters a challenge, a log or an audit record
**And** at approval the Core checks, in order, a logged-in session, a request of this session (another session's request reads as unknown), the presented hash, single use (checked and set atomically under one lock), expiry, the challenge recomputed for the presenting session against the stored one, the assertion, and the signature counter; two identical actions never share a challenge, so an audit check recomputes from the stored request and the session handle.

**AC7 (D124, D183)**
**Given** a challenge that the Core makes itself, so that no library has to be brought to use it
**When** the Core verifies a registration or an assertion
**Then** it follows the steps of WebAuthn Level 3 over the primitives of aws-lc-rs, refuses what it does not know, and each refusal has its test
**And** the challenge of a registration, of a login and of a step-up are of different types, so that none passes for another, and an accepted assertion opens a session or runs an action only once its counter is stored
**And** `webauthn-rs`, outside the workspace and with a lockfile of its own, judges the same inputs in CI: each of its answers that differs from the Core's is one the test expects, the Core being the stricter.

**AC8 (D124)**
**Given** a credential used in several ceremonies
**When** an assertion arrives
**Then** the Core refuses a signature counter that does not exceed the last one it saw for that credential across every ceremony (both zero means no counter), and compares and stores it in one transaction, so that two step-ups started together never both pass with the same value
**And** the browser's prompt timeout is a named constant, every ceremony (registration, login, step-up) expires on the Core at that timeout plus a named slack, and the server's refusal of an assertion without user verification stays covered by a ceremony test, since browsers refused first in every run (gate E2L-3).

**AC9 (D138, FR-4, DC-79)**
**Given** the Core's WebAuthn relying party
**When** a registration or an assertion arrives
**Then** it accepts only the instance name as RP ID and `https://<instance name>` as origin (WebAuthn Level 3), so a credential or an assertion made on `localhost` or on an IP address is refused server side, whatever the browser did (Story 1.4: on `localhost` both Chrome and Firefox run the ceremony over the temporary certificate)
**And** a test presents a ceremony from a `localhost` origin and from an IP origin and finds both refused.

**AC10 (Story 7.1, D177)**
**Given** a page of another site whose name was made to lead to the private address of the instance (DNS rebinding)
**When** it sends a request that carries its own name as `Host`
**Then** the Gateway refuses it on every route: once the instance has its name, `Host` is that name; before that, it is an address the setup listener has. Story 7.1 refuses a request with no `Host`, several, or a malformed one, and does not look at which it is
**And** this holds from the first route that tells more than whether the instance is set up, or that changes anything: a story that adds such a route before this one brings the check with it
**And** a test sends another name, on the listener of a reverse proxy too, and finds it refused.

**Decision tasks:**
- [x] Settled by FR-50: TOTP enrolment is not reachable in V0.1, and the refusal tests stay; only the E2 login fallback of D117, where TOTP temporarily becomes the primary second factor, adds its surface.
- [ ] Settle whether Firefox with a real authenticator accepts an allow list of two credentials: its WebDriver virtual authenticator refused every such list, immediately, while Chrome's accepted them (Story 1.4, settled task 8; gate E24-2). `doc/research-notes.md` section 4 holds it as **open**, blocking the E24 gate of V0.1; step 5 of Story 1.4's manual procedure (a second passkey for the same user on another authenticator, then a login naming both) is the test. **Still open**: it needs two real authenticators. It blocks nothing here any more, since neither a login nor a step-up sends a list (D183).

**Dependencies:**
- Story 7.2 (client API types)
- Story 5.2 (Core state for pending actions)
- Story 1.5 (E2 login half result; D124)
- Story 1.4 (E24 result; D138)

**References:**
- `doc/prd.md` FR-4, FR-10, FR-50, DC-79
- `doc/architecture-spine.md` AD-8, AD-13, Stack
- `doc/ai-safety.md` I33
- `doc/decisions.md` D33, D71, D117, D124, D138, D183
- `doc/research-notes.md` E2, E24, section 4
- `spikes/passkey-stepup/` (`src/rp.rs`, `src/stepup.rs`, `src/action.rs`, `tests/ceremonies.rs`)
- `doc/qa/gates/1.5-e2-passkey-login-and-action-bound-step-up.yml` (E2L-1 to E2L-3)

## Implementation Notes

| Where | What |
|---|---|
| `vilicus-proto`, `webauthn` | The readers of the client data, the authenticator data and the attestation object. A fuzz target covers them |
| `vilicus-crypto` | The signatures (ES256, RS256) and the key that makes the challenge of a login, both over aws-lc-rs |
| `vilicus-core`, `passkeys/ceremony` | The steps of the standard. `passkeys/access` is the service: login, logout, registration, step-up. `sessions` and `step_up` hold what is kept in memory |
| `vilicus-storage`, `core_db` | The name of the instance and the passkeys, among the rows that are authenticated together |
| `vilicus-core`, `gateway/external` | Who sees the external content of a record |
| `vilicus-gateway`, `host`, `cookie`, `api` | Whom the Gateway answers for, the cookie, the bodies and the rule on other sites |
| `web/` | The page of the login, and `Confirm`, from which each action to confirm makes its element. It shows what the signed bytes say. No page of this version has one |
| `oracles/webauthn` | The comparison with `webauthn-rs-core` |

**What later stories connect:**

| Story | What it calls |
|---|---|
| 7.7 | Signs the requests of a session with the key of the device: `Access::session` is where a session is looked up, for every request |
| 8.2, 8.4, 9.1, 9.9 | `Access::begin_registration` and `finish_registration`, once they know that this person may have a passkey. The routes and pages are theirs |
| 8.3 | `Access::name_instance`. The Gateway reads the name when it starts, so a new name needs a restart. The operator has to be told that an unnamed instance behind a proxy is reached by a private address alone (R114) |
| Those with an H action | An implementation of `StepUpAction`, `Access::begin_step_up`, and an element made from `Confirm` (`web/README.md`), which reads the parameters of the action and says them |
| The first with a record that has external content | The place where the Core looks for it, in `crates/vilicus-core/src/gateway.rs`: it says in which partition the record is, and gives the text in NFC. A page then mounts the component of Story 7.5. Which members see such a record of the household is for that story to say |
| Those that suspend or remove a member | `Access::end_sessions_of`, which also stops a login and a registration under way. It bars no login that comes after: no member has a status yet, so the job that verifies a login has none to look at. Story 9.10 AC5 has it look |

## Deviations

- **AC1:** no route registers a passkey, because nothing in this version can say who may have one. The ceremony is complete and tested through the testbed, over the Gateway and in browsers. In the shipped executable no setup ends yet, so its page says that the instance is not set up, and offers no login.
- **AC1, "every supported browser":** the authenticators are the virtual ones of Chrome and Firefox. Safari, Android and real authenticators were not tried.
- **AC1, "every login is audited":** each success is. Of the failures, a bounded number and then one each minute; the journal counts the rest (R115).
- **AC6, "an audit check recomputes":** the check needs the stored request, which the Core has while it is pending and one lifetime after. The audit log has the keyed hash of the parameters (D176), so the challenge cannot be recomputed from the log.
- **AC7** is rewritten, as are the parts of AC1 and AC8 that named `webauthn-rs`: the owner decided on 2026-12-24 that the verification is ours.
- **AC10:** behind a proxy the Gateway cannot know at which address the proxy was reached, so an unnamed instance answers there for any private one (R114). While the Core cannot say which name holds, as before the instance is made, any host gets the page, without data, and the API answers for the address it was reached at alone (R103).

## Choices made without the owner

All are in D183. The owner accepted three on 2026-12-25: every authenticator without attestation and always with user verification, the refusal of a passkey that changed, and no lock-out. The rest is Proposed. Those that somebody could want otherwise:

| Choice | Instead of | Why |
|---|---|---|
| No attestation asked for (R116) | Knowing the model of the authenticator | Browsers warn, and the household keeps the authenticators it has |
| A passkey that changed its backup eligibility is refused for good | Taking the change, as some libraries do | The standard forbids it; the member is told to register again |
| Unknown credential ids are refused faster than known ones (R111) | The same work for both | Anybody could keep the writer of `core.db` busy |
| No limit on failed logins | A lock after some | A stranger could lock the household out |
| One input of the PRF for the instance, with a version | One for each credential | A login has no list to name them in, and the version lets it be rotated. To be tested with E2 |
| External content of a member's own partition alone | That of the household for every member | Nobody has said which members see what, and no record has any yet |
| 16 sessions of a member, 8 requests of a session, 32 KiB and 10 seconds for a body, 30 entries of failures and then one a minute, of the logins together and of each member | Other numbers | No document fixes them (`[ASSUMPTION]`) |

## Open points

- Real authenticators, and whether Firefox takes a list of two with them, need hardware.
- A new login in a browser leaves the session of the cookie it replaces until its 15 minutes without use are over.
- What somebody else wrote, such as the name of a file, can be made to look like something else where a confirmation shows it. No action has such a text yet; `web/README.md` says it to whoever writes the first.
- The secret of a session cannot be wiped from the buffers of TLS, HTTP and CBOR (R112).
- A native Android application has its own form of origin, which is refused today.
- Each request to the API takes about 43 ms in the Gateway, as before this story. It looks like the delay of small TCP segments; nobody has looked into it.
- What the browsers signed is recorded in `crates/vilicus-proto/tests/data/webauthn/browsers.json`; it is written again when the browsers of the tests change.

## Review

An independent review read the verification (`ed4ae9a1` to `835b0aa1`) before anything was built on it: sound, nothing critical or high. Its findings and what became of them:

| Finding | What was done |
|---|---|
| M1, nothing said which member or which purpose a ceremony was for | `dcb0e318`: a type for each purpose, and a step-up names its member |
| M2, no decision covered the change | D183 |
| M3, a changed backup eligibility was refused before the signature | `dcb0e318`: after it, and `90cfbf3c` tells the member |
| L1, an RSA key a few bits short registered | `eeb61303` |
| L2, L3, L6, L7, tests that were missing and texts | `dcb0e318` |
| L4, one answer for every refusal, and the time it takes | `90cfbf3c`; the time is R111 |
| L5, passkeys that need no list, and the input of the PRF | `90cfbf3c` and `doc/key-management.md` |

The report leaves some things to the callers. Each has a test:

| What | Test |
|---|---|
| The member and the purpose of an assertion | `a_member_does_not_confirm_for_another`, `the_passkey_of_another_member_confirms_nothing` |
| A challenge is good once and for a time | `a_login_is_good_once_and_for_a_time`, `a_registration_is_good_once_and_for_a_time`, `a_request_is_confirmed_in_time_or_not_at_all`, `one_of_two_logins_at_once_with_one_challenge_succeeds` |
| A credential id is registered once | `a_registration_that_does_not_fit_what_is_stored_is_refused`, `the_passkeys_are_kept` |
| The counter is compared and stored together | `one_of_two_assertions_with_one_counter_is_accepted`, `the_counter_goes_up_across_every_ceremony` |
| `Refusal::Counter` raises an alert | `a_counter_that_does_not_go_up_is_told_to_the_adults` |
| The browser is offered what the Core reads, and makes a passkey that needs no list | `passkeys.test.mjs`, "a member registers a passkey" |
| The client reads one refusal | `every_login_that_is_wrong_reads_the_same_and_is_recorded` |

A second review read the whole story at `71fc91ea`: merge, with D183. No way in without a passkey, no action that its member did not sign for, and no change by another site. It closed the findings above and made these:

| Finding | What was done |
|---|---|
| M4, a registration that was begun survived the end of the sessions of its member | `48e1cb8f`: it ends with them, wherever it is. The scenario is `a_registration_ends_with_the_sessions_of_its_member` |
| L8, an input of the PRF that could never change | `3bcdd1a9`: it has a version, and `doc/key-management.md` and D183 say how a rotation goes |
| L9, strangers kept the refused step-ups of a member out of the audit log | `a47a0f23`: what fails in the session of a member has a bound of its own for each |
| L10, L14, five changes of the code that no test saw | `ff963715`, `64e8c0f1`: a test for each, and each is seen now |
| L11, a sign-in that a compromised Gateway turns into a step-up | `3bcdd1a9`: R40 and T120 say it |
| L12, a confirmation showed what the page said, and not what was signed | `5ef000a2`: the element reads the bytes it hashes |
| L13, the cookie goes to every port of the name | `3bcdd1a9`: R112 and `packaging/README.md`; Story 8.3 tells the operator |

## Decision

D183, **Proposed**: passkeys, sessions and step-ups. It amends D124 and D4. New risks R110 to R116, new threats T119 to T123.

## Result

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass** in the testbed (Deviations) | In four browsers: "a member registers a passkey, signs in with it and out, and no script sees the session", "the audit log has each sign-in, and each that failed with its reason". In the Core: `a_member_logs_in_with_their_passkey_and_the_log_has_it`, `every_login_that_is_wrong_reads_the_same_and_is_recorded` |
| AC2 | **Pass** | `a_confirmed_request_runs_once_as_its_bytes_say`; in browsers, "what a member confirms is done once, and nothing else is" |
| AC3 | **Pass** | `a_property_of_every_sequence_of_confirmations`, `each_check_of_a_confirmation_refuses`, `a_challenge_that_is_not_derived_from_the_request_is_refused` |
| AC4 | **Pass** for the login and the step-up | `a_totp_code_is_refused_as_the_factor_of_a_step_up`, `a_body_that_is_not_as_it_must_be_is_refused_and_the_core_not_asked`. No pairing or recovery route exists yet |
| AC5 | **Pass** | `no_route_enrols_a_totp_factor`, over every route |
| AC6 | **Pass** (Deviations) | `each_check_of_a_confirmation_refuses`, `the_challenge_of_a_step_up_is_of_one_request`, `a_session_that_ends_during_a_step_up_runs_nothing`, `the_secret_of_a_session_is_in_no_debug_form` |
| AC7 | **Pass**, as rewritten | `each_step_of_a_registration_refuses`, `each_step_of_an_assertion_refuses`, `an_assertion_with_any_bit_turned_is_refused`, `the_vectors_of_level_3_are_accepted_or_refused_for_a_reason`, `the_ceremonies_of_the_browsers_are_accepted`; `oracles/webauthn` |
| AC8 | **Pass** | `the_counter_goes_up_across_every_ceremony`, `one_of_two_assertions_with_one_counter_is_accepted`, and the tests of time above; without user verification, `each_step_of_an_assertion_refuses` |
| AC9 | **Pass** | `a_ceremony_on_localhost_or_an_address_is_refused`, `an_instance_without_a_name_has_no_ceremony` |
| AC10 | **Pass** (Deviations) | `a_request_for_another_name_is_refused_on_every_listener`, `a_request_of_another_site_reaches_no_route`; in browsers, "another origin of the same site changes nothing with the cookie"; the gate `package-gateway` |

**Merged** with the epic at `5c32609b`, as `3e5e345d`; at `47b26416`, with Story 7.4, as `8fc589da`; at `28ff4707`, with Story 7.5, as `e65502fc`; and at `f2eba4e6`, with the tests mended that depended on the speed of the host, as `49c1ebd8`. The texts of this story are in both catalogs. The page says nothing before the answer about the session, which is the one that will bring the language of the member.

**External content** (Story 7.5) is asked for in a session, and the Core decides by it (`253b6094`). Refused are who shows no session, one that has ended, also while the record was read, and the record of anybody else, which is told as one that does not exist: `a_route_of_a_session_is_refused_without_one`, `content_is_asked_for_in_a_session_alone`, `nothing_is_looked_for_without_a_session_that_lasts`, `a_session_that_ends_while_the_record_is_read_gets_nothing`, `a_member_sees_what_is_in_their_own_partition_and_nothing_else`. The origin of the content answers under the name of the instance alone too: `content_is_served_under_the_name_of_the_instance_alone`. No module has such a record yet, so the product still gives none and no page shows any.

**Gates,** from an LF export in the pinned Rust image, on each commit alone that changes more than documents: `cargo fmt`, `clippy -D warnings`, `cargo build`, `cargo test --workspace` (2123 passed and 8 ignored on the last one, `253b6094`), the CI unit tests, and the checks of the workspace, the supply chain (with `--vendor`), the packaging, SQLCipher, the wording on hpke, the units, the release gates and the web client. All passed but for one run of the tests on each of `c34269c4`, `a7c214ca` and `48e1cb8f`, below. `d5ba1be8` and `ed8c26ee` change a browser test and a gate of the VM alone. On the last merge, `49c1ebd8`: `cargo fmt`, `clippy`, `cargo test --workspace` (2124 passed), five of the checks and the tests under load. The browsers and the VM did not run again on it: what it brings is in the Core, tests for the most part. Also `web/check.sh` and the fuzz coverage with the pinned nightly on the last commit. Before the second review, and not since, as the code they test has not changed: the four fuzz targets this story touches (five minutes each, no finding), the key memory test, and the oracles for argon2id, hpke, mcp and webauthn. The lockfile of the workspace did not change by this story; that of the new oracle has one advisory, on a crate it names and never compiles, with an exception that says so.

**Browsers,** Chrome 159.0.8154.112 and 158.0.8127.107, Firefox 162.0.2 and 161.0.1, with the executable of `253b6094`: `web/browser/run.sh`, 244 tests, all pass; `web/browser/external.sh`, 199 tests, all pass, those of `d5ba1be8`.

**Mutations.** Each check of the verification, the sessions, the step-up, the cookie, the host and the bodies was taken out or bent, and those the review saw survive were tried again. Five survived at first: the session of a spent request, its member, the refusal of unknown passkeys before the writer, and an action whose entry was refused each got the test that was missing (`c13fc2b7`, `c34269c4`, `662ee4fa`, `f689bad0`); the fifth put the same member back, and a mutation that names another is refused. After the second review: 12 in the Core and the Gateway, with the five it had seen survive, 16 in the reader of the client, and 14 at the way to external content. All are refused.

**In the Debian 13 VM,** `package-gateway` passed with the package built from `d5ba1be8` and the gate of `ed8c26ee`. It had failed twice, and was right the first time: before `vilicus instance create` the Core has no name to read, and the Gateway then refused even to say that the instance is not set up. `ee2a0c1b` has it answer at its address. The second time it still expected a content origin to say "not found" on such an instance, where the name is not known and nothing is served under any.

**Under load:** the tests of the passkeys and of the Gateway's service in the Core, and in the Gateway those of the name, the hosts and the content, passed 100 times out of 100, eight at once.

**Found by the gates on the way:** the key memory test had no reason on record for the raw key of the logins, of which an ordinary use leaves no copy to compare with (`a7c214ca`); the Core itself leaves none. `one_address_has_its_share_of_the_places`, of Story 7.1, failed once on `a7c214ca`: a request of the second device could take the wait of the first. The test now waits until those are taken.

**Seen once, and mended in the epic since:** three tests of `audit::tests::end`, which this story does not touch, failed on `c34269c4` while the machine built and ran several other things: the writer of `core.db` had no place in time (`Busy`). They passed 60 times out of 60 afterwards, eight at once. `a_connection_that_cannot_be_closed_keeps_its_place`, of the sockets, which this story does not touch either, failed on `48e1cb8f` and then once in 100 runs, eight at once: the Core never asks about as many clients as the test waits for.

**Not run:** the other release gates in the VM; the jobs on GitHub's runners, since nothing was pushed; the check of the key memory test that needs `systemd-coredump` on the host; a real authenticator, Android, Safari.
