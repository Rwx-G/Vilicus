---
title: 'Device key signed requests and session hardening'
epic: 7
story: 7
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-15, FR-17, AD-21, D35, D90, E22, D122, D184]
---

# Story 7.7: Device key signed requests and session hardening

As a member,
I want every request from my browser signed by a key that cannot leave it,
So that a stolen session cookie alone is useless.

**Acceptance Criteria:**

**AC1 (FR-15, AD-21, D35)**
**Given** a browser completing pairing
**When** it registers with the Core
**Then** it holds a non-extractable ECDSA P-256 key created with WebCrypto, whose public key the Core registers and alone verifies

**AC2 (AD-21, D122)**
**Given** a paired browser with a web session
**When** it sends a request
**Then** it signs, with ECDSA P-256 and SHA-256 (WebCrypto `sign`, a 64-byte `r || s` signature), the byte string fixed by D122, which that algorithm hashes once (D184; the spike hashed it twice): `vilicus/v1/req` (14 bytes), the 16-byte session id, the counter as 8 bytes big-endian, the length of the method as 4 bytes big-endian and the method, the length of the path with its query as 4 bytes big-endian and the path with its query, and SHA-256 of the raw body; the public key is the 65-byte uncompressed point of `exportKey('raw')`
**And** the Core verifies the signature (`ECDSA_P256_SHA256_FIXED`) and accepts a counter only above the last accepted one, a refused request not advancing it, and checks that the CBOR request equals its own decoding of the raw body, refusing any mismatch or replayed counter
**And** the client sends the signed requests of a session one at a time, in counter order, because two requests in flight can arrive out of order and the later counter then refuses the earlier one (tests as `ac1.concurrent_signed_requests_serialized` and its out-of-order control in `spikes/browser-device-key/`)

**AC3 (FR-17, D90)**
**Given** a web session
**When** its cookie is issued
**Then** it is `__Host-`, `HttpOnly`, `Secure` and `SameSite=Strict`
**And** the session ends after 15 minutes without activity and after 12 hours at most, with revocation checked by the Core on every request

**AC4 (FR-15, FR-17)**
**Given** a valid session cookie copied to another client without the device key
**When** that client sends requests
**Then** every request is rejected

**AC5 (FR-15)**
**Given** a browser whose data was cleared
**When** it returns to the instance
**Then** it is treated as unpaired

**AC6 (E22, D184)**
**Given** the owner's decision of 2026-12-25 (4 hours in the place of the 15 minutes of E22's fallback, which its desktop part did not need; back to 15 minutes on Android if E22 fails there, gate E22-1)
**When** a session stays active
**Then** it is re-proven by a passkey assertion after 4 hours of activity, and the member is told so

**AC7 (FR-17, D90)**
**Given** a web session that ended after 15 minutes without activity or after 12 hours
**When** the member returns on the same paired browser
**Then** a new session starts only after a passkey assertion
**And** the device key alone never re-opens a session

**AC8 (D122, AD-21)**
**Given** a device public key to register, at enrollment or at pairing
**When** the Core registers it
**Then** it requires a proof of possession, an ECDSA signature by that key over `vilicus/v1/device-pop`, a length-prefixed context (the enrollment token or the pairing binding message) and the key, and refuses a registration whose proof is missing, zero or made by another key
**And** a session opened by the passkey login of AC7 is bound to the device key by a signature over `vilicus/v1/session`, the device id and a single-use Core nonce valid 60 seconds, refused when expired or presented for another device.

**AC9 (D122)**
**Given** the Core's session state
**When** the Core restarts
**Then** sessions, which live in the Core's memory, do not survive it, and the browser opens a new one as AC7 and AC8 state
**And** every lifetime (session challenges, nonces) is checked on a monotonic clock, and the Core never uses a signature as an identifier or a deduplication key, because ECDSA signatures are malleable (WebCrypto does not normalize `s` and aws-lc-rs accepts both forms); replay protection rests on the counter and single-use nonces.

**Dependencies:**
- Story 7.6 (passkey login)
- Story 1.3 (E22 result; D122)

**References:**
- `doc/prd.md` FR-15, FR-17
- `doc/architecture-spine.md` AD-21
- `doc/architecture.md` section 6
- `doc/decisions.md` D35, D90, D107, D122
- `doc/research-notes.md` E22
- `spikes/browser-device-key/` (`src/device.rs`, `src/core.rs`, `web/static/common.js`, `tests/core_flows.rs`)
- `doc/qa/gates/1.3-e22-browser-device-key-pake-and-signed-confirmations.yml` (E22-1)

## Decision

D184: how requests are signed, and when a member is asked for their passkey again. The owner decided the 4 hours of AC6 on 2026-12-25; the rest is **Proposed**. It corrects D122: the bytes are hashed once, and no session opens with the device key alone. R112 is closed. New risks R120 to R122, new threats T124 to T128.

## Deviations

- **No route registers or removes a device.** As with passkeys (Story 7.6), that waits for the stories that know whose device it is: 8.4, 9.1, 9.7 and 9.8. The functions of the Core and of the client are there, and the testbed calls them. So nobody signs in to an installed instance yet.
- **The bytes of AC2 are hashed once.** The criterion was written from the spike, which hashed them twice.
- **The frame of external content is not signed.** A frame cannot be. Its address has a ticket that a signed request asked for (D184, point 7).
- **A session that has to be proven** still lets its member log out, and asks for nothing else but a passkey.

## Result

The tests of the Core are in `crates/vilicus-core/src/passkeys/`, those in browsers in `web/browser/passkeys.test.mjs`.

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass** in the testbed (Deviations) | "the key stays in the browser, and a browser without it says what to do"; `what_another_library_signed_is_taken` |
| AC2 | **Pass** | `a_request_that_its_device_did_not_sign_so_is_refused`, `what_the_gateway_read_is_what_was_signed_or_nothing`, `a_request_is_good_once_and_in_its_order`, `one_of_many_copies_at_once_is_let_in`, `a_request_refused_as_unproven_keeps_its_number`, `a_request_signed_ahead_ends_with_the_next_passkey`, `a_lost_answer_shuts_nobody_out`; `the_request_goes_on_as_it_came` in the Gateway; "requests at once from several tabs arrive in the order of their counters", with the control that sends them out of order |
| AC3 | **Pass** | Story 7.6 for the cookie; `a_session_lasts_by_what_its_member_does`, `a_session_does_not_last_by_passkeys_that_are_refused`, `a_session_that_is_proven_ends_at_its_time` |
| AC4 | **Pass** | `a_stolen_cookie_alone_opens_no_route`, over every route; "a stolen cookie is worth nothing, and its member notices nothing"; for the content, `a_ticket_is_good_once_for_its_record_and_its_session` |
| AC5 | **Pass** | "the key stays in the browser, and a browser without it says what to do", "a browser that keeps nothing says so", "a browser whose counter went back is told, and signs in again", "a store that does not answer, and a browser without locks, stop no page for good" |
| AC6 | **Pass**, with the owner's 4 hours | `a_member_shows_again_that_it_is_them`, `a_proof_is_of_the_member_for_this_session_and_good_once`, `a_step_up_proves_the_session`; "a member shows now and then that it is still them, and the session goes on" |
| AC7 | **Pass** | `a_session_that_is_over_is_not_opened_again_by_its_device`, `a_login_is_bound_to_a_device_that_signs_for_it` |
| AC8 | **Pass** in the testbed | `a_device_is_registered_with_a_proof_that_it_holds_its_key`, `the_nonce_of_a_device_is_good_once_and_for_a_time`, `a_member_does_not_log_in_on_the_device_of_another` |
| AC9 | **Pass** | Sessions have no table. `a_request_is_good_once_and_in_its_order` takes either form of a signature, once |

The review of the Core found it sound. It asked for one hash in the documents (M1), for a login that ends the earlier session of its device (L1), for failed passkeys that are no activity (L2), for two missing tests (L3), for repeats of a frame that read as no attack (L4, L5), and for the documents (L6, L7). All are done, and a text that somebody else wrote now has a type of its own in the client.

The second round looked at the client and the documents:

| Finding | What was done | Evidence |
|---|---|---|
| M2: a browser sends a signed request again by itself when its connection is cut, and the member was told that nothing was done | A read is asked once more; a change is in doubt; a step-up is asked for by the id of its call, and the Core says what became of it | "what became of a request whose answer was lost is told as it is", "a connection that is cut has nobody told what is not so" |
| M3: what was signed ahead outlived a passkey | Each passkey accepted in a session gives it another id to sign. The cookie stays | `a_request_signed_ahead_ends_with_the_next_passkey`, `a_lost_answer_shuts_nobody_out`, `a_request_for_an_id_of_long_ago_is_not_taken`, `a_session_does_not_last_by_questions_for_its_id` |
| L1: a test that did not hold | It lets the time run out after a refused proof and a refused step-up | `a_session_does_not_last_by_passkeys_that_are_refused` |
| L2, L3, L6: one tab stopped the others, times that did not fit, no locks | A turn is waited for 20 seconds and the store 10, then "Try again"; an answer 50, more than the Gateway takes; an element takes its question back; a browser without locks is told so | "a login waits for its turn, and a tab that waits too long says so", "a store that does not answer, and a browser without locks, stop no page for good" |
| L4: a login and the counter | Tests | the same, and "a login begins the counter again, whatever a script of the page did to it" |
| L5, L7, L8 and the vectors | What a page with a form does; what a copied profile and a script can do; the texts for a device that is refused; what another client has to know of the vectors | `web/README.md`, R120, R121, `signatures.json` |

**Gates** on `27613e2f`, from an LF export in the pinned Rust image: format, clippy, build, the tests of the workspace (2174 passed, 8 ignored), the CI unit tests, and the checks of the workspace, the supply chain (with `--vendor`), the packaging, SQLCipher, the wording on hpke, the units, the release gates and the web client. Earlier commits of the branch do not all pass alone: between the Core and the client that fits it, the browser tests fail, and the fuzz coverage test fails until its list has the new names.

**Browsers,** Chrome 159.0.8154.112 and 158.0.8127.107, Firefox 162.0.2 and 161.0.1: `web/browser/run.sh`, 292 tests, and `web/browser/external.sh`, 203 tests, all pass. They ran on `9ac01ec6`; the two commits after it change tests in Rust and the list of the fuzz targets alone.

**Mutations:** 35 of the first version and 15 of the new id. Two of each survived, and each got its test: a session that ends while it is proven, the query of a signed path, an id of long ago, and a question for the id that made a session last. The review ran 56 of its own on the Core.

**Under load:** the tests of the passkeys and of the Gateway's service in the Core pass 400 times out of 400, eight at once. Such runs found two faults of tests before: an order expected between tasks that have none, and a crash after the result, 1 in 100, because the fixture of the passkeys did not wait for the writer of `core.db` (`609ec6f9` has the cause).

**The oracle** of the passkeys agrees as before. The fuzz coverage passes, and `client_json` and `closed_types` ran 240 seconds each without a finding. The gate `package-gateway` passes in the VM with the package of `27613e2f`.

**Not run:** real authenticators, Android (gate E22-1), Safari; the other release gates in the VM; the jobs on GitHub's runners, since nothing was pushed.
