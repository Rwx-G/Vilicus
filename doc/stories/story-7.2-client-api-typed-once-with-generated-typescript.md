---
title: 'Client API typed once with generated TypeScript'
epic: 7
story: 2
status: done
author: Rwx-G
created: 2026-10-16
implements: [AD-14, FR-50, I24, D179]
---

# Story 7.2: Client API typed once with generated TypeScript

As a project maintainer,
I want every client request, response and error type defined once in Rust and generated for the web client,
So that the front end and the Core can never drift on request shapes.

**Acceptance Criteria:**

**AC1 (AD-14)**
**Given** the client API under its versioned prefix
**When** a request, response or error type is added
**Then** it is defined only in `vilicus-proto`
**And** the TypeScript types are generated from it, never written by hand

**AC2 (AD-14)**
**Given** a change to a `vilicus-proto` client type
**When** CI runs without regenerating the TypeScript types
**Then** the check that the generated types are current fails the merge

**AC3 (AD-14, FR-50)**
**Given** any request the Core refuses
**When** the client receives the error
**Then** it carries a stable error code, a message key and a retry class (`retryable`, `not_retryable`, `unknown_outcome`)
**And** never an internal message or a stack trace

**AC4 (AD-14)**
**Given** the route table of the client API
**When** a test enumerates every GET endpoint and calls it
**Then** no GET endpoint changes any state

**Dependencies:**
- Story 7.1 (Gateway translating HTTPS JSON into CBOR)
- Story 2.5 (`vilicus-proto` types and framing)

**References:**
- `doc/architecture-spine.md` AD-14, AD-19, Consistency Conventions (Errors)
- `doc/prd.md` FR-50

## Implementation Notes

**What it is.** `client_type!`, in `vilicus-proto`, takes each type of the client API once. It gives the Rust type, its CBOR towards the Core, and a constant that describes its shape. The JSON is read and written by the shape alone, and the TypeScript is printed from it.

| Where | What it holds |
|---|---|
| `crates/vilicus-proto/src/client.rs` | The table of the forms, the macro, the types |
| `client/shape.rs`, `client/json.rs` | The shapes, and the JSON read and written by them |
| `client/error.rs` | `ApiError`: every error a client can get |
| `client/route.rs`, `client/call.rs` | `ROUTES`: every request a client can make, and the envelope of those that change something |
| `client/compatibility.md` | What a client does with what it does not know: in the documentation and in the TypeScript |
| `client/sample.rs` | A record with every form, for the tests and the fuzz target; the feature `testing`, which no release has |
| `client/typescript.rs`, `client/tests.rs` | The printer and the vectors, compiled for the tests alone |
| `web/src/api/client-api.generated.ts` | What is printed |
| `web/src/api/values.ts` | Ids, instants, 64-bit integers and bytes in JavaScript, the one hand-written part |
| `web/check.sh`, `ci/check_web.py` | The types and the tests in Node; the npm packages |

**A type cannot be declared elsewhere.** The traits behind `to_json` are in a private module, so a type of another crate has no JSON, nor has text or a list alone. `serde_json` is a dependency of `vilicus-proto` alone, and of the tests of others.

**An error cannot carry a detail.** The body of every answer of the Gateway is a `ClientJson` until hyper takes it. Only `vilicus-proto` makes one, from a declared type or from `ApiError`, whose variants have no field. What hyper refuses itself, such as a malformed or a too large head, gets 400 or 431 without a body, or no answer at all.

**A call.** A request that may change something is `{"call_id", "body"}`. The table of routes takes its body as a type, so the envelope is asked for by all such routes and refused by the others. No route changes anything yet: the tests declare one, and the Gateway passes on the id with a request of the tests.

**An outcome is in doubt** only when the request may change something, a byte of it left, and no answer came. What would fail each time is not told as worth another try, and the operator hears of it, seldom.

**An error that is not known.** In TypeScript the code, the message key and the retry class of an `ApiError` may be `Unknown`: a `switch` or the use of a table with the known names alone does not compile. `web/test/older-client.ts` has the cases.

**The forms** are in the documentation of `client.rs` and in D179. In short: numbers that JavaScript holds, other integers as text, one text for each value, no `null`, and a refusal for everything not declared or given twice.

**The generated files are compared by `cargo test`,** so AC2 needs no job, no Node and no network. `VILICUS_WRITE_GENERATED=1` writes them again. Node has a job of its own, which checks that the printed types compile, that they refuse what they should, and that JavaScript writes the same JSON.

**The fuzz target `client_json`** reads the sample, a choice, a call and `InstanceState`, from seeds that are JSON. The scan that looks for decoders without a target now leaves out modules in files of their own that are for the tests alone.

## Deviations

- *AD-14, Kotlin.* Not printed: there is no Android client. The shapes have all it needs.
- *AC3, "any request the Core refuses".* A refusal of the Core that is not declared in `ApiError` reaches the client as `gateway.unexpected_reply`, or as `gateway.outcome_unknown` where the request may have had an effect. Its code is in the journal of the Gateway. A story that adds an error of the Core for clients declares it.
- *AC4, "calls it".* The Gateway's test calls each GET as a client does, against a Core that notes what it is asked. The Core's test sends the request of each GET on the Gateway's socket, and compares all its service holds before and after. No one test goes from HTTP to the state of the Core, and none would see a GET that wrote to a file or to `core.db`: the service reaches neither today.

## Choices made without the owner

The owner accepted D179 on 2026-12-24, the forms of the JSON and the envelope of a call included. The other choices are provisional until the owner has read them.

| Choice | Alternatives | What each costs |
|---|---|---|
| JSON read by the shape | serde derives with attributes | About 300 lines of ours. serde drops unknown fields and rounds nothing by itself, but each type must ask for each rule |
| `u64` as text | A number up to 2^53 | A client parses it. A number would be exact until the day it is not |
| A field that may be absent is left out, and `null` is refused | `null` for "none" | One form for one meaning. A client that has `null` drops the field |
| A choice is `{"kind", "value"}` | The form of the wire, `{"one": ..}` | JSON and CBOR differ. TypeScript tells the variants apart by `kind` |
| Text that is not NFC is refused | Normalized by the Gateway | A client calls `normalize()`. What a member saw is what is stored |
| The routes are declared in `vilicus-proto` | In the Gateway | The crate has names of HTTP. The Core, the clients and the tests read one table |
| TypeScript in this story | In 7.3 | A job with Node now. Without it, nothing showed that the printed file compiles |
| A call id beside the body, in one envelope (asked by the review, accepted with D179) | A header; a field of each type | Each body is one level deeper. A header would need D122 amended, and a field can be forgotten |
| An outcome in doubt for a request that reads is `gateway.core_unavailable` | The Core's own code | The client loses a detail, and may try again |
| A frame is checked before it is sent, by walking it once more | An estimate from the JSON | A second walk of at most 1 MiB. No estimate can be wrong and cost the connection of all |
| Our own base64url, 40 lines | `base64ct`, approved for this epic | The brief of this story did not list it. It is no cryptography, and is tested on RFC 4648; Story 7.6 may replace it |

## Open points

- **For the owner:** the choices above that D179 does not hold.
- **7.3:** the TypeScript types say nothing at run time. Whether the client checks the answers it gets is decided there. The spine still names Vite, and the owner approved esbuild.
- **7.6, bodies:** the Gateway reads no body yet, so a route that changes something would refuse each call (`gateway.body_invalid`). The first one has the Gateway read the body, with a bound on its size and on how many are read at once: a text costs up to 70 times its size in memory.
- **7.6, secrets:** a token or a recovery code needs a type of its own. `Debug` and refusals show nothing, but the text, the JSON value, the CBOR value and what `serde_json` holds are freed without being wiped. Nothing of it fitted simply here.
- **7.6, WebAuthn:** a field can be named `type` now. Names in camelCase and negative integers have no form yet.
- **7.6, AC4:** the first route that reads `core.db` gives a request that does not write a connection that cannot, and compares the file.
- **7.7:** each signed request, a GET included, will advance a counter and the time of the last activity. AC4 and AD-14 need that exception written down there.
- **The Core recognises no `call_id` of a client yet:** AD-28's deduplication comes with the first call. Until then nothing may promise that a call can be sent again.
- **7.8:** `ROUTES` has no form for a stream.

## Review

An independent review of `1386f5bf` found twelve points. All were right. Each change of behaviour has a test that fails without it.

| Finding | What was done | Test |
|---|---|---|
| 1. An answer written outside the declarations | `Response<ClientJson>` to the edge of hyper; `to_json` takes declared types alone | the documentation test of `ClientType`; `nothing_of_mcp_is_answered_over_http`, over the real listener |
| 2. Outcome in doubt where it is not | `AskError::NotSent`; a request that reads is never in doubt | `a_request_is_in_doubt_once_a_byte_of_it_left`, `the_outcome_is_unknown_only_of_a_change_that_may_have_been_served`, `a_request_that_reads_is_never_of_unknown_outcome` |
| 3. JSON that ends the shared connection | Room for the envelope, and the frame checked before it is sent, by the Core too | `a_request_that_is_too_large_costs_nobody_else`, `the_most_values_a_client_may_send_fit_the_frame_to_the_core`, `a_reply_of_too_many_items_is_not_sent` |
| 4. No place for a `call_id` | The envelope | `a_call_has_its_id_beside_its_body`, `a_call_id_is_asked_of_what_changes_something_and_of_nothing_else`, `the_id_of_a_call_reaches_the_core` |
| 5. Refusals of hyper | The texts say it. A declared error would need a second parser | None: it is a rule for clients |
| 6. What AC4 sees | Not widened: its limit is stated | `no_get_of_the_client_api_changes_anything`, as before |
| 7. Contents printed | `Debug` without contents, refusals without names; wiping left to 7.6 | `nothing_a_value_holds_is_printed` |
| 8. Loose TypeScript | A type for each form | the `@ts-expect-error` cases, `web/test/api.test.mjs` |
| 9. The count of a choice | The comment says what differs | None: the behaviour is kept |
| 10. A query is ignored | Refused, `gateway.query_refused` | `a_query_that_no_route_declares_is_refused` |
| 11. Lines without end | `Seldom`, for each of the two | `another_answer_leaves_a_change_in_doubt_and_is_told_seldom`, `an_undeclared_refusal_is_told_seldom_and_a_declared_one_never` |
| 12. Fuzzing, names of fields | The sample and its seeds; `r#type` is `type` | `the_seeds_of_the_json_are_read_as_each_of_its_types`, `a_raw_name_is_written_plain` |

Found beside them: a request that waited behind one that left in part was written after it, on a connection that had ended. It is not sent now.

The second round, on `5307c1c7`, said to merge and left five low points. All were right.

| Point | What was done | Test |
|---|---|---|
| A. The lock went before the connection ended | Ended while the lock is held | `a_connection_ends_before_the_next_message_has_its_turn` |
| B. A request late in part had no test | It has one | `a_request_late_in_part_is_in_doubt_and_ends_the_connection` |
| C. Lasting faults told as retryable | `gateway.unexpected_reply` and a line; each route that changes something has a sample, whose request must write | `a_fault_that_lasts_is_not_told_as_retryable`, `a_route_says_what_its_request_does` |
| D. The rule for older clients was not in the types | `Unknown`, and the rule for a new field of a request | `web/test/older-client.ts`, compiled and run |
| E. Two texts | Corrected | None: they are texts |

## Decision

**D179** is recorded in `doc/decisions.md`, with the edits it asked of the spine. The risk R98 is in `doc/architecture.md`, and the threat T108 in `doc/threat-model.md`. The owner accepted it on 2026-12-24.

## Result

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass** | `the_generated_files_are_current`; three documentation tests that must not compile: text in the place of a type, an error that is not declared, a body made by hand. The forms: `the_json_of_each_form_is_the_documented_one`, `what_no_type_has_is_refused`, `what_is_written_is_read_back_and_crosses_the_wire`, `a_number_past_the_safe_ones_is_no_json_of_this_api`, and `web/test/api.test.mjs` on the same vectors. |
| AC2 | **Pass** | `the_generated_files_are_current` fails after a change of a field or of a doc comment, seen by mutation. It is in `cargo test --workspace`, which the job `build-and-test` runs. |
| AC3 | **Pass** | `an_error_has_a_code_a_message_key_and_a_retry_class`, `an_error_that_is_not_declared_is_told_as_one_that_is`, `what_goes_wrong_is_told_with_a_code_and_a_retry_class`, `the_outcome_is_unknown_only_of_a_change_that_may_have_been_served`, `a_request_that_is_not_served_is_told_with_a_declared_error`. |
| AC4 | **Pass**, in two halves (Deviations) | `no_get_of_the_client_api_changes_anything` in the Core, whose comparison does not compile when its state gains a field, and sees nothing else; `a_get_asks_the_core_for_nothing_that_writes` in the Gateway; a GET declared as changing something does not compile. |
| I24 | **Pass** for the Gateway | `no_route_serves_mcp_and_all_are_versioned`, `no_route_takes_a_message_of_mcp`, `nothing_of_mcp_is_answered_over_http`. |

**Merged with Story 7.1** at `3954d8b4`, then with `feat/epic-7-gateway` at `2bb27739`, which changes nothing of the Gateway, of `vilicus-proto` or of the dependencies. The address of the client goes through `api::answer` and `Core::ask` to its share of the Core's places. A request that gets no place in time, of its address or of all, did not leave, so it is told as retryable and never as in doubt. A malformed host is told with the declared `gateway.bad_host`.

**Gates,** on `bccdd661`, that last merge, from an LF export in `rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a`, all exit 0: `cargo fmt`, `clippy -D warnings`, `cargo build`, `cargo test --workspace` (1832 passed, 8 ignored), the CI unit tests, `check_workspace.py`, `check_supply_chain.py` with and without `--vendor`, `check_packaging.py`, `check_sqlcipher_source.py`, `check_hpke_wording.py`, `check_units.py`, `release_gates.py check`, `check_web.py`, `cargo deny`, `cargo vet`, `cargo audit` (no advisory), `web/check.sh` (no advisory, registry signatures verified), the argon2id and HPKE oracles, and `ci/key_memory.py` (182 checks passed; the one of `coredumpctl` skipped, for want of it on this host). On `4418ebe0`, before that merge: `cargo doc -D warnings` of `vilicus-proto`. There too, with the pinned nightly: `check_fuzz_coverage.py`, and 60 seconds on each fuzz target, without a finding.

**Each commit** of code after the first review was linted, built, tested on the whole workspace and checked alone, and passes, but for `b768c606`, which changes a comment and was tested on `vilicus-proto`. So did each before it, tested on the crates it touches and those that use them. The merge `e299537a` passes the same list, and so does `4418ebe0`. `1ab7b4cb` was tested on the Gateway alone.

**Mutations.** 36 before the review, 33 of the fixes of its first round and 11 of those of the second, in Rust and in `values.ts`. Two of these 44 survived at first, a field too many in the CBOR of a call and a message without room that ended the connection of the others. Each has a case now, and all are refused. After the merge, those of the files that conflicted were run again, with 15 on what Story 7.1 fixed there and on where the two meet. Two survived at first: a request without a place told as in doubt, and one the socket took no byte of. `a_request_without_a_place_was_not_sent` and `a_request_is_in_doubt_once_a_byte_of_it_left` refuse them now.

**The fuzz job** has ten targets, so its limit goes from 230 to 255 minutes, which a test of `ci/` asks for.

**In the VM** (Debian 13, systemd 257), with the release artefacts of `bccdd661`, seven package gates passed in one round on one fresh guest: `package-executables-start`, `package-installs-upgrades-and-goes`, `package-purge-erases-once-confirmed`, `package-units-hold-their-profile`, `package-core-ready-and-stopped`, `package-units-are-confined` and `package-gateway`, which reads the state of the instance over HTTPS.

**Not run:** the other release gates, whose code this story does not change but for the check of a frame before the Core sends it, nor the jobs on GitHub's runners, since nothing was pushed, nor a real browser. No test carries a call from HTTP to the Core, since no route changes anything.
