---
title: 'Client API typed once with generated TypeScript'
epic: 7
story: 2
status: review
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
| `client/route.rs` | `ROUTES`: every request a client can make |
| `client/typescript.rs`, `client/tests.rs` | The printer and the vectors, compiled for the tests alone |
| `web/src/api/client-api.generated.ts` | What is printed |
| `web/src/api/values.ts` | 64-bit integers and bytes in JavaScript, the one hand-written part |
| `web/check.sh`, `ci/check_web.py` | The types and the tests in Node; the npm packages |

**A type cannot be declared elsewhere.** The traits behind `to_json` are in a private module, so a type of another crate has no JSON. `serde_json` is a dependency of `vilicus-proto` alone, and of the tests of others.

**An error cannot carry a detail.** The body of an answer is a `ClientJson`, which only `vilicus-proto` makes, from a declared type or from `ApiError`, whose variants have no field.

**The forms** are in the documentation of `client.rs` and in D179. In short: numbers that JavaScript holds, other integers as text, one text for each value, no `null`, and a refusal for everything not declared or given twice.

**The generated files are compared by `cargo test`,** so AC2 needs no job, no Node and no network. `VILICUS_WRITE_GENERATED=1` writes them again. Node has a job of its own, which checks that the printed types compile, that they refuse what they should, and that JavaScript writes the same JSON.

**The fuzz target `client_json`** reads each form from bytes. The scan that looks for decoders without a target now leaves out modules in files of their own that are for the tests alone.

## Deviations

- *AD-14, Kotlin.* Not printed: there is no Android client. The shapes have all it needs.
- *AC3, "any request the Core refuses".* A refusal of the Core that is not declared in `ApiError` reaches the client as `gateway.unexpected_reply`, or as `gateway.outcome_unknown` where the request may have had an effect. Its code is in the journal of the Gateway. A story that adds an error of the Core for clients declares it.
- *AC4, "calls it".* The Gateway's test calls each GET as a client does, against a Core that notes what it is asked. The Core's test sends the request of each GET on the Gateway's socket, and compares all its service can change before and after. No one test goes from HTTP to the state of the Core.

## Choices made without the owner

All are provisional until the owner has read them.

| Choice | Alternatives | What each costs |
|---|---|---|
| JSON read by the shape | serde derives with attributes | About 300 lines of ours. serde drops unknown fields and rounds nothing by itself, but each type must ask for each rule |
| `u64` as text | A number up to 2^53 | A client parses it. A number would be exact until the day it is not |
| A field that may be absent is left out, and `null` is refused | `null` for "none" | One form for one meaning. A client that has `null` drops the field |
| A choice is `{"kind", "value"}` | The form of the wire, `{"one": ..}` | JSON and CBOR differ. TypeScript tells the variants apart by `kind` |
| Text that is not NFC is refused | Normalized by the Gateway | A client calls `normalize()`. What a member saw is what is stored |
| The routes are declared in `vilicus-proto` | In the Gateway | The crate has names of HTTP. The Core, the clients and the tests read one table |
| TypeScript in this story | In 7.3 | A job with Node now. Without it, nothing showed that the printed file compiles |
| Our own base64url, 40 lines | `base64ct`, approved for this epic | The brief of this story did not list it. It is no cryptography, and is tested on RFC 4648; Story 7.6 may replace it |

## Open points

- **For the owner:** the choices above.
- **Merge with Story 7.1:** its last fixes give `api::answer` the address of the client. The conflict is in that call and in those of the tests; `doc/architecture.md` and `doc/threat-model.md` conflict where both add rows.
- **7.3:** the TypeScript types say nothing at run time. Whether the client checks the answers it gets is decided there. The spine still names Vite, and the owner approved esbuild.
- **7.6 and 7.7:** no route takes a body yet, so `from_json` is called by tests alone. The first such route gives `client_routes!` the type of its body, bounds its size and answers a refusal with a declared error.
- **7.8:** `ROUTES` has no form for a stream.

## Decision

**D179** is drafted, with its row and the edits it asks of the spine and of the sprint status, for whoever merges this branch. The risk R98 is in `doc/architecture.md` and the threat T108 in `doc/threat-model.md`. The story stays in `review` until the owner has read it.

## Result

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass** | `the_generated_files_are_current`; three documentation tests that must not compile: a type without a shape, an error that is not declared, a body made by hand. The forms: `the_json_of_each_form_is_the_documented_one`, `what_no_type_has_is_refused` (53 texts), `what_is_written_is_read_back_and_crosses_the_wire`, `a_number_past_the_safe_ones_is_no_json_of_this_api`, and `web/test/api.test.mjs` on the same vectors. |
| AC2 | **Pass** | `the_generated_files_are_current` fails after a change of a field or of a doc comment, seen by mutation. It is in `cargo test --workspace`, which the job `build-and-test` runs. |
| AC3 | **Pass** | `an_error_has_a_code_a_message_key_and_a_retry_class`, `an_error_that_is_not_declared_is_told_as_one_that_is`, `what_goes_wrong_is_told_with_a_code_and_a_retry_class`, `no_answer_to_a_request_that_changes_something_leaves_its_outcome_unknown`, `a_request_that_is_not_served_is_told_with_a_declared_error`. |
| AC4 | **Pass**, in two halves (Deviations) | `no_get_of_the_client_api_changes_anything` in the Core, whose comparison does not compile when its state gains a field; `a_get_asks_the_core_for_nothing_that_writes` in the Gateway; a GET declared as changing something does not compile. |
| I24 | **Pass** for the Gateway | `no_route_serves_mcp_and_all_are_versioned`, `no_route_takes_a_message_of_mcp`. |

**Gates,** on `674a2c49`, from an LF export in `rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a`, all exit 0: `cargo fmt`, `clippy -D warnings`, `cargo build`, `cargo test --workspace` (1728 passed, 8 ignored), the CI unit tests, `check_workspace.py`, `check_supply_chain.py` with and without `--vendor`, `check_packaging.py`, `check_sqlcipher_source.py`, `check_hpke_wording.py`, `check_units.py`, `release_gates.py check`, `check_web.py`, `web/check.sh` (no advisory, registry signatures verified), `cargo deny`, `cargo vet`, `cargo audit` (no advisory), the argon2id and HPKE oracles, and `ci/key_memory.py` (169 checks passed; the one of `coredumpctl` skipped, for want of it on this host). With the pinned nightly: `check_fuzz_coverage.py`, and `ci/fuzz.py` for 60 seconds on each of the ten targets, without a finding. The one commit of code after it changes a comment; the tests of `vilicus-proto` and `cargo doc` pass on it.

**Each commit** up to `674a2c49` was linted, tested on the crates it touches and those that use them, and checked alone, and passes.

**Mutations.** 36, of the reader, the writer, the errors, the routes, the Gateway, the Core, the fuzz scan and `values.ts`. Three survived at first: a number between 2^63 and 2^64 read as another, the names of fields left out of the count of values, and one character of the other base64 alphabet. Each has a vector now, and all are refused.

**The fuzz job** has ten targets, so its limit goes from 230 to 255 minutes, which a test of `ci/` asks for.

**Not run:** the release gate of the Gateway in the VM. Of what it looks at, the answer of `GET /api/v1/instance` alone passes through the code changed here, and a test holds that text; run it after the merge with the last fixes of Story 7.1. Nor the jobs on GitHub's runners, since nothing was pushed, nor a real browser.
