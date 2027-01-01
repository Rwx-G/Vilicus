---
title: 'Capability tokens'
epic: 10
story: 2
status: done
author: Rwx-G
created: 2026-10-16
implements: [FR-27, AD-11, D113, I5, I18, FR-107, FR-108, FR-14, D125]
---

# Story 10.2: Capability tokens

As a member,
I want every plugin and AI task acting for me to hold a short-lived token whose scope only the Core knows,
So that a component can never exceed the task, partitions and actions it was given, and revocation takes effect at once.

**Acceptance Criteria:**

**AC1 (FR-27, AD-11)**
**Given** a task for one member
**When** the Core issues a capability token
**Then** the token is an opaque random identifier, and its scope (task, member, modules, partitions, actions, budget, expiry, provider) lives only in Core state
**And** the token carries no claim a peer could read or validate offline

**AC2 (FR-27, D113)**
**Given** an issued token
**When** 10 minutes pass, or its budget of 50 tool calls is spent
**Then** every further call with it is refused and audited
**And** both values come from the named constants of `vilicus-types`

**AC3 (FR-27, AD-11)**
**Given** a token issued to the plugin double's unit
**When** the same token is presented on another peer's socket, or by the AI double
**Then** the Core refuses it, because a token is accepted only from the peer unit it was issued to
**And** the token travels on every request, every MCP request included, and a request without it is refused

**AC4 (AD-11, I5)**
**Given** an outstanding token
**When** the Core revokes it
**Then** its state is deleted and the next call with it fails immediately, without waiting for its expiry

**AC5 (I18)**
**Given** the tool registry
**When** the static check runs
**Then** no tool creates or revokes a token, and issuance and revocation are reachable only from Core code paths

**AC6 (FR-107, FR-108, FR-14)**
**Given** a member with outstanding capability tokens
**When** the member is suspended, completes a re-enrollment or completes a recovery
**Then** every outstanding token acting for that member is revoked at once, and a new token for a suspended member is refused

**AC7 (D125, AD-24)**
**Given** a token issued to a peer over a verified connection
**When** the process the Core verified for that connection exits, even while another process still holds the socket (Story 5.3 AC6)
**Then** the Core closes the connection and revokes every token bound to it at once, and a later call with such a token is refused and audited

**AC8 (Story 10.1) (AD-11, AD-24)**
**Given** two AI processes of different members, and two researchers of one member
**When** each calls a tool
**Then** the tool is given the role, the member and the provider of the process, and the scope of its token, as types: nothing reads them from the name of the unit
**And** a role that may have no tool, the reader for one, is given an empty list, and each call of it is refused and audited
**And** the arguments of every tool of a module are of a type that refuses an unknown field, which a check holds for all of them

**Dependencies:**
- Story 10.1 (peer handshake and doubles)
- Story 9.1 (a member to act for)
- Story 9.10 (suspension)
- Story 9.12 (re-enrollment)
- Story 9.14 (recovery completion)
- Story 5.3 (peer connection watch)

**References:**
- `doc/prd.md` FR-27
- `doc/architecture-spine.md` AD-11
- `doc/decisions.md` D113, D125
- `doc/ai-safety.md` P3, I5, I18
- `doc/capability-matrix.md` section 1 (create or revoke a capability token), section 11

## Implementation Notes

**The table (AC1, AC2, AC4).** `crates/vilicus-core/src/tokens.rs` holds every token of the Core behind one lock: a hash of the token, and beside it the instance, the connection, the scope, the end and the calls that are left. `Tokens::admit` decides on a request there, reads the monotonic clock there, and takes the call from the budget there, so nothing comes between the look and the use. Revoking takes the row away under the same lock and ends the calls that wait. The end and the budget are the constants of `vilicus-types`.

**Who gets one (AC3, AC7).** As an instance connects, `Tools::connected` is given a `Held`, the one thing that issues a token, for that instance and that connection. The Core sends the token. It hangs on the connection with `Connection::bind` of Story 5.3, so the end of the process the Core verified revokes it, whoever still holds the socket.

**How it travels (AC3).** An AI process gets a notification, `notifications/vilicus/capabilityToken`, and sends the token back in the `_meta` of each request, under `vilicus/capabilityToken`. A plugin gets the message `token` and sends it in each `CallTool`. That message is the first command a plugin has; `Ping` and the handshake need no token.

**What a tool is given (AC8).** A `Caller`: the role, the member, the provider, the scope, and the id by which the audit log knows the token, as types. Only `Tokens::admit` makes one. `Tools::list` and `Tools::call` take it in place of the process of Story 10.1.

**The arguments of a module's tool (AC8).** `registry::read_arguments` reads them from the declaration of the tool, so a module sees no JSON and cannot leave its type open.

**What was refused** is in the audit log as `tool.list`, `tool.call` or, for a request of an AI process that breaks the protocol, `tool.request`, with the reason, the member and the task of the token where it is known, and never the name of the tool or its arguments. After thirty for one instance there is one a minute, and the journal has the number of the others.

## Deviations

- *AC3, "accepted only from the peer unit it was issued to".* It is stricter: from the connection it was issued over (D210, point 2).
- *AC2 and AC7, "refused and audited".* Each is, up to the limit of one instance (R252).
- *AC5, "the static check".* The tools of the registry are held to the rows of the matrix, and the row "Create or revoke a capability token" is no tool (`no_h_action_of_the_document_is_reachable_as_a_tool`). That a tool cannot reach the issue is held by the compiler, with two examples that must not compile, and by `ci/crate_graph.toml`: a module depends on `vilicus-module-api` alone.
- *AC6.* No suspension, re-enrollment or recovery of a member exists on this branch. The one call they need does, and `end_sessions_of` makes it, which the recovery of the administrator and the check of the first member already use. Stories 9.10, 9.12 and 9.14 carry the criterion for their part, in the edits of D210.
- *A call that was admitted* and names no tool, or not its arguments, has no entry yet: the pipeline brings it (Story 10.3).
- *AC8, "the provider".* It is the one the process was started for. Whether it may receive a data type is Story 10.10.

## Choices made without the owner

All are proposed in D210, with the alternative and what each gives up.

| Choice | Alternative | What it gives up |
|---|---|---|
| The Core sends the token | The peer asks for it | A client of MCP made by others needs a change |
| Good on one connection | Good for the unit | An instance that connects again needs another |
| Kept in memory alone | A table in `core.db` | A Core that starts again knows none |
| A list needs a token and costs nothing, also once the calls are spent | It costs a call | No limit on how often a process asks what it has |
| A stranger hears "unknown" | The reason | Whoever debugs looks in the audit log |
| Thirty entries for an instance, then one a minute | An entry for each | The rest are a number in the journal |
| Issuing and revoking have no entry | Two entries for every task | Who looks for them finds the actions and their cause |
| A revoked call is dropped and told that its outcome is not known | It ends by itself | The caller has to look what was done |
| The end of the ten minutes cuts no call that runs | It does | A call can end up to its time limit later |
| The reader alone may have no tool | The drafter too | The drafter reads the object it answers to, through a tool |
| The suspended are in memory | Read `core.db` at each issue | Story 9.10 says them again at each start |

## Open points

- **9.10:** calls `access.tokens().suspend(member)` when the suspension is stored, and at each start for each suspended member before an instance runs. **9.11** calls `resume`. **9.12** and **9.14** call `end_sessions_of(member)` at their completion.
- **10.3:** nothing yet holds a call to the modules, partitions and actions of its scope, and no tool of a module is served to an AI process or a plugin before that. The id of the token goes in the entry of the action there.
- **10.9:** a call that revokes all tokens and bars new ones.
- **The story that starts instances in the product** issues the first real token. Today the testbed alone does.
- `Arguments::read` stays for tools of the Core itself; such a tool brings its own closed type.
- **10.8:** the budget is that of a token. A cap for each task needs a count of its own.
- **Whoever renews a token** looks at the authority of the task again, since `revoke_all_of` bars nothing that comes after (in the edits for 10.3 and 10.8).

## What the review found

The review of `8d9a77a7` said to merge, with three low findings. All are settled, each with a test.

| Finding | What became of it |
|---|---|
| K1. A request that breaks the protocol leaves no trace, and the documents say that each refused one does | It has an entry, `request.malformed`, under the limit of its instance and without what it said |
| K2. A spent token could not list, and D210 says that a list takes nothing | It can |
| K3. `Debug` showed what a tool is asked with and what it gives | It shows the names of the fields and their sizes |

Its three notes for later are in the edits for Stories 10.3 and 10.8.

## Result

The commands ran from 2026-12-31 to 2027-01-01 in `rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a`, with Rust 1.99.0, and in the Debian 13 VM. The last round ran on `795f67f9`, which holds `feat/epic-9-members` at `1a38ac57`.

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass** | `a_token_says_nothing_and_the_core_knows_its_scope` |
| AC2 | **Pass** | `a_token_is_good_until_its_time_is_over`, `a_token_is_good_for_its_calls_and_no_more`, `calls_at_once_share_one_budget`, and over the socket `a_token_that_is_spent_calls_nothing` |
| AC3 | **Pass** (Deviations) | `the_token_of_another_peer_is_refused_on_either_socket`, both ways between a plugin and an AI process; `a_token_is_good_from_the_peer_and_the_connection_it_was_issued_to`; `a_request_without_a_token_or_with_another_is_refused_and_the_connection_goes_on`; `a_call_without_a_token_is_refused_and_recorded`; `a_plugin_gives_no_token`. In the VM on `795f67f9`, `testbed-instances`: both doubles are given a token by the shipped units, call their tool with it and are refused without it; `testbed-socket-peers` passes as before |
| AC4 | **Pass** | `a_revoked_token_is_gone_at_once`, `a_call_ends_with_its_token`, and over each socket `a_call_that_waits_ends_with_its_token` and `a_call_of_a_plugin_that_waits_ends_with_its_token` |
| AC5 | **Pass** (Deviations) | `no_h_action_of_the_document_is_reachable_as_a_tool`, two examples of `tokens` that must not compile, `check_workspace.py` |
| AC6 | **Pass for a suspension (Story 9.10, `nothing_acts_for_a_suspended_member`) and for the call; nobody can be enrolled again or recovered yet** (Deviations) | `the_tokens_of_a_member_are_revoked_together`, `a_suspended_member_gets_no_token`, `the_sessions_of_a_member_end_together_with_their_requests`, `an_administrator_comes_back_and_what_they_had_is_over` |
| AC7 | **Pass** | `a_token_ends_with_the_process_whoever_holds_the_connection`, with a child that keeps the socket; `a_token_ends_with_its_connection`; `a_token_issued_as_its_connection_ends_does_not_outlive_it` |
| AC8 | **Pass** | `the_tools_are_told_which_process_asks`, `a_reader_has_no_tool_and_calls_none`, `every_tool_refuses_a_field_it_does_not_declare`, `everything_else_is_refused` |

**The last round**, all exit 0: workspace `clippy -D warnings`, `cargo fmt --check`, the 157 tests of the tokens and the sockets of the Core, the source scan of the fuzz targets, the CI unit tests, `check_workspace.py`, `check_supply_chain.py`, `check_packaging.py`, `check_sqlcipher_source.py`, `check_hpke_wording.py`, `check_units.py`, `release_gates.py check`, and the 12 checks of the client of `rmcp`. Before the last base, the other tests of this story passed with those of the audit log, the instances, the passkeys, the registry and the execution (696 tests on the first version), and those of `vilicus-proto`, the audit writer, the egress proxy, the testbed and the doubles.

**Under load.** The tests of the tokens and of both peer sockets ran 136 times, four at once, without a failure. That was before the changes of the review.

**Mutations.** 41. Of these, 39 failed a test. One, a refusal without its entry, had the tests wait for that entry until the run was ended after 300 seconds. One passed at first, a plugin that sends a token itself: it got a test, and fails it.

**Not run:** the tests of the whole workspace, the other VM gates and the jobs on GitHub's runners, which are left to the CI of the merged branch (`package-executables-start` ran, since the runner needs a package gate to install the package); `check_fuzz_coverage.py`, which needs the nightly toolchain; no target was fuzzed, and no build of a single commit alone is claimed.

## Decision

**D210** is among the edits for `doc/decisions.md`, proposed, with its risks R251 to R254 and its threats T250 to T253.
