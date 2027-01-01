---
title: 'Ordered pipeline enforcement'
epic: 10
story: 3
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-26, FR-25, AD-8, AD-27, AD-28, I18]
---

# Story 10.3: Ordered pipeline enforcement

As a member,
I want every tool call from a plugin or an AI process to pass the same ordered checks in the Core,
So that a wrong or hostile call is stopped before it touches my data.

**Acceptance Criteria:**

**AC1 (FR-26, AD-8)**
**Given** a tool call from a token principal
**When** the Core processes it
**Then** it validates schema, capability token, deterministic rules and taint, in that order, and stops at the first failure
**And** every data write from any principal goes through this pipeline, never through a side door

**AC2 (FR-26)**
**Given** a call carrying an unknown field or a value of the wrong type
**When** it reaches schema validation
**Then** it is rejected, never repaired, and the rejection is audited

**AC3 (FR-26, FR-25)**
**Given** the plugin double and the AI double, each holding a token
**When** each calls one tool allowed by its manifest and token, then a tool outside it
**Then** the allowed call succeeds and the other is refused
**And** a call outside the token's module, partition, action set or budget is rejected and audited

**AC4 (AD-28)**
**Given** a write call carrying a `call_id`
**When** the same principal sends the same `call_id` again
**Then** the Core returns the first outcome and the write is applied once

**AC5 (AD-27)**
**Given** a consumer that writes in reaction to an in-partition event
**When** the write runs
**Then** it enters the pipeline as principal `Event`, carrying the emitting call's id, its author and the most restrictive taint of its inputs, and reaches at most tier 1

**AC6 (I18)**
**Given** the registry and the pipeline
**When** the static check runs
**Then** no H action is reachable as a tool through the pipeline

**AC7 (Story 5.1) (AD-10, AD-27)**
**Given** an unlocked partition whose files each belong to their writer thread
**When** a call commits with events in its outbox
**Then** they are delivered to their consumers without waiting for the next unlock, each on its consumer's writer
**And** a consumer's write goes through the same path as any action, and has its audit entry

**AC8 (Story 5.1) (AD-9, AD-54, D151)**
**Given** a partition that is unlocked with pending events, one of whose consumers never returns
**When** the partition opens
**Then** its other files serve without waiting for that consumer, and the consumer's module alone is faulted for this partition; for the household's partition, the other members keep the rest of the household's data
**And** a household file that the consumer of a member's event read is still served after the household's partition was closed and opened again while the consumer runs

**AC9 (Story 5.1) (AD-29, D150)**
**Given** an event whose consumer never returns, or ends the process each time it runs
**When** the Core has started its delivery the number of times D150 allows
**Then** the event is moved to the dead letters with an alert, and the consumer's later events proceed: the attempt is recorded before the consumer runs
**And** an orderly stop during a delivery, and a consumer that waits for a file not ready, count no attempt, and an event that a crash interrupted is delivered at the next start while attempts are left (test each)

**AC10 (Story 10.1) (AD-8, I18)**
**Given** a tool that an AI process calls over MCP
**When** the call reaches the module
**Then** it went through the declared action of the module (`Execution::act`), with the tier of the capability matrix and the taint of the session, and has its audit entry
**And** nothing implements a tool in another way: the type of a tool leads to a declared action, so one that reads or writes by itself does not compile, or a static check refuses it

**AC11 (Story 9.1) (AD-28)**
**Given** an action that was done and whose audit entry took too long, so that the error inside the Core has the retry class `Retryable`
**When** the answer goes to the caller
**Then** it says that the action was done, or that this is not known, and never that the same call may simply be sent again; a caller that asks again with the same `call_id` gets the first outcome

## Implementation Notes

- The choices are in D211. The pipeline is `crates/vilicus-core/src/pipeline.rs`: the steps are `read_asked`, `check_scope` (after `Tokens::admit`, which decides on the token itself), `check_rules` and `check_taint`, and the call is `Actions::act`.
- `sockets::Tools` can be implemented in this crate alone, and is by `Pipeline`. Whoever starts the instances gives it an `Issuer`, which issues their tokens. `Execution::act` is there for tests and gates only (feature `testing`, which no release artefact has).
- A task is `tokens::Session`: its scope, its taint and what it read. `Held::begin` begins one, `Held::issue_for` gives it a token, and another one later.
- The delivery is `crates/vilicus-core/src/execution/postman.rs`, one task for each open file. Its steps in the file that emitted the event are those of `bus::Source`, which the synchronous pass of the gates (`deliver_outbox`) uses as well.
- A replay (Story 11.5) and the delivery exclude each other by the state of the delivery's row, which changes on the thread of one file: the one takes `dead_letter`, the other what is due.
- The entry of an action names the capability token it was asked with.
- `Household::serves` says whether something may be done for a member. The pipeline asks it before a call waits for its file, and again on the thread of the file.
- `Handlers::call_tool` holds the code of a tool to what the tool declares (`WriteError::NotDeclared`).

## Deviations

- AC3, "its manifest": plugins have no manifest yet; the scope of the token stands for it.
- AC3: over the sockets of real instances the allowed tool is the one that reads. The reference module's other tool has a light confirmation, and is refused until Story 10.6. Writes by an AI process and by a plugin are tested on the pipeline.
- AC1, "every data write from any principal": no web screen, rule or playbook writes in a module yet. `Pipeline::call_by_member` is the way for the first ones; nothing in the product calls it so far.
- AC8, "faulted for this partition": as D151 has it, until the Core starts again.

## Open points

- A tool that reads gives nothing out: Story 10.4 builds its result, and Story 10.5 the taint it brings (R259).
- An assistant cannot make a record from nothing but the words of its member: D147 refuses a write without an input, and no request of a member is a record yet. D211 has the proposal; the tests derive a note from another one.
- The id of a plugin, which is the source of what it writes, is the word of whoever starts it (`Instance::plugin`): what installs a plugin gives it one.
- **To be held as Story 9.5 and this one are merged:** `Household::serves` says yes for every unlock window, and Story 9.5 has windows without the household key (`Window::has_household`). Nothing fails to build then, and a member who is not admitted would be served in the household. Whoever is merged second gives `serves` the partition, asks `has_household` for that of the household, and tests it for a token and for `Pipeline::call_by_member`.
- What a task read is kept for each instance: the same task at another instance begins clean (Story 10.5).
- A refusal of an event that does not decode, which its delivery gave up waiting for, may leave a second entry for the event once the thread is free.
- `check_rules` refuses a tool with a light confirmation before an earlier call is looked for (Story 10.6), and `Handlers::call_undo` is not held to what its tool declares (Story 10.7).

**Dependencies:**
- Story 10.2: a tool is given a `Caller` (role, member, provider, scope and id of the token as types), and its arguments through `registry::read_arguments`. The pipeline holds the call to the modules, partitions and actions of `Caller::scope`, which nothing does yet, puts `Caller::token` in the entry, and brings the check that a module's tool is served to plugins and AI processes in no other way. Modules are given the values of `read_arguments` alone, and `mcp::Arguments::read` is left to tests or to its crate, since its type may be open. A call that names no tool, or not its arguments, has an entry there (AC2); one that breaks the protocol has it already (`request.malformed`). A tool starts no work beside `Execution::act`: nothing would end it with its token. A renewal of a token looks again at whether its task may go on, since `revoke_all_of` bars nothing that comes after: a count of the revocations of each member, taken as the task begins and compared under the lock of `Held::issue`, holds it
- Story 10.2 (capability tokens)
- Story 3.8 (events and outbox)

**References:**
- `doc/prd.md` FR-25, FR-26
- `doc/architecture-spine.md` AD-8, AD-27, AD-28
- `doc/architecture.md` section 9.2
- `doc/ai-safety.md` P8, I18
