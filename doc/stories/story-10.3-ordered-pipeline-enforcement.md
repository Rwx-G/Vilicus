---
title: 'Ordered pipeline enforcement'
epic: 10
story: 3
status: draft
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

**Dependencies:**
- Story 10.2: a tool is given a `Caller` (role, member, provider, scope and id of the token as types), and its arguments through `registry::read_arguments`. The pipeline holds the call to the modules, partitions and actions of `Caller::scope`, which nothing does yet, puts `Caller::token` in the entry, and brings the check that a module's tool is served to plugins and AI processes in no other way. Modules are given the values of `read_arguments` alone, and `mcp::Arguments::read` is left to tests or to its crate, since its type may be open. A call that names no tool, or not its arguments, has an entry there (AC2); one that breaks the protocol has it already (`request.malformed`). A tool starts no work beside `Execution::act`: nothing would end it with its token. A renewal of a token looks again at whether its task may go on, since `revoke_all_of` bars nothing that comes after: a count of the revocations of each member, taken as the task begins and compared under the lock of `Held::issue`, holds it
- Story 10.2 (capability tokens)
- Story 3.8 (events and outbox)

**References:**
- `doc/prd.md` FR-25, FR-26
- `doc/architecture-spine.md` AD-8, AD-27, AD-28
- `doc/architecture.md` section 9.2
- `doc/ai-safety.md` P8, I18
