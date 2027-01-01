---
title: 'Partition isolation'
epic: 10
story: 4
status: draft
author: Rwx-G
created: 2026-10-16
implements: [FR-19, I5, AD-5]
---

# Story 10.4: Partition isolation

As an adult,
I want my web session and every AI session acting for me to read only my personal partition and the household partition,
So that the other adult's personal partition stays out of my reach and out of my assistant's reach.

**Acceptance Criteria:**

**AC1 (FR-19, I5)**
**Given** two members A and B, both unlocked
**When** a capability token issued for member A is used to read any record of member B's personal partition, through any registered tool
**Then** every such read fails and is audited

**AC2 (FR-19, I5)**
**Given** a marker value planted in a record of member B's personal partition
**When** the test calls every registered tool with tokens of member A
**Then** no tool result contains the marker

**AC3 (FR-19)**
**Given** member A's web session
**When** it requests data of member B's personal partition through any client API route
**Then** the Core refuses the request
**And** member A still reads their own personal partition and the household partition

**AC4 (AD-5)**
**Given** the module handles the Core opens for a call
**When** a token for member A is processed
**Then** the handles are bound to one module and to partitions in member A's scope only, and no handle to a file of member B's partition is opened

## Implementation Notes

- The choices are in D217.
- `Records::find` reads the module's own file by the values of its fields, a page at a time (`FOUND_RECORDS`, `FOUND_BYTES`), and `Records::give` names a record that the call read. What is given is `CallOutcome::given`, which the Core made from its own reading, with the provenance of each record.
- `pipeline::answer` makes the object of a tool of tier 0 from it: `read` and `more` beside `records`. `By::is_given` says it to the task first (`GivenRecord::taint_for`).
- `Handlers::call_tool` lets a tool of tier 0 alone give records.
- The files of a call are those its writer was started with: the partition of the file, and that of the household. `api::OwnPartition` takes the household's away from a call whose token is not good for it.
- The test over every tool is `pipeline::tests::isolation`. It takes the tools and their arguments from the registry, and fails for a kind of argument it has no value for.

## Deviations

- AC3, "any client API route": one route looks into a partition so far, that of the external content of a record (`gateway::external`, Story 7.5), and it asks for that of its member alone. No route calls a tool yet: the first screen of a module brings it, over `Pipeline::call_by_member`, which is what the tests here call.
- AC1, AC2, "every registered tool": a registry of the tests, and the reference module in the testbed. The product has no module with a tool yet.
- AC4, "opened for a call": the Core opens no file for a call. A writer has the files of its partition from the unlock on, and opens a read connection at the first read that needs it. The test counts those of the other member's files.

## Open points

- `external` free text is given to an assistant as it is, and taints its task (R273): Story 10.5 withholds or quotes it, in `pipeline::shown`, where the field and the provenance of each value are at hand.
- A tool gives records and no total or text of its own. A module that has to, as a budget, needs a typed result whose inputs the Core knows.
- The entry of a read says which tool was called, and not which records it gave.

**Dependencies:**
- Story 10.3 (pipeline)
- Story 10.3: a tool that reads gives nothing out yet. This story builds its result, since AC2 has to be shown on data: `Tools::call` answers with an open object that has `records`, so what was read goes beside it with no other change of the protocol. Nothing is given out of a read whose entry is not recorded (D172), and a call that is asked again under its `call_id` reads again. `Session::is_given` is told what the task gets before it gets it. The partition of a call is the argument `partition`, held to `Scope::partitions`
- Story 9.5 (a second adult)

**References:**
- `doc/prd.md` FR-19
- `doc/architecture-spine.md` AD-5
- `doc/architecture.md` section 9.4
- `doc/ai-safety.md` P3, I5
