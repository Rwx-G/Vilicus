---
title: 'Partition isolation'
epic: 10
story: 4
status: done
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
- `Records::find` reads the module's own file by the values of its fields, a page at a time (`FOUND_RECORDS`, `FOUND_BYTES`), and `Records::give` names a record that the call read. What is given is `CallOutcome::given`, which the Core made from its own reading, with the provenance of each record. `GIVEN_RECORDS` and `GIVEN_BYTES` bound it over the whole call, in the bytes that the answer has (`mcp::written_len`).
- `CallRecords::take_given` decides `more` and `after` from what was read: a page that was cut and that the call did not read on from, or a record that did not fit. A module is asked for neither.
- `pipeline::answer` makes the object of a tool of tier 0 from it: `read` and `more` beside `records`, `after` if there is more, and `left_out` in a record that is too long. `By::is_given` says it to the task first (`GivenRecord::taint_for`).
- `Handlers::call_tool` lets a tool of tier 0 alone give records.
- The files of a call are those its writer was started with: the partition of the file, and that of the household. `api::OwnPartition` takes the household's away from a call whose token is not good for it, or whose member is not admitted to the household (Story 9.5). The pipeline asks `Household::serves` for both as the call runs. The consumer of an event, a replay and a link need no such question: the writer of such a member was started without the files of the household, whose key they do not have, and a link is looked for in the partition of its record.
- The test over every tool is `pipeline::tests::isolation`. It takes the tools and their arguments from the registry, and fails for a kind of argument it has no value for. A partition or a role that is added does not compile before it has its place in `Reach::all` and in the test. Each tool that reads is first shown to find the marker for its owner with the same arguments. A test of the `vilicus` crate fails once the product has a tool that no such test covers.

## Deviations

- AC3, "any client API route": one route looks into a partition so far, that of the external content of a record (`gateway::external`, Story 7.5), and it asks for that of its member alone. No route calls a tool yet: the first screen of a module brings it, over `Pipeline::call_by_member`, which is what the tests here call.
- AC1, AC2, "every registered tool": a registry of the tests, and the reference module in the testbed. The product has no module with a tool yet.
- AC4, "opened for a call": the Core opens no file for a call. A writer has the files of its partition from the unlock on, and opens a read connection at the first read that needs it. The test counts those of the other member's files.

## Open points

- `external` free text is given to an assistant as it is, and taints its task (R273): Story 10.5 withholds or quotes it, in `pipeline::shown`, where the field and the provenance of each value are at hand.
- A tool gives records and no total or text of its own. A module that has to, as a budget, needs a typed result whose inputs the Core knows.
- The entry of a read says which tool was called, and not which records it gave. This is to be settled before the first module of the product with a tool: their ids, or their number and a hash.
- A text that is too long for any answer is given to nobody by a tool. Who has to read one needs a way to read it in parts.
- A tool that gives records of its own file and, beside them, records of another module can lose one of the latter: `after` is a place in its own file, so a record of another module that did not fit is not in the next answer. No tool does both yet, and `Records::give` says it. The first that does brings the repair: to go on before the last record of the file that was given ahead of the one that did not fit.

**Open point of D209, point 1 (Story 11.10):** an entry of the audit log does not say on which partition an action was, so a member does not see what another one did in the partition of the household. The field has to be in `AuditEntry` before the first module that members share is shipped. No story of V0.1 ships one, and this is the first story in which a call has its partitions. It changes the bytes that the chain covers (D171).

**Dependencies:**
- Story 10.3 (pipeline)
- Story 10.3: a tool that reads gives nothing out yet. This story builds its result, since AC2 has to be shown on data: `Tools::call` answers with an open object that has `records`, so what was read goes beside it with no other change of the protocol. Nothing is given out of a read whose entry is not recorded (D172), and a call that is asked again under its `call_id` reads again. `Session::is_given` is told what the task gets before it gets it. The partition of a call is the argument `partition`, held to `Scope::partitions`
- Story 9.5 (a second adult)

**References:**
- `doc/prd.md` FR-19
- `doc/architecture-spine.md` AD-5
- `doc/architecture.md` section 9.4
- `doc/ai-safety.md` P3, I5

## Result

The commands ran on 2027-01-01 with Rust 1.99.1 on Debian 13, and in the Debian 13 VM. The last round ran on `def1ffbe`, which holds `feat/epic-9-members` at `81dbec7d`.

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass** (Deviations) | `no_tool_gives_or_opens_anything_of_another_member`: every tool of the registry, for each kind of instance that may have tools, with one entry for each call that reads; `a_read_of_another_members_record_fails_and_is_audited` |
| AC2 | **Pass** (Deviations) | `no_tool_gives_or_opens_anything_of_another_member`, which then has the other member find the marker with each tool that reads; `no_shipped_tool_is_without_a_test_of_its_isolation` fails once the product has a tool |
| AC3 | **Pass** (Deviations) | `a_member_reads_their_own_partition_and_that_of_the_household`; for the one route that looks into a partition, `a_member_sees_what_is_in_their_own_partition_and_nothing_else` (Story 7.5) |
| AC4 | **Pass** (Deviations) | `no_tool_gives_or_opens_anything_of_another_member` counts the read connections to the other member's files: none. `a_token_that_is_not_for_the_household_reads_nothing_there`. For a member who is not admitted: `a_call_reads_nothing_of_the_household_for_a_member_who_is_not_admitted`, and the same for a consumer, a replay and a link |

**The last round.** On `def1ffbe`: the release build; `testbed-instances` in the VM twice, each time in a fresh guest, with `package-executables-start`, which installs the package for it; the CI unit tests, `check_workspace.py`, `check_supply_chain.py`, `check_sqlcipher_source.py`, `check_packaging.py`, `check_units.py`, `release_gates.py check`, `check_hpke_wording.py` and `check_web.py`; the 66 tests of the household and the pipeline; clippy of the Core and the testbed. On `7a2ac7b6`, before the last base: the tests of the records, the pipeline, the tokens, the registry and the household, all tests of `vilicus-proto`, `vilicus-module-api`, `vilicus` and the testbed, and clippy of the workspace. `oracles/mcp` passed on `60b2e48f`, and the protocol did not change since.

**A fault the gate found.** `testbed-instances` failed on `fc8a10e1`: the testbed's Core, killed and started again, could not make its module files beside what was left of the former ones, and ended each time. The code was in the gate's Core since Story 10.3, and the gate had passed with it. `the_testbed_unlocks_beside_the_files_of_an_earlier_run` shows the fault and its repair. No code of the product was concerned.

**Mutations.** 36. All fail a test. One passed at first, an answer that is filled up with what is older than the first record that does not fit: it got a test. 32 ran on `55bdbe51`, and four on `7a2ac7b6`.

**Not run:** the tests of the whole workspace, clippy of the workspace on the last base, the other VM gates and the browser tests, which are left to the merge and the CI; `check_fuzz_coverage.py`, which needs the nightly toolchain; no target was fuzzed.

## Decision

**D217** is among the edits for `doc/decisions.md`, proposed, with its risks R272 and R273 and its threats T271 and T272.
