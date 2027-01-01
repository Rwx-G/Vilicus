---
title: 'Effective taint and session taint'
epic: 10
story: 5
status: draft
author: Rwx-G
created: 2026-10-16
implements: [FR-20, FR-58, AD-7, D70, D37, D104, I21, I35]
---

# Story 10.5: Effective taint and session taint

As a member,
I want the Core to compute taint for each viewer and each AI session,
So that content from outside the household, or free text written by the other adult, cannot silently drive my assistant.

**Acceptance Criteria:**

**AC1 (FR-20, AD-7)**
**Given** records stored `trusted` or `external`, some authored by member A
**When** member B's session reads them
**Then** the Core computes effective taint per viewer at read time with the order `trusted` < `member` < `external`, A's `trusted` records reading as `member` for B
**And** `member` is never written to storage

**AC2 (FR-20, D70, I35)**
**Given** an AI session
**When** it consumes an `external` datum or a `member` free-text field
**Then** the session becomes tainted
**And** a session that reads only structured fields of `member` taint stays untainted

**AC3 (FR-58, D37)**
**Given** a field of `member` taint, structured or free text
**When** it reaches the planner role
**Then** it arrives as quoted data within its declared maximum length, with its taint

**AC4 (FR-58, D104)**
**Given** a free-text field of `external` taint
**When** a planner tool result would include it
**Then** it is withheld, since in V0.1 no reader output exists
**And** a member-approved assistant draft stored `external` reaches the planner as quoted data within its maximum length and taints the session

**AC5 (I21)**
**Given** a tainted session of each principal kind
**When** it calls a tier 1 tool
**Then** taint effects (elevation of tier 1, denial of H) apply to `AiTask` and `Plugin` principals only, and `Member`, `Cli` and `Event` calls are never gated by taint
**And** a write arriving from the plugin double is stored `external` whatever the plugin claims

## Implementation Notes

- The choices are in D219.
- `tokens::HasRead` is all that a task was given: its taint, the data types, the authors of the `trusted` records and of their texts, the members whose own partition any of it is from, and whether a text from one is in it. It only grows. `Session::has_read` and `Session::taint` say it as the member of the task sees it, so a text of Ella taints a task for Noé in the same process, and not hers.
- `tokens::Process` is the same for a process. `Sockets::listen_instance` makes one for each start of an instance, and `Tokens::hold` gives it to its connections. `Process::is_given` is the one place that marks: the process, and then the record of each task that began in it, all under one lock. A task keeps its marks when the process is gone, and brings them to the next as it begins or calls there.
- A request for the state of a plugin (Story 10.13) has no token and no task: `Process::stores_with` says what a value is stored with, and `Process::is_given_back` marks the process and each of its tasks with what is read back, before the reply.
- The record of a task is kept by the id of the task alone, no longer by instance and task.
- `give_record` takes out what an AI process may not have (`GivenRecord::withhold`), before the length of the record counts. `By::is_given` marks what is left. Under one lock it looks whether the process has something of another member by then, and if so nothing is given (`Session::is_given`). It runs between the entry of the read in the audit log and the answer. `pipeline::shown` then quotes, each field by its own label (`GivenRecord::taint_of`).
- `check_taint` refuses a write of a tainted task, and a write in the household after a text from an own partition. A call is held to what its task was given when it came: one that waits for its turn while another task reads was asked for without knowing what that one is given.
- The maximum length of a field is held when it is written and when a migration is read back (D98), so what is read is within it, and nothing is cut here.

## What reaches an AI process

Each way from the Core to an AI process, over its one socket. What is fixed when the Core is built cannot carry a text of anybody.

| Way | What it has | How it is held |
|---|---|---|
| The fields of a record that a tool gives | Text and values of members and strangers | Plain if `trusted`, quoted with the taint, or withheld (`GivenRecord::withhold`, `pipeline::shown`); the task is marked first |
| `kind`, the names of the fields, `left_out`, `withheld` | Names of declarations | Fixed in the build |
| `id`, `revision`, `after`, the records a write changed, the first outcome of a call asked again | Ids that the Core made, and numbers | No text. An outcome told again is made from the journal, which holds no content (D211) |
| The number and order of the records, `more`, an empty answer | What somebody else stored changes them | R278 |
| A name of a person, a place, a file or a category | A field of a record: free text, unless its values are fixed in the build or an adult confirmed each label (D104) | As every field |
| The refusal of a call, by the pipeline, a module or the storage | A code, a key and a retry class, each of a grammar without spaces, from constants of the build (`ClientError`). A module gives a `WriteError`, which has no text | No text. Which code it is: R278 |
| A fault of the protocol | A fixed message; for a wrong version, the version that the process itself named | No text of others |
| The list of the tools, with their descriptions and schemas | Constants of the declarations; a vocabulary is named, and its labels are not listed | Fixed in the build |
| The payload of an event | A consumer has it, and no AI process. What it writes is a record, with its taint | As every record |
| The answer to `server/discover`, and the token | The version of the build, and a random number | No text |

What an AI process gets from elsewhere is not in it: the request of its member and the instructions come from whoever starts a task, for which there is no story yet, and what a model answers from its provider (Story 10.10).

## Deviations

- AC4 speaks of a planner. The text is withheld from every AI role that may have tools: the drafter is to read the one object it answers to, and no token names an object yet, and the researcher reaches the web.
- AC5: no call of a tool comes from a `Cli` principal yet, and events do not go through the steps of the pipeline. The type `By` has no way to hold either back, and the test is over a member and a consumer.

## Open points

- The story that gives the drafter a token for one object lets it have the text of that object (`GivenRecord::withhold` is asked for each AI process alike).
- A task that is kept over a restart keeps its `HasRead` (R259).
- Nothing starts an AI process again to have a clean task (R279).

**Dependencies:**
- Story 10.4 (partition isolation)
- Story 10.4: `pipeline::shown` makes what a tool gives, with the field and the provenance of each value beside it: quote or withhold there. `GivenRecord::taint_for` says already how a member sees a record and whether reading it taints a task, and `By::is_given` tells the task; what is withheld must not count there. `external` free text is given as it is until then (R273)
- Story 10.3: the taint of a task is `Session` in `tokens`, which outlives a token and is only ever raised. A process that serves several tasks remembers what it read in an earlier one, which the next session does not count (R259): settle here whether a process that was given something tainted serves another task at all. What a task read is kept for each instance, so the same task at another instance begins clean: settle that too. This story computes what each result that Story 10.4 builds brings, quotes or withholds it there, and calls `Session::is_given`; `check_taint` in `pipeline` is where a household write after personal free text and the exempt record kinds come in. A write of an assistant that names no input is refused (D147, D211 point 14): the recorded request of the member, once there is one, belongs in the implicit inputs of `By::call`
- Story 3.5 (stored taint on write)

**References:**
- `doc/prd.md` FR-20, FR-58
- `doc/architecture-spine.md` AD-6, AD-7
- `doc/architecture.md` sections 5.4, 9.3
- `doc/ai-safety.md` P2, P5, I21, I35
- `doc/decisions.md` D37, D70, D104

## Result

The commands ran on 2027-01-01 in `rust:1.99-trixie`. The tests are of `vilicus-core`, unless another crate is named.

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass** | `a_text_of_another_member_is_quoted`, `a_process_sees_a_text_as_each_of_its_members_does`. That `member` is never stored is held by the types (`EffectiveTaint` in `vilicus-types`) |
| AC2 | **Pass** | `what_a_tool_gives_is_in_the_taint_of_its_task`, `structured_fields_of_another_member_taint_no_task`, `what_one_task_is_given_counts_for_those_beside_it`, `what_a_process_was_given_is_with_each_of_its_tasks`, `a_task_brings_what_it_read_to_another_process` |
| AC3 | **Pass** | `a_text_is_withheld_or_quoted_by_its_own_label`; `a_quoted_value_is_told_by_its_type_alone` in `vilicus-proto`. The length is held as a field is written (D98) |
| AC4 | **Pass** (Deviations) | `no_ai_process_is_given_the_text_of_a_stranger`, for each role that may have tools; `a_withheld_text_takes_no_room`; `a_text_is_withheld_or_quoted_by_its_own_label` for the approved draft |
| AC5 | **Pass** (Deviations) | `no_ai_process_is_given_the_text_of_a_stranger`, `the_taint_holds_back_what_writes`, `taint_holds_back_no_member_and_no_event` |

Beside the criteria: `a_personal_text_holds_back_what_is_written_in_the_household` (D104), `a_process_that_has_something_of_one_member_does_nothing_for_another`, `each_mark_of_a_task_outlives_it`, `the_connections_of_a_process_share_what_it_was_given`.

## Decision

**D219** is among the edits for `doc/decisions.md`, proposed, with its risks R278 to R281 and its threats T277 to T280.
