---
title: 'Dead-letter replay from the host'
epic: 11
story: 5
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-24, FR-3, AD-29]
---

# Story 11.5: Dead-letter replay from the host

As an operator,
I want to replay one dead-lettered event with `vilicus events replay`,
So that an event that failed delivery can be delivered once the fault is fixed.

**Acceptance Criteria:**

**AC1 (FR-24, AD-29)**
**Given** a reference-module event moved to `_dead_letter` after 5 failed deliveries, and a consumer that now succeeds
**When** root runs `vilicus events replay <dead-letter id>`
**Then** the event is delivered once to that consumer and its effect is recorded in `_consumed`
**And** the dead-letter row is marked replayed

**AC2 (AD-29)**
**Given** later events of the same source file were delivered while the event was dead-lettered
**When** the replay runs
**Then** the consumer accepts the out-of-order event without error and produces one effect

**AC3 (FR-24)**
**Given** an unknown or already replayed dead-letter id, or a partition that is locked
**When** root runs the command
**Then** it reports the reason and changes nothing; a locked partition's event stays queued until unlock

**AC4 (FR-3)**
**Given** any replay attempt
**When** the command finishes
**Then** an audit entry records the dead-letter id and the outcome, without the event payload

## Implementation Notes

- The choices are in D205. The command is `crates/vilicus/src/cli/events.rs`, and the Core's part `crates/vilicus-core/src/sockets/admin/replay.rs`.
- The dead letter is in the file of the module that emitted the event, and the effect goes to the file of the consumer. No transaction has both (AD-10), so the order is: the consumer runs once and notes the event in `_consumed` with its effect, then the dead letter is marked with the audit entry of the command. Whatever comes between leaves a dead letter that another replay marks without a second effect.
- The consumer runs by the code of the event bus (`Attempting` in `bus/mod.rs`), with the same dedup, the same stamps, the same entry for the reaction and the same time budget. A replay is no attempt of the bus: a failure changes neither the count nor the dead letter.
- `_dead_letter` has a new column, `replayed_at`. A dead letter that was replayed goes with its event at the purge of the outbox; until then its id is refused as replayed.
- `vilicus status` has a section with the dead letters of the files that are open: the oldest ones with their ids, and how many there are.
- The host's CLI takes an id behind a command for the first time (`OnOneCommand`). Anything that is not an id is refused, and not repeated.

## Deviations

- AC3, "stays queued until unlock": the event stays, and an unlock does not deliver it by itself. The command has to be run again then. An unlock that delivered dead letters would run a consumer that failed each time, before anybody mended it.
- AC3, "unknown": while a member is locked, an id that no open file has is refused as one that may be in a locked partition, not as unknown. The Core does not know which it is (R237).

## Open points

- No module ships yet, so the consumer is that of the reference module, behind a fault that the test ends.
- What a consumer does with an event that is too old is up to each module (R236).
- That a locked partition of a member is refused is tested with a member who is enrolled and locked, and with a household partition that is closed; the partition of a member with a dead letter in it is not tried on a whole instance.

## Result

| Criterion | Tests |
|---|---|
| AC1 | `an_event_is_delivered_once_and_its_dead_letter_marked`, `a_crash_between_the_effect_and_the_mark_is_made_good_by_another_replay`, `two_replays_at_the_same_time_have_one_effect`; with the reference module `an_event_that_the_reference_module_kept_failing_is_replayed_once` |
| AC2 | `an_event_is_delivered_after_the_later_ones`; the same test of the reference module |
| AC3 | `what_no_open_file_has_is_refused_with_its_reason`, `a_consumer_that_fails_again_leaves_the_dead_letter`, `a_module_that_panics_at_a_replay_is_out_of_use_and_its_event_stays`, `an_event_that_nobody_can_be_given_is_refused`, `a_refusal_is_told`; see "Deviations" |
| AC4 | `an_event_is_delivered_once_and_its_dead_letter_marked`, which looks for the event in the entries and in the log too, `a_replay_has_its_entry_or_does_nothing` |
| The ids are found | `an_event_that_a_module_did_not_take_is_told_with_its_id`, `a_consumer_that_hangs_is_not_waited_for` |

**Dependencies:**
- Story 11.1 (status lists dead letters)
- Story 3.8 (events, outbox and dead letters)

**References:**
- `doc/prd.md` FR-24, FR-3
- `doc/architecture-spine.md` AD-26, AD-29
