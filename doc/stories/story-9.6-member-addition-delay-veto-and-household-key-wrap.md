---
title: 'Member addition delay, veto and household key wrap'
epic: 9
story: 6
status: done
author: Rwx-G
created: 2026-10-16
implements: [FR-8, D34, D88, AD-30, AD-36, FR-56, UJ-2, D119, D121]
---

# Story 9.6: Member addition delay, veto and household key wrap

As an adult,
I want a delay with a veto before a new adult receives the household key, and the key wrapped only to a verified public key,
So that nobody, including someone with shell access or a write to the data directory, can silently join the household partition.

**Acceptance Criteria:**

**AC1 (FR-8, AD-30)**
**Given** a pending addition recorded by Story 9.5
**When** the delay starts
**Then** it is a durable deadline of 24 hours (PRD assumption) that survives restarts and completes only when wall clock and accumulated uptime agree
**And** it is started with the adult who asked for the addition (`StartDeadline::AdultVeto`, `by`), so that an acknowledgement of a clock jump by them says so (D194)
**And** while an adult has had no working out-of-browser destination for 24 hours, the delay runs to its maximum (FR-56)

**AC2 (FR-8, D34)**
**Given** a pending addition during its delay
**When** another adult vetoes with a step-up bound to that veto in the member web, or with `vilicus member veto` and their own passphrase at the host
**Then** the new member is revoked, every adult is notified, and the veto is audited

**AC3 (D88, FR-50)**
**Given** the authorizing adult is the only adult
**When** the addition is pending
**Then** that adult is notified at each step and can cancel during the delay in the member web with a step-up bound to the cancellation, and nobody else can veto

**AC4 (FR-8, AD-36, UJ-2)**
**Given** the delay ended without a veto
**When** an existing adult next unlocks
**Then** the Core verifies the MAC written over the new public key at enrollment, under the member authentication key created by `vilicus member add`, and only then wraps the household key to it as the last background step of that unlock
**And** the new member is notified and from then on sees the household partition
**And** `core.db` says which members are to be admitted; a row in `wrappers.db` for a vetoed, unknown or suspended member admits nobody (D162)

**AC5 (FR-8, AD-36)**
**Given** a public key in `wrappers.db` was substituted by a write to the data directory
**When** the wrap is attempted
**Then** the key is refused, no household key wrapper is written, and every adult is alerted

**AC6 (D121, D119)**
**Given** the wrap of AC4
**When** the Core writes the household key wrapper
**Then** it carries the member's commitment over unchanged, and the new member's first unlock verifies the household key against it before use (D162, Story 4.7)
**And** an enrollment key wrap made under another household key version is refused as stale, not reported as tampering (D119).

**Decision tasks:**
- [x] Settled by FR-50: the only adult cancels a pending addition in the member web with a step-up bound to the cancellation (D88).

The FR-8 wrap code also waits on the owner's approval of `spikes/hpke-review/REVIEW.md` (Story 4.6, decision task; D120).

**Dependencies:**
- Story 11.8: an admission and a veto call `Access::member_list_changed` once they are stored
- Story 9.10: what a suspended member began stays, and they count for no vote after: who votes is `queue::active_adults` (D208, point 7)
- Story 9.5 (pending addition; who vetoes has to know of it, which the page of Story 9.16 shows: `additions` in `core.db` has who was added, by whom, from when on their delay counts (`waits_since`) and whether root said who they are (`is_checked`). Nobody who is unchecked is admitted (D204, point 6), and nobody without `waits_since`, or while they or the one who added them (`added_by`) are suspended. A suspension of either clears `waits_since`; the lift begins it anew (as a lift takes effect, every enrolled addition whose member or adder is the one it lifts waits from that moment on, whatever is there, if neither of the two is suspended then) and tells every adult (D204, point 10). The veto takes a suspended one away as well, with the suspension. The row goes in the transaction that admits or revokes them. A member who is unlocked as they are admitted stays without the household until they lock: changing the end of a window does not open it)
- Story 9.5, open point: a way to revoke the member after a no at the check (R232)
- Story 9.3 (unlock, which triggers the wrap)
- Story 4.7 (confirmation of the household key)

**References:**
- `doc/prd.md` FR-8, FR-50, FR-56, UJ-2
- `doc/key-management.md` section 5
- `doc/architecture-spine.md` AD-30, AD-36
- `doc/decisions.md` D34, D74, D88, D119, D120, D121, D188 (the wait at its maximum: `CoreDb::reached`, Story 8.1 AC7)

Decision: D212. New risks: R260 to R264 (`doc/architecture.md`). New threats: T259 to T263 (`doc/threat-model.md`).

## Not in this story

- The list of the alerts on the page: Story 9.16. The alert of an addition names the page of this story there.
- The removal of an adult who was admitted, and of the module files of one who was refused (FR-9).
- A veto of anything but an addition.

## Implementation Notes

- `crates/vilicus-core/src/passkeys/access/admitting.rs` has all of it: `standing` says how far an addition is and is the one place that does, `settle_additions` runs after an unlock and after another end for a window, `refuse` is the one refusal, for the page and for the host.
- The delay is two deadlines of `core.db`, stored with the account by `Delays::start_addition`: `adult_veto` for the 24 hours and `adult_veto_cap` for the longest wait, whose length is `ADULT_VETO_CAP` alone.
- `additions` in `core.db` is what says who is to be admitted. The wrap is written to `wrappers.db` first, and `core.db` forgets the addition after it. `receive_household_key` asks `core.db` once more before a member gets the key, so a wrap that was written and not stored gives nothing to somebody who was refused.
- A suspension empties `waits_since` in `additions`, which Story 9.5 added, and ends the two deadlines beside it. Whoever was refused is no member for a command of the host either, while their keys are still to go.
- A refusal and an admission have every page read again, the member list of Story 11.8 among them, which leaves out whoever was refused.
- The keys of whoever was refused are deleted by `Access::remove_refused` alone, which is `member_keys::remove_refused` and then `CoreTables::remove_refused_member`.
- The page is `web/src/additions.ts`, at `/additions`, which reads the state and not the alert. Its `vilicus-additions-notice` says on every other page of an adult that somebody waits (D212, point 12): nothing puts it away but the end of the addition, and it asks the Core again once a time that it told is over.

## Deviations

- **The adult who added them may take it back also when there are other adults** (AC3; D212, point 4).
- **"The delay runs to its maximum" is 7 days, and ends before once every adult is reached** (AC1; D212, point 2).
- **An adult who is suspended holds the delay to its maximum, whenever that was** (D212, point 13). No criterion has it; it closes F4 and F5 of the reviews of this story.
- **Nobody is admitted while the kill switch holds** (D212, point 14). No criterion has it.
- **An adult counts as not reached as soon as their destination fails**, once the 24 hours are over (AC1, FR-56; D212, point 2).
- **A refusal stays possible until the household key was given**, and not during the delay alone (AC2; D212, point 5).
- **An addition that lost its delay to a suspension admits nobody until an active adult takes it over** with a step-up on the same page (D212, point 9). No criterion has it; it closes F3 of the review of Story 9.5.
- **A suspension ends the delay of an addition**, and the lift or the take-over starts it anew (D212, points 10 and 11). No criterion has it.
- **The new member opens the household with their next unlock** (AC4; D212, point 7).

## Open points

- A member who was unlocked as they were admitted locks and unlocks once. The page says so. It stays so: another end opens nothing of the household for a window that began without its key, since the file writers of the member would have to start again with it.
- An enrollment made under another version of the household key is refused and logged, and waits until somebody refuses it: there is no rotation yet that makes one.
- The name in an alert about somebody who was refused is gone with them once their keys are deleted; Story 9.16 shows that they are no member any more.
- **Story 9.11, the lift of a suspension.** In the transaction in which a lift takes effect (`CoreDb::with_delays`) it calls `Delays::answer_for_addition`, with the adult who added them, for each addition that is of the member who comes back or was added by them, unless the other of the two is suspended still, and tells every adult that the delay runs again. A lift without it admits nobody either: `waits_since` is empty, and `standing` waits for an adult to take the addition over. It sets no `is_checked`: the suspension took that back, and root checks them again. Its test: suspend, wait for the delay, lift, say yes, unlock, and nobody is admitted.
- A real day on a real clock was not tried: the tests move both clocks. In the guest, the gate of the administrator adds an adult and declines `member veto`; an admission and a refusal were not tried there.
- Two guards have no test that fails without them, as nothing reaches them yet: `is_one_suspended` asks that whoever is suspended is an adult, and every member is one; `remove_refused` asks once more that the addition is refused, and nothing takes a refusal back.

## Result

| Criterion | Result | Test that can fail |
|---|---|---|
| AC1 | Met, with clocks that the tests move | `an_adult_whose_message_of_the_addition_failed_has_more_time`, `a_suspended_adult_makes_the_delay_longer`, `an_unlock_after_the_day_admits_them`, `an_adult_who_is_not_reached_has_more_time` |
| AC2 | Met | `any_adult_refuses_and_nobody_else`, `a_passphrase_at_the_host_takes_their_keys_at_once`, `an_adult_refuses_one_with_their_passphrase`, `a_refusal_takes_every_way_in_from_one_member`, `nothing_of_who_was_refused_goes_on`, `a_refusal_that_comes_too_late_changes_nothing` |
| AC3 | Met, in Chrome and Firefox | `who_added_them_takes_them_back`; `setup.test.mjs` |
| AC4 | Met | `an_unlock_after_the_day_admits_them`, `whom_nobody_checked_is_not_admitted`, `a_wrap_that_core_db_does_not_know_is_stored_at_the_next_unlock`, `a_refusal_wins_over_a_wrap_that_core_db_does_not_know` |
| An addition without an active adult (D212, point 9) | Met | `an_addition_whose_adult_is_gone_waits_for_another` |
| Suspended, and the delay after it (D212, points 10 and 11) | Met | `who_is_suspended_is_not_admitted_and_can_still_be_refused` |
| The kill switch (D212, point 14) | Met | `nobody_is_admitted_while_everything_is_stopped`, `who_waits_is_refused_while_everything_is_stopped` |
| The alerts of it (D212, point 15) | Met | `a_refusal_names_who_did_it_only_where_a_passkey_says_so`, `whoever_is_not_admitted_has_what_is_about_them_alone` |
| AC5 | Met | `a_public_key_that_was_put_in_place_of_theirs_gets_nothing` |
| AC6 | Met | `an_unlock_after_the_day_admits_them`; the commitment and a stale enrollment: `member_keys/tests.rs` |
| The notice on every page (D212, point 12) | Met, in Chrome and Firefox | `client.test.mjs`, "each page of an adult says that somebody waits, for as long as they do" |
