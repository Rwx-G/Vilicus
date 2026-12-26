---
title: 'Acknowledge a wall-clock jump'
epic: 11
story: 9
status: review
author: Rwx-G
created: 2026-10-16
implements: [AD-30, D165, D169, FR-50]
---

# Story 11.9: Acknowledge a wall-clock jump

As an adult,
I want to acknowledge a detected wall-clock jump,
So that suspended security delays resume only after a human has seen the jump.

**Acceptance Criteria:**

**AC1 (AD-30)**
**Given** a pending member addition delay and a recovery wait, and a wall-clock jump of several hours detected against the monotonic clock
**When** the Core detects it
**Then** completion of every pending security delay is suspended; expiries still end (Story 5.2)
**And** every adult is alerted and the member web shows the pending acknowledgement

**AC2 (AD-30, FR-50)**
**Given** a suspended state
**When** an adult acknowledges in the member web with a step-up bound to that acknowledgement
**Then** the suspension the page showed, and no other, nor once the clocks came in doubt again (D169), is acknowledged by that adult, and the security delays resume, each completing only once its whole duration of uptime has accumulated since it started (Story 5.2)
**And** every adult is notified and an audit entry records the acknowledgement

**AC3 (AD-30)**
**Given** no suspension lasts, as after a jump with no security delay pending (D165)
**When** an acknowledgement is requested
**Then** it is refused

**Decision tasks:**
- [x] Settled by FR-50: an adult acknowledges in the member web with a step-up bound to the acknowledgement, every adult notified, audited.

**Dependencies:**
- Story 5.2 (durable deadlines and clock-jump detection)
- Story 7.6 (action-bound step-up)
- Story 8.1 (out-of-browser notification stage)

**References:**
- `doc/architecture-spine.md` AD-30
- `doc/architecture.md` section 17 (host clock wrong or jumps)
- `doc/decisions.md` D165. The wait of actions on safety-relevant devices after any jump (D59) has a state and an acknowledgement of its own, which this story does not build
- `doc/prd.md` FR-50
- `doc/decisions.md` D194

## Implementation Notes

**Who may acknowledge, what they are shown and what it changes** are in D194.

**The Core.** `suspension.rs` has the status, the request and the action of the step-up. `Timekeeper` keeps what it had; the writer of `core.db` looks again, in the transaction of the acknowledgement, at who the adult is and at whether a delay is theirs. A deadline says who gains by it (`gained_by`), so `StartDeadline::AdultVeto` takes `by`.

**The page.** `<vilicus-clock-notice>` in `web/src/clock-notice.ts` stands in the frame of the client, for whoever is signed in. It reads by itself, and again when the change stream says that everything may have changed, which the Core says once a suspension begins, changes or ends.

**Times that wall time alone counted.** `deadlines::has_lasted` counts on either clock: the 24 hours without a working destination (Story 8.1) and the day in which the audit sink takes nothing (Story 11.6).

## Deviations

- *AC2, "every adult is notified".* The alert also says when a delay that was held up is for a change of their own (D194, point 1).
- *Beyond the criteria*: how the clock moved, on the page and in `vilicus clock acknowledge`, and the two counts above.

## Open points

- **Members have no name in the alert or on the page** before a story gives the client the names: the alert has the id of who acknowledged.
- **A suspended account** has no state yet: Story 9.10 adds it to who may acknowledge.
- **No story starts a member addition or a recovery yet** (9.6, 9.13), so in the shipped product nothing can be suspended. The testbed starts the delay.

## Result

| Criterion | Result | Test that can fail |
|---|---|---|
| AC1, the delays are suspended and expiries end | **Pass** (Story 5.2) | `an_adult_acknowledges_the_jump_they_were_shown`, and the tests of `deadlines` |
| AC1, every adult is alerted and the member web shows it | **Pass** | `every_page_is_told_of_a_clock_jump`, the browser tests "Story 11.9", of which one is that `/admin-recovery` shows nothing of it and asks nothing |
| AC2, that suspension and no other, nor after another doubt | **Pass** | `what_was_not_shown_is_not_acknowledged` |
| AC2, each delay takes its whole time | **Pass** | `whoever_gains_by_the_delay_gains_no_time`, `a_wrong_clock_that_was_acknowledged_is_a_new_jump_once_it_is_right` |
| AC2, every adult is told and the audit log has it | **Pass** | `an_adult_acknowledges_the_jump_they_were_shown` |
| AC3 | **Pass** | `nothing_is_acknowledged_where_no_suspension_lasts` |
| Who may not (D194) | **Pass** | `an_account_that_is_being_recovered_acknowledges_nothing`, `whoever_is_no_adult_acknowledges_nothing` |
| Times counted on either clock | **Pass** | `a_time_is_counted_on_either_clock_over_restarts`, `a_clock_that_is_put_back_each_hour_silences_nothing` |
