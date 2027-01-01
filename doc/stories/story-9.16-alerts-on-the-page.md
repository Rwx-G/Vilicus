---
title: 'The alerts on the page'
epic: 9
story: 16
status: review
author: Rwx-G
created: 2027-01-01
implements: [FR-8, FR-56, FR-107, FR-110, AD-32, AD-56, D105, D135, D181, D187, D188, D189, D213]
---

# Story 9.16: The alerts on the page

As a member, or as the instance admin in their own account,
I want to read in Vilicus what each alert is about,
So that a push that says only that something happened leads to what happened and to what I can do.

Story 8.1 left the list of the alerts to the story where a member first needs it, and named 9.1. Story 11.7 says the same. Story 9.1 did not build it, so a push says that there is something and no page says what (the review of Story 9.5, W2). Story 9.6 needs it: nobody can veto what they do not know of.

**Acceptance Criteria:**

**AC1 (FR-56, D188, D189)**
**Given** alerts in the queue for the adults and for the instance admin
**When** a member, or the instance admin, opens the page of the alerts
**Then** they see those that are for their account, the one raised last first, each with what happened, when, how many times, since when it is over where the Core knows that, and what they can do
**And** an alert that is for another account is neither listed nor counted for them, and a request that names it as seen changes nothing and does not say that it exists
**And** a member who was added and waits to be admitted has the alerts about themselves alone, and is told that there can be others

**AC2 (AD-32, D189)**
**Given** an alert with parameters
**When** it is given to a client
**Then** it is a kind of a closed set and typed fields, and never a sentence or markup of the server
**And** what somebody typed, the name of a member or of a server, stands apart from the sentences as text of somebody else, with a mark for each character that nobody sees

**AC3 (FR-110, D181)**
**Given** a kind of alert that the Core can raise
**When** it has no form for the client, or no text of what happened or of what to do in French or in English
**Then** the build or the tests of the client fail, without anybody having to list the kind in a test
**And** a page that is older than the server says of a kind it does not know that it has to be loaded again, and does not hide the alert

**AC4 (D198, R175)**
**Given** a member whose data is locked
**When** they are signed in
**Then** they have the page, the count and the mark as when it is unlocked

**AC5 (AD-56, D187)**
**Given** an open page of somebody who is signed in
**When** an alert for them is raised, raised again or over, or they mark one as seen in another browser, or a suspension or an admission changes which are for them
**Then** the change stream has their pages read again, within seconds and without a push
**And** the stream of an account that the alert is not for is told nothing

**AC6 (FR-56)**
**Given** alerts that somebody did not mark as seen
**When** any page is shown on which they are signed in
**Then** it says how many there are, and whether one is about security, and leads to the page of the alerts

**AC7 (D75, D188, D194)**
**Given** an alert that is shown
**When** its reader marks it as seen
**Then** it stays in the list as seen, for their account alone and in each of their browsers, over a restart of the Core
**And** one that is raised again is not seen any more, also when that happened between the reading and the mark
**And** nothing else changes: no clock jump is acknowledged, no loss of the audit log, and no wait of a recovery becomes shorter

**AC8 (D188, R145)**
**Given** more alerts than an answer has or the queue holds
**When** the list is read, or room is made
**Then** the answer has those that are not seen before the others, those about security first, and says how many it leaves out and how many of them are about security
**And** an alert about security leaves the queue only once everybody it was for, and who can come in, marked it as seen, and one of them at least

**AC9 (Story 8.1, AC8)**
**Given** the page of the alerts
**When** it is shown
**Then** it says how many passkeys and paired browsers the account has now

**Dependencies:**
- Story 8.1 (the queue, `CoreDb::alerts_of`)
- Story 11.7 (whom the alerts for the adults go to while there is none)
- Story 9.1 (members with a name)
- Story 9.3 (a member who is signed in and locked)
- Story 7.8 (the change stream)

**References:**
- `doc/prd.md` FR-8, FR-56, FR-107, FR-110
- `doc/architecture-spine.md` AD-32, AD-56
- `doc/decisions.md` D75, D105, D135, D178, D187, D188, D189, D193, D194, D213

## For a story that adds a kind of alert

The compiler and the tests lead through it, in this order:

1. `alert/shown.rs` of the Core does not compile: the kind needs a variant in `crates/vilicus-proto/src/client/alert.rs`, under the same name as in the queue, with typed fields.
2. The test `generated` of `vilicus-proto` fails until the TypeScript is printed again.
3. `web/src/alert-words.ts` does not compile until both catalogs have `alert.<audience>.<kind>` and `alert.<audience>.<kind>.do`, and until `FIELDS` says for the kind what each of its fields is called there. Take the words of another kind only where they are true: a field with another meaning gets a name of its own in `client/alert.rs`.
4. `Alert::is_about` says of a kind that names a member whether whoever waits to be admitted reads it. One that it does not know is withheld from them.

A text has no place for a value: what an alert carries stands beside it. A `.do` says only what the version can do.

## Implementation Notes

| Where | What |
|---|---|
| `vilicus-proto`, `client/alert.rs` | What a client is given: the kinds, their fields, the list and the count |
| `vilicus-storage`, `core_db.rs` | The table `alerts_seen`, and which alert leaves a full queue |
| `vilicus-core`, `alert/queue.rs` | For whom an alert is, what an account saw, and a mark for each account that changes with its alerts |
| `vilicus-core`, `alert/shown.rs` | The form of each kind for a client, and the bound of an answer |
| `vilicus-core`, `core_db.rs` and `passkeys/access/streams.rs` | After each write, which accounts have other alerts, and their pages told |
| `web/`, `alert-words.ts`, `alerts.ts`, `shell.ts` | The words, the page, and the count in the header |
| `web/catalogs.mjs` | That each kind of the generated types has its two texts in each language |

`CoreDb::alerts_of` is gone: nothing but tests used it.

**What the next stories connect:** Story 9.6 adds the alert of a new adult as any other kind, and its page of the veto as where the alert leads. An alert leads to a page only for the instance admin today (`leadOf`), since no page of a member acts on one yet.

## Deviations

- **AC6, "any page":** the pages on which somebody is signed in and that have the header of the client. Those of a ceremony that runs alone (an enrollment, a recovery, a passkey that is checked after one) do not have it.
- **The instance admin before their passkey was checked (D196)** gets no alert, as they get nothing else.
- **The recovery code of the instance admin** is the recovery paper in the alerts, which have no word of codes (D213).
- **Alerts that came with the base 8da4b33a** (an adult who is added, an addition that ended, a suspension, wrong tries at the host, a change of where Vilicus listens) have their fields and texts here. The `by` of the first three is `in_name_of` for a client: whose passphrase was typed, which does not say who typed it. The page tells it in the words of the audit log of Story 11.10. Whoever was not added in the end has no row in `core.db`, so the page says "somebody who is not a member now"; the other adult is named. The veto comes with Story 9.6, which adds it to the text.
- **The alerts of Stories 9.7 and 10.9**, which came with the base be32257a, have their fields and texts here too: a browser that was paired at the server, and the kill switch, triggered and lifted. They follow D213 as all others. Each account that they are for marks them for itself, which lifts nothing: the kill switch is lifted on its notice alone. Who waits to be admitted is told of a browser paired with them, and of the kill switch when it was triggered from their own session. Of any other trigger, and of the lift, their page has no alert; the notice of the kill switch, which is on each page for whoever is signed in, still says that everything is stopped.
- **New alerts wait for a button** while one on the page can be marked, so that none is marked by who did not read it (D213, point 6).
- **While every adult is suspended** the instance admin has the alerts for the adults on their page too, as they have the pushes since Story 9.10.
- **An alert whose count could not be read:** the header keeps the number it had, or says that they are not read yet, and reads it again at the next notice. The page says that it failed.

## Open points

- **The bound of an answer (100) and that of the queue** are assumptions: no household has shown yet how many alerts come.
- **The order is that of the wall clock.** After a clock that was ahead is put back, the alerts of that time stand above newer ones, and come before them in an answer. An order by the number of the alert would put one that came again below; the doubt about the clock is an alert itself.
- **The notice of a pending addition** is Story 9.6 (D213, point 8).
- **What was marked as seen cannot be marked as new again**, and no alert can be deleted. Nobody asked for either.
- **The words of the household** for the admin recovery code, if "recovery paper" is not what the owner wants (D213).

## Results

2027-01-01, after the repairs of both looks of the review. What ran and what did not is below the table.

| Criterion | Tests |
|---|---|
| AC1 | `each_account_has_its_own`, `an_older_alert_is_not_shown_to_who_came_after_it`, `the_administrator_stands_in_until_there_is_an_adult`, `the_administrator_has_it_while_every_adult_is_suspended`, `an_account_has_its_own_alerts_and_marks_no_other`, and "the instance admin has their own alerts, and not those of the adults" in `passkeys.test.mjs` |
| AC2 | `what_somebody_typed_is_a_field_and_no_id_is_sent`, `an_addition_names_both`, "every kind of alert, and one that the page is too old for, fits a small phone in each language" in `client.test.mjs`, "no alert speaks of a password or a code" in `catalogs.test.mjs` |
| AC3 | `every_kind_has_its_form_under_its_own_name`, `the_generated_files_are_current`, "each kind of alert that vilicus-proto declares says what happened and what to do in each language" in `catalogs.test.mjs`, and the test of `client.test.mjs` above for a page that is older |
| AC4 | "a locked member is told of an alert without a push, reads what happened and marks it as seen" in `passkeys.test.mjs` |
| AC5 | `the_pages_of_the_account_are_told_and_no_other`, and the test of AC4, in two tabs |
| AC6 | The tests of AC1 and AC4 in `passkeys.test.mjs`, also on the page that is not there |
| AC7 | `an_alert_that_comes_again_is_not_seen`, `who_saw_an_alert_is_kept_for_each_recipient` over a new start, `a_clock_jump_is_not_acknowledged_by_a_mark`, and "to mark the alert of a clock jump as seen does not acknowledge the jump" in `passkeys.test.mjs`. A recovery and its wait are not built yet (Story 9.13) |
| AC8 | `an_answer_leaves_out_no_security_alert_without_saying_so`, `a_security_alert_stays_until_everybody_saw_it`, `a_security_alert_stays_until_the_administrator_saw_it` |
| AC9 | `the_list_has_the_ways_in_of_its_account`, and the test of AC4 |
| Review, F1 | `FIELDS` in `alert-words.ts` by the compiler, `an_addition_names_both`, and the test of AC2 in `client.test.mjs` |
| The words of the audit log | "who acted at the server is told as the audit log tells it" in `client.test.mjs` |
| The alerts of Stories 9.7 and 10.9 | `the_kill_switch_names_who_did_it_and_a_new_browser_whose_it_is`, and the test of AC2 in `client.test.mjs` |
| Review, F2 | `the_administrator_has_it_while_every_adult_is_suspended`, `the_pages_of_the_administrator_are_told_while_every_adult_is_suspended`, `only_who_can_come_in_holds_a_security_alert`, `who_saw_an_alert_is_kept_for_each_recipient` |
| Review, F3 | `whoever_is_not_admitted_has_what_is_about_them_alone`, `what_was_raised_before_an_admission_stays_unseen_when_nobody_had_it_yet`, `whoever_waits_holds_no_alert_about_themselves` |
| Review, F5 and F6 | "the alerts of one account are gone before the next one is shown anything, and a count that was not read is no zero" in `client.test.mjs` |
| Review, F7 | "an alert that comes while others can be marked waits for a button, and is not marked with them" in `client.test.mjs` |
| Review, F8 | `an_administrator_who_comes_back_has_what_is_new_alone`. The order by the wall clock is an open point |

**Ran on the merge with the epic's head b8a7abc9 (9fb97b94), and passed:**

- Clippy over the workspace with all targets and features, without a warning.
- The library tests of `vilicus-proto`.
- The tests of `vilicus-core` for alerts, push, the change stream, the audit view, `core.db`, the Gateway's calls, adding, suspending, recovery, the kill switch and pairing, its tests of the audit of executions, and then the others of unlocking. One failed at first, `the_instance_admin_hears_of_a_new_member` of Story 11.8: the alert of an enrolment has the pages of the instance admin read everything again, and the test expected the record of the member list alone. It expects both now (48f35f2e), and passed 10 times in a row and with the other tests of suspending. The rest of the list was not run again after that change, which is of that test alone.
- All of `setup.test.mjs` and `passkeys.test.mjs` in the current Chrome and Firefox.

**Ran on the merge before it, with bd17822a (fd2707a6), and passed.** What they test did not change after it:

- The library tests of `vilicus-storage` and `vilicus-gateway`, and the tests of the fuzz crate.
- All of `client.test.mjs` in the current Chrome and Firefox.
- The mutations that the second look left open and those for the alerts of Stories 9.7 and 10.9: each was caught.

`web/check.sh` passed on the merge with be32257a (1fbc58de). The merges after it changed no source of the page, only browser tests.

**Ran on the base 9c0a4aa9 (12802108):** the other mutations of the rules that the review brought. Each was caught, but for the one that now has `what_was_raised_before_an_admission_stays_unseen_when_nobody_had_it_yet` and the one that did not compile; both are among those above. The browser tests of this story also passed in the previous Chrome and Firefox there.

**Ran on the base f70f8176 (1db94a50):** `web/src/alert-words.ts` does not compile without the entry of a kind, without the words of a field, with a field that the kind does not have, and with a member shown as who did it.

**Ran on the base 56ed835a alone (109e8bdd):** the tests of the change stream 100 times under load without a failure, and the mutations of the checks that were there before the review. Each was caught.

**Not run yet:** the 100 runs under load on the new base, the mutations from before the review on the new base, the tests of the whole workspace, the gates in the VM, and the fuzzers themselves.
