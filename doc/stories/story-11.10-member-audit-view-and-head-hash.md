---
title: 'Member audit view and head hash'
epic: 11
story: 10
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-31, FR-50, FR-32, NFR-2]
---

# Story 11.10: Member audit view and head hash

As a member,
I want to read the audit log entries in my own scope,
So that I can see after the fact what was done on my behalf and on the household partition.

**Acceptance Criteria:**

**AC1 (FR-31, FR-50)**
**Given** an unlocked member with audit entries for their unlock, a CLI command and a refused tool call
**When** they open the audit view in the member web
**Then** those entries are listed with time, principal, action, tier and outcome

**AC2 (FR-31)**
**Given** entries in another member's scope
**When** the member opens the audit view
**Then** none of those entries is listed

**AC3 (NFR-2)**
**Given** the audit view response
**When** a seeded-secret test inspects it
**Then** no sensitive parameter appears; parameters are shown only as their keyed hash (D176), but for the host, the port and the range of a private destination, which are shown as text of somebody else (D189, point 8)

**AC4 (FR-32)**
**Given** a running instance
**When** the member opens the audit view
**Then** the current head hash is shown for information only
**And** this is AC5 of Story 11.6 too: the view also says whether there is a remote audit sink, and since when it takes nothing if it does not, but not where it is

**Dependencies:**
- Story 6.2 (Core audit append path)
- Story 9.3 (member web session and unlock)

**References:**
- `doc/prd.md` FR-31, FR-32, FR-50
- `doc/capability-matrix.md` section 1 (read audit log, own scope)
- `doc/architecture.md` section 14

## Implementation Notes

**What is shown to whom, and what each choice gives up** is in D209.

**The rule** is `AuditEntry::concerns` in `vilicus-proto`: one function on the member, the principal and the action of an entry, with two closed lists of actions. The audit writer applies it as it reads, and the Core applies it again to what it gets. What Story 9.4 recorded changed with it: the entry of a command about a member has them.

**The writer** answers `AuditRequest::Read` on the socket the Core appends through. It reads back from a sequence number (`AuditLog::read_back` in `vilicus-storage`), as `check_chain` does: with a connection that cannot write, for a short hold at a time, and in the turns of the weekly check, so entries are recorded between two steps.

**The Core** is `crates/vilicus-core/src/audit/view.rs`. `Reader` asks step by step until a page is full, the log is at its beginning or the time is over, and keeps where the next page begins under a random id. It has a connection and a socket thread of its own, so that what it waits for holds up neither the entries nor the weekly check.

**The page** is `<vilicus-audit-log>` in `web/src/audit-log.ts`, at `/audit-log`. The home page leads to it, of a member while their data is unlocked and of the administrator. When the data locks the page takes the entries away, and so it does when another account has signed in from another tab. The words for the actions are one table there; `every_action_of_the_core_has_its_words` finds the actions in the source of the Core and fails for one that has none.

**A refused tool call** does not exist in the product yet. The tests of the Core make its entry with the event that the Core records for a call (`Event::Call`), and the browser test has the testbed put one into its log.

## Deviations

- *The introduction, "and on the household partition".* What another member did in the partition of the household is not shown: an entry does not say on which partition an action was (D209, point 1). What concerns the instance as a whole is.
- *AC1, "an unlocked member".* A locked one is refused (D209, point 4). The administrator, who has no data to unlock, is not.
- *AC4, "current".* The hash is that of the end of the log as the first step of the page was read.

## Open points

- **The partition in an entry**, before the first module that members share: see D209, point 1. No story of V0.1 ships one, so it is noted in Story 10.4, the first in which a call has its partitions.
- **Who reads the entry of a new command** is said in `read_by` (`execution/tests/audit.rs`), which does not compile without it. One about a member has them in its entry (`Audited::about`); one about the instance goes into `OF_THE_INSTANCE`. This is for the stories that add some (9.7 and after it).
- **`member.suspend` of Story 9.10** is read by the member it was about and by the adult whose passphrase it was (`READ_BY_THE_FIRST_NAMED`, D209). `an_adult_suspends_another_with_their_passphrase_alone` holds the entries that the Core makes to it. The suspended member reads it once they can sign in again (Story 9.11).
- **A new action needs its words** in `web/src/audit-log.ts` and in both catalogs. The stories that run beside this one add some; the test names each that is missing once they are together.
- **Shown to nobody until it is decided** (D209): that root accepted swap that is not encrypted (Story 11.4) and that root gave a dead letter again (Story 11.5). The use of an enrollment token names nobody in its entry, so the adult who added somebody is not shown it (Story 9.5).
- **The actions of modules** are shown by their name until modules can give words for theirs.
- **Story 9.9** makes the profile page. This page needs nothing of it, and it can take a link to `/audit-log`.

## Result

| Criterion | Result | Test that can fail |
|---|---|---|
| AC1 | **Pass** in the Core, and in the browsers, before the testbed | `a_member_reads_what_was_done_for_them`, `every_action_of_the_core_has_its_words`, the browser test "Story 11.10" in `web/browser/setup.test.mjs`, "Story 11.10" in `web/test/client.test.mjs` |
| AC1, "unlocked" | **Pass** | `a_locked_member_reads_nothing`, `a_lock_meanwhile_ends_a_reading`, `a_logout_meanwhile_ends_a_reading`, `a_logout_at_the_end_ends_a_reading`, the browser tests in `web/browser/setup.test.mjs` and `web/browser/passkeys.test.mjs` |
| AC2 | **Pass**, in the writer and again in the Core | `an_entry_concerns_its_member_or_everybody_or_nobody`, `a_member_is_given_what_concerns_them_alone`, `nothing_of_somebody_else_is_shown`, `each_kind_of_event_has_one_entry` (who reads each), `every_run_at_the_host_is_recorded`, `what_root_asks_of_the_first_member_is_recorded_as_about_them`, `a_suspension_concerns_whom_it_was_about`, `a_suspension_is_told_to_whom_it_was_about`, `an_adult_suspends_another_with_their_passphrase_alone`, `what_root_does_to_add_somebody_is_read_by_the_two`, `what_was_typed_at_the_host_is_not_said_to_be_their_doing`, `a_place_is_of_one_member`, `a_page_is_asked_for_with_an_id_that_was_given` |
| AC3 | **Pass** | `no_seeded_secret_is_in_a_view`, `an_action_without_parameters_has_no_hash`, `a_private_destination_is_told_and_the_sink_is_not` |
| AC4, the head hash | **Pass** | `the_head_hash_is_that_of_the_end_of_the_log`, the browser test |
| AC4, the sink (AC5 of Story 11.6) | **Pass** | `a_member_is_told_how_the_sink_does_and_not_where_it_is`, `a_private_destination_is_told_and_the_sink_is_not`, the browser test |
| A long log | **Pass** | `a_reading_is_bounded_on_both_sides`, `records_are_read_back_in_steps_while_the_log_grows`, `a_step_back_reads_one_record_at_least`, `a_reading_ends_when_its_time_is_over`, `entries_are_recorded_while_readings_wait`, `a_page_ends_with_its_time` |
| Pages while the log grows | **Pass** | `pages_stay_right_while_entries_are_added`, `pages_stay_right_while_the_log_grows`, the browser test |
| A log that cannot be read | **Pass** | `what_cannot_be_read_is_not_said_to_be_empty`, `a_log_that_is_not_read_is_not_empty` |

**What the browser test does not show.** The audit log behind it is the one of the testbed, which answers as the writer does. The writer of the product answers in its own tests, and no test has both it and a browser. Nothing of this ran in a guest.
