---
title: 'Suspend a member from the CLI'
epic: 9
story: 10
status: done
author: Rwx-G
created: 2026-10-16
implements: [FR-107, D77, D101, FR-3]
---

# Story 9.10: Suspend a member from the CLI

As an adult,
I want to suspend another member, or my own account, at once from the host,
So that a compromised account or a departing adult loses every access immediately, without a key rotation.

**Acceptance Criteria:**

**AC1 (FR-107, FR-3, D101)**
**Given** root at the host
**When** `vilicus member suspend <member>` runs
**Then** it succeeds only with the passphrase of an adult other than the suspended member, or with the member's own passphrase for their own account, read from the prompt
**And** a failure is audited

**AC2 (FR-107, D77)**
**Given** a successful suspension
**When** it takes effect
**Then** at once the member's web sessions, paired devices and unlock window are revoked, the member's keys are dropped from memory, and login is blocked
**And** the member is none of the adults who may acknowledge a clock jump: `Part::of` of `suspension.rs` reads it in the transaction, so a step-up that was asked for before the suspension is refused too (D194)
**And** keys, wrappers and data are kept and the household key is not rotated

**AC3 (FR-107)**
**Given** a suspended member
**When** they try to log in, pair a browser, re-enroll or unlock from the host
**Then** each attempt is refused and audited

**AC4 (FR-107)**
**Given** a suspension
**When** it takes effect
**Then** every adult, the suspended member included, is notified in the primary channel and on the out-of-browser notification channel

**AC5 (FR-107, D183)**
**Given** a login of the member that is under way while they are suspended, or that begins afterwards
**When** the Core verifies its assertion
**Then** the job of the writer of `core.db` that checks the passkey and stores its counter reads there whether the member is suspended, and opens no session if so: ending the sessions of the member (`end_sessions_of`) stops what was under way and bars no login that comes after
**And** the same job of a registration stores no passkey for a suspended member, and a test holds a login at the writer while the suspension is stored

**Dependencies:**
- Story 10.2: once the suspension is stored, `access.tokens().suspend(member)` revokes every capability token of the member and refuses new ones; the start of the Core calls it for each row of `suspended_members` before an instance is started, since the set is in memory. A test has a suspended member refused a token after a restart
- Story 9.3 (unlock window to revoke: once the sessions are ended, `Household::begin_to_lock` is called for the member as well, whether or not they are unlocked: an unlock under way looks at its session once, and at a lock to its end)
- Story 9.2 (`unchecked_member` in the row of the administrator in `core.db` names a first member whom nobody checked yet. Whatever takes a member away clears it in the same transaction, or `vilicus status` asks for the check of somebody who is gone)
- Story 9.7 (paired devices to revoke)

**References:**
- `doc/prd.md` FR-3, FR-107
- `doc/key-management.md` section 5
- `doc/architecture.md` section 6
- `doc/decisions.md` D77, D101

## Implementation Notes

| Where | What |
|---|---|
| `vilicus-storage`, `core_db` | The table `suspended_members`, `CoreTables::is_suspended`, `suspended_members` and `suspend_member`, which removes the devices and clears the check of the first member if it is about them |
| `vilicus-core`, `passkeys/access/suspending` | Who may, the passphrase, and the one job that stores the suspension and ends everything |
| `vilicus-core`, `passkeys/access`, `core_db`, `suspension` | The checks inside the transactions: `verified`, `try_registration`, `try_device`, `start_unlock_window`, `Part::of` |
| `vilicus-core`, `alert/queue`, `push` | `active_adults`, the adults who are not suspended, beside `adults`, who are told |
| `vilicus-core`, `sockets/admin` | `AdminRequest::Members` and `AdminRequest::SuspendMember`, with an entry that says whom it is about |
| `vilicus-core`, `unlock`, `household` | The host has a request in flight of its own beside the browsers, for this command and for `vilicus unlock`; windows are begun one after the other |
| `vilicus-core`, `tokens` | `Tokens::suspend` once the suspension is stored. `suspended_are` says at each start what `core.db` has, as it is read for the first time; before that no token is issued at all (`NotIssued::NotKnown`) |
| `vilicus`, `cli/member_suspend` | What the operator is asked and told |

**The order.** The passphrase is looked at first, and changes nothing. Then one job of the writer of `core.db` reads again who may,
stores the row, the alert and the entry, removes the devices, ends the sessions and locks the member. The command answers once their
files are closed.

**What is under way at that moment:**

| What | Stored before the suspension | Stored after it |
|---|---|---|
| A login | It finds that sessions were ended, or its session is ended | Refused in `verified` |
| A step-up, an acknowledgement of a clock jump, the proof of a session | It was done before, and its session is ended | Refused in `verified`, and an acknowledgement by `Part::of` too |
| A new passkey | It stays, as the others do | Refused: the sessions were ended since it began, or the member is suspended |
| A pairing | The device is removed | Refused in the same way |
| An unlock | Its window is ended, in memory or by the lock count | Refused in `start_unlock_window` |

**What the next stories connect:** whatever else lets a member in calls `CoreTables::is_suspended(member)` in the transaction that
stores it.

| Story | What it needs |
|---|---|
| 9.7 | Nothing in the Core: `register_device` refuses. `insert_passkey` and `insert_device` refuse by themselves too. The command says it before it gives a token |
| 9.5 | `is_of` takes the key of the household by its type, so a member who waits for it suspends nobody. `active_adults` leaves out who waits, and a suspension of somebody who waits settles the addition |
| 9.6 | An addition or a veto delay that a member began stays when they are suspended, and they count for no vote after. Who votes is `active_adults` |
| 9.9 | A passkey is refused already. A changed passphrase and a new destination have to ask |
| 9.11 | It removes the row. `queue::active_adults` says who may ask, approve or veto. What the command, the README of the package and R248 say of the way back changes then |
| 9.12, 9.13 | They ask before a token is given and as the new passkey is stored |

## Deviations

- **AC1, `vilicus member suspend <member>`:** the member is chosen from a list at the prompt, and is not named on the command line, where other users
  of the host read it (R229, D208).
- **Story 9.4 AC4, "one request per member":** one for the browsers of a member and one for the host (D208), since whoever unlocks in a loop
  could keep the command out.
- **AC1, "the passphrase of an adult":** of one who is not suspended themselves.
- **AC2, channel bindings (FR-107):** there are none yet. The story that brings them revokes them in the job of `store_suspension`.
- **AC3, re-enroll:** the command did not exist yet; Story 9.12 refuses a suspended member before the passphrase, before the token and at the last step (D221). The unlock from the host is that of Story 9.4, and root is told that
  the member is suspended.
- **AC3, a login after the suspension:** the devices are gone, so it is refused as one of a browser that is not paired, before the
  passkey is looked at. The check of the passkey refuses it as well, which a test shows with a device that was put back.
- **AC4, the primary channel:** the alert is in the list of each adult. The pages do not show that list yet. The suspended member cannot
  sign in to read it, and has the push, which says that there is something.

**The gate.** The part "Story 9.10" of `ci/vm/gates/administrator.sh`, at its end, since nobody can lift the suspension.

## Known limits

- Two members of one name look alike in the list. Whoever has to tell them apart suspends nobody here before one of them has another name.
- While others unlock, the command may not get its turn at the derivations within four seconds. It answers that the Core is busy, and is
  run again. On a host whose Core has one blocking permit, one browser that unlocks in a loop is enough for that when a derivation
  takes longer than those four seconds.
- If the commit fails after the sessions were ended, the member is signed out and locked, and not suspended. The operator is told that
  it was not done.

## Open points

For the owner, each Proposed in D208:

1. The last adult can suspend themselves once the command told them that nobody could lift it. The alternative is to refuse it.
2. A suspended member goes on receiving the content-free alerts for the adults. The alternative is to tell them of the suspension alone.
3. A suspension waits for the audit log. The alternative, which the review recommends, is to add it to the emergency set.
4. Until Story 9.11 a suspension cannot be lifted. The command says so (R248).

## Review

`19f587d7` was reviewed. The findings and what became of them:

| Finding | Now |
|---|---|
| F1: unlocks in a loop from a browser keep the command out | The host has its own request in flight: `a_browser_that_unlocks_in_a_loop_keeps_root_out_of_nothing`, `the_host_and_the_browsers_hold_each_other_up_nowhere`, `a_browser_and_the_host_at_once_leave_one_window`, `two_unlocks_at_once_begin_one_window` |
| F2: an adult who waits for the household key | `somebody_without_the_key_of_the_household_suspends_nobody`; the rest is for Story 9.5 |
| F3: what a suspended member began | It stays (D208): `a_change_that_they_began_goes_on_and_their_pages_end` |
| F4: a place that forgets to ask | `insert_passkey` and `insert_device` refuse |
| F5: whose passphrase a wrong one was to be | It is in the identifiers of the refused command, after whom it was about |
| F6: the emergency set | With the owner (Open points, 3) |

After the review: a wrong passphrase that is typed for this command counts with those of `vilicus unlock`, and the adults are told of
several in a row (`guesses_by_a_suspension_are_told`).

## Result

| Criterion | Test |
|---|---|
| AC1: the passphrase of another adult, or their own, and a failure is audited | `an_adult_suspends_another_with_their_passphrase_alone`, `another_adult_with_keys_of_their_own_suspends_the_first_member`, `everything_ends_at_once_and_the_keys_stay`, `a_wrapper_that_does_not_open_the_household_suspends_nobody`, `who_may_suspend_whom_is_what_core_db_says_then`, `nobody_is_suspended_without_a_record`; at the terminal `a_member_is_suspended_with_another_adult`, `the_last_adult_reads_that_nobody_could_lift_it`, `nobody_is_suspended_who_was_not_chosen`, `a_refusal_and_a_late_entry_say_what_became_of_it` |
| AC2: sessions, devices, window and keys end at once; what is theirs stays | `everything_ends_at_once_and_the_keys_stay`, `an_unlocked_member_is_locked_when_the_command_answers`, `an_unlock_under_way_opens_nothing`, `no_window_is_stored_for_a_suspended_member`, `a_suspended_member_loses_their_devices_and_nothing_else` |
| AC2: capability tokens (Story 10.2, AC6) | `nothing_acts_for_a_suspended_member`, `no_token_is_issued_before_it_is_known_who_is_suspended` |
| AC2: a clock jump | `a_suspended_member_acknowledges_nothing` |
| AC3: refused and audited after it | `a_suspended_member_comes_in_nowhere`, `a_suspended_member_is_not_unlocked_at_the_host`; re-enroll: open (Deviations) |
| AC4: every adult is told, the member too | `everything_ends_at_once_and_the_keys_stay` for the alert, `a_suspended_adult_is_told_and_counts_for_nothing_else` for the pushes |
| AC5: what is under way | `nothing_is_left_of_what_runs_beside_a_suspension`, `two_who_suspend_each_other_leave_one`, `a_login_under_way_opens_no_session`, `a_registration_under_way_stores_no_passkey`, `a_step_up_under_way_does_nothing_after_it` |

**What ran**, in the pinned image unless it says otherwise. The commits before the merge are those of the story's branch.

- `0c6f9e70`: clippy over the workspace, and over `vilicus-core`, `vilicus-proto` and `vilicus` with all features; the checks of `ci/`; the
  tests of the workspace: 2944 passed, 9 ignored, and `somebody_without_the_key_of_the_household_suspends_nobody` failed. It expected another
  refusal than the one that is right for an adult who waits for the key, and was corrected.
- `04271586`: the tests of the unlock in the Core. Mutations: eight of nine were caught. Without the lock that lets one window begin at a
  time no test failed. Of ten rounds of the tests of the suspension under load three failed, in
  `a_browser_and_the_host_at_once_leave_one_window` and `a_browser_that_unlocks_in_a_loop_keeps_root_out_of_nothing`: the Core of the tests
  had one blocking permit, and the host waited behind the derivation of the browser for longer than it may.
- `e1ca3a93`, with a permit for each derivation that is admitted, and `two_unlocks_at_once_begin_one_window`: both mutations of the two
  sides are caught, and the three tests that race passed 102 rounds of 102, six at a time on three processors.
- `dca780a1`, the same change on a later base: the format, clippy over `vilicus-core` with all features, and the tests of the
  pipeline, the household, the tokens and the unlocks at once: 91 passed.
- `070bc8ee`, in the CI (run 53095307769): the gate `package-setup-makes-the-administrator`, in which a member suspends themselves at a
  terminal of an installed instance, passed. The run as a whole failed, in three tests of other stories: the gate `testbed-instances`,
  `a_stop_whose_caller_goes_away_is_done` and `write_the_fixtures`.

**What did not run:** the other tests of the suspension 100 times under load, and the workspace on the commit of these results, which is
left to the CI.
