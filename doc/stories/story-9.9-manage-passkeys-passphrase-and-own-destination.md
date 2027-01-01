---
title: 'Manage passkeys, passphrase and own destination'
epic: 9
story: 9
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-10, FR-56, D71, D33, D106, FR-50, D135, D121, FR-110, D181]
---

# Story 9.9: Manage passkeys, passphrase and own destination

As a member,
I want to add or remove a passkey, change my passphrase and change my out-of-browser destination, each with a step-up bound to that one action,
So that I keep control of my authenticators and my alerts without opening a time window an attacker could reuse.

**Acceptance Criteria:**

**AC1 (FR-10, D71)**
**Given** a member in an authenticated session
**When** the member adds or removes a passkey
**Then** the Core creates the pending action first and accepts only a step-up assertion whose challenge derives from that action's canonical hash
**And** removing the last remaining passkey is refused

**AC2 (FR-10, D106)**
**Given** an unlocked member
**When** the member changes the passphrase with a step-up
**Then** the passphrase KEK wrapper is replaced, the new passphrase passes the strength check, and the old passphrase no longer unlocks
**And** a change declared as a suspected exposure offers a DEK rotation, which rewrites the member's DEK-keyed household key commitment in the same transaction as the new DEK wrapper, so the next unlock still verifies the opened household key (D121)

**AC3 (FR-10, FR-56)**
**Given** a passkey added or removed or a passphrase changed
**When** the change completes
**Then** an out-of-browser alert is sent stating how many passkeys and paired devices the member now has, and the change is audited

**AC4 (FR-10, D33)**
**Given** any of these actions
**When** a TOTP code is offered in place of the step-up
**Then** it is refused

**AC5 (FR-56, FR-50, D135)**
**Given** a member changing their own out-of-browser destination
**When** the member submits the new destination
**Then** a step-up bound to that change is required, then a test notification sent to the new destination must be confirmed by the receipt check of Story 8.1 AC4 before it replaces the old one (the push payload carries no token, D135)
**And** the old destination receives an alert that the destination changed

**AC6 (FR-110, D181)**
**Given** a signed-in member in their profile
**When** the member changes their language
**Then** the page is in it at once, with no step-up, and each other device of the member has it from its next answer that tells who the member is
**And** a member who signs out sees the browser's language again

**AC7 (FR-10, D183)**
**Given** a member who has one passkey alone
**When** they are signed in
**Then** the web client proposes to add a second one, on another authenticator, and says why: a passkey that is lost, or that is refused because it changed, leaves only a re-enrollment or a recovery

**Decision tasks:**
- [ ] Confirm the FR-50 level for changing one's own destination. Recommended: step-up then a confirmed test notification (Story 8.1 AC4), as FR-50 states, because the destination is where recovery and veto alerts go. Gives up: a member must have a working passkey to fix a broken destination, which recovery covers.

**Dependencies:**
- Story 9.10: a passkey of a suspended member is refused where it is stored; a changed passphrase and a new destination ask `CoreTables::is_suspended(member)` in the transaction that stores what lets the member in, with a test that holds it at the writer while the suspension is stored; the refusal is audited
- Story 9.3 (unlock, for the passphrase change)
- Story 7.6 (action-bound step-up)
- Story 8.1 (notification stage and test notifications)
- Story 9.1 (the language of the member)
- Story 8.4 (the second passkey of the instance admin, which its page proposes in words until this story adds it, 8.4 AC8; and `Access::test_destination`, which serves the instance admin alone and does not tell their old destination of the change: AC5 is to hold for both)
- Story 9.7 (the page `/pair` tells a member whose only passkey is bound to another computer to stop, `pair.passkey.elsewhere`: with this story it says to add another passkey first)

**References:**
- `doc/prd.md` FR-10, FR-50, FR-56
- `doc/key-management.md` section 3
- `doc/capability-matrix.md` section 1
- `doc/decisions.md` D33, D71, D106, D124, D135, D181, D188 (`Stage::test` and `Stage::confirm`; the banner of a member without a working destination, `CoreDb::reached`, Story 8.1 AC7; a change of language goes into the destination, AC10)

## Implementation Notes

The choices are in D207, which is Proposed as a whole. The story had two criteria named AC6; the second is AC7.

| Where | What |
|---|---|
| `vilicus-core`, `passkeys/access/account` | The profile, the passkeys, the language and what the pages say of the account |
| `vilicus-core`, `passkeys/access/passphrase` | The change of the passphrase, with other keys or without. Its table says what a crash leaves |
| `vilicus-core`, `passkeys/access/finishing` | The destination of a member goes the way of that of the administrator, under an action of its own |
| `vilicus-core`, `alert/account`, `push/former` | What the adults are told of a change, and the push to the place before |
| `vilicus-core`, `household`, `plugin_state` | The copies of the files of a member under another key, and of the state of their plugins |
| `vilicus-storage`, `rekeyed_copy`, `core_db` | Those copies, and two tables: the passphrases that are about to change and the destinations that were replaced |
| `vilicus-gateway`, `vilicus-proto` | The routes under `/api/v1/profile`, and `/api/v1/destination`, which was `/api/v1/admin/destination` and serves the member too |
| `web/`, `profile`, `change-passphrase`, `account-notice` | The page of the account, and the line on every other page |

**What the next stories connect:**

| Story | What it needs |
|---|---|
| 9.8 | The profile says how many devices there are. The list is that story's, and the page has room for it |
| 9.6 | Whoever is admitted may change their keys from then on: `Access::may_write_keys` goes by the addition that waits. The texts `profile.passphrase.not_admitted` say until then when that is |
| 9.11 | `profile.passphrase.not_admitted.meanwhile` says that no version ends a suspension yet |
| 9.12 | A re-enrollment ends what waits too: `Access::end_sessions_of` and `Changing::forget` |
| 9.14 | `Household::begin_to_rekey` and what it gives, and `PassphraseIntentRow` for the write: a completed recovery changes the same keys |
| 12.4 | A restore of `wrappers.db` and of the files is of one moment: the copies that an unlock finds are judged by the version of the key alone. A backup takes `wrappers.db`, the files and the directory `<member>.rekeyed` of one moment: between the write and the exchange the files under the key there is are in that directory alone, and those of the state of a plugin in the one in its store. It registers its connections with the module states as a bring-up does, or a change of the keys does not see them |

**What came with the base**, which has 9.5, 9.7, 9.10, 9.16, 10.2, 10.3, 10.4, 10.5, 10.9, 10.13, 11.8, 11.10 and the follow-up of the unlock:

| From | What was done | Tests |
|---|---|---|
| 9.10, a suspended member changes nothing | Each transaction that comes after the step-up or has none asks `Access::may_change`, and so does the one that stores the intent of a passphrase, before `wrappers.db` is written: the session goes on, and the member is not suspended. Copies that were made are discarded | `a_suspended_member_changes_nothing_of_their_account`, `a_suspension_in_the_middle_keeps_the_keys`, `a_session_that_ends_in_the_middle_keeps_the_keys` |
| 9.10, the host has a request in flight of its own | `UnlockGate::begin_change` marks both sides or neither. An unlock at the host is told that something is under way, and one that came first has the change wait for another try. A member cannot suspend themselves at the host in the moment their own keys change; another adult can | `nobody_unlocks_while_the_keys_change`, `the_keys_do_not_change_while_the_host_unlocks` |
| 10.3, tokens | The sessions of a member end at one place, `Access::end_sessions`, with an optional one to keep, and the tokens that act for the member are revoked there | `a_removal_ends_the_other_sessions_of_the_member`, `a_member_who_fears_an_exposure_has_other_keys` |
| 9.5, a member without the household key | `Access::may_write_keys` refuses whatever of theirs writes `wrappers.db` (D207, point 12): the change, its paper and its write. The recovery secret of an enrollment is made while the one who adds holds the key, and is no such change. The copies take their place also for an unlock without that key | `an_adult_who_waits_changes_no_keys`, `copies_take_their_place_without_the_key_of_the_household`; the page in `setup.test.mjs` |
| 9.2, 9.5 and 9.7, a check that is open | No passkey is added or removed by a member whom root has yet to see, nor in a browser root has yet to see (D207, point 9). Their destination and their passphrase stay as well. `Access::may_change_account` asks the one rule of Story 9.7 for it, `Unchecked::of`, as a sign-in does, at the start and where the change is stored | `an_adult_whom_nobody_checked_keeps_their_passkey`, `the_first_member_keeps_their_passkey_until_root_checked`, `a_browser_that_nobody_checked_changes_no_passkey`, `a_browser_that_nobody_checked_changes_nothing_that_stays` |
| 9.7, the page `/pair` | It tells a member whose only passkey stays on another computer to add another one there first. The topic that somebody else saw in this tab is forgotten as a browser is paired | the text; `pairFurtherBrowser` in `setup.test.mjs` |
| 10.9, the kill switch | A member changes all of their account while it holds (D207, point 14), and it goes on holding. Where it locks somebody, a change of theirs that waits to be confirmed is forgotten with its keys | `keys_change_while_the_kill_switch_holds` |
| 11.8, the member list | The list has whether somebody is unlocked, so it is told of the lock that other keys begin with. Nothing else this story changes is in it | `the_instance_admin_hears_that_other_keys_lock_their_member` |
| The follow-up of the unlock, another end that looks for a module again | It asks for the mark and for a lock since it was asked, as an unlock does, and never exchanges a file with its copy, since the partition is open | `another_end_from_before_a_change_makes_no_file`, `another_end_exchanges_no_file`, `openings_from_before_a_change_open_nothing`, `files_that_another_opening_closes_keep_the_keys` |
| 10.13, the state of plugins | The stores of every plugin of the member are copied, compared, counted for the room on the disk and exchanged with the module files, in `RekeyedStores`. Each value keeps its origin. A plugin is cut off by the lock the change begins with. A request that has the key still then has the change refused, whichever window it is of. From before the copies until the exchange no job is at a store, a removal included, and a store that was removed after a crash does not come back. A copy that an unlock could not put in place is put there before the next copy is made, or refuses the change | `the_state_takes_the_next_key_of_its_owner`, `the_state_outlives_a_crash_as_the_keys_change`, `a_store_without_its_copy_keeps_the_key`, `a_request_that_runs_at_the_lock_keeps_the_key`, `a_job_of_an_earlier_window_keeps_the_key`, `a_plugin_that_is_removed_as_the_key_changes_leaves_no_store`, `a_plugin_that_is_removed_after_a_crash_leaves_no_copy`, `a_copy_that_waits_is_kept_from_the_next_change` |
| 9.16, the page of the alerts | `account_changed` has its form for the client, for the adults and for the instance admin, and words in both languages. Whoever waits to be admitted is shown a change of their own account. The advice for a passkey that may have been copied leads to the account page, which can replace it now | `a_change_of_an_account_names_whose_it_is`, `whoever_is_not_admitted_has_what_is_about_them_alone`, and the test of every kind of alert in `client.test.mjs` |
| 11.10, the page of the audit log | The actions of this story have their words there. Their entries have the member, who reads them alone, and are told as done by "You": each comes over a session of theirs | `what_was_typed_at_the_host_is_not_said_to_be_their_doing`, `every_action_of_the_core_has_its_words`, `each_kind_of_event_has_one_entry` |

## Deviations

- **AC2, "with a step-up":** the member types the passphrase there is as well (D207, point 3).
- **AC4:** the product has no TOTP code yet, and the API has no field that one could be sent in. The test sends a code as the assertion.
- **AC5, "receives an alert that the destination changed":** the place before gets the text of any alert about security, which says to look in Vilicus. D135 allows no other. The alert itself says what changed.
- **FR-56, "blocking banner":** it is at the top of every page and cannot be dismissed, and the rest of the page can be used (D207, point 11).
- **The passphrase of a member whose files do not close in time** cannot be changed with other keys then. One alone can.

## Known limits

- The profile does not name a passkey: it says when it was added and used, and whether its provider may copy it. WebAuthn tells the Core no name that could be trusted.
- A crash between the intent and the write of `wrappers.db` is told to the adults as a write that never came (D162), although it is harmless.
- A change with other keys locks the member, which ends an addition they began at the host (AC7 of 9.5). The page does not say so; the alert to the adults does.

## Result

| Criterion | Tests |
|---|---|
| AC1 | `a_member_changes_the_passkey_they_have`, `the_last_passkey_is_not_removed`, `a_passkey_that_was_not_asked_for_is_refused`, `a_passkey_is_added_once`, `a_removal_ends_the_other_sessions_of_the_member`, `a_passkey_does_not_confirm_its_own_removal`, `a_session_that_ended_removes_nothing`, `the_administrator_changes_no_passkey_while_root_looks` |
| AC2 | `a_member_chooses_another_passphrase`, `a_member_who_fears_an_exposure_has_other_keys`, `a_change_that_cannot_be_is_refused_at_once`, `a_change_that_waits_does_not_outlive_its_reason`, `a_change_that_waits_goes_with_a_window_that_ends_by_itself`, `keys_do_not_change_before_the_paper_is_written`, `files_that_cannot_be_copied_keep_the_keys`, `a_file_without_its_copy_keeps_the_keys`, `a_call_of_an_earlier_window_keeps_the_keys`, `a_disk_without_room_keeps_the_keys`, `a_change_that_nothing_is_known_of_is_in_doubt`; an unlock beside it: `nobody_unlocks_while_the_keys_change`, and in `household` `nothing_opens_of_a_member_who_gets_other_keys`, `an_unlock_that_waited_leaves_the_copies_alone` and `an_unlock_from_during_a_change_opens_nothing_after_it`; a crash: `a_crash_before_the_write_leaves_the_former_passphrase`, `a_crash_after_the_write_is_told_of_at_the_next_start`, `an_intent_waits_for_wrappers_that_can_be_read`, `copies_that_a_crash_left_take_their_place_at_the_next_unlock`, `a_log_under_the_former_key_goes_with_it`, and those of `rekeyed_copy` in `vilicus-storage` |
| AC3 | The first of AC1 and the first two of AC2 read the text and the entry; `a_change_without_its_entry_is_not_made` |
| AC4 | `nothing_but_the_passkey_confirms_a_change`; in the Gateway `a_totp_code_is_refused_as_the_factor_of_a_step_up` |
| AC5 | `a_member_changes_where_they_are_alerted`, `the_place_before_of_the_administrator_is_told`, `a_place_that_was_replaced_is_told_of_it`, `the_place_before_is_told_until_its_server_takes_it`, `a_destination_is_kept_with_its_entry_or_not_at_all` |
| AC6 | `a_member_changes_their_language`; in the browsers the test of this story in `setup.test.mjs` |
| AC7 | `a_member_changes_the_passkey_they_have` for what the Core says; the test of the browsers for the page |
| FR-56, the banner | `a_member_whom_no_alert_reaches_is_told` |

The tests of the Core are in `account.rs`, `passphrase.rs` and `finishing.rs` under `passkeys/access/tests/`, in `household/tests.rs` and in `push/tests.rs`.

**Ran on the merge with the epic's head 99636adc and the repairs on top, and passed.** The commit is named with each, since what came after it changed tests or documents alone:

- da9aea70: 773 tests of `vilicus-core`, those of accounts, passphrases, unlocking, adding, enrolling, recovery, the kill switch, tokens, the state of plugins, alerts, push, audit, `core.db` and the Gateway's calls; all of `vilicus-storage` and of the fuzz crate.
- 84382d8e: clippy over the workspace with all targets and features, without a warning, and again over the two crates whose tests changed after it; all of `vilicus-proto` and `vilicus-gateway`; `web/check.sh`; `setup.test.mjs` and `passkeys.test.mjs` in the current Chrome and Firefox.
- 02f9f365: `client.test.mjs` in the current Chrome and Firefox. It had failed before for the sessions of Stories 9.16 and 10.9, which the test wrote without the notices of this story.
- 4b7e1f5f, without the repair in `web/src/pair.ts`: the test of `/pair` fails for the topic of somebody else, as it has to.
- 02f9f365: ten mutations of the repairs: what an unchecked browser and an unchecked member may change, at the start and where it is stored, a change that waits with a window that ends by itself, a session that ends in the middle, and whom an alert is about. Each was caught.
- fba87ecf: the 16 mutations of the state of plugins, of the copies and of the checks around a change. Each was caught.

**Not run:** the timing tests 100 times under load on this base, the tests of the whole workspace at once, the previous releases of the browsers, the gates in the VM, and the fuzzers themselves.
