---
title: 'Passkey re-enrollment'
epic: 9
story: 12
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-108, D77, D105, FR-3, FR-56, D135]
---

# Story 9.12: Passkey re-enrollment

As a member who lost every passkey but kept my passphrase,
I want to enroll a new passkey with a token printed by `vilicus member reenroll`,
So that I regain access without the waiting period of a recovery.

**Acceptance Criteria:**

**AC1 (FR-108, FR-3, D77)**
**Given** root at the host
**When** `vilicus member reenroll <member>` runs
**Then** it succeeds only with that member's own passphrase at the prompt and prints a token of 128 random bits, single use, valid 15 minutes
**And** another adult's passphrase is refused and every failure is audited

**AC2 (FR-108)**
**Given** a valid token
**When** the member opens it in a browser and types their passphrase
**Then** the member enrolls a new passkey and that browser becomes a paired device

**AC3 (FR-108, D105, D135)**
**Given** the new passkey
**When** the member tries to complete the re-enrollment
**Then** it completes only after a test notification sent to their out-of-browser destination is confirmed by the receipt check of Story 8.1 AC4 (the push payload carries no token, D135)

**AC4 (FR-108)**
**Given** the completion screen
**When** the re-enrollment completes
**Then** the member unlock window ends and every other passkey, paired device and web session of that member is revoked, except those the member explicitly kept on that screen

**AC5 (FR-108, FR-56)**
**Given** a completed re-enrollment
**When** the alerts are sent
**Then** the member is notified on every remaining paired device and on the out-of-browser notification channel, and the alert lists what was revoked

**AC6 (FR-108)**
**Given** the instance admin
**When** they try `vilicus member reenroll` for the admin role
**Then** it is refused; the instance admin re-enrolls with the admin recovery code (FR-5)

**AC7 (FR-56, D188)**
**Given** alerts that wait for the member while their passkeys are replaced
**When** the re-enrollment completes, or stops half way
**Then** every one of them is still in their list and still goes out: no look of the push stage finds the member without a passkey, or the alerts are addressed to them again, since the stage forgets what waits for somebody who has none (`queue::forget_gone`)

**Dependencies:**
- Story 9.10: `CoreTables::is_suspended(member)` in the transaction that stores what lets the member in, with a test that holds it at the writer while the suspension is stored; the refusal is audited, and before a token is given
- Story 10.2: the completion calls `end_sessions_of(member)`, which revokes every capability token of the member; a test issues one before and finds it gone
- Story 9.9 (passkey management and destination)
- Story 9.3 (once the sessions are ended, `Household::begin_to_lock` is called for the member as well, whether or not they are unlocked: an unlock under way looks at its session once, and at a lock to its end)

**References:**
- `doc/prd.md` FR-3, FR-56, FR-108
- `doc/key-management.md` section 3
- `doc/capability-matrix.md` section 1
- `doc/decisions.md` D77, D105, D135, D188 (point 5: the adults are those who have a passkey)

## Not in this story

- The waiting period and the recovery secret of a member who lost the passphrase as well: Stories 9.13 and 9.14.
- Channel bindings, which FR-108 names beside the devices: there are none yet (D221, point 13).
- The administrator, who comes back with the admin recovery code (Stories 8.6 and 8.7).

## Implementation Notes

- `crates/vilicus-core/src/passkeys/access/reenrolling.rs` has the whole of it in the Core. Its module text says what is asked in which order, what ends a re-enrollment and what the last step does at once.
- The command is `crates/vilicus/src/cli/member_reenroll.rs`. The name, the passphrase and the check of the browser at the end are those of `vilicus device pair`, which takes the words of each command as a `Way`.
- The page is `web/src/reenroll.ts`, at `/reenroll`. It brings the token as the page of an enrollment does (`by-token.ts`), and has the destination tested by the element of the setup.
- The new key of the browser waits in a place of its own beside the one that signs the member in there, and takes its place only when the Core says that it is done. Before that the former one stays good, whatever happens to the page.
- What Story 9.14 shares: `replace_ways_in` with the choice of what stays, the alert with its numbers, the steps from the passkey on in `reenroll.ts`, and the check at the host (`device_pair::check`). What differs is what comes before the passkey, and that the passphrase changes.
- What Story 9.13 needs: taking a member away ends their re-enrollment by `Access::end_sessions_of`, as it ends all else of theirs.

## Deviations

- **AC2, "opens it":** the token is typed into the page, as in an enrollment (D204). A link with it would stay in the history of the browser.
- **AC2, "paired device":** the browser opens a session only once root saw the member sign in there, as after `vilicus device pair` (D221, point 9).
- **AC5, "lists what was revoked":** the alert has how many passkeys and browsers were revoked and how many there are. Neither has a name that an alert could show (D220).

## Open points

- D221 is proposed, with the choices that were made alone and the alternative to each.
- When the answer to the last step is lost and the Core is not reached again before the 15 minutes are over, the browser forgets the key that the Core did store. The member cannot sign in there then. The way out is the one for that: no at the host, twice, and the command again.
- The one removal of a member there is so far is that of somebody who was refused before they were admitted. A removal of an adult (FR-9) has to end a re-enrollment too, which it does with `Access::end_sessions_of`.
- Real devices: an authenticator that has the former passkey still, as after a restore, was tried with the virtual ones of the browsers alone.

## Result

Tests of the Core are in `crates/vilicus-core/src/passkeys/access/tests/unlocking/reenrolling.rs`, those of the command in `crates/vilicus/src/cli/member_reenroll_tests.rs`. The one in real browsers is `comeBack` in `web/browser/setup.test.mjs`. The command runs in a Debian system in `ci/vm/gates/administrator.sh`, up to the token.

| Criterion | Shown by |
|---|---|
| AC1 | `only_their_own_passphrase_gives_a_token`, `a_token_is_good_once_and_for_its_time`, `the_next_token_ends_the_one_before`, `a_wrong_token_is_recorded`; of the command `a_member_comes_back_with_their_passphrase`, `without_their_passphrase_there_is_no_token` and `a_command_that_ends_early_leaves_no_token`; the gate in the VM |
| AC2 | `a_member_comes_back_and_what_they_had_is_over`, `no_step_is_passed_over`, `wrong_passphrases_end_the_token`, `a_passkey_that_was_not_asked_for_is_refused`; of the command `a_browser_of_somebody_else_is_taken_away` and `a_check_that_was_cut_off_comes_first`; the browser test |
| AC3 | `a_member_comes_back_and_what_they_had_is_over`, `no_step_is_passed_over`, `another_destination_is_taken_once_its_test_arrived`, `a_destination_that_nothing_goes_to_any_more_is_not_stored`; the browser test |
| AC4 | `a_member_comes_back_and_what_they_had_is_over`, `what_the_member_keeps_stays_and_nothing_else_does`, `it_is_completed_once`, `an_unlock_under_way_opens_nothing`; the browser test |
| AC5 | `a_member_comes_back_and_what_they_had_is_over`, `what_the_member_keeps_stays_and_nothing_else_does` |
| AC6 | `only_their_own_passphrase_gives_a_token` |
| AC7 | `alerts_that_wait_for_the_member_are_not_forgotten`, `a_core_that_ends_leaves_them_before_or_after_it` |
| A refusal or a removal of the member | `who_is_refused_meanwhile_does_not_come_back`, `a_refusal_beside_the_last_step_wins` and `who_is_removed_meanwhile_does_not_come_back`, in `tests/enrolling/adding/admitting.rs` |
| Suspension, and what ends it | `a_suspended_member_does_not_come_back`, `what_core_db_says_as_it_is_stored_wins`, `a_suspension_beside_the_last_step_wins`, `a_suspension_while_the_token_is_made_leaves_none`, `what_ends_before_it_is_stored_is_not_stored`, `another_passphrase_ends_it`, `a_removal_in_a_session_of_theirs_does_not_end_it`, `a_member_comes_back_while_the_kill_switch_holds`, `nobody_comes_back_while_nothing_is_recorded` |
