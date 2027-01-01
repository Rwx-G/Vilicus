---
title: 'Pair further browsers'
epic: 9
story: 7
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-3, FR-16, AD-21, D35, D77, FR-56, D122, D206]
---

# Story 9.7: Pair further browsers

As a member,
I want to pair another browser with my own passphrase at the server,
So that I can use Vilicus on a second device without a QR scan, and nobody who sees the code can put their own browser in its place.

The owner decided on 2026-12-31 that pairing goes through the host only for now, without OPAQUE and without a new dependency. Codes from a paired browser, which were AC1, AC3 and AC6 to AC8 of this story, are [Story 9.15](story-9.15-pair-from-a-paired-browser.md).

**Acceptance Criteria:**

**AC1 (FR-3, FR-16, D77)**
**Given** root at the host
**When** `vilicus device pair <member>` runs, or asks for the member, with that member's own passphrase at the prompt
**Then** it shows a pairing code that is single use, expires after 2 minutes and allows 3 attempts
**And** the passphrase of another adult is refused, a wrong one has the next one wait, and nothing is unlocked

**AC2 (D184, D206)**
**Given** a valid code typed in the new browser
**When** pairing runs
**Then** the page makes the key of this browser, proves that it holds it, and shows a number made from the code and the key
**And** the last four digits of the code never leave the browser, so that who holds up what it sends does not know the number
**And** the Core stores the key it was sent only when that number is typed at the terminal; another key has another number and is not stored
**And** the key a browser has for a member is overwritten only once the Core said that the new one is paired

**AC3 (D183, D184)**
**Given** a browser that was paired
**When** the member uses it
**Then** it opens a session only with a passkey of theirs, and the page said before the code what somebody with a phone, a security key or a passkey that follows their account has to do

**And** the command ends well only when root says that the member signed in there, through a Gateway that was started again, and the Core knows of that sign-in
**And** a browser its member cannot sign in with is taken away with its sessions, and a command that was cut off before is asked to do the check when it is run again, before anything else is paired
**And** nobody signs in in that browser before root had its sessions end for this check, in this run of the Core, nor after it with a challenge from before; `vilicus status` says that a browser waits for it

**AC4 (FR-56, D172)**
**Given** a successful pairing
**When** it completes
**Then** the terminal and an out-of-browser alert to the member and every other adult say how many passkeys and paired devices the member has now
**And** each step is audited, those that failed too, and the member whose browser it is, and nobody else, reads of it in their audit log (Story 11.10), where it is not said to be their own doing

**AC5 (D107, D206)**
**Given** a browser that is not paired
**When** somebody opens it
**Then** it says that a pairing code comes from `vilicus device pair` alone

**AC6 (D122, FR-16)**
**Given** a pairing code
**When** it is issued and redeemed
**Then** it is `HHH-SSSS-SSSS`: a 3-digit handle that is not secret and an 8-digit secret, drawn by the Core with rejection sampling
**And** a wrong, unknown, used, expired or exhausted code is refused in the same words, a wrong secret spends an attempt, a wrong handle spends none, and the tries of an address are limited

**Decision tasks:**
- [x] Settled by the owner on 2026-12-31: the host path alone, without OPAQUE; codes from a paired browser are Story 9.15.
- [ ] D206, how the key of the new browser is made sure of, is proposed.

**Dependencies:**
- Story 9.10: `register_device` refuses a suspended member in its transaction; the command says so before it gives a token
- Story 9.1 (a paired browser)
- Story 9.3 (the check of a passphrase and its delay)
- Story 9.4 (the same check at the host: `FindMember`, `FirstFactor::at_host` and the refusals of a passphrase)
- Story 8.1 (out-of-browser alerts)
- Story 7.7 (device key, proof of possession)

**References:**
- `doc/prd.md` FR-3, FR-16, FR-56
- `doc/architecture-spine.md` AD-19, AD-21
- `doc/architecture.md` sections 6 and 7.3
- `doc/decisions.md` D35, D77, D107, D122, D184, D190, D196, D206

## Not in this story

- A code from a paired browser: Story 9.15.
- The list of devices and their removal: Story 9.8. Another passkey for a member: Story 9.9.
- The administrator, who is no member: `vilicus admin recover` gives them another browser.

## Implementation Notes

- `crates/vilicus-proto/src/pairing.rs` has the code and the number. The client makes the number too (`web/src/pair-number.ts`), and both replay the vectors that the tests of `vilicus-proto` print.
- `crates/vilicus-core/src/passkeys/access/pairing.rs` has the one pairing that is under way, in memory. The passphrase opens the key of the member and that the one of the household, as an unlock does, and both are dropped.
- The check at the end is `SignInCheck` in `crates/vilicus/src/cli/enroll_first.rs`, which Story 9.2 built and both commands use. `core.db` keeps the device unchecked until then. What a sign-in is refused for before it, and with which challenge it is good after, is one rule in `passkeys/access/unchecked.rs`, which holds for the first member of Story 9.2 and for each adult who was added (Story 9.5) too. Their enrollment leaves its page a session, which lasts 15 minutes at most until they are checked. Each check is of a member or a device by its id, and a sign-in needs every one that is open for it.
- `ConfirmPairing` and `EndPairing` name no pairing, which is safe while the command holds the lock of the commands of the setup. Story 9.15 has to name the one it means.
- `crates/vilicus/src/cli/device_pair.rs` is the command, and `web/src/pair.ts` the page, at `/pair`.
- The member is found, and their passphrase looked at, as in Story 9.4: `FindMember`, `Access::members_named`, `Access::not_opened_at_host`, `FirstFactor::at_host`, and the same refusals. Wrong passphrases count with those of an unlock at the host, and the adults are told of several in a row.
- A suspended member (Story 9.10) is refused by `may_be_paired` in `pairing.rs`, when a code is asked for and in the transaction that stores the device. `Access::end_sessions_of` ends the pairing of a member, and the suspension removes their devices, one that waits for its check too. So the check of a device needs no setting back, as that of an added adult does.

## Deviations

- **The name of the member may be left out of the command line**, and is asked for then: a command that goes on with a check needs none, and a name that is typed at the prompt is in no history and no list of processes (R229).
- **There is no notification on the paired devices themselves**: the client has no list of alerts yet. The alert goes out of the browser, and to every adult.

## Open points

- A false page that is there from the beginning shows the number of its own key. The sign-in at the end finds it when it paired another browser, unless the Gateway is taken over again after both starts. It does not find a page that made the key, kept a copy and put the same key into the browser (R238).
- No release ships this command without Story 9.8: until then only the browser that was just paired can be removed. Stories 9.8 and 13.6 say so.
- For the trial on real devices (Story 14.4): the passkey of an old phone used in a new one, of an iPhone in an Android tablet, and Firefox on Linux, which may not offer a phone at all.
- A member whose only passkey is bound to one computer can use no other until Story 9.9 (R240).
- Two members of one name could not be told apart, and the command would refuse both. The Core stores no two of one name since Story 9.5, and `core.db` does not refuse them.

## Result

Tests of the Core are in `crates/vilicus-core/src/passkeys/access/tests/unlocking/pairing.rs`, those of the command in `crates/vilicus/src/cli/device_pair_tests.rs`, and the one in real browsers is *a member pairs a further browser from the server* in `web/browser/setup.test.mjs`.

| Criterion | Shown by |
|---|---|
| AC1 | `a_member_pairs_a_further_browser`, `only_their_own_passphrase_gives_a_code`, `a_wrong_passphrase_has_the_next_one_wait`, `keys_that_were_put_back_give_no_code`, `a_passphrase_from_before_the_end_gives_no_code`; the command: `a_browser_is_paired_by_the_passphrase_the_code_and_the_number`, `without_the_right_passphrase_there_is_no_code`, `a_command_that_ends_early_leaves_no_code`, `nothing_is_asked_for_where_no_browser_can_be_paired`, `a_name_on_the_command_line_is_taken`; with Stories 9.4 and 9.10: `guesses_for_a_code_are_told_as_those_of_an_unlock`, `a_suspended_member_pairs_nothing` |
| AC2 | `a_key_with_another_number_is_not_paired`, `the_digits_that_are_not_sent_change_the_number`, `a_pairing_ends_with_its_time`, `a_pairing_ends_with_what_it_is_of`, `a_device_is_not_stored_past_the_end_of_its_member`; *the number a browser shows for its key is the one the Core has* (`web/test/signed.test.mjs`); the browser test |
| AC3 | `a_member_pairs_a_further_browser` signs in with the passkey in the new browser, and not before the number; the browser test. The check: `what_was_paired_waits_to_be_checked_or_is_taken_away`, `nobody_signs_in_on_what_was_paired_before_its_check`, `a_challenge_of_the_moment_of_the_check_is_not_good`, `a_browser_that_nobody_checked_is_told` (status), for the first member `the_first_member_signs_in_once_more` and `the_session_of_an_enrollment_that_nobody_checked_ends_soon`, for an adult who was added `the_adult_who_was_added_signs_in_once_more`, `the_session_of_an_added_adult_whom_nobody_checked_ends_soon`, `of_two_whom_nobody_checked_each_is_checked_as_themselves` and `a_suspended_addition_stays_and_holds_nobody_up`, for both at once `who_waits_for_two_checks_needs_both` and `a_check_is_good_for_itself_alone`, `a_device_waits_to_be_checked` (storage); the command: `a_browser_its_member_cannot_sign_in_with_is_taken_back`, `a_sign_in_the_core_does_not_know_of_ends_nothing`, `a_check_that_was_cut_off_is_done_by_the_next_command`; the VM gate `administrator.sh`. What the page says of each passkey is text, and no test uses a phone or a security key |
| AC4 | `a_member_pairs_a_further_browser` (counts, alert, entries), `a_device_is_stored_with_its_entries`, `each_kind_of_event_has_one_entry`, `a_device_that_was_paired_long_ago_is_not_told_of`, `what_root_does_to_pair_is_read_by_whose_browser_it_is`, `what_was_typed_at_the_host_is_not_said_to_be_their_doing`, `a_browser_is_taken_away_without_the_audit_writer`; the command: `a_late_entry_does_not_hide_that_the_browser_is_paired` |
| AC5 | The browser test opens the page before there is a code |
| AC6 | `a_code_is_drawn_again_rather_than_made_likelier`, `a_code_ends_with_its_tries`, `the_tries_of_a_pairing_code_are_limited` (Gateway), the vectors of `vilicus-proto` |
