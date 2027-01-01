---
title: 'Add an adult from the CLI'
epic: 9
story: 5
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-8, FR-3, AD-36, D34, D74, FR-56, UJ-2, D121]
---

# Story 9.5: Add an adult from the CLI

As an adult,
I want to authorize a new adult with `vilicus member add` and my passphrase,
So that the new adult enrolls with a personal partition of their own from the first day.

**Acceptance Criteria:**

**AC1 (FR-8, FR-3, UJ-2)**
**Given** root at the host
**When** `vilicus member add` runs without a valid passphrase of an existing adult member
**Then** it fails, prints no token, and the failed attempt is audited

**AC2 (FR-8, AD-36, D74)**
**Given** a valid passphrase of an existing adult
**When** the command runs
**Then** it prints an enrollment token of 128 random bits, single use, valid 15 minutes
**And** the Core derives from the token the member authentication key and wraps it under a key derived from the authorizing adult household key, per Story 4.7

**AC3 (FR-8, D74)**
**Given** a valid enrollment token
**When** the new adult opens the enrollment page and enrolls a passkey, a strength-checked passphrase, a re-typed recovery secret and a destination confirmed by the test notification check of Story 8.1 AC4 (D135)
**Then** the Core generates the new member DEK and key pair, MACs the new public key under the authentication key, and the new personal partition is usable at once
**And** no browser or Gateway input can replace the public key that the Core generated
**And** in the same write the Core stores the new member's commitment to the household key under a key derived from their DEK, made from the pending enrollment it held since `vilicus member add`; the household key version of that commitment is stored in `core.db` as the member's last confirmed one before that write commits, in place of any value there (D121, D162, Story 4.7)

**AC4 (FR-8, FR-56)**
**Given** a completed enrollment of a new adult
**When** it completes
**Then** every other adult is notified in the primary channel and on the out-of-browser notification channel, and the addition is recorded as pending with its start time
**And** the new member does not yet hold a household key wrapper

**AC5 (FR-8, D34)**
**Given** the instance admin credentials alone
**When** they are used at any step of the flow (command, token, enrollment)
**Then** no step completes without an adult passphrase or the new member own enrollment

**AC6 (D162)**
**Given** an enrollment page
**When** a token is typed
**Then** the Core checks it first, under a limit on attempts, and derives no key and asks for no passphrase for a token that is wrong or expired; the page shows the time left, since the token must still be valid when the enrollment is written

**AC7 (D162)**
**Given** a pending enrollment
**When** its token expires, it is cancelled, the household key is locked or rotated, or the Core restarts
**Then** the Core no longer holds it, the token enrolls nobody, the row left is removed at the expiry or at the next adult unlock, and the authorizing adult is told to add the member again
**And** a second `vilicus member add` is refused while one is held

**Dependencies:**
- Story 9.10: a member who waits for the key of the household is no adult for a suspension: `queue::active_adults` leaves them out, and their passphrase suspends nobody, since `is_of` requires that key; a suspension of somebody who waits settles the addition in the same transaction. One test for each
- Story 9.1 (an existing adult member)
- Story 4.7 (member public key authentication)
- Story 10.3: `Household::serves` says yes for whoever has an unlock window, since every window came with the household key so far. A member who is enrolled and not admitted has a window and no such key. Whichever of the two stories is merged second gives `serves` the partition, has it ask `Window::has_household` for the household's, and tests that for a token and for `Pipeline::call_by_member`

**References:**
- `doc/prd.md` FR-8, FR-3, UJ-2
- `doc/key-management.md` sections 3 and 5
- `doc/architecture-spine.md` AD-36
- `doc/decisions.md` D34, D74, D121, D135, D162, D200, D204

New risks: R230 to R235 (`doc/architecture.md`). New threats: T229 to T234 (`doc/threat-model.md`).

## Not in this story

- The delay, the veto, the cancellation in the web client and the wrap of the household key: Story 9.6. Here `core.db` has who waits, by whom they were added, from when on their delay counts (`waits_since`), and whether they were checked.
- A way to remove an adult who was added.

## Implementation Notes

- `crates/vilicus-core/src/passkeys/access/adding.rs` has the addition: who may add, the preparation under the household key, what ends it, and the write of the keys. The token, the page and the steps are those of Stories 9.1 and 9.2 (`from_host.rs`, `enrolling.rs`), which ask it whether the member they enroll is one who is added.
- `Household::is_as_asked` is the one rule for "the adult who added them locked since": it compares how they stood as the command began.
- `additions` in `core.db` is a table of its own (`crates/vilicus-storage/src/core_db.rs`). A row without `enrolled` that nobody holds is removed by `forget_left` whenever the members are read, with the alert.
- `write_added` writes `core.db` first, in one transaction with the version of the household key (D121), then `wrappers.db`. `settle_enrollment` decides by `wrappers.db` after a crash, as for the first member.
- `crates/vilicus/src/cli/member_add.rs` is the command. Its end is that of `enroll_first.rs` (`signs_in`), which takes what differs as `ToCheck`.
- With Story 9.10: `queue::active_adults` leaves out everybody in `additions`, so who waits neither suspends, nor acknowledges a clock jump, nor counts as an adult who is left. `suspend_member` in `core_db.rs` takes back the check and the delay in its own transaction. `AddedMemberSignOut` and `AddedMemberSignedIn` name their member, and `added_member_is_checked` asks in the transaction that stores the yes whether that one is suspended.
- With Story 10.3: `Household::serves` takes the partition, and says no for that of the household when the window came without its key. The pipeline asks it before a call and once more on the thread of the file, for a token and for a member.
- The page shows the time left with `web/src/time-left.ts`, on the page of the token and at each step after it.

## Deviations

- **"The household key is locked" is read as: the adult who added them is locked, or their window ends** (AC7; D204, point 4).
- **An addition that ended is told to every adult**, not to the one who began it alone (AC7; D204, point 8). One that is cancelled at the terminal is told there.
- **The command does not end with the token.** It has the new member sign in once more (D204, point 6), as `vilicus member enroll-first` does.
- **"Rotated" in AC7 has no test**: there is no rotation of the household key yet. The story that brings it has to end the addition; an enrollment made under another version is refused by Story 4.7 meanwhile.

## Open points

- What reaches the other adults says that there is something, and not what. Who was added and by whom is on no page yet: the alert has both, as `member` and `by`, for the list of Story 9.16.
- R230: who was added and is not checked yet can sign in before the command ends their sessions, and a signature of a passkey made before that stays good after it. So the sign-in that the command waits for does not prove that it began after the Gateway was started again. Story 9.2 has the same for the first member. Story 9.7 closes it for both with one rule, and connects `sign_added_member_out` and the additions to it.
- R232: an adult who is not the person who was named cannot be removed before the veto of Story 9.6. They can be suspended, and hold up nobody else then; their name stays taken.
- A suspension clears `waits_since` of the member and of everybody the suspended one added. The lift (Story 9.11) has to begin it anew: as a lift takes effect, every enrolled addition whose member or adder is the one it lifts waits from that moment on, whatever is there, if neither of the two is suspended then. And Story 9.6 is to admit nobody without it. No command lifts a suspension yet, so the test with two unchecked members makes the second one by hand.
- A member who is unlocked as they are admitted stays without the household until they lock, for Story 9.6.
- `vilicus status` does not say that an added adult was not checked. The command says so when it is run again.
- The unlock of a member who waits cannot check the set of `wrappers.db`: they have no household key for it.

## Result

`administrator.sh` stands for `package-setup-makes-the-administrator`; `setup.test.mjs` for the test of this story in it.

| Criterion | Result | Test that can fail |
|---|---|---|
| AC1 | To come | `nobody_is_added_without_the_passphrase_of_an_adult`, `only_a_member_adds_an_adult`, `no_token_without_a_passphrase_that_is_right`; `administrator.sh`, with another passphrase and without a terminal |
| AC2 | To come | `an_adult_is_added_whole`, `the_right_passphrase_gives_a_token_for_the_page`; the wrap is of Story 4.7 and its tests in `member_keys/tests.rs` |
| AC3 | To come | `an_adult_is_added_whole`, `a_crash_before_the_keys_of_an_added_adult_leaves_nothing`, `a_crash_after_the_keys_of_an_added_adult_leaves_them_a_member`; a public key that was replaced: `member_keys/tests.rs`; `administrator.sh` and `setup.test.mjs` for the whole way |
| AC4 | To come | `an_adult_is_added_whole`, `only_who_was_added_may_be_without_the_household` |
| AC5 | To come | `only_a_member_adds_an_adult`, `only_the_token_that_was_given_goes_on`, `root_alone_adds_no_adult` |
| AC6 | To come | `only_the_token_that_was_given_goes_on`, `an_addition_ends_with_its_time`, `the_tries_of_a_token_are_limited`; the time left: `setup.test.mjs` and `web/test/client.test.mjs` |
| AC7 | To come | `an_addition_ends_with_its_time`, `a_lock_ends_the_addition`, `an_added_adult_is_not_stored_after_a_lock`, `a_restart_ends_the_addition`, `one_adult_is_added_at_a_time` |
| No two members have one name (D204, point 1) | To come | `only_a_member_adds_an_adult`, `the_name_of_an_added_adult_is_of_nobody_else` |
| A suspension of who adds, or of who was added (D204, point 10) | To come | `a_suspended_addition_stays_and_holds_nobody_up`, `of_two_whom_nobody_checked_each_is_checked_as_themselves`, `who_waits_for_the_household_suspends_nobody`, `a_suspension_of_who_adds_ends_the_addition`, `an_added_adult_is_not_stored_for_a_suspended_one`, `a_suspension_has_an_addition_checked_and_waited_for_again`, `whom_nobody_checked_is_checked_when_the_command_is_run_again` |
| Who is not admitted is served in their own partition alone (D204, D211) | To come | `nothing_is_done_in_the_household_for_a_member_who_is_not_admitted`, `who_is_not_admitted_does_not_wait_for_the_household`, `a_call_that_waited_is_not_done_once_its_member_lacks_the_household` |
| The member is the person who was named (D204, point 6) | To come | `the_adult_who_was_added_signs_in_once_more`, `a_member_who_cannot_sign_in_may_be_somebody_else`; `administrator.sh` |
