---
title: 'Enroll the first member from the host'
epic: 9
story: 2
status: in-progress
author: Rwx-G
created: 2026-10-16
implements: [FR-7, FR-3, D101, UJ-1]
---

# Story 9.2: Enroll the first member from the host

As an operator,
I want `vilicus member enroll-first` to print an enrollment token while no member exists,
So that an interrupted wizard never leaves the instance without a way to enroll its first member.

**Acceptance Criteria:**

**AC1 (FR-7, FR-3, D101)**
**Given** the instance admin exists and no member exists
**When** root runs `vilicus member enroll-first` and types the admin recovery code at the prompt
**Then** the CLI prints an enrollment token of 128 random bits, single use, valid 15 minutes
**And** the code is read only from the interactive prompt, never from an argument, an environment variable or a file

**AC2 (FR-7, UJ-1)**
**Given** a token printed by `vilicus member enroll-first`
**When** the person opens the member enrollment page on the instance name with it
**Then** the enrollment follows Story 9.1 in full (one passkey, strength-checked passphrase, recovery secret re-typed, test notification confirmed by the check of Story 8.1 AC4 (D135), Core-generated keys, household key created)
**And** the token cannot be redeemed a second time or after 15 minutes

**AC3 (FR-7, D101)**
**Given** at least one member exists
**When** root runs `vilicus member enroll-first`
**Then** the command is refused before any prompt result is used, and no token is printed

**AC4 (FR-3, D101)**
**Given** a wrong admin recovery code
**When** root runs the command
**Then** it fails, attempts are rate limited, and every attempt, failed or not, produces an audit entry
**And** the command grants no access to member or household data

**Dependencies:**
- Story 9.1 (first member enrollment flow: `begin_with_passkey` in `passkeys/access/enrolling.rs` is all of it but who may begin; the token takes the place of the session of the administrator, whose end is part of `open_enrollment`)

**References:**
- `doc/prd.md` FR-3, FR-7, FR-50, UJ-1 edge case
- `doc/key-management.md` section 3
- `doc/decisions.md` D101, D135, D191, D193, D200
- `doc/capability-matrix.md` section 1

New risks: R215 to R218 (`doc/architecture.md`). New threats: T215 to T218 (`doc/threat-model.md`).

## Not in this story

- A further member. An adult of the household adds them (Stories 9.5 and 9.6).
- A way to undo the first member. There is none (D193).

## Implementation Notes

- `crates/vilicus-core/src/passkeys/access/from_host.rs` has the token, whom it is for and when it is given. `Word` in it says on whose word an enrollment goes on: the session of the administrator, or the browser that brought the token. `enrolling.rs` takes either, and nothing after it differs.
- `first_member_due` is the one rule for when a first member is enrolled. The browser asks it with the id of the administrator, the host without.
- The code is looked at in `recovery.rs`, by the function that `vilicus admin recover` uses, so the tries are counted together.
- `crates/vilicus/src/cli/enroll_first.rs` is the command. The page is `web/src/enroll-from-host.ts`; what it shares with the recovery of the administrator is `web/src/by-token.ts`.
- The routes that a token opens are marked `BY_TOKEN` in `crates/vilicus-proto/src/client/route.rs`. The Gateway limits the tries of an address over all of them together.

- Which member waits for the check is `unchecked_member` in the row of the administrator in `core.db`. It names them, so another member (Story 9.5) changes nothing of it. `vilicus status` reads it, and how far a token has come (`FirstMember` in `crates/vilicus-proto/src/health.rs`).
- The end of the command is `is_stored` and `signs_in` there. The Core ends every session of the first member (`sign_first_member_out`), so that one it knows afterwards is one of the Gateway that was started again.

## Deviations

- **The command does not end with the token.** It waits for the member, starts the Gateway again and has them sign in once more, since a Gateway that was taken over could use the token for somebody else (D200, point 9).
- **The person does not choose their name or language on the page.** Root types both before the code. The token is for that member alone (D200, point 2).
- **The command is refused in more cases than AC3 names**: while a step of the setup is open, and beside a household that `core.db` does not know. In these the browser does not offer the enrollment either (D193, point 9).
- **While the first member was enrolled from the host and nobody checked who they are, the command offers the check instead of ending at once** (AC3). It gives no token then, and without a terminal or a yes it is refused as before.
- **"In full" does not have the second passkey prompt of the administrator**, which the code and root replace.

## Open points

- The passkey can be made after the 15 minutes, by a browser that brought the token within them (R217).
- The sign-in at the end does not find a false page that the browser keeps over a reload, nor a Gateway that is taken over again before it (R216). A command that was ended before it goes on there when it is run again.

## Result

`administrator.sh` stands for `package-setup-makes-the-administrator`; `setup.test.mjs` for the test of this story in it, which runs in each browser of `web/browser/browsers.mjs`.

| Criterion | Result | Test that can fail |
|---|---|---|
| AC1, the token | Unit tests pass; the runs in a guest and in browsers are to come | `the_right_code_gives_a_token_for_the_page`, `an_enrollment_token_is_good_once_and_for_its_time`; `administrator.sh`, with the code typed at a terminal that shows none of it |
| AC1, the code comes from the prompt alone | Unit tests pass; the runs in a guest and in browsers are to come | `administrator.sh`, where the command without a terminal ends before it reads anything; `whom_the_code_is_for_is_asked_until_it_can_be`; the page keeps a code that is typed there: `setup.test.mjs` |
| AC2, the enrollment in full | Unit tests pass; the runs in a guest and in browsers are to come | `the_first_member_is_enrolled_from_the_host`, `a_crash_does_not_forget_that_root_began_it`; `administrator.sh`, from the command to the sign-in after a crash; `setup.test.mjs` up to the passphrase, from where the page is that of Story 9.1 and its test |
| AC2, once and for 15 minutes | Unit tests pass; the runs in a guest and in browsers are to come | `an_enrollment_token_is_good_once_and_for_its_time`, `an_enrollment_is_that_of_the_browser_that_brought_the_token`; `administrator.sh` and `setup.test.mjs` for the second time |
| AC2, one enrollment at a time, and no key of a browser lost | Unit tests pass; the runs in a guest and in browsers are to come | `one_enrollment_ends_the_other`; `setup.test.mjs`, with another tab that begins while the passkey is made, a request that is cut and an answer that is lost |
| The member is the person who was named (D200, point 9) | Unit tests pass; the runs in a guest and in browsers are to come | `the_first_member_signs_in_once_more`, `a_member_who_cannot_sign_in_may_be_somebody_else`, `nothing_but_yes_says_that_the_member_signed_in`, `a_member_whom_nobody_checked_is_checked_when_the_command_is_run_again`; `administrator.sh`, where Enter alone does not end the command and the sign-in does |
| AC3 | Unit tests pass; the runs in a guest and in browsers are to come | `nothing_is_asked_for_where_nobody_is_to_be_enrolled`, `the_first_member_is_enrolled_from_the_host`, `root_enrolls_nobody_beside_another_household`, `there_is_no_first_member_without_an_administrator`; `administrator.sh`, without a terminal |
| AC4, tries and entries | **Pass** | `a_code_that_is_not_right_enrolls_nobody`, `a_code_that_enrolls_nobody_is_recorded_as_refused`, `the_entry_of_an_enrollment_token_names_nobody`, `the_tries_of_a_token_are_limited` |
| AC4, no access to data | **Pass** | The answers of the command have a token or a refusal and nothing else, by their type (`AdminReply`); `an_enrollment_is_that_of_the_browser_that_brought_the_token` |
