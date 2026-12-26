---
title: 'First member enrollment in the wizard'
epic: 9
story: 1
status: draft
author: Rwx-G
created: 2026-10-16
implements: [FR-7, FR-15, FR-110, FR-56, D105, AD-36, UJ-1, D121, D135, D181]
---

# Story 9.1: First member enrollment in the wizard

As a member,
I want to enroll as the first member right after the instance admin is created, with a passkey, a passphrase, a printed recovery secret and a confirmed out-of-browser destination,
So that my personal partition and the household partition exist from day one and I land unlocked in a paired browser.

**Acceptance Criteria:**

**AC1 (FR-7, FR-110)**
**Given** the wizard has created the instance admin on the instance name and offers the first member enrollment
**When** the person running the wizard enrolls a passkey and chooses a passphrase
**Then** the Core accepts the passphrase only if it passes the strength check with French and English dictionaries
**And** the enrollment accepts exactly one passkey; a second passkey is refused during enrollment and can only be added later with a step-up

**AC2 (FR-7, FR-110)**
**Given** a passkey and an accepted passphrase
**When** the Core generates the recovery secret
**Then** it is shown once as grouped characters with a checksum, and the member must re-type the groups the Core asks for before the enrollment can continue
**And** a wrong re-typed group blocks completion without revealing the secret again in a log or an API response

**AC3 (FR-7, FR-56, D105, D135)**
**Given** the member configures an out-of-browser destination
**When** the Core sends a test notification, whose push payload carries no token (D135)
**Then** the enrollment completes only after its receipt is confirmed by the check of Story 8.1 AC4 (D188: the reference of the notification, typed in the client)
**And** an enrollment abandoned before redemption leaves no member account, no partition and no wrapper behind

**AC4 (FR-7, AD-36)**
**Given** the passkey, the confirmed recovery secret and a confirmed test notification
**When** the enrollment completes
**Then** the Core has generated the member DEK and key pair (no browser or Gateway supplies them), wrapped the DEK under the passphrase KEK and the recovery KEK, created the household key, wrapped it for this member, and authenticated the member public key by the first-member case of Story 4.7
**And** the Core has written at once the commitment to the household key and its version under a key derived from the member's DEK, which every unlock checks (D121, D162), and `core.db` records household key version 1 as the member's last confirmed one before that write commits
**And** the member personal partition and the household partition are usable at once

**AC5 (FR-15, UJ-1)**
**Given** the enrollment completed in a browser
**When** the member lands on the home screen
**Then** that browser is a paired device holding a non-extractable device key, every request of the session is signed by it, and the member's keys are derived so the session is usable
**And** the enrollment, the pairing and the unlock each produce an audit entry, and the FR-56 alert for a completed enrollment states one passkey and one paired device

**AC6 (FR-110, D181)**
**Given** the enrollment shown in the browser's language
**When** the person chooses French or English for the member
**Then** the Core stores the language with the member, the page is in it from then on, and it holds on each of the member's devices
**And** the answer that tells a session who the member is carries it, and the client sets it before it shows anything of that answer

**Dependencies:**
- Story 8.4 (the wizard offers the first member enrollment after the instance admin exists: `SetupStep::FirstMember` tells the session of the admin so, and the page "Vilicus is set up" is where the offer goes)
- Story 11.6 (the page `/audit-sink`, and `/private-destinations` of Story 11.7: `web/src/shell.ts` knows the instance admin by that same step of the setup. Once it ends, the session has to say in another way who the instance admin is, or nobody gets to the two pages any more)
- Story 4.5 (recovery secret format and recovery KEK)
- Story 4.7 (member public key authentication, first-member case)
- Story 7.7 (device key and signed requests)
- Story 7.4 (catalogs, and the place where the language is set)

**References:**
- `doc/prd.md` FR-7, FR-15, FR-56, FR-110, UJ-1
- `doc/key-management.md` section 3
- `doc/architecture-spine.md` AD-36, AD-52
- `doc/decisions.md` D74, D105, D121, D135, D181, D184 (`register_device` of the Core and `newDevice` of `web/src/device.ts`, with the enrollment token as the context), D188 (`Stage::test` and `Stage::confirm`; the list of the member's alerts with how many times each was raised, their passkeys and their devices, `CoreDb::alerts_of`, Story 8.1 AC2, AC8 and AC10; the language of the member goes into the destination)

## What there is after a crash

Nothing is on the disk before the reference of the test notification is typed. The last step then writes three times, in this order. `core.db` and `wrappers.db` have no transaction in common, so the first write says what is about to be done, the second one decides, and the third one follows from it.

| Where it stops | What is on the disk | How it goes on | Test |
|---|---|---|---|
| Before the last step, at whatever point: a page that is closed, a time that is over, the administrator who begins again, a Core that ends | Nothing. A `wrappers.db` without a household, if the last step had begun | The enrollment starts again. The passkey that was made stays in the authenticator and opens nothing (R178) | `an_enrollment_that_was_left_leaves_nothing`, `an_enrollment_ends_with_its_time`, the gate of the VM, `web/browser/setup.test.mjs` |
| After `core.db` stored the intent | The intent: the account, the counter and the household key version to come. No key and nothing that opens one | The next start finds no keys, and forgets the intent, the counter and the version. The enrollment starts again | `a_crash_before_the_keys_leaves_no_account` |
| After `wrappers.db` committed the keys, **from where there is no way back** | The intent, and the keys | The next start makes the account, with its entries and alerts. The member signs in with the passkey they made. To undo it would delete keys whose secret is on paper | `a_crash_after_the_keys_leaves_the_whole_account` |
| After `core.db` made the account | Everything | The member signs in, and is locked | `a_crash_after_the_account_leaves_a_member_who_signs_in` |
| While the partitions open | Everything, and maybe not each file of a module, or one that is half made | The next unlock makes the files that are not there (Story 9.3). A file that does not open stops its module, and the others work | `an_unlock_opens_the_files_that_are_there_and_makes_those_that_are_not`, in `household/tests.rs` |
| `wrappers.db` cannot be read at the start | The intent stays | Nobody is enrolled meanwhile. It is looked at again at the next start, when somebody signs in with a passkey that nobody knows, when the member tries the last step again, and whenever the administrator is told how far the setup is. Until then they are not told that there is no member, since their browser would forget the key of one | `keys_that_cannot_be_read_settle_nothing`, `a_member_goes_on_once_the_keys_can_be_read_again` |
| A `core.db` of before the enrollment is put back beside the keys: no crash, but a restore gone wrong | The keys of a household, and no member | Nobody is enrolled. The administrator is alerted as the Core starts, and the page says to put back the files of one backup | `an_older_core_db_enrolls_nobody_beside_the_household` |

The other tests are in `crates/vilicus-core/src/passkeys/access/tests/enrolling.rs`, and start the Core in the order of the product. An answer that is lost after the last step is the third or fourth row: the page says that it may have been done.

## Implementation Notes

| Where | What |
|---|---|
| `vilicus-storage`, `core_db` | The tables of the members and of the one intent |
| `vilicus-core`, `passkeys/access/enrolling` | The enrollment, its session, and what settles an intent |
| `vilicus-core`, `household` | The partitions that are unlocked, and until when: `Household::unlock`, `Household::turn` |
| `vilicus-gateway` | The routes under `enrollment` |
| `web/`, `enroll`, `enroll-passphrase`, `device`, `passkey`, `session`, `shell` | The pages, the two accounts of a browser, and the language |
| `ci/vm/gates/administrator.sh` | The enrollment on the shipped package, cut short once by a crash of the Core |

**What the next stories connect:**

| Story | What it needs |
|---|---|
| 9.2 | `begin_with_passkey` is all of the enrollment but who may begin it. The token takes the place of the session of the administrator and of what they confirmed, in `begin_enrollment`, `begin_member_passkey` and `open_enrollment` |
| 12.4 | `SetupStep::OtherHousehold` and `InstanceAdminAlert::HouseholdUnknown` say that `core.db` knows nothing of the household in the files |
| 9.5 and on | `beginMember` of the page keeps the new key in the place of the member's key there was, which is good for nothing here, since the Core begins only while there is no member. Where one joins a household, the browser has to know that the new one is stored before the old one goes |
| 9.3 | `Household::unlock` takes the member's DEK and the confirmed household key. What a member is told of it is `MemberAccount::unlocked_minutes`. The end of the window is in memory: a restart locks everybody |
| 9.9 | The name and the language are in the row of the member, and nothing changes them yet |

## Deviations

- **"Printed" (FR-7):** the page has no print button and asks to write the secret by hand. A printer, its queue and a file of the page keep what is printed.
- **AC4, "usable":** the shipped Core has no module yet, so there is no file to open in the two partitions. The tests open them with the module of the tests.
- **AC5:** a second key for the same browser, since the first one belongs to the administrator (D184, D193).
- **Until Story 9.3** a member cannot unlock again (R176).
- **Not tried:** a real authenticator or phone. That authenticators and browsers cut a long name at its end is taken from the WebAuthn specification, which lets an authenticator keep 64 bytes; so what tells two passkeys apart comes first in their names.

## What the administrator confirms

Nobody can undo a first member in this version, so the administrator confirms it with their passkey, bound to the name and the language (`administrator.enroll_member`). The page says why it asks again so soon after they signed in: once this is finished there is a household. A passkey that the Core refuses uses the request up, and a button asks again. The passkey of the member is made after it, with a button of its own under a heading that names it. What was confirmed holds in that session alone, for as long as a ceremony lasts, and a passkey that is refused can be made again.

## With the way back of the administrator (Story 8.5)

A recovery ends an enrollment that is under way, with its session: whoever had taken the role may have begun it, and it would make them the first member. The transaction that stores the intent looks at the administrator again, so that nobody is stored either when the recovery came while the keys were derived. The browser of a member can be the one the administrator comes back in: their keys are apart, and R166 is closed.

The first member waits for each step that a recovery opens again: the code, the last sign-in of `vilicus bootstrap finish`, and the destination that is confirmed again (D196). `open_step` is looked at when the enrollment is asked for, when it is confirmed and as the account is stored. A session of the member is not the sign-in that root waits for, and their passkey gives no number on the page `/check`, which says that it is a member's.

## With the clock (Story 11.9)

The times of an enrollment and of its step-up are of the monotonic clock, so a clock jump changes nothing for them. The window of 12 hours is over once either clock says so. The pages of the enrollment leave the notice of a clock jump out on purpose: nobody is a member there who could acknowledge it, and its session asks for nothing else. On the next page the new member, who is an adult, sees it and may.

## Decision

D193, accepted by the owner on 2026-12-26. New risks R174 to R179, new threats T178 to T183.
