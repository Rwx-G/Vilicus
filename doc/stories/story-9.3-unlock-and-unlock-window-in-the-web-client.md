---
title: 'Unlock and unlock window in the web client'
epic: 9
story: 3
status: draft
author: Rwx-G
created: 2026-10-16
implements: [FR-11, FR-12, AD-30, AD-54, D36, D113, UX-DR4, UJ-3, NFR-4, UJ-1, D121, D128, DC-80]
---

# Story 9.3: Unlock and unlock window in the web client

As a member,
I want to unlock my partition with my passphrase after a passkey login and choose how long it stays unlocked,
So that my data is usable for a period I control and locks itself even if I never come back.

**Acceptance Criteria:**

**AC1 (FR-11, NFR-4, UJ-3)**
**Given** a member logged in with a passkey in a paired browser after a restart that left every member locked
**When** the member types the passphrase and chooses a window
**Then** Argon2id runs only because the first factor succeeded, under the global concurrency limit, and unlock completes in under 2 seconds on the reference host
**And** unlock completes when keys are derived and the session is usable; each module file then opens, migrates and delivers its outbox in the background (AD-54)

**AC2 (FR-12, D113, AD-30)**
**Given** the unlock screen
**When** the member chooses a duration
**Then** the window is at most 24 hours with a default of 12 hours (PRD assumption), starts at unlock and ends at the unlock time plus the duration as a durable deadline
**And** when the window ends, the member keys are dropped from memory

**AC3 (FR-12, D36)**
**Given** an unlocked member
**When** the member logs out, or the web session ends after 15 minutes without activity
**Then** the web session ends and the window does not; a later web session that outlives the window keeps working without partition access until the member unlocks again

**AC4 (FR-12, D113)**
**Given** an unlocked member
**When** the member extends the window
**Then** the passphrase is required and the new end is no later than now plus the maximum
**And** when the member locks on demand, the window ends immediately and the keys are dropped

**AC5 (FR-12, UX-DR4)**
**Given** an unlocked member
**When** any page of the member web is shown
**Then** it displays the remaining unlock time, refreshed through the change stream: the Core announces each change of the window (`Access::announce`), and the page reads it again with `readAgain`, which is no use of the session (D187)
**And** choosing, extending and ending a window each produce an audit entry

**AC6 (FR-11)**
**Given** the Core restarts
**When** it serves its first request
**Then** every member is locked and no key of any member partition or of the household partition is derivable without a passphrase

**AC7 (FR-12, UJ-1)**
**Given** a member who has just completed an enrollment
**When** they land on the home screen
**Then** their partition is unlocked with the default window of 12 hours (PRD assumption), stored as a durable deadline, which they can change like any other window

**AC8 (D128, FR-11, DC-80)**
**Given** the Argon2id limiter of Story 4.4 AC6 (two derivations at once, arrival order)
**When** a third member unlocks while two derivations run, or a request cannot start within 4 seconds, or a member retries after a wrong passphrase
**Then** the third request waits its turn; a request refused after 4 seconds is shown to the member as retryable, without the time it waited; a second request from the same member while one is in flight is refused; and after a failed passphrase the member's next attempt is delayed with an exponential backoff.

**AC9 (D121)**
**Given** a member's unlock that opens the household key wrap
**When** the Core unwraps the household key
**Then** it confirms the opened key before using it, against the member's DEK-keyed commitment, at the first unlock as at every other, and refuses a version older than the last one confirmed (D162, Story 4.7)
**And** once the key is confirmed, and before a household file is opened, a higher version is stored in `core.db`; a stored DEK wrapper no Core writes is refused with an alert to every adult (D162)
**And** a mismatch refuses the opened key, so it is never used, and alerts every adult.

**Dependencies:**
- Story 9.1 (an enrolled member; `Household::unlock` and `Household::turn`; `MemberAccount::unlocked_minutes` tells the page. The window is in the memory of the Core there, and AC7 asks for a durable deadline. No version is released before this story: R176)
- Story 4.4 (passphrase KEK and Argon2id gate)
- Story 4.7 (confirmation of the household key)

**References:**
- `doc/prd.md` FR-11, FR-12, UJ-3, DC-80
- `doc/key-management.md` section 4
- `doc/architecture-spine.md` AD-30, AD-54
- `doc/decisions.md` D36, D90, D113, D121, D128

## What there is after a crash

An unlock writes once to `core.db`: the window, with its entry. A lock writes once too: the end, with its entry. Everything else is in memory, or a file that is made whole before it has its name.

| Where the Core stops | What is on the disk | How it goes on | Test |
|---|---|---|---|
| Before the window is stored | Nothing of it. Maybe new files of the modules, empty and whole | The member is locked. The next unlock finds the files | `an_unlock_opens_the_files_that_are_there_and_makes_those_that_are_not` |
| After it, before or while the files open, or while the window lasts | The window and the entry of the unlock | The next start ends it, with an entry, before anybody can unlock | `the_windows_of_an_earlier_process_are_ended_once`, `a_restart_locks_everybody` |
| After the partition was locked, before that is stored | The same | The same: the entry says that the Core ended it | the same tests |
| The Core goes on, and `core.db` did not take the end | The same | The next unlock of the member stores that end with its own window, and the next start does it otherwise | `an_end_that_was_not_stored_comes_with_the_next_unlock` |
| After the end is stored | The end and its entry | Nothing is left to do | `an_unlock_makes_the_files_and_opens_them_until_its_time_is_over` |
| The entry was stored and did not reach the audit log | The entry in `core.db` | It is sent again at the next start (Story 6.3) | the tests of the owed entries |
| The answer to the last step of an enrollment is lost, with the Core running or not | The whole account (Story 9.1) | Whoever asks again finds the member stored and locked, since the key of the household went with the first try. Their passphrase unlocks them, in that session too | `a_member_whose_enrollment_was_asked_twice_unlocks` |

No key is on the disk but wrapped, so every start leaves everybody locked (AC6).

## Implementation Notes

| Where | What |
|---|---|
| `vilicus-core`, `passkeys/access/unlocking` | The unlock and the lock of a session, from the try to the answer |
| `vilicus-core`, `passkeys/sessions` | The five tries of one passkey |
| `vilicus-core`, `unlock` | The delay, for each member and device |
| `vilicus-core`, `household` | The windows: when one is over, what is closed and in which order |
| `vilicus-gateway` | `POST /api/v1/unlock` and `POST /api/v1/lock` |
| `web/`, `unlock`, `unlocked`, `window`, `session`, `shell` | The form, the line on every page, and what is left |

**What the next stories connect:**

| Story | What it needs |
|---|---|
| 9.4 | `prepare` takes a first factor of the host, whose delay is one of its own. `Household::unlock` does the rest |
| 9.10, 9.12 to 9.14, the kill switch | `Household::begin_to_lock` locks a member there and then. What is left is `finish_locking`, with the reason for the log. Call it for a member who is locked too, after their sessions are ended: an unlock under way looks at its session once, and at a lock to its end |
| 12.4, and whichever ships the first module | A record of the module files that a partition has, so that one that is gone is not made anew (R219) |

## Deviations

- **AC1, "under 2 seconds on the reference host":** open. It was measured in a virtual machine, which is not the reference host (below).
- **AC1, "in the background":** the shipped Core has no module yet, so no file opens there. The tests open those of their module.
- **AC5, "ending":** a window that ends by itself has an entry of the Core, `member.unlock_ended`, and one that the member locks has `member.lock`.
- **AC8, "a backoff":** for each device of the member (D198).
- **AC8, the texts:** they say that the wait can be up to five minutes, and not how long it is.
- **The browser and the passphrase:** the form does not ask the browser to keep the passphrase or to fill it in. A browser may offer both all the same (T208, R206).

## Known limits

- An extension and a lock at once while `core.db` takes nothing: one end is kept for each member, so the end of the older window can take the place of the newer one's, which then has no entry before the next start, or none after another unlock.
- A storage error that passes leaves a module out until its partition is opened again: for the member's own once they locked and unlocked, for the household's once everybody is locked. Setting another end opens nothing. `vilicus status` does not name such a module, whose state is `locked`; the alert and the journal do. A follow-up changes that before the first module ships.
