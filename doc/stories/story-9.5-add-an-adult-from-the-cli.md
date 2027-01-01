---
title: 'Add an adult from the CLI'
epic: 9
story: 5
status: draft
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
- `doc/decisions.md` D34, D74, D121, D135
