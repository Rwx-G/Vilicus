---
title: 'Passkey re-enrollment'
epic: 9
story: 12
status: draft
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
