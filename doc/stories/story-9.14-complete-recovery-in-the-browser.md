---
title: 'Complete recovery in the browser'
epic: 9
story: 14
status: draft
author: Rwx-G
created: 2026-10-16
implements: [FR-14, D106, D39, FR-56, FR-110, D121, D135]
---

# Story 9.14: Complete recovery in the browser

As a member at the end of my recovery waiting period,
I want to finish recovery in the browser with an enrollment token and my recovery secret,
So that I get a new passphrase, passkey and recovery secret, and older wrappers open nothing I write afterwards.

**Acceptance Criteria:**

**AC1 (FR-14, D39)**
**Given** a recovery whose waiting period ended without a cancel
**When** root runs `vilicus member recover` for that member again
**Then** the CLI prints an enrollment token of 128 random bits, single use, valid 15 minutes, and a token is never printed before the period ends

**AC2 (FR-14, FR-110)**
**Given** the token and the recovery secret in the browser
**When** the member completes the flow
**Then** the member sets a new strength-checked passphrase, enrolls a passkey, confirms a test notification by the receipt check of Story 8.1 AC4 (D135), and receives a new recovery secret shown once and partially re-typed
**And** the old recovery secret no longer works

**AC3 (FR-14, D106, D121)**
**Given** a completed recovery
**When** the Core finalizes it
**Then** the member DEK is rotated, so a wrapper of the old DEK left in an older backup opens no data written after the recovery
**And** the commitment to the household key and its version, and the member's private keys, are rewritten under keys derived from the new DEK in the write that replaces the DEK wrappers, which the Core refuses without them; the new DEK has a higher version (D162), so the member's next unlock still confirms the household key it opens (D121, Story 4.7 AC7)
**And** no other request of that member runs between the opening of the DEK and the confirmation of the household key, and a stored recovery wrapper no Core writes is refused with an alert to every adult (D162)

**AC4 (FR-14)**
**Given** the completion screen
**When** the recovery completes
**Then** the member unlock window ends and every other passkey, paired device and web session of that member is revoked, except those the member explicitly kept on that screen

**AC5 (FR-14, FR-56)**
**Given** a completed recovery
**When** the alerts are sent
**Then** the member and every adult receive an out-of-browser alert listing what was revoked and the new passkey and device counts, and completion is audited

**AC6 (FR-56, D188)**
**Given** alerts that wait for the member while their passkeys are replaced
**When** the recovery completes, or stops half way
**Then** every one of them is still in their list and still goes out: no look of the push stage finds the member without a passkey, or the alerts are addressed to them again, since the stage forgets what waits for somebody who has none (`queue::forget_gone`)

**Dependencies:**
- Story 10.2: the completion calls `end_sessions_of(member)`, which revokes every capability token of the member; a test issues one before and finds it gone
- Story 9.13 (recovery start and waiting period)
- Story 9.3 (once the sessions are ended, `Household::begin_to_lock` is called for the member as well, whether or not they are unlocked: an unlock under way looks at its session once, and at a lock to its end)

**References:**
- `doc/prd.md` FR-14, FR-56, FR-110
- `doc/key-management.md` sections 6 and 8
- `doc/decisions.md` D39, D106, D121, D135, D188 (point 5: the adults are those who have a passkey)
