---
title: 'Manage passkeys, passphrase and own destination'
epic: 9
story: 9
status: draft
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

**AC6 (FR-10, D183)**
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
