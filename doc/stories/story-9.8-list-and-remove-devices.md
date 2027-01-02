---
title: 'List and remove devices'
epic: 9
story: 8
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-16, FR-50, D52, D59]
---

# Story 9.8: List and remove devices

As a member,
I want to list my paired devices and remove one,
So that a lost or retired browser loses its access at once.

**Acceptance Criteria:**

**AC1 (FR-16, FR-50)**
**Given** a member in an authenticated session
**When** the member opens the device list in the member web
**Then** it shows every paired device of that member with its pairing date and last use, and no device of another member

**AC2 (FR-16)**
**Given** the device list
**When** the member removes a device
**Then** its device key is revoked and every web session bound to it is rejected by the Core on its next request
**And** the removal is audited

**AC3 (FR-16, D59)**
**Given** the audit writer is down
**When** the member removes a device
**Then** the removal proceeds as part of the emergency set and its entry goes to the sealed spool

**AC4 (FR-50)**
**Given** a device removed from its own session
**When** that browser sends its next request
**Then** it is treated as unpaired and must pair again with FR-16

**Decision tasks:**
- [x] Settled by FR-50: removing a device needs an authenticated session; the `doc/capability-matrix.md` row is aligned.

**Dependencies:**
- Story 9.7 (devices beyond the enrollment browser; the command removes only the browser it just paired. No release ships `vilicus device pair` without this story, D206)

**References:**
- `doc/prd.md` FR-16, FR-50
- `doc/capability-matrix.md` section 1
- `doc/architecture.md` section 17
- `doc/decisions.md` D52, D59, D206, D220, D184 (`remove_device` of the Core ends the session of that device)

## Not in this story

- Passkeys: Story 9.9 removes them. A passkey that was made in a browser that is removed stays, and the page says so.
- The WireGuard peer of a device, which ends with it (D60): there is none yet.
- The one browser of the administrator, whom `vilicus admin recover` gives another one. The list does not exist for them.

## Implementation Notes

- `crates/vilicus-core/src/passkeys/access/devices.rs` has the list and the removal. Its module text says what ends with a device and what stays.
- `core.db` has one more column, `devices.signed_in_at`, which the transaction of a sign-in writes. Its schema is not released, so there is no migration.
- The page is `web/src/devices.ts`, at `/devices`, with a link under "Your account" (Story 9.9), whether or not the data of the member is unlocked. The link is part of that page's own account, beside the number of devices: below it, it moved as the account was read, and a press at that moment was lost.
- A browser that was removed speaks the language that it prefers, no more that of its member, whatever the page heard first of the end of the session. An answer from before the removal changes nothing any more.
- The alert is that of Story 9.9 for a change of an account, with one more kind of change, `device_removed`. What may be changed in which session is its rule too (`Access::may_change_account`), asked in the transaction that removes.
- A browser that removed itself forgets the key and the session of the member, and not what the administrator has in the same browser. One that was removed from elsewhere keeps its key, as decided before this story: a refusal that somebody puts in its way must not take a good key from it.
- A browser from `vilicus device pair` that waits for its check is in the list too. Removed there, the command finds nothing to check any more and says so.

## Result

Tests of the Core are in `crates/vilicus-core/src/passkeys/access/tests/unlocking/suspending/own_devices.rs` unless another file is named. The one in real browsers is `removeDevices` in `web/browser/setup.test.mjs`.

| Criterion | Shown by |
|---|---|
| AC1 | `a_member_sees_their_own_devices_and_when_they_were_used`, `the_administrator_has_no_list_of_devices`; the browser test |
| AC2 | `a_device_that_is_removed_from_another_one_is_out`, `a_member_removes_no_device_of_another`, `of_two_browsers_that_remove_each_other_one_is_left`, `an_unlock_on_a_device_that_is_removed_meanwhile_opens_nothing`, `a_session_that_waits_for_a_passkey_removes_no_device` (`tests/requests.rs`), `a_browser_that_waits_for_its_check_is_removed_by_its_member` and `a_browser_that_nobody_checked_removes_no_other` (`tests/unlocking/pairing.rs`); the browser test |
| AC3 | `a_device_is_removed_while_the_audit_log_takes_nothing` (`tests/devices.rs`) |
| AC4 | `a_member_removes_the_browser_they_use_and_the_last_one`; the browser test, in which the page then shows that the browser is not paired |
