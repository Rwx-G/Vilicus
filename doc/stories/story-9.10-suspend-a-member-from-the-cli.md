---
title: 'Suspend a member from the CLI'
epic: 9
story: 10
status: draft
author: Rwx-G
created: 2026-10-16
implements: [FR-107, D77, D101, FR-3]
---

# Story 9.10: Suspend a member from the CLI

As an adult,
I want to suspend another member, or my own account, at once from the host,
So that a compromised account or a departing adult loses every access immediately, without a key rotation.

**Acceptance Criteria:**

**AC1 (FR-107, FR-3, D101)**
**Given** root at the host
**When** `vilicus member suspend <member>` runs
**Then** it succeeds only with the passphrase of an adult other than the suspended member, or with the member's own passphrase for their own account, read from the prompt
**And** a failure is audited

**AC2 (FR-107, D77)**
**Given** a successful suspension
**When** it takes effect
**Then** at once the member's web sessions, paired devices and unlock window are revoked, the member's keys are dropped from memory, and login is blocked
**And** the member is none of the adults who may acknowledge a clock jump: `Part::of` of `suspension.rs` reads it in the transaction, so a step-up that was asked for before the suspension is refused too (D194)
**And** keys, wrappers and data are kept and the household key is not rotated

**AC3 (FR-107)**
**Given** a suspended member
**When** they try to log in, pair a browser, re-enroll or unlock from the host
**Then** each attempt is refused and audited

**AC4 (FR-107)**
**Given** a suspension
**When** it takes effect
**Then** every adult, the suspended member included, is notified in the primary channel and on the out-of-browser notification channel

**AC5 (FR-107, D183)**
**Given** a login of the member that is under way while they are suspended, or that begins afterwards
**When** the Core verifies its assertion
**Then** the job of the writer of `core.db` that checks the passkey and stores its counter reads there whether the member is suspended, and opens no session if so: ending the sessions of the member (`end_sessions_of`) stops what was under way and bars no login that comes after
**And** the same job of a registration stores no passkey for a suspended member, and a test holds a login at the writer while the suspension is stored

**Dependencies:**
- Story 10.2: once the suspension is stored, `access.tokens().suspend(member)` revokes every capability token of the member and refuses new ones; the start of the Core calls it for each row of `suspended_members` before an instance is started, since the set is in memory. A test has a suspended member refused a token after a restart
- Story 9.3 (unlock window to revoke: once the sessions are ended, `Household::begin_to_lock` is called for the member as well, whether or not they are unlocked: an unlock under way looks at its session once, and at a lock to its end)
- Story 9.2 (`unchecked_member` in the row of the administrator in `core.db` names a first member whom nobody checked yet. Whatever takes a member away clears it in the same transaction, or `vilicus status` asks for the check of somebody who is gone)
- Story 9.7 (paired devices to revoke)

**References:**
- `doc/prd.md` FR-3, FR-107
- `doc/key-management.md` section 5
- `doc/architecture.md` section 6
- `doc/decisions.md` D77, D101
