---
title: 'Admin recovery code redemption'
epic: 8
story: 5
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-5, D101, AD-52, D5, D128]
---

# Story 8.5: Admin recovery code redemption

As an operator,
I want to regain admin control with the admin recovery code at the host,
So that a lost admin passkey or a rename never locks the instance, without the code ever giving access to member data.

**Acceptance Criteria:**

**AC1 (FR-5, D101)**
**Given** an existing instance
**When** root runs `vilicus admin recover` and types the code at the prompt
**Then** the Core checks it against the stored Argon2id hash and prints a one-time admin enrollment token of 128 random bits, single use, valid 15 minutes
**And** the Argon2id check runs through the one limiter of Story 4.4 AC6, which D128 names the admin recovery code in, so a burst of redemption attempts waits or is refused as retryable after 4 seconds instead of starting more derivations

**AC2 (FR-5)**
**Given** a valid admin enrollment token
**When** it is used in the browser on the instance name
**Then** a new admin passkey is enrolled and the previous admin credential is invalidated

**AC3 (FR-5, D101, AD-52)**
**Given** the web routes
**When** any route is offered the admin recovery code
**Then** none accepts it

**AC4 (FR-5, D5)**
**Given** a redeemed admin recovery code
**When** the new admin session queries member or household data
**Then** no member or household data becomes readable

**AC5 (FR-5)**
**Given** a redemption, successful or failed
**When** it completes
**Then** every adult is notified on the out-of-browser channel on success, and failures are rate limited and audited

**AC6 (FR-5, D190)**
**Given** an instance whose setup is finished, and an admin recovery code that was lost or read by somebody else
**When** the instance admin, signed in with their passkey, has it replaced, and root finishes that at the host
**Then** another code is on the terminal of root alone, counts once groups of it were typed back, and ends the one before
**And** root alone cannot do it, nor the admin alone, and every adult is told

**Dependencies:**
- Story 8.4 (admin recovery code generated and hashed: `AdministratorRow::recovery_code`; `vilicus bootstrap finish` makes one only while there is none)

**References:**
- `doc/prd.md` FR-5
- `doc/architecture-spine.md` AD-52
- `doc/capability-matrix.md` section 1
- `doc/decisions.md` D5, D101, D128

## Results

| Criterion | Where it is shown |
|---|---|
| AC1 | `cli/admin_recover_tests.rs`; `passkeys/access/tests/recovery.rs` in the Core; the gate of the VM |
| AC2 | `passkeys/access/tests/recovery.rs`; `core_db/tests.rs` in the storage; `web/browser/setup.test.mjs` |
| AC3 | `the_admin_recovery_code_goes_no_further_than_the_gateway` in the Gateway, over every route; `web/browser/setup.test.mjs`, for the page |
| AC4 | `an_administrator_who_came_back_reads_nothing_of_the_household` in the Core, over every request of a session |
| AC5 | `passkeys/access/tests/recovery.rs`; `the_tries_of_an_admin_token_are_limited` in the Gateway |
| AC2, beside `vilicus bootstrap finish` | `a_passkey_that_is_stored_as_the_code_is_kept_is_not_checked` and `a_token_does_not_outlive_its_code` in the Core |
| AC6 | `a_code_is_replaced_by_the_administrator_and_root_together` and `a_code_is_replaced_for_nobody_else` in the Core; `cli/finish_tests.rs`; `web/browser/setup.test.mjs` |

## Implementation Notes

| Where | What |
|---|---|
| `vilicus-storage`, `core_db` | When the administrator came back, and when they asked for another code, both until the next code is stored |
| `vilicus-core`, `bootstrap/redemption` | The token, on what the setup code is made of |
| `vilicus-core`, `passkeys/access/recovery` | The check of the code, the opening by a browser, the transaction, and what a session may do before root checked it |
| `vilicus-core`, `passkeys/access/finishing` | The replacement of the code |
| `vilicus`, `cli/admin_recover` and `cli/finish` | The command, and what `vilicus status` and `vilicus bootstrap finish` say |
| `web/`, `admin-recovery`, `recovery`, `replace-code` | The page, and the replacement |
| `web/`, `workers` | The client ends every service worker of its origin as it starts, and the page and both commands ask for a reload in the new tab: what the review of Story 8.4 left for R157 |

## Deviations

- **The rename of the instance:** a recovery makes the passkey for the name the instance has at that time, so it is the way back after a rename. The rename itself, and the passkeys of the members after it, are Story 11.3.
- **AC2, "the previous admin credential":** every passkey, device and session of the administrator, not one credential.

## Choices made without the owner

All are in D191, Proposed, each with what it gives up.

## Decision

D191, **Proposed**. New risks R162 to R167 and R192, new threats T166 to T171.
