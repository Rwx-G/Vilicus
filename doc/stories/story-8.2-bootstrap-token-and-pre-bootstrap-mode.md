---
title: 'Bootstrap token and pre-bootstrap mode'
epic: 8
story: 2
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-4, FR-3, AD-52, D32, D76]
---

# Story 8.2: Bootstrap token and pre-bootstrap mode

As an operator,
I want the first start to print a one-time bootstrap token and the temporary certificate fingerprint,
So that only someone with host access can start the wizard, over a connection I can check.

**Acceptance Criteria:**

**AC1 (FR-4, D32)**
**Given** a first start with no instance admin
**When** the Core starts
**Then** it creates a token of 128 random bits, single use, valid 15 minutes, with redemption rate limited
**And** writes the token and the temporary certificate fingerprint to the Core unit's journal and shows them in `vilicus status` while bootstrap is pending

**AC2 (FR-4, FR-3)**
**Given** bootstrap is pending
**When** root runs `vilicus bootstrap token`
**Then** a new token is issued and the previous one is invalidated
**And** the command is audited

**AC3 (FR-4, AD-52)**
**Given** bootstrap is pending
**When** a browser on a private address opens the wizard
**Then** the wizard answers only on loopback and private addresses, over the temporary self-signed certificate, and asks for the token

**AC4 (FR-4, D76)**
**Given** the temporary self-signed certificate
**When** the wizard routes are enumerated
**Then** no WebAuthn ceremony is offered on them

**AC5 (FR-4)**
**Given** an expired, already used or wrong token
**When** it is submitted
**Then** it is refused, the attempt is rate limited and audited

**Dependencies:**
- Story 7.1 (Gateway pre-bootstrap mode and temporary certificate)
- Story 6.2 (audit append path)

**References:**
- `doc/prd.md` FR-3, FR-4
- `doc/architecture-spine.md` AD-52
- `doc/architecture.md` section 7.1
- `doc/decisions.md` D32, D76

## Implementation Notes

| Where | What |
|---|---|
| `vilicus-proto`, `one_time_token` | The text of a token: 28 characters in groups of four, without the letters that look like digits. Its last characters are a check, so that a code that was mistyped is told as that and not as a wrong one. Story 8.5 can use the same text |
| `vilicus-core`, `bootstrap` | The token, the session of the setup, and how the bootstrap stands |
| `vilicus-storage`, `core_db` | The row that says that the bootstrap ended, authenticated with the others |
| `vilicus-core`, `sockets/admin` | What root asks: how it stands, and another token |
| `vilicus-gateway`, `api`, `cookie`, `tries` | The routes of the setup, which exist on its listener alone, its cookie and the limit for each address |
| `vilicus`, `cli/bootstrap` | `vilicus status` and `vilicus bootstrap token` |
| `web/`, `setup`, `setup-code` | The page that asks for the code |
| `ci/vm/gates/bootstrap.sh` | The gate `package-setup-is-opened-with-a-code` |

**What the next stories connect:**

| Story | What it needs |
|---|---|
| 8.3 | Each step asks for the session of the setup, and prolongs it within `SESSION_LIFETIME`: today it ends 15 minutes after it was opened. What a step did goes into `core.db`, so that a setup that was left goes on with a new code. A cookie belongs to one host, so the way from the address to the name of the instance has to hand the session over; `Route::of_setup` then has to let the routes be asked for at the name. The Core tells `Setup::certificate_installed` and makes `/var/lib/vilicus/setup-ended` |
| 8.4 | The passkey of the first administrator ends the bootstrap, in the transaction that stores it. The story calls `Bootstrap::look` after it, which takes the setup from the browser and closes its routes |
| 8.5 | `OneTimeToken` and `ONE_TIME_TOKEN_LIFETIME` for the token of `vilicus admin recover` |
| 11.1 | `vilicus status` shows the setup alone now: the rest is that story's |

## Deviations

- **AC1, "first start":** the Core makes a token at each start while the bootstrap is pending, not at the first alone. The token is in no file, so one that was made before a restart is gone.
- **AC1, the fingerprint in the journal:** the Core writes it once the Gateway asked for the certificate, on a line of its own (Story 7.1). `vilicus status` has both together.
- **AC5, "audited":** refusals have an entry each up to a bound, then one each minute, and the journal counts the rest, as for logins (R115). An attempt that the Gateway stops at its limit does not reach the Core and has no entry.
- The page goes no further than the code: it says that the next step comes with a later version.

## Choices made without the owner

All are in D185, Proposed. Those that somebody could want otherwise:

| Choice | Instead of | Why |
|---|---|---|
| The right code is always taken by the Core; the limit is for each address, at the Gateway: 10 tries, then one each 30 seconds | A limit for all, or a lock | Anybody on the network could shut the operator out |
| `vilicus bootstrap token` also ends a setup that is open | A new code beside it | It is how root takes the setup back from somebody else |
| A code whose time is over is not replaced by itself | A new one in the journal every 15 minutes | A household that waits a week would have hundreds of good moments for whoever reads the journal |
| The code that root had made is not in the journal | Both there | Root sees it, and nobody else has to |
| The file `bootstrap-ended` beside `core.db` | The row alone | A lost or older `core.db` would open a second setup |
| Any passkey ends the bootstrap, not only that of an administrator | A flag of Story 8.4 | An instance with somebody in it is never open to a stranger |

## Open points

- A copy of the whole data directory from before the end opens a setup again (R127). The restore of a backup, in its own story, has to make `bootstrap-ended`.
- Behind a reverse proxy that was set up first there is no setup page (R130). Story 8.3 has to say it to the operator.
- No screen reader was tried on the page. Its field, its error and its focus are tested in browsers.

## Decision

D185, **Proposed**. New risks R126 to R130, new threats T131 to T135.

## Result

@@RESULT@@
