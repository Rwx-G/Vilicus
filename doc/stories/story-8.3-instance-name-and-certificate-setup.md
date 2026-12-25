---
title: 'Instance name and certificate setup'
epic: 8
story: 3
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-65, FR-4, D51, D76, E24, D113, D137, D138, DC-78, DC-79]
---

# Story 8.3: Instance name and certificate setup

As an operator holding the bootstrap token,
I want to set the instance name and a certificate trusted by the household's devices before any passkey exists,
So that every passkey is bound to the name members will keep using.

**Acceptance Criteria:**

**AC1 (FR-65, FR-4, D76)**
**Given** a redeemed bootstrap token
**When** the operator enters the instance name and chooses the certificate source
**Then** the choice is a certificate and key file delivered as a Gateway credential, or a reverse proxy that terminates TLS for the name

**AC2 (FR-65, D51)**
**Given** a configured name and certificate
**When** the wizard checks it from the wizard's browser
**Then** the certificate must validate there before any passkey enrollment page, for the instance admin or a member, is served
**And** a certificate that does not validate keeps the wizard on this step

**AC3 (FR-4, D76)**
**Given** the certificate validates
**When** the step completes
**Then** the wizard moves to the instance name and continues there

**AC4 (FR-65, D113)**
**Given** the certificate file option
**When** the certificate is within the alert lead time of its expiry (14 days, PRD assumption, operator-tunable in `vilicus.toml`)
**Then** an out-of-browser alert goes to the instance admin and every member

**AC5 (FR-65, E24)**
**Given** the reverse-proxy option
**When** it is chosen
**Then** the wizard states that the operator monitors certificate expiry and that the hybrid key exchange ends at the proxy
**And** the naming options it describes are those that passed E24: the three of FR-65 passed on desktop Chrome and Firefox with virtual authenticators (Story 1.4), and none is removed; Android, Safari, real authenticators and a real public CA are still to run (gate E24-1)

**AC6 (D138, D76, DC-79)**
**Given** the wizard before the instance name and its real certificate exist
**When** its routes are enumerated
**Then** no WebAuthn ceremony route is served, and the relying party of Story 7.6 AC9 accepts only the instance name, so a ceremony a browser runs on `localhost` or an IP address over the temporary certificate is refused server side
**And** once the real certificate is installed, the temporary IP-only certificate (Story 7.1 AC6) and its listener are destroyed: the listener's port refuses connections and the certificate is no longer stored; the bootstrap token (D32) and the printed fingerprint keep gating the wizard until then.

**AC7 (FR-65, E24)**
**Given** the instance name the operator enters
**When** the wizard checks it
**Then** it refuses an IP address as the instance name, even one with a valid certificate, because every browser refused WebAuthn on an IP origin and the Core takes no IP address as an instance name (D183) (Story 1.4, settled task 3), and the RP ID is the full instance name.

**AC8 (D137, FR-4, DC-78)**
**Given** the private-network naming option with an overlay address in 100.64.0.0/10
**When** no overlay interface has been named at the host
**Then** a peer on that address is refused by the wizard like any non-private peer (FR-4, Story 7.1 AC7) until the operator names the overlay interface at the host with `vilicus instance listen` (Story 11.2 AC5); the overlay's IPv6 unique local addresses are private already
**And** the option's text states, as PRD FR-65 does, that every household device joins the overlay network, that on Android the overlay client and the WireGuard tunnel of FR-86 compete for the single VPN slot, and that the operator names the overlay interface so its addresses count as private.

**AC9 (Story 7.1, D177)**
**Given** either certificate source of AC1 is chosen and validated
**When** the setup ends
**Then** the Core stores it, tells the Gateway (`Setup::certificate_installed`), and makes the empty file `/var/lib/vilicus/setup-ended`, on which `vilicus-gateway-setup.socket` has a condition: port 8444 is not opened again at any start of the target, nor for a moment before the Core answers
**And** at each of its starts the Core gives `Setup` what it stored, the end of the bootstrap (Story 8.2) too, and makes the file again if it is missing
**And** the VM gate shows port 8444 closed after a restart of the target and after the Gateway was killed. Until that file exists, a Gateway that starts again after the end ends the listener again.

**AC10 (D180, R118)**
**Given** the wizard before the operator confirms the instance name
**When** it asks for the name
**Then** it says that browsers will go to that name over HTTPS alone, on every port, for a year after each visit: the name has to be Vilicus's own, another service on it over plain HTTP is no longer reached, one over HTTPS on another port would get the session of each member who opens it (D183, R112), and an expired or lost certificate keeps the household out of the web client until a valid one is installed

**AC11 (D185)**
**Given** the wizard moves from the address of the host to the instance name (AC3)
**When** its page is opened at the name
**Then** it asks for a new setup code, which `vilicus bootstrap token` makes, and goes on where the setup was: the cookie of the setup is of the address and does not follow, and no secret is put into a URL, which the history of the browser keeps
**And** the page says so before it moves. Until the first passkey is stored, the routes of the setup are served at the instance name as well (`Route::of_setup`), and at no other place once port 8444 is closed

**AC12 (D185)**
**Given** a browser that has the setup
**When** it does a step
**Then** the step asks `Bootstrap::hold` for the setup, checks `Hold::stands` in the job of `core.db` that stores what it did, and prolongs the setup by `SESSION_IDLE`, within `SESSION_LIFETIME`; before this story it ends 15 minutes after the code was typed
**And** a step that is only looked at prolongs nothing

**Dependencies:**
- Story 8.2 (bootstrap token)
- Story 8.1 (notification stage for expiry alerts)
- Story 7.1 (temporary certificate and private interfaces)
- Story 7.6 (relying party checks)

**References:**
- `doc/prd.md` FR-4, FR-65, DC-78, DC-79
- `doc/architecture-spine.md` AD-52, AD-22
- `doc/architecture.md` sections 7.1, 15
- `doc/decisions.md` D27, D51, D76, D113, D137, D138
- `doc/research-notes.md` E24
- `doc/stories/story-1.4-e24-passkeys-and-pwa-with-each-naming-option.md` (matrix, findings 1 to 6, open decision tasks settled)
- `doc/qa/gates/1.4-e24-passkeys-and-pwa-with-each-naming-option.yml` (E24-1, E24-3)

## Implementation Notes

| Where | What |
|---|---|
| `vilicus-core`, `bootstrap/name` | The steps: the choice, the mark, the name, the end of the page at the address, and the way back |
| `vilicus-core`, `bootstrap` | A step holds the setup and prolongs it; a mark is of its session |
| `vilicus-core`, `gateway` | What the Gateway says it has for the name, for the page and for the alert of AC4: `Setup::watch` says what is new of the end of the certificate, and `GatewayService::watch_the_end` raises and ends the alert |
| `vilicus-storage`, `core_db` | The choice, beside the name |
| `vilicus-gateway`, `certificate` | What is wrong with the pair the unit was given |
| `vilicus-gateway`, `http`, `api`, `pages`, `server` | The mark under the chosen name, the setup at the name, the policy of its page, and HTTPS alone from the end of the bootstrap on |
| `vilicus`, `cli/bootstrap` | `vilicus bootstrap restart`, and the name in `vilicus status` |
| `web/`, `setup-name`, `setup-check`, `setup-policy` | The two pages of this step |
| `ci/vm/gates/bootstrap.sh` | The gate `package-setup-is-opened-with-a-code`, which now goes on to the name, a proxy and the way back |

**What the next stories connect:**

| Story | What it needs |
|---|---|
| 8.4 | The page at the name says `setup.open` where the first administrator comes next. The routes of the setup are there until `Bootstrap` ended. The open point on `X-Forwarded-For` there comes from the review of this story |
| 11.2 | `vilicus instance listen`, which the page names for a private network |

## Deviations

- **AC4, "every member":** every adult, which until epic 9 is everybody who has a passkey (D188, point 5). An alert goes out once somebody has a destination, which Stories 8.4 and 9.1 set; until then it waits in the queue and is in the log of the Core.
- **AC2, "the certificate must validate":** it is the browser that says so, by reaching the name. One in which somebody went past a warning for that name says it of a wrong certificate too (R132).
- **AC9, "either certificate source is validated":** the end is the end of this step, not of the whole setup, which goes on at the name.
- **D177 and D180 are amended:** the setup listener stays beside a reverse proxy, a pair that cannot be served is borne while the setup is pending, and no answer holds a browser to HTTPS before the bootstrap ended.
- **D185 is amended:** the Core makes no code by itself once the instance has its name. After a restart, root makes one.

## Choices made without the owner

All are in D186, Proposed. Those that somebody could want otherwise:

| Choice | Instead of | Why |
|---|---|---|
| The browser fetches a mark at the name | The operator opens the name and says that it worked | A click proves nothing, and a wrong name is bound to every passkey |
| The setup listener stays beside a proxy | The setup goes through the proxy from the start | A proxy that was set up first left no setup page (R130) |
| A file with the certificate alone is refused | It is served, and some devices refuse it | Browsers on a desktop often fill the gap, and others do not |
| An authority that vouches for itself is a warning | A refusal | It is one of the three ways of FR-65 |
| `vilicus bootstrap restart` | A purge | The audit log and the keys stay |
| Refused steps are not recorded | An entry each | Whoever has no session could fill the log |

## Open points

- **AC4, a way back to a reverse proxy:** an alert that was raised for a certificate in a file stays as not over when the operator then changes to a proxy, since no later end is told. It says when that certificate ends, which stays true.
- **AC4, a Gateway that lies** can end the alert with an end far away, or raise one for each end that it makes up. It can keep the household out in any case; D188 bounds what is pushed.
- The naming options are those of E24; Android, Safari, real authenticators and a real public CA are still to run (E24-1).
- Where a browser other than Chrome and Firefox shows a fingerprint is not on the page: it was not looked at.
- An instance on a private network with addresses in 100.64.0.0/10 is not reached before Story 11.2, which the page says.

## Decision

D186, **Proposed**. New risks R132 to R137, of which R136 is withdrawn, new threats T136 to T141. R130 is closed by it, if it is accepted.
