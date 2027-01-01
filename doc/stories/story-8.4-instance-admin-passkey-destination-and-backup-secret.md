---
title: 'Instance admin passkey, destination and backup secret'
epic: 8
story: 4
status: done
author: Rwx-G
created: 2026-10-16
implements: [FR-4, FR-5, FR-53, FR-56, AD-52, D76, D101, D105, UJ-1, FR-50, D128, D135]
---

# Story 8.4: Instance admin passkey, destination and backup secret

As an operator,
I want to create the instance admin on the instance name, confirm its alert destination and receive the backup secret and admin recovery code,
So that the instance has an administrator, a way to be alerted, and backups that can later be restored.

**Acceptance Criteria:**

**AC1 (FR-4, AD-52, UJ-1)**
**Given** the instance name and certificate are set
**When** the operator creates the instance admin's passkey on the instance name
**Then** the passkey is registered and every remaining step runs on admin-authenticated setup routes

**AC2 (FR-4, D76)**
**Given** the instance admin's passkey exists
**When** any wizard route is requested, including after a restart of the Core
**Then** it returns not found

**AC3 (FR-56, D105, D135)**
**Given** the admin is authenticated on a setup route
**When** the admin configures an out-of-browser destination
**Then** the step completes only after a test notification sent to it is confirmed by the receipt check of Story 8.1 AC4 (D188: the reference of the notification, typed in the client; the push payload carries no token, D135)

**And** before it, the step asks whether the server is at home: if so, the admin names it as a private destination, with the element, the step-up and the alert of Story 11.7 and no exception for the setup; the page says that no adult is there yet to be told, so the alert goes to the admin (D189, points 2 and 7)

**AC4 (FR-53, AD-52)**
**Given** the destination is confirmed
**When** the backup secret step runs
**Then** the Core generates a secret of at least 128 bits (Story 4.8) and shows it once, never letting it be chosen, and stores only the backup public key

**AC5 (FR-5, D101)**
**Given** bootstrap reaches the admin recovery code
**When** the code is generated
**Then** it is printed on the host console only, never sent to the browser, and stored only as an Argon2id hash, computed through the one Argon2id limiter of Story 4.4 AC6 (D128)

**AC6 (FR-4, UJ-1)**
**Given** every admin step is done
**When** the setup finishes
**Then** the wizard offers the first member enrollment, and each step is audited

**AC7 (FR-56, FR-50)**
**Given** an instance admin after bootstrap
**When** they change their out-of-browser destination in the instance admin web
**Then** a step-up bound to that change is required, then a test notification sent to the new destination must be confirmed by the receipt check of Story 8.1 AC4 before it replaces the old one (D135)

**AC8 (D183)**
**Given** an instance admin who has one passkey alone
**When** the setup finishes, and later in the instance admin web
**Then** a second passkey on another authenticator is proposed, saying that the admin recovery code is otherwise the only way back

**AC9 (D185)**
**Given** the browser that has the setup
**When** it creates the passkey of AC1
**Then** the route calls `Access::begin_first_registration` and `Access::finish_first_registration`, and no other call: they store it only for that browser, only while it has the setup, and only when the instance has no passkey, and end the setup themselves
**And** `wrappers.db` is not made before that passkey is stored: the Core takes an instance with that file for one that is set up, and closes the setup for good

**AC10 (D185, R131)**
**Given** the passkey of AC1 is stored
**When** the setup goes on
**Then** the admin recovery code of AC5 comes before the destination and the backup secret: until it is printed, an operator who loses that passkey has no way back but a new instance

**AC11 (D185, R131)**
**Given** the passkey of AC1 is stored
**When** the setup goes on
**Then** the Gateway is started again before any other step, and the operator signs in through it with the passkey they just made; no other step is offered before that sign-in succeeded
**And** `vilicus status` shows how many passkeys administrators have, when each was registered, and when one was last used to sign in, in the time of the host with its zone; the page asks the operator to compare it with what they did
**And** a sign-in that fails, a second passkey, or no sign-in at that moment is told as a sign that somebody else made themselves the administrator, with what to do: purge the instance and set it up again, since the backup secret was not shown yet or is not to be trusted
**And** a test registers another passkey in the place of the operator's: the operator's sign-in fails, and `vilicus status` shows no sign-in

This catches a Gateway that was compromised as the passkey was made, is honest after its restart and left nothing in the operator's browser. It does not catch one that did: a page that is still open, a service worker or a page in the cache can show the number of another session. The command has every tab closed, the honest Gateway ends a worker when the browser asks for its script, which it may not do for a day if the cache keeps that script, and the document names the digests of its files, which makes that narrower and does not close it (R157; open in D190). Nor does it catch one that is taken over again after the restart, or a Gateway whose program itself is false: for those only a way that does not pass through the Gateway helps, which is for after V0.1 (D185). That a compromise does not outlive the process rests on the unit of the Gateway, which has no writable directory and executes nothing outside `/usr`; the story tests it.

**AC12 (D184, D185)**
**Given** the browser that creates the passkey of AC1
**When** the passkey is stored
**Then** the key of this browser is stored with it, as a device of the instance admin, in the transaction that ends the setup: either both are there and the setup is over, or neither is and the setup goes on
**And** the browser signs the key for this registration (its id is the context of `possession_bytes`), and a key whose proof does not verify refuses the whole registration
**And** a test loses the connection, and another refuses the device key, at that moment: the operator can sign in, or still has the setup

Without a paired device a passkey opens no session (Story 7.7). `Access::finish_first_registration` stores the passkey alone and ends the setup, and `Access::register_device` is another call with a transaction of its own: called after it, a lost connection leaves an instance that nobody can sign in to and whose setup is over. The first of the two therefore has to take the device key as well.

The key stays in the storage of the page's origin, port included. The passkey is thus created at the address where the admin will sign in, `https://<name>`; on another port, in another browser or after a private window the browser is not paired (R122), and pairing it is Story 9.7.

**Settled (R137, from the review of Story 8.3; D190, point 8, Proposed):** until the bootstrap ended, the Gateway refuses a client whose last address in `X-Forwarded-For` is public, behind the proxy that the operator chose. The header is believed only to refuse, never to let somebody in, and the refusal says why. A proxy that passes on the header of its client can be lied to, so this stops a mistake and proves nothing. Without the header everybody is served as before, the setup code is asked for, and the page says that the proxy does not say who comes. `packaging/README.md` says how nginx and Caddy send it.

**Dependencies:**
- Story 8.3 (instance name and certificate)
- Story 7.6 (passkey registration)
- Story 7.7 (the key of a paired browser)
- Story 4.8 (backup key pair)
- Story 11.7 (`Access::recipient` and `Access::destinations` of the Core, to test and confirm a destination; private destinations: `<vilicus-private-destinations>` of `web/src/private-destinations.ts` has no page yet; the page of the instance admin of this story shows it)

**References:**
- `doc/prd.md` FR-4, FR-5, FR-53, FR-56, UJ-1
- `doc/architecture-spine.md` AD-31, AD-52
- `doc/architecture.md` section 7.1
- `doc/decisions.md` D76, D101, D105, D106, D128, D135, D184 (no session without a paired device: the browser of the instance admin is registered with the passkey, AC12), D188 (`Stage::test` and `Stage::confirm` of the Core)

## The order, and what the operator has when something fails (AC10)

Code, name and check (Stories 8.2 and 8.3); passkey; `vilicus bootstrap finish`, which starts the Gateway again, has the operator sign in and makes the admin recovery code; destination; backup secret; the offer of the first member. The table for the operator is in `packaging/README.md`, "The administrator". Each row that the Core decides has a test:

| What failed | What there is then | How it goes on | Test |
|---|---|---|---|
| Before the passkey is stored | No administrator, and the setup | Another code | `tests/first.rs`: a device key that does not verify, a session that is over, and a store that fails leave the setup |
| The answer, after it was stored | The administrator, with a device | They sign in | `web/browser/setup.test.mjs` cuts the answer |
| The passkey is lost before the recovery code | An instance nobody can sign in to | A new one. `vilicus status` and the command say it with the commands | `cli/finish_tests.rs` |
| Another passkey was stored | An instance of somebody else | The operator's sign-in fails, no code is made, a new instance | `tests/finishing.rs`, `cli/finish_tests.rs` |
| `finish` is cut short, or the Core ends | No code | The same command, which makes another code | `tests/finishing.rs`; the gate of the VM |
| The last answer of `finish` is an error or is lost | The code is good, or not | The command says that it is good, that the paper opens nothing, or that `vilicus status` tells | `cli/finish_tests.rs` |
| `core.db` is lost, or an older one is put back | An instance whose setup ended, without an administrator | A copy from after the setup, or a new instance; `vilicus status` and the command say it | `cli/finish_tests.rs`, `cli/bootstrap.rs` |
| A second `finish` at once | The first one goes on | It is refused, and says why | `cli/finish_tests.rs` |
| The browser, at the destination or the backup secret | What is done stays done | The next sign-in goes on at the open step | `tests/finishing.rs`, `web/browser/setup.test.mjs` |
| The test notification does not arrive | No destination | Another test or server | `tests/finishing.rs`, `web/browser/setup.test.mjs` |

## Implementation Notes

| Where | What |
|---|---|
| `vilicus-storage`, `core_db` | One row for the instance admin: who, since when, the hash of the code, the confirmed destination, the backup key. It takes the place of the table `instance_admin` that Story 11.7 had made, and `CoreTables::instance_admin` reads it |
| `vilicus-crypto` | The admin recovery code and its hash |
| `vilicus-core`, `passkeys/access` | The passkey with the device key, in the transaction that ends the bootstrap |
| `vilicus-core`, `passkeys/access/finishing` | The steps after it: the number, the code, the destination, the backup secret |
| `vilicus`, `cli/finish` | `vilicus bootstrap finish`, and what `vilicus status` says from the passkey on |
| `vilicus-gateway` | The routes, and who comes through the proxy |
| `web/`, `setup-admin`, `setup-destination`, `setup-secret`, `session` | The pages |
| `ci/vm/gates/administrator.sh` | The gate `package-setup-makes-the-administrator`: the whole setup on the shipped package, with the shipped push stage of the Core and the shipped egress proxy to a push server at home |

`NotSent` has one text that names each cause that is likely, since the Core does not say which one it was. The page asks by itself whether the push server is at home, and then leads to naming it first.

**What the next stories connect:**

| Story | What it needs |
|---|---|
| 8.5 | `AdministratorRow::recovery_code` holds the hash. A code that was lost after the setup is replaced there: `vilicus bootstrap finish` makes one only while there is none |
| 9.1 | `SetupStep::FirstMember` is what the session of the admin is told once all is done. The page then says that the instance is set up, where the enrollment is to be offered |
| 9.9 | The second passkey (AC8): the page proposes it in words. `Access::test_destination` and `Access::keep_destination` serve the instance admin alone, and the elements of the page can be used again for a member |
| 12.2 | `AdministratorRow::backup_key` is the public key that backups are sealed to |

## Deviations

- **AC6:** the enrollment of the first member is Story 9.1. The page says that the instance is set up and what comes next, and has no button for it.
- **AC8:** the second passkey is proposed here and added on the page of the account (Story 9.9).
- **AC5, "on the host console":** it is the terminal of root. Over SSH that is a window of the device the operator sits at (R158).
- **AC7:** the old destination is not told that it is over: Story 9.9, AC5 asks that for a member, and it is to do it for both.
- **AC11:** no right is new. The command, which is root, has systemd start the Gateway again. The Core and the units helper have no part in it.
- **The gate in the VM** plays the browser and the passkey in software. The real browsers, with virtual authenticators, are in `web/browser`, against the testbed. No real authenticator or phone was tried.

## Choices made without the owner

All are in D190, Proposed, each with what it gives up.

## Decision

D190, **Proposed**. New risks R156 to R161, new threats T160 to T165.
