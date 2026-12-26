---
title: 'Instance admin passkey, destination and backup secret'
epic: 8
story: 4
status: draft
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

This catches a Gateway that was compromised as the passkey was made and is honest after its restart. It does not catch one that is taken over again after the restart, nor a Gateway whose program itself is false: for those only a way that does not pass through the Gateway helps, which is for after V0.1 (D185). That a compromise does not outlive the process rests on the unit of the Gateway, which has no writable directory and executes nothing outside `/usr`; the story tests it.

**AC12 (D184, D185)**
**Given** the browser that creates the passkey of AC1
**When** the passkey is stored
**Then** the key of this browser is stored with it, as a device of the instance admin, in the transaction that ends the setup: either both are there and the setup is over, or neither is and the setup goes on
**And** the browser signs the key for this registration (its id is the context of `possession_bytes`), and a key whose proof does not verify refuses the whole registration
**And** a test loses the connection, and another refuses the device key, at that moment: the operator can sign in, or still has the setup

Without a paired device a passkey opens no session (Story 7.7). `Access::finish_first_registration` stores the passkey alone and ends the setup, and `Access::register_device` is another call with a transaction of its own: called after it, a lost connection leaves an instance that nobody can sign in to and whose setup is over. The first of the two therefore has to take the device key as well.

The key stays in the storage of the page's origin, port included. The passkey is thus created at the address where the admin will sign in, `https://<name>`; on another port, in another browser or after a private window the browser is not paired (R122), and pairing it is Story 9.7.

**Open (R137, from the review of Story 8.3):** behind a proxy the setup is at the instance name for whoever the proxy lets in. Until the bootstrap ended, the Gateway could refuse a client of which the proxy says, by the last address of `X-Forwarded-For`, that it is public, as a listener without a proxy does (D177). The header would be believed only from the proxy that the operator chose, and only to refuse, never to let somebody in. The refusal has to say why, since the router of some homes shows their public address to their own devices, and `packaging/README.md` how each proxy sends the header. To decide here, before the setup at the name leads to an administrator.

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
