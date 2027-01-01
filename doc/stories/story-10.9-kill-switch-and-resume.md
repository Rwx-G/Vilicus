---
title: 'Kill switch and resume'
epic: 10
story: 9
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-30, FR-12, FR-3, I10, I12, AD-11, D31, D86, D101]
---

# Story 10.9: Kill switch and resume

As an adult,
I want a kill switch I can pull from any web session or from the host,
So that I can stop every assistant and plugin activity at once when something looks wrong.

**Acceptance Criteria:**

**AC1 (FR-30, D101)**
**Given** an authenticated member web session, an instance admin web session, or root at the host
**When** the human triggers the kill switch, or root runs `vilicus killswitch`
**Then** the kill switch takes effect without a passphrase
**And** it is audited and every adult is notified

**AC2 (I10, D31)**
**Given** a tainted AI session
**When** it tries to trigger the kill switch through any path
**Then** it is refused, and only a human can trigger it (tested per trigger source)

**AC3 (I12, AD-11)**
**Given** outstanding capability tokens on the reference host
**When** the kill switch is triggered from the web and, separately, from `vilicus killswitch`
**Then** every outstanding token fails within 5 seconds on both paths (timing test)

**AC4 (FR-30, AD-11, FR-12)**
**Given** the kill switch has fired
**When** the Core applies it
**Then** pending elevated requests from token principals are cancelled, AI processes and plugins that declare a network effect are suspended, and unlock windows end (`doc/architecture.md` section 9.6)
**And** approving a request whose task no longer exists is refused

**AC5 (FR-30)**
**Given** the kill switch is active
**When** an adult resumes
**Then** resuming requires a passkey step-up bound to the resume action, and it is audited

**AC6 (D86)**
**Given** a Core detector suspending a task
**When** it fires
**Then** it does not trigger the kill switch

**Dependencies:**
- Story 11.8 (AC3): the control of the instance admin has its place in the web of the instance admin, beside the links to their pages, and a test that it runs as for any human web session
- Story 10.2: `Tokens::revoke` and `revoke_all_of` exist; the kill switch adds a call that revokes all and bars new ones until the resume, under the same lock
- Story 10.8 (caps and detectors)
- Story 10.3: `Tokens::revoke_all_of` also ends the tasks of a member, so that none gets another token (`NotIssued::TaskOver`); the switch does the same for all

**References:**
- `doc/prd.md` FR-3, FR-12, FR-30
- `doc/architecture-spine.md` AD-11
- `doc/architecture.md` section 9.6
- `doc/ai-safety.md` P8, I10, I12
- `doc/capability-matrix.md` section 1 (trigger the kill switch, resume)
- `doc/decisions.md` D31, D86, D101
- `doc/decisions.md` D218 (the choices of this story)

## What was built

- The kill switch is state of the tokens (`crates/vilicus-core/src/tokens.rs`): one lock bars new tokens and instances and ends those there are. `passkeys/access/kill_switch.rs` has the order, what is stored and the resume, and `core.db` a table for it. The instances hear of it and are cut off and stopped (`instances.rs`).
- Three routes of the client API, `vilicus killswitch` on the administration socket, and two alerts to every adult. In the client, a button with one question at the top of the first page of every member and of the instance admin (`web/src/stop-everything.ts`), and a notice above the page of whoever is signed in while it holds, from which an adult resumes (`web/src/kill-switch.ts`).
- The same button is below the member list of the instance admin (AC3 of Story 11.8). The list hears of the locks of the kill switch, since every page then reads everything again.
- The request waits for nothing else: the browser sends it past the turn of its tabs (`atOnce` in `web/src/device.ts`), and the Gateway has places for it alone (`STOPS_AT_ONCE`).
- A call that waited for its turn asks for its task again on the thread of the file (`pipeline.rs`), so nothing is written for a task that is over, also when its member unlocked again. A request of a plugin for its state (Story 10.13) asks twice as well (`plugin_state.rs`).
- `Tokens::goes_on` says whether a task is still there, for the requests that wait (Story 10.6).

## What is not there yet

- **Requests that wait** (AC4): there is no queue before Story 10.6, which cancels them and refuses an approval whose task is over.
- **Detectors** (AC6): the first one comes with Story 10.8, and its test with it.
- **Every plugin is stopped**, since no manifest says which has a network effect (R277). None is exempt: the plugin that mails home alerts does not exist.
- **`vilicus status`** does not say that the kill switch holds. The pages and the alert do.
- **A plugin that is removed by itself**: `Tokens::goes_on` knows the kill switch, a revocation and a suspension, and not that one instance was stopped. A call of it that waits for its turn is still done, where its state is refused (`StateRefused::Removed`). No story of V0.1 removes a plugin; the note is in Story 10.13, under its removal.
- **An instance with egress** does not exist. The story that gives it rules at the proxy takes them away as it is cut off (Story 10.11).
- **In the client**: the pages that finish something (a new destination, another recovery code) have no change stream, so the notice is there from when they open or not at all; a session that waits for a passkey is not told that everything is stopped already; when the connection goes while the page looks again, "not available" takes the place of the open question and of the command; a request of the page that the kill switch overtook is refused and sent again, and the member reads the refusal in their view of the audit log as `request.replayed`; before there is an adult, the administrator is told that an adult resumes, as if there were one.
- **The reference host** (AC3): the time was taken in the build container. Story 14.1 takes it there.
