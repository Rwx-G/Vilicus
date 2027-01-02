---
title: 'Kill switch and resume'
epic: 10
story: 9
status: done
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
- **A plugin that is removed by itself**: `Tokens::goes_on` knows the kill switch, a revocation and a suspension, and not that one instance was stopped. A call of it that waits for its turn is still done, where its state is refused (`StateRefused::Removed`). No story of V0.1 removes a plugin; the note is in Story 10.13, under its removal.
- **An instance with egress** does not exist. The story that gives it rules at the proxy takes them away as it is cut off (Story 10.11).
- **In the client**: the pages that finish something (a new destination, another recovery code) have no change stream, so the notice is there from when they open or not at all; a session that waits for a passkey is not told that everything is stopped already; when the connection goes while the page looks again, "not available" takes the place of the open question and of the command; a request of the page that the kill switch overtook is refused and sent again, and the member reads the refusal in their view of the audit log as `request.replayed`; before there is an adult, the administrator is told that an adult resumes, as if there were one.
- **The reference host** (AC3): the time was taken in the build container. Story 14.1 takes it there.

## Result

Tests without a place are in `crates/vilicus-core/src/passkeys/access/tests/kill_switch.rs`.

| Criterion | Result | Shown by |
|---|---|---|
| AC1 | Pass | `a_member_stops_everything_and_an_adult_resumes`, `the_instance_admin_triggers_and_does_not_resume`, `root_stops_everything_at_the_host`, which look at the entry and the alert too; the command: `root_stops_everything_without_a_question` and `what_is_told_is_what_became_of_it` (`crates/vilicus/src/cli/killswitch_tests.rs`); in the browsers, the tests of Story 10.9 in `client.test.mjs` and `passkeys.test.mjs`, and that of Story 11.8 in `setup.test.mjs` for the instance admin |
| AC2 | Pass | `no_assistant_and_no_plugin_reaches_the_kill_switch` (`pipeline/tests.rs`) |
| AC3 | Pass in the build container | `every_token_ends_within_the_time_of_fr_30`: of a release build, 500 tokens ended and the answer came in 13.3 ms from the web and in 10.0 ms from the host. The reference host is open (Story 14.1) |
| AC4, instances and windows | Pass | `the_kill_switch_stops_every_instance_and_bars_the_next`, `the_kill_switch_cuts_off_while_a_change_is_under_way`, `an_instance_that_is_being_started_does_not_outlive_the_kill_switch` (`instances/tests.rs`); `everybody_is_locked_and_unlocks_again`, `an_unlock_that_was_under_way_opens_nothing` (`unlocking/stopped.rs`); `nothing_is_read_or_stored_once_the_kill_switch_was_triggered` (`plugin_state/tests.rs`); in the VM, the gate `testbed-instances` |
| AC4, requests that wait | Not done: there is no queue before Story 10.6 | None |
| AC5 | Pass | The first one of AC1, `a_resume_is_of_the_time_that_was_shown`, `who_is_being_recovered_does_not_resume`, `a_trigger_beside_a_resume_is_never_lost`; in the browsers, `Story 10.9: a member stops everything from a session of their own, and resumes with their passkey`; in the VM, the gate `package-setup-makes-the-administrator` |
| AC6 | Not done: there is no detector before Story 10.8 | None |
| It holds over a restart, and where something fails | Pass | `it_holds_over_a_restart`, `everything_stops_without_core_db`, `everything_stops_before_the_file_answers`, `everything_stops_while_the_audit_log_takes_nothing` |
| `vilicus status` says that it holds (added after the story was closed) | Pass | `the_status_says_that_it_holds`; `what_waits_in_core_db_is_told` (`sockets/admin/tests/health.rs`); `a_kill_switch_that_holds_is_told_with_the_way_back` (`crates/vilicus/src/cli/status_tests.rs`); in the VM, the gate `package-setup-makes-the-administrator` |
| A browser is paired while it holds (Story 9.7) | Pass | `a_browser_is_paired_while_the_kill_switch_holds` (`unlocking/pairing.rs`) |

**What ran on `d9bbef65`, with the epic up to Story 9.7 merged:** clippy of the workspace; all tests of `vilicus-proto`, `vilicus-gateway`, `vilicus` and the fuzz crate; the tests of `vilicus-core` and `vilicus-storage` for what the merged stories share; the check of the web client; the browser tests of the setup in the current Chrome and Firefox. All passed.

**Before that merge, on `923bf5ef`:** the browser tests of the client and of the passkeys in both browsers, the checks of `ci/`, and the gates `package-setup-makes-the-administrator` and `testbed-instances` in the VM. All passed. The time of AC3 and the comparison with `webauthn-rs` were taken on `4e8e02a8`.

**Mutations, on `ff032b49` and then with the tests of `5f04d28e`:** 42 places of the Core were changed, one at a time, and each makes a test fail. The first run left five that none held, which have four new tests: `what_was_triggered_has_an_entry_of_the_emergency_set`, `one_that_is_not_stored_is_shown_as_that`, `it_is_shown_while_a_read_does_not_end` and `a_start_that_comes_before_the_cut_has_another_process` (`instances/tests.rs`). One more, a start that waits for systemd, left its test hanging, which has a limit now.

**Under load, on `3dc18339`:** 43 tests of `vilicus-core`, those of the kill switch and of what ends with it, ran 100 times each, eight at once beside four loops that keep the processors busy. None failed.

**`vilicus status`, on `e7231b64`:** clippy of the workspace, all tests of `vilicus-proto`, `vilicus-core`, `vilicus` and the fuzz crate, the checks of `ci/`, and the gate `package-setup-makes-the-administrator` with the steps of Story 9.7 and of this one together. All passed. Five mutations of it were caught.

**What did not run:** the whole tests of the workspace in one run; the previous versions of the browsers.
