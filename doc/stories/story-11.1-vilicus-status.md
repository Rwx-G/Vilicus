---
title: 'vilicus status'
epic: 11
story: 1
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-3, FR-4, AD-17, AD-55]
---

# Story 11.1: vilicus status

As an operator,
I want `vilicus status` to report the health of the instance without unlocking anything,
So that I can see at the host whether services, members, migrations, the audit chain and notifications are in order.

**Acceptance Criteria:**

**AC1 (FR-3, AD-55)**
**Given** an installed instance with the Core, Gateway, audit writer and egress proxy running
**When** root runs `vilicus status`
**Then** the command reports the health of each service through the admin socket
**And** it needs no member passphrase and unlocks nothing

**AC2 (FR-3)**
**Given** two members, one unlocked and one locked
**When** root runs `vilicus status`
**Then** each member is listed as locked or unlocked, with suspension shown where it applies
**And** no record content, partition data or key material appears in the output

**AC3 (FR-3, AD-17)**
**Given** a module file with a failed migration and another with a pending one, and an audit chain whose last verification found a broken entry
**When** root runs `vilicus status`
**Then** the pending and failed migrations are listed per file
**And** the audit chain state from `vilicus audit verify` is shown

**AC4 (FR-3)**
**Given** a member whose out-of-browser destination failed the last delivery, and an egress proxy that failed three consecutive health checks
**When** root runs `vilicus status`
**Then** the notification delivery failure is reported for that member without the alert content
**And** the egress proxy is reported as unhealthy

**AC5 (FR-4)**
**Given** a fresh install where bootstrap has not completed
**When** root runs `vilicus status`
**Then** the current bootstrap token and the temporary certificate fingerprint are shown
**And** once bootstrap completes neither is shown again

**AC6 (FR-3)**
**Given** any invocation of `vilicus status`, successful or not
**When** it finishes
**Then** an audit entry records the command and its outcome

**AC7 (Story 6.4) (D174, R79)**
**Given** an instance whose Core and audit writer run
**When** a week passed since the last check of the audit chain, whoever asked for it
**Then** the chain is checked without anyone asking, and also after the host was off when the check was due
**And** a chain that is broken alerts every adult and the instance admin, once until it is whole again or another log began, and so does a check that could not run for two weeks
**And** the status gives the date and the result of the last check, says when that result is from before the log was lost, and whether the log takes entries now

**Open and limits:**
- AC2: a member is told as suspended once somebody can be, which is Story 9.10; until then nobody is. Names are shown at a terminal alone, and counts elsewhere (D195).
- An instance whose setup waits for the first member is told as that, with 5; so are an enrollment that was cut as it was stored and cannot be settled, and files with a household that `core.db` does not know (D193, D195).
- AC1: the health of the Gateway is what it says itself every few seconds, and not only what systemd has of it (D195, R208). The certificate of the instance has a section of its own.
- AC5: the setup code is shown at a terminal alone (D195). Elsewhere the status says that a code waits, and `vilicus bootstrap token` gives a script one.
- AC6: a call that does not reach the Core leaves no entry, since only the Core appends (R188). While neither the audit log nor the spool takes one, the status is answered without it and says so (R187).
- That nobody can unlock (`wrappers.db` missing, refused, or older than `core.db` knows) stands first and ends with 5, as everything but the audit log does (R207).
- A `core.db` that an unlock found behind `wrappers.db`, or could not compare with it, is told for two weeks. To tell it until root acknowledges it, as a log that lost its end, was declined by the owner (D195, point 18).
- Of the secret of the host (Story 12.7) the status tells what is wrong and what it could not look at, with 5, and an untried systemd in a section alone, with 0 (D195, point 21).
- Of the remote audit sink (Story 11.6) the status says whether it takes the records and since when it does not, without its address. A log that is not what the sink was sent ends it with 3, also when the chain is whole, and the weekly check does not take that back.

**Results (2026-12-31, on `e7b5e831`):**

| Criterion | Result | What fails without it |
|---|---|---|
| AC1 | **Pass** | `how_the_instance_is_reaches_the_cli`, `what_does_not_run_is_told`, `the_core_hears_nothing_while_a_loop_hangs`, `systemd_is_told_while_the_loops_answer`; `bootstrap.sh` with a Core and an audit writer that hang |
| AC2 | **Pass**, but for the suspension, which nobody can have before Story 9.10 | `root_reads_who_the_members_are`, `the_members_are_named_at_a_terminal_alone`; `administrator.sh` with the first member, unlocked and locked |
| AC3 | **Pass** | `the_files_that_cannot_be_used_are_told`, `a_broken_chain_is_the_worst`, `the_last_check_is_told_with_what_came_after_it` |
| AC4 | **Pass** | `a_member_without_a_destination_is_told_after_a_day`, `root_reads_who_the_members_are`, `a_few_failures_of_the_proxy_are_counted_alone` |
| AC5 | **Pass** | `the_setup_code_is_told_at_a_terminal_alone`, `the_setup_code_is_shown_when_the_core_gave_it`; `bootstrap.sh` |
| AC6 | **Pass**, but for a call that does not reach the Core and one whose entry nothing takes (see "Open and limits") | `it_is_answered_when_the_audit_log_takes_nothing`, `it_is_answered_without_core_db` |
| AC7 | **Pass** | `the_chain_is_checked_once_a_week`, `a_week_counts_from_the_last_check_and_over_a_stop`, `a_broken_chain_is_told_once_until_it_is_whole`, `a_chain_that_is_not_checked_for_two_weeks_is_told_once` |
| The secret of the host (Story 12.7) under the same rule | **Pass** | `the_secret_of_the_host_is_told_as_it_is`, `what_could_not_be_looked_at_is_told_as_that`; `host_secret.sh`, which asks for the status 5 |

- The tests of the workspace, clippy and the checks of the CI pass, and so do `run.sh` and `external.sh` of `web/browser/`, whole.
- Each test of this story that waits for something passed 100 times of 100 under load.
- Every gate of `ci/release_gates.toml` passed on the release build in a guest with a TPM, and every gate marked `without_tpm` in one without.

**Dependencies:**
- Story 6.4 (audit chain state)
- Story 8.1 (notification delivery failures)
- Story 3.7 (migration states per file)

**References:**
- `doc/prd.md` FR-3, FR-4
- `doc/architecture-spine.md` AD-17, AD-55
- `doc/architecture.md` section 17 (egress proxy health)
