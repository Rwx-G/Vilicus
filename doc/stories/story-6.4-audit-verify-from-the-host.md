---
title: 'Audit verify from the host'
epic: 6
story: 4
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-31, FR-3]
---

# Story 6.4: Audit verify from the host

As an operator,
I want to verify the audit chain from the host and learn where it was broken,
So that tampering by anything short of root is found and located.

**Acceptance Criteria:**

**AC1 (FR-31, FR-3)**
**Given** an intact chain
**When** root runs `vilicus audit verify`
**Then** the command reports the chain intact with its entry count and head hash, needs no member passphrase and unlocks nothing
**And** it talks to the audit writer through its root-only admin socket

**AC2 (FR-31)**
**Given** a chain where one entry's content was modified, a hash was replaced, or an entry was deleted (three separate tests)
**When** `vilicus audit verify` runs
**Then** it reports the earliest broken entry by sequence number and exits with a non-zero status

**AC3 (FR-31)**
**Given** a verification run
**When** it finishes
**Then** its result (intact, or the earliest broken entry) is stored so the Core can report the audit chain state
**And** the run itself is audited

**Dependencies:**
- Story 6.2 (append path and CLI audit)

**References:**
- `doc/prd.md` FR-3, FR-31
- `doc/architecture-spine.md` AD-17, AD-55
- `doc/architecture.md` section 14

## Implementation Notes

**The way of a check.** The CLI asks the audit writer, over its administration socket, for one step after the other (`AuditAdminRequest::Check`). When the writer has a result, the CLI tells the Core over the Core's administration socket (`AdminRequest::AuditChecked`), which keeps it and records the run. `AdminClient` serves both sockets now: whom it asks (`Server`) decides the path, the unit it verifies before it sends a byte, and the protocol.

**The check itself** is `check_audit` in `vilicus-storage`: a read-only connection of its own, the version and the schema first, then the rows in order of their number, from below the first one there may be, so that a row put before the opening is met. One row is in memory at a time, and no part of a row longer than 1 MiB is brought into it. For each: its number, its hash after the one before it, then whether it decodes as a record of its place under the id of its row (`vilicus-audit`, `is_record`).

**Why its own connection.** SQLCipher leaves a connection unusable once it refused a page. A first version read through the connection of the open log: a test with a damaged page in the middle showed that nothing was recorded after the check.

**Steps.** The writer holds its store for 50 ms and the record it is at, then leaves it for 1 ms to whoever waits (`in_turns`); after 2 seconds it answers with the place it reached. Both bounds are in `vilicus-proto`, where `vilicus-core` holds them against the waits of the CLI and of the Core as it is built. It keeps nothing between two steps, so nothing is left over when the CLI is killed, and it looks again at the place it is given. Questions of root wait for each other, so that a check never has both threads that wait for the disk.

**A concurrent append.** What is added before the check reaches the end is checked too; what comes after is not in the count. The entry of the run itself is always after it, and the output says so.

**The known end.** An open log must still have the end the writer knows, and a log the writer found moved the end it had: so a cut made while the writer runs is found, also after the log was closed for it. A restart forgets that end (R68). A log that is gone is a break when that end, the step before or a note says that there was one (`AuditFlaw::Gone`). The writer stays closed for it, as D171 has it for files that moved, so the Core's next entry is refused and alerts the instance admin.

**A note is compared last,** once the chain holds: so it never hides a break, and a mistyped one is told apart (`AuditFinding::NotAsNoted`).

**The exit status** is `Failure::status`: 0, 1, 2 as before, 3 for a broken chain, 4 for a caller the socket is closed to. The last one holds for `vilicus clock acknowledge` too, which ended with 1 there.

**A noun that is a role.** `vilicus audit` alone is the audit writer's role. Root who types it gets a refusal: the key memory does not start with `CAP_IPC_LOCK`, which every root shell has. The gate checks that the writer that runs goes on.

**Time.** The ignored test `how_long_a_large_log_takes`, with `VILICUS_AUDIT_ENTRIES=1000000` in a release build on the development host with the log in memory: 1 000 000 entries, 303 MB, 12.2 seconds in 6 steps, the longest 2.06 seconds. An entry was added every 20 ms meanwhile, 218 in all, and the longest waited 92 ms, where the Core waits 3 seconds. A slow disk adds the time to read the file. A hold ends with the record that passes the 50 ms, so only a single page that takes seconds holds an entry up for longer.

## Deviations

- *AC1* says "talks to the audit writer": it does, and then to the Core, for AC3.
- *AC3, a log that takes nothing.* The entry stays in `core.db` until a log takes entries, and the command says so. With the Core stopped there is no entry: the result is shown, the command does not end with 0, and the journal of the writer has a line.
- *AC3, a command that is interrupted* leaves no entry: the Core learns of a check from the CLI alone.
- *`core.db` keeps version 1* though it has one more table, as Story 6.2 has it: no released file exists, and one of an earlier build is refused as `CoreDbSchemaChanged`, never read wrong.
- *Beyond the story:* `vilicus audit compare`, and the status 4 for every command of the CLI.

## Choices made without the owner

All are provisional until the owner has read them.

| Choice | Alternatives | What each costs |
|---|---|---|
| The CLI tells the Core, which records the run | The writer adds a record of its own kind | The Core must run, and believes the CLI, which is root's. The other way breaks "only the Core appends" (AD-17), loses the result with a broken log, and needs a way for the Core to read it |
| The Core keeps the last result alone | A history | The log has one entry for each run, with its outcome |
| Whether the writer takes entries is not asked first, for this command alone | Refuse the result, as for other commands | An entry owed in `core.db` for each run while the writer is away. The other way would lose the result of a broken log |
| A break in the middle does not stop the log | Close the log | Entries go on after a break. Closing would stop every write of the household for a check, and a restart would open the log again |
| Bounded steps and a line for each | One answer and a long time limit | A few more messages; the other way needs a limit that some log exceeds, and shows nothing meanwhile |
| `vilicus audit compare`, which asks for the note | Arguments of `verify`; nothing until the sink of Story 11.6 | A second command. Arguments go against the rule that a command has none; without either, R68 stays open for everybody until Epic 11 |
| A note that does not match has a code of its own, `audit.note_differs`, and does not replace the kept result (decided by the coordinator after the review) | Keep it as a break, as the first version did | The health of the instance does not show a log that only a note finds cut: the operator and the entry do. The other way shows a break for a typing mistake |
| It ends with status 3 as well | A status of its own | A script cannot tell the two apart by the status; the text and the entry do |
| A log that is gone is a break when a place of it is known (decided by the coordinator after the review) | "Could not be checked", as the first version did | After a restart without a note it is still "could not be checked", and the Core keeps the result from before, with its time |
| Status 4 for every command | For the new ones only | `vilicus clock acknowledge` changes from 1 to 4 for a caller who is not root. Nothing is released |

## Open points

- **For the owner, with 11.1:** a broken chain alerts nobody but the operator who ran the check, and nothing runs it by itself (R79). An alert to the instance admin is small to add; who should get it, and whether a timer should run the check, is a choice of the product.
- **11.1:** `CoreDb::audit_check` gives the last result and its time.
- **11.6, 12.5:** the request of `compare` answers "does the chain still have this hash at this number", which both need.
- **6.3:** a run while the writer is away leaves one owed entry in `core.db`; the bound of the spool should count it.
- **The Core could keep the place of its last acknowledged entry** beside the id of the log, and see a cut log or an older copy at its next entry. It keeps the id alone today, so R68 stands; it belongs to the append path (6.2, 6.3).
- **The index of the ids** in `audit.db` is not checked, which D174 and the README say: a damaged one makes an addition fail, and loses nothing of the chain.
- **The sockets of the units helper have systemd's default limit of starts** (Story 5.5): whoever restarts `vilicus.target` more than five times in ten seconds leaves them failed, and nothing starts them again. The writer then refuses the Core until the target is started once more. The services have `StartLimitIntervalSec=0`; the sockets could have it too.
- **11.1 shows a kept result with its time,** beside whether the log takes entries: after a restart without its log the kept one may still say "whole".

## Decision

**D174**, drafted as Proposed. The edits it asks of `doc/decisions.md`, `doc/README.md`, `doc/architecture-spine.md`, `doc/architecture.md`, `doc/threat-model.md` and `doc/prd.md` are not on this branch: they are applied at the integration.

> **D174. The check of the audit chain from the host**
>
> Amends AD-17, AD-55, D169 and D171.
>
> **1. The writer checks, in bounded steps.** Context: only the audit writer has the key of the chain, and a log can have millions of entries. Decision: `vilicus audit verify` asks the writer, over its administration socket, for one step after the other. A step reads the log from where the last one ended for about 2 seconds (`[ASSUMPTION]`) and answers with the place it reached or with the result. The writer keeps nothing between two steps, and looks again at the place it is given. It reads through a connection of its own that cannot write, one record in memory at a time, and leaves the log to the Core after 50 milliseconds (`[ASSUMPTION]`) and the record it is at. The bounds are part of the protocol, and the build fails when a step is not well within what the CLI waits, or a hold within what the Core does. One question of root is answered at a time. Consequences: entries are recorded during a check, and those added before it reached the end are checked too; the result is of the log up to the head it names. A disk that takes seconds for one page can still hold an entry up for that long. A log of any size needs no longer time limit, and the operator sees how far the check is. A log of a million entries (303 MB) took 12 seconds in 6 steps on the development host, with an entry added every 20 milliseconds meanwhile; the longest of them waited 92 milliseconds.
>
> **2. What is a break.** Decision: the result is "whole", with the id of the log, its entry count and its head hash, or the earliest entry that does not hold, with one of seven reasons: it is missing; it cannot be read; its hash is not that of the entry after the one before it; it is no entry, or not the one its row names; the log ends before it though the running writer had it go on; it is another one than that writer had; the log is gone. A log that is not there is gone, and so broken, when a place of it is known: to the running writer, from an earlier step of the same check, or from the note of point 5. Where nobody knows of one, it is not told from a log that never was, and the check could not be made: the writer then says in its journal that there is no log, takes no entry, and the Core alerts the instance admin as it does for D171. A writer without its key, an error of the host and a log of a later version are no break either. Consequences: after a restart of the writer a log that is gone is found by the note alone; what the Core kept of an earlier check then stays, with its time. A log the writer refuses can still be checked, since the check opens the files itself; it begins no log.
>
> **3. A break found does not stop the log.** Decision: a check changes nothing. The writer closes a log whose ends or files are wrong, as D171 has it; one that is broken in the middle goes on, and its next entries are chained after the break. Consequences: what the household does stays recorded, and a check cannot be used to stop it. Nobody but the operator is alerted (R79), but for a log that takes no entry any more, which the Core alerts of by itself.
>
> **4. The Core keeps the result and records the run.** Context: the CLI asks the writer directly, so the Core does not see it, and only the Core appends (AD-17). Decision: the CLI then tells the Core what the writer found, over the Core's own administration socket. The Core keeps the last result in an authenticated table of `core.db`, with its time, and in the same transaction an entry `audit.verify` with principal `Cli`: done, or failed with a code for a broken chain, for a log that is not the one the writer had, for one that is not as it was noted, or for a check that could not be made. The last two leave the result before them in place: a note may be mistyped. This command alone does not first ask whether the writer takes entries: a broken log is when it matters. Consequences: a log that takes nothing leaves the entry in `core.db`, from where it is sent once a log takes entries. If the Core does not run, the result is shown, kept nowhere but in the journal of the writer, and the command does not end with 0. The writer appends nothing of its own. A command that is interrupted before its end leaves no result and no entry, a broken chain included: at most the line in the journal of the writer.
>
> **5. What a whole chain does not show.** Context: R68. Decision: the output says that a cut end, or an older copy put back while the writer was stopped, does not show. `vilicus audit compare` asks the operator for an entry count and a head hash noted before, and checks as well, once the chain holds, that the log still has that entry. When it has not, the command says first that the note may be mistyped. Consequences: until a remote sink is there, an operator who keeps that note off the host can tell; the sink of FR-32 and a restore can use the same request. The index of the ids is not part of the chain, and a check does not read it: a damaged one leaves the chain whole, and shows when an entry cannot be added.
>
> **6. How it ends.** Decision: 0 for a whole chain whose result the Core has; 1 for a check that could not be made, or a result the Core did not confirm; 2 for a command line that is not one; 3 for a broken chain or a log that is not as it was noted, whether or not the Core could be told; 4 for a caller to whom a socket is closed, for every command of the CLI, and whether or not the audit writer runs. No key, no content of an entry and no text of a peer is shown. The CLI knows the audit writer by its unit before it sends a byte, as it does the Core (D169).

Risks and threats, as proposed rows:

| Id | Risk | Status |
|---|---|---|
| R78 | The result of a check of the audit chain, which the Core keeps, is what the CLI told it, and what the audit writer told the CLI. Root can tell the Core anything, and a compromised writer can call a changed log whole. A command that is interrupted tells the Core nothing, also of a broken chain: at most the journal of the writer has it | Accepted (D174): both can write another log anyway (R1, D171); only a hash kept elsewhere shows it (R68) |
| R79 | A check that finds the chain broken, or not as it was noted, alerts nobody but the operator who ran it, unless the log takes no entry any more: the Core keeps an entry, and the result but for a note that does not match, and the health of the instance shows it once it is built (Story 11.1). After a restart without its log the writer cannot tell a lost log from none, and the kept result is the one from before. Nothing runs a check by itself | Open (D174), to settle with Story 11.1 |

| Id | Threat | Adversaries | Mitigation | Residual |
|---|---|---|---|---|
| T88 | An operator takes a whole chain for a log that nobody touched, though its end was cut, an older copy put back, or the index of its ids damaged | A7, A10 | The output of `vilicus audit verify` says what it does not show, and gives the entry count and the head hash; `vilicus audit compare` checks the log against an earlier note; a running writer compares with the end it knows, and calls a log that is gone broken (D174) | Medium until a remote sink is configured, for whoever keeps no note off the host (R68) |
| T89 | A process of the host answers the check in the place of the audit writer, and calls a broken log whole | A7 | The socket is in a directory of the writer's user alone, and the CLI checks the unit of whoever listens before it sends a byte (D169, D174) | Low; a compromised writer remains (R78) |

## Review

An independent review on 2026-12-24, on `9f2dac45`, found nothing High, 1 Medium and 7 Low, and disputed two choices. Each finding was checked against the code first, and all hold.

| # | Finding | Fate |
|---|---|---|
| M1 | The bounds that protect the append path have no test that can fail | **Fixed.** The bounds are constants of the protocol, held by assertions of the build against the 45 seconds of the CLI and the 3 of the Core. `a_check_leaves_the_store_to_others_between_two_turns` fails without the pause, `a_step_ends_within_its_time` when the time is not kept. Their limits leave a busy host some twenty times what is expected. |
| L1 | A write into `audit.db-wal` during a check is taken over as the writer's own | **Fixed.** Only a process that is root takes a new state over, and only when the time of the content did not move. The installed writer has a user of its own and never comes there, so the gap is closed in production; the code says that the line is for tests run as root. Tested as root and as another user. |
| L2 | The 50 ms are looked at every 512 records | **Fixed:** after each record. |
| L3 | Status 4 is not given in every path, and is not tested for `vilicus clock acknowledge` | **Fixed:** whoever of the two refuses; `compare` asks for its note once the writer answered; both servers have a test, and the gates hold the status for both commands. |
| L4 | "Whole" says nothing of a damaged index | **Stated** in D174 point 5 and the README. |
| L5 | A log of a later version is called broken | **Fixed:** it could not be checked, and the journal names the version. |
| L6 | An interrupted run leaves no trace | **Stated** in D174 point 4, R78, the README and the Deviations. |
| L7 | Small ones | **Fixed:** the message of a note that does not match says first that it may be mistyped; a result that is neither shown nor kept says both; the comment names FR-31; the connection of a check is tested to refuse a write by itself. The table in `core.db` without a new version is **kept,** as in Story 6.2; see Deviations. |
| Choice 1 | A note that does not match is kept as the state of the chain, under the code of a real cut | **Changed:** `audit.note_differs`, and the kept result stays. |
| Choice 2 | A log that is not there is no break, though its end is known | **Changed:** it is one, with status 3, for the running writer and for a note. |

## Result

All commands ran on 2026-12-24 on `43cb2f2f`, the last commit before this file, after the review: from LF exports, in `rust:1.99-trixie` with Rust 1.99.0, and in the Debian 13 VM. It holds `feat/epic-6-audit` at `2c139aa6`, with Story 6.2 merged. The release build, the oracles and `ci/key_memory.py` ran on `ace7f57f`, from which it differs in two scripts of the VM's gates.

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass** | `a_whole_chain_is_found_whole`, `a_whole_chain_is_shown_with_its_count_and_its_head`. In the VM, `testbed-audit-verify`: root gets the count and the head hash from the shipped writer with no member and no terminal, and another user of the host gets status 4, whether the writer runs or not, and leaves no entry. |
| AC2 | **Pass** | The three tests: `a_modified_entry_is_the_one_reported`, `a_replaced_hash_is_reported_where_it_is`, `a_deleted_entry_is_reported_as_missing`. Also the first and the last record, reordered, inserted, renumbered and oversized rows (`every_other_change_is_reported_at_the_earliest_record`), a row that does not decode (`a_record_that_is_none_is_reported`), a refused page (`a_damaged_page_is_reported_at_the_first_record_on_it`) and a cut end (`an_end_that_was_cut_shows_against_a_place_seen_before_only`). The status: `a_broken_chain_ends_with_its_own_status`, and 3 in the VM for a damaged file and for one that was taken away (`a_log_that_is_gone_is_a_break_for_whoever_knew_it`). |
| AC3 | **Pass** (Deviations) | `a_check_of_the_chain_is_kept_with_its_entry`, `the_last_check_of_the_audit_chain_is_kept`, `a_broken_log_does_not_lose_the_check_that_found_it`. In the VM the entries are counted after each run, also once a log takes entries again. Nothing shows the kept result yet: that is Story 11.1. |

**Gates**, all exit 0: `cargo fmt`, `clippy -D warnings`, `cargo build` and `cargo test --workspace` (1605 passed, 8 ignored, plus the terminal tests), the unit tests of `ci`, `check_workspace.py`, `check_supply_chain.py` with and without `--vendor`, `check_packaging.py`, `check_sqlcipher_source.py`, `check_hpke_wording.py`, `check_units.py`, `release_gates.py check` and `build`, the oracles `oracles/hpke/run.sh` and `oracles/argon2id/run.sh`, and `ci/key_memory.py` (163 passed; the test of the core dumps is skipped, since the host of that run does not pipe them).

**In the VM** (UEFI and a software TPM), freshly booted: the smoke test, then all 22 release gates in one round, on the artefacts of `ace7f57f`. All passed, `testbed-audit-verify` among them.

**Mutations.** Before the review 37, of which 36 are refused by a test. The one that is not: the end of the open log is not given to the check. The check of the files comes first and already finds every change a test can make there, so that end is a second line only. After it 22 more. One was not refused, a hold longer than its constant: the time is given to the check since, `a_check_holds_the_store_for_its_time` refuses a check that does not keep it, and every other was refused at once.

**Found by the runs, and repaired.** The gate's first run waited 10 seconds for an owed entry, which the Core sends every 30. That run also showed a message that contradicted itself, "The Core did not confirm ... It was done". After the first merge a test of Story 6.2 failed: an append refused with the new code `audit.not_checked` did not keep the trail unready until an entry was taken. It does now. After the review, the first rounds of the VM found three faults of the gates, none of the product. `testbed-audit-verify` expected one entry too few of an older copy, and started the target more often than systemd allows the sockets of the units helper, whose count a pattern given to `systemctl reset-failed` does not clear while they are stopped: without them the writer knows no Core, and refused its entries. `package-core-and-egress-proxy` failed in 2 of 4 runs: it counts the lines of the journal since a time in whole seconds, and found one of the start that the installation had made in the same second. `common.sh` lets that second pass now, and the gate passed six times in a row. The Argon2id oracle runs every ignored test of the workspace, and did not get through the measurement of a million entries in half an hour: it takes a thousand now, unless `VILICUS_AUDIT_ENTRIES` asks for more.

**The measurement** was made again after the review: a million entries, 303 MB, took 11.9 seconds in 6 steps, and an entry waited 82 ms at most.

**Each commit** of the first round was linted, built and tested alone, on the base `e0f385b5`. Those after the review were linted and tested on the six crates they touch, one after the other, and all together on `43cb2f2f`.

**Not run:** the fuzz job, which needs a nightly toolchain (the new types are in the target), the jobs on GitHub's runners (nothing was pushed), a guest without a TPM, and `cargo deny`, `vet` and `audit`, since no manifest or lockfile changed. The time of a check was not measured on a slow disk.
