---
title: 'Core audit append path'
epic: 6
story: 2
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-31, FR-3, AD-17, AD-8, AD-13, NFR-2]
---

# Story 6.2: Core audit append path

As an adult,
I want every action, refusal, CLI command and authentication event recorded by the Core without sensitive parameters,
So that the household can review what happened without the log itself becoming a leak.

**Acceptance Criteria:**

**AC1 (AD-17)**
**Given** the Core and every other component
**When** an audit entry must be written
**Then** only the Core appends, through the append socket; no other component holds a path to the audit writer

**AC2 (FR-31, AD-8)**
**Given** an action, a refusal or an authentication event handled by the Core
**When** it completes or is refused
**Then** an entry is appended with the principal from the closed enum of AD-8 and the outcome
**And** a test drives each event kind implemented so far and finds one entry per event

**AC3 (FR-3)**
**Given** the CLI framework of Story 5.6
**When** any CLI command runs, including one that fails on a wrong passphrase or a refused authorization
**Then** an entry is appended with principal `Cli`, the command and the outcome

**AC4 (AD-13, NFR-2)**
**Given** an entry whose action has parameters
**When** it is built
**Then** the parameters appear only as the SHA-256 of their canonical CBOR encoding (AD-13), never in clear
**And** a seeded-secret test (passphrases, recovery secrets, tokens, record content) inspects every entry and every log line produced and finds none of the seeded values

**AC5 (Story 5.1) (AD-9, AD-17, D154)**
**Given** an action whose call ran
**When** its client left, or the Core received SIGTERM and wiped its keys
**Then** its audit entry is still appended and acknowledged before the process ends, within `process::CLOSE_BOUND`, using no key of the pool while the audit writer answers (test: SIGTERM between the commit and the append; Story 6.3 has an open question for a writer that does not answer)
**And** an action whose append is refused is answered with that refusal and the outcome of its call: a committed write is never reported as not done, nor a refused call as committed
**And** an action `Execution::act` refuses before its call ran (the Core stops, the module cannot serve) has its entry, as any refusal

**AC6 (Story 5.1) (AD-17, AD-28)**
**Given** a write committed without an audit entry, because the Core crashed or was aborted between the two
**When** its partition is unlocked again
**Then** the write is found from its call record and its entry is appended then, once (test: kill the Core between the commit and the append, unlock twice, count one entry)

**Dependencies:**
- Story 6.1 (audit writer)
- Story 5.6 (CLI framework)

**References:**
- `doc/prd.md` FR-3, FR-31, section 7 (Privacy)
- `doc/architecture-spine.md` AD-8, AD-13, AD-17
- `doc/architecture.md` section 14
- `doc/ai-safety.md` P9

## Implementation Notes

**The pieces.** `vilicus-core/src/audit/` is the one way to the log: `entry.rs` says what an entry is made of, `outcome.rs` which code each end has, `link.rs` holds the connection, and `Trail` is what the rest of the Core has of it. `vilicus-storage` keeps the entries that are owed: rows of a kind of their own in the outbox of a module's file (`audit_entry.rs`), and two authenticated tables of `core.db`, for the entries and for the id of the log. `Execution` starts the trail, hands it to the administration socket and waits for it at the end.

**An event has an entry by construction (AC2).** `Event` is a closed set, and the `match` that makes the entry of each kind has no arm for the rest. The outcome of an action comes from `Execution::act` alone, which has nothing to give before the entry is recorded or known not to be: a committed call carries its `OwedEntry` in its result, and each refusal goes through one function. `outcome.rs` matches each error of the Core without a wildcard, so a new error does not compile without a code. The test `each_kind_of_event_has_one_entry` has a list of kinds that one macro makes, with a `match` over the events and the requests of the CLI that the compiler keeps whole.

**What is recorded today:** calls of module code through `act`, tools and reads alike; the reactions of modules to events, their failed attempts included; the commands of the CLI the Core serves; the creation of the instance; unlocks and uses of a recovery secret, through `Trail::unlocked` and `Trail::recovered`.

**A committed write (AC5, AC6).** The entry, its time and its id are made in the transaction of the write and stored as they are sent. So a second sending is the same to the byte, and the answer to open point 1 of Story 6.1 is that nothing is made again. The row is removed after the acknowledgement, many at once or as the file closes. Whatever step a crash falls between, the row is there or the entry is recorded, and a second sending of a recorded one gets the first answer.

**A `COMMIT` that fails.** SQLite writes the last frame of a transaction, then syncs the log, then lets others see it. A failure that leaves the transaction open, as of a constraint, wrote nothing. A write that failed (`SQLITE_FULL`, `SQLITE_IOERR_WRITE`) leaves the last frame incomplete, and its checksum refuses it. After any other failure the frame may be whole: this process sees nothing of the write, and the next `COMMIT` in the file writes over it, but a Core that stops before that finds it at the next unlock. `Handle::commit` tells the three apart, and only the last is `ActionError::Unknown`.

**A conflict.** It would need two entries under one random id, so it means a fault or a false entry. It is not "already recorded": the row stays, `AuditEntryRefused` alerts the instance admin, and the next entries are sent.

**The check before a write.** `AuditRequest::Check` is answered by the store of the writer: the log is open, or opens now, and is the file it was. It gives the log's id, or the refusal an entry would get. A connection alone no longer clears an illness: that check or an entry does. After an entry that was sent and had no answer, or was not recorded, only an entry does, since the check writes nothing. One that could not be sent, as the writer was not there, says nothing of its log. The entry of the next refusal tries it, or one that is owed, every 30 seconds.

**The waits.** The connection has its own thread for the socket and one task. The writer has 3 seconds for each entry, counted from when it is sent; whoever asks waits 4 seconds at most, whatever the queue. A request whose time ran out in the queue is dropped without a word on the writer, as `audit.busy`. No thread of the executor, of a writer or of the watchdog waits for it. A writer known to be away is tried once for each entry, so that ten waiting actions do not wait ten times. Entries are tried whatever the refusal: `NotRetryable` drops nothing.

**One connection, and nothing lost on it.** A connection holds one place until its thread closed it, so the next is made after that, also when an entry comes while one is being made. And the wait for the end of an idle connection, given up when something is asked, is waited out before the question is sent. Without it, the socket's thread could still take the first byte of the answer for nobody: the exchange then had none, and the action was refused though its entry was recorded. The egress proxy's connection had the same fault since Story 5.5, and has the same repair.

**After SIGTERM.** Nothing here uses a key of the pool: the entry is already in the file, whose connection stays open, and the row is removed by the same writer thread. A compile-time assertion holds that the time budget of a handler and the whole wait of an append fit together within `process::CLOSE_BOUND`, and that a refused write, which waits for the check and for its own entry, does too: 8 seconds. A write that is not refused can take 13: 4 for the check, 5 for the call, 4 for the entry. When SIGTERM comes during its check, `CLOSE_BOUND` may end first: the entry is then still in the file, and is sent at the next unlock.

**What a client gives stays out (AC4).** An outcome is a code the Core declares, an action is a name a module registered, an identifier is an id. The registry refuses a module one of whose names the log could not hold. Log lines name the entry's id, its action and a code.

## Deviations

- *AC2, authentication events.* No product path unlocks a partition or uses a recovery secret yet, so the two methods of `Trail` are driven by tests alone. The story that builds each path calls them; until it does, nothing makes it.
- *AC3 names a wrong passphrase.* No command of this version takes one. The wrong passphrase of an unlock has its entry, and a refused command has one with its code.
- *AC3 says "any CLI command".* A command that never reaches the Core has no entry: the Core is down, there is no terminal, the question was declined, or `vilicus instance create` failed before it made `core.db`. The CLI has no way to the writer, by AC1. Nor has a request the connection refuses before its service sees it, since entries without a bound would let whoever opens the socket flood the log (R73).
- *AC5, a refusal.* One whose entry the writer does not take is lost with it (R70, R72). The answer says so, and a line in the log of the Core.
- *AC6 says "from its call record".* The entry is found, not made again: it lies beside the call record, in the same transaction.
- *D171, point 3,* has the id of an entry be the `call_id`. It is the Core's own id, which is also the `call_id` of the message to the writer.
- *A repeated call* that had already run has no entry of its own: it did nothing, and is answered with the entry of the first.

- *`core.db` keeps version 1* though it has two more tables. No released file exists, and the stories before did the same (`household_key_versions`, `rows_mac`). A `core.db` of an earlier build is refused as `CoreDbSchemaChanged`, never read wrong. The first release fixes the version.

## Choices made without the owner

All are provisional until the owner has read them.

| Choice | Alternatives | What each costs |
|---|---|---|
| Without the audit writer, no write and no command that changes something runs, until Story 6.3 | Let tier 1 writes run and send their entries later, since a committed write has its entry in its file | An outage of the writer stops the household's work. The other way is what section 17 allows once a bounded spool exists; without a bound, entries would pile up with nobody told |
| An unlock goes on without its entry | Refuse it | An unlock during an outage is in no log. Refusing would lock the members out of their data for a fault of the log |
| A read is answered only once its entry is recorded | Answer it at once, record it later | Reads fail during an outage. The other way lets data be read with no trace |
| The Core draws the id of an entry | The client's `call_id`, as D171 has it | One more id in each row; the other way lets a client provoke a conflict and have its own action unrecorded |
| The entry lies in the file of the write, whole | Make it again from the call record at the next unlock | Some hundred bytes a call until it is acknowledged; the other way needs the time and each field to come out the same after an upgrade |
| The answer to an entry has the log's id, now | Later, with the check of Story 6.4 | One field in a protocol nobody uses yet; later it would change a protocol in use |
| Another log alerts, and entries go on | Refuse to write until a human confirms the new log | A replaced log is told and not stopped. Refusing would stop the household after a loss the operator has already settled with `new-log` |
| The plain SHA-256 of AD-13 stays | A hash with a key of the Core, or a random salt kept beside the record | R71; a key or a salt hides likely values, and changes AD-13, what a signer computes, and what a verifier can check. It is the owner's to decide |
| The writes that passed the check before a full or slow disk was found out stand, their entries owed, and the next are refused | Try an entry in the log before each write, or let one write at a time through | One write, or as many as began together, can be committed before its entry is recorded. One at a time would make every module wait for the slowest. A trial entry would double the writes of the log and prove nothing of the next one |
| 3 seconds for the writer to take an entry, 4 for whoever asks, 30 between two attempts for what is owed | Longer or shorter | A longer append leaves less of `CLOSE_BOUND`; a shorter one refuses work when the disk is slow |

## Open points

- **For the owner:** R71. Whether the hash of a parameter with few likely values needs a key. It is cheap to change before the first module ships, and not after.
- **6.3:** the spool takes the place of the refusal in `Execution::act` and in the administration service: `Trail::ready` is the one question to change. `Trail::record` is where an entry that has no row goes into the spool. Order: the entries owed by files have their own time, and may come after later ones.
- **6.3:** the log is checked before a write, and may fail after: the writer leaves, the disk is full or too slow. The write then stands with its entry owed; the spool does not change that. A story that replays a spool shares the one connection with new entries: a queue makes them wait, and `audit.busy` is what they get after 4 seconds.
- **A command of the CLI** whose `COMMIT` in `core.db` is in that doubt is answered and recorded as failed: `core.db` does not tell the doubt apart yet. The next write to `core.db` settles it.
- **The caller of `Execution::act`** states the tier, and must not hand out the data of a read that is `Unaudited`. No type holds either.
- **6.4:** `vilicus audit verify` runs against the writer's own socket, so the Core does not see it: its AC3 needs a way for the command to have its entry.
- **The story that unlocks a partition** calls `Trail::unlocked` and `Trail::recovered`, and is held to it by review alone.
- **AI paths:** `assistant` and `capability_token` stay empty until something sets them.
- **An entry holds the first `AuditIdentifiers::MAX` identifiers** of a call that changed more records. The journal of the file has them all.
- **A restart of the audit writer alone** takes up to 40 seconds, since the Core keeps its connection open (D171, point 7).
- An owed entry keeps its place in the outbox for as long as the writer is away; what bounds their number is that no write begins while the log takes nothing, but for those already past the check.

## Decision

**D172**, drafted as Proposed. The edits it asks of `doc/decisions.md`, `doc/README.md`, `doc/architecture-spine.md`, `doc/architecture.md`, `doc/threat-model.md` and `doc/stories/sprint-status.yaml` are not applied here, since other stories change the same files: they were handed over as a list of exact replacements, to be applied after those of D171. The text:

> **D172. The Core's way to the audit log**
>
> Amends AD-17, D154, D169, D170 and D171.
>
> **1. One way, and what makes an entry.** Decision: the Core appends through one task, which owns its one connection to the audit writer. It opens that connection as it starts, keeps it open, and closes the old one before it makes another. An entry is made only from a closed set of event kinds: a call of module code, a command of root, and an attempt of a member to show who they are. The outcome and the entry of an action come out together or not at all: `Execution::act` gives the outcome of a call only once its entry is recorded, or says beside the outcome that it is not. Reactions of modules to events have entries too, their failed attempts included, also when the event itself does not decode. Consequences: a new event kind does not compile until it says what its entry is, and the test that drives each kind fails until it drives that one. Two things rest on whoever writes the action, and on its review: the tier it states, and that a job which commits gives its outcome. A job that commits and then gives an error is answered as "nobody knows", and the log has the entry of what it committed, never that of a refusal. A `COMMIT` that fails is a failure like another, with its entry: on a full disk or past a quota nothing of the write is left. Only one whose failure can come after its last write, such as an I/O error as the log is synced, is answered as "nobody knows", with no entry: if the Core stops before its next write to that file, the write and its entry may be there at the next unlock, and are then sent.
>
> **2. The id of an entry.** Context: D171, point 3, calls it the `call_id`, which a client chooses. Decision: the Core draws it. The `call_id` of the message to the writer is that id, never the client's. Consequences: a client cannot have the entry of its action refused by giving the id of another; a repeated call that ran once has one entry.
>
> **3. A committed write has its entry.** Decision: the entry is made whole, time and id included, and is kept in the transaction of the write, in the same file: that of the module, as a row of its outbox, or `core.db`. The row goes once the writer acknowledged it. Rows that are left are sent, the same to the byte, when the partition is unlocked again, when the Core starts for `core.db`, and every 30 seconds (`[ASSUMPTION]`) while something could not be sent. A conflict is never taken for "already recorded": the row stays, the instance admin is alerted, and the entries after it go on. So it is with a row that cannot be read. Consequences: a crash between any two steps gives one entry, never none or two. An entry can be later in the chain than its time says.
>
> **4. Before the spool.** Context: section 17 of the architecture lets work go on into a spool, which Story 6.3 builds. Decision: until then the Core acts as with a spool that is always full. Before a write or a human-only action runs, it asks the writer whether its log takes entries. The store answers, not the process: the log is there, its key opens it, and it is not damaged. When it is not so, or nobody answers, the action is refused with an error that may be retried: nothing ran. An unlock and a recovery go on, as the emergency set does. A read runs, and is answered only once it is recorded. The check does not write, so it does not see a disk that is full or too slow, or a writer that ends at each entry. The writes that passed the check before the Core found out stand, with their entries owed (point 3): one where writes come one after the other, and as many as began together where they do not. No other begins until the log has taken an entry. The writer has 3 seconds for each entry, from when it is sent, and whoever asks waits 4 at most, the queue included (`[ASSUMPTION]`). An entry whose time ran out in the queue is not sent, and says nothing of the writer. A refused write can wait twice, for the check and for the entry of its refusal. A call that began just before SIGTERM, with its 5 seconds, and its append still end within the 10 of D154. Consequences: while the audit writer is down, or its log takes nothing, the household can unlock and nothing else (R72); the entry of a refusal or an unlock is then lost, and only a line in the log of the Core tells. Each read is a durable write: a transaction with its entry, and later the removal of the row, many at once.
>
> **5. What an action is answered with.** Decision: when the entry of an action that ran is not recorded, the answer has both: that it is not recorded, and the outcome of the call. The host's CLI says that the command was done and that its entry is sent again, or, after a conflict, that the log will not have it. Consequences: the outcome of a read has its data, and whoever calls `Execution::act` must not hand it out without its entry; no type prevents it.
>
> **6. Hashes of parameters.** Context: AD-13 has the SHA-256 of the canonical parameters, with no key. Decision: it stays so, and the documents say what it does not give: whoever reads the log can try likely values against the hash of a parameter that has few (R71). A passphrase, a recovery secret or a token is therefore never among the hashed parameters. Outcomes are codes the Core declares, never a text a client or a module gave. Consequences: the log is as confidential as the parameters that can be guessed.
>
> **7. The log that answers.** Decision: the answer to an entry has the id of the log beside its number and hash, and the answer to the check of point 4 has it too. `core.db` keeps the last one, and another one alerts the instance admin. Consequences: a log that was replaced shows at the next entry, and before the next write. One that was cut, or an older copy of the same log, does not (R68).
>
> **8. Commands.** Decision: each request of the host's CLI that the administration service of the Core takes has one entry, refusals included, whose principal is `Cli`; it runs to its entry when the CLI leaves. `vilicus instance create` keeps its entry in the `core.db` it makes, and the Core sends it at its first start. Consequences: this replaces "without an audit entry" of D170. A command that never reaches the Core has no entry: the Core is down, there is no terminal, or the question was declined. Nor has a request the connection itself refuses, before it is known what is asked: one that does not decode, one too many, one that comes while the Core stops. Whoever can open a socket could otherwise fill the log with them (R73).

**Risks:** R71 (a hash that can be guessed), R72 (an outage of the writer stops every write until Story 6.3), R73 (a command that does not reach the Core). **Threats:** T82 (an entry refused or attributed by what a client gives), T83 (parameters recovered from their hash).

## Review

An independent review on 2026-12-24, on `e0f385b5`, found nothing High, 3 Medium and 10 Low. Each finding was checked against the code first, and all hold.

| # | Finding | Fate |
|---|---|---|
| M1 | The check before a write asks whether the writer's process answers, not whether its log records | **Fixed,** in a commit of its own: `AuditRequest::Check` is answered by the store. A connection no longer clears an illness. A full or slow disk cannot be seen before an entry is written: the one write that meets it stands with its entry owed, and no other begins until an entry is taken. D172 point 4, R72 and the packaging README promise that and no more. |
| M2 | An entry that expired in the queue closes a healthy connection and raises a false alert | **Fixed:** the writer's time counts from when an entry is sent, and the whole wait has a bound of its own. An expired one is not sent, and says nothing of the writer (`audit.busy`). Tested with 60 entries at once, and with a slow writer. |
| M3 | Eight properties have no test | **Fixed:** each has one, and each mutation of the review is now refused. |
| L1 | The end does not wait for the entry of an authentication | **Fixed:** it is appended in a task of its own, which the end waits for. |
| L2 | An action that commits and then fails leaves two entries that contradict each other; the tier is the caller's word | **Fixed** for the first: the writer thread counts commits, and such an action is "nobody knows", with the entry of what it committed. **The tier stays** the word of whoever writes the invocation; D172 point 1 and the documentation of `act` say so. |
| L3 | Refusals of the connection layer have no entry | **Stated** in D172 point 8 and R73. They come before any action is known, and entries for them would let whoever opens a socket fill the log. |
| L4 | A delivery whose event does not decode has no entry | **Fixed:** each attempt has one, `event.malformed`, and the attempts have their bound. An outbox row whose own id does not decode has none, since no consumer is tried; it raises its alert as before. |
| L5 | Rows of `core.db` that cannot be read are told in a log line alone; after a conflict the CLI promises a second sending | **Fixed:** the instance admin is alerted, once for each start of the Core, and the CLI has an answer of its own for a conflict, `admin.done_conflict`. |
| L6 | A repeated call whose owed entry cannot be read is answered as failed | **Fixed:** it is answered as committed and not audited, `audit.unreadable`. |
| L7 | `core.db` has two more tables and still version 1 | **Kept,** as the stories before did; see Deviations. |
| L8 | A failure of `core.db` is recorded as a refusal | **Fixed:** `Failed`. |
| L9 | Each read is a durable write, and an unaudited read carries its data | **Stated** in D172, points 4 and 5, and on the type. |
| L10 | A refused write may wait twice | **Stated** in D172 point 4: 4 seconds for the check and 4 for the entry, and a compile-time assertion holds that both fit in `CLOSE_BOUND`. |

The review also saw `the_purge_checkpoint_waits_for_a_reader_and_completes_once_it_ends` fail twice under load. The test counted on its reader to end within the few attempts the product makes. It now waits between two attempts until the reader is gone.

A second round, on `89d55d5a`, found the three Medium findings closed, one new Medium and four Low. All hold.

| # | Finding | Fate |
|---|---|---|
| N1 | A `COMMIT` that failed counts as one: on a full disk of the modules an action is answered "nobody knows", with no entry | **Fixed:** only a commit that succeeded counts, and a failed one is a doubt only where its last frame may be whole (see "A `COMMIT` that fails"). Tested through `Execution::act` with a constraint and with files that cannot grow. Tried by hand on a full tmpfs, and with an `fsync` that gives `EIO`: a copy of the files then had the doubtful write, and no longer had it after the next one. |
| N2 | A writer that ends at each entry and answers each check lets every write through | **Fixed:** an entry that was sent and had no answer is an illness only an entry ends. After such a loss a repeated call may be refused once more, until the owed entry is sent. |
| N3 | `a_writer_that_came_back_is_not_taken_for_a_slow_one` races | **Replaced:** the fix of N2 takes away what it tested. The tests in its place wait for what the writer saw, not for a time. |
| N4 | "That one change stands" holds only for writes one after the other | **Corrected** in D172 point 4, R72, the packaging README and the table of choices. |
| N5 | Three properties have no test | **Tests added** for the illness that lasts through another one and through a connection, and for the log's id noted by the check. |

Two checks failed now and then for no fault of the product. `roles.rs` tries a wait again that a signal ended. The key memory harness looks a range up again when it cannot read it: what is mapped still is read again and fails the run if it cannot be read, and only memory that is gone is left out.

## Result

All commands ran on 2026-12-24, on `adc0c461`, the last commit before this file changed, but where it says otherwise: from LF exports, in `rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a` with Rust 1.99.0, and in the Debian 13 VM. It holds `feat/epic-6-audit` at `8dc3bd39`, with Story 6.1 reviewed and D171 applied.

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass** | `no_other_crate_has_a_way_to_the_writer` reads the sources of every crate: the Core's alone names the socket or speaks its protocol, beside the writer and the crate that defines them. Who can open the socket on a host is Story 6.1's gate, `testbed-audit-writer`, which now also sees the shipped Core's own entry reach the shipped writer. |
| AC2 | **Pass** (Deviations) | `each_kind_of_event_has_one_entry` drives each kind and finds one entry; `the_entry_of_a_tainted_call_of_an_assistant_says_all_of_it` compares a whole one; a new kind does not compile, then fails, until it is driven. `every_action_has_one_entry_with_its_outcome`, `a_reaction_to_an_event_has_its_entry`, `an_unlock_is_recorded_with_its_outcome`. |
| AC3 | **Pass** (Deviations) | `every_command_has_its_entry`, refusals included; `a_command_whose_cli_left_runs_to_its_entry` and `the_end_waits_for_a_running_command`, through the service of the socket; in the VM, `testbed-host-cli` and `testbed-audit-writer-stops-last` count the entries of the shipped commands. |
| AC4 | **Pass** | `no_seeded_secret_is_in_an_entry_or_a_line` seeds a passphrase, a recovery secret, a token and record content, and looks for them in every entry and every line of the Core. |
| AC5 | **Pass** | `a_call_running_at_sigterm_commits_after_the_keys_are_wiped`: the real process, SIGTERM during the call, the keys wiped, the entry recorded before the end. `the_end_waits_for_the_audit_entry_of_an_action`; `an_unaudited_action_gives_its_outcome`; an action refused by a stopping Core or an absent module has its entry. In the VM, `testbed-audit-writer-stops-last`. |
| AC6 | **Pass** | `a_core_killed_before_the_acknowledgement_has_the_entry_recorded_once`: the real process killed with SIGKILL once the writer had the entry and before it answered, then twice unlocked. `a_write_without_its_entry_has_it_once_at_the_next_unlock`: before the entry was sent, after it was recorded unsaid, and after a refusal. `acknowledged_entries_leave_a_file_that_stays_open` and its pair count the rows that are left. |

**Gates**, all exit 0 but where it says otherwise: `cargo fmt`, `clippy -D warnings`, `cargo build` and `cargo test --workspace` (1559 passed, 7 ignored, plus the terminal tests), `check_workspace.py`, `check_supply_chain.py` with and without `--vendor`, `check_packaging.py`, `check_sqlcipher_source.py`, `check_hpke_wording.py`, `check_units.py`, `release_gates.py check` and `build`, and `ci/key_memory.py` (163 checks passed, three times, beside other builds. It had failed twice before, on mappings that were gone when it read them; the unit tests of the harness show both sides of the repair, and whether one vanished during these three runs is not known). Both oracles ran before the review, on `c7a5d279`, since which nothing of `vilicus-crypto` changed but the key memory harness, an example. This story changed no dependency and no lockfile, so `cargo deny`, `cargo vet` and `cargo audit` were not run again.

**The CI unit tests** pass on this branch, and on a copy with the edits of D172 applied.

**In the VM** (UEFI and a software TPM, as in CI), freshly booted: on `5d3752e2`, the smoke test, then every release gate in one round, all passed, as did a full round on `40560ad3` before it. They were not run again after the second round: what it changed in the product is how a failed `COMMIT` is told, and when the writer counts as ill (N1, N2). No role, unit or package file changed but the README the package holds.

**Mutations.** 32, of which 31 are refused by a test: a conflict taken for recorded; no second sending; no idle connection, or a second one beside the first; no bound; a writer whose log is ill taken for ready; a write begun without the writer; the outcome given before the entry; a refusal, a command, a failed reaction or the creation without an entry; a row that is not kept, never goes, or holds the next ones back; the entries of `core.db` outside its authentication; parameters in clear. Four had survived and showed gaps of the tests, since closed; one of them was a fault, now fixed: a file too busy to say what it owes counted as one that owes nothing, until the next unlock. The one that is left only repeats a log line while the writer is away. Two more, on the repairs below, are refused too. After the review, 24 more: the check answered by the process and not by the log; two that let every write run on a disk that takes no entry; a queue that sends what expired, or takes the wait for the writer's time; the eight of M3, one of them in two; and one or two for each repair of L1, L2, L4, L5, L6 and L8. Two had survived, for want of an assertion that is there now; all are refused. After the second round, 11 more, all refused at once: a failed commit that counts, each way to take a sure failure for a doubt or a doubt for a failure, a lost connection forgotten, and the three of N5.

**Found under load, and repaired.** One run of the tests of an earlier commit (`7763c9ef`) failed, and later runs of the same tests did not. Four copies of the Core's tests at once, on a busy machine, showed why: the two faults of the connection described under "One connection, and nothing lost on it", and a test that compared files while the first Core still wrote its own. Each fault of the connection has a test that shows it without load. Twenty runs, four at a time, then passed; before, five of twenty had failed. After the review: twenty runs of the same tests, four at a time beside the VM gates and other builds, all passed on the code of `5d3752e2`. One run of the workspace before that commit had failed: an entry whose time ended while the writer came back was taken for a disk too slow, and the next write was refused once. That is repaired, with its test. After the second round: 360 runs, twelve at a time, of the tests it touched, in which those of the trail all passed, and twenty runs of all the Core's tests, four at a time, all passed, on `60d8712e`. Two of the 360 failed in the new test of files that cannot grow: its process ended while its own threads still used the cryptography of the file. It waits for them now, and 960 runs of it, 24 at a time, passed.

**Each commit** was linted, built and tested alone. Before the review, `7763c9ef`, `6c1a1b16` and `bd5578c8` failed once in these runs, under load; their logs were not kept: that they failed by the faults named above is likely, and not verified. After it, three things failed. `a3a52530`, `df97ab78`, `ee3604d8` and `98a170a1` fail `clippy` alone, for a helper of the tests that `40560ad3` is the first to use; other branches hold them already, so they were not rewritten. `ee3604d8` failed one test by the fault that `5d3752e2` repairs. `49cece97` failed two tests of `crates/vilicus/tests/roles.rs`, which this story does not touch: a wait on a socket was interrupted (`EINTR`); all tests of that commit passed when run again. The six commits of the second round pass alone, `roles.rs` with its repair among them.

**Not run:** the fuzz job, which needs a nightly toolchain (its new type is in the target, and the replay of the seeds passes), the jobs on GitHub's runners (nothing was pushed), and a guest without a TPM. Nothing unlocks a partition on a host yet, so AC6 was seen with real processes and the testbed's own files, not in the VM.
