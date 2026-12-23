---
title: 'Core process and execution model'
epic: 5
story: 1
status: review
author: Rwx-G
created: 2026-10-16
implements: [AD-9, AD-2, AD-22, E32, D1, D116, D128, D136]
---

# Story 5.1: Core process and execution model

As an operator,
I want one `vilicus` executable whose subcommands run the Core and each first-party process, with the Core's threading model fixed,
So that the services start the same way everywhere and module work never stalls the kernel.

**Acceptance Criteria:**

**AC1 (AD-2, D1)**
**Given** the `vilicus` binary
**When** it is started with the subcommand of the Core, the Gateway, the audit writer or the egress proxy
**Then** it runs that process role only, in its own process
**And** an unknown subcommand exits with a non-zero status and a usage message in English

**AC2 (AD-9, E32)**
**Given** the Core process
**When** it starts
**Then** it runs an async runtime for I/O, one writer thread per open file, and a bounded blocking pool for CPU-heavy work (Argon2id, HPKE, copies, migrations), with the pool size of AC5 (D136); E32 met D116 in emulation without its fallback, and the reference-host run of AC7 confirms or reopens the values
**And** module handlers run as synchronous functions on the file's writer thread, never on the async runtime (test: a handler that blocks does not delay an unrelated async request beyond a bound)

**AC3 (AD-9)**
**Given** the Core unit started by systemd
**When** the Core is ready to serve
**Then** it reports readiness through `sd-notify`
**And** it sends a `WatchdogSec=` keep-alive from its main loop, so a hung Core is restarted by systemd (test: block the loop, observe the restart)

**AC4 (AD-22)**
**Given** a host configuration
**When** the Core reads it
**Then** non-secret configuration comes from `/etc/vilicus/vilicus.toml`, where only the backup schedule, the certificate alert lead time and the audit spool size are tunable
**And** the Core never reads a secret from an environment variable or a command-line argument (test: a secret-shaped environment variable is ignored and a key option on the command line is rejected)

**AC5 (D136, D128, E32)**
**Given** the blocking pool
**When** the Core sizes it
**Then** it has the host's cores minus one permits (3 on the reference host), counted and gated so the permits held never exceed it, a bound valid only because Argon2id computes its lanes on the pool thread without the `argon2` `parallel` feature, so one derivation holds one core
**And** Argon2id holds at most two of these permits, through the FIFO limiter of Story 4.4 AC6, acquired before the pool permit; the conflict between a separate two-thread Argon2id pool (the first D128 proposal) and this model is settled by D128, D129 and D136, so there is one execution model.

**AC6 (D136, E32)**
**Given** an action through the pipeline (policy, write, audit)
**When** its latency is measured and reported
**Then** writer connections use `synchronous = FULL`, read back at open (Story 3.1 AC6), and the audit acknowledgement is awaited before the response and counts in every action's latency, whatever the tier
**And** the Core records per-commit fsync time next to the write stage, so a storage stall can be told from queueing (gate E32-4: the tail on idle files reached 88 ms in emulation and 329.78 ms on the Debian 13 VM, all in the write stage).

**AC7 (D116, D136, E32)**
**Given** the D116 criterion, p99 under 100 ms for one action through the full pipeline under two active adults plus the testbed, on the reference host
**When** the reference host exists, and again as the real pipeline pieces the spike did not model land (the AD-12 handshake, CBOR framing, MCP, peer identity, outbox delivery, systemd units, the real `hpke` crate, the final Argon2id parameters; gate E32-3)
**Then** `bash spikes/core-execution/run.sh` runs on the reference host with the adopted limiter and E12's final m, in the same session as E12 (Story 4.4 AC9), and records the `fsync_bench` line, the three `d116_*` lines, the `ad9` table and the `pause_bound` table (procedure of Story 1.15, Result, "Not run here"; gates E32-1, E32-2)
**And** if the criterion is missed, the execution model is revised before the Core is built further on it (D116), first with the fallbacks D116 keeps as spike parameters (`--pool 2`, `--throttle <bytes per second>`, rule thread priority by `setpriority` on the pool threads), and the revision is recorded in `doc/decisions.md`.

**Dependencies:**
- Story 3.9 (fault isolation on the writer thread)
- Story 1.15 (E32 result in emulation; D136)
- Story 4.4 (Argon2id limiter)

**References:**
- `doc/architecture-spine.md` AD-2, AD-9, AD-22
- `doc/decisions.md` D1, D113, D116, D128, D129, D136
- `doc/research-notes.md` E32
- `spikes/core-execution/` (`run.sh`, the `ad9` and `saturated-pool4` runs)
- `doc/qa/gates/1.15-e32-core-execution-model.yml` (E32-1 to E32-4)

## Implementation Notes

**What was built**

- `vilicus core`, `gateway`, `audit`, `egress`, `--help`, `--version` (`crates/vilicus/src/cli.rs`, parsed by hand). Any other command line, an empty one included, prints the usage on standard error with status 2 and repeats no argument.
- `vilicus_core::process`: `run(handlers)`, the start order, the main loop, the orderly end.
- `vilicus_core::execution`: the runtime, the blocking pool, one writer thread per open file, and the latency of an action.
- `vilicus_core::settings`: the three operator settings, their defaults and bounds, and the reader of `/etc/vilicus/vilicus.toml`.
- `vilicus_core::log`: one function that writes a line to standard error.
- The Gateway, the audit writer and the egress proxy are stubs: they say in one line that they are not built, open no socket and wait for SIGTERM. The Core says it opens no socket and no partition.

**Start order.** `start_key_memory` runs first, before any thread, file or secret (D154). The order matters: before `PR_SET_DUMPABLE` 0 a crash could write a core dump; SIGTERM is blocked in the only thread, and later threads inherit the mask, so `start_key_memory` refuses to run beside another thread; the panic hook is in place before the first thread that could panic. The settings file is read next, then the storage library is initialised: without it no file opens until a restart, so the Core ends with an error and never sends `READY=1`. Then come the runtime and the main loop, which sends `READY=1`.

**Settings file.** It is read at the point where the file and its parser meet the least: the process is hardened, a panic of the parser reaches the hook of D131, there is one thread, and no key is in memory. Whatever loads a key comes after.
- *No file, or no `/etc/vilicus`*: the defaults apply. Only the answer "not found" counts as that.
- *Any other obstacle, or a file that is refused*: the Core does not start, says why in one line, and never sends `READY=1`.
- *Trust*: the file is opened once, with `O_NOFOLLOW` and with `O_NONBLOCK`, so that a pipe does not hold the start. Its kind, owner, mode and content are read from that descriptor. It must be a regular file of root that neither its group nor others can write, of 16 KiB at most.
- *Directory*: it must be a directory, not a link, of root and written by nobody else. The check matters: who can write it can remove the file, and so choose the defaults, or put another file of root in its place. It is made by path before the open; only a user who can write `/etc` could swap the directory in between, and that is root. `/etc` itself is not checked, for the same reason.
- *Content*: whole numbers for the three keys, within their bounds. An unknown key, a key given twice, another type and invalid TOML are refused. An empty file gives the defaults.
- *Messages*: a refused value is reported by its setting and bounds, an unknown key and a syntax error by their line. Nothing of the file is repeated, not even the unknown key, which may be a pasted secret. The parser's own message is dropped. The first error of the file is the one reported.
- *Log*: one line at each start gives the three values and whether the file gave them.
- *Tests*: the path and the owner are constants, and no option, variable or test feature changes them in the Core. The tests call the reader's private function on scratch files; the package gate `package-core-checks-its-settings-file` writes the real path in the guest.

**Execution model.** The pool has the cores minus one permits, at least one. The cores are those the process may use (`available_parallelism`: CPU affinity and cgroup quota included).
- *What runs on it*: the Core's own synchronous code. Module code never does, since it may never return and would keep the permit.
- *Argon2id*: `BlockingPool::derive` awaits the limiter's admission, then the pool permit, both within the 4 seconds of D128 counted from its call; past them the derivation is refused as retryable and gives its admission up. This cannot deadlock: a pool job never waits for an admission, since `run` takes a synchronous closure and the admission is only awaited on the runtime, so every held permit is released when its job ends. No cycle exists between the two.
- *One permit* (one or two cores): the limiter still admits two derivations; the second waits for the permit. It holds its admission and the caller's passphrase buffer, and no Argon2id memory, which is allocated inside the job. Other pool work waits behind it.
- *Stacks*: every thread gets 2 MiB (`THREAD_STACK`), at least 16 times the 64 KiB scrub of D154, checked at build time.
- *Panics*: module code stops at the boundary of its call (D151). A Core panic reaches the hook of D131, which wipes and aborts. Without the hook (tests) it ends its job only, and rolls the transaction back.

**The life of a partition.** One table holds each partition's life (opening, open, closing) with the generation of its unlock, under one lock (`execution/partition.rs`). Opening, closing and locking are changes of that table, so none acts on a later life, and an unlock during a life is refused (`InUse`).
- An opening has two steps. A pool job re-keys, migrates and opens the files. A thread of the opening's own then delivers the outboxes, starts the writers, and has the partition serve if it was not locked meanwhile. Neither depends on the caller, who may leave.
- That thread is where event consumers run, at most one thread per partition. It holds no pool permit, so another member's unlock goes on, on one permit too. A consumer past its budget (D151) is reported with its partition as `<module>.<consumer>`; the partition is locked, and refused until the consumer returns. Open points state the limit exactly.

**Actions.** `Execution::act` is the only public way to answer an action: it runs the write on the file's writer, then the audit append, in a task of its own. The caller may leave; the write and its entry go on. An entry that is refused gives `ActionError::Unaudited` with the outcome of the call, which alone says whether a write is committed. An action on a module that cannot serve is refused at once (`Unavailable`), and the wait for room in a writer's queue of 64 jobs lasts 5 s at most (`WriterError::Busy`).

**Watchdog.** The loop runs on the first thread, on that thread's own clock, every second or at a tenth of `WatchdogSec=` when that is shorter. A keep-alive leaves when an empty task, given to the runtime at the turn before, has run. With the 30 s meant for the unit, a turn can come 28 s late before systemd acts. A blocked loop and a fully blocked runtime both stop the keep-alives. One blocked worker does not while another is free, whichever it is, nor does a handler that blocks its writer. On a one-core host the runtime has one worker, and blocking it stops them.

**End.** SIGTERM wipes the keys first, on the thread of D154 (1 s at most). Then no job, opening or action starts any more, every partition is locked, queued module calls are refused, the running calls commit, the files close (members' partitions before the household's), partitions still opening are given up, and the actions in progress append their entries: 10 s for all of it. The threads left have 5 s more. The sum is `process::STOP_BOUND`, 16 s. The first thread polls the end and keeps its time, since tokio fires its timers on the runtime's workers only (read in the vendored 1.53.3), which may all be blocked.
- When no thread holds a file or runs a job, the process ends with status 0.
- Otherwise it logs how many threads are left and calls `std::process::abort`. Returning from `main` would run the exit handlers of SQLCipher, which free memory such a thread still uses. The process is not dumpable and its core limit is 0, set at the start and once more before the abort, so no core is written. systemd reports `code=killed, status=6/ABRT`, `Result=signal`, and the unit `failed`; it does not restart a unit it was asked to stop. An open transaction is rolled back at the next open.

**A race found in the storage layer.** SQLite marks itself initialised before SQLCipher's own initialisation has run, so a second thread that opened a file in that gap got "could not key the database". It failed closed, once in about 55 test runs. A debugger that held the initialisation open reproduced it each time. `crates/vilicus-storage/src/connection.rs` now initialises both before any connection opens, and returns a failure instead of hiding it. The next call tries again: SQLite's own part runs again, SQLCipher's does not, since SQLite calls it once per process, so its failure lasts until the process ends. No test reproduces the race itself; a source test holds every connection of the storage layer and the Core to that function, their tests included.

### Dependencies

| Crate | Version | Features | Brought by |
| --- | --- | --- | --- |
| tokio | 1.53.3 | `rt-multi-thread`, `sync`, `time`; no default features | this story |
| sd-notify | 0.5.0 | none | this story |
| pin-project-lite | 0.2.19 | default | tokio |
| toml | 1.2.3 | `parse`; no default features | this story |
| serde_spanned | 1.1.3 | none | toml |
| toml_datetime | 1.1.3 | none | toml |
| toml_parser | 1.1.7 | none | toml |
| winnow | 1.0.5 | none | toml, toml_parser |

**Owner approvals of 2026-12-23**: tokio 1.53.3, mio 1.2.6 and socket2 0.6.7 (the last two for the `net` feature of Story 5.3, not taken here), and toml 1.2.3 with serde_spanned, toml_datetime, toml_parser and winnow, on the condition that `cargo deny`, `cargo audit` and `cargo vet` pass without an advisory exception.

**toml is taken with `parse` alone.** Its `std` feature compiles the same five crates, but also locks and vendors indexmap, hashbrown, equivalent and toml_writer, which nothing compiles and which were not approved.

`vilicus-core` also names `libc` directly, for the constants `O_NOFOLLOW`, `O_NONBLOCK` and `ELOOP`: the version already in the release tree, no new package, no `unsafe`.

**tokio is 1.53.3, not the 1.53.2 of the spine's Stack table.** `cargo deny` and `cargo audit` report RUSTSEC-2026-0386 on 1.53.2: the safe constructors of `AsyncFd` violate I/O safety. The Core does not compile that code, which needs the `net` feature, but story 5.3 will. The version was chosen during the story in place of an advisory exception. Checked before the change:

- The advisory lists `>= 1.51.6, < 1.52.0` and `>= 1.53.3` as patched.
- The published manifests of 1.53.2 and 1.53.3 differ in the version alone, so features and dependencies are the same; `Cargo.lock` changes by tokio's version and checksum.
- The changelog of 1.53.3 has no entry for `rt-multi-thread`. It has one for `sync`: closing a semaphore wakes its waiters after releasing the lock instead of under it (tokio pull request 8529). The blocking pool closes its semaphore when the Core stops, and gets the fix. The entry on paused time concerns `current_thread`, which the Core does not use.
- The spike of Story 1.15 measured E32 on 1.53.3.

`supply-chain/config.toml` gains an exemption for each crate of the table, at that exact version, `safe-to-deploy`, noted as not reviewed in this project. No imported audit covers them, and nothing was added to `audits.toml`.

## Deviations

1. **AC6, "fsync time"** is the duration of the `COMMIT` statement, and is named so. It includes the write-ahead log's writes and any automatic checkpoint as well as the fsync. The fsync alone would need a VFS shim, so new `unsafe` code.
2. **AD-9 says the keep-alive comes from the home rule loop.** AC3 says the main loop, which is what is built: the rule engine does not exist yet, and a hung rule engine is not a hung Core.
3. **tokio 1.53.3** instead of 1.53.2 (Dependencies), approved by the owner on 2026-12-23.
4. **Plain lines on standard error instead of `tracing`**, which D154 expected here and which is not approved. AC4 of Story 4.2 is tested against these lines for a file key, a DEK, a passphrase and a recovery secret. The capability token is left out: it has no type before Story 10.2.
5. **The key memory harness is not extended**: this story adds no key operation. A test measures the stack depth of the existing ones on pool and writer threads instead.

## Open points

- **Outbox delivery after bring-up, and a consumer that never returns (Story 10.3).** `deliver_outbox` needs, on one thread, the write handle of the source file and those of its consumers. That holds during a partition's bring-up, where it runs unchanged. Afterwards each handle belongs to its writer thread, so nothing delivers the events of later calls until the next unlock. AC2 holds without it. Recommended design: an async task reads a page of pending rows on the source's writer, sends each event as a job to its consumer's writer, where the call commits with its delivery record, then marks the row on the source's writer. A crash between the last two repeats the delivery, which the consumer's record already refuses. The pass is Story 10.3's, AC7.
- **The limit of a consumer that never returns (Story 10.3, AC8 and AC9).** During an unlock the consumers run before the writers start. While one does not return:
  - every module file of its partition is refused. When that is the household's partition, no member reaches the household's data;
  - a household file it read, for a member's event, stays open on its thread. Once the household's partition closed, that file alone is not served again in this process;
  - its thread keeps the keys of the partition's files and those of the household files it was given, though the partition reads `locked`.

  Other members' partitions open. A restart does not help: the attempt is recorded only after the consumer returns, so it is never counted, and the event runs again at each unlock. Recording the attempt first was considered here and left to Story 10.3. It is not a small change: it adds a state of a delivery and a synced write per event in the storage layer, must give the attempt back for a file that is not ready, and gives a crash a meaning it does not have today.
- **Story 5.2** opens `core.db`, which needs a writer of its own, and gives the partitions a link table; it also takes over the alerts, which are only logged today.
- **Story 5.2** also loads the instance key: after the settings are read, in `process::serve`.
- **Story 5.3** needs tokio's `net` feature, which is not enabled; mio 1.2.6 and socket2 0.6.7, which it brings, are approved. Its AC9 holds what this story leaves to it.
- **Story 5.4** sets `Type=notify`, `WatchdogSec=30` (`process::WATCHDOG`), `TimeoutStopSec=30`, above the 16 s of `process::STOP_BOUND`, `LimitMEMLOCK=` and `LimitCORE=0`, and stops the Core before the audit writer (its AC8). A watchdog kill is a SIGABRT, which ends the process without the wipe; no core dump is written, since the process is not dumpable. A stop that ends in the Core's own abort leaves the unit `failed` (End).
- **Stories 5.4 and 5.7**: the Core's user must be able to enter `/etc/vilicus` and read `vilicus.toml`, both of root and written by nobody else (0755 and 0644), or the Core does not start.
- **Stories 6.3, 8.3 and 12.2** use the values, which nothing does yet: the Core reads, checks and logs them.
- **Stories 5.5, 6.1 and 7.1** replace the `run` of the egress proxy, the audit writer and the Gateway.
- **Story 6.2** gives `Execution::act` the real audit append (its AC5), and finds the writes a crash left without an entry (its AC6), which this story cannot.
- **Story 6.3** holds an open question: the key that seals the spool is wiped at SIGTERM.
- The criteria marked "(Story 5.1)" in Stories 5.3, 5.4, 6.2 and 10.3 are proposals for the owner, not decisions.
- **Assumptions to confirm**: the bounds of the settings (backup every 1 to 168 hours, alert 1 to 90 days ahead, spool of 1 000 to 1 000 000 entries), 64 queued jobs per writer and 5 s for room among them, `WatchdogSec=30`.

## Review

An independent review of `756b1134` found no High, 5 Medium, 6 Low and 7 Info. Each was checked against the code, and all hold.

| Finding | Fate | Test that fails without the fix |
| --- | --- | --- |
| M1: exit handlers run beside a thread that uses SQLCipher | Fixed: abort after the bounds | `a_call_that_never_ends_has_the_core_abort_without_a_core_file`, gate `testbed-endless-call-ends-in-an-abort` |
| M2: an abandoned opening, and a stop during an opening | Fixed: one owner of a partition's life | `an_opening_whose_caller_left_serves_and_is_closed`, `the_end_waits_for_a_partition_that_opens` |
| M3: event consumers hold a pool permit | Fixed: a thread of the opening | `a_stuck_consumer_is_reported_and_delays_no_other_partition`. The stuck consumer's own partition stays closed until Story 10.3 (Open points) |
| M4: a caller that leaves, or a stop, loses the audit entry | Fixed: `Execution::act` | `an_action_whose_caller_left_is_audited`, `the_end_waits_for_the_audit_entry_of_an_action` |
| M5: no bound on the wait for a permit | Fixed: 4 seconds for both waits | `a_derivation_without_a_permit_in_time_is_refused_and_gives_its_admission_up` |
| L1: a stop misses a close in progress or a late opening | Fixed with M2: the stop waits for every life of the table | `the_end_waits_for_a_partition_that_opens`; the close in progress has no test of its own |
| L2: a blocked worker that keeps the timers stops the keep-alives | Fixed: the loop keeps its own time. Confirmed in the vendored tokio 1.53.3, which hands the timers over early only under `tokio_unstable` | `a_blocked_worker_does_not_stop_the_keep_alives` |
| L3: a failed initialisation is discarded | Fixed: an error, tried again; no readiness without it | `a_failed_initialisation_is_reported_and_tried_again`, `a_core_without_its_storage_library_never_reports_ready` |
| L4: tests that sleep | Fixed: they wait for what they need, by a message, a gate or the limiter's order | - |
| L5: a close may lock a later unlock, and a lock during an opening is lost | Fixed: the lock names its generation | `an_earlier_unlock_locks_nothing_of_a_later_one`, `a_partition_locked_while_it_opens_does_not_serve` |
| L6: the bound of the stop is 16 s, not 15 | Fixed: `process::STOP_BOUND`, and the note for Story 5.4 | - |
| I1, I2, I3, I7 | Fixed: handles close before they are reported closed; the text on a panicked job; `ActionError::Unaudited`; no consumer on the pool | `an_unaudited_action_gives_its_outcome` (I3) |

Not changed:

- **I4**, the host refuses a thread to the pool: tokio 1.53.3 then leaves the job queued until a blocking thread is free or a later job starts one, and reports nothing. `TasksMax=` of the unit (Story 5.4) must leave room for the pool, the workers and one writer per open file. A delivery or writer thread the host refuses is an error, and the partition is locked again.
- **I5**, a stalled journal blocks the main loop: the lines are few, and a Core whose log is stuck is restarted. Structured logging is the owner's decision.
- **I6**, SIGINT and SIGHUP end the Core without the wipe: systemd sends SIGTERM. A Core run by hand in a terminal is a development use, and handling more signals changes D154.

### Second review

A second review, of `80d4b5f6`, found M1 to M5 and L1 to L6 closed, and 5 new Low and 5 Info.

| Finding | Fate | Test that fails without the fix |
| --- | --- | --- |
| N1: the limit of M3 is not stated exactly, and the alert suggests a restart | The limit is stated (Open points) and the alert says that a restart runs the consumer again. Bounded attempts are Story 10.3's, AC9 | `a_stuck_consumer_is_reported_and_delays_no_other_partition` |
| N2: a refused call reported as committed | Fixed: the error carries the outcome | `an_unaudited_action_gives_its_outcome` |
| N3: actions pile up behind a stuck handler | Fixed: refused at once when the module cannot serve, and a bounded wait for room. The 64 jobs already queued wait for the handler | `an_action_on_a_module_that_cannot_serve_is_refused_at_once`, `a_job_without_room_in_the_queue_is_refused_in_time` |
| N4: the bounds of the end need a worker | Confirmed in the vendored tokio 1.53.3 and fixed: the first thread keeps the time | `the_end_is_bounded_when_every_worker_is_blocked` |
| N5: the criteria live only here | Moved to Stories 5.3, 5.4, 6.2 and 10.3, completed; the conflict of 6.3 is an open question there | - |
| R2-I1, R2-I2, R2-I4, R2-I5 | Text: the decision names D151; the table above; `CloseReport::ended`; `Execution::act` | - |

R2-I3 is not changed: `ModuleStates::lock_partition` and `unlock_partition` stay public, since the testbed's gates use them, and the order of closing, members before the household, is documented on `PartitionOpening::household` and kept by the stop, not enforced.

## Drafted decision text

For `doc/decisions.md`, title "Core process, its settings file and its execution model", status Accepted once the owner agrees:

> **D164. Core process, its settings file and its execution model.** Amends AD-22, AD-9, D151 and D154. Context: story 5.1 builds the Core process on the values of D136; AD-9 takes the watchdog's keep-alive from the home rule loop, D154 expects `tracing`, and AD-22 names the settings file without saying what a missing or a wrong one does. Decision: the Core sets its key memory up as its first action, reads its settings, initialises SQLCipher, then starts its runtime. `/etc/vilicus/vilicus.toml` is read while the process is hardened, has one thread and holds no key. A missing file gives the defaults; any other obstacle, and a file that is not wholly accepted, keeps the Core from starting. The file and its directory must belong to root, be no link and be writable by nobody else, and the file is opened once, checked and read, 16 KiB at most, on that one descriptor. Only the three settings of D113 are accepted, as whole numbers within compiled-in bounds; a refusal names the setting and its bounds, or the line, and never repeats the file, an unknown key included. The owner approved on 2026-12-23 tokio 1.53.3, mio 1.2.6 and socket2 0.6.7, and toml 1.2.3 with serde_spanned, toml_datetime, toml_parser and winnow, provided that cargo deny, audit and vet pass without an advisory exception; toml is used with its `parse` feature alone. The blocking pool has the cores minus one permits, at least one; it runs the Core's own code only, never a module's. An Argon2id derivation takes its admission before its permit, has the 4 seconds of D128 for both, and allocates its memory once it holds both. One owner holds each partition's life, from unlock to the close of its files; the event consumers due at an unlock run on a thread of that opening, and one past its budget has the whole partition locked and reported, where D151 lets the other files proceed. An action runs from its write to its audit entry whether or not its caller stays; one on a module that cannot serve is refused at once, and one whose entry is refused is answered with the outcome of its call. The keep-alive comes from the main loop, which keeps its own time, every second against a `WatchdogSec=` of 30 seconds, and only while the runtime runs tasks. The Core reports no readiness when SQLCipher could not be initialised. Every thread that may run a key operation has a 2 MiB stack. The time of a write is recorded as that of its `COMMIT`. On SIGTERM the keys are wiped first, then the running calls commit, the files close and the actions in progress are audited, within 16 seconds that the first thread counts; when a thread still runs then, the process aborts, without a core dump, rather than run exit handlers that free what the thread uses. The Core logs plain lines on standard error, which journald keeps. Consequences: a typing error in the settings file keeps the household's services down until the operator corrects it, which the log line makes quick; a hung rule engine does not restart the Core, so the story that builds it supervises it; on one or two cores a derivation delays all other pool work; a stop during a call that never ends leaves the unit failed; until story 10.3 splits outbox delivery between the writers, events committed after an unlock wait for the next one, and a consumer that never returns keeps its partition closed at each unlock, for every member when it is the household's, and may keep a household file it read from being served again.

## Exact edits for documents this story does not touch

- `doc/architecture-spine.md`, Stack table: `| tokio | 1.53.2 |` becomes `| tokio | 1.53.3 |`, and after the `sd-notify` row: `| toml (settings file of the Core) | 1.2.3, pinned exactly, with the `parse` feature only |`.
- `doc/architecture-spine.md`, AD-22: after "non-secret configuration in `/etc/vilicus/vilicus.toml`", add ", which with its directory belongs to root and is writable by nobody else: a missing file gives the defaults, and one that is refused keeps the Core from starting (D164)".
- `doc/decisions.md`: the D164 record above, its row in the table, and "amended by D164" on D151 and D154.
- `doc/architecture-spine.md`, AD-9: "The Core unit uses `WatchdogSec=` with a keep-alive from the home rule loop." becomes "The Core unit uses `WatchdogSec=` with a keep-alive from the Core's main loop, sent only while the runtime still runs tasks."
- `doc/stories/sprint-status.yaml`: story 5.1 to `review`.

## Result

| Criterion | Result | Evidence |
| --- | --- | --- |
| AC1 (AD-2, D1) | **Pass** | `crates/vilicus/tests/roles.rs`: each role in its own process; six wrong command lines print the usage, exit 2 and repeat nothing. |
| AC2 (AD-9, E32) | **Pass** | `a_blocked_handler_delays_only_its_own_file`, `each_open_file_has_a_writer_thread_of_its_own`, `no_more_jobs_run_at_once_than_the_pool_has_permits`. The values wait for AC7. |
| AC3 (AD-9) | **Pass** | `the_core_reports_ready_keeps_alive_and_ends_in_order`, `testing/vilicus-testbed/tests/watchdog.rs`, and the gates `package-core-ready-and-stopped`, `testbed-hung-core-is-restarted` and `testbed-endless-call-ends-in-an-abort` under systemd in the Debian 13 VM. |
| AC4 (AD-22) | **Pass** | `settings.rs`, one test per refusal of the content; `settings/file.rs`, one per refusal of the file or its directory; the gate `package-core-checks-its-settings-file` for a user without the permission and a file of another owner; the ignored variables and the refused key option in `roles.rs`. |
| AC5 (D136, D128) | **Pass** | `the_pool_has_a_permit_fewer_than_the_cores_and_at_least_one`, `two_admitted_derivations_run_one_after_the_other_on_a_single_permit`, `a_derivation_waiting_for_a_permit_holds_no_working_memory`. |
| AC6 (D136) | **Pass**, with deviation 2 | `an_action_is_answered_and_counted_after_the_audit_acknowledgement`, `an_action_whose_audit_entry_is_refused_is_not_answered`, `a_storage_stall_is_told_from_queueing`, `the_end_waits_for_the_audit_entry_of_an_action`. The audit append is a stand-in until Story 6.2. |
| AC7 (D116) | **Not run** | It needs the reference host. In one session there: `bash spikes/core-execution/run.sh`, then `E12_HOST=reference bash oracles/argon2id/run.sh --bench`. |

No latency was measured in this story: the only numbers are those of the spike.

**Gates**, on an LF export of commit `03cf9f1a`, the last one that changes code, after the settings file:

- `cargo fmt`, `clippy -D warnings`, `build`: exit 0. `cargo test --workspace`: 1024 passed, none failed, 6 ignored, which the `argon2id` oracle runs.
- `ci` unit tests, `check_workspace.py` (19 crates), `check_supply_chain.py` (100 packages, also `--vendor`), `check_packaging.py`, `check_sqlcipher_source.py`, `release_gates.py check` (4 package, 3 testbed), `check_hpke_wording.py`: exit 0.
- `cargo deny` (0.20.2), `cargo vet` (0.10.2; 8 audited, 73 exempted) and `cargo audit` (0.22.2; no vulnerability, no warning): passed without an exception.
- `ci/key_memory.py`: 134 `PASS`, no `FAIL`, one `SKIP` (the `coredumpctl` check, which needs a host that pipes core dumps to systemd). `oracles/hpke/run.sh`: 9 `PASS`. `oracles/argon2id/run.sh`: 6 `PASS`.
- The Debian 13 VM harness, through `ci/release_gates.py run` with the debug builds of `release_gates.py build` and the four test doubles: all seven release gates passed, `kernel.core_pattern` unchanged.
- Each code commit was linted alone (the whole workspace) and tested on the crates it touches.
- Before the settings file, on `2ed7bf07`: the tests of the execution model and the process ran 20 times in a row beside six busy loops, without a failure.

**Mutations.** 31 were run before the review; four survived the first run:
- *Permit released before the job*: the test runtime had no spare thread, which hid it. The fixture now has some, and three tests catch it.
- *Keep-alive without a probe task*, *commits not reset between jobs*: both pieces of code were redundant and were removed. The probe is back since the review, where the loop no longer depends on the runtime, and a test catches its removal.
- *One changed letter in an error message*: not a behaviour, expected.

For the fixes of the first review, 22 more were run, at least one per finding that changes behaviour, and for those of the second review 6. All were caught.

For the settings file 28 were run, at least one per refusal. One survived, a hexadecimal number read in base 10, because the test used a number that reads the same in both; the test now uses another, and catches it. Two are caught by the package gate alone, as intended: the owner of the file unchecked, and a missing permission taken for a missing file.

**Not run:** the jobs on GitHub's runners (nothing was pushed); the reference host (AC7).
