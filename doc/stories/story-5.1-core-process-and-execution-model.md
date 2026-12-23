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
- `vilicus_core::settings`: the three operator settings, their defaults and bounds, typed. No file is read.
- `vilicus_core::log`: one function that writes a line to standard error.
- The Gateway, the audit writer and the egress proxy are stubs: they say in one line that they are not built, open no socket and wait for SIGTERM. The Core says it opens no socket and no partition.

**Start order.** `start_key_memory` runs first, before any thread, file or secret (D154). The order matters: before `PR_SET_DUMPABLE` 0 a crash could write a core dump; SIGTERM is blocked in the only thread, and later threads inherit the mask, so `start_key_memory` refuses to run beside another thread; the panic hook is in place before the first thread that could panic. The settings come next, then the runtime, then the main loop, which sends `READY=1`.

**Execution model.** The pool has the cores minus one permits, at least one. The cores are those the process may use (`available_parallelism`: CPU affinity and cgroup quota included).
- *Argon2id*: `BlockingPool::derive` awaits the limiter's admission, then the pool permit. This cannot deadlock: a pool job never waits for an admission, since `run` takes a synchronous closure and the admission is only awaited on the runtime, so every held permit is released when its job ends. No cycle exists between the two.
- *One permit* (one or two cores): the limiter still admits two derivations; the second waits for the permit. It holds its admission and the caller's passphrase buffer, and no Argon2id memory, which is allocated inside the job. Other pool work waits behind it.
- *Stacks*: every thread gets 2 MiB (`THREAD_STACK`), at least 16 times the 64 KiB scrub of D154, checked at build time.
- *Panics*: module code stops at the boundary of its call (D151). A Core panic reaches the hook of D131, which wipes and aborts. Without the hook (tests) it ends its job only, and rolls the transaction back.

**Watchdog.** The loop turns every second, or at a tenth of `WatchdogSec=` when that is shorter. With the 30 s meant for the unit, a tick can come 29 s late before systemd acts. The ticks are fired by the runtime's workers and handled by the first thread, so a blocked loop and a fully blocked runtime both stop the keep-alives. One blocked worker, or a handler that blocks its writer, does not.

**End.** SIGTERM wipes the keys first, on the thread of D154. The pool then takes no new job, queued module calls are refused, the running call commits, and the files close, within 10 s, then 5 s for the pool. Members' partitions close before the household's.

**A race found in the storage layer.** SQLite marks itself initialised before SQLCipher's own initialisation has run, so a second thread that opened a file in that gap got "could not key the database". It failed closed, once in about 55 test runs. A debugger that held the initialisation open reproduced it each time. `crates/vilicus-storage/src/connection.rs` now finishes the first open of the process before any other (commit `9b5dc03b`). No test reproduces the race itself; a source test holds every connection to that function.

### Dependencies

| Crate | Version | Features | Brought by |
| --- | --- | --- | --- |
| tokio | 1.53.3 | `rt-multi-thread`, `sync`, `time`; no default features | this story |
| sd-notify | 0.5.0 | none | this story |
| pin-project-lite | 0.2.19 | default | tokio |

**tokio is 1.53.3, not the 1.53.2 of the spine's Stack table.** `cargo deny` and `cargo audit` report RUSTSEC-2026-0386 on 1.53.2: the safe constructors of `AsyncFd` violate I/O safety. The Core does not compile that code, which needs the `net` feature, but story 5.3 will. The version was chosen during the story in place of an advisory exception; the owner approved the crate and has not yet seen this version. Checked before the change:

- The advisory lists `>= 1.51.6, < 1.52.0` and `>= 1.53.3` as patched.
- The published manifests of 1.53.2 and 1.53.3 differ in the version alone, so features and dependencies are the same; `Cargo.lock` changes by tokio's version and checksum.
- The changelog of 1.53.3 has no entry for `rt-multi-thread`. It has one for `sync`: closing a semaphore wakes its waiters after releasing the lock instead of under it (tokio pull request 8529). The blocking pool closes its semaphore when the Core stops, and gets the fix. The entry on paused time concerns `current_thread`, which the Core does not use.
- The spike of Story 1.15 measured E32 on 1.53.3.

`supply-chain/config.toml` gains three exemptions at these exact versions, `safe-to-deploy`, each noted as not reviewed in this project: `tokio`, `sd-notify`, `pin-project-lite`. No imported audit covers them, and nothing was added to `audits.toml`.

## Deviations

1. **AC4, the settings file is not read.** No approved crate reads TOML. The typed settings, their defaults and refusals are built and tested; when the file exists the Core logs that it does not read it.
2. **AC6, "fsync time"** is the duration of the `COMMIT` statement, and is named so. It includes the write-ahead log's writes and any automatic checkpoint as well as the fsync. The fsync alone would need a VFS shim, so new `unsafe` code.
3. **AD-9 says the keep-alive comes from the home rule loop.** AC3 says the main loop, which is what is built: the rule engine does not exist yet, and a hung rule engine is not a hung Core.
4. **tokio 1.53.3** instead of 1.53.2 (Dependencies). Not yet seen by the owner.
5. **Plain lines on standard error instead of `tracing`**, which D154 expected here and which is not approved. AC4 of Story 4.2 is tested against these lines for a file key, a DEK, a passphrase and a recovery secret. The capability token is left out: it has no type before Story 10.2.
6. **The key memory harness is not extended**: this story adds no key operation. A test measures the stack depth of the existing ones on pool and writer threads instead.

## Open points

- **Outbox delivery after bring-up (Story 10.3).** `deliver_outbox` needs, on one thread, the write handle of the source file and those of its consumers. That holds during a partition's bring-up, where it runs unchanged. Afterwards each handle belongs to its writer thread, so nothing delivers the events of later calls until the next unlock. AC2 holds without it. Recommended design: an async task reads a page of pending rows on the source's writer, sends each event as a job to its consumer's writer, where the call commits with its delivery record, then marks the row on the source's writer. A crash between the last two repeats the delivery, which the consumer's record already refuses.
- **Story 5.2** opens `core.db`, which needs a writer of its own, and gives the partitions a link table; it also takes over the alerts, which are only logged today.
- **Story 5.3** needs tokio's `net` feature, which is not enabled.
- **Story 5.4** sets `Type=notify`, `WatchdogSec=30` (`process::WATCHDOG`), `TimeoutStopSec=` above 15 s, `LimitMEMLOCK=` and `LimitCORE=0`. A watchdog kill is a SIGABRT, which ends the process without the wipe; no core dump is written, since the process is not dumpable.
- **Stories 5.5, 6.1 and 7.1** replace the `run` of the egress proxy, the audit writer and the Gateway.
- **Story 6.2** gives `Unacknowledged::acknowledged` the real audit append.
- **Assumptions to confirm**: the bounds of the settings (backup every 1 to 168 hours, alert 1 to 90 days ahead, spool of 1 000 to 1 000 000 entries), 64 queued jobs per writer, `WatchdogSec=30`.

## Drafted decision text

For `doc/decisions.md`, number to be given at merge:

> **Core process and execution model.** Amends AD-9 and D154. Context: story 5.1 builds the Core process on the values of D136; AD-9 takes the watchdog's keep-alive from the home rule loop, and D154 expects `tracing`. Decision: the Core sets its key memory up as its first action, then its runtime. The blocking pool has the cores minus one permits, at least one; an Argon2id derivation takes its admission before its permit and allocates its memory once it holds both. The keep-alive comes from the main loop, whose ticks the runtime's workers fire, every second against a `WatchdogSec=` of 30 seconds. Every thread that may run a key operation has a 2 MiB stack. The time of a write is recorded as that of its `COMMIT`. On SIGTERM the keys are wiped first, then the running calls commit and the files close within a bound. The Core logs plain lines on standard error, which journald keeps. Consequences: a hung rule engine does not restart the Core, so the story that builds it supervises it; on one or two cores a derivation delays all other pool work; outbox delivery after a partition's bring-up needs a pass split between writers, which story 10.3 builds.

## Exact edits for documents this story does not touch

- `doc/architecture-spine.md`, Stack table: `| tokio | 1.53.2 |` becomes `| tokio | 1.53.3 |`.
- `doc/architecture-spine.md`, AD-9: "The Core unit uses `WatchdogSec=` with a keep-alive from the home rule loop." becomes "The Core unit uses `WatchdogSec=` with a keep-alive from the Core's main loop, which a runtime whose workers are all blocked also stops."
- `doc/stories/sprint-status.yaml`: story 5.1 to `review`.

## Result

| Criterion | Result | Evidence |
| --- | --- | --- |
| AC1 (AD-2, D1) | **Pass** | `crates/vilicus/tests/roles.rs`: each role in its own process; six wrong command lines print the usage, exit 2 and repeat nothing. |
| AC2 (AD-9, E32) | **Pass** | `a_blocked_handler_delays_only_its_own_file`, `each_open_file_has_a_writer_thread_of_its_own`, `no_more_jobs_run_at_once_than_the_pool_has_permits`. The values wait for AC7. |
| AC3 (AD-9) | **Pass**, not run in the VM | `the_core_reports_ready_keeps_alive_and_ends_in_order`, `testing/vilicus-testbed/tests/watchdog.rs`, and the gates `package-core-ready-and-stopped` and `testbed-hung-core-is-restarted` under a real systemd 257 in a container. |
| AC4 (AD-22) | **Partly met** | The typed settings and the refusals pass (`settings.rs`), as do the ignored variables and the refused key option (`roles.rs`). Reading `/etc/vilicus/vilicus.toml` waits for a TOML crate. |
| AC5 (D136, D128) | **Pass** | `the_pool_has_a_permit_fewer_than_the_cores_and_at_least_one`, `two_admitted_derivations_run_one_after_the_other_on_a_single_permit`, `a_derivation_waiting_for_a_permit_holds_no_working_memory`. |
| AC6 (D136) | **Pass**, with deviation 2 | `an_action_is_answered_and_counted_after_the_audit_acknowledgement`, `an_action_whose_audit_entry_is_refused_is_not_answered`, `a_storage_stall_is_told_from_queueing`. The audit append is a stand-in until Story 6.2. |
| AC7 (D116) | **Not run** | It needs the reference host. In one session there: `bash spikes/core-execution/run.sh`, then `E12_HOST=reference bash oracles/argon2id/run.sh --bench`. |

No latency was measured in this story: the only numbers are those of the spike.

**Gates**, on an LF export of commit `d47e4459`, the last one that changes code:

- `cargo fmt`, `clippy -D warnings`, `build`: exit 0. `cargo test --workspace`: 995 passed, none failed, 6 ignored, which the `argon2id` oracle runs.
- `ci` unit tests, `check_workspace.py` (19 crates), `check_supply_chain.py` (95 packages, also `--vendor`), `check_packaging.py`, `check_sqlcipher_source.py`, `release_gates.py check`, `check_hpke_wording.py`: exit 0.
- `cargo deny` (0.20.2), `cargo vet` (0.10.2; 8 audited, 68 exempted) and `cargo audit` (0.22.2; no vulnerability, no warning): passed without an exception.
- `ci/key_memory.py`: 134 `PASS`, no `FAIL`, one `SKIP` (the `coredumpctl` check, which needs a host that pipes core dumps to systemd). `oracles/hpke/run.sh`: 9 `PASS`.
- `oracles/argon2id/run.sh`: 6 `PASS`. Its first run, on `2eb51264`, failed: `a_derivation_waiting_for_a_permit_holds_no_working_memory` read the locked memory of the whole process while other tests derived in it. The test now runs in a process of its own (`d47e4459`); the product code did not change.
- Each code commit after `9b5dc03b` was linted and tested alone (`vilicus-core` and `vilicus`).
- The four release gates that run an executable passed on the release build in the harness's systemd container (`ci/vm/systemd-container`, Debian 13, systemd 257), started directly on the development machine. The binaries were those of `2eb51264`; the commit after it changes one test.

**Mutations.** 31 were run on the Core and the executable. Four survived the first run:
- *Permit released before the job*: the test runtime had no spare thread, which hid it. The fixture now has some, and three tests catch it.
- *Keep-alive without a probe task*, *commits not reset between jobs*: both pieces of code were redundant and were removed. Blocked workers still stop the keep-alives, which the tests check.
- *One changed letter in an error message*: not a behaviour, expected.

**Not run:** the Debian 13 VM harness (no `/dev/kvm` on the development machine), so the new gates have not run through `ci/release_gates.py run`; the jobs on GitHub's runners (nothing was pushed); the reference host.
