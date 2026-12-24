---
title: 'Audit writer and HMAC chain'
epic: 6
story: 1
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-31, AD-17, D22, D114, DC-69, D125]
---

# Story 6.1: Audit writer and HMAC chain

As an adult,
I want the audit log kept by its own process in an encrypted, hash-chained file,
So that no other component of Vilicus can rewrite what happened without the change being detectable.

**Acceptance Criteria:**

**AC1 (AD-17, D22)**
**Given** the audit writer unit
**When** it runs
**Then** it is a separate process under its own static user, listening on `audit/append.sock` for the Core only (the Core identified by its unit with the method of Story 5.3 AC2, D125: `SO_PEERPIDFD` at accept, pid listed in the Core unit's `cgroup.procs`, a failed `SO_PEERPIDFD` refused, the connection closed when the verified process exits) and on `audit/admin/admin.sock` for root only (uid 0 by `SO_PEERCRED`)
**And** a plugin, an AI process or the Gateway that connects to either socket is refused (test)

**AC2 (FR-31, D114, DC-69)**
**Given** the audit key delivered as the audit writer's systemd credential
**When** the writer opens `audit.db`
**Then** it is a SQLCipher file under a key derived from the audit key with the label `vilicus/v1/audit/db`, opened by the audit writer only, in the subdirectory owned by its user

**AC3 (AD-17, D22)**
**Given** an entry appended through the append socket
**When** the writer stores it
**Then** the entry carries an HMAC under the audit key covering the previous entry's hash, forming one chain
**And** the writer only appends: no socket message updates or deletes an entry

**AC4 (FR-31, AD-17)**
**Given** the entry type in `vilicus-proto`
**When** an entry is built
**Then** it has the fixed shape of `doc/architecture.md` section 14: time, principal, task, capability token id, action, tier, opaque identifiers, canonical parameter hash, taint and outcome
**And** the type has no field for a parameter value in clear

**AC5 (Story 5.3) (AD-24, AD-55, D166)**
**Given** the audit writer, which must learn the `ControlGroup` of `vilicus-core.service` to identify the Core by its unit, while the units helper serves the Core's user alone
**When** it asks
**Then** it asks the same executable, `vilicus-units`, behind a socket unit of its own (`units/audit.sock`, mode 0600, of its own user), whose list holds `vilicus-core.service` and nothing else, and which knows no `start` and no `stop`
**And** the profile check of Story 5.4 AC4 covers those two units, and a caller of another user is refused (test in the Debian 13 VM)

**AC6 (Story 5.4) (AD-17, D154, D167)**
**Given** the audit writer with the Core's connection open
**When** it receives SIGTERM
**Then** it takes no new connection and serves the open one until the Core closes it, within a bound above the 30 seconds the Core's stop may take, and its unit's `TimeoutStopSec=` is above that bound
**And** a Core that ends after it, because an operator stopped the audit writer by name, still has its last entries recorded or in the spool (test in the Debian 13 VM)

**AC7 (Story 5.4) (AD-17, D167)**
**Given** an entry the Core must spool after it wiped its keys
**When** the spool is written
**Then** the story states which key seals it, one that the wipe does not remove

**Dependencies:**
- Story 5.3 (unit identity of a peer, and the units helper)
- Story 5.7 (audit writer unit, user, data subdirectory and audit key credential)
- Story 4.3 (audit database key label)

**References:**
- `doc/prd.md` FR-31
- `doc/architecture-spine.md` AD-17, AD-55
- `doc/architecture.md` section 14
- `doc/decisions.md` D22, D114
- `doc/key-management.md` section 2 (audit key)

## Implementation Notes

**The pieces.**

| Where | What |
|---|---|
| `vilicus-crypto`: `audit_chain.rs` | `AuditChainKey`, derived from the audit key: the hash of a record, and its check |
| `vilicus-types`, `vilicus-proto`: `audit.rs` | The entry, what is stored, the messages of both sockets and their errors |
| `vilicus-storage`: `audit_db.rs` | `audit.db`: made, opened, added to. Its connection reads and inserts, and nothing else |
| `vilicus-audit` | The writer: keys, log, sockets, start and stop |
| `vilicus-units` | One more question, from one more user, behind `units/audit.sock` |
| `vilicus-core`: `instance.rs` | The permit of a new log, left with the audit key |
| `testing/vilicus-testbed`: `audit.rs` | A client of both sockets, and the entry the Core of the testbed sends as it stops |
| `ci/vm/gates/audit_writer.sh`, `audit_order.sh` | The shipped writer in the Debian 13 VM |

**An entry (AC3, AC4).** The Core sends an `AuditEntry`, whose id is the `call_id` of the request. The writer wraps it in an `AuditRecord`, encodes that in canonical CBOR, and stores the bytes with their number, id and hash. The hash covers those bytes, so whatever the type gains later is covered too. The answer goes out after the commit, which SQLite makes durable, and holds the number and the hash. A parameter has one field, for its hash: the type has no free text and no map, and the names of actions and errors have a checked form.

**The chain.** `doc/key-management.md` section 2 has the label of the key, and D171 the bytes. The known answers of `audit_chain` were computed with Python's `hmac` and `hashlib`, from the bytes D171 names, by a script that shares no code with the crate.

**The states of the writer.** Without its key, its log, or with a log it cannot use, the writer runs and answers each request with why. That way the Core learns it from the writer and not from a socket that is missing, and the operator reads in the journal what to do. A log that is missing, or a full disk, is tried again at each request. A damaged one is refused until the writer is started again: an end found moved must not be taken for the end a moment later.

**A log that lost its name.** SQLite goes on writing to a file that was renamed or removed, and the entries would go where nobody finds them. Before each entry the writer compares the file that has the name with the one it opened.

**The stop (AC6).** At SIGTERM the wipe removes the audit key and the key of the file, which SQLCipher has already taken; the chain key stays, for the last entries. The writer closes its listeners, waits for the Core's connection to end, 40 seconds at most, closes the file after a checkpoint, and ends.

**AC7.** No key seals such an entry: a stopping Core spools nothing. D171, point 8, has the reason and what it costs. Story 6.3 builds the spool on that.

## Deviations

- *AC3 says "an HMAC under the audit key".* The key is one derived from the audit key, with its own label, as every other use of a key in the project. The audit key itself then need not stay in memory.
- *AC1 says the append socket is for the Core only, by its unit.* The mode of the socket and the writer's group keep others out as well, so the Core's unit has one more group, `vilicus-audit`. The unit of a peer is checked whatever the group.
- *AD-55 had the administration directory "readable by root only".* It belongs to the writer's user, mode 0700, since the writer makes the socket. The writer refuses its own user there, as any other but root.
- *AD-3 kept `vilicus-crypto` and `vilicus-storage` for the Core.* The writer needs both, for its key and its file.
- *AC6 wants the last entries "recorded or in the spool".* They are recorded; there is no spool before Story 6.3.
- *AC2 of Story 5.7* made `vilicus instance create` draw a new audit key where only that key was missing. It no longer does so beside an audit log, which that key would not open.

## Choices made without the owner

All are provisional until the owner has read them.

| Choice | Alternatives | What each costs |
|---|---|---|
| A log begins only where root left the file `new-log` | The writer makes a log when its directory is empty. Root makes `audit.db` in `vilicus instance create`. A command `vilicus audit create` | The first hides a lost log. The second has root write a file of another user with SQLCipher. The third is one more command, and may still come with Story 6.4; the file costs the operator one line of shell |
| `vilicus instance create` refuses beside an audit log whose key is gone | A new key and a new log, the old one renamed | The operator moves the log away by hand; the other way sets a household's history aside without a word |
| The writer runs without a key or a log, and answers errors | It ends, and systemd starts it again | It shows as active while it records nothing; the journal and each answer say so |
| A damaged log is refused until a restart; a missing one or a full disk is tried again | Try again always, or never | A restart by hand after a repair |
| The writer links `vilicus-crypto` and `vilicus-storage` | Its own code for the locked pool and SQLCipher | AD-3 is amended; the other way has two implementations of key handling |
| The Core's unit gets the group `vilicus-audit` | A socket open to all, with the check of the unit alone | One line in the Core's unit; the other way lets every local user take the writer's connections |
| 40 seconds for the last entries, 50 in the unit | A shorter bound, below the 30 the Core may take | An operator who stops the writer alone, while the Core runs, waits 40 seconds |
| The same id with other content is a conflict | The first content wins, silently | The Core must send an entry again the same to the byte |
| A stopping Core spools nothing (AC7) | A spool key kept until the end | R70; the other way keeps a key derived from the instance key for up to 15 seconds after SIGTERM |
| A third copy of a small function that waits for the first of two events | Move it to `vilicus-peer` | A few lines twice more; moving it touches the Core and the egress proxy, and is a change of its own |

## Open points

- **6.2:** an entry made again from a call record must be the same to the byte, its time included; or the Core takes the conflict as "already recorded". The answer to an entry does not say the id of the log, so the Core does not notice that the log is another one.
- **6.2:** the creation of an instance has no entry yet: the command runs while the writer has no log.
- **6.3:** an entry that comes late, from the spool, is a new kind of `AuditRecord` and of `AuditRequest`. The spool of a stopping Core stays empty (AC7).
- **6.3:** the space that section 17 of `doc/architecture.md` reserves for refusals on a full disk is in no story (R69).
- **6.4:** the check of the whole chain is a new `AuditAdminRequest`. The writer checks the first and last records alone when it opens the log. The status it answers today has the id of the log, its last number and its hash, which is what a later head is compared with.
- **6.4:** `vilicus audit verify` must say that a cut end does not show in the file (R68).
- **Backups:** the administration socket has no request yet for a flush or for the sealed audit key (AD-55).
- No command brings back a lost audit key.
- An overwrite in the middle of the file, under a writer that runs, shows only when that part is read.
- **The VM gates:** each begins with a `dpkg --purge` that does not wait for the lock of dpkg and whose failure is ignored. On a guest that had been up for long, a gate failed as it began, probably for that. A fresh guest, as in CI, did not show it.

## Decision

**D171**, drafted as Proposed. The edits it asks of `doc/decisions.md`, `doc/README.md`, `doc/architecture-spine.md`, `doc/architecture.md`, `doc/threat-model.md` and `doc/stories/sprint-status.yaml` are not applied here, since other stories change the same files: they were handed over as a list of exact replacements. The text:

> **D171. The audit writer: its chain, its log and its stop**
>
> Amends AD-3, AD-17, AD-24, AD-55, D22, D114, D125, D140, D166, D167 and D170.
>
> **1. The chain.** Context: D22 asks for an HMAC chain and gives no format. Decision: each record has a sequence number, from 0 without a gap. Its hash is HMAC-SHA-256 over a label of its own (`vilicus/v1/audit/chain`), a version, the algorithm, the number, the length and bytes of the previous hash, and the length and bytes of the record in canonical CBOR (D130). The key is derived from the audit key with the label `vilicus/v1/audit/chain-mac`, so the audit key itself seals nothing. Record 0 is the opening: the id of the log and its time. Consequences: the bytes can be computed again by any tool that has the key; known answers were computed outside the crate.
>
> **2. What the chain proves.** Decision: the documents claim this and no more. Who lacks the audit key cannot change, insert or reorder records, or remove one before the last, without breaking the chain. A compromised Core can leave entries out and add false ones, but cannot change those that are written. A compromised writer, or root, has the key and can write the whole chain again, back to the last hash kept elsewhere. Consequences: a file whose end was cut, or an older copy put back, while the writer was stopped is a whole chain, and nothing in it tells (R68). A running writer sees it at the next entry and records nothing more until it is started again. The writer checks the first and last records when it opens the log; the check of the whole chain is Story 6.4's.
>
> **3. An entry is recorded once.** Decision: the writer answers with the number and hash of an entry once SQLite has made it durable (`synchronous=FULL`). The id of an entry is its `call_id`. The same entry sent again gets the same answer and is not stored twice; the same id with other content is refused as a conflict. No message changes or removes an entry, and the writer's connection to its file can only read and insert. Consequences: after a lost answer the Core sends the entry again, the same to the byte.
>
> **4. A log begins once.** Context: a writer that makes a log where it finds none hides the loss of the old one. Decision: it makes one only where root left the file `new-log` in its directory. `vilicus instance create` leaves it when it makes the audit key, and never beside a log; the writer removes it before it takes an entry. The command makes no audit key beside a log whose key is gone. Consequences: an operator who lost the log makes the file by hand, as `packaging/README.md` says. The Core cannot, since it does not see that directory.
>
> **5. A log that cannot be used.** Decision: without its key, without its log, or with one that is damaged or under another key, the writer runs, changes no file, answers each request with an error of its own and says once in the journal what to do. A missing log or a full disk is tried again at each request; a damaged log is refused until the writer is started again. Consequences: the Core tells a full disk, where it sends again, from a damaged log, where it does not. No space is kept free for refusals on a full disk (R69).
>
> **6. Who is served.** Decision: the writer asks `vilicus-units` which cgroup the Core has, behind a socket of its own (`units/audit.sock`), which knows that one question. It checks each peer as the Core does (D125), with `vilicus-peer`. The append socket has mode 0660 in a directory of mode 0750, and the Core's unit alone gets the writer's group; the administration socket has mode 0600 in a directory of mode 0700, and serves uid 0. There are 4 connections a socket, and 5 seconds for each step of a peer. Consequences: `vilicus-audit` depends on `vilicus-peer`, `vilicus-crypto` and `vilicus-storage`, which AD-3 kept for the Core alone; a second implementation of the locked pool or of SQLCipher's settings would be worse.
>
> **7. The stop.** Decision: at SIGTERM the writer takes no new connection and serves the Core's until the Core leaves, for 40 seconds at most; its unit allows 50 (`TimeoutStopSec=`), and the Core's 30. The wipe leaves the chain key, which the last entries need, and removes the audit key. Consequences: an operator who stops the writer alone, while the Core runs, waits the 40 seconds.
>
> **8. A stopping Core spools nothing.** Context: the Core wipes its keys at SIGTERM before its running actions end (D154), so no key is left to seal an entry into the spool of AD-17. Decision: none is kept for that. An entry the writer does not take at that moment is not spooled. A committed write gets its entry at the next unlock, from its call record (Story 6.2). Consequences: refusals and sign-in events of those last seconds are lost if the writer is down at the same moment (R70). Keeping a key derived from the instance key for up to 15 seconds after SIGTERM would close that gap, and costs more.

**Risks:** R68 (a cut end does not show), R69 (nothing reserved on a full disk), R70 (the last seconds of a Core whose writer is down). **Threats:** T80 (false entries), T81 (a log removed for an empty one).

## Result

All commands ran on 2026-12-23 and 24, on dc9028fc, the last commit that changes a crate, but where it says otherwise: from LF exports, in `rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a` with Rust 1.99.0, and in the Debian 13 VM. After it, aa72ba5c changes one script of the VM gates, and the last commit this file alone.

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass** | Gate `testbed-audit-writer`: the Core's unit adds an entry; the Gateway, the egress proxy, an AI process and a plugin, from their units as shipped and as root, and five users outside them are refused on the append socket, also with the writer's group; the administration socket answers root alone. `sockets/tests.rs`: another unit, another user, and a connection that ends with the process that was verified though its child holds the socket. The refusal of a failed `SO_PEERPIDFD` is a test of `vilicus-peer`, which the writer uses. |
| AC2 | **Pass** | Same gate: `audit.db` and its directory are the writer's, modes 0600 and 0700, and the file is not in clear. `store/tests.rs`: another key does not open it. The gate `package-installs-upgrades-and-goes` runs it on the installed package. |
| AC3 | **Pass** (Deviations) | `audit_chain/tests.rs`: known answers computed outside the crate, and each changed part refused. `audit_db/tests.rs`: the connection changes and removes nothing; a log that was cut, continued or renamed under its writer takes nothing more. `vilicus-proto`: no request changes or removes an entry. |
| AC4 | **Pass** | `an_entry_has_the_fields_of_the_design_and_refuses_another` in `vilicus-proto`. |
| AC5 | **Pass** | Same gate as AC1: the mode and owner of `units/audit.sock`, the one question it answers, each verb and other unit refused, and three other users refused, also when the socket is opened to all. `ci/check_units.py` covers both units. |
| AC6 | **Pass** (Deviations) | Gate `testbed-audit-writer-stops-last`: the entry of an action is recorded when the target, the host or the operator stops both, and when the writer is told to stop first; it takes no new connection then. `sockets/tests.rs`: the bound, and that it lies between the two `TimeoutStopSec=`. |
| AC7 | **Pass** | Stated above and in D171, point 8: no key, since a stopping Core spools nothing. |

**Gates**, all exit 0 but where it says otherwise: `cargo fmt`, `clippy -D warnings`, `cargo build` and `cargo test --workspace` (1487 passed, 7 ignored, and the terminal tests, which have no harness to count them), `check_workspace.py`, `check_supply_chain.py` with and without `--vendor`, `check_packaging.py`, `check_sqlcipher_source.py`, `check_hpke_wording.py`, `check_units.py`, `release_gates.py check` and `build`, both oracles, `cargo deny`, `cargo vet` and `cargo audit`. `ci/key_memory.py` ran on 2c151491, since which `vilicus-crypto` did not change: 163 `PASS`, one `SKIP`, the `coredumpctl` check.

**One CI unit test fails on this branch:** `SpineAgreementTest.test_same_edges`, since AD-3 does not show yet that `vilicus-audit` uses `vilicus-peer`, `vilicus-crypto` and `vilicus-storage`. With the edits of D171 applied to a copy of dc9028fc, all CI unit tests pass. **The branch must not be merged without those edits.**

**In the VM**, each time freshly booted, `vm_harness.py smoke`, then the release gates in the order of CI, with the executables of dc9028fc:

| Guest | Smoke | Release gates |
|---|---|---|
| UEFI, a software TPM (as in CI), gate scripts of aa72ba5c | pass | all 21 pass |
| Neither UEFI nor a TPM, gate scripts of dc9028fc | pass | 20 pass; `package-keys-are-sealed-to-the-tpm` fails at its first line, as it should where there is no TPM |

An earlier round with a TPM failed in the two audit gates: the gate of the TPM takes it from its driver, the kernel gives it back as `tpm1`, and systemd looks for the first alone. The command says so and asks, as it should; the script of the gates did not expect that question, and does now (aa72ba5c).

**Mutations.** 41, each refused by a test at the end: a part left out of the hash; an entry added after another end, to a file that lost its name, or without a commit; a log begun without a permit, or a permit that stays; a peer whose unit, name or user is not checked; no bound on a frame or on the stop; a permit written through a link or beside a log; one more question for the units helper. Two had survived and showed gaps of the tests, since closed: a log sealed under another chain key, and a client that waits without end, which its own test took for one the writer had closed. A third showed a comparison that did nothing, which is gone.

**Each commit** of the story passes by itself `clippy -D warnings` on the workspace, the tests of the crates it touches, `check_units.py` and `check_workspace.py`, and the CI unit tests but for the one named above, from 1f86462d on. aa72ba5c, which changes one gate script, was run in the VM only.

**Not run:** the fuzz job, which needs a nightly toolchain (its new target compiles, and the replay of the seeds passes), and the jobs on GitHub's runners (nothing was pushed). A disk that is really full was not tried in the VM: a unit test limits the pages of the file. A power cut was not tried either: that an acknowledged entry is on disk rests on SQLite's `synchronous=FULL`.
