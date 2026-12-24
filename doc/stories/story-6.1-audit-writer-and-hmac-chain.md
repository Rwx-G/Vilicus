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

**A log changed under its writer.** SQLite goes on writing to a file that was renamed or removed, and from the pages it has read of one that was written over. So the writer keeps what `stat` says of `audit.db` and `audit.db-wal` after each of its own writes, and compares before each entry and each status; before it answers an entry it looks again whether both names lead to the same files. D171, point 2, says what stays unseen. The records of a write-ahead log that alone lost its name are nowhere else, so they go into `audit.db`.

**A refused log keeps its files.** The writer judges a log through a connection that SQLite opened read-only, then opens the one that writes. Neither merges the write-ahead log as it closes (`SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE`); only the close of a log that is as it was left does. `audit.db-shm`, which SQLite makes again from the write-ahead log, may change.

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
| Any foreign change of the files of the running log stops the recording, a mode or a hard link included | Compare the inodes alone. Read the whole log again before each entry | A restart by hand after a harmless `chmod`; the first misses an older copy written over the log, the second costs more with each entry |
| The entries of a write-ahead log that lost its name are put into `audit.db` | Change no file at all | One write to a log that is then refused; the other way loses entries that were acknowledged |
| What SQLite left beside a lost `audit.db` is a lost log, and is tried again at each request | Refuse until a restart | None that is known |
| A permit beside an `audit.db` is removed before the log is looked at | Ignore it and say so | Root makes the file again after moving a damaged log away |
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
- A change of the middle of the file while the writer is stopped shows only when that part is read, or with the check of Story 6.4.
- **6.2:** a refused entry is never dropped: the retry class says whether to send it again now or to wait for a human.
- **6.2:** four connections a socket, and one that was checked may stay idle without end: the Core holds one from its start, and closes the old one before it makes another.
- **The VM gates:** each begins with a `dpkg --purge` that does not wait for the lock of dpkg and whose failure is ignored. On a guest that had been up for long, a gate failed as it began, probably for that. A fresh guest, as in CI, did not show it.

## Review

An independent review on 2026-12-24, on 90347d56, found nothing Critical or High, 3 Medium and 8 Low. Each finding was checked against the code first, and all hold.

| # | Finding | Fate |
|---|---|---|
| M1 | Entries are acknowledged into a write-ahead log that lost its name | **Fixed:** both files are compared before each entry, and their names again before the answer. The entries that file held go into `audit.db`. |
| M2 | An older copy written over `audit.db` in place is not seen, though D171 and R68 say so | **Fixed:** size and change time are compared too. D171 point 2, R68 and the README name what stays unseen. The README stops the writer before a log is put back. |
| M3 | The write-ahead log of a refused log is merged and deleted | **Fixed:** a log is judged read-only, and no refused log is merged. Tests and the VM gate leave a write-ahead log by a crash and compare every byte. |
| L1 | The README's step for a new log ends in `Damaged` when a write-ahead log is left | **Fixed:** it is named as a lost log, tried again at each request, and the journal and the README say to move it away. |
| L2 | `vilicus instance create` leaves a permit beside a write-ahead log alone | **Fixed:** it looks for each file SQLite keeps, leaves no permit beside one, and says why nothing is recorded yet. |
| L3 | A permit survives beside a damaged log | **Fixed:** removed before the log is looked at. |
| L4 | `NoLog` and `NoKey` are not retryable, though `NoLog` is tried again | **Fixed** for `NoLog`, which is retryable now. **`NoKey` stays:** systemd gives the key as the writer starts, so no request sent to that process can succeed. The type says that no refused entry may be dropped. |
| L5 | D171 point 1 does not give the bytes | **Corrected.** The known answers were computed again from its text alone. |
| L6 | T81 and D171 point 4 name root alone | **Corrected:** a compromised writer can make the permit, or a log. |
| L7 | Guards without a test | **Tests added** for a known record whose hash does not hold, an answer nobody takes, the fifth connection, and a first record that is no opening. **The three `fsync` calls have none:** the unit tests pass without them, and only a power cut would show the difference, which no gate makes. |
| L8 | A test of the sockets hangs instead of failing | **Fixed:** the child sets its own alarm. |

## Decision

**D171**, drafted as Proposed. The edits it asks of `doc/decisions.md`, `doc/README.md`, `doc/architecture-spine.md`, `doc/architecture.md`, `doc/threat-model.md` and `doc/stories/sprint-status.yaml` are not applied here, since other stories change the same files: they were handed over as a list of exact replacements. The text:

> **D171. The audit writer: its chain, its log and its stop**
>
> Amends AD-3, AD-17, AD-24, AD-55, D22, D114, D125, D140, D166, D167 and D170.
>
> **1. The chain.** Context: D22 asks for an HMAC chain and gives no format. Decision: each record has a sequence number, from 0 without a gap. Its hash is 36 bytes: the version (`u16`, 1), the algorithm (`u16`, 1 for HMAC-SHA-256), then the 32 bytes of the HMAC. The HMAC is over these bytes, in this order: the label `vilicus/v1/audit/chain` in ASCII and one byte 0x00; the version and the algorithm, as above; the number (`u64`); the length of the previous hash (`u32`) and its 36 bytes; the length of the record (`u32`) and its bytes, in canonical CBOR (D130). Integers are big-endian. Record 0 has no previous hash: a length of 0 and no bytes. The key is HKDF-SHA-256 of the audit key, 32 bytes long, with an empty salt and, as `info`, the label `vilicus/v1/audit/chain-mac` in ASCII and one byte 0x00. So the audit key itself seals nothing. Record 0 is the opening: the id of the log and its time. Consequences: the bytes can be computed again by any tool that has the key; known answers were computed outside the crate.
>
> **2. What the chain proves.** Decision: the documents claim this and no more. Who lacks the audit key cannot change, insert or reorder records, or remove one before the last, without breaking the chain. A compromised Core can leave entries out and add false ones, but cannot change those that are written. A compromised writer, or root, has the key and can write the whole chain again, back to the last hash kept elsewhere. Consequences: a file whose end was cut, or an older copy put back, while the writer was stopped is a whole chain, and nothing in it tells (R68). While the writer runs, it alone changes `audit.db` and `audit.db-wal`. It keeps the device, inode, number of links, size and change time each had after its own last write. It compares them before each entry and each status, and before it answers an entry it checks that both names still lead to the same files. So a file removed, replaced, cut or written over in place is seen at the next entry, and nothing more is recorded until the writer is started again. Three changes stay unseen while it runs: one made in place while an entry is being written; one of the same size within the same tick of the file system's clock as the writer's own last write, some milliseconds; and one by whoever sets the clock back for it or writes to the disk below the file system, which root can. Any other change of these files by another process, of an owner, a mode or a hard link, stops the recording too. The writer checks the first and last records when it opens the log; the check of the whole chain is Story 6.4's.
>
> **3. An entry is recorded once.** Decision: the writer answers with the number and hash of an entry once SQLite has made it durable (`synchronous=FULL`). The id of an entry is its `call_id`. The same entry sent again gets the same answer and is not stored twice; the same id with other content is refused as a conflict. No message changes or removes an entry, and the writer's connection to its file can only read and insert. Consequences: after a lost answer the Core sends the entry again, the same to the byte.
>
> **4. A log begins once.** Context: a writer that makes a log where it finds none hides the loss of the old one. Decision: it makes one only where the file `new-log` is in its directory. `vilicus instance create` leaves it when it makes the instance, and never beside a log; root can leave it by hand. The writer removes it before it takes an entry, and also when it finds an `audit.db`, whatever the state of that file. An `audit.db-wal` or `audit.db-shm` without `audit.db` is a log that was lost: no log begins beside it, with or without `new-log`, and the command says so. The command makes no audit key beside a log whose key is gone. Consequences: an operator who lost the log moves what is left of it away and makes the file, as `packaging/README.md` says. The Core cannot make it, since it does not see that directory. A compromised writer can, since the directory is its own; it can as well write a whole log (point 2).
>
> **5. A log that cannot be used.** Decision: without its key, without its log, or with one that is damaged, changed or under another key, the writer runs, answers each request with an error of its own and says once in the journal what to do. It leaves `audit.db` and `audit.db-wal` as they are: a log is judged through a connection that cannot write, and a refused one is closed without a merge of its write-ahead log. There is one exception. When `audit.db-wal` alone lost its name while the writer ran, the entries in it are nowhere else, so the writer puts them into `audit.db`, says whether that worked, and records nothing more until it is started again. A missing log or a full disk is tried again at each request, and both errors say that the entry may be sent again; a damaged log is refused until the writer is started again, and so is a missing key. Consequences: the Core learns whether to send again now or to wait for a human. In neither case may it drop the entry. No space is kept free for refusals on a full disk (R69).
>
> **6. Who is served.** Decision: the writer asks `vilicus-units` which cgroup the Core has, behind a socket of its own (`units/audit.sock`), which knows that one question. It checks each peer as the Core does (D125), with `vilicus-peer`. The append socket has mode 0660 in a directory of mode 0750, and the Core's unit alone gets the writer's group; the administration socket has mode 0600 in a directory of mode 0700, and serves uid 0. There are 4 connections a socket, and 5 seconds for each step of a peer. Consequences: `vilicus-audit` depends on `vilicus-peer`, `vilicus-crypto` and `vilicus-storage`, which AD-3 kept for the Core alone; a second implementation of the locked pool or of SQLCipher's settings would be worse.
>
> **7. The stop.** Decision: at SIGTERM the writer takes no new connection and serves the Core's until the Core leaves, for 40 seconds at most; its unit allows 50 (`TimeoutStopSec=`), and the Core's 30. The wipe leaves the chain key, which the last entries need, and removes the audit key. Consequences: an operator who stops the writer alone, while the Core runs, waits the 40 seconds.
>
> **8. A stopping Core spools nothing.** Context: the Core wipes its keys at SIGTERM before its running actions end (D154), so no key is left to seal an entry into the spool of AD-17. Decision: none is kept for that. An entry the writer does not take at that moment is not spooled. A committed write gets its entry at the next unlock, from its call record (Story 6.2). Consequences: refusals and sign-in events of those last seconds are lost if the writer is down at the same moment (R70). Keeping a key derived from the instance key for up to 15 seconds after SIGTERM would close that gap, and costs more.

**Risks:** R68 (a cut end does not show), R69 (nothing reserved on a full disk), R70 (the last seconds of a Core whose writer is down). **Threats:** T80 (false entries), T81 (a log removed for an empty one).

## Result

All commands ran on 2026-12-24, on a4b39fb1, the last commit before this file changed, but where it says otherwise: from LF exports, in `rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a` with Rust 1.99.0, and in the Debian 13 VM.

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass** | Gate `testbed-audit-writer`: the Core's unit adds an entry; the Gateway, the egress proxy, an AI process and a plugin, from their units as shipped and as root, and five users outside them are refused on the append socket, also with the writer's group; the administration socket answers root alone. `sockets/tests.rs`: another unit, another user, and a connection that ends with the process that was verified though its child holds the socket. The refusal of a failed `SO_PEERPIDFD` is a test of `vilicus-peer`, which the writer uses. |
| AC2 | **Pass** | Same gate: `audit.db` and its directory are the writer's, modes 0600 and 0700, and the file is not in clear. `store/tests.rs`: another key does not open it. The gate `package-installs-upgrades-and-goes` runs it on the installed package. |
| AC3 | **Pass** (Deviations) | `audit_chain/tests.rs`: known answers computed outside the crate, and each changed part refused. `audit_db/tests.rs`: the connection changes and removes nothing; a log that was cut, continued, renamed or written over under its writer takes nothing more, nor does one whose write-ahead log lost its name. `vilicus-proto`: no request changes or removes an entry. |
| AC4 | **Pass** | `an_entry_has_the_fields_of_the_design_and_refuses_another` in `vilicus-proto`. |
| AC5 | **Pass** | Same gate as AC1: the mode and owner of `units/audit.sock`, the one question it answers, each verb and other unit refused, and three other users refused, also when the socket is opened to all. `ci/check_units.py` covers both units. |
| AC6 | **Pass** (Deviations) | Gate `testbed-audit-writer-stops-last`: the entry of an action is recorded when the target, the host or the operator stops both, and when the writer is told to stop first; it takes no new connection then. `sockets/tests.rs`: the bound, and that it lies between the two `TimeoutStopSec=`. |
| AC7 | **Pass** | Stated above and in D171, point 8: no key, since a stopping Core spools nothing. |

**Gates**, all exit 0 but where it says otherwise: `cargo fmt`, `clippy -D warnings`, `cargo build` and `cargo test --workspace` (1501 passed, 7 ignored, and the terminal tests, which have no harness to count them), `check_workspace.py`, `check_supply_chain.py` with and without `--vendor`, `check_packaging.py`, `check_sqlcipher_source.py`, `check_hpke_wording.py`, `check_units.py`, and `release_gates.py check` and `build`. Both oracles, `cargo deny`, `cargo vet` and `cargo audit` ran on dc9028fc, before the review: since then no manifest, lock file or line of `vilicus-crypto` changed. `ci/key_memory.py` ran on 2c151491, since which `vilicus-crypto` did not change either: 163 `PASS`, one `SKIP`, the `coredumpctl` check.

**One CI unit test fails on this branch:** `SpineAgreementTest.test_same_edges`, since AD-3 does not show yet that `vilicus-audit` uses `vilicus-peer`, `vilicus-crypto` and `vilicus-storage`. With the edits of D171 applied to a copy of a4b39fb1, all CI unit tests pass. **The branch must not be merged without those edits.**

**In the VM**, each time freshly booted, `vm_harness.py smoke`, then the release gates in the order of CI, with the executables and the gate scripts of a4b39fb1:

| Guest | Smoke | Release gates |
|---|---|---|
| UEFI, a software TPM (as in CI) | pass | all 21 pass |
| Neither UEFI nor a TPM | pass | 20 pass; `package-keys-are-sealed-to-the-tpm` fails at its first line, as it should where there is no TPM |

**Mutations.** 41 before the review, each refused by a test at the end: a part left out of the hash; an entry added after another end, to a file that lost its name, or without a commit; a log begun without a permit, or a permit that stays; a peer whose unit, name or user is not checked; no bound on a frame or on the stop; a permit written through a link or beside a log; one more question for the units helper. Two had survived and showed gaps of the tests, since closed: a log sealed under another chain key, and a client that waits without end, which its own test took for one the writer had closed. A third showed a comparison that did nothing, which is gone. After the review, 31 more in the checks it asked for: no comparison before an entry or after it, no change time, a merge into a file that changed, a refused log merged as it closes, a permit left beside a log, a lone write-ahead log taken for nothing, no bound on an answer or on the connections. Three survived at first, and each has a test now.

**Each commit** passes by itself `clippy -D warnings` on the workspace, the tests of the crates it touches, `check_units.py` and `check_workspace.py`, and the CI unit tests but for the one named above: those from 1f86462d to dc9028fc before the review, and those from d8b2a7de to a4b39fb1 after it.

**Not run:** the fuzz job, which needs a nightly toolchain (its new target compiles, and the replay of the seeds passes), and the jobs on GitHub's runners (nothing was pushed). A disk that is really full was not tried in the VM: a unit test limits the pages of the file. A power cut was not tried either: that an acknowledged entry is on disk rests on SQLite's `synchronous=FULL`, and no test or gate sees whether the three `fsync` calls of a new log and its permit are made.
