---
title: 'Audit spool and emergency set'
epic: 6
story: 3
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-31, AD-17, D59, D113]
---

# Story 6.3: Audit spool and emergency set

As a member,
I want ordinary work and emergency actions to keep running while the audit writer is down, without losing a single entry,
So that an audit outage neither blocks the household nor opens a gap in the chain.

**Acceptance Criteria:**

**AC1 (AD-17, FR-31)**
**Given** the audit writer is unreachable
**When** the Core must append an entry
**Then** it seals the entry with a MAC under a key derived from the instance key into a bounded spool owned by the Core
**And** when the writer returns, the Core replays the spooled entries in order before any new entry (test: stop the writer mid-run, restart it, verify the chain)

**AC2 (FR-31, D113)**
**Given** the spool
**When** its size is configured
**Then** it holds 10 000 entries by default (PRD assumption) and the size is read from `vilicus.toml` as one of the three operator-tunable values

**AC3 (FR-31)**
**Given** the audit writer is down
**When** an H action is requested
**Then** it is refused with a retryable error, because no administrative action runs without an acknowledged audit entry

**AC4 (FR-31, D59)**
**Given** the spool is full
**When** a write is requested
**Then** it is refused with a retryable error until the writer returns, except the emergency set of `doc/architecture.md` section 17 (unlock, lock, device removal, recovery cancel, kill switch), which proceeds and is spooled
**And** a test fills the spool and checks each emergency action still succeeds while an ordinary tier 1 write is refused

**AC5 (AD-17)**
**Given** a spooled entry altered on disk
**When** the Core replays it
**Then** the MAC check fails, the entry is not appended as valid, and an instance admin alert is raised in the Core alert queue

**Open question for the owner (Story 5.1):** SIGTERM wipes the key pool before the running actions end (D154), so the instance key and what is derived from it are gone when their entries are appended. If the audit writer does not answer at that moment, AC1 cannot seal them into the spool. Recommendation: keep the wipe first and let the stopping Core spool nothing. A committed write then gets its entry at the next unlock from its call record (Story 6.2, AC6), and Story 5.4 stops the Core before the audit writer, so the case needs a writer already down. This gives up the entries of refusals and authentication events of those last seconds, which have no call record, and it holds only if an entry appended late is accepted in the chain. Keeping the spool key alive until the end would close that gap, and would leave a key derived from the instance key in memory for up to 15 seconds after SIGTERM.

**Dependencies:**
- Story 6.2 (append path)

**References:**
- `doc/prd.md` FR-31
- `doc/architecture-spine.md` AD-17
- `doc/architecture.md` section 17 (audit writer unavailable)
- `doc/decisions.md` D59, D113
- `doc/key-management.md` section 2 (instance key)

## Implementation Notes

**The pieces.** `vilicus-crypto/src/audit_spool.rs` seals an entry for its place, under a key that `hierarchy.rs` derives from the instance key by a typed label of its own. `vilicus-storage/src/audit_spool.rs` is the file: a ring of slots of one size, and nothing it decides. `vilicus-core/src/core_db/spool.rs` is the spool, on the writer thread of `core.db`. `vilicus-core/src/audit/link.rs`, the one task that has the connection to the audit writer, is the only one that puts entries there and sends them.

**A crash between any two steps (AC1).** An entry is written in its slot and synced, then the row of `core.db` says that it waits, and only then is anybody answered.

- *Before the slot is whole:* nobody was told that the entry waits. What is there does not open, and the next entry takes the place.
- *Between the slot and `core.db`:* the file is ahead. The next Core finds an entry that opens under the number that comes next, and takes it.
- *After the writer took an entry, before `core.db` passes over it:* it is sent again, and the writer gives the first receipt for its id.
- *While a full disk keeps `core.db` from being written:* entries still go into their slots. A slot is written again only once `core.db` itself has passed over its entry, so none that it thinks waits is lost.

**What the seal and the numbers cover (AC5).** The seal covers the content, the id of the spool and the number. The numbers that wait are in `core.db`, in a table its rows MAC covers. So an entry altered, swapped, renumbered, removed at the start, in the middle or at the end, a file cut short, an older copy of the file, another spool's file and no file at all are each found, counted and passed over. The alert goes into the queue of `core.db` in the commit that passes over the entry: it is raised once, also through a crash, and nothing loops. An entry whose slot the disk cannot read is treated the same way, or it would hold every other one back for good.

**What is not detected.**

- An older `core.db` and the older spool that goes with it, put back together while the Core is stopped. The entries that waited then are sent again and recorded once. Those that came later are missing without a word (R74).
- The last entries of the file cut off, when `core.db` could not be written after them.
- Anything by whoever has the instance key, which root can read.

**Order.** One task decides, so there is one order. While an entry waits, a new one goes behind it, whatever the state of the writer. The first one that waits is what is tried, 1 second after the last failure, or 30 seconds after a writer that took it and never answered, so that such a writer does not hold up each request. Between two rounds of entries from the spool, everybody who asks is answered. A round has one entry more than were answered, so the spool empties while new ones keep coming, and ends after 0.1 second, so a slow writer gets one.

**What replaces the rule of Story 6.2 after a lost answer.** There, no write begins until the log took an entry, since a writer that ends at each entry still answers a check. With a spool, the entry whose answer was lost is the first that waits. So a tier 1 write goes on, its entry behind that one, and an irreversible or human-only action waits until the spool is empty. The old rule is what holds where there is no spool.

**A late entry needs no variant of its own.** Story 6.1 left room for one. Each entry has the time at which it was made, and the chain has the order in which entries were recorded: a late one shows by the two. An `AuditRequest` variant would have the writer vouch for something it cannot check.

**The emergency set (AC4).** `Authentication::standing` and the `audited` function of the administration service say for each kind whether it is of the set. Both match without a wildcard, and the test over the set matches as well, so device removal, recovery cancel and the kill switch cannot be added without being classed. A failed unlock is not an emergency: otherwise wrong passphrases would use up the room of the right one.

**The setting (AC2).** `audit_spool_size` was read already, and used by nothing; it is used now. A new value applies as soon as the spool is empty. Lowered below what waits, it loses nothing and refuses new writes until fewer wait.

**Two repairs in the writer of Story 6.1** (its second review, N1 and N2). When `audit.db-wal` was replaced under a running writer, its journal and the README of the package now say to move the file that is there away before the restart: a test shows that an older one undoes the merge otherwise. And when the writer cannot look at its files just after a commit, it looks again at the next request, by name and inode, where it took its own write for another's and refused everything until a restart.

## Deviations

- *AC1 says "with a MAC".* Entries are sealed with AES-256-GCM, whose tag is that MAC. It costs nothing more, uses a primitive the crate already has, and keeps what waits as unreadable as the log.
- *AC1 says "before any new entry".* Entries that a module's file or `core.db` still owes (Story 6.2) wait there, not in the spool, and may be recorded after later ones. So may those a Core takes before it opened `core.db`.
- *AC4 names five emergency actions.* Unlock and lock exist; no product path calls `Trail::unlocked` or `Trail::locked` yet, so tests drive them. The three others are not built.
- *Section 17 suspends the assistant* when the spool is full. There is no assistant yet.
- *The use of a recovery secret* went on without the writer in Story 6.2. It is not in the set of section 17, so `Trail::recovered` now takes the attempt itself and does not begin it without the log.

## Choices made without the owner

All are provisional until the owner has read them.

| Choice | Alternatives | What each costs |
|---|---|---|
| The spool is a file of its own | A table of `core.db` | One more file to describe and to back up. In `core.db`, one damaged page makes SQLCipher refuse the whole file, deadlines and alerts with it, and AC5 cannot hold |
| Entries are encrypted, not only authenticated | A MAC alone, as AC1 has it | A few dozen bytes an entry. In clear, the entries of an outage would show what `audit.db` hides |
| The space is taken as the file is made: about 22 MB by default | Let the file grow | The space is used even if the writer never fails. A file that grows has no room on the full disk that section 17 is about |
| The setting goes from 1 000 to 100 000, where it went to 1 000 000 | Keep the bound | 100 000 is already 200 MB; a million would be 2 GB |
| 1 000 places more for the emergency set | None; or no bound | 2 MB. Without them a full spool loses the entry of each unlock; without a bound the file could grow for ever |
| Past the reserve an emergency action goes on, and its entry is lost with an alert | Refuse it | A gap in the log, which the instance admin is told of. Refusing would lock members out of their data for a fault of the log |
| Tier 2 and human-only actions wait until the spool is empty | Let them begin once the writer answers | After a long outage they are refused some seconds longer. The other way lets one be recorded before what led to it |
| An entry altered on the disk is passed over, with an alert | Stop until a human looks | The gap is told, not repaired. Stopping would let one flipped bit stop the household |
| With a new `core.db`, every entry of the file that opens is sent again | Give the file up | Entries that were recorded are sent once more, which the writer knows. Giving it up would lose the rest |
| Reads go on during an outage, with their entries in the spool, until it is full | Refuse them from the start; or let them begin with a full spool | They can fill the spool (R75). Section 17 has tier 0 go on, and does not name reads when the spool is full. Such a read could not be answered, and its entry would stay in its file: repeated ones would make a module's file or `core.db` grow without a bound |

## Open points

- **When this and Story 6.4 are merged:** AC1 asks to verify the chain after a replay. The command that walks it, `vilicus audit verify`, is Story 6.4's. Until then the evidence is the count of the shipped writer, which links each entry to the last and checks the last one as it opens. One line at the end of `ci/vm/gates/audit_order.sh` closes this.
- **For the owner:** R75. A client that repeats reads or refused requests while the writer is down fills the spool and so stops every write. A share for each client would bound it; there is no client to count yet.
- **The backup story** settles whether the spool goes into a backup. Without it, a restored host loses the entries that waited, and says how many.
- **The stories that build unlock, lock and recovery** call `Trail::unlocked`, `Trail::locked` and `Trail::recovered`, held to it by review alone. Those that build device removal, recovery cancel and the kill switch class them.
- **The assistant** is to be suspended while the spool is full, by the story that builds it: `AuditSpoolFull` is the alert, and nothing says yet that it is over.
- **Writes that run at the same moment** may each see the last place free. One of them then finds none: it is answered with its outcome and with the word that its entry is not recorded, and its file keeps the entry.
- **For the merge with Story 6.4:** `audit.verify` is of tier 0, so it is refused, retryable, while the spool is full: what the check found is then not kept in `core.db`. The CLI has it from the writer and must say it all the same.
- **A Core that stops** spools nothing (D171, point 8): a write whose entry finds no writer in those seconds keeps it in its file.

## Decision

**D173**, drafted as Proposed. The edits it asks of `doc/decisions.md`, `doc/README.md`, `doc/architecture-spine.md`, `doc/architecture.md`, `doc/threat-model.md` and `doc/stories/sprint-status.yaml` are not applied here, since other stories change the same files: they were handed over as a list of exact replacements, to be applied after those of D172. The text:

> **D173. The audit spool and the emergency set**
>
> Amends AD-17, D171 and D172.
>
> **1. Where an entry waits.** Context: AD-17 has the Core own a bounded spool, sealed with a MAC. Decision: it is a file of its own, `audit-spool`, beside `core.db`: a ring of slots of one size, each with one entry sealed with AES-256-GCM under a key derived from the instance key by a label of its own (`vilicus/v1/core/audit-spool`). The seal covers the random id of the spool and the number of the entry in it. `core.db` keeps the number of the first entry that waits and of the next one, among the rows its MAC covers. The thread that writes `core.db` is the only one that touches either. Consequences: an entry on the disk shows nothing of what was done. It is no table of `core.db`, because SQLCipher refuses the whole file at the first damaged page, and one altered entry would take the deadlines and the alerts with it.
>
> **2. What is found of a change on the disk, and what is not.** Decision: an entry that was altered, moved, removed, cut off or replaced by an older one is found, because the number `core.db` expects has no entry that opens. So is a file that was removed or put back from an older copy. It is never sent. Each is counted in one alert to the instance admin, committed with the numbers that pass over it, and the entries after it go on. Not found: an older copy of `core.db` and of the spool put back together, since nothing on the disk tells its age, and the last entries cut from the file when `core.db` could not be written after them (R74).
>
> **3. Order, and once.** Decision: one task sends everything to the writer. While an entry waits, a new one goes behind it, and the first that waits is the one that tries whether the writer is back. An entry is passed over only once the writer acknowledged it, or refused it for good, which alerts. It sends them in short rounds, and answers all who ask between two; a slow writer gets one entry a round. So a long replay makes nobody wait beyond the time of one entry. Consequences: a crash between any two steps sends an entry again, and the writer knows it by its id. An entry has the time at which it was made, so the log needs no other form for one that comes late. Entries that a file still owes (D172, point 3) wait in that file and may come after later ones.
>
> **4. What goes on, by tier.** This replaces what point 4 of D172 refuses; how the log is asked whether it takes entries, and the times it gives, stand. Decision: a read and a write of tier 1 go on while the writer records nothing, and are answered once their entry is in the log or in the spool. What cannot be undone and what only a person may do begins only when the writer records and no entry waits before it. If the writer leaves after that, the entry waits in the spool and the answer says that it is not known to be recorded. An entry that a slow writer has no time for goes into the spool too: that is no outage, and nobody is told of one. After an answer that was lost, D172 lets no write begin until the log took an entry. Here that entry is the first that waits in the spool: tier 1 goes on behind it, and what cannot be undone begins again once it and all others that wait are recorded, whatever a check says meanwhile. Those that passed the check before the Core found out stand, as in D172. When the spool is full, neither a read nor a tier 1 write begins. A read could not be answered then, and each one would leave its entry in the file it read, without a bound. That holds for a command of the host such as `audit verify` as well: its entries count in the spool, and leave `core.db` once they are there. Each refusal may be tried again. Without an open `core.db`, and once the Core stops, there is no spool, and everything but the emergency set needs the log.
>
> **5. The emergency set.** Decision: each kind of authentication and each command says whether it is of the set of section 17, in a `match` without a wildcard: none can be added without that. Of the set, unlock and lock exist today. Device removal, recovery cancel and the kill switch say so when they are built. The use of a recovery secret is not in that set, and needs the log (this amends D172, point 4). A member of the set asks nobody before it begins. When the operator's size is reached, its entry goes into 1 000 more places (`[ASSUMPTION]`) that nothing else uses, a failed unlock neither. Past these the action still goes on, its entry is lost, and the instance admin is alerted. No call of a module is of the set.
>
> **6. Size and space.** Decision: `audit_spool_size` in `vilicus.toml`, 10 000 by default, from 1 000 to 100 000. The file is written in full as it is made, 2 KiB for each place: about 22 MB by default. A new size applies once no entry waits. When it is lowered below what waits, nothing is lost and writes are refused until fewer wait. Consequences: this is the space that section 17 reserves for refusals on a full disk: when the audit log has no space, and `core.db` neither, entries still have their places (this closes R69 up to that size). A file system that copies on write, such as btrfs or ZFS, gives no such promise.
>
> **7. A new `core.db` beside an old spool.** Decision: every entry that opens under the instance key waits again, those that were sent as well, which the writer knows. Consequences: a backup that restores `core.db` alone loses no entry. Whether a backup takes the spool is for the backup story to settle.

**Risks:** R74 (entries that disappear unseen), R75 (a spool that is filled); R69 and R72 are closed. **Threats:** T84 (an entry altered or removed while it waits), T85 (the writer stopped to leave no trace).

## Result

Commands ran on 2026-12-24 on `d54becfb`, the last commit that changes more than documents, but where it says otherwise: from LF exports, in `rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a` with Rust 1.99.0, and in the Debian 13 VM. It holds Story 6.2 as it was merged into `feat/epic-6-audit`; that branch, at `2c139aa6`, is merged here and adds documents only.

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass, but for the check of the whole chain** (Open points) | `what_waited_is_recorded_first_and_in_order`, `what_waited_is_recorded_once_through_a_crash`, `entries_wait_in_their_order_through_a_restart`, `a_core_db_that_cannot_be_written_loses_no_entry`; with the real process, `an_entry_in_the_spool_outlives_the_core`, killed or stopped. The seal: `a_sealed_entry_matches_a_known_answer`, computed outside the crate. In the VM, `testbed-audit-writer-stops-last`: the shipped writer is down, the shipped Core takes commands and is restarted, and the log then has each entry once, by its count. |
| AC2 | **Pass** | The settings tests read the default and the bounds; `another_size_applies_without_losing_an_entry` lowers the size below what waits; `the_space_is_taken_as_the_file_is_made`. |
| AC3 | **Pass** | `what_may_begin_follows_the_tier`, `what_needs_the_log_waits_for_what_waited`, `a_write_runs_or_not_by_its_tier_while_the_audit_writer_is_away`, `no_tier_begins_without_a_place_for_its_entry`, `an_entry_whose_answer_was_lost_goes_before_what_needs_the_log`, and, for the commands of the host, `no_command_changes_anything_while_the_audit_writer_is_away`, which looks at the retry class. |
| AC4 | **Pass for unlock and lock** (Deviations) | `the_emergency_set_goes_on_with_a_full_spool` fills the spool, then its reserve; `a_failed_unlock_does_not_take_the_reserve`; `a_full_spool_refuses_and_keeps_its_reserve`. |
| AC5 | **Pass** | `an_altered_entry_is_left_out_and_holds_nothing_back`, `an_entry_changed_on_the_disk_is_found_and_the_others_are_not_lost`, `an_older_file_or_none_is_found`, `an_entry_changed_moved_or_of_another_spool_or_key_does_not_open`. |

**Gates**, all exit 0: `cargo fmt`, `clippy -D warnings`, `cargo build` and `cargo test --workspace` (1602 passed, 7 ignored, plus the terminal tests), the unit tests of `ci`, `check_workspace.py`, `check_supply_chain.py` with and without `--vendor`, `check_packaging.py`, `check_sqlcipher_source.py`, `check_hpke_wording.py`, `check_units.py`, `release_gates.py check`, and `ci/key_memory.py` (170 checks passed, on `42db798f`). `release_gates.py build` as well. Both oracles ran on `ee7613cb`; since then `vilicus-crypto` changed only in its key memory harness, by Story 6.2. This story changed no manifest and no lockfile (Story 6.2 has `vilicus-crypto` test an example, with no other dependency), so `cargo deny`, `cargo vet` and `cargo audit` were not run again.

**Runs before these that failed**, on a host busy with other builds. The workspace tests on `ee7613cb`: a terminal test of `vilicus-crypto` (`nothing_typed_after_an_answer_is_left_to_the_shell`) ended by its time limit; it passed six times in a row afterwards. The key memory, three times: twice the host had no memory left to read a source file, once a mapping of 128 MB was gone when the harness came to read it, as Story 6.2 saw. That is likely the space that the C library takes for a moment as a thread starts; this was not verified. In 20 runs of all the Core's tests, four at once, on `ee7613cb`, one failed: `a_connection_that_cannot_be_closed_keeps_its_place`, a test of the sockets with a limit of 20 seconds. This story changed none of these tests, nor what they test. Twenty more such runs, on `535916ec`, had no failure, and neither had twenty of the audit and execution tests with the last two repairs, nor twelve of all the Core's tests on `854cdbcf`, twenty on `42db798f` and twelve on `d54becfb`.

**In the VM** (UEFI and a software TPM, as in CI), freshly booted, on the artefacts of `42db798f`, from which the last commit differs in a helper of the tests only: the smoke test and every release gate, in one round, all passed.

Rounds before that one had shown gates to be changed for the spool. `package-installs-upgrades-and-goes` compares files, and a Core makes its spool anew for another `core.db`. `testbed-host-cli` counts entries, and that of a refusal now arrives later. `testbed-endless-call-ends-in-an-abort` and `testbed-start-never-brings-the-core-back` had no `core.db` (below). In an earlier round `package-egress-proxy` failed where it starts a script of its own in the place of the Core. No code of this story runs at that point, and it passed in every round since. Why it failed was not found.

**Mutations.** 58 changes of the product code, one at a time: 56 are refused by a test, two of them only since a test was made to look for them. The two that are left: a full spool is said in the log each time instead of once, which only repeats a line; and a slot that is not synced, which no test can see without a power cut.

**Found under load, and repaired.** Several copies of the Core's tests at once showed one fault of the product: a writer that left, and for which the time ran out at the next attempt, was taken for one with a slow log, and the next write was refused although the writer was well. Story 6.2 found and repaired the same fault at the same time; one repair and one test are kept. Four tests of the audit path were wrong about time, and are repaired.

**Repaired after a note from Story 6.4 and the review of 6.2.** A read began with a full spool, was not answered, and left its entry in the file it read, each time: it does not begin now (`a_write_runs_or_not_by_its_tier_while_the_audit_writer_is_away` repeats it). And while the spool was sent, one request was answered for every two entries: with a slow writer, others waited more than their 4 seconds. Now all are answered between two rounds (`a_long_replay_holds_nobody_up`, with a full spool and with one that has room).

The first of these two changed more than the full spool: without a `core.db` there is no spool, so without the audit writer nothing begins but the emergency set, a read neither. Three release gates showed it. Two ran a call in a Core with neither, and now make a `core.db`. The third found a fault: a command of the host blamed the audit writer when `core.db` was what was missing. It names `core.db` again (`nothing_is_asked_of_a_core_db_that_is_not_open`).

**Merged with the end of Story 6.2.** Its rule after a lost answer is replaced where there is a spool (Implementation Notes). `an_entry_whose_answer_was_lost_goes_before_what_needs_the_log` has a writer that answers checks and ends at each entry.

One of the runs above, in which a test had failed, also ended with `double free or corruption`. It is the abort that `process.rs` describes: the exit handlers of SQLCipher free what a thread that still runs uses. The failed test had left such a thread. The Core does not run these handlers while the thread of `core.db`, which is also that of the spool, is there. That this was the cause follows from the code and was not reproduced.

**Each commit** of this story up to `12bf84f6` was linted, built and tested alone. `1b61071a` was built and tested alone. `4831d1a7`, `07084ce0` and `854cdbcf` had all the workspace gates above. Two, `2cdcb0f8` and `fae9f758`, failed a test on the busy host and passed when repeated. The logs of the failures were not kept; that it was the fault of the slow log above, repaired in the next commit, is likely and not verified.

**Not run:** the fuzz job, which needs a nightly toolchain (no type that comes from outside the Core is new), the jobs on GitHub's runners (nothing was pushed), a guest without a TPM, and a power cut. Nothing unlocks a partition on a host yet, so the emergency set was seen in tests, not in the VM.
