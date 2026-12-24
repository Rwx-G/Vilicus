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

**What the seal and the numbers cover (AC5).** The seal covers the content, the id of the spool and the number. The numbers that wait are in `core.db`, in a table its rows MAC covers. So an entry altered, swapped, renumbered, removed at the start, in the middle or at the end, a file cut short, an older copy of the file, another spool's file and no file at all are each found, counted and passed over. The alert goes into the queue of `core.db` in the commit that passes over the entry: it is raised once, also through a crash, and nothing loops. An entry whose slot the disk cannot read is treated the same way, as the file is opened too, or it would hold every other one back for good. That rests on the code alone: no test has a disk with bad sectors. A slot that cannot be *written* does stop the spool, until it can.

**What is not detected.**

- An older `core.db` put back while the Core is stopped, together with an older spool or none, or with the last entries, which that `core.db` does not know, cut off or altered. The entries that waited then are sent again and recorded once. Those that came later are missing without a word (R74). An older `core.db` alone loses none that the file still has: the whole file is read as it is opened.
- The last entries of the file cut off, when `core.db` could not be written after them.
- Anything by whoever has the instance key, which root can read.

**Order.** One task decides, so there is one order. While an entry waits, a new one goes behind it, whatever the state of the writer. The first one that waits is what is tried, 1 second after the last failure, or 30 seconds after a writer that took it and never answered, so that such a writer does not hold up each request. Between two rounds of entries from the spool, everybody who asked is answered. A round has one entry more than were answered, and lasts as long as the answers took or 0.1 second, whichever is more. So the spool empties while new ones keep coming, unless the writer takes longer for an entry than the spool does: then the first ones still go, one a round at least, and a full spool refuses what is new. The connection is made in a task beside, so clients that never pause neither keep it from being made nor wait for it.

**What replaces the rule of Story 6.2 after a lost answer.** There, no write begins until the log took an entry, since a writer that ends at each entry still answers a check. With a spool, the entry whose answer was lost is the first that waits. So a tier 1 write goes on, its entry behind that one, and an irreversible or human-only action waits until the spool is empty. The old rule is what holds where there is no spool.

**A late entry needs no variant of its own.** Story 6.1 left room for one. Each entry has the time at which it was made, and the chain has the order in which entries were recorded: a late one shows by the two. An `AuditRequest` variant would have the writer vouch for something it cannot check.

**The emergency set (AC4).** `Authentication::standing` and the `audited` function of the administration service say for each kind whether it is of the set. Both match without a wildcard, and the test over the set matches as well, so device removal, recovery cancel and the kill switch cannot be added without being classed. A failed unlock is not an emergency: otherwise wrong passphrases would use up the room of the right one.

**The setting (AC2).** `audit_spool_size` was read already, and used by nothing; it is used now. A new value applies as soon as the spool is empty. Lowered below what waits, it loses nothing and refuses new writes until fewer wait.

**Two repairs in the writer of Story 6.1** (its second review, N1 and N2). When `audit.db-wal` was replaced under a running writer, its journal and the README of the package now say to move the file that is there away before the restart: a test shows that an older one undoes the merge otherwise. And when the writer cannot look at its files just after a commit, it looks again at the next request, by name and inode, where it took its own write for another's and refused everything until a restart.

**With Story 6.4.** `vilicus audit verify` tells the Core what it found, and the Core keeps it whatever the log and the spool take, as D174 has it: this command alone does not ask first. Its entry goes into the spool like that of a read, and stays in `core.db` when their part is full (`a_broken_log_does_not_lose_the_check_that_found_it` goes past it). It is answered as done and not yet recorded in both cases, which is what the CLI says of it.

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
| Reads go on during an outage, with their entries in the spool, until their part is full | Refuse them from the start; or let them begin with no room | Section 17 has tier 0 go on, and does not name reads when the spool is full. Such a read could not be answered, and its entry would stay in its file: repeated ones would make a module's file or `core.db` grow without a bound |
| **(By the coordinator, after the review)** Reads, and what is refused or fails, take four fifths of the setting at most; a tier 1 write takes all of it, the emergency set the reserve | A share for each client; or none | Reads stop before writes do, and the entries of refusals beyond are not kept. A client that makes real writes can still fill the spool (R75); a share for each client would bound that, and there is no client to count yet |
| **(By the coordinator, after the review)** A read needs no room in the spool while the log takes entries | It needs room at all times | One whose writer leaves just as it runs may find no room: it is not answered, and its entry stays in the file it read |
| `audit verify` keeps its result with a full spool, and its entry in `core.db` then | Refuse it; or keep the result without an entry | `core.db` grows by a row for each run during such an outage. Root alone can run it. Refusing would lose the finding when it matters, and without the entry a check would leave no trace |
| The whole file is read as it is opened | Only the entries `core.db` has as waiting | 22 MB are read at each start by default, 200 MB at the bound. Without it, an older `core.db` lost entries unseen |

## Open points

- **For the owner:** the two choices marked above as the coordinator's, and D173 as a whole, which the owner has not seen. D171 and D172 are approved.
- **What is left of R75:** a client that makes real tier 1 writes while the writer is down fills the spool and so stops all others. A share for each client would bound it; there is no client to count yet.
- **The story that builds the rotation of the instance key** must empty the spool first: what waits is sealed under a key derived from it.
- **The story that changes the form of an audit entry** must still read the older one, or what waited through the upgrade is given up, with an alert that says so.
- **The story that builds lock** should record only a lock that locked something: nothing refuses `Trail::locked`, and a session that repeats it would use up the reserve.
- **An entry that the writer neither takes nor refuses** keeps all others waiting. The README of the package says how to get out of it, which loses what waits.
- **The backup story** settles whether the spool goes into a backup. Without it, a restored host loses the entries that waited, and says how many.
- **The stories that build unlock, lock and recovery** call `Trail::unlocked`, `Trail::locked` and `Trail::recovered`, held to it by review alone. Those that build device removal, recovery cancel and the kill switch class them.
- **The assistant** is to be suspended while the spool is full, by the story that builds it: `AuditSpoolFull` is the alert, raised once the part of the reads is full, and nothing says yet that it is over.
- **Writes that run at the same moment** may each see the last place free. One of them then finds none: it is answered with its outcome and with the word that its entry is not recorded, and its file keeps the entry.
- **A Core that stops** spools nothing (D171, point 8): a write whose entry finds no writer in those seconds keeps it in its file.

## Review

An independent review on 2026-12-24, on `7bfd630e`, found one High, three Medium and eight Low. All hold; none is contested.

| # | Finding | Fate |
|---|---|---|
| H1 | Clients that never pause keep the writer from being found again and the spool from being sent | **Fixed,** in a commit of its own: the connection is made beside the queue. The test first had one client, and passed without a part of the repair; with eight it showed that the replay also had less time than the new entries, which is repaired as well. It runs with a spool that has room and with a full one. |
| M1 | An older `core.db` drops entries, or a whole file, in silence | **Fixed,** in a commit of its own: every slot is read at opening. D173 points 2 and 7, R74 and T84 claim that and no more. |
| M2 | A `core.db` that could not be told of the spool stops reads though the log takes entries | **Fixed:** reads begin when the log takes entries, and the position is tried again at each turn of the thread of `core.db` and by whoever asks. |
| M3 | A test is unsteady, and mutations survive | **Fixed:** the test counts what was sent, and the surviving mutations have tests, but for the sync of the name of a new file, which needs a power cut. Assertions that an alert came *once* could not fail, since alike alerts are one with a count: they look at the count now. |
| L1 | A slot the disk cannot read stops the opening | **Fixed:** it is passed over as an altered one. By the code only. |
| L2 | A Core that stops with a backlog records nothing more | **Fixed:** once the key is wiped, a new entry goes to the writer. |
| L3 | An entry of another version is told as altered | **Fixed:** it is given up with the alert of an entry that is refused. |
| L4 | `AuditEntryLost` can be false | **Fixed** in its wording: the entry is not known to be anywhere. |
| L5 | An entry never taken nor refused blocks the rest | **Stated** in the README of the package, with the way out and what it loses. |
| L6 | N2 opens a fourth change that stays unseen | **Stated:** an edit to D171, point 2. |
| L7 | Section 17 and FR-31 say that tier 0 goes on with a full spool | **Edits** to both. The authoring copy of the PRD needs the same one. |
| L8 | Rotation of the instance key | **Open point.** |

The review proposed the share of R75. It is built as such, by the decision of the coordinator (Choices).

## Decision

**D173**, drafted as Proposed. The edits it asks of `doc/decisions.md`, `doc/architecture-spine.md`, `doc/architecture.md`, `doc/threat-model.md`, `doc/prd.md` and `doc/stories/sprint-status.yaml` are not applied here, since other stories change the same files: they were handed over as a list of exact replacements, made against `be300c62`. The text:

> **D173. The audit spool and the emergency set**
>
> Amends AD-17, D171, D172 and D174.
>
> **1. Where an entry waits.** Context: AD-17 has the Core own a bounded spool, sealed with a MAC. Decision: it is a file of its own, `audit-spool`, beside `core.db`: a ring of slots of one size, each with one entry sealed with AES-256-GCM under a key derived from the instance key by a label of its own (`vilicus/v1/core/audit-spool`). The seal covers the random id of the spool and the number of the entry in it. `core.db` keeps the number of the first entry that waits and of the next one, among the rows its MAC covers. The thread that writes `core.db` is the only one that touches either. Consequences: an entry on the disk shows nothing of what was done. It is no table of `core.db`, because SQLCipher refuses the whole file at the first damaged page, and one altered entry would take the deadlines and the alerts with it.
>
> **2. What is found of a change on the disk, and what is not.** Decision: the whole file is read as it is opened, some 22 MB by default. Every entry in it that opens, from the first number `core.db` has as waiting on, waits, those that `core.db` does not know included. An entry that was altered, moved, removed, cut off or replaced by an older one is found, because its number has no entry that opens. So is a file that was removed, that is no spool any more, that is of another spool or that was put back from an older copy, while `core.db` is the current one. None is ever sent. Each is counted in one alert to the instance admin, committed with the numbers that pass over it, and the entries after it go on. An older `core.db` put back alone loses no entry that the file still has: some are sent twice, which the writer knows. An entry that opens and that this version cannot read is told as such and not as altered. Not found: an older `core.db` put back with an older file or none, or with the last entries, which that `core.db` does not know, cut off or altered; and the last entries cut from the file when `core.db` could not be written after them (R74).
>
> **3. Order, and once.** Decision: one task sends everything to the writer. While an entry waits, a new one goes behind it, and the first that waits is the one that tries whether the writer is back. An entry is passed over only once the writer acknowledged it, or refused it for good, which alerts. It sends them in short rounds, and answers all who asked between two. A round has one entry more than were answered, and as much time as that took, so clients that never pause do not keep the spool from emptying, unless the writer is slower than they are; a slow writer gets one entry a round at least. The connection to the writer is made beside this, and holds nobody up. Consequences: a crash between any two steps sends an entry again, and the writer knows it by its id. An entry has the time at which it was made, so the log needs no other form for one that comes late. Entries that a file still owes (D172, point 3) wait in that file and may come after later ones.
>
> **4. What goes on, by tier.** This replaces what point 4 of D172 refuses; how the log is asked whether it takes entries, and the times it gives, stand. Decision: a read and a write of tier 1 go on while the writer records nothing, and are answered once their entry is in the log or in the spool. A read needs no room in the spool while the log takes entries. What cannot be undone and what only a person may do begins only when the writer records and no entry waits before it. If the writer leaves after that, the entry waits in the spool and the answer says that it is not known to be recorded. An entry that a slow writer has no time for goes into the spool too: that is no outage, and nobody is told of one. After an answer that was lost, D172 lets no write begin until the log took an entry. Here that entry is the first that waits in the spool: tier 1 goes on behind it, and what cannot be undone begins again once it and all others that wait are recorded, whatever a check says meanwhile. Those that passed the check before the Core found out stand, as in D172. The entries of reads, and of whatever was refused or failed, take four fifths of the operator's size at most (`[ASSUMPTION]`); a tier 1 write takes all of it. So no number of reads or refusals stops a write. Once their part is full, reads do not begin and the entries of refusals are not kept; once the spool is full, no tier 1 write begins either. A read could not be answered then, and each one would leave its entry in the file it read, without a bound. The entries of a command of the host count in the spool as well, and leave `core.db` once they are there. One command does not ask first: `vilicus audit verify` has its result kept whatever the log and the spool take (D174, point 4). When its part of the spool is full, its entry stays in `core.db`: that grows by one row for each run, and root alone can run it. Each refusal may be tried again. Without an open `core.db`, and once the Core stops, there is no spool, and everything but the emergency set needs the log. What waits then stays for the next Core, and a new entry goes to the log past it when the writer takes it.
>
> **5. The emergency set.** Decision: each kind of authentication and each command says whether it is of the set of section 17, in a `match` without a wildcard: none can be added without that. Of the set, unlock and lock exist today. Device removal, recovery cancel and the kill switch say so when they are built. The use of a recovery secret is not in that set, and needs the log (this amends D172, point 4). A member of the set asks nobody before it begins. When the operator's size is reached, its entry goes into 1 000 more places (`[ASSUMPTION]`) that nothing else uses, a failed unlock neither. Past these the action still goes on, its entry may be lost, and the instance admin is alerted. No call of a module is of the set.
>
> **6. Size and space.** Decision: `audit_spool_size` in `vilicus.toml`, 10 000 by default, from 1 000 to 100 000. The file is written in full as it is made, 2 KiB for each place: about 22 MB by default. A new size applies once no entry waits. When it is lowered below what waits, nothing is lost and writes are refused until fewer wait. Consequences: this is the space that section 17 reserves for refusals on a full disk: when the audit log has no space, and `core.db` neither, entries still have their places (this closes R69 up to that size). A file system that copies on write, such as btrfs or ZFS, gives no such promise.
>
> **7. A new or an older `core.db` beside a spool.** Decision: with a new one, every entry that opens under the instance key waits again; with an older one, every such entry from the first that it has as waiting on. Those that were sent already are sent again, which the writer knows. No file that holds entries is replaced without a word: those that do not open are counted and told. Consequences: a backup that restores `core.db` alone loses none of the entries that the file still has. The instance key must not change while entries wait: the story that builds its rotation empties the spool first. Whether a backup takes the spool is for the backup story to settle.

**Risks:** R74 (entries that disappear unseen), R75 (a spool that is filled by writes); R69 and R72 are closed. **Threats:** T84 (an entry altered or removed while it waits), T85 (the writer stopped to leave no trace).
## Result

Commands ran on 2026-12-24 on `f812dfab`, the last commit that changes more than documents, but where it says otherwise: from LF exports, in `rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a` with Rust 1.99.0, and in the Debian 13 VM. It holds `feat/epic-6-audit` at `be300c62`, with Stories 6.2 and 6.4.

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass** | `what_waited_is_recorded_first_and_in_order`, `what_waited_is_recorded_once_through_a_crash`, `entries_wait_in_their_order_through_a_restart`, `a_core_db_that_cannot_be_written_loses_no_entry`, `a_client_that_never_pauses_does_not_keep_the_replay_from_going_on`; with the real process, `an_entry_in_the_spool_outlives_the_core`, killed or stopped. The seal: `a_sealed_entry_matches_a_known_answer`, computed outside the crate. In the VM, `testbed-audit-writer-stops-last`: the shipped writer is down, the shipped Core takes commands and is restarted, the log then has each entry once, and `vilicus audit verify` finds its chain whole up to the last. |
| AC2 | **Pass** | The settings tests read the default and the bounds; `another_size_applies_without_losing_an_entry` lowers the size below what waits; `the_space_is_taken_as_the_file_is_made`. |
| AC3 | **Pass** | `what_may_begin_follows_the_tier`, `what_needs_the_log_waits_for_what_waited`, `a_write_runs_or_not_by_its_tier_while_the_audit_writer_is_away`, `no_tier_begins_without_a_place_for_its_entry`, `what_changes_nothing_takes_its_part_only`, `a_read_needs_no_room_while_the_log_takes_entries`, `an_entry_whose_answer_was_lost_goes_before_what_needs_the_log`, and, for the commands of the host, `no_command_changes_anything_while_the_audit_writer_is_away`, which looks at the retry class. |
| AC4 | **Pass for unlock and lock** (Deviations) | `the_emergency_set_goes_on_with_a_full_spool` fills the spool, then its reserve; `a_failed_unlock_does_not_take_the_reserve`; `a_full_spool_refuses_and_keeps_its_reserve`. |
| AC5 | **Pass** | `an_altered_entry_is_left_out_and_holds_nothing_back`, `an_entry_changed_on_the_disk_is_found_and_the_others_are_not_lost`, `an_older_file_or_none_is_found`, `an_older_core_db_loses_no_entry_of_the_file`, `an_entry_changed_moved_or_of_another_spool_or_key_does_not_open`. |

**Gates**, all exit 0: `cargo fmt`, `clippy -D warnings`, `cargo build` and `cargo test --workspace` (1663 passed, 8 ignored, plus the terminal tests), the unit tests of `ci`, `check_workspace.py`, `check_supply_chain.py` with and without `--vendor`, `check_packaging.py`, `check_sqlcipher_source.py`, `check_hpke_wording.py`, `check_units.py`, `release_gates.py check` and `build`, and `ci/key_memory.py` (170 checks passed; the one of `coredumpctl` skipped, as this host has no such pipe). Both oracles ran on `ee7613cb` and not again: this story has not changed the library of `vilicus-crypto` since. It changed no manifest and no lockfile, so `cargo deny`, `cargo vet` and `cargo audit` were not run again.

**Steadiness.** All the Core's tests, 12 runs, four at once, had no failure on this commit. Its audit tests, 30 runs, six at once, had none either, on the same code before it was committed. Just before, three of 30 had failed: a test made for the review let two time limits end at the same moment. It was repaired.

**In the VM** (UEFI and a software TPM, as in CI), freshly booted, on the artefacts of the same commit: the smoke test and every release gate, in one round, all passed.

Earlier rounds had shown gates to be changed for the spool. `package-installs-upgrades-and-goes` compares files, and a Core makes its spool anew for another `core.db`. `testbed-host-cli` counts entries, and that of a refusal now arrives later. `testbed-endless-call-ends-in-an-abort` and `testbed-start-never-brings-the-core-back` had no `core.db`. In one round `package-egress-proxy` failed where it starts a script of its own in the place of the Core, and it passed in every round since. Story 6.4 repaired a race in what the gates share, which may be the cause; this was not verified.

**Mutations.** Before the review, 58 changes of the product code, one at a time, of which 56 were refused by a test. After it, 49 on the code the review changed and around it, before Story 6.4 was merged in: 44 are refused. Three of the five that are left change nothing that a caller sees: how often the loop turns while a connection is made; who says first that the writer is away; and whether an entry found in a slot that is not its own counts when the file is opened. The fourth has `core.db` told of a new entry just after the answer instead of before, which only a crash between the two shows. The fifth does not sync the name of a new file, which only a power cut shows.

**Found under load, and repaired.** Several copies of the Core's tests at once showed three faults of the product. A writer that left, and for which the time ran out at the next attempt, was taken for one with a slow log, and the next write was refused although the writer was well; Story 6.2 found and repaired the same fault at the same time. With eight clients that never pause, the spool did not empty, because the replay had less time than the new entries. And a connection begun while the writer was away, which the repair of H1 brought in, could refuse one request once it was back (`a_connection_begun_before_the_writer_was_back_refuses_nothing`).

**Repaired after a note from Story 6.4 and the review of 6.2.** A read began with a full spool, was not answered, and left its entry in the file it read, each time: it does not begin now. And while the spool was sent, one request was answered for every two entries: now all are answered between two rounds (`a_long_replay_holds_nobody_up`).

Without a `core.db` there is no spool, so without the audit writer nothing begins but the emergency set. A release gate showed that a command of the host then blamed the audit writer when `core.db` was what was missing. It names `core.db` again (`nothing_is_asked_of_a_core_db_that_is_not_open`).

**Each commit** of this story up to `12bf84f6` was linted, built and tested alone. `1b61071a` was built and tested alone. `4831d1a7`, `07084ce0` and `854cdbcf` had all the workspace gates above. Two, `2cdcb0f8` and `fae9f758`, failed a test on the busy host and passed when repeated. The logs of the failures were not kept; that it was the fault of the slow log above, repaired in the next commit, is likely and not verified.

The commits made for the review were each linted and had the Core's tests before the next one; those of `d7b777fd` and `f812dfab`, which change one test, ran with it and what followed.

**Not run:** the fuzz job, which needs a nightly toolchain (no type that comes from outside the Core is new), the jobs on GitHub's runners (nothing was pushed), a guest without a TPM, and a power cut. Nothing unlocks a partition on a host yet, so the emergency set was seen in tests, not in the VM.
