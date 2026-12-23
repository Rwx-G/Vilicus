---
title: 'Core metadata, durable deadlines and alert queue'
epic: 5
story: 2
status: review
author: Rwx-G
created: 2026-10-16
implements: [AD-30, AD-32, AD-22, D113]
---

# Story 5.2: Core metadata, durable deadlines and alert queue

As an adult,
I want security delays that survive reboots and clock tricks, and alerts that the Core keeps until they are delivered,
So that a veto window or a recovery wait cannot be shortened by restarting the host or moving its clock.

**Acceptance Criteria:**

**AC1 (AD-22, D113)**
**Given** the instance key delivered as the Core unit's systemd credential
**When** the Core starts
**Then** it opens `core.db` under a key derived from the instance key
**And** the household time zone and the Core's runtime policy are stored there

**AC2 (AD-30)**
**Given** a delay longer than a web session (veto, recovery wait, request expiry, unlock window)
**When** the Core creates it
**Then** it is stored in `core.db` as a UTC wall-clock deadline together with the uptime accumulated toward it, and re-armed at every start
**And** a security delay completes only when both the wall clock and the accumulated uptime agree it has elapsed (test: restart the Core mid-delay, then advance only the wall clock)

**AC3 (AD-30)**
**Given** short expiries (tokens, nonces, pairing codes)
**When** they are checked
**Then** they use the monotonic clock, not the wall clock

**AC4 (AD-30)**
**Given** a running Core
**When** the wall clock jumps against the monotonic clock beyond the detection threshold, or wall clock and uptime disagree widely on a security delay
**Then** completion of every pending delay is suspended and stays suspended until a human acknowledges
**And** the suspension is recorded and raises an alert in the queue of AC5

**AC5 (AD-32)**
**Given** a Core component that needs to alert the instance admin or adults
**When** it raises an alert (kind, audience, Core-resolved parameters)
**Then** the alert is persisted in a Core alert queue in `core.db`, survives a restart, and keeps its delivery state per recipient
**And** alert kinds and audiences are closed types, so no free text from a module or a model can enter an alert

**Dependencies:**
- Story 5.1 (Core process)
- Story 4.3 (instance-key-derived keys)

**References:**
- `doc/architecture-spine.md` AD-22, AD-30, AD-32
- `doc/architecture.md` sections 5.2 and 17 (host clock wrong or jumps)
- `doc/decisions.md` D113

## Implementation Notes

**What was built**

- `vilicus_storage::core_db`: the file and its rows. `create_core` and `open_core`; every operation runs in `CoreStore::transaction`.
- `vilicus_types::core_metadata`: the closed sets the rows hold, and `TimeZoneName`. The delays and thresholds are constants of `vilicus_types::limits`.
- `vilicus_core::clock`: both clocks read together, and `ShortExpiry` (AC3).
- `vilicus_core::deadlines`: when a deadline is over and what suspends the security delays (AC2, AC4).
- `vilicus_core::alert`: the alerts as closed types, their stored form, the queue and the way into it (AC5).
- `vilicus_core::core_db`: `core.db` in the running Core: `CoreDb`, its writer thread, `create`.

**Opening (AC1).** The Core reads the instance key from the credential directory systemd makes for its unit, at a fixed path, since it reads nothing from its environment (AD-22). The path assumes the unit name `vilicus-core.service` and the credential name `instance-key`; Story 5.4 confirms both. When the key or the file is missing, damaged or wrong, the Core says why in its log and starts without `core.db`, since members unlock from `wrappers.db` (architecture 5.2 and 17). Nothing then ends a deadline or keeps an alert, and `Execution::clock_trust` answers `Unknown`, which is the strict case. What the host prevents (a full disk, a lock, an unreadable credential) is tried again, by a thread of its own, after 1 second and then after a wait that doubles up to 5 minutes; each failure is logged with its reason, and once it succeeds the instance admin is alerted. A wrong key, damage, a mixed or a missing file is tried once. Nothing in the start creates the file. `core_db::create` is the explicit step for a later command; it refuses to run beside a `core.db` or its write-ahead log, whatever their state, and asks whether `wrappers.db` is new or belongs to a household that lost its `core.db`.

**Clocks.** The monotonic clock is `CLOCK_MONOTONIC`, read by `std::time::Instant`, so without new unsafe code. Nobody can set it, but a time daemon can speed it up; see the limit below. It stands still while the host is suspended, unlike `CLOCK_BOOTTIME`. That is wanted for a delay that gives people time to object: nobody can be told, or veto, through a host that sleeps. The price is that a token lives longer by the time the host slept.

**When a delay is over (AC2).** A deadline stores its end on the wall clock and the accumulated uptime at its start. The accumulated uptime is one number for the whole Core: how long it ran with `core.db` open.

| Case | What happens |
| --- | --- |
| Host suspended | Not counted. Longer than the jump threshold, it is seen as a jump and suspends the delays. |
| Clock set forward or back | Above 60 s in all since the start or the last acknowledgement, a jump. Small steps add up, over restarts too once a pending delay disagrees by 1 h. Below, a delay still waits for both clocks. |
| Clock set back while the host sleeps or is off | Neither clock says how long that was. The doubt ends every expiry, and a security delay goes by its uptime. |
| Any of these with no security delay pending | The clocks are taken as they are and the instance admin is alerted. Nothing is suspended, tier 2 included. |
| Restart in the middle | The time stopped counts on the wall clock only, so the delay ends later by that time. |
| Crash between two saves | The uptime is saved every 60 s, when a deadline ends, when a suspension begins or ends, and at the stop, always as read before the write. A crash loses what passed since the last save and adds nothing. |
| Very long stop | With a security delay pending, the two clocks differ by more than 1 h and the delays are suspended. With none, nothing happens. |
| NTP correction at boot | Within 60 s, nothing. A clock that starts behind the last time seen, then is corrected, gives one suspension to acknowledge when a security delay is pending. |

**Limit: a clock that is sped up.** A time daemon that slews changes the rate of `CLOCK_MONOTONIC`, and the wall clock follows, so nothing disagrees. A hostile time server that keeps it slewing shortens a delay by the rate the daemon allows. At 83 333 ppm, chrony's default, 24 h end after 22 h 09, 48 h after 44 h 18, and 7 days 12 h 55 early. `systemd-timesyncd` hands the kernel up to 0.4 s at each poll, 32 s apart at the least, so about 1.3 % at most: 24 h end 18 min early, 7 days about 2 h 09. At 500 ppm, `maxslewrate 500` in chrony, 24 h end 43 s early. The figures are read from the chrony manual and the sources of systemd 257 and Linux 6.12, not measured. `CLOCK_MONOTONIC_RAW` is not slewed, but no crate of the workspace reads it without unsafe code; the decision offers that remedy. `CLOCK_BOOTTIME` is slewed too. No margin was added: it would lengthen every honest delay by about 2 h a day.

**An expiry.** It is computed from the clocks each time it is read, whether or not its end could be written, so a full disk keeps nothing alive. A doubt on the clocks ends it.

**Suspension (AC4).** It is stored with its alert in one commit and lasts over restarts. The clocks count as untrusted before the write, so also when the disk refuses it. An acknowledgement names the suspension and who gives it, an adult or the instance admin (`Acknowledger`), and every adult is told who, in the same commit. This story does not check that the caller is one of them; Story 11.9 does for an adult, with the step-up, the audit entry and the page, and Story 5.6 for root on the host.

What counts after an acknowledgement is the accumulated uptime alone, all of it since the delay started: before, during and after the suspension. Each pending delay ends at the acknowledged clock plus the uptime it still lacks, so it is never shorter than its whole duration of uptime. One that already has it ends at the next turn. The time the Core was stopped or the host asleep never counts.

**One moment (M1).** SQLCipher authenticates each page alone, so pages of an older copy could stand beside today's. The rows that must agree (the clocks, the deadlines, the suspensions, the copy of the wrapper counter, the ids already given, and with D162 the household key versions) carry one HMAC-SHA-256, under a key derived from the instance key with its own label (`vilicus/v1/core/rows-mac`). It is checked at the opening and at the start of every transaction; a mixed file is refused (`Error::CoreDbMixed`). These tables have no index, since an index has pages of its own that the MAC does not read: what must be unique in them is checked among their rows. The alerts and their deliveries, the runtime policy and the time zone are not covered, so pages of an older copy can change them unseen: they can hide the alert of a suspension, though not the suspension, and bring back an earlier proposed unlock window or time zone. Cost of a whole transaction in release on a memory file system, both reads and the MAC included: 36 to 42 microseconds without a deadline, 132 to 163 with 200 of them.

**An older `core.db` as a whole.** It is a valid file, and nothing in it tells its age. Whoever puts one back, or restores one, gets that day again:

- *Delays*: those pending that day, a vetoed one included, with the uptime of that day, so each still lacks what it lacked. One that was over and not settled is over at once. Suspensions recorded since are forgotten.
- *Alerts*: those raised since are lost, and those delivered since are undelivered again.
- *Counter, and household key versions (D162)*: those of that day, so an older `wrappers.db` put back with it passes. Put back alone, the file is found at the next verified opening of `wrappers.db`, if that one was written in between (`CoreDbBehind`).

Whoever waits for a deadline therefore stores its id, acts on that one only, and checks again what it was for.

**Alerts (AC5).** `Alert` is every adult's or the instance admin's, and each kind has its own parameters: ids made by the Core, numbers, members of closed sets, and names taken from the declaration of a registered module (`DeclaredName`). The target of a refused link request was a string of the request; it is now a registered module or none. One list gives both the writing and the reading of the stored form, and reading refuses what writing does not give.

- *Raising*: `Alerts::raise` writes the log line at once and never waits or fails. The writer stores what waits, in order, and forgets it only after the commit. When it cannot write, alerts wait in memory and are tried again every second; the Core goes on. An alert that must not part from its cause is raised in the transaction of the cause, as a suspension's is.
- *Once per cause*: one row per kind and subject, with a count and a last time, so one faulty source takes one place. A repeat is sent again to whoever has it, with the new count. In memory the same holds, and the counts are true there too.
- *Delivery*: per recipient, `Pending`, `Sending`, `Delivered`, or `Interrupted`. An attempt is committed before anything is sent. A crash leaves it `Sending`, the next start makes it `Interrupted`, and the next attempt tells its caller that it may be a repeat.
- *Bound*: 1000 alerts. Delivered ones leave first. A security alert then takes the place of the oldest other one; another alert is refused. `AlertsDropped` counts every occurrence lost, and needs no room itself. A security alert is never dropped: it is counted on its like, or stored beyond the bound.

The alerts Story 5.1 only logged (faults, stuck consumers, deliveries, bring-up) now go to the queue, and keep their log line.

**The writer.** One thread owns the connection. The main loop asks it for a turn every second and never waits. Other operations wait at most `HANDLER_TIME_BUDGET` to be begun, then get `CoreDbError::Busy` and never run: a deadline that was not stored is always an error to its caller, and an alert is not concerned, since it waits in memory. The writer is told to stop last, stores the last alerts, saves the uptime and closes.

**The stop.** At SIGTERM every key is wiped at once but one: the MAC key of the rows, without which the last alerts and the uptime could not be stored. The writer drops it, which wipes it, after its last transaction and before the last checkpoint. SQLCipher keeps the key of the file in its own memory until that close, and the MAC key opens and forges nothing without it. The two together let their holder forge the rows, which the file key alone does not; but whoever reads the memory of the Core at that moment can read the instance key as well, in the credential that systemd keeps until the unit ends, and both derive from it. A panic wipes this key with the others, and an abort wipes it first.

What an abort loses depends on the writer. When another thread is the one that did not end, it stored everything. When it is stuck itself, or no worker of the runtime was free to tell it to stop, two things are lost: the uptime since its last save, at most a minute and a turn, and the alerts not stored yet, which are in the log only. These are those of the last turn, or all those raised since the writer got stuck. The last commit stands.

**Counter of `wrappers.db` (D155).** `intend_wrapper_write`, then the write, then `confirm_wrapper_write`, or `withdraw_wrapper_write` when the write was refused; `settle_wrapper_counter` after a verified opening, with the copy `wrapper_counter` gave for it. One write is intended at a time, and a reading of the copy or a cross-check waits for it. When another write was made since the copy was read, the cross-check answers `VerifyAgain` and changes nothing. A confirmation or a withdrawal that is refused leaves the write intended, and is tried again. It alerts every adult when `core.db` was new, when an intended write is missing, and when `wrappers.db` is further than any write `core.db` knows.

**One key operation was added**, the MAC of the rows (`CoreRowsKey`). Its known answers were computed with Python's `hmac` and `hashlib`; it is in the key memory harness (`core-rows-mac`) and the stack depth test. `InstanceKey::from_credential`, `core_metadata_key` and the lent key text already were.

### Addition for D162, in commits of its own

D162 is accepted (`a0616376` on `feat/epic-4-keys`). Its two duties for this story are `b9d71714` and, after the review, `f29ec02a`:

- `CoreDb::last_confirmed_version`, over the table `household_key_versions`. `replace_confirmed_version` stores the version of a new enrollment before it commits, in place of any other, so that a version left by an enrollment that failed locks nobody out. `raise_confirmed_version` follows an accepted unlock and never lowers. A member without a row reads as `CoreDbLost`.
- As it starts, the Core opens `wrappers.db` and alerts every adult when it is refused (`WrappersRefused`), or missing while `core.db` knows of a write to it (`WrappersMissing`). A `core.db` that opens late looks again.

## Deviations

1. **AC4, "every pending delay".** A suspension holds the security delays only. A request's expiry and an unlock window end as soon as either clock says so, suspended or not: holding them would keep a request or an unlocked partition alive for whoever moves the clock. Question for the owner.
2. **AC4, tier 2.** AD-30 suspends tier 2 as well. There is no tier 2 yet: its story asks `Execution::clock_trust`, and only `Trusted` lets an action run. After a jump with no security delay pending the answer is `Trusted`, unlike AD-30. Question for the owner, in point 3 of the decision.
3. **AC5, "survives a restart".** An alert raised outside a transaction is stored by the writer right after. A crash in between leaves its log line only.
4. **Recovery.** The wait and its cap are two deadlines, started and ended in one transaction (`start_recovery`, `close_recovery`), so that the redeemed token changes which one is asked, not a stored length.
5. **AC4, a jump with no security delay pending** suspends nothing. It is recorded as an alert to the instance admin (`ClocksMoved`), who can repair the clock; an adult has nothing to do. A delay started right after needs its whole duration of uptime.
6. **AC4, who acknowledges.** An adult, or the instance admin as root on the host, as the owner decided on 2026-12-23.

## Open points

- **Day-based data.** `TimeZoneName` checks the form of a name, not that the zone exists. Computing a local day needs a time zone library; none was added or written. Question for the owner.
- **Story 5.4**: the unit and credential names above, and `After=time-sync.target`, so that a host without a battery-backed clock does not start each time in the past. That target waits only with a unit such as `systemd-time-wait-sync.service` enabled, which needs a bound for a host without network. The installation documents a slew limit of the time daemon: `maxslewrate 500` with chrony is the tightest; `systemd-timesyncd` has no setting for it.
- **Story 9.3**: without `core.db` a member can unlock and no durable deadline can end the window. It ends then on the monotonic clock (`ShortExpiry`), with the shortest length there is a reason for.
- **Story 11.9**: `acknowledge_suspension` takes `Acknowledger::Adult`, and every adult is already told in its commit.
- **Stories 9.x**: whoever cross-checks `wrappers.db` reads the copy, opens the file verified with it, and does both again on `VerifyAgain`, which is no rollback.
- **Story 5.6**: the command by which root acknowledges a suspension; its criterion is added there.
- **Stories 5.6 and 5.7**: the command that calls `core_db::create`, and how a new installation gets its instance key.
- **Story 10.3**: a tool call that faults its module gives its alert to its caller (`HandlerError::Faulted`), who raises it through `Execution::alerts`. Nothing else does.
- **Story 8.1**: who receives an alert, its text, its rate. Alerts to the members of a partition (AD-23).
- **Story 13.2**: the migration of `core.db`. Its version is checked, and another one is refused.
- **Instance key rotation**: the version read is the constant 1.
- **Not in the schema**: the backup public key (4.8), and the other contents of architecture 5.2, each with its story.
- **Not covered by a test**: the lines of `serve` that open `core.db` at the installed path. The function they call is tested on other paths; the release gates of 5.4 and 5.7 can check the installed one. Nor is the place where an abort calls the wipe: nothing outside the process sees its memory between the two. The wipe itself is checked by the key memory harness.

## Review

An independent review found 1 High, 5 Medium, 7 Low and 5 Info. All were confirmed against the code.

| Finding | Fate | Commit |
| --- | --- | --- |
| H1, the only adult in recovery is blocked for ever | Fixed: the instance admin may acknowledge too, as the owner decided. | `29ddc076`; AC6 of Story 5.6 |
| M1, pages of an older file beside today's | Fixed: one MAC over the rows that must agree. | `19e05a01`, `ae1032c3` |
| M2, an expiry held by a full disk | Fixed: computed at each read. | `20204027` |
| M3, a passing failure at the start | Fixed: tried again. | `0a70f52d` |
| M4, one kind of alert fills the queue | Fixed: one row per kind and subject. | `994338b8` |
| M5, a leftover version locks a member out (D162) | Fixed: replace and raise are two operations. | `f29ec02a` |
| L1, a clock that is sped up | Not fixed, stated with its figures. See the limit above. | `8e3f54a8` |
| L2, an expiry lengthened by a stop | Fixed: a doubt ends it. What is left: a clock set back while the Core is stopped, by less than it was stopped, still shows a later time than the last one seen. | `c4ca38dc` |
| L3, no safe answer without `core.db` | Fixed: `ClockTrust`. | `5a2fc93c` |
| L4, overlapping counter steps | Fixed: one at a time, and an intent can be withdrawn. | `76cb4fc0` |
| L5, an acknowledgement with nothing pending | Fixed: nothing is suspended. | `1a1fb3c8` |
| L6, the cost of a full queue | Fixed: one query makes room, batches of 100, and a job not begun in time never runs. | `994338b8`, `87d0f981` |
| L7, the two deadlines of a recovery | Fixed: one transaction. | `e60014cc` |
| I1, the flag before the write | Fixed. | `c4ca38dc` |
| I2, a doubt not written yet is lost by a crash | Kept: writing first is what failed. No delay ends early, since the uptime still counts. | |
| I3, a second doubt erased by an acknowledgement | Fixed: it is told first. | `c4ca38dc` |
| I4, a member without a row reads as `CoreDbLost` | Kept: the row is written before the enrollment commits, and a file without it is refused as mixed. What is left is a new `core.db` beside older wrappers, or a whole one from before the enrollment put back: both have lost the version. | |
| I5, an unknown alert refuses the file | Fixed: it is logged and stays in the queue. | `7bf05a51` |

A second review of the fixes found 1 Medium, 3 Low and 6 Info. All were confirmed; N2 from the coverage of the MAC, without running the query planner.

| Finding | Fate | Commit |
| --- | --- | --- |
| N1, nothing is stored after the wipe of SIGTERM | Fixed: the MAC key is kept until the writer closes. It broke AC5 at each stop. | `850a1617`, `2530a94a`; gate `a40586d4` |
| N2, a suspension is found through an index the MAC does not cover | Fixed: no table it covers has an index. | `6f2591d6` |
| N3, an honest unlock beside a write is taken for a rollback | Fixed: `VerifyAgain`. | `2385e6fa` |
| N4, tier 2 goes on after a jump with nothing pending | Stated, for the owner. | |
| Info 1, a remedy for L1 | Named in the decision. | |
| Info 2, a refused withdrawal leaves its intent | Fixed: it can be tried again. | `2385e6fa` |
| Info 3, a doubt that a reading sees | Fixed: it counts at once. | `21ceac9e` |
| Info 4, what is left of I4 | Stated above. | |
| Info 5, an unknown audience or delivery state refuses the file | Kept: both are closed sets of the schema, and a new member comes with a new version of it. A kind is not: kinds are added without one. | |
| Info 6, the log of the opening | Fixed. | `3337876a` |

`Execution` and `CoreDb` changed for the stories that call them; Story 5.3 was started on `b20fd507`:

- `StartDeadline::RecoveryWait` and `RecoveryCap` are gone; `start_recovery` and `close_recovery` take their place. `CoreDb::deadline` reads one.
- `acknowledge_suspension` takes an `Acknowledger` in place of a member's id; `CoreDb::is_suspended` is gone, for `Execution::clock_trust`.
- `confirm_version` is gone, for `replace_confirmed_version` and `raise_confirmed_version`; `withdraw_wrapper_write` is new.
- `Execution::core_db` can turn from nothing to a file while the Core runs. `CoreDbUnavailable::may_pass` says when.
- `vilicus_storage::create_core` and `open_core` take a `RowSeal`.
- `CoreDb::wrapper_counter` gives a `WrapperCounterCopy`, whose `counter()` is what `open_verified` takes and which `settle_wrapper_counter` takes back. `confirm_wrapper_write` and `withdraw_wrapper_write` take `&mut IntendedWrapperWrite`. `CoreDbError::VerifyAgain` is new.
- `vilicus_crypto::wipe_key_memory_before_abort` is new, and the key of `InstanceKey::core_rows_key` outlives the wipe of SIGTERM.
- `process::run_with`, for tests, takes the `CorePaths`.

## Drafted decision text

For `doc/decisions.md`, as D165:

> **Core metadata, durable deadlines and the alert queue.** Amends AD-30, AD-32 and D154. Context: story 5.2 builds `core.db`; AD-30 gives no threshold, clock or save interval, suspends every pending delay, and leaves open which human ends a suspension; the PRD (FR-50) names an adult in the member web, which a household whose only adult is in recovery does not have. D154 wipes every key at SIGTERM, before the Core stores what is left. Decision:
>
> 1. *Uptime.* The accumulated uptime is one number for the Core, taken from `CLOCK_MONOTONIC`, saved every 60 seconds and as the Core stops, always as read before the write.
> 2. *What ends.* A security delay (veto, recovery wait and cap) ends when wall clock and uptime both agree and no suspension lasts. An expiry (request, unlock window) ends on either clock or at a doubt on the clocks, is computed at each read, and is not held by a suspension.
> 3. *Doubt.* The clocks are in doubt when the wall clock moves by more than 60 seconds in all against the monotonic clock, when the Core starts more than 60 seconds behind the last wall clock it saw, or when the two clocks of a pending security delay differ by more than 1 hour. With a security delay pending, the delays are suspended and every adult alerted. With none, the clocks are taken as they are and the instance admin is alerted. **Open, for the owner: a jump with no security delay pending does not stop tier 2.** AD-30 says today that any jump suspends tier 2 until a human acknowledges; `doc/architecture.md` section 17 says the same, and with D59 that actions on safety-relevant devices wait for a human after a jump. As built, there is then nothing to acknowledge, for either. Recommended: keep this for tier 2, since a doubt ends every request in progress, the short expiries do not use the wall clock, and otherwise each long sleep of the host or late time correction would stop tier 2 until somebody acknowledges; and keep D59 as it is, after any jump, with a state and an acknowledgement of its own in the story that builds those actions, since home rules do read the time of day. This gives up that an adult must notice such a jump before the next tier 2 action: only the instance admin is told. Without an open `core.db` the trust in the clocks is unknown, and treated as a suspension.
> 4. *Who ends a suspension.* An adult with a step-up, or the instance admin as root on the host (settled by the owner on 2026-12-23), by an acknowledgement that names the suspension. The Core records who gave it and alerts every adult; that the caller is that person is checked by story 11.9 for an adult and by story 5.6 for root. It shortens nothing: each delay then ends once its whole duration of uptime has accumulated since it started. Rejected: no acknowledgement from the host, a suspended delay ending after a full new wait counted on uptime alone, which every clock jump would cost an honest household, and which whoever moves the clock could repeat for ever.
> 5. *One moment.* The rows of `core.db` that must agree (the clocks, the deadlines and the ids given to them, the suspensions, the copy of the `wrappers.db` counter, the household key version each member confirmed) carry one MAC, under a key derived from the instance key; no index stands beside them, and a mixed file is refused. The MAC leaves out the alerts and their deliveries, the runtime policy and the time zone: pages of an older copy can change these unseen, and so hide the alert of a suspension, not the suspension. An older copy of the whole file is not found by itself.
> 6. *The stop, amending D154.* At SIGTERM every key is wiped first, but the MAC key of point 5. The writer of `core.db` wipes it after its last transaction, before it closes the file, within the bound of the stop. A panic wipes it with the others, and an abort wipes it first. It exposes nothing more: SQLCipher holds the key of the file until the same close, the MAC key is of no use without it, and whoever could read both from the memory of the Core could read the instance key they derive from, in the credential systemd keeps until the unit ends.
> 7. *Opening.* The Core starts without a `core.db` it cannot open, says why, and never creates one; creating one is an explicit step. What the host prevents is tried again.
> 8. *Alerts.* They are closed types without text. The queue holds one alert per kind and subject with a count, 1000 in all, never drops one about security and counts every other it drops. An interrupted delivery is sent again only as a possible repeat.
>
> Consequences: a host that slept, or was off for more than an hour, with a delay pending asks for an acknowledgement. Root can end a suspension, which gives it no delay it could not already wait out. An older `core.db` brings back the deadlines of its day, so whoever acts on a deadline checks its cause again. A time daemon that slews fast shortens a delay by its rate, about 8 % at chrony's default, so the installation bounds the slew. The alternative is the owner's to take: reading `CLOCK_MONOTONIC_RAW`, which no daemon slews, removes this limit for one unsafe block in `vilicus-core`, a direct dependency on `libc` and an entry in the list of D140. A crash leaves the alerts not stored yet, those of about the last second, in the log only, and loses the uptime since the last save. So does an abort when the writer of `core.db` is stuck or was never told to stop, with every alert raised since it got stuck; an abort for another thread loses neither.

## Exact edits for documents this story does not touch

- `doc/architecture-spine.md`, AD-30: "it suspends completion of every pending delay and tier 2 until a human acknowledges" becomes "with a security delay pending, it suspends completion of every security delay and tier 2 until an adult, or the instance admin as root on the host, acknowledges; expiries still end". "With a security delay pending" covers tier 2 only if the owner takes the recommendation of point 3; otherwise the edit reads "it suspends tier 2 and, when one is pending, completion of every security delay", and the code changes.
- `doc/architecture.md` section 17, "Host clock wrong or jumps": "suspend tier 2 and pending delays until a human acknowledges" becomes "with a security delay pending, suspend tier 2 and the security delays until an adult, or the instance admin as root on the host, acknowledges", under the same condition for tier 2. "actions on safety-relevant devices wait for a human acknowledgement (D59)" stays, and gains "after any jump, whether or not a delay is pending".
- The story that builds the actions of D59 on safety-relevant devices: the wait after a jump needs a state of its own, since `clock_trust` answers `Trusted` when nothing was pending. The acknowledgement is the row of `doc/capability-matrix.md` that exists already.
- `doc/decisions.md`: D154 is marked amended by D165 in the table.
- `doc/prd.md` FR-50, row "Acknowledge a wall-clock jump that suspended pending delays (D59)": actor "adult" becomes "adult, or operator"; surface "member web" becomes "member web, or root CLI"; confirmation "step-up bound to the acknowledgement, every adult notified" becomes "step-up bound to the acknowledgement in the member web, none at the CLI; every adult notified". FR-3 adds the command to those that need no member passphrase and never unlock anything. The CLI row of the spine's conventions names it as well: `vilicus clock acknowledge`. Edit the authoring copies, then republish.
- `doc/architecture.md` section 5.2, row `core.db`: after "pending deadlines," add "the suspensions of the security delays, the accumulated uptime, the household time zone, the alert queue, the copy of the `wrappers.db` counter, the household key version each member last confirmed,".
- `doc/stories/sprint-status.yaml`: story 5.2 to `review`.

## Result

| Criterion | Result | Evidence |
| --- | --- | --- |
| AC1 (AD-22, D113) | **Pass**, the installed paths untested | `a_core_db_that_cannot_be_opened_is_never_replaced`, `the_time_zone_and_the_policy_are_kept`, and in `vilicus-storage` the refusals of a missing, damaged, empty, changed or other version's file. |
| AC2 (AD-30) | **Pass** | `a_security_delay_ends_when_both_clocks_say_so`, `a_restart_in_the_middle_keeps_what_passed_and_adds_nothing`, `a_crash_between_two_saves_never_counts_time_that_did_not_pass`, `a_security_delay_waits_for_a_wall_clock_a_little_behind`, `the_loop_ends_the_deadlines_that_are_over`. |
| AC3 (AD-30) | **Pass** | `a_short_expiry_ignores_the_wall_clock`. The type can be made from a monotonic clock only; the tokens and nonces that use it come with their stories. |
| AC4 (AD-30) | **Pass**, with deviations 1 and 2 | `a_clock_set_forward_suspends_the_security_delays`, `a_clock_set_back_suspends_and_an_acknowledgement_does_not_lengthen`, `the_wall_clock_may_move_by_the_threshold_in_all`, `a_long_stop_suspends_what_was_pending`, `a_doubt_that_cannot_be_written_suspends`, `a_suspension_lasts_until_it_is_acknowledged`. |
| AC5 (AD-32) | **Pass**, with deviation 3 | `every_alert_is_read_back_as_it_was_written`, `a_stored_alert_that_was_not_written_so_is_refused`, `an_interrupted_delivery_is_never_repeated_silently`, `a_full_queue_drops_no_alert_silently`, `every_alert_raised_is_in_the_queue_after_a_stop`, `a_call_running_at_sigterm_commits_after_the_keys_are_wiped` on a real process whose keys were wiped, and the release gate `testbed-stop-keeps-alerts-and-uptime` under systemd. |
| D162, both duties | **Pass** | `the_household_key_version_a_member_confirmed_is_kept`, `wrappers_refused_or_missing_at_the_start_are_told`. |

The clocks of every deadline test are set by the test.

**Gates**, on an LF export of commit `eef9549b`, the last one that changes a source file:

- `cargo fmt`, `clippy -D warnings`, `build`: exit 0. `cargo test --workspace`: 1122 passed, none failed, 6 ignored, which the `argon2id` oracle runs.
- `ci` unit tests, `check_workspace.py`, `check_supply_chain.py` (also `--vendor`), `check_packaging.py`, `check_sqlcipher_source.py`, `release_gates.py check`, `check_hpke_wording.py`: exit 0.
- `ci/key_memory.py`: 142 `PASS`, no `FAIL`, one `SKIP` (the `coredumpctl` check). `oracles/argon2id/run.sh`: 6 `PASS`. `oracles/hpke/run.sh`: 9 `PASS`.
- The release gates under systemd in the Debian 13 VM (`ci/vm_harness.py`, `ci/release_gates.py run`): all 7 pass. They ran on the sources of `a40586d4`; `eef9549b` adds a check of the key memory harness only.

**Mutations.** 65 were run before the review and 58 on its fixes. Thirteen of the 58 survived at first, among them every table left out of the MAC but the clock's. Each got a test (`eb2c5588`, `de5e9087`), and all are now found. One of the 58, a caller that waits for ever for its turn, is found because the test then hangs. The second review's fixes had 29, all found.

**Not run:** `cargo deny`, `cargo vet` and `cargo audit`, since no manifest or lockfile changed.
