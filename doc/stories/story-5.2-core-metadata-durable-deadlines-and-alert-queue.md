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

**Opening (AC1).** The Core reads the instance key from the credential directory systemd makes for its unit, at a fixed path, since it reads nothing from its environment (AD-22). The path assumes the unit name `vilicus-core.service` and the credential name `instance-key`; Story 5.4 confirms both. When the key or the file is missing, damaged or wrong, the Core says why in its log and starts without `core.db`, since members unlock from `wrappers.db` (architecture 5.2 and 17). Nothing then ends a deadline or keeps an alert. Nothing in the start creates the file. `core_db::create` is the explicit step for a later command; it refuses to run beside a `core.db` or its write-ahead log, whatever their state, and asks whether `wrappers.db` is new or belongs to a household that lost its `core.db`.

**Clocks.** The monotonic clock is `CLOCK_MONOTONIC`, read by `std::time::Instant`, so without new unsafe code. It stands still while the host is suspended, unlike `CLOCK_BOOTTIME`. That is wanted for a delay that gives people time to object: nobody can be told, or veto, through a host that sleeps. The price is that a token lives longer by the time the host slept.

**When a delay is over (AC2).** A deadline stores its end on the wall clock and the accumulated uptime at its start. The accumulated uptime is one number for the whole Core: how long it ran with `core.db` open.

| Case | What happens |
| --- | --- |
| Host suspended | Not counted. Longer than the jump threshold, it is seen as a jump and suspends the delays. |
| Clock set forward or back | Above 60 s in all since the start or the last acknowledgement, a jump. Small steps add up. Below, a delay still waits for both clocks. |
| Restart in the middle | The time stopped counts on the wall clock only, so the delay ends later by that time. |
| Crash between two saves | The uptime is saved every 60 s, when a deadline ends, when a suspension begins or ends, and at the stop, always as read before the write. A crash loses what passed since the last save and adds nothing. |
| Very long stop | With a security delay pending, the two clocks differ by more than 1 h and the delays are suspended. With none, nothing happens. |
| NTP correction at boot | Within 60 s, nothing. A clock that starts behind the last time seen, then is corrected, gives one suspension to acknowledge. |

**Suspension (AC4).** It is stored with its alert in one commit and lasts over restarts. `CoreDb::is_suspended` turns true before the write, so it holds when the disk refuses it. An acknowledgement names the suspension and the member who gives it, trusts the clocks as they are then, and sets each delay's end to the uptime it still lacks from that moment. Uptime goes on counting during a suspension: people could still object. This story checks neither that the member is an adult nor their confirmation; Story 11.9 does, with the step-up, the audit entry and the page.

**An older `core.db`.** Its pages are authenticated, not its age. Whoever puts back an older copy, or restores one:

- *Delays*: brings back the deadlines of that day, a vetoed one included, with the uptime of that day, so each ends later than it would have. A suspension recorded since is forgotten, though the disagreement of a pending delay usually suspends again.
- *Alerts*: loses those raised since, and brings back as undelivered those delivered since.
- *Wrapper set counter*: lowers the copy, so an older `wrappers.db` put back with it passes the cross-check. Put back alone, it is found at the next verified opening of `wrappers.db`, if that file was written in between (`CoreDbBehind`).

Whoever waits for a deadline must therefore check again what it was for before acting.

**Alerts (AC5).** `Alert` is every adult's or the instance admin's, and each kind has its own parameters: ids made by the Core, numbers, members of closed sets, and names taken from the declaration of a registered module (`DeclaredName`). The target of a refused link request was a string of the request; it is now a registered module or none. One list gives both the writing and the reading of the stored form, and reading refuses what writing does not give.

- *Raising*: `Alerts::raise` writes the log line at once and never waits or fails. The writer stores what waits, in order, and forgets it only after the commit. When it cannot write, alerts wait in memory and are tried again every second; the Core goes on. An alert that must not part from its cause is raised in the transaction of the cause, as a suspension's is.
- *Once per cause*: a repeat is counted on the first one while nobody has begun to receive it.
- *Delivery*: per recipient, `Pending`, `Sending`, `Delivered`, or `Interrupted`. An attempt is committed before anything is sent. A crash leaves it `Sending`, the next start makes it `Interrupted`, and the next attempt tells its caller that it may be a repeat.
- *Bound*: 1000 alerts. Delivered ones leave first. A security alert then takes the place of the oldest other one; another alert is refused. Each loss is counted by `AlertsDropped`. A security alert is never dropped: it is counted on its like, or stored beyond the bound.

The alerts Story 5.1 only logged (faults, stuck consumers, deliveries, bring-up) now go to the queue, and keep their log line.

**The writer.** One thread owns the connection. The main loop asks it for a turn every second and never waits. Other operations wait at most `HANDLER_TIME_BUDGET` for room, then get `CoreDbError::Busy`: a deadline that was not stored is always an error to its caller, and an alert is not concerned, since it waits in memory. The writer is told to stop last, stores the last alerts, saves the uptime and closes.

**Counter of `wrappers.db` (D155).** `intend_wrapper_write`, then the write, then `confirm_wrapper_write`; `settle_wrapper_counter` after a verified opening. It alerts every adult when `core.db` was new, when an intended write is missing, and when `wrappers.db` is further than any write `core.db` knows.

**No key operation was added.** `InstanceKey::from_credential`, `core_metadata_key` and the lent key text were already in the key memory harness and the stack depth test.

### Addition for D162, in a commit of its own

D162 awaits the owner. Its two duties for this story are the last code commit, which can be reverted alone:

- `CoreDb::last_confirmed_version` and `confirm_version`, over the table `household_key_versions`, which never lowers a version. A member without a row reads as `CoreDbLost`. The write order is the caller's (4.7): before an enrollment commits, and after an unlock was accepted.
- As it starts, the Core opens `wrappers.db` and alerts every adult when it is refused (`WrappersRefused`), or missing while `core.db` knows of a write to it (`WrappersMissing`).

## Deviations

1. **AC4, "every pending delay".** A suspension holds the security delays only. A request's expiry and an unlock window end as soon as either clock says so, suspended or not: holding them would keep a request or an unlocked partition alive for whoever moves the clock. Question for the owner.
2. **AC4, tier 2.** AD-30 suspends tier 2 as well. There is no tier 2 yet: `CoreDb::is_suspended` is what its story asks.
3. **AC5, "survives a restart".** An alert raised outside a transaction is stored by the writer right after. A crash in between leaves its log line only.
4. **Recovery.** The wait and its cap are two deadlines started together, so that the redeemed token changes which one is asked, not a stored length.

## Open points

- **Day-based data.** `TimeZoneName` checks the form of a name, not that the zone exists. Computing a local day needs a time zone library; none was added or written. Question for the owner.
- **Story 5.4**: the unit and credential names above, and `After=time-sync.target`, so that a host without a battery-backed clock does not start each time in the past.
- **Stories 5.6 and 5.7**: the command that calls `core_db::create`, and how a new installation gets its instance key.
- **Story 10.3**: a tool call that faults its module gives its alert to its caller (`HandlerError::Faulted`), who raises it through `Execution::alerts`. Nothing else does.
- **Story 8.1**: who receives an alert, its text, its rate. Alerts to the members of a partition (AD-23).
- **Story 13.2**: the migration of `core.db`. Its version is checked, and another one is refused.
- **Instance key rotation**: the version read is the constant 1.
- **Not in the schema**: the backup public key (4.8), and the other contents of architecture 5.2, each with its story.
- **Blocked workers at the stop.** When the end of the Core runs out of time, the writer is not told to stop and the process aborts, as 5.1 says. What is lost is the uptime since the last save and the alerts of the last second.
- **Not covered by a test**: the lines of `serve` that open `core.db` at the installed path. The function they call is tested on other paths; the release gates of 5.4 and 5.7 can check the installed one.

## Drafted decision text

For `doc/decisions.md`, number to be given at merge:

> **Core metadata, durable deadlines and the alert queue.** Amends AD-30 and AD-32. Context: story 5.2 builds `core.db`; AD-30 gives no threshold, clock or save interval, and suspends every pending delay. Decision: the accumulated uptime is one number for the Core, taken from `CLOCK_MONOTONIC`, saved every 60 seconds and as the Core stops, always as read before the write. A security delay (veto, recovery wait and cap) ends when wall clock and uptime both agree and no suspension lasts. An expiry (request, unlock window) ends on either clock and is not held by a suspension. The security delays are suspended when the wall clock moves by more than 60 seconds in all against the monotonic clock, when the Core starts more than 60 seconds behind the last wall clock it saw, or when the two clocks of a pending security delay differ by more than 1 hour. An adult's acknowledgement names the suspension; each delay then ends after the uptime it still lacks. The Core starts without a `core.db` it cannot open, says why, and never creates one; creating one is an explicit step. Alerts are closed types without text; the queue counts repeats, holds 1000 alerts, never drops one about security and counts every other it drops; an interrupted delivery is sent again only as a possible repeat. Consequences: a host that slept, or was off for more than an hour with a delay pending, asks for an acknowledgement; an older `core.db` brings back the deadlines of its day, so whoever acts on a deadline checks its cause again; a crash can leave an alert in the log only.

## Exact edits for documents this story does not touch

- `doc/architecture-spine.md`, AD-30: "it suspends completion of every pending delay and tier 2 until a human acknowledges" becomes "it suspends completion of every security delay and tier 2 until an adult acknowledges; expiries still end".
- `doc/architecture.md` section 17, "Host clock wrong or jumps": "suspend tier 2 and pending delays until a human acknowledges" becomes "suspend tier 2 and the pending security delays until an adult acknowledges".
- `doc/architecture.md` section 5.2, row `core.db`: after "pending deadlines," add "the suspensions of the security delays, the accumulated uptime, the household time zone, the alert queue, the copy of the `wrappers.db` counter,"; with D162, also "the household key version each member last confirmed,".
- `doc/stories/sprint-status.yaml`: story 5.2 to `review`.

## Result

| Criterion | Result | Evidence |
| --- | --- | --- |
| AC1 (AD-22, D113) | **Pass**, the installed paths untested | `a_core_db_that_cannot_be_opened_is_never_replaced`, `the_time_zone_and_the_policy_are_kept`, and in `vilicus-storage` the refusals of a missing, damaged, empty, changed or other version's file. |
| AC2 (AD-30) | **Pass** | `a_security_delay_ends_when_both_clocks_say_so`, `a_restart_in_the_middle_keeps_what_passed_and_adds_nothing`, `a_crash_between_two_saves_never_counts_time_that_did_not_pass`, `a_security_delay_waits_for_a_wall_clock_a_little_behind`, `the_loop_ends_the_deadlines_that_are_over`. |
| AC3 (AD-30) | **Pass** | `a_short_expiry_ignores_the_wall_clock`. The type can be made from a monotonic clock only; the tokens and nonces that use it come with their stories. |
| AC4 (AD-30) | **Pass**, with deviations 1 and 2 | `a_clock_set_forward_suspends_the_security_delays`, `a_clock_set_back_suspends_and_an_acknowledgement_does_not_lengthen`, `the_wall_clock_may_move_by_the_threshold_in_all`, `a_long_stop_suspends_what_was_pending`, `a_doubt_that_cannot_be_written_suspends`, `a_suspension_lasts_until_it_is_acknowledged`. |
| AC5 (AD-32) | **Pass**, with deviation 3 | `every_alert_is_read_back_as_it_was_written`, `a_stored_alert_that_was_not_written_so_is_refused`, `an_interrupted_delivery_is_never_repeated_silently`, `a_full_queue_drops_no_alert_silently`, `every_alert_raised_is_in_the_queue_after_a_stop`. |
| D162, both duties | **Pass** | `the_household_key_version_a_member_confirmed_is_kept`, `wrappers_refused_or_missing_at_the_start_are_told`. |

The clocks of every deadline test are set by the test.

**Gates**, on an LF export of commit `b9d71714`, the last one that changes code:

- `cargo fmt`, `clippy -D warnings`, `build`: exit 0. `cargo test --workspace`: 1081 passed, none failed, 6 ignored, which the `argon2id` oracle runs.
- `ci` unit tests, `check_workspace.py`, `check_supply_chain.py` (also `--vendor`), `check_packaging.py`, `check_sqlcipher_source.py`, `release_gates.py check`, `check_hpke_wording.py`: exit 0.
- `ci/key_memory.py`: 134 `PASS`, no `FAIL`, one `SKIP` (the `coredumpctl` check). `oracles/argon2id/run.sh`: 6 `PASS`. `oracles/hpke/run.sh`: 9 `PASS`.

**Mutations.** 65 were run. Three survived at first: a delay that ignored the wall clock, and the alerts of a bring-up not raised, which each got a test; and the starting value of the suspension flag, which nothing can read before the first turn sets it.

**Not run:** `cargo deny`, `cargo vet` and `cargo audit`, since no manifest or lockfile changed; the release gates under systemd and the Debian 13 VM harness.
