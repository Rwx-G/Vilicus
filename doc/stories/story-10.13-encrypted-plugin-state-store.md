---
title: 'Encrypted plugin state store'
epic: 10
story: 13
status: done
author: Rwx-G
created: 2026-10-16
implements: [FR-25, D95, D111, D102, AD-25]
---

# Story 10.13: Encrypted plugin state store

As a member,
I want each plugin's persistent state encrypted under a key owned by the household or by the member who owns the plugin,
So that a plugin's tokens and settings are protected at rest and a member-owned plugin cannot act while its owner is locked.

**Acceptance Criteria:**

**AC1 (FR-25, D95, AD-25)**
**Given** a household-owned plugin double
**When** it stores state
**Then** the state lives in an encrypted store in its own state directory, keyed from the instance key

**AC2 (FR-25, D95)**
**Given** a member-owned plugin double
**When** it stores state
**Then** the store is keyed from the owning member's partition key, and no delegation sub-key or other key opens it

**AC3 (D111)**
**Given** a member-owned plugin double
**When** its owner is locked, or their unlock window ends
**Then** the Core does not start it, or stops it, and it reads no state until the owner unlocks again

**AC4 (FR-25, D102)**
**Given** the V0.1 CLI and web client
**When** their command and route lists are checked
**Then** no plugin install command or route exists; first-party plugins ship inside the signed package

**Dependencies:**
- Story 10.3 (pipeline and plugin double)
- Story 9.3 (unlock window)

**References:**
- `doc/prd.md` FR-25
- `doc/architecture-spine.md` AD-25
- `doc/decisions.md` D95, D102, D111

## Implementation Notes

**The keys (AC1, AC2).** `vilicus-crypto` has a root for the state of the plugins of one owner (`PluginStateRoot`), which derives from the instance key for the household and from the DEK for a member, and from that the key of each store (`PluginStateKey`), with the plugin, the owner and the key epoch in its context. Both are rows of the registry of derivations, with known answers computed outside the crate. The Core keeps the root and neither the instance key nor the DEK.

**The store (AC1).** `crates/vilicus-core/src/plugin_state.rs`. A store is a file like those of the modules, `plugins/<plugin id>.<owner>/state.<owner>.db` in the data directory of the Core, so its creation, its sidecar, the overwriting of what is deleted and the copies of a backup are those of a module file. It has one table: a name, a value, and where the value came from. The plugin has no directory. It asks over its socket (`StateRequest`: get, put, delete, names), and names no plugin, no member and no path.

**While the owner is locked (AC3).** The root of a member is in memory for as long as their window lasts, and goes in the one place where a window goes. It is asked for on the thread that opens the file, and no file stays open between two requests, so a request that waited through a lock is refused. `Instances` does not start the plugin of a member who is locked, and hears of each lock: it cuts off the plugins of that member at once, whatever start or stop of another instance is under way, then has systemd stop them. Each plugin ends with the opening of the partition it began in, so a lock and an unlock in quick succession end it too. A suspension locks the member, so it ends their plugins in the same way.

**Where a value came from.** What the process was given by any of its tasks goes with all it stores: the data types and the taint. All of it counts as read by each task the process calls a tool for from then on, whether or not it was stored. A plugin of the household stores nothing once its process called a tool with a token for the own partition of a member (`state.personal`).

**Limits.** The length of a name and of a value, the number of values, their size together and the requests in a minute, all in `vilicus-types`. What is refused has an entry in the audit log, `plugin.state`, under the limit that Story 10.2 set for an instance.

**Removal.** `Instances::remove` stops the plugin and deletes its directory, that of this owner alone, whether or not the owner is unlocked, and no request that waited makes it anew. Nothing in the product calls it yet, since no plugin can be removed yet. The story that first calls it also drops the calls of the plugin that still wait for their turn: `Tokens::goes_on` does not know that one instance was stopped, so such a call is done after the removal (Story 10.9).

## Deviations

- *AC1, "in its own state directory".* It is in the data directory of the Core, which alone opens it. A plugin that could open the file would need its key, and no other process holds one (AD-3).
- *AC2, "the owning member's partition key".* The DEK, through a root of its own, so that the DEK is not kept for it. No delegation sub-key exists in this version; nothing but the DEK gives the root.
- *AC3, "stops it".* The Core cuts it off at once, without waiting for anything, and its state is refused from the lock on. Its process is stopped after the starts and stops of other instances that were asked for before, since there is one change at a time. By the limits in `instances.rs`, one of them takes 58 seconds at most, when the units helper answers each question at the last moment and both the end of an old process and the start of the new one run out. Then systemd has the 10 seconds of `TimeoutStopSec=`. Until then the process has what is in its memory and no connection to the Core (R271).
- *AC3 in the VM.* The gate has a plugin of the household, since its instance has no member who unlocks. The plugin of a member is tested with a played systemd.
- *AC4, "ship inside the signed package".* The unit starts what is in `/usr/lib/vilicus/plugins` alone, which the package writes. This version ships no plugin, and the signature of the package is that of the release pipeline (D28), which does not exist yet.

## Choices made without the owner

All are proposed in D216, with the alternative and what each gives up.

| Choice | Alternative | What it gives up |
|---|---|---|
| The Core keeps the store, and the plugin asks for its values | The plugin opens the file with a key it is given | A plugin has names and values, and no SQL |
| A request for state needs no token and is no action of the pipeline | A tool with a token | AD-8 has an exception, which AD-25 then names |
| A root for each owner in memory | Derive from the DEK at each request | One more key in memory while the member is unlocked |
| The file format of a module | A smaller one | Empty Core tables in each store |
| Opened for each request | Kept open while the plugin runs | Some milliseconds for each request |
| Each value keeps its origin | One origin for the whole store | A bit without origin: whether a name is there. A plugin that stored something external once is tainted again by each start that reads it |
| All that a process was given counts for its next tasks | What it stored alone | It stays tainted until it starts again |
| A plugin of the household stores nothing once it acted in the own partition of a member | The members a value came from, in the table | Such a plugin keeps no cursor after that, until it starts again |
| The same plugin of two owners is two, each with its store | One id has one owner | Nothing |
| What is refused is audited, what is done is not | An entry for each | The log does not say how often a plugin stored |
| A plugin of a member acts for them alone | For whoever its token names | A plugin for two members is one of the household, or two |
| A quick unlock after a lock restarts the plugin | It goes on | A task of the plugin may begin anew |
| The limits | Any other figures | `[ASSUMPTION]` each |

## Open points

- **Who starts the plugins of a member at their unlock**: nothing in the product starts a plugin yet. The story that does starts them once the unlock is done, and starts them again after the next one.
- **The memory of an AI process between two tasks** (R259, left to Story 10.5). That of a plugin counts for its next tasks since this story.
- **Whose taint it is** (left to Story 10.5). What a plugin of the household was given counts for its next task as the member of the earlier one saw it. A member's own text is `trusted` to them, and should be `member` to the next task when that is for another member. Since Story 10.4 a tool gives such text out; no module of the product has a tool yet.
- **A household plugin that serves one member and then another** (Story 10.5) passes on the taint as the first one sees it: what they wrote is `trusted` to them, and would be `member` to the next. What a plugin writes is stored as `external` in every case, but the write is not held up for an approval.
- **The first plugin with a destination** on the network begins with an `external` memory, since what it takes there has no origin, and loses its destination as it is cut off (R271).
- **The entry of a removal**, with the member, is made by whoever calls `Instances::remove`. It deletes the settings of a member for good.
- **Backups (Stories 12.2, 12.4)** take `plugins/` with the module files, and a restore puts it back. The secrets of security adapters are not in a store (D78).
- **A new DEK or a new instance key** re-keys the stores of that owner. No rotation exists in the product yet; a store of another version of its root is refused, as a module file is.
- **A member who leaves**: the stores of their plugins go with their files.

## What the review found

| Finding | What was done |
|---|---|
| F1. A household plugin could store what it got for one member, under a key that opens while they are locked | It stores nothing from then on: `a_household_plugin_stores_nothing_once_it_acted_in_the_partition_of_a_member` |
| F2. What a process kept in memory did not count for its next task | All it was given counts: `what_a_plugin_is_given_stays_with_its_process` |
| F3. A removal deleted the stores of every owner of the id | A plugin is its id with its owner, in the directory, the limits and the removal: `a_plugin_that_is_removed_leaves_no_store` |
| F4. A removal ended with its caller | It is a task of its own: `a_removal_whose_caller_goes_away_is_done`. Its entry is an open point |
| F5. The lock did not wait for a request that runs, and a late cut could take the socket of the next start | It waits: `a_lock_waits_for_the_key_of_the_state_of_plugins`. The socket is taken out before the task that waits begins |
| F6. A failure was recorded as a refusal | It is a failure: `a_state_that_is_unavailable_is_recorded_as_a_failure` |
| F7. R271, T270 and the cost of point 5 | In the documents |

## Result

The tests of each criterion, of `vilicus-core` unless another place is named:

| Criterion | Tests |
|---|---|
| AC1 | `plugin_state::tests::the_state_of_a_household_plugin_is_under_the_instance_key`, `a_plugin_sees_nothing_of_the_store_of_another`; `sockets::plugin::tests::a_plugin_is_served_its_own_state`; the known answers of `vilicus-crypto`; the gate `ci/vm/gates/instances.sh`, with the plugin double over a restart of the Core |
| AC2 | `plugin_state::tests::the_state_of_a_plugin_of_a_member_is_under_their_key_alone`, `the_window_of_one_member_opens_nothing_for_another`; `no_two_stores_share_a_key` and `a_store_has_the_key_of_no_module_file` in `vilicus-crypto` |
| AC3 | `plugin_state::tests::nothing_is_read_or_written_while_the_owner_is_locked`, `a_request_that_waited_while_its_owner_was_locked_is_refused`; `instances::tests::a_plugin_of_a_member_runs_while_they_are_unlocked`, `a_plugin_ends_with_the_opening_it_began_in`, `a_plugin_whose_owner_is_locked_as_it_starts_is_stopped`; for a suspension `the_plugins_of_a_suspended_member_end` |
| AC4 | `no_route_is_of_plugins` in `vilicus-proto`, `no_command_is_of_plugins_and_theirs_is_the_directory_of_the_package` in `vilicus`, "Story 10.13: no page is of plugins" in `web/test/client.test.mjs` |

## Decision

**D216** is among the edits for `doc/decisions.md`, proposed, with its risks R270 and R271 and its threats T269 and T270.
