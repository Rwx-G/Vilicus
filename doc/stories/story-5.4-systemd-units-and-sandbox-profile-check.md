---
title: 'Systemd units and sandbox profile check'
epic: 5
story: 4
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-2, AD-24, AD-16, D115, D18, D125, D128, D131, D165, D166]
---

# Story 5.4: Systemd units and sandbox profile check

As an operator,
I want every Vilicus unit to run under the fixed sandbox profile, checked in CI,
So that a compromised process is confined by systemd and no unit drifts from the profile unnoticed.

**Acceptance Criteria:**

**AC1 (AD-24, D18)**
**Given** the unit files shipped in `packaging/`
**When** they are installed
**Then** the Core, Gateway (socket activated), audit writer and egress proxy run as static units, each under its own static system user
**And** the templates `vilicus-ai@.service` and `vilicus-plugin@.service` run with `DynamicUser=yes`

**AC2 (FR-2, D115, AD-16)**
**Given** every sandboxed unit
**When** its profile is read
**Then** it sets `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `NoNewPrivileges=yes`, `SystemCallFilter=@system-service`, `RestrictAddressFamilies=AF_UNIX` (the egress proxy alone gets the families it needs), `IPAddressDeny=any`, `ProtectProc=invisible`, `MemoryMax`, `TasksMax` and `LimitCORE=0`
**And** no unit carries an `IPAddressAllow=` entry for loopback
**And** (Story 5.3) a test in the Core's unit fails to make a socket of any family but `AF_UNIX`: a TCP socket passed to the units helper's socket can make systemd wait (D166). What remains is a socket another process hands to a compromised Core, the Gateway for one, and only while the helper's socket unit stops

**AC3 (Story 5.3) (AD-24, D166)**
**Given** the units helper `vilicus-units`, which answers `cgroup <unit>` only
**When** the Core sends it `start <unit>` or `stop <unit>`
**Then** it succeeds only for instances of the `vilicus-ai@` and `vilicus-plugin@` templates and is refused for any other unit, the Gateway included (test in the Debian 13 VM)
**And** the helper keeps its rules: one bounded line, `systemctl` by its absolute path with fixed arguments and an empty environment, a time limit, a log without the caller's text; and the package ships no polkit rule

**AC4 (FR-2)**
**Given** a change to any unit file
**When** CI runs the profile check
**Then** the merge is blocked on any deviation from the profile of `doc/architecture.md` section 4
**And** the check also fails when `systemd-analyze security` scores any unit above 2.0 (PRD assumption)

**AC5 (D125, FR-2)**
**Given** the `vilicus-plugin@.service` and `vilicus-ai@.service` templates
**When** their profile is read with `systemctl show`
**Then** they carry the default template profile, whose reference is the fixed profile block of `spikes/sandbox-profile/units/vilicus-plugin@.service` (with `DynamicUser=yes` and one `LoadCredential=`) until the shipped template replaces it, plus `NoExecPaths=/` and `ExecPaths=/usr`, and every line of it is asserted against `systemctl show`, the `IPAddressDeny=` prefixes compared as a set because systemd 257 prints them in an order that varies per boot
**And** the plugin double still loads its libraries under `NoExecPaths=/` and `ExecPaths=/usr`, and a probe unit under each template fails to reach the system bus, the journal stream socket, an abstract socket of the host and another unit's socket, and to create a user namespace, each next to an unsandboxed control unit for which the same probe succeeds (`spikes/sandbox-profile/checks.sh` is the template); the profile of `doc/architecture.md` section 4 alone leaves those four open
**And** units that cannot take the default profile (the egress proxy, device adapters with a network or shared-namespace grant, the D115 forwarder, the WireGuard peer manager, runtimes that generate code at run time) get their own profile, tested on its own.

**AC6 (D125)**
**Given** every Vilicus unit, the Core included
**When** its system call filter is read
**Then** it explicitly denies `io_uring_setup`, `io_uring_enter` and `io_uring_register`, because `@system-service` includes them through `@aio` on systemd 257, and a test checks the loaded filter denies them, `mount` and `setuid` and allows `pidfd_open`
**And** no Vilicus unit sets `Delegate=`, the Core does not set `PrivateUsers=yes` (its uid checks need the real uids), and the templates set `KillMode=control-group`.

**AC7 (D131, D128)**
**Given** the Core unit
**When** it is installed
**Then** it runs under its own static user, sets `LimitMEMLOCK` to the key pool size with a margin and `LimitCORE=0`, and holds no `CAP_IPC_LOCK`
**And** its `MemoryMax=` covers the Argon2id limit times m (at most 1 GiB, Story 4.4 AC6) plus the Core's baseline.

**AC8 (Story 5.1) (AD-17, D154)**
**Given** the Core and the audit writer running
**When** the host or the operator stops both
**Then** systemd stops the Core first and the audit writer only once the Core ended (`After=` the audit writer's unit in the Core's, which orders the stops in reverse), so the entries of the last actions are acknowledged (test in the Debian 13 VM: stop both during an action, then read its entry)
**And** the Core's `TimeoutStopSec=` is above `process::STOP_BOUND`

**AC9 (Story 5.2) (AD-30, D165)**
**Given** a host whose clock is kept by a time daemon that slews it, which shortens a security delay by the rate it slews at
**When** Vilicus is installed
**Then** chrony runs with `maxslewrate 500` or less, and the installation says that this is required, why, and that `systemd-timesyncd` has no such setting and how much it can shorten a delay (test in the Debian 13 VM: the configuration chrony loads holds the limit)
**And** the Core's unit is ordered after `time-sync.target`, with a bound on the wait for a host without network, so that a host without a battery-backed clock does not start each time in the past

**AC10 (Story 5.3) (AD-55, D166)**
**Given** the fixtures `vilicus-units.socket` and `vilicus-units@.service` of `testing/vilicus-testbed/units/`
**When** the package's units replace them
**Then** the socket belongs to the Core's static user with mode 0600, in a directory of root, and the profile of the helper is no weaker than the fixture's, checked by AC4 as a profile of its own: it is of uid 0, so code execution in it is root on the host whatever the profile says, and it may execute itself, `systemctl` and what `/usr/lib` holds, programs included
**And** `MaxConnections=` of the socket stays above what `PollLimitBurst=` lets in while the longest instance lives, so that systemd never closes a connection itself (gate `testbed-units-helper`), and `AcceptFileDescriptors=no` is set once the supported systemd and kernel have it (258 and 6.16)
**And** the socket is active again after a package upgrade, during which it may have failed, and the log says that the helper is away when the Core cannot reach it
**And** the Core's unit has `Wants=` and `After=` on that socket, and sees the socket's directory but cannot write in it
**And** the gates `testbed-units-helper` and `testbed-socket-peers` run on the shipped units
**And** a missing runtime directory stops the start of the Core

**Dependencies:**
- Story 5.2 (`core.db`, its paths and the limit of AC9)
- Story 5.3 (sockets and peer identity)
- Story 2.3 (Debian 13 VM harness)
- Story 1.6 (the E10 template profile and `checks.sh`)
- Story 4.2 (key pool size)

**References:**
- `doc/prd.md` FR-2
- `doc/architecture.md` section 4
- `doc/architecture-spine.md` AD-16, AD-24
- `doc/decisions.md` D18, D115, D125, D128, D131, D165
- `doc/stories/story-1.6-e10-sandbox-profile-and-peer-identity.md` (settled tasks 3 and 4; `systemd-analyze security` measured 0.4 for the Core and 0.2 for the plugin)

## Implementation Notes

**The files.** `packaging/systemd/` holds the units, `packaging/sysusers.d/vilicus.conf` the static users and `packaging/chrony/vilicus.conf` the limits of the clock, `packaging/lib/clock-check` the check that they are in force. `packaging/README.md` says where each goes, what the installation must make and why chrony is required.

| Unit | What it runs today |
|---|---|
| `vilicus.target` | The Core, the Gateway and its socket, the audit writer, the egress proxy and the helper's socket, stopped and restarted in one job |
| `vilicus-core.service` | The Core |
| `vilicus-units.socket`, `vilicus-units@.service` | The units helper |
| `vilicus-clock-wait.service` | `chronyc waitsync`, for 60 s at most |
| `vilicus-gateway.service`, `.socket` | A placeholder that says it is not built (Story 7.1) |
| `vilicus-audit.service` | A placeholder that says it is not built (Epic 6) |
| `vilicus-egress.service` | A placeholder that says it is not built (Story 5.5) |
| `vilicus-ai@.service` | Nothing: the role does not exist, and an instance does not start (Story 10.1) |
| `vilicus-plugin@.service` | Nothing: no plugin exists, and an instance does not start (Story 10.1) |

Each of the last five says it in its `Description=`. `crates/vilicus/tests/units.rs` asks the executable which roles are built, and fails when a description says otherwise.

**The check (AC4).** `ci/unit_profiles.toml` is the one source: every line of every unit file, with the shared profiles and, where a unit replaces a line of its profile, the reason. `ci/check_units.py` compares files and declarations key by key, in order. It refuses an undeclared or missing file, a drop-in or a polkit rule anywhere under `packaging/`, and a line it and systemd could read differently. A declaration can be weakened with its unit, so the script holds a table of its own for each unit, of exact lines, beside the profile the spike of E10 measured, which it reads from the spike's unit. A line more, a line less or another value fails. Left to the review of a change: `Description=`, and how large the numbers marked `*` in the tables are. `--security` bounds the exposure and `--loaded` compares each declared line with what systemd loaded. The `workspace-policy` job runs the first two.

**The helper (AC3).** `start` and `stop` take an `Instance`, a type only the two templates can make; the Gateway, which `cgroup` accepts, is not one. The helper runs `systemctl <verb> --job-mode=<mode> --no-block --no-ask-password --quiet -- <unit>` and answers `queued` or `failed`: a stop may last longer than any wait of the helper, and `cgroup` tells the result. `failed` means that the outcome is not known. A start has the mode `fail`, so it cancels no job, and the templates have `Requisite=` on the Core, so it starts none (finding 4). The Core has no caller for these verbs before Story 10.1.

**The Core.** Under its unit, which it knows by the last part of its cgroup, a missing runtime directory ends the start. It says once in the log that the units helper is away, and that it is back. `process::MEMORY_BASELINE` and `LOCKED_BASELINE` join the Argon2id budget, and `process/unit_file.rs` computes `MemoryMax=`, `LimitMEMLOCK=`, `WatchdogSec=` and the bound on the stop from the constants and compares them with the shipped file.

**The gates.** `release_gates.py` copies `packaging/`, the check and `ci/vm/gates/` into the guest. `common.sh` there installs what the package will: that part ends with Story 5.7. A probe takes the place of a unit's executable by a drop-in, and the gate checks that every other declared line is still loaded. The fixtures of `testing/vilicus-testbed/units/` are gone.

## Findings

1. **`maxslewrate` alone does not bound the clock (AC9).** chrony corrects an offset, which `maxslewrate` bounds, and the drift of the clock, which it does not: `maxdrift` does, and its default leaves the 100 000 millionths of the kernel. With a time server 5 % fast and `maxslewrate 500` alone, the guest's clock ran 50 526 millionths fast. With `maxdrift 500` beside it: 1 000. So 24 h end 86 s early at most, not 43 s.
2. **One user for all plugins.** With `DynamicUser=yes` and no `User=`, systemd names the user after the template, so every instance has the same uid, and no user boundary separates two plugins. Each now has `User=vp-%i` or `va-%i`. A user name has 31 characters at most, so an instance name has 28, which the helper enforces.
3. **`After=` orders one job (AC8).** `systemctl stop vilicus-audit vilicus-core` makes two, in that order, and the audit writer was gone while the Core still ended. The host's shutdown, and the Core named first, are in order. `StopPropagatedFrom=` was tried: on systemd 257 it also stops the Core at a restart of the audit writer, and leaves it down. `vilicus.target`, of which both are a part, stops them in one job, and a restart of the audit writer alone leaves the Core. Its members are ordered after it: without that, systemd orders the target after them, and `systemctl stop vilicus.target` returned while the Core still ended.
4. **A start could bring the Core back.** With `Requires=` on the Core and systemd's default job mode, a start asked for while the Core stopped cancelled that stop, and one served after it started the Core again: a compromised Core could undo the operator's stop. Each needs its own fix: with `Requisite=` alone a start was still taken while the Core stopped, and with the job mode alone one served after the end still brought the Core back.

## Deviations

- *`maxdrift 500`* is added to the setting AC9 names (finding 1).
- *AC8 holds for the target, for the host's stop and for `systemctl stop vilicus-core vilicus-audit`.* With the audit writer named first it does not (finding 3); `packaging/README.md` says so, and Story 6.1 has the audit writer wait for the Core.
- *`LoadCredential=` in the templates* is there because AC5 asks for it. AD-25 sends these secrets over the socket. Nothing makes such a credential, and the unit starts without it.
- *`LimitMEMLOCK=`* covers the Argon2id budget beside the key pool that AC7 names, since those buffers are locked (D156).
- *The Gateway's socket* listens on `127.0.0.1:443` and must not be enabled before Story 7.1, which sets the addresses.
- *The egress proxy* has its address families and the host's network, and keeps `IPAddressDeny=any` until Story 5.5.
- *Not here:* the other units AC5 names (device adapters, the forwarder of D115, the WireGuard peer manager, runtimes that generate code) have no story in V0.1 yet, so no unit and no profile.
- *`AcceptFileDescriptors=no`* is not set: Debian 13 has systemd 257 and Linux 6.12.
- *The VM* installs chrony from the Debian archive (`e2e/vm/vm.sh`).

## Open points

- **5.7:** install the files, make the two directories, enable the units but the Gateway's socket, act on `vilicus.target` only, depend on chrony and run the clock check, and take over what `ci/vm/gates/common.sh` installs.
- **10.1:** `<role>-<member>-<provider>` (AD-24) must fit 28 characters, so the member cannot be a full id. The path of a plugin's executable, `/usr/lib/vilicus/plugins/`, is provisional. The Core's caller for `start` and `stop` is to write. The peer directory needs a source the Core cannot replace (R57).
- **5.5, 7.1 and Epic 6:** the runtime directories, credentials and address rules of the egress proxy, the Gateway and the audit writer. Each removes "not built" from its unit's description, which a test asks for.
- A compromised Core can start any number of instances, each bounded by its own unit, of the executables the package installed. A slice that bounds the total is a criterion of Story 10.1.
- `MEMORY_BASELINE`, 512 MiB, is an `[ASSUMPTION]`: nothing measured the Core with every file open.
- Nothing repeats the clock check after an installation: a limit undone later is not noticed.
- Epic 6 settles which key seals an entry spooled after the Core wiped its keys (Story 6.1).

## Decision

Drafted for `doc/decisions.md`:

> ## D167. The shipped units, their profile and the clock of the host
>
> Amends AD-24, D125, D156, D165 and D166. The owner decided on 2026-12-23 that R57 stays open until Story 10.1 closes it (point 3), that chrony is required (point 4), that the Core waits 60 seconds for the clock (point 5), and that restarts have no limit on their number and an exponential delay (point 7).
>
> **1. One declared profile.** Context: the profile was a list in the architecture document and a block of a spike. Decision: `ci/unit_profiles.toml` declares every line of every shipped unit, and CI fails on any difference, on a drop-in, on a polkit rule and on an exposure above 2.0. The check also holds a table of the exact lines of each unit, beside the profile measured for D125, so a unit weakened together with its declaration fails too. Consequences: a change to a unit is made in three places, on purpose; the review of a change judges `Description=` and how large a time, a limit or another number is.
>
> **2. A user for each instance.** Context: `DynamicUser=yes` alone gives all instances of a template one user. Decision: `User=va-%i` and `User=vp-%i`. Consequences: an instance name has 28 characters at most, `<role>-<member>-<provider>` included; a host user of such a name would be used.
>
> **3. Start and stop.** Decision: the units helper takes `start` and `stop` for instances of the two templates only, and answers `queued` without waiting. A start cancels no job (`--job-mode=fail`), and the templates check for a running Core without starting one (`Requisite=`). Consequences: a start neither cancels a stop of the Core nor brings it back; `failed` means that the outcome is not known, and the Core learns it by asking for the cgroup. A compromised Core can start and stop those instances, and chooses what they find at `/run/vilicus/peer`: with a link in the place of the peer directory, systemd mounts another directory of the host there, which a compromised instance then reaches (R57). Story 10.1 closes this before any instance exists.
>
> **4. The rate of the clock.** Context: D165 leaves it to the installation, and `maxslewrate` alone does not bound it. Decision: chrony is a requirement of the host and a dependency of the package, in the place of `systemd-timesyncd`, with `maxslewrate 500` and `maxdrift 500`. The package ships a check that the configuration on the disk holds both, that chronyd runs with no option that could change them, and that no file changed since it started, which Story 5.7 runs at installation and upgrade. Consequences: a delay ends 0.1 % early at most while both limits are in force; a limit an administrator undoes later, in a file or by an option in `/etc/default/chrony`, is not noticed until the check runs again; chrony corrects 1.8 seconds in an hour, so the operator sets a clock found far off with `chronyc makestep`, which shortens no delay but, above 60 seconds with a security delay pending, suspends the delays and tier 2 until somebody acknowledges (D165).
>
> **5. The wait for the clock.** Decision: the Core waits for the first synchronisation of a boot, 60 seconds at most, once for each boot. Consequences: a host without network starts the Core a minute later, and its own timers that follow `time-sync.target` too.
>
> **6. One target, and the order of a stop.** Context: `After=` orders the Core and the audit writer within one job only. Decision: `vilicus.target` holds the Core, the Gateway and its socket, the audit writer, the egress proxy and the units helper's socket (`PartOf=`, `WantedBy=` and `After=`); the operator and the package act on it alone. The AI processes and plugins are not in it, since the Core has them started and they stop with it; the wait for the clock is not, since it has nothing to stop. Consequences: a stop or restart of the target, and the host's stop, end the Core before the audit writer, and the command returns once every member ended, while a start returns before they are ready; the audit writer fails or restarts alone without locking a member; an operator who stops the audit writer by name breaks the order, which Story 6.1 bounds.
>
> **7. A service that fails.** Decision: systemd starts the Core, the Gateway, the audit writer and the egress proxy again without a limit on the number, after a delay that grows exponentially from 1 to 30 seconds (1, 2, 4, 8, 15, 30). Consequences: a fault that ends, a full disk for one, leaves none of them down; the delay grows with each failure since the last start by hand and does not shrink after a healthy time; a lasting fault shows as `activating (auto-restart)` and in the journal, not as `failed`; a socket unit that fails stays down until the target, or for the units helper's socket the Core, is started again.
>
> **8. Locked memory.** Context: D156 set `LimitMEMLOCK=1032M`, the Argon2id budget and 8 MiB. Decision: 1040M, the same budget and 16 MiB for the key pool, computed from the Core's constants by a test. Consequences: the pool may grow to 4 MiB, a quarter of the 16 MiB, before the build refuses.
>
> **9. The credential of an instance.** Decision: the templates name one, `secret`, with `LoadCredential=`. Consequences: nothing makes it, and an instance starts without it; AD-25 still sends the secrets over the socket, and Story 10.1 keeps one of the two.
>
> **10. The runtime directory.** Decision: under `vilicus-core.service` a missing runtime directory ends the start; elsewhere the Core goes on and serves nobody.

Edits for the reserved documents:
- `doc/decisions.md`: the text above, the row `| D167 | The shipped units, their profile and the clock of the host | Accepted |`, and "amended by D167" in the rows of D125, D156, D165 and D166. In D156, "(`LimitMEMLOCK=1032M`)" becomes "(`LimitMEMLOCK=1032M`, 1040M since D167)". In D165, Consequences, "story 5.4 requires the setting of chrony" becomes "D167 requires two settings of chrony".
- `doc/architecture-spine.md`, AD-24, after "with `DynamicUser=yes`": ", each instance under a user of its own named after it, so an instance name has 28 characters at most (D167),".
- `doc/stories/sprint-status.yaml`: `5-4-systemd-units-and-sandbox-profile-check: review`.
- `doc/README.md`: nothing.

## Questions for the owner

1. chrony becomes a requirement of the host and a dependency of the package, and replaces `systemd-timesyncd`. **Answered on 2026-12-23: yes.**
2. The Core waits for the clock 60 seconds at most, once for each boot. **Answered on 2026-12-23: yes.**
3. The order of a stop when the operator names the audit writer first. **Settled by the review:** the package ships `vilicus.target`.

4. R57 (D167 point 3) and restarts without a limit (point 7). **Answered on 2026-12-23:** R57 stays open until Story 10.1, which closes it; no limit on the number, with an exponential delay.

D167 may be recorded once the corrections of the second review are tested.

## Review

An independent review on 2026-12-23 found nothing High, 4 Medium, 8 Low and 7 Info. Each finding was checked first, and all hold.

| # | Finding | Fate |
|---|---|---|
| M1 | A start cancels a stop of the Core, or brings it back | **Fixed** (finding 4). Gate `testbed-start-never-brings-the-core-back`. A stop of an instance touches no other unit; `testbed-units-helper` checks it. |
| M2 | The Core chooses what is mounted in an instance | **Stated** in D167 point 3 and R57. No small change closes it, since the Core must place its socket in that directory: Story 10.1, AC6. |
| M3 | A declaration weakened with its unit passes | **Fixed** in the second round (R2-1). |
| M4, L8 | The order of a stop; the spool after the wipe; `LoadCredential=` | **Fixed** by `vilicus.target`. Stories 5.7 AC7, 6.1 AC6 and AC7; D167 points 6 and 9. |
| L1 | 1040M contradicts D156 | **Fixed** in D167 point 8. |
| L2 | Controls that prove nothing | **Fixed.** They run as the unit's own user, or for a template as another user without rights, outside the sandbox. Probes that modes refuse anyway are gone. |
| L3 | Limits not in force | **Fixed** as far as a check at installation goes: `clock-check`, Story 5.7 AC8. |
| L4 | The slow correction | **Documented** in `packaging/README.md`. |
| L5 | `failed` for a job that was taken | **Documented** in the helper; Story 10.1 AC7. |
| L6 | Five failures leave the Core down | **Fixed:** no limit, 30 s apart at most. |
| L7 | Wrong script name | **Fixed.** |
| I1 | No bound on all instances together | Story 10.1 AC8: no instance exists yet. |
| I2, I3 | The Gateway's socket has no address rule, and its service runs without it | Story 7.1 AC8: the socket is not enabled before. |
| I4 | Placeholders show as active | Story 5.7 AC7: the package decides what it enables. |
| I5 | The wait holds back the host's timers | **Documented** in `packaging/README.md`. |
| I6 | A host user named `vp-*` or `va-*` | **Documented** in `packaging/README.md`; Story 5.7 AC9. |
| I7 | Whether a merge requires `vm-smoke` | A setting of GitHub, for the owner. |

A second round on the same day, on 3656a949, found M1 and M4 closed, and 1 Medium, 6 Low and 3 Info. All hold.

| # | Finding | Fate |
|---|---|---|
| R2-1 | Weakened declarations still pass | **Fixed.** Each case of the review passed the old rules. Exact lines for each unit replace the rules; each case is a test. |
| R2-2 | `clock-check` can reassure wrongly | **Fixed.** It reads the options of the running chronyd and warns of any it does not know to be harmless, `-f`, `-x` and a directive included; it also warns of files changed since the start, reads `5e2`, and sets its `PATH`. |
| R2-3 | Sockets are not restarted | **Corrected** in `packaging/README.md` and D167 point 7. |
| R2-4 | The margin of the key pool | **Corrected** in D167 point 8. |
| R2-5 | The effect of `chronyc makestep` | **Corrected** in `packaging/README.md` and D167 point 4. |
| R2-6 | The restart delay does not shrink | **Documented** in both. Seen in the VM: 40 s after three failures the next delay was still 7.7 s, and a restart by hand made it 1 s. |
| R2-7 | R57 understates the reach | **Corrected;** Story 10.1 AC6 also tests a link to `/`. |
| R2-8, R2-9 | Endless tries; a restart of the Core starts a stopped audit writer | **Documented** in `packaging/README.md`. |
| R2-10 | The spike's unit is an input of the check | **Fixed:** a comment there says so. |

## Result

All commands ran on 2026-12-23, on an LF export of commit 7a46e5e9 in `rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a`, and in a fresh Debian 13 VM (Linux 6.12.111, systemd 257.13, chrony 4.6.1).

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass** | Gate `package-units-hold-their-profile`: `vilicus.target` starts four static units under four system users, and stops them; a connection starts the Gateway's unit. The Gateway, audit writer and egress proxy are placeholders. `testbed-socket-peers`: two instances, two users. |
| AC2 | **Pass** | `check_units.py` on each service. Gate `package-units-are-confined`: of every family, the Core, the Gateway, the audit writer and both templates make `AF_UNIX` sockets only, the egress proxy also `AF_INET` and `AF_INET6`; each control, run as the unit's own user, makes the others too. |
| AC3 | **Pass** | `request.rs` and `tests.rs` of `vilicus-units`, each refusal on its own. Gate `testbed-units-helper`: an instance is stopped and started; the Gateway, the Core, the other units and `ssh.service` are neither. Gate `testbed-start-never-brings-the-core-back`: while the Core ends, by its own name or with the target, and after its end. `check_units.py` refuses a polkit rule. |
| AC4 | **Pass** | `ci/test_check_units.py`: each declared line of each unit removed in turn, repeated, emptied, negated and added, a drop-in, an undeclared unit. Exposure 0.2 to 1.1, on systemd 257; the units before the review also on the 255 of the CI runner's Ubuntu 24.04. |
| AC5 | **Pass** (Deviations) | Gates `package-units-hold-their-profile` (`--loaded`), `package-units-are-confined`, each probe beside a control that succeeds, and `testbed-socket-peers`, where the plugin double runs under the shipped template. The egress proxy has a profile of its own; the other special units do not exist yet. |
| AC6 | **Pass** | Rules of `check_units.py`; the loaded filter is read call by call in the first gate. |
| AC7 | **Pass** | `process/unit_file.rs`; gate `package-core-ready-and-stopped` reads the limits and capabilities of the process. |
| AC8 | **Pass** (Deviations) | Gate `testbed-audit-writer-stops-last`, with a double for the audit writer: a stop and a restart of the target, `systemctl stop vilicus-core vilicus-audit`, and one job that stops both as a shutdown does. A crash and a restart of the audit writer alone leave the Core. |
| AC9 | **Pass** (Deviations) | Gate `package-clock-is-bounded-and-waited-for`: both limits are loaded, and `clock-check` warns of a later line for either, of a `chrony.conf` without `conf.d` and of a chrony that does not run; with a time server 5 % fast the clock runs 0.1 % fast; without a time source the Core starts after 61 s, and at once when it is restarted. |
| AC10 | **Pass** (Deviations) | `testbed-units-helper` and `testbed-socket-peers` on the shipped units, the socket back after it failed, the log of the Core; `package-core-ready-and-stopped` for the missing runtime directory. |

**Gates**, all exit 0: `cargo fmt`, `clippy -D warnings`, `cargo build` and `cargo test --workspace` (1225 passed, 7 ignored), the CI unit tests, `check_workspace.py`, `check_supply_chain.py` with and without `--vendor`, `check_packaging.py`, `check_sqlcipher_source.py`, `check_hpke_wording.py`, `check_units.py`, `release_gates.py check`. In the VM: `release_gates.py run`, its 15 gates, and `vm_harness.py smoke`. From the export: `ci/key_memory.py` (142 `PASS`, one `SKIP`, the `coredumpctl` check), `oracles/argon2id/run.sh` and `oracles/hpke/run.sh`.

**Mutations.** Refused, each by a test of the crate or check it touches: in the helper, a longer instance name, `stop` that starts, `restart` accepted, a refused job believed, no `--no-block`, an inherited environment, the instance in the log; in the Core, a missing directory tolerated, a cgroup that only contains the unit's name, the helper's absence said twice or its return never, another baseline; in the files, `LimitMEMLOCK=`, `TimeoutStopSec=`, `WatchdogSec=`, the socket's user, the credential's name, a description; in the check, each of its comparisons switched off. Refused by the gates in the VM, with file and declaration changed together where the check would have spoken first: no `maxdrift` and one of 5000, a wait of 85 s, no `After=` on the audit writer, `AF_INET` for the Core, the `/run` of the host for plugins, `/opt` executable, one user for all plugins, a line lost, the helper's socket not wanted, and the refusal without a runtime directory when the directory is there. One mutation did not compile: twice the Argon2id budget.

The one commit of code after it, 9b58a483, changes `ci/test_check_units.py` only; the CI unit tests and the Python checks ran again on it.

**Mutations after the review.** Each rule and each allowance of the `check_units.py` of that round switched off in turn: 53, all refused by its tests. In the VM, all refused: `Requires=` in a template, a start that replaces jobs, and both; the Core outside the target, or stopped with the audit writer; the members not ordered after the target; the limit on starts back; a clock check that reads the first line, or that does not look for chrony; for every unit or for the Core alone, the `/run` of the host, a writable system, the host's network, user namespaces, `/opt` executable, `AF_INET`. For the templates, `ProtectSystem=no` is refused by the comparison with what systemd loaded, since `DynamicUser=yes` puts `strict` back.

**After the second review**, on c39565ec: no unit and no Rust changed, so the workspace build and tests, the oracles, the smoke test and the other VM gates were not run again. Passed: the CI unit tests (347), the Python checks, and in the VM `package-units-hold-their-profile`, which measures the exposure too, and `package-clock-is-bounded-and-waited-for`. Refused by the tests: 230 mutations of `check_units.py`, each line of its tables taken out and changed among them. Refused by the clock gate: `clock-check` with `-x` or any option taken as harmless, blind to changed files, without its `PATH`, or without exponents. In the VM a service that fails at once was started again after 1.2, 2.2, 4.0, 7.7, 15.2, 30.2 and 30.2 s.

**Not run:** the jobs on GitHub's runners (nothing was pushed) and `cargo deny`, `vet` and `audit` (no manifest or lockfile changed). A reboot of the VM with the units enabled started them all without an ordering cycle, by hand and not in a gate. No host with a real power cycle or without a battery-backed clock was tried.
