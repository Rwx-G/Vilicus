---
title: 'Systemd units and sandbox profile check'
epic: 5
story: 4
status: draft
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
