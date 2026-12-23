---
title: 'Socket inventory and peer identity'
epic: 5
story: 3
status: review
author: Rwx-G
created: 2026-10-16
implements: [AD-24, AD-55, FR-2, E10, D125]
---

# Story 5.3: Socket inventory and peer identity

As an operator,
I want every Unix socket created by its owning unit and every Core peer identified by its systemd unit,
So that no process can talk to the Core as another one, and only root reaches the administration socket.

**Acceptance Criteria:**

**AC1 (AD-55)**
**Given** the socket inventory of AD-55
**When** the units start
**Then** each socket exists under `/run/vilicus` at its inventory path, created by its owning unit or passed by systemd, never by a client
**And** the Core listens on one socket per peer instance, reachable only by that unit

**AC2 (AD-24, FR-2, E10, D125)**
**Given** a connection accepted on a Core peer socket
**When** the Core identifies the peer
**Then** it takes the peer's pidfd (`SO_PEERPIDFD`) and pid at accept, checks that the pid is listed in `cgroup.procs` of the cgroup systemd reports for the unit the socket belongs to (its `ControlGroup` property over D-Bus, read once the unit is active and pinned for the life of the Core, never derived from the unit name), and only then checks that the pidfd's process has not exited; it never reads `/proc/<pid>`, which its own `ProtectProc=invisible` hides, and never compares the last component of a cgroup path alone
**And** a peer whose unit does not match is refused and the refusal is recorded; tests, with `spikes/sandbox-profile/checks.sh` as the template, refuse a process of another unit, a process of another unit running under the same uid, a process in a cgroup whose last component is the expected unit name, a process outside any unit, and a pid reused by the expected unit after the connecting process exited (`reason=peer-exited`), and accept the expected unit

**AC3 (AD-24, AD-55)**
**Given** the administration socket `core/admin/admin.sock`
**When** a client connects
**Then** it is accepted only when `SO_PEERCRED` reports uid 0, and the socket sits in a directory readable by root only
**And** `SO_PEERCRED` is not used alone on any other socket

**AC4 (E10, AD-24, D125)**
**Given** E10 passed on a Debian 13 VM (kernel 6.12, systemd 257, AppArmor active) without its fallback (D125), so the uid-only fallback is not built
**When** `SO_PEERPIDFD` fails on an accepted connection, whatever the errno (Debian 13's 6.12 refuses a late pidfd for a reaped peer with `EINVAL`)
**Then** the connection is refused, with no fallback to the pid or the uid alone
**And** the Core refuses to start on a kernel older than 6.5, which lacks `SO_PEERPIDFD`

**AC5 (AD-55)**
**Given** a frame received on any Core socket
**When** the Core reads it
**Then** the framing and `Hello` handshake of `vilicus-proto` are applied, and a frame above the socket kind's maximum is refused before decoding

**AC6 (D125, AD-24)**
**Given** a verified peer connection
**When** the verified process exits while the connection is still open, held by a forked child or by a process that received the descriptor with `SCM_RIGHTS`
**Then** the Core, which watches the pidfd for the life of the connection, closes the connection and revokes what is bound to it, the capability tokens included (Story 10.2)
**And** a test reproduces Story 1.6's case: a peer of a unit with `KillMode=process` forks a child that keeps the connection and exits, and the child sees the close.

**AC7 (D125, AD-55)**
**Given** the Core's peer sockets
**When** the Core creates them
**Then** `core/peer/` is owned by the Core with mode 0700, and each peer's socket sits in its own directory `core/peer/<unit>/core.sock`, which only that unit bind-mounts (`BindPaths=` of the directory, never of the socket file, which would keep the old inode after the Core recreates it)
**And** the Core's runtime directory is kept across restarts (`RuntimeDirectoryPreserve=yes`), so a restart of the Core alone serves the same plugin process again on the recreated socket (test as `restart_core_alone_same_plugin_served_again`).

**AC8 (E10, D125)**
**Given** an unprivileged user manager with a delegated cgroup subtree
**When** it creates a cgroup named like a system unit and a process in it connects to that unit's socket
**Then** the connection is refused, tested in the Debian 13 VM harness (gate E10-3: not exercised by the spike, on Docker Desktop or in the VM).

**AC9 (Story 5.1) (AD-9, D136)**
**Given** a request on a Core socket that writes to a module file
**When** the Core serves it
**Then** the write goes through `Execution::act`, never through `FileWriter::run` alone, and a client that disconnects during its action leaves the write and its audit entry complete (test: close the connection while the handler runs, then read both)
**And** a call to a module that cannot serve is refused at once, without waiting for the file's writer (test: a handler that never returns, then calls that are refused without a wait)
**And** once SIGTERM came, the Core accepts no connection, and a request already read is refused as retryable

**Dependencies:**
- Story 5.1 (Core process)
- Story 1.6 (E10 result; D125)
- Story 2.3 (Debian 13 VM harness)
- Story 2.5 (framing in `vilicus-proto`)

**References:**
- `doc/architecture-spine.md` AD-12, AD-24, AD-55
- `doc/architecture.md` section 4
- `doc/decisions.md` D18, D125
- `doc/prd.md` FR-2
- `doc/research-notes.md` E10
- `spikes/sandbox-profile/` (`src/core.rs`, `src/peer.rs`, `src/unit.rs`, `checks.sh`, `tests/peer.rs`)
- `doc/qa/gates/1.6-e10-sandbox-profile-and-peer-identity.yml` (E10-2, E10-3)

## Implementation Notes

**What was built**

- `vilicus_core::sockets`: the runtime directory and its sockets (`directory`), who a client is (`identity`), the refusals (`refusal`), a verified connection and its requests (`connection`).
- `vilicus_core::pidfd`: the two system calls D140 names for the Core, `getsockopt(SO_PEERPIDFD)` and `poll` on a pidfd. The only unsafe code of the crate, declared in `ci/crate_graph.toml`.
- `vilicus_proto::frame::IncomingFrame`: a frame as it arrives, for an async socket. `read_frame` is built on it, so both apply the same bounds. The protocols are named `vilicus.peer` and `vilicus.admin`, version 1.
- `vilicus_core::process`: checks the kernel, opens the sockets before readiness, stops them from the SIGTERM thread.

**What the product opens.** The administration socket, which answers `Hello` and `Ping` and has no command until Story 5.6. **No peer socket**: the Core has no way yet to ask systemd for a unit's `ControlGroup` (first question below), and no peer unit exists. `UnitCgroups` is the interface that waits for it. The release gate runs the same code with `systemctl` behind that interface, in the testbed only.

**The check (AC2, AC4).** At accept, the pidfd and the pid. Then the unit's cgroup path, asked on the first connection and pinned once systemd gives one; an empty answer means the unit is not active, refuses, and is asked again next time. Then the pid in `cgroup.procs`, read at each connection. Last, whether the pidfd's process still runs. Nothing is read from the client before, and nothing is sent to a client refused here. A pid of 0 is refused: the kernel writes 0 for every process of another pid namespace.

**The kernel (AC4).** The Core asks for the pidfd of a socket pair of its own as it starts. What it needs is the call, so it tries the call and does not compare version numbers.

**Watching the exit (AC6).** Tokio's `AsyncFd` has only constructors that are unsafe or deprecated as unsound, and D140 does not list them. The pidfd is held by tokio's pipe receiver, whose constructor takes any owned descriptor safely, and is used for its readiness only. The exit is confirmed with `poll`.

**What ends with a connection.** `Connection::bind` takes what to undo. It runs once, before the peer can see the end, and at once if the connection is already over.

**Bounds.** `Limits::CORE`, each value an assumption: 4 connections per socket, 8 requests in progress per connection, 5 s for systemd's answer, 5 s for the `Hello`, 10 s for the rest of a started frame, 10 s for the peer to read an answer, 30 s for the service to give one. Each socket has its own places, so a unit that fills its own delays nobody else; its next client waits in the kernel's queue. A greeted client may stay silent.

**The log.** A refusal has a closed name, the pid and the uid the kernel gives, and never a word of the client. One line in 10 seconds for one refusal on one socket; the others are counted in the next line. So a second intruder within 10 seconds is counted and its pid is not written.

**The directory (AC1, AC3, AC7).** A socket is made in a private directory, gets its mode, then is renamed into place. The rename replaces a socket the last Core left, or a link, without following it, and leaves no moment with another mode. It also allows a path longer than a socket address may be, which instance names can reach. A runtime directory others may write in, or a child that is a link or another user's, stops the start.

**The stop (AC9).** The thread that takes SIGTERM stops the sockets right after it wiped the keys. Listening sockets close, clients not greeted yet are closed, and a request read later is answered `core.stopping`, retryable. Connections add nothing to the 16 seconds of Story 5.1.

**Dependencies.** `net` of tokio 1.53.3 cannot be built without `mio` 1.2.6 and `socket2` 0.6.7, which were not in the tree. The lockfile and `vendor/` also gain `wasi`, `windows-sys` and `windows-link`, which no Linux build compiles. Licences: MIT or Apache-2.0. All five are exempted in `cargo vet`, not reviewed.

## Deviations

1. **AC1 and AC2, peer sockets in the product.** Built and tested, not opened, as said above. The sockets of the other components (audit writer, egress proxy, model runtime) and `core/session/` come with their stories.
2. **AC3, "a directory readable by root only".** `core/admin/` has mode 0700 and belongs to the Core's user, which creates the socket and has no right to give it to root. The Core's user can therefore reach the socket too, and is refused by its uid.
3. **No runtime directory.** Where `/run/vilicus/core` does not exist, the Core says so and starts without a socket. The tests of Story 5.1 and its release gates run it that way. Any other fault of the directory stops the start.
4. **AC6, `SCM_RIGHTS`.** Tested with a forked child that inherits the connection. A descriptor passed by message is the same case for the Core, which watches the process and not who holds the socket; it has no test of its own.
5. **AC9, the audit entry** is the append future `Execution::act` takes, played by the test. The audit writer does not exist yet.
6. **AC9, "refused as retryable".** When nothing else runs, the Core may end before the answer is sent, and the client sees a closed connection instead.

## Open points

- **Story 5.4**: `RuntimeDirectory=vilicus/core`, `RuntimeDirectoryMode=0700`, `RuntimeDirectoryPreserve=yes` and a static user, since `DynamicUser=` with a preserved directory moves it under `/run/private`. A missing directory should then be fatal under systemd. Access to the system bus for the Core.
- **Story 5.6**: the commands of the administration socket replace `NoCommand` in `sockets/admin.rs`.
- **Stories that add a peer**: a `Service`; a writing request goes through `Execution::act`, whose refusals the service turns into client errors. `Sockets` is dropped once the start has opened them; a peer added while the Core runs needs it kept, and a way to close one socket.
- **AI processes** speak MCP on their peer socket, without this `Hello`: `Service` does not cover them.
- **Story 10.2**: tokens are bound with `Connection::bind`.
- **A stuck call**: its own caller waits until the handler returns or 30 seconds pass; later callers are refused at once.
- **The release gate `testbed-endless-call-ends-in-an-abort`** (Story 5.1) fails when it runs twice in one VM, since it reads the journal of the first run. Not changed here.

## Drafted decision text

For `doc/decisions.md`, number to be given at merge:

> **The Core's sockets: identity, bounds and directory.** Amends D125 and D140. Context: story 5.3 builds the sockets of AD-55; D125 fixes the check and leaves the bounds, the log and the creation of a socket open. Decision: the kernel is tested as the Core starts by asking for the pidfd of a socket pair of its own, not by its version. Nothing is read from or sent to a client before it is verified, and the `Hello` must then name the verified unit. Each socket has its own places, 4 connections of 8 requests, and every wait on a peer has an end (`Limits::CORE`, `[ASSUMPTION]`). A refusal is logged by a closed name with the kernel's pid and uid, one line in 10 seconds for one refusal on one socket. A socket is made in a private directory of the Core, given its mode, then renamed into place. `core/admin/` is of mode 0700 and belongs to the Core's user, and the socket accepts uid 0 alone. The sockets stop from the thread that takes SIGTERM. The unsafe code of the Core is the module `pidfd`: `getsockopt(SO_PEERPIDFD)` and `poll`. tokio's `net` feature is enabled, with `mio` and `socket2`. Consequences: no peer socket opens until the Core can ask systemd for a unit's `ControlGroup`; a second intruder within 10 seconds is counted, not named.

## Exact edits for documents this story does not touch

- `doc/architecture-spine.md`, AD-55, row `core/admin/admin.sock`: "Directory readable by root only" becomes "Directory of the Core's user, mode 0700".
- `doc/architecture-spine.md`, Stack table, row tokio: `1.53.3`, as Story 5.1 already asks, with "features rt-multi-thread, net, sync, time".
- `doc/stories/sprint-status.yaml`: story 5.3 to `review`.

## Questions for the owner

1. **How does the Core ask systemd for a unit's `ControlGroup`?** Story 5.4 also has it start and stop units over D-Bus, so one answer serves both.

   | Option | New packages | For | Against |
   | --- | --- | --- | --- |
   | `zbus` 6.8.0 with `tokio`, without default features (MIT) | 15, all MIT, or MIT or Apache-2.0 | Rust only, async on the runtime the Core has, does both stories | Some 62,000 lines, and 52,000 more in `zruntime`; reads the bus address from the environment unless it is given one (AD-22) |
   | `dbus` 0.9.12 (Apache-2.0 or MIT) | 2, with `pkg-config` already present | Small tree | Links the C library libdbus into the only process with keys |
   | `rustbus` 0.19.3 (MIT) | `nix` 0.26, `syn` 1 and others | Rust only | Old versions of its dependencies |
   | `systemctl show` as a child process | None | Used by the spike and by this story's gate | D131 has the Core never call `execve`, and a test of `crates/vilicus` forbids it; 5.4's system call filter would allow it |

   systemd 257 offers no varlink socket for this in the image tested. **Recommendation: `zbus`**, with the address of the system bus given in code, after a review of what it brings into the Core. It costs the largest addition to the Core's tree so far.
2. **Are `mio` and `socket2` accepted with `net`?** Recommendation: yes; tokio has no Unix socket without them.
3. **Does `core/admin/` belong to the Core's user** (deviation 2)? Recommendation: yes. The alternative is a socket passed by systemd in a directory of root, one more unit for the same result.
4. **Are the bounds right?** Recommendation: keep them until the Gateway exists and can be measured.

## Result

| Criterion | Result | Evidence |
| --- | --- | --- |
| AC1 (AD-55) | **Partial**, deviation 1 | `the_sockets_are_where_the_inventory_says_with_their_modes`, `the_sockets_are_made_before_the_loop`; gate, modes and owners |
| AC2 (AD-24, D125) | **Pass** through the interface, deviation 1 | Gate: each refusal the criterion names, matched to the pid of the intruder, and the unit served. `a_pid_reused_by_the_expected_unit_is_refused_as_exited`, `the_cgroup_of_a_unit_is_pinned_once_it_is_known` and the others of `sockets/tests.rs` |
| AC3 | **Pass**, deviation 2 | Gate: root served, the Core's user refused, another user stopped by the directory. `the_administration_socket_is_for_one_user` |
| AC4 | **Pass** | `a_process_reaped_before_accept_is_refused`: `no-pidfd` on Debian 13's 6.12, `peer-exited` on 6.18. An older kernel was played by `strace`, which made the call fail with `ENOPROTOOPT`: the product executable did not start and named 6.5 |
| AC5 | **Pass** | `a_frame_above_the_maximum_is_refused_by_its_length`, `a_hello_that_does_not_fit_the_socket_is_refused` |
| AC6 | **Pass**, deviation 4 | Gate: the child of a `KillMode=process` unit sees the close. `the_connection_ends_with_the_process_verified_whoever_holds_it`, `what_is_bound_to_a_connection_is_undone_once_and_at_once_after_its_end` |
| AC7 | **Pass** | Gate: `restart_core_alone_same_plugin_served_again`, same process and same directory. `a_new_core_replaces_what_is_at_the_path_of_a_socket` |
| AC8 (E10-3) | **Pass** in the Debian 13 VM | Gate: a user manager's unit with the system unit's name is refused |
| AC9 | **Pass**, deviations 5 and 6 | `a_client_that_leaves_during_its_write_leaves_it_written_and_audited`, `a_client_of_a_module_that_cannot_serve_is_refused_at_once`, `a_core_that_stops_accepts_nobody_and_serves_no_request`, `sigterm_stops_the_sockets_and_the_loop`. `FileWriter::run` is no longer public outside the crate |

The gate is `testbed-socket-peers` of `ci/release_gates.toml`. It ran in the Debian 13 VM (kernel 6.12, systemd 257) and in a systemd 257 container (kernel 6.18).

**Gates**, on an LF export of commit `4e1b0daa`, the last one that touches code:

- `cargo fmt`, `clippy -D warnings`, `build`: exit 0. `cargo test --workspace`: 1119 passed, none failed, 7 ignored: 6 that the `argon2id` oracle runs, and the peer process other tests start.
- `ci` unit tests, `check_workspace.py`, `check_supply_chain.py` (also `--vendor`), `check_packaging.py`, `check_sqlcipher_source.py`, `release_gates.py check`, `check_hpke_wording.py`: exit 0.
- `cargo deny`, `cargo vet`, `cargo audit` with `check_audit_report.py`: clean.

On the commit before, which differs by one comment:

- `ci/key_memory.py`: 134 `PASS`, no `FAIL`, one `SKIP`. `oracles/hpke/run.sh`: 9 `PASS`. `oracles/argon2id/run.sh`: 6 `PASS` on its second run. In the first, reading a vendored file from the shared folder failed with `ENOMEM` before the oracle was built.
- Every release gate, in the Debian 13 VM, with executables of the development profile. The unit tests of the sockets also passed there: 33, none failed.

**Mutations.** 37 were run. Three survived at first. Two showed that a test took a late `Hello` timeout for the refusal it wanted; the bounds of the tests are now longer than their patience. The third, a socket left open after SIGTERM while nobody connects, got its own check. All are killed now.

**Not run:** the CI workflow itself, and the release gates on a release build.
