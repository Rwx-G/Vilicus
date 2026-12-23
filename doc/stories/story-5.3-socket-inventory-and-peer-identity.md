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

- `vilicus_core::sockets`: the runtime directory and its sockets (`directory`), who a client is (`identity`), the refusals (`refusal`), a verified connection and its requests (`connection`), the thread that reads and closes the clients of a socket (`thread`).
- `vilicus_core::pidfd`: the two system calls D140 names for the Core, `getsockopt(SO_PEERPIDFD)` and `poll` on a pidfd. The only unsafe code of the crate, declared in `ci/crate_graph.toml`.
- `vilicus_proto::frame::IncomingFrame`: a frame as it arrives, for an async socket. `read_frame` is built on it, so both apply the same bounds. The protocols are named `vilicus.peer` and `vilicus.admin`, version 1.
- `vilicus_core::process`: checks the kernel, opens the sockets before readiness, stops them from the SIGTERM thread.

**What the product opens.** The administration socket, which answers `Hello` and `Ping` and has no command until Story 5.6. **No peer socket**: the Core can check a peer now, but no peer exists. The story that builds one opens its socket with `Sockets::listen_peer(unit, Arc::new(UnitsHelper::installed()), service)` in `process::open_sockets`: Story 7.1 for the Gateway, Story 10.1 for plugins and AI processes. `vilicus wg`, the trusted fetcher and the connectors of AD-53 come with their stories, which also add their unit to the helper's list (`crates/vilicus-units/src/request.rs`). The release gate opens peer sockets in the testbed, with the shipped helper behind them.

**The units helper (D166).** `vilicus-units`, an executable of its own, of root, that systemd starts for one question of the Core and that ends with the answer.

- *Its own crate and not a subcommand of `vilicus`.* That executable links SQLCipher, the cryptographic library and tokio, which would then run as root. The crate has no dependency at all and no `unsafe`, and `[isolated.units]` of `ci/crate_graph.toml` keeps it so: it depends on no crate, and no crate depends on it. It is a second shipped artefact (`ci/release_artefacts.toml`).
- *The question.* One line, `cgroup <unit>`, at most 200 bytes, whole within a second. The units are a closed list compiled in: `vilicus-gateway.service`, and `vilicus-ai@` and `vilicus-plugin@` with an instance of lower-case letters, digits and hyphens. Nothing else passes, `start` and `stop` included. Story 5.4 adds those as verbs.
- *The answer.* One line: `active <path>`, `inactive`, `refused` or `failed`.
- *What it runs.* `/usr/bin/systemctl show --property=ControlGroup --value -- <unit>`, with an empty environment, in `/`, for at most 2 seconds, then it is killed. No shell, no file written.
- *Its caller.* The socket has mode 0600 and belongs to the Core's user, so the kernel stops everybody else. The helper checks the caller's uid too, which systemd puts in the instance name, against the owner of the socket: a unit file that opened the socket would still serve the Core alone.
- *The log.* The kind of unit and the outcome, for example `vilicus-plugin@: active`. Never the caller's text.
- *Its unit.* No capability, no network, no file system it can write, of `/run` only systemd's private socket and its own, and only itself, `systemctl` and what is in `/usr/lib` can be executed: the libraries, and the programs that directory also holds. `systemd-analyze security` gives 0.7. That does not make it harmless: it is of uid 0 on systemd's private socket, so whoever ran code in it could have systemd run anything as root. The barrier is the grammar of the question, not the profile. The files are fixtures in `testing/vilicus-testbed/units/`; Story 5.4 ships the final ones.
- *What a compromised Core gains.* Nothing it could not read: cgroup paths are in `/sys/fs/cgroup`, and `systemctl show` tells any user. It can keep the helper busy, which denies service to itself: about 10 new processes a second, each for 6 seconds at most, a queue of 16.
- *What it could do to systemd.* systemd accepts each connection, and closes itself those above `MaxConnections=`. One that holds the last copy of a TCP socket with `SO_LINGER` makes that close wait as long as the sender chose. With a limit of 8, systemd answered nobody for 25 s, the time the test had set. The limit is now 128, above what the poll limit lets in while the longest instance lives, so systemd closes none; the gate sends 40 such connections and asks systemd meanwhile. One way is left: connections still in the queue when the socket unit stops. In a test, `systemctl stop` then waited 38 s. The Core cannot make a TCP socket under `RestrictAddressFamilies=AF_UNIX` (Story 5.4), so this takes a compromised Core and another compromised process, such as the Gateway, that hands it one. `AcceptFileDescriptors=no` closes it, with systemd 258 and Linux 6.16; Debian 13 has neither.

**How the Core asks.** When a first client of a unit comes, never at the start, on an async socket, so no worker waits. The Core first checks that the socket's directory is root's and that nobody else may write in it, that neither it nor the socket is a link, and that the process listening is of root. Then:

| Case | What the Core does |
| --- | --- |
| The unit is active | Keeps the path for the life of the Core |
| The unit is not active yet | Refuses the client, `unit-not-active` |
| No helper, one that fails, is silent for 5 s or answers anything else | Refuses the client, `cgroup-unknown` |
| After a refusal of these two kinds | Refuses the next clients of that unit for a second without a question, then asks again |
| The unit restarts | Nothing: its path is the same |
| The unit moves to another slice while the Core runs | Refuses its processes until the Core restarts: `cgroup-unreadable`, since systemd removes the cgroup it left; no alert |

**The check (AC2, AC4).** At accept, the pidfd and the pid. Then the unit's cgroup path, asked on the first connection and pinned once systemd gives one; an empty answer means the unit is not active, refuses, and is asked again next time. Then the pid in `cgroup.procs`, read at each connection. Last, whether the pidfd's process still runs. Nothing is read from the client before, and nothing is sent to a client refused here. A pid of 0 is refused: the kernel writes 0 for every process of another pid namespace.

**The kernel (AC4).** The Core asks for the pidfd of a socket pair of its own as it starts. What it needs is the call, so it tries the call and does not compare version numbers.

**Watching the exit (AC6).** Tokio's `AsyncFd` has only constructors that are unsafe or deprecated as unsound, and D140 does not list them. The pidfd is held by tokio's pipe receiver, whose constructor takes any owned descriptor safely, and is used for its readiness only. The exit is confirmed with `poll`.

**What ends with a connection.** `Connection::bind` takes what to undo. It runs once, before the peer can see the end, and at once if the connection is already over.

**Bounds.** `Limits::CORE`, each value an assumption: 4 connections per socket, 8 requests in progress per connection, 5 s for systemd's answer, also behind other clients that wait for the same one, 5 s for the `Hello`, 10 s for the rest of a started frame, 10 s for the peer to read an answer, 30 s for the service to give one. Each socket has its own places, so a unit that fills its own delays nobody else; its next client waits in the kernel's queue. One wait has no bound: a greeted peer may stay silent for as long as its process lives, which is watched. A client of the administration socket is closed after 60 s without a frame; `Ping` keeps it.

**Passed descriptors.** A client may pass descriptors with its bytes. The Core never takes them, but the kernel closes them in the thread that reads those bytes or closes the connection. For a TCP connection with `SO_LINGER`, that thread waits as long as the sender chose. So each socket has one thread that reads and closes its clients, and no thread of the runtime does. A client that makes it wait delays its own socket and nothing else, and what piles up is bounded by the places of the socket. That socket serves nobody until the wait ends or the Core restarts. After 5 seconds the log says so, and what to do: stop the process that connected, and restart the Core if that does not end it, which locks every partition. After a minute the instance admin is alerted, once an hour at most for a socket.

**The log.** A refusal has a closed name, the pid and the uid the kernel gives, the error number where the kernel refused, and never a word of the client. One line in 10 seconds for one refusal on one socket. The others are told in one line once the 10 seconds are over, with their number and the pid of the last. A want of descriptors or memory reads `no client served host-shortage`, not as a fault of the client. The end of a verified process reads `closed process-exited`.

**Alerts to people.** Beside a stuck socket, three refusals raise `InstanceAdminAlert::IntruderRefused`: `other-unit`, `other-unit-declared` and `not-root`. A peer's socket is mounted into its unit alone and the administration socket is in a directory of mode 0700, so whoever is refused there did not come by accident: a sandbox failed or a process is compromised. Every other refusal also has harmless causes (a unit that starts or crashes, no helper, another version, a short host) and stays in the log. Each of the three is raised once an hour at most for each socket, so one intruder does not hide another elsewhere, and no client decides how often a person is told or `core.db` is written: the Core alone decides how many sockets there are. The alert names the kind and the socket, by the unit the Core opened it for; the log names the pid and the uid. Two honest acts can raise one: root that tries the socket of a peer by hand, and an operator who runs the CLI as the Core's user. It is about security, so a full queue does not drop it. A process that crashed right after it connected is off its unit's list and would look like an intruder, so a pid that is not listed is refused as `peer-exited` when its process has exited.

**The directory (AC1, AC3, AC7).** A socket is made in a private directory, gets its mode, then is renamed into place. The rename replaces a socket the last Core left, or a link, without following it, and leaves no moment with another mode. It also allows a path longer than a socket address may be, which instance names can reach. One Core at a time has the directory: it holds a lock on `new/`, which the kernel releases as the process ends. A second one does not start. A runtime directory others may write in, or a child that is a link or another user's, stops the start.

**One Core at a time.** The lock on `new/` is taken before the Core looks at any of its data. Where the runtime directory does not exist, it protects nothing, and nothing else did: `core.db` has no lock that keeps a second process out. So the Core also locks its data directory, before it opens `core.db`, and holds that lock until it ends. A second Core is refused by the first of the two it meets, before it opens a file. It is a lock on the directory and not beside `core.db`, because it covers `wrappers.db` and the partitions as well, and leaves no file behind.

**A start that fails** once the runtime and the writer of `core.db` run goes through the same end as a stop: the writer closes its file, or the process aborts. It returned beside the writer before.

**The stop (AC9).** The thread that takes SIGTERM stops the sockets right after it wiped the keys. Listening sockets close, clients not greeted yet are closed, and a request read later is answered `core.stopping`, retryable. Connections add nothing to the 16 seconds of Story 5.1. The wipe comes first (D154), so for up to a second after SIGTERM a client may still be accepted and served.

**Dependencies.** `net` of tokio 1.53.3 cannot be built without `mio` 1.2.6 and `socket2` 0.6.7, which were not in the tree. The lockfile and `vendor/` also gain `wasi`, `windows-sys` and `windows-link`, which no Linux build compiles. Licences: MIT or Apache-2.0. All five are exempted in `cargo vet`, not reviewed. The owner approved both crates on 2026-12-23.

## Deviations

1. **AC1, peer sockets in the product.** Built and tested, not opened, since no peer exists. The sockets of the other components (audit writer, egress proxy, model runtime) and `core/session/` come with their stories.
2. **AC2, "over D-Bus".** The Core asks the units helper, which runs `systemctl`; the owner chose it on 2026-12-23 (D166).
3. **AC3, "a directory readable by root only".** `core/admin/` has mode 0700 and belongs to the Core's user, which creates the socket and has no right to give it to root. The Core's user can therefore reach the socket too, and is refused by its uid. Approved with D166.
4. **No runtime directory.** Where `/run/vilicus/core` does not exist, the Core says so and starts without a socket. The tests of Story 5.1 and its release gates run it that way. Any other fault of the directory stops the start.
5. **AC6, `SCM_RIGHTS`.** That a connection ends with the process verified is tested with a forked child that inherits it. A connection passed by message is the same case for the Core, which watches the process and not who holds the socket.
6. **AC9, the audit entry** is the append future `Execution::act` takes, played by the test. The audit writer does not exist yet.
7. **AC9, "refused as retryable".** When nothing else runs, the Core may end before the answer is sent, and the client sees a closed connection instead.

## Open points

- **Story 5.4**: `RuntimeDirectory=vilicus/core`, `RuntimeDirectoryMode=0700`, `RuntimeDirectoryPreserve=yes` and a static user, since `DynamicUser=` with a preserved directory moves it under `/run/private`. A missing directory should then be fatal under systemd. The final units of the helper, `start` and `stop`, and what its socket needs (its AC2, AC3 and AC10).
- **The audit writer (Story 6.1) and the egress proxy (Story 5.5)** identify the Core by its unit, so they need its `ControlGroup` too, and the helper serves the Core's user alone and does not list `vilicus-core.service`. Proposed in both stories; question 1.
- **Story 5.6**: the commands of the administration socket replace `NoCommand` in `sockets/admin.rs`. Its CLI verifies who listens before it sends anything (AC7 of that story), and sends `Ping` while it waits for its operator.
- **Stories that add a peer**: a `Service`; a writing request goes through `Execution::act`, whose refusals the service turns into client errors. A peer added while the Core runs needs a way to close one socket.
- **A socket for data**, with frames larger than the control ones, needs its own `Limits`: the memory of `Limits::CORE` grows with the frame.
- **AI processes** speak MCP on their peer socket, without this `Hello`: `Service` does not cover them.
- **Story 10.2**: tokens are bound with `Connection::bind`.
- **A stuck call**: its own caller waits until the handler returns or 30 seconds pass; later callers are refused at once.
- **The release gate `testbed-endless-call-ends-in-an-abort`** (Story 5.1) fails when it runs twice in one VM, since it reads the journal of the first run. Not changed here.

## Drafted decision text

For `doc/decisions.md`, as **D166**. The owner approved this first part on 2026-12-23, with the choice of the helper:

> **The Core's sockets: identity, bounds and directory.** Amends D125 and D140. Context: story 5.3 builds the sockets of AD-55; D125 fixes the check and leaves the bounds, the log and the creation of a socket open. Decision: the kernel is tested as the Core starts by asking for the pidfd of a socket pair of its own, not by its version. Nothing is read from or sent to a client before it is verified, and the `Hello` must then name the verified unit. Each socket has its own places, 4 connections of 8 requests, and every wait on a peer has an end (`Limits::CORE`, `[ASSUMPTION]`); a client of the administration socket is closed after 60 s without a frame. Each socket has one thread, the only one that reads and closes its clients, because a descriptor a client passes can make that wait as long as the client chose. A refusal is logged by a closed name with the kernel's pid, uid and error number, one line in 10 seconds for one refusal on one socket, and the others in one line after that. One Core at a time holds the runtime directory, by a lock the kernel releases. A socket is made in a private directory of the Core, given its mode, then renamed into place. `core/admin/` is of mode 0700 and belongs to the Core's user, and the socket accepts uid 0 alone. The sockets stop from the thread that takes SIGTERM. The unsafe code of the Core is the module `pidfd`: `getsockopt(SO_PEERPIDFD)` and `poll`. tokio's `net` feature is enabled, with `mio` and `socket2`. Consequences: of several intruders within 10 seconds, the first and the last are named and the others counted; a peer that passes such a descriptor stops its own socket for as long as it chose, and no other.

**Two corrections to that approved part**, for the owner to confirm. "Every wait on a peer has an end" is not true of one: it becomes "every wait on a peer has an end but one: a greeted peer may stay silent while its process lives, which is watched". "One Core at a time holds the runtime directory, by a lock the kernel releases" becomes "One Core at a time holds the runtime directory and the data directory, by locks the kernel releases, both taken before it opens a file: without the first, as outside systemd, the second still keeps another Core off `core.db`. A start that fails once there are threads ends as a stop does".

**Added after that approval**, not approved yet:

> **The units helper.** Amends AD-24 and AD-55. Context: the Core must learn the `ControlGroup` of a peer's unit and later start and stop template instances; a D-Bus client in the process that holds the keys reads what any local user sends it. Decision: the Core speaks no D-Bus. It asks `vilicus-units`, an executable of root that systemd starts for each question (`units/units.sock`, `Accept=yes`), which reads one line, runs `systemctl` with fixed arguments and an empty environment, answers one line and ends. It is a crate without a dependency, isolated in the crate graph, and not a role of `vilicus`. It accepts a closed list of units compiled in; a peer of a new kind is added there by its story. Its caller is the owner of the socket, the Core's user, checked by the socket's mode and by the helper. The Core asks only a listener of root behind a directory only root can write, when a first client comes, and keeps the path for its life; without an answer it refuses, and asks again after a second (`[ASSUMPTION]`, as the 5 seconds it waits). The verbs that start and stop `vilicus-ai@` and `vilicus-plugin@` instances come with story 5.4 and replace the polkit rule. The limit on connections of its socket stays above what its poll limit lets in, so that systemd never closes one itself. Consequences: **code execution in the helper is root on the host**, because it is of uid 0 on systemd's private socket, and its sandbox does not change that; the barrier is what it reads, one bounded line of a closed grammar, so every change to that grammar is a security change. A compromised Core learns nothing it could not read, and with story 5.4 can start and stop those instances, as it could through polkit. A compromised Core to which another compromised process, such as the Gateway, hands a TCP socket can make systemd wait for as long as it chooses when the helper's socket unit stops, so delay an upgrade or a shutdown; `AcceptFileDescriptors=no` closes this once the host has systemd 258 and Linux 6.16. One more executable and two more units are shipped. A unit moved to another slice is refused until the Core restarts.

> **Alerts of the sockets.** Amends D165, point 8, by two alerts to the instance admin that are about security. One: a socket refused a process of another unit, a unit that gave the name of another, or a process that is not root's on the administration socket. The other: a client has kept a socket from serving anybody for a minute. Each names the socket, by the unit the Core opened it for and never by a word of the client, and is raised once an hour at most for each kind and socket (`[ASSUMPTION]`, as the minute). The number of sockets, which the Core decides, bounds them. Every other refusal is in the log only. Consequences: a second intruder of the same kind on the same socket within the hour is in the log and not in an alert; an intruder on the socket of a unit that does not run is in the log only; a socket that stays stuck after its client was stopped needs a restart of the Core, which locks every partition.

## Exact edits for documents this story does not touch

- `doc/architecture-spine.md`, AD-55, row `core/admin/admin.sock`: "Directory readable by root only" becomes "Directory of the Core's user, mode 0700".
- `doc/architecture-spine.md`, AD-55, a new row: | `units/units.sock` | systemd, for the units helper | Core only | One line of text each way (D166) | uid of the Core's user by `SO_PEERCRED`, read by systemd | Socket of the Core's user, mode 0600, in a directory of root |
- `doc/architecture-spine.md`, AD-55, identity checks: `SO_PEERCRED` alone also serves this socket, where the kernel lets nobody else in. AD-24 says "except on the admin socket": it becomes "except on the admin socket and the units helper's".
- `doc/architecture-spine.md`, AD-24, of the admin socket: "whose only identity is uid 0 by `SO_PEERCRED`, in a directory readable by root only" becomes "whose only identity is uid 0 by `SO_PEERCRED`, in a directory of the Core's user, mode 0700".
- `doc/architecture-spine.md`, AD-24: after "each under its own static system user" add "(the units helper of D166 alone runs as root, one short process for each question)".
- `doc/architecture-spine.md`, AD-24: "The Core starts and stops template instances through systemd's D-Bus API, limited by a polkit rule to those templates" becomes "The Core asks the units helper (D166) for a unit's `ControlGroup` and to start and stop template instances; the helper accepts a closed list of units, and those templates only to start and stop".
- `doc/architecture-spine.md`, the process diagram: `core -->|"D-Bus, polkit-limited"| systemd["systemd"]` becomes `core -->|"one line"| units["units helper"] -->|"systemctl"| systemd["systemd"]`.
- `doc/architecture-spine.md`, source tree: `vilicus-units/ # units helper of root, no dependency, isolated (D166)` under `crates/`, and "polkit rule" goes from the line of `packaging/`.
- `doc/architecture-spine.md`, Stack table, row tokio: `1.53.3`, as Story 5.1 already asks, with "features rt-multi-thread, net, sync, time".
- `doc/architecture.md`, section 3, a row after the audit writer: | **Units helper** | Tells the Core the cgroup of a peer's unit, and from story 5.4 starts and stops AI process and plugin instances: one bounded line of a closed grammar in, one line out (D166) | High, minimal: code execution in it is root on the host | No | Separate executable of root, one process for each question, started by systemd |
- `doc/architecture.md`, section 3, "Single binary" paragraph: after "Separation is between processes, not between binaries" add "The units helper is the exception: it runs as root, so it is an executable of its own without a dependency (D166)."
- `doc/architecture.md`, section 4, sockets: "the admin socket's only identity is uid 0 by `SO_PEERCRED`, in a directory readable by root only" becomes "the admin socket's only identity is uid 0 by `SO_PEERCRED`, in a directory of the Core's user with mode 0700; the units helper's socket belongs to the Core's user with mode 0600, in a directory of root (D166)".
- `doc/architecture.md`, section 4, users: "started and stopped by the Core through systemd" becomes "started and stopped by systemd when the Core asks the units helper, which runs as root (D166)".
- `doc/architecture.md`, section 20, a new risk with the next free number: | R56 | The units helper is of uid 0 and commands systemd: a flaw that ran code in it from the Core's one line would be root on the host. A compromised Core to which another compromised process hands a TCP socket can delay the stop of its socket unit | Accepted (D166): a closed grammar of one bounded line, no dependency, no `unsafe`, the Core's user as the only caller; the delay ends with systemd 258 and Linux 6.16 (`AcceptFileDescriptors=no`) |
- `doc/threat-model.md`, section 4, a new boundary: "17. Core to the units helper: a process of root, started by systemd for one question. It treats the Core as compromised: one bounded line, a closed list of units, fixed arguments to `systemctl` (see D166)."
- `doc/threat-model.md`, section 6, a new threat with the next free number: | T69 | A compromised Core uses the units helper to become root, to act on a unit that is not a peer's, or to stop systemd from serving the host | A7, A8, A11 | A closed grammar and list compiled in, `systemctl` by its absolute path with fixed arguments and an empty environment, limits of the socket unit under which systemd never closes a connection itself; what remains is R56 |
- `doc/stories/sprint-status.yaml`: story 5.3 to `review`.

## Questions for the owner

1. **How do the audit writer and the egress proxy learn the Core's `ControlGroup`?** AD-55 makes both identify the Core by its unit. Recommendation: the same executable behind a socket unit of their own, each with its user and a list that holds `vilicus-core.service` only, built by Stories 5.5 and 6.1, where it is written as a proposal. The alternative is one socket for three users, which is a shared queue and a wider caller check.
2. **Do the unapproved part of D166 and the two corrections to the approved one stand?** Recommendation: yes. The point to weigh is that code execution in the helper is root on the host.

**Answered on 2026-12-23.** The helper and not `zbus`; `mio` 1.2.6 and `socket2` 0.6.7 approved; the first part of D166 approved, with the bounds and with `core/admin/` of the Core's user, mode 0700. The trial behind the first answer, both ways built outside the repository and run under systemd 257:

| | `zbus` 6.8.0, `tokio` feature only, in the Core | A helper process outside the Core |
| --- | --- | --- |
| What it is | A D-Bus client in the process that holds the keys | A socket unit with `Accept=yes`: systemd starts one short process of root for each question. One line in, one line out: `cgroup`, `start` or `stop`, and a unit name from a closed list. It runs `systemctl` |
| Code | 15 more packages in a Linux build, about 180,000 lines, 344 places with `unsafe`. An executable grows by about 0.9 MB | About 60 lines of Rust, no `unsafe`, no package. An executable of 0.35 MB |
| Checks | `cargo deny`: licences (MIT, or MIT or Apache-2.0), advisories and sources pass; `bans` fails, on second versions of `windows-sys` and `windows-link`, which need an exception. `cargo audit`: nothing found. `cargo vet`: every new package needs an exemption | Nothing to check |
| For Story 5.4 | `StartUnit` and `StopUnit`, and the polkit rule of its AC3; without the rule a start was refused, with it nothing was tried | `start` and `stop` for `vilicus-ai@` and `vilicus-plugin@`, refused for any other unit. No polkit rule; its AC3 changes |
| Attack surface | **Any local user can send a signal straight to the Core's connection, and the Core's process reads it**: seen in the trial | The Core reads one short line from root. The helper reads one short line from the Core's user, and nobody else can open its socket. It ran with an empty capability set and no network, but it is of uid 0 and may command systemd |
| A unit restarts | Same cgroup path, so the pinned value stays right | The same |
| The bus restarts | The Core's connection ends and it must make another (not tried: each trial made a new one) | Nothing: `systemctl` of root does not use the bus, and answered with the bus stopped |

The other D-Bus crates were set aside: `dbus` links a C library into the Core, `rustbus` brings old versions of its dependencies.

## Review

An independent review found 1 Medium, 7 Low and 9 Info. All were confirmed, by a test or in the code.

| Finding | Fate |
| --- | --- |
| M1, a passed descriptor blocks a worker | Fixed. Reproduced first: with a linger of 6 s, a Core of one worker greeted another client after 5.7 s, and the sender sets the duration. Closing a refused client was enough. |
| L1, the order of the last two checks has no test | Fixed: the list is a pipe in the test, and the process exits while the Core reads it. |
| L2, a cancelled request removes the entry of the next | Fixed: each entry has a number. |
| L3, a lock held over `spawn` | Fixed. |
| L4, a second Core takes the sockets | Fixed: a lock on the directory. |
| L5, what the log hides | Fixed. Of a burst, the first and the last are named. |
| L6, silent clients fill the administration socket | Fixed: closed after 60 s. Four clients that send `Ping` still fill it; they are root's. |
| L7, another process of the Core's user stands in for it | A duty of Story 5.6, AC7. |
| I1, clients served until the wipe ends | Kept, it is the order of D154. Stated above and in `process.rs`. |
| I2, waits for systemd add up | Fixed: the bound is of each client. |
| I3, the owner of the runtime directory | The error text no longer claims a comparison. Kept otherwise: a directory of another user ends in a refused start. |
| I4, a start without the directory | Kept until Story 5.4 makes it fatal. |
| I5, a client that closes its sending side loses the answer | Kept, stated in `vilicus-proto`. |
| I6, the order of the end when the runtime stops | Fixed. |
| I7, the exit of a verified process is not logged | Fixed. |
| I8, limits of a data socket | Stated at `Limits` and above. |
| I9, what no test covered | Fixed: the gate restarts the unit alone, a test passes descriptors, and the short greeting has 1.5 s. |

### Second review

Of the helper, the fixes above and the merge with story 5.2: 1 Medium, 4 Low, 7 Info. All were confirmed.

| Finding | Fate |
| --- | --- |
| M1, a second Core writes `core.db`, and a failed start returns beside its writer | Fixed: both locks come before the first file, and every failed start goes through the orderly end. Without the runtime directory nothing protected `core.db`; the data directory is now locked too. |
| L1, a connection systemd closes itself blocks it | Fixed for what a caller can cause at will, by the limits of the socket unit. Reproduced first: systemd answered nobody for 25 s. The stop of the socket unit remains, stated in D166 and Story 5.4. That the Core asks one question at a time would not help: a compromised Core need not. |
| L2, one intrusion hides another on another socket | Fixed: one limit for each kind and socket, and the alert names the socket. |
| L3, a stuck socket says nothing | Fixed: a log line after 5 s, an alert after a minute. A new thread for the socket was not taken: each would keep the connection and the descriptor it waits for. |
| L4, six wrong or missing statements | Corrected above, in the unit file and in Story 5.4. A test covers the unit that moved. |
| I1, a failed socket unit stays failed | A duty of Story 5.4, AC10. |
| I2, an intruder on the socket of a unit that does not run is not alerted | Kept: that refusal is also what an honest start gives. Stated in D166. |
| I3, honest acts that alert | Kept, stated above: both use a socket in a way no user of it does. |
| I4, two grammars for unit names | Kept: the helper's is the barrier and must be the narrower one, and the crates may not share code. A unit it does not know is refused as `cgroup-unknown` from its first client, and the gate of the story that adds the peer shows it. |
| I5, the hold of one second can be missed | Kept: the question it would save already took 5 s. |
| I6, late refusals at the stop | Kept: only as the Core ends, and each kind has its first line. |
| I7, `spawn` panics without a thread | Fixed: the helper answers `failed`. No test makes the host run out of threads. |

## Result

| Criterion | Result | Evidence |
| --- | --- | --- |
| AC1 (AD-55) | **Partial**, deviation 1 | `the_sockets_are_where_the_inventory_says_with_their_modes`, `the_sockets_are_made_before_the_loop`; gate, modes and owners |
| AC2 (AD-24, D125) | **Pass**, deviation 2 | The units helper: gate `testbed-units-helper`, the tests of `crates/vilicus-units`, and `a_helper_that_fails_lets_nobody_in`, `a_helper_that_is_not_roots_is_not_asked`, `a_slow_helper_delays_its_own_unit_alone`, `a_helper_that_comes_back_is_asked_again`, `a_unit_without_an_answer_is_asked_about_again_and_not_at_once`. The peers, with that helper: gate each refusal the criterion names, matched to the pid of the intruder, and the unit served. `a_pid_reused_by_the_expected_unit_is_refused_as_exited`; for the order of the last two steps, `a_process_that_exits_while_the_list_is_read_is_refused`; `the_cgroup_of_a_unit_is_pinned_once_it_is_known` and the others of `sockets/tests.rs` |
| AC3 | **Pass**, deviation 3 | Gate: root served, the Core's user refused, another user stopped by the directory. `the_administration_socket_is_for_one_user`, `a_silent_client_does_not_keep_a_place_on_the_administration_socket` |
| AC4 | **Pass** | `a_process_reaped_before_accept_is_refused`: `no-pidfd` on Debian 13's 6.12, `peer-exited` on 6.18. An older kernel was played by `strace`, which made the call fail with `ENOPROTOOPT`: the product executable did not start and named 6.5 |
| AC5 | **Pass** | `a_frame_above_the_maximum_is_refused_by_its_length`, `a_hello_that_does_not_fit_the_socket_is_refused` |
| AC6 | **Pass**, deviation 5 | Gate: the child of a `KillMode=process` unit sees the close. `the_connection_ends_with_the_process_verified_whoever_holds_it`, `what_is_bound_to_a_connection_is_undone_once_and_at_once_after_its_end`, `what_is_bound_is_undone_before_the_client_can_see_the_end` |
| AC7 | **Pass** | Gate: `restart_core_alone_same_plugin_served_again`, same process and same directory; and the unit restarted while the Core stays up. `a_directory_belongs_to_one_core_at_a_time`, `a_second_core_opens_no_file_of_the_first`, `the_data_directory_is_free_once_its_core_ended`, `a_start_that_fails_beside_an_open_core_db_waits_for_its_end`, and in processes of their own `a_call_that_never_ends_has_the_core_abort_without_a_core_file`; `a_new_core_replaces_what_is_at_the_path_of_a_socket` |
| AC8 (E10-3) | **Pass** in the Debian 13 VM | Gate: a user manager's unit with the system unit's name is refused |
| AC9 | **Pass**, deviations 6 and 7 | `a_client_that_leaves_during_its_write_leaves_it_written_and_audited`, `a_client_of_a_module_that_cannot_serve_is_refused_at_once`, `a_core_that_stops_accepts_nobody_and_serves_no_request`, `sigterm_stops_the_sockets_and_the_loop`. `FileWriter::run` is no longer public outside the crate |

The gates are `testbed-socket-peers` and `testbed-units-helper` of `ci/release_gates.toml`. They ran in the Debian 13 VM (kernel 6.12, systemd 257) and in a systemd 257 container (kernel 6.18).

**Gates**, on an LF export of commit `6ffbc903`, which holds Stories 5.1 and 5.2 and is the last that touches anything but this document:

- `cargo fmt`, `clippy -D warnings`, `build`: exit 0. `cargo test --workspace`: 1214 passed, none failed, 7 ignored: 6 that the `argon2id` oracle runs, and the peer process other tests start.
- `ci` unit tests, `check_workspace.py`, `check_supply_chain.py` (also `--vendor`), `check_sqlcipher_source.py`, `check_packaging.py`, `check_hpke_wording.py`, `release_gates.py check`: exit 0.
- `cargo deny`, `cargo vet`, `cargo audit` with `check_audit_report.py`: clean.
- `ci/key_memory.py`: 142 `PASS`, no `FAIL`, one `SKIP`. `oracles/argon2id/run.sh`: 6 `PASS`. `oracles/hpke/run.sh`: 9 `PASS`. Before the merge the `argon2id` oracle failed twice on the host, once for memory while the VM ran and once for disk space in its container.
- Every release gate in a fresh Debian 13 VM, with executables of the development profile. The unit tests of the helper, the sockets and the start also passed there; those of the sockets as root too.

**Mutations.** 37 were run before the review; three survived at first, and each led to a better test. 30 were run on the fixes of the review. One survived the unit tests, a Core that drops the lock on its directory once it has started; the release gate finds it. 37 were run on the units helper and its client. Four survived at first. Two led to better tests, and two showed a line without effect, which was removed. A fifth, a `systemctl` that inherits the standard input, is found only where the tests themselves have a readable one. 10 were run on the alerts, all found. 22 were run on the fixes of the second review. The runner reported one as not found, an alert about a stuck socket that is not about security; run again by itself, its test found it. The limit of 8 connections put back in the socket unit fails the gate `testbed-units-helper`, with systemd's own process waiting in the close of a TCP socket.

**Tests that failed on the way.** `slow_clients_are_closed_in_time` failed once: a client was not closed within 20 s. About one run in ten under heavy load also hung in one of the two tests that pass a lingering descriptor. The hang was a race of the test, whose own client could be the last to close it. A child that another test starts also has a copy of every descriptor until its `exec`. The two tests now run in a process of their own and close in a fixed order; 288 runs under the same load then passed. That this also explains the single failure is likely and not proven.

**Not run:** the CI workflow itself, and the release gates on a release build.
