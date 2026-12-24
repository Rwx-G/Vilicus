---
title: 'Plugin and AI process handshake with test doubles'
epic: 10
story: 1
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-25, FR-109, AD-12, AD-24, D19, D102, I24, D125, D175]
---

# Story 10.1: Plugin and AI process handshake with test doubles

As a project maintainer,
I want a plugin test double and an AI process test double that connect to the Core over their own sockets with the decided protocols,
So that the internal app interfaces of V0.1 are proven by executables that run like real plugins and AI processes, without shipping a half-built connector.

**Acceptance Criteria:**

**AC1 (FR-109, D102)**
**Given** the `testing/` tree of the workspace
**When** CI builds the test doubles
**Then** a plugin double and an AI process double exist as separate executables under `testing/`, never linked into the shipped `vilicus` binary
**And** in the CI Debian 13 VM they are installed as a `vilicus-plugin@<name>.service` instance and a `vilicus-ai@<role>-<member>-<provider>.service` instance, started and stopped by the Core through systemd

**AC2 (FR-25, AD-12, D19)**
**Given** the plugin double started by `vilicus-testbed`
**When** it connects to its Core peer socket
**Then** its first frame is a CBOR `Hello` carrying protocol, versions, unit and build, and the Core answers with the chosen version
**And** a first frame that is not a valid `Hello`, or a frame larger than the declared maximum, closes the connection before any decoding of the payload

**AC3 (FR-25, AD-12)**
**Given** the AI process double started by `vilicus-testbed`
**When** it connects to its Core peer socket
**Then** it speaks MCP (JSON-RPC 2.0) through `rmcp`, behind a framing layer that rejects a message above its maximum size before any parsing
**And** tool arguments are validated as closed types, unknown fields rejected

**AC4 (AD-24, D125)**
**Given** a process running under a unit other than the one a peer socket expects
**When** it connects to that socket
**Then** the Core identifies it by the peer identity method of Story 5.3 AC2 (its pid listed in `cgroup.procs` of the expected unit's cgroup, then its pidfd still alive, D125) and refuses the connection
**And** the refusal is audited

**AC5 (I24)**
**Given** the Gateway route table and every Core socket
**When** the I24 test runs
**Then** no Gateway route serves MCP, and an MCP request from a non-AI peer on any socket is refused
**And** MCP is served only on the peer sockets of Vilicus's own AI process units

**AC6 (Story 5.4) (D125, D167, R57)**
**Given** a compromised Core that puts a link in the place of a peer directory
**When** systemd starts the instance
**Then** no other directory of the host is mounted in it: the source of `BindPaths=` is below a directory only root can change, made for each instance before its start (test in the Debian 13 VM with a link to `/run` and with a link to `/`)
**And** R57 is closed

**AC7 (Story 5.4) (AD-24, D167)**
**Given** the Core's caller of `start` and `stop`
**When** the units helper answers `failed`, or closes the connection without an answer
**Then** the Core takes the outcome as not known and asks for the cgroup, and it takes `queued` for a job, not for an instance that runs
**And** an instance name, `<role>-<member>-<provider>`, fits 28 characters
**And** the secrets of an instance come one way, over the socket (AD-25) or by the `LoadCredential=` of the templates, and the other is removed

**AC8 (Story 5.4) (AD-24)**
**Given** a compromised Core that starts instance after instance
**When** they run together
**Then** one slice with `MemoryMax=` and `TasksMax=` bounds them all, and the profile check of Story 5.4 AC4 covers it

**Dependencies:**
- Story 5.7 (packaged units, sockets and templates)
- Story 3.10 (reference module that the doubles call)
- Story 2.6 (`vilicus-testbed` and the `testing/` tree)

**References:**
- `doc/prd.md` FR-25, FR-109
- `doc/architecture-spine.md` AD-12, AD-24, AD-55
- `doc/decisions.md` D19, D102, D125
- `doc/ai-safety.md` section 3, I24


## Implementation Notes

**MCP (AC3, AC5).** The owner decided on 2026-12-24 for a server of the project's own on `serde_json`, with `rmcp` as a test oracle alone (D175, point 8). `vilicus_proto::mcp` reads a request and writes its answer: `server/discover`, `tools/list` and `tools/call` of the revision 2026-07-28. `crates/vilicus-core/src/sockets/mcp.rs` holds the conversation, on the same `Frames` and in the same `serve` as the CBOR one, so the bounds, the peer check and the end of a connection are one code. The tools come from outside, through the trait `Tools`: the testbed gives one, `repeat`. No tool of a module is served, since nothing says for whom before the capability token of Story 10.2.

**What rmcp found.** Its client puts a `progressToken` in the `_meta` of every request, which the first version refused as unknown. The protocol defines the field and lets a server ignore it, so it is now read as a closed type and not used. Reading that code again showed that `null` passed for a field left out; it is refused now.

**The directory of an instance (AC6).** `/run/vilicus/peer` is root's: `run-vilicus-peer.mount` mounts a file system in memory there, of 1024 inodes and 1 MiB, since systemd itself removes what the Core puts in these directories. An instance requires `vilicus-peer-directory@<unit>`, whose `RuntimeDirectory=` has systemd make the directory of that instance in it, of root, with the Core's group. The Core writes in it, and cannot remove, rename or replace it. `Directory::peer` checks the owner, the modes and that neither is a link before it makes a socket. The directory ends with its instance, and a restart of the instance makes it anew.

**Start and stop (AC1, AC7).** `vilicus-peer` asks the units helper, and gives three answers: queued, refused, unknown. `Instances` in `vilicus-core` then asks for the state of the unit after all but a refusal, until it is active or is gone. A start that is given up, or whose caller goes away, is followed by a stop, since the job may still run. A stop first closes the socket and ends its connections, then asks systemd: an instance that may still run is served no more.

**What this Core did not start.** An instance that an earlier Core left, or that somebody started by hand, is stopped: `Instances` looks at once and every 30 seconds for the cgroups below the slice. It asks whether the unit still runs before it has it stopped, and does not wait for its end: one that does not end holds nobody up, and is asked again at the next look. A start of its name replaces it, so an instance never keeps what an earlier Core gave it.

**Names.** An AI process is `<role>-<member>-<provider>`, a researcher `researcher-<task>` (AD-24). Whoever serves a connection gets the role, the member and the provider as types (`AiProcess`), not the name. A start whose name another process holds is refused.

No product path starts an instance yet: the testbed does (`core --instances`).

**The order of a start.** The instance runs before its socket exists, since its directory comes with it. So an instance connects again until it can, as both doubles do.

**The refusals (AC4).** The entry of an intruder is made where the alert is raised, in `Refusals`, and is as rare: one an hour for each socket and reason, from an entry that the log or the spool took. One that was lost is tried again with a later refusal. `Event::Intrusion` is one more kind of the closed set of D172.

**The slice (AC8).** `ci/check_units.py` holds the lines of the slice, and that both templates and the directory unit are in it. A slice weakened together with its declaration fails.

**A fault found on the way.** The units helper refused a question when a signal had stopped it and let it go on, since a read with a time limit then ends with `EINTR`. Fixed in a commit of its own, with a test that stops a helper.

**The limit of starts.** Two other stories met it: after a few quick starts of `vilicus.target` the sockets of the units helper stayed failed, at systemd's default limit, and the audit writer refused the Core. Every service and socket of the package now has `StartLimitIntervalSec=0`, as the owner chose for the services that restart (D167, point 7). `ci/check_units.py` asks it of each unit by its kind, not in its table, so that a new unit cannot forget it. The check of a flood on the helper's sockets also left out that of the audit writer; it is in now.

## What earlier stories left to 10.1

| Point | What became of it |
|---|---|
| 2.6: edges of AD-3 for doubles built on the SDK or `vilicus-ai` | None needed: neither crate has anything the doubles use yet |
| 2.6: the testbed does not link the Gateway, audit and egress crates (FR-109) | Not touched: the doubles need none of them |
| 3.10: the doubles call the reference module | Not done: a plugin has no command before Story 10.2, and the tools of a module need its token |
| 5.3: `listen_peer` for the plugins | Done, through `Instances` |
| 5.4: the member in a name, the path of a plugin, the caller of `start` and `stop`, R57, the slice, the credential | Done: AC6 to AC8 and D175 |
| 5.5: the rules of an instance, and the bind of `egress/data` | An instance has neither the group nor a sight of the sockets of the proxy: none has a destination in this version. Story 10.11 gives it a directory with its one socket |
| 5.5 AC6: the review of the allowlists | There is no allowlist to review. It goes to Story 10.11 with the first one |

## Deviations

- *AC3 says "through `rmcp`".* The server is our own (owner decision, D175, point 8). The amended text of AC3 is among the edits of D175.
- *What of MCP is left out:* the `initialize` handshake of older revisions, notifications with cancellation among them, batches and progress. No story needs them now. A client that sends a notification has its connection closed. One connection has one request at a time.
- *Stricter than the protocol.* MCP lets a client add keys to `_meta`, declare capabilities and describe itself further. Each is refused, `progressToken` excepted.
- *AC5, "no Gateway route serves MCP", holds by absence.* The Gateway has no route before Story 7.1. The check of its route table comes with that table.
- *AC5, "an MCP request is refused".* A socket that is not an AI process's does not know MCP when it sees it: the bytes are no `Hello`, and the connection is closed as for any other.
- *AC4, "the refusal is audited".* The first of an hour for each socket and reason is, not each one (R82).
- *Story 5.4 AC5* asks for one `LoadCredential=` in the templates. AC7 of this story removes it.
- *D125 has the Core keep its runtime directory across restarts* so that what an instance mounts stays valid. It no longer depends on the Core: the instances stop with it, and their directories are systemd's.

## What the review found

The review of `9e9aef81` had eight findings. All are settled; each has a test that fails without the change.

| Finding | What became of it |
|---|---|
| 1. The Core's user nests directories, and systemd takes the memory of the host to remove them | `run-vilicus-peer.mount` bounds them. `testbed-instances` tries the attack, with a control where nothing bounds it |
| 2. A stop that fails leaves the instance served | Cut off first, stopped then |
| 3. Researchers are not named as AD-24 says, and two processes can share a name | `AiRole::Researcher` has its task; a name that is held is refused |
| 4. A start is done for an instance that is ending | The units helper answers with the state of the unit, and only `active` counts |
| 5. An entry that was lost silences the hour after it | The hour begins with an entry that was taken |
| 6. A restart leaves the directory as it was, and a new Core does not know the instance | `PartOf=` makes the directory anew; what this Core did not start is stopped |
| 7. The identity of an AI process is lost | `AiProcess` goes to whoever serves the connection. The tier and the taint of a call are criteria of Stories 10.2 and 10.3 |
| 8. A start whose caller goes away is not undone | Each change runs in a task of its own, and such a start is stopped |

A second look at `10b9ff58` found three more points, all low:

| Point | What became of it |
|---|---|
| The Core can end with a double free (Seen on the way) | Older than this story: the branch `fix/join-database-threads` |
| A Core that no longer sees the directories, mounted again after it started, does not say how to go on | The error says to restart `vilicus.target` |
| The look for instances the Core did not start can stop one that has ended since, and one that does not end holds up every other start and stop | The state is asked again under the lock, and the look does not wait for the end: the next one does what is left |

## Choices made without the owner

The owner accepted D175 on 2026-12-24, with 1024 MiB and 256 tasks for all instances, no network before Story 10.11 and the stop of what a Core did not start. The owner had already decided on the MCP server of our own. The other choices are proposals until the owner has read them.

| Choice | Alternatives | What each costs |
|---|---|---|
| A unit of its own makes the directory of an instance | The units helper makes it; `ExecStartPre=+` in the templates; `RuntimeDirectory=` in the templates | One more unit for each instance, which runs `/usr/bin/true`. The helper would need a path to write and `CAP_CHOWN`; `ExecStartPre=+` runs as root with no sandbox; the last gives the directory to the instance |
| The secrets come over the socket, and the credential goes | `LoadCredential=` | An instance has none before it connects. A credential would need a secret in a file, or a source the Core provides, which is R57 again, and a restart for each change |
| What a Core did not start is stopped, within 30 seconds | Take it over; leave it until its name is started | An instance that the Core lost loses its work. Taking it over would trust a process whose directory and connections an earlier Core, perhaps compromised, had made |
| 1024 inodes and 1 MiB for the directories of all instances | More; a quota for each | An instance needs three. A compromised Core can fill it and have no instance start, which it can do anyway |
| A task is 80 bits of its id in a name, 74 of them random | All of it | The whole does not fit 28 characters. A collision is refused, not shared |
| The member of a name is 40 random bits of its id | A number given to each member; a hash | Two members would share a name once in 10^12. A number needs a table; a hash says no more |
| 1024 MiB and 256 tasks for all instances | Higher, lower, or a slice for each kind | Sixteen instances at their bounds. A lower value refuses a household with several members sooner; the values are to measure with the first real instances |
| 10 seconds for a start and 15 for a stop | Longer | A host under load may have a start given up, and then stopped |
| One entry an hour for a refused intruder | One for each refusal; one with a count | Later ones are only in the log of the Core. One each lets the intruder fill the audit log |
| An instance has no way to the proxy until it has a destination | Keep the group and mount `egress/data` whole | Story 10.11 has a directory to add. The other way shows each instance the sockets of the others |
| `progressToken` is read and ignored | Refuse it as any other key | One more field in a closed type. Refusing it refuses every client built on `rmcp` |
| A message that is no request closes the connection; a request that breaks the protocol is answered | Answer both, or close for both | An AI process must connect again after broken JSON. Without an id there is nothing to answer to |

## Open points

- **For the owner:** the choices above that D175 does not hold.
- **10.2:** nothing gives a plugin a command yet; `PeerGreeting` answers `Ping` alone. The capability token of a call has no place in the closed `_meta` yet: 10.2 adds it.
- **AD-53:** the version of MCP that the Claude connector speaks, and the keys it adds to `_meta`, are to be checked against the closed types before it is built.
- **10.11:** the message that carries a secret, the directory with the one socket of the proxy, the rules of an instance and the review of its allowlist.
- **The story that starts instances in the product** keeps for which member it started one, since the name has 40 bits of its id only, and decides what an idle one is (AD-24).
- **7.1 and 14.1:** the check of the Gateway's route table for I24.
- **Story 5.5:** a `vilicus.target` that is stopped while the probe of the address filter runs, and started at once, has the Core wait some 11 seconds: the next probe finds the witness of the last one, which is ending. `package-installs-upgrades-and-goes` waits 10 seconds for it, and failed once. The branch `fix/join-database-threads` has the witness stop with the target.
- An instance that ends by itself is not started again: nothing watches it yet.
- One start or stop runs at a time, so a plugin that does not start holds up the others for the 10 and 15 seconds of its bounds.
- `Arguments::read` finds an unknown argument only where the type of the tool refuses one (`deny_unknown_fields`), and nothing checks that yet: a check comes with the first tool of a module (10.2).
- `check_units.py` refuses a slice without a bound, not one that is too large: the value is left to the review of a change.

## Result

All commands ran on 2026-12-24, from LF exports, in `rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a` with Rust 1.99.0, and in the Debian 13 VM. Unless it says otherwise they ran on `5a5a5572`, the last commit before this file changed, which holds `feat/epic-6-audit` at `31d3e3c4`, with Stories 6.3 and 6.4, and settles the review.

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass** | In the VM, `testbed-instances`: the Core has systemd start and stop both doubles, the plugin from the shipped unit without a line changed. `check_packaging.py`: no release artefact holds or links a double. `an_instance_is_served_from_its_start_to_its_stop`. |
| AC2 | **Pass** | In the VM, the plugin double is greeted, and another first frame and one that is too large are closed. The tests of the sockets have each refusal. |
| AC3 | **Pass, with our own server in place of `rmcp`** (Deviations) | In the VM, the AI process double lists and calls its tool, and is refused another version, an unknown argument, a repeated one, an unknown parameter and an unknown method. `a_message_that_is_too_large_is_refused_before_it_is_read` sends the length alone. The tests of `vilicus_proto::mcp` have each closed object. The client of `rmcp` 3.17.0 understands each answer (`oracles/mcp`, 12 checks). |
| AC4 | **Pass** (Deviations) | In the VM, processes of another unit are refused on the sockets of both instances, and the shipped audit writer has one entry more for each socket. |
| AC5 | **Pass for the sockets; no Gateway route exists yet** (Deviations) | `a_request_of_mcp_is_refused_on_every_socket_that_serves_somebody`, `a_process_of_another_unit_is_not_heard`. In the VM, MCP is refused on the socket of the plugin, and on that of the AI process from any other unit. |
| AC6 | **Pass** | In the VM, with a link to `/run` and then to `/`: the Core's user cannot put one before the start, and tries all along ten starts, in none of which the instance finds anything. The control sets up the arrangement before D175, where the same instance finds the host's `/run`, then its `/`. Directories the Core's user nests there end in "No space left on device", and systemd keeps its memory. |
| AC7 | **Pass** | `an_outcome_that_is_not_known_is_asked_of_the_cgroup`, `a_queued_job_is_not_an_instance_that_runs`, `what_the_helper_refuses_was_not_done`, `an_instance_that_ends_is_none_that_was_started`, `every_name_of_an_instance_fits`. The secrets come over the socket: `check_units.py` refuses a template with a credential. |
| AC8 | **Pass** | `check_units.py` holds the slice and who is in it. In the VM, two instances within their own bounds reach that of the slice, for the tasks and for the memory. |

**Gates**, all exit 0: `cargo fmt`, `clippy -D warnings`, `cargo build` and `cargo test --workspace` (1710 passed, 8 ignored, plus the terminal tests), the CI unit tests, `check_workspace.py`, `check_supply_chain.py` with and without `--vendor`, `check_packaging.py`, `check_sqlcipher_source.py`, `check_hpke_wording.py`, `check_units.py`, `release_gates.py check` and `build`, `check_fuzz_coverage.py`, `cargo deny`, `cargo vet`, `cargo audit` and the oracle of MCP, with no advisory on its lockfile. The last five ran on `39efb9de`, which differs in the Core of a release gate alone. Each commit from the review up to `ddfc3279` was linted and tested alone. The oracles of HPKE and Argon2id and `key_memory.py` passed on `7ef5def5`; nothing they test changed in this story since. The fuzz target of MCP ran for 300 seconds on `19483c21` without a finding, after its first run found a fault in its own check.

**In the VM.** Two rounds of every release gate and the smoke test, each in a fresh guest. With a software TPM all 23 passed. Without one all passed but `package-keys-are-sealed-to-the-tpm`, which needs one and says so. A first pair of rounds, on `39efb9de`, had two more failures: `testbed-socket-peers` in both, since the Core of that gate made a socket once and a plugin that is started again now has a new directory, and `package-installs-upgrades-and-goes` in one (Open points). `package-units-hold-their-profile` stops and starts the target seven times in a row and finds no socket failed, with a control where one socket keeps a limit and does fail. Earlier rounds of this story had failed for faults of the tests: a double that did not wait for its socket, an `ln` that put its link in the directory of the instance, where the Core may write, and a wait that a line of an earlier stop ended.

**Mutations.** 71, each refused by a test or a check: 37 on the first version, 29 on what the review changed and 5 on what its second look did. Three were refused only once their tests were made stronger: a start that takes an ending instance for a running one, an entry sent again at once after one that was lost, and a look that leaves the connections of what it stops open.

**Seen on the way.** In two of about twenty runs of a part of the tests of `vilicus-core`, the test process wrote `double free or corruption` after its last test, and exited 0. Its likely cause gives the same message when it is held up on purpose: a thread that used a database frees the state of OpenSSL's random generator in a destructor, which runs after the thread's work, and an exit handler of OpenSSL frees the same state. A test that drops a Core waits for neither. The Core itself could meet it as it ended, which the branch `fix/join-database-threads` settles. It did not come back in 42 runs without the new tests, nor in 100 of the test that had ended last. One test of Story 6.3, `a_long_replay_holds_nobody_up`, failed twice where three copies of the tests ran at once: its bounds are short.

**Not run:** the jobs on GitHub's runners (nothing was pushed) and the fuzz targets other than that of MCP.

## Decision

**D175** is accepted. Its text goes with R82, R83 and T92, the closure of R57 and the edits it asks of the other documents. The story stays in `review` until it is merged.
