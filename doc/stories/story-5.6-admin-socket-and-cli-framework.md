---
title: 'Admin socket and CLI framework'
epic: 5
story: 6
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-3, AD-55, AD-8, FR-110]
---

# Story 5.6: Admin socket and CLI framework

As an operator,
I want a root-only CLI that reads every secret from an interactive prompt and lets the Core check passphrases,
So that host administration never leaks a secret through arguments, environment or files and never bypasses the Core.

**Acceptance Criteria:**

**AC1 (FR-3, AD-55)**
**Given** the `vilicus` CLI
**When** an operator runs `vilicus <noun> <verb>`
**Then** the command is sent to the Core over the root-only administration socket and its result printed in English
**And** run by a non-root user, the command fails because the socket cannot be opened

**AC2 (FR-3)**
**Given** a command that needs a passphrase, a recovery secret or the admin recovery code
**When** the secret is supplied
**Then** it is read only from an interactive prompt with echo off
**And** a test per input path shows that a secret given as an argument, an environment variable or a file is refused

**AC3 (FR-3, AD-8)**
**Given** a command that acts for a member
**When** the passphrase is typed
**Then** the CLI sends it to the Core, which verifies it; the CLI process never derives keys or decides authorization

**AC4 (FR-3, AD-55)**
**Given** the Gateway, AI, plugin and egress proxy units in the Debian 13 VM
**When** each tries to open the administration socket
**Then** every attempt fails (test)

**AC5 (FR-110)**
**Given** any CLI output or prompt
**When** it is shown
**Then** it is in English only, whatever the member's language setting

**AC6 (AD-30) (Story 5.2)**
**Given** security delays suspended by a doubt on the clocks, and no adult who can sign in to acknowledge it
**When** root runs `vilicus clock acknowledge` on the host and confirms at the prompt, after the command has shown the cause and the start of the suspension and the end of each pending security delay
**Then** the suspension it showed, and no other, is acknowledged by the instance admin; every adult is told that it was the instance admin
**And** each delay then ends once its whole duration of uptime has accumulated since it started, no earlier (test), and the command shows the new ends
**And** with no suspension, or another one than the one shown, the command is refused and changes nothing

**AC7 (AD-24, AD-55) (Story 5.3)**
**Given** the CLI run by root, and the administration socket in a directory the Core's user can change
**When** the CLI connects
**Then** before it sends anything, the `Hello` and any secret included, it verifies who listens: the pidfd of the process at the other end, its pid in `cgroup.procs` of the cgroup systemd reports for the Core's unit, then that this process has not exited
**And** it follows no symbolic link at the path of the socket
**And** a test per case: a socket of another process of the Core's user, a link to a socket elsewhere, and a listener that exits during the check are each refused before a byte is sent

**AC8 (Story 5.3)**
**Given** a command that waits for its operator longer than the Core keeps a silent client of the administration socket (`Limits::CORE.idle`)
**When** the operator answers
**Then** the command goes on, because the CLI connects only once it has something to send, or sent `Ping` meanwhile (test)
**And** when every place of the socket is taken, the CLI says so within a bound instead of waiting without a word

**Dependencies:**
- Story 5.3 (administration socket)
- Story 5.2 (suspension of the security delays), for AC6, which the owner settled on 2026-12-23

**References:**
- `doc/prd.md` FR-3, FR-110
- `doc/architecture-spine.md` AD-8, AD-55, Consistency Conventions (CLI)

## Implementation Notes

**The pieces.**

| Where | What |
|---|---|
| `vilicus-proto`: `admin.rs`, `secret.rs` | `ClockState`, `ClockAcknowledge` and their replies, all of closed types; the frame of a secret |
| `vilicus-crypto`: `secret_text.rs`, `memory/terminal.rs` | `SecretText`, one locked and wiped buffer; `Terminal`, the prompt |
| `vilicus-core`: `sockets/admin.rs`, `connection.rs` | The service of the administration socket; `Service::handle_with_secret` |
| `vilicus-core`: `sockets/client.rs` | `AdminClient`, which verifies who listens, then asks |
| `vilicus-core`: `host_cli.rs` | All the executable takes of the Core for its CLI |
| `vilicus`: `cli/` | The table of commands, the `Host` a command works with, `clock acknowledge`, and `systemctl show` |

**A command** is an entry of `COMMANDS` and a function over a `Host`, which says, confirms, asks for a secret and asks the Core, with a secret or without; it has no other way to the outside. The usage is made from the table. `vilicus` accepts exactly a noun and a verb; anything else prints the usage, with status 2, and repeats no argument. A failure is one line on standard error, with status 1.

**The prompt (AC2).** Standard input must be a terminal and the process in its foreground; the secret is read from `/dev/tty`. The echo is off before the prompt is shown, and comes back on a return, an error, a panic and every signal but `SIGKILL` and `SIGSTOP`: each one waits, blocked, until what was typed is wiped and the terminal is as it was. After a stop and `fg` the prompt starts again, after `SIGSTOP` too, since bash turns the echo on meanwhile. A signal that whoever started the process had blocked stays blocked, and is not waited for. What is typed before a question is dropped, so no `yes` typed too early confirms anything. What was typed after the line is dropped too, on every way out, a part of a line included, or root's shell would run it; this takes 50 ms after the last byte, and 2 s at most. What was typed before a `SIGSTOP` stays in the terminal, and the shell reads it. A terminal whose settings are no longer the prompt's, as after `SIGSTOP` and `bg`, is left alone. What reaches the terminal once the command ended is the shell's, such as the tail of a paste on a slow line. A signal can only wait if the process has one thread: a process with another is refused, and the prompt has its own test program without a harness, on a pseudo-terminal that `ci/vm/gates/pty_driver.py` drives. The VM gates use the same driver.

**A secret on the socket (AC3).** It is a frame of its own, right after its request: a CBOR byte string whose head is read first, so its bytes go from the socket into the locked buffer they stay in. The Core takes the frame off the stream whatever becomes of the request. A request says with `carries_secret` whether one follows, and the client refuses to send one without the other. A signal after the line was read, such as Ctrl-C while the CLI waits for the Core, ends the process without a wipe: the kernel then takes back the pages, which were locked and in no dump.

**Who listens (AC7).** The client opens each name of the path without following a link, connects to what it holds open, and gives the connection to `Evidence` and `ExpectedUnit` of `vilicus-peer`, the one check the Core and the egress proxy make of their callers (D125, D168). Systemd says where the Core's unit is: the CLI, root, asks `systemctl` itself with an empty environment, since the units helper serves the Core's user alone. Nothing is sent before.

**Waiting (AC8).** The client connects for each question and keeps no connection while the operator reads. It waits 15 s for a place and a greeting and 45 s for an answer.

**What is printed (AC5).** Texts of the CLI and values of closed types. An error of the Core is a code, for which the CLI has its own words; an unknown code has one sentence. So a compromised Core can lie, and cannot write to the terminal.

**`clock acknowledge` (AC6).** The question is shown on the terminal with all it depends on, wherever standard output goes. The Core acknowledges the id it is given and no other, and only while the clocks have not come in doubt again since the state that was shown: the state names the last doubt by a number, random as the Core opens `core.db` and one more at each doubt, the request gives it back, and the Core compares it as it writes, with the clocks it read for that turn. The name is in the Core's memory, so `core.db` has no new column; a Core started since gives another one, so the operator looks again. The Core answers with the new ends read after the change; when they cannot be read, or the result cannot be written, the command says that the suspension ended all the same.

## Deviations

- *No command of this version takes a secret* (AC2, AC3). The framework has them, and is proved with doubles: `double unlock` in `crates/vilicus/tests/host_cli.rs` for the prompt, `Unlock` in `sockets/client/tests.rs` for the way to the Core, which alone says what the secret is worth. The first real one is a command of Epic 9.
- *No audit entry.* FR-3 and the spine want one for each command, failed ones included. The audit writer does not exist; Story 6.2 (AC3) adds it. Until then an acknowledgement leaves an alert to every adult and a line in the Core's journal.
- *Every deadline is shown without its subject.* AC6 asks for the end of each delay. The Core gives its kind and its end, and has no name for the change or the member it is about before Epic 9.
- *`unsafe` in `vilicus-crypto`* now covers the calls on a terminal and on waiting signals beside those of D131, in the same one module.
- *An intermediate directory that is a link is refused too*, which AC7 does not ask.

## Open points

- **5.7:** the command that creates `core.db` and the instance key is its AC10. The package also has to put `/usr/bin/vilicus` where root's `PATH` finds it.
- **6.2:** the audit entry of each command, `clock acknowledge` included.
- **Epic 9:** the commands with a passphrase or a recovery secret. Each adds a request with `carries_secret`, a `handle_with_secret` in `AdminService`, and removes the `allow(dead_code)` on `Host::secret`.
- The waits of the client and the bound on `systemctl` are `[ASSUMPTION]`.

## Decision

To be recorded as **D169**, which the owner approved on 2026-12-23, in `doc/decisions.md`:

> ## D169. The host's CLI: its prompt, its check of the Core and the frame of a secret
>
> Amends AD-24, AD-55, D125, D140, D154, D165 and D166. The owner approved it on 2026-12-23, point 6 included.
>
> **1. The prompt.** Decision: a secret is read from the controlling terminal alone, with the echo off. A signal that would end or stop the process waits until the terminal is as it was; `SIGKILL` and `SIGSTOP` cannot, and after a `SIGSTOP` the prompt starts again. A question is answered by typing `yes`. Consequences: a command that asks needs a terminal, so neither cron nor a pipe can answer it, which does not stop a program that plays a terminal; `SIGKILL` may leave the terminal without echo; what was typed before a `SIGSTOP` stays in the terminal, and the shell reads and shows it.
>
> **2. A secret on the socket.** Decision: it is a frame of its own after its request, from one locked buffer in the CLI to one in the Core. Consequences: a request type says that it carries one; no log, error or queue of messages can hold it. The kernel's own buffers, of the terminal and of the socket, are outside this claim, and a process that ends before it used the secret leaves its pages to the kernel unwiped.
>
> **3. Who listens.** Decision: before the first byte the CLI makes the check of D125 on the Core's unit, that of `vilicus-peer` (D168), follows no link, and asks `systemctl` itself. Consequences: the CLI is a second place that starts a program, with fixed arguments and an empty environment; a Core started by hand outside its unit cannot be administered.
>
> **4. What is shown.** Decision: the CLI prints its own texts and values of closed types, never a text of the Core. Consequences: a new error of the Core has no words in an older CLI; a Core that lies about a suspension is believed. A command that must show a name brings the rule for printing it with it.
>
> **5. `unsafe`.** Decision: the module D140 names for `vilicus-crypto` also holds the calls on the terminal and the signals. Consequences: no new crate and no dependency for the prompt.
>
> **6. What is acknowledged.** Decision: an acknowledgement names the suspension and the last doubt of the clocks as they were shown, and the Core refuses it when either is another by then, or when the Core was restarted. Consequences: a clock that jumps while the question waits has the person look again; the page of Story 11.9 carries the same two names; a movement below the threshold of a jump (D165) is not a doubt, and is acknowledged unseen.

## Edits for the documents this story may not touch

Each old text occurs once in its document at 7c776c70, which has Story 5.5. The name `vilicus instance create` is a proposal: AC10 of Story 5.7 leaves it open.

**`doc/decisions.md`**

Old:

```text
| Peer identity by cgroup membership and pidfd; default template profile | Accepted, amended by D166, D167 and D168 |
```

New:

```text
| Peer identity by cgroup membership and pidfd; default template profile | Accepted, amended by D166, D167, D168 and D169 |
```

Old:

```text
| Accepted, amended by D143, D149, D154, D155, D166 and D168 |
```

New:

```text
| Accepted, amended by D143, D149, D154, D155, D166, D168 and D169 |
```

Old:

```text
| Accepted, amended by D156, D164 and D165 |
```

New:

```text
| Accepted, amended by D156, D164, D165 and D169 |
```

Old:

```text
durable deadlines and the alert queue | Accepted, amended by D166 and D167 |
```

New:

```text
durable deadlines and the alert queue | Accepted, amended by D166, D167 and D169 |
```

Old:

```text
the units helper and the alerts of the sockets | Accepted, amended by D167 and D168 |
```

New:

```text
the units helper and the alerts of the sockets | Accepted, amended by D167, D168 and D169 |
```

Old:

```text
| D168 | The egress proxy, its DNS client and the check of the address filter | Accepted |
```

New:

```text
| D168 | The egress proxy, its DNS client and the check of the address filter | Accepted |
| D169 | The host's CLI: its prompt, its check of the Core and the frame of a secret | Accepted |
```

Old:

```text
nor household addresses that are not known, which the proxy's log shows.
```

New:

```text
nor household addresses that are not known, which the proxy's log shows.

(the text of D169 above, without its quote marks)
```

**`doc/architecture-spine.md`**

Old:

```text
| `core/admin/admin.sock` | Core | Root CLI | CBOR | uid 0 by `SO_PEERCRED` |
```

New:

```text
| `core/admin/admin.sock` | Core | Root CLI | CBOR | uid 0 by `SO_PEERCRED`; the CLI checks that the Core's unit listens before it sends a byte (D169) |
```

Old:

```text
`vilicus admin recover`, `vilicus instance listen`, `vilicus killswitch` (no passphrase)
```

New:

```text
`vilicus admin recover`, `vilicus instance create` (the instance key and `core.db`, without the Core; Story 5.7), `vilicus instance listen`, `vilicus killswitch` (no passphrase)
```

Old:

```text
Host-only actions are those of AD-8 (D101). The admin socket only accepts root. |
```

New:

```text
Host-only actions are those of AD-8 (D101). The admin socket only accepts root. A command that has a question asks it on the controlling terminal only; nothing the Core sends is printed but values of closed types (D169). |
```

**`doc/prd.md`**

Old:

```text
- `vilicus instance listen` (FR-6) and `vilicus instance rename` (FR-66);
```

New:

```text
- `vilicus instance create` (FR-1), which works without the Core, `vilicus instance listen` (FR-6) and `vilicus instance rename` (FR-66);
```

Old:

```text
- `status`, `bootstrap token`, `instance listen`, `killswitch`,
```

New:

```text
- `status`, `bootstrap token`, `instance create`, `instance listen`, `killswitch`,
```

**`doc/architecture.md`**

Old:

```text
the caller's TLS check refuses the wrong host, where the caller uses TLS |
```

New:

```text
the caller's TLS check refuses the wrong host, where the caller uses TLS |
| R64 | What an operator types at the host CLI passes through the terminal emulator, SSH, a recorder of the session and the kernel's buffers. The CLI shows no secret and wipes its own copy, and can do nothing about these | Accepted (D169) |
| R65 | The CLI proves that the Core's unit listens, not that the Core is sound: a compromised Core gets each passphrase typed at the host CLI, as it does those of the web client, and can show a false state for the operator to confirm | Accepted (D169); the class of R1 |
```

**`doc/threat-model.md`**

Old:

```text
an operator who stops that instance and restarts the proxy ends it sooner |
```

New:

```text
an operator who stops that instance and restarts the proxy ends it sooner |
| T76 | Another process stands in for the Core at the administration socket, by its own socket, a link or a reused pid, to harvest a passphrase or to show a false result to root | A8, A11 | The CLI checks the process at the other end against the cgroup of the Core's unit before the first byte, and follows no link (D125, D169) | Low; what remains is R65 |
| T77 | A compromised Core attacks root's terminal through what the CLI prints | A8, A11 | The CLI prints its own texts and values of closed types, no text and no control character of the Core (D169) | Low; a false or very long list of delays, of at most one frame, can still be shown |
```

**`doc/README.md`**

Old:

```text
| Decisions D1 to D168 |
```

New:

```text
| Decisions D1 to D169 |
```

**`doc/stories/sprint-status.yaml`**

Old:

```text
5-6-admin-socket-and-cli-framework: ready-for-dev
```

New:

```text
5-6-admin-socket-and-cli-framework: review
```

## Review

An independent review on 2026-12-23, on 0098686c, found nothing High, 4 Medium and 6 Low, and claims to correct. Each finding was checked first, and all hold. Each fix has a test that fails without it.

| # | Finding | Fate |
|---|---|---|
| M1 | After `SIGSTOP` and `fg` under bash the secret is read with the echo on | **Fixed:** `SIGCONT` starts the prompt again. The test's shell turns the echo on as bash does. |
| M2 | A signal blocked before the start makes the prompt loop | **Fixed:** it is not waited for. |
| M3 | A prompt that cannot be shown notices no signal | **Fixed.** The settings are also set without waiting for the output, which on a serial line whose output is held would not end; that part is by reading, since a pseudo-terminal never waits. |
| M4 | A lost result hides that the suspension was acknowledged | **Fixed:** the failure says so. |
| L1 | What follows an answer goes to root's shell | **Fixed**, on every way out, a refused line and a signal included. The driver reports what is left in the terminal after every run. |
| L2 | A clock that moves again while the question waits is acknowledged unseen | **Fixed** in the Core, without a new column (D169 point 6). |
| L3 | A connection closed during the greeting is said to lack a place | **Fixed:** an error of its own. |
| L4 | A request an older Core does not know has an unknown effect | **Fixed** in the text. |
| L5 | The start of the suspension is on the clock in doubt | **Fixed:** the screen says so. |
| L6 | One secret more for each connection than counted | **Fixed:** 36 pages. |
| Tests | The test of a French locale could not fail | **Removed:** nothing in the CLI reads a locale (AC5). |
| Tests | One thread was a comment | **Fixed:** a process with another thread is refused. |
| Texts | D169, R64, T77, the amended decisions, `doc/key-management.md` section 10, the status codes | **Corrected.** |

A second round on the same day, on e28b4fb2, found M1 to M4 and L1 to L6 closed but for what follows. All hold.

| # | Finding | Fate |
|---|---|---|
| R2-1 | A part of a line that comes in the last 50 ms is left to the shell | **Fixed:** dropped once more after the wait. |
| R2-2 | AC10 of Story 5.7 contradicts itself | **Replaced**, with a decision to take there. |
| R2-3 | The name of the last doubt starts from almost the same value in each Core | **Fixed:** it starts at random. The test's clocks now start again with the Core. |
| R2-4 | A restart is reported as a clock that moved | **Fixed** in the text. |
| R2-5 | A very long paste outlives the bound | **Fixed:** the bound is 2 s, not a number of rounds. The test pastes 1.1 MB. |
| R2-6 | `SIGSTOP` then `bg` spoils the line the shell edits | **Fixed:** a terminal with other settings than the prompt's is left alone. |
| Texts | D169 header and points 1 and 6, `packaging/README.md`, AC2 of Story 11.9, FR-3 and the CLI row of the spine | **Corrected**, the last two in the edits above. |

## Result

All commands ran on 2026-12-23 on an LF export of commit 7c776c70, the merge of Story 5.5, so on both stories together, in `rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a`, and in the Debian 13 VM.

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass** | Gate `testbed-host-cli`: root has the shipped Core answer the shipped CLI; a user of the host cannot open the socket and is told that only root may. `roles.rs`: without a Core the command says so and ends with 1. |
| AC2 | **Pass** (Deviations) | `tests/host_cli.rs`: a secret as an argument, in the environment, and as a file, a pipe or a here-document, each refused or without effect; echo off at the prompt. `tests/prompt.rs` of `vilicus-crypto`: every way out but `SIGKILL` and `SIGSTOP` gives the echo back, on a terminal whose shell turns it on as bash does, with a signal blocked from the start and with an output nobody reads. `ci/key_memory.py`: no trace of a received passphrase once it was used. |
| AC3 | **Pass** (Deviations) | `a_secret_reaches_the_core_which_says_what_it_is_worth`; `the_cli_takes_nothing_of_the_core_but_what_asks_it`: the CLI's sources name no other part of the Core. |
| AC4 | **Pass** | Gate `testbed-host-cli`: the Gateway, the audit writer, the egress proxy, an AI process and a plugin instance each fail, as their own user and as root, where root outside a sandbox succeeds. |
| AC5 | **Pass** | Every text is in the CLI's sources, in English, and nothing there reads a locale; every error code of the Core has words of the CLI. |
| AC6 | **Pass** | `sockets/admin/tests.rs`: the state shown, the end to the millisecond, the alert to every adult, another suspension refused, and the same one once the clock moved again. `cli/clock.rs`: all is shown before the question, the state shown is the one sent, a result that cannot be written does not hide the change. Gate `testbed-host-cli`: end to end, with a real jump of the clock by a day. |
| AC7 | **Pass** | `sockets/client/tests.rs`: another process, a link at any name of the path, a listener that exits during the check, and a systemd that does not answer, each refused with no byte received. The gate has an impostor of the Core's user, with the Core running and not, and a link. |
| AC8 | **Pass** | `an_operator_slower_than_the_core_waits_for_a_client_goes_on`; two tests of a socket without a place; the gate's operator waits 65 s. |

**Gates**, all exit 0: `cargo fmt`, `clippy -D warnings`, `cargo build` and `cargo test --workspace` (1401 passed, 7 ignored, and the 24 terminal tests, which have no harness to count them), the CI unit tests, `check_workspace.py`, `check_supply_chain.py` with and without `--vendor`, `check_packaging.py`, `check_sqlcipher_source.py`, `check_hpke_wording.py`, `check_units.py`, `release_gates.py check`, `ci/key_memory.py` (147 `PASS`, one `SKIP`, the `coredumpctl` check), `oracles/argon2id/run.sh`, `oracles/hpke/run.sh`, `cargo deny`, and `cargo audit` with `check_audit_report.py`. In the VM: `release_gates.py run`, its 18 gates, and `vm_harness.py smoke`, on a build in a directory of its own. A first run had shared its build directory with `cargo test --workspace`, which turns the `testing` feature on, and `package-egress-proxy` failed there: the proxy took the rules of a test network, as a test build does.

**Mutations.** 45, made before the merge, each refused by a test, but for the bound on locked pages, which then does not build: nobody verified, or only after a first frame; a link followed; no bound on the wait for a place or for a secret; a secret sent without its request or left on the stream; the answer to another request taken; any suspension acknowledged, or another than the one shown; delays that are over shown, or deadlines that are no security delay; more arguments, or any answer, accepted; the operator not asked; `systemctl` with an inherited environment, without a bound, or believed when it failed; and in the prompt, the echo left on or not given back, a pipe accepted, signals not held or not noticed, a process of the background, what is typed too early or follows the line kept; then one or more for each finding of both reviews. Three had survived at first, and each led to a new case.

**Not run:** `cargo vet`, which this host does not have (`crates/vilicus/Cargo.toml` and `crates/vilicus-crypto/Cargo.toml` only gained a `[[test]]` entry; the lockfile changed by Story 5.5 alone), and the jobs on GitHub's runners (nothing was pushed). SSH, `tmux` and other terminals than a pseudo-terminal were not tried.
