---
title: 'Debian package install, remove and purge'
epic: 5
story: 7
status: done
author: Rwx-G
created: 2026-10-16
implements: [FR-1, FR-54, AD-22, AD-25, D96, D131]
---

# Story 5.7: Debian package install, remove and purge

As an operator,
I want to install, remove and purge Vilicus with the system package manager, without containers,
So that a clean Debian 13 host runs the Core and its services under unprivileged accounts in one command.

**Acceptance Criteria:**

**AC1 (FR-1, AD-22)**
**Given** a clean Debian 13 amd64 VM
**When** the operator runs `apt install ./vilicus_<version>.deb`
**Then** the Core, Gateway, audit writer and egress proxy run as separate systemd services under unprivileged static users
**And** the package created those users, the units, the executable of the units helper (Story 5.3, D166), `/etc/vilicus/vilicus.toml`, `/var/lib/vilicus` owned by the Core's user with `audit.db` in a subdirectory owned by the audit writer's user, and `/run/vilicus`

**AC2 (AD-25, D96)**
**Given** the first installation
**When** the install-time secrets are created
**Then** the instance key and the audit key are generated as systemd credentials, sealed to PCR 7 when the host has a TPM and stored as file credentials otherwise
**And** each key is readable only by its own unit

**AC3 (FR-1)**
**Given** an installed system with data
**When** the operator removes the package
**Then** the services stop and the data directory stays in place
**And** purging is a separate explicit step that the documentation names

**AC4 (FR-54)**
**Given** the package maintainer scripts
**When** they run as root
**Then** they do the minimum and touch no member data file beyond the ownership of the data directory (test compares file hashes before and after)
**And** the package enables no automatic upgrade

**AC5 (FR-1)**
**Given** the package build in CI
**When** its contents are listed
**Then** `vilicus-testbed`, the reference module and every test double are absent, and the package targets amd64 (arm64 later, PRD assumption)

**AC6 (D131)**
**Given** the static users the package creates
**When** the Core's user is created
**Then** it runs nothing but the Core: no login shell, and no other unit, timer or job of the package runs under it, because a process of the same user that opened the Core's memory before the Core hardened itself keeps access (Story 1.10, `preopened-descriptor-survives-hardening`)

**AC7 (Story 5.4) (D167, AD-17)**
**Given** the units of `packaging/systemd/`
**When** the maintainer scripts install, upgrade or remove the package
**Then** they start, stop and restart `vilicus.target` only, never one of its members by name, so the Core ends before the audit writer
**And** the units are enabled, but `vilicus-gateway.socket` before Story 7.1; a placeholder that still has no process, the egress proxy first, is better not enabled than shown active

**AC8 (Story 5.4) (D167, AD-30)**
**Given** a host without chrony, or whose administrator overrides its limits
**When** the package is installed or upgraded
**Then** chrony is a dependency of the package and replaces `systemd-timesyncd`, `packaging/chrony/vilicus.conf` is installed, chrony is restarted, and `/usr/lib/vilicus/clock-check` runs after it
**And** its warning is shown to the operator and does not fail the installation (test in the Debian 13 VM, with a later line in `conf.d`)

**AC9 (Story 5.4) (AD-24)**
**Given** a host that already has a user named `va-*` or `vp-*`
**When** the package is installed
**Then** the installation says that an instance of that name would run under that user

**AC10 (Stories 5.2, 5.6) (AD-22, AD-25, D165)**
**Given** a host without an instance key and without a `core.db`, and the Core stopped
**When** the operator runs, at a terminal, the `vilicus <noun> <verb>` command that creates the instance, and gives the household's time zone at its prompt
**Then** it creates the instance key as AC2 says and `core.db` in the data directory, owned by the Core's user, and the Core then starts with `core.db` open
**And** the package runs it only when it has a terminal; otherwise the installation succeeds and names the command
**And** the Core never creates either by itself: without them it says in its log which command does
**And** the command replaces nothing: beside an instance key, a `core.db` or its write-ahead log, whatever their state, it changes nothing and names what it found, but for the next case
**And** beside an instance key and the `wrappers.db` of a household that lost its `core.db`, it creates `core.db` alone, under that key, once the operator confirmed that this is the case; every adult is alerted once a member's unlock has verified the counter (Story 5.2)
**And** an upgrade or a reinstallation changes neither, and is no failure when it finds both; when it finds one of them alone it says so (test per case, comparing file hashes before and after)

**AC11 (owner, 2026-12-24) (D170, point 6)**
**Given** a host with a household, an instance that is half made, or none
**When** the operator purges the package at a terminal
**Then** the purge shows what is lost for good, the missing backup included, and asks twice, the second answer typed in full
**And** once confirmed it erases everything the package and `vilicus instance create` made on the host, both keys first, and nothing else: it follows no link, names what it leaves, and refuses beside a mount, a link in place of the data directory, a held lock of the data or a process of a user of Vilicus
**And** any other answer, one typed before its question, the end of the input or an interrupt keeps the household, and a copy of the settings if they were changed, says so and how to erase it later, and the purge ends without an error
**And** without a terminal nothing is asked and nothing erased, and the purge says so
**And** an installation after an erasing purge finds a fresh host; after a refused one, the instance of before works

**Decision tasks:**
- [x] The command of AC10 alone works without the Core: a decision says in which process and as which user the key is made.

**Dependencies:**
- Story 5.2 (`core.db`, whose creation AC10 gives a command)
- Story 5.4 (units)
- Story 5.5 (egress proxy)
- Story 5.6 (CLI framework)

**References:**
- `doc/prd.md` FR-1, FR-54, FR-109
- `doc/architecture-spine.md` AD-22, AD-25, AD-34
- `doc/key-management.md` section 2 (instance key, audit key)
- `doc/decisions.md` D96, D131

## Implementation Notes

**The pieces.**

| Where | What |
|---|---|
| `vilicus-crypto`: `hierarchy.rs`, `memory.rs` | `NewCredentialKey`, a key drawn into the locked pool and handed over once; the instance and audit keys read back from an opened credential; the key memory of a command of root |
| `vilicus-core`: `instance.rs` | What a host has of an instance, and what is made, in which order |
| `vilicus-storage`: `ffi.rs` | `rename_to_new_name`, the rename that replaces nothing (`renameat2`): the one new `unsafe` block, in the module D140 names for that crate |
| `vilicus`: `cli/instance.rs`, `cli/sealer.rs` | The command `vilicus instance create`, and `systemd-creds` and `systemd-analyze` as it runs them |
| `packaging/debian/`, `packaging/etc/` | The control file, the three scripts dpkg runs, the settings file with every default in a comment |
| `ci/build_package.py` | The one list of the files of the package, and the build with `dpkg-deb` and `dpkg-shlibdeps` |
| `ci/vm/gates/{package,tpm,instance}.sh` | The package on a Debian 13 host, with a software TPM and without |

**The package (AC1, AC5).** `ci/build_package.py` takes the shipped executables as `cargo build --release` made them, in the pinned build image, which is a Debian 13. Debian's own `dpkg-shlibdeps` names the libraries the executable links; the libraries systemd loads for a TPM are named by hand, since nothing links them. The time of every file is `SOURCE_DATE_EPOCH`, and root owns all of them, so the same executables give the same package to the byte, which a test asserts. `ci/release_gates.py build` then reads the package back, twice. `build_package.check_built` compares it with the list: each path, its mode and its bytes, the scripts dpkg runs and the other control files included. `ci/check_packaging.py --package` holds what may never be there, whatever the list says: another architecture or owner, a mode that lets others write, a link, a job of `cron` or `apt`, a timer, an executable of the testbed under any name. The compiler is the one of `rust-toolchain.toml`: the pinned image has another, so rustup downloads it in the container.

**The scripts (AC3, AC4, AC7).** `postinst` makes the users with `systemd-sysusers` and the two directories, enables the units, restarts chrony and runs its check, offers the instance, and starts `vilicus.target`. `prerm` stops the target; `postrm` forgets the units' state at a purge, and erases the household once that is confirmed (below). They name no member of the target to start or stop it, and none opens, writes or removes a file of the household before that. An existing `audit` directory is left as it is, since the Core's user owns the directory it is in and could have put a link there; one that is empty and root's, which an installation leaves that was stopped as it made it, gets its owner, and one of another user is warned of.

**The purge (AC11).** dpkg calls `postrm purge` once the programs and its own settings file are gone. The script asks by itself, on its standard input and output, and only when both are a terminal, and the output of apt too when apt called dpkg:

- *Not through debconf.* A `postrm` that purges can rely on essential packages alone, the dependencies being gone, and debconf is not one, so a second way to ask would be needed beside it in any case. debconf also keeps answers, takes them beforehand, and falls back to a front end that reads a pipe: each would have to be undone here. Debian's policy wants prompts to go through debconf (3.9.1): this is a deviation, as the question of AC10 is.
- *Not on `/dev/tty`.* apt gives its maintainer scripts a terminal of its own even when it has none itself, and a question there would wait for ever. The input stays the one apt has.
- *An interrupt* is no signal while the script asks, but the end of a line that is no answer. As a signal it would also end the program a host gives dpkg to report to, as needrestart does on Debian's cloud image, and dpkg would then abort. apt keeps an interrupt for itself until dpkg ends: there, Enter is what declines.
- *What was typed before* a question is thrown away: under `dpkg --purge` the terminal would otherwise hand it over.
- *Before it asks, and again after the last answer*, it looks for what could make it erase something else or not all: a link in place of the data directory, a mount inside a directory or on a key, the lock the Core and `vilicus instance create` take, a process of one of the four users. It then fails, so that dpkg keeps the package as "to purge", and the purge can be run again. Another process that has a file of the data open is not looked for.
- *Mounts.* `rm --one-file-system` goes through a bind mount of the same file system. The script compares real paths, refuses when it cannot read what is mounted, and gives itself a view of the mounts of its own before it looks (`unshare`, of the essential package util-linux). What the host mounts after that is not in this view, so `rm` cannot reach it: at worst it is unmounted when its directory goes. What is left is root itself entering that view, or moving files into the directories meanwhile.
- *Then* the keys go, the directories, what systemd still shows of units whose files are gone, and, if no file is left, the users with their groups. A file that cannot be removed makes the purge fail in the same way, and keeps the users, whose numbers the host could otherwise give to others.
- *The settings.* `postrm remove`, which dpkg runs before it deletes them, copies them to `vilicus.toml.kept` when their digest is not the one dpkg has of the shipped file.

**The instance (AC2, AC10).** The command looks at what the host has, under the lock the Core takes on the data directory, and tries each key that is in place: beside one that does not open it makes nothing. It asks, draws the audit key and the instance key, has `systemd-creds` seal each through a pipe, opens the sealed file again, and makes `core.db` under the key it read back, in a directory in memory. Every file is written whole under a name that ends with `.new`; then `core.db` gets its name, then the audit key, and the instance key last.

| An interrupted run left | The next run |
|---|---|
| No file in place, whatever is staged | Drops what was staged and begins again |
| `core.db` in place, with the instance key staged | Checks that one opens the other, then puts the keys in place |
| All in place | Says that the host has its instance, and changes nothing |

**The key opens at each start (AC2).** The two units import their credential by its name, so systemd gives each unit its own key alone, in a file of its user. `systemd-creds` binds the name into the seal, so the name cannot be changed on the way.

**Three things systemd does that no document of the project had.**

- `PrivateDevices=yes` keeps systemd itself from the TPM when it opens a credential of `ImportCredential=`, so a sealed key never opened: found by the VM's TPM guest. `DeviceAllow=char-tpm rw` gives it back. The process still has no TPM in its `/dev`.
- A credential that does not open keeps the unit from starting at all (status 243), so the Core cannot say anything. `ExecStopPost=` runs even then, and says what to do, in the unit of each key.
- A renamed credential, as Story 5.4 had written it, opens in clear only.

**The gates** install the package itself with `apt`, in place of the hand installation of Story 5.4.

## Deviations

- *The Gateway is installed but not enabled* (AC1, AC7). AC1 wants it to run, AC7 wants no placeholder shown active. Story 7.1 enables both of its units. The audit writer is a placeholder too, and is enabled: the Core's unit starts it in any case, and the stop order is tested with it.
- *The egress proxy is enabled*, since Story 5.5 built it after AC7 was written.
- *A purge erases* (AC3, AC11). The first form of this story kept the data and the keys at a purge. The owner decided otherwise on 2026-12-24: "on suit le principe debian : purge efface tout, mais avec une alerte et double validation".
- *A purge that is refused leaves the settings as a copy* (AC11): dpkg removes `/etc/vilicus/vilicus.toml` before it calls the script. The refusal says so and names the copy, and the instance works with the default ones until the operator puts the copy back.
- *The sealed form is used in both cases* (AC2). "A file credential" without a TPM is a credential sealed by the key of the host, `/var/lib/systemd/credential.secret`, never a key in clear. It protects no better than file permissions when the disk is taken.
- *A `wrappers.db` without an instance key is refused*, which AC10 does not name. The members' own secrets still open what they wrote, but the way back that `doc/key-management.md` section 11 names, a new `core.db` under a new key, is not built: AC8 of Story 12.4 now asks for it.
- *The question also shows with `apt install -y` at a terminal*, since the command answers no question by itself, and it does not go through debconf, as Debian's policy would have it. `DEBIAN_FRONTEND=noninteractive` avoids it; `packaging/README.md` says so.
- *A host without a TPM needs a `yes`* (AC2, AC10), which neither names: a TPM that is off in the firmware looks the same, and no later command seals the keys to it.

## Choices made without the owner

The owner approved D170 with this purge on 2026-12-24, and two of these by name: nothing is erased without a terminal, and changed settings stay as a copy.

- **Without a terminal nothing is erased.** This is our reading of the double confirmation: `DEBIAN_FRONTEND=noninteractive`, a tool that runs unattended or a `dpkg --purge` in a pipe cannot confirm anything. The purge ends well, and says what it kept.
- **No answer can be given beforehand**, by debconf or in any other way, not even on purpose. Neither the documentation nor the refusal gives a command that erases: one line of `rm` cannot look for mounts.
- **The two answers** are `yes`, then `erase everything`. `apt purge -y` still asks.
- **The users are erased too**, though Debian packages often keep theirs: nothing of theirs is left on the host. One whose home or shell the operator changed stays, and is named.
- **What stays:** chrony, the journal, the operator's own drop-ins and the key of the host of `systemd-creds`. The purge names what else stays: copies of a key, the credentials `vilicus-ai.*` and `vilicus-plugin.*`, which the operator made, what a link in place of a key leads to, what lies under a mount on the data directory, and a group another user has as its primary one.
- **The copy of the settings**, `vilicus.toml.kept`: made at each removal of a changed file, not only at a purge, which the package cannot tell apart by then; never put back by itself, since a setting could be what the operator wanted to be rid of; erased by a confirmed purge. A later change that is removed in turn takes the place of the older copy; the README says so.
- **A file system mounted on the data directory** is emptied only when `vilicus-core` owns its root, as after an installation on it. Any other one makes the purge refuse.
- **No purge in a plain chroot**, where the script gets no view of the mounts of its own: it refuses, and says to purge on the host or to end the purge, the household kept, with `DEBIAN_FRONTEND=noninteractive`.
- **"Losing the key makes the rest unreadable" is true of `core.db` and the audit log only.** The files of a member open with that member's own secrets, with or without the instance key (`doc/key-management.md`, section 11). The documentation says it so.

## Open points

- **The settings at a refused purge:** to keep them in place, the file would have to stop being one of dpkg's own (a conffile).
- **A user `vilicus-*` older than the package**, with the home and the shell the package gives, is erased with the others: nothing tells them apart. `packaging/README.md` says so.
- **6.1, 6.2:** the audit writer uses its key, and the creation of an instance gets its audit entry.
- **7.1:** enables the Gateway and its socket in `postinst`.
- **12.4 (AC8, new):** the way back of a household that lost its instance key without a backup.
- **13.4 (AC5, new):** the pcrlock hook of D108, which no story had. Until then an update of the lists of Secure Boot can cost both keys, and the documentation says to hold it.
- **13.6 (AC6, new):** the notices of the third-party code, and what `lintian` reports: executables that are not stripped, no changelog, a maintainer without an address. **The `.deb` is distributed to nobody before.** Stripping waits because the check for testbed executables compares digests, and would no longer know one that was stripped.
- **13.x:** signature of the package, a repository, the anti-rollback of AD-34 in the scripts, and the version, `0.0.0` until a release.
- **Backups:** none exists before the epic that builds them, so until then a TPM that is cleared or replaced costs the instance key, and `core.db` with it. The documentation says so.
- **Found on the way, not of the purge and not fixed:** the three sockets of the units helper have systemd's default start limit, which the services of Vilicus lift. After five starts within 10 seconds they stay down, and neither the audit writer nor the proxy can then tell who the Core is. On a guest without a TPM, where an instance is made faster, the loop of kills in `ci/vm/gates/package.sh` runs into it. The units are for Story 10.1 or a fix of its own.
- Only a software TPM was tried, with Secure Boot off.
- **Two Low points of the second review, not fixed.** An interrupted run whose audit key was removed since is ended without one, and says that what it made is whole; the next run reports the missing key. When the state of Secure Boot changes between an interrupted run and the next, each further run fails without saying what to do; no household exists then, so nothing is lost.
- After a removal, `vilicus-clock-wait.service` may show as active until the next boot. It has no process.

## Decision

**D170** is Accepted: the owner approved it with the purge on 2026-12-24, and the story is done. What it found and does not build went to other stories, as recorded under Open points: AC8 of Story 12.4, AC5 of Story 13.4 and AC6 of Story 13.6.

## Review

An independent review on 2026-12-23, on bbd2f73a, found nothing Critical or High, 6 Medium and 13 Low. Each finding was checked against the code first, and all hold.

| # | Finding | Fate |
|---|---|---|
| M1 | The command that ends an interrupted run leaves its scratch directory, and no test runs that path | **Fixed:** both ways out of the module clean up, and the tests end a run as the command does. The gate builds the two interrupted states on purpose. |
| M2 | An audit key that does not open is kept, and the instance is said to be made | **Fixed:** each audit key that is there is opened before anything is asked or made, and named when it does not open. The audit unit has an `ExecStopPost=` as the Core's has. The test whose key did not open is replaced. |
| M3 | A lost instance key has no way out, and the message contradicts `doc/key-management.md` | **Texts corrected**, gap stated in D170, R66 and `doc/key-management.md` section 11, and given to Story 12.4 (AC8). The way back is not built here. |
| M4 | "Undo it" is false for an update of the Secure Boot lists | **Corrected** in the README, both messages, D170 and R66: such an update may be impossible to undo and is held until the hook exists. Story 13.4 (AC5) owns the hook. The README says what a live image can open. |
| M5 | A TPM that is switched off is reported as absent | **Fixed:** the command says that the system sees none and that one may be off, and needs a `yes`. Without a terminal it makes nothing and fails; the package does not run it then. |
| M6 | The instance key before the audit key passes the tests | **Fixed:** a test takes each of the names in turn, and sees what `publish` had put in place. The swap fails it. |
| L1 | Root follows a link or opens a pipe at `core.db` | **Fixed:** no link followed, no wait, a regular file of at most 16 MiB. |
| L2 | "Nothing is replaced" rests on a look, then a rename | **Fixed:** `renameat2` with `RENAME_NOREPLACE`, through `libc`, which `vilicus-storage` already used, in its FFI module. A file system without it gives an error, never a plain rename. |
| L3 | `postinst` does not repair an interrupted `mkdir` and `chown` | **Fixed:** an empty directory of root gets its owner; one of another user is warned of, with the command that repairs it. |
| L4 | A missing audit key is never reported | **Fixed:** said beside a whole instance and before a lost `core.db` is made again, which no longer ends in "The instance is made". |
| L5 | Wrong advice for two instance keys, and for a log alone | **Fixed**, and so for a `core.db-wal` whose `core.db` is gone, which was said to be an instance. The test holds that one state gets one advice. |
| L6 | The content check does not compare with the list | **Fixed:** paths, modes, bytes, scripts and control fields. The three changes of the review are among its tests. |
| L7 | The build does not use the toolchain of the image | **Corrected** in `ci.yml`, D170 point 5 and these notes. Versions unchanged. |
| L8 | The time limit of the gates is close | **Raised** to 40 minutes. The job's own limit was below the sum of its steps' and is raised with it; a test holds that. |
| L9 | No test sees a missing `fsync` or an open scratch directory | **Fixed:** a test holds each file and directory made durable, in order, and that the kernel is asked. One gap came up on the way and is closed: a credential store that was not there before was not made durable itself. |
| L10 | An upgrade leaves a disabled target stopped | **Documented.** |
| L11 | The question bypasses debconf | **Documented**, with what a tool that installs packages must set. |
| L12 | `lintian` errors | **Recorded** in Story 13.6 (AC6), with the reason stripping waits. |
| L13 | No third-party notices in the package | **Recorded** in Story 13.6 (AC6) as blocking any distribution of the `.deb`, and in D170. |

## Result

All commands ran on 2026-12-23 and 24, after the review, on e7466670, the last commit of code: the workspace, the build of the package and both guests, from one LF export and one build. Commits after it change documents only. They ran in `rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a`, with Rust 1.99.0, and in the Debian 13 VM.

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass** (Deviations) | Gate `package-installs-upgrades-and-goes`: `apt install` on a guest that never had the package; the Core, the audit writer and the egress proxy each run under their own user, without a shell; the directories, their owners and modes. The Gateway is installed, and not started. |
| AC2 | **Pass** | Gate `package-keys-are-sealed-to-the-tpm`, on a software TPM: the keys open, no longer once PCR 7 is another, both units and the command then say what to do, nothing is made beside the audit key that is left, and a TPM that does not work needs a `yes`, as none does on the guest without one. The gate of AC1, on guests with and without a TPM: each key is in the credential directory of its own unit alone, of the four users only that unit's can read it, and neither key is in clear in any file of the guest that was searched. `ci/key_memory.py`: no copy of a new key stays in the memory of the command. |
| AC3 | **Pass** (Deviations) | Same gate: after the removal nothing runs, no executable stays, and the data, the keys and the settings are as they were; after a purge nobody could confirm the data and the keys are. An installation takes them up again. Settings that were changed stay as a copy. The purge that erases is AC11. |
| AC4 | **Pass** | Same gate, hash, owner and mode of every file of the household before and after an upgrade, an upgrade that fails, a removal, a purge and two installations over the data. `core.db`, which the Core writes to as it runs, is compared in a second round with the Core masked. `ci/test_build_package.py`: the scripts name no file of the household. No file of `apt` or `cron`, no timer. |
| AC5 | **Pass** | `ci/check_packaging.py --package`, part of `release_gates.py build`, which also compares the package with its list; each thing they refuse has its test. |
| AC6 | **Pass** | Same gate: the one process of the Core's user is the Core, and the user has no shell and no home. `ci/check_units.py`: no other unit names that user. |
| AC7 | **Pass** | `ci/test_build_package.py`: the scripts start and stop `vilicus.target` alone, and enable no unit but those listed. The gate: the Core ends before the audit writer at an upgrade and at a removal. |
| AC8 | **Pass** | Same gate: a guest with `systemd-timesyncd` gets chrony in its place; with a later line in `conf.d` the warning shows and the installation succeeds. |
| AC9 | **Pass** | Same gate, with a user `va-gate`. |
| AC10 | **Pass** | `instance/tests.rs`: each state of a host, compared by the hash of every file, a run stopped at each of its steps, links that were planted, the lock. Same gate: the command at a terminal, killed at 15 moments and run again, and run after each of the two states a kill rarely hits, built on purpose; an audit key that is missing or does not open; each file alone; a lost `core.db`; the prompt during the installation, answered, unanswered and interrupted. |

**Gates**, all exit 0 but where it says otherwise: `cargo fmt`, `clippy -D warnings`, `cargo build` and `cargo test --workspace` (1437 passed, 7 ignored, and the terminal tests, which have no harness to count them), the CI unit tests, `check_workspace.py`, `check_supply_chain.py` with and without `--vendor`, `check_packaging.py`, `check_sqlcipher_source.py`, `check_hpke_wording.py`, `check_units.py`, `release_gates.py check` and `build`, `ci/key_memory.py` (156 `PASS`, one `SKIP`, the `coredumpctl` check). Each commit since the review also passes clippy, the tests it touches and the CI unit tests by itself. In the VM, each time freshly booted and in the order of CI, `vm_harness.py smoke`, then `release_gates.py run`:

| Guest | Smoke | Release gates |
|---|---|---|
| UEFI, a software TPM (as in CI) | pass | all 20 pass |
| Neither UEFI nor a TPM | pass | 19 pass; `package-keys-are-sealed-to-the-tpm` fails at its first line, as it should where there is no TPM |

Runs before that failed for faults of the gate script alone, since corrected: a comparison with a `core.db` the Core had opened meanwhile, and the TPM asked of systemd before the package had brought its libraries.

**The package again.** Before the review, two builds from nothing in the same image, with the same `SOURCE_DATE_EPOCH`, gave the same executables and the same package, to the byte.

**Mutations.** 38 for the changes after the review, each refused by a test: the instance key given its name before the audit key, or both before `core.db`; a scratch directory that stays, or that others can read; an audit key that does not open let through, in each of the four places; a link, a pipe or a file without end taken for `core.db`; a rename that replaces; each `fsync` taken out; no question without a TPM; each advice of the command; the audit unit without its line; and each comparison of the package with its list. Before the review 34, of which "another order of the names" had not covered the two keys (M6).

**Not run:** the Argon2id and HPKE oracles again, since `vilicus-crypto` did not change after the review (both passed before it); `cargo deny`, `cargo vet` and `cargo audit`, since no manifest and no lockfile changed; and the jobs on GitHub's runners, whose VM job now builds in the pinned image (nothing was pushed). A hardware TPM, one switched off in a firmware, Secure Boot turned on, a real update of its lists, and another architecture were not tried.

### The purge (AC11)

On 2026-12-24, after the review of the purge, on 3c208210, whose Rust code is that of be300c62, with a release build of that code.

| Part of AC11 | Status | Evidence, gate `package-purge-erases-once-confirmed` |
|---|---|---|
| The warning and the two answers | **Pass** | At a terminal of its own, by `dpkg --purge` and by `apt purge` |
| All of it is erased, nothing else | **Pass** | No file, user, group or unit of Vilicus is left, and the rest of the host is as it was; links in the data, in the audit directory and in the settings lead to files that stay; after a half made instance; with no instance; on a file system of its own; after a file that could not be removed, by a second purge |
| Any other answer | **Pass** | Eight first and eight second answers, answers typed before their question, the end of the input, `Ctrl-C`, `SIGTERM` and `SIGHUP`; under dpkg and apt; the household is compared by hash and the instance then opened |
| Without a terminal | **Pass** | `DEBIAN_FRONTEND`, answers in a pipe, an output in a pipe, the output of apt in a file, apt without an input, no terminal at all |
| What it refuses | **Pass** | A link in place of the data, the lock held, a process of the Core's user; a bind mount in the data, also where `/var` is a link, where its name has a quote or a space, where `/proc` is missing, and when it is made while a question waits; another file system in place of the data. The purge is then run again. A mount made after the last look is not erased |
| What it leaves is named | **Pass** | What a linked key leads to, what lies under a mount on the data directory, copies of a key and other credentials, a user the operator changed, a group another user has as its primary one, the users while files stay; without the instance key, that no installation opens the household |
| The settings | **Pass** | A changed file stays as `vilicus.toml.kept` after a refusal and after another installation; a file nobody changed leaves no copy; a confirmed purge erases the copy |
| Installing again | **Pass** | A new instance with another audit log after an erasing purge; the instance of before after each refusal |

**VM.** On a fresh guest with a software TPM all 23 release gates pass. On one without a TPM three were run: this gate and `package-units-hold-their-profile` pass, and `package-installs-upgrades-and-goes` **fails**, before its first purge, for the start limit named under Open points.

**The first runs in the VM** found what a container had not: an interrupt also ended needrestart, to which dpkg reports on that image, and dpkg aborted. `Ctrl-C` is no signal since.

**Mutations.** 47 of `postrm`, in a container with systemd, each refused by the gate, among them each look at the mounts, the view of its own, each refusal, each sign of a missing terminal and each thing that is named. Three got through at first: two for a gap in the gate, since closed, and one because the container, unlike a host, does not share its mounts; it is refused where they are shared.

**The review.** Its reproductions are tests of the gate, and each fails on the `postrm` of b622a983.

**The second review** left five Low points, all settled. On 57eae831, with a release build that has the audit spool of Story 6.3, this gate and `package-installs-upgrades-and-goes` pass on a fresh guest with a software TPM; the other gates and a guest without a TPM were not run again. New in the gate: a mount on a key, a directory in the place of the copied settings, a chroot and the way out of it. Four more mutations: three are refused by the gate; the fourth, the sentence that names the way out taken away, is not, since no test reads it.

**Gates**, all exit 0: `cargo fmt`, the CI unit tests (375), `check_workspace.py`, `check_supply_chain.py` with and without `--vendor`, `check_packaging.py` with the package, `check_sqlcipher_source.py`, `check_hpke_wording.py`, `check_units.py`, `release_gates.py check`. **Not run**, since no Rust code, manifest or lockfile changed: `clippy`, `cargo test`, the oracles, `ci/key_memory.py`, `cargo deny`, `vet` and `audit`.
