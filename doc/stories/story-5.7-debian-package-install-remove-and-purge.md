---
title: 'Debian package install, remove and purge'
epic: 5
story: 7
status: review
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

**The scripts (AC3, AC4, AC7).** `postinst` makes the users with `systemd-sysusers` and the two directories, enables the units, restarts chrony and runs its check, offers the instance, and starts `vilicus.target`. `prerm` stops the target; `postrm` forgets the units' state at a purge. They name no member of the target to start or stop it, and none opens, writes or removes a file of the household. An existing `audit` directory is left as it is, since the Core's user owns the directory it is in and could have put a link there; one that is empty and root's, which an installation leaves that was stopped as it made it, gets its owner, and one of another user is warned of.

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
- *A purge keeps the data and the keys* (AC3). "A separate explicit step that the documentation names" is read as the safest of its readings: `apt purge` removes the settings and says what stays, and the deletion of the household is a command of its own, in the documentation and in what the purge prints. Debian's custom is that a purge deletes the data.
- *The sealed form is used in both cases* (AC2). "A file credential" without a TPM is a credential sealed by the key of the host, `/var/lib/systemd/credential.secret`, never a key in clear. It protects no better than file permissions when the disk is taken.
- *A `wrappers.db` without an instance key is refused*, which AC10 does not name. The members' own secrets still open what they wrote, but the way back that `doc/key-management.md` section 11 names, a new `core.db` under a new key, is not built: AC8 of Story 12.4 now asks for it.
- *The question also shows with `apt install -y` at a terminal*, since the command answers no question by itself, and it does not go through debconf, as Debian's policy would have it. `DEBIAN_FRONTEND=noninteractive` avoids it; `packaging/README.md` says so.
- *A host without a TPM needs a `yes`* (AC2, AC10), which neither names: a TPM that is off in the firmware looks the same, and no later command seals the keys to it.

## Open points

- **6.1, 6.2:** the audit writer uses its key, and the creation of an instance gets its audit entry.
- **7.1:** enables the Gateway and its socket in `postinst`.
- **12.4 (AC8, new):** the way back of a household that lost its instance key without a backup.
- **13.4 (AC5, new):** the pcrlock hook of D108, which no story had. Until then an update of the lists of Secure Boot can cost both keys, and the documentation says to hold it.
- **13.6 (AC6, new):** the notices of the third-party code, and what `lintian` reports: executables that are not stripped, no changelog, a maintainer without an address. **The `.deb` is distributed to nobody before.** Stripping waits because the check for testbed executables compares digests, and would no longer know one that was stripped.
- **13.x:** signature of the package, a repository, the anti-rollback of AD-34 in the scripts, and the version, `0.0.0` until a release.
- **Backups:** none exists before the epic that builds them, so until then a TPM that is cleared or replaced costs the instance key, and `core.db` with it. The documentation says so.
- Only a software TPM was tried, with Secure Boot off.
- After a removal, `vilicus-clock-wait.service` may show as active until the next boot. It has no process.

## Decision, for the owner to approve

### D170. The Debian package and the command that creates an instance

Amends AD-22, AD-25, D96, D131, D165 and D167.

**1. Who makes the keys.** Context: AD-25 has the two keys as systemd credentials and says nothing of who makes them; the Core never makes its own `core.db` (D165). Decision: `vilicus instance create`, one process of root, makes the instance key, the audit key and `core.db`, with the Core stopped. It keeps the key memory rules of D131, and gives up `CAP_IPC_LOCK` before it holds a key. Consequences: a second program holds these keys, for a moment, and ends; nothing new runs under the Core's user; no unit is added. Root reads both keys at any time in any case.

**2. How they are sealed.** Decision: `systemd-creds` seals both, bound to their names, to PCR 7 of the TPM, or to the key of the host where there is no TPM. They go through a pipe, and only sealed forms reach the disk, in `/etc/credstore.encrypted`. Going on without a TPM needs a `yes` of the operator, whether the system sees none or one that does not work: a TPM that is off in the firmware looks as one that is not there. The answers come from a terminal alone: without one the command makes nothing, and the package does not run it. Consequences: without a TPM, file permissions are all that protects the keys (R14); no later command seals them to a TPM; a tool that installs packages at a terminal of its own sets `DEBIAN_FRONTEND=noninteractive`, or waits.

**3. The order.** Decision: every file is made whole under a name of its own and checked, then `core.db`, the audit key and the instance key get their names, the instance key last. A name is given by a rename that replaces nothing (`renameat2`, in the FFI module of `vilicus-storage`, D140). Nothing is made beside an audit key that does not open. Consequences: a run that was interrupted is run again, and ends or begins again by itself; a host with one part alone is refused, but for a household that lost its `core.db`. **A household that lost its instance key has no command that brings it back**, though its members' secrets still open what they wrote: Story 12.4 adds it, and until then the messages say to keep every file.

**4. A key that does not open.** Decision: the units import each key by its name and allow the TPM to systemd (`DeviceAllow=char-tpm rw`); each of the two units says what to do when its key does not open. Consequences: the Core does not start then, its login page included (R66); the processes themselves see no TPM. PCR 7 also measures the lists of Secure Boot (`db`, `dbx`), and an update of them may be impossible to undo: until Story 13.4 brings the hook of D108, the operator holds such updates.

**5. The package.** Decision: a script of this repository builds it with `dpkg-deb` and `dpkg-shlibdeps`, in the pinned build image, with the compiler `rust-toolchain.toml` names, which rustup downloads there when the image has another. Consequences: no new tool and no new dependency; the build needs the network when the two differ; the scripts dpkg runs as root are written by hand, short, and tested in a VM. The package lacks the notices of the third-party code: **it is distributed to nobody before Story 13.6 adds them**.

**6. What the package does to a household.** Decision: it acts on `vilicus.target` alone, enables no placeholder but the audit writer, and offers the command when it has a terminal. Neither a removal nor a purge deletes the data or the keys: that is a step of the operator, which the purge and the documentation name. Consequences: a purge is not an erasure (R67).

## Edits for the documents this story may not touch

The new risks are R66 and R67, the new threats T78 and T79. Each old text occurs once.

1. `doc/decisions.md`

````text
| D96 | Instance key sealed to the Secure Boot state only | Accepted, amended by D108 |
````

becomes

````text
| D96 | Instance key sealed to the Secure Boot state only | Accepted, amended by D108 and D170 |
````

2. `doc/decisions.md`

````text
| D131 | Key memory rules from E16 | Accepted, amended by D151, D154, D156 and D165 |
````

becomes

````text
| D131 | Key memory rules from E16 | Accepted, amended by D151, D154, D156, D165 and D170 |
````

3. `doc/decisions.md`

````text
durable deadlines and the alert queue | Accepted, amended by D166, D167 and D169 |
````

becomes

````text
durable deadlines and the alert queue | Accepted, amended by D166, D167, D169 and D170 |
````

4. `doc/decisions.md`

````text
their profile and the clock of the host | Accepted, amended by D168 |
````

becomes

````text
their profile and the clock of the host | Accepted, amended by D168 and D170 |
````

5. `doc/decisions.md`

````text
| D169 | The host's CLI: its prompt, its check of the Core and the frame of a secret | Accepted |
````

becomes

````text
| D169 | The host's CLI: its prompt, its check of the Core and the frame of a secret | Accepted |
| D170 | The Debian package and the command that creates an instance | Proposed |
````

6. `doc/README.md`

````text
| Decisions D1 to D169 |
````

becomes

````text
| Decisions D1 to D170 |
````

7. `doc/README.md`

````text
| **Core** | The only component that holds keys.
````

becomes

````text
| **Core** | The only component that holds keys, but for the audit key, which the audit writer holds, and for `vilicus instance create`, a command of root that makes the instance key and the audit key, then ends (D170).
````

8. `doc/stories/sprint-status.yaml`

````text
5-7-debian-package-install-remove-and-purge: ready-for-dev
````

becomes

````text
5-7-debian-package-install-remove-and-purge: review
````

9. `doc/architecture.md`

````text
2. **Keys live in one place.** Only the Core holds key material.
````

becomes

````text
2. **Keys live in one place.** Only the Core holds key material, but for the audit key, which the audit writer holds, and for the command of root that makes the instance key and the audit key while the Core is stopped (D170).
````

10. `doc/architecture-spine.md`

````text
`vilicus instance create` (the instance key and `core.db`, without the Core; Story 5.7)
````

becomes

````text
`vilicus instance create` (the instance key, the audit key and `core.db`, without the Core, which must be stopped, and without an audit entry; D170)
````

11. `doc/architecture-spine.md`

````text
secrets that exist only at install time (instance key, audit key) use systemd credentials;
````

becomes

````text
secrets that exist only at install time (instance key, audit key) use systemd credentials, made and sealed by `vilicus instance create` and imported by name by the one unit each is for (D170);
````

12. `doc/key-management.md`

````text
| Audit key | 256-bit random | Instance life | Credential of the audit process only;
````

becomes

````text
| Audit key | 256-bit random | Instance life | Credential of the audit process only, sealed as the instance key is (D170);
````

13. `doc/key-management.md`

````text
A pcrlock hook re-seals the instance key before a Secure Boot database or SBAT update (D108).
````

becomes

````text
A pcrlock hook re-seals the instance key before a Secure Boot database or SBAT update (D108). It is not built (Story 13.4): until then such an update closes the instance key and the audit key, may be impossible to undo, and is held by the operator (D170, R66).
````

14. `doc/key-management.md`

````text
the admin rebuilds `core.db` and the household reconfigures the home (see D53).
````

becomes

````text
the admin rebuilds `core.db` and the household reconfigures the home (see D53). No command rebuilds it without the instance key yet (Story 12.4): until then every file is kept, and the household stays closed (D170, R66).
````

15. `doc/architecture.md`

````text
for the operator to confirm | Accepted (D169); the class of R1 |
````

becomes

````text
for the operator to confirm | Accepted (D169); the class of R1 |
| R66 | Where the instance key does not open (the TPM cleared, disabled or replaced, or another state of Secure Boot), the Core does not start at all, not even its login page, since systemd starts no process without its credential. An update of the lists of Secure Boot (`db`, `dbx`) changes that state too, and may be impossible to undo. While no backup exists, `core.db` is then lost, and no command brings the household back, though the members' own secrets still open what they wrote | Accepted (D170) until Story 12.4 (the way back) and Story 13.4 (the hook of D108); the units write to the journal what to do; the documentation says to hold such updates |
| R67 | A purge leaves the data and both keys on the host, and the deletion that is documented erases no sector of a disk: on a host without a TPM, whoever gets the disk later may find both | Accepted (D170); the purge says that they stay and how to delete them; an encrypted disk or its secure erasure is the operator's |
````

16. `doc/threat-model.md`

````text
of at most one frame, can still be shown |
````

becomes

````text
of at most one frame, can still be shown |
| T78 | A compromised Core, which owns the data directory, plants a link or a file there, to have root write or read elsewhere while the package is configured or an instance is made | A8, A11 | The scripts of the package open no file in that directory, and change the owner of one directory alone, which root made and which is empty; the command holds the directory's lock, creates its files under new names and reads only a regular file of a bounded length, neither through a link, works on copies in a directory of root in memory, and gives names by a rename that replaces nothing (D170) | Low |
| T79 | The keys of the instance are caught as they are made: in an argument, the environment, a file in clear, a log, or the memory of the command | A6, A8 | Drawn into locked memory, handed once through a pipe to `systemd-creds` and wiped, in a process without core dumps; only the sealed form reaches the disk (D170) | Low; root on the host reads both keys at any time, and `systemd-creds` does not promise to wipe its memory |
````

17. `doc/decisions.md`

````text
is not a doubt, and is acknowledged unseen.
````

becomes

````text
is not a doubt, and is acknowledged unseen.

(then the text of D170 below)
````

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
| AC3 | **Pass** (Deviations) | Same gate: after the removal nothing runs, no executable stays, and the data, the keys and the settings are as they were; after the purge the data and the keys are. An installation takes them up again. The deletion the documentation names is run as the documentation has it. |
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
