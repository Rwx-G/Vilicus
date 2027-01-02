---
title: 'Restore on a fresh host'
epic: 12
story: 4
status: draft
author: Rwx-G
created: 2026-10-16
implements: [FR-53, FR-3, AD-31, AD-34, D52, D106, D120]
---

# Story 12.4: Restore on a fresh host

As an operator,
I want to restore a backup on a fresh host with the backup secret,
So that the household gets its data back after losing the host, without an old backup bringing back revoked access.

**Acceptance Criteria:**

**AC1 (FR-53, AD-31, D120)**
**Given** a fresh Debian 13 host with the package installed, services stopped and an empty data directory
**When** root runs `vilicus restore` and types the backup secret at the prompt
**Then** the manifest MAC, hashes and completeness are checked before anything is written
**And** no key unwrapped from the archive with the backup private key is used before the manifest is verified against the sequence number and hash held by the remote sink (AD-31), as HPKE usage rule U10 requires, since HPKE base mode authenticates no sender (D120, `spikes/hpke-review/REVIEW.md` section 7)
**And** the operator brings a copy of the file of the sink, whose latest record has that number and hash in clear: Vilicus has no right to read there, and the restore has no key yet (D192, points 1 and 5)

**AC2 (FR-53, D106)**
**Given** a manifest whose MAC fails, or whose sequence number is older than the latest one recorded by the remote sink
**When** the restore runs
**Then** it is refused unless the operator explicitly acknowledges it, and the acknowledgement is audited

**AC3 (FR-53, AD-31)**
**Given** a valid backup
**When** the restore completes
**Then** the instance and audit keys are written as new credentials sealed to the new host's TPM, or as file credentials without one
**And** without one the host has the copy of its secret once both keys opened, through the same code as `vilicus instance create` (D197)
**And** the backup private key is discarded

**AC4 (FR-53, D52)**
**Given** the restored instance
**When** the Core first starts
**Then** every paired device, web session, enrollment token and channel binding is invalidated before anything is served

**AC5 (FR-53)**
**Given** the restored instance
**When** a member logs in with a passkey, pairs the browser with `vilicus device pair`, or re-enrolls with `vilicus member reenroll`, and unlocks
**Then** their data is intact

**AC6 (FR-53, AD-34)**
**Given** an existing installation
**When** root runs `vilicus restore` without `--replace`
**Then** it refuses because the data directory is not empty
**And** `vilicus restore --replace` moves the existing data directory aside before restoring, and the documentation calls restore an operation equivalent to root

**AC7 (D163)**
**Given** an archive with a seal missing, the last seals cut off, one seal present twice, or seals that state different costs (four separate tests)
**When** the restore runs
**Then** it is refused before any opened key is used
**And** the backup and item numbers it opens with come from the manifest, never from the seals, and when no seal opens the message names a wrong secret and a damaged backup as possible causes

**AC8 (D170, R66, `doc/key-management.md` section 11)**
**Given** a host with the `wrappers.db` of a household, no backup, and an instance key that is lost or does not open
**When** root runs `vilicus instance create` and confirms what is lost with the instance key
**Then** a new instance key and a new `core.db` are made beside `wrappers.db`, which does not change, and an old key that does not open is kept under another name
**And** each member unlocks with their own secrets and finds their data, and every adult is told
**And** an audit key that is missing is made too, and one that does not open is replaced only once confirmed, since its audit log opens no more

**AC9 (D185, R127)**
**Given** a backup of an instance, from whatever moment
**When** `vilicus restore` writes the data directory
**Then** it creates the empty file `bootstrap-ended` there, of the user of the Core and with mode 0600, before the Core can start on that directory, and syncs the file and the directory
**And** the restored instance has no setup to open: `vilicus status` says that it is set up, `vilicus bootstrap token` is refused, and the routes of the setup are not found, also when the restored `core.db` is of before the first passkey

**AC10 (D189, R127)**
**Given** a backup from before a private destination was taken back or given another range
**When** `vilicus restore` completes
**Then** it prints the private destinations of the restored `core.db`, each with its host, port and range, and says that one that was taken back since is in force again
**And** every adult is alerted that the instance was restored and that the list is to be looked at

**AC11 (D193, R127)**
**Given** a backup, or files put back by hand, in which `core.db` is of before the first member and `wrappers.db` or a file of the household partition is not
**When** `vilicus restore` checks it, or the Core starts on it
**Then** the restore refuses it and names the files that do not belong together
**And** the Core enrolls nobody, alerts the instance admin and says in the setup to put back the files of one backup (Story 9.1: `SetupStep::OtherHousehold`), except where AC8 made the new `core.db` on purpose: there the members come back with their own secrets, and the texts say that instead

**Dependencies:**
- Story 12.3 (verified backups)
- Story 9.12 (re-enrollment after a restore)

**References:**
- `doc/prd.md` FR-53, FR-54
- `doc/architecture-spine.md` AD-31, AD-34
- `doc/architecture.md` sections 17, 18
- `doc/decisions.md` D52, D106, D120, D170, D185
