---
title: 'Debian package install, remove and purge'
epic: 5
story: 7
status: draft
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
- [ ] The command of AC10 alone works without the Core: a decision says in which process and as which user the key is made.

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
