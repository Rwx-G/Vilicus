---
title: 'Admin socket and CLI framework'
epic: 5
story: 6
status: draft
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

**Dependencies:**
- Story 5.3 (administration socket)
- Story 5.2 (suspension of the security delays), for AC6; AC6 stands only if the owner keeps the acknowledgement by the instance admin

**References:**
- `doc/prd.md` FR-3, FR-110
- `doc/architecture-spine.md` AD-8, AD-55, Consistency Conventions (CLI)
