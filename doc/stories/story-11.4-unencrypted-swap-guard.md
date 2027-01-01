---
title: 'Unencrypted swap guard'
epic: 11
story: 4
status: review
author: Rwx-G
created: 2026-10-16
implements: [NFR-5, FR-3, D131]
---

# Story 11.4: Unencrypted swap guard

As an operator,
I want the Core to refuse to start on a host with unencrypted swap unless I acknowledge the risk,
So that unlocked keys are not written to disk in clear without a deliberate decision.

**Acceptance Criteria:**

**AC1 (NFR-5)**, changed by the owner on 2026-12-31 (D202, point 5)
**Given** a Debian 13 VM with an unencrypted swap device active and no acknowledgement recorded, where the memory of Vilicus can reach it: the host can hibernate, or its kernel does not enforce the swap limit of the units
**When** the Core starts
**Then** it refuses to start and logs the reason to the journal

**AC2 (NFR-5)**
**Given** a host with encrypted swap, or no swap, or unencrypted swap that the memory of Vilicus cannot reach
**When** the Core starts
**Then** it starts normally without any acknowledgement

**AC3 (NFR-5, FR-3)**
**Given** the host of AC1
**When** root runs `vilicus host acknowledge-swap`
**Then** the acknowledgement is recorded, the Core starts, and an audit entry records the command

**AC4 (NFR-5)**
**Given** an acknowledged unencrypted swap
**When** the instance admin goes through the bootstrap wizard, or root runs `vilicus status`
**Then** both show that unencrypted swap was acknowledged

**AC5 (D131, NFR-5)**
**Given** a host whose active swap is a swap file rather than a partition (as the E16 VM run used)
**When** the Core starts
**Then** the check covers every active swap area the kernel lists, swap files included, because a hibernation image is written to whichever area the kernel is given, with all of the memory in it, locked or not, and because a limit that is not enforced lets unlocked memory into any of them (measured in this story; D202).

**Decision tasks:**
- [x] Decide whether the guard also covers hibernation: `doc/architecture.md` section 4 requires swap disabled or encrypted and hibernation disabled (D131, Story 1.10 "Limits": hibernation images are outside the E16 claim), and no V0.1 story checks hibernation. Recommended: refuse to start, with the same acknowledgement path as AC3, when hibernation is enabled to an unencrypted swap area. Gives up: one more host check and acknowledgement to explain.

**Results (2027-01-01, on `96b5d9f1`, with `ec9ce4be` taken in):**

| Criterion | Result | What fails without it |
|---|---|---|
| AC1 | **Pass** | `the_kernel_says_what_can_reach_the_swap`, `the_core_waits_for_the_acknowledgement`; `swap.sh`, with a host that can hibernate and with a limit that is not in force |
| AC2 | **Pass** | `what_is_above_encryption_is_encrypted`, `compressed_memory_is_as_what_is_behind_it`, `the_kernel_says_what_can_reach_the_swap`; `swap.sh`, without swap, with a host that cannot hibernate, with encrypted swap and with zram |
| AC3 | **Pass** | `what_was_shown_is_acknowledged_and_recorded`, `nothing_is_acknowledged_without_root_or_without_a_risk`, `the_command_run_again_records_it`; `swap.sh` |
| AC4 | **Pass** | `the_setup_tells_of_swap_that_was_accepted`, `the_core_is_told_what_is_in_force`, `unencrypted_swap_is_told_with_its_acknowledgement`; the browser test of the step with the passkey; `swap.sh`, for `vilicus status` and the file that the Core looks at |
| AC5 | **Pass** | `every_area_on_a_disk_is_found`, `a_file_on_btrfs_is_as_all_of_its_devices`, `what_is_not_known_counts_as_clear`; `swap.sh`, with swap files and with two areas at once |

- Clippy and the tests of the workspace, the checks of `ci/` and cargo vet pass, and the tests of the client's page and of the setup in chrome-current and firefox-current.
- In a guest with a TPM, five gates of `ci/release_gates.toml` pass on the release build: `package-waits-for-unencrypted-swap`, `package-units-hold-their-profile`, `package-units-are-confined`, `package-core-ready-and-stopped` and `package-installs-upgrades-and-goes`. In the gate the kernel does not hibernate: that it can, or cannot, is what its file says, which the gate replaces for the second.
- Before the base was taken in, each of 42 changes that break a rule of this story made a test fail; two of them only after the test for btrfs was made stronger. This was not repeated with the base.
- The other gates, those without a TPM, the other browsers, the tests of passkeys in a browser and `external.sh` were not run for this story.

**Dependencies:**
- Story 11.1 (status output)
- Story 8.4 (bootstrap wizard admin steps)

**References:**
- `doc/prd.md` section 7 (host hygiene), FR-3
- `doc/architecture.md` section 4 (memory hygiene)
- `doc/decisions.md` D131
- `doc/stories/story-1.10-e16-locked-memory-and-zeroization.md` (settled tasks 5 and 6, Limits)

## What was built

- `vilicus-swap-look.service` follows each active swap area down to its disks and leaves what it finds; `vilicus-swap.service` judges that before each start of the Core (`crates/vilicus/src/cli/swap.rs`). `vilicus host acknowledge-swap` shows the areas and the risks, asks, keeps the answer in `/var/lib/vilicus-host/swap-acknowledged`, starts Vilicus and has the Core write the audit entry `host.acknowledge_swap`. The command and `vilicus status` have systemd run the look and take what it found, so that the three never disagree. `vilicus status` has a section for the swap, and the installation says when the start is held back.
- An acknowledgement is of the areas and the risks that root was shown. An area is told by what stays over a restart, and where there is nothing of that kind the acknowledgement says what more it is for. The entry has the risks and the number of areas, and no path (`AuditEntry::accepted_swap`).
- The setup page tells of it at the step where the administrator makes their passkey. The check leaves an empty file, `/run/vilicus/swap-accepted/now`, while an acknowledgement is in force, and the Core has nothing more of it: which areas and risks they are is told by `vilicus status` alone.
- The decision task: hibernation is one of the risks that are refused and acknowledged (D202, point 3).

## What was measured

On Debian 13, with a swap file that is not encrypted and too little memory: `MemorySwapMax=0` keeps the memory of a unit and of its tmpfs out of swap and off the disk. It does nothing under `cgroup_disable=memory`, where systemd shows it all the same. A hibernation image has all pages, locked ones included, and they stay in the swap file after the host is back. The reason that AC5 gives does not hold any more: the memory of Argon2id is locked since Story 4.4, and the Core's memory is not swapped while the kernel holds the limit.

## What is not seen

Swap that is turned on, or hibernation that becomes possible, after the Core started: it holds back the next start only. `vilicus status` looks again each time (R225).
