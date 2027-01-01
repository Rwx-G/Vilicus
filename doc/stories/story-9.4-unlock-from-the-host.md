---
title: 'Unlock from the host'
epic: 9
story: 4
status: done
author: Rwx-G
created: 2026-10-16
implements: [FR-57, FR-3, D77, D121, D128]
---

# Story 9.4: Unlock from the host

As a member with host access,
I want to unlock my partition with `vilicus unlock` on the host,
So that my passphrase never transits through the Gateway.

**Acceptance Criteria:**

**AC1 (FR-57, D77)**
**Given** a locked member
**When** root runs `vilicus unlock <member>` and the member types their own passphrase at the prompt
**Then** the partition unlocks and an unlock window is set with the same maximum, default and deadline rules as FR-12

**AC2 (FR-3, D77)**
**Given** the command targets a member
**When** the passphrase of another adult is typed
**Then** the unlock is refused; only the target member's own passphrase unlocks, read only from the interactive prompt

**AC3 (FR-57, FR-3)**
**Given** any run of `vilicus unlock`, successful or failed
**When** it completes
**Then** an audit entry is written, without the passphrase or any key material
**And** the member sees the window in the member web with its remaining time

**AC4 (D128, D121)**
**Given** a host unlock
**When** the Core derives the passphrase KEK
**Then** the derivation goes through the same Argon2id limiter as a web unlock (Story 4.4 AC6: two at once, arrival order, refused as retryable after 4 seconds, one request per member, backoff after a failed passphrase), and the opened household key is confirmed before use as in Story 9.3 AC9 (D121)

**Dependencies:**
- Story 9.3 (unlock window)

**References:**
- `doc/prd.md` FR-3, FR-57
- `doc/key-management.md` section 4
- `doc/decisions.md` D77, D121, D128, D198, D203

## Implementation Notes

| Where | What |
|---|---|
| `vilicus`, `cli/unlock` | What is asked and told at the terminal |
| `vilicus`, `cli` | The name of the member, one more of the words after a command that Story 11.2 brought |
| `vilicus-core`, `passkeys/access/unlocking` | `unlock_at_host`, beside the unlock of a session: both open the key with `open_dek` and the window with `open_window` |
| `vilicus-core`, `unlock` | `FirstFactor::at_host`, whose delay is that of no browser |
| `vilicus-core`, `sockets/admin` | The two requests, their entries and their refusals |

- The command asks twice: who has the name (`FindMember`), then the unlock, with the passphrase in the frame of a secret (Story 5.6). The id of the first answer goes with the second request, so that the passphrase is for the member whose name was shown.
- The page of the member is told by the change stream, like any other change of the window (Story 9.3). Nothing of the web client changed.
- The answer has the end of the window, and the command shows it on the clock of the host.
- Ctrl-C while the Core looks at the passphrase does not take it back: a command that reached the Core runs to its entry (D172).

**What the next stories connect:**

| Story | What it needs |
|---|---|
| 9.7 `device pair`, 9.12 `member reenroll` | `FindMember` for the name, and a prompt for the passphrase as in `cli/unlock`. `Access::members_named` is what finds a member |
| 9.5 | It refuses a name that another member has, which ends the first of the limits below for members who come after it. The command goes on refusing to guess |
| 9.9 | The command tells a member whose passphrase was shown to change it in their browser. That is this story's to bring |
| 11.10 | The names of two more actions of a member: `member.unlock_from_host` and `member.extend_unlock_from_host` |
| 9.10 | Its check in `CoreDb::start_unlock_window` covers this unlock, which stores its window there. The refusal needs its own code at the host, before `From<ApiError>`. It takes `FirstFactor::at_host` and the refusals of a passphrase from here |

## Deviations

- **AC1, "default":** what the household proposes, as in the browser. It is what FR-12 has while nobody changed it.
- **AC1:** whole hours only, where the browser offers a choice of lengths.
- **AC3, "any run":** any run that reaches the Core. One that ends at a prompt has the entry of the search for the name and none of an unlock; one that is not understood, or for which the Core does not run, has none (D172).
- **AC4, "a failed passphrase":** the delay is of the host, for each member (D203).
- **The alert of several wrong passphrases** goes to every adult and names the member, as that of a passkey whose counter did not go up. There is no alert that goes to one member alone.

## Known limits

- Two members of one name cannot unlock at the host: the command refuses to guess.
- While a passphrase is looked at on one side, the other side is refused, and may be tried again at once.

## Result

Rust tests of the Core are in `passkeys/access/tests/unlocking/at_host.rs`, those of the command in `cli/unlock_tests.rs`. The gate is the part "Story 9.4" of `ci/vm/gates/administrator.sh`.

| Criterion | Tests |
|---|---|
| AC1 | `a_member_unlocks_at_the_host`, `the_window_of_the_host_is_that_of_the_browser`, `only_the_name_of_a_member_finds_them`; `the_member_types_their_passphrase_once_they_were_found`, `the_length_that_the_household_proposes_is_taken_by_enter`, `only_a_whole_number_of_hours_is_a_length`; the gate |
| AC2 | `the_passphrase_of_another_adult_opens_nothing`, `no_unlock_without_a_passphrase`; `without_a_passphrase_nothing_is_sent`; `a_member_is_named_by_one_word`; the tests of the prompt in `tests/host_cli.rs`; the gate |
| AC3 | `every_run_at_the_host_is_recorded`, `another_end_says_where_it_was_chosen`, `a_member_unlocks_at_the_host_while_the_writer_is_away`, `failures_at_the_host_take_no_entry_from_the_browsers`; the change that the page gets in `a_member_unlocks_at_the_host`; the gate, which looks for the passphrase in the journal and the files |
| AC4 | `the_host_takes_its_turn_with_the_browsers` (one for each member, two at once, refused as retryable), `a_wrong_passphrase_at_the_host_holds_the_host_alone_back`, `wrong_passphrases_in_a_row_at_the_host_are_told`, `tries_at_the_host_are_no_tries_of_a_session`, `the_host_opens_nothing_with_keys_that_were_put_back`, `a_lock_wins_over_the_host`. The order of arrival is held by the tests of the limiter (Story 4.4), which this unlock goes through |

The last round, with the base `1a38ac57` taken in, in `rust:1.99-trixie`:

| What | Result |
|---|---|
| The tests of the workspace, on `42b74714` | 2864 pass, 9 are ignored, 1 failed: no fuzz target decoded `FoundMember`. It is added in `7ec2bbec`, where the tests of `vilicus-fuzz` pass |
| Clippy of the workspace and `cargo fmt --check` | Clean |
| The unit tests of `ci/` and its checks: workspace, supply chain with `vendor/`, SQLCipher, packaging, units, release gates, the wording on HPKE, web | Pass |
| The release build | Done on `7ec2bbec`, but for the line breaks of one import |
| The gate `package-setup-makes-the-administrator`, in a new Debian 13 VM, with the package of that build | Passes, with the line of the gate that `f045f0cf` corrected: it expected the old words on a wrong passphrase |
| The seven tests that depend on a wait or an order, on `4296945c`, 100 rounds | 100 pass, none fails. Three to six processes ran them at once on three CPUs, the first rounds beside three busy loops. The longest round took 382 s |

Before that, each mutation alone, and each makes a test fail: 14 on `38c88691`, and on the repairs of the review the five that are new with them and three of the 14 again.

**Left to the CI:** the other oracles, `key_memory.py`, the fuzzing, the other gates of the virtual machine. No page changed, so no browser test ran.
