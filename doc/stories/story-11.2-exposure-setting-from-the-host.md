---
title: 'Exposure setting from the host'
epic: 11
story: 2
status: done
author: Rwx-G
created: 2026-10-16
implements: [FR-6, FR-3, D101, FR-56, D137, DC-78]
---

# Story 11.2: Exposure setting from the host

As an operator,
I want to set the Gateway's listening addresses only at the host CLI,
So that a compromised Gateway or web session can never expose the instance to the internet.

**Acceptance Criteria:**

**AC1 (FR-6, D101)**
**Given** a running instance
**When** root runs `vilicus instance listen <addresses>` with private addresses only (loopback, RFC 1918, fc00::/7, link-local)
**Then** the Gateway's socket unit is rewritten with those addresses and the Gateway is restarted on them

**AC2 (FR-6)**
**Given** a list containing a non-private address such as `198.51.100.7`
**When** root runs `vilicus instance listen` without `--acknowledge-public-exposure`
**Then** the command is refused and the socket unit is unchanged
**And** with `--acknowledge-public-exposure` the change is applied

**AC3 (FR-6, D101)**
**Given** the client API route table
**When** a test enumerates every web route of the member and instance admin surfaces
**Then** no route changes the listening addresses or exposure

**AC4 (FR-6, FR-56, FR-3)**
**Given** any accepted or refused exposure change
**When** the command finishes
**Then** an audit entry records it with its outcome
**And** for an applied change every adult receives an "exposure changed" alert on the out-of-browser notification channel

**AC5 (D137, FR-6, DC-78)**
**Given** an overlay network whose addresses are in 100.64.0.0/10, which is never private by default (Story 7.1 AC7)
**When** root names one overlay interface with `vilicus instance listen`
**Then** that interface's address in 100.64.0.0/10 becomes private for FR-6 and FR-4, the Gateway's socket for it is bound to that interface (`BindToDevice=`), and a peer on that address is accepted only on that socket; without the named interface, listening on such an address still needs `--acknowledge-public-exposure` (AC2)
**And** at most one overlay interface is named, and naming it is audited and alerted to every adult like any exposure change (AC4).

**Open and limits:**
- AC1 names link-local addresses as private. Those of IPv4 are taken; one of IPv6 (fe80::/10) is refused, since it means nothing without an interface (D177, point 2; D201, point 9).
- AC5 makes the address of the overlay private for FR-4 too. The setup page on port 8444 is not on it: the owner decided that on 2026-12-31 (D201, point 8), which amends FR-4 and D137. Who reaches the host through the overlay alone opens it with `ssh -L`. The setup goes on over the overlay once the instance has its name.
- What is private is said from what the kernel has open, never from what was written: a file or a socket unit of somebody else can open more, and the command, the alert and `vilicus status` then say so (D201, points 3 and 10).

**Results (2026-12-31 and 2027-01-01, on `49da1d32`, with `56ed835a` taken in):**

| Criterion | Result | What fails without it |
|---|---|---|
| AC1 | **Pass** | `the_words_after_the_command_are_read`, `the_core_is_asked_before_anything_changes`, `private_addresses_are_listened_on_under_the_rules_of_the_package`; `listen.sh` |
| AC2 | **Pass** | `a_public_address_is_refused_until_it_is_acknowledged`, `nothing_changes_unless_the_core_says_that_it_may`, `a_setting_that_does_not_serve_is_put_back`; `listen.sh` |
| AC3 | **Pass** | `no_route_changes_where_the_instance_listens` |
| AC4 | **Pass** | `every_adult_is_told_where_vilicus_listens_after_each_change`, `what_opens_is_told_before_it_does`, `what_the_host_cannot_do_is_recorded_as_refused`; `administrator.sh`, where the push server of the household gets the alert |
| AC5 | **Pass**, but for the setup page, which is not on the overlay network (D201, point 8) | `the_units_of_an_overlay_are_bound_to_its_interface`, `the_shared_address_space_is_for_the_overlay_alone`, `the_address_of_an_overlay_is_found_or_asked_for`; `listen.sh` |

- Clippy of the workspace, the checks of `ci/` and cargo vet pass. So do the tests of the workspace: on `a772572c` all but one, which asks that each type on the wire is fuzzed, and after that was repaired in `49da1d32` those of `vilicus-fuzz` and the doc tests, not the whole again.
- In a guest with a TPM, five gates of `ci/release_gates.toml` pass on the release build of `a772572c`, which has the same shipped code: `package-listens-where-root-says`, `package-gateway`, `package-setup-is-opened-with-a-code`, `package-setup-makes-the-administrator` and `package-purge-erases-once-confirmed`. The other gates, and those without a TPM, were not run for this story.
- On `af801a93`, before the base was taken in: 12 tests of this story passed 100 times of 100 under load. On an earlier state of the branch, each of 24 changes that break a rule of it made a test fail. Neither was repeated with the base.
- This story changes no page, so the browser tests were not run.

**Dependencies:**
- Story 11.1 (status reports the active listening addresses)

**References:**
- `doc/prd.md` FR-6, FR-50, FR-56
- `doc/decisions.md` D101, D137
- `doc/architecture.md` section 15
