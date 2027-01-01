---
title: 'Member list for the instance admin'
epic: 11
story: 8
status: done
author: Rwx-G
created: 2026-10-16
implements: [FR-50, D5]
---

# Story 11.8: Member list for the instance admin

As an instance admin,
I want to see the members with their locked or suspended state,
So that I can manage the system without any access to member data.

**Acceptance Criteria:**

**AC1 (FR-50)**
**Given** two members, one unlocked and one suspended
**When** the instance admin opens the member list in the instance admin web
**Then** each member is shown with locked or unlocked and suspended or active state

**AC2 (D5)**
**Given** the member list response
**When** a test inspects every field returned
**Then** it contains no partition data, no record and no key material

**AC3 (FR-50)**
**Given** the member list page
**When** the instance admin triggers the kill switch from the instance admin web
**Then** the kill switch runs as for any human web session

**AC4 (FR-50)**
**Given** a member web session
**When** it requests the instance admin member list route
**Then** the request is refused

**Dependencies:**
- Story 9.10 (suspension state)

**References:**
- `doc/prd.md` FR-50, FR-30
- `doc/decisions.md` D5, D187, D189, D193, D204, D208, D214

## Implementation Notes

| Where | What |
|---|---|
| `vilicus-proto`, `client`, `client/route`, `gateway` | `MemberList` and `ListedMember`, the route `GET /api/v1/members`, `SessionRequest::Members` |
| `vilicus-core`, `member_list` | What is told, read in one transaction behind the check of `instance_admin` |
| `vilicus-core`, `passkeys/changes`, `passkeys/access/streams` | `member_list_is_read_by` and `member_list_changed`: who read the list is told of its changes, as a change of the record that has the id of their own account |
| `vilicus-core`, `passkeys/access/{unlocking,suspending,enrolling}` | Where the list changes |
| `web/src/member-list.ts` | The page `/members`, linked from the home of the instance admin. It reads the list again with each notice |
| `testing/vilicus-testbed` | `suspend_first_member`, for the browser test |

**What calls `Access::member_list_changed`:** an unlock in the browser or at the host, a lock, a window that ends, files that do not open, a suspension and the end
of an enrollment. Whatever adds a member, or changes what the list says of one, calls it once that is stored.

**For the stories beside this one:**

| Story | What it needs |
|---|---|
| 9.4 | Nothing: its unlock calls `window_changed` as the one in the browser does, and a test here holds that |
| 9.5 | Nothing: who was added and waits to be admitted has `is_waiting`, from the additions in `core.db`, and the call above is made as an account is stored |
| 9.6 | The call above as a member is admitted or an addition is vetoed |
| 9.11 | The call above as a suspension is lifted |
| 9.16 | Nothing: the alerts have their own place on the page |
| 10.9 | Nothing any more: the button is below the list, and the test of AC3 came with it |

## Deviations

- **AC3, the kill switch:** there was none when this story was merged. Story 10.9 built it, and added the button and its test.
- **Changes as they come** are in no criterion. They follow from FR-50, whose screens receive changes over the stream.

## Known limits

- A page that the shell takes away while the instance does not answer, and puts back after, reads the list as if somebody opened
  it, which is a use of the session. The other pages of the instance admin do the same.
- A change that the page shows by itself is not said to whoever has the page read aloud.
- Two members with the same name look the same in the list (D214, point 1).

## Open points

For the owner, each Proposed in D214:

1. The instance admin sees when a member is unlocked, as FR-50 asks, and no page tells a member so (R268). The alternative is a
   sentence on the page of the member.
2. A reading of the list is not in the audit log.
3. The list has no time and no id. The alternative is to say until when somebody is unlocked, or since when they are suspended.

## Result

| Criterion | Result | Test |
|---|---|---|
| AC1 | Pass | `the_instance_admin_sees_how_each_account_stands_and_nothing_else`; in the browsers, `Story 11.8: the administrator sees how the account of each member stands` |
| AC2 | Pass | The first one, which holds the whole answer to its text |
| A member who waits to be admitted (D204) | Pass | `the_instance_admin_sees_who_waits_to_be_admitted`; in the browsers, the adult whom the test of Story 9.5 added |
| AC3 | Pass, done with Story 10.9: the button is below the list | `the_instance_admin_hears_of_the_locks_of_the_kill_switch`; in the browsers, `Story 11.8: the administrator sees how the account of each member stands` |
| AC4 | Pass | `nobody_but_the_instance_admin_sees_the_list`; in the browsers, the page is not there for a member |
| Changes as they come | Pass | `the_instance_admin_hears_of_each_change_of_the_list_they_read`, `the_instance_admin_hears_of_a_new_member`; in the browsers, a suspension by root |

**What ran on `47151786`, with the epic up to Story 11.10 merged:** clippy of the workspace; the tests of `vilicus-core` for passkeys,
the household, the members and the socket of root, all of `vilicus-proto` and `vilicus-gateway`, and those of the fuzz crate; the checks of
the workspace, the supply chain, the packaging, the HPKE wording, the web client and the release gates; the browser tests of the setup in
the current Chrome and Firefox. All passed.

**Before that merge:** all tests of the workspace, and the browser tests of this story in the previous Chrome and Firefox too. Eleven
mutations of the checks and of the notices in the Core were each found by a test.
One test failed there, `the_encoding_is_the_documented_layout` of `vilicus-crypto`, which this story does not touch: it looks for line ends
that a checkout on Windows does not have, and passes with them.

**What did not run:** the mutations on the merged code, with those for what changed since; the other browser tests and the whole tests of
the workspace on the merged code; the gates in the VM; the rustdoc form of the fuzz coverage, which needs the nightly toolchain. No test
holds the notice for an account whose keys were written and that is stored only later (`settle_enrollment`).
