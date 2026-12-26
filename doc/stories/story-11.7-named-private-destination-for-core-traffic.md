---
title: 'Named private destination for Core traffic'
epic: 11
story: 7
status: done
author: Rwx-G
created: 2026-10-16
implements: [FR-56, FR-50, D105, AD-16, I4, D133]
---

# Story 11.7: Named private destination for Core traffic

As an instance admin,
I want to name a private host and port that Core-originated traffic may reach,
So that a push server, backup target or audit sink on the household's network works while everything else stays blocked from internal addresses.

**Acceptance Criteria:**

**AC1 (FR-56, D105, FR-50, D133)**
**Given** the instance admin web
**When** the instance admin names the host `push.home.arpa`, the port 8443 and the private range `10.0.0.0/24` its addresses must fall in, and approves with a step-up bound to that action
**Then** the destination is stored with its host, port and range, and pushed to the egress proxy's control socket
**And** every adult receives an out-of-browser alert and an audit entry is written
**And** the host is a DNS name, since the proxy refuses an IP literal as a CONNECT target (Story 5.5 AC7), and a range outside RFC 1918 or unique local space is refused when it is named (D133)

**AC2 (AD-16, D105)**
**Given** a named private destination
**When** the Core or the backup caller opens a `CONNECT` to it
**Then** the egress proxy allows it

**AC3 (I4, AD-16)**
**Given** the same destination
**When** an AI process double or a plugin double requests a `CONNECT` to it
**Then** the egress proxy refuses it and the refusal is audited

**AC4 (AD-16)**
**Given** a private address that was not named
**When** the Core requests a connection to it
**Then** the egress proxy refuses it

**AC5 (D133, AD-16)**
**Given** a named destination whose name resolves, at connect time, to an address outside its recorded range, or to a mix of in-range and other addresses
**When** the Core requests a connection to it
**Then** the egress proxy refuses it, so a rebinding name cannot redirect the Core's exception to another private host (Story 1.12, finding 7); a destination whose address moves outside its range must be named again

**Dependencies:**
- Story 5.5 (egress proxy)
- Story 8.1 (out-of-browser notification stage)
- Story 7.6 (action-bound step-up)

**References:**
- `doc/prd.md` FR-56, FR-50
- `doc/architecture-spine.md` AD-16
- `doc/ai-safety.md` I4
- `doc/decisions.md` D105, D133, D188, D189

## Implementation Notes

**The list** is `crates/vilicus-core/src/private_destinations.rs` over two tables of `core.db`, both under its MAC: the private destinations, and the account of the instance admin, which the first passkey of the instance sets. A push destination has no range any more: it is private when its host and port are in the list. The decisions are in D189.

**Two actions with a step-up**, `instance.name_private_destination` and `instance.remove_private_destination`, on what Story 7.6 built, so the confirmation is bound to the bytes of the host, the port and the range, and its audit entry is written as for every other. What the action changes and the alert to the adults are one transaction. The refusals come before the passkey is asked for, and once more in that transaction. The audit entry has the host, the port and the range in a field of its own (`AuditDestination`), which the Core reads from the signed bytes and which no other action has.

**The alerts to the adults** go to the instance admin while there is no adult, all of them and not those of this story alone. The first adults get those that are not over by then. The list of the account of the instance admin has what is for the instance admin (`alerts_of`).

**The proxy** already knew private destinations (Story 5.5). It now notes whom it refused and why, for the Core to ask (`EgressRequest::Refusals`). Requests that are wrong in themselves are no refusals in that sense.

**The page** is `<vilicus-private-destinations>` in `web/src/private-destinations.ts`: the list, a form, and the two confirmations, which show the parts of what is signed. No address of the client leads to it yet (Open points).

**For Story 8.4**, `Access::recipient` says whose destination an account sets, and `Access::destinations` leads to the test and the receipt of the stage, which runs after the sockets listen (`a_destination_is_given_by_whoever_serves_a_member`). `process.rs` joins the two; no test covers that line yet.

## Deviations

- *AC1, "pushed to the egress proxy's control socket".* At the next look of the push stage, which is within 5 seconds, and not before the answer to the instance admin (D189, point 5).
- *AC1, "every adult receives an out-of-browser alert".* The push says that there is an alert, and the alert in the client says which destination (D188). Until there is a list of members, the adults are the members who have a passkey, the instance admin not among them (D189, point 2).
- *AC2, "the backup caller".* The proxy lets it through, by the test of Story 5.5. Nothing in the Core sends a backup yet.
- *AC3, "the refusal is audited".* The entry has who was refused and why, and not where to; it comes within 30 seconds, one an hour for each caller and reason (D189, point 6).
- *Removal* is in no criterion. Without it a mistake would stay, so it is there, with the same step-up and the same alert.

## Open points

- **Nobody can open the page in the shipped product**, since nobody can sign in before Story 8.4. What the browser does is proved with the testbed: its own page shows the element to an account that the testbed makes the instance admin. Story 8.4 gives it an address, and has the step of the setup that names a server at home (D189, point 7).
- **The shipped Core, the shipped proxy and a private server together** were not run, for the same reason. The gate that Story 8.4 needs for the first destination covers this too.
- **The list of alerts** that shows which destination it was is of Story 9.1. Until then the alert is stored and pushed, and no page shows it.
- **Without a push destination of their own**, an adult gets no push: the alert waits for them (Story 9.1).

## Result

| Criterion | Result | Test that can fail |
|---|---|---|
| AC1, named with a step-up | **Pass** in the Core and in the browsers of the testbed; no page of the product leads there | `a_private_destination_is_named_with_a_step_up`, `a_confirmation_is_for_the_destination_that_was_shown`, `private_destinations_are_for_the_instance_admin_alone`, `what_was_confirmed_is_looked_at_again`, the browser test "Story 11.7, AC1" |
| AC1, given to the proxy | **Pass** | `what_is_named_is_let_through`, `the_core_reaches_the_servers_of_its_destinations` |
| AC1, alert and audit entry | **Pass** | `a_private_destination_is_named_with_a_step_up`, `a_destination_named_again_is_another_alert`, `the_instance_admin_is_no_adult`, `the_instance_admin_stands_in_for_the_first_adults` |
| AC1, what is refused | **Pass** | `what_cannot_be_reached_is_not_named`, `a_range_is_one_of_a_private_network_in_its_one_text` |
| AC2 | **Pass** at the proxy | `a_named_private_destination_is_reached_in_its_range_by_the_core_and_the_backup_caller` |
| AC3 | **Pass** | `a_named_private_destination_is_no_way_for_others_and_the_core_is_told`, `whom_the_proxy_refuses_is_in_the_audit_log`, `a_refusal_is_recorded_again_after_an_hour` |
| AC4 | **Pass** | `a_named_private_destination_is_no_way_for_others_and_the_core_is_told`, `a_name_with_an_internal_address_is_refused` |
| AC5 | **Pass** | `a_named_private_destination_is_no_way_for_others_and_the_core_is_told`, `a_name_that_rebinds_reaches_nothing_internal` |

Beside the criteria: a removal (`a_private_destination_is_taken_back_with_a_step_up`), the bound of the list (`there_are_so_many_private_destinations`), who the instance admin is (`the_first_passkey_makes_the_instance_admin`, `the_instance_has_one_administrator`), one range for each destination (`a_private_destination_has_one_range`).
