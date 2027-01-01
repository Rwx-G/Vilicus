---
title: 'Remote audit sink'
epic: 11
story: 6
status: done
author: Rwx-G
created: 2026-10-16
implements: [FR-32, FR-50, FR-56, AD-17, D40, D106, DC-7, DC-61]
---

# Story 11.6: Remote audit sink

As an instance admin,
I want to configure a remote sink that receives the audit head hash on a fixed timer,
So that tampering by root on the host is detected for every entry older than the last head hash sent.

**Acceptance Criteria:**

**AC1 (FR-32, FR-50, FR-56)**
**Given** the instance admin web
**When** the instance admin sets a sink URL such as `https://sink.example.com/vilicus` and approves with a step-up bound to that configuration
**Then** the sink is stored as Core metadata and every adult is notified on the out-of-browser notification channel
**And** an audit entry records the change

**AC2 (FR-32, AD-17, D106)**
**Given** a configured sink
**When** 15 minutes pass (spine assumption) or the Core shuts down
**Then** the Core sends through the egress proxy an HTTPS POST of a CBOR record carrying the head hash, its sequence number, the latest backup sequence number and the latest manifest hash
**And** it sends on schedule whether or not anything was audited, never per audited event

**AC3 (FR-32, D40)**
**Given** a configured sink and root rewriting an audit entry older than the last head hash sent
**When** `vilicus audit verify` runs against the head hashes recorded by the test sink
**Then** the tampering is detected

**AC4 (FR-32)**
**Given** an unreachable sink
**When** deliveries fail
**Then** head hashes are queued and retried
**And** past the retry limit every adult is alerted

**AC5 (FR-32)**
**Given** a configured sink
**When** a member opens the audit view
**Then** the current head hash is shown for information only

**Dependencies:**
- Story 6.4 (audit verify)
- Story 8.1 (out-of-browser notification stage)
- Story 7.6 (action-bound step-up)
- Story 11.7 (private destinations), for a sink on the household's network

**References:**
- `doc/prd.md` FR-32, FR-50
- `doc/architecture-spine.md` AD-17, AD-31
- `doc/architecture.md` sections 14, 17
- `doc/decisions.md` D40, D106, D192

## Implementation Notes

**What is sent, by whom and when**, what the comparison rests on and what each choice gives up are in D192.

**The record** is `vilicus-proto`'s `audit_sink` module alone: the clear part, and the sealed note, which has one length for every value. `vilicus-crypto` seals it under a key of its own label, which is derived when the instance key is.

**The sender** is `audit_sink/sender.rs`. It reads the sink that is set, asks the egress proxy for that one destination, and posts through `https.rs`, which is made for one request and reads one status. The push stage keeps its own way. The last record is `Execution::do_last`: after all other work of the stop, within a time of its own.

**`vilicus audit compare-sink`** is `crates/vilicus/src/cli/audit_sink.rs`. The Core opens the records on its admin socket, the audit writer says which places its log has on its own, and neither reads the file. `Trace` looks at how the records follow each other: what a host and a sink that always run do not leave behind has words and a status of their own.

**The page** is `<vilicus-audit-sink>` in `web/src/audit-sink.ts`. Its address is `/audit-sink`, and that of the page of Story 11.7 is `/private-destinations`. The home page of an instance admin leads to both once the setup is done. `web/src/shell.ts` shows them to nobody else: another member gets "Page not found", and whoever is not signed in or not confirmed by root gets what the home page would say. The Core refuses them all the same.

**The receiver** is `packaging/examples/audit-sink.py`, tested by `ci/test_audit_sink_example.py`. The guide of the operator is in `packaging/README.md`.

## Deviations

- *AC2, "carrying the head hash, its sequence number".* Both are sealed: a number in clear tells the sink how much was audited in each quarter of an hour, which the criterion wants to keep from it (D192, point 1). FR-32, AD-17 and section 14 of the architecture document are changed with it.
- *AC3, "`vilicus audit verify` runs against the head hashes".* It is a command of its own, `vilicus audit compare-sink`, which checks the chain first and then the places (D192, point 6).
- *AC4, "head hashes are queued".* None is: the newest end covers all that is before it. What this gives up is in D192, point 3.
- *AC5* goes to Story 11.10, which makes the audit view of the members.
- *Removal* is in no criterion. It is there with the same step-up and the same alert.

## Open points

- **The pages open once the whole setup is done**, not between its steps. The step on the alerts has the private destinations in it (Story 8.4).
- **The client knows the instance admin by the step of the setup** that the session names. Once Story 9.1 adds members and that step ends, the session has to say it in another way.
- **The steps of the guide after a break-in with a TPM**, from a live image on the same machine, were not tried. Those without one were, once, between two guests of Debian 13. The users of the package had the same numbers in both, so that the files go to the users by name was not seen where it matters.
- **On a host without a TPM a changed machine id is the end of both keys** (R197). It came up in that trial and is older than this story. The guide says it where the instance is created; what to build against it is a story of its own under epic 12.
- **The number and the hash of the latest backup** are empty until there are backups (Epic 12).

## Review

| Finding | What changed | Test that can fail |
|---|---|---|
| M-1, holes are not told | The longest hole, steps back, places that are lost or stand still are told, under words and a status of their own | `what_a_host_that_runs_does_not_leave_needs_an_explanation`, `a_place_that_stays_the_same_for_long_needs_an_explanation`, `what_a_good_host_leaves_needs_no_explanation` |
| M-2, a step of the guide that nobody can follow | The guide says on which system the keys open, what cannot be done before there are backups, and what the suspect host can prove. The page speaks of no backup | None: it was not tried |
| L-1, the label in the documents | Corrected | None: a document |
| L-2, an entry for each request | One entry for a comparison; a line without the form of a record does not reach the Core; a file of 256 MiB at most | `the_records_of_the_sink_are_opened_for_root`, `a_long_file_is_compared_to_its_end`, `what_is_wrong_with_the_file_is_said`, `a_file_that_is_too_large_is_refused` |
| L-3, a difference is not kept | It is, since round 2 beside the last check (N-3) | `a_difference_with_the_audit_sink_is_kept_beside_the_check` |
| L-4, a private destination taken back stops the sink in silence | The alert names the sink | `a_server_taken_back_names_the_sink_that_is_on_it` |
| L-5, the receiver | Five seconds for a whole request; the path comes from a file | `test_a_slow_request_does_not_hold_the_next_one`, `test_a_file_without_a_path_is_refused` |
| L-6, the wiring at the stop | It has a test, and the Core waits for the last look at which sink there is | `the_last_record_goes_before_the_way_to_the_network_ends` |
| L-7, the bound in time | The later time is told too, with its condition | `a_log_that_was_rewritten_is_found` |
| L-8, a proxy that hangs | Its unit gives up after 15 seconds | `ci/vm/gates/egress_core.sh`, `ci/check_units.py` |
| Mutants that survived | A test for each but one: TLS 1.2 is not compiled in | `a_refusal_during_the_stop_is_not_recorded`, `the_alert_of_a_sink_ends_with_it`, `an_address_that_is_set_again_is_another_sink`, `the_last_record_goes_to_the_sink_of_the_stop` |

Round 2, at 471f6b9e:

| Finding | What changed | Test that can fail |
|---|---|---|
| N-1, the longest hole hides the others | Each hole, stay and step back is told with their number, up to a bound; the longest stay is always shown; the entries after the last place are counted, and a file that ends long before the log needs an explanation | `each_hole_is_told_up_to_a_bound`, `each_place_that_stands_still_is_told`, `each_step_back_is_told_up_to_a_bound`, `a_file_that_ends_long_before_the_log_needs_an_explanation` |
| N-2, without a TPM the keys need the machine id too | The guide has each step in its order, what the clean host is for, and that everything is in place before the first start | None in CI. Done once in two guests without a TPM: `compare-sink` ended with 0, and with 5 for a file with a hole. A start under another machine id closed both keys, and the copy of the two files opened them again |
| N-3, a check of the chain ends a difference | A difference is kept beside the check. A comparison that has the place again ends it, or root does | `a_check_of_the_chain_takes_no_difference_with_the_sink_back`, `a_difference_with_the_sink_ends_with_its_place`, `a_difference_with_the_sink_is_acknowledged_with_its_entry`, `an_earlier_difference_is_told_beside_a_file_that_holds`, `a_difference_with_the_sink_is_acknowledged_by_itself` |
| Found by the gate: the first record to a sink at home was refused | What is private comes into force with the sink | `the_first_record_goes_with_what_is_private_by_then`, `a_sink_and_what_is_private_come_into_force_at_once`, `ci/vm/gates/administrator.sh` |

## Result

| Criterion | Result | Test that can fail |
|---|---|---|
| AC1 | **Pass** in the Core, in the browsers and in the guest | `a_sink_is_set_with_a_step_up`, `a_confirmation_is_for_the_address_that_was_shown`, `a_sink_is_for_the_instance_admin_alone`, `a_sink_is_removed_with_a_step_up`, `the_address_of_a_sink_has_one_text`, `an_unconfirmed_administrator_sets_no_sink`, the browser test "Story 11.6, AC1", `web/browser/setup.test.mjs`, `ci/vm/gates/administrator.sh` |
| AC2, through the proxy | **Pass** | `ci/vm/gates/administrator.sh` with the shipped Core, proxy and receiver, `the_core_reaches_its_audit_sink_beside_the_rest`, `a_server_with_a_certificate_the_host_trusts_is_asked`, `a_record_goes_with_these_headers_alone` |
| AC2, the rhythm | **Pass** | `the_wait_grows_with_the_failures_up_to_the_rhythm`, `no_record_goes_before_it_is_due`, `records_go_also_when_nothing_happened_and_look_the_same` |
| AC2, at the stop | **Pass** | `ci/vm/gates/administrator.sh`, `the_last_record_goes_before_the_way_to_the_network_ends`, `the_last_record_has_the_end_of_the_log`, `the_last_record_goes_to_the_sink_of_the_stop`, `what_is_done_last_does_not_hold_the_end`, `a_stop_without_its_record_is_no_alert` |
| AC3 | **Pass**, in two parts: the log that was written again under its key, and the command | `a_log_rewritten_under_its_key_has_not_the_places_it_gave`, `a_log_that_was_rewritten_is_found`, `a_log_that_was_cut_is_found`, `another_log_is_found`, `what_a_host_that_runs_does_not_leave_needs_an_explanation`, `a_check_of_the_chain_takes_no_difference_with_the_sink_back` |
| AC4 | **Pass**, the newest end only | `a_sink_that_takes_nothing_for_a_day_is_told_once`, `a_failure_is_told_over_a_restart` |
| AC5 | In Story 11.10, AC4 | `the_head_hash_is_that_of_the_end_of_the_log`, `a_member_is_told_how_the_sink_does_and_not_where_it_is` |
