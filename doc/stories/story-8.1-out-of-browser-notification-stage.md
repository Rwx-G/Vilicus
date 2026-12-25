---
title: 'Out-of-browser notification stage'
epic: 8
story: 1
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-56, AD-32, D47, D75, D105, I11, FR-110, NFR-2, UX-DR4, E13, D118, D135, DC-81, D181]
---

# Story 8.1: Out-of-browser notification stage

As an adult,
I want security alerts pushed to a destination that does not depend on an open browser, without content,
So that I learn of recoveries, additions and new ways in even when the app is closed, and the push server learns only a generic text and the delivery timing (D118, D135).

**Acceptance Criteria:**

**AC1 (FR-56, AD-32, NFR-2)**
**Given** a member or instance admin destination on an ntfy-style push server
**When** the Core sends an alert through the egress proxy
**Then** the payload names no alert kind and carries one generic text per severity from a static template, with no title, sender, amount or model text
**And** a topic on a public server uses an access token or a random name of at least 128 bits
**And** on any server the payload is that generic text plus an opaque reference that redeems nothing, and never carries a one-time token, because an ntfy-type server stores and serves the body without end-to-end encryption and the ntfy Android app also writes it to logcat and its database (D135; Story 1.13, findings 5 and 6); payload encryption (RFC 8291) waits until a Vilicus app is the UnifiedPush receiver

**AC2 (AD-32, FR-110)**
**Given** the Core alert queue holding alerts raised earlier
**When** the stage runs
**Then** it delivers each alert to its recipients from static French and English templates parameterized only by Core-resolved values
**And** each alert is also listed in the member web with its kind when the member opens it

**AC3 (D75, AD-32, D135)**
**Given** an alert with its one-time acknowledgement token of 128 random bits
**When** the member opens the alert in a signed-in Vilicus client on a device they control
**Then** the token is shown and redeemed there, never in the push payload; the Core redeems it once, a second redemption is refused and redemption attempts are rate limited, so acknowledging an alert needs a signed-in Vilicus client (D135)

**AC4 (D105, FR-56, D135)**
**Given** a destination to confirm
**When** the Core sends a test notification and its receipt is confirmed by the check the decision task below settles
**Then** the destination is recorded as working, and this flow is callable by enrollment, re-enrollment and bootstrap

**AC5 (FR-56, E13)**
**Given** a delivery failure
**When** the push server is unreachable or rejects the call
**Then** the failure is stored and shown in the primary channel and made available to `vilicus status`
**And** if E13 took its fallback, each destination can hold a second push distributor within the same webhook transport, tried when the first fails; polling is never the only path

**AC6 (I11)**
**Given** the cap of 10 system notifications per member per hour
**When** it is exceeded
**Then** an instance admin alert is raised and an audit entry is written

**AC7 (D105, UX-DR4)**
**Given** an adult who has had no working destination for 24 hours
**When** any page loads
**Then** a blocking banner is shown
**And** the waits of FR-8 and FR-14 are marked to run to their maximum until a destination is confirmed again by the test notification flow of AC4

**AC8 (FR-56)**
**Given** an alert of one of the kinds of FR-56 that add a way in or widen access
**When** it is shown in a Vilicus client
**Then** it states how many passkeys and paired devices the member now has

**AC9 (D135, E13)**
**Given** a push server destination
**When** a test of the stage reads back every message the server stored for the topic (as `push-delivery audit-cache` of `spikes/push-delivery/` does)
**Then** every stored message is exactly the generic text and one opaque reference, with no field beyond id, times, event, topic and body, and the count matches the alerts published
**And** the publish request sets no title, tags, priority, click URL, icon, actions or attachment (Story 1.13, "Payload and acknowledgement").

**AC10 (FR-110, D181)**
**Given** a recipient who chose a language (Stories 9.1 and 9.9)
**When** the Core writes a notification to them, or lists an alert
**Then** it is in that language, whatever their device or the server has
**And** the French one says *tu* and makes no word agree with the reader, as the texts of the client do (`web/README.md`)

**Decision tasks:**
- [x] Settled by the owner on 2026-12-25 (D188, point 9): the member types the reference of the notification in their signed-in client. The question was: settle how the test notification of D105 proves receipt now that the push payload carries no token (D135): `doc/research-notes.md` section 4 holds it as **open**, to be settled before this story is built; the candidate it names is confirming the payload's opaque reference in the member's signed-in client, which alone acknowledges nothing (gate E13-2). AC4 and every enrollment, re-enrollment, recovery and destination-change story that requires a confirmed test notification (8.4, 9.1, 9.2, 9.5, 9.9, 9.12, 9.14) use the check settled here.

**Dependencies:**
- Story 5.2 (Core alert queue)
- Story 5.5 (egress proxy)
- Story 6.2 (audit append path)
- Story 7.4 (catalogs)
- Story 7.7 (signed requests for the member web)
- Story 1.13 (E13 tooling and D135; its 7-day household measurement, still to run, decides AC5's fallback, gate E13-1)

**References:**
- `doc/prd.md` FR-56, FR-110, DC-81
- `doc/architecture-spine.md` AD-32
- `doc/architecture.md` section 13.4
- `doc/capability-matrix.md` section 11
- `doc/ai-safety.md` I11
- `doc/decisions.md` D47, D75, D105, D118, D135, D181
- `doc/research-notes.md` E13, section 4
- `spikes/push-delivery/` (`RUNBOOK.md`, `android/README.md`)
- `doc/qa/gates/1.13-e13-push-delivery-reliability.yml` (E13-1 to E13-4)

## Implementation Notes

**The stage** is `crates/vilicus-core/src/push/`, started with the other tasks of the Core. `limits.rs` says when a push may go, `text.rs` what it says, `ntfy.rs` what is written to a server and what its answer means, `server.rs` brings it there over TLS through the egress proxy, `receipt.rs` has the tests of destinations, and `mod.rs` the plan over the alert queue and the task that carries it out. Where to push, when it was done and since when a destination fails are in three tables of `core.db`, of which the MAC of that file covers the destinations. The decisions are in D188.

**A push and a crash.** `begin` commits the alerts a push tells of and its place under the limits, then the text is sent, then `finish` commits what became of it. A Core that ends in between leaves the alerts as being sent; the start of the next one makes them interrupted (Story 5.2), and they are pushed again. The end of a push is written for as long as it takes, since until then its alerts would be sent to nobody.

**The clocks.** The limits are on the wall clock, since they have to outlast a restart, and a push of the future counts for nothing. The waits after a failure, and the time of a test, are on the monotonic one.

**What the proxy lets through.** The Core gives the proxy the servers of the destinations there are and of those that are tested, and waits until the proxy has them, for 5 seconds at most. A destination that the proxy would not take is left out, since it refuses all of its rules for one.

**No answer.** A push whose answer did not come may have been shown. `core.db` counts them for each alert and recipient, a crash in the middle of a push included: after three the alert waits an hour for the next one. While the pushes to a recipient fail, what the limits hold back is not told as a flood; the state of the destination says what is wrong.

**The log.** The errors of rustls have names of the certificate in them, which the server chose, and the one that was expected. What is said of a failure is one of a closed set of sentences.

**Two alerts of other stories.** A missing directory for the socket of the Gateway raises an alert to the instance admin and no longer a line in the journal alone. `Alerts::certificate_expiring` raises the one of Story 8.3 (its AC4), to the instance admin and every adult, one cause for each certificate. Once what they are about is over, `Alerts::end` has them say so in the list, with the time; they stay, and whoever was not told yet still is. What was said last holds, an end or a new raise, whatever `core.db` has by then.

## Deviations

- *AC2, "delivers each alert".* One push stands for all that waits for its recipient (D188, point 1).
- *AC2, "every adult".* Until there is a list of members, those who have a passkey (D188, point 5).
- *AC6, "when it is exceeded".* The cap of ten is never reached: the limits below it hold back first, and that raises the alert and the entry.
- *AC9, "a test of the stage reads back".* The test of the crate compares the request byte by byte. What a server stores of it was read back by hand, from ntfy 2.31.0 (Result).

## Open points

- **No page and no command sets a destination yet**, so no household gets a push before Stories 8.4 and 9.1. They use `Stage::test` and `Stage::confirm`, and have to keep the stage that `process.rs` starts for their service.
- **What the client shows**, each in the story where a member first needs it: the list of alerts, with how many times each was raised, the number of passkeys and devices, in the language of the member (AC2, AC8, AC10): Story 9.1. The page that acknowledges an alert (AC3): Story 9.13. The banner (AC7): Story 9.9, and the waits at their maximum in Stories 9.6, 9.11 and 9.13. The state of the destinations in `vilicus status` (AC5): Story 11.1.
- **The shipped Core, the shipped proxy and a real server together** were not run: nothing sets a destination in the package. The first story that does needs a gate for it.
- **A member without a passkey for a moment** loses what waits for them. Nothing in the code removes a passkey yet; Stories 9.12 and 9.14 have a criterion for it.
- **Two tests at once** that name one server as private and as public exclude each other until one ends: the private one is let through. What somebody has confirmed is never touched. Story 11.7 takes the range out of a destination, and this with it.
- **`Alerts::end` for the certificate** is called by nobody yet: Story 8.3 raises `certificate_expiring`, and has to end it with `Over::Certificates` once it has a certificate that ends later. The socket of the Gateway does both.
- **What is left of an access token in memory** is said in D188, point 4.
- **E13 on real phones** was not run. The second destination (AC5) is built; whether a household needs one is what that measure says.

## Result

| Criterion | Result | Test that can fail |
|---|---|---|
| AC1 | **Pass** | `a_push_says_nothing_of_its_alert`, `a_push_sets_nothing_beside_its_text`, `every_push_to_a_destination_has_one_length`, `a_destination_is_checked`, `a_push_goes_to_a_server_with_a_certificate_the_host_trusts` |
| AC2, delivery | **Pass** | `one_push_tells_of_all_that_waits_for_its_recipient`, `an_alert_waits_for_somebody_and_for_a_destination`, `an_alert_raised_again_is_for_the_adults_there_are_then` |
| AC2, the list | **Partly**: what the Core gives; the page is of Story 9.1 | `a_member_sees_their_alerts_and_their_ways_in` |
| AC3 | **Partly**: the tokens; the page is of Story 9.13 | `a_token_is_good_once_and_for_its_member_alone`, `the_wrong_tokens_a_member_gives_back_are_counted` |
| AC4 | **Pass** in the Core | `a_destination_is_kept_once_its_test_was_seen`, `a_test_ends_after_its_time`, `a_test_ends_after_too_many_wrong_references`, `a_new_test_ends_the_one_before`, `a_test_that_fails_late_does_not_end_the_next_one` |
| AC5 | **Partly**: failures are stored and can be asked for, and the second destination is tried; nothing shows them yet | `a_push_that_fails_is_sent_again`, `a_push_that_the_second_destination_took_arrived`, `a_server_that_is_down_is_tried_again` |
| AC6 | **Pass** | `a_flood_never_passes_the_cap_in_any_hour`, `what_the_cap_holds_is_told_and_recorded_once` |
| AC7 | **Partly**: whether it has been a day; the banner is of Story 9.9 | `a_day_without_a_working_destination_is_too_long`, `the_state_of_each_destination_is_told` |
| AC8 | **Partly**: the numbers; the page is of Story 9.1 | `a_member_sees_their_alerts_and_their_ways_in` |
| AC9 | **Pass**, the reading back by hand | `a_push_sets_nothing_beside_its_text` |
| AC10 | **Partly**: each destination has its language; Stories 9.1 and 9.9 set it | `a_body_is_the_text_of_its_severity_and_a_reference` |

AC9 by hand, on 2026-12-25, before the spaces that give each request one length: the request of the test, sent to ntfy 2.31.0 (the image of `spikes/push-delivery/compose/`) with each of the two French texts. Two messages were stored, with `id`, `time`, `expires`, `event`, `topic` and `message` and no other field, the last one the text and its reference.

What goes wrong, beside the criteria: a flood (`a_flood_does_not_hide_an_alert_about_security`, `a_flood_of_one_cause_does_not_keep_out_another`), a clock that jumps (`a_clock_that_jumps_holds_nothing_back`), a server that hangs and a restart in the middle (`a_server_that_hangs_holds_back_its_recipient_alone`), an alert raised without end (`an_alert_raised_again_is_pushed_once_an_hour`), a server that never answers (`an_alert_without_an_answer_is_not_sent_without_end`, `a_push_that_a_crash_ended_counts_as_one_without_an_answer`), a failure in the log (`a_failure_is_said_once_and_says_no_place`, `a_failure_says_what_is_wrong`), a destination that is changed during a push (`a_destination_set_during_a_push_is_not_what_failed`), a server that is not the one that is meant (`a_server_without_the_right_certificate_is_told_nothing`), one that says nothing (`each_wait_has_an_end`) or too much (`what_a_server_says_is_bounded`, `too_long_an_answer_is_not_waited_for`), what is over (`an_alert_whose_cause_is_over_says_so`, `what_is_over_is_stored_with_the_alerts`, `what_was_said_last_of_an_alert_holds`), a `core.db` that cannot be written as a push ends (`the_end_of_a_push_is_stored_once_it_can_be`), a second alert during a push (`one_push_at_a_time_goes_to_a_recipient`), the wait after a failure (`a_push_waits_after_a_failure_and_not_for_a_new_destination`), a test that names the server of others otherwise (`a_test_does_not_cut_off_the_server_of_others`), a destination that is confirmed as the proxy is told of them (`a_destination_that_is_confirmed_stays_allowed`), a proxy that refuses (`a_proxy_that_refuses_or_speaks_otherwise_opens_nothing`) or is not the right one (`a_proxy_that_is_not_the_one_of_its_directory_is_told_nothing`).
