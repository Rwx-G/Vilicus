---
title: 'Server-sent change stream'
epic: 7
story: 8
status: review
author: Rwx-G
created: 2026-10-16
implements: [AD-56, AD-19, FR-50, UX-DR7, D187]
---

# Story 7.8: Server-sent change stream

As a member,
I want my screens to refresh when something changes,
So that I see pending requests and alerts without reloading, while no data travels outside signed requests.

**Acceptance Criteria:**

**AC1 (AD-56, FR-50)**
**Given** a paired browser with a web session
**When** the client opens the change stream with a signed request
**Then** the Gateway serves one server-sent event stream for that session
**And** the headers of that answer come at once, since the next request of the session waits for them (D184)

**AC2 (AD-56, UX-DR7)**
**Given** a change in data the member may read
**When** it is announced on the stream
**Then** the notice carries only ids and versions
**And** the client re-reads the data through signed requests

**AC3 (AD-56, UX-DR7)**
**Given** the stream is unavailable
**When** the client detects it
**Then** it polls every 30 seconds until the stream comes back
**And** neither a poll nor the open stream counts as activity, so a session nobody uses ends after 15 minutes (D90, D184)
**And** a read that the client makes by itself after a notice is told apart from one the member asks for, by a mark in the signed path or by a route of its own (D184, point 6)
**And** a logout, an end of the session, a passkey that falls due or a removed device ends the open stream
**And** the tabs of a browser share one stream, since a browser opens about six connections to a host over HTTP/1.1
**And** the stream has its own limits in the Gateway, whose connections, places and answers are bounded for short requests, and a sign of life with `X-Accel-Buffering: no` for a reverse proxy

**AC4 (AD-19, AD-56)**
**Given** the production CSP
**When** `connect-src` is inspected
**Then** the change stream is its only entry besides the client API

**Dependencies:**
- Story 7.7 (signed requests)

**References:**
- `doc/architecture-spine.md` AD-56, AD-19
- `doc/prd.md` FR-50
- `doc/architecture.md` section 6

## Decision

D187, **Proposed**: one stream for each session, which is no use of it; a mark in the signed path for what a page asks by itself; the ids and versions of AD-56, with rights looked at as a notice is told; one question between the Gateway and the Core; places of its own; one stream for the tabs of a browser. New risks R138 to R143, new threats T142 to T147.

## Deviations

- **Nothing in the product announces a change yet.** No module has a route, so AC2 is proven with the testbed: its Core announces a record, and a page of the tests reads again when it hears of it. The first story that shows such data on the product is 10.6 (the list of pending requests), and it proves AC2 there. Story 9.3 comes before it with the time that a member stays unlocked, which is no record of a module.
- **Nobody signs in to an installed instance yet** (Stories 7.6 and 7.7), so the browser tests have members of the testbed.
- **The version is that of the notice, and not of the record.** It counts the changes of one stream, so that it does not tell how much others do (D187, point 3).
- **The policy did not change.** `connect-src 'self'` covers the client API and the stream, which are of one origin.
- **What a page does with a change** is written down in `web/README.md` for the stories with pages. The shell alone listens now: it sees that the session ended, in another tab too.

## Result

The tests of the Core are in `crates/vilicus-core/src/passkeys/access/tests/streams.rs`, those of the Gateway in `crates/vilicus-gateway/src/server/tests/streams.rs` and `src/changes/tests.rs`, those in browsers in `web/browser/passkeys.test.mjs`.

| Criterion | Status | Evidence |
|---|---|---|
| AC1 | **Pass** | `a_stream_says_what_the_core_says_until_it_is_over` (the head and the first event come at once), `streams_have_so_many_places`, `a_passkey_leaves_the_stream_as_it_is`; "the tabs of a browser share one stream, and read again what changed" |
| AC2 | **Pass** in the testbed (Deviations) | `a_change_is_told_to_who_may_read_it`, `a_right_that_is_lost_is_told_nothing_more`, `what_the_gateway_had_is_not_told_again_and_what_it_had_not_is`, `too_many_changes_are_everything`; the same test in browsers |
| AC3 | **Pass** | Polls: `web/test/changes.test.mjs`, whose clock the test moves, for each time of the client; "without a stream a page reads every 30 seconds, until there is one" in browsers. No activity: `what_a_page_asks_by_itself_is_no_use_of_the_session`, `the_mark_is_signed`, `a_read_that_a_page_makes_by_itself_reaches_the_core_as_one`, `a_signed_request_is_read_as_its_route_makes_it`. Ends: `a_stream_ends_with_its_session`, `a_stream_ends_when_the_time_of_its_session_does`, `the_first_end_of_several_is_told_as_it_comes`; "the end of a session ends its stream, and every tab says so". Hidden and closed tabs: "a page that nobody sees has no stream, and reads everything once it is seen". Limits: `streams_take_no_place_of_a_request`, `the_question_about_the_streams_has_its_places`, `a_client_that_takes_nothing_loses_its_stream_and_no_other_does`, `a_stream_gives_signs_of_life_and_ends_with_its_connection` |
| AC4 | **Pass** | The policy as served is held by the tests of `crates/vilicus-gateway/src/pages/tests.rs`, and in browsers by `web/browser/client.test.mjs` |

**Proven by the testbed alone:** AC2, since nothing in the product announces a change. In the browser tests of AC1 and AC3 the members and their devices are of the testbed too, since no route of the product makes either; the Gateway, the client and the code of the Core are those that ship. AC4 needs no Core.

Between the Core and the Gateway: `a_core_that_leaves_ends_every_stream`, `a_stream_is_asked_about_as_it_opens`, `the_next_question_ends_the_one_that_waits`, `a_question_holds_nobody_up`.

The branch begins with what the third round of the review of Story 7.7 asked for: a browser uses the new id of its session right after each passkey, an answer has longer than the Gateway waits for the Core, and R18, R120 and R121.

The review of this story found nothing High or Medium. Its Lows:

| Finding | What was done | Evidence |
|---|---|---|
| L1: a proxy that ends answers early had a page read every few seconds | A stream that ends soon again counts as none | "streams that end soon have a page read every 30 seconds, and one that lasts ends that" |
| L2: an opening without a head held the turn of the member's requests, 10 seconds out of 30 | 5 seconds, and no other opening for 5 minutes | "after an opening without a head there is no other for minutes, and the readings go on"; "a stream without a head, and an id that does not come, hold nobody up for long" |
| L3: the times of the client and the guards of the shell had no test | They have | `web/test/changes.test.mjs`; "what a page reads by itself takes nothing from the screen that is still so" |
| L4: a browser test counted against the host | The times are tested with a clock that the test moves, and the browser test counts readings alone | the same |

**Gates** on `bf1998da`, which has the epic at `6ed7515d`, from an LF export in the pinned Rust image: format, clippy, build, the tests of the workspace (2222 passed, 8 ignored), the CI unit tests, and the checks of the workspace, the supply chain (with `--vendor`), the packaging, SQLCipher, the wording on hpke, the units, the release gates and the web client. The commit after it changes this file alone.

**Browsers,** Chrome 159.0.8154.112 and 158.0.8127.107, Firefox 162.0.2 and 161.0.1: the client's tests (216), those of the passkeys and the sessions (108) and the check of what reaches the outside (203) pass.

**Mutations:** 33 in Rust. Five survived at first, and each got its test or a sharper one: a stream that is asked about, the first of several ends, the end of a connection, the question among the requests of clients, and the mark on a route without a session. 20 of the times and the order in the client, against `web/test/changes.test.mjs`; two survived at first, and none does now. 4 in the bundle as browsers load it, in the current Chrome and Firefox: each of the two guards of what the shell shows, and the limits of an opening and of a new id. None survives.

**Under load:** the tests of the passkeys, with those of the streams, and those of the streams and the connection to the Core in the Gateway pass 100 times out of 100, eight at once, and so does `web/test/changes.test.mjs`. The three browser tests that the review led to, new or changed, pass 25 times in each of the four browsers. All the browser tests of this story passed 8 times in each.

**Fuzzing:** the coverage passes, and `client_json` and `closed_types` ran 240 seconds each without a finding.

**In the VM:** on Debian 13, the gates `package-executables-start`, `package-core-ready-and-stopped`, `package-gateway`, `testbed-executables-start` and `testbed-socket-peers` pass.

**Not run:** a real nginx or Caddy before the stream; a real phone that sleeps or a tab that a browser froze (hidden pages are simulated); a session that idles for 15 minutes in a browser (the Core's tests have it); Android and Safari; the other release gates in the VM; the jobs on GitHub's runners, since nothing was pushed.
