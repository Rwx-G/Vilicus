---
title: 'Server-sent change stream'
epic: 7
story: 8
status: draft
author: Rwx-G
created: 2026-10-16
implements: [AD-56, AD-19, FR-50, UX-DR7]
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
