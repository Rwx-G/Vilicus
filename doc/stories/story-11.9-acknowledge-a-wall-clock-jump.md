---
title: 'Acknowledge a wall-clock jump'
epic: 11
story: 9
status: draft
author: Rwx-G
created: 2026-10-16
implements: [AD-30, D165, D169, FR-50]
---

# Story 11.9: Acknowledge a wall-clock jump

As an adult,
I want to acknowledge a detected wall-clock jump,
So that suspended security delays resume only after a human has seen the jump.

**Acceptance Criteria:**

**AC1 (AD-30)**
**Given** a pending member addition delay and a recovery wait, and a wall-clock jump of several hours detected against the monotonic clock
**When** the Core detects it
**Then** completion of every pending security delay is suspended; expiries still end (Story 5.2)
**And** every adult is alerted and the member web shows the pending acknowledgement

**AC2 (AD-30, FR-50)**
**Given** a suspended state
**When** an adult acknowledges in the member web with a step-up bound to that acknowledgement
**Then** the suspension the page showed, and no other, nor once the clocks came in doubt again (D169), is acknowledged by that adult, and the security delays resume, each completing only once its whole duration of uptime has accumulated since it started (Story 5.2)
**And** every adult is notified and an audit entry records the acknowledgement

**AC3 (AD-30)**
**Given** no suspension lasts, as after a jump with no security delay pending (D165)
**When** an acknowledgement is requested
**Then** it is refused

**Decision tasks:**
- [x] Settled by FR-50: an adult acknowledges in the member web with a step-up bound to the acknowledgement, every adult notified, audited.

**Dependencies:**
- Story 5.2 (durable deadlines and clock-jump detection)
- Story 7.6 (action-bound step-up)
- Story 8.1 (out-of-browser notification stage)

**References:**
- `doc/architecture-spine.md` AD-30
- `doc/architecture.md` section 17 (host clock wrong or jumps)
- `doc/decisions.md` D165. The wait of actions on safety-relevant devices after any jump (D59) has a state and an acknowledgement of its own, which this story does not build
- `doc/prd.md` FR-50
