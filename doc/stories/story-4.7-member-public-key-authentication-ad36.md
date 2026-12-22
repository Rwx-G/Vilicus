---
title: 'Member public key authentication (AD-36)'
epic: 4
story: 7
status: review
author: Rwx-G
created: 2026-10-16
implements: [AD-36, D74, DC-40, FR-7, FR-8, T23, D119, D121, T68]
---

# Story 4.7: Member public key authentication (AD-36)

As an adult,
I want the household key wrapped only to a member public key the Core has authenticated,
So that someone who can write the data directory, or a compromised Gateway at enrollment, cannot receive the household key at the next adult unlock.

**Acceptance Criteria:**

**AC1 (AD-36, D74, FR-8)**
**Given** an unlocked authorizing adult and a new enrollment token at `member add`
**When** the Core prepares the enrollment
**Then** it derives the enrollment authentication key from the token with the label settled by Story 1.1 and stores it in `wrappers.db` wrapped under a key derived from the household key
**And** only a hash of the token, under a different label, is kept to check the token

**AC2 (AD-36, D74)**
**Given** a member completing enrollment with that token
**When** the Core generates the member key pair
**Then** it stores, next to the public key, a tag computed with the enrollment authentication key over the fields fixed by Story 1.1, then discards the token and the derived key

**AC3 (AD-36, T23)**
**Given** a pending public key and an adult unlock after the delay
**When** the Core verifies the tag and writes the permanent MAC under the household-key-derived key
**Then** only then is the household key wrapped to that public key, and every later wrap first checks the permanent MAC
**And** a tag or MAC that fails verification refuses the wrap and returns a typed alert for every adult

**AC4 (T23, AD-36)**
**Given** an attacker with write access to `wrappers.db` and no household key
**When** the test substitutes a member public key (with and without recomputing a tag under a guessed key)
**Then** the wrap is refused

**AC5 (FR-7, D74)**
**Given** the first member of a household
**When** the household key is created in the same ceremony as the member key pair
**Then** the Core writes the permanent MAC at once, as the first-member case settled by Story 1.1

**AC6 (D119, AD-36)**
**Given** the encodings fixed by D119 in `doc/key-management.md` section 2, with the byte layouts of `spikes/ad36-key-prototype/README.md`
**When** the Core's key code implements them
**Then** derivations are HKDF-SHA-256 with no salt; the token check hash has its own label `vilicus/v1/enroll-token-check/`; the enrollment key is wrapped with AES-256-GCM under a key and additional data that bind the member identifier and the HK version, so a wrap from another HK version is refused as stale, not as tampering; the MAC input is one canonical, length-prefixed concatenation of the member identifier and both public keys in their stored encoding; the HK wrap's HPKE `info` is `vilicus/v1/hk/wrap/` with the member identifier and the HK version, its additional data the permanent MAC; every stored value carries a version and an algorithm identifier
**And** member identifiers bound into the construction are the Core's binary 16-byte UUIDv7, never a display name, and known-answer tests pin the byte layouts against the README, as `readme_layouts.rs` of the spike does
**And** the refusals of the spike's I/O matrix hold on the product code, each the failing check of its own test: a substituted member or inbox public key, an edited tag or enrollment key wrap, a permanent MAC edited after the first wrap, a wrong or reused token.

**AC7 (D121, T68)**
**Given** a member enrolled after the first, whose HK wrap HPKE base mode does not authenticate (REVIEW.md F12)
**When** the enrollment reaches step 3, before the enrollment key is discarded
**Then** the Core derives `K_conf = HKDF(enrollment key, info = "vilicus/v1/hk/confirm-key/" || member_id)` and stores it wrapped under a key derived from the new member's DEK; at step 4, after unwrapping the enrollment key with HK, it writes next to the HK wrap the tag `HMAC(K_conf, "vilicus/v1/hk/confirm/" || member_id || hk_version || C(HK))`, `C(HK)` being an HKDF commitment to HK under its own label
**And** at the member's first unlock the Core opens the HPKE wrap, unwraps `K_conf` with the DEK and verifies the tag against `C(opened HK)` before HK is used; a mismatch is refused and alerted to every adult; once it verifies, the Core writes a commitment to HK and its version under a key derived from the member's DEK, erases `K_conf` and the tag, and at every later unlock refuses an opened HK that does not match the commitment, with an alert
**And** for the first member the commitment is written at once in the enrollment ceremony; HPKE stays in single-shot base mode (U10); a test in the shape of `spikes/hpke-review/tests/sender_substitution.rs` shows a disk writer that seals an HK' to the member and recomputes the permanent MAC under HK' refused at first receipt and at a later unlock.

**Decision tasks:**
- [ ] Settle how every remaining member confirms a new HK version after a rotation (PRD FR-9), which is a new first receipt that D121 does not cover (R55, T68): `doc/research-notes.md` section 4 holds it as **open**, to be decided before FR-9 code. Candidate: a signature by adults whose public keys are pinned under each member's DEK, as MLS does for GroupInfo (RFC 9420). FR-9 comes after V0.1, so this does not block this story; D119 already fixes that a rotation re-MACs every member under the new HK before any wrap under it and refuses pending enrollments made under the old version as stale.

**Dependencies:**
- Story 1.1 (the settled construction and encodings)
- Story 1.2 (sender substitution test, usage rule U10)
- Story 4.6 (household key and HPKE wrap)

**References:**
- `doc/architecture-spine.md` AD-36
- `doc/key-management.md` section 2 (construction, steps 1 to 5)
- `doc/decisions.md` D74, D119, D121
- `doc/threat-model.md` T23, T68
- `doc/architecture.md` section 20 (R55)
- `doc/prd.md` FR-7, FR-8
- `spikes/ad36-key-prototype/` (README byte layouts, `tests/`)
- `doc/qa/gates/1.1-key-prototype-ad36-public-key-authentication.yml` (AD36-2)

## Implementation Notes

**What was built**
- `crates/vilicus-crypto/src/member_auth.rs`: the construction of AD-36 and D121. Each step of an enrollment is one call that takes the stored values it checks and returns the ones to store, so no caller holds an enrollment authentication key: `HouseholdKey::prepare_enrollment`, `EnrollmentToken::redeem`, `HouseholdKey::admit`, the two confirmations, `MemberDek::commit_household_key`, and `FoundedHousehold::create` for the first member.
- The two types Story 4.6 left open are closed. `HouseholdKey::authenticate` is the only way to an `AuthenticatedRecipient`, once the permanent MAC verifies under the household key it borrows. An `UnconfirmedHouseholdKey` becomes a `HouseholdKey` through `confirm_first_receipt` or `confirm_commitment` alone. Both `assume_*` hooks are deleted, from the `testing` feature too, and a source test holds the file to those three ways.
- The derivations join the typed hierarchy of Story 4.3, each with a role of its own, its parent checked at compile time and its known answer.
- `wrappers.db` gets `member_household_access` (one row per member, four stages, each column's `CHECK` tied to the stage) and `member_private_keys`. Both are records of the set MAC. Every change is conditional: a first row only where there is none, a step only over every value of the row that was read, a public key never replaced (`PutPublicKey` became `InsertPublicKey`).
- `crates/vilicus-core/src/member_keys.rs`: the Core functions the ceremonies call (below). Each is one transaction over the set verified under the household key and cross-checked with `core.db`'s counter. `AdultsAlert` in `alert.rs` names a member and the check that failed.
- A member's unlock reads their own rows first, since they lead to the key that verifies the set, confirms that key, then verifies the whole set under it and holds what it read, their public keys and their permanent MAC to the verified set. Only a row that says so is a first receipt: with neither a confirmation tag nor a commitment, no key is accepted.
- The key memory harness has an `enrollment` path, the stack test covers each new operation, and the `hpke` oracle recomputes every stored value of 200 enrollments per provider with HKDF, HMAC and AES-GCM of `hpke-rs`'s two providers, its labels and layouts written out by hand.

**Differences from the spike's byte layouts** (D153, D155 and D158 win over `spikes/ad36-key-prototype/README.md`)
- The version and the algorithm identifier of a stored value take two bytes each, not one, in the numbering of the crate's other values. A stored public key is 36 bytes, a token check and a tag 36, a permanent MAC 40.
- Each part of an `info` is length-prefixed after the label and its 0x00 byte. The spike concatenates.
- The enrollment key wrap is the D153 wrapper: the household key version stands in its key reference field, and its additional data holds the whole header, a purpose label, the member and the version. The spike's holds the version, the identifier and the member.
- The household key wrap is the 112 bytes of D158 and states no household key version: the permanent MAC beside it does. Its `info` holds the wrapper's header.
- A member identifier is 16 bytes, never of another length.
- There is no flat store. Rows are tables of `wrappers.db`, the state is a column, and a combination of values no state has is refused by the schema.
- The spike has no `K_conf`, confirmation tag, commitment or wrapped private keys.

**What the ceremonies must do with it**

| Story | Calls | Must do itself |
|---|---|---|
| 9.1 | `found_household` with the passphrase and recovery wrapper changes | Run every check before this one write (strength, re-typed secret, test notification): it is the whole enrollment. Copy the returned counter into `core.db`, as after every write below. |
| 9.5 | `add_member`, `EnrollmentToken::show`, `enroll` | The text form of the token, its expiry of 15 minutes on the monotonic clock, a limit on wrong tokens, which adult is asked, and cancelling an expired enrollment. Hold the authorizing adult's household key until the enrollment is written (question 1). |
| 9.6 | `Verified::awaiting_household_key`, `admit_member`, `cancel_enrollment` | The delay, the veto and who may cancel. Call `admit_member` once per member whose delay has ended, after the adult's own unlock; `Stale` means the member is added again. |
| Unlock (4.4, 9.x) | `receive_household_key` after the DEK opens | Open no household file before it returns. Raise an alert when it says `NoHouseholdAccess` for a member `core.db` knows to have had access. |
| 9.14 | `dek_rotation_changes`, in the same `Wrappers::write` as the new DEK wrappers | Hold the member's confirmed household key, which it reaches with the old DEK. |
| 5.2 | `MemberKeyRefused::alert` | Persist and deliver the alert to every adult, once per cause and not once per unlock. |

**Deviations**
- *`info` and layouts (AC6):* the criterion quotes D119's `info`. D158 is followed: the wrapper's 32-byte header is part of it. The layouts differ from the spike's README as listed above.
- *Enrollment needs an adult's household key (AC2):* D155 seals every write of `wrappers.db` under a key derived from the household key, which a new adult does not hold, and leaves to the enrollment stories whether they wait or are staged. `enroll` takes an unlocked adult's household key and there is no unsealed write. See question 1.
- *Another household key version at a member's own unlock is tampering, not stale:* D119 makes a pending enrollment, or a permanent MAC, of another version stale, and `admit_member` and `rewrap_household_key` say so without an alert. At a member's unlock, D121 asks for a refusal and an alert when the opened key does not match the commitment, and until R55 is settled no honest rotation leads there. A writer who only raised the version would otherwise be refused quietly.
- *Two alerts for one edit (AC3, AC4):* on the real file the set MAC refuses a substituted key before the tag or the permanent MAC is read, so the alert names the record set. The tag, the MAC and the wrap are each shown to refuse on their own with the set sealed again under the genuine key, which no such attacker can do.
- *Schema version:* the two tables join version 1 of `wrappers.db` instead of making a version 2, since no release has created a file.
- *`dek_rotation_changes`* serves Story 9.14, not a criterion here: without it, the DEK rotation of a recovery would lock the member out of the household key.

**Not covered**
- `wrappers.db` and `core.db` rolled back together to one earlier state: nothing on the host remembers the later one (D155). A member vetoed since then is waiting again.
- A member's row removed: their own unlock can only say that they have no access, since the key that would verify the set is what the row led to. Any adult's unlock sees the set changed.
- A token typed in a browser crosses the Gateway: a Gateway that also writes `wrappers.db` is the limit of key management section 2, step 7.
- The MAC of the inbox public key under the DEK and the instance key (step 6) ships with the home milestone (D107). Until then the member's unlock compares both stored public keys with those of their private keys.
- How a member confirms a new household key version after a rotation: the decision task above stays open (R55, T68). `rewrap_household_key` wraps the same version only.

**Drafted decision, D162 (provisional number)**

> ## D162. The household key's path to a member, as rows, states and refusals
>
> Completes D119, D121 and D155, and amends the byte layouts of D119. Context: story 4.7 builds the AD-36 construction in the product, where D153 fixes the encodings, D155 seals `wrappers.db` as a whole and D158 fixes the household key wrap; the spike's one-byte identifiers and flat store no longer apply, and none of them says how a step moves from one state to the next. Decision: `wrappers.db` keeps one row per member with household access, in one of four stages (a token shown, enrolled, household key wrapped, household key confirmed), each holding exactly its own values by a check of the schema; a step is one transaction, sealed by the set MAC, that applies only over every value of the row it read, and a stored public key is never replaced. The confirmation tag and the commitment are HMAC-SHA-256 over one statement: a label, the member, the household key version and `C(HK)`, length-prefixed as in D153. The member's private keys and `K_conf` are wrapped under one key derived from the DEK, each with its own purpose label. A member's unlock reads its own rows before the set can be verified, confirms the household key, then verifies the set under it and holds what it read to it. A value made under another household key version is stale, without an alert, where an adult's unlock meets it, and tampering, with an alert, at a member's own unlock, until the rotation story settles R55. Evidence: known answers computed outside the crate, both providers of `hpke-rs` recomputing every stored value, and the attacks of the spike and of T68 on a real file, with the set MAC in place and with the set sealed again. Consequences: every step, a new adult's enrollment included, needs an adult whose household key the Core holds; a removed row is reported to its own member as no access; both files rolled back together stay undetected (D155).

Edits for the documents this story does not touch:
- `doc/decisions.md`: the table row `| D162 | The household key's path to a member, as rows, states and refusals | Accepted |`, the section above, and the status of D119, `Accepted, amended by D121, D153, D155, D158 and D162`.
- `doc/stories/sprint-status.yaml`: this story to `review`.

**Questions for the owner**
1. A new adult can enroll only while the Core holds the household key of some adult. Recommended: the Core keeps the authorizing adult's household key for the 15 minutes the token is valid, so nothing is ever staged outside the set MAC; it costs that key staying in memory after `member add` returns. The alternative, a staged enrollment sealed at the next adult unlock, leaves rows no MAC covers until then.
2. Is an alert right for another household key version at a member's own unlock, until rotation exists?

## Result

All commands ran on 2026-12-22 in `rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a` (Docker Desktop on Windows), on an LF export of the last code commit, never on the working tree.

Tests of `member_auth` and `household_wrap` are in `vilicus-crypto`, those of `member_keys` in `vilicus-core`.

| Criterion | Status | Evidence |
|---|---|---|
| AC1 (AD-36, D74, FR-8) | **Pass** | `member_auth`: `each_derivation_matches_a_known_answer`, `each_tag_matches_a_known_answer`. `member_keys`: `a_token_works_once_and_for_its_member`, `every_member_comes_to_hold_the_one_household_key`. |
| AC2 (AD-36, D74) | **Pass** (Deviations) | `an_honest_member_receives_and_confirms_the_household_key`, `a_token_works_once_and_for_its_member`; the token and its key gone after the call: `ci/key_memory.py`, `enrollment-core-dropped`. |
| AC3 (AD-36, T23) | **Pass** | `no_wrap_is_made_without_the_permanent_mac`, `one_verified_way_leads_to_a_recipient_and_two_to_a_confirmed_key`; `member_keys`: `a_tampered_enrollment_is_refused_and_alerted`, `a_later_wrap_checks_the_permanent_mac_first`. The delay is Story 9.6's. |
| AC4 (T23, AD-36) | **Pass** | `a_substituted_public_key_or_an_edited_tag_is_refused`, with and without a tag under a guessed key; on the file, `a_tampered_enrollment_is_refused_and_alerted`. |
| AC5 (FR-7, D74) | **Pass** | `a_first_member_founds_the_household_at_once`; `member_keys`: `no_household_is_founded_over_one_core_db_knows`. |
| AC6 (D119, AD-36) | **Pass** (Deviations) | Layouts: `the_labels_and_the_layouts_are_the_documented_ones`, `the_mac_input_is_the_member_and_both_stored_keys`, the known answers, `stored_values_are_refused_not_repaired`. Known answers come from Python's `hmac` and `hashlib`, and the `hpke` oracle recomputes the stored values with `hpke-rs`. Refusals: the test of AC4, `an_edited_moved_or_stale_enrollment_key_is_refused`, `no_wrap_is_made_without_the_permanent_mac`, `a_wrong_or_foreign_token_is_refused`. Stale: `another_household_key_version_is_stale_and_no_alert`. |
| AC7 (D121, T68) | **Pass** | `a_household_key_the_disk_writer_chose_is_refused`, `a_confirmation_and_a_commitment_bind_the_member_the_key_and_the_version`; on the file, with everything sealed again under HK', `a_substituted_household_key_is_refused_at_every_unlock` and `a_replayed_first_receipt_is_refused`. |

**Gates**
- `cargo fmt --all --check`; `cargo clippy --workspace --all-targets --all-features --frozen --config ci/cargo-vendored.toml -- -D warnings`; `cargo test --workspace` (880 passed, 4 ignored, none failed); `cargo test -p vilicus-crypto --all-features`; the CI unit tests (311 passed); `check_workspace.py`, `check_supply_chain.py` (also `--vendor`), `check_packaging.py`, `check_sqlcipher_source.py`, `check_hpke_wording.py`, `release_gates.py check`: exit 0. The 4 ignored tests lock Argon2id working memory; the `argon2id` oracle runs them.
- `ci/key_memory.py`: 123 `PASS`, no `FAIL`, one `SKIP` (the `coredumpctl` check, which needs a host that pipes core dumps to systemd). `enrollment`: the keys in the pool alone while live, none of its 38 patterns after the drop, deepest stack use 11 328 bytes (`admit`). The patterns with no control in the default shape are printed with the reason, so for those the empty search proves less.
- `bash oracles/hpke/run.sh`: `all HPKE checks passed`, in both builds, with 200 enrollments per provider.
- `bash oracles/argon2id/run.sh`: `all Argon2id checks passed`, the 4 ignored tests of the workspace among them.

**Mutations**, run on the code under each check, each refused by a unit test:
- In the construction: each check, version comparison, bound field, label and purpose taken out or swapped, one at a time.
- In the Core's steps: the set, the counter, the member's own rows, public keys and permanent MAC not checked; no commitment written; a DEK rotation that trusts the old one; a household founded, or a member added, twice; a cancel that keeps the keys; tampering reported without its alert.
- In storage: a step or a removal over another row than the one read, a public key replaced, the new table left out of the set MAC, a value beside a stage it does not belong to.
- Two survived the first run. A member check in `redeem` repeated one made further down, and is removed. The comparison of a member's own rows with the verified set had no test: it is now a function with one, `a_row_changed_between_the_two_reads_is_refused`.
- One still survives: that comparison not called by `receive_household_key`. Seeing it takes a write between two reads of one call, which no test does.

**Not run:** the jobs on GitHub's runners (nothing was pushed); `cargo deny`, `cargo vet` and `cargo audit` (no manifest or lockfile changed); the spikes, `fuzz`, `vm-smoke` and `sqlcipher-regenerate`; the reference host.
