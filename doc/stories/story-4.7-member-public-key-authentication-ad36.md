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
- `crates/vilicus-crypto/src/member_auth.rs`: the construction of AD-36, with the confirmation of D121 as D162 amends it. Each step of an enrollment is one call that takes the stored values it checks and returns the ones to store, so no caller holds an enrollment authentication key: `HouseholdKey::prepare_enrollment`, `PendingEnrollment::redeem`, `HouseholdKey::admit`, `UnconfirmedHouseholdKey::confirm_commitment`, `MemberDek::commit_household_key`, and `FoundedHousehold::create` for the first member.
- The two types Story 4.6 left open are closed. `HouseholdKey::authenticate` is the only way to an `AuthenticatedRecipient`, once the permanent MAC verifies under the household key it borrows. An `UnconfirmedHouseholdKey` becomes a `HouseholdKey` through `confirm_commitment` alone. Both `assume_*` hooks are deleted, from the `testing` feature too, and a source test holds `household_wrap.rs` to those two ways.
- The derivations join the typed hierarchy of Story 4.3, each with a role of its own, its parent checked at compile time and its known answer. The three labels only the replaced confirmation key used are retired, and a test refuses them in any source file.
- `wrappers.db` gets `member_household_access` (one row per member, its stages tied to its columns by `CHECK`s, a commitment required from the enrollment on) and `member_private_keys`. Both are records of the set MAC. Every change is conditional: a first row only where there is none, a step only over every value of the row that was read, a public key never replaced (`PutPublicKey` became `InsertPublicKey`).
- `Wrappers::write` takes the `Verified` its changes were prepared from, so no writer of `wrappers.db`, those of Stories 4.4 and 4.5 included, can leave out the check that the file is still that one. It also refuses a new DEK version without changes of what the DEK protects; that they were made under the new DEK is up to `dek_rotation_changes`.
- `crates/vilicus-core/src/member_keys.rs`: the Core functions the ceremonies call (below). Each reads the set in one transaction, verified under the household key and cross-checked with `core.db`'s counter, and writes in another that holds only over that same set. `AdultsAlert` in `alert.rs` names a member and the check that failed, or the file when it is refused as it is opened.
- A member's unlock reads their own rows first, since they lead to the key that verifies the set, confirms that key against the member's commitment, then verifies the whole set under it and holds what it read, the DEK wrapper included, their public keys and their permanent MAC to the verified set. It writes nothing, at the first unlock as at any other.
- The key pool counts the two keys a pending enrollment holds (D131's sizing rule).
- The key memory harness has an `enrollment` path, the stack test covers each new operation, and the `hpke` oracle recomputes every stored value of 200 enrollments per provider with HKDF, HMAC and AES-GCM of `hpke-rs`'s two providers, its labels and layouts written out by hand.

**What an enrolled member holds before they are admitted:** their own DEK and key pairs, and their commitment. No household key wrap exists for them, so nothing of the household opens. The commitment shows nothing of the household key, not even to them: it is a MAC of an HKDF digest of 256 random bits, and only a guess of the whole key could be tested against it.

**Differences from the spike's byte layouts** (D153, D155 and D158 win over `spikes/ad36-key-prototype/README.md`)
- The version and the algorithm identifier of a stored value take two bytes each, not one, in the numbering of the crate's other values. A stored public key is 36 bytes, a token check and a tag 36, a permanent MAC and a commitment 40.
- Each part of an `info` is length-prefixed after the label and its 0x00 byte. The spike concatenates.
- The enrollment key wrap is the D153 wrapper: the household key version stands in its key reference field, and its additional data holds the whole header, a purpose label, the member and the version. The spike's holds the version, the identifier and the member.
- The household key wrap is the 112 bytes of D158 and states no household key version: the permanent MAC beside it does. Its `info` holds the wrapper's header.
- A member identifier is 16 bytes, never of another length.
- There is no flat store. Rows are tables of `wrappers.db`, the state is a column, and a combination of values no state has is refused by the schema.
- The spike has no commitment, pending enrollment or wrapped private keys.

**What the ceremonies must do with it**

| Story | Calls | Must do itself |
|---|---|---|
| 9.1 | `found_household` with the passphrase and recovery wrapper changes | Run every check before this one write (strength, re-typed secret, test notification): it is the whole enrollment. Before it, store `FIRST_HOUSEHOLD_KEY_VERSION` in `core.db` as the member's last confirmed version; after it, the returned counter, as after every write below. |
| 9.5 | `add_member`, `EnrollmentToken::show`, `HeldEnrollment::check_token`, `HeldEnrollment::household_key_version`, `enroll`, `cancel_held_enrollment` | Keep one `HeldEnrollment` per instance. The text form of the token, its expiry of 15 minutes on the monotonic clock, a limit on wrong tokens, which adult is asked. Call `check_token` first, under that limit, and derive nothing for a token it refuses. The token must still be alive when `enroll` runs, not only when it was typed: show the time left. Cancel at the expiry, and call `HeldEnrollment::clear` at a lock and at a rotation. Before `enroll`, store `HeldEnrollment::household_key_version` in `core.db` as the member's last confirmed version, in place of any value there. A restart drops what was held: say so to the adult, and cancel the row that is left with `cancel_enrollment` at the next adult unlock. |
| 9.6 | `Verified::awaiting_household_key`, `admit_member`, `cancel_enrollment` | The delay, the veto and who may cancel. Decide from `core.db` who is a member to admit, never from the presence of a row: a suspended adult still holds HK, and with the disk can bring back the row of a vetoed enrollment. Call `admit_member` once per member whose delay has ended, after the adult's own unlock; `Stale` means the member is added again. An admission changes no last confirmed version. |
| Unlock (4.4, 9.3, 9.4) | `Unlocked::opened` or `PreparedRecovery::open`, then `receive_household_key` | Keep the `Unlocked` until the receipt returns, so that no other request of the member changes their wrapper in between. Raise the alert of `UnlockRefused::alert` and `RecoveryRefused::alert`. Pass the member's `LastConfirmedVersion`; once the receipt is accepted, and before a household file is opened, raise the stored one to the version returned. Say `CoreDbLost` only when `core.db` was lost, then store the version returned. Open no household file before it returns. Raise an alert when it says `NoHouseholdAccess`, or `HouseholdKeyNotWrapped`, for a member `core.db` knows to have had access. |
| 9.9, 9.14 | `dek_rotation_changes`, in the same `Wrappers::write` as the new DEK wrappers | Hold the member's confirmed household key, which it reaches with the old DEK. For a member enrolled and not admitted, that key is an adult's. |
| 5.2 | `KeyError::alert` when the Core opens `wrappers.db`, `MemberKeyRefused::alert` at every step | Raise the first as the Core starts: no member's step sees that refusal. A missing file is one too when `core.db` keeps a counter above 0. Persist and deliver each alert to every adult, once per cause and not once per unlock. |

**Deviations**
- *AC7 is met in its purpose and not in its letter.* The criterion confirms the first receipt with a tag under `K_conf`, derived from the enrollment token. The review of this story showed that whoever writes the disk and saw the token can derive `K_conf`, and with an older file put back can present a confirmation of a key of their choice (F1). The commitment that later unlocks check is now made at the enrollment, from a digest of the household key the Core held since `member add`, and it is the only confirmation there is. These sentences of AC7 no longer apply, each with what proves the same property:

  | Sentence of AC7 | Now | Proved by |
  |---|---|---|
  | `K_conf` is derived at step 3 and stored under the new member's DEK | The commitment is made at step 3 under that DEK | `each_tag_matches_a_known_answer`, `a_commitment_binds_the_member_the_key_and_the_version` |
  | A tag under `K_conf` is written at step 4 next to the wrap | Step 4 carries the commitment over unchanged | `every_member_comes_to_hold_the_one_household_key` |
  | The first unlock verifies the tag before HK is used | The first unlock verifies the commitment, as every other does | `a_substituted_household_key_is_refused_at_every_unlock`, `no_household_key_is_accepted_without_a_matching_commitment` |
  | The commitment is written then, `K_conf` and the tag erased | No unlock writes, and nothing is left to erase | `every_member_comes_to_hold_the_one_household_key` |

  The rest of AC7 holds as written: the alert to every adult, the later unlocks, the first member, single-shot base mode, and the sender substitution test at the first unlock and at a later one.
- *`info` and layouts (AC6):* the criterion quotes D119's `info`. D158 is followed: the wrapper's 32-byte header is part of it. The layouts differ from the spike's README as listed above.
- *Enrollment needs what an adult's household key gives (AC2):* D155 seals every write of `wrappers.db` under a key derived from the household key, which a new adult does not hold. The Core keeps the set key and the digest, never the household key, in one `PendingEnrollment` from `member add` to the enrollment, and there is no unsealed write.
- *Another household key version at a member's own unlock is tampering, not stale:* D119 makes a pending enrollment, or a permanent MAC, of another version stale, and `admit_member` and `rewrap_household_key` say so without an alert. That covers the values of one member. The set MAC states a version too, and there another version is always an alert, for an adult's step as well: a rotation drops the keys a session held under the old version, so no honest step meets it. At a member's unlock the alert stays until a rotation exists.
- *Two alerts for one edit (AC3, AC4):* on the real file the set MAC refuses a substituted key before the tag or the permanent MAC is read, so the alert names the record set. The tag, the MAC and the wrap are each shown to refuse on their own with the set sealed again under the genuine key, which no such attacker can do.
- *Schema version:* the two tables join version 1 of `wrappers.db` instead of making a version 2, since no release has created a file.
- *`dek_rotation_changes`* serves Stories 9.9 and 9.14, not a criterion here: without it, a DEK rotation would lock the member out of the household key.

**Not covered**
- `wrappers.db` and `core.db` rolled back together to one earlier state: nothing on the host remembers the later one (D155). A member vetoed since then is waiting again, and the last confirmed version goes back too.
- After a rotation, a member's old commitment still holds for the old household key, which a removed member keeps. The last confirmed version in `core.db` refuses it, once the member has confirmed the new key; without `core.db`, or before that unlock, nothing does. How a member commits to the new key stays open (R55, T68), and `rewrap_household_key` wraps the same version only.
- Whoever holds a member's DEK can commit that member to any key: the member's passphrase, typed in a browser session a compromised Gateway relays, opens it.
- A member's row removed, or put back to the state before their admission: their own unlock can only say that they have no access yet, since the key that would verify the set is what the row led to. Any adult's unlock sees the set changed.
- A writer of the disk who makes the host fail instead (a permission, a truncated file, a full disk) is refused without an alert: the error is one an honest host gives too.
- A DEK wrapper changed between a member's unlock and their receipt of the household key shows as tampering, with a false alert. The one-request-per-member gate of Story 4.4 prevents it when the caller keeps the `Unlocked` until the receipt and Story 9.9 holds the gate for a passphrase change. `PreparedRecovery::open` ends its request before the receipt, so Story 9.14 must allow no other request of that member until then.
- The MAC of the inbox public key under the DEK and the instance key (step 6) ships with the home milestone (D107). Until then the member's unlock compares both stored public keys with those of their private keys.

**Review of 2026-12-22**

| Finding | Fate |
|---|---|
| F1 High, a known token and an older file hand over a chosen household key | Fixed by replacing the confirmation key with the commitment made at enrollment (Deviations, D162). `a_known_token_and_the_older_files_hand_over_no_household_key` runs the attack from every stage. |
| F2 Medium, a file replaced between the check and the write is sealed | Fixed: `Wrappers::write` takes the `Verified` and compares counter and MAC under its lock. `a_file_put_back_between_the_read_and_the_write_is_refused`. |
| F3 Low, a broken file raises no alert | Fixed: `KeyError::shows_tampering`, `KeyError::alert`, a missing set row is a malformed file. `a_broken_file_is_an_alert`, `a_file_without_its_set_row_is_malformed`. |
| F4 Low, an old DEK wrapper put back for an unlock is not seen | Fixed: `OpenedDek` carries the row, held to the verified set. `an_unlock_holds_what_it_read_first_to_the_verified_set`. |
| F5 Low, a new DEK can be written without what it protects | Fixed: refused by `Wrappers::write`. `a_new_dek_keeps_the_member_to_the_household_key`. |
| F6 Low, what "stale" covers | Text corrected (Deviations). `an_enrollment_held_from_another_household_key_version_is_refused`. |
| F7 Info, an old commitment after a rotation | `LastConfirmedVersion`, chosen by the caller at every unlock; the rest goes to R55. `a_household_key_older_than_the_last_confirmed_is_refused`. |
| F8 Info, the expiry left to the caller | `enroll` refuses an enrollment older than a token lives, or from before its preparation, on the times it is given. `an_expired_enrollment_is_refused`. |
| F9 Info, a source test said more than it checks | Comment and scope corrected: the guarantee is `household_wrap.rs`'s alone. |
| Surviving mutation, the rows check not called | Killed by `an_unlock_holds_what_it_read_first_to_the_verified_set`. |

**Second review of 2026-12-23** (no High, no Medium)

| Finding | Fate |
|---|---|
| L1 Low, a crash after an enrollment leaves no last confirmed version | Fixed by order, with no new case. The version is read from `HeldEnrollment` and stored before `enroll` commits; `enroll` no longer returns it. `the_version_stored_before_an_enrollment_commits_is_the_members`. |
| L2 Low, the token is checked last | Fixed: `HeldEnrollment::check_token`, in constant time, the expiry with it, nothing spent. `a_token_is_checked_without_being_spent`, `an_expired_enrollment_is_refused`. |
| I1 Info, the guard on a new DEK checks presence | `dek_rotation_changes` refuses a version that is not higher (`a_new_dek_keeps_the_member_to_the_household_key`). That the guard does not check content is stated in the code and in D162: under another DEK the values are ciphertext to it. |
| I2 Info, duties of callers written as behaviour | D162 and key management corrected, each duty with its story. |
| I3 Info, a malformed DEK wrapper alerts nobody | Fixed: `UnlockRefused::alert` and `RecoveryRefused::alert`, a cost outside the bounds and another KDF or salt included. |
| I4 Info, a token not spent yet | Key management section 2, step 7 corrected. |
| I5 Info, the request ends before the receipt | The table recommends `opened()`. For a recovery, listed under Not covered: closing it changes what `PreparedRecovery::open` returns, which Story 9.14 shapes. |
| I6 Info, documents and membership | Membership added to the table and to Story 9.6's edit. The document edits below are the coordinator's to apply with the merge. |

Why the order of L1 is safe on every path. A version stored for an enrollment that does not commit (refused, expired, cancelled, crashed) belongs to a member who has no DEK, so no unlock reads it. The next enrollment of that member replaces it before it commits, also under a later household key. It replaces and does not raise: the version that counts is the one that enrollment commits the member to, and a higher value left behind would shut them out. No value of an enrolled member can be replaced this way, since `add_member` refuses a member who has any row and `enroll` empties what is held. An unlock stores a higher version only after the receipt was accepted: before, it is only what the file states. A crash in between keeps the lower version, which the next unlock accepts and raises; until then an older household key is refused no better than before that unlock.

**Drafted decision, D162 (provisional number)**

> ## D162. A new member is committed to the household key at enrollment; the key's path to a member, as rows, states and refusals
>
> Completes D119, D121 and D155, and amends the byte layouts of D119 and the first receipt of D121. Context: D121 confirmed a member's first household key with a tag under `K_conf`, derived from the enrollment token. The token crosses a browser and the Gateway, and an older `wrappers.db` still holds what the first receipt accepts, so a writer of the disk who saw the token could have the member confirm a key of its choice (review of story 4.7, F1). D155 seals `wrappers.db` under a key derived from the household key, which a new adult does not hold when they enroll. Decision: **commitment at enrollment**: at `vilicus member add` the Core keeps in locked memory one pending enrollment: the member, the token check and the wrapped enrollment key it stored, the set MAC key and `C(HK)` with its version. It never holds HK. The enrollment and a cancellation drop it, and a restart loses it; story 9.5 keeps a single one per instance and drops it at the token's expiry, at a lock and at an HK rotation. A token is checked against it in constant time without being spent, which story 9.5 does first, under its limit on attempts, before any derivation. An enrollment is accepted only through it, for its member, over the very row it was stored with, and within the life of its token. The same write stores the member's commitment to HK, a MAC over the member, the HK version and `C(HK)` under a key derived from their DEK. `K_conf`, its wrap, the confirmation tag and the separate first receipt are withdrawn, and their labels retired. **Every unlock**, the first included, refuses with an alert an opened HK without a commitment that matches it. It writes nothing. **Minimum version**: a member's unlock is given the HK version they last confirmed; a wrap or a commitment that states an older one is refused with an alert, and a caller that has lost `core.db` must say so. Story 5.2 gives that version its place in `core.db`. Stories 9.1 and 9.5 store it before the enrollment commits, in place of any value there, so that a crash between the two files leaves a version without a member, which the next enrollment replaces, and never a member without a version. Stories 9.3, 9.4 and 9.14 raise it after an accepted unlock and before a household file is opened; a crash there keeps the lower version, which the next unlock raises. **Rows**: `wrappers.db` keeps one row per member with household access, in one of three stages (a token shown, enrolled, admitted), each holding exactly its own values by a check of the schema; a step reads the verified set, then writes in one transaction that applies only while the set's counter and MAC are the ones read, over every value of the row it read; a set replaced in between is refused with an alert. A stored public key is never replaced. A new DEK version is refused unless the same write carries changes of the member's private keys and household access. That guard checks that the changes are there, not what they hold: the function that makes them, which stories 9.9 and 9.14 use, verifies the old commitment first and refuses a version that is not higher. A member's unlock reads its own rows before the set can be verified, confirms the household key, then verifies the set under it and holds what it read, the DEK wrapper it opened included, to it. **Stale or tampering**: a member's value made under another HK version is stale, without an alert, where an adult's step meets it, and tampering at a member's own unlock until the rotation story settles R55; a set MAC of another version is always tampering, and so is a `wrappers.db` whose content, schema or format is not the Core's, but not a failure of the host. Each refusal carries its alert, and the story that makes the call raises it: story 5.2 when the Core opens the file, stories 9.3, 9.4 and 9.14 for an unlock or a recovery, a DEK wrapper no Core writes included, and the story of each step for that step. A DEK wrapper edited without breaking its form cannot be told from a wrong secret, and gives none. Which waiting members are admitted is story 9.6's to decide from `core.db`, never from the presence of a row. Rejected: keeping HK, or the adult unlocked, for the life of a token, because more than the enrollment needs would stay in memory; rows staged outside the set MAC; keeping `K_conf` beside the commitment, because it adds a value an older file can bring back and confirms nothing more. Evidence: known answers computed outside the crate, both providers of `hpke-rs` recomputing every stored value, and the attacks of the spike, of T68 and of the review on a real file, with the set MAC in place and with the set sealed again. Consequences: every step, a new adult's enrollment included, needs what an adult's HK gives; a restart, a lock or a rotation between `member add` and the enrollment ends it, and the member is added again; an enrolled member not admitted yet holds a commitment, which shows nothing of HK; whoever holds a member's DEK can commit that member; after a rotation an old commitment still holds for the old HK, refused by the minimum version alone (R55); a removed row is reported to its own member as no access; both files rolled back together stay undetected (D155).

**Edits for the documents this story does not touch**
- `doc/decisions.md`: the section above; the table row `| D162 | A new member is committed to the household key at enrollment; the key's path to a member, as rows, states and refusals | Accepted |`; the status of D119, `Accepted, amended by D121, D153, D155, D158 and D162`; the status of D121, `Accepted, amended by D162`. In the section of D121, after "Amends D119.", add: "Amended by D162: the first receipt is confirmed by the commitment itself, made at enrollment; `K_conf` and its tag are withdrawn."
- `doc/architecture-spine.md`, AD-36: replace "the first household key a member receives is confirmed by a tag under a confirmation key derived from the enrollment key and wrapped under the new member's DEK, and every later unlock checks HK against a commitment under a key derived from the DEK [ADOPTED, D121]" with "a new member is committed to the household key at enrollment, under a key derived from their DEK, and every unlock, the first included, checks HK against that commitment [ADOPTED, D121, D162]". In the open points, "a member's first receipt of the household key is confirmed (D121)" becomes "a member's first receipt of the household key is confirmed (D121, D162)".
- `doc/threat-model.md`, T68, mitigations: replace "at enrollment, a confirmation key wrapped under the new member's DEK authenticates the first HK, and a DEK-keyed commitment refuses any other HK at later unlocks (D121)" with "a commitment to HK made at enrollment under a key derived from the member's DEK refuses any other HK at every unlock, also when the writer saw the enrollment token or puts back an older file (D121, D162)". Residual: replace "is a new first receipt with no anchor yet (R55)" with "has no anchor yet, and the old commitment still holds for the old HK, which a removed member keeps: `core.db`'s minimum version refuses it (R55)".
- `doc/architecture.md`, R55: replace "D121 closes the first receipt at enrollment and every later unlock, but receiving a new HK version after a rotation (PRD FR-9) is a new first receipt it does not cover" with "D121 and D162 close every unlock with a commitment made at enrollment, but it does not cover a new HK version after a rotation (PRD FR-9), and it still holds for the old HK, which a removed member keeps: only the minimum version in `core.db` refuses that one, so not when `core.db` is lost or rolled back with `wrappers.db`".
- `doc/research-notes.md`, section 4: "Resolved by D121: a confirmation key derived from the enrollment key and wrapped under the new member's DEK authenticates the first HK, then a DEK-keyed commitment covers every later unlock." becomes "Resolved by D121, amended by D162: a DEK-keyed commitment made at enrollment covers every unlock."
- `doc/stories/story-5.2-*.md`, a new criterion: "**Given** a `wrappers.db` the Core refuses as it opens it, or one that is missing while `core.db` keeps a counter above 0 **When** the Core starts **Then** it raises `WrappersRefused` for every adult, and nobody can unlock (D162)". To AC1, add: "**And** the household key version each member last confirmed is stored there: written before an enrollment commits to `wrappers.db`, in place of any value there, and raised only after an accepted unlock. A lost `core.db` is reported as lost, never read as 0 (D162)".
- `doc/stories/story-9.1-*.md`, the criterion on the commitment: "which every later unlock checks (D121, Story 4.7 AC7)" becomes "which every unlock checks (D121, D162), and `core.db` records household key version 1 as the member's last confirmed one before that write commits".
- `doc/stories/story-9.5-*.md`, AC3, last line: "**And** in the same write the Core stores the new member's commitment to the household key under a key derived from their DEK, made from the pending enrollment it held since `vilicus member add`; the household key version of that commitment is stored in `core.db` as the member's last confirmed one before that write commits, in place of any value there (D121, D162, Story 4.7)". Two new criteria: "**Given** an enrollment page **When** a token is typed **Then** the Core checks it first, under a limit on attempts, and derives no key and asks for no passphrase for a token that is wrong or expired; the page shows the time left, since the token must still be valid when the enrollment is written (D162)"; and the next one. "**Given** a pending enrollment **When** its token expires, it is cancelled, the household key is locked or rotated, or the Core restarts **Then** the Core no longer holds it, the token enrolls nobody, the row left is removed at the expiry or at the next adult unlock, and the authorizing adult is told to add the member again; a second `vilicus member add` is refused while one is held (D162)".
- `doc/stories/story-9.6-*.md`, AC4: "the MAC written over the new public key at enrollment, under the member authentication key created by `vilicus member add`," stays. AC6, first Then: "it carries the member's commitment over unchanged, and the new member's first unlock verifies the household key against it before use (D162, Story 4.7)", in place of the confirmation tag. A new line in AC4: "**And** `core.db` says which members are to be admitted; a row in `wrappers.db` for a vetoed, unknown or suspended member admits nobody (D162)".
- `doc/stories/story-9.3-*.md`, AC9: "against the confirmation tag at the member's first unlock and against the DEK-keyed commitment at every later one (Story 4.7 AC7)" becomes "against the member's DEK-keyed commitment, at the first unlock as at every other, and refuses a version older than the last one confirmed (D162, Story 4.7)". Add: "**And** once the key is confirmed, and before a household file is opened, a higher version is stored in `core.db`; a stored DEK wrapper no Core writes is refused with an alert to every adult (D162)". Story 9.4 AC4 refers to it and needs no change.
- `doc/stories/story-9.14-*.md`, AC3: "the commitment to the household key and its version is rewritten under a key derived from the new DEK" becomes "the commitment to the household key and its version, and the member's private keys, are rewritten under keys derived from the new DEK in the write that replaces the DEK wrappers, which the Core refuses without them; the new DEK has a higher version (D162)". Add: "**And** no other request of that member runs between the opening of the DEK and the confirmation of the household key, and a stored recovery wrapper no Core writes is refused with an alert to every adult (D162)".
- `doc/stories/sprint-status.yaml`: this story to `review`.

**Questions for the owner**
1. Confirm D162, and with it the amendment of D119 and D121: the commitment at enrollment replaces `K_conf`.
2. Confirm its cost: a Core restart, a lock or a rotation between `member add` and the enrollment ends that enrollment, and the member is added again. The Core allows one enrollment under way at a time.

## Result

All commands ran on 2026-12-22 and 2026-12-23 in `rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a` (Docker Desktop on Windows), on an LF export of the last code commit, after the merge of Story 4.8, never on the working tree.

Tests of `member_auth` and `household_wrap` are in `vilicus-crypto`, those of `member_keys` in `vilicus-core`.

| Criterion | Status | Evidence |
|---|---|---|
| AC1 (AD-36, D74, FR-8) | **Pass** | `member_auth`: `each_derivation_matches_a_known_answer`, `each_tag_matches_a_known_answer`. `member_keys`: `a_token_works_once_and_for_its_member`, `an_enrollment_is_spent_through_the_one_held_for_it`. |
| AC2 (AD-36, D74) | **Pass** (Deviations) | `an_honest_member_receives_and_confirms_the_household_key`, `a_token_works_once_and_for_its_member`; the token and its key gone after the call: `ci/key_memory.py`, `enrollment-core-dropped`. |
| AC3 (AD-36, T23) | **Pass** | `no_wrap_is_made_without_the_permanent_mac`, `one_verified_way_leads_to_a_recipient_and_one_to_a_confirmed_key`; `member_keys`: `a_tampered_enrollment_is_refused_and_alerted`, `a_later_wrap_checks_the_permanent_mac_first`. The delay is Story 9.6's. |
| AC4 (T23, AD-36) | **Pass** | `a_substituted_public_key_or_an_edited_tag_is_refused`, with and without a tag under a guessed key; on the file, `a_tampered_enrollment_is_refused_and_alerted`. |
| AC5 (FR-7, D74) | **Pass** | `a_first_member_founds_the_household_at_once`; `member_keys`: `no_household_is_founded_over_one_core_db_knows`. |
| AC6 (D119, AD-36) | **Pass** (Deviations) | Layouts: `the_labels_and_the_layouts_are_the_documented_ones`, `the_mac_input_is_the_member_and_both_stored_keys`, the known answers, `stored_values_are_refused_not_repaired`. Known answers come from Python's `hmac` and `hashlib`, and the `hpke` oracle recomputes the stored values with `hpke-rs`. Refusals: the test of AC4, `an_edited_moved_or_stale_enrollment_key_is_refused`, `no_wrap_is_made_without_the_permanent_mac`, `a_wrong_or_foreign_token_is_refused`. Stale: `another_household_key_version_is_stale_and_no_alert`. |
| AC7 (D121, T68) | **Deviation**, purpose met | Sentence by sentence under Deviations. The attacks: `a_household_key_the_disk_writer_chose_is_refused`; on the file, with everything sealed again under HK', `a_substituted_household_key_is_refused_at_every_unlock`, `a_known_token_and_the_older_files_hand_over_no_household_key` and `no_household_key_is_accepted_without_a_matching_commitment`. |

**Gates**
- `cargo fmt --all --check`; `cargo clippy --workspace --all-targets --all-features --frozen --config ci/cargo-vendored.toml -- -D warnings`; `cargo test --workspace` (940 passed, 5 ignored, none failed); `cargo test -p vilicus-crypto --all-features`; the CI unit tests (311 passed); `check_workspace.py`, `check_supply_chain.py` (also `--vendor`), `check_packaging.py`, `check_sqlcipher_source.py`, `check_hpke_wording.py`, `release_gates.py check`: exit 0. The ignored tests lock Argon2id working memory; the `argon2id` oracle runs them.
- `ci/key_memory.py`: 134 `PASS`, no `FAIL`, one `SKIP` (the `coredumpctl` check, which needs a host that pipes core dumps to systemd). `enrollment`: the keys in the pool alone while live, those a pending enrollment holds among them; none of the 34 patterns after the drop; deepest stack use 12 112 bytes (`admit`). The patterns with no control in the default shape are printed with the reason, so for those the empty search proves less.
- `bash oracles/hpke/run.sh`: `all HPKE checks passed`, in both builds, with 200 enrollments per provider, the commitment made at the enrollment among the values recomputed.
- `bash oracles/argon2id/run.sh`: `all Argon2id checks passed`, the ignored tests of the workspace among them.

**Mutations**, run on the code under each check before the last merge, which changed the key memory harness alone, each refused by a unit test, none surviving:
- In the construction: each check, version comparison, bound field, label and purpose taken out or swapped, one at a time, a retired label used again among them.
- In a member's unlock: the commitment, the minimum version on the wrap and on the commitment, the set, the counter, the member's own rows, their DEK wrapper, public keys and permanent MAC not checked, the comparison with the verified set not called, a stage without a commitment taken for a member who waits.
- In the enrollment: a pending value of another member or of another row, an expired token, a clock set back, a second enrollment over the one held, one kept after it is spent or vetoed; before it, a token or its expiry not checked, a refused token let through, and another version than the member's given for `core.db`.
- In every write: the counter and the MAC of the set read not compared, together and one at a time, a later write of the Core taken for tampering, a new DEK version without what it protects, two DEK versions, a DEK rotation that trusts the old commitment or keeps the version number.
- In the alerts: a replaced file, a missing set row, a malformed row, a changed schema, a file that is no database, an SQLite error and a DEK wrapper no Core writes without their alert, and an error of the host with one.
- In the steps and storage: a household founded, or a member added, twice; a cancel that keeps the keys; a step or a removal over another row than the one read; a public key replaced; the new table left out of the set MAC; a value beside a stage it does not belong to, or an active member without a commitment.

**Not run:** the jobs on GitHub's runners (nothing was pushed); `cargo deny`, `cargo vet` and `cargo audit` (this story changed no manifest or lockfile); the spikes, `fuzz`, `vm-smoke` and `sqlcipher-regenerate`; the reference host.
