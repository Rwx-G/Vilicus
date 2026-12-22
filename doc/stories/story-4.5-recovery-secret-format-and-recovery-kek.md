---
title: 'Recovery secret format and recovery KEK'
epic: 4
story: 5
status: review
author: Rwx-G
created: 2026-10-16
implements: [FR-14, FR-7, FR-110, D6, D39, D128, D131]
---

# Story 4.5: Recovery secret format and recovery KEK

As a member,
I want a printed recovery secret that is easy to copy without errors in any language and that unwraps my data key,
So that I can regain my partition when I lose my passkeys and my passphrase.

**Acceptance Criteria:**

**AC1 (FR-110, FR-14)**
**Given** a new recovery secret
**When** the Core generates it
**Then** it is random, rendered as grouped characters from a language-neutral alphabet with a checksum
**And** the same rendering is used for French and English members

**AC2 (FR-14)**
**Given** a recovery secret typed with one wrong or swapped character
**When** it is checked
**Then** the checksum error is detected before any Argon2id work starts, and the error names no character position beyond the failing group

**AC3 (D6, FR-14)**
**Given** a valid recovery secret
**When** the recovery KEK is derived
**Then** it wraps the member DEK in `wrappers.db` with a versioned wrapper of Story 4.1
**And** unwrapping with that KEK yields the same DEK as the passphrase KEK (test)

**AC4 (FR-7)**
**Given** an enrollment that shows a new secret once
**When** the partial re-typing step asks for some groups
**Then** a helper selects which groups to ask from a random choice and checks only those groups
**And** the full secret is never stored outside the wrapper derivation

**AC5 (D39, FR-14)**
**Given** a member who receives a new recovery secret
**When** the new wrapper is written
**Then** the previous recovery wrapper is removed in the same transaction, so the old secret no longer unwraps anything

**AC6 (D128, D131)**
**Given** a recovery KEK derivation that passed the checksum of AC2
**When** Argon2id runs
**Then** it goes through the one Argon2id limiter of Story 4.4 AC6, since D128 puts every Argon2id derivation of the Core behind it, and runs on Core-owned memory wiped after use under the key-operation guard (Story 4.4 AC7)

**Dependencies:**
- Story 4.4 (Argon2id KEK derivation)

**References:**
- `doc/prd.md` FR-7, FR-14, FR-110
- `doc/key-management.md` sections 2, 3 and 6
- `doc/decisions.md` D6, D39, D128, D131

## Implementation Notes

**What was built**
- `crates/vilicus-crypto/`:
  - `written_secret.rs` (new): the text format of a secret the Core generates and a person copies, `WrittenSecret`, crate-private and taking the mark of the kind of secret, so Story 4.8 wraps it with a mark of its own.
  - `recovery_secret.rs` (new): `NewRecoverySecret` (`generate`, `show`), `ShownRecoverySecret` (`asked_groups`, `confirm`), `RetypeRefused`, `RecoverySecret` (`read`), and the group picker.
  - `argon2id.rs`: `derive_recovery_kek`, beside `derive_passphrase_kek`; `aws_lc.rs`: `equal`, the constant-time comparison; `error.rs`: `WrittenSecretError`; `memory.rs`: text slots for written secrets.
  - `examples/key_memory/`: the `recovery` path; `memory/testing.rs`: its two hooks.
- `crates/vilicus-core/src/recovery.rs` (new): `recovery_wrapper_change`, `prepare_recovery`, `PreparedRecovery::admission` and `open`, `RecoveryRefused`.
- `doc/key-management.md` sections 3 and 10: a pointer to the format, and the recovery secret among what is in locked memory.

**The format** (documented and tested in `written_secret.rs`)
- *Alphabet*: 29 symbols, `0123456789ACDEFGHJKMNPQRTVWXY`. Of each set of characters a person confuses, one is a symbol and the others are read as it (O as 0, I and L as 1, Z as 2, S as 5, B as 8, U as V), in either case. A look-alike typed for its symbol is therefore read correctly, not refused.
- *Layout*: 7 groups of 5 symbols, hyphens between them, 41 characters printed. Hyphens and white space are ignored on entry.
- *Mark*: the first symbol names the kind of secret and the version of its format; `R` is the recovery secret of version 1. It is part of the Argon2id input.
- *Entropy*: 27 symbols drawn uniformly (rejection sampling on the CSPRNG of every key), 27 x log2(29) = 131 bits, for the 128 that `doc/key-management.md` section 3 asks. The build fails below 128.
- *Check symbol*: the last symbol of each group, by the construction of ISBN-10 over the prime 29, with the group's number in the sum. It detects every substitution of one symbol, every swap of two different symbols anywhere in the secret, and every group typed in another's place. Any other miscopy inside one group passes for one group in 29; it then costs one derivation and opens nothing.

**Decisions and why** (drafted decision text under Open points)
- *A check symbol per group, and none over the whole secret.* AC2 lets an error name the failing group and no more. A check over the whole secret names no group, so its failure would tell the member nothing useful, and the group's number in each sum already detects exchanged groups, which is what an overall check would add. The error is found group by group and names the first that fails; a wrong length names none.
- *A prime alphabet* gives the detection proof with one symbol per group: a product is 0 modulo 29 only if a factor is. Modulo 32 no choice of weights detects both every substitution and every swap, and 31 symbols would keep two look-alike pairs.
- *Types hold the enrollment's order.* A new secret can only be shown, once; a shown one only confirmed; only a confirmed or a typed and checked one is derived from. So AC2's "before any Argon2id work" and AC4's partial re-typing cannot be skipped by a caller.
- *Three groups asked* (`RETYPED_GROUPS`, `[ASSUMPTION]`). A refused re-typing gives the secret back with the same groups asked, so a retry does not walk the member through the whole secret.
- *The boundary.* `NewRecoverySecret::show` lends the printed text to its caller once, from a locked slot: this is the one place the secret leaves the crate. The frame to the client, the page and the paper are outside the claim, as is the buffer a typed secret arrives in, which its owner wipes, as for a passphrase.
- *`ReplaceDekWrapper`, not `PutDekWrapper`, for a reissue* (AC5). Both leave one recovery wrapper, since a member has one row per KEK kind. The conditional one replaces only the wrapper read when the secret was issued: of two secrets issued at once the second write is refused, so its member learns that the paper in their hand is worthless, where an unconditional write would silently void the first; and a wrapper of a DEK rotated meanwhile is not put back. `PutDekWrapper` writes the first one.
- *The cost and the salt* are a passphrase wrapper's: `current_cost` and 16 bytes of `getrandom(2)`. At 131 bits the stretch adds little; one cost keeps one floor, one ceiling and one limiter.
- *Text slots.* Two written secrets per planned adult are added to the text class (one typed, one being re-typed). The pool still fits its 12 KiB, so the `LimitMEMLOCK` figure of Story 4.4 stands.

**Files**
- `crates/vilicus-crypto/src/`: `written_secret.rs`, `written_secret/tests.rs`, `recovery_secret.rs`, `recovery_secret/tests.rs` (new), `argon2id.rs`, `argon2id/tests.rs`, `aws_lc.rs`, `aws_lc/tests.rs`, `error.rs`, `lib.rs`, `memory.rs`, `memory/testing.rs`, `memory/tests.rs`
- `crates/vilicus-crypto/examples/key_memory/`: `checks.rs`, `material.rs`, `subject.rs`
- `crates/vilicus-core/src/`: `recovery.rs`, `recovery/tests.rs` (new), `lib.rs`
- `doc/key-management.md`

**Deviations**
- *AC2, "one wrong character"*: a look-alike typed for its symbol is read as that symbol, so it raises no error. Every character that reads as another symbol, or as none, does.
- *AC3, AC5*: the enrollment ceremony (9.1) and the recovery (9.13, 9.14) do not exist yet; the changes are written to `wrappers.db` by tests, with a household key of the testing hooks.
- *AC4, "never stored outside the wrapper derivation"*: shown inside the crate by the types, the wiped slots and the harness. The secret leaves once by `show`; what the client does with it is Story 9.1's.
- *Environment*: builds and gates ran in containers of the pinned image on an LF export of each commit; the working copy is a Windows checkout with CRLF line ends, on which `the_encoding_is_the_documented_layout` (Story 4.1) fails, because it looks for LF text in `lib.rs`. `ci/key_memory.py` itself was not run (it makes named volumes); its five groups ran with its options.

**Open points**
- **Drafted D160**, "Written secrets, the recovery secret and its wrapper", completing D6, D39, D113 and D128: "Context: FR-14 and FR-110 ask for a printed recovery secret that is easy to copy in any language, and Story 4.8's backup secret needs the same. Decision: a secret the Core generates for a person to write down has one text format, 7 groups of 5 symbols of a 29-symbol alphabet without look-alikes, which are read as the symbol they resemble; its first symbol is a mark of its kind and format version; 27 symbols are random (131 bits); the last symbol of each group is a check symbol of the ISBN-10 construction modulo 29 that includes the group's number. The check symbols are an error-detecting code, not cryptography. A mistyped secret is refused before any derivation, by the number of the first failing group and nothing more. A new recovery secret is shown once and wraps nothing before the member re-types 3 of its groups, chosen uniformly and compared in constant time. The recovery KEK is Argon2id of the 35 symbols at the passphrase's cost, through the one limiter. A new recovery wrapper replaces the one read when the secret was issued, conditionally and in one transaction. Consequences: any other miscopy of a group passes for one in 29 and costs one derivation; a change of alphabet, layout or check takes a new mark; the secret leaves the crate once, when it is shown." No existing decision's text has to change.
- *Story 4.8*: the backup secret is a type of its own around `WrittenSecret` with another mark; `K` is used as the other mark by the tests and is not reserved.
- *Story 5.1*: the typed secret and the re-typed groups received over IPC are the Core's to keep in a buffer it wipes, and `tracing` must never format them.
- *Story 9.1*: compose the ceremony; bound the time a `ShownRecoverySecret` may wait, since it holds a text slot, and generate another secret when it expires. The number of groups asked is the owner's to confirm.
- *Stories 9.13 and 9.14*: authentication, rate limiting and audit of attempts. Nothing in `recovery.rs` slows or counts a wrong secret; `WrongSecret` is returned after a derivation, and `prepare_recovery` tells its caller whether the member has a recovery wrapper, which must not reach an unauthenticated client.

## Result

All commands ran on 2026-12-22 in `rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a` (Docker Desktop on Windows), the toolchain of `rust-toolchain.toml`.

Each code commit of the story, exported in turn, passes `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --frozen --config ci/cargo-vendored.toml -- -D warnings` and `cargo test --workspace --frozen --config ci/cargo-vendored.toml`: `c87ef23` 773 passed and 2 ignored, `3849a34`, `21e763e` and `f6b5f12` 776 passed and 3 ignored, none failed. The third ignored test is this story's, at the real cost.

Gates, as `.github/workflows/ci.yml` runs them:
- `python3 -m unittest discover -s ci`: `Ran 281 tests`, `OK`. `check_workspace.py`, `check_supply_chain.py` (also `--vendor`), `check_sqlcipher_source.py`, `check_packaging.py` and `release_gates.py check`: exit 0. No dependency added; `Cargo.lock` unchanged.
- The `argon2id` job, `bash oracles/argon2id/run.sh`: `all Argon2id checks passed`, the ignored tests (3 passed) and the peak of locked memory at its bound, with the pool of 12 KiB, included.
- The key memory regression, its five groups with the options of `ci/key_memory.py`: `main` 81 `PASS`, `noptrace` 6, `nomemlock` 1, `ipclock` 1, `swap` 2, no `FAIL`. The recovery path: while live, the symbols and the KEK in the pool and nowhere else; after the drop, none of the 12 patterns, the printed form included; the controls found for each pattern but H0, listed as for the passphrase; the deepest stack use 11 128 bytes.
- Not run: `cargo deny`, `cargo vet` and `cargo audit` (not installed in the container; no dependency changed), `ci/key_memory.py` itself, the fuzz job (no change to `vilicus-proto`), `hpke-review`, `sqlcipher-regenerate`, `vm-smoke`, and every job on GitHub's runners (not pushed).

**Mutations.** 23 changes to the product code, one at a time, each made at least one test of the story fail: equal or zero weights, the group's number left out, check symbols not verified, the mark not checked, extra symbols ignored, a look-alike dropped, a biased or constant draw, an error that names a position; a comparison always true, a re-typed length ignored, one group compared only, a group never asked, fixed groups; the permit not checked or not released, the mark left out of the Argon2id input; an unconditional replacement, a cost not checked, a wrapper of the wrong kind, a wrong secret misreported.

| Criterion | Result | Tests and observed outcome |
|---|---|---|
| AC1 (FR-110, FR-14) | **Pass** | `every_letter_and_digit_reads_as_one_symbol`, `a_secret_holds_at_least_128_random_bits`, `each_secret_is_new_in_every_place`, `a_secret_reads_back_however_it_is_typed` (a vector computed outside the crate). The rendering takes no language. |
| AC2 (FR-14) | **Pass** (Deviations) | `the_code_detects_every_substitution_swap_and_misplaced_group` (the whole code), `every_mistyped_or_swapped_symbol_of_a_secret_is_refused_by_its_group` (every one of them, through the reader, on generated secrets), `a_group_out_of_place_is_refused`, `two_wrong_symbols_of_a_group_pass_one_time_in_twenty_nine` (the limit), `an_error_says_no_more_than_the_group`. A derivation takes a `RecoverySecret` only, which exists once the check symbols hold. |
| AC3 (D6, FR-14) | **Pass** (Deviations) | `the_recovery_secret_opens_the_dek_the_passphrase_opens_until_it_is_replaced` (ignored, `argon2id` job): both wrappers in `wrappers.db`, the same DEK through both, at the version 1 cost. |
| AC4 (FR-7) | **Pass** (Deviations) | `every_choice_of_groups_is_as_likely` (over every byte), `the_groups_asked_vary`, `the_asked_groups_confirm_a_secret`, `a_wrong_group_is_refused_and_may_be_typed_again`; the `compile_fail` examples (shown twice, shown again, derived before it is confirmed, formatted); `every_buffer_of_a_secret_is_wiped`; the harness's `recovery-core-live-only-in-pool` and `recovery-core-dropped`. |
| AC5 (D39, FR-14) | **Pass** (Deviations) | `a_new_recovery_wrapper_removes_the_previous_one_in_one_write` (one write, the old wrapper gone from the set and from the files, a late second secret refused); the AC3 test (the old secret is `WrongSecret`, the new one and the passphrase open). |
| AC6 (D128, D131) | **Pass** | `the_recovery_kek_is_argon2id_of_the_symbols_under_a_permit`, `the_crate_is_called_only_as_the_review_requires` (extended: two entry points, each checking a permit first, and the callers of the derivation counted), `every_key_operation_is_within_the_scrub`, `a_bad_secret_or_header_is_refused_before_an_admission_is_asked_for`; the harness's recovery path. |
