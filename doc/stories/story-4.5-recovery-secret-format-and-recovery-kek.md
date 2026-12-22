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
  - `written_secret.rs` (new): the text format of a secret the Core generates and a person copies, for a `SecretKind`, whose mark is its own; `Recovery` is the only kind, and Story 4.8 adds the backup secret as another.
  - `written_secret/ceremony.rs` (new): the steps of a secret of any kind, `NewSecret` (`generate`, `show`), `ShownSecret` (`asked_groups`, `confirm`), `RetypeRefused`, `ConfirmedSecret` and `TypedSecret` (`read`), with their aliases for the recovery secret, and the group picker.
  - `argon2id.rs`: `derive_recovery_kek`, which opens, and `derive_new_recovery_kek`, which wraps, beside `derive_passphrase_kek`; `aws_lc.rs`: `equal`, the constant-time comparison; `error.rs`: `WrittenSecretError`; `memory.rs`: text slots for written secrets, `WRITTEN_SECRET_LIMIT`.
  - `examples/key_memory/`: the `recovery` path; `memory/testing.rs`: its two hooks.
- `crates/vilicus-core/src/recovery.rs` (new): `recovery_wrapper_change`, `prepare_recovery`, `PreparedRecovery::admission` and `open`, `RecoveryRefused`.
- `crates/vilicus-core/src/unlock.rs`: `UnlockGate` holds a recovery as the member's one request in flight.
- `crates/vilicus-storage/src/wrappers.rs`: `WrapperChange::InsertDekWrapper`, a first wrapper.
- `doc/key-management.md` sections 3 and 10: a pointer to the format, and the recovery secret among what is in locked memory.

**The format** (documented and tested in `written_secret.rs`)
- *Alphabet*: 29 symbols, `0123456789ACDEFGHJKMNPQRTVWXY`. Of each set of characters a person confuses, one is a symbol and the others are read as it (O as 0, I and L as 1, Z as 2, S as 5, B as 8, U as V), in either case. A look-alike typed for its symbol is therefore read correctly, not refused.
- *Layout*: 7 groups of 5 symbols, hyphens between them, 41 characters printed. Hyphens and white space are ignored on entry.
- *Mark*: the first symbol names the kind of secret and the version of its format; `R` is the recovery secret of version 1. It is part of the Argon2id input.
- *Entropy*: 27 symbols drawn uniformly (rejection sampling on the CSPRNG of every key), 27 x log2(29) = 131 bits, for the 128 that `doc/key-management.md` section 3 asks. The build fails below 128.
- *Check symbol*: the last symbol of each group, a weighted sum modulo the prime 29, as ISBN-10's modulo 11, with the weights 2, 3, 4, 5, -1 and the group's number in the sum. It detects every substitution of one symbol, one symbol misread as the same other one at any number of places, every swap of two different symbols anywhere in the secret, and every group typed in another's place. Nothing is claimed of other miscopies of two or more symbols of one group: of the values two places of a group may take, one in 29 is valid. A miscopy that passes costs one derivation and opens nothing.

**Decisions and why** (drafted decision text under Open points)
- *A check symbol per group, and none over the whole secret.* AC2 lets an error name the failing group and no more. A check over the whole secret names no group, so its failure would tell the member nothing useful, and the group's number in each sum already detects exchanged groups, which is what an overall check would add. The error is found group by group and names the first that fails; a wrong length names none.
- *A prime alphabet* gives the detection proof with one symbol per group: a product is 0 modulo 29 only if a factor is. Modulo 32 no choice of weights detects both every substitution and every swap, and 31 symbols would keep two look-alike pairs.
- *Types hold the enrollment's order.* A new secret can only be shown, once; a shown one only confirmed; only a confirmed one is wrapped, and only one typed back opens. So no caller derives from an unchecked text (AC2) or wraps a secret whose groups were not asked for again (AC4), and the secret a member recovers with cannot be wrapped in place of their new one. The types cannot tell who typed: a caller that kept the text `show` lent could send the groups itself.
- *Three groups asked* (`RETYPED_GROUPS`, `[ASSUMPTION]`). A refused re-typing gives the secret back with the same groups asked, so a retry does not walk the member through the whole secret.
- *The boundary.* `NewRecoverySecret::show` lends the printed text to its caller once, from a locked slot: this is the one place the secret leaves the crate. The frame to the client, the page and the paper are outside the claim, as is the buffer a typed secret arrives in, which its owner wipes, as for a passphrase.
- *Conditional writes, never `PutDekWrapper`* (AC5). A member has one row per KEK kind, so any write leaves one recovery wrapper. `ReplaceDekWrapper` replaces only the wrapper read when the secret was issued, and `InsertDekWrapper` writes the first only while there is still none: of two secrets issued at once the second write is refused, so its member learns that the paper in their hand is worthless, where an unconditional write would silently void the first. A DEK older than the one the stored wrapper holds is refused before the derivation.
- *The cost and the salt* are a passphrase wrapper's: `current_cost` and 16 bytes of `getrandom(2)`. At 131 bits the stretch adds little; one cost keeps one floor, one ceiling and one limiter.
- *Text slots.* Two written secrets per planned adult are added to the text class (one typed, one being re-typed), and no more exist at once (`WRITTEN_SECRET_LIMIT`), so the slots planned for key texts stay theirs. The printed form is built beside the symbols in the secret's own slot. The pool still fits its 12 KiB, so the `LimitMEMLOCK` figure of Story 4.4 stands.
- *One request in flight* (D128). The rule stands in the sentence on every Argon2id derivation, so a recovery holds the same per-member mark as an unlock. The delay after a failed passphrase does not hold a recovery back, since a recovery is for who lost the passphrase.

**Files**
- `crates/vilicus-crypto/src/`: `written_secret.rs`, `written_secret/tests.rs`, `written_secret/ceremony.rs`, `written_secret/ceremony/tests.rs` (new), `argon2id.rs`, `argon2id/tests.rs`, `aws_lc.rs`, `aws_lc/tests.rs`, `error.rs`, `key/tests.rs`, `lib.rs`, `memory.rs`, `memory/testing.rs`, `memory/tests.rs`, `test_support.rs`
- `crates/vilicus-crypto/tests/written_secret_limit.rs` (new)
- `crates/vilicus-crypto/examples/key_memory/`: `checks.rs`, `material.rs`, `subject.rs`
- `crates/vilicus-core/src/`: `recovery.rs`, `recovery/tests.rs` (new), `unlock.rs`, `lib.rs`
- `crates/vilicus-storage/src/`: `wrappers.rs`, `wrappers/tests.rs`, `error.rs`
- `doc/key-management.md`

**Deviations**
- *AC2, "one wrong character"*: a look-alike typed for its symbol is read as that symbol, so it raises no error. Every character that reads as another symbol, or as none, does.
- *AC3, AC5*: the enrollment ceremony (9.1) and the recovery (9.13, 9.14) do not exist yet; the changes are written to `wrappers.db` by tests, with a household key of the testing hooks.
- *AC4, "never stored outside the wrapper derivation"*: shown inside the crate by the types, the wiped slots and the harness. The secret leaves once by `show`; what the client does with it is Story 9.1's.
- *Environment*: builds and gates ran in containers of the pinned image on an LF export of each commit; the working copy is a Windows checkout with CRLF line ends, on which `the_encoding_is_the_documented_layout` (Story 4.1) fails, because it looks for LF text in `lib.rs`. `ci/key_memory.py` ran from an LF clone, its containers capped to share the machine.

**Open points**
- **Drafted D160**, "Written secrets, the recovery secret and its wrapper", completing D6, D39, D113 and D128: "Context: FR-14 and FR-110 ask for a printed recovery secret that is easy to copy in any language, and Story 4.8's backup secret needs the same. Decision: a secret the Core generates for a person to write down has one text format, 7 groups of 5 symbols of a 29-symbol alphabet without look-alikes, which are read as the symbol they resemble; its first symbol is a mark of its kind and format version; 27 symbols are random (131 bits); the last symbol of each group is a check symbol, a weighted sum modulo 29 that includes the group's number, with the weights 2, 3, 4, 5 and -1, of which no one or more sum to 0. It detects every wrong symbol, one symbol misread the same way at any number of places, every swap of two different symbols and every misplaced group; it is an error-detecting code, not cryptography, and claims nothing of other miscopies of several symbols of a group. A mistyped secret is refused before any derivation, by the number of the first failing group and nothing more. A new secret is shown once and protects nothing before 3 of its groups, chosen uniformly, are re-typed and compared in constant time; a secret typed back opens and is never wrapped as a new one. The secrets held while a person types are bounded, beside the slots of the file key texts, and one more is refused as retryable. The recovery KEK is Argon2id of the 35 symbols at the passphrase's cost, through the one limiter, and a recovery is the member's one request in flight, as an unlock is, without the delay of failed passphrases. A recovery wrapper is written in one transaction, only over the wrapper read when its secret was issued, or only while there is still none, and never for a DEK older than the stored wrapper's. Consequences: of two secrets issued at once the second is refused rather than one voided in silence; a miscopy that passes the check costs one derivation; a change of alphabet, layout or check takes a new mark, and a reader of several formats chooses by the mark first; the secret leaves the crate once, when it is shown." No existing decision's text has to change.
- *Story 4.8*: the backup secret is a `SecretKind` of its own with another mark, which gives it every type and step above; `K` is used as the other mark by the tests and is not reserved. It counts in `WRITTEN_SECRET_LIMIT`.
- *Story 5.1*: the typed secret and the re-typed groups received over IPC are the Core's to keep in a buffer it wipes, and `tracing` must never format them.
- *Story 9.1*: compose the ceremony; bound the time a `ShownRecoverySecret` may wait, since at `WRITTEN_SECRET_LIMIT` of them no secret can be issued or typed (`WrittenSecretsExhausted`), and generate another secret when it expires; tell a member whose write is refused as `WrapperSuperseded` to destroy the paper. The derivation that issues a secret, like the one that changes a passphrase (Story 4.4), takes a permit but not the member's one request in flight: hold one ceremony per member here and in 9.14. The number of groups asked is the owner's to confirm.
- *Stories 9.13 and 9.14*: authentication, rate limiting and audit of attempts. A member's recoveries run one at a time, but nothing in `recovery.rs` slows or counts a wrong secret; `WrongSecret` is returned after a derivation, and `prepare_recovery` tells its caller whether the member has a recovery wrapper, which must not reach an unauthenticated client.

## Result

The first run, before the review; the section after it has the run on the reviewed code.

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
| AC2 (FR-14) | **Pass** (Deviations) | `the_code_detects_every_substitution_misreading_swap_and_misplaced_group` (the whole code), `every_mistyped_or_swapped_symbol_of_a_secret_is_refused_by_its_group` (every one of them, through the reader, on generated secrets), `a_group_out_of_place_is_refused`, `a_symbol_misread_the_same_way_everywhere_is_refused`, `one_in_twenty_nine_values_of_two_places_is_valid` (the limit), `an_error_says_no_more_than_the_group`. A derivation takes a checked type only. |
| AC3 (D6, FR-14) | **Pass** (Deviations) | `the_recovery_secret_opens_the_dek_the_passphrase_opens_until_it_is_replaced` (ignored, `argon2id` job): both wrappers in `wrappers.db`, the same DEK through both, at the version 1 cost. |
| AC4 (FR-7) | **Pass** (Deviations) | `every_choice_of_groups_is_as_likely` (over every byte), `the_groups_asked_vary`, `the_asked_groups_confirm_a_secret`, `a_wrong_group_is_refused_and_may_be_typed_again`; the `compile_fail` examples (shown twice, shown again, wrapped before it is confirmed, a typed one wrapped, formatted); `every_buffer_of_a_secret_is_wiped`; the harness's `recovery-core-live-only-in-pool` and `recovery-core-dropped`. |
| AC5 (D39, FR-14) | **Pass** (Deviations) | `a_new_recovery_wrapper_removes_the_previous_one_in_one_write` (one write, the old wrapper gone from the set and from the files, a late second secret refused), `of_two_first_recovery_wrappers_the_second_is_refused`, `a_first_wrapper_is_refused_once_there_is_one`, `a_dek_older_than_the_stored_wrappers_is_refused` (ignored, `argon2id` job); the AC3 test (the old secret is `WrongSecret`, the new one and the passphrase open). |
| AC6 (D128, D131) | **Pass** | `the_recovery_kek_is_argon2id_of_the_symbols_under_a_permit`, `the_crate_is_called_only_as_the_review_requires` (extended: every derivation of the product checks a permit first, and the callers are counted), `every_key_operation_is_within_the_scrub`, `a_bad_secret_or_header_is_refused_before_an_admission_is_asked_for`, `a_member_has_one_recovery_or_unlock_in_flight`; the harness's recovery path. |

## Review of 2026-12-22

One independent reading of the branch: 1 Medium, 3 Low, 5 Info. Each was checked against the code; all nine held.

| Finding | Fate |
|---|---|
| M1, two first issues silently void one paper | **Fixed.** `WrapperChange::InsertDekWrapper` writes a first wrapper only while there is none, in the write's transaction; otherwise `WrapperSuperseded`. `of_two_first_recovery_wrappers_the_second_is_refused`, `a_first_wrapper_is_refused_once_there_is_one`. |
| L1, one symbol misread the same way at both ends of a group passes | **Fixed.** Weights 2, 3, 4, 5, -1: no subset sums to 0 modulo 29. The proof covers every subset of places and every pair of symbols; the claim "one group in 29" is narrowed to what is counted. Known answers regenerated outside the crate; the version is unchanged, since no paper exists. |
| L2, the types do not tell a new secret from a typed one | **Fixed.** `ConfirmedSecret` and `TypedSecret` are distinct, for any kind of secret; `recovery_wrapper_change` and `derive_new_recovery_kek` take the first only, `prepare_recovery` the second only. The `compile_fail` examples compile once the type is the right one. |
| L3, written secrets can take the slots of key texts | **Fixed.** `WRITTEN_SECRET_LIMIT` written secrets at once, each in one slot, then `WrittenSecretsExhausted`; the class holds that many slots beyond those of key texts. `abandoned_secrets_never_take_the_slots_of_key_texts` takes them all on the real pool, then every key text planned. |
| I1, a stale DEK over a newer one | **Fixed.** `RecoveryRefused::StaleDek`, before the derivation. A first wrapper has no version to compare with. |
| I2, typed text not bounded before the guard | **Fixed.** Beyond four times the printed length a text is refused unread, before a slot is taken, and a re-typed group likewise. |
| I3, `OtherSecret` does not cover a changed layout | **Fixed** in the documentation: the mark is read last, since a mistyped mark must be reported as its group (AC2), and a reader of several formats chooses by the mark first. |
| I4, one request in flight per member | **Implemented.** D128 states it of every Argon2id derivation: a recovery and an unlock of one member share one mark. Rate limiting stays Story 9.13's, and the ceremonies' own derivations 9.1's and 9.14's (Open points). |
| I5, the wipe test sees 32 of 80 bytes | **Fixed.** The hook copies the whole slot. |

Also fixed: `the_working_memory_is_locked_advised_and_between_guard_pages` (Story 4.4) failed about once in 40 runs, when another test's thread mapped the freed range before the test looked at it. It now looks again; a mapping that is never unmapped still fails it.

**The run on the reviewed code**, merged with `feat/epic-4-keys` at `0de6443`, containers capped at 6 CPUs and 10 GB. At `59b19c2`, the last code commit:
- fmt, clippy, build; workspace tests 784 passed, 4 ignored, none failed; the Python unit tests (281) and the workspace, supply chain (also `--vendor`), SQLCipher source, packaging and release gate checks: all pass. The earlier commits after the merge pass fmt, clippy and the workspace tests too: `866994c` 776, `bbb4eed` 778, `1bea09c` 779, `7a9c626` 783 passed (the last one tested before a change of white space in one test file).
- `bash oracles/argon2id/run.sh`: `all Argon2id checks passed`, the 4 ignored tests included.
- `ci/key_memory.py` itself: `all key memory checks passed`, 93 `PASS`, no `FAIL`; `coredumpctl-no-entry-for-hardened-subjects` skipped, since this host does not pipe core dumps to systemd-coredump.
- `cargo deny --locked check`: advisories, bans, licenses and sources ok. `cargo vet --locked`: `Vetting Succeeded`. `cargo audit --json` judged by `ci/check_audit_report.py`: no vulnerability, 2 warnings, each a listed exception.
- 28 mutations, each caught: among them the unconditional first write in the Core and in the storage, the weights of ISBN-10, no limit on written secrets, no slots added for them, an unbounded typed text, a slot wiped for 32 bytes only, a stale DEK accepted, a recovery not marked in flight.
- The oracle and the key memory runs were made on the same code before that change of white space. Not run: the fuzz, `hpke-review`, `sqlcipher-regenerate` and `vm-smoke` jobs, and anything on GitHub's runners.
