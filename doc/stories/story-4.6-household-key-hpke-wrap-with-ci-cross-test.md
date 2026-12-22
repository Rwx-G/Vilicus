---
title: 'Household key HPKE wrap with CI cross-test'
epic: 4
story: 6
status: review
author: Rwx-G
created: 2026-10-16
implements: [AD-18, D61, D107, FR-7, DC-40, NFR-7, D120, D131]
---

# Story 4.6: Household key HPKE wrap with CI cross-test

As an adult,
I want the household key wrapped to each adult's public key with HPKE, checked in CI against an independent implementation,
So that any unlocked adult can share the household partition with a locked adult, on a construction whose correctness is tested on every merge.

**Acceptance Criteria:**

**AC1 (AD-18, FR-7)**
**Given** a new household
**When** the Core creates the household key
**Then** it is 256 random bits with a version number, held only in locked memory and in HPKE wrappers
**And** it is wrapped to an adult's public key with HPKE base mode, DHKEM(X25519, HKDF-SHA256) and AES-256-GCM from the `hpke` crate, in a versioned public-key wrapper of `doc/key-management.md` section 9

**AC2 (D61, D107, D120)**
**Given** the workspace CI
**When** `vilicus-crypto` tests run
**Then** the RFC 9180 test vector for the suite passes: the suite's entry (mode 0, KEM 0x0020, KDF 0x0001, AEAD 0x0002) of the CFRG HPKE test-vector file that RFC 9180 references, since Appendix A prints none for this suite, kept as the subset of `spikes/hpke-review/vectors/` with its `SHA256SUMS` and source record
**And** the cross-test moved from Story 1.2 (`spikes/hpke-review/tests/cross_test.rs`) runs against `hpke-rs` 0.8.0, declared as a dev-dependency only, once with its RustCrypto provider and once with its libcrux provider, and agrees on 10 000 random cases in both directions with byte-identical seals under queued randomness, from the fixed seed `0x56494c4943555331`

**AC3 (D61)**
**Given** the shipped `vilicus` binary
**When** the crate graph check runs
**Then** the independent HPKE implementation is not a dependency of any shipped crate

**AC4 (NFR-7, D61)**
**Given** the code comments, crate documentation and any document the story touches
**When** they describe the `hpke` crate
**Then** they state the D28 exception of D61 and the internal review, and never call the crate audited (a CI grep fails on that wording next to `hpke`)

**AC5 (DC-40, AD-18)**
**Given** a household key wrapper
**When** an unwrap is attempted with another member's private key or a modified encapsulated key
**Then** it fails with a typed error and no partial plaintext

**AC6 (D120, AD-18)**
**Given** the Core's HPKE code
**When** it is reviewed against the usage rules U1 to U10 of `spikes/hpke-review/REVIEW.md` section 7
**Then** each rule holds and has its test: `hpke` pinned `=0.13.0` (any version change reopens the review) with the `zeroize` features of `x25519-dalek`, `aes`, `aes-gcm`, `ghash` and `polyval` enabled and the resolved features checked in CI (U1); the AD-18 suite in base mode only, fixed in the types (U2); single-shot seals with a fresh ephemeral key from an OS-generator adapter that aborts on failure (U3); an `info` that binds a value unique to each seal (U3b); `DeriveKeyPair` with at least 32 bytes of input (U4); wrapped keys opened in place into the locked pool, never through the `Vec`-returning `single_shot_open` (U5); one refusal for every HPKE error (U6); private keys never compared (U7); recipient keys used only after their authentication (U8, Story 4.7); `info` = `vilicus/v1/hk/wrap/` with the member identifier and the HK version, and the permanent MAC as additional data (U9, D119); every opened key confirmed before use (U10, D121 in Story 4.7)
**And** every HPKE call runs under the stack scrub guard of Story 4.2 AC8 and keeps no RustCrypto AES-GCM object on the heap, because an HPKE call leaves its key schedule and the GHASH key on the stack, which `polyval`'s x86_64 backend never wipes (D131; REVIEW.md F1 and F2 measured by Story 1.10).

**Decision tasks:**
- [x] (Approved by the owner, 2026-12-22.) The owner approves the dispositions of `spikes/hpke-review/REVIEW.md` (13 findings, none High, each closed or accepted by the author) before FR-8 code, as D120 requires (gate HPKE-2); FR-8 code then implements D121.

The independent HPKE implementation is settled by D120: `hpke-rs` 0.8.0 with its RustCrypto and libcrux providers, a dev-dependency only (the libcrux provider shares no primitive code with `hpke`, REVIEW.md F11).

**Dependencies:**
- Story 1.2 (HPKE review done state and the cross-test)
- Story 2.2 (the spike's CI job, whose first green run completes the D120 gate)
- Story 4.2 (locked pool and stack scrub guard)
- Story 4.3 (key hierarchy and `wrappers.db`)

**References:**
- `doc/architecture-spine.md` AD-18, AD-3
- `doc/decisions.md` D28, D61, D107, D119, D120, D121, D131
- `doc/key-management.md` sections 2, 5, 9 and 10
- `doc/prd.md` FR-7, section 9
- `spikes/hpke-review/` (`REVIEW.md`, `src/lib.rs` as the reference shape, `tests/`)
- `doc/qa/gates/1.2-hpke-internal-review-and-cross-test.yml` (HPKE-1, HPKE-2)

## Implementation Notes

**What was built**
- `hpke =0.15.3` in `vilicus-crypto` (`x25519`, `alloc` and `aes`), with `aes-gcm` named to switch on `zeroize` for the AES side (U1). The story was first built on 0.13.0; the owner moved it on 2026-12-22 (Deviations). Each package that enters `Cargo.lock` has a `cargo vet` exemption, and those with build-time code were read and are listed in `ci/build_time_code.toml`. One crate enters in a second version, `syn` 2.0.119, which the procedural macros below `hpke` use beside the `syn` 3 of `serde_derive`; `deny.toml` skips it with that reason.
- `doc/qa/hpke-review-0.15.3.md`: the review D120 asks for when the version changes. Its 15 dispositions are proposed; the owner approves them. The approval ticked above covers the 13 findings of the 0.13.0 review only.
- `crates/vilicus-crypto/src/hpke_profile.rs`: the only file that names `hpke`. It fixes the suite and base mode (U2), offers the in-place single-shot seal and open only (U3, U5), takes its generator from `getrandom(2)` and aborts when that fails (U3), derives key pairs from exactly 32 bytes (U4), has one refusal (U6) and refuses a recipient key that is not canonical or of small order (F13).
- `crates/vilicus-crypto/src/household_wrap.rs`: `MemberPrivateKey`, without equality (U7), `MemberPublicKey` (stored form), `PublicKeyWrapper` (stored form, 112 bytes) and `HouseholdKey::generate`. The permanent MAC is the additional data. A wrap is a method of `AuthenticatedRecipient`, which borrows the household key it was authenticated under (U8), and an opened wrap is an `UnconfirmedHouseholdKey`, which derives nothing (U10). Only the tests and the `testing` feature can make the first or confirm the second; Story 4.7 adds the product's way.
- `oracles/hpke`: the cross-test of Story 1.2 against the Core's profile, the RFC 9180 vector through both implementations, the comparison of the vector subset with the upstream file, and 1 000 stored wraps per provider, whose `info` and header are written out by hand. It runs twice, with both providers and with libcrux alone, since the RustCrypto provider switches on features of the crates below `hpke` that the Core does not ship. It runs in the new `hpke-oracle` job, with an advisory gate on its lockfile. `run.sh` downloads the upstream vector file, which `hpke` no longer ships, and the oracle checks its SHA-256.
- `ci/check_hpke_wording.py` (AC4), run by `workspace-policy`.
- The key memory harness gets the paths `hpke-wrap` and `hpke-open`: the key schedule, the scalar forms and the AES round keys are recomputed by the harness with aws-lc-rs.

**Deviations**
- *The version of `hpke` (AC2, AC6, U1):* the criteria name 0.13.0 and the U1 lines of the spike. 0.13.0 brings `curve25519-dalek` 4.1.3, which RUSTSEC-2026-0620 covers, so the gates could pass only with an exception for a vulnerability. The owner chose to move to 0.15.3, which brings the patched 5.1.0. The usage rules are now those of `doc/qa/hpke-review-0.15.3.md`, with the same numbers. Public keys and wraps are the same bytes; private keys are now clamped when serialized.
- *The spike's job retired:* `hpke-review` ran 0.13.0, whose lockfile now fails its advisory step. `hpke-oracle` takes over the vectors, the cross-test and the audit on the version the Core ships, runs on every merge and keeps the check's name, "Crypto - HPKE vectors and cross-test". The spike and its lockfile stay as the record of Story 1.2, replayed by hand with `run.sh` or the `hpke` phase of `e2e/run.sh`.
- *A changed rule, shared crates in `check_primitive_sources`:* `argon2` and `hpke` now share `digest` and the crates below it, and a crate had to be reached through one source only. It may now be reached through several, each of which must bring its own primitive crates; any other path to it still fails.
- *Where the oracle lives (AC2):* the story says a dev-dependency; D153, later, keeps an oracle outside the workspace with its own lockfile, and is followed.
- *A changed rule, `check_oracles`:* an oracle's lockfile could hold only what the workspace's holds, which `hpke-rs` cannot meet. An oracle's table may now give a reason (`unvendored`); then every package must come from crates.io with a checksum, a package both lockfiles hold must have one checksum, and the dependencies of the tested crates must be at the workspace's versions. `hpke` alone uses it, which a test pins, and the `argon2id` oracle keeps the old rule. `independent` names the `hpke-rs` packages, none of which the workspace's lockfile may hold (AC3).
- *A changed rule, `check_primitive_sources`:* U1 makes a member name crates that `hpke` brings, which counted as reaching them another way. `brought_features` requires the features, and `features_named_by` declares which member may name which crate for them, `vilicus-crypto` and `aes-gcm` alone. Any other member's edge, or another crate, is refused.
- *`info` (AC6, U9):* it holds, after the member and the version, the wrapper's 32-byte header, so that the wrapper id and the creation time separate the `info` of two seals (U3b) and the header is authenticated. D119 lists the member and the version only. See D158 below.
- *Not stored yet:* Story 4.3 left the `wrappers.db` table of the household key wraps to this story. No product code can make a wrap before Story 4.7 authenticates a recipient, so the table, its first sealed write and the wrap of the member private key under the DEK are left to it.
- *Development builds:* `curve25519-dalek` is built with `opt-level = 3`. Rechecked on 5.1.0: unoptimized, an HPKE key derivation uses 65 800 bytes of stack, more than the 64 KiB scrub.
- *`oracles/argon2id/Cargo.lock`:* refreshed, since it locks the dependencies of `vilicus-crypto`; without it the `argon2id` job fails on `--frozen`.

**Proposed decision text, D158 (provisional number; `doc/decisions.md` is not edited here)**

> ## D158. `hpke` 0.15.3, the public-key wrapper, its HPKE `info`, and an oracle with a tree of its own
>
> Amends D61, D119, D120 and D153. Context: story 4.6 writes the HPKE wrap of the household key. `hpke` 0.13.0, which D120 passed, brings a `curve25519-dalek` that RUSTSEC-2026-0620 covers. Key management section 9 names a public-key wrapper without its encoding; the review of `hpke` asks for a value unique to each seal in the `info` (U3b), which the member and the household key version of D119 are not; `hpke-rs` brings packages the workspace does not lock, where D153 holds an oracle to the workspace's; and usage rule U1 has `vilicus-crypto` name crates that only `hpke` may bring. Decision: the Core uses `hpke` 0.15.3, reviewed in `doc/qa/hpke-review-0.15.3.md`, whose usage rules U1 to U10 replace those of the 0.13.0 review; the cross-test and the vectors run in CI on the crate the Core ships, in the `hpke-oracle` job, and the spike's job is retired. The exception of D61 covers the primitive crates 0.15.3 brings. A version 1 public-key wrapper is a fixed big-endian encoding of 112 bytes: format version, HPKE KEM, KDF and AEAD identifiers as RFC 9180 numbers them, two bytes each; the creation time in signed UTC milliseconds, eight bytes; the wrapper id, a UUIDv7; the encapsulated key, 32 bytes; the ciphertext, 32 bytes; the tag, 16 bytes. Version 1 means base mode. A stored member public key is its format version, its KEM identifier and its 32 bytes, refused unless canonical. The `info` is the label `vilicus/v1/hk/wrap/`, its end byte, then the member identifier, the household key version and the wrapper's first 32 bytes, each length-prefixed as D153 fixes; the additional data is the permanent MAC tag. The wrapper id is drawn where the seal is made, from the creation time and the operating system's generator, so two seals share an `info` only if both repeat. A generator that repeats, in a snapshot restored twice, repeats the id's random bits together with the ephemeral seed, and only the creation time, in milliseconds, then separates two wraps for one member and version. If it repeats too, the two seals use one AEAD key and nonce: equal household keys give equal wrappers, which show nothing, and different ones show their XOR. This is accepted, because it takes two different household keys made at one version, for one public key, in one millisecond, under a generator that repeats; binding a value made from the household key would close it at the cost of a more complex format. It is not accepted for a seal whose plaintext changes, such as a backup's: story 4.8 states which value, not drawn from the generator, separates two of its seals, and a sequence number that a restored snapshot repeats is not enough by itself. A wrap is made only from a recipient whose permanent MAC verified under the key being wrapped, and an opened household key can do nothing until it is confirmed; both are types. An oracle may lock packages the workspace does not when its table in `ci/crate_graph.toml` says why; the dependencies of the crates it tests stay at the workspace's versions, its packages come from crates.io with checksums, its job audits its lockfile, and the workspace's lockfile holds none of the implementations it names as independent. A primitive source may require features of the crates it brings, and only the member its entry declares for a crate, `vilicus-crypto` for `aes-gcm`, may name that crate, for that purpose alone. Two primitive sources may share a crate they both bring. Consequences: moving a wrap to another id or creation time makes it unopenable; a change of KEM is a new identifier, refused by an older Core; private keys made by `DeriveKeyPair`, the only ones the Core has, are stored clamped, and two private keys are compared by their public keys; `hpke` and the RustCrypto provider of `hpke-rs` now use the same primitive crates, so the libcrux provider is the independent check of the primitives and stays in the cross-test, which also runs with it alone, on the features the Core ships; any change of the `hpke` version reopens the review.

Proposed wording for key management section 2, "HK wrap": "HPKE base mode with `info = "vilicus/v1/hk/wrap/" || member_id || hk_version || header`, where `header` is the wrapper's bytes before the encapsulated key, and, as additional data, the permanent MAC tag, so a wrap opens only next to the MAC, and with the id and creation time, it was made with."

## Result

All commands ran on 2026-12-22 in `rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a` (Docker Desktop on Windows), with the toolchain of `rust-toolchain.toml`, never on the working tree: on fresh clones in `tmpfs`, or with the worktree mounted read-only.

| Criterion | Status | Evidence |
|---|---|---|
| AC1 (AD-18, FR-7) | **Pass** | `a_household_key_is_random_and_versioned`, `a_wrapped_household_key_opens_for_its_member`, `stored_forms_are_refused_not_repaired`; `a_wrap_matches_the_known_answer`, whose bytes the oracle computes with both `hpke-rs` providers. Creating a household, which calls this, is a later story's. |
| AC2 (D61, D107, D120) | **Pass** (Deviations) | `the_profile_matches_the_rfc_9180_vector` and `the_vector_subset_is_the_recorded_file` in `cargo test`; `bash oracles/hpke/run.sh`: `all HPKE checks passed`, with 10 000 cases per provider from seed `0x56494c4943555331`, opened both ways, byte-identical seals 10 000, 20 000 tampered values refused by both. |
| AC3 (D61) | **Pass** | `check_workspace.py` holds the `hpke-rs` packages out of the workspace's lockfile, so out of every crate; a lockfile with `hpke-rs` added is refused. |
| AC4 (NFR-7, D61) | **Pass** | `python3 ci/check_hpke_wording.py`: passed; `lib.rs` edited to claim the opposite is refused. |
| AC5 (DC-40, AD-18) | **Pass** | `another_private_key_or_an_edited_encapsulated_key_opens_nothing`: `CryptoError::Open` and no key, the slot wiped on drop. |
| AC6 (D120, AD-18) | **Pass** | U1: `check_supply_chain.py` (`brought_features`, `features_named_by`) and `the_feature_only_crates_are_never_named`. U2, U3, U5: `the_profile_is_the_only_user_of_hpke`; U3 also `a_failed_generator_aborts`, `the_generator_fills_every_draw_anew`. U3b: `under_a_repeated_generator_the_creation_time_separates_two_wraps`, `two_wraps_share_neither_an_ephemeral_key_nor_an_id`. U4: the 32-byte input type. U6: `every_refusal_is_the_same`, `every_encoding_of_a_small_order_point_is_refused`. U7: the `compile_fail` doc test of `MemberPrivateKey`. U8, U10: the doc tests of `AuthenticatedRecipient` and `UnconfirmedHouseholdKey`, `nothing_but_tests_can_skip_the_authentication_or_the_confirmation`; the MAC and the confirmation are Story 4.7's. U9: `the_info_is_the_label_the_member_the_version_and_the_header`, `every_binding_of_a_wrap_is_checked`. Scrub: the key memory paths below. |

**Gates**
The runs below are those of the branch after the review, merged with the strength check and minicbor (D161).

- The merge and each commit after it that changes code or a check, on a fresh clone: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --frozen --config ci/cargo-vendored.toml -- -D warnings`, `cargo test --workspace --frozen --config ci/cargo-vendored.toml` (808 passed at the last one, 2 ignored, none failed), the CI unit tests, `check_workspace.py` and `check_supply_chain.py`: exit 0.
- At the last of them: `cargo build --workspace`, `check_supply_chain.py --vendor`, `check_packaging.py`, `check_sqlcipher_source.py`, `release_gates.py check`, `check_hpke_wording.py`: exit 0. `cargo vet --locked` (0.10.2): `Vetting Succeeded (8 fully audited, 65 exempted)`.
- `cargo deny --locked check` (0.20.2): `advisories ok, bans ok, licenses ok, sources ok`. `cargo audit` (0.22.2), judged by `check_audit_report.py`: passed on the workspace's lockfile and on the `argon2id` oracle's, without a warning, and on the `hpke` oracle's, with the listed one on `proc-macro-error2`; no vulnerability in any. `dcbor`, `chrono` and `paste` are in none of the three.
- `ci/key_memory.py`, its five groups: 96 `PASS`, no `FAIL`, one `SKIP` (the `coredumpctl` check, which needs a host that pipes core dumps to systemd). `hpke-wrap` and `hpke-open`: the keys in the pool alone while live, and none of the 24 and 20 patterns after the drop; deepest stack use 12 112 and 10 832 bytes. The same calls without the guard leave the AEAD key, its round keys and GHASH key and the base nonce on the stack. Most other key schedule values and the X25519 scalar forms are left by neither shape, so their absence shows nothing by itself; each is listed with its reason, and no found copy confirms the two scalar forms.
- `bash oracles/hpke/run.sh`: `all HPKE checks passed`, in both builds, with the same features below `hpke` as the workspace in the second.
- `bash oracles/argon2id/run.sh`: `all Argon2id checks passed`, as in the two runs before the review. The first run of the move to 0.15.3 ended with `1 check(s) failed`; its log was cut to the last lines, so the check is not known. Files of the mounted worktree were being edited during that run, and the failure did not come back.

**Mutations**, each refused by the check named:
- `info` without the header, the member or the version: the known answer, the `info` test and the binding or wrong-key test; the first also by the oracle's wraps.
- The MAC dropped from both sides: the RFC vector, the binding test, and the oracle's vector, cross-test and wraps.
- A non-canonical recipient accepted, a generator failure ignored, a refused open ignored, another KEM accepted in a stored form: one or two unit tests each.
- `aes-gcm` without `zeroize`, `hpke` with `getrandom` or at another version than reviewed; the oracle's `hpke` tree on another `ghash`: `check_supply_chain.py`; `check_workspace.py`.
- One of two primitive sources left out of the shared coverage: `check_supply_chain.py`, on `digest` and five others; the coverage not computed at all: the CI unit tests.
- A wrong clamping in the oracle's vector test: the oracle.
- The stack scrub removed: both HPKE paths of the harness, and others.

After the review, run again on the merged branch; those above were run before it:
- `aes-gcm` named by `vilicus-gateway`, `x25519-dalek` by `vilicus-crypto`, the declared edge given to another member: `check_supply_chain.py`; the old exemption put back: the two new CI unit tests.
- A failed draw ignored in `OsGenerator`: `a_failed_generator_aborts`; a generator that fills nothing: two unit tests.
- `SuiteKem::gen_keypair_with_rng` in the profile, `use hpke as h;` in another file: `the_profile_is_the_only_user_of_hpke`.
- An ungated constructor that returns `Result<Self, _>`: `nothing_but_tests_can_skip_the_authentication_or_the_confirmation`.
- The creation time and the id's time left out of the `info`: `under_a_repeated_generator_the_creation_time_separates_two_wraps` and three others.
- An ordinary point among the small-order ones: `every_encoding_of_a_small_order_point_is_refused`.
- The oracle's Core-path build with its default features: `core-features-resolved`.
- A claim of an audit in the sentence after one on HPKE: `check_hpke_wording.py`.

**Not run:** the jobs on GitHub's runners (nothing was pushed), the retired spike, `sqlcipher-regenerate`, `fuzz` and `vm-smoke` (nothing under them changed), and the reference host.

## Review

An independent review, read-only, of the move to 0.15.3 on 2026-12-22 found nothing High or Medium, 5 Low and 7 Info. Each finding was checked against the code first, and all hold.

| # | Finding | Fate |
|---|---|---|
| 1 | Low. Any workspace crate could name any crate of `brought_features` | **Fixed.** `features_named_by` declares the member and the crate; a second member, or another crate, is refused, and a crate shared by two sources stays covered, with a test for each. |
| 2 | Low. "No two seals share an `info`, even under a generator that repeats" is too strong | **Claim corrected, design kept.** The code comment, F8 and U3b of the review and D158 say what separates two seals, what a full repeat shows, why it is accepted here, and what Story 4.8 must state. |
| 3 | Low. The oracle builds the crates below `hpke` with features the Core does not ship | **Fixed.** The features differed (`precomputed-tables` on both dalek crates). The oracle runs a second time with libcrux alone, and `core-features-resolved` compares versions and features with the workspace's. |
| 4 | Low. The source check of U2, U3 and U5 misses calls through the type aliases | **Fixed.** Every function the profile names by a path is on a closed list, and no other file names `hpke` in any syntax. What a macro would generate is not seen, as F14 says. |
| 5 | Low. The test of U8 and U10 can miss a constructor | **Fixed.** Any use of the type's name or of `Self` in product code fails. A macro, or a free function of that file taking the key out, is not seen, as the test says; Story 4.7 replaces it. |
| 6 | Info. Clamping holds for derived keys only | **Fixed** in F3, U7 and D158. |
| 7 | Info. Comments cite the superseded review | **Fixed.** |
| 8 | Info. F2 and section 6 leave out the public key path and the limits of the harness | **Fixed.** |
| 9 | Info. The replay of the 14 small-order encodings is not in the tree | **Fixed:** `every_encoding_of_a_small_order_point_is_refused`. |
| 10 | Info. The wording check misses a claim split over two sentences | **Fixed** for a next sentence that starts with "it" or "the crate"; the remaining limit is in its docstring. |
| 11 | Info. The abort test does not reach the generator | **Fixed.** The child process draws from an `OsGenerator` whose source fails. |
| 12 | Info. Documents to align | **Fixed** in `ci/primitive_sources.toml`, key management section 10, the spine and the decision task above. |
