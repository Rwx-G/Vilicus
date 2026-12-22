---
title: 'Internal security review of the hpke crate 0.15.3'
author: Rwx-G
story: doc/stories/story-4.6-household-key-hpke-wrap-with-ci-cross-test.md
date: 2026-12-22
---

# Internal security review of the `hpke` crate 0.15.3

Author: Rwx-G. Prepared with model assistance as AD-18 requires (Claude Opus 5.6, 2026-12-22). This is the review D120 reopens when the `hpke` version changes, under the D61 exception to D28. It follows `spikes/hpke-review/REVIEW.md`, the review of 0.13.0, whose finding and rule numbers it keeps. It is not an audit, and the crate is not audited: its README says that, to the authors' knowledge, nobody has performed a paid audit of it. Dispositions are the reviewer's and are marked **proposed**: they take effect when the owner approves them.

## 1. What was reviewed

| Item | Value |
|---|---|
| Crate | `hpke` 0.15.3, crates.io, released 2026-12-12 (crate changelog) |
| Upstream commit | `ae1e643ee77f8254c2688d29041a9e266b2be050` (github.com/rozbb/rust-hpke, from `.cargo_vcs_info.json`) |
| Package checksum | `3b4701beb608543585b5bfe6bb8e8b3cad9ed9164146917f438d40bd02878b38` (`Cargo.lock`) |
| Features | `default-features = false`, `x25519`, `alloc`, `aes` |
| Suite | Base mode, DHKEM(X25519, HKDF-SHA256) 0x0020, HKDF-SHA256 0x0001, AES-256-GCM 0x0002 (AD-18) |
| Source read | The files of `src/` these features compile, compared with 0.13.0; the modules of the other KEMs, KDFs and AEADs (`mlkem`, `xwing`, `nistp`, SHAKE, ChaCha20-Poly1305) were not reviewed |

Of the primitive crates that change with it, the code the suite reaches was read: `x25519-dalek` 3.0.0 (upstream commit `07bef73`), `curve25519-dalek` 5.1.0 (`d0d2dd7`), `aes-gcm` 0.11.1 (`2eff6cc`), `aes` 0.9.4 (`9a84f2f`), `ghash` 0.6.0 (`2ec2140`), `polyval` 0.7.3 (`b69f449`), and, for their features and their handling of secrets, `hkdf` 0.13.0 (`bfb3b20`), `hmac` 0.13.0 (`0236c8e`), `sha2` 0.11.3 (`9efc7ca`) and `digest` 0.11.3 (`2fb9ed8`). The field and scalar arithmetic, the AES rounds and the compression functions were not reviewed.

## 2. Method

1. Reading of the changes from 0.13.0 to 0.15.3 in the sources, with the changelog as an index, following every secret value from its creation to its drop.
2. The checks of the product, replayed on 0.15.3: the RFC 9180 vector, the cross-test and the known answers (`oracles/hpke`), the tests of `vilicus-crypto`, and its key memory harness.
3. A scratch crate, not committed, that links 0.13.0 and 0.15.3 side by side and compares 10 000 cases (section 4).
4. `cargo audit` and `cargo deny` on the workspace's lockfile and `cargo audit` on the oracle's, with the RustSec database of 2026-12-22 (commit `29d9e4e844651b31bd6068413007e75158cdb6e4`).

Not done: Miri, and any timing measurement.

## 3. What changed since 0.13.0

- **0.14.0:** `rand_core` 0.10; every function that takes a generator is renamed `*_with_rng`, and the old names draw from the operating system behind the `getrandom` feature; AES-GCM and ChaCha20-Poly1305 behind the features `aes` and `chacha`; the `_in_place` functions become `_inout`; more KEMs and KDFs; edition 2024.
- **0.14.1:** more secrets wiped in the KEMs.
- **0.15.0:** X25519 private keys clamped when read and written.
- **0.15.1 to 0.15.3:** documentation, an X-Wing variant, and a panic fixed with export-only contexts and SHAKE. None touches this suite.
- **Package:** the RFC 9180 vectors are no longer in it. `oracles/hpke/run.sh` downloads the published file at the pinned commit and the oracle checks its SHA-256.

The labels, the order of the key schedule, the KEM context, the nonce computation and the refusal of an all-zero DH output are unchanged (`src/kdf/two_stage_kdf.rs`, `src/kem/dhkem.rs`, `src/setup.rs`, `src/dhkex/x25519.rs` line 154). Section 3 of the 0.13.0 review therefore still states the conformance to RFC 9180, but for its last row: `SerializePrivateKey` and `DeserializePrivateKey` now clamp, as section 7.1.2 of the RFC asks (F3).

## 4. Compatibility with 0.13.0

Over 10 000 cases, with random inputs and plaintexts of 0 to 599 bytes:

- `DeriveKeyPair` gives the same public key, and the private key of 0.13.0 clamped; 9 679 of the 10 000 differ as bytes.
- The same ephemeral seed gives the same encapsulated key, ciphertext and tag.
- 0.15.3 opens with the private key bytes 0.13.0 returned, and 0.13.0 with those 0.15.3 returns.

The known answer of the household key wrap, computed first on 0.13.0, is unchanged. The backup key pair of Story 4.8 is one key pair under both versions. No Vilicus release has stored a private key, so there is nothing to migrate.

## 5. Findings

Severities are those of the 0.13.0 review. The primitive crates of the suite are `x25519-dalek`, `curve25519-dalek`, `aes-gcm`, `aes`, `ghash`, `polyval`, `hkdf`, `hmac`, `sha2` and `subtle`, with the crates they bring.

### F1. Medium. Private keys, DH outputs and AES-GCM key schedules not zeroized on drop

`hpke` now enables the `zeroize` feature of `x25519-dalek` itself, and with it that of `curve25519-dalek`. It still leaves the AES side out. The `zeroize` feature of `aes-gcm` 0.11.1 switches on those of `aes`, `ghash` and `polyval`, so naming `aes-gcm` alone is enough. The leak through `polyval`'s runtime detection is gone: 0.7.3 wipes the whole object whatever the backend (`src/lib.rs` lines 111 to 119), as `aes` 0.9.4 does (`src/lib.rs` lines 419 to 427).

Proposed disposition: **closed** by usage rule U1. `ci/check_supply_chain.py` verifies the five resolved features. The stack copies these crates still make while they run are F2's.

### F2. Low. Secret intermediates left in memory

Upstream now wipes the DH output bytes (`src/kem/dhkem.rs` lines 199 and 378), the 32 random bytes of the ephemeral key (`src/kem.rs` line 100), and compares private keys without copying them. Still not wiped:

- the pseudorandom keys `labeled_extract` returns, and the HKDF and HMAC states;
- the private key buffer of `DeriveKeyPair` (`src/dhkex/x25519.rs` line 172);
- the clamped scalar of the DH, in `mul_clamped` (`curve25519-dalek` `src/montgomery.rs` lines 150 to 162);
- the clamped scalar of each public key computed, the ephemeral one included, in `mul_base_clamped` (`src/edwards.rs` lines 990 to 998), and its radix-16 digits (`src/backend/serial/scalar_mul/variable_base.rs` line 20 and its vector counterpart);
- temporaries of `aes`, `ghash` and `aes-gcm`: round keys spread over wide registers, the GHASH key, the tag mask.

The Core runs every HPKE call in a guarded call that scrubs 64 KiB of stack, public keys included. Its harness looks for 24 patterns after a wrap and 20 after an open and finds none. The same calls without the guard leave the AEAD key, its round keys, the GHASH key, the base nonce and other values on the stack, so those searches are known to find what they look for. For 15 of the 24 patterns and 13 of the 20, the two forms of the scalar among them, the unguarded call leaves nothing either: their absence proves nothing by itself, and rests on the depth of the scrub, which the harness measures on each path. The harness lists each of them with its reason.

`digest`, `hmac` and `sha2` now offer a `zeroize` feature, which nothing enables. Doing so would mean naming `sha2` in `vilicus-crypto`; the project chose not to, since the scrub covers that residue.

Proposed disposition: **accepted**, as before, now with the scrub as mitigation.

### F3. Low. Private keys not clamped on serialization

0.15.0 clamps in `from_bytes` (`src/dhkex/x25519.rs` line 96), through which every private key is made, so `to_bytes` returns clamped bytes. The Core's keys come from `DeriveKeyPair` alone, so the member private key wrapped under its DEK (Story 4.7) and the backup private key (Story 4.8) will be stored clamped. That is a property of where they come from: `MemberPrivateKey` keeps the bytes it is given, and a key imported unclamped would be stored so. It would work the same and have the same public key (`clamping_a_private_key_changes_nothing_it_does`). Two private keys are therefore the same key when their public keys are equal, not when their bytes are.

Proposed disposition: **closed** upstream. U7 stays, because equality is still not something the Core needs.

### F4. Low. The exception covers the primitive crates `hpke` brings

Unchanged in substance. The READMEs of `aes-gcm`, `aes`, `ghash` and `polyval` each still report one audit by NCC Group, made in 2020, on far older versions; the others report none. `hpke` now shares `digest` and the crates below it with `argon2` (D129), so a defect there touches both.

Proposed disposition: **accepted**, under D61 as D120 extends it.

### F5. Info. Error variants distinguish decapsulation from decryption failure

Unchanged. The new documentation calls the buffer undefined after a refused open, but `aes-gcm` 0.11.1 checks the tag before it decrypts (`src/lib.rs` lines 283 to 307): the buffer still holds the ciphertext (`every_refusal_is_the_same`).

Proposed disposition: **closed** by U6. The Core does not rely on the buffer's content after a refusal: a slot is wiped.

### F6. Info. No input reaches a panic

Keys, encapsulated keys and tags of a wrong length are refused with an error on 0.15.3 (scratch crate of section 2; the Core's profile takes arrays, so no wrong length reaches it). So are the 14 encodings of the small-order points, on seal and on open (`every_encoding_of_a_small_order_point_is_refused`). The panics the documentation adds concern an `info` near 2^16 bytes with one-stage KDFs, and the generator of the `getrandom` functions, which U3 keeps out.

Proposed disposition: **closed**.

### F7. Info. The sequence counter is 64 bits wide

Unchanged, and never reached by single-shot use. Proposed disposition: **closed**.

### F8. Info. Randomness cannot fail visibly

The generator traits are those of `rand_core` 0.10, still infallible for `hpke`; a seal still draws 32 bytes in one call. The functions without `_with_rng` would panic when the system generator fails.

A generator that fails is one case; one that repeats is another, as in a snapshot restored twice. A seal then uses the same ephemeral seed again, and only a different `info` or recipient gives it another AEAD key and nonce. In the household key wrap, the wrapper id does not provide that: its random bits come from the same generator and repeat too. The creation time does, to the millisecond. If it repeats as well, for the same member, version and recipient key, equal household keys give equal wrappers and show nothing, and different ones show their XOR, which gives one key to whoever has the other. The GHASH key of that nonce could then be computed too, which adds nothing: in base mode anyone who has the recipient's public key can already seal. The second case needs household keys that differ although they were made at one version under a generator that repeats.

Proposed disposition: **closed** for failure, by U3; **accepted** for repetition, by U3b as reworded here. `ci/primitive_sources.toml` forbids the `getrandom` feature.

### F9. Info. `DeriveKeyPair` takes any input length

Unchanged: an empty input is accepted. Proposed disposition: **closed** by U4, which the profile's 32-byte input type enforces.

### F10. Info. A later version fixes part of F1

Proposed disposition: **closed**, this review being the move it foresaw.

### F11. Info. Limits of the cross-test's independence

`hpke` 0.15.3 and the RustCrypto provider of `hpke-rs` 0.8.0 now use the same versions of the same primitive crates. That run still checks the HPKE layer, which is written independently, but nothing below it. Only the libcrux run is independent down to the primitives: its X25519, AES-GCM, HKDF and SHA-256 share no code with dalek or RustCrypto.

`hpke-rs-rust-crypto` takes `x25519-dalek` with its default features. Built beside it, the crates below `hpke` get `precomputed-tables`, so public keys come from a table that the Core does not ship: the Core multiplies the base point as it would any other. The oracle therefore runs a second time without that provider, against libcrux. In that build the crates below `hpke` have the versions and features of the workspace, which `run.sh` compares (`core-features-resolved`).

Proposed disposition: **accepted**. Both runs stay. The libcrux run on the Core's own features (`core-features`) is the one the gate of D61 rests on for the primitives, and it must not be dropped.

### F12. Medium. Base mode authenticates no sender

A property of the mode, unchanged. Proposed disposition: **accepted** with U10 and D121, as before.

### F13. Low. A non-canonical recipient public key seals but never opens

Unchanged: `PublicKey::from_bytes` still accepts any 32 bytes. Proposed disposition: **closed** in the profile, which refuses such a key and those of small order.

### F14. Info. New ways around the profile

The crate now always exports a module `danger` (streaming decryption, which releases plaintext before the tag is checked), and offers other KEMs, KDFs and a system generator behind features.

Proposed disposition: **closed** by U2 and U3. `ci/primitive_sources.toml` forbids the features. `the_profile_is_the_only_user_of_hpke` fails when another file of the crate names `hpke`, in any syntax, and when the profile names by a path a function that is not on its closed list. It reads the source as text, so it does not see what a macro would generate; the review of a change to that file remains the check for this.

### F15. Info. RUSTSEC-2026-0620 on `curve25519-dalek`

Scalar multiplications in the AVX-512 backend could be wrong before 5.1.0. The tree holds 5.1.0, which is patched. That backend is compiled only when the build asks for it or targets a CPU with AVX-512 IFMA and VL, which this project does not.

Proposed disposition: **closed**.

No High finding. No finding needs an upstream fix.

## 6. Constant-time behaviour

As in the 0.13.0 review, this rests on the primitive crates' own statements. In `hpke`, the all-zero DH check and the comparison of private keys use `subtle`; the branches that follow are on public results. The DH is the Montgomery ladder of `curve25519-dalek`. Public keys, the ephemeral one included, are not: they come from its Edwards multiplication of the base point by the clamped scalar (`x25519-dalek` `src/x25519.rs` line 258), which the crate states to be constant-time, with table lookups that read every entry. `aes` and `polyval` select hardware instructions at run time, or constant-time software. `ctutils` is at 0.4.8, past RUSTSEC-2026-0385.

## 7. Usage rules Vilicus must follow

They replace those of the 0.13.0 review.

- **U1.** `hpke` is pinned with `=` to 0.15.3; any version change reopens this review. `vilicus-crypto` names `aes-gcm` with its `zeroize` feature, and CI verifies that `x25519-dalek`, `aes`, `aes-gcm`, `ghash` and `polyval` resolve with theirs (F1).
- **U2.** Only the AD-18 profile: base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, through one Core module that fixes the suite and the mode in its types. No other mode, KEM, KDF, AEAD, exporter use or `danger` function without a review of that path (F14).
- **U3.** Single-shot only, one seal per stored value, with a fresh ephemeral key per seal, through the `_with_rng` function; the generator is an adapter over the operating system's that aborts on failure, and the crate's `getrandom` feature stays off (F8).
- **U3b.** The `info` of every seal binds a value unique to that seal. If the generator repeats, a value it drew repeats with the ephemeral seed, so each use states which bound value does not come from it, and what two seals would show if that value repeated too (F8). A value that repeats while the plaintext changes, as the sequence number of a backup made twice from one snapshot, is not enough by itself.
- **U4.** `DeriveKeyPair` is called only with at least 32 bytes of input keying material (F9).
- **U5.** Wrapped keys are opened with `single_shot_open_inout_detached`, in place, into a Core-owned, locked buffer that is wiped after use and on failure (F2, F5).
- **U6.** Every HPKE error maps to one refusal; the variant is neither shown to a client nor used to branch (F5).
- **U7.** Private keys are never compared, and are read and written only by this crate. Those `DeriveKeyPair` makes, the only ones the Core has, are stored clamped. The Core's private key type implements no equality (F3).
- **U8.** Recipient public keys are accepted only after their authentication, and only in canonical form (F13).
- **U9.** `info` and the additional data bind the context as key management section 2 fixes them.
- **U10.** A key opened from HPKE is used only after it is confirmed against a value the party that wrote the wrap could not have produced (F12).

## 8. Results

On 2026-12-22, in `rust:1.99-trixie@sha256:e259494b14672950a909b4c54527e19d29cae6ebf980672114c8bb85e5594e4a`, with the toolchain of `rust-toolchain.toml`:

- RFC 9180 vector of the suite: passes through the Core's profile and through `hpke-rs` with each provider.
- Cross-test, seed `0x56494c4943555331`, once per provider (RustCrypto, libcrux): 10 000 cases opened each way, 10 000 byte-identical seals, 20 000 tampered values refused by both. The spike also compared exported secrets; the Core's profile exports none.
- The same with libcrux alone, on the features the Core ships: same results.
- Known answer and 1 000 stored household key wraps per provider: byte-identical, opened both ways.
- Stack depth in a release build: up to 12 128 bytes for a wrap, 10 832 for an open, 7 616 for a public key, against a scrub of 65 536. In a development build, `curve25519-dalek` still needs `opt-level = 3`: without it a key derivation used 65 800 bytes.
- `cargo audit`: no vulnerability in either lockfile.
