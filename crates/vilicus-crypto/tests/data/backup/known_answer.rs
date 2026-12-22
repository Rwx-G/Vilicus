// The known answer of the backup key pair (Story 4.8, AC2), from the secret's text to the public key,
// included by the tests of `vilicus-crypto`, `oracles/argon2id` and `oracles/hpke`.
//
// Computed outside the crate: the text by a Python script from the documentation of
// `src/written_secret.rs`; the stretch by `openssl kdf` (OpenSSL 3.5, ARGON2ID); the private key by
// RFC 9180's `DeriveKeyPair` written with Python's `hmac`; the public key by an RFC 7748 ladder in
// Python, equal to `openssl pkey`'s. `oracles/argon2id` recomputes the stretch with libargon2 and
// OpenSSL, `oracles/hpke` the public key with hpke-rs. The costs are written out: they stay when the
// Core's current cost changes, as the cost of an older backup does.

/// The backup secret as printed.
pub const SECRET_TEXT: &str = "KC4M7-3E5Q3-3PHTT-A9A7A-EP470-C1A90-38857";

/// The salt: a label and its end byte.
pub const SALT: &[u8] = b"vilicus/v1/backup-secret\x00";

/// For each cost, m in KiB, t and p: the stretched secret, then the public key. The first is below
/// the floor and fits a test runner's locked memory; the second is the version 1 cost.
pub const CHAINS: [((u32, u32, u32), &str, &str); 2] = [
    (
        (1024, 3, 4),
        "12adf230e84387fe4250b401b6391a1a20d3d76e35e82e5910523a010fe165a4",
        "64b5450d897a9f097733747a10ddf9129d1bdbb409a6e36246f9a536c993bb68",
    ),
    (
        (393_216, 3, 4),
        "e67dab0bca1b487efe2ffd1eb832d449ec0523eaef6748f887be518162501bb3",
        "6e44ceb21deaaaf97ab87196559a22283c196a55241140733b0c6814ded9ef4c",
    ),
];
