//! The planted material: one file of fresh random secrets the harness writes for each run, and
//! the patterns it recomputes from them. The subject reads each secret straight into a slot of
//! its pool, so the only copies in its memory are those the code under test makes.

use std::fs;
use std::io;
use std::path::Path;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use aws_lc_rs::agreement::{self, UnparsedPublicKey, X25519};
use aws_lc_rs::cipher::{AES_256, EncryptingKey, UnboundCipherKey};
use aws_lc_rs::hmac;
use vilicus_crypto::{
    Argon2idParams, AuditKey, InboxPublicKey, InstanceKey, Label, MEMBER_PUBLIC_KEY_LEN,
    MemberPrivateKey, MemberPublicKey, MemberPublicKeys, PartitionRoot, PermanentMac, SymmetricKey,
    label, testing,
};
use vilicus_types::{Id, ModuleName, UtcMillis};

use crate::backup;

/// A secret of the material file: its byte offset; every secret is 32 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field(pub u64);

/// A key held and dropped, for the copy, crash and signal paths.
pub const KEY: Field = Field(0);
/// A key encryption key.
pub const KEK: Field = Field(32);
/// The key wrapped under [`KEK`].
pub const DEK: Field = Field(64);
/// The parent of a derivation.
pub const PARENT: Field = Field(96);
/// Bytes kept in ordinary heap memory as the control of the fork and core dump checks; not a key.
pub const MARKER: Field = Field(128);
/// A partition root, a member DEK, whose module file key is derived (Story 4.3).
pub const ROOT: Field = Field(160);
/// A household key, whose `wrappers.db` set MAC key is derived (Story 4.3).
pub const HOUSEHOLD: Field = Field(192);
/// The instance key, also written alone to [`credential_path`], as its systemd credential is.
pub const INSTANCE: Field = Field(224);
/// A member's passphrase: 32 random bytes, which the subject writes out as 64 lowercase hex
/// digits, the text it derives from (Story 4.4).
pub const PASSPHRASE: Field = Field(256);
/// A member's recovery secret: 32 random bytes, from which [`recovery_text`] makes its printed form
/// (Story 4.5).
pub const RECOVERY: Field = Field(288);
/// A member's X25519 private key, which opens a wrap of [`HOUSEHOLD`] (Story 4.6).
pub const MEMBER_KEY: Field = Field(320);
/// The 32 bytes the wrap path's seal draws its ephemeral key from (Story 4.6).
pub const EPHEMERAL_SEED: Field = Field(352);
/// An enrollment token, the first 16 bytes of its field (Story 4.7).
pub const TOKEN: Field = Field(384);
/// The private key of a temporary certificate, a P-256 scalar (Story 7.1): random bytes, which are one but
/// once in about 2^32.
pub const SETUP_KEY: Field = Field(416);
/// The key of the challenges of logins (Story 7.6).
pub const LOGIN_KEY: Field = Field(448);
const FILE_LEN: usize = 480;
const SECRET_LEN: usize = 32;

/// The label and context of the derivation the subject runs.
pub const DERIVE_LABEL: Label = label!("vilicus/v1/test/key-memory");
pub const DERIVE_CONTEXT: &[u8] = b"key-memory";

/// The member whose DEK the file key path plants, the module of its file, the versions.
pub const MEMBER: &str = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f";
pub const MODULE: &str = "tasks";
pub const ROOT_VERSION: u32 = 1;
pub const GENERATION: u32 = 0;
pub const HOUSEHOLD_VERSION: u32 = 1;
/// The counter and the records of the set the set MAC path seals.
pub const SET_COUNTER: u64 = 7;
pub const SET_RECORDS: [&[u8]; 2] = [b"a wrapper record", b"a public key record"];

/// The Argon2id cost of the passphrase path: below the floor, so that its working memory, locked,
/// fits the main group's `RLIMIT_MEMLOCK` beside the pool; four lanes and three passes, as the
/// version 1 cost has.
pub const ARGON2ID_COST: Argon2idParams = Argon2idParams {
    memory_kib: 1024,
    passes: 3,
    lanes: 4,
};
/// A cost whose working memory is above the main group's 8 MiB `RLIMIT_MEMLOCK`.
pub const ARGON2ID_OVER_MEMLOCK: Argon2idParams = Argon2idParams {
    memory_kib: 16 * 1024,
    passes: 1,
    lanes: 1,
};
/// The salt of the passphrase path.
pub const ARGON2ID_SALT: [u8; 16] = *b"vilicus-km-salt!";
/// Argon2id's type `y` in H0 (RFC 9106 section 3.2).
const ARGON2ID_TYPE: u32 = 2;

/// The member of [`MEMBER`].
pub fn member() -> Id {
    MEMBER.parse().expect("the harness's member id")
}

/// The instance key's credential beside the material file at `material`.
pub fn credential_path(material: &Path) -> std::path::PathBuf {
    material.with_file_name("instance.credential")
}

/// The creation time and the id of the wrap of the wrap path.
pub fn wrap_identity() -> (UtcMillis, Id) {
    let created_at = UtcMillis::from_millis(1_793_577_600_000).expect("the harness's instant");
    let id = Id::new_v7(created_at, [7; 10]).expect("the harness's wrapper id");
    (created_at, id)
}

/// The public keys of [`member`], the first being [`MEMBER_KEY`]'s, and their permanent MAC under
/// [`HOUSEHOLD`], beside the material file at `material`: the wrap path seals to the first, and must
/// not hold the private key.
pub fn recipient_path(material: &Path) -> std::path::PathBuf {
    material.with_file_name("recipient.bin")
}

/// The public keys and the permanent MAC of [`recipient_path`].
pub fn recipient(material: &Path) -> io::Result<(MemberPublicKeys, PermanentMac)> {
    let stored = fs::read(recipient_path(material))?;
    let (member_key, rest) = stored.split_at(MEMBER_PUBLIC_KEY_LEN);
    let (inbox_key, permanent_mac) = rest.split_at(MEMBER_PUBLIC_KEY_LEN);
    let public_keys = MemberPublicKeys {
        member: member(),
        member_key: MemberPublicKey::from_bytes(member_key).map_err(other)?,
        inbox_key: InboxPublicKey::from_bytes(inbox_key).map_err(other)?,
    };
    Ok((
        public_keys,
        PermanentMac::from_bytes(permanent_mac).map_err(other)?,
    ))
}

/// The stored permanent MAC of `public_keys` under the household key `hk`, computed here from its
/// definition (`doc/key-management.md` section 2).
fn stored_permanent_mac(hk: &[u8; SECRET_LEN], public_keys: [&[u8]; 2]) -> Vec<u8> {
    let version = HOUSEHOLD_VERSION.to_be_bytes();
    let member = member().to_bytes();
    let prk = hmac::Key::new(hmac::HMAC_SHA256, &hkdf_prk(hk));
    let mut info = hkdf_info("vilicus/v1/pubkey-mac/", &[&member, &version]);
    info.push(1);
    let key = hmac::Key::new(hmac::HMAC_SHA256, hmac::sign(&prk, &info).as_ref());
    let mut input = Vec::new();
    for field in [&member[..], public_keys[0], public_keys[1]] {
        input.extend_from_slice(&u16::try_from(field.len()).expect("short").to_be_bytes());
        input.extend_from_slice(field);
    }
    [
        &[0, 1, 0, 1][..],
        &version,
        hmac::sign(&key, &input).as_ref(),
    ]
    .concat()
}

/// The stored wrap of [`HOUSEHOLD`] that the open path opens, beside the material file.
pub fn wrapper_path(material: &Path) -> std::path::PathBuf {
    material.with_file_name("wrapper.bin")
}

/// One pattern: a name for the report and the bytes to look for.
#[derive(Clone, PartialEq, Eq)]
pub struct Pattern {
    pub name: String,
    pub bytes: Vec<u8>,
}

pub fn pattern(name: impl Into<String>, bytes: impl AsRef<[u8]>) -> Pattern {
    Pattern {
        name: name.into(),
        bytes: bytes.as_ref().to_vec(),
    }
}

/// The harness's copy of the material.
pub struct Material {
    bytes: Vec<u8>,
}

impl Material {
    /// Draws fresh secrets and writes them to `path`.
    pub fn generate(path: &Path) -> io::Result<Material> {
        let mut bytes = vec![0_u8; FILE_LEN];
        // Clamping changes nothing in one private key in 32, and two patterns would then be one: the
        // backup key, which is derived, is drawn again.
        loop {
            aws_lc_rs::rand::fill(&mut bytes).map_err(other)?;
            let drawn = Material {
                bytes: bytes.clone(),
            };
            if backup::clamping_changes_the_private_key(&drawn)? {
                break;
            }
        }
        // Clamping clears this bit: one random key in 32 is its own clamped form, and the two
        // patterns would then be one.
        bytes[usize::try_from(MEMBER_KEY.0).map_err(other)?] |= 1;
        fs::write(path, &bytes)?;
        let material = Material { bytes };
        fs::write(credential_path(path), material.get(INSTANCE))?;
        Ok(material)
    }

    pub fn get(&self, field: Field) -> [u8; SECRET_LEN] {
        let start = usize::try_from(field.0).expect("small offset");
        self.bytes[start..start + SECRET_LEN]
            .try_into()
            .expect("32 bytes")
    }

    /// The passphrase of [`PASSPHRASE`]: its 64 lowercase hex digits.
    pub fn passphrase(&self) -> String {
        passphrase_text(&self.get(PASSPHRASE))
    }

    /// The patterns of the passphrase path: the passphrase, H0 recomputed from RFC 9106 section
    /// 3.2, the KEK, and the first and last block of each lane once the derivation is done, the
    /// last ones being what the KEK is hashed from (review finding F1). The KEK and the blocks come
    /// from the argon2 crate run in the harness's own memory.
    pub fn argon2id(&self) -> io::Result<Vec<Pattern>> {
        argon2id_patterns("passphrase", self.passphrase().as_bytes(), &ARGON2ID_SALT)
    }

    /// The patterns of the recovery path: the secret as it is printed, then those of the
    /// derivation from its symbols, without hyphens (Story 4.5).
    pub fn recovery(&self) -> io::Result<Vec<Pattern>> {
        let printed = recovery_text(&self.get(RECOVERY));
        let mut patterns = argon2id_patterns(
            "symbols",
            printed.replace('-', "").as_bytes(),
            &ARGON2ID_SALT,
        )?;
        patterns.push(pattern("printed", printed.as_bytes()));
        Ok(patterns)
    }

    /// The key `vilicus_crypto::testing::derive_key` derives from [`PARENT`], computed by the crate in the
    /// harness's own pool, which the caller has locked.
    pub fn derived(&self, path: &Path) -> io::Result<[u8; SECRET_LEN]> {
        let file = fs::File::open(path)?;
        let parent = testing::key_from_file(&file, PARENT.0)?;
        let child = testing::derive_key(&parent, DERIVE_LABEL, &[DERIVE_CONTEXT]).map_err(other)?;
        testing::with_key(&child, |bytes| *bytes).map_err(other)
    }

    /// The module file key `vilicus_crypto` derives from the DEK of [`ROOT`], computed by the
    /// crate in the harness's own pool.
    pub fn file_key(&self, path: &Path) -> io::Result<[u8; SECRET_LEN]> {
        let file = fs::File::open(path)?;
        let dek = testing::member_dek_from_file(&file, ROOT.0, member(), ROOT_VERSION)?;
        let key = dek
            .file_key(&ModuleName::from_static(MODULE), GENERATION)
            .map_err(other)?;
        testing::with_key(&key, |bytes| *bytes).map_err(other)
    }

    /// The home partition root and the `core.db` key the instance key of [`INSTANCE`] derives,
    /// read from its credential by the crate in the harness's own pool.
    pub fn instance_children(
        &self,
        path: &Path,
    ) -> io::Result<([u8; SECRET_LEN], [u8; SECRET_LEN])> {
        let instance = InstanceKey::from_credential(&credential_path(path), 1).map_err(other)?;
        let home = instance.home_partition_root().map_err(other)?;
        let core = instance.core_metadata_key().map_err(other)?;
        Ok((
            testing::with_key(&home, |bytes| *bytes).map_err(other)?,
            testing::with_key(&core, |bytes| *bytes).map_err(other)?,
        ))
    }

    /// The MAC key of the `core.db` rows the instance key of [`INSTANCE`] derives.
    pub fn rows_key(&self, path: &Path) -> io::Result<[u8; SECRET_LEN]> {
        let instance = InstanceKey::from_credential(&credential_path(path), 1).map_err(other)?;
        let key = instance.core_rows_key().map_err(other)?;
        testing::with_key(&key, |bytes| *bytes).map_err(other)
    }

    /// The key of the parameters in audit entries the instance key of [`INSTANCE`] derives.
    pub fn parameters_key(&self, path: &Path) -> io::Result<[u8; SECRET_LEN]> {
        let instance = InstanceKey::from_credential(&credential_path(path), 1).map_err(other)?;
        let key = instance.audit_parameters_key().map_err(other)?;
        testing::with_key(&key, |bytes| *bytes).map_err(other)
    }

    /// The key of the audit spool the instance key of [`INSTANCE`] derives.
    pub fn spool_key(&self, path: &Path) -> io::Result<[u8; SECRET_LEN]> {
        let instance = InstanceKey::from_credential(&credential_path(path), 1).map_err(other)?;
        let key = instance.audit_spool_key().map_err(other)?;
        testing::with_key(&key, |bytes| *bytes).map_err(other)
    }

    /// The key of the records for the audit sink the instance key of [`INSTANCE`] derives.
    pub fn sink_key(&self, path: &Path) -> io::Result<[u8; SECRET_LEN]> {
        let instance = InstanceKey::from_credential(&credential_path(path), 1).map_err(other)?;
        let key = instance.audit_sink_key().map_err(other)?;
        testing::with_key(&key, |bytes| *bytes).map_err(other)
    }

    /// The key of the audit log's chain that [`INSTANCE`], read as the audit key, derives.
    pub fn chain_key(&self, path: &Path) -> io::Result<[u8; SECRET_LEN]> {
        let audit = AuditKey::from_credential(&credential_path(path)).map_err(other)?;
        let key = audit.chain_key().map_err(other)?;
        testing::with_key(&key, |bytes| *bytes).map_err(other)
    }

    /// The `wrappers.db` set MAC key the household key of [`HOUSEHOLD`] derives.
    pub fn set_key(&self, path: &Path) -> io::Result<[u8; SECRET_LEN]> {
        let file = fs::File::open(path)?;
        let hk = testing::household_key_from_file(&file, HOUSEHOLD.0, HOUSEHOLD_VERSION)?;
        let key = hk.wrapper_set_key().map_err(other)?;
        testing::with_key(&key, |bytes| *bytes).map_err(other)
    }

    /// Writes what the household key wrap paths read beside the material file at `path`: the
    /// recipient's public key, and a wrap made in the harness's own pool under an ephemeral key of
    /// the operating system's generator.
    pub fn write_wrap_files(&self, path: &Path) -> io::Result<()> {
        let file = fs::File::open(path)?;
        let hk = testing::household_key_from_file(&file, HOUSEHOLD.0, HOUSEHOLD_VERSION)?;
        let private_key = testing::member_private_key_from_file(&file, MEMBER_KEY.0, member())?;
        let member_key = private_key.public_key().map_err(other)?.to_bytes();
        // Any public key serves as the inbox's.
        let inbox_key = MemberPrivateKey::generate(member())
            .and_then(|key| key.public_key())
            .map_err(other)?
            .to_bytes();
        let mac = stored_permanent_mac(&self.get(HOUSEHOLD), [&member_key, &inbox_key]);
        fs::write(
            recipient_path(path),
            [&member_key[..], &inbox_key, &mac].concat(),
        )?;
        let (public_keys, permanent_mac) = recipient(path)?;
        let wrapper = hk
            .authenticate(&public_keys, &permanent_mac)
            .and_then(|recipient| recipient.wrap_household_key(wrap_identity().0))
            .map_err(other)?;
        fs::write(wrapper_path(path), wrapper.to_bytes())
    }

    /// The patterns of the open of the wrap at [`wrapper_path`]: both keys, the forms the scalar
    /// multiplication gives the private key, and every value of the HPKE key schedule.
    pub fn hpke_open(&self, path: &Path) -> io::Result<Vec<Pattern>> {
        let wrapper = fs::read(wrapper_path(path))?;
        let private_key = self.get(MEMBER_KEY);
        let encapsulated_key = wrapper[32..64].try_into().map_err(other)?;
        Ok([
            vec![
                pattern("member-key", private_key),
                pattern("hk", self.get(HOUSEHOLD)),
            ],
            scalar_forms("member-key", &private_key),
            hpke_schedule(
                &x25519(&private_key, &encapsulated_key)?,
                &encapsulated_key,
                &x25519_public(&private_key)?,
                &household_wrap_info(&wrapper[..32]),
            )?,
        ]
        .concat())
    }

    /// The patterns of the wrap path: the household key, and those of its seal.
    pub fn hpke_wrap(&self) -> io::Result<Vec<Pattern>> {
        let recipient = x25519_public(&self.get(MEMBER_KEY))?;
        let info = household_wrap_info(&wrap_header());
        let mut patterns = vec![pattern("hk", self.get(HOUSEHOLD))];
        patterns.extend(self.hpke_seal_to(&recipient, &info)?);
        Ok(patterns)
    }

    /// The patterns of a seal to `recipient` under `info`: the ephemeral seed, private key and its
    /// forms, and every value of the HPKE key schedule.
    pub fn hpke_seal_to(&self, recipient: &[u8; 32], info: &[u8]) -> io::Result<Vec<Pattern>> {
        let seed = self.get(EPHEMERAL_SEED);
        let (prk, ephemeral) = derive_key_pair(&seed)?;
        Ok([
            vec![
                pattern("eph-seed", seed),
                pattern("eph-prk", &prk),
                pattern("eph-key", ephemeral),
            ],
            hmac_state_patterns("eph-prk", &prk),
            scalar_forms("eph-key", &ephemeral),
            hpke_schedule(
                &x25519(&ephemeral, recipient)?,
                &x25519_public(&ephemeral)?,
                recipient,
                info,
            )?,
        ]
        .concat())
    }
}

/// The first 32 bytes of the wrap path's wrapper (`doc/key-management.md` section 9): the format
/// version, the suite, the creation time and the id.
pub fn wrap_header() -> Vec<u8> {
    let (created_at, id) = wrap_identity();
    [
        &[0x00, 0x01, 0x00, 0x20, 0x00, 0x01, 0x00, 0x02][..],
        &created_at.as_millis().to_be_bytes(),
        &id.to_bytes(),
    ]
    .concat()
}

/// The HPKE `info` of the wrap of [`HOUSEHOLD`] to [`member`] under the wrapper header `header`.
pub fn household_wrap_info(header: &[u8]) -> Vec<u8> {
    hkdf_info(
        "vilicus/v1/hk/wrap/",
        &[
            &member().to_bytes(),
            &HOUSEHOLD_VERSION.to_be_bytes(),
            header,
        ],
    )
}

/// X25519 of `private_key` and `public_key`, by aws-lc-rs.
pub fn x25519(private_key: &[u8; 32], public_key: &[u8; 32]) -> io::Result<[u8; 32]> {
    let private_key =
        agreement::PrivateKey::from_private_key(&X25519, private_key).map_err(other)?;
    agreement::agree(
        &private_key,
        UnparsedPublicKey::new(&X25519, public_key),
        other("X25519 refused the public key"),
        |shared| shared.try_into().map_err(other),
    )
}

pub fn x25519_public(private_key: &[u8; 32]) -> io::Result<[u8; 32]> {
    let private_key =
        agreement::PrivateKey::from_private_key(&X25519, private_key).map_err(other)?;
    let public_key = private_key.compute_public_key().map_err(other)?;
    public_key.as_ref().try_into().map_err(other)
}

/// The suite identifiers of RFC 9180's KEM and key schedule for the Core's suite.
const KEM_SUITE: [u8; 5] = *b"KEM\x00\x20";
const HPKE_SUITE: [u8; 10] = *b"HPKE\x00\x20\x00\x01\x00\x02";

/// RFC 9180 section 4, `LabeledExtract`.
fn labeled_extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, salt);
    let labeled = [b"HPKE-v1", suite, label, ikm].concat();
    hmac::sign(&key, &labeled).as_ref().to_vec()
}

/// RFC 9180 section 4, `LabeledExpand`, for at most one block of output.
fn labeled_expand(suite: &[u8], prk: &[u8], label: &[u8], info: &[u8], len: u8) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, prk);
    let labeled = [&[0, len][..], b"HPKE-v1", suite, label, info, &[1]].concat();
    hmac::sign(&key, &labeled).as_ref()[..usize::from(len)].to_vec()
}

/// RFC 9180 section 7.1.3, `DeriveKeyPair` for X25519: its pseudorandom key and the private key.
pub fn derive_key_pair(ikm: &[u8; 32]) -> io::Result<(Vec<u8>, [u8; 32])> {
    let prk = labeled_extract(&KEM_SUITE, b"", b"dkp_prk", ikm);
    let private_key = labeled_expand(&KEM_SUITE, &prk, b"sk", b"", 32);
    Ok((prk, private_key.try_into().map_err(other)?))
}

/// Whether the harness's own HPKE computation gives every secret of the RFC 9180 vector of the
/// Core's suite. The values the patterns are made of are then the right ones whether or not a run
/// finds a copy of them.
pub fn hpke_schedule_matches_the_rfc_vector() -> io::Result<bool> {
    const VECTOR: &str =
        include_str!("../../tests/data/hpke/rfc9180-base-x25519-sha256-aes256gcm.json");
    let field = |name: &str| -> io::Result<Vec<u8>> {
        let digits = VECTOR
            .split_once(&format!("\"{name}\": \""))
            .and_then(|(_, rest)| rest.split_once('"'))
            .map(|(digits, _)| digits)
            .ok_or_else(|| other(format!("no {name} in the vector")))?;
        (0..digits.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&digits[at..at + 2], 16).map_err(other))
            .collect()
    };
    let key = |name: &str| -> io::Result<[u8; 32]> {
        field(name)?
            .try_into()
            .map_err(|_| other(format!("{name} is not 32 bytes")))
    };
    let (_, ephemeral) = derive_key_pair(&key("ikmE")?)?;
    let (_, recipient) = derive_key_pair(&key("ikmR")?)?;
    let (encapsulated_key, public_key) = (key("enc")?, key("pkRm")?);
    let dh = x25519(&ephemeral, &public_key)?;
    let patterns = hpke_schedule(&dh, &encapsulated_key, &public_key, &field("info")?)?;
    let mut agrees = ephemeral == key("skEm")?
        && recipient == key("skRm")?
        && x25519_public(&ephemeral)? == encapsulated_key
        && x25519(&recipient, &encapsulated_key)? == dh;
    for (name, expected) in [
        ("shared-secret", "shared_secret"),
        ("schedule-secret", "secret"),
        ("aead-key", "key"),
        ("base-nonce", "base_nonce"),
        ("exporter-secret", "exporter_secret"),
    ] {
        let expected = field(expected)?;
        agrees &= patterns
            .iter()
            .any(|pattern| pattern.name == name && pattern.bytes == expected);
    }
    Ok(agrees)
}

pub fn hmac_state_patterns(name: &str, key: &[u8]) -> Vec<Pattern> {
    let (ipad, opad) = hmac_states(key);
    vec![
        pattern(format!("{name}-hmac-ipad"), ipad),
        pattern(format!("{name}-hmac-opad"), opad),
    ]
}

/// The secrets of an HPKE base-mode context from the X25519 output `dh` (RFC 9180 sections 4.1 and
/// 5.1), the HMAC states keyed with them, and the AEAD key's round keys and GHASH key.
pub fn hpke_schedule(
    dh: &[u8; 32],
    encapsulated_key: &[u8; 32],
    recipient: &[u8; 32],
    info: &[u8],
) -> io::Result<Vec<Pattern>> {
    let eae_prk = labeled_extract(&KEM_SUITE, b"", b"eae_prk", dh);
    let kem_context = [encapsulated_key.as_slice(), recipient].concat();
    let shared_secret = labeled_expand(&KEM_SUITE, &eae_prk, b"shared_secret", &kem_context, 32);
    let context = [
        vec![0],
        labeled_extract(&HPKE_SUITE, b"", b"psk_id_hash", b""),
        labeled_extract(&HPKE_SUITE, b"", b"info_hash", info),
    ]
    .concat();
    let secret = labeled_extract(&HPKE_SUITE, &shared_secret, b"secret", b"");
    let expand = |label: &[u8], len| labeled_expand(&HPKE_SUITE, &secret, label, &context, len);
    let key: [u8; 32] = expand(b"key", 32).try_into().map_err(other)?;
    let mut patterns = vec![
        pattern("dh", dh),
        pattern("eae-prk", &eae_prk),
        pattern("shared-secret", &shared_secret),
        pattern("schedule-secret", &secret),
        pattern("base-nonce", expand(b"base_nonce", 12)),
        pattern("exporter-secret", expand(b"exp", 32)),
        pattern("aead-key-round-keys", &aes_256_round_keys(&key)[32..]),
    ];
    for (name, value) in [
        ("eae-prk", &eae_prk),
        ("shared-secret", &shared_secret),
        ("schedule-secret", &secret),
    ] {
        patterns.extend(hmac_state_patterns(name, value));
    }
    patterns.extend(aead_key("aead-key", &key)?);
    Ok(patterns)
}

/// The forms curve25519-dalek 5.1.0 gives a private key: clamped, and in the signed radix-16 digits
/// of its variable-base multiplication (`Scalar::as_radix_16`, private to the crate).
pub fn scalar_forms(name: &str, private_key: &[u8; 32]) -> Vec<Pattern> {
    let mut clamped = *private_key;
    clamped[0] &= 248;
    clamped[31] = clamped[31] & 127 | 64;
    let mut digits = [0_i8; 64];
    for (pair, byte) in digits.as_chunks_mut::<2>().0.iter_mut().zip(clamped) {
        *pair = [byte & 15, byte >> 4].map(u8::cast_signed);
    }
    for index in 0..63 {
        let carry = (digits[index] + 8) >> 4;
        digits[index] -= carry << 4;
        digits[index + 1] += carry;
    }
    vec![
        pattern(format!("{name}-clamped"), clamped),
        pattern(format!("{name}-radix-16"), digits.map(i8::cast_unsigned)),
    ]
}

/// AES-256's key expansion (FIPS 197 section 5.2): the 15 round keys, the first two being the key.
/// Like SHA-256 above, the scanner's own, which protects nothing;
/// `aes_round_keys_match_the_standard` holds it to the standard's example on each run.
fn aes_256_round_keys(key: &[u8; 32]) -> Vec<u8> {
    let multiply = |mut a: u8, mut b: u8| {
        let mut product = 0;
        while b != 0 {
            if b & 1 == 1 {
                product ^= a;
            }
            a = (a << 1) ^ if a & 0x80 == 0 { 0 } else { 0x1b };
            b >>= 1;
        }
        product
    };
    let substitute = |byte: u8| {
        let inverse = (0..=255)
            .find(|other| multiply(byte, *other) == 1)
            .unwrap_or(0);
        (0..5).fold(0x63, |sum, turn| sum ^ inverse.rotate_left(turn))
    };
    let mut words: Vec<[u8; 4]> = key.as_chunks::<4>().0.to_vec();
    let mut round = 1;
    for index in 8..60 {
        let mut word = words[index - 1];
        if index % 8 == 0 {
            word.rotate_left(1);
            word = word.map(substitute);
            word[0] ^= round;
            round = multiply(round, 2);
        } else if index % 8 == 4 {
            word = word.map(substitute);
        }
        for (byte, before) in word.iter_mut().zip(words[index - 8]) {
            *byte ^= before;
        }
        words.push(word);
    }
    words.concat()
}

/// Whether [`aes_256_round_keys`] gives the last round key of FIPS 197's AES-256 example (appendix
/// A.3).
pub fn aes_round_keys_match_the_standard() -> bool {
    let key = [
        0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77,
        0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14,
        0xdf, 0xf4,
    ];
    let last = [
        0xfe, 0x48, 0x90, 0xd1, 0xe6, 0x18, 0x8d, 0x0b, 0x04, 0x6d, 0xf3, 0x44, 0x70, 0x6c, 0x63,
        0x1e,
    ];
    aes_256_round_keys(&key).ends_with(&last)
}

/// The HKDF `info` of `label` and `parts` as `vilicus_crypto` builds it (D153): the label, its 0x00
/// end byte, then each part with its length as a `u16` big-endian.
pub fn hkdf_info(label: &str, parts: &[&[u8]]) -> Vec<u8> {
    let mut info = label.as_bytes().to_vec();
    info.push(0x00);
    for part in parts {
        let len = u16::try_from(part.len()).expect("a short part");
        info.extend_from_slice(&len.to_be_bytes());
        info.extend_from_slice(part);
    }
    info
}

/// The HKDF `info` of the module file key of the file key path: `vilicus/v1/db/`, the module, the
/// partition (0x03 then the member id), the root version and the generation.
pub fn file_key_info() -> Vec<u8> {
    let mut partition = vec![0x03];
    partition.extend_from_slice(&member().to_bytes());
    hkdf_info(
        "vilicus/v1/db/",
        &[
            MODULE.as_bytes(),
            &partition,
            &ROOT_VERSION.to_be_bytes(),
            &GENERATION.to_be_bytes(),
        ],
    )
}

/// The HKDF `info` of the set MAC key: `vilicus/v1/hk/wrappers-set-mac/` and the household key
/// version.
pub fn set_key_info() -> Vec<u8> {
    hkdf_info(
        "vilicus/v1/hk/wrappers-set-mac/",
        &[&HOUSEHOLD_VERSION.to_be_bytes()],
    )
}

/// The patterns of an HKDF-SHA-256 derivation from `ikm` named `name`: the PRK, the two HMAC
/// states it keys, and the inner digest of the extract.
pub fn hkdf_intermediates(name: &str, ikm: &[u8]) -> Vec<Pattern> {
    let prk = hkdf_prk(ikm);
    let (ipad, opad) = hmac_states(&prk);
    vec![
        pattern(format!("{name}-hkdf-prk"), &prk),
        pattern(format!("{name}-prk-hmac-ipad"), ipad),
        pattern(format!("{name}-prk-hmac-opad"), opad),
        pattern(format!("{name}-extract-inner"), extract_inner(ikm)),
    ]
}

/// The patterns of an AES-256-GCM key `name`: the key, and its GHASH key H = AES-256(key, 0^128),
/// raw and in the POLYVAL form a GCM implementation keeps (`mulX_POLYVAL(byte-reverse(H))`).
pub fn aead_key(name: &str, key: &[u8; SECRET_LEN]) -> io::Result<Vec<Pattern>> {
    let mut h = [0_u8; 16];
    EncryptingKey::ecb(UnboundCipherKey::new(&AES_256, key).map_err(other)?)
        .map_err(other)?
        .encrypt(&mut h)
        .map_err(other)?;
    let mut reversed = h;
    reversed.reverse();
    Ok(vec![
        pattern(name, key),
        pattern(format!("{name}-gcm-h"), h),
        pattern(format!("{name}-gcm-h-polyval"), polyval_mulx(reversed)),
    ])
}

/// Multiplication by x in POLYVAL's field, as GHASH implementations store their key.
fn polyval_mulx(block: [u8; 16]) -> [u8; 16] {
    let value = u128::from_le_bytes(block);
    let high = value >> 127;
    let shifted = (value << 1) ^ high ^ (high << 127) ^ (high << 126) ^ (high << 121);
    shifted.to_le_bytes()
}

/// The pseudorandom key HKDF-SHA-256 extracts from `ikm` with no salt: HMAC-SHA-256 under a key
/// of zeroes, which an empty key is.
pub fn hkdf_prk(ikm: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, &[]);
    hmac::sign(&key, ikm).as_ref().to_vec()
}

pub fn other(error: impl std::fmt::Debug) -> io::Error {
    io::Error::other(format!("{error:?}"))
}

/// The planted key of `field`, read into a slot of the pool.
pub fn planted(file: &fs::File, field: Field) -> io::Result<SymmetricKey> {
    testing::key_from_file(file, field.0)
}

/// Lowercase hex of `bytes`, as SQLCipher's raw key text writes a key.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The patterns of SQLCipher's raw key text of `key`: its 64 hex digits, and the whole text.
pub fn key_text(key: &[u8; SECRET_LEN]) -> Vec<Pattern> {
    key_text_named("key", key)
}

/// [`key_text`] with the patterns named after `name`.
pub fn key_text_named(name: &str, key: &[u8; SECRET_LEN]) -> Vec<Pattern> {
    let digits = hex(key);
    vec![
        pattern(format!("{name}-hex"), digits.as_bytes()),
        pattern(format!("{name}-text"), format!("x'{digits}'").as_bytes()),
    ]
}

// The HMAC states below are search patterns, recomputed from the planted secrets the way the
// spike did (spikes/locked-memory/src/patterns.rs, from the sha2 crate's `compress256`, which the
// workspace does not vendor). The SHA-256 compression function here is the scanner's, never used
// to protect anything; `sha256_compression_agrees_with_aws_lc` checks it against aws-lc-rs on
// each run, and the harness fails when they disagree.

const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// One SHA-256 compression of `block` into `state`.
fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0_u32; 64];
    for (index, word) in block.as_chunks::<4>().0.iter().enumerate() {
        w[index] = u32::from_be_bytes(*word);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let choice = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(choice)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(majority);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (word, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *word = word.wrapping_add(value);
    }
}

/// Whether [`compress`], over the padded blocks of a two-block message, gives the digest
/// aws-lc-rs computes for it: the check that the HMAC state patterns are the states SHA-256
/// keeps.
pub fn sha256_compression_agrees_with_aws_lc() -> bool {
    let message: Vec<u8> = (0..100_u8).collect();
    let mut padded = message.clone();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&(message.len() as u64 * 8).to_be_bytes());
    let mut state = SHA256_IV;
    for block in padded.as_chunks::<64>().0 {
        compress(&mut state, block);
    }
    let ours: Vec<u8> = state.iter().flat_map(|word| word.to_be_bytes()).collect();
    ours == aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &message).as_ref()
}

/// The two SHA-256 states an HMAC keyed with `key` keeps, after its ipad and its opad block, as
/// native-endian words: each lets its holder compute HMAC under the key.
pub fn hmac_states(key: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let state = |pad: u8| {
        let mut block = [pad; 64];
        for (byte, key_byte) in block.iter_mut().zip(key) {
            *byte ^= key_byte;
        }
        let mut words = SHA256_IV;
        compress(&mut words, &block);
        words
            .iter()
            .flat_map(|word| word.to_ne_bytes())
            .collect::<Vec<u8>>()
    };
    (state(0x36), state(0x5c))
}

/// The inner digest of HKDF-Extract with no salt, SHA-256 of the ipad block of an empty key then
/// `ikm`: with the opad state, it gives the PRK.
pub fn extract_inner(ikm: &[u8]) -> Vec<u8> {
    let mut data = vec![0x36_u8; 64];
    data.extend_from_slice(ikm);
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &data)
        .as_ref()
        .to_vec()
}

/// The patterns of an Argon2id derivation from `input`, called `name`, under `salt`
/// ([`Material::argon2id`]).
pub fn argon2id_patterns(name: &str, input: &[u8], salt: &[u8]) -> io::Result<Vec<Pattern>> {
    let (kek, blocks) = argon2id_blocks(ARGON2ID_COST, input, salt)?;
    let lanes = usize::try_from(ARGON2ID_COST.lanes).map_err(other)?;
    let lane_len = blocks.len() / lanes;
    let mut patterns = vec![
        pattern(name, input),
        pattern("h0", h0(ARGON2ID_COST, input, salt)),
        pattern("kek", kek),
    ];
    for lane in 0..lanes {
        for (place, index) in [("first", 0), ("last", lane_len - 1)] {
            let block = &blocks[lane * lane_len + index];
            patterns.push(pattern(format!("block-{lane}-{place}"), block_bytes(block)));
        }
    }
    Ok(patterns)
}

/// The printed form of the recovery secret whose random symbols the bytes of `secret` give.
pub fn recovery_text(secret: &[u8; SECRET_LEN]) -> String {
    /// The value of the recovery mark, `R`.
    const MARK_VALUE: usize = 23;
    written_text(MARK_VALUE, secret)
}

/// The printed form of the written secret of the mark `mark_value` and the symbols of `secret`,
/// written from the format's documentation (`src/written_secret.rs`) into one allocation: the crate
/// refuses it if the two disagree.
pub fn written_text(mark_value: usize, secret: &[u8; SECRET_LEN]) -> String {
    const ALPHABET: &[u8; 29] = b"0123456789ACDEFGHJKMNPQRTVWXY";
    let mut text = String::with_capacity(41);
    for group in 0..7 {
        if group > 0 {
            text.push('-');
        }
        let mut sum = group + 1;
        for place in 0..4 {
            let value = match 4 * group + place {
                0 => mark_value,
                at => usize::from(secret[at]) % 29,
            };
            sum += (place + 2) * value;
            text.push(char::from(ALPHABET[value]));
        }
        text.push(char::from(ALPHABET[sum % 29]));
    }
    text
}

/// The passphrase text of `secret`: its lowercase hex digits, written into one allocation of their
/// length, so that no reallocation leaves a partial copy behind.
pub fn passphrase_text(secret: &[u8; SECRET_LEN]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(2 * SECRET_LEN);
    for byte in secret {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    text
}

/// The crate's parameters of `cost`, with a 32-byte output.
pub fn argon2id_params(cost: Argon2idParams) -> io::Result<Params> {
    Params::new(cost.memory_kib, cost.passes, cost.lanes, Some(32)).map_err(other)
}

/// The KEK and the final blocks of Argon2id of `passphrase` and `salt` at `cost`, by the crate
/// into ordinary memory.
pub fn argon2id_blocks(
    cost: Argon2idParams,
    passphrase: &[u8],
    salt: &[u8],
) -> io::Result<([u8; SECRET_LEN], Vec<Block>)> {
    let params = argon2id_params(cost)?;
    let mut blocks = vec![Block::new(); params.block_count()];
    let mut kek = [0; SECRET_LEN];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(passphrase, salt, &mut kek, &mut blocks)
        .map_err(other)?;
    Ok((kek, blocks))
}

/// The bytes of a block, its words little-endian, as it lies in memory on x86_64.
pub fn block_bytes(block: &Block) -> Vec<u8> {
    block
        .as_ref()
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect()
}

/// H0 of RFC 9106 section 3.2 for Argon2id version 0x13 with no secret and no associated data.
pub fn h0(cost: Argon2idParams, passphrase: &[u8], salt: &[u8]) -> [u8; 64] {
    let mut input = Vec::new();
    for value in [
        cost.lanes,
        32,
        cost.memory_kib,
        cost.passes,
        0x13,
        ARGON2ID_TYPE,
    ] {
        input.extend_from_slice(&value.to_le_bytes());
    }
    for part in [passphrase, salt, &[], &[]] {
        let len = u32::try_from(part.len()).expect("a short input");
        input.extend_from_slice(&len.to_le_bytes());
        input.extend_from_slice(part);
    }
    blake2b_512(&input)
}

/// H' of RFC 9106 section 3.3 for a 1024-byte output, which makes the first two blocks of each
/// lane: r = 1024 / 32 - 2 = 30 digests of which the first 32 bytes are kept, then the 64 bytes
/// of the last.
pub fn h_prime_1024(input: &[u8]) -> Vec<u8> {
    let mut first = 1024_u32.to_le_bytes().to_vec();
    first.extend_from_slice(input);
    let mut digest = blake2b_512(&first);
    let mut out = digest[..32].to_vec();
    for _ in 2..=30 {
        digest = blake2b_512(&digest);
        out.extend_from_slice(&digest[..32]);
    }
    out.extend_from_slice(&blake2b_512(&digest));
    out
}

/// Whether H0 and H' as recomputed here give the first block of each lane that the argon2 crate
/// writes in one pass, which leaves those blocks as they were made: the check, on every run, that
/// the harness's own BLAKE2b, which recomputes the H0 pattern, is BLAKE2b.
pub fn blake2b_agrees_with_argon2(passphrase: &[u8]) -> io::Result<bool> {
    let cost = Argon2idParams {
        passes: 1,
        ..ARGON2ID_COST
    };
    let (_, blocks) = argon2id_blocks(cost, passphrase, &ARGON2ID_SALT)?;
    let lanes = usize::try_from(cost.lanes).map_err(other)?;
    let lane_len = blocks.len() / lanes;
    let h0 = h0(cost, passphrase, &ARGON2ID_SALT);
    Ok((0..lanes).all(|lane| {
        let mut input = h0.to_vec();
        input.extend_from_slice(&0_u32.to_le_bytes());
        input.extend_from_slice(&u32::try_from(lane).expect("lane").to_le_bytes());
        h_prime_1024(&input) == block_bytes(&blocks[lane * lane_len])
    }))
}

/// BLAKE2b's initialisation vector (RFC 7693 section 2.6).
const BLAKE2B_IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

/// BLAKE2b's message schedule (RFC 7693 section 2.7); rounds 10 and 11 reuse rows 0 and 1.
const BLAKE2B_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// BLAKE2b's mixing function G (RFC 7693 section 3.1).
fn blake2b_mix(v: &mut [u64; 16], [a, b, c, d]: [usize; 4], x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// BLAKE2b's compression function F (RFC 7693 section 3.2), with a byte counter below 2^64.
fn blake2b_compress(h: &mut [u64; 8], block: &[u8; 128], counter: u64, last: bool) {
    let mut m = [0_u64; 16];
    for (word, bytes) in m.iter_mut().zip(block.as_chunks::<8>().0) {
        *word = u64::from_le_bytes(*bytes);
    }
    let mut v = [0_u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&BLAKE2B_IV);
    v[12] ^= counter;
    if last {
        v[14] = !v[14];
    }
    for round in 0..12 {
        let s = &BLAKE2B_SIGMA[round % 10];
        blake2b_mix(&mut v, [0, 4, 8, 12], m[s[0]], m[s[1]]);
        blake2b_mix(&mut v, [1, 5, 9, 13], m[s[2]], m[s[3]]);
        blake2b_mix(&mut v, [2, 6, 10, 14], m[s[4]], m[s[5]]);
        blake2b_mix(&mut v, [3, 7, 11, 15], m[s[6]], m[s[7]]);
        blake2b_mix(&mut v, [0, 5, 10, 15], m[s[8]], m[s[9]]);
        blake2b_mix(&mut v, [1, 6, 11, 12], m[s[10]], m[s[11]]);
        blake2b_mix(&mut v, [2, 7, 8, 13], m[s[12]], m[s[13]]);
        blake2b_mix(&mut v, [3, 4, 9, 14], m[s[14]], m[s[15]]);
    }
    for (index, word) in h.iter_mut().enumerate() {
        *word ^= v[index] ^ v[index + 8];
    }
}

/// Unkeyed BLAKE2b with a 64-byte digest, the H of Argon2 (RFC 7693; RFC 9106 section 3.1). Test
/// code of the harness only, which recomputes the H0 pattern with it: no crate names `blake2`
/// (`doc/qa/argon2-review.md`, U1), and [`blake2b_agrees_with_argon2`] holds it to the argon2
/// crate's own BLAKE2b on every run.
pub fn blake2b_512(input: &[u8]) -> [u8; 64] {
    let mut h = BLAKE2B_IV;
    h[0] ^= 0x0101_0000 ^ 64;
    let blocks = input.len().div_ceil(128).max(1);
    for index in 0..blocks {
        let start = index * 128;
        let end = (start + 128).min(input.len());
        let mut block = [0_u8; 128];
        block[..end - start].copy_from_slice(&input[start..end]);
        let counter = u64::try_from(end).expect("a short input");
        blake2b_compress(&mut h, &block, counter, index + 1 == blocks);
    }
    let mut out = [0_u8; 64];
    for (bytes, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(h) {
        bytes.copy_from_slice(&word.to_le_bytes());
    }
    out
}
