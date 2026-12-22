//! The authentication of a member's public keys and of the household key they receive (Story 4.7,
//! AD-36, D119, D121), against the HKDF, HMAC and AES-256-GCM of hpke-rs's providers: every label,
//! context and message is written out here from its definition (D153, `doc/key-management.md` section
//! 2), never computed by the Core's code.

use std::fs::File;
use std::io::Write;

use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm};
use hpke_rs_crypto::types::TwoStageKdfAlgorithm;
use vilicus_crypto::{ConfirmationKey, EnrollmentToken, MemberKeyPairs, MemberPublicKeys, testing};
use vilicus_types::{Id, UtcMillis};

use crate::cases::{CaseRng, to_hex};
use crate::provider::Provider;

const CASES: usize = 200;

/// Format version 1, then HMAC-SHA-256.
const TAG_HEADER: [u8; 4] = [0, 1, 0, 1];

fn kdf() -> TwoStageKdfAlgorithm {
    KdfAlgorithm::HkdfSha256
        .try_into()
        .expect("HKDF has two stages")
}

/// HMAC-SHA-256, which HKDF-Extract is, its salt being the key.
pub fn hmac<P: Provider>(key: &[u8], message: &[u8]) -> Vec<u8> {
    P::kdf_extract(kdf(), key, message).expect("HMAC-SHA-256")
}

/// `label`, 0x00, then each part after its length in two bytes.
fn encoded(label: &str, parts: &[&[u8]]) -> Vec<u8> {
    let mut encoded = [label.as_bytes(), &[0]].concat();
    encoded.extend(lengths_and(parts));
    encoded
}

fn lengths_and(parts: &[&[u8]]) -> Vec<u8> {
    parts
        .iter()
        .flat_map(|part| {
            let len = u16::try_from(part.len()).expect("a short part");
            [&len.to_be_bytes()[..], part].concat()
        })
        .collect()
}

fn hkdf<P: Provider>(ikm: &[u8], label: &str, parts: &[&[u8]]) -> Vec<u8> {
    let prk = P::kdf_extract(kdf(), &[], ikm).expect("extract");
    P::kdf_expand(kdf(), &prk, &encoded(label, parts), 32).expect("expand")
}

fn mac_input(keys: &MemberPublicKeys) -> Vec<u8> {
    lengths_and(&[
        &keys.member.to_bytes(),
        &keys.member_key.to_bytes(),
        &keys.inbox_key.to_bytes(),
    ])
}

/// The stored permanent MAC of `keys` under the household key `hk` at `version`.
pub fn permanent_mac<P: Provider>(hk: &[u8], version: u32, keys: &MemberPublicKeys) -> Vec<u8> {
    let version = version.to_be_bytes();
    let key = hkdf::<P>(
        hk,
        "vilicus/v1/pubkey-mac/",
        &[&keys.member.to_bytes(), &version],
    );
    let tag = hmac::<P>(&key, &mac_input(keys));
    [&TAG_HEADER[..], &version, &tag].concat()
}

/// A stored tag stating, under `key` and `label`, that `hk` at `version` is `member`'s.
fn statement<P: Provider>(key: &[u8], label: &str, member: Id, hk: &[u8], version: u32) -> Vec<u8> {
    let version = version.to_be_bytes();
    let digest = hkdf::<P>(hk, "vilicus/v1/hk/digest/", &[&version]);
    let message = encoded(label, &[&member.to_bytes(), &version, &digest]);
    [&TAG_HEADER[..], &version, &hmac::<P>(key, &message)].concat()
}

/// The stored commitment, under the DEK `dek` at `dek_version`, to the household key `hk`.
pub fn commitment<P: Provider>(
    dek: &[u8],
    dek_version: u32,
    member: Id,
    hk: &[u8],
    version: u32,
) -> Vec<u8> {
    let key = hkdf::<P>(
        dek,
        "vilicus/v1/dek/hk-commitment-key/",
        &[&member.to_bytes(), &dek_version.to_be_bytes()],
    );
    statement::<P>(&key, "vilicus/v1/dek/hk-commitment/", member, hk, version)
}

/// The key a stored wrapper of the Core holds, opened by provider `P`: 12 bytes of nonce, the sealed
/// key and its tag end it, and its additional data is what comes before the sealed key, the purpose
/// and its end byte, the member and the version of the key it is bound to.
fn unwrapped<P: Provider>(
    stored: &[u8],
    kek: &[u8],
    purpose: &str,
    member: Id,
    version: u32,
) -> Vec<u8> {
    let (header, sealed) = stored.split_at(stored.len() - 48);
    let additional_data = [
        header,
        purpose.as_bytes(),
        &[0],
        &member.to_bytes(),
        &version.to_be_bytes(),
    ]
    .concat();
    P::aead_open(
        AeadAlgorithm::Aes256Gcm,
        kek,
        &header[header.len() - 12..],
        &additional_data,
        sealed,
    )
    .expect("the provider opens the Core's wrapper")
}

/// One enrollment, from the token to the commitment, with random secrets: every value the Core stores
/// equals the one computed here, or opens here to it.
fn enrollment<P: Provider>(rng: &mut CaseRng) {
    let (hk, dek): ([u8; 32], [u8; 32]) = (rng.array(), rng.array());
    let token: [u8; 16] = rng.array();
    let (version, dek_version) = (
        u32::from_be_bytes(rng.array()),
        u32::from_be_bytes(rng.array()),
    );
    let at = UtcMillis::from_millis(1_793_577_600_000).expect("an instant");
    let member = Id::new_v7(at, rng.array()).expect("an id");
    let member_bytes = member.to_bytes();

    let path = std::env::temp_dir().join("hpke-oracle-member-auth");
    File::create(&path)
        .and_then(|mut file| file.write_all(&[hk, dek].concat()))
        .expect("the key file");
    let file = File::open(&path).expect("the key file");
    let household_key = testing::household_key_from_file(&file, 0, version).expect("household key");
    let member_dek =
        testing::member_dek_from_file(&file, 32, member, dek_version).expect("member DEK");
    let read_token = || EnrollmentToken::read(&mut token.clone()).expect("token");

    let prepared = testing::prepare_enrollment_with(&household_key, read_token(), member, at)
        .expect("prepared");
    let check = hkdf::<P>(&token, "vilicus/v1/enroll-token-check/", &[&member_bytes]);
    assert_eq!(
        prepared.token_check.to_bytes(),
        [&[0, 1, 0, 2][..], &check].concat()
    );
    let enrollment_key = hkdf::<P>(&token, "vilicus/v1/enroll-auth/", &[&member_bytes]);
    let kek = hkdf::<P>(
        &hk,
        "vilicus/v1/hk/enroll-wrap/",
        &[&member_bytes, &version.to_be_bytes()],
    );
    assert_eq!(
        unwrapped::<P>(
            &prepared.enrollment_key.to_bytes(),
            &kek,
            "vilicus/v1/wrap/enrollment-key",
            member,
            version
        ),
        enrollment_key
    );

    let key_pairs = MemberKeyPairs::generate(member).expect("key pairs");
    let keys = key_pairs.public_keys().expect("public keys");
    let redeemed = read_token()
        .redeem(&prepared.token_check, &key_pairs, &member_dek, at)
        .expect("redeemed");
    assert_eq!(
        redeemed.enrollment_tag.to_bytes(),
        [
            &TAG_HEADER[..],
            &hmac::<P>(&enrollment_key, &mac_input(&keys))
        ]
        .concat()
    );
    let confirmation_key = hkdf::<P>(
        &enrollment_key,
        "vilicus/v1/hk/confirm-key/",
        &[&member_bytes],
    );
    let dek_kek = hkdf::<P>(
        &dek,
        "vilicus/v1/dek/wrap-key/",
        &[&member_bytes, &dek_version.to_be_bytes()],
    );
    let under_dek = |stored: &[u8], purpose: &str| {
        unwrapped::<P>(stored, &dek_kek, purpose, member, dek_version)
    };
    assert_eq!(
        under_dek(
            &redeemed.confirmation_key.to_bytes(),
            "vilicus/v1/wrap/confirmation-key"
        ),
        confirmation_key
    );
    let wrapped = key_pairs.wrap(&member_dek, at).expect("wrapped");
    // A private key is compared through its public key: `hpke` stores it clamped (D158).
    for (stored, purpose, public_key) in [
        (
            &wrapped.member_key,
            "vilicus/v1/wrap/member-private-key",
            keys.member_key.to_bytes(),
        ),
        (
            &wrapped.inbox_key,
            "vilicus/v1/wrap/inbox-private-key",
            keys.inbox_key.to_bytes(),
        ),
    ] {
        let private_key = under_dek(&stored.to_bytes(), purpose);
        assert_eq!(
            crate::provider::public_key::<P>(&private_key),
            public_key[4..]
        );
    }

    let admitted = household_key
        .admit(
            &keys,
            &prepared.enrollment_key,
            &redeemed.enrollment_tag,
            at,
        )
        .expect("admitted");
    assert_eq!(
        admitted.permanent_mac.to_bytes(),
        permanent_mac::<P>(&hk, version, &keys)
    );
    assert_eq!(
        admitted.confirmation_tag.to_bytes(),
        statement::<P>(
            &confirmation_key,
            "vilicus/v1/hk/confirm/",
            member,
            &hk,
            version
        )
    );
    let confirmed = key_pairs
        .member_key()
        .open_household_key(&admitted.household_key, &admitted.permanent_mac)
        .expect("opened")
        .confirm_first_receipt(
            &ConfirmationKey::unwrap(&redeemed.confirmation_key, &member_dek).expect("K_conf"),
            &admitted.confirmation_tag,
        )
        .expect("confirmed");
    assert_eq!(
        member_dek
            .commit_household_key(&confirmed)
            .expect("commitment")
            .to_bytes(),
        commitment::<P>(&dek, dek_version, member, &hk, version)
    );
}

pub fn run<P: Provider>(seed: u64) -> String {
    // RFC 4231 test case 2, whose key is not 32 bytes long as every key here is: the provider's
    // extract is HMAC.
    assert_eq!(
        to_hex(&hmac::<P>(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    let mut rng = CaseRng::new(seed);
    for _ in 0..CASES {
        enrollment::<P>(&mut rng);
    }
    format!(
        "{}, seed {seed:#018x}, {CASES} enrollments, every stored tag, commitment and wrapper recomputed or opened",
        P::name()
    )
}
