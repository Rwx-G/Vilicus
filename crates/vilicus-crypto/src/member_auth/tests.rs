//! Story 4.7: the construction of AD-36 and D121 against known answers (AC6), its refusals, each the
//! failing check of its own test (AC1 to AC7), and what a disk writer that seals a household key of
//! its own reaches (AC7).

use super::*;
use crate::hierarchy::sealed::token as crate_token;
use crate::household_wrap::tests::sealed_by_anyone;
use crate::memory::wiped;
use crate::test_support::hex;

const TOKEN: [u8; ENROLLMENT_TOKEN_LEN] = [
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];
const VERSION: u32 = 3;
const DEK_VERSION: u32 = 2;

fn member() -> Id {
    "017f22e2-79b0-7cc3-98c4-dc0c0c07398f"
        .parse()
        .expect("test id")
}

fn other_member() -> Id {
    "017f22e2-79b0-7cc3-98c4-dc0c0c073990"
        .parse()
        .expect("test id")
}

fn created_at() -> UtcMillis {
    UtcMillis::from_millis(1_793_577_600_000).expect("test instant")
}

fn key_of(bytes: [u8; KEY_LEN]) -> SymmetricKey {
    let mut slot = Slot::new().expect("slot");
    slot.with_key_mut(|key| *key = bytes).expect("planted");
    SymmetricKey::from_slot(slot)
}

fn bytes_of(key: &impl HoldsKey) -> [u8; KEY_LEN] {
    key.symmetric(crate_token())
        .slot()
        .with_key(|bytes| *bytes)
        .expect("read")
}

fn household(fill: u8, version: u32) -> HouseholdKey {
    HouseholdKey::from_key(key_of([fill; KEY_LEN]), version)
}

fn household_key() -> HouseholdKey {
    household(0x48, VERSION)
}

fn dek_of(fill: u8, member: Id) -> MemberDek {
    MemberDek::from_key(key_of([fill; KEY_LEN]), member, DEK_VERSION)
}

fn dek() -> MemberDek {
    dek_of(0x44, member())
}

fn token() -> EnrollmentToken {
    EnrollmentToken::read(&mut TOKEN.clone()).expect("token")
}

fn public_key(fill: u8) -> MemberPublicKey {
    let stored = [&[0x00, 0x01, 0x00, 0x20][..], &[fill; 32]].concat();
    MemberPublicKey::from_bytes(&stored).expect("a canonical key")
}

/// Fixed public keys, for the known answers: no private key is needed under a MAC.
fn public_keys() -> MemberPublicKeys {
    MemberPublicKeys {
        member: member(),
        member_key: public_key(0x21),
        inbox_key: InboxPublicKey(public_key(0x42)),
    }
}

/// Every derivation of this module, made by its code from the fixed inputs, with the role its key
/// plays and the value computed outside the crate, with Python's `hmac` and `hashlib`, from the `info`
/// of D153 (label, 0x00, then each context part after its `u16` length).
pub(crate) fn derivations() -> Vec<(Derivation, Role, [u8; KEY_LEN], &'static str)> {
    let enrollment_key = token().enrollment_key(member()).expect("enrollment key");
    let confirmation_key = enrollment_key.confirmation_key().expect("K_conf");
    let key = |key: Result<SymmetricKey, CryptoError>| bytes_of(&key.expect("derived"));
    vec![
        (
            ENROLLMENT_TOKEN_CHECK,
            Role::EnrollmentTokenCheck,
            token().check(member()).expect("check").0,
            "68eeb54cc0fb88e8afdf0569d7b5e10216a39cba768f04e04285e6e19e419a35",
        ),
        (
            ENROLLMENT_KEY,
            Role::EnrollmentKey,
            bytes_of(&enrollment_key),
            "3b22f67b230cc76132729d1083cde7f434b280fdcdd89f5f579c2119ce4bad25",
        ),
        (
            ENROLLMENT_WRAP_KEY,
            Role::EnrollmentWrapKey,
            key(household_key().enrollment_wrap_key(member())),
            "774442a180db9bb83d68bc068f978706925db2103dd842a63e171decd912ccdf",
        ),
        (
            PUBLIC_KEY_MAC_KEY,
            Role::PublicKeyMacKey,
            key(household_key().public_key_mac_key(member())),
            "56b282b7002ab95d06a9c5b3b5f010ede550a55b3094cb32ec2c36c72a98bcce",
        ),
        (
            CONFIRMATION_KEY,
            Role::ConfirmationKey,
            bytes_of(&confirmation_key.key),
            "5408fb8cc0c46bb5867de4fe690692d8937f74e5a36e7eb7dd59e799405c8c56",
        ),
        (
            HOUSEHOLD_KEY_DIGEST,
            Role::HouseholdKeyDigest,
            key(household_key().digest()),
            "5e092d5e55a4d77d07acc5a5cfee785003a196987f60820ee8b1cf311a96c935",
        ),
        (
            COMMITMENT_KEY,
            Role::CommitmentKey,
            key(dek().commitment_key()),
            "ed6f967d6441c858782bba20f92807ea69b28d3967f9ab186d1cdd3200159588",
        ),
        (
            MEMBER_WRAP_KEY,
            Role::MemberWrapKey,
            key(dek().wrapping_key()),
            "046516e1e007a9a997302538a7f08b004df039f754e0b73684b94e279037d2d8",
        ),
    ]
}

/// AC6: each derivation against its known answer.
#[test]
fn each_derivation_matches_a_known_answer() {
    for (derivation, _, derived, expected) in derivations() {
        assert_eq!(
            derived.to_vec(),
            hex(expected),
            "{}",
            derivation.label.as_str()
        );
    }
}

/// AC6: the four tags against known answers computed with Python as the derivations are, from the
/// layouts of the messages written out there.
#[test]
fn each_tag_matches_a_known_answer() {
    let enrollment_key = token().enrollment_key(member()).expect("enrollment key");
    let household_key = household_key();
    let version = VERSION.to_be_bytes();
    let cases = [
        (
            enrollment_key.tag(&public_keys()).expect("tag").to_bytes(),
            vec![],
            "63cd1fbbf30f6c88201816b36dc9072c6cb80efba91451e7f7271428241ef89e",
        ),
        (
            household_key
                .permanent_mac(&public_keys())
                .expect("MAC")
                .to_bytes(),
            version.to_vec(),
            "5c8d58a129fe36ddabc91a86e41d4cafa5ea427c60e0829701770a452bf97ec8",
        ),
        (
            enrollment_key
                .confirmation_key()
                .expect("K_conf")
                .tag(&household_key)
                .expect("tag")
                .to_bytes(),
            version.to_vec(),
            "8dd5b08801ad4cfd183db063f349d768a022555b30316c5307fc0fd9f1ff3df6",
        ),
        (
            dek()
                .commit_household_key(&household_key)
                .expect("commitment")
                .to_bytes(),
            version.to_vec(),
            "8b4e97588c67807bbee6287c888ce80bdd201c674ba28f0e9362b47ef15a40b4",
        ),
    ];
    for (stored, version, expected) in cases {
        // Format version 1, then HMAC-SHA-256.
        let layout = [vec![0x00, 0x01, 0x00, 0x01], version, hex(expected)].concat();
        assert_eq!(stored, layout);
    }
}

/// D119: the MAC input, byte by byte: no label, three length-prefixed fields, the public keys as
/// stored.
#[test]
fn the_mac_input_is_the_member_and_both_stored_keys() {
    let mut expected = vec![0, 16];
    expected.extend_from_slice(&member().to_bytes());
    for fill in [0x21, 0x42] {
        expected.extend_from_slice(&[0, 36, 0, 1, 0, 0x20]);
        expected.extend_from_slice(&[fill; 32]);
    }
    assert_eq!(public_keys().mac_input(), expected);
}

/// AC6, as `readme_layouts.rs` of the spike: key management section 2 names every label of the
/// construction, and each stored value the spike's README lays out is that layout with a version and
/// an algorithm identifier of two bytes instead of one (D153). The two wraps are another layout: the
/// crate's [`Wrapper`] and [`PublicKeyWrapper`].
#[test]
fn the_labels_and_the_layouts_are_the_documented_ones() {
    // Read at run time: no crate embeds a file from outside its package.
    let document = |path: &str| {
        let repository = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        std::fs::read_to_string(repository.join(path)).expect(path)
    };
    let spike = document("spikes/ad36-key-prototype/README.md");
    let key_management = document("doc/key-management.md");
    let labels = derivations()
        .into_iter()
        .map(|(derivation, ..)| derivation.label)
        .chain([CONFIRMATION, COMMITMENT]);
    for label in labels {
        let quoted = [
            format!("\"{}\"", label.as_str()),
            format!("`{}`", label.as_str()),
        ];
        assert!(
            quoted.iter().any(|label| key_management.contains(label)),
            "{}",
            label.as_str()
        );
    }
    let keys = public_keys();
    let enrollment_tag = token()
        .enrollment_key(member())
        .and_then(|key| key.tag(&keys))
        .expect("tag");
    let permanent_mac = household_key().permanent_mac(&keys).expect("MAC");
    for (name, stored) in [
        (
            "TokenCheck",
            token().check(member()).expect("check").to_bytes(),
        ),
        ("MemberPublicKey", keys.member_key.to_bytes().to_vec()),
        ("InboxPublicKey", keys.inbox_key.to_bytes().to_vec()),
        ("EnrollTag", enrollment_tag.to_bytes()),
        ("PubkeyMac", permanent_mac.to_bytes()),
    ] {
        let row = format!("| `{name}` | {} |", stored.len() - 2);
        assert!(spike.contains(&row), "{row}");
    }
}

/// A new member's enrollment up to an adult's unlock, by `household_key`.
struct Pending {
    key_pairs: MemberKeyPairs,
    dek: MemberDek,
    enrollment_key: EnrollmentKeyWrap,
    redeemed: RedeemedToken,
}

fn enrolled(household_key: &HouseholdKey, member: Id) -> Pending {
    let prepared = household_key
        .prepare_enrollment(member, created_at())
        .expect("prepared");
    let key_pairs = MemberKeyPairs::generate(member).expect("key pairs");
    let dek = MemberDek::generate(member, 1).expect("dek");
    let redeemed = prepared
        .token
        .redeem(&prepared.token_check, &key_pairs, &dek, created_at())
        .expect("redeemed");
    Pending {
        key_pairs,
        dek,
        enrollment_key: prepared.enrollment_key,
        redeemed,
    }
}

impl Pending {
    fn public_keys(&self) -> MemberPublicKeys {
        self.key_pairs.public_keys().expect("public keys")
    }

    fn admitted(&self, household_key: &HouseholdKey) -> AdmittedMember {
        household_key
            .admit(
                &self.public_keys(),
                &self.enrollment_key,
                &self.redeemed.enrollment_tag,
                created_at(),
            )
            .expect("admitted")
    }

    fn confirmation_key(&self) -> ConfirmationKey {
        ConfirmationKey::unwrap(&self.redeemed.confirmation_key, &self.dek).expect("K_conf")
    }
}

/// AC1, AC2, AC3, AC7: an honest enrollment, every stored value read back from its stored form,
/// receives the household key, confirms it, and confirms it again by its commitment.
#[test]
fn an_honest_member_receives_and_confirms_the_household_key() {
    let household_key = HouseholdKey::generate(VERSION).expect("household key");
    let mut pending = enrolled(&household_key, member());
    pending.enrollment_key =
        EnrollmentKeyWrap::from_bytes(&pending.enrollment_key.to_bytes()).expect("the stored wrap");
    assert_eq!(pending.enrollment_key.household_key_version(), VERSION);
    assert_eq!(pending.enrollment_key.created_at(), created_at());
    let admitted = pending.admitted(&household_key);
    let permanent_mac =
        PermanentMac::from_bytes(&admitted.permanent_mac.to_bytes()).expect("the stored MAC");
    let tag =
        ConfirmationTag::from_bytes(&admitted.confirmation_tag.to_bytes()).expect("the stored tag");

    let open = || {
        pending
            .key_pairs
            .member_key()
            .open_household_key(&admitted.household_key, &permanent_mac)
            .expect("opens")
    };
    let confirmed = open()
        .confirm_first_receipt(&pending.confirmation_key(), &tag)
        .expect("confirmed");
    assert_eq!(bytes_of(&confirmed), bytes_of(&household_key));
    assert_eq!(confirmed.version(), VERSION);

    let commitment = pending
        .dek
        .commit_household_key(&confirmed)
        .expect("commitment");
    let commitment =
        HouseholdKeyCommitment::from_bytes(&commitment.to_bytes()).expect("the stored commitment");
    let later = open()
        .confirm_commitment(&pending.dek, &commitment)
        .expect("confirmed");
    assert_eq!(bytes_of(&later), bytes_of(&household_key));
}

/// AC5: the first member's values are made with the household key, in one call, and no token.
#[test]
fn a_first_member_founds_the_household_at_once() {
    let key_pairs = MemberKeyPairs::generate(member()).expect("key pairs");
    let dek = dek();
    let founded = FoundedHousehold::create(1, &key_pairs, &dek, created_at()).expect("founded");
    let opened = key_pairs
        .member_key()
        .open_household_key(&founded.wrapped, &founded.permanent_mac)
        .expect("opens")
        .confirm_commitment(&dek, &founded.commitment)
        .expect("confirmed");
    assert_eq!(bytes_of(&opened), bytes_of(&founded.household_key));
    opened
        .authenticate(
            &key_pairs.public_keys().expect("public keys"),
            &founded.permanent_mac,
        )
        .expect("the permanent MAC is written at once");
}

/// AC2, AC6: a wrong token, one of another member, and one checked against another member's check are
/// refused.
#[test]
fn a_wrong_or_foreign_token_is_refused() {
    let household_key = household_key();
    let prepare = |member| {
        household_key
            .prepare_enrollment(member, created_at())
            .expect("prepared")
    };
    let mine = prepare(member());
    let another = prepare(other_member());
    let key_pairs = MemberKeyPairs::generate(member()).expect("key pairs");
    let dek = dek();
    let mut last_bit = mine.token.show(|token| *token).expect("shown");
    last_bit[ENROLLMENT_TOKEN_LEN - 1] ^= 1;
    let wrong = EnrollmentToken::read(&mut last_bit).expect("token");
    assert_eq!(
        last_bit, [0; ENROLLMENT_TOKEN_LEN],
        "what was typed is wiped"
    );
    for token in [wrong, another.token] {
        assert_eq!(
            token
                .redeem(&mine.token_check, &key_pairs, &dek, created_at())
                .err(),
            Some(CryptoError::TokenRefused)
        );
    }
    assert_eq!(
        mine.token
            .redeem(&another.token_check, &key_pairs, &dek, created_at())
            .err(),
        Some(CryptoError::TokenRefused)
    );
}

/// What a disk writer can put in place of the values an adult's unlock reads, with the refusal of
/// each.
fn assert_not_admitted(
    household_key: &HouseholdKey,
    public_keys: &MemberPublicKeys,
    enrollment_key: &EnrollmentKeyWrap,
    enrollment_tag: &EnrollmentTag,
    refusal: CryptoError,
    what: &str,
) {
    assert_eq!(
        household_key
            .admit(public_keys, enrollment_key, enrollment_tag, created_at())
            .err(),
        Some(refusal),
        "{what}"
    );
}

/// AC4, AC6: a substituted member or inbox public key, the two exchanged, or an edited tag is refused
/// by the enrollment tag, also when the attacker recomputes the tag under a key of its own.
#[test]
fn a_substituted_public_key_or_an_edited_tag_is_refused() {
    let household_key = household_key();
    let pending = enrolled(&household_key, member());
    let honest = pending.public_keys();
    let attacker = MemberKeyPairs::generate(member())
        .expect("key pairs")
        .public_keys()
        .expect("public keys");
    let substituted = [
        (
            "member key",
            MemberPublicKeys {
                member_key: attacker.member_key,
                ..honest
            },
        ),
        (
            "inbox key",
            MemberPublicKeys {
                inbox_key: attacker.inbox_key,
                ..honest
            },
        ),
        (
            "exchanged keys",
            MemberPublicKeys {
                member_key: honest.inbox_key.0,
                inbox_key: InboxPublicKey(honest.member_key),
                ..honest
            },
        ),
    ];
    let guessed = token().enrollment_key(member()).expect("a guessed key");
    for (what, keys) in &substituted {
        for tag in [
            pending.redeemed.enrollment_tag.clone(),
            guessed.tag(keys).expect("tag"),
        ] {
            assert_not_admitted(
                &household_key,
                keys,
                &pending.enrollment_key,
                &tag,
                CryptoError::Mac,
                what,
            );
        }
    }
    let mut edited = pending.redeemed.enrollment_tag.clone();
    edited.0[31] ^= 1;
    assert_not_admitted(
        &household_key,
        &honest,
        &pending.enrollment_key,
        &edited,
        CryptoError::Mac,
        "tag",
    );
}

/// AC6: an enrollment key wrap that was edited, moved from another member, or relabelled from another
/// household key version does not open; one of another version is stale, a refusal of its own.
#[test]
fn an_edited_moved_or_stale_enrollment_key_is_refused() {
    let household_key = household_key();
    let pending = enrolled(&household_key, member());
    let keys = pending.public_keys();
    let refused = |household_key: &HouseholdKey, wrap: &EnrollmentKeyWrap, refusal, what: &str| {
        assert_not_admitted(
            household_key,
            &keys,
            wrap,
            &pending.redeemed.enrollment_tag,
            refusal,
            what,
        );
    };
    let stored = pending.enrollment_key.to_bytes();
    let mut edited = stored.clone();
    *edited.last_mut().expect("a tag") ^= 1;
    let edited = EnrollmentKeyWrap::from_bytes(&edited).expect("well formed");
    refused(&household_key, &edited, CryptoError::Open, "edited");
    let moved = enrolled(&household_key, other_member()).enrollment_key;
    refused(&household_key, &moved, CryptoError::Open, "moved");

    let next = household(0x49, VERSION + 1);
    refused(
        &next,
        &pending.enrollment_key,
        CryptoError::HouseholdKeyVersion {
            stated: VERSION,
            held: VERSION + 1,
        },
        "stale",
    );
    // Format version, three identifiers and the length of the reference come before the version.
    let mut relabelled = stored;
    assert_eq!(relabelled[10..14], VERSION.to_be_bytes());
    relabelled[10..14].copy_from_slice(&(VERSION + 1).to_be_bytes());
    let relabelled = EnrollmentKeyWrap::from_bytes(&relabelled).expect("well formed");
    refused(&next, &relabelled, CryptoError::Open, "relabelled");
}

/// AC3, AC4, AC6: after the first wrap, no recipient is made of a changed public key, a changed MAC,
/// one of another member, or one of another household key version, relabelled or not.
#[test]
fn no_wrap_is_made_without_the_permanent_mac() {
    let household_key = household_key();
    let keys = public_keys();
    let mac = household_key.permanent_mac(&keys).expect("MAC");
    let refusal =
        |keys: &MemberPublicKeys, mac: &PermanentMac| household_key.authenticate(keys, mac).err();
    assert_eq!(refusal(&keys, &mac), None);

    for substituted in [
        MemberPublicKeys {
            member_key: public_key(0x22),
            ..keys
        },
        MemberPublicKeys {
            inbox_key: InboxPublicKey(public_key(0x22)),
            ..keys
        },
        MemberPublicKeys {
            member: other_member(),
            ..keys
        },
    ] {
        assert_eq!(refusal(&substituted, &mac), Some(CryptoError::Mac));
    }
    let mut edited = mac.clone();
    edited.tag[0] ^= 1;
    assert_eq!(refusal(&keys, &edited), Some(CryptoError::Mac));

    let next = household(0x48, VERSION + 1)
        .permanent_mac(&keys)
        .expect("MAC");
    assert_eq!(
        refusal(&keys, &next),
        Some(CryptoError::HouseholdKeyVersion {
            stated: VERSION + 1,
            held: VERSION
        })
    );
    let relabelled = PermanentMac::planted(VERSION, next.tag);
    assert_eq!(refusal(&keys, &relabelled), Some(CryptoError::Mac));
}

/// AC7, in the shape of `spikes/hpke-review/tests/sender_substitution.rs`: a writer of the disk seals
/// a household key of its own to the member's public key. Next to the stored MAC or to one recomputed
/// under its key, the wrap opens, and the confirmation tag refuses it at the first receipt, the
/// commitment at a later unlock; recomputed, the permanent MAC alone would accept it.
#[test]
fn a_household_key_the_disk_writer_chose_is_refused() {
    let household_key = household_key();
    let pending = enrolled(&household_key, member());
    let keys = pending.public_keys();
    let admitted = pending.admitted(&household_key);
    let commitment = pending
        .dek
        .commit_household_key(&household_key)
        .expect("commitment");
    let chosen = household(0x66, VERSION);
    let recomputed = chosen.permanent_mac(&keys).expect("MAC");
    chosen
        .authenticate(&keys, &recomputed)
        .expect("the MAC the writer recomputed holds under its own key");

    // The seal beside the stored MAC, which needs no recipient: HPKE authenticates no sender.
    let beside_the_stored_mac = sealed_by_anyone(&chosen, &keys, &admitted.permanent_mac);
    let beside_its_own = chosen
        .authenticate(&keys, &recomputed)
        .expect("recipient")
        .wrap_household_key(created_at())
        .expect("wrap");
    for (wrapper, mac) in [
        (&beside_the_stored_mac, &admitted.permanent_mac),
        (&beside_its_own, &recomputed),
    ] {
        let open = || {
            pending
                .key_pairs
                .member_key()
                .open_household_key(wrapper, mac)
                .expect("anyone can seal to a public key")
        };
        assert_eq!(
            open()
                .confirm_first_receipt(&pending.confirmation_key(), &admitted.confirmation_tag)
                .err(),
            Some(CryptoError::Mac)
        );
        assert_eq!(
            open().confirm_commitment(&pending.dek, &commitment).err(),
            Some(CryptoError::Mac)
        );
    }
}

/// AC7: a confirmation tag and a commitment hold for one member, one household key and one version; a
/// refused key leaves its slot wiped.
#[test]
fn a_confirmation_and_a_commitment_bind_the_member_the_key_and_the_version() {
    let household_key = household_key();
    let pending = enrolled(&household_key, member());
    let another = enrolled(&household_key, other_member());
    let admitted = pending.admitted(&household_key);
    let tag = &admitted.confirmation_tag;
    let k_conf = pending.confirmation_key();
    assert_eq!(k_conf.verify(&household_key, tag), Ok(()));
    let foreign = another.admitted(&household_key).confirmation_tag;
    assert_eq!(
        k_conf.verify(&household_key, &foreign),
        Err(CryptoError::Mac)
    );
    let next = household(0x48, VERSION + 1);
    let version = CryptoError::HouseholdKeyVersion {
        stated: VERSION,
        held: VERSION + 1,
    };
    assert_eq!(k_conf.verify(&next, tag), Err(version));
    let mut relabelled = tag.clone();
    relabelled.household_key_version = VERSION + 1;
    assert_eq!(k_conf.verify(&next, &relabelled), Err(CryptoError::Mac));

    let commitment = pending
        .dek
        .commit_household_key(&household_key)
        .expect("commitment");
    let dek = &pending.dek;
    assert_eq!(dek.verify_commitment(&household_key, &commitment), Ok(()));
    assert_eq!(dek.verify_commitment(&next, &commitment), Err(version));
    let mut relabelled = commitment.clone();
    relabelled.household_key_version = VERSION + 1;
    assert_eq!(
        dek.verify_commitment(&next, &relabelled),
        Err(CryptoError::Mac)
    );
    assert_eq!(
        another.dek.verify_commitment(&household_key, &commitment),
        Err(CryptoError::Mac)
    );
    // The tag of a first receipt is no commitment, nor the reverse.
    let swapped = HouseholdKeyCommitment::from_bytes(&tag.to_bytes()).expect("one layout");
    assert_eq!(
        dek.verify_commitment(&household_key, &swapped),
        Err(CryptoError::Mac)
    );

    let opened = pending
        .key_pairs
        .member_key()
        .open_household_key(&admitted.household_key, &admitted.permanent_mac)
        .expect("opens");
    wiped::take();
    assert!(opened.confirm_first_receipt(&k_conf, &foreign).is_err());
    assert!(
        wiped::take()
            .iter()
            .all(|(_, bytes)| *bytes == [0; KEY_LEN])
    );
}

/// The private keys and `K_conf` open for their member, DEK version and purpose alone; private keys
/// are compared through their public keys, which `hpke`'s clamping leaves equal.
#[test]
fn what_a_dek_wraps_opens_for_its_member_version_and_purpose() {
    let dek = dek();
    let key_pairs = MemberKeyPairs::generate(member()).expect("key pairs");
    let wrapped = key_pairs.wrap(&dek, created_at()).expect("wrapped");
    let opened = MemberKeyPairs::unwrap(&wrapped, &dek).expect("opens");
    assert_eq!(
        opened.public_keys().expect("public keys"),
        key_pairs.public_keys().expect("public keys")
    );
    let exchanged = WrappedPrivateKeys {
        member_key: wrapped.inbox_key.clone(),
        inbox_key: wrapped.member_key.clone(),
    };
    let next = MemberDek::from_key(key_of([0x44; KEY_LEN]), member(), DEK_VERSION + 1);
    for (wrapped, dek) in [
        (&wrapped, &dek_of(0x45, member())),
        (&wrapped, &dek_of(0x44, other_member())),
        (&wrapped, &next),
        (&exchanged, &dek),
    ] {
        assert_eq!(
            MemberKeyPairs::unwrap(wrapped, dek).err(),
            Some(CryptoError::Open)
        );
    }

    let k_conf = token()
        .enrollment_key(member())
        .and_then(|key| key.confirmation_key())
        .expect("K_conf");
    let stored = k_conf.wrap(&dek, created_at()).expect("wrapped");
    assert_eq!(
        bytes_of(&ConfirmationKey::unwrap(&stored, &dek).expect("opens").key),
        bytes_of(&k_conf.key)
    );
    assert_eq!(
        ConfirmationKey::unwrap(&wrapped.member_key, &dek).err(),
        Some(CryptoError::Open)
    );
}

/// One operation never mixes two members.
#[test]
fn the_values_of_two_members_are_refused_together() {
    let key_pairs = MemberKeyPairs::generate(other_member()).expect("key pairs");
    let dek = dek();
    let refused = Some(CryptoError::OtherMember);
    assert_eq!(key_pairs.wrap(&dek, created_at()).err(), refused);
    assert_eq!(
        FoundedHousehold::create(1, &key_pairs, &dek, created_at()).err(),
        refused
    );
    let check = token().check(other_member()).expect("check");
    assert_eq!(
        token().redeem(&check, &key_pairs, &dek, created_at()).err(),
        refused
    );
    let k_conf = token()
        .enrollment_key(other_member())
        .and_then(|key| key.confirmation_key())
        .expect("K_conf");
    assert_eq!(k_conf.wrap(&dek, created_at()).err(), refused);
}

/// Stored values are refused, not repaired: each with another version, algorithm or length, and an
/// enrollment key wrap whose KEK is not derived from a household key version.
#[test]
fn stored_values_are_refused_not_repaired() {
    fn check<T>(stored: &[u8], read: impl Fn(&[u8]) -> Result<T, WrapperError>) {
        assert!(read(stored).is_ok());
        let with = |offset: usize, value: u16| {
            let mut edited = stored.to_vec();
            edited[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
            read(&edited).err()
        };
        assert_eq!(
            with(0, 0),
            Some(WrapperError::OlderThanAccepted { version: 0 })
        );
        assert_eq!(
            with(0, 2),
            Some(WrapperError::UnknownVersion { version: 2 })
        );
        assert_eq!(
            with(2, 0x0003),
            Some(WrapperError::UnknownMacAlgorithm { id: 0x0003 })
        );
        for len in 0..stored.len() {
            assert_eq!(read(&stored[..len]).err(), Some(WrapperError::Truncated));
        }
        assert_eq!(
            read(&[stored, &[0]].concat()).err(),
            Some(WrapperError::TrailingBytes)
        );
    }
    let household_key = household_key();
    let pending = enrolled(&household_key, member());
    let admitted = pending.admitted(&household_key);
    let token_check = token().check(member()).expect("check").to_bytes();
    assert_eq!(
        EnrollmentTag::from_bytes(&token_check),
        Err(WrapperError::UnknownMacAlgorithm {
            id: CHECK_HKDF_SHA256
        })
    );
    check(&token_check, TokenCheck::from_bytes);
    check(
        &pending.redeemed.enrollment_tag.to_bytes(),
        EnrollmentTag::from_bytes,
    );
    check(&admitted.permanent_mac.to_bytes(), PermanentMac::from_bytes);
    check(
        &admitted.confirmation_tag.to_bytes(),
        ConfirmationTag::from_bytes,
    );
    let commitment = dek().commit_household_key(&household_key).expect("commits");
    check(&commitment.to_bytes(), HouseholdKeyCommitment::from_bytes);

    let wrapper = |kdf, kek_derivation, reference: &[u8]| {
        let params = WrapParams::new(
            kdf,
            kek_derivation,
            reference.to_vec(),
            created_at(),
            member(),
        )
        .expect("params");
        let key = key_of([1; KEY_LEN]);
        Wrapper::wrap_key(&key, &key, ENROLLMENT_KEY_WRAP, params, b"context")
            .expect("wrap")
            .to_bytes()
    };
    let argon2id = Kdf::Argon2id(crate::Argon2idParams {
        memory_kib: 1,
        passes: 1,
        lanes: 1,
    });
    let version = VERSION.to_be_bytes();
    let derived = KekDerivation::HkdfSha256;
    for (stored, refusal) in [
        (
            wrapper(argon2id, derived, &version),
            WrapperError::UnknownKdf { id: argon2id.id() },
        ),
        (
            wrapper(Kdf::None, KekDerivation::Direct, &version),
            WrapperError::UnknownKekDerivation {
                id: KekDerivation::Direct.id(),
            },
        ),
        (
            wrapper(Kdf::None, derived, &version[..3]),
            WrapperError::Truncated,
        ),
        (
            wrapper(Kdf::None, derived, &[0; 5]),
            WrapperError::TrailingBytes,
        ),
    ] {
        assert_eq!(EnrollmentKeyWrap::from_bytes(&stored), Err(refusal));
    }
}
