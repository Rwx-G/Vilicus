//! Story 4.6: the household key and its wrap (AC1), the refusals of AC5, and the usage rules of
//! `doc/qa/hpke-review-0.15.3.md` the wrap itself holds (AC6: U3 to U10).

use vilicus_types::ModuleName;

use super::*;
use crate::hpke_profile::FixedSeed;
use crate::memory::wiped;
use crate::test_support::hex;
use crate::wrapper::Wrapper;

const MAC: [u8; PERMANENT_MAC_LEN] = [0x6d; PERMANENT_MAC_LEN];
const HOUSEHOLD_KEY: [u8; KEY_LEN] = [0x48; KEY_LEN];
const VERSION: u32 = 3;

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
    key.symmetric(token())
        .slot()
        .with_key(|bytes| *bytes)
        .expect("read")
}

fn household_key() -> HouseholdKey {
    HouseholdKey::from_key(key_of(HOUSEHOLD_KEY), VERSION)
}

/// The private key of `member` that `DeriveKeyPair` gives for 32 bytes of `fill`.
fn private_key(fill: u8, member: Id) -> MemberPrivateKey {
    MemberPrivateKey::derive(&key_of([fill; KEY_LEN]), member).expect("key pair")
}

fn recipient<'a>(
    household_key: &'a HouseholdKey,
    private_key: &MemberPrivateKey,
) -> AuthenticatedRecipient<'a> {
    let public_key = private_key.public_key().expect("public key");
    AuthenticatedRecipient::assume_authenticated(
        household_key,
        private_key.member(),
        public_key,
        MAC,
    )
}

fn wrapped(private_key: &MemberPrivateKey) -> PublicKeyWrapper {
    recipient(&household_key(), private_key)
        .wrap_household_key(created_at())
        .expect("wrap")
}

/// AC1: the household key is 256 random bits with its version.
#[test]
fn a_household_key_is_random_and_versioned() {
    let keys = [1, 2].map(|version| HouseholdKey::generate(version).expect("household key"));
    assert_eq!(keys.each_ref().map(HouseholdKey::version), [1, 2]);
    let bytes = keys.each_ref().map(bytes_of);
    assert_ne!(bytes[0], bytes[1]);
    assert!(bytes.iter().all(|key| *key != [0; KEY_LEN]));
}

/// AC1: wrapped to a member, stored, read back and opened by that member's private key, it is the
/// same household key, at its version, with the same file keys.
#[test]
fn a_wrapped_household_key_opens_for_its_member() {
    let private_key = MemberPrivateKey::generate(member()).expect("private key");
    let household_key = HouseholdKey::generate(VERSION).expect("household key");
    let wrapper = recipient(&household_key, &private_key)
        .wrap_household_key(created_at())
        .expect("wrap");
    let stored = PublicKeyWrapper::from_bytes(&wrapper.to_bytes()).expect("read");
    assert_eq!(stored, wrapper);
    assert_eq!(stored.created_at(), created_at());

    let opened = private_key
        .open_household_key(&stored, VERSION, &MAC)
        .expect("open");
    assert_eq!(opened.version(), VERSION);
    let opened = opened.assume_confirmed();
    assert_eq!(bytes_of(&opened), bytes_of(&household_key));
    let tasks = ModuleName::from_static("tasks");
    assert_eq!(
        bytes_of(&opened.file_key(&tasks, 0).expect("file key")),
        bytes_of(&household_key.file_key(&tasks, 0).expect("file key"))
    );
}

/// The whole wrap under fixed inputs, pinned against `hpke-rs` 0.8.0 with its libcrux provider,
/// which computed the encapsulated key, the ciphertext and the tag from the `info` written out in
/// `oracles/hpke/src/wraps.rs` (`known-answer` prints them).
#[test]
fn a_wrap_matches_the_known_answer() {
    let id = member();
    let private_key = private_key(0x11, other_member());
    let wrapper = recipient(&household_key(), &private_key)
        .wrap_with(created_at(), id, &mut FixedSeed::new([0x22; 32]))
        .expect("wrap");
    let expected = [
        // Format version 1, KEM 0x0020, KDF 0x0001, AEAD 0x0002.
        "0001002000010002",
        // 1 793 577 600 000 ms, then the wrapper id.
        "000001a1998e4400",
        "017f22e279b07cc398c4dc0c0c07398f",
        KNOWN_ENCAPSULATED_KEY,
        KNOWN_CIPHERTEXT,
        KNOWN_TAG,
    ];
    assert_eq!(wrapper.to_bytes(), hex(&expected.concat()));
}

const KNOWN_ENCAPSULATED_KEY: &str =
    "e3b9708aaa21a7f1e62a95ee28d1e5d60b0fceed6c68599013a54b318e9e0b15";
const KNOWN_CIPHERTEXT: &str = "c30a6fa09a0a99d5da69ee3f8bb548a90f4ae3abf45f619576041b2610f88048";
const KNOWN_TAG: &str = "d17501b1cdac3f7977a608a0a3011acd";

/// The `info` of D119 and D153, its label, member and version, then the wrapper's header, written
/// out byte by byte.
#[test]
fn the_info_is_the_label_the_member_the_version_and_the_header() {
    let header = wrapped(&private_key(1, member())).header();
    let mut expected = b"vilicus/v1/hk/wrap/\0".to_vec();
    expected.extend_from_slice(&[0, 16]);
    expected.extend_from_slice(&member().to_bytes());
    expected.extend_from_slice(&[0, 4, 0, 0, 0, 3]);
    expected.extend_from_slice(&[0, 32]);
    expected.extend_from_slice(&header);
    assert_eq!(
        wrap_info(member(), VERSION, &header).expect("info"),
        expected
    );
}

/// AC5: a failed unwrap is the typed error, and the slot it wrote into, the last one dropped, held
/// no byte of the household key once released.
fn assert_refused(
    private_key: &MemberPrivateKey,
    wrapper: &PublicKeyWrapper,
    version: u32,
    mac: &[u8; PERMANENT_MAC_LEN],
    what: &str,
) {
    wiped::take();
    let refused = private_key.open_household_key(wrapper, version, mac).err();
    assert_eq!(refused, Some(CryptoError::Open), "{what}");
    let dropped = wiped::take();
    assert_eq!(dropped.len(), 1, "{what}: one slot, the refused one");
    assert_eq!(dropped[0].1, [0; KEY_LEN], "{what}");
}

/// AC5: another member's private key, and an encapsulated key with any one bit flipped.
#[test]
fn another_private_key_or_an_edited_encapsulated_key_opens_nothing() {
    let private_key = private_key(1, member());
    let wrapper = wrapped(&private_key);
    for (other, what) in [
        (self::private_key(2, member()), "another key"),
        (self::private_key(2, other_member()), "another member's key"),
        (
            self::private_key(1, other_member()),
            "the same key as another member's",
        ),
    ] {
        assert_refused(&other, &wrapper, VERSION, &MAC, what);
    }
    for bit in 0..PUBLIC_KEY_LEN * 8 {
        let mut edited = wrapper.clone();
        edited.encapsulated_key[bit / 8] ^= 1 << (bit % 8);
        assert_refused(
            &private_key,
            &edited,
            VERSION,
            &MAC,
            &format!("bit {bit} of the encapsulated key"),
        );
    }
    let mut small_order = wrapper;
    small_order.encapsulated_key = [0; PUBLIC_KEY_LEN];
    assert_refused(&private_key, &small_order, VERSION, &MAC, "small order");
}

/// U9 and D119: the wrap opens only for its version and its permanent MAC, and only with its own
/// id, creation time, ciphertext and tag. (Its member is AC5's test.)
#[test]
fn every_binding_of_a_wrap_is_checked() {
    let private_key = private_key(1, member());
    let wrapper = wrapped(&private_key);
    assert_refused(&private_key, &wrapper, VERSION + 1, &MAC, "version");
    let mut other_mac = MAC;
    other_mac[31] ^= 1;
    assert_refused(&private_key, &wrapper, VERSION, &other_mac, "MAC");

    let edited = |edit: &dyn Fn(&mut PublicKeyWrapper)| {
        let mut edited = wrapper.clone();
        edit(&mut edited);
        edited
    };
    let cases: [(&str, PublicKeyWrapper); 4] = [
        ("id", edited(&|wrapper| wrapper.id = other_member())),
        (
            "creation time",
            edited(&|wrapper| wrapper.created_at = UtcMillis::UNIX_EPOCH),
        ),
        ("ciphertext", edited(&|wrapper| wrapper.ciphertext[31] ^= 1)),
        ("tag", edited(&|wrapper| wrapper.tag[15] ^= 1)),
    ];
    for (what, edited) in &cases {
        assert_refused(&private_key, edited, VERSION, &MAC, what);
    }
    assert!(
        private_key
            .open_household_key(&wrapper, VERSION, &MAC)
            .is_ok()
    );
}

/// U3: each wrap has a fresh ephemeral key, and U3b: an id of its own.
#[test]
fn two_wraps_share_neither_an_ephemeral_key_nor_an_id() {
    let private_key = private_key(1, member());
    let [one, other] = [(); 2].map(|()| wrapped(&private_key));
    assert_ne!(one.encapsulated_key, other.encapsulated_key);
    assert_ne!(one.id(), other.id());
}

/// U3b: a generator that repeats, as in a snapshot restored twice, gives the same random bits of
/// the id and the same ephemeral seed. The creation time then separates the keystreams of two wraps
/// to one recipient; at one creation time they are the same, which the design accepts.
#[test]
fn under_a_repeated_generator_the_creation_time_separates_two_wraps() {
    let private_key = private_key(1, member());
    let keystream = |fill: u8, millis_later: i64| {
        let created_at =
            UtcMillis::from_millis(created_at().as_millis() + millis_later).expect("test instant");
        let id = Id::new_v7(created_at, [5; 10]).expect("id");
        let household_key = HouseholdKey::from_key(key_of([fill; KEY_LEN]), VERSION);
        let wrapper = recipient(&household_key, &private_key)
            .wrap_with(created_at, id, &mut FixedSeed::new([9; 32]))
            .expect("wrap");
        (
            wrapper.encapsulated_key,
            wrapper.ciphertext.map(|byte| byte ^ fill),
        )
    };
    let first = keystream(0x0f, 0);
    assert_eq!(first, keystream(0xf0, 0), "the case that stays");
    let later = keystream(0xf0, 1);
    assert_eq!(first.0, later.0, "the same ephemeral key");
    assert_ne!(first.1, later.1);
}

/// A failed seal is a typed error: a recipient of small order, which HPKE refuses.
#[test]
fn a_wrap_to_a_small_order_key_is_refused() {
    let household_key = household_key();
    let public_key = MemberPublicKey([0; PUBLIC_KEY_LEN]);
    let recipient =
        AuthenticatedRecipient::assume_authenticated(&household_key, member(), public_key, MAC);
    wiped::take();
    assert_eq!(
        recipient.wrap_household_key(created_at()).err(),
        Some(CryptoError::Seal)
    );
    assert_eq!(
        wiped::take().pop().map(|slot| slot.1),
        Some(vec![0; KEY_LEN])
    );
}

#[test]
fn a_creation_time_an_id_cannot_hold_is_refused() {
    let before = UtcMillis::from_millis(-1).expect("an instant");
    let private_key = private_key(1, member());
    assert_eq!(
        recipient(&household_key(), &private_key)
            .wrap_household_key(before)
            .err(),
        Some(CryptoError::CreationTime)
    );
}

/// The stored forms refuse any other version, algorithm, length or malformed field, and neither
/// wrapper format reads the other's.
#[test]
fn stored_forms_are_refused_not_repaired() {
    let private_key = private_key(1, member());
    let wrapper = wrapped(&private_key).to_bytes();
    let public_key = private_key.public_key().expect("public key").to_bytes();
    assert_eq!(public_key.len(), MEMBER_PUBLIC_KEY_LEN);
    assert_eq!(public_key[..4], [0, 1, 0, 0x20]);

    let at = |bytes: &[u8], offset: usize, value: u16| {
        let mut edited = bytes.to_vec();
        edited[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
        edited
    };
    let read = |bytes: &[u8]| PublicKeyWrapper::from_bytes(bytes).err();
    let cases = [
        (0, 0, WrapperError::OlderThanAccepted { version: 0 }),
        (0, 2, WrapperError::UnknownVersion { version: 2 }),
        (2, 0x0010, WrapperError::UnknownKem { id: 0x0010 }),
        (4, 0x0003, WrapperError::UnknownKdf { id: 0x0003 }),
        (6, 0x0001, WrapperError::UnknownAead { id: 0x0001 }),
        (8, 0x7fff, WrapperError::InvalidCreationTime),
        (22, 0x4cc3, WrapperError::InvalidId),
    ];
    for (offset, value, expected) in cases {
        assert_eq!(read(&at(&wrapper, offset, value)), Some(expected));
    }
    for len in 0..wrapper.len() {
        assert_eq!(
            read(&wrapper[..len]),
            Some(WrapperError::Truncated),
            "{len}"
        );
    }
    let longer = [wrapper.as_slice(), &[0]].concat();
    assert_eq!(read(&longer), Some(WrapperError::TrailingBytes));
    assert_eq!(
        Wrapper::from_bytes(&wrapper).err(),
        Some(WrapperError::UnknownAead { id: 0x0002 })
    );

    let read = |bytes: &[u8]| MemberPublicKey::from_bytes(bytes).err();
    let cases = [
        (0, 0, WrapperError::OlderThanAccepted { version: 0 }),
        (0, 2, WrapperError::UnknownVersion { version: 2 }),
        (2, 0x0010, WrapperError::UnknownKem { id: 0x0010 }),
        (34, 0xffff, WrapperError::NonCanonicalPublicKey),
    ];
    for (offset, value, expected) in cases {
        assert_eq!(read(&at(&public_key, offset, value)), Some(expected));
    }
    assert_eq!(read(&public_key[..35]), Some(WrapperError::Truncated));
    let longer = [public_key.as_slice(), &[0]].concat();
    assert_eq!(read(&longer), Some(WrapperError::TrailingBytes));
    assert_eq!(read(&public_key), None);
}

/// `source` without its comments and the items compiled for the tests and the `testing` feature.
fn product_code(source: &str) -> String {
    let code: Vec<&str> = source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect();
    let mut rest = code.join("\n");
    while let Some(start) = rest.find("#[cfg(any(test, feature = \"testing\"))]") {
        let open = start + rest[start..].find('{').expect("the item's body");
        let mut depth = 0;
        let end = rest[open..]
            .find(|c| {
                depth += i32::from(c == '{') - i32::from(c == '}');
                depth == 0
            })
            .expect("the body's end");
        rest.replace_range(start..=open + end, "");
    }
    rest
}

/// Where the product code of `source` could make an `AuthenticatedRecipient` or read the key of an
/// `UnconfirmedHouseholdKey`: any use of the first type's name but its definition and its `impl`,
/// any `Self` in that `impl`, and any `self.key` in the second's.
fn skipped_checks(source: &str) -> Vec<String> {
    let code = product_code(source);
    let body = |start: &str| {
        let at = code.find(start).expect(start);
        let end = code[at..].find("\n}").expect("the end of the item");
        &code[at + start.len()..at + end]
    };
    let mut found = Vec::new();
    for line in code
        .lines()
        .filter(|line| line.contains("AuthenticatedRecipient"))
    {
        if ![
            "pub struct AuthenticatedRecipient<'a> {",
            "impl<'a> AuthenticatedRecipient<'a> {",
        ]
        .contains(&line)
        {
            found.push(line.to_owned());
        }
    }
    for (start, word) in [
        ("impl<'a> AuthenticatedRecipient<'a> {", "Self"),
        ("impl UnconfirmedHouseholdKey {", ".key"),
    ] {
        found.extend(
            body(start)
                .lines()
                .filter(|line| line.contains(word))
                .map(str::to_owned),
        );
    }
    found
}

/// U8 and U10: no product code makes an `AuthenticatedRecipient` or takes an opened key as
/// confirmed. Their fields are private to this file, so it alone could, and `HouseholdKey::from_key`
/// is itself compiled for tests alone. The check reads text: a macro, or a free function of
/// that file which takes the key out of an `UnconfirmedHouseholdKey`, could hide from it.
/// Story 4.7 replaces this test with its own.
#[test]
fn nothing_but_tests_can_skip_the_authentication_or_the_confirmation() {
    let source = include_str!("../household_wrap.rs").replace("\r\n", "\n");
    assert_eq!(skipped_checks(&source), Vec::<String>::new());

    let recipient = "impl<'a> AuthenticatedRecipient<'a> {\n";
    let unconfirmed = "impl UnconfirmedHouseholdKey {\n";
    for (start, added) in [
        (
            recipient,
            "    pub fn new() -> Result<Self, CryptoError> {\n    }\n",
        ),
        (recipient, "    pub fn new() -> Option<Self> {\n    }\n"),
        (
            unconfirmed,
            "    pub fn key(self) -> SymmetricKey {\n        self.key\n    }\n",
        ),
        (
            "",
            "fn forge() -> Option<AuthenticatedRecipient<'static>> {\n}\n",
        ),
        ("", "type Recipient<'a> = AuthenticatedRecipient<'a>;\n"),
    ] {
        let edited = source.replacen(start, &format!("{start}{added}"), 1);
        assert_ne!(skipped_checks(&edited), Vec::<String>::new(), "{added}");
    }
    let ungated = source.replace("#[cfg(any(test, feature = \"testing\"))]\n", "");
    assert_eq!(skipped_checks(&ungated).len(), 3);
}
