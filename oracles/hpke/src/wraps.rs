//! The household key wraps the Core stores, against hpke-rs: the encoding is taken apart here and
//! the HPKE `info` written out from its definition (D119, D153, `doc/key-management.md` section 2),
//! never computed by the Core's code, so an error in either is a refused open.

use std::fs::File;
use std::io::Write;

use hpke_rs::{HpkePrivateKey, HpkePublicKey};
use vilicus_crypto::{
    HouseholdKeyCommitment, InboxPublicKey, MemberPublicKey, MemberPublicKeys, PermanentMac,
    PublicKeyWrapper, testing,
};
use vilicus_types::{Id, UtcMillis};

use crate::cases::{CaseRng, to_hex};
use crate::member_auth;
#[cfg(feature = "rustcrypto")]
use crate::provider::SeededRustCrypto;
use crate::provider::{Provider, SeededLibcrux, independent, public_key};

const CASES: usize = 1_000;

/// The DEK a member confirms each opened household key with; its version.
const DEK: [u8; 32] = [0x44; 32];
const DEK_VERSION: u32 = 2;

/// Everything one wrap is made of.
struct Wrap {
    household_key: [u8; 32],
    version: u32,
    private_key: [u8; 32],
    member: Id,
    /// The inbox private key, whose public key the permanent MAC covers too.
    inbox_key: [u8; 32],
    created_at: UtcMillis,
    id: Id,
    seed: [u8; 32],
}

impl Wrap {
    fn draw(rng: &mut CaseRng) -> Self {
        let mut id = || {
            let millis = i64::try_from(rng.next_u64() >> 24).expect("40 bits");
            let created_at = UtcMillis::from_millis(millis).expect("an instant");
            Id::new_v7(created_at, rng.array()).expect("an id")
        };
        let (member, id) = (id(), id());
        Self {
            household_key: rng.array(),
            version: u32::from_be_bytes(rng.array()),
            private_key: rng.array(),
            member,
            inbox_key: rng.array(),
            created_at: UtcMillis::from_millis(
                i64::try_from(rng.next_u64() >> 24).expect("40 bits"),
            )
            .expect("an instant"),
            id,
            seed: rng.array(),
        }
    }

    fn public_keys<P: Provider>(&self) -> MemberPublicKeys {
        let stored = |private_key| [&[0, 1, 0, 0x20][..], &public_key::<P>(private_key)].concat();
        MemberPublicKeys {
            member: self.member,
            member_key: MemberPublicKey::from_bytes(&stored(&self.private_key))
                .expect("a public key"),
            inbox_key: InboxPublicKey::from_bytes(&stored(&self.inbox_key)).expect("a public key"),
        }
    }

    /// The stored permanent MAC, whose last 32 bytes, the tag, are the additional data of the wrap.
    fn permanent_mac<P: Provider>(&self) -> Vec<u8> {
        member_auth::permanent_mac::<P>(&self.household_key, self.version, &self.public_keys::<P>())
    }

    /// The 32 bytes before the encapsulated key.
    fn header(&self) -> Vec<u8> {
        [
            // Format version 1, then DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM as RFC
            // 9180 numbers them.
            &[0x00, 0x01, 0x00, 0x20, 0x00, 0x01, 0x00, 0x02][..],
            &self.created_at.as_millis().to_be_bytes(),
            &self.id.to_bytes(),
        ]
        .concat()
    }

    /// The label and its end byte, then the member, the household key version and the header, each
    /// after its length in two bytes.
    fn info(&self) -> Vec<u8> {
        [
            &b"vilicus/v1/hk/wrap/\x00"[..],
            &[0, 16],
            &self.member.to_bytes(),
            &[0, 4],
            &self.version.to_be_bytes(),
            &[0, 32],
            &self.header(),
        ]
        .concat()
    }

    /// The wrap as hpke-rs makes it on provider `P`.
    fn independent<P: Provider>(&self) -> Vec<u8> {
        let recipient = HpkePublicKey::new(public_key::<P>(&self.private_key));
        let (encapsulated_key, sealed) = independent::<P>(&self.seed)
            .seal(
                &recipient,
                &self.info(),
                &self.permanent_mac::<P>()[8..],
                &self.household_key,
                None,
                None,
                None,
            )
            .expect("hpke-rs seal");
        [self.header(), encapsulated_key, sealed].concat()
    }

    /// The wrap as the Core makes it, and the household key it opens from `stored`.
    fn core<P: Provider>(&self, stored: &[u8]) -> (Vec<u8>, [u8; 32]) {
        let path = std::env::temp_dir().join("hpke-oracle-keys");
        File::create(&path)
            .and_then(|mut file| {
                file.write_all(&self.household_key)?;
                file.write_all(&self.private_key)?;
                file.write_all(&DEK)
            })
            .expect("the key file");
        let file = File::open(&path).expect("the key file");
        let household_key =
            testing::household_key_from_file(&file, 0, self.version).expect("household key");
        let private_key =
            testing::member_private_key_from_file(&file, 32, self.member).expect("private key");
        let dek =
            testing::member_dek_from_file(&file, 64, self.member, DEK_VERSION).expect("member DEK");
        let permanent_mac =
            PermanentMac::from_bytes(&self.permanent_mac::<P>()).expect("the stored MAC");
        let recipient = household_key
            .authenticate(&self.public_keys::<P>(), &permanent_mac)
            .expect("the MAC computed here holds");
        let made = testing::wrap_with_seed(&recipient, self.created_at, self.id, self.seed)
            .expect("the Core's wrap");
        let opened = private_key
            .open_household_key(
                &PublicKeyWrapper::from_bytes(stored).expect("the stored form"),
                &permanent_mac,
            )
            .expect("the Core's open");
        let commitment = member_auth::commitment::<P>(
            &DEK,
            DEK_VERSION,
            self.member,
            &self.household_key,
            self.version,
        );
        let opened = opened
            .confirm_commitment(
                &dek,
                &HouseholdKeyCommitment::from_bytes(&commitment).expect("the stored commitment"),
            )
            .expect("the commitment computed here holds");
        let opened = testing::with_key(&opened, |bytes| *bytes).expect("the opened key");
        (made.to_bytes(), opened)
    }
}

pub fn run<P: Provider>(seed: u64) -> String {
    let mut rng = CaseRng::new(seed);
    for index in 0..CASES {
        let wrap = Wrap::draw(&mut rng);
        let expected = wrap.independent::<P>();
        let (made, opened) = wrap.core::<P>(&expected);
        assert_eq!(made, expected, "seed {seed:#018x}, wrap {index}");
        assert_eq!(
            opened, wrap.household_key,
            "seed {seed:#018x}, wrap {index}"
        );
        let by_independent = independent::<P>(&[])
            .open(
                &made[32..64],
                &HpkePrivateKey::new(wrap.private_key.to_vec()),
                &wrap.info(),
                &wrap.permanent_mac::<P>()[8..],
                &made[64..],
                None,
                None,
                None,
            )
            .expect("hpke-rs opens the Core's wrap");
        assert_eq!(by_independent, wrap.household_key);
    }
    format!(
        "{}, seed {seed:#018x}, {CASES} stored household key wraps byte-identical and opened both ways",
        P::name()
    )
}

/// The wrap of a fixed household key, computed here with both providers and made and opened by the
/// Core.
pub fn known_answer() -> String {
    let (private_key, recipient) = testing::hpke_buffers::derive_key_pair(&[0x11; 32]);
    let pair = independent::<SeededLibcrux>(&[])
        .derive_key_pair(&[0x11; 32])
        .expect("DeriveKeyPair");
    assert_eq!(pair.public_key().as_slice(), recipient);
    let wrap = Wrap {
        household_key: [0x48; 32],
        version: 3,
        private_key,
        member: "017f22e2-79b0-7cc3-98c4-dc0c0c073990".parse().expect("id"),
        inbox_key: [0x42; 32],
        created_at: UtcMillis::from_millis(1_793_577_600_000).expect("an instant"),
        id: "017f22e2-79b0-7cc3-98c4-dc0c0c07398f".parse().expect("id"),
        seed: [0x22; 32],
    };
    let expected = wrap.independent::<SeededLibcrux>();
    #[cfg(feature = "rustcrypto")]
    assert_eq!(wrap.independent::<SeededRustCrypto>(), expected);
    assert_eq!(
        wrap.core::<SeededLibcrux>(&expected),
        (expected.clone(), wrap.household_key)
    );
    to_hex(&expected)
}
