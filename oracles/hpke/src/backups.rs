//! What a backup seals (Story 4.8, D163), against hpke-rs: `DeriveKeyPair` over the stretched backup
//! secret, and the stored seals, whose header, commitment and HPKE `info` are written out here from
//! their definition (`doc/key-management.md` section 9), never computed by the Core's code but for
//! HMAC and HKDF, which come from hpke-rs's provider.

use std::fs::File;
use std::io::Write;

use hpke_rs::{HpkePrivateKey, HpkePublicKey};
use hpke_rs_crypto::types::TwoStageKdfAlgorithm;
use vilicus_crypto::{
    Argon2idParams, BackupItem, BackupRun, BackupSeal, CheckedCost, UnconfirmedInstanceKey, testing,
};
use vilicus_types::{Id, UtcMillis};

use crate::cases::{CaseRng, hex, to_hex};
#[cfg(feature = "rustcrypto")]
use crate::provider::SeededRustCrypto;
use crate::provider::{Provider, SeededLibcrux, independent, public_key};

include!("../../../crates/vilicus-crypto/tests/data/backup/known_answer.rs");

const CASES: usize = 1_000;

/// Everything one seal is made of.
struct Sealed {
    item: BackupItem,
    /// The instance key or the audit key at hand, which the commitment key derives from.
    root: [u8; 32],
    /// The content; the root itself for the item that seals it.
    content: Vec<u8>,
    private_key: [u8; 32],
    run: BackupRun,
    id: Id,
    seed: [u8; 32],
}

/// The label and its end byte, then each part after its length in two bytes.
fn labelled(label: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut message = [label, &[0]].concat();
    for part in parts {
        let len = u16::try_from(part.len()).expect("a short part");
        message.extend_from_slice(&len.to_be_bytes());
        message.extend_from_slice(part);
    }
    message
}

impl Sealed {
    fn draw(rng: &mut CaseRng) -> Self {
        let number = rng.next_u64();
        let root = rng.array();
        let kind = rng.next_u64() % 4;
        let len = usize::try_from(rng.next_u64() % 300).expect("a length");
        let data = rng.bytes(len);
        let (item, content) = match kind {
            0 => (
                BackupItem::InstanceKey {
                    version: u32::from_be_bytes(rng.array()),
                },
                root.to_vec(),
            ),
            1 => (BackupItem::AuditKey, root.to_vec()),
            2 => (BackupItem::PassphraseWrapper { number }, data),
            _ => (BackupItem::FileName { number }, data),
        };
        let created_at =
            UtcMillis::from_millis(i64::try_from(rng.next_u64() >> 24).expect("40 bits"))
                .expect("an instant");
        Self {
            item,
            root,
            content,
            private_key: rng.array(),
            run: BackupRun {
                sequence_number: rng.next_u64(),
                created_at,
            },
            id: Id::new_v7(created_at, rng.array()).expect("an id"),
            seed: rng.array(),
        }
    }

    /// The bytes before the commitment.
    fn header(&self) -> Vec<u8> {
        let (kind, number) = match self.item {
            BackupItem::InstanceKey { version } => ([0, 1], u64::from(version)),
            BackupItem::AuditKey => ([0, 2], 0),
            BackupItem::PassphraseWrapper { number } => ([0, 3], number),
            BackupItem::FileName { number } => ([0, 4], number),
        };
        let len = u16::try_from(self.content.len()).expect("a short content");
        [
            // Format version 1, then the suite as RFC 9180 numbers it.
            &[0x00, 0x01, 0x00, 0x20, 0x00, 0x01, 0x00, 0x02][..],
            // Argon2 version 0x13, then the version 1 cost.
            &0x13_u32.to_be_bytes(),
            &COST.memory_kib.to_be_bytes(),
            &COST.passes.to_be_bytes(),
            &COST.lanes.to_be_bytes(),
            &kind,
            &number.to_be_bytes(),
            &self.run.sequence_number.to_be_bytes(),
            &self.run.created_at.as_millis().to_be_bytes(),
            &self.id.to_bytes(),
            &len.to_be_bytes(),
        ]
        .concat()
    }

    /// HMAC-SHA-256 of the header, and of the content unless it is the root, under a key HKDF derives
    /// from the root. HKDF-Extract is HMAC under the salt, and HKDF-Expand to one block is HMAC of
    /// the info and a counter byte under the pseudorandom key.
    fn commitment<P: Provider>(&self) -> Vec<u8> {
        let hmac = |key: &[u8], message: &[u8]| {
            P::kdf_extract(TwoStageKdfAlgorithm::HkdfSha256, key, message).expect("HMAC-SHA-256")
        };
        let pseudorandom = hmac(&[0; 32], &self.root);
        let label = labelled(b"vilicus/v1/backup/commitment-key", &[]);
        let key = hmac(&pseudorandom, &[label.as_slice(), &[1]].concat());
        let header = self.header();
        let mut parts = vec![header.as_slice()];
        if matches!(
            self.item,
            BackupItem::PassphraseWrapper { .. } | BackupItem::FileName { .. }
        ) {
            parts.push(&self.content);
        }
        hmac(&key, &labelled(b"vilicus/v1/backup/commitment", &parts))
    }

    fn info(&self, commitment: &[u8]) -> Vec<u8> {
        labelled(b"vilicus/v1/backup/seal", &[&self.header(), commitment])
    }

    /// The seal as hpke-rs makes it on provider `P`.
    fn independent<P: Provider>(&self) -> Vec<u8> {
        let recipient = HpkePublicKey::new(public_key::<P>(&self.private_key));
        let commitment = self.commitment::<P>();
        let info = self.info(&commitment);
        let (encapsulated_key, sealed) = independent::<P>(&self.seed)
            .seal(&recipient, &info, &[], &self.content, None, None, None)
            .expect("hpke-rs seal");
        [self.header(), commitment, encapsulated_key, sealed].concat()
    }

    /// The seal as the Core makes it, and the content it opens from `stored`.
    fn core(&self, stored: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let path = std::env::temp_dir().join("hpke-oracle-backup");
        File::create(&path)
            .and_then(|mut file| file.write_all(&[self.root, self.private_key, self.seed].concat()))
            .expect("the key file");
        let file = File::open(&path).expect("the key file");
        let cost = CheckedCost::new(COST).expect("the version 1 cost");
        let private_key =
            testing::backup_private_key_from_file(&file, 32, cost).expect("private key");
        let to = testing::planted_backup_public_key(&private_key);
        let (run, id) = (self.run, self.id);
        let made = if self.item == BackupItem::AuditKey {
            let audit = testing::audit_key_from_file(&file, 0).expect("audit key");
            testing::seal_audit_key_with(&audit, &to, run, id, &file, 64)
        } else {
            let version = match self.item {
                BackupItem::InstanceKey { version } => version,
                _ => 1,
            };
            let instance = testing::instance_key_from_file(&file, 0, version).expect("instance");
            let sealer = instance.backup_sealer(&to, run).expect("sealer");
            if let BackupItem::InstanceKey { .. } = self.item {
                testing::seal_instance_key_with(&sealer, id, &file, 64)
            } else {
                testing::seal_data_with(&sealer, self.item, &self.content, id, &file, 64)
            }
        }
        .expect("the Core's seal");
        let stored = BackupSeal::from_bytes(stored).expect("the stored form");
        let opened = match self.item {
            BackupItem::InstanceKey { version } => {
                let opened: UnconfirmedInstanceKey =
                    private_key.open_instance_key(&stored, run).expect("open");
                assert_eq!(opened.version(), version);
                let key = testing::assume_instance_key_confirmed(opened);
                testing::with_key(&key, |bytes| bytes.to_vec()).expect("the opened key")
            }
            BackupItem::AuditKey => {
                let opened = private_key.open_audit_key(&stored, run).expect("open");
                let key = testing::assume_audit_key_confirmed(opened);
                testing::with_key(&key, |bytes| bytes.to_vec()).expect("the opened key")
            }
            BackupItem::PassphraseWrapper { number } => private_key
                .open_passphrase_wrapper(&stored, run, number)
                .expect("open")
                .unconfirmed()
                .to_vec(),
            BackupItem::FileName { number } => private_key
                .open_file_name(&stored, run, number)
                .expect("open")
                .unconfirmed()
                .to_vec(),
        };
        (made.to_bytes(), opened)
    }
}

/// The cost the seals state; no derivation runs here.
const COST: Argon2idParams = Argon2idParams {
    memory_kib: CHAINS[1].0.0,
    passes: CHAINS[1].0.1,
    lanes: CHAINS[1].0.2,
};

/// Bytes of a header.
const HEADER_LEN: usize = 68;

pub fn run<P: Provider>(seed: u64) -> String {
    let mut rng = CaseRng::new(seed);
    for index in 0..CASES {
        let sealed = Sealed::draw(&mut rng);
        let expected = sealed.independent::<P>();
        let (made, opened) = sealed.core(&expected);
        assert_eq!(made, expected, "seed {seed:#018x}, seal {index}");
        assert_eq!(opened, sealed.content, "seed {seed:#018x}, seal {index}");
        let (commitment, rest) = made[HEADER_LEN..].split_at(32);
        let by_independent = independent::<P>(&[])
            .open(
                &rest[..32],
                &HpkePrivateKey::new(sealed.private_key.to_vec()),
                &sealed.info(commitment),
                &[],
                &rest[32..],
                None,
                None,
                None,
            )
            .expect("hpke-rs opens the Core's seal");
        assert_eq!(by_independent, sealed.content);
    }
    format!(
        "{}, seed {seed:#018x}, {CASES} stored backup seals byte-identical and opened both ways",
        P::name()
    )
}

/// The seals `the_seals_match_the_known_answer` of `vilicus-crypto` pins, one line of hexadecimal each,
/// computed here with both providers.
pub fn known_answer() -> String {
    let (private_key, _) = testing::hpke_buffers::derive_key_pair(&[0x11; 32]);
    let known = include_str!("../../../crates/vilicus-crypto/tests/data/backup/known_seals.txt");
    let items = [
        (BackupItem::InstanceKey { version: 3 }, 0x49, None),
        (BackupItem::AuditKey, 0x41, None),
        (
            BackupItem::PassphraseWrapper { number: 0 },
            0x49,
            Some(&b"a passphrase wrapper"[..]),
        ),
        (
            BackupItem::FileName { number: 7 },
            0x49,
            Some(b"household/tasks.db"),
        ),
    ];
    let computed: Vec<String> = items
        .map(|(item, root, content)| {
            let sealed = Sealed {
                item,
                root: [root; 32],
                content: content.map_or_else(|| vec![root; 32], <[u8]>::to_vec),
                private_key,
                run: BackupRun {
                    sequence_number: 41,
                    created_at: UtcMillis::from_millis(1_793_577_600_000).expect("an instant"),
                },
                id: "017f22e2-79b0-7cc3-98c4-dc0c0c07398f".parse().expect("id"),
                seed: [0x22; 32],
            };
            let expected = sealed.independent::<SeededLibcrux>();
            #[cfg(feature = "rustcrypto")]
            assert_eq!(sealed.independent::<SeededRustCrypto>(), expected);
            assert_eq!(sealed.core(&expected), (expected.clone(), sealed.content));
            to_hex(&expected)
        })
        .into();
    assert_eq!(
        computed,
        known.lines().collect::<Vec<_>>(),
        "computed:\n{}",
        computed.join("\n")
    );
    format!("{} seals", computed.len())
}

/// `DeriveKeyPair` over the stretched secrets of the known answer, by the Core's profile and by
/// hpke-rs: the last link of the chain from the backup secret to the public key.
pub fn key_pairs() -> String {
    for (cost, stretched, expected) in CHAINS {
        let stretched: [u8; 32] = hex(stretched).try_into().expect("32 bytes");
        let expected = hex(expected);
        let (_, ours) = testing::hpke_buffers::derive_key_pair(&stretched);
        assert_eq!(ours.as_slice(), expected, "vilicus-crypto, {cost:?}");
        let by = |pair: hpke_rs::HpkeKeyPair| pair.public_key().as_slice().to_vec();
        let pair = independent::<SeededLibcrux>(&[]).derive_key_pair(&stretched);
        assert_eq!(by(pair.expect("libcrux")), expected, "libcrux, {cost:?}");
        #[cfg(feature = "rustcrypto")]
        {
            let pair = independent::<SeededRustCrypto>(&[]).derive_key_pair(&stretched);
            assert_eq!(by(pair.expect("rustcrypto")), expected, "{cost:?}");
        }
    }
    format!(
        "{} stretches of a backup secret of {} characters under a salt of {} bytes",
        CHAINS.len(),
        SECRET_TEXT.len(),
        SALT.len()
    )
}
