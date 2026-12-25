//! An authenticator and a browser in software, for the tests: what a ceremony gives, honest by default, with
//! each part of it open to a test that wants another.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair, RSA_PKCS1_SHA256, RsaKeyPair,
};
use vilicus_crypto::sha256;
use vilicus_proto::webauthn::ClientData;

use super::ceremony::{Assertion, CHALLENGE_LEN, Registration, UserHandle};

pub(crate) const USER_PRESENT: u8 = 1 << 0;
pub(crate) const USER_VERIFIED: u8 = 1 << 2;
pub(crate) const BACKUP_ELIGIBLE: u8 = 1 << 3;
pub(crate) const BACKED_UP: u8 = 1 << 4;
const NEW_CREDENTIAL: u8 = 1 << 6;

/// The private key of a passkey, of each algorithm.
enum SoftKey {
    Es256(EcdsaKeyPair),
    Rs256(RsaKeyPair),
}

/// One passkey, and what its authenticator says when it is used.
pub(crate) struct SoftPasskey {
    key: SoftKey,
    pub(crate) credential_id: Vec<u8>,
    pub(crate) user_handle: UserHandle,
    pub(crate) sign_count: u32,
    pub(crate) flags: u8,
    pub(crate) rp_id: String,
    /// What the browser says the page's origin is.
    pub(crate) origin: String,
    /// More members of the client data, each after a comma.
    pub(crate) more_client_data: String,
}

pub(crate) struct Created {
    pub(crate) client_data: Vec<u8>,
    pub(crate) authenticator_data: Vec<u8>,
    pub(crate) attestation_object: Vec<u8>,
}

impl Created {
    pub(crate) fn registration(&self) -> Registration<'_> {
        Registration {
            client_data: &self.client_data,
            attestation_object: &self.attestation_object,
        }
    }
}

pub(crate) struct Asserted {
    pub(crate) credential_id: Vec<u8>,
    pub(crate) client_data: Vec<u8>,
    pub(crate) authenticator_data: Vec<u8>,
    pub(crate) signature: Vec<u8>,
    pub(crate) user_handle: Vec<u8>,
}

impl Asserted {
    pub(crate) fn assertion(&self) -> Assertion<'_> {
        Assertion {
            credential_id: &self.credential_id,
            client_data: &self.client_data,
            authenticator_data: &self.authenticator_data,
            signature: &self.signature,
            user_handle: &self.user_handle,
        }
    }
}

impl SoftPasskey {
    /// A passkey for the instance of that name, whose id and user handle are made of `number`.
    pub(crate) fn new(instance: &str, number: u8) -> Self {
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).expect("a key");
        Self::with_key(instance, number, SoftKey::Es256(key))
    }

    /// The same, with an RSA key as Windows Hello makes them.
    pub(crate) fn new_rsa(instance: &str, number: u8) -> Self {
        let key = RsaKeyPair::generate(KeySize::Rsa2048).expect("a key");
        Self::with_key(instance, number, SoftKey::Rs256(key))
    }

    /// Undoes every change a test made to what it says, and keeps its key.
    #[allow(dead_code, reason = "the oracle uses it, which shares this file")]
    pub(crate) fn make_honest(&mut self, instance: &str) {
        let number = self.credential_id[0];
        self.credential_id = vec![number; 32];
        self.user_handle = [number; 32];
        self.sign_count = 0;
        self.flags = USER_PRESENT | USER_VERIFIED;
        self.rp_id = instance.to_owned();
        self.origin = format!("https://{instance}");
        self.more_client_data = r#","crossOrigin":false"#.to_owned();
    }

    fn with_key(instance: &str, number: u8, key: SoftKey) -> Self {
        Self {
            key,
            credential_id: vec![number; 32],
            user_handle: [number; 32],
            sign_count: 0,
            flags: USER_PRESENT | USER_VERIFIED,
            rp_id: instance.to_owned(),
            origin: format!("https://{instance}"),
            more_client_data: r#","crossOrigin":false"#.to_owned(),
        }
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Vec<u8> {
        let random = SystemRandom::new();
        match &self.key {
            SoftKey::Es256(key) => {
                let signature = key.sign(&random, message);
                signature.expect("a signature").as_ref().to_vec()
            }
            SoftKey::Rs256(key) => {
                let mut signature = vec![0; key.public_modulus_len()];
                key.sign(&RSA_PKCS1_SHA256, &random, message, &mut signature)
                    .expect("a signature");
                signature
            }
        }
    }

    pub(crate) fn client_data(&self, ceremony: &str, challenge: &[u8]) -> Vec<u8> {
        let challenge = base64url(challenge);
        let (origin, more) = (&self.origin, &self.more_client_data);
        format!(r#"{{"type":"{ceremony}","challenge":"{challenge}","origin":"{origin}"{more}}}"#)
            .into_bytes()
    }

    pub(crate) fn authenticator_data(&self, flags: u8) -> Vec<u8> {
        [
            &sha256(self.rp_id.as_bytes())[..],
            &[flags],
            &self.sign_count.to_be_bytes(),
        ]
        .concat()
    }

    /// Its public key in COSE.
    pub(crate) fn cose_key(&self) -> Vec<u8> {
        match &self.key {
            SoftKey::Es256(key) => {
                let (x, y) = key.public_key().as_ref()[1..].split_at(32);
                let start = [0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32];
                [&start[..], x, &[0x22, 0x58, 32], y].concat()
            }
            SoftKey::Rs256(key) => {
                // `RSAPublicKey` of RFC 8017 in DER: the modulus, of 256 bytes after a zero, starts at 9 and
                // the exponent, of 3 bytes, ends it.
                let der = key.public_key().as_ref();
                let modulus = &der[9..9 + 256];
                let start = [0xa4, 1, 3, 3, 0x39, 1, 0, 0x20, 0x59, 1, 0];
                [&start[..], modulus, &[0x21, 0x43], &der[der.len() - 3..]].concat()
            }
        }
    }

    /// The authenticator data of its registration.
    pub(crate) fn new_credential_data(&self, flags: u8, cose_key: &[u8]) -> Vec<u8> {
        let id_len = u16::try_from(self.credential_id.len()).expect("an id");
        [
            &self.authenticator_data(flags | NEW_CREDENTIAL)[..],
            &[0; 16],
            &id_len.to_be_bytes(),
            &self.credential_id,
            cose_key,
        ]
        .concat()
    }

    /// What its registration for `challenge` gives.
    pub(crate) fn create(&self, challenge: &[u8; CHALLENGE_LEN]) -> Created {
        let authenticator_data = self.new_credential_data(self.flags, &self.cose_key());
        Created {
            client_data: self.client_data(ClientData::CREATE, challenge),
            attestation_object: attestation_object(b"\x64none", &[0xa0], &authenticator_data),
            authenticator_data,
        }
    }

    /// The same, signed with the key itself, which is of ES256.
    pub(crate) fn create_self_signed(&self, challenge: &[u8; CHALLENGE_LEN]) -> Created {
        let mut created = self.create(challenge);
        let signature = self.sign(&signed(&created.authenticator_data, &created.client_data));
        created.attestation_object = attestation_object(
            b"\x66packed",
            &self_attestation(&signature),
            &created.authenticator_data,
        );
        created
    }

    /// What its use for `challenge` gives.
    pub(crate) fn assert(&self, challenge: &[u8; CHALLENGE_LEN]) -> Asserted {
        self.assert_with(
            self.client_data(ClientData::GET, challenge),
            self.authenticator_data(self.flags),
        )
    }

    /// An assertion over these, signed.
    pub(crate) fn assert_with(
        &self,
        client_data: Vec<u8>,
        authenticator_data: Vec<u8>,
    ) -> Asserted {
        Asserted {
            credential_id: self.credential_id.clone(),
            signature: self.sign(&signed(&authenticator_data, &client_data)),
            client_data,
            authenticator_data,
            user_handle: self.user_handle.to_vec(),
        }
    }
}

/// The statement of a self attestation with ES256.
pub(crate) fn self_attestation(signature: &[u8]) -> Vec<u8> {
    let len = u8::try_from(signature.len()).expect("a signature of ES256");
    [b"\xa2\x63alg\x26\x63sig\x58", &[len][..], signature].concat()
}

/// An attestation object of these three, the first two in CBOR.
pub(crate) fn attestation_object(format: &[u8], statement: &[u8], data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(data.len()).expect("a length").to_be_bytes();
    // The shortest head there is for the length, as the canonical form has it.
    let head = match len {
        [0, short] => vec![0x58, short],
        [high, low] => vec![0x59, high, low],
    };
    [
        b"\xa3\x63fmt",
        format,
        b"\x67attStmt",
        statement,
        b"\x68authData",
        &head,
        data,
    ]
    .concat()
}

fn signed(authenticator_data: &[u8], client_data: &[u8]) -> Vec<u8> {
    [authenticator_data, &sha256(client_data)].concat()
}

pub(crate) fn base64url(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let bits: Vec<u8> = bytes
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |bit| byte >> bit & 1))
        .collect();
    bits.chunks(6)
        .map(|digit| {
            let value = (0..6).fold(0, |value, at| value << 1 | digit.get(at).unwrap_or(&0));
            char::from(DIGITS[usize::from(value)])
        })
        .collect()
}
