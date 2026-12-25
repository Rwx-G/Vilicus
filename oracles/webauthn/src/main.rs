//! The Core's verification of passkeys against webauthn-rs, on the same inputs (Story 7.6).
//!
//! Each input goes to both: the test vectors of WebAuthn Level 3 and ceremonies of an authenticator in software,
//! whole, then with each bit of each part turned, then with a part changed and signed again. What the Core
//! accepts, webauthn-rs accepts and reads the same way. What the Core alone refuses, it refuses for a reason
//! [`is_stricter`] names, by a rule that is its own; the run prints how many of each.
//!
//! webauthn-rs draws its own challenge and has no way to be given one: the challenge of its state is replaced
//! in the state's own JSON.
//!
//! Prints one `PASS <name>` or `FAIL <name>` line per check, and exits 1 if any fails.

use std::collections::BTreeMap;
use std::process::ExitCode;
use std::time::Duration;

use serde_json::{Value, json};
use soft_authenticator::*;
use vilicus_core::passkeys::ceremony::{
    self, Assertion, Challenge, Passkey, Refusal, Registration, RelyingParty,
};
use vilicus_proto::webauthn::ClientData;
use vilicus_types::InstanceName;
use webauthn_rs_core::WebauthnCore;
use webauthn_rs_core::proto::{AuthenticationState, Credential, RegistrationState};
use webauthn_rs_proto::{COSEAlgorithm, UserVerificationPolicy};

#[allow(
    dead_code,
    reason = "shared with the tests of vilicus-core, which use more of it"
)]
#[path = "../../../crates/vilicus-core/src/passkeys/soft_authenticator.rs"]
mod soft_authenticator;

const VECTORS: &str =
    include_str!("../../../crates/vilicus-proto/tests/data/webauthn/level-3-vectors.json");

/// Whether the Core refuses for a rule of its own, which webauthn-rs has not.
fn is_stricter(refusal: Refusal, client_data: &[u8]) -> bool {
    match refusal {
        // Level 3's crossOrigin and topOrigin, which webauthn-rs does not look at in an assertion, nor at the
        // second in a registration.
        Refusal::Framed
        // Lengths, algorithms, attestations and forms of CBOR and JSON that the Core does not read.
        | Refusal::Unreadable(_)
        // Whose passkey it is, which webauthn-rs leaves to its caller.
        | Refusal::UserHandle
        // A new passkey in an assertion.
        | Refusal::NewCredential => true,
        // The origin in another text than the one a browser writes: webauthn-rs compares URLs, the Core texts.
        Refusal::Origin => {
            let data: Value = serde_json::from_slice(client_data).expect("client data");
            let origin = data["origin"].as_str().expect("an origin");
            let is_as_written = url::Url::parse(origin)
                .is_ok_and(|url| url.origin().ascii_serialization() == origin);
            !is_as_written
        }
        _ => false,
    }
}

/// Both verifiers, for one instance.
struct Both {
    core: RelyingParty,
    other: WebauthnCore,
}

/// What came out of the inputs of one check.
#[derive(Default)]
struct Tally {
    accepted: usize,
    refused: usize,
    stricter: BTreeMap<&'static str, usize>,
    disagreements: Vec<String>,
}

impl Tally {
    /// Counts one input, and keeps what the Core accepted when webauthn-rs did as well.
    fn count<T>(
        &mut self,
        input: &str,
        client_data: &[u8],
        core: Result<T, Refusal>,
        other: Result<T, String>,
        agree: impl Fn(&T, &T) -> bool,
    ) {
        match (core, other) {
            (Ok(core), Ok(other)) if agree(&core, &other) => self.accepted += 1,
            (Ok(_), Ok(_)) => self.disagreements.push(format!("{input}: read otherwise")),
            (Ok(_), Err(error)) => self
                .disagreements
                .push(format!("{input}: accepted here, refused there for {error}")),
            (Err(_), Err(_)) => self.refused += 1,
            (Err(refusal), Ok(_)) if is_stricter(refusal, client_data) => {
                *self.stricter.entry(refusal.as_str()).or_default() += 1;
            }
            (Err(refusal), Ok(_)) => self.disagreements.push(format!(
                "{input}: accepted there, refused here for {refusal}"
            )),
        }
    }

    /// Prints the outcome. A check that accepted nothing, or refused nothing, compared too little.
    fn report(&self, name: &str) -> bool {
        let passes = self.disagreements.is_empty() && self.accepted > 0 && self.refused > 0;
        println!(
            "{} {name}: {} accepted by both, {} refused by both, by the Core alone {:?}",
            if passes { "PASS" } else { "FAIL" },
            self.accepted,
            self.refused,
            self.stricter,
        );
        for disagreement in self.disagreements.iter().take(20) {
            println!("    {disagreement}");
        }
        passes
    }
}

/// The parts of a passkey that both read.
type Read = (Vec<u8>, u32, bool, bool, Value);

fn with_challenge<T>(state: &T, challenge: &[u8]) -> T
where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    let mut state = serde_json::to_value(state).expect("a state");
    let place = &mut state["challenge"];
    assert!(place.is_string(), "the challenge of a state is a text");
    *place = base64url(challenge).into();
    serde_json::from_value(state).expect("the state again")
}

impl Both {
    fn new(name: &str) -> Self {
        let name = InstanceName::new(name).expect("a name");
        let origin = url::Url::parse(&name.origin()).expect("an origin");
        let other = WebauthnCore::new_unsafe_experts_only(
            "Vilicus",
            name.as_str(),
            vec![origin],
            Duration::from_secs(60),
            Some(false),
            Some(false),
        );
        Self {
            core: RelyingParty::new(name),
            other,
        }
    }

    fn registration_state(&self, challenge: &[u8]) -> RegistrationState {
        let builder = self
            .other
            .new_challenge_register_builder(&[1; 32], "member", "Member")
            .expect("a builder")
            .user_verification_policy(UserVerificationPolicy::Required)
            .credential_algorithms(vec![COSEAlgorithm::ES256, COSEAlgorithm::RS256]);
        let (_, state) = self
            .other
            .generate_challenge_register(builder)
            .expect("a registration");
        with_challenge(&state, challenge)
    }

    fn register_there(
        &self,
        state: &RegistrationState,
        registration: Registration<'_>,
    ) -> Result<Credential, String> {
        let given = json!({
            "id": "", "rawId": "", "type": "public-key",
            "response": {
                "attestationObject": base64url(registration.attestation_object),
                "clientDataJSON": base64url(registration.client_data),
            },
        });
        let given = serde_json::from_value(given).map_err(|error| error.to_string())?;
        self.other
            .register_credential(&given, state, None)
            .map_err(|error| format!("{error:?}"))
    }

    fn assertion_state(&self, credential: &Credential, challenge: &[u8]) -> AuthenticationState {
        let policy = Some(UserVerificationPolicy::Required);
        let builder = self
            .other
            .new_challenge_authenticate_builder(vec![credential.clone()], policy)
            .expect("a builder");
        let (_, state) = self
            .other
            .generate_challenge_authenticate(builder)
            .expect("an assertion");
        with_challenge(&state, challenge)
    }

    fn compare_registration(
        &self,
        tally: &mut Tally,
        input: &str,
        challenge: &Challenge,
        state: &RegistrationState,
        registration: Registration<'_>,
    ) {
        let core = self
            .core
            .verify_registration(challenge, [1; 32], registration)
            .map(|passkey| read_here(&passkey));
        let other = self
            .register_there(state, registration)
            .map(|credential| read_there(&credential));
        tally.count(input, registration.client_data, core, other, PartialEq::eq);
    }

    fn compare_assertion(
        &self,
        tally: &mut Tally,
        input: &str,
        challenge: &Challenge,
        passkey: &Passkey,
        state: &AuthenticationState,
        assertion: Assertion<'_>,
    ) {
        let core = self
            .core
            .verify_assertion(challenge, std::slice::from_ref(passkey), assertion)
            .map(|accepted| (accepted.passkey.sign_count, accepted.passkey.backed_up));
        let given = json!({
            "id": "", "rawId": base64url(assertion.credential_id), "type": "public-key",
            "response": {
                "authenticatorData": base64url(assertion.authenticator_data),
                "clientDataJSON": base64url(assertion.client_data),
                "signature": base64url(assertion.signature),
                "userHandle": base64url(assertion.user_handle),
            },
        });
        let other = serde_json::from_value(given)
            .map_err(|error| error.to_string())
            .and_then(|given| {
                self.other
                    .authenticate_credential(&given, state)
                    .map_err(|error| format!("{error:?}"))
            })
            .map(|result| (result.counter(), result.backup_state()));
        tally.count(input, assertion.client_data, core, other, PartialEq::eq);
    }
}

fn read_here(passkey: &Passkey) -> Read {
    let numbers = match passkey.key.parameters() {
        vilicus_proto::webauthn::KeyParameters::Es256 { x, y } => {
            json!([base64url(x), base64url(y)])
        }
        vilicus_proto::webauthn::KeyParameters::Rs256 { modulus } => json!([base64url(modulus)]),
    };
    (
        passkey.credential_id.clone(),
        passkey.sign_count,
        passkey.backup_eligible,
        passkey.backed_up,
        numbers,
    )
}

fn read_there(credential: &Credential) -> Read {
    let key = serde_json::to_value(&credential.cred.key).expect("a key");
    let numbers = match (&key["EC_EC2"], &key["RSA"]) {
        (Value::Object(point), _) => json!([point["x"], point["y"]]),
        (_, Value::Object(rsa)) => json!([rsa["n"]]),
        _ => key,
    };
    (
        credential.cred_id.as_slice().to_vec(),
        credential.counter,
        credential.backup_eligible,
        credential.backup_state,
        numbers,
    )
}

/// Runs `compare` on `bytes` with each of their bits turned.
fn each_bit(mut bytes: Vec<u8>, mut compare: impl FnMut(usize, &[u8])) {
    for bit in 0..bytes.len() * 8 {
        let mask = 1 << (bit % 8);
        bytes[bit / 8] ^= mask;
        compare(bit, &bytes);
        bytes[bit / 8] ^= mask;
    }
}

fn hex(value: &Value) -> Vec<u8> {
    let text = value.as_str().expect("a text");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hexadecimal"))
        .collect()
}

/// The vectors of Level 3 that have a challenge of the length the Core gives.
fn vectors(tally: &mut Tally) {
    let vectors: Value = serde_json::from_str(VECTORS).expect("JSON");
    let both = Both::new(vectors["rp_id"].as_str().expect("a name"));
    for case in vectors["cases"].as_array().expect("cases") {
        let title = case["title"].as_str().expect("a title");
        let (registration, authentication) = (&case["registration"], &case["authentication"]);
        let Ok(challenge) = Challenge::try_from(hex(&registration["challenge"])) else {
            continue;
        };
        let client_data = hex(&registration["client_data"]);
        let attestation_object = hex(&registration["attestation_object"]);
        let state = both.registration_state(&challenge);
        let given = Registration {
            client_data: &client_data,
            attestation_object: &attestation_object,
        };
        both.compare_registration(tally, title, &challenge, &state, given);
        let (Ok(passkey), Ok(credential)) = (
            both.core.verify_registration(&challenge, [1; 32], given),
            both.register_there(&state, given),
        ) else {
            continue;
        };
        let challenge = Challenge::try_from(hex(&authentication["challenge"])).expect("32 bytes");
        let asserted = Asserted {
            credential_id: passkey.credential_id.clone(),
            client_data: hex(&authentication["client_data"]),
            authenticator_data: hex(&authentication["authenticator_data"]),
            signature: hex(&authentication["signature"]),
            user_handle: vec![1; 32],
        };
        let state = both.assertion_state(&credential, &challenge);
        let given = asserted.assertion();
        both.compare_assertion(tally, title, &challenge, &passkey, &state, given);
    }
}

const INSTANCE: &str = "home.example.org";
const CHALLENGE: Challenge = [0x5a; ceremony::CHALLENGE_LEN];

/// Registrations with each bit turned, of a passkey that attests nothing and of one that attests itself.
fn registrations_with_a_bit_turned(tally: &mut Tally) {
    let both = Both::new(INSTANCE);
    let state = both.registration_state(&CHALLENGE);
    let soft = SoftPasskey::new(INSTANCE, 1);
    for created in [
        soft.create(&CHALLENGE),
        soft.create_self_signed(&CHALLENGE),
        SoftPasskey::new_rsa(INSTANCE, 2).create(&CHALLENGE),
    ] {
        let whole = created.registration();
        both.compare_registration(tally, "whole", &CHALLENGE, &state, whole);
        each_bit(created.client_data.clone(), |bit, client_data| {
            let given = Registration {
                client_data,
                ..whole
            };
            let input = format!("client data, bit {bit}");
            both.compare_registration(tally, &input, &CHALLENGE, &state, given);
        });
        each_bit(
            created.attestation_object.clone(),
            |bit, attestation_object| {
                let given = Registration {
                    attestation_object,
                    ..whole
                };
                let input = format!("attestation object, bit {bit}");
                both.compare_registration(tally, &input, &CHALLENGE, &state, given);
            },
        );
    }
}

/// A passkey both know, with its authenticator.
fn registered(both: &Both, soft: &SoftPasskey) -> (Passkey, Credential) {
    let created = soft.create(&CHALLENGE);
    let given = created.registration();
    let state = both.registration_state(&CHALLENGE);
    (
        both.core
            .verify_registration(&CHALLENGE, soft.user_handle, given)
            .expect("registered here"),
        both.register_there(&state, given)
            .expect("registered there"),
    )
}

/// Assertions with each bit turned.
fn assertions_with_a_bit_turned(tally: &mut Tally) {
    for soft in [
        SoftPasskey::new(INSTANCE, 1),
        SoftPasskey::new_rsa(INSTANCE, 1),
    ] {
        assertions_of(&soft, tally);
    }
}

fn assertions_of(soft: &SoftPasskey, tally: &mut Tally) {
    let both = Both::new(INSTANCE);
    let (passkey, credential) = registered(&both, soft);
    let state = both.assertion_state(&credential, &CHALLENGE);
    let asserted = soft.assert(&CHALLENGE);
    let whole = asserted.assertion();
    let mut compare = |input: &str, given: Assertion<'_>| {
        both.compare_assertion(tally, input, &CHALLENGE, &passkey, &state, given);
    };
    compare("whole", whole);
    each_bit(asserted.client_data.clone(), |bit, client_data| {
        let given = Assertion {
            client_data,
            ..whole
        };
        compare(&format!("client data, bit {bit}"), given);
    });
    each_bit(
        asserted.authenticator_data.clone(),
        |bit, authenticator_data| {
            let given = Assertion {
                authenticator_data,
                ..whole
            };
            compare(&format!("authenticator data, bit {bit}"), given);
        },
    );
    each_bit(asserted.signature.clone(), |bit, signature| {
        let given = Assertion { signature, ..whole };
        compare(&format!("signature, bit {bit}"), given);
    });
    each_bit(asserted.credential_id.clone(), |bit, credential_id| {
        let given = Assertion {
            credential_id,
            ..whole
        };
        compare(&format!("credential id, bit {bit}"), given);
    });
}

/// Ceremonies changed before they are signed, so that the signature is good and the change alone decides.
fn ceremonies_signed_after_a_change(tally: &mut Tally) {
    let both = Both::new(INSTANCE);
    let state = both.registration_state(&CHALLENGE);
    let origins = [
        "https://home.example.org",
        "https://home.example.org:443",
        "https://home.example.org:8443",
        "https://home.example.org/",
        "https://HOME.example.org",
        "http://home.example.org",
        "https://example.org",
        "https://sub.home.example.org",
        "https://home.example.org.example.com",
        "https://localhost",
        "https://192.0.2.10",
        "null",
        "",
    ];
    let more = [
        "",
        r#","crossOrigin":false"#,
        r#","crossOrigin":true"#,
        r#","crossOrigin":null"#,
        r#","topOrigin":"https://home.example.org""#,
        r#","origin":"https://home.example.org""#,
        r#","type":"webauthn.get""#,
        r#","other":{"type":1}"#,
    ];
    let rp_ids = [INSTANCE, "example.org", "localhost", ""];
    let mut compare = |input: &str, change: &dyn Fn(&mut SoftPasskey)| {
        let mut soft = SoftPasskey::new(INSTANCE, 1);
        change(&mut soft);
        for created in [soft.create(&CHALLENGE), soft.create_self_signed(&CHALLENGE)] {
            let given = created.registration();
            let input = format!("registration, {input}");
            both.compare_registration(tally, &input, &CHALLENGE, &state, given);
        }
        // The same passkey, registered before the change.
        for eligible in [0, BACKUP_ELIGIBLE] {
            let mut soft = SoftPasskey::new(INSTANCE, 1);
            soft.flags |= eligible;
            soft.sign_count = 5;
            let (passkey, credential) = registered(&both, &soft);
            soft.sign_count = 6;
            change(&mut soft);
            let state = both.assertion_state(&credential, &CHALLENGE);
            let asserted = soft.assert(&CHALLENGE);
            let given = Assertion {
                credential_id: &passkey.credential_id,
                ..asserted.assertion()
            };
            let input = format!("assertion, eligible {eligible}, {input}");
            both.compare_assertion(tally, &input, &CHALLENGE, &passkey, &state, given);
        }
    };
    for origin in origins {
        compare(&format!("origin {origin:?}"), &|soft| {
            soft.origin = origin.into()
        });
    }
    for members in more {
        compare(&format!("members {members:?}"), &|soft| {
            soft.more_client_data = members.into();
        });
    }
    for rp_id in rp_ids {
        compare(&format!("relying party {rp_id:?}"), &|soft| {
            soft.rp_id = rp_id.into()
        });
    }
    // The flags that announce more data are left out: the data does not follow.
    for flags in 0..1 << 6 {
        compare(&format!("flags {flags:#b}"), &|soft| soft.flags = flags);
    }
    for sign_count in [0, 1, 4, 5, 6, u32::MAX] {
        compare(&format!("counter {sign_count}"), &|soft| {
            soft.sign_count = sign_count
        });
    }
    for ceremony in [ClientData::CREATE, ClientData::GET, "", "payment.get"] {
        let soft = SoftPasskey::new(INSTANCE, 1);
        let (passkey, credential) = registered(&both, &soft);
        let state = both.assertion_state(&credential, &CHALLENGE);
        for challenge in [&CHALLENGE[..], &CHALLENGE[1..], &[0; 32], &[]] {
            let asserted = soft.assert_with(
                soft.client_data(ceremony, challenge),
                soft.authenticator_data(soft.flags),
            );
            let input = format!("type {ceremony:?}, challenge {challenge:?}");
            let given = asserted.assertion();
            both.compare_assertion(tally, &input, &CHALLENGE, &passkey, &state, given);
        }
    }
}

fn main() -> ExitCode {
    type Check = fn(&mut Tally);
    let checks: [(&str, Check); 4] = [
        ("vectors-of-level-3", vectors),
        (
            "registrations-with-a-bit-turned",
            registrations_with_a_bit_turned,
        ),
        ("assertions-with-a-bit-turned", assertions_with_a_bit_turned),
        (
            "ceremonies-signed-after-a-change",
            ceremonies_signed_after_a_change,
        ),
    ];
    let mut all_pass = true;
    for (name, check) in checks {
        let mut tally = Tally::default();
        check(&mut tally);
        all_pass &= tally.report(name);
    }
    if all_pass {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
