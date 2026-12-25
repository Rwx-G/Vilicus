//! The Core's verification of passkeys against webauthn-rs, on the same inputs (Story 7.6).
//!
//! Each input goes to both: the test vectors of WebAuthn Level 3 and ceremonies of an authenticator in software,
//! whole, then with each bit of each part turned, then with a part changed and signed again. What the Core
//! accepts, webauthn-rs accepts and reads the same way. What the Core alone refuses, it refuses for a reason
//! [`is_stricter`] names, by a rule that is its own.
//!
//! That says nothing of a Core that became too strict, or refuses all of it for one wrong reason. So each check
//! counts what came out, with the reason of the Core, and compares the counts with those written here ([`EXPECTED`]):
//! a change of either verifier or of the inputs that moves one is looked at, then written. And
//! [`ceremonies_with_a_stated_outcome`] says of each of its inputs what the Core is to answer.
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
    self, Assertion, Challenge, Passkey, Refusal, Registering, Registration, RelyingParty, SignIn,
};
use vilicus_proto::webauthn::{ClientData, Unreadable, read_credential_key};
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

/// What Chrome and Firefox gave (web/browser/passkeys.test.mjs).
const BROWSERS: &str =
    include_str!("../../../crates/vilicus-proto/tests/data/webauthn/browsers.json");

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

/// The bytes of a challenge, which each verifier gets in its own type.
type ChallengeBytes = [u8; ceremony::CHALLENGE_LEN];

/// Both verifiers, for one instance.
struct Both {
    core: RelyingParty,
    other: WebauthnCore,
}

/// What came out of the inputs of one check.
#[derive(Default)]
struct Tally {
    outcomes: BTreeMap<String, usize>,
    disagreements: Vec<String>,
}

/// A refusal with what of it could not be read.
fn reason(refusal: Refusal) -> String {
    match refusal {
        Refusal::Unreadable(what) => format!("{refusal}, {what}"),
        _ => refusal.to_string(),
    }
}

impl Tally {
    /// Counts one input, by what each verifier made of it.
    fn count<T: PartialEq>(
        &mut self,
        input: &str,
        client_data: &[u8],
        core: Result<T, Refusal>,
        other: Result<T, String>,
    ) {
        let outcome = match (core, other) {
            (Ok(core), Ok(other)) if core == other => "accepted".to_owned(),
            (Ok(_), Ok(_)) => {
                self.disagreements.push(format!("{input}: read otherwise"));
                return;
            }
            (Ok(_), Err(error)) => {
                self.disagreements
                    .push(format!("{input}: accepted here, refused there for {error}"));
                return;
            }
            (Err(refusal), Err(_)) => {
                // Which form was not read depends on the bytes of the key where one that says a length is turned.
                format!("refused: {refusal}")
            }
            (Err(refusal), Ok(_)) => {
                if !is_stricter(refusal, client_data) {
                    self.disagreements.push(format!(
                        "{input}: accepted there, refused here for {refusal}"
                    ));
                }
                format!("refused here alone: {}", reason(refusal))
            }
        };
        *self.outcomes.entry(outcome).or_default() += 1;
    }

    /// Prints the outcome, and what differs from the counts `EXPECTED` has for the check `name`.
    fn report(mut self, name: &str) -> bool {
        let expected = EXPECTED.iter().find(|(check, _)| *check == name);
        let expected: BTreeMap<&str, usize> = expected
            .map(|(_, counts)| counts.iter().copied().collect())
            .unwrap_or_default();
        let found = |outcome: &str| self.outcomes.get(outcome).copied().unwrap_or_default();
        let known = expected.keys().copied();
        let all: std::collections::BTreeSet<&str> = known
            .chain(self.outcomes.keys().map(String::as_str))
            .collect();
        for outcome in all {
            let of_expected = expected.get(outcome).copied().unwrap_or_default();
            if found(outcome) != of_expected {
                self.disagreements.push(format!(
                    "{:?}, {} where {of_expected} are expected",
                    outcome,
                    found(outcome)
                ));
            }
        }
        let passes = self.disagreements.is_empty();
        println!(
            "{} {name}: {:?}",
            if passes { "PASS" } else { "FAIL" },
            self.outcomes
        );
        for disagreement in self.disagreements.iter().take(40) {
            println!("    {disagreement}");
        }
        passes
    }
}

/// How many inputs of each check came out how. The inputs are the same in each run but for the keys and the
/// signatures, whose lengths are held.
const EXPECTED: &[(&str, &[(&str, usize)])] = &[
    ("ceremonies-of-browsers", &[("accepted", 8)]),
    (
        "vectors-of-level-3",
        &[
            ("refused: passkey.unreadable", 7),
            ("accepted", 4),
            ("refused here alone: passkey.framed", 2),
            (
                "refused here alone: passkey.unreadable, an attestation in an unsupported form",
                2,
            ),
            ("refused: passkey.framed", 2),
            ("refused: passkey.user_verification", 8),
        ],
    ),
    (
        "registrations-with-a-bit-turned",
        &[
            ("accepted", 3039),
            ("refused here alone: passkey.origin", 38),
            (
                "refused here alone: passkey.unreadable, a key without the parameters of its algorithm",
                23,
            ),
            (
                "refused here alone: passkey.unreadable, not CBOR in the CTAP2 canonical form",
                9,
            ),
            (
                "refused here alone: passkey.unreadable, not an attestation object",
                7,
            ),
            ("refused: passkey.backup_state", 3),
            ("refused: passkey.ceremony_type", 309),
            ("refused: passkey.challenge", 870),
            ("refused: passkey.key", 1024),
            ("refused: passkey.origin", 451),
            ("refused: passkey.relying_party", 768),
            ("refused: passkey.self_attestation", 1063),
            ("refused: passkey.unreadable", 2649),
            ("refused: passkey.user_presence", 3),
            ("refused: passkey.user_verification", 3),
        ],
    ),
    (
        "assertions-with-a-bit-turned",
        &[
            ("accepted", 2),
            ("refused: passkey.backup_state", 2),
            ("refused: passkey.ceremony_type", 164),
            ("refused: passkey.challenge", 580),
            ("refused: passkey.origin", 326),
            ("refused: passkey.relying_party", 512),
            ("refused: passkey.signature", 2838),
            ("refused: passkey.unknown_credential", 512),
            ("refused: passkey.unreadable", 974),
            ("refused: passkey.user_presence", 2),
            ("refused: passkey.user_verification", 2),
        ],
    ),
    (
        "ceremonies-signed-after-a-change",
        &[
            ("accepted", 99),
            ("refused here alone: passkey.framed", 10),
            ("refused here alone: passkey.origin", 18),
            ("refused here alone: passkey.unreadable, not client data", 6),
            ("refused: passkey.backup_eligibility", 24),
            ("refused: passkey.backup_state", 24),
            ("refused: passkey.ceremony_type", 12),
            ("refused: passkey.challenge", 3),
            ("refused: passkey.counter", 16),
            ("refused: passkey.framed", 2),
            ("refused: passkey.origin", 54),
            ("refused: passkey.relying_party", 18),
            ("refused: passkey.unreadable", 12),
            ("refused: passkey.user_presence", 192),
            ("refused: passkey.user_verification", 96),
        ],
    ),
    (
        "ceremonies-with-a-stated-outcome",
        &[
            ("accepted", 12),
            ("refused here alone: passkey.new_credential", 2),
            (
                "refused here alone: passkey.unreadable, a CBOR map with a key out of order or twice",
                2,
            ),
            ("refused here alone: passkey.user_handle", 6),
        ],
    ),
];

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

    /// The counter and the backup state the Core reads in an assertion it accepts.
    fn sign_in(
        &self,
        challenge: &ChallengeBytes,
        passkey: &Passkey,
        assertion: Assertion<'_>,
    ) -> Result<(u32, bool), Refusal> {
        let challenge = Challenge::<SignIn>::of_bytes(*challenge);
        let accepted =
            self.core
                .verify_sign_in(&challenge, std::slice::from_ref(passkey), assertion)?;
        let stored = accepted
            .store(|_| Ok::<_, std::convert::Infallible>(()))
            .expect("nothing stores it");
        Ok((stored.passkey().sign_count, stored.passkey().backed_up))
    }

    fn compare_registration(
        &self,
        tally: &mut Tally,
        input: &str,
        challenge: &ChallengeBytes,
        state: &RegistrationState,
        registration: Registration<'_>,
    ) {
        let core = self
            .core
            .verify_registration(
                &Challenge::<Registering>::of_bytes(*challenge),
                [1; 32],
                registration,
            )
            .map(|passkey| read_here(&passkey));
        let other = self
            .register_there(state, registration)
            .map(|credential| read_there(&credential));
        tally.count(input, registration.client_data, core, other);
    }

    fn compare_assertion(
        &self,
        tally: &mut Tally,
        input: &str,
        challenge: &ChallengeBytes,
        passkey: &Passkey,
        state: &AuthenticationState,
        assertion: Assertion<'_>,
    ) {
        let core = self.sign_in(challenge, passkey, assertion);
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
        tally.count(input, assertion.client_data, core, other);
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

/// The passkey `credential` with the id and the key of `passkey`, as if webauthn-rs had registered it.
fn with_key_of(credential: &Credential, passkey: &Passkey) -> Credential {
    let mut value = serde_json::to_value(credential).expect("a credential");
    value["cred_id"] = base64url(&passkey.credential_id).into();
    value["backup_eligible"] = passkey.backup_eligible.into();
    let (_, _, _, _, numbers) = read_here(passkey);
    let key = &mut value["cred"]["key"];
    let names: &[&str] = if key["RSA"].is_object() {
        &["n"]
    } else {
        &["x", "y"]
    };
    let kind = if names.len() == 1 { "RSA" } else { "EC_EC2" };
    for (name, number) in names.iter().zip(numbers.as_array().expect("numbers")) {
        assert!(key[kind][name].is_string(), "{key}");
        key[kind][name] = number.clone();
    }
    serde_json::from_value(value).expect("the credential again")
}

fn vectors(tally: &mut Tally) {
    recorded(VECTORS, tally);
}

fn browsers(tally: &mut Tally) {
    recorded(BROWSERS, tally);
}

/// The ceremonies of a file that have a challenge of the length the Core gives. The assertion of each is compared
/// under the key of its registration, whether that is accepted or not, if it is of an algorithm the Core reads.
fn recorded(file: &str, tally: &mut Tally) {
    let vectors: Value = serde_json::from_str(file).expect("JSON");
    let both = Both::new(vectors["rp_id"].as_str().expect("a name"));
    let known = [
        SoftPasskey::new(INSTANCE, 1),
        SoftPasskey::new_rsa(INSTANCE, 1),
    ]
    .map(|soft| registered(&Both::new(INSTANCE), &soft));
    for case in vectors["cases"].as_array().expect("cases") {
        let title = case["title"].as_str().expect("a title");
        let (registration, authentication) = (&case["registration"], &case["authentication"]);
        let Ok(challenge) = ChallengeBytes::try_from(hex(&registration["challenge"])) else {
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

        // The key ends the authenticator data, which ends the object, in every vector.
        let credential_id = hex(&registration["credential_id"]);
        let at = attestation_object
            .windows(credential_id.len())
            .position(|window| window == credential_id)
            .expect(title);
        let Ok(key) = read_credential_key(&attestation_object[at + credential_id.len()..]) else {
            continue;
        };
        let authenticator_data = hex(&authentication["authenticator_data"]);
        let passkey = Passkey {
            credential_id,
            user_handle: [1; 32],
            sign_count: 0,
            backup_eligible: authenticator_data[32] & BACKUP_ELIGIBLE != 0,
            backed_up: false,
            key,
        };
        let same_kind = known
            .iter()
            .find(|(known, _)| known.key.algorithm() == passkey.key.algorithm());
        let (_, credential) = same_kind.expect("one of each algorithm");
        let credential = with_key_of(credential, &passkey);
        let challenge = hex(&authentication["challenge"]);
        let challenge = ChallengeBytes::try_from(challenge).expect("32 bytes");
        let asserted = Asserted {
            credential_id: passkey.credential_id.clone(),
            client_data: hex(&authentication["client_data"]),
            authenticator_data,
            signature: hex(&authentication["signature"]),
            user_handle: vec![1; 32],
        };
        let state = both.assertion_state(&credential, &challenge);
        let given = asserted.assertion();
        both.compare_assertion(tally, title, &challenge, &passkey, &state, given);
    }
}

const INSTANCE: &str = "home.example.org";
const CHALLENGE: ChallengeBytes = [0x5a; ceremony::CHALLENGE_LEN];

/// Bytes of the signatures of ES256 that are compared bit by bit: the most frequent length of their DER form,
/// which starts each number that has its high bit set with a zero.
const ES256_LEN: usize = 71;

/// What `make` gives once its length, as `len` reads it, is `expected`.
fn of_len<T>(expected: usize, len: impl Fn(&T) -> usize, make: impl Fn() -> T) -> T {
    loop {
        let made = make();
        if len(&made) == expected {
            return made;
        }
    }
}

/// Registrations with each bit turned, of a passkey that attests nothing and of one that attests itself.
fn registrations_with_a_bit_turned(tally: &mut Tally) {
    let both = Both::new(INSTANCE);
    let state = both.registration_state(&CHALLENGE);
    let soft = SoftPasskey::new(INSTANCE, 1);
    for created in [
        soft.create(&CHALLENGE),
        {
            // Beyond the one that signs nothing: the three members of the statement, and the longer form's name.
            let unsigned = soft.create(&CHALLENGE).attestation_object.len();
            let more = self_attestation(&[0; ES256_LEN]).len() - 1 + "packed".len() - "none".len();
            of_len(
                unsigned + more,
                |created: &Created| created.attestation_object.len(),
                || soft.create_self_signed(&CHALLENGE),
            )
        },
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
            .verify_registration(&Challenge::of_bytes(CHALLENGE), soft.user_handle, given)
            .expect("registered here"),
        both.register_there(&state, given)
            .expect("registered there"),
    )
}

/// Assertions with each bit turned.
fn assertions_with_a_bit_turned(tally: &mut Tally) {
    for (soft, signature_len) in [
        (SoftPasskey::new(INSTANCE, 1), ES256_LEN),
        (SoftPasskey::new_rsa(INSTANCE, 1), 256),
    ] {
        assertions_of(&soft, signature_len, tally);
    }
}

fn assertions_of(soft: &SoftPasskey, signature_len: usize, tally: &mut Tally) {
    let both = Both::new(INSTANCE);
    let (passkey, credential) = registered(&both, soft);
    let state = both.assertion_state(&credential, &CHALLENGE);
    let asserted = of_len(
        signature_len,
        |asserted: &Asserted| asserted.signature.len(),
        || soft.assert(&CHALLENGE),
    );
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
    let mut kinds = [
        SoftPasskey::new(INSTANCE, 1),
        SoftPasskey::new_rsa(INSTANCE, 1),
    ];
    let mut compare = |input: &str, change: &dyn Fn(&mut SoftPasskey)| {
        let mut soft = SoftPasskey::new(INSTANCE, 1);
        change(&mut soft);
        for created in [soft.create(&CHALLENGE), soft.create_self_signed(&CHALLENGE)] {
            let given = created.registration();
            let input = format!("registration, {input}");
            both.compare_registration(tally, &input, &CHALLENGE, &state, given);
        }
        // Passkeys of each algorithm, registered before the change.
        for (which, eligible) in [(0, 0), (0, BACKUP_ELIGIBLE), (1, 0), (1, BACKUP_ELIGIBLE)] {
            let soft = &mut kinds[which];
            soft.make_honest(INSTANCE);
            soft.flags |= eligible;
            soft.sign_count = 5;
            let (passkey, credential) = registered(&both, soft);
            soft.sign_count = 6;
            change(soft);
            let state = both.assertion_state(&credential, &CHALLENGE);
            let asserted = soft.assert(&CHALLENGE);
            let given = Assertion {
                credential_id: &passkey.credential_id,
                ..asserted.assertion()
            };
            let input = format!("assertion of {which}, eligible {eligible}, {input}");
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

/// Extensions as an authenticator signs them in a registration: each map in CBOR, after everything else.
const EXTENSIONS_MADE: [(&str, &[u8]); 3] = [
    ("credProtect", b"\xa1\x6bcredProtect\x02"),
    ("hmac-secret", b"\xa1\x6bhmac-secret\xf5"),
    ("two of them", b"\xa2\x6bcredProtect\x02\x6bhmac-secret\xf5"),
];

/// The same in an assertion: what unlocking with a passkey would bring back, which this version asks of nobody.
const EXTENSIONS_USED: [(&str, &[u8]); 1] = [(
    "hmac-secret",
    b"\xa1\x6bhmac-secret\x50\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10",
)];

const HAS_EXTENSIONS: u8 = 1 << 7;

/// Ceremonies of which each says what the Core answers: those that are signed and unusual, which are to be
/// accepted, and those that webauthn-rs may accept, which are not. Both then see them like all others.
fn ceremonies_with_a_stated_outcome(tally: &mut Tally) {
    let both = Both::new(INSTANCE);
    let state = both.registration_state(&CHALLENGE);
    let mut wrong = Vec::new();
    let mut say = |input: &str, answer: Option<Refusal>, stated: Option<Refusal>| {
        if answer != stated {
            wrong.push(format!("{input}: {answer:?} where {stated:?} is stated"));
        }
    };
    for soft in [
        SoftPasskey::new(INSTANCE, 1),
        SoftPasskey::new_rsa(INSTANCE, 1),
    ] {
        let key = soft.cose_key();
        let mut register = |input: &str, data: &[u8], stated: Option<Refusal>| {
            let created = Created {
                attestation_object: attestation_object(b"\x64none", &[0xa0], data),
                ..soft.create(&CHALLENGE)
            };
            let given = created.registration();
            let input = format!("registration, {input}");
            let challenge = Challenge::<Registering>::of_bytes(CHALLENGE);
            let answer = both.core.verify_registration(&challenge, [1; 32], given);
            say(&input, answer.err(), stated);
            both.compare_registration(tally, &input, &CHALLENGE, &state, given);
        };
        let data = |flags: u8, key: &[u8], rest: &[u8]| {
            [&soft.new_credential_data(soft.flags | flags, key)[..], rest].concat()
        };
        register("whole", &data(0, &key, &[]), None);
        for (name, extensions) in EXTENSIONS_MADE {
            register(name, &data(HAS_EXTENSIONS, &key, extensions), None);
        }
        // The type of the key twice, in a map of one more entry.
        let twice = [&[key[0] + 1][..], &key[1..3], &key[1..]].concat();
        let order = Some(Refusal::Unreadable(Unreadable::KeyOrder));
        register("a key with one entry twice", &data(0, &twice, &[]), order);

        let (passkey, credential) = registered(&both, &soft);
        let state = both.assertion_state(&credential, &CHALLENGE);
        let mut assert = |input: &str, asserted: Asserted, stated: Option<Refusal>| {
            let given = asserted.assertion();
            let input = format!("assertion, {input}");
            let answer = both.sign_in(&CHALLENGE, &passkey, given);
            say(&input, answer.err(), stated);
            both.compare_assertion(tally, &input, &CHALLENGE, &passkey, &state, given);
        };
        assert("whole", soft.assert(&CHALLENGE), None);
        let with =
            |data: Vec<u8>| soft.assert_with(soft.client_data(ClientData::GET, &CHALLENGE), data);
        for (name, extensions) in EXTENSIONS_USED {
            let data = soft.authenticator_data(soft.flags | HAS_EXTENSIONS);
            assert(name, with([&data[..], extensions].concat()), None);
        }
        let new = with(soft.new_credential_data(soft.flags, &key));
        assert("with a new passkey", new, Some(Refusal::NewCredential));
        for user_handle in [vec![2; 32], Vec::new(), vec![1; 31]] {
            let other = Asserted {
                user_handle,
                ..soft.assert(&CHALLENGE)
            };
            assert("of another member", other, Some(Refusal::UserHandle));
        }
    }
    tally.disagreements.extend(wrong);
}

fn main() -> ExitCode {
    type Check = fn(&mut Tally);
    let checks: [(&str, Check); 6] = [
        ("ceremonies-of-browsers", browsers),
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
        (
            "ceremonies-with-a-stated-outcome",
            ceremonies_with_a_stated_outcome,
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
