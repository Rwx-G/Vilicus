use super::*;
use crate::passkeys::soft_authenticator::*;

const INSTANCE: &str = "home.example.org";
const CHALLENGE: Challenge = [0x5a; CHALLENGE_LEN];
const HANDLE: UserHandle = [1; USER_HANDLE_LEN];

fn relying_party(name: &str) -> RelyingParty {
    RelyingParty::new(InstanceName::new(name).expect("a name"))
}

fn register(created: &Created) -> Result<Passkey, Refusal> {
    relying_party(INSTANCE).verify_registration(&CHALLENGE, HANDLE, created.registration())
}

/// A registered passkey, and its authenticator.
fn registered() -> (SoftPasskey, Passkey) {
    let soft = SoftPasskey::new(INSTANCE, 1);
    let passkey = register(&soft.create(&CHALLENGE)).expect("registered");
    (soft, passkey)
}

fn assert_by(passkey: &Passkey, asserted: &Asserted) -> Result<Accepted, Refusal> {
    relying_party(INSTANCE).verify_assertion(
        &CHALLENGE,
        std::slice::from_ref(passkey),
        asserted.assertion(),
    )
}

#[test]
fn a_registered_passkey_is_the_one_whose_assertion_is_accepted() {
    for create in [SoftPasskey::create, SoftPasskey::create_self_signed] {
        let mut soft = SoftPasskey::new(INSTANCE, 1);
        soft.sign_count = 4;
        soft.flags |= BACKUP_ELIGIBLE;
        let passkey = register(&create(&soft, &CHALLENGE)).expect("registered");
        assert_eq!(passkey.credential_id, soft.credential_id);
        assert_eq!(passkey.user_handle, HANDLE);
        assert_eq!(passkey.key.as_cose(), soft.cose_key());
        assert_eq!(passkey.sign_count, 4);
        assert!(passkey.backup_eligible && !passkey.backed_up);

        soft.sign_count = 5;
        soft.flags |= BACKED_UP;
        let accepted = assert_by(&passkey, &soft.assert(&CHALLENGE)).expect("accepted");
        assert_eq!(
            accepted.passkey,
            Passkey {
                sign_count: 5,
                backed_up: true,
                ..passkey
            }
        );
    }
}

#[test]
fn a_passkey_with_an_rsa_key_registers_and_asserts() {
    let soft = SoftPasskey::new_rsa(INSTANCE, 1);
    let passkey = register(&soft.create(&CHALLENGE)).expect("registered");
    assert_eq!(passkey.key.algorithm(), webauthn::Algorithm::Rs256);
    let mut asserted = soft.assert(&CHALLENGE);
    assert!(assert_by(&passkey, &asserted).is_ok());
    asserted.signature[0] ^= 1;
    assert_eq!(assert_by(&passkey, &asserted), Err(Refusal::Signature));
}

/// Each step of section 7.1 that refuses, by a registration that is honest but for it.
#[test]
fn each_step_of_a_registration_refuses() {
    type Change = fn(&mut SoftPasskey);
    let changes: [(Change, Refusal); 12] = [
        (
            |soft| soft.origin = "https://home.example.org.evil.example".into(),
            Refusal::Origin,
        ),
        (
            |soft| soft.origin = "http://home.example.org".into(),
            Refusal::Origin,
        ),
        // The content origin: the same host, another port.
        (
            |soft| soft.origin = "https://home.example.org:8443".into(),
            Refusal::Origin,
        ),
        (
            |soft| soft.origin = "https://sub.home.example.org".into(),
            Refusal::Origin,
        ),
        (
            |soft| soft.more_client_data = r#","crossOrigin":true"#.into(),
            Refusal::Framed,
        ),
        (
            |soft| soft.more_client_data = r#","topOrigin":"https://home.example.org""#.into(),
            Refusal::Framed,
        ),
        (
            |soft| soft.rp_id = "example.org".into(),
            Refusal::RelyingParty,
        ),
        (|soft| soft.flags = USER_VERIFIED, Refusal::UserPresence),
        (|soft| soft.flags = USER_PRESENT, Refusal::UserVerification),
        (|soft| soft.flags |= BACKED_UP, Refusal::BackupState),
        (
            |soft| soft.credential_id = vec![1; 8],
            Refusal::Unreadable(Unreadable::CredentialIdLength),
        ),
        (
            |soft| soft.more_client_data = r#","type":"webauthn.create""#.into(),
            Refusal::Unreadable(Unreadable::ClientData),
        ),
    ];
    for (at, (change, refusal)) in changes.into_iter().enumerate() {
        let mut soft = SoftPasskey::new(INSTANCE, 1);
        change(&mut soft);
        assert_eq!(register(&soft.create(&CHALLENGE)), Err(refusal), "{at}");
        assert_eq!(
            register(&soft.create_self_signed(&CHALLENGE)),
            Err(refusal),
            "{at}"
        );
    }

    let soft = SoftPasskey::new(INSTANCE, 1);
    let created = || soft.create(&CHALLENGE);
    let of = |client_data, attestation_object| Created {
        client_data,
        attestation_object,
        authenticator_data: Vec::new(),
    };
    let get = soft.client_data(ClientData::GET, &CHALLENGE);
    assert_eq!(
        register(&of(get, created().attestation_object)),
        Err(Refusal::CeremonyType)
    );
    let mut other = CHALLENGE;
    other[31] ^= 1;
    assert_eq!(register(&soft.create(&other)), Err(Refusal::Challenge));

    let with_data = |data: &[u8]| {
        let object = attestation_object(b"\x64none", &[0xa0], data);
        register(&of(created().client_data, object))
    };
    assert_eq!(
        with_data(&soft.authenticator_data(soft.flags)),
        Err(Refusal::NewCredential)
    );
    let mut off_the_curve = soft.cose_key();
    *off_the_curve.last_mut().expect("a key") ^= 1;
    assert_eq!(
        with_data(&soft.new_credential_data(soft.flags, &off_the_curve)),
        Err(Refusal::Key)
    );

    // Signed by another key, and over another challenge.
    let mut by_another = created();
    let signature = SoftPasskey::new(INSTANCE, 1).sign(b"");
    by_another.attestation_object = attestation_object(
        b"\x66packed",
        &self_attestation(&signature),
        &by_another.authenticator_data,
    );
    assert_eq!(register(&by_another), Err(Refusal::SelfAttestation));
    let earlier = soft.create_self_signed(&other);
    assert_eq!(
        register(&of(created().client_data, earlier.attestation_object)),
        Err(Refusal::SelfAttestation)
    );
}

/// Each step of section 7.2 that refuses, by an assertion that is honest and signed but for it.
#[test]
fn each_step_of_an_assertion_refuses() {
    type Change = fn(&mut SoftPasskey);
    let changes: [(Change, Refusal); 11] = [
        (
            |soft| soft.origin = "https://example.org".into(),
            Refusal::Origin,
        ),
        (
            |soft| soft.origin = "https://home.example.org:8443".into(),
            Refusal::Origin,
        ),
        (
            |soft| soft.origin = "https://HOME.example.org".into(),
            Refusal::Origin,
        ),
        (
            |soft| soft.more_client_data = r#","crossOrigin":true"#.into(),
            Refusal::Framed,
        ),
        (
            |soft| soft.more_client_data = r#","topOrigin":"https://home.example.org""#.into(),
            Refusal::Framed,
        ),
        (
            |soft| soft.rp_id = "example.org".into(),
            Refusal::RelyingParty,
        ),
        (|soft| soft.flags = USER_VERIFIED, Refusal::UserPresence),
        (|soft| soft.flags = USER_PRESENT, Refusal::UserVerification),
        (|soft| soft.flags |= BACKED_UP, Refusal::BackupState),
        (
            |soft| soft.flags |= BACKUP_ELIGIBLE,
            Refusal::BackupEligibility,
        ),
        (
            |soft| soft.user_handle = [2; USER_HANDLE_LEN],
            Refusal::UserHandle,
        ),
    ];
    for (at, (change, refusal)) in changes.into_iter().enumerate() {
        let (mut soft, passkey) = registered();
        assert!(assert_by(&passkey, &soft.assert(&CHALLENGE)).is_ok());
        change(&mut soft);
        assert_eq!(
            assert_by(&passkey, &soft.assert(&CHALLENGE)),
            Err(refusal),
            "{at}"
        );
    }

    let (soft, passkey) = registered();
    let honest = || soft.assert(&CHALLENGE);
    let mut other = CHALLENGE;
    other[0] ^= 1;
    assert_eq!(
        assert_by(&passkey, &soft.assert(&other)),
        Err(Refusal::Challenge)
    );
    let create = soft.assert_with(
        soft.client_data(ClientData::CREATE, &CHALLENGE),
        soft.authenticator_data(soft.flags),
    );
    assert_eq!(assert_by(&passkey, &create), Err(Refusal::CeremonyType));
    let new = soft.assert_with(
        soft.client_data(ClientData::GET, &CHALLENGE),
        soft.new_credential_data(soft.flags, &soft.cose_key()),
    );
    assert_eq!(assert_by(&passkey, &new), Err(Refusal::NewCredential));

    // A passkey that could be copied when it was registered, and says it cannot be any more.
    let eligible = Passkey {
        backup_eligible: true,
        ..passkey.clone()
    };
    assert_eq!(
        assert_by(&eligible, &honest()),
        Err(Refusal::BackupEligibility)
    );

    for user_handle in [
        Vec::new(),
        HANDLE[1..].to_vec(),
        [&HANDLE[..], &[1]].concat(),
    ] {
        let mut asserted = honest();
        asserted.user_handle = user_handle;
        assert_eq!(assert_by(&passkey, &asserted), Err(Refusal::UserHandle));
    }
    let mut long = honest();
    long.signature.resize(webauthn::MAX_SIGNATURE_LEN + 1, 0);
    assert_eq!(
        assert_by(&passkey, &long),
        Err(Refusal::Unreadable(Unreadable::TooLong))
    );
}

/// Each passkey answers for itself: one whose signature is by another key, or that is not among those that may
/// answer, is refused.
#[test]
fn a_passkey_answers_for_itself_alone() {
    let (soft, passkey) = registered();
    let other = SoftPasskey::new(INSTANCE, 2);
    let other_passkey = relying_party(INSTANCE)
        .verify_registration(&CHALLENGE, [2; 32], other.create(&CHALLENGE).registration())
        .expect("registered");
    let both = [passkey.clone(), other_passkey.clone()];
    let verify = |passkeys: &[Passkey], asserted: &Asserted| {
        relying_party(INSTANCE)
            .verify_assertion(&CHALLENGE, passkeys, asserted.assertion())
            .map(|accepted| accepted.passkey.credential_id)
    };
    for (soft, passkey) in [(&soft, &passkey), (&other, &other_passkey)] {
        let accepted = verify(&both, &soft.assert(&CHALLENGE));
        assert_eq!(accepted, Ok(passkey.credential_id.clone()));
    }
    assert_eq!(
        verify(&both[..1], &other.assert(&CHALLENGE)),
        Err(Refusal::UnknownCredential)
    );
    assert_eq!(
        verify(&[], &soft.assert(&CHALLENGE)),
        Err(Refusal::UnknownCredential)
    );
    // The other's signature, under this one's id and handle.
    let forged = Asserted {
        credential_id: soft.credential_id.clone(),
        user_handle: soft.user_handle.to_vec(),
        ..other.assert(&CHALLENGE)
    };
    assert_eq!(verify(&both, &forged), Err(Refusal::Signature));
}

#[test]
fn the_counter_goes_up_or_is_not_kept() {
    let (mut soft, passkey) = registered();
    for (seen, given, is_accepted) in [
        (0, 0, true),
        (0, 1, true),
        (1, 0, false),
        (7, 6, false),
        (7, 7, false),
        (7, 8, true),
        (7, u32::MAX, true),
        (u32::MAX, u32::MAX, false),
        (u32::MAX, 0, false),
    ] {
        let known = Passkey {
            sign_count: seen,
            ..passkey.clone()
        };
        soft.sign_count = given;
        let answer = assert_by(&known, &soft.assert(&CHALLENGE));
        let expected = if is_accepted {
            Ok(given)
        } else {
            Err(Refusal::Counter)
        };
        assert_eq!(
            answer.map(|accepted| accepted.passkey.sign_count),
            expected,
            "{seen} then {given}"
        );
    }
}

/// No bit of what a browser hands back is without effect: each of its parts, with any one of them turned, is
/// refused.
#[test]
fn an_assertion_with_any_bit_turned_is_refused() {
    let (soft, passkey) = registered();
    type Part = fn(&mut Asserted) -> &mut Vec<u8>;
    let parts: [Part; 5] = [
        |asserted| &mut asserted.credential_id,
        |asserted| &mut asserted.client_data,
        |asserted| &mut asserted.authenticator_data,
        |asserted| &mut asserted.signature,
        |asserted| &mut asserted.user_handle,
    ];
    for (which, part) in parts.into_iter().enumerate() {
        let mut asserted = soft.assert(&CHALLENGE);
        for bit in 0..part(&mut asserted).len() * 8 {
            let mask = 1 << (bit % 8);
            part(&mut asserted)[bit / 8] ^= mask;
            assert!(
                assert_by(&passkey, &asserted).is_err(),
                "part {which}, bit {bit}"
            );
            part(&mut asserted)[bit / 8] ^= mask;
        }
        assert!(assert_by(&passkey, &asserted).is_ok(), "part {which}");
    }
}

/// AC9: a ceremony run on the host's own name or on an address is refused, whatever the browser did.
#[test]
fn a_ceremony_on_localhost_or_an_address_is_refused() {
    for host in [
        "localhost",
        "127.0.0.1",
        "192.0.2.10",
        "[::1]",
        "vilicus.localhost",
    ] {
        assert_eq!(InstanceName::new(host), None, "{host}");
        for origin in [format!("https://{host}"), format!("http://{host}:8080")] {
            // The passkey is bound to the host, then to the name of the instance: the origin alone refuses.
            for rp_id in [host, INSTANCE] {
                let (mut soft, passkey) = registered();
                soft.origin.clone_from(&origin);
                soft.rp_id = rp_id.to_owned();
                assert_eq!(register(&soft.create(&CHALLENGE)), Err(Refusal::Origin));
                assert_eq!(
                    assert_by(&passkey, &soft.assert(&CHALLENGE)),
                    Err(Refusal::Origin)
                );
            }
        }
        // And so does the binding, under an origin that is right.
        let (mut soft, passkey) = registered();
        soft.rp_id = host.to_owned();
        assert_eq!(
            register(&soft.create(&CHALLENGE)),
            Err(Refusal::RelyingParty)
        );
        assert_eq!(
            assert_by(&passkey, &soft.assert(&CHALLENGE)),
            Err(Refusal::RelyingParty)
        );
    }
}

/// The vectors of WebAuthn Level 3, section 16: each is accepted, or refused for the one thing it has that this
/// instance does not take.
#[test]
fn the_vectors_of_level_3_are_accepted_or_refused_for_a_reason() {
    let vectors = vectors();
    let relying_party = relying_party("example.org");
    let mut accepted = (0, 0);
    for (title, registration, authentication) in &vectors {
        let is_framed = title.contains("rigin\"");
        // The flags of the authenticator data follow the digest of the id.
        let is_verified = |data: &[u8]| data[SHA256_LEN] & USER_VERIFIED != 0;

        let registered = relying_party.verify_registration(
            registration["challenge"]
                .as_slice()
                .try_into()
                .unwrap_or(&CHALLENGE),
            HANDLE,
            Registration {
                client_data: &registration["client_data"],
                attestation_object: &registration["attestation_object"],
            },
        );
        let data = authenticator_data_of(&registration["attestation_object"]);
        let is_attested = title.contains("Attestation with") || title.contains("Anonymous");
        let is_offered = title.contains("ES256") || title.contains("RS256");
        let refusal = if registration["challenge"].len() != CHALLENGE_LEN {
            Some(Refusal::Challenge)
        } else if is_framed && title.contains("crossOrigin") || title.contains("topOrigin") {
            Some(Refusal::Framed)
        } else if !is_offered {
            Some(Refusal::Unreadable(Unreadable::Algorithm))
        } else if is_attested {
            Some(Refusal::Unreadable(Unreadable::AttestationFormat))
        } else if !is_verified(data) {
            Some(Refusal::UserVerification)
        } else {
            None
        };
        assert_eq!(registered.as_ref().err(), refusal.as_ref(), "{title}");
        accepted.0 += usize::from(registered.is_ok());
        if !is_offered {
            continue;
        }

        // The key of the vector, whether its registration was accepted or not.
        let key_at = SHA256_LEN + 1 + 4 + 16 + 2 + registration["credential_id"].len();
        let passkey = Passkey {
            credential_id: registration["credential_id"].clone(),
            user_handle: HANDLE,
            key: webauthn::read_credential_key(&data[key_at..]).expect(title),
            sign_count: 0,
            backup_eligible: data[SHA256_LEN] & BACKUP_ELIGIBLE != 0,
            backed_up: false,
        };
        let verify = |signature: &[u8]| {
            relying_party.verify_assertion(
                authentication["challenge"]
                    .as_slice()
                    .try_into()
                    .expect(title),
                std::slice::from_ref(&passkey),
                Assertion {
                    credential_id: &passkey.credential_id,
                    client_data: &authentication["client_data"],
                    authenticator_data: &authentication["authenticator_data"],
                    signature,
                    user_handle: &HANDLE,
                },
            )
        };
        // The signature is good whatever else this instance does not take.
        let signed = signed_bytes(
            &authentication["authenticator_data"],
            &authentication["client_data"],
        );
        let key = public_key(&passkey.key);
        assert_eq!(
            key.verify(&signed, &authentication["signature"]),
            Ok(()),
            "{title}"
        );
        let refusal = if is_framed {
            Some(Refusal::Framed)
        } else if !is_verified(&authentication["authenticator_data"]) {
            Some(Refusal::UserVerification)
        } else {
            None
        };
        let answer = verify(&authentication["signature"]);
        assert_eq!(answer.as_ref().err(), refusal.as_ref(), "{title}");
        if answer.is_ok() {
            accepted.1 += 1;
            let mut changed = authentication["signature"].clone();
            *changed.last_mut().expect("a signature") ^= 1;
            assert_eq!(verify(&changed), Err(Refusal::Signature), "{title}");
        }
    }
    assert!(accepted.0 > 0 && accepted.1 > 0, "{accepted:?}");
}

/// A ceremony of a vector: its members, by their names in the file.
type Ceremony = std::collections::BTreeMap<String, Vec<u8>>;

/// The vectors that `vilicus-proto` has for its readers, each with its title, its registration and its
/// authentication. The file has one member on each line.
fn vectors() -> Vec<(String, Ceremony, Ceremony)> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../vilicus-proto/tests/data/webauthn/level-3-vectors.json"
    );
    let file = std::fs::read_to_string(path).expect("the vectors");
    let mut cases: Vec<(String, Ceremony, Ceremony)> = Vec::new();
    let mut is_registration = true;
    for line in file.lines() {
        let Some((name, value)) = line.trim().trim_start_matches('"').split_once("\": ") else {
            continue;
        };
        let text = value.trim_end_matches(',').trim_matches('"');
        match (name, cases.last_mut()) {
            ("title", _) => {
                cases.push((text.replace("\\\"", "\""), Ceremony::new(), Ceremony::new()))
            }
            ("registration", _) => is_registration = true,
            ("authentication", _) => is_registration = false,
            (_, Some((_, registration, authentication))) => {
                let ceremony = if is_registration {
                    registration
                } else {
                    authentication
                };
                let bytes = (0..text.len())
                    .step_by(2)
                    .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hexadecimal"))
                    .collect();
                ceremony.insert(name.to_owned(), bytes);
            }
            _ => {}
        }
    }
    assert_eq!(cases.len(), file.matches("\"title\"").count());
    cases
}

/// The authenticator data of an attestation object, its last member.
fn authenticator_data_of(attestation_object: &[u8]) -> &[u8] {
    const NAME: &[u8] = b"authData";
    let name = attestation_object
        .windows(NAME.len())
        .position(|window| window == NAME)
        .expect("authenticator data");
    let after = &attestation_object[name + NAME.len()..];
    // A head of one or two more bytes.
    &after[if after[0] == 0x58 { 2 } else { 3 }..]
}
