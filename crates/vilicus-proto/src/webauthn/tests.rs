use serde_json::Value;

use super::*;

/// The test vectors of WebAuthn Level 3, section 16.
const VECTORS: &str = include_str!("../../tests/data/webauthn/level-3-vectors.json");

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hexadecimal"))
        .collect()
}

fn head(major: u8, argument: usize) -> Vec<u8> {
    let major = major << 5;
    match argument {
        0..=23 => vec![major | u8::try_from(argument).expect("small")],
        24..=0xff => vec![major | 24, u8::try_from(argument).expect("one byte")],
        _ => {
            let argument = u16::try_from(argument).expect("two bytes").to_be_bytes();
            vec![major | 25, argument[0], argument[1]]
        }
    }
}

fn integer(value: i64) -> Vec<u8> {
    let argument = if value < 0 { -1 - value } else { value };
    head(
        u8::from(value < 0),
        usize::try_from(argument).expect("small"),
    )
}

fn bytes(value: &[u8]) -> Vec<u8> {
    [head(2, value.len()), value.to_vec()].concat()
}

fn text(value: &str) -> Vec<u8> {
    [head(3, value.len()), value.as_bytes().to_vec()].concat()
}

/// A map of these entries, in the order given.
fn map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut map = head(5, entries.len());
    for (key, value) in entries {
        map.extend_from_slice(key);
        map.extend_from_slice(value);
    }
    map
}

fn es256_entries() -> Vec<(Vec<u8>, Vec<u8>)> {
    vec![
        (integer(1), integer(2)),
        (integer(3), integer(-7)),
        (integer(-1), integer(1)),
        (integer(-2), bytes(&[2; COORDINATE_LEN])),
        (integer(-3), bytes(&[3; COORDINATE_LEN])),
    ]
}

fn rs256_entries(modulus: &[u8], exponent: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    vec![
        (integer(1), integer(3)),
        (integer(3), integer(-257)),
        (integer(-1), bytes(modulus)),
        (integer(-2), bytes(exponent)),
    ]
}

const PRESENT_AND_VERIFIED: u8 = 0b0000_0101;
const WITH_CREDENTIAL: u8 = 0b0100_0000;
const WITH_EXTENSIONS: u8 = 0b1000_0000;

fn authenticator_data_of(flags: u8, rest: &[u8]) -> Vec<u8> {
    [&[9; RP_ID_HASH_LEN][..], &[flags], &[0, 0, 1, 2], rest].concat()
}

fn credential_of(id_len: usize, key: &[u8]) -> Vec<u8> {
    let declared = u16::try_from(id_len).expect("two bytes").to_be_bytes();
    [&[7; AAGUID_LEN][..], &declared, &vec![5; id_len], key].concat()
}

fn new_credential_data() -> Vec<u8> {
    authenticator_data_of(
        PRESENT_AND_VERIFIED | WITH_CREDENTIAL,
        &credential_of(32, &map(&es256_entries())),
    )
}

fn attestation(format: &str, statement: &[u8], data: &[u8]) -> Vec<u8> {
    map(&[
        (text("fmt"), text(format)),
        (text("attStmt"), statement.to_vec()),
        (text("authData"), bytes(data)),
    ])
}

fn self_signed(algorithm: i64) -> Vec<u8> {
    map(&[
        (text("alg"), integer(algorithm)),
        (text("sig"), bytes(b"signature")),
    ])
}

/// Every vector is read, or refused for what it has that is not accepted here: an algorithm that is not
/// offered, or an attestation nobody asked for.
#[test]
fn the_vectors_of_level_3_are_read_or_refused_for_a_reason() {
    let vectors: Value = serde_json::from_str(VECTORS).expect("JSON");
    let cases = vectors["cases"].as_array().expect("a list");
    let mut read = 0;
    for case in cases {
        let title = case["title"].as_str().expect("a title");
        let of = |ceremony: &str, name: &str| hex(case[ceremony][name].as_str().expect(name));
        for (ceremony, kind) in [
            ("registration", ClientData::CREATE),
            ("authentication", ClientData::GET),
        ] {
            let data = read_client_data(&of(ceremony, "client_data")).expect(title);
            assert_eq!(data.ceremony, kind, "{title}");
            assert_eq!(data.origin, vectors["origin"], "{title}");
            let mut challenge = of(ceremony, "challenge");
            assert!(data.has_challenge(&challenge), "{title}");
            // The whole of it, and in the one text it has.
            assert!(
                !data.has_challenge(&challenge[..challenge.len() - 1]),
                "{title}"
            );
            assert!(
                !data.has_challenge(&[&challenge[..], &[0]].concat()),
                "{title}"
            );
            for other in [
                format!("{}=", data.challenge),
                format!("{}A", data.challenge),
            ] {
                let other = ClientData {
                    challenge: other,
                    ..data.clone()
                };
                assert!(!other.has_challenge(&challenge), "{title}");
            }
            challenge[0] ^= 1;
            assert!(!data.has_challenge(&challenge), "{title}");
            assert_eq!(data.is_cross_origin, title.contains("rigin"), "{title}");
            assert_eq!(
                data.top_origin.is_some(),
                title.contains("topOrigin"),
                "{title}"
            );
        }
        let data = read_authenticator_data(&of("authentication", "authenticator_data"));
        assert_eq!(data.expect(title).credential, None, "{title}");

        let object = read_attestation_object(&of("registration", "attestation_object"));
        let is_offered =
            title.starts_with("ES256") || title.contains("ES256 ") || title.contains("RS256");
        let is_unasked = title.contains("Attestation with") || title.contains("Anonymous");
        if !is_offered {
            assert_eq!(object, Err(Unreadable::Algorithm), "{title}");
        } else if is_unasked {
            assert_eq!(object, Err(Unreadable::AttestationFormat), "{title}");
        } else {
            let object = object.expect(title);
            let credential = object.data.credential.expect(title);
            assert_eq!(
                credential.id,
                of("registration", "credential_id"),
                "{title}"
            );
            assert_eq!(
                object.statement == AttestationStatement::None,
                !title.contains("Self Attestation"),
                "{title}"
            );
            read += 1;
        }
    }
    assert_eq!(
        read,
        cases
            .iter()
            .filter(|case| {
                case["title"]
                    .as_str()
                    .is_some_and(|title| title.starts_with("ES256"))
            })
            .count()
    );
}

#[test]
fn authenticator_data_is_read_field_by_field() {
    let read = read_authenticator_data(&authenticator_data_of(0, &[])).expect("read");
    assert_eq!(read.rp_id_hash, [9; RP_ID_HASH_LEN]);
    assert_eq!(read.sign_count, 0x0102);
    type Flag = fn(&AuthenticatorData) -> bool;
    let flags: [(u8, Flag); 4] = [
        (0, |data| data.user_present),
        (2, |data| data.user_verified),
        (3, |data| data.backup_eligible),
        (4, |data| data.backed_up),
    ];
    for bit in 0..6 {
        let read = read_authenticator_data(&authenticator_data_of(1 << bit, &[])).expect("read");
        for (flag, is_set) in flags {
            assert_eq!(is_set(&read), flag == bit, "bit {bit}, flag {flag}");
        }
    }

    let read = read_authenticator_data(&new_credential_data()).expect("read");
    let credential = read.credential.expect("a credential");
    assert_eq!(credential.id, [5; 32]);
    assert_eq!(credential.key.as_cose(), map(&es256_entries()));
    assert_eq!(credential.key.algorithm(), Algorithm::Es256);
    assert_eq!(
        read_credential_key(credential.key.as_cose()),
        Ok(credential.key)
    );
}

/// What a flag announces is there, and nothing is there that no flag announces.
#[test]
fn authenticator_data_has_what_its_flags_say_and_no_more() {
    let credential = credential_of(32, &map(&es256_entries()));
    let extensions = map(&[(text("credProtect"), integer(2))]);
    let both = [credential.clone(), extensions.clone()].concat();
    let read = |flags, rest: &[u8]| read_authenticator_data(&authenticator_data_of(flags, rest));

    assert!(read(WITH_EXTENSIONS, &extensions).is_ok());
    assert!(read(WITH_CREDENTIAL | WITH_EXTENSIONS, &both).is_ok());
    for (flags, rest, refusal) in [
        (0, &credential, Unreadable::TrailingBytes),
        (0, &extensions, Unreadable::TrailingBytes),
        (WITH_CREDENTIAL, &both, Unreadable::TrailingBytes),
        (WITH_CREDENTIAL, &Vec::new(), Unreadable::TooShort),
        (WITH_EXTENSIONS, &Vec::new(), Unreadable::Cbor),
        (
            WITH_CREDENTIAL | WITH_EXTENSIONS,
            &credential,
            Unreadable::Cbor,
        ),
        // Extensions are a map.
        (WITH_EXTENSIONS, &integer(1), Unreadable::Cbor),
    ] {
        assert_eq!(read(flags, rest), Err(refusal), "{flags:#b} {rest:?}");
    }
    let whole = new_credential_data();
    for len in 0..whole.len() {
        assert!(read_authenticator_data(&whole[..len]).is_err(), "{len}");
    }
}

#[test]
fn a_credential_id_has_a_length_level_3_allows() {
    let read = |id_len| {
        let key = map(&es256_entries());
        read_authenticator_data(&authenticator_data_of(
            WITH_CREDENTIAL,
            &credential_of(id_len, &key),
        ))
    };
    // The bound of an assertion's data is lower than that of a credential with the longest id.
    assert_eq!(read(MAX_CREDENTIAL_ID_LEN), Err(Unreadable::TooLong));
    let object = |id_len| {
        let data = authenticator_data_of(
            WITH_CREDENTIAL,
            &credential_of(id_len, &map(&es256_entries())),
        );
        read_attestation_object(&attestation("none", &map(&[]), &data)).map(|_| ())
    };
    assert_eq!(object(MIN_CREDENTIAL_ID_LEN), Ok(()));
    assert_eq!(object(MAX_CREDENTIAL_ID_LEN), Ok(()));
    for id_len in [0, MIN_CREDENTIAL_ID_LEN - 1, MAX_CREDENTIAL_ID_LEN + 1] {
        assert_eq!(
            object(id_len),
            Err(Unreadable::CredentialIdLength),
            "{id_len}"
        );
    }
}

#[test]
fn a_key_has_the_parameters_of_its_algorithm_and_no_other() {
    let modulus = [0x81; MIN_MODULUS_LEN];
    let es256 = es256_entries();
    let rs256 = rs256_entries(&modulus, &RSA_EXPONENT);
    for (entries, algorithm) in [(&es256, Algorithm::Es256), (&rs256, Algorithm::Rs256)] {
        let key = read_credential_key(&map(entries)).expect("a key");
        assert_eq!(key.algorithm(), algorithm);
        for removed in 0..entries.len() {
            let mut fewer = entries.clone();
            fewer.remove(removed);
            assert!(
                read_credential_key(&map(&fewer)).is_err(),
                "without {removed}"
            );
        }
        // A key id, which COSE allows and Level 3 does not.
        let mut more = entries.clone();
        more.insert(1, (integer(2), bytes(b"id")));
        assert_eq!(read_credential_key(&map(&more)), Err(Unreadable::Key));
    }

    let with = |entries: &[(Vec<u8>, Vec<u8>)], at: usize, value: Vec<u8>| {
        let mut entries = entries.to_vec();
        entries[at].1 = value;
        read_credential_key(&map(&entries)).map(|_| ())
    };
    for (at, value) in [
        // Another key type, another curve, and coordinates of another length or in the compressed form.
        (0, integer(3)),
        (2, integer(2)),
        (3, bytes(&[2; COORDINATE_LEN - 1])),
        (3, bytes(&[2; COORDINATE_LEN + 1])),
        (4, bytes(&[3; COORDINATE_LEN + 1])),
        (4, vec![0xf5]),
    ] {
        assert_eq!(with(&es256, at, value), Err(Unreadable::Key), "{at}");
    }
    for (at, value) in [
        (0, integer(2)),
        (2, bytes(&modulus[1..])),
        (2, bytes(&[0x81; MAX_MODULUS_LEN + 1])),
        // Of the right length, and a bit short.
        (2, bytes(&[&[0x7f][..], &modulus[1..]].concat())),
        // An even modulus.
        (2, bytes(&[0x80; MIN_MODULUS_LEN])),
        // A leading zero, which hides a shorter modulus.
        (2, bytes(&[[0; 1].as_slice(), &modulus[..]].concat())),
        (3, bytes(&[1])),
        (3, bytes(&[3])),
        (3, bytes(&[0, 1, 0, 1])),
    ] {
        assert_eq!(with(&rs256, at, value), Err(Unreadable::Key), "{at}");
    }
    assert_eq!(with(&rs256, 2, bytes(&[0x81; MAX_MODULUS_LEN])), Ok(()));
}

#[test]
fn a_key_of_another_algorithm_is_refused_by_name() {
    for algorithm in Algorithm::ALL {
        assert_eq!(Algorithm::of_cose_id(algorithm.cose_id()), Some(*algorithm));
    }
    // EdDSA, ES384, RS1 (with SHA-1), PS256, and ES256 with its curve named (ESP256).
    for id in [-8, -35, -65535, -37, -9, 7, 0] {
        let mut entries = es256_entries();
        entries[1].1 = integer(id);
        assert_eq!(
            read_credential_key(&map(&entries)),
            Err(Unreadable::Algorithm),
            "{id}"
        );
    }
    let mut entries = es256_entries();
    entries[1].1 = text("ES256");
    assert_eq!(
        read_credential_key(&map(&entries)),
        Err(Unreadable::Algorithm)
    );
}

#[test]
fn an_attestation_is_none_or_that_of_the_credential_itself() {
    let data = new_credential_data();
    let read = |format, statement: &[u8]| {
        read_attestation_object(&attestation(format, statement, &data)).map(|object| {
            assert_eq!(object.signed_data, data);
            object.statement
        })
    };
    let nothing = map(&[]);
    assert_eq!(read("none", &nothing), Ok(AttestationStatement::None));
    assert_eq!(
        read("packed", &self_signed(-7)),
        Ok(AttestationStatement::SelfSigned(b"signature".to_vec()))
    );
    let with_certificate = map(&[
        (text("alg"), integer(-7)),
        (text("sig"), bytes(b"signature")),
        (text("x5c"), vec![0x80]),
    ]);
    for (format, statement) in [
        ("none", self_signed(-7)),
        ("packed", nothing.clone()),
        ("packed", with_certificate),
        // It names an algorithm that is not that of the key.
        ("packed", self_signed(-257)),
        ("fido-u2f", self_signed(-7)),
        ("tpm", nothing),
    ] {
        assert_eq!(
            read(format, &statement),
            Err(Unreadable::AttestationFormat),
            "{format}"
        );
    }
}

#[test]
fn an_attestation_object_has_its_three_members_and_no_other() {
    let data = new_credential_data();
    let members = [
        (text("fmt"), text("none")),
        (text("attStmt"), map(&[])),
        (text("authData"), bytes(&data)),
    ];
    let whole = map(&members);
    assert!(read_attestation_object(&whole).is_ok());
    assert_eq!(
        read_attestation_object(&[whole.as_slice(), &[0]].concat()),
        Err(Unreadable::TrailingBytes)
    );
    for removed in 0..members.len() {
        let mut fewer = members.to_vec();
        fewer.remove(removed);
        assert_eq!(
            read_attestation_object(&map(&fewer)),
            Err(Unreadable::AttestationObject)
        );
    }
    let mut more = members.to_vec();
    more.push((text("epAttribute"), vec![0xf5]));
    assert_eq!(
        read_attestation_object(&map(&more)),
        Err(Unreadable::AttestationObject)
    );
    // The keys CTAP itself uses for the same three.
    let numbered = map(&[
        (integer(1), text("none")),
        (integer(2), bytes(&data)),
        (integer(3), map(&[])),
    ]);
    assert_eq!(
        read_attestation_object(&numbered),
        Err(Unreadable::AttestationObject)
    );
    let [format, statement, data] = members;
    assert_eq!(
        read_attestation_object(&map(&[statement, format, data])),
        Err(Unreadable::KeyOrder)
    );
}

/// Each deviation from the CTAP2 canonical form, in a map of extensions, where any key and value may be.
#[test]
fn cbor_outside_the_canonical_form_is_refused() {
    let read = |extensions: &[u8]| {
        read_authenticator_data(&authenticator_data_of(WITH_EXTENSIONS, extensions)).map(|_| ())
    };
    // Every kind of value there is, and keys in the order of the form: by type, by length, then by bytes.
    let every_kind = map(&[
        (integer(9), vec![0xf4]),
        (integer(24), vec![0xf6]),
        (integer(-1), vec![0x82, 0x01, 0x40]),
        (text("b"), bytes(b"")),
        (text("aa"), text("\u{e9}")),
    ]);
    assert_eq!(read(&every_kind), Ok(()));
    // Four levels, and a fifth.
    assert_eq!(read(&[0xa1, 0x01, 0x81, 0x81, 0x80]), Ok(()));
    assert_eq!(
        read(&[0xa1, 0x01, 0x81, 0x81, 0x81, 0x80]),
        Err(Unreadable::Cbor)
    );

    for (case, extensions) in [
        ("a long head", vec![0xa1, 0x18, 0x01, 0x00]),
        ("a long length", vec![0xb8, 0x01, 0x01, 0x00]),
        ("an indefinite map", vec![0xbf, 0x01, 0x00, 0xff]),
        (
            "an indefinite text",
            vec![0xa1, 0x01, 0x7f, 0x61, 0x61, 0xff],
        ),
        ("a tag", vec![0xa1, 0x01, 0xc1, 0x00]),
        ("a half float", vec![0xa1, 0x01, 0xf9, 0x3c, 0x00]),
        (
            "a double",
            vec![0xa1, 0x01, 0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0],
        ),
        ("undefined", vec![0xa1, 0x01, 0xf7]),
        ("a reserved head", vec![0xa1, 0x01, 0x1c]),
        ("a text that is not UTF-8", vec![0xa1, 0x01, 0x61, 0xff]),
        ("a key that is a byte string", vec![0xa1, 0x41, 0x01, 0x00]),
        ("a string past the end", vec![0xa1, 0x01, 0x58, 0xff]),
        (
            "a length past any end",
            vec![0xa1, 0x01, 0x5b, 255, 255, 255, 255, 255, 255, 255, 255],
        ),
        (
            "more entries than there are",
            vec![0xba, 255, 255, 255, 255],
        ),
        (
            "an integer past 63 bits",
            vec![0xa1, 0x01, 0x1b, 0x80, 0, 0, 0, 0, 0, 0, 0],
        ),
        (
            "a negative one past 63 bits",
            vec![0xa1, 0x01, 0x3b, 0x80, 0, 0, 0, 0, 0, 0, 0],
        ),
    ] {
        assert_eq!(read(&extensions), Err(Unreadable::Cbor), "{case}");
    }
    for (case, extensions) in [
        ("a key twice", vec![0xa2, 0x01, 0x00, 0x01, 0x00]),
        ("numbers out of order", vec![0xa2, 0x02, 0x00, 0x01, 0x00]),
        (
            "a text before a number",
            vec![0xa2, 0x61, 0x61, 0x00, 0x01, 0x00],
        ),
        (
            "a long text before a short one",
            vec![0xa2, 0x62, 0x61, 0x61, 0x00, 0x61, 0x62, 0x00],
        ),
        (
            "a negative number before another",
            vec![0xa2, 0x20, 0x00, 0x01, 0x00],
        ),
    ] {
        assert_eq!(read(&extensions), Err(Unreadable::KeyOrder), "{case}");
    }
}

#[test]
fn what_is_longer_than_its_bound_is_refused_unread() {
    let filled = |len: usize| map(&[(integer(1), bytes(&vec![0; len]))]);
    let data = |len| authenticator_data_of(WITH_EXTENSIONS, &filled(len));
    // The entry's bytes besides those it is filled with: the map, its key and a head of three bytes.
    let filling = MAX_AUTHENTICATOR_DATA_LEN - 37 - 5;
    assert_eq!(data(filling).len(), MAX_AUTHENTICATOR_DATA_LEN);
    assert!(read_authenticator_data(&data(filling)).is_ok());
    assert_eq!(
        read_authenticator_data(&data(filling + 1)),
        Err(Unreadable::TooLong)
    );

    let client_data = |len: usize| {
        let start = r#"{"type":"webauthn.get","challenge":"","origin":"","more":""#;
        format!("{start}{}\"}}", "a".repeat(len - start.len() - 2)).into_bytes()
    };
    assert!(read_client_data(&client_data(MAX_CLIENT_DATA_LEN)).is_ok());
    assert_eq!(
        read_client_data(&client_data(MAX_CLIENT_DATA_LEN + 1)),
        Err(Unreadable::TooLong)
    );
    let zeros = [0; MAX_ATTESTATION_OBJECT_LEN + 1];
    assert_eq!(read_attestation_object(&zeros), Err(Unreadable::TooLong));
    assert_eq!(read_credential_key(&zeros), Err(Unreadable::TooLong));
    assert_ne!(
        read_attestation_object(&zeros[1..]),
        Err(Unreadable::TooLong)
    );
    assert_ne!(read_credential_key(&zeros[1..]), Err(Unreadable::TooLong));
}

/// Level 3 lets a browser add members: they are passed over, one there twice as well. A member that is read is
/// there once, whatever way its name is written.
#[test]
fn client_data_is_read_as_level_3_allows() {
    let read = |text: &str| read_client_data(text.as_bytes());
    let expected = ClientData {
        ceremony: ClientData::GET.to_owned(),
        challenge: "AAAA".to_owned(),
        origin: "https://home.example.org".to_owned(),
        is_cross_origin: false,
        top_origin: None,
    };
    let start = r#"{"type":"webauthn.get","challenge":"AAAA","origin":"https://home.example.org""#;
    for more in [
        "}",
        r#","crossOrigin":false}"#,
        r#","other":{"origin":"https://example.com"},"other":[[1.5e3,null]]}"#,
    ] {
        assert_eq!(
            read(&format!("{start}{more}")),
            Ok(expected.clone()),
            "{more}"
        );
        assert_eq!(
            read(&format!("\u{feff}{start}{more}")),
            Ok(expected.clone())
        );
    }
    assert_eq!(
        read(&format!(
            r#"{start},"crossOrigin":true,"topOrigin":"https://example.com"}}"#
        )),
        Ok(ClientData {
            is_cross_origin: true,
            top_origin: Some("https://example.com".to_owned()),
            ..expected
        })
    );
    for refused in [
        format!(r#"{start},"origin":"https://home.example.org"}}"#),
        format!(r#"{start},"\u006frigin":"https://example.com"}}"#),
        format!(r#"{start},"crossOrigin":false,"crossOrigin":false}}"#),
        format!(r#"{start},"topOrigin":"a","topOrigin":"a"}}"#),
        format!(r#"{start},"crossOrigin":null}}"#),
        format!(r#"{start},"crossOrigin":"true"}}"#),
        format!(r#"{start},"topOrigin":null}}"#),
        start.to_owned(),
        format!("{start}}} {{}}"),
        format!("\u{feff}\u{feff}{start}}}"),
        r#"{"type":"webauthn.get","challenge":"AAAA"}"#.to_owned(),
        r#"{"type":"webauthn.get","origin":""}"#.to_owned(),
        r#"{"challenge":"AAAA","origin":""}"#.to_owned(),
        r#"{"type":1,"challenge":"AAAA","origin":""}"#.to_owned(),
        r#"["webauthn.get","AAAA","https://home.example.org",false,"a"]"#.to_owned(),
        "null".to_owned(),
        String::new(),
    ] {
        assert_eq!(read(&refused), Err(Unreadable::ClientData), "{refused}");
    }
    assert_eq!(
        read_client_data(&[start.as_bytes(), b",\"a\":\"\xff\"}"].concat()),
        Err(Unreadable::ClientData)
    );
}

/// Nesting that no browser writes neither overflows the stack nor is accepted in a member that is read.
#[test]
fn deep_client_data_is_read_within_the_stack() {
    let start = r#"{"type":"webauthn.get","challenge":"","origin":"","more":"#;
    let depth = (MAX_CLIENT_DATA_LEN - start.len() - 1) / 2;
    let deep = format!("{start}{}{}}}", "[".repeat(depth), "]".repeat(depth));
    assert!(deep.len() <= MAX_CLIENT_DATA_LEN);
    let _ = read_client_data(deep.as_bytes());
}
