//! Story 7.2: the forms of the JSON, tested here and in `web/test/` with the same vectors, and the files of
//! `web/` that are printed from this crate.

use std::fs;
use std::path::Path;

use vilicus_types::{
    ActionName, ClientError, ClientFacingError, ErrorCode, Id, MessageKey, RetryClass, UtcMillis,
    sha256_hex,
};

use super::json::{MAX_ITEMS, MAX_SAFE_INTEGER, base64url, bytes, from_bytes};
use super::route::tests::SAMPLE_ROUTES;
use super::sample::{Choice, Nested, Sample, accepted, call_id, id};
use super::shape::{Shaped, field_name};
use super::typescript::{self, Declarations, HEADER};
use super::*;
use crate::frame::{SocketKind, message_bytes};
use crate::message::{Message, Request, RequestBody};
use crate::pairing::{PairingCode, PairingNumber, number_bytes};
use crate::profile;
use crate::signed::{SignedRequest, possession_bytes, request_bytes, session_bytes};
use crate::step_up::{STEP_UP_ID_LEN, StepUpRequest};
use crate::value::Cbor;
use crate::wire::{self, ByteString, DecodeError, Wire, decode, encode};

/// The JSON of a value that is no whole answer.
fn part<T: Wire + Shaped>(value: &T) -> String {
    super::json::shaped(&value.to_cbor(), &T::SHAPE)
        .as_str()
        .to_owned()
}

/// `accepted()[0]` as JSON, with `from` replaced by `to`.
fn altered(from: &str, to: &str) -> String {
    let json = to_json(&accepted()[0]).as_str().to_owned();
    assert_eq!(json.matches(from).count(), 1, "{from} in {json}");
    json.replacen(from, to, 1)
}

/// JSON that is refused, by what is wrong with it.
fn refused() -> Vec<(&'static str, String)> {
    let choice = |choice: &str| altered("\"type\":[]", &format!("\"type\":[{choice}]"));
    let large = |large: &str| altered("\"large\":\"0\"", &format!("\"large\":{large}"));
    let small = |small: &str| altered("\"small\":0", &format!("\"small\":{small}"));
    let at = |at: &str| altered("0000-01-01T00:00:00.000Z", at);
    let bytes = |bytes: &str| altered("\"bytes\":\"\"", &format!("\"bytes\":\"{bytes}\""));
    let text = |text: &str| altered("\"text\":\"\"", &format!("\"text\":\"{text}\""));
    let sample_id = id().to_string();
    let json = to_json(&accepted()[0]).as_str().to_owned();
    vec![
        (
            "a field that is not declared",
            altered("{\"flag\"", "{\"extra\":1,\"flag\""),
        ),
        (
            "a field given twice",
            altered("{\"flag\"", "{\"flag\":true,\"flag\""),
        ),
        (
            "a field given twice, once escaped",
            altered("{\"flag\"", "{\"fl\\u0061g\":true,\"flag\""),
        ),
        (
            "an undeclared field in a record of a record",
            altered(
                "\"type\":[]",
                "\"type\":[],\"nested\":{\"flag\":true,\"extra\":1}",
            ),
        ),
        ("a field in another case", altered("\"flag\"", "\"Flag\"")),
        ("a field that is missing", altered("\"flag\":false,", "")),
        (
            "null for a field that may be absent",
            altered("\"type\":[]", "\"type\":[],\"note\":null"),
        ),
        (
            "null for a field that may not",
            altered("\"flag\":false", "\"flag\":null"),
        ),
        (
            "a truth value as text",
            altered("\"flag\":false", "\"flag\":\"false\""),
        ),
        (
            "a truth value as a number",
            altered("\"flag\":false", "\"flag\":0"),
        ),
        ("a number past its type", small("65536")),
        ("a negative number", small("-1")),
        ("minus zero", small("-0")),
        ("a number with a fraction", small("1.0")),
        ("a number with an exponent", small("1e1")),
        ("a number as text", small("\"0\"")),
        (
            "a number JavaScript does not hold exactly",
            small("9007199254740993"),
        ),
        ("a number past 63 bits", small("18446744073709551615")),
        ("a number past 64 bits", small("18446744073709551616")),
        ("a 64-bit integer as a number", large("0")),
        ("a 64-bit integer with a zero before it", large("\"01\"")),
        ("a 64-bit integer with a sign", large("\"+1\"")),
        ("a 64-bit integer below 0", large("\"-1\"")),
        (
            "a 64-bit integer past its type",
            large("\"18446744073709551616\""),
        ),
        ("a 64-bit integer without digits", large("\"\"")),
        ("a 64-bit integer with a space", large("\" 1\"")),
        ("text that is not NFC", text("e\u{301}")),
        ("half of a surrogate pair", text("\\ud83c")),
        (
            "an id in uppercase",
            altered(&sample_id, &sample_id.to_uppercase()),
        ),
        ("an id of another version", altered("-7cc3-", "-4cc3-")),
        ("the id of a call in uppercase", altered("-485a-", "-485A-")),
        (
            "the id of a call of no version",
            altered("-485a-", "-005a-"),
        ),
        (
            "the id of a call of another variant",
            altered("-9c5a-", "-1c5a-"),
        ),
        (
            "an instant without its decimals",
            at("0000-01-01T00:00:00Z"),
        ),
        (
            "an instant in another zone",
            at("2026-12-24T10:00:00.000+01:00"),
        ),
        ("a day that is not", at("2026-02-30T00:00:00.000Z")),
        ("bytes with padding", bytes("AA==")),
        ("bytes in the other alphabet", bytes("+_8")),
        ("bytes with a digit too many", bytes("AAAAA")),
        ("bytes with bits left over", bytes("AB")),
        ("bytes with a line end", bytes("AAAA\\n")),
        (
            "a name outside its set",
            altered("\"retryable\"", "\"Retryable\""),
        ),
        (
            "a member of a set by its index",
            altered("\"retryable\"", "0"),
        ),
        ("a choice as a name alone", choice("\"nothing\"")),
        (
            "a choice as the wire has it",
            choice(&format!("{{\"one\":\"{sample_id}\"}}")),
        ),
        ("a choice without a kind", choice("{}")),
        ("a choice of another kind", choice("{\"kind\":\"other\"}")),
        ("a choice without its value", choice("{\"kind\":\"one\"}")),
        (
            "a choice with a value too many",
            choice("{\"kind\":\"nothing\",\"value\":true}"),
        ),
        (
            "a choice with the value of another",
            choice("{\"kind\":\"one\",\"value\":[]}"),
        ),
        (
            "a choice with a member too many",
            choice("{\"kind\":\"nothing\",\"extra\":true}"),
        ),
        (
            "a choice with two kinds",
            choice("{\"kind\":\"one\",\"kind\":\"nothing\"}"),
        ),
        ("an array in the place of a record", format!("[{json}]")),
        ("two texts", format!("{json}{json}")),
        ("half a text", json[..json.len() - 1].to_owned()),
        ("nothing", String::new()),
    ]
}

/// The same value, in TypeScript that must not compile. JavaScript sees the others as JSON alone.
const ILL_TYPED: &[(&str, &str)] = &[
    ("an undeclared field", "{ ...sample, extra: 1 }"),
    (
        "null for a field that may be absent",
        "{ ...sample, note: null }",
    ),
    (
        "undefined for a field that may be absent",
        "{ ...sample, note: undefined }",
    ),
    ("a 64-bit integer as a number", "{ ...sample, large: 0 }"),
    ("a 64-bit integer as a bigint", "{ ...sample, large: 0n }"),
    ("a number as text", "{ ...sample, small: \"0\" }"),
    ("a name outside its set", "{ ...sample, class: \"maybe\" }"),
    (
        "a choice as a name alone",
        "{ ...sample, type: [\"nothing\"] }",
    ),
    (
        "a choice without its value",
        "{ ...sample, type: [{ kind: \"one\" }] }",
    ),
    (
        "a choice with a value too many",
        "{ ...sample, type: [{ kind: \"nothing\", value: true }] }",
    ),
    ("a field that is missing", "{ flag: true }"),
    ("any text for one form", "{ ...sample, large: \"0\" }"),
    ("one form for another", "{ ...sample, id: sample.large }"),
    (
        "the id of a call for that of a record",
        "{ ...sample, id: sample.call }",
    ),
];

/// Integers and texts for `values.ts`, which are not those of an integer.
const NOT_UINT64: &[&str] = &[
    "",
    "01",
    "+1",
    "-1",
    " 1",
    "1 ",
    "0x1",
    "1n",
    "18446744073709551616",
];
/// Texts for `values.ts`, which are not base64url without padding.
const NOT_BASE64URL: &[&str] = &[
    "AA==",
    "+_8",
    "-/8",
    "A",
    "AAAAA",
    "AB",
    "AAF",
    "AAAA\n",
    " AAAA",
    "\u{e9}\u{e9}",
];

/// Texts for `values.ts`, which are not those of a UUIDv7.
const NOT_IDS: &[&str] = &[
    "",
    "017F22E2-79B0-7CC3-98C4-DC0C0C07398F",
    "017f22e279b07cc398c4dc0c0c07398f",
    "5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a",
    "017f22e2-79b0-7cc3-18c4-dc0c0c07398f",
    "017f22e2-79b0-7cc3-98c4-dc0c0c07398f\n",
];

/// Texts that are typed and are no pairing code.
const NOT_PAIRING_CODES: &[&str] = &[
    "",
    "012-3456-789",
    "012-3456-78901",
    "O12-3456-7890",
    "012.3456.7890",
    "\u{661}12-3456-7890",
];

#[test]
fn what_is_no_pairing_code_is_refused() {
    for text in NOT_PAIRING_CODES {
        assert_eq!(PairingCode::from_text(text), None, "{text:?}");
    }
}

/// Texts for `values.ts`, which are not those of an instant.
const NOT_TIMES: &[&str] = &[
    "",
    "2026-12-24",
    "2026-12-24T10:00:00Z",
    "2026-12-24T10:00:00.000+00:00",
    "2026-02-30T00:00:00.000Z",
    "2026-12-24T24:00:00.000Z",
    "+010000-01-01T00:00:00.000Z",
    "-000001-01-01T00:00:00.000Z",
];

/// What `values.ts` is tested to refuse is refused here too.
#[test]
fn a_text_that_is_not_of_a_form_is_refused() {
    fn refused<T: Wire + Shaped + PartialEq + std::fmt::Debug>(texts: &[&str]) {
        for text in texts {
            let json = part(&(*text).to_owned());
            assert!(from_bytes::<T>(json.as_bytes()).is_err(), "{text:?}");
        }
    }
    refused::<Id>(NOT_IDS);
    refused::<UtcMillis>(NOT_TIMES);
    refused::<u64>(NOT_UINT64);
    refused::<ByteString>(NOT_BASE64URL);
}

#[test]
fn what_is_written_is_read_back_and_crosses_the_wire() {
    for sample in accepted() {
        let json = to_json(&sample);
        assert_eq!(
            from_json(json.as_str().as_bytes()),
            Ok(sample.clone()),
            "{json:?}"
        );
        let bytes = encode(&sample).expect("in the profile");
        assert_eq!(decode(&bytes), Ok(sample));
    }
}

/// The JSON of a value, written out: the one place that says it apart from the code that writes it.
#[test]
fn the_json_of_each_form_is_the_documented_one() {
    let sample = Sample {
        r#type: vec![Choice::Nothing, Choice::Many(vec![7])],
        nested: Some(Nested { flag: true }),
        large: 1 << 60,
        ..accepted().remove(2)
    };
    assert_eq!(
        to_json(&sample).as_str(),
        "{\"flag\":false,\"small\":0,\"large\":\"1152921504606846976\",\"text\":\"\",\
         \"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\
         \"call\":\"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a\",\"at\":\"2026-12-24T10:00:00.007Z\",\
         \"bytes\":\"-_8\",\"class\":\"not_retryable\",\
         \"type\":[{\"kind\":\"nothing\"},{\"kind\":\"many\",\"value\":[\"7\"]}],\
         \"nested\":{\"flag\":true}}"
    );
}

#[test]
fn what_no_type_has_is_refused() {
    for (what, json) in refused() {
        assert!(
            from_json::<Sample>(json.as_bytes()).is_err(),
            "{what}: {json}"
        );
    }
}

/// A number JavaScript would have rounded is refused before its type is looked at, whatever type that is.
#[test]
fn a_number_past_the_safe_ones_is_no_json_of_this_api() {
    let read = |number: i64| from_bytes::<u16>(number.to_string().as_bytes()).expect_err("refused");
    for safe in [MAX_SAFE_INTEGER, -MAX_SAFE_INTEGER] {
        assert!(matches!(read(safe), JsonRefused::Type(_)), "{safe}");
    }
    for unsafe_number in [
        MAX_SAFE_INTEGER + 1,
        -MAX_SAFE_INTEGER - 1,
        i64::MAX,
        i64::MIN,
    ] {
        assert!(
            matches!(read(unsafe_number), JsonRefused::Json { .. }),
            "{unsafe_number}"
        );
    }
}

/// The order of the members says nothing, nor do spaces between them.
#[test]
fn members_come_in_any_order() {
    let json = format!(" {{ \"value\" : \"{}\" , \"kind\" : \"one\" }} ", id());
    assert_eq!(from_json(json.as_bytes()), Ok(Choice::One(id())));
}

#[test]
fn a_refusal_says_what_is_wrong_to_this_side() {
    let refused = |json: &str| from_json::<InstanceState>(json.as_bytes()).expect_err("refused");
    assert_eq!(
        refused("{\"bootstrap_complete\":true,\"extra\":1}"),
        JsonRefused::Type(DecodeError::Invalid {
            type_name: "InstanceState",
            reason: "a field that is not declared"
        })
    );
    assert_eq!(
        refused("{\n\"bootstrap_complete\":null}").to_string(),
        "refused JSON at line 2, column 25"
    );
}

/// What a client sent is in no refusal, whatever its length, and what a value holds in no `Debug`.
#[test]
fn nothing_a_value_holds_is_printed() {
    const SECRET: &str = "my secret passphrase";
    let json = to_json(&accepted()[0]).as_str().to_owned();
    let long = SECRET.repeat(10_000);
    for refused in [
        json.replacen("\"flag\"", &format!("\"{long}\":1,\"flag\""), 1),
        json.replace("retryable", &long),
        json.replace(
            "\"type\":[]",
            &format!("\"type\":[{{\"kind\":\"{long}\"}}]"),
        ),
        json.replace(
            "\"type\":[]",
            &format!("\"type\":[{{\"kind\":\"nothing\",\"{long}\":1}}]"),
        ),
        json.replace("\"large\":\"0\"", &format!("\"large\":\"{long}\"")),
        json.replace("\"bytes\":\"\"", &format!("\"bytes\":\"{long}\"")),
        json.replace(&id().to_string(), &long),
    ] {
        let error = from_json::<Sample>(refused.as_bytes()).expect_err("refused");
        for text in [error.to_string(), format!("{error:?}")] {
            assert!(!text.contains(SECRET) && text.len() < 200, "{}", text.len());
        }
    }
    let sample = Sample {
        text: SECRET.to_owned(),
        note: Some(SECRET.to_owned()),
        ..accepted().remove(0)
    };
    let call = Call {
        call_id: call_id(),
        body: sample.clone(),
    };
    for text in [
        format!("{sample:?}"),
        format!("{:?}", Choice::Many(vec![7])),
        format!("{call:?}"),
        format!("{:?}", to_json(&sample)),
    ] {
        assert!(!text.contains(SECRET) && !text.contains('7'), "{text}");
    }
}

/// A field may have the name of a keyword, which Rust writes raw.
#[test]
fn a_raw_name_is_written_plain() {
    assert_eq!(field_name(stringify!(r#type)), "type");
    assert_eq!(field_name("r"), "r");
    assert_eq!(field_name("rtype"), "rtype");
}

/// AD-28: the envelope has an id and a body, and nothing else.
#[test]
fn a_call_has_its_id_beside_its_body() {
    let call = Call {
        call_id: call_id(),
        body: Nested { flag: true },
    };
    let json = r#"{"call_id":"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a","body":{"flag":true}}"#;
    assert_eq!(to_json(&call).as_str(), json);
    assert_eq!(decode(&encode(&call).expect("encoded")), Ok(call.clone()));
    assert_eq!(from_json(json.as_bytes()), Ok(call.clone()));
    let more = wire::record([
        ("call_id", call.call_id.to_cbor()),
        ("body", call.body.to_cbor()),
        ("extra", true.to_cbor()),
    ]);
    assert!(Call::<Nested>::from_cbor(&more).is_err());
    for refused in [
        json.replace("5a5a5a5a-5a5a-485a", "5A5a5a5a-5a5a-485a"),
        json.replace("-485a-", "-005a-"),
        json.replace("\"call_id\"", "\"callId\""),
        json.replace(",\"body\":{\"flag\":true}", ""),
        json.replace("}}", "},\"extra\":1}"),
        json.replace("true", "null"),
    ] {
        assert!(
            from_json::<Call<Nested>>(refused.as_bytes()).is_err(),
            "{refused}"
        );
    }
}

/// The largest text the frame to the Core could hold does not become more memory than its frame would.
#[test]
fn more_values_than_a_frame_holds_are_refused() {
    let list = |count: usize| format!("[{}\"1\"]", "\"1\",".repeat(count - 1));
    let most = MAX_ITEMS - 1;
    let read = from_bytes::<Vec<u64>>(list(most).as_bytes()).expect("read");
    assert_eq!(read.len(), most);
    let one_more = from_bytes::<Vec<u64>>(list(most + 1).as_bytes());
    assert!(matches!(one_more, Err(JsonRefused::Json { .. })));
    // A field is counted with its name: three values for each of these records.
    let records = MAX_ITEMS / 3 + 1;
    let record = to_json(&Nested { flag: true });
    let many = format!("[{}]", vec![record.as_str(); records].join(","));
    assert!(from_bytes::<Vec<Nested>>(many.as_bytes()).is_err());
    let deep = "[".repeat(100_000);
    assert!(from_bytes::<Vec<u64>>(deep.as_bytes()).is_err());
}

/// A request of the Core in a session, whose body is as deep as those a story will add.
struct Asked(Vec<u64>);

/// What is asked in it.
struct Inner(Vec<u64>);

impl Wire for Inner {
    fn to_cbor(&self) -> Cbor {
        wire::tagged("asked", self.0.to_cbor())
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let read = wire::variant(value, "Inner")?;
        Vec::from_cbor(read.payload("Inner")?).map(Self)
    }
}

impl Wire for Asked {
    fn to_cbor(&self) -> Cbor {
        let asked = Inner(self.0.clone()).to_cbor();
        let signed = super::sample::signed("/").to_cbor();
        wire::tagged(
            "in_session",
            wire::record([("signed", signed), ("request", asked)]),
        )
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let read = wire::variant(value, "Asked")?;
        let mut fields = wire::Fields::open(read.payload("Asked")?, "Asked")?;
        let _: SignedRequest = fields.required("signed")?;
        let request: Inner = fields.required("request")?;
        fields.finish()?;
        Ok(Self(request.0))
    }
}

impl RequestBody for Asked {
    fn writes(&self) -> bool {
        true
    }
}

/// The largest list a client may send reaches the Core: the envelope around it has its room.
#[test]
fn the_most_values_a_client_may_send_fit_the_frame_to_the_core() {
    let list = format!("[{}\"1\"]", "\"1\",".repeat(MAX_ITEMS - 2));
    let body = from_bytes::<Vec<u64>>(list.as_bytes()).expect("at the bound");
    let request = Request::write(id(), call_id(), Asked(body)).expect("it writes");
    let message = Message::<Asked, u64>::Request(request);
    let kind = SocketKind::Control;
    let bytes = message_bytes(kind, &message).expect("it fits");
    assert!(wire::decode_with_max_items::<Message<Asked, u64>>(&bytes, kind.max_items()).is_ok());
}

/// RFC 4648, section 10, in the alphabet of section 5 and without padding.
#[test]
fn base64url_is_that_of_the_rfc() {
    for (plain, text) in [
        ("", ""),
        ("f", "Zg"),
        ("fo", "Zm8"),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg"),
        ("fooba", "Zm9vYmE"),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(base64url(plain.as_bytes()), text);
        assert_eq!(bytes(text).as_deref(), Some(plain.as_bytes()));
    }
    for text in NOT_BASE64URL {
        assert_eq!(bytes(text), None, "{text:?}");
    }
}

/// AC3: what a client gets of an error is its three parts, each from a closed set, and nothing else.
#[test]
fn an_error_has_a_code_a_message_key_and_a_retry_class() {
    let mut codes = Vec::new();
    for error in ApiError::ALL {
        let told = error.to_client_error();
        assert_eq!(told.message_key.as_str(), format!("error.{}", told.code));
        assert_eq!(
            error.to_json().as_str(),
            format!(
                "{{\"code\":\"{0}\",\"message_key\":\"error.{0}\",\"retry_class\":\"{1}\"}}",
                told.code, told.retry_class
            )
        );
        assert_eq!(ApiError::of_core(&told, true), *error);
        assert!(!codes.contains(&told.code), "{} is given twice", told.code);
        codes.push(told.code);
    }
}

/// AC3: what the Core says beside what is declared does not reach a client, but whether the call had an effect
/// does.
#[test]
fn an_error_that_is_not_declared_is_told_as_one_that_is() {
    let undeclared = |retry_class| ClientError {
        code: ErrorCode::from_static("storage.core_db_is_locked"),
        message_key: MessageKey::from_static("error.storage.core_db_is_locked"),
        retry_class,
    };
    for (retry_class, told) in [
        (RetryClass::Retryable, ApiError::UnexpectedReply),
        (RetryClass::NotRetryable, ApiError::UnexpectedReply),
        (RetryClass::UnknownOutcome, ApiError::OutcomeUnknown),
    ] {
        assert_eq!(ApiError::of_core(&undeclared(retry_class), true), told);
    }
    let otherwise = ClientError {
        retry_class: RetryClass::UnknownOutcome,
        ..ApiError::Busy.to_client_error()
    };
    assert_eq!(
        ApiError::of_core(&otherwise, true),
        ApiError::OutcomeUnknown
    );
}

/// A request that changes nothing has no outcome to doubt: whatever the Core says of it, a client may ask again.
#[test]
fn a_request_that_reads_is_never_of_unknown_outcome() {
    let mut of_unknown_outcome = 0;
    for error in ApiError::ALL {
        let told = ApiError::of_core(&error.to_client_error(), false);
        if *error == ApiError::Unsendable {
            // It would not fit the next time either.
            assert_eq!(told.retry_class(), RetryClass::NotRetryable);
        } else if error.retry_class() == RetryClass::UnknownOutcome {
            of_unknown_outcome += 1;
            assert_eq!(told.retry_class(), RetryClass::Retryable);
        } else {
            assert_eq!(told, *error);
        }
    }
    assert!(of_unknown_outcome > 0);
    assert_eq!(
        ApiError::in_doubt(false).retry_class(),
        RetryClass::Retryable
    );
    assert_eq!(
        ApiError::in_doubt(true).retry_class(),
        RetryClass::UnknownOutcome
    );
}

/// A request that a member confirms, which the client reads to show it, and what is in it.
fn step_up() -> String {
    let action = "testbed.say";
    let said = "It says something \u{e9}lse.";
    let parameters = wire::record([("text", Cbor::from(said))]);
    let request = StepUpRequest {
        id: [7; STEP_UP_ID_LEN],
        member: id(),
        action: ActionName::from_static(action),
        parameters: profile::encode(&parameters).expect("in the profile"),
    };
    let request = ByteString(encode(&request).expect("encoded"));
    format!(
        "{{ request: {} as Base64Url, action: {action:?}, text: {} }}",
        part(&request),
        part(&said.to_owned())
    )
}

/// Requests, and the bytes a device signs of each. The digests of the bodies are Python's `hashlib`'s, and those that
/// replay them make their own.
fn signed_requests() -> String {
    const NO_BODY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const WITH_BODY: &str = "b3a092a6af48807fa9482b2ee140105575daa26d5b24b3c0e60a7e2dee6683b1";
    let session = core::array::from_fn(|index| u8::try_from(index).expect("small"));
    let requests = [
        (1, "GET", "/api/v1/session", "", NO_BODY),
        (
            u64::MAX,
            "POST",
            "/api/v1/a?b=%C3%A9",
            "{\"a\":\"\u{e9}\"}",
            WITH_BODY,
        ),
    ];
    let lines = requests.map(|(counter, method, path, body, hash)| {
        let hash = sha256_hex(hash);
        let bytes = request_bytes(&session, counter, method.as_bytes(), path.as_bytes(), &hash);
        format!(
            "  {{ session: {}, counter: {counter}n, method: {method:?}, path: {path:?}, body: {}, bytes: {} }},\n",
            part(&ByteString(session.to_vec())),
            part(&body.to_owned()),
            part(&ByteString(bytes))
        )
    });
    lines.concat()
}

/// The same of the opening of a session, and of the registration of a device.
fn signed_openings() -> String {
    let (nonce, key, context) = ([9; 32], [4; 65], "context");
    format!(
        "{{\n  device: {},\n  nonce: {},\n  opening: {},\n  context: {context:?},\n  key: {},\n  possession: {},\n}}",
        part(&id()),
        part(&ByteString(nonce.to_vec())),
        part(&ByteString(session_bytes(id(), &nonce))),
        part(&ByteString(key.to_vec())),
        part(&ByteString(possession_bytes(context.as_bytes(), &key)))
    )
}

/// Pairing codes as a person types them, with their digits and those that are sent, a key and the number of it.
fn pairings() -> String {
    use aws_lc_rs::hmac::{HMAC_SHA256, Key, sign};

    let codes = [
        ("012-3456-7890", [4; 65]),
        (" 012 34567890 ", [5; 65]),
        ("999-9999-9999", [4; 65]),
        ("000-0000-0000", [0; 65]),
    ];
    let lines = codes.map(|(typed, key)| {
        let code = PairingCode::from_text(typed).expect("a code");
        let under = Key::new(HMAC_SHA256, code.digits());
        let mac = sign(&under, &number_bytes(&key));
        let number = PairingNumber::of(mac.as_ref().try_into().expect("its length"));
        format!(
            "  {{ typed: {typed:?}, digits: {:?}, sent: {:?}, key: {}, number: {:?} }},\n",
            str::from_utf8(code.digits()).expect("digits"),
            str::from_utf8(code.sent().digits()).expect("digits"),
            part(&ByteString(key.to_vec())),
            number.to_text()
        )
    });
    lines.concat()
}

/// The vectors in TypeScript: values the compiler checks against the printed types, and their JSON.
fn samples() -> String {
    let mut declarations = Declarations::default();
    declarations.of(&Sample::SHAPE);
    let tables = typescript::tables(SAMPLE_ROUTES, &mut declarations);
    let call = Call {
        call_id: call_id(),
        body: Nested { flag: true },
    };
    let text = |text: &str| part(&text.to_owned());
    let list = |items: Vec<String>| {
        let lines: Vec<String> = items.iter().map(|item| format!("  {item},\n")).collect();
        lines.concat()
    };
    let accepted = accepted();
    let json: Vec<String> = accepted
        .iter()
        .map(|sample| to_json(sample).as_str().to_owned())
        .collect();
    let refused = refused()
        .into_iter()
        .map(|(what, json)| format!("[{}, {}]", text(what), text(&json)));
    let times = accepted
        .iter()
        .map(|sample| format!("[{}, {}]", part(&sample.at), sample.at.as_millis()));
    let integers = [
        0,
        1,
        MAX_SAFE_INTEGER.unsigned_abs(),
        MAX_SAFE_INTEGER.unsigned_abs() + 2,
        u64::MAX,
    ];
    let integers = integers.map(|number| format!("[{number}n, {}]", part(&number)));
    let bytes = accepted
        .iter()
        .map(|sample| format!("[{:?}, {}]", sample.bytes.0, part(&sample.bytes)));
    let ill_typed: Vec<String> = ILL_TYPED
        .iter()
        .map(|(what, value)| format!("  // @ts-expect-error: {what}\n  {value},\n"))
        .collect();
    let texts = |texts: &[&str]| list(texts.iter().map(|item| text(item)).collect());
    format!(
        "{HEADER}\nimport type {{\n  Base64Url,\n  CallId,\n  Id,\n  Timestamp,\n  Uint16,\n  Uint64,\n}} from \"../src/api/client-api.generated.ts\";\n{}{tables}\n\
         /** `T`, whose forms may be any text: what is checked of a literal here is all but these. */\n\
         type Plain<T> = T extends Base64Url | CallId | Id | Timestamp | Uint64\n  ? string\n  : T extends object\n    ? {{ [Key in keyof T]: Plain<T[Key]> }}\n    : T;\n\n\
         export const accepted: ReadonlyArray<Plain<Sample>> = [\n{}];\n\n\
         /** The JSON the Core reads and writes for each of them. */\nexport const acceptedJson: ReadonlyArray<string> = [\n{}];\n\n\
         /** JSON the Core refuses, by what is wrong with it. */\nexport const refusedJson: ReadonlyArray<readonly [string, string]> = [\n{}];\n\n\
         const plain: Plain<Sample> = {};\nconst sample = plain as Sample;\n\n\
         /** Values that are not of the type: the compiler refuses each. */\nexport const illTyped: ReadonlyArray<Sample> = [\n{}];\n\n\
         export const change: Plain<Calls[\"change\"]> = {};\n\n\
         /** What a route that changes something is not sent. */\nexport const notCalls: ReadonlyArray<Calls[\"change\"]> = [\n\
           // @ts-expect-error: a body without a call id\n  {{ body: {{ flag: true }} }},\n\
           // @ts-expect-error: a body alone\n  {{ flag: true }},\n];\n\n\
         export const ids: ReadonlyArray<string> = [\n{}];\n\n\
         export const notIds: ReadonlyArray<string> = [\n{}];\n\n\
         export const notInstants: ReadonlyArray<string> = [\n{}];\n\n\
         export const instants: ReadonlyArray<readonly [string, number]> = [\n{}];\n\n\
         export const integers: ReadonlyArray<readonly [bigint, string]> = [\n{}];\n\n\
         export const notUint64: ReadonlyArray<string> = [\n{}];\n\n\
         export const byteStrings: ReadonlyArray<readonly [ReadonlyArray<number>, string]> = [\n{}];\n\n\
         export const notBase64Url: ReadonlyArray<string> = [\n{}];\n\n\
         /** What a member confirms, as the Core encodes it, and what it says. */\nexport const stepUp = {};\n\n\
         /** Requests of a session, and the bytes that the Core has their device sign. */\nexport const signedRequests = [\n{}] as const;\n\n\
         /** The same of the opening of a session, and of the registration of a device. */\nexport const signedOpenings = {} as const;\n\n\
         /** Pairing codes as they are typed, and the number that the Core has for a key in the pairing of each. */\nexport const pairings = [\n{}] as const;\n\n\
         export const notPairingCodes: ReadonlyArray<string> = [\n{}];\n",
        declarations.into_text(),
        list(json.clone()),
        list(json.iter().map(|json| text(json)).collect()),
        list(refused.collect()),
        json[0],
        ill_typed.concat(),
        to_json(&call).as_str(),
        texts(&[&id().to_string()]),
        texts(NOT_IDS),
        texts(NOT_TIMES),
        list(times.collect()),
        list(integers.to_vec()),
        texts(NOT_UINT64),
        list(bytes.collect()),
        texts(NOT_BASE64URL),
        step_up(),
        signed_requests(),
        signed_openings(),
        pairings(),
        texts(NOT_PAIRING_CODES),
    )
}

/// AC1 and AC2: the files of `web/` are, byte for byte, what this crate prints. It needs no Node and no
/// network, so every run of the workspace tests is the check.
#[test]
fn the_generated_files_are_current() {
    let web = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web");
    let is_written = std::env::var_os("VILICUS_WRITE_GENERATED").is_some_and(|value| value == "1");
    for (name, printed) in [
        (
            "src/api/client-api.generated.ts",
            typescript::module(ROUTES),
        ),
        (
            "src/api/external-content.generated.ts",
            typescript::external_content(),
        ),
        ("test/samples.generated.ts", samples()),
    ] {
        let path = web.join(name);
        if is_written {
            fs::write(&path, &printed).expect("written");
        }
        let committed = fs::read(&path).unwrap_or_default();
        assert!(
            committed == printed.as_bytes(),
            "web/{name} is not what vilicus-proto prints: write it again as its first lines say"
        );
    }
}
