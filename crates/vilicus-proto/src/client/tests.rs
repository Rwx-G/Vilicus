//! Story 7.2: the forms of the JSON, tested here and in `web/test/` with the same vectors, and the files of
//! `web/` that are printed from this crate.

use std::fs;
use std::path::Path;

use vilicus_types::{
    ClientError, ClientFacingError, ErrorCode, Id, MessageKey, RetryClass, UtcMillis,
};

use super::json::{MAX_SAFE_INTEGER, base64url, bytes};
use super::typescript::{self, Declarations, HEADER};
use super::*;
use crate::frame::SocketKind;
use crate::wire::{ByteString, DecodeError, decode, encode};

client_type! {
    /// A record with a field of each form.
    Sample {
        /// A truth value.
        flag: bool,
        /// An integer a number holds.
        small: u16,
        /// One it does not.
        large: u64,
        /// Text.
        text: String,
        /// An id.
        id: Id,
        /// An instant.
        at: UtcMillis,
        /// Bytes.
        bytes: ByteString,
        /// A closed set.
        class: RetryClass,
        /// Choices, in a list.
        choices: Vec<Choice>,
        /// A record that may be absent.
        nested: Option<Nested>,
        /// Text that may be absent.
        note: Option<String>,
    }
}

client_type! {
    /// A choice
    /// of three.
    Choice [
        /// It carries nothing.
        Nothing => "nothing",
        /// It carries an id.
        One(Id) => "one",
        /// It carries a list.
        Many(Vec<u64>) => "many",
    ]
}

client_type! {
    /// A record in a record.
    Nested {
        /// A truth value.
        flag: bool,
    }
}

fn id() -> Id {
    Id::parse("017f22e2-79b0-7cc3-98c4-dc0c0c07398f").expect("an id")
}

/// Values whose JSON is replayed in JavaScript: each form at its ends, and with what it may leave out.
fn accepted() -> Vec<Sample> {
    let least = Sample {
        flag: false,
        small: 0,
        large: 0,
        text: String::new(),
        id: id(),
        at: UtcMillis::MIN,
        bytes: ByteString(Vec::new()),
        class: RetryClass::Retryable,
        choices: Vec::new(),
        nested: None,
        note: None,
    };
    let most = Sample {
        flag: true,
        small: u16::MAX,
        large: u64::MAX,
        text: "\u{e9}\u{1f3e0} \"\\/\u{8}\t\n\u{c}\r\u{1}\u{1f}\u{7f}\u{2028}</script>".to_owned(),
        at: UtcMillis::MAX,
        bytes: ByteString((0..=255).collect()),
        class: RetryClass::UnknownOutcome,
        choices: vec![
            Choice::Nothing,
            Choice::One(id()),
            Choice::Many(Vec::new()),
            Choice::Many(vec![0, MAX_SAFE_INTEGER.unsigned_abs() + 2, u64::MAX]),
        ],
        nested: Some(Nested { flag: true }),
        note: Some(String::new()),
        ..least.clone()
    };
    let between = Sample {
        at: UtcMillis::from_millis(1_798_106_400_007).expect("in range"),
        bytes: ByteString(vec![0xfb, 0xff]),
        class: RetryClass::NotRetryable,
        ..least.clone()
    };
    vec![least, most, between]
}

/// `accepted()[0]` as JSON, with `from` replaced by `to`.
fn altered(from: &str, to: &str) -> String {
    let json = to_json(&accepted()[0]).as_str().to_owned();
    assert_eq!(json.matches(from).count(), 1, "{from} in {json}");
    json.replacen(from, to, 1)
}

/// JSON that is refused, by what is wrong with it.
fn refused() -> Vec<(&'static str, String)> {
    let choice = |choice: &str| altered("\"choices\":[]", &format!("\"choices\":[{choice}]"));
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
                "\"choices\":[]",
                "\"choices\":[],\"nested\":{\"flag\":true,\"extra\":1}",
            ),
        ),
        ("a field in another case", altered("\"flag\"", "\"Flag\"")),
        ("a field that is missing", altered("\"flag\":false,", "")),
        (
            "null for a field that may be absent",
            altered("\"choices\":[]", "\"choices\":[],\"note\":null"),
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
        "{ ...sample, choices: [\"nothing\"] }",
    ),
    (
        "a choice without its value",
        "{ ...sample, choices: [{ kind: \"one\" }] }",
    ),
    (
        "a choice with a value too many",
        "{ ...sample, choices: [{ kind: \"nothing\", value: true }] }",
    ),
    ("a field that is missing", "{ flag: true }"),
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
        choices: vec![Choice::Nothing, Choice::Many(vec![7])],
        nested: Some(Nested { flag: true }),
        large: 1 << 60,
        ..accepted().remove(2)
    };
    assert_eq!(
        to_json(&sample).as_str(),
        "{\"flag\":false,\"small\":0,\"large\":\"1152921504606846976\",\"text\":\"\",\
         \"id\":\"017f22e2-79b0-7cc3-98c4-dc0c0c07398f\",\"at\":\"2026-12-24T10:00:00.007Z\",\
         \"bytes\":\"-_8\",\"class\":\"not_retryable\",\
         \"choices\":[{\"kind\":\"nothing\"},{\"kind\":\"many\",\"value\":[\"7\"]}],\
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
    let read = |number: i64| from_json::<u16>(number.to_string().as_bytes()).expect_err("refused");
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
        JsonRefused::Type(DecodeError::UnknownField {
            type_name: "InstanceState",
            field: "extra".to_owned()
        })
    );
    assert_eq!(
        refused("{\n\"bootstrap_complete\":null}").to_string(),
        "refused JSON at line 2, column 25"
    );
}

/// The largest text the frame to the Core could hold does not become more memory than its frame would.
#[test]
fn more_values_than_a_frame_holds_are_refused() {
    let list = |count: usize| format!("[{}\"1\"]", "\"1\",".repeat(count - 1));
    let most = SocketKind::Control.max_items() - 1;
    let read = from_json::<Vec<u64>>(list(most).as_bytes()).expect("read");
    assert_eq!(read.len(), most);
    assert!(encode(&read).is_ok_and(|bytes| {
        crate::wire::decode_with_max_items::<Vec<u64>>(&bytes, SocketKind::Control.max_items())
            .is_ok()
    }));
    let one_more = from_json::<Vec<u64>>(list(most + 1).as_bytes());
    assert!(matches!(one_more, Err(JsonRefused::Json { .. })));
    // A field is counted with its name: three values for each of these records.
    let records = SocketKind::Control.max_items() / 3 + 1;
    let record = to_json(&Nested { flag: true });
    let many = format!("[{}]", vec![record.as_str(); records].join(","));
    assert!(from_json::<Vec<Nested>>(many.as_bytes()).is_err());
    let deep = "[".repeat(100_000);
    assert!(from_json::<Vec<u64>>(deep.as_bytes()).is_err());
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
        assert_eq!(ApiError::of_core(&told), *error);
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
        assert_eq!(ApiError::of_core(&undeclared(retry_class)), told);
    }
    let otherwise = ClientError {
        retry_class: RetryClass::UnknownOutcome,
        ..ApiError::Busy.to_client_error()
    };
    assert_eq!(ApiError::of_core(&otherwise), ApiError::OutcomeUnknown);
}

/// The vectors in TypeScript: values the compiler checks against the printed types, and their JSON.
fn samples() -> String {
    let mut declarations = Declarations::default();
    declarations.of(&<Sample as shape::Shaped>::SHAPE);
    let text = |text: &str| to_json(&text.to_owned()).as_str().to_owned();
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
    let times = accepted.iter().map(|sample| {
        let at = to_json(&sample.at);
        format!("[{}, {}]", at.as_str(), sample.at.as_millis())
    });
    let integers = [
        0,
        1,
        MAX_SAFE_INTEGER.unsigned_abs(),
        MAX_SAFE_INTEGER.unsigned_abs() + 2,
        u64::MAX,
    ];
    let integers = integers.map(|number| format!("[{number}n, {}]", to_json(&number).as_str()));
    let bytes = accepted.iter().map(|sample| {
        format!(
            "[{:?}, {}]",
            sample.bytes.0,
            to_json(&sample.bytes).as_str()
        )
    });
    let ill_typed: Vec<String> = ILL_TYPED
        .iter()
        .map(|(what, value)| format!("  // @ts-expect-error: {what}\n  {value},\n"))
        .collect();
    let texts = |texts: &[&str]| list(texts.iter().map(|item| text(item)).collect());
    format!(
        "{HEADER}\nimport type {{ Base64Url, Id, Timestamp, Uint64 }} from \"../src/api/client-api.generated.ts\";\n{}\n\
         export const accepted: ReadonlyArray<Sample> = [\n{}];\n\n\
         /** The JSON the Core reads and writes for each of them. */\nexport const acceptedJson: ReadonlyArray<string> = [\n{}];\n\n\
         /** JSON the Core refuses, by what is wrong with it. */\nexport const refusedJson: ReadonlyArray<readonly [string, string]> = [\n{}];\n\n\
         const sample: Sample = {};\n\n\
         /** Values that are not of the type: the compiler refuses each. */\nexport const illTyped: ReadonlyArray<Sample> = [\n{}];\n\n\
         export const instants: ReadonlyArray<readonly [Timestamp, number]> = [\n{}];\n\n\
         export const integers: ReadonlyArray<readonly [bigint, Uint64]> = [\n{}];\n\n\
         export const notUint64: ReadonlyArray<string> = [\n{}];\n\n\
         export const byteStrings: ReadonlyArray<readonly [ReadonlyArray<number>, Base64Url]> = [\n{}];\n\n\
         export const notBase64Url: ReadonlyArray<string> = [\n{}];\n",
        declarations.into_text(),
        list(json.clone()),
        list(json.iter().map(|json| text(json)).collect()),
        list(refused.collect()),
        json[0],
        ill_typed.concat(),
        list(times.collect()),
        list(integers.to_vec()),
        texts(NOT_UINT64),
        list(bytes.collect()),
        texts(NOT_BASE64URL),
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
