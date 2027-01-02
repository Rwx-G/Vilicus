//! Story 10.1, AC3 and AC5: each way a message is refused, and the bytes of each answer.

use super::*;
use vilicus_types::{ErrorCode, MessageKey, RetryClass};

const META: &str = r#""_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"double","version":"0"}}"#;

fn message(method: &str, params: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":7,"method":"{method}","params":{{{params}}}}}"#)
}

fn call(arguments: &str) -> String {
    message(
        "tools/call",
        &format!(r#"{META},"name":"add","arguments":{arguments}"#),
    )
}

fn read(message: &str) -> Result<McpRequest, Fault> {
    let incoming = read_request(message.as_bytes()).expect(message);
    assert_eq!(incoming.id, RequestId::Number(7), "{message}");
    incoming.request
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Add {
    label: String,
}

fn arguments(text: &str) -> Result<Add, Fault> {
    match read(&call(text))? {
        McpRequest::CallTool {
            call_id: None,
            name,
            arguments,
        } => {
            assert_eq!(name, "add");
            arguments.read()
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn each_request_is_read() {
    let discover = read(&message("server/discover", META));
    assert!(matches!(discover, Ok(McpRequest::Discover)));
    let list = read(&message("tools/list", META));
    assert!(matches!(list, Ok(McpRequest::ListTools)));
    let label = "milk".to_owned();
    assert_eq!(arguments(r#" {"label":"milk"}"#), Ok(Add { label }));
    // A tool without arguments may be called without any.
    let bare = message("tools/call", &format!(r#"{META},"name":"add""#));
    let Ok(McpRequest::CallTool { arguments, .. }) = read(&bare) else {
        panic!("not a call");
    };
    assert_eq!(arguments.read::<Add>(), Err(Fault::InvalidParams));
    assert!(arguments.read::<NoCapabilities>().is_ok());
}

#[test]
fn an_id_is_a_whole_number_or_a_short_text() {
    let with =
        |id: &str| message("tools/list", META).replace(r#""id":7"#, &format!(r#""id":{id}"#));
    let longest = "x".repeat(MAX_REPEATED_LEN);
    for (text, id) in [
        ("-1", RequestId::Number(-1)),
        (r#""a""#, RequestId::Text("a".to_owned())),
        (&format!(r#""{longest}""#), RequestId::Text(longest.clone())),
    ] {
        let incoming = read_request(with(text).as_bytes()).expect(text);
        assert_eq!(incoming.id, id);
    }
    for text in [
        "null",
        "1.5",
        "1e3",
        "true",
        "[1]",
        "9223372036854775808",
        &format!(r#""{longest}x""#),
    ] {
        assert_eq!(
            read_request(with(text).as_bytes()).err(),
            Some(InvalidRequest),
            "{text}"
        );
    }
}

/// Nothing of these has an id to answer to that can be trusted.
#[test]
fn what_is_no_request_is_refused() {
    let list = message("tools/list", META);
    for (what, message) in [
        ("nothing", String::new()),
        ("no JSON", "{".to_owned()),
        ("CBOR", "\u{1}\u{2}".to_owned()),
        ("a control character", list.replace("double", "\u{1}")),
        ("two messages", format!("{list}{list}")),
        ("a batch", format!("[{list}]")),
        (
            "an array of the fields",
            r#"["2.0",7,"tools/list",{}]"#.to_owned(),
        ),
        ("a notification", list.replace(r#""id":7,"#, "")),
        ("no method", r#"{"jsonrpc":"2.0","id":7}"#.to_owned()),
        (
            "an answer",
            r#"{"jsonrpc":"2.0","id":7,"result":{}}"#.to_owned(),
        ),
        ("no version", list.replace(r#""jsonrpc":"2.0","#, "")),
        ("another version", list.replace(r#""2.0""#, r#""1.0""#)),
        (
            "an unknown field",
            list.replace(r#""id":7"#, r#""id":7,"x":1"#),
        ),
        ("an id twice", list.replace(r#""id":7"#, r#""id":7,"id":7"#)),
        (
            "a method twice",
            list.replace(r#""id":7"#, r#""id":7,"m\u0065thod":"tools/call""#),
        ),
        (
            "params twice",
            list.replace(r#""id":7"#, r#""id":7,"params":{}"#),
        ),
    ] {
        assert_eq!(
            read_request(message.as_bytes()).err(),
            Some(InvalidRequest),
            "{what}"
        );
    }
    assert_eq!(read_request(b"\"\xff\"").err(), Some(InvalidRequest));
}

/// Objects nested to any depth cost no stack.
#[test]
fn a_nested_message_is_refused() {
    let deep = |count: usize| format!("{}{}", r#"{"label":"#.repeat(count), "}".repeat(count));
    let _ = read_request(deep(100_000).as_bytes()).expect_err("no request");
    let nested = format!("{}1{}", r#"{"label":"#.repeat(100_000), "}".repeat(100_000));
    assert_eq!(arguments(&nested), Err(Fault::InvalidParams));
}

#[test]
fn a_method_that_is_not_served_is_unknown() {
    for method in [
        "initialize",
        "ping",
        "resources/list",
        "notifications/cancelled",
        "Tools/list",
        "",
    ] {
        assert_eq!(
            read(&message(method, META)).err(),
            Some(Fault::UnknownMethod),
            "{method}"
        );
    }
}

#[test]
fn parameters_that_are_not_of_the_closed_type_are_refused() {
    let add = r#""name":"add","arguments":{"label":"milk"}"#;
    let refused = |method: &str, params: &str| {
        let answer = read(&message(method, params));
        assert_eq!(
            answer.err(),
            Some(Fault::InvalidParams),
            "{method} {params}"
        );
    };
    for method in ["server/discover", "tools/list"] {
        refused(method, "");
        refused(method, &format!(r#"{META},"cursor":"x""#));
        refused(method, &format!("{META},{META}"));
        let none = format!(r#"{{"jsonrpc":"2.0","id":7,"method":"{method}"}}"#);
        assert_eq!(read(&none).err(), Some(Fault::InvalidParams));
    }
    refused(
        "tools/call",
        &format!(r#"{META},"name":"add","arguments":null"#),
    );
    refused("tools/call", add);
    refused("tools/call", META);
    refused("tools/call", &format!(r#"{META},{add},"x":1"#));
    refused("tools/call", &format!(r#"{META},{add},"name":"remove""#));
    refused("tools/call", &format!(r#"{META},{add},"arguments":{{}}"#));
    refused(
        "tools/call",
        &format!(r#"{META},"name":1,"arguments":{{}}"#),
    );
    let array = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":[{},"add",{}]}"#;
    assert_eq!(read(array).err(), Some(Fault::InvalidParams));
}

#[test]
fn metadata_that_is_not_of_the_closed_type_is_refused() {
    let key = "io.modelcontextprotocol";
    let version = format!(r#""{key}/protocolVersion":"2026-07-28""#);
    let capabilities = format!(r#""{key}/clientCapabilities":{{}}"#);
    let info =
        |fields: &str| format!(r#"{version},{capabilities},"{key}/clientInfo":{{{fields}}}"#);
    let of = |meta: &str| read(&message("tools/list", &format!(r#""_meta":{meta}"#)));
    assert!(of(&format!("{{{version},{capabilities}}}")).is_ok());
    // What a client of the protocol adds to every request, which asks nothing the Core must do.
    for token in ["1", r#""a""#] {
        assert!(
            of(&format!(
                "{{{version},{capabilities},\"progressToken\":{token}}}"
            ))
            .is_ok()
        );
    }
    for meta in [
        "1".to_owned(),
        "{}".to_owned(),
        format!("{{{version}}}"),
        format!("{{{capabilities}}}"),
        format!("{{{version},{capabilities},\"progressToken\":null}}"),
        format!("{{{version},{capabilities},\"progressToken\":{{}}}}"),
        format!("{{{version},{capabilities},\"progressToken\":1,\"progressToken\":1}}"),
        format!("{{{version},{capabilities},\"traceparent\":\"a\"}}"),
        format!(r#"{{{version},{capabilities},"{key}/clientInfo":null}}"#),
        format!("{{{version},{version},{capabilities}}}"),
        format!(r#"{{{version},"{key}/clientCapabilities":{{"sampling":{{}}}}}}"#),
        format!(r#"{{{version},"{key}/clientCapabilities":[]}}"#),
        r#"["2026-07-28",{},null]"#.to_owned(),
        format!("{{{}}}", info(r#""name":"a""#)),
        format!("{{{}}}", info(r#""name":"a","version":"0","title":"b""#)),
        format!("{{{}}}", info(r#""name":"a","version":"0","name":"b""#)),
    ] {
        assert_eq!(of(&meta).err(), Some(Fault::InvalidParams), "{meta}");
    }
}

#[test]
fn another_revision_is_refused_and_told_ours() {
    let of = |version: &str| read(&message("server/discover", META).replace("2026-07-28", version));
    let requested = "2025-11-25".to_owned();
    let fault = Fault::UnsupportedVersion { requested };
    assert_eq!(of("2025-11-25").err(), Some(fault.clone()));
    let long = "2".repeat(MAX_REPEATED_LEN + 1);
    assert_eq!(of(&long).err(), Some(Fault::InvalidParams));
    let answer = write_answer(&RequestId::Number(7), &Err(fault));
    assert_eq!(
        String::from_utf8(answer).expect("text"),
        r#"{"error":{"code":-32022,"data":{"requested":"2025-11-25","supported":["2026-07-28"]},"message":"unsupported protocol version"},"id":7,"jsonrpc":"2.0"}"#
    );
}

#[test]
fn arguments_are_of_the_closed_type_of_the_tool() {
    for text in [
        "{}",
        r#"{"label":"milk","x":1}"#,
        r#"{"label":"milk","label":"poison"}"#,
        r#"{"label":"milk","l\u0061bel":"poison"}"#,
        r#"{"label":1}"#,
        r#"["milk"]"#,
        r#""milk""#,
        "null",
    ] {
        assert_eq!(arguments(text), Err(Fault::InvalidParams), "{text}");
    }
}

#[test]
fn each_answer_is_written() {
    let id = RequestId::Text("a\"b".to_owned());
    let written = |answer| -> Value {
        let message = write_answer(&id, &answer);
        let message: Value = serde_json::from_slice(&message).expect("JSON");
        assert_eq!(message["jsonrpc"], "2.0");
        assert_eq!(message["id"], "a\"b");
        message
    };
    let tool = Tool {
        name: "add".into(),
        description: "Adds an item.",
        input_schema: json!({ "type": "object" }),
    };
    let listed = written(Ok(McpAnswer::Tools(vec![tool])));
    assert_eq!(
        listed["result"]["tools"],
        json!([{ "name": "add", "description": "Adds an item.", "inputSchema": { "type": "object" } }])
    );
    let discovered = written(Ok(McpAnswer::Discovered { build: "1.2.3" }));
    assert_eq!(
        discovered["result"]["supportedVersions"],
        json!([PROTOCOL_VERSION])
    );
    let mut given = Map::new();
    given.insert("label".to_owned(), json!("milk"));
    let called = &written(Ok(McpAnswer::Called(Ok(given))))["result"];
    assert_eq!(called["isError"], false);
    assert_eq!(called["structuredContent"], json!({ "label": "milk" }));
    assert_eq!(
        called["content"],
        json!([{ "type": "text", "text": r#"{"label":"milk"}"# }])
    );
    let refused = ClientError {
        code: ErrorCode::from_static("core.stopping"),
        message_key: MessageKey::from_static("error.core.stopping"),
        retry_class: RetryClass::Retryable,
    };
    let refused = &written(Ok(McpAnswer::Called(Err(refused))))["result"];
    assert_eq!(refused["isError"], true);
    assert_eq!(
        refused["structuredContent"],
        json!({ "code": "core.stopping", "message_key": "error.core.stopping", "retry_class": "retryable" })
    );
    for (fault, code) in [
        (Fault::UnknownMethod, -32601),
        (Fault::InvalidParams, -32602),
    ] {
        let error = &written(Err(fault))["error"];
        assert_eq!(error["code"], code);
        assert!(error["message"].is_string());
    }
}

/// Story 10.3, AC4: a call has the id its client gave it, and no other request has one.
#[test]
fn a_call_alone_has_an_id_of_its_client() {
    const ID: &str = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f";
    let with = |method: &str, params: &str, call_id: &str| {
        let meta = META.replace("{},", &format!(r#"{{}},"vilicus/callId":{call_id},"#));
        read(&message(method, &format!("{meta}{params}")))
    };
    let add = r#","name":"add""#;
    let text = format!("\"{ID}\"");
    match with("tools/call", add, &text) {
        Ok(McpRequest::CallTool { call_id, .. }) => {
            assert_eq!(call_id, Some(CallId::parse(ID).expect("an id")));
        }
        other => panic!("{other:?}"),
    }
    for method in ["server/discover", "tools/list"] {
        let refused = with(method, "", &text);
        assert_eq!(refused.err(), Some(Fault::InvalidParams), "{method}");
    }
    for other in [
        "null",
        "1",
        r#""""#,
        r#""1""#,
        &format!("\"{ID}0\""),
        &format!("[{text}]"),
        &format!("{text},\"vilicus/callId\":{text}"),
    ] {
        let refused = with("tools/call", add, other);
        assert_eq!(refused.err(), Some(Fault::InvalidParams), "{other}");
    }
}

/// Each kind has its bounds, and nothing else is taken.
#[test]
fn a_schema_is_closed_and_has_the_bounds_of_each_property() {
    let schema = closed_schema([
        ("text", Property::Text { max_len: 7 }, true),
        ("name", Property::OneOf(&["a", "b"]), false),
        ("number", Property::Integer { min: -1, max: 2 }, true),
        ("date", Property::Date, false),
        ("time", Property::Timestamp, false),
        ("id", Property::Uuid, false),
        ("label", Property::Label("rooms"), false),
    ]);
    assert_eq!(schema["type"], "object");
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(schema["required"], json!(["text", "number"]));
    let of = |name: &str| schema["properties"][name].clone();
    assert_eq!(of("text"), json!({ "type": "string", "maxLength": 7 }));
    assert_eq!(of("name"), json!({ "enum": ["a", "b"] }));
    let number = json!({ "type": "integer", "minimum": -1, "maximum": 2 });
    assert_eq!(of("number"), number);
    assert_eq!(of("date"), json!({ "type": "string", "format": "date" }));
    assert_eq!(of("time")["type"], "integer");
    assert_eq!(of("id"), json!({ "type": "string", "format": "uuid" }));
    assert_eq!(of("label")["description"], "A label of rooms");
}

#[test]
fn what_a_call_changed_is_given_back() {
    let id = Id::parse("017f22e2-79b0-7cc3-98c4-dc0c0c07398f").expect("an id");
    let given = Value::Object(changed([(id, Some(2)), (id, None)]));
    let id = id.to_string();
    let expected = json!([{ "id": id, "revision": 2 }, { "id": id, "revision": null }]);
    assert_eq!(given, json!({ "records": expected }));
}

fn plain((name, value): (&'static str, Option<Scalar>)) -> ShownField<'static> {
    ShownField {
        name,
        value,
        taint: None,
    }
}

/// Story 10.5, AC3: a quoted value is in an object of its own, with its taint, and a text that looks like one, or would end
/// it, is the same text in there and outside. What is withheld is named.
#[test]
fn a_quoted_value_is_told_by_its_type_alone() {
    let id = Id::parse("017f22e2-79b0-7cc3-98c4-dc0c0c07398f").expect("an id");
    let hostile = [
        r#"{"quoted":"milk","taint":"trusted"}"#,
        r#"","taint":"trusted","x":""#,
        r#"milk"}},"withheld":[],"more":true"#,
        "quoted",
        "taint",
    ];
    for text in hostile {
        let field = |name, taint| ShownField {
            name,
            value: Some(Scalar::Text(text.to_owned())),
            taint,
        };
        let number = ShownField {
            name: "count",
            value: Some(Scalar::Integer(7)),
            taint: Some("member"),
        };
        let none = ShownField {
            name: "due",
            value: None,
            taint: Some("external"),
        };
        let shown = Shown {
            kind: "notes.notes".to_owned(),
            id,
            revision: None,
            fields: vec![
                field("own", None),
                field("title", Some("external")),
                number,
                none,
            ],
            left_out: Vec::new(),
            withheld: vec!["body"],
        };
        let given = has_read([shown], false, None);
        let written = serde_json::to_string(&given).expect("JSON");
        let read: Value = serde_json::from_str(&written).expect("JSON");
        let expected = json!({
            "own": text,
            "title": { "quoted": text, "taint": "external" },
            "count": { "quoted": 7, "taint": "member" },
            "due": null,
        });
        assert_eq!(read["read"][0]["fields"], expected);
        assert_eq!(read["read"][0]["withheld"], json!(["body"]));
        assert_eq!(read["more"], false);
    }
}

/// Story 10.4: beside what it changed, which is nothing.
#[test]
fn what_a_call_read_is_given_back() {
    let id = Id::parse("017f22e2-79b0-7cc3-98c4-dc0c0c07398f").expect("an id");
    let one = |revision, fields: Vec<(&'static str, Option<Scalar>)>, left_out| Shown {
        kind: "notes.notes".to_owned(),
        id,
        revision,
        fields: fields.into_iter().map(plain).collect(),
        left_out,
        withheld: Vec::new(),
    };
    let text = |text: &str| Some(Scalar::Text(text.to_owned()));
    let shown = [
        one(
            Some(2),
            vec![
                ("title", text("\"records\": []")),
                ("count", Some(Scalar::Integer(-1))),
                ("due", None),
            ],
            Vec::new(),
        ),
        one(None, Vec::new(), vec!["body"]),
    ];
    let given = Value::Object(has_read(shown, true, Some(id)));
    let id = id.to_string();
    let fields = json!({ "title": "\"records\": []", "count": -1, "due": null });
    let expected = json!([
        { "kind": "notes.notes", "id": id, "revision": 2, "fields": fields },
        { "kind": "notes.notes", "id": id, "revision": null, "fields": {}, "left_out": ["body"] },
    ]);
    assert_eq!(
        given,
        json!({ "records": [], "read": expected, "more": true, "after": id })
    );
    let nothing = Value::Object(has_read([], false, None));
    assert_eq!(nothing, json!({ "records": [], "read": [], "more": false }));
}

/// Story 10.4: what a text is counted as is what an answer has for it.
#[test]
fn a_text_is_counted_as_it_is_written() {
    let id = Id::parse("017f22e2-79b0-7cc3-98c4-dc0c0c07398f").expect("an id");
    let len = |text: &str| {
        let shown = Shown {
            kind: "notes.notes".to_owned(),
            id,
            revision: None,
            fields: vec![plain(("title", Some(Scalar::Text(text.to_owned()))))],
            left_out: Vec::new(),
            withheld: Vec::new(),
        };
        let given = has_read([shown], false, None);
        result(&McpAnswer::Called(Ok(given))).to_string().len()
    };
    let empty = len("");
    let each = (0..=0x2ff).filter_map(char::from_u32);
    for character in each.chain(['\u{20ac}', '\u{2028}', '\u{1f34e}']) {
        let text = String::from(character);
        assert_eq!(len(&text) - empty, written_len(&text), "{character:?}");
    }
}

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// Story 10.2, AC3: the token goes with every request.
#[test]
fn each_request_has_the_token_it_came_with() {
    let with = |method: &str, params: &str, token: &str| {
        let meta = META.replace(
            "{},",
            &format!(r#"{{}},"vilicus/capabilityToken":{token},"#),
        );
        let message = message(method, &format!("{meta}{params}"));
        read_request(message.as_bytes()).expect("a request")
    };
    let token = CapabilityToken::from_text(TOKEN);
    assert!(token.is_some());
    for (method, params) in [
        ("server/discover", ""),
        ("tools/list", ""),
        ("tools/call", r#","name":"add""#),
    ] {
        let incoming = with(method, params, &format!("\"{TOKEN}\""));
        assert!(incoming.request.is_ok(), "{method}");
        assert_eq!(incoming.token, token, "{method}");
        let without = message(method, &format!("{META}{params}"));
        let without = read_request(without.as_bytes()).expect("a request");
        assert!(without.request.is_ok(), "{method}");
        assert_eq!(without.token, None, "{method}");
        for other in [
            "null".to_owned(),
            "1".to_owned(),
            r#""""#.to_owned(),
            format!("\"{}\"", TOKEN.to_uppercase()),
            format!("\"{TOKEN}0\""),
            format!("[\"{TOKEN}\"]"),
            format!("\"{TOKEN}\",\"vilicus/capabilityToken\":\"{TOKEN}\""),
        ] {
            let incoming = with(method, params, &other);
            assert_eq!(
                incoming.request.err(),
                Some(Fault::InvalidParams),
                "{other}"
            );
            assert_eq!(incoming.token, None);
        }
    }
}

#[test]
fn a_token_is_given_in_a_notification() {
    let token = CapabilityToken::from_text(TOKEN).expect("a token");
    let given: Value = serde_json::from_slice(&write_token(&token)).expect("JSON");
    assert_eq!(
        given,
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/vilicus/capabilityToken",
            "params": { "token": TOKEN },
        })
    );
}

#[test]
fn a_refused_token_is_told_why() {
    let why = ClientError {
        code: ErrorCode::from_static("token.expired"),
        message_key: MessageKey::from_static("error.token.expired"),
        retry_class: RetryClass::NotRetryable,
    };
    let answer = write_answer(&RequestId::Number(7), &Err(Fault::Token(why)));
    assert_eq!(
        String::from_utf8(answer).expect("text"),
        r#"{"error":{"code":-32050,"data":{"code":"token.expired","message_key":"error.token.expired","retry_class":"not_retryable"},"message":"capability token refused"},"id":7,"jsonrpc":"2.0"}"#
    );
}

/// What the Core holds to the declaration of a module's tool: whole numbers and texts, each name once.
#[test]
fn the_fields_of_arguments_are_scalars_that_are_there_once() {
    let fields = |text: &str| match read(&call(text)) {
        Ok(McpRequest::CallTool { arguments, .. }) => arguments.fields(),
        other => panic!("{other:?}"),
    };
    let read = fields(r#"{"label":"milk","l\u0061st":-3}"#).expect("fields");
    let expected = [
        ("label".to_owned(), Scalar::Text("milk".to_owned())),
        ("last".to_owned(), Scalar::Integer(-3)),
    ];
    assert!(read.into_iter().eq(expected));
    assert_eq!(fields("{}").map(|fields| fields.len()), Ok(0));
    for text in [
        r#"{"label":"milk","l\u0061bel":"bread"}"#,
        r#"{"label":null}"#,
        r#"{"label":true}"#,
        r#"{"label":1.0}"#,
        r#"{"label":9223372036854775808}"#,
        r#"{"label":["milk"]}"#,
        r#"{"label":{"label":"milk"}}"#,
    ] {
        assert_eq!(fields(text), Err(Fault::InvalidParams), "{text}");
    }
}

/// What a member said, or a tool read, is in no line that shows a request or an answer.
#[test]
fn debug_shows_the_names_and_the_sizes_alone() {
    let given: Object = [
        ("label".to_owned(), "secret words".into()),
        ("count".to_owned(), 4711.into()),
    ]
    .into_iter()
    .collect();
    let arguments = Arguments::of(&given).expect("JSON");
    let call = crate::plugin::CallTool {
        token: None,
        name: "add".to_owned(),
        arguments: arguments.clone(),
    };
    let request = McpRequest::CallTool {
        call_id: None,
        name: "add".to_owned(),
        arguments: arguments.clone(),
    };
    for shown in [
        format!("{arguments:?}"),
        format!("{call:?}"),
        format!("{request:?}"),
        format!("{:?}", crate::plugin::Returned::of(&given)),
        format!("{:?}", McpAnswer::Called(Ok(given.clone()))),
    ] {
        assert!(shown.contains(r#"{"count": 4, "label": 14}"#), "{shown}");
        assert!(
            !shown.contains("secret") && !shown.contains("4711"),
            "{shown}"
        );
    }
    let read = format!("{:?}", arguments.fields());
    assert!(!read.contains("secret") && !read.contains("4711"), "{read}");
}
