//! The TypeScript of the client API, printed from the shapes that read and write its JSON. Compiled for the
//! tests alone, which compare it with the files of `web/`: no executable has it.

use std::collections::BTreeMap;
use std::fmt::Write;

use vilicus_types::{ENROLLMENT_LIFETIME, PAIRING_CODE_LIFETIME, SESSION_IDLE};

use super::shape::{Shape, Shaped, Variant};
use super::{ApiError, BY_ITSELF, CONTENT_PATH, CONTENT_PORT, Call, InstanceState, Route};
use crate::one_time_token;
use crate::pairing::{NUMBER_DOMAIN, PAIRING_CODE_LEN, PAIRING_NUMBER_LEN, SENT_CODE_LEN};
use crate::signed::{
    COUNTER_HEADER, POSSESSION_DOMAIN, REQUEST_DOMAIN, SESSION_DOMAIN, SIGNATURE_HEADER,
};

/// What the types of every file rest on: the forms that TypeScript has no type of its own for. Each is a type of
/// its own, so one is not taken for another, nor any text for one of them.
const FORMS: &str = "\
declare const form: unique symbol;

/** Text in one form. A client gets such a value in an answer, or from a function of `values.ts`. */
type TextOf<Form extends string> = string & { readonly [form]: Form };

/** An id: a UUIDv7 in lowercase hyphenated text. Nothing is read from it. */
export type Id = TextOf<\"Id\">;

/** The id of a call: a UUID in lowercase hyphenated text. */
export type CallId = TextOf<\"CallId\">;

/** An instant in UTC, as `Date.toISOString` writes it. */
export type Timestamp = TextOf<\"Timestamp\">;

/** The decimal digits of an integer below 2^64, which a number would round. */
export type Uint64 = TextOf<\"Uint64\">;

/** Bytes in base64url without padding. */
export type Base64Url = TextOf<\"Base64Url\">;

/** An integer from 0 to 65535. TypeScript has no type for a range: the server refuses any other number. */
export type Uint16 = number;

declare const unknown: unique symbol;

/**
 * A name that a newer server has and this file does not. It is in the type so that whoever handles each known name
 * has to handle this one too: a `switch` needs its `default`, and a table of the known names is not looked up.
 */
export type Unknown = string & { readonly [unknown]: true };
";

/// The declarations of the shapes met so far, by name, in the order they were met.
#[derive(Default)]
pub(super) struct Declarations {
    text: String,
    met: BTreeMap<&'static str, String>,
}

impl Declarations {
    /// The type of `shape`, whose declarations are added.
    pub(super) fn of(&mut self, shape: &Shape) -> String {
        match shape {
            Shape::Bool => "boolean".to_owned(),
            Shape::Number => "Uint16".to_owned(),
            Shape::Text => "string".to_owned(),
            Shape::Uint64 => "Uint64".to_owned(),
            Shape::Id => "Id".to_owned(),
            Shape::CallId => "CallId".to_owned(),
            Shape::Open(names) => format!("{} | Unknown", self.of(names)),
            Shape::Body(_) => "Body".to_owned(),
            Shape::Time => "Timestamp".to_owned(),
            Shape::Bytes => "Base64Url".to_owned(),
            Shape::List(item) => format!("ReadonlyArray<{}>", self.of(item)),
            Shape::Names { name, names } => {
                let names: Vec<String> = names.iter().map(|name| format!("  | {name:?}")).collect();
                self.add(
                    name,
                    format!("export type {name} =\n{};\n", names.join("\n")),
                )
            }
            Shape::Record { name, doc, fields } => {
                let body = fields.iter().find_map(|field| match field.shape {
                    Shape::Body(body) => Some(*body),
                    _ => None,
                });
                let parameter = if body.is_some() { "<Body>" } else { "" };
                let mut text = format!(
                    "{}export interface {name}{parameter} {{\n",
                    comment("", doc)
                );
                for field in *fields {
                    let optional = if field.is_optional { "?" } else { "" };
                    let of = self.of(field.shape);
                    text.push_str(&comment("  ", field.doc));
                    writeln!(text, "  readonly {}{optional}: {of};", field.name).expect("text");
                }
                text.push_str("}\n");
                let name = self.add(name, text);
                match body {
                    Some(body) => format!("{name}<{}>", self.of(body)),
                    None => name,
                }
            }
            Shape::Choice {
                name,
                doc,
                variants,
            } => {
                let mut text = format!("{}export type {name} =", comment("", doc));
                for Variant { name, doc, payload } in *variants {
                    let value = payload
                        .first()
                        .map(|shape| format!("; readonly value: {}", self.of(shape)))
                        .unwrap_or_default();
                    write!(
                        text,
                        "\n{}  | {{ readonly kind: {name:?}{value} }}",
                        comment("  ", doc)
                    )
                    .expect("text");
                }
                text.push_str(";\n");
                self.add(name, text)
            }
        }
    }

    fn add(&mut self, name: &'static str, declaration: String) -> String {
        match self.met.get(name) {
            Some(met) => assert_eq!(*met, declaration, "two types are named {name}"),
            None => {
                self.text.push('\n');
                self.text.push_str(&declaration);
                self.met.insert(name, declaration);
            }
        }
        name.to_owned()
    }

    pub(super) fn into_text(self) -> String {
        self.text
    }
}

fn comment(indent: &str, lines: &[&str]) -> String {
    let lines: Vec<&str> = lines.iter().map(|line| line.trim()).collect();
    assert!(!lines.is_empty(), "each part has its doc comment");
    assert!(!lines.iter().any(|line| line.contains("*/")), "{lines:?}");
    match lines.as_slice() {
        [line] => format!("{indent}/** {line} */\n"),
        lines => {
            let lines: Vec<String> = lines
                .iter()
                .map(|line| format!("{indent} * {line}").trim_end().to_owned() + "\n")
                .collect();
            format!("{indent}/**\n{}{indent} */\n", lines.concat())
        }
    }
}

/// The first line of a generated file, and how to make it again.
pub(super) const HEADER: &str = "\
// Generated from crates/vilicus-proto/src/client by its tests, which fail when this file is not what they print.
// Never edit or format it. To write it again: VILICUS_WRITE_GENERATED=1 cargo test -p vilicus-proto generated
";

/// The rule for what a client does not know, which the documentation of [`crate::client`] has too.
const COMPATIBILITY: &str = include_str!("compatibility.md");

/// The module of the client API.
pub(super) fn module(routes: &[Route]) -> String {
    let mut declarations = Declarations::default();
    declarations.of(&ApiError::SHAPE);
    declarations.of(&<Call<InstanceState>>::SHAPE);
    let tables = tables(routes, &mut declarations);
    let rule: Vec<&str> = COMPATIBILITY.lines().collect();
    format!(
        "{HEADER}\n{}\n{FORMS}{}{tables}{}",
        comment("", &rule),
        declarations.into_text(),
        signing() + &by_itself() + &one_time_token() + &pairing() + &enrollment_minutes()
    )
}

/// What a client needs beside the table to sign its requests.
fn signing() -> String {
    format!(
        "\n/** How a request in a session is signed: its headers, and the domain that the signed bytes of each kind start with. */\n\
         export const signing = {{\n  counterHeader: {COUNTER_HEADER:?},\n  signatureHeader: {SIGNATURE_HEADER:?},\n  \
         requestDomain: {REQUEST_DOMAIN:?},\n  possessionDomain: {POSSESSION_DOMAIN:?},\n  \
         sessionDomain: {SESSION_DOMAIN:?},\n}} as const;\n"
    )
}

/// The one query of a request.
fn by_itself() -> String {
    format!(
        "\n/** The query of a request that the page makes by itself, and not because its member did something: it does not make the session last. It is signed with the path. */\n\
         export const byItself = {BY_ITSELF:?};\n"
    )
}

/// What a client needs to leave a text that is no one-time token unsent.
fn one_time_token() -> String {
    let len = one_time_token::TEXT_LEN;
    format!(
        "\n/** How many characters a one-time token has, without its hyphens. */\n\
         export const oneTimeTokenLength = {len};\n"
    )
}

/// What a client needs to leave a text that is no pairing code unsent, and to make the number of its key.
fn pairing() -> String {
    let minutes = PAIRING_CODE_LIFETIME.as_secs() / 60;
    format!(
        "\n/** How many digits a pairing code has, without its hyphens, how many of them are sent, and for how many minutes it is good. How many the number of a key that is to be paired has, and the domain that what it is made of starts with. */\n\
         export const pairing = {{\n  codeLength: {PAIRING_CODE_LEN},\n  sentLength: {SENT_CODE_LEN},\n  codeMinutes: {minutes},\n  numberLength: {PAIRING_NUMBER_LEN},\n  numberDomain: {NUMBER_DOMAIN:?},\n}} as const;\n"
    )
}

/// What a client says of the time there is, before an enrollment begins.
fn enrollment_minutes() -> String {
    let [idle, whole] = [SESSION_IDLE, ENROLLMENT_LIFETIME].map(|time| time.as_secs() / 60);
    format!(
        "\n/** After how many minutes an enrollment is over: without a request of whoever is enrolled, and in all. */\n\
         export const enrollmentMinutes = {{ idle: {idle}, whole: {whole} }} as const;\n"
    )
}

/// The module of the origin of external content: apart from the other, since what shows such content alone needs it.
pub(super) fn external_content() -> String {
    format!(
        "{HEADER}\n/** The origin of external content: this port on the name of the page, and what comes before `/`, an id, `/` and a ticket. */\n\
         export const externalContent = {{ port: {CONTENT_PORT}, path: {CONTENT_PATH:?} }} as const;\n"
    )
}

/// The table of `routes`, and what each is sent and answered, whose types are added to `declarations`.
pub(super) fn tables(routes: &[Route], declarations: &mut Declarations) -> String {
    let [mut table, mut calls, mut answers] = [const { String::new() }; 3];
    for route in routes {
        let answer = declarations.of(route.shape);
        let doc = comment("  ", route.doc);
        let (name, method) = (route.name, route.method.as_str());
        writeln!(
            table,
            "{doc}  {name}: {{ method: {method:?}, path: {:?}, takesId: {}, changesState: {}, inSession: {} }},",
            route.path, route.takes_id, route.changes_state, route.needs_session
        )
        .expect("text");
        if let Some(call) = route.call {
            let call = declarations.of(call);
            writeln!(calls, "{doc}  readonly {name}: {call};").expect("text");
        }
        writeln!(answers, "{doc}  readonly {name}: {answer};").expect("text");
    }
    format!(
        "\n/** Every request a client can make. The path of one that takes an id goes on with `/` and the id, and one that is in a session is signed. */\nexport const routes = {{\n{table}}} as const;\n\n\
         /** What is sent to each of those that change something. The others take no body. */\n\
         export interface Calls {{\n{calls}}}\n\n\
         /** What each of them is answered, when it is not an `ApiError`. */\n\
         export interface Answers {{\n{answers}}}\n"
    )
}
