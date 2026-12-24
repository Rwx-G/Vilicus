//! The TypeScript of the client API, printed from the shapes that read and write its JSON. Compiled for the
//! tests alone, which compare it with the files of `web/`: no executable has it.

use std::collections::BTreeMap;
use std::fmt::Write;

use super::shape::{Shape, Variant};
use super::{ApiError, Route};

/// What the types of every file rest on: the forms that TypeScript has no type of its own for.
const FORMS: &str = "\
/** An id: a UUIDv7 in lowercase hyphenated text. Nothing is read from it. */
export type Id = string;

/** An instant in UTC, as `Date.toISOString` writes it. */
export type Timestamp = string;

/** The decimal digits of an integer below 2^64, which a number would round: see `values.ts`. */
export type Uint64 = string;

/** Bytes in base64url without padding: see `values.ts`. */
export type Base64Url = string;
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
            Shape::Number => "number".to_owned(),
            Shape::Text => "string".to_owned(),
            Shape::Uint64 => "Uint64".to_owned(),
            Shape::Id => "Id".to_owned(),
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
                let mut text = format!("{}export interface {name} {{\n", comment("", doc));
                for field in *fields {
                    let optional = if field.is_optional { "?" } else { "" };
                    let of = self.of(field.shape);
                    text.push_str(&comment("  ", field.doc));
                    writeln!(text, "  readonly {}{optional}: {of};", field.name).expect("text");
                }
                text.push_str("}\n");
                self.add(name, text)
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
            let lines = lines.join(&format!("\n{indent} * "));
            format!("{indent}/**\n{indent} * {lines}\n{indent} */\n")
        }
    }
}

/// The first line of a generated file, and how to make it again.
pub(super) const HEADER: &str = "\
// Generated from crates/vilicus-proto/src/client by its tests, which fail when this file is not what they print.
// Never edit or format it. To write it again: VILICUS_WRITE_GENERATED=1 cargo test -p vilicus-proto generated
";

/// The module of the client API.
pub(super) fn module(routes: &[Route]) -> String {
    let mut declarations = Declarations::default();
    declarations.of(&ApiError::SHAPE);
    let mut table = String::new();
    let mut answers = String::new();
    for route in routes {
        let answer = declarations.of(route.shape);
        let doc = comment("  ", route.doc);
        let (name, method) = (route.name, route.method.as_str());
        writeln!(
            table,
            "{doc}  {name}: {{ method: {method:?}, path: {:?}, changesState: {} }},",
            route.path, route.changes_state
        )
        .expect("text");
        writeln!(answers, "{doc}  readonly {name}: {answer};").expect("text");
    }
    format!(
        "{HEADER}\n{FORMS}{}\n\
         /** Every request a client can make. */\nexport const routes = {{\n{table}}} as const;\n\n\
         /** What each of them is answered, when it is not an `ApiError`. */\nexport interface Answers {{\n{answers}}}\n",
        declarations.into_text()
    )
}
