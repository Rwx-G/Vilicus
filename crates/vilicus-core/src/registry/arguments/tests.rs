//! Story 10.2, AC8 (I40): the arguments of a tool are the ones it declares, and nothing else is read.

use vilicus_module_api::{
    Confirmation, Field, FieldKind, MatrixRow, Structured, Tier, Tool, Value,
};
use vilicus_proto::mcp::{Arguments, Fault, Object};
use vilicus_types::Id;

use super::read_arguments;

const ID: &str = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f";

const fn field(name: &'static str, kind: FieldKind, optional: bool) -> Field {
    Field {
        name,
        kind,
        optional,
    }
}

const COUNT: FieldKind = FieldKind::Structured(Structured::Integer { min: 1, max: 9 });

const TOOL: Tool = Tool {
    name: "add",
    arguments: &[
        field("label", FieldKind::FreeText { max_len: 5 }, false),
        field("count", COUNT, true),
        field("item", FieldKind::Structured(Structured::Uuid), true),
    ],
    tier: Tier::Read,
    network_effect: false,
    exception_class: None,
    confirmation: Confirmation::None,
    crosses_partitions: false,
    undo_handler: None,
    matrix_row: MatrixRow {
        section: "1",
        action: "Add",
    },
};

fn read(given: Object) -> Result<Vec<(&'static str, Value)>, Fault> {
    read_arguments(&TOOL, &Arguments::of(&given).expect("JSON"))
}

/// The object of these fields. The crate has no other use for JSON, so it names none of its types.
macro_rules! object {
    ($($name:literal: $value:expr),*) => {
        [$(($name.to_owned(), $value.into())),*].into_iter().collect::<Object>()
    };
}

#[test]
fn what_is_declared_is_read_in_the_order_of_the_declaration() {
    let id: Id = ID.parse().expect("an id");
    assert_eq!(
        read(object! {"item": ID, "count": 2, "label": "milk"}),
        Ok(vec![
            ("label", Value::Text("milk".to_owned())),
            ("count", Value::Integer(2)),
            ("item", Value::Blob(id.to_bytes().to_vec())),
        ])
    );
    assert_eq!(
        read(object! {"label": "milk"}),
        Ok(vec![("label", Value::Text("milk".to_owned()))])
    );
}

#[test]
fn everything_else_is_refused() {
    for (what, given) in [
        ("an unknown field", object! {"label": "milk", "member": "x"}),
        (
            "one in other letters",
            object! {"label": "milk", "Count": 2},
        ),
        ("a missing one", object! {"count": 2}),
        ("a null", object! {"label": "milk", "count": None::<String>}),
        (
            "a text for a number",
            object! {"label": "milk", "count": "2"},
        ),
        ("a number for a text", object! {"label": 2}),
        (
            "a number out of its range",
            object! {"label": "milk", "count": 10},
        ),
        ("a text too long", object! {"label": "butter"}),
        ("no UUID", object! {"label": "milk", "item": "milk"}),
        ("a number for a UUID", object! {"label": "milk", "item": 2}),
        ("an object", object! {"label": object! {"a": "milk"}}),
    ] {
        assert_eq!(read(given), Err(Fault::InvalidParams), "{what}");
    }
}
