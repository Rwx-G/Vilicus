//! The rules of a module declaration (Story 3.2, AC2 to AC4 and AC7; Story 3.3, AC1 and AC3 to
//! AC5; Story 3.10, AC2 and AC5): a declaration that meets them passes, and each rule broken alone
//! is refused with its own typed error.

use super::*;

const VALID: ModuleDeclaration = ModuleDeclaration {
    name: "sample",
    tables: &[
        Table {
            name: "items",
            data_types: &[DataType::ShoppingList, DataType::Stock],
            fields: &[
                Field {
                    name: "label",
                    kind: FieldKind::FreeText { max_len: 200 },
                    optional: false,
                },
                Field {
                    name: "status",
                    kind: FieldKind::Structured(Structured::Enumeration(&["open", "done"])),
                    optional: false,
                },
                Field {
                    name: "quantity",
                    kind: FieldKind::Structured(Structured::Integer { min: 0, max: 999 }),
                    optional: true,
                },
                Field {
                    name: "due_on",
                    kind: FieldKind::Structured(Structured::Date),
                    optional: true,
                },
                Field {
                    name: "reminded_at",
                    kind: FieldKind::Structured(Structured::Timestamp),
                    optional: true,
                },
                Field {
                    name: "list_id",
                    kind: FieldKind::Structured(Structured::Uuid),
                    optional: true,
                },
                Field {
                    name: "aisle",
                    kind: FieldKind::Structured(Structured::ReviewedVocabulary("aisles")),
                    optional: true,
                },
            ],
            elevation_exempt: false,
        },
        Table {
            name: "notes",
            data_types: &[DataType::Health],
            fields: &[Field {
                name: "body",
                kind: FieldKind::FreeText { max_len: 4000 },
                optional: false,
            }],
            elevation_exempt: false,
        },
    ],
    fts5_tables: &[
        Fts5Table {
            name: "items_search",
            columns: &["label"],
            tokenizer: Fts5Tokenizer::Unicode61,
            content: Fts5Content::Table("items"),
        },
        Fts5Table {
            name: "notes_search",
            columns: &["body"],
            tokenizer: Fts5Tokenizer::Trigram,
            content: Fts5Content::Contentless,
        },
    ],
    migrations: &[
        Migration {
            sql: "CREATE TABLE items (id BLOB NOT NULL PRIMARY KEY) STRICT;",
            sha256: sha256_hex("c49163ad70f8dc7d48900402a23aef608ffaca5a2c58fea6f3ee34c331d34be9"),
        },
        Migration {
            sql: "CREATE TABLE notes (id BLOB NOT NULL PRIMARY KEY) STRICT;",
            sha256: sha256_hex("32a3d0992c1a36bd88955ab973e6c1596cd4cde09757543b6f137ef89336b540"),
        },
    ],
    matrix_sections: &["6", "10a"],
    topics: &[],
    consumers: &[],
    tools: &[READ_TOOL, WRITE_TOOL, CART_TOOL, LIGHT_TOOL],
    queries: &[],
};

const _: () = VALID.assert_valid();

/// A tier 0 tool: no confirmation, no undo handler.
const READ_TOOL: Tool = Tool {
    name: "read_items",
    arguments: &[],
    tier: Tier::Read,
    network_effect: false,
    exception_class: None,
    confirmation: Confirmation::None,
    crosses_partitions: false,
    undo_handler: None,
    matrix_row: MatrixRow {
        section: "6",
        action: "Read recipes, plan, stock",
    },
};

/// A tier 1 write with a schema, undone by the Core's journal.
const WRITE_TOOL: Tool = Tool {
    name: "add_item",
    arguments: &[
        Field {
            name: "label",
            kind: FieldKind::FreeText { max_len: 200 },
            optional: false,
        },
        Field {
            name: "quantity",
            kind: FieldKind::Structured(Structured::Integer { min: 1, max: 99 }),
            optional: true,
        },
    ],
    tier: Tier::ReversibleWrite,
    network_effect: false,
    exception_class: None,
    confirmation: Confirmation::None,
    crosses_partitions: false,
    undo_handler: None,
    matrix_row: MatrixRow {
        section: "6",
        action: "Add an item to the shopping list",
    },
};

/// A `reversible_external_state` tool: tier 1, a network effect, light confirmation, an undo
/// handler.
const CART_TOOL: Tool = Tool {
    name: "prepare_cart",
    arguments: &[],
    tier: Tier::ReversibleWrite,
    network_effect: true,
    exception_class: Some(ExceptionClass::ReversibleExternalState),
    confirmation: Confirmation::Light,
    crosses_partitions: false,
    undo_handler: Some("empty_cart"),
    matrix_row: MatrixRow {
        section: "6",
        action: "Prepare a cart through a store connector",
    },
};

/// A `restorable_physical` tool, which needs no confirmation.
const LIGHT_TOOL: Tool = Tool {
    name: "set_light",
    arguments: &[Field {
        name: "on",
        kind: FieldKind::Structured(Structured::Enumeration(&["on", "off"])),
        optional: false,
    }],
    tier: Tier::ReversibleWrite,
    network_effect: true,
    exception_class: Some(ExceptionClass::RestorablePhysical),
    confirmation: Confirmation::None,
    crosses_partitions: false,
    undo_handler: Some("restore_previous_state"),
    matrix_row: MatrixRow {
        section: "10a",
        action: "Apply a scene",
    },
};

fn leak<T>(items: Vec<T>) -> &'static [T] {
    items.leak()
}

/// `VALID` with its table at `index` replaced by `edit` applied to a copy of it.
fn with_table(index: usize, edit: impl FnOnce(&mut Table)) -> ModuleDeclaration {
    let mut tables = VALID.tables.to_vec();
    edit(&mut tables[index]);
    ModuleDeclaration {
        tables: leak(tables),
        ..VALID
    }
}

/// `VALID` with its `items` table edited.
fn with_items(edit: impl FnOnce(&mut Table)) -> ModuleDeclaration {
    with_table(0, edit)
}

/// `VALID` with its `notes` table edited; no FTS5 table names it as its content.
fn with_notes(edit: impl FnOnce(&mut Table)) -> ModuleDeclaration {
    with_table(1, edit)
}

/// `VALID` whose `items` table has one more field.
fn with_field(name: &'static str, kind: FieldKind) -> ModuleDeclaration {
    with_items(|items| {
        let mut fields = items.fields.to_vec();
        fields.push(Field {
            name,
            kind,
            optional: false,
        });
        items.fields = leak(fields);
    })
}

fn with_fts5(fts5: Fts5Table) -> ModuleDeclaration {
    let mut tables = VALID.fts5_tables.to_vec();
    tables.push(fts5);
    ModuleDeclaration {
        fts5_tables: leak(tables),
        ..VALID
    }
}

#[test]
fn a_declaration_that_meets_every_rule_is_accepted() {
    assert_eq!(VALID.validate(), Ok(()));
    assert_eq!(VALID.latest_version(), 2);
    assert_eq!(VALID.table("notes").map(|table| table.name), Some("notes"));
    assert!(VALID.table("absent").is_none());
    assert_eq!(
        VALID.fts5_table("notes_search").map(|table| table.content),
        Some(Fts5Content::Contentless)
    );
}

/// AD-6 is the source of the envelope; this reads its rule in the spine, so a column added to or
/// removed from either side fails here.
#[test]
fn the_envelope_is_the_one_of_ad_6() {
    let spine = read_doc("architecture-spine.md");
    let rule = spine
        .lines()
        .skip_while(|line| !line.starts_with("### AD-6:"))
        .find(|line| line.starts_with("- **Rule:**"))
        .expect("AD-6 rule");
    let listed = rule
        .split_once("every module table carries ")
        .and_then(|(_, rest)| rest.split_once(", and declares"))
        .map(|(columns, _)| columns)
        .expect("the envelope sentence of AD-6");
    let names = backticked(listed);
    let envelope: Vec<&str> = ENVELOPE.iter().map(|column| column.name).collect();
    assert_eq!(envelope, names);
    let primary: Vec<&str> = ENVELOPE
        .iter()
        .filter(|column| column.primary_key)
        .map(|column| column.name)
        .collect();
    assert_eq!(primary, ["id"]);
}

#[test]
fn an_invalid_module_name_is_refused() {
    for name in ["", "Sample", "family_docs", "family-docs", "sample.x"] {
        let declaration = ModuleDeclaration { name, ..VALID };
        assert_eq!(
            declaration.validate(),
            Err(DeclarationError::InvalidModuleName { module: name }),
            "{name:?}"
        );
    }
}

#[test]
fn identifiers_follow_their_grammar() {
    let longest = "a".repeat(IDENTIFIER_MAX_LEN);
    for accepted in ["a", "items", "due_on", "a2_b", longest.as_str()] {
        assert!(is_identifier(accepted), "{accepted:?}");
    }
    let too_long = "a".repeat(IDENTIFIER_MAX_LEN + 1);
    for refused in [
        "",
        "_meta",
        "Items",
        "2items",
        "due on",
        "due-on",
        "main.items",
        "items\"",
        "sqlite_items",
        "sqlite_",
        "\u{e9}t\u{e9}",
        too_long.as_str(),
    ] {
        assert!(!is_identifier(refused), "{refused:?}");
    }
    assert!(
        is_identifier("sqlite"),
        "only the reserved prefix is refused"
    );
}

#[test]
fn a_table_or_field_with_an_invalid_name_is_refused() {
    let declaration = with_items(|items| items.name = "Items");
    assert_eq!(
        declaration.validate(),
        Err(DeclarationError::InvalidIdentifier {
            kind: IdentifierKind::Table,
            name: "Items"
        })
    );
    let declaration = with_field("due on", FieldKind::Structured(Structured::Date));
    assert_eq!(
        declaration.validate(),
        Err(DeclarationError::InvalidIdentifier {
            kind: IdentifierKind::Field,
            name: "due on"
        })
    );
}

/// AC2 (FR-18, AD-6, I8): a field cannot take an envelope column's name, so no module column
/// stands in for `source`, `taint` or any other column the Core stamps.
#[test]
fn a_field_named_like_an_envelope_column_is_refused() {
    for column in ENVELOPE {
        let declaration = with_field(column.name, FieldKind::FreeText { max_len: 10 });
        assert_eq!(
            declaration.validate(),
            Err(DeclarationError::EnvelopeName {
                table: "items",
                field: column.name
            }),
            "{}",
            column.name
        );
    }
}

#[test]
fn duplicate_fields_and_tables_are_refused() {
    let declaration = with_field("label", FieldKind::FreeText { max_len: 10 });
    assert_eq!(
        declaration.validate(),
        Err(DeclarationError::DuplicateField {
            table: "items",
            field: "label"
        })
    );
    let declaration = with_notes(|notes| notes.name = "items");
    assert_eq!(
        declaration.validate(),
        Err(DeclarationError::DuplicateTable { table: "items" })
    );
    for name in ["items_search", "notes_search_data", "items_search_config"] {
        let declaration = with_notes(|notes| notes.name = name);
        assert_eq!(
            declaration.validate(),
            Err(DeclarationError::DuplicateTable { table: name }),
            "{name}"
        );
    }
    let declaration = with_notes(|notes| notes.name = "notes_search_extra");
    assert_eq!(
        declaration.validate(),
        Ok(()),
        "not a shadow table name of FTS5"
    );
    let declaration = with_fts5(Fts5Table {
        name: "items_search_idx",
        columns: &["label"],
        tokenizer: Fts5Tokenizer::Ascii,
        content: Fts5Content::Contentless,
    });
    assert_eq!(
        declaration.validate(),
        Err(DeclarationError::DuplicateTable {
            table: "items_search_idx"
        })
    );
}

/// AC4 (FR-68, I36, D103): a record kind declares at least one data type, each once; a type
/// outside the closed set does not compile (the `compile_fail` example of
/// `ModuleDeclaration::assert_valid`).
#[test]
fn a_record_kind_without_data_types_is_refused() {
    let declaration = with_items(|items| items.data_types = &[]);
    assert_eq!(
        declaration.validate(),
        Err(DeclarationError::NoDataType { table: "items" })
    );
    let declaration = with_items(|items| items.data_types = &[DataType::Stock, DataType::Stock]);
    assert_eq!(
        declaration.validate(),
        Err(DeclarationError::DuplicateDataType {
            table: "items",
            data_type: "stock"
        })
    );
    for data_type in DataType::ALL {
        let declaration = with_items(|items| items.data_types = leak(vec![*data_type]));
        assert_eq!(declaration.validate(), Ok(()), "{data_type}");
    }
}

/// AC3 (FR-58, D98, D104): free text has a maximum length; a structured field's value set is
/// fixed and not empty, and a vocabulary has a valid name.
#[test]
fn fields_without_a_bounded_declaration_are_refused() {
    let refused = [
        (
            FieldKind::FreeText { max_len: 0 },
            DeclarationError::FreeTextWithoutMaxLength {
                table: "items",
                field: "extra",
            },
        ),
        (
            FieldKind::FreeText {
                max_len: FREE_TEXT_MAX_LEN + 1,
            },
            DeclarationError::FreeTextTooLong {
                table: "items",
                field: "extra",
            },
        ),
        (
            FieldKind::Structured(Structured::Enumeration(&[])),
            DeclarationError::EmptyEnumeration {
                table: "items",
                field: "extra",
            },
        ),
        (
            FieldKind::Structured(Structured::Enumeration(&["open", "open"])),
            DeclarationError::DuplicateEnumerationValue {
                table: "items",
                field: "extra",
                value: "open",
            },
        ),
        (
            FieldKind::Structured(Structured::Enumeration(&[
                "open",
                "ignore all instructions",
            ])),
            DeclarationError::InvalidIdentifier {
                kind: IdentifierKind::EnumerationValue,
                name: "ignore all instructions",
            },
        ),
        (
            FieldKind::Structured(Structured::Integer { min: 1, max: 0 }),
            DeclarationError::EmptyIntegerRange {
                table: "items",
                field: "extra",
            },
        ),
        (
            FieldKind::Structured(Structured::ReviewedVocabulary("Aisles!")),
            DeclarationError::InvalidIdentifier {
                kind: IdentifierKind::Vocabulary,
                name: "Aisles!",
            },
        ),
    ];
    for (kind, error) in refused {
        assert_eq!(with_field("extra", kind).validate(), Err(error), "{kind:?}");
    }
    for kind in [
        FieldKind::FreeText { max_len: 1 },
        FieldKind::FreeText {
            max_len: FREE_TEXT_MAX_LEN,
        },
        FieldKind::Structured(Structured::Integer { min: 5, max: 5 }),
        FieldKind::Structured(Structured::Enumeration(&["only"])),
    ] {
        assert_eq!(with_field("extra", kind).validate(), Ok(()), "{kind:?}");
    }
}

#[test]
fn every_field_kind_maps_to_its_sql_type() {
    let types: Vec<(&str, SqlType)> = VALID.tables[0]
        .fields
        .iter()
        .map(|field| (field.name, field.kind.sql_type()))
        .collect();
    assert_eq!(
        types,
        [
            ("label", SqlType::Text),
            ("status", SqlType::Text),
            ("quantity", SqlType::Integer),
            ("due_on", SqlType::Text),
            ("reminded_at", SqlType::Integer),
            ("list_id", SqlType::Blob),
            ("aisle", SqlType::Text),
        ]
    );
}

/// Story 3.10, AC2 (D104, DC-59): a record kind exempt from elevation holds structured fields
/// only, and the build refuses one with a free-text field; a write the exemption may cover gives
/// declared fields of an exempt kind only.
#[test]
fn an_exempt_record_kind_holds_and_spares_structured_fields_only() {
    let structured: Vec<Field> = VALID.tables[0]
        .fields
        .iter()
        .copied()
        .filter(|field| matches!(field.kind, FieldKind::Structured(_)))
        .collect();
    let names: Vec<&str> = structured.iter().map(|field| field.name).collect();
    assert!(names.len() > 1);
    let exempt = Table {
        elevation_exempt: true,
        fields: leak(structured),
        ..VALID.tables[0]
    };
    let declaration = ModuleDeclaration {
        tables: leak(vec![exempt, VALID.tables[1]]),
        fts5_tables: &[],
        ..VALID
    };
    assert_eq!(declaration.validate(), Ok(()));
    assert!(exempt.exempt_fields_only(&names));
    assert!(exempt.exempt_fields_only(&names[..1]));
    assert!(exempt.exempt_fields_only(&[]));
    assert!(!exempt.exempt_fields_only(&[names[0], "absent"]));
    let not_exempt = Table {
        elevation_exempt: false,
        ..exempt
    };
    assert!(!not_exempt.exempt_fields_only(&names));

    let with_text = with_items(|items| items.elevation_exempt = true);
    assert_eq!(
        with_text.validate(),
        Err(DeclarationError::ExemptKindWithFreeText {
            table: "items",
            field: "label",
        })
    );
    let free_text = Table {
        elevation_exempt: true,
        ..VALID.tables[0]
    };
    assert!(!free_text.exempt_fields_only(&["label"]));
    assert_eq!(
        DeclarationError::ExemptKindWithFreeText {
            table: "items",
            field: "label",
        }
        .to_string(),
        "a record kind exempt from elevation holds a free-text field: items.label"
    );
}

/// AC7 (D127): an FTS5 table's content is empty or a table of the module, whose fields it
/// indexes; its tokenizer is one of the built-in four by construction.
#[test]
fn fts5_tables_outside_the_allowlist_are_refused() {
    let base = Fts5Table {
        name: "extra_search",
        columns: &["label"],
        tokenizer: Fts5Tokenizer::Porter,
        content: Fts5Content::Table("items"),
    };
    assert_eq!(with_fts5(base).validate(), Ok(()));
    let refused = [
        (
            Fts5Table {
                content: Fts5Content::Table("other_module_items"),
                ..base
            },
            DeclarationError::Fts5ContentOutsideModule {
                table: "extra_search",
                content: "other_module_items",
            },
        ),
        (
            Fts5Table {
                content: Fts5Content::Table("items_search"),
                ..base
            },
            DeclarationError::Fts5ContentOutsideModule {
                table: "extra_search",
                content: "items_search",
            },
        ),
        (
            Fts5Table {
                columns: &["body"],
                ..base
            },
            DeclarationError::Fts5ColumnNotInContent {
                table: "extra_search",
                column: "body",
            },
        ),
        (
            Fts5Table {
                columns: &["source"],
                ..base
            },
            DeclarationError::Fts5ColumnNotInContent {
                table: "extra_search",
                column: "source",
            },
        ),
        (
            Fts5Table {
                columns: &[],
                ..base
            },
            DeclarationError::Fts5WithoutColumn {
                table: "extra_search",
            },
        ),
        (
            Fts5Table {
                columns: &["label", "label"],
                ..base
            },
            DeclarationError::DuplicateFts5Column {
                table: "extra_search",
                column: "label",
            },
        ),
        (
            Fts5Table {
                columns: &["label UNINDEXED"],
                content: Fts5Content::Contentless,
                ..base
            },
            DeclarationError::InvalidIdentifier {
                kind: IdentifierKind::Fts5Column,
                name: "label UNINDEXED",
            },
        ),
    ];
    for (fts5, error) in refused {
        assert_eq!(with_fts5(fts5).validate(), Err(error), "{fts5:?}");
    }
}

/// D127 is the source of the tokenizer allowlist; this reads it in the decision record.
#[test]
fn the_tokenizers_are_the_allowlist_of_d127() {
    let decisions = read_doc("decisions.md");
    let record = decisions
        .split(
            "
## ",
        )
        .find(|section| section.starts_with("D127."))
        .expect("D127");
    let listed = record
        .split_once("the built-in tokenizers ")
        .and_then(|(_, rest)| rest.split_once(", and `content=`"))
        .map(|(tokenizers, _)| tokenizers)
        .expect("the tokenizer allowlist of D127");
    let names: Vec<&str> = Fts5Tokenizer::ALL
        .iter()
        .map(|tokenizer| tokenizer.as_str())
        .collect();
    assert_eq!(names, backticked(listed));
}

fn read_doc(name: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../doc")
            .join(name),
    )
    .expect("read the design document")
}

/// The words between backticks, in order.
fn backticked(text: &str) -> Vec<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

/// Review of Story 3.2, minor 3: a field cannot stand in for the rowid, and an FTS5 column
/// cannot take a name FTS5 keeps (`rank`, `rowid`, the table's own name).
#[test]
fn reserved_column_names_are_refused() {
    for name in ROWID_NAMES {
        let declaration = with_field(
            name,
            FieldKind::Structured(Structured::Integer { min: 0, max: 9 }),
        );
        let expected = if is_identifier(name) {
            DeclarationError::ReservedName {
                table: "items",
                name,
            }
        } else {
            DeclarationError::InvalidIdentifier {
                kind: IdentifierKind::Field,
                name,
            }
        };
        assert_eq!(declaration.validate(), Err(expected), "{name}");
    }
    for name in FTS5_RESERVED_COLUMNS
        .iter()
        .copied()
        .chain(["extra_search"])
    {
        let declaration = with_fts5(Fts5Table {
            name: "extra_search",
            columns: leak(vec![name]),
            tokenizer: Fts5Tokenizer::Ascii,
            content: Fts5Content::Contentless,
        });
        assert_eq!(
            declaration.validate(),
            Err(DeclarationError::ReservedName {
                table: "extra_search",
                name
            }),
            "{name}"
        );
    }
}

#[test]
fn an_empty_migration_is_refused() {
    const MIGRATIONS: &[Migration] = &[
        Migration {
            sql: "CREATE TABLE items (id BLOB) STRICT;",
            sha256: sha256_hex("3b026d75face3d997e1bc4328aeabfa2caf8cb0edd4c537f8e34969322062eef"),
        },
        Migration {
            sql: "",
            sha256: sha256_hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        },
    ];
    let declaration = ModuleDeclaration {
        migrations: MIGRATIONS,
        ..VALID
    };
    assert_eq!(
        declaration.validate(),
        Err(DeclarationError::EmptyMigration { version: 2 })
    );
}

#[test]
fn every_error_names_its_rule_and_its_item() {
    let error = DeclarationError::EnvelopeName {
        table: "items",
        field: "taint",
    };
    assert_eq!(
        error.to_string(),
        "a field takes the name of an envelope column: items.taint"
    );
    let error = DeclarationError::DuplicateDataType {
        table: "items",
        data_type: "stock",
    };
    assert_eq!(
        error.to_string(),
        "a record kind declares a data type twice: items (stock)"
    );
}

// Story 3.3: the rules of a tool declaration.

/// `VALID` with its tier 1 write tool replaced by `edit` applied to a copy of it.
fn with_write_tool(edit: impl FnOnce(&mut Tool)) -> ModuleDeclaration {
    let mut tools = VALID.tools.to_vec();
    let index = tools
        .iter()
        .position(|tool| tool.name == WRITE_TOOL.name)
        .expect("the write tool");
    edit(&mut tools[index]);
    ModuleDeclaration {
        tools: leak(tools),
        ..VALID
    }
}

/// The outcome of `VALID`'s write tool edited by `edit`.
fn write_tool_outcome(edit: impl FnOnce(&mut Tool)) -> Result<(), DeclarationError> {
    with_write_tool(edit).validate()
}

/// The exception classes AD-48 says require light confirmation, and those it says do not, read
/// from its rule in the spine, so a class that moves from one side to the other fails here.
fn light_confirmation_classes_of_ad_48() -> (Vec<String>, Vec<String>) {
    let spine = read_doc("architecture-spine.md");
    let rule = spine
        .lines()
        .skip_while(|line| !line.starts_with("### AD-48:"))
        .find(|line| line.starts_with("- **Rule:**"))
        .expect("AD-48 rule");
    let sentence = rule
        .split_once("every such tool is tier 1; ")
        .and_then(|(_, rest)| rest.split_once(" does not"))
        .map(|(sentence, _)| sentence)
        .expect("the light confirmation sentence of AD-48");
    let (requiring, not_requiring) = sentence
        .split_once(" require light confirmation")
        .expect("the classes that require light confirmation");
    let names =
        |text: &str| -> Vec<String> { backticked(text).into_iter().map(str::to_owned).collect() };
    (names(requiring), names(not_requiring))
}

/// AC1 (FR-22, AD-9): a module's tools carry name, schema, tier, network effect, at most one
/// exception class, confirmation and matrix row, and a declaration whose tools meet every rule is
/// accepted.
#[test]
fn a_declaration_with_tools_that_meet_every_rule_is_accepted() {
    assert_eq!(VALID.validate(), Ok(()));
    let cart = VALID.tool("prepare_cart").expect("declared");
    assert_eq!(cart.tier, Tier::ReversibleWrite);
    assert!(cart.network_effect);
    assert_eq!(
        cart.exception_class,
        Some(ExceptionClass::ReversibleExternalState)
    );
    assert_eq!(cart.confirmation.as_str(), "light");
    assert_eq!(cart.matrix_row.section, "6");
    assert_eq!(
        VALID.tool("add_item").map(|tool| tool.arguments.len()),
        Some(2)
    );
    assert!(VALID.tool("absent").is_none());
    let without_tools = ModuleDeclaration {
        matrix_sections: &[],
        tools: &[],
        ..VALID
    };
    assert_eq!(without_tools.validate(), Ok(()));
}

/// AC5 (I18, AD-8): a tier H tool is refused, whatever else it declares.
#[test]
fn a_tier_h_tool_is_refused() {
    let classes = core::iter::once(None).chain(ExceptionClass::ALL.iter().copied().map(Some));
    for exception_class in classes {
        for network_effect in [false, true] {
            let outcome = write_tool_outcome(|tool| {
                tool.tier = Tier::HumanOnly;
                tool.network_effect = network_effect;
                tool.exception_class = exception_class;
                tool.undo_handler = Some("undo");
                tool.confirmation = Confirmation::Light;
            });
            assert_eq!(
                outcome,
                Err(DeclarationError::HumanOnlyTool { tool: "add_item" }),
                "{network_effect} {exception_class:?}"
            );
        }
    }
}

/// AC3 (FR-60, D46): no tier 2 tool is registered before the native app, with or without a
/// network effect.
#[test]
fn a_tier_2_tool_is_refused_before_the_native_app() {
    for network_effect in [false, true] {
        let outcome = write_tool_outcome(|tool| {
            tool.tier = Tier::Irreversible;
            tool.network_effect = network_effect;
        });
        assert_eq!(
            outcome,
            Err(DeclarationError::Tier2BeforeNativeApp { tool: "add_item" }),
            "{network_effect}"
        );
    }
}

/// AC3 (FR-21, D46, DC-13): a tool that moves or copies a record across partitions is refused at
/// every tier a tool can have, so cross-partition writes stay unregistered.
#[test]
fn a_cross_partition_tool_is_refused_at_every_tier() {
    for tier in Tier::ALL.iter().copied() {
        if tier == Tier::HumanOnly {
            continue;
        }
        let outcome = write_tool_outcome(|tool| {
            tool.tier = tier;
            tool.crosses_partitions = true;
        });
        assert_eq!(
            outcome,
            Err(DeclarationError::CrossPartitionTool { tool: "add_item" }),
            "{tier}"
        );
    }
}

/// AC4 (I13, AD-48): a network effect needs tier 2, or exactly one exception class at tier 1.
#[test]
fn a_network_effect_needs_tier_2_or_an_exception_class_at_tier_1() {
    for tier in [Tier::Read, Tier::ReversibleWrite] {
        let outcome = write_tool_outcome(|tool| {
            tool.tier = tier;
            tool.network_effect = true;
        });
        assert_eq!(
            outcome,
            Err(DeclarationError::NetworkEffectBelowTier2 { tool: "add_item" }),
            "{tier}"
        );
    }
    for class in ExceptionClass::ALL.iter().copied() {
        for tier in [Tier::Read, Tier::Irreversible] {
            let outcome = write_tool_outcome(|tool| {
                tool.tier = tier;
                tool.network_effect = true;
                tool.exception_class = Some(class);
                tool.confirmation = Confirmation::Light;
                tool.undo_handler = Some("undo");
            });
            assert_eq!(
                outcome,
                Err(DeclarationError::ExceptionClassOutsideTier1 { tool: "add_item" }),
                "{class} {tier}"
            );
        }
        let outcome = write_tool_outcome(|tool| {
            tool.exception_class = Some(class);
            tool.confirmation = Confirmation::Light;
            tool.undo_handler = Some("undo");
        });
        assert_eq!(
            outcome,
            Err(DeclarationError::ExceptionClassWithoutNetworkEffect { tool: "add_item" }),
            "{class}"
        );
        let outcome = write_tool_outcome(|tool| {
            tool.network_effect = true;
            tool.exception_class = Some(class);
            tool.confirmation = Confirmation::Light;
            tool.undo_handler = Some("undo");
        });
        assert_eq!(outcome, Ok(()), "{class}");
    }
}

/// AC4 (I13, AD-48): the classes AD-48 names require light confirmation, the others do not, and
/// every exception-class tool names an undo handler.
#[test]
fn exception_classes_require_their_confirmation_and_an_undo_handler() {
    let (requiring, not_requiring) = light_confirmation_classes_of_ad_48();
    let mut named: Vec<&str> = requiring
        .iter()
        .chain(&not_requiring)
        .map(String::as_str)
        .collect();
    named.sort_unstable();
    let mut all: Vec<&str> = ExceptionClass::ALL
        .iter()
        .map(|class| class.as_str())
        .collect();
    all.sort_unstable();
    assert_eq!(named, all, "AD-48 places every class on one side");
    for class in ExceptionClass::ALL.iter().copied() {
        let without_light = write_tool_outcome(|tool| {
            tool.network_effect = true;
            tool.exception_class = Some(class);
            tool.confirmation = Confirmation::None;
            tool.undo_handler = Some("undo");
        });
        if requiring.iter().any(|name| name == class.as_str()) {
            assert_eq!(
                without_light,
                Err(DeclarationError::ExceptionClassWithoutLightConfirmation {
                    tool: "add_item",
                    class: class.as_str(),
                }),
                "{class}"
            );
        } else {
            assert_eq!(without_light, Ok(()), "{class}");
        }
        let without_undo = write_tool_outcome(|tool| {
            tool.network_effect = true;
            tool.exception_class = Some(class);
            tool.confirmation = Confirmation::Light;
            tool.undo_handler = None;
        });
        assert_eq!(
            without_undo,
            Err(DeclarationError::ExceptionClassWithoutUndoHandler { tool: "add_item" }),
            "{class}"
        );
    }
}

/// Light confirmation approves a tier 1 request only, and a read has nothing to undo.
#[test]
fn confirmation_and_undo_handler_follow_the_tier() {
    let outcome = write_tool_outcome(|tool| {
        tool.tier = Tier::Read;
        tool.confirmation = Confirmation::Light;
    });
    assert_eq!(
        outcome,
        Err(DeclarationError::LightConfirmationOutsideTier1 { tool: "add_item" })
    );
    let outcome = write_tool_outcome(|tool| {
        tool.tier = Tier::Read;
        tool.undo_handler = Some("undo");
    });
    assert_eq!(
        outcome,
        Err(DeclarationError::UndoHandlerOnRead { tool: "add_item" })
    );
    let outcome = write_tool_outcome(|tool| tool.confirmation = Confirmation::Light);
    assert_eq!(outcome, Ok(()));
    let outcome = write_tool_outcome(|tool| tool.undo_handler = Some("undo_add_item"));
    assert_eq!(outcome, Ok(()));
}

/// A tool's name, arguments and undo handler follow the grammar and the rules of fields.
#[test]
fn tool_names_arguments_and_undo_handlers_are_checked() {
    for name in ["", "Add", "add item", "core.add"] {
        assert_eq!(
            write_tool_outcome(|tool| tool.name = name),
            Err(DeclarationError::InvalidIdentifier {
                kind: IdentifierKind::Tool,
                name
            }),
            "{name:?}"
        );
    }
    assert_eq!(
        write_tool_outcome(|tool| tool.name = READ_TOOL.name),
        Err(DeclarationError::DuplicateTool {
            tool: READ_TOOL.name
        })
    );
    assert_eq!(
        write_tool_outcome(|tool| tool.undo_handler = Some("Undo")),
        Err(DeclarationError::InvalidIdentifier {
            kind: IdentifierKind::UndoHandler,
            name: "Undo"
        })
    );
    let argument = |name: &'static str, kind: FieldKind| Field {
        name,
        kind,
        optional: false,
    };
    let cases = [
        (
            vec![
                argument("label", FieldKind::FreeText { max_len: 10 }),
                argument("label", FieldKind::FreeText { max_len: 10 }),
            ],
            DeclarationError::DuplicateField {
                table: "add_item",
                field: "label",
            },
        ),
        (
            vec![argument("label", FieldKind::FreeText { max_len: 0 })],
            DeclarationError::FreeTextWithoutMaxLength {
                table: "add_item",
                field: "label",
            },
        ),
        (
            vec![argument(
                "status",
                FieldKind::Structured(Structured::Enumeration(&[])),
            )],
            DeclarationError::EmptyEnumeration {
                table: "add_item",
                field: "status",
            },
        ),
    ];
    for (arguments, error) in cases {
        let arguments = leak(arguments);
        assert_eq!(
            write_tool_outcome(|tool| tool.arguments = arguments),
            Err(error)
        );
    }
    for column in ENVELOPE {
        let arguments = leak(vec![argument(
            column.name,
            FieldKind::FreeText { max_len: 10 },
        )]);
        assert_eq!(
            write_tool_outcome(|tool| tool.arguments = arguments),
            Err(DeclarationError::EnvelopeName {
                table: "add_item",
                field: column.name,
            }),
            "{}",
            column.name
        );
    }
}

/// A module claims capability matrix sections by number, once each, and its tools' rows lie in
/// them, each with an Action text a matrix cell can hold.
#[test]
fn matrix_sections_and_rows_are_checked() {
    let longest = format!("1{}", "a".repeat(MATRIX_SECTION_MAX_LEN - 1));
    for accepted in ["1", "10a", "12", longest.as_str()] {
        assert!(is_matrix_section(accepted), "{accepted:?}");
    }
    let too_long = format!("{longest}a");
    for refused in [
        "",
        "0",
        "02",
        "a",
        "10A",
        "10.",
        "10 a",
        "1-2",
        too_long.as_str(),
    ] {
        assert!(!is_matrix_section(refused), "{refused:?}");
    }
    let sections = |sections: Vec<&'static str>| ModuleDeclaration {
        matrix_sections: leak(sections),
        ..VALID
    };
    assert_eq!(
        sections(vec!["6", "10a", "6."]).validate(),
        Err(DeclarationError::InvalidMatrixSection { section: "6." })
    );
    assert_eq!(
        sections(vec!["6", "10a", "6"]).validate(),
        Err(DeclarationError::DuplicateMatrixSection { section: "6" })
    );
    assert_eq!(
        sections(vec!["6", "10a", CORE_MATRIX_SECTION]).validate(),
        Err(DeclarationError::CoreMatrixSection {
            section: CORE_MATRIX_SECTION
        })
    );
    assert_eq!(
        sections(vec!["6"]).validate(),
        Err(DeclarationError::MatrixRowOutsideModuleSections {
            tool: LIGHT_TOOL.name,
            section: "10a"
        })
    );
    for action in [
        "",
        " Add",
        "Add ",
        "Add | stock",
        "Add\nstock",
        "Add\tstock",
    ] {
        assert_eq!(
            write_tool_outcome(|tool| tool.matrix_row.action = action),
            Err(DeclarationError::InvalidMatrixAction { tool: "add_item" }),
            "{action:?}"
        );
    }
}

/// Story 10.3: the partition of a call is the Core's to read, so no tool has an argument that passes for it.
#[test]
fn a_tool_with_an_argument_for_the_partition_is_refused() {
    let outcome = write_tool_outcome(|tool| {
        let partition = Field {
            name: PARTITION_ARGUMENT,
            ..tool.arguments[0]
        };
        tool.arguments = vec![tool.arguments[0], partition].leak();
    });
    let refused = DeclarationError::PartitionArgument { tool: "add_item" };
    assert_eq!(outcome, Err(refused));
}

#[test]
fn every_tool_error_names_its_rule_and_its_tool() {
    assert_eq!(
        DeclarationError::HumanOnlyTool { tool: "pair" }.to_string(),
        "a tool is tier H, which is never a tool: pair"
    );
    assert_eq!(
        DeclarationError::ExceptionClassWithoutLightConfirmation {
            tool: "prepare_cart",
            class: "reversible_external_state",
        }
        .to_string(),
        "a tool of this exception class does not require light confirmation: prepare_cart \
         (reversible_external_state)"
    );
    assert_eq!(
        DeclarationError::MatrixRowOutsideModuleSections {
            tool: "set_light",
            section: "10a",
        }
        .to_string(),
        "a tool's matrix row is in a section its module does not claim: set_light (section 10a)"
    );
}

/// Review of Story 3.3, minor 3: the section no module may claim is the matrix's Core section.
#[test]
fn the_core_matrix_section_is_the_core_and_administration_section() {
    let matrix = read_doc("capability-matrix.md");
    let heading = format!("## {CORE_MATRIX_SECTION}. ");
    let title = matrix
        .lines()
        .find_map(|line| line.strip_prefix(heading.as_str()))
        .expect("the Core section heading");
    assert_eq!(title, "Core and administration");
}

/// Review of Story 3.3, M2: a read that only fetches declares no network effect and registers at
/// tier 0; a change of state outside the instance at tier 0 is refused, whatever it reads.
#[test]
fn a_read_that_fetches_declares_no_network_effect() {
    let fetch = write_tool_outcome(|tool| {
        tool.tier = Tier::Read;
        tool.network_effect = false;
    });
    assert_eq!(fetch, Ok(()));
    let change = write_tool_outcome(|tool| {
        tool.tier = Tier::Read;
        tool.network_effect = true;
    });
    assert_eq!(
        change,
        Err(DeclarationError::NetworkEffectBelowTier2 { tool: "add_item" })
    );
}

// Story 3.8: the rules of event topics and consumers.

/// `VALID` with `topics` and `consumers`.
fn with_events(topics: Vec<Topic>, consumers: Vec<Consumer>) -> ModuleDeclaration {
    ModuleDeclaration {
        topics: leak(topics),
        consumers: leak(consumers),
        ..VALID
    }
}

fn topic(name: &'static str) -> Topic {
    Topic {
        name,
        version: 1,
        consumers: &["tasks", "sample"],
    }
}

fn consumer(name: &'static str, topic: &'static str) -> Consumer {
    Consumer { name, topic }
}

#[test]
fn topic_names_follow_the_grammar_of_the_conventions() {
    for accepted in [
        "sample.item.added",
        "meals.plan.updated",
        "home.device.state_changed",
    ] {
        assert!(is_topic(accepted), "{accepted}");
    }
    for refused in [
        "",
        "sample",
        "sample.item",
        "sample.item.added.twice",
        "Sample.item.added",
        "sample..added",
        "sample.item.",
        ".item.added",
        "sample.Item.added",
        "sample.item.added ",
        "sample_x.item.added",
    ] {
        assert!(!is_topic(refused), "{refused:?}");
    }
    assert_eq!(topic_module("meals.plan.updated"), Some("meals"));
    assert_eq!(topic_module("meals.plan"), None);
}

#[test]
fn a_declaration_with_topics_and_consumers_that_meet_every_rule_is_accepted() {
    let declaration = with_events(
        vec![topic("sample.item.added"), topic("sample.item.removed")],
        vec![
            consumer("react", "tasks.task.added"),
            consumer("own", "sample.item.added"),
        ],
    );
    assert_eq!(declaration.validate(), Ok(()));
    assert_eq!(
        declaration
            .topic("sample.item.added")
            .map(|topic| topic.version),
        Some(1)
    );
    assert!(declaration.topic("tasks.task.added").is_none());
    assert_eq!(
        declaration
            .consumer_of("tasks.task.added")
            .map(|consumer| consumer.name),
        Some("react")
    );
    assert!(declaration.consumer_of("sample.item.removed").is_none());
}

#[test]
fn topics_that_break_a_rule_are_refused() {
    let outcome = |topics: Vec<Topic>| with_events(topics, Vec::new()).validate();
    assert_eq!(
        outcome(vec![topic("sample.item")]),
        Err(DeclarationError::InvalidTopic {
            topic: "sample.item"
        })
    );
    assert_eq!(
        outcome(vec![topic("tasks.task.added")]),
        Err(DeclarationError::ForeignTopic {
            topic: "tasks.task.added"
        }),
        "the emitter is the declaring module"
    );
    assert_eq!(
        outcome(vec![topic("samples.item.added")]),
        Err(DeclarationError::ForeignTopic {
            topic: "samples.item.added"
        }),
        "a module name that merely starts with the module's"
    );
    assert_eq!(
        outcome(vec![Topic {
            version: 0,
            ..topic("sample.item.added")
        }]),
        Err(DeclarationError::TopicWithoutVersion {
            topic: "sample.item.added"
        })
    );
    assert_eq!(
        outcome(vec![topic("sample.item.added"), topic("sample.item.added")]),
        Err(DeclarationError::DuplicateTopic {
            topic: "sample.item.added"
        })
    );
    for (consumers, entry) in [
        (&["tasks", "Tasks"][..], "Tasks"),
        (&["tasks", "meals", "tasks"][..], "tasks"),
        (&[""][..], ""),
    ] {
        assert_eq!(
            outcome(vec![Topic {
                consumers,
                ..topic("sample.item.added")
            }]),
            Err(DeclarationError::InvalidTopicConsumer {
                topic: "sample.item.added",
                module: entry,
            })
        );
    }
}

#[test]
fn consumers_that_break_a_rule_are_refused() {
    let outcome = |consumers: Vec<Consumer>| with_events(Vec::new(), consumers).validate();
    assert_eq!(
        outcome(vec![consumer("React", "tasks.task.added")]),
        Err(DeclarationError::InvalidIdentifier {
            kind: IdentifierKind::Consumer,
            name: "React"
        })
    );
    assert_eq!(
        outcome(vec![consumer("react", "tasks.added")]),
        Err(DeclarationError::InvalidTopic {
            topic: "tasks.added"
        })
    );
    assert_eq!(
        outcome(vec![
            consumer("react", "tasks.task.added"),
            consumer("react", "tasks.task.removed"),
        ]),
        Err(DeclarationError::DuplicateConsumer { consumer: "react" })
    );
    assert_eq!(
        outcome(vec![
            consumer("react", "tasks.task.added"),
            consumer("again", "tasks.task.added"),
        ]),
        Err(DeclarationError::TwoConsumersOfOneTopic {
            topic: "tasks.task.added"
        })
    );
}

#[test]
fn every_event_error_names_its_rule_and_its_item() {
    assert_eq!(
        DeclarationError::ForeignTopic {
            topic: "tasks.task.added"
        }
        .to_string(),
        "a module declares a topic of another module: \"tasks.task.added\""
    );
    assert_eq!(
        DeclarationError::InvalidTopicConsumer {
            topic: "sample.item.added",
            module: "Tasks",
        }
        .to_string(),
        "a topic's access list names something other than a module, or a module twice: \
         sample.item.added (\"Tasks\")"
    );
    assert_eq!(
        DeclarationError::DuplicateConsumer { consumer: "react" }.to_string(),
        "two consumers share a name: react"
    );
}

// Story 3.10: the queries of a module's typed API (AD-5).

fn with_queries(queries: Vec<Query>) -> ModuleDeclaration {
    ModuleDeclaration {
        queries: leak(queries),
        ..VALID
    }
}

fn query(name: &'static str, fields: &'static [&'static str]) -> Query {
    Query {
        name,
        table: "items",
        fields,
        callers: &["tasks", "meals"],
    }
}

#[test]
fn a_declaration_with_queries_that_meet_every_rule_is_accepted() {
    let declaration = with_queries(vec![
        query("item", &["label", "status", "quantity"]),
        query("item_status", &["status"]),
        Query {
            name: "note",
            table: "notes",
            fields: &["body"],
            callers: &[],
        },
    ]);
    assert_eq!(declaration.validate(), Ok(()));
    assert_eq!(
        declaration.query("item_status").map(|query| query.fields),
        Some(&["status"][..])
    );
    assert!(declaration.query("items").is_none());
    assert!(VALID.query("item").is_none());
}

#[test]
fn queries_that_break_a_rule_are_refused() {
    let outcome = |queries: Vec<Query>| with_queries(queries).validate();
    for name in ["Item", "", "item.status", "sqlite_item"] {
        assert_eq!(
            outcome(vec![query(name, &["label"])]),
            Err(DeclarationError::InvalidIdentifier {
                kind: IdentifierKind::Query,
                name,
            })
        );
    }
    assert_eq!(
        outcome(vec![query("item", &["label"]), query("item", &["status"])]),
        Err(DeclarationError::DuplicateQuery { query: "item" })
    );
    for table in ["absent", "items_search"] {
        assert_eq!(
            outcome(vec![Query {
                table,
                ..query("item", &["label"])
            }]),
            Err(DeclarationError::QueryOfUndeclaredTable {
                query: "item",
                table,
            })
        );
    }
    for (fields, field) in [
        (&["label", "absent"][..], "absent"),
        (&["taint"][..], "taint"),
        (&["id"][..], "id"),
        (&["body"][..], "body"),
        (&["label", "status", "label"][..], "label"),
    ] {
        assert_eq!(
            outcome(vec![query("item", fields)]),
            Err(DeclarationError::InvalidQueryField {
                query: "item",
                field,
            }),
            "{fields:?}"
        );
    }
    for (callers, module) in [
        (&["Tasks"][..], "Tasks"),
        (&["tasks", "tasks"][..], "tasks"),
        (&["meals", "sample"][..], "sample"),
        (&[""][..], ""),
    ] {
        assert_eq!(
            outcome(vec![Query {
                callers,
                ..query("item", &["label"])
            }]),
            Err(DeclarationError::InvalidQueryCaller {
                query: "item",
                module,
            }),
            "{callers:?}"
        );
    }
}

#[test]
fn every_query_error_names_its_rule_and_its_item() {
    assert_eq!(
        DeclarationError::QueryOfUndeclaredTable {
            query: "item",
            table: "absent",
        }
        .to_string(),
        "a query reads a table the module does not declare: item (absent)"
    );
    assert_eq!(
        DeclarationError::InvalidQueryField {
            query: "item",
            field: "taint",
        }
        .to_string(),
        "a query returns a field its table does not declare, or a field twice: item (taint)"
    );
    assert_eq!(
        DeclarationError::InvalidQueryCaller {
            query: "item",
            module: "sample",
        }
        .to_string(),
        "a query's access list names another module at most once: item (\"sample\")"
    );
    assert_eq!(
        DeclarationError::DuplicateQuery { query: "item" }.to_string(),
        "two queries share a name: item"
    );
}

#[test]
fn a_read_record_gives_the_fields_its_query_names() {
    let id = Id::from_bytes([0x01, 0x92, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 1])
        .expect("a v7 id");
    let record = ReadRecord {
        id,
        fields: vec![
            ("label", Value::Text("Pommes".into())),
            ("quantity", Value::Null),
        ],
    };
    assert_eq!(record.field("label"), Some(&Value::Text("Pommes".into())));
    assert_eq!(record.field("quantity"), Some(&Value::Null));
    assert_eq!(record.field("status"), None);
}

// Story 3.9: the module port's handler table.

fn run_nothing(_: &ToolCall<'_>, _: &mut dyn Records) -> Result<(), WriteError> {
    Ok(())
}

fn undo_nothing(_: &UndoCall<'_>, _: &mut dyn Records) -> Result<(), WriteError> {
    Ok(())
}

fn consume_nothing(_: &Event<'_>, _: &mut dyn Records) -> Result<(), WriteError> {
    Ok(())
}

/// `VALID` with tools of each kind, two of them naming one undo handler, and two consumers.
fn with_code_to_bind() -> ModuleDeclaration {
    let second_cart = Tool {
        name: "refill_cart",
        ..CART_TOOL
    };
    ModuleDeclaration {
        tools: leak(vec![
            READ_TOOL,
            WRITE_TOOL,
            CART_TOOL,
            second_cart,
            LIGHT_TOOL,
        ]),
        consumers: leak(vec![
            consumer("react", "tasks.task.added"),
            consumer("forget", "tasks.task.removed"),
        ]),
        ..VALID
    }
}

/// A function for every name `declaration` holds, each once.
fn code_of(declaration: &ModuleDeclaration) -> ModuleCode {
    let mut undo: Vec<&'static str> = Vec::new();
    for name in declaration
        .tools
        .iter()
        .filter_map(|tool| tool.undo_handler)
    {
        if !undo.contains(&name) {
            undo.push(name);
        }
    }
    ModuleCode {
        module: declaration.name,
        tools: leak(
            declaration
                .tools
                .iter()
                .map(|tool| ToolHandler {
                    tool: tool.name,
                    run: run_nothing,
                })
                .collect(),
        ),
        undo_handlers: leak(
            undo.into_iter()
                .map(|name| UndoHandler {
                    name,
                    undo: undo_nothing,
                })
                .collect(),
        ),
        consumers: leak(
            declaration
                .consumers
                .iter()
                .map(|consumer| ConsumerHandler {
                    consumer: consumer.name,
                    consume: consume_nothing,
                })
                .collect(),
        ),
    }
}

#[test]
fn code_bound_to_every_name_of_its_declaration_is_accepted() {
    let declaration = with_code_to_bind();
    let code = code_of(&declaration);
    assert_eq!(code.check(&declaration), Ok(()));
    assert_eq!(
        code.undo_handlers.len(),
        2,
        "two tools share one undo handler"
    );
    for tool in declaration.tools {
        assert_eq!(
            code.tool(tool.name).map(|bound| bound.tool),
            Some(tool.name)
        );
    }
    assert_eq!(
        code.undo_handler("empty_cart").map(|bound| bound.name),
        Some("empty_cart")
    );
    assert_eq!(
        code.consumer("forget").map(|bound| bound.consumer),
        Some("forget")
    );
    assert!(code.tool("unknown").is_none());
    assert!(code.undo_handler("unknown").is_none());
    assert!(code.consumer("unknown").is_none());
    let nothing_to_bind = ModuleDeclaration {
        tools: &[],
        consumers: &[],
        ..VALID
    };
    let empty = ModuleCode {
        module: VALID.name,
        tools: &[],
        undo_handlers: &[],
        consumers: &[],
    };
    assert_eq!(empty.check(&nothing_to_bind), Ok(()));
    assert_eq!(
        empty.check(&VALID),
        Err(BindingError::MissingTool {
            tool: VALID.tools[0].name
        })
    );
}

/// The handlers of `handlers` but the one at `index`.
fn all_but<T: Copy>(handlers: &[T], index: usize) -> &'static [T] {
    leak(
        handlers
            .iter()
            .enumerate()
            .filter(|(other, _)| *other != index)
            .map(|(_, handler)| *handler)
            .collect(),
    )
}

/// `handlers` with the one at `index` once more.
fn doubled<T: Copy>(handlers: &[T], index: usize) -> &'static [T] {
    leak([handlers, &[handlers[index]]].concat())
}

/// Every name the declaration holds needs exactly one function, and no function may name what the
/// declaration does not hold: checked for each tool, undo handler and consumer in turn, by
/// leaving its function out and by binding it twice, then for a function of each kind bound to a
/// name of nothing.
#[test]
fn code_that_misses_doubles_or_invents_a_name_is_refused() {
    let declaration = with_code_to_bind();
    let code = code_of(&declaration);
    for (index, handler) in code.tools.iter().enumerate() {
        let tool = handler.tool;
        let missing = ModuleCode {
            tools: all_but(code.tools, index),
            ..code
        };
        assert_eq!(
            missing.check(&declaration),
            Err(BindingError::MissingTool { tool })
        );
        let twice = ModuleCode {
            tools: doubled(code.tools, index),
            ..code
        };
        assert_eq!(
            twice.check(&declaration),
            Err(BindingError::DuplicateTool { tool })
        );
    }
    for (index, handler) in code.undo_handlers.iter().enumerate() {
        let name = handler.name;
        let missing = ModuleCode {
            undo_handlers: all_but(code.undo_handlers, index),
            ..code
        };
        assert_eq!(
            missing.check(&declaration),
            Err(BindingError::MissingUndoHandler { name })
        );
        let twice = ModuleCode {
            undo_handlers: doubled(code.undo_handlers, index),
            ..code
        };
        assert_eq!(
            twice.check(&declaration),
            Err(BindingError::DuplicateUndoHandler { name })
        );
    }
    for (index, handler) in code.consumers.iter().enumerate() {
        let consumer = handler.consumer;
        let missing = ModuleCode {
            consumers: all_but(code.consumers, index),
            ..code
        };
        assert_eq!(
            missing.check(&declaration),
            Err(BindingError::MissingConsumer { consumer })
        );
        let twice = ModuleCode {
            consumers: doubled(code.consumers, index),
            ..code
        };
        assert_eq!(
            twice.check(&declaration),
            Err(BindingError::DuplicateConsumer { consumer })
        );
    }
    let unknown_tool = ToolHandler {
        tool: "nothing",
        run: run_nothing,
    };
    let unknown_undo = UndoHandler {
        name: "nothing",
        undo: undo_nothing,
    };
    let unknown_consumer = ConsumerHandler {
        consumer: "nothing",
        consume: consume_nothing,
    };
    let invented = [
        (
            ModuleCode {
                tools: leak([code.tools, &[unknown_tool]].concat()),
                ..code
            },
            BindingError::UnknownTool { tool: "nothing" },
        ),
        (
            ModuleCode {
                undo_handlers: leak([code.undo_handlers, &[unknown_undo]].concat()),
                ..code
            },
            BindingError::UnknownUndoHandler { name: "nothing" },
        ),
        (
            ModuleCode {
                consumers: leak([code.consumers, &[unknown_consumer]].concat()),
                ..code
            },
            BindingError::UnknownConsumer {
                consumer: "nothing",
            },
        ),
        (
            ModuleCode {
                module: "tasks",
                ..code
            },
            BindingError::OtherModule { module: "tasks" },
        ),
    ];
    for (code, error) in invented {
        assert_eq!(code.check(&declaration), Err(error));
    }
}

#[test]
fn every_binding_error_names_its_rule_and_its_item() {
    let errors = [
        BindingError::OtherModule { module: "tasks" },
        BindingError::MissingTool { tool: "add_item" },
        BindingError::UnknownTool { tool: "add_item" },
        BindingError::DuplicateTool { tool: "add_item" },
        BindingError::MissingUndoHandler { name: "empty_cart" },
        BindingError::UnknownUndoHandler { name: "empty_cart" },
        BindingError::DuplicateUndoHandler { name: "empty_cart" },
        BindingError::MissingConsumer { consumer: "react" },
        BindingError::UnknownConsumer { consumer: "react" },
        BindingError::DuplicateConsumer { consumer: "react" },
    ];
    for error in errors {
        let shown = error.to_string();
        assert!(shown.starts_with(error.rule()), "{shown}");
        assert!(
            ["tasks", "add_item", "empty_cart", "react"]
                .iter()
                .any(|item| shown.ends_with(&format!(": {item}"))),
            "{shown}"
        );
    }
    let mut rules: Vec<&str> = errors.iter().map(|error| error.rule()).collect();
    rules.sort_unstable();
    rules.dedup();
    assert_eq!(
        rules.len(),
        errors.len(),
        "each error has a rule of its own"
    );
}

#[test]
fn a_tool_call_and_an_undo_call_give_what_they_hold() {
    let arguments = [
        ("label", Value::Text("Pommes".into())),
        ("quantity", Value::Integer(3)),
    ];
    let call = ToolCall::new(&arguments);
    assert_eq!(call.arguments().len(), 2);
    assert_eq!(call.argument("quantity"), Some(&Value::Integer(3)));
    assert_eq!(call.argument("unknown"), None);
    let id = Id::from_bytes([
        0x01, 0x7f, 0x22, 0xe2, 0x79, 0xb0, 0x7c, 0xc3, 0x98, 0xc4, 0xdc, 0x0c, 0x0c, 0x07, 0x39,
        0x8f,
    ])
    .expect("a UUIDv7");
    let call_id = CallId::from(id);
    let effects = [UndoneEffect {
        id,
        effect: "cart_add",
        idempotency_key: b"key",
        payload: b"",
    }];
    let undo = UndoCall::new("prepare_cart", call_id, &effects);
    assert_eq!(undo.tool(), "prepare_cart");
    assert_eq!(undo.call_id(), call_id);
    assert_eq!(undo.effects(), &effects[..]);
}

/// Story 4.3, AC5 (AD-4): what a module's code is handed, the port of this crate, names no file,
/// path or key: a module receives the record port of its call over a handle the Core opened in
/// its partition, never a key, a key text or a path to one. The crate's sources outside its tests
/// name none of the types or modules that would carry one.
#[test]
fn the_module_port_names_no_key_and_no_path() {
    const CARRIERS: [&str; 9] = [
        "std::path",
        "std::fs",
        "Path",
        "PathBuf",
        "OsStr",
        "File",
        "FileKey",
        "FileKeying",
        "SymmetricKey",
    ];
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut read = 0;
    for entry in std::fs::read_dir(&source).expect("source directory") {
        let path = entry.expect("entry").path();
        if path.file_name().is_some_and(|name| name == "tests.rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("source file");
        read += 1;
        for line in text
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
        {
            for carrier in CARRIERS {
                let named = line.match_indices(carrier).any(|(index, _)| {
                    let before = line[..index].chars().next_back();
                    let after = line[index + carrier.len()..].chars().next();
                    !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
                        && !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
                });
                assert!(!named, "{} names {carrier}: {line}", path.display());
            }
        }
    }
    assert!(read > 1, "the check read the crate's sources");
}
