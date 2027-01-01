//! The arguments of a tool of a module, held to its declaration (FR-58, I40, Story 10.2).
//!
//! A module reads no JSON: its function is given a [`ToolCall`](vilicus_module_api::ToolCall), whose values come from
//! here. So the arguments of every tool are of a closed type, the one it declares, and no module can leave it open.

use std::collections::BTreeMap;

use vilicus_module_api::{Field, FieldKind, PARTITION_ARGUMENT, Structured, Tool, Value};
use vilicus_proto::mcp::{Arguments, Fault, Scalar};
use vilicus_types::Id;

use crate::pipeline::name_of;
use crate::tokens::Reach;

/// The values of the arguments of a tool, each with its name.
type Read = Vec<(&'static str, Value)>;

/// The arguments of `tool` that `given` has, in the order of its declaration. A field the tool does not declare is
/// refused, and so is one that is there twice, one that is missing and is not optional, and a value its declaration does
/// not take. A UUID is its text. One that may be left out has no `null` in its place.
pub fn read_arguments(tool: &Tool, given: &Arguments) -> Result<Vec<(&'static str, Value)>, Fault> {
    read_fields(tool, given.fields()?)
}

/// The partition that a call of `tool` with `given` names, which every call does, and its arguments as
/// [`read_arguments`] has them.
pub(crate) fn read_call(tool: &Tool, given: &Arguments) -> Result<(Reach, Read), Fault> {
    let mut given = given.fields()?;
    let Some(Scalar::Text(named)) = given.remove(PARTITION_ARGUMENT) else {
        return Err(Fault::InvalidParams);
    };
    let reach = [Reach::Own, Reach::Household]
        .into_iter()
        .find(|reach| name_of(*reach) == named)
        .ok_or(Fault::InvalidParams)?;
    Ok((reach, read_fields(tool, given)?))
}

fn read_fields(tool: &Tool, mut given: BTreeMap<String, Scalar>) -> Result<Read, Fault> {
    let mut read = Vec::with_capacity(tool.arguments.len());
    for field in tool.arguments {
        let value = match given.remove(field.name) {
            Some(value) => value_of(field, value).ok_or(Fault::InvalidParams)?,
            None if field.optional => continue,
            None => return Err(Fault::InvalidParams),
        };
        field
            .check_value(&value)
            .map_err(|_| Fault::InvalidParams)?;
        read.push((field.name, value));
    }
    if given.is_empty() {
        Ok(read)
    } else {
        Err(Fault::InvalidParams)
    }
}

/// `None` for a text that is no UUID, where one is declared.
fn value_of(field: &Field, given: Scalar) -> Option<Value> {
    Some(match (given, field.kind) {
        (Scalar::Text(text), FieldKind::Structured(Structured::Uuid)) => {
            Value::Blob(text.parse::<Id>().ok()?.to_bytes().to_vec())
        }
        (Scalar::Text(text), _) => Value::Text(text),
        (Scalar::Integer(number), _) => Value::Integer(number),
    })
}

#[cfg(test)]
mod tests;
