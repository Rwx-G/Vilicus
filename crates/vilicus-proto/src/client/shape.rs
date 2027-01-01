//! The shape of a type of the client API: what its JSON looks like, from which that JSON is read and written
//! and the TypeScript printed.
//!
//! The traits here are public in a private module: a type outside this crate cannot have a shape, so none can
//! be sent to a client that is not declared here (Story 7.2, AC1).

use vilicus_types::{
    CallId, CertificateSource, DeadlineKind, Id, Language, Principal, RetryClass, SuspensionCause,
    Tier, UtcMillis,
};

use crate::value::Cbor;
use crate::wire::{ByteString, DecodeError, Fields, Wire};

/// How a value is written in JSON. Built at compile time, so a type cannot hold itself.
#[derive(Debug, PartialEq, Eq)]
pub enum Shape {
    /// `true` or `false`.
    Bool,
    /// A number: the type has no value that JavaScript cannot hold exactly.
    Number,
    /// The decimal digits of a `u64`.
    Uint64,
    /// Text.
    Text,
    /// An [`Id`].
    Id,
    /// A [`CallId`].
    CallId,
    /// A [`UtcMillis`].
    Time,
    /// A [`ByteString`].
    Bytes,
    /// Names of a set that grows within one version of the path, so that a client may get one it does not know.
    Open(&'static Shape),
    /// What a [`Call`](super::Call) carries beside its id.
    Body(&'static Shape),
    /// An array.
    List(&'static Shape),
    /// One name of a closed set.
    Names {
        /// The name of the set.
        name: &'static str,
        /// Its members.
        names: &'static [&'static str],
    },
    /// An object with these fields.
    Record {
        /// The name of the type.
        name: &'static str,
        /// Its doc comment, by lines.
        #[cfg(test)]
        doc: &'static [&'static str],
        /// Its fields, in the order they are written.
        fields: &'static [Field],
    },
    /// An object whose `kind` says which variant it is.
    Choice {
        /// The name of the type.
        name: &'static str,
        /// Its doc comment, by lines.
        #[cfg(test)]
        doc: &'static [&'static str],
        /// Its variants.
        variants: &'static [Variant],
    },
}

/// A field of a record.
#[derive(Debug, PartialEq, Eq)]
pub struct Field {
    /// Its name, in Rust, on the wire and in JSON.
    pub name: &'static str,
    /// Its doc comment, by lines.
    #[cfg(test)]
    pub doc: &'static [&'static str],
    /// Whether it may be absent.
    pub is_optional: bool,
    /// The shape of its value.
    pub shape: &'static Shape,
}

/// A variant of a choice.
#[derive(Debug, PartialEq, Eq)]
pub struct Variant {
    /// Its name, on the wire and in JSON.
    pub name: &'static str,
    /// Its doc comment, by lines.
    #[cfg(test)]
    pub doc: &'static [&'static str],
    /// The shape of what it carries: one, or none.
    pub payload: &'static [&'static Shape],
}

/// The name a field has on the wire, in JSON and in TypeScript: that in Rust, where a keyword is written raw.
pub const fn field_name(name: &'static str) -> &'static str {
    match name.as_bytes() {
        [b'r', b'#', ..] => name.split_at(2).1,
        _ => name,
    }
}

/// A type that `client_type!` declares, or a [`Call`](super::Call) of one. Text, a number or a list alone is
/// none, so nothing of the kind can be the whole of an answer.
pub trait Declared {}

/// A type that has a shape.
pub trait Shaped: Sized {
    /// It.
    const SHAPE: Shape;
}

/// What a field can hold: a type that has a shape, or an `Option` of one, which is then absent for `None`.
pub trait Part: Sized {
    /// Whether the field may be absent.
    const IS_OPTIONAL: bool;
    /// The shape of the field when it is there.
    const PART: &'static Shape;

    /// What is sent, `None` when the field is absent.
    fn sent(&self) -> Option<Cbor>;

    /// Takes the field `name` of a record.
    fn take(fields: &mut Fields<'_>, name: &'static str) -> Result<Self, DecodeError>;
}

impl<T: Shaped + Wire> Part for T {
    const IS_OPTIONAL: bool = false;
    const PART: &'static Shape = &T::SHAPE;

    fn sent(&self) -> Option<Cbor> {
        Some(self.to_cbor())
    }

    fn take(fields: &mut Fields<'_>, name: &'static str) -> Result<Self, DecodeError> {
        fields.required(name)
    }
}

impl<T: Shaped + Wire> Part for Option<T> {
    const IS_OPTIONAL: bool = true;
    const PART: &'static Shape = &T::SHAPE;

    fn sent(&self) -> Option<Cbor> {
        self.as_ref().map(Wire::to_cbor)
    }

    fn take(fields: &mut Fields<'_>, name: &'static str) -> Result<Self, DecodeError> {
        fields.optional(name)
    }
}

impl<T: Shaped> Shaped for Vec<T> {
    const SHAPE: Shape = Shape::List(&T::SHAPE);
}

macro_rules! shapes {
    ($($type:ty => $shape:ident),+ $(,)?) => {
        $(
            impl Shaped for $type {
                const SHAPE: Shape = Shape::$shape;
            }
        )+
    };
}

shapes!(
    bool => Bool,
    u16 => Number,
    u64 => Uint64,
    String => Text,
    Id => Id,
    CallId => CallId,
    UtcMillis => Time,
    ByteString => Bytes,
);

/// Gives closed sets of `vilicus-types` their shape.
macro_rules! named_sets {
    ($($set:ident),+ $(,)?) => {
        $(
            impl Shaped for $set {
                const SHAPE: Shape = Shape::Names {
                    name: stringify!($set),
                    names: &{
                        let mut names = [""; Self::ALL.len()];
                        let mut index = 0;
                        while index < names.len() {
                            names[index] = Self::ALL[index].as_str();
                            index += 1;
                        }
                        names
                    },
                };
            }
        )+
    };
}

named_sets!(
    RetryClass,
    CertificateSource,
    Language,
    SuspensionCause,
    DeadlineKind,
    Principal,
    Tier
);
