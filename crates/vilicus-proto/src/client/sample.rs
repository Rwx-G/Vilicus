//! A record that has every form of a value of the client API, whose own types do not have them all yet. The tests
//! make the vectors of it, and the fuzz target of the JSON reads it. No release has it.

use vilicus_types::{CallId, Id, RetryClass, UtcMillis};

use crate::client::Call;
use crate::client::json::MAX_SAFE_INTEGER;
use crate::session::{SESSION_SECRET_LEN, SessionSecret};
use crate::wire::ByteString;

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
        /// The id of a call.
        call: CallId,
        /// An instant.
        at: UtcMillis,
        /// Bytes.
        bytes: ByteString,
        /// A closed set.
        class: RetryClass,
        /// Choices, in a list. The field has the name of a keyword.
        r#type: Vec<Choice>,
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

/// The id of a sample.
pub fn id() -> Id {
    Id::parse("017f22e2-79b0-7cc3-98c4-dc0c0c07398f").expect("an id")
}

/// The session of a sample.
pub fn session() -> SessionSecret {
    SessionSecret::from_bytes([0xfb; SESSION_SECRET_LEN])
}

/// The id of a call that is no UUIDv7: one a client got at random.
pub fn call_id() -> CallId {
    CallId::parse("5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a").expect("a call id")
}

/// Values whose JSON is replayed in JavaScript: each form at its ends, and with what it may leave out.
pub fn accepted() -> Vec<Sample> {
    let least = Sample {
        flag: false,
        small: 0,
        large: 0,
        text: String::new(),
        id: id(),
        call: call_id(),
        at: UtcMillis::MIN,
        bytes: ByteString(Vec::new()),
        class: RetryClass::Retryable,
        r#type: Vec::new(),
        nested: None,
        note: None,
    };
    let most = Sample {
        flag: true,
        small: u16::MAX,
        large: u64::MAX,
        text: "\u{e9}\u{1f3e0} \"\\/\u{8}\t\n\u{c}\r\u{1}\u{1f}\u{7f}\u{2028}</script>".to_owned(),
        call: id().into(),
        at: UtcMillis::MAX,
        bytes: ByteString((0..=255).collect()),
        class: RetryClass::UnknownOutcome,
        r#type: vec![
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

/// A call of a sample.
pub fn call() -> Call<Nested> {
    Call {
        call_id: call_id(),
        body: Nested { flag: true },
    }
}
