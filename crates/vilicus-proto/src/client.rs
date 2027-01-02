//! The client API: what a browser, and later an app, sends and gets (spine AD-14; D179).
//!
//! Each type is declared once, by `client_type!`. The declaration gives the Rust type, its [`Wire`] mapping
//! towards the Core, and its shape. The JSON is read and written by that shape alone, and the TypeScript is
//! printed from it (`client/typescript.rs`), so none of the three can say something else than the others.
//! [`ROUTES`] lists the requests, [`ApiError`] the errors.
//!
//! # What JSON carries what
//!
//! | Rust | JSON | Why |
//! |---|---|---|
//! | `bool`, `String` | itself; text is NFC | the canonical profile takes no other text, and nothing is repaired |
//! | `u16` | a number | JavaScript holds each value exactly. TypeScript has no type for its range, 0 to 65535: this side refuses the others |
//! | `u64` | its decimal digits, as text | JavaScript rounds a number beyond 2^53 without a word |
//! | [`Id`], [`CallId`] | lowercase hyphenated text | spine conventions, Ids |
//! | [`UtcMillis`] | RFC 3339, in UTC, with three decimals | spine conventions, Time; what `Date.toISOString` writes |
//! | [`ByteString`] | base64url without padding | each byte string has one text |
//! | `Vec<T>` | an array | |
//! | `Option<T>`, for a field | the field, or no field | `null` is refused everywhere: "none" has one form |
//! | a closed set | one of its names | |
//! | a choice | `{"kind": name}`, with `"value"` for what it carries | TypeScript tells the variants apart by `kind` |
//!
//! No other type has a shape, so a field of another one does not compile: an integer is added here with the
//! form it needs. On the way in, a field that is not declared, one given twice, a number with a fraction or an
//! exponent, and a second way to write a value are refused.
//!
//! A request that may change something is sent in a [`Call`].
//!
#![doc = include_str!("client/compatibility.md")]
//!
//! [`Wire`]: crate::Wire
//! [`Id`]: vilicus_types::Id
//! [`CallId`]: vilicus_types::CallId
//! [`UtcMillis`]: vilicus_types::UtcMillis
//! [`ByteString`]: crate::wire::ByteString

use unicode_normalization::UnicodeNormalization;
use vilicus_types::{
    CertificateSource, DeadlineKind, Id, Language, Principal, SuspensionCause, Tier, UtcMillis,
};

use crate::wire::ByteString;

mod call;
mod error;
mod json;
mod route;
mod shape;
#[cfg(test)]
mod typescript;

pub use call::Call;
pub use error::ApiError;
pub use json::{ClientJson, ClientType, JsonRefused};
pub(crate) use json::{base64url, bytes as from_base64url};
pub use route::{
    Ask, Asked, BY_ITSELF, LinksOf, Made, MadeOf, Method, ROUTES, ReadRequest, Route, read_signed,
};

/// Port of the origin of external content, on the name of the instance (D139, D182).
pub const CONTENT_PORT: u16 = 8443;

/// What the paths of that origin begin with; `/`, the id of a record, `/` and a ticket for it follow.
pub const CONTENT_PATH: &str = "/external-content";

/// Writes `value` as a client gets it.
pub fn to_json<T: ClientType>(value: &T) -> ClientJson {
    json::shaped(&value.to_cbor(), &T::SHAPE)
}

/// Reads what a client sent. Whoever reads `bytes` bounds their number.
pub fn from_json<T: ClientType>(bytes: &[u8]) -> Result<T, JsonRefused> {
    json::from_bytes(bytes)
}

/// Declares a type of the client API: a record, `Name { field: Type, .. }`, or a choice,
/// `Name [ Variant => "name", Variant(Type) => "name", .. ]`. Every part has its doc comment, which the
/// TypeScript has too.
macro_rules! client_type {
    (
        $(#[doc = $doc:literal])*
        $name:ident {
            $(
                $(#[doc = $field_doc:literal])*
                $field:ident: $type:ty
            ),+ $(,)?
        }
    ) => {
        $(#[doc = $doc])*
        #[derive(Clone, PartialEq, Eq)]
        pub struct $name {
            $(
                $(#[doc = $field_doc])*
                pub $field: $type,
            )+
        }

        hides_contents!($name);

        impl $crate::client::shape::Declared for $name {}

        impl $crate::wire::Wire for $name {
            fn to_cbor(&self) -> $crate::value::Cbor {
                use $crate::client::shape::{Part, field_name};
                $crate::wire::record(
                    [$((field_name(stringify!($field)), self.$field.sent())),+]
                        .into_iter()
                        .filter_map(|(name, value)| Some((name, value?))),
                )
            }

            fn from_cbor(value: &$crate::value::Cbor) -> Result<Self, $crate::wire::DecodeError> {
                use $crate::client::shape::{Part, field_name};
                let mut fields = $crate::wire::Fields::open(value, stringify!($name))?;
                let read = Self {
                    $($field: <$type as Part>::take(&mut fields, field_name(stringify!($field)))?,)+
                };
                fields.finish()?;
                Ok(read)
            }
        }

        impl $crate::client::shape::Shaped for $name {
            const SHAPE: $crate::client::shape::Shape = $crate::client::shape::Shape::Record {
                name: stringify!($name),
                #[cfg(test)]
                doc: &[$($doc),*],
                fields: &[$(
                    $crate::client::shape::Field {
                        name: $crate::client::shape::field_name(stringify!($field)),
                        #[cfg(test)]
                        doc: &[$($field_doc),*],
                        is_optional: <$type as $crate::client::shape::Part>::IS_OPTIONAL,
                        shape: <$type as $crate::client::shape::Part>::PART,
                    }
                ),+],
            };
        }
    };
    (
        $(#[doc = $doc:literal])*
        $name:ident [
            $(
                $(#[doc = $variant_doc:literal])*
                $variant:ident $(($payload:ty))? => $text:literal
            ),+ $(,)?
        ]
    ) => {
        $(#[doc = $doc])*
        #[derive(Clone, PartialEq, Eq)]
        pub enum $name {
            $(
                $(#[doc = $variant_doc])*
                $variant $(($payload))?,
            )+
        }

        hides_contents!($name);

        impl $crate::client::shape::Declared for $name {}

        impl $crate::wire::Wire for $name {
            fn to_cbor(&self) -> $crate::value::Cbor {
                match self {
                    $(
                        Self::$variant $((second!($payload, payload)))? => {
                            let payloads: Vec<$crate::value::Cbor> =
                                vec![$(<$payload as $crate::wire::Wire>::to_cbor(payload))?];
                            match payloads.into_iter().next() {
                                Some(payload) => $crate::wire::tagged($text, payload),
                                None => $crate::value::Cbor::from($text),
                            }
                        }
                    )+
                }
            }

            fn from_cbor(value: &$crate::value::Cbor) -> Result<Self, $crate::wire::DecodeError> {
                const TYPE: &str = stringify!($name);
                let read = $crate::wire::variant(value, TYPE)?;
                match read.name {
                    $(
                        $text => {
                            let payloads: &[&str] = &[$(stringify!($payload))?];
                            if payloads.is_empty() {
                                read.no_payload(TYPE)?;
                            }
                            Ok(Self::$variant $((
                                <$payload as $crate::wire::Wire>::from_cbor(read.payload(TYPE)?)?
                            ))?)
                        }
                    )+
                    _ => Err(read.unknown(TYPE)),
                }
            }
        }

        impl $crate::client::shape::Shaped for $name {
            const SHAPE: $crate::client::shape::Shape = $crate::client::shape::Shape::Choice {
                name: stringify!($name),
                #[cfg(test)]
                doc: &[$($doc),*],
                variants: &[$(
                    $crate::client::shape::Variant {
                        name: $text,
                        #[cfg(test)]
                        doc: &[$($variant_doc),*],
                        payload: &[$(&<$payload as $crate::client::shape::Shaped>::SHAPE)?],
                    }
                ),+],
            };
        }
    };
}

/// `Debug` that names the type alone: a value may be a secret, or what a member wrote, which no log has.
macro_rules! hides_contents {
    ($name:ident) => {
        impl core::fmt::Debug for $name {
            fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                formatter
                    .debug_struct(stringify!($name))
                    .finish_non_exhaustive()
            }
        }
    };
}

/// Its second argument, once for each repetition of the first.
macro_rules! second {
    ($first:ty, $second:tt) => {
        $second
    };
}

mod alert;
#[cfg(any(test, feature = "testing"))]
pub mod sample;

pub use alert::{
    AboutAccountChange, AboutAcknowledgement, AboutAddedAdult, AboutAdmittedAdult, AboutClocks,
    AboutConsumer, AboutCutLog, AboutDeadLetter, AboutEnd, AboutEndedAddition, AboutEnrollment,
    AboutExposure, AboutExposureAsked, AboutFile, AboutKillSwitch, AboutMember, AboutMoment,
    AboutNamedServer, AboutNewMember, AboutOwnAccountChange, AboutPairedDevice, AboutRecipient,
    AboutReenrollment, AboutRefusedAdult, AboutRemovedServer, AboutReplacedLog, AboutServer,
    AboutSocket, AboutSpace, AboutSuspension, AboutTakenOverAddition, AlertList, AlertSubject,
    AlertToAdministrator, AlertToAdults, SeenAlert, SeenAlerts, ShownAccountChange, ShownActor,
    ShownAlert, ShownMember, ShownPartition, UnseenAlerts,
};

client_type! {
    /// What anybody who reaches the Gateway may know of the instance.
    InstanceState {
        /// Whether it has its first administrator: a client shows the setup page until then.
        bootstrap_complete: bool,
        /// Until then: that the reverse proxy in front of the Gateway does not say who comes, so that nobody from the
        /// internet is turned away here. The Gateway says it, and the Core never does.
        is_proxy_silent: Option<bool>,
        /// Whether root did not confirm yet that its administrator is the operator: a passkey that is refused then says
        /// that somebody else may be. Whoever reaches the Gateway may know it, since they could see it from a sign-in.
        is_unconfirmed: Option<bool>,
    }
}

client_type! {
    /// How far the setup of the instance is, for the browser that asks.
    SetupState [
        /// This browser has to give the setup code first, which only who is at the host can read.
        CodeNeeded => "code_needed",
        /// This browser gave it, and has to say what the instance is called.
        NameNeeded => "name_needed",
        /// This browser gave it, and the instance has a name to be checked, which can still be another one.
        NameChosen(ChosenName) => "name_chosen",
        /// The instance has its name, under which the setup goes on.
        Named(SetupName) => "named",
    ]
}

client_type! {
    /// The name of the instance.
    SetupName {
        /// It, as a browser has it in an address.
        name: String,
        /// Whether root acknowledged that the memory of Vilicus can reach swap that is not known to be encrypted, and
        /// the Core started with that (Story 11.4).
        is_swap_accepted: Option<bool>,
    }
}

client_type! {
    /// What the instance is to be called, as the operator says it.
    NewName {
        /// The name, as a browser has it in an address: lower case, `xn--` for another script, no final dot.
        name: String,
        /// Where its certificate comes from.
        certificate_source: CertificateSource,
    }
}

client_type! {
    /// What the instance is to be called, until a browser reached it so.
    ChosenName {
        /// The name.
        name: String,
        /// Where its certificate comes from.
        certificate_source: CertificateSource,
        /// What the server has for that name. Absent until it looked.
        certificate: Option<CertificateFinding>,
        /// Whether the server has what it takes for a browser to reach it under that name.
        can_be_checked: bool,
    }
}

client_type! {
    /// What the server has for the name of the instance.
    CertificateFinding [
        /// It is behind a reverse proxy, which has the certificate.
        BehindProxy => "behind_proxy",
        /// A certificate that a browser may take, with its key.
        Ready(ReadyCertificate) => "ready",
        /// Neither a certificate nor a key.
        Missing => "missing",
        /// A certificate without its key, or a key without its certificate.
        Incomplete => "incomplete",
        /// What it was given cannot be read as a certificate and a key.
        Unreadable => "unreadable",
        /// The key is that of another certificate.
        OtherKey => "other_key",
        /// The certificate is for other names.
        OtherName => "other_name",
        /// The certificate is over.
        Expired => "expired",
        /// The certificate is good later, or the clock of the host is wrong.
        NotYetValid => "not_yet_valid",
        /// The certificate comes without that of the authority that gave it.
        ChainIncomplete => "chain_incomplete",
        /// It is refused for another reason, which the log of the host has.
        Refused => "refused",
    ]
}

client_type! {
    /// A certificate that a browser may take.
    ReadyCertificate {
        /// When it is over.
        valid_until: UtcMillis,
        /// Whether its authority vouches for itself: a device takes it only once it was told to trust that authority.
        has_own_authority: bool,
    }
}

client_type! {
    /// What only the server tells, to a browser that reached it under the name chosen for it.
    SetupMark {
        /// It is good once, for the browser that has the setup.
        mark: ByteString,
    }
}

client_type! {
    /// What shows that this browser reaches the instance under its name.
    ReachedName {
        /// The name.
        name: String,
        /// What it was told there.
        mark: ByteString,
    }
}

client_type! {
    /// The setup code, as a person typed it.
    SetupCode {
        /// Its text. Case, spaces and hyphens do not count.
        code: String,
    }
}

client_type! {
    /// What a browser gives `navigator.credentials.create` to make the first passkey of the instance, or that of a new
    /// member.
    NewPasskey {
        /// Comes back with the passkey. The key of the browser is signed for it.
        registration: ByteString,
        /// What the passkey is made for.
        challenge: ByteString,
        /// The relying party: the name of the instance.
        rp_id: String,
        /// What the passkey keeps, to say whose it is.
        user_handle: ByteString,
        /// The algorithms its key may have, the preferred one first.
        algorithms: Vec<PasskeyAlgorithm>,
        /// The id this browser has as a device of whoever the passkey is of, once that is stored.
        device: Id,
        /// What the new member is called, as it was confirmed. The administrator has no name.
        name: Option<String>,
        /// How many seconds are left to end the enrollment, as in [`SessionState::enrollment_seconds_left`].
        seconds_left: Option<u16>,
        /// How long the browser may ask the person, in seconds.
        timeout_seconds: u16,
    }
}

client_type! {
    /// An algorithm of the key of a passkey.
    PasskeyAlgorithm [
        /// ECDSA with P-256 and SHA-256: -7 in the COSE registry.
        Es256 => "es256",
        /// RSASSA-PKCS1-v1_5 with SHA-256: -257 there.
        Rs256 => "rs256",
    ]
}

client_type! {
    /// A new passkey and the key of the browser that made it, for the account that both are of.
    MadePasskey {
        /// The id of the registration.
        registration: ByteString,
        /// `clientDataJSON`.
        client_data: ByteString,
        /// `attestationObject`.
        attestation_object: ByteString,
        /// The public key of this browser, an uncompressed point of P-256.
        device_key: ByteString,
        /// That this browser holds its private half: its signature for this registration.
        device_proof: ByteString,
    }
}

client_type! {
    /// What became of the setup.
    SetupEnd [
        /// The instance has its administrator. There is no setup any more, and the administrator signs in.
        Ended => "ended",
    ]
}

client_type! {
    /// How far an administrator is who comes back with their recovery code.
    RecoveryStep [
        /// The admin token was good, and this browser may make them a passkey.
        PasskeyNext => "passkey_next",
        /// They have it, and nothing of what they had before is good any more.
        Recovered => "recovered",
    ]
}

client_type! {
    /// How far a member is who lost every passkey and kept their passphrase, for the browser that brought the token from
    /// the host. Nothing of what they had changes before the last step.
    Reenrollment {
        /// The name the others know them by.
        name: String,
        /// The language they chose.
        language: Language,
        /// How many seconds are left. What is not finished within them is over, and changed nothing.
        seconds_left: u16,
        /// What comes next.
        step: ReenrollmentStep,
    }
}

client_type! {
    /// What a re-enrollment waits for. The order is fixed, and none is left out.
    ReenrollmentStep [
        /// The passphrase of the member.
        Passphrase => "passphrase",
        /// Another passkey, and the key of this browser.
        Passkey => "passkey",
        /// A test of where they are alerted when no page is open.
        Destination(ReenrollmentDestination) => "destination",
        /// What of theirs is to stay. The rest goes as they answer.
        Keep(ReenrollmentChoice) => "keep",
        /// They have their passkey and this browser. They sign in on it once the command at the host says so.
        Done => "done",
    ]
}

client_type! {
    /// What a member who is re-enrolled is shown as their notifications are tested.
    ReenrollmentDestination {
        /// Where they are alerted. Absent when it is nowhere.
        stored: Option<OwnDestination>,
        /// The push server that the administrator uses.
        server: Option<PushServer>,
    }
}

client_type! {
    /// Which destination a member who is re-enrolled has tested.
    ReenrollmentTest [
        /// The one they have.
        Stored => "stored",
        /// Another one, which takes its place as the re-enrollment ends.
        Another(PushDestination) => "another",
    ]
}

client_type! {
    /// The ways in that a member had before they were re-enrolled.
    ReenrollmentChoice {
        /// Their passkeys.
        passkeys: Vec<OwnPasskey>,
        /// Their devices, but for one that nobody checked yet: that one goes.
        devices: Vec<ListedDevice>,
    }
}

client_type! {
    /// The ways in that stay, by the word of their member. Each other one goes, and every session with them.
    KeptWaysIn {
        /// The credential ids of passkeys.
        passkeys: Vec<ByteString>,
        /// The ids of devices.
        devices: Vec<Id>,
    }
}

client_type! {
    /// The passphrase of a member, typed to show that they are the one a token is for. It unlocks nothing.
    TypedPassphrase {
        /// It.
        passphrase: String,
    }
}

client_type! {
    /// What a browser gives an authenticator, to make the passkey of a member who is re-enrolled.
    ReenrollmentPasskey {
        /// It. An authenticator that has a passkey the instance still knows makes no other.
        asked: AnotherPasskey,
        /// The id this browser has as a device of theirs, once all is done.
        device: Id,
    }
}

client_type! {
    /// What a browser gives `navigator.credentials.get` to log a member in, or to have them show that it is still them.
    LoginChallenge {
        /// Comes back with the assertion.
        token: ByteString,
        /// What the passkey signs.
        challenge: ByteString,
        /// The relying party: the name of the instance.
        rp_id: String,
        /// How long the browser may ask the member, in seconds.
        timeout_seconds: u16,
    }
}

client_type! {
    /// What a passkey gave, each part as the browser has it.
    PasskeyAssertion {
        /// The id of the passkey.
        credential_id: ByteString,
        /// `clientDataJSON`.
        client_data: ByteString,
        /// `authenticatorData`.
        authenticator_data: ByteString,
        /// `signature`.
        signature: ByteString,
        /// `userHandle`.
        user_handle: ByteString,
    }
}

client_type! {
    /// What a paired device signs to have a session bound to it. It is good for a minute, once, and for that device.
    DeviceNonce {
        /// Comes back with the signature.
        token: ByteString,
        /// What the device signs, after a domain and its id.
        nonce: ByteString,
    }
}

client_type! {
    /// A browser that is to be paired with a member, by the code that the terminal of the host shows.
    DeviceToPair {
        /// The pairing code without its last group, which stays in the browser. Spaces and hyphens do not count.
        code: String,
        /// The public key of this browser, an uncompressed point of P-256.
        device_key: ByteString,
        /// That this browser holds its private half: its signature for this pairing, whose context is the digits of
        /// `code`.
        device_proof: ByteString,
    }
}

client_type! {
    /// That the code was right. The browser is paired with nobody before the number of its key was typed at the host.
    PendingDevice {
        /// The id this browser has as a device from then on.
        device: Id,
    }
}

client_type! {
    /// What became of a browser that brought a pairing code.
    PairingState [
        /// Nobody typed its number yet.
        Waiting => "waiting",
        /// It is paired. Its member signs in with a passkey.
        Paired(PairedDevice) => "paired",
        /// It is not paired, and will not be with that code.
        Over => "over",
    ]
}

client_type! {
    /// What a paired browser keeps beside its key.
    PairedDevice {
        /// What the passkeys of its member keep, to say whose they are. It opens nothing.
        user_handle: ByteString,
    }
}

client_type! {
    /// That a login comes from a paired device.
    DeviceProof {
        /// The id of the device.
        device: Id,
        /// The token of the nonce.
        token: ByteString,
        /// What the key of the device gave for it.
        signature: ByteString,
    }
}

client_type! {
    /// A login.
    Login {
        /// The token of the challenge.
        token: ByteString,
        /// What the passkey gave for it.
        assertion: PasskeyAssertion,
        /// What the device gave.
        device: DeviceProof,
    }
}

client_type! {
    /// A passkey that is checked while `vilicus bootstrap finish` runs, in a window that has nothing of the instance
    /// (D196). It opens no session.
    PasskeyCheck {
        /// The token of the challenge.
        token: ByteString,
        /// What the passkey gave for it.
        assertion: PasskeyAssertion,
    }
}

client_type! {
    /// That the passkey is that of the administrator.
    CheckNumber {
        /// What the command at the host asks for.
        number: String,
    }
}

client_type! {
    /// Who is logged in.
    SessionState {
        /// Their id. The administrator has one of their own, whoever they are as a member.
        member: Id,
        /// Which account it is.
        account: Account,
        /// How often the member is asked to show, with a passkey, that it is still them, in minutes.
        proof_minutes: u16,
        /// What the setup of the instance waits for, told to its administrator alone. Absent once it is finished.
        setup: Option<SetupStep>,
        /// What the enrollment waits for that this session is of. Absent in any other.
        enrollment: Option<EnrollmentStep>,
        /// How many seconds are left to end it, for a member whom another one adds: it is stored within them or not at
        /// all. Absent when the times of the session alone count.
        enrollment_seconds_left: Option<u16>,
        /// What every page says to them until they did something about it.
        notices: Vec<AccountNotice>,
    }
}

client_type! {
    /// Something about their own account that a member has to know. It keeps them from nothing.
    AccountNotice [
        /// They have one passkey: without it, or once it is refused, they have to be enrolled again or to use their
        /// recovery secret.
        OnePasskey => "one_passkey",
        /// Nothing told to them out of the browser has arrived for a day.
        NoDestination => "no_destination",
    ]
}

client_type! {
    /// What somebody sees of their own account, beside who they are.
    Profile {
        /// Their passkeys, in the order they were registered.
        passkeys: Vec<OwnPasskey>,
        /// How many browsers and devices are paired with them.
        devices: u16,
        /// Where they are alerted when no page is open. Absent when it is nowhere.
        destination: Option<OwnDestination>,
    }
}

client_type! {
    /// A passkey, to the member it is of.
    OwnPasskey {
        /// Its credential id.
        credential: ByteString,
        /// When it was registered.
        registered_at: UtcMillis,
        /// When it last opened a session. Absent when it never did.
        signed_in_at: Option<UtcMillis>,
        /// Whether whoever keeps it may copy it to other devices.
        is_synced: bool,
    }
}

client_type! {
    /// Where somebody is alerted, to themselves. The topic and the token are told to nobody again.
    OwnDestination {
        /// The host name of the server.
        host: String,
        /// Its port.
        port: u16,
        /// The language of what is sent there.
        language: Language,
        /// Since when it is this one: when what a test showed there was typed.
        confirmed_at: UtcMillis,
        /// Whether the last notification did not arrive.
        is_failing: bool,
    }
}

client_type! {
    /// What a browser gives an authenticator, to make another passkey for whoever is logged in.
    AnotherPasskey {
        /// Comes back with the passkey.
        registration: ByteString,
        /// What the passkey is made for.
        challenge: ByteString,
        /// The relying party: the name of the instance.
        rp_id: String,
        /// What the passkey keeps, to say whose it is: the same as the others of its member.
        user_handle: ByteString,
        /// The algorithms its key may have, the preferred one first.
        algorithms: Vec<PasskeyAlgorithm>,
        /// The passkeys there are. An authenticator that has one of them makes no other.
        held: Vec<ByteString>,
        /// How long the browser may ask the person, in seconds.
        timeout_seconds: u16,
    }
}

client_type! {
    /// Another passkey, as an authenticator made it. It is good for nothing before its member confirmed it.
    PasskeyToAdd {
        /// The id of the registration.
        registration: ByteString,
        /// `clientDataJSON`.
        client_data: ByteString,
        /// `attestationObject`.
        attestation_object: ByteString,
    }
}

client_type! {
    /// A passkey that its member wants to remove.
    PasskeyToRemove {
        /// Its credential id.
        credential: ByteString,
    }
}

client_type! {
    /// Another passphrase in the place of the one there is. Both are in this request alone, and nothing stores them.
    PassphraseChange {
        /// The one there is.
        current: String,
        /// The next one.
        chosen: String,
        /// Whether somebody else may know the one there is. The key of the member is another then too, and so is their
        /// recovery secret.
        with_keys: bool,
    }
}

client_type! {
    /// What comes next for a passphrase that was taken. Nothing changed yet.
    PassphraseNext [
        /// The next recovery secret, which is written down first.
        RecoverySecret(ShownSecret) => "recovery_secret",
        /// The member confirms the change.
        Confirmed(StepUpPrompt) => "confirmed",
    ]
}

client_type! {
    /// The language a member wants to read.
    ChosenLanguage {
        /// It.
        language: Language,
    }
}

client_type! {
    /// Which account a session is of.
    Account [
        /// That of the administration of the instance. It has no data of the household.
        Administrator => "administrator",
        /// That of a member of the household.
        Member(MemberAccount) => "member",
    ]
}

client_type! {
    /// A member, to themselves.
    MemberAccount {
        /// The name the others know them by.
        name: String,
        /// The language they chose, which the client uses from now on.
        language: Language,
        /// For how many minutes their data stays unlocked, rounded up. Absent when it is locked.
        unlocked_minutes: Option<u16>,
        /// The window that is proposed to them as they unlock, in minutes.
        window_minutes: u16,
        /// Whether they have what the household shares. A member who was added has their own data alone until an adult lets
        /// them in.
        has_household: bool,
    }
}

client_type! {
    /// An unlock, or another end for what is unlocked.
    UnlockRequest {
        /// The passphrase. It is in this request alone, and nothing stores it.
        passphrase: String,
        /// For how many minutes the data of the member is unlocked from now on: a day at most.
        minutes: u16,
    }
}

client_type! {
    /// What a member locks.
    LockScope [
        /// Their own data, in every browser of theirs and for what works for them.
        OwnData => "own_data",
    ]
}

client_type! {
    /// What an enrollment waits for once the new member has a passkey. The order is fixed, and none is left out.
    EnrollmentStep [
        /// The passphrase that unlocks their data.
        Passphrase => "passphrase",
        /// The secret that stands in for the passphrase when it is lost.
        RecoverySecret => "recovery_secret",
        /// Where Vilicus alerts them when no page is open.
        Destination(DestinationStep) => "destination",
    ]
}

client_type! {
    /// What a new member is offered as they say where they are to be alerted.
    DestinationStep {
        /// The push server that the administrator uses.
        server: Option<PushServer>,
    }
}

client_type! {
    /// A push server.
    PushServer {
        /// Its host name.
        host: String,
        /// Its port.
        port: u16,
    }
}

client_type! {
    /// Who is to be enrolled as a member.
    NewMember {
        /// The name the others are to know them by. It need not be the one they were given at birth.
        name: String,
        /// The language of their pages and of their alerts.
        language: Language,
    }
}

client_type! {
    /// Whom an enrollment token is for.
    NamedMember {
        /// As they were named at the host.
        member: NewMember,
        /// How many seconds are left to end the enrollment, as in [`SessionState::enrollment_seconds_left`].
        seconds_left: Option<u16>,
    }
}

client_type! {
    /// The passphrase of a new member. It is in this request alone, and nothing stores it.
    NewPassphrase {
        /// It.
        passphrase: String,
    }
}

client_type! {
    /// What the setup waits for once the instance has its administrator. The order is fixed, and none is left out.
    SetupStep [
        /// The administrator goes on at the server, which makes the admin recovery code.
        Server(ServerStep) => "server",
        /// The command at the server looks whether the administrator signed in with this browser, and ends there.
        SignedIn => "signed_in",
        /// Where Vilicus alerts the administrator when no page is open.
        Destination => "destination",
        /// The secret that opens the backups.
        BackupSecret => "backup_secret",
        /// After a recovery: whether the place where the administrator is alerted is still theirs, or which other one it
        /// is to be. It takes nothing from them meanwhile.
        DestinationAgain => "destination_again",
        /// The first member of the household.
        FirstMember => "first_member",
        /// Nothing that can be done here: the files on the server have a household that this instance does not know.
        OtherHousehold => "other_household",
    ]
}

client_type! {
    /// What the administrator does at the server.
    ServerStep {
        /// The number of this session. Absent until the server waits for one of a session (D196).
        number: Option<String>,
        /// Whether there is an admin recovery code, which works until the server has made the next one.
        has_code: bool,
    }
}

client_type! {
    /// A secret that the server made, to be written down. It is told once.
    ShownSecret {
        /// It, in groups with a hyphen between two.
        secret: String,
        /// The numbers of the groups to type back, from 1.
        groups: Vec<u16>,
    }
}

client_type! {
    /// What shows that a secret was written down.
    RetypedGroups {
        /// The groups that were asked for, in that order.
        groups: Vec<String>,
    }
}

client_type! {
    /// Where somebody wants to be alerted when no page is open: a topic of a push server that takes what ntfy
    /// takes. Whoever knows the topic and the token reads what comes there.
    PushDestination {
        /// The host name of the server.
        host: String,
        /// Its port.
        port: u16,
        /// The topic.
        topic: String,
        /// The access token, where the server asks for one.
        token: Option<String>,
        /// The language of what is sent there.
        language: Language,
    }
}

client_type! {
    /// What comes next for a destination that was given.
    DestinationNext [
        /// A test notification went there. Whoever it is for types the reference it shows.
        Typed => "typed",
        /// It would take the place of another one, so its owner confirms that first. The test goes there then.
        Confirmed(StepUpPrompt) => "confirmed",
    ]
}

client_type! {
    /// What was read in the test notification.
    TypedReference {
        /// The characters between its brackets.
        reference: String,
    }
}

client_type! {
    /// A session that was just opened.
    LoggedIn {
        /// The id of the session, which is part of what its device signs in each request. It opens nothing by itself.
        session: ByteString,
        /// Who is logged in.
        state: SessionState,
    }
}

client_type! {
    /// The id of a session, for the device that signed for the one it had before.
    SessionId {
        /// What the device signs from now on. The counter begins again.
        session: ByteString,
    }
}

client_type! {
    /// That something changed which the member may read. It says which record, and nothing of what is in it: the
    /// client reads that with a request it signs.
    Changed {
        /// Whether to read everything again that is shown. It is so for the first notice of a stream: what changed
        /// before it was told nowhere.
        everything: bool,
        /// The records that changed.
        records: Vec<ChangedRecord>,
    }
}

client_type! {
    /// A record that changed.
    ChangedRecord {
        /// Its id.
        id: Id,
        /// A number that goes up with each change told on this stream, and means nothing on another.
        version: u64,
    }
}

client_type! {
    /// That the member of a session is still there.
    SessionProof {
        /// The token of the challenge.
        token: ByteString,
        /// What the passkey gave for it.
        assertion: PasskeyAssertion,
    }
}

client_type! {
    /// What a logout ends.
    LogoutScope [
        /// The session of this browser. What the member unlocked stays unlocked until its own end.
        ThisSession => "this_session",
    ]
}

client_type! {
    /// What a member is asked to confirm with a passkey.
    StepUpPrompt {
        /// The id of the request, which comes back with the assertion.
        request_id: ByteString,
        /// The request itself, in the canonical bytes the Core executes. A client shows what they say, and sends
        /// back their SHA-256.
        request: ByteString,
        /// What the passkey signs.
        challenge: ByteString,
        /// The relying party: the name of the instance.
        rp_id: String,
        /// How long the browser may ask the member, in seconds.
        timeout_seconds: u16,
    }
}

client_type! {
    /// A confirmation.
    StepUp {
        /// The id of the request.
        request_id: ByteString,
        /// The SHA-256 of the request the member was shown.
        request_hash: ByteString,
        /// What the passkey gave for it.
        assertion: PasskeyAssertion,
    }
}

client_type! {
    /// What became of what a member confirmed.
    StepUpResult [
        /// It is done.
        Done => "done",
    ]
}

client_type! {
    /// A host of the household's own network that the server is to be let reach.
    DestinationToName {
        /// Its DNS name.
        host: String,
        /// The port.
        port: u16,
        /// The private range its addresses must fall in, as the first address of it, `/` and its length. A name that
        /// leads anywhere else is refused as the server connects.
        range: String,
    }
}

client_type! {
    /// A private destination that is to be taken back.
    DestinationToRemove {
        /// Its DNS name.
        host: String,
        /// The port.
        port: u16,
    }
}

client_type! {
    /// A private destination that is in force.
    NamedDestination {
        /// Its DNS name.
        host: String,
        /// The port.
        port: u16,
        /// The private range its addresses must fall in.
        range: String,
        /// When it was named.
        named_at: UtcMillis,
    }
}

client_type! {
    /// Every private destination that is in force.
    NamedDestinations {
        /// They are in the order they were named.
        destinations: Vec<NamedDestination>,
    }
}

client_type! {
    /// Until when an addition waits.
    AdditionDelay {
        /// It, on the clock of the server. While that clock is not trusted it may last longer.
        ends_at: UtcMillis,
    }
}

client_type! {
    /// How far the addition of an adult is.
    AdditionState [
        /// The delay in which an adult may refuse them lasts.
        Delay(AdditionDelay) => "delay",
        /// The delay goes on since the notifications of an adult do not arrive: until they do, and then at the latest.
        Unreached(AdditionDelay) => "unreached",
        /// The delay goes on since an adult is suspended: until they are not any more, and then at the latest.
        AdultSuspended(AdditionDelay) => "adult_suspended",
        /// They are suspended. The delay begins anew once that is lifted.
        Suspended => "suspended",
        /// No adult answers for them since a suspension. They wait until one takes the addition over.
        Orphaned => "orphaned",
        /// The delay is over, and nobody said at the server that they are the person who was named.
        Unchecked => "unchecked",
        /// They are admitted at the next unlock of an adult.
        Due => "due",
    ]
}

client_type! {
    /// An adult who was added, and has nothing of the household yet.
    PendingAddition {
        /// Who.
        member: Id,
        /// Their name, as it was given at the server.
        name: String,
        /// The name of the adult who answers for them. Absent for whoever waits themselves, and when that adult is no
        /// member any more.
        added_by: Option<String>,
        /// Whether the reader is that adult.
        is_own: bool,
        /// Whether the reader may refuse them.
        may_refuse: bool,
        /// When they enrolled.
        enrolled_at: UtcMillis,
        /// Whether somebody said at the server that they are the person who was named.
        is_checked: bool,
        /// How far it is.
        state: AdditionState,
    }
}

client_type! {
    /// A member as the instance admin sees them: who they are and how their account stands, and nothing of what is theirs
    /// (D5, D214).
    ListedMember {
        /// The name they chose, which somebody else typed.
        name: String,
        /// Whether their data is unlocked now.
        is_unlocked: bool,
        /// Whether they are suspended.
        is_suspended: bool,
        /// Whether they were added and wait to be admitted: they have no key of what the household shares yet.
        is_waiting: bool,
    }
}

client_type! {
    /// Every adult who was added and waits. An adult who waits sees themselves alone.
    PendingAdditions {
        /// They are in the order they were added.
        additions: Vec<PendingAddition>,
    }
}

client_type! {
    /// An adult who was added, of whom another one decides.
    AdditionToSettle {
        /// Who.
        member: Id,
    }
}

client_type! {
    /// The members of the household.
    MemberList {
        /// They are in the order they became members.
        members: Vec<ListedMember>,
    }
}

client_type! {
    /// A browser or another device that is paired with the member who asks (D220).
    ListedDevice {
        /// Its id, to remove it by.
        id: Id,
        /// When it was paired.
        paired_at: UtcMillis,
        /// When somebody last signed in on it, unless nobody did since it was paired.
        signed_in_at: Option<UtcMillis>,
        /// Whether somebody is signed in on it now.
        is_signed_in: bool,
        /// Whether it is the one that asks.
        is_this: bool,
    }
}

client_type! {
    /// Every device of the member who asks.
    DeviceList {
        /// They are in the order they were paired.
        devices: Vec<ListedDevice>,
    }
}

client_type! {
    /// A device of the member who asks that is to be theirs no more.
    DeviceToRemove {
        /// Its id.
        device: Id,
    }
}

client_type! {
    /// A device was removed, with its sessions.
    RemovedDevice {
        /// Whether it is the one that asked: nobody is signed in on it any more, and its key is good for nothing.
        was_this: bool,
    }
}

client_type! {
    /// A remote audit sink that is to be set, in the place of the one there is.
    SinkToSet {
        /// Where it takes the records: `https://`, a DNS name, a port unless it is 443, and a path.
        url: String,
    }
}

client_type! {
    /// The remote audit sink that is to be removed.
    SinkToRemove {
        /// Its DNS name.
        host: String,
        /// The port.
        port: u16,
    }
}

client_type! {
    /// The remote audit sink that is in force. Its path is not told: whoever knows it may be able to send there.
    SinkInForce {
        /// Its DNS name.
        host: String,
        /// The port.
        port: u16,
        /// When it was set.
        set_at: UtcMillis,
        /// When it last took a record; absent when it took none yet.
        taken_at: Option<UtcMillis>,
        /// Since when it takes none, while it does not.
        failing_since: Option<UtcMillis>,
    }
}

client_type! {
    /// Whether the instance has a remote audit sink.
    SinkStatus {
        /// The one it has.
        sink: Option<SinkInForce>,
    }
}

client_type! {
    /// Whom an entry of the audit log is of, for the member who reads it.
    AuditedFor [
        /// The member who reads it did it, or it was done for them, or somebody tried it in their name.
        Own => "own",
        /// Somebody at the host did it, or tried to, and typed a passphrase as that of the member who reads it. Whether it
        /// was them nobody knows.
        AtHost => "at_host",
        /// Vilicus did it by itself, to what is of the member who reads it.
        Itself => "itself",
        /// Nobody is named: somebody at the host did it, also where it is about the member who reads it, or somebody who
        /// showed no account.
        Nobody => "nobody",
        /// The instance admin did it, for the whole household.
        Administrator => "administrator",
        /// Somebody else who has an account did it, to everybody. Who it was is not said.
        SomebodyElse => "somebody_else",
    ]
}

client_type! {
    /// How an action of the audit log ended.
    AuditedOutcome [
        /// It was carried out.
        Done => "done",
        /// It was refused, for the reason of this code, and had no effect.
        Refused(String) => "refused",
        /// It failed, for the reason of this code.
        Failed(String) => "failed",
        /// Nobody knows whether it had its effect.
        Unknown => "unknown",
    ]
}

client_type! {
    /// The server of a private destination, which the instance admin named or took back. They wrote it, and not the
    /// member who reads it.
    AuditedServer {
        /// Its DNS name.
        host: String,
        /// The port.
        port: u16,
        /// The private range its addresses must fall in; absent for one that was taken back.
        range: Option<String>,
    }
}

client_type! {
    /// An entry of the audit log, as a member reads it. What the action was given is there as a hash alone.
    AuditedAction {
        /// When, on the clock of the server.
        at: UtcMillis,
        /// The kind of principal that acted.
        principal: Principal,
        /// Whom it is of.
        whose: AuditedFor,
        /// The name of the action, which may be of a tool that this client has no words for.
        name: String,
        /// Its tier.
        tier: Tier,
        /// How it ended.
        outcome: AuditedOutcome,
        /// What stands for its parameters: a hash under a key of the Core, which nobody else can compare with
        /// anything. Absent when the Core had no key then.
        parameters_hash: Option<ByteString>,
        /// The private destination it named or took back, for these two actions alone.
        server: Option<AuditedServer>,
    }
}

client_type! {
    /// Whether a remote audit sink takes copies of the log. Where it is is told to the instance admin alone.
    SinkTaking [
        /// There is none.
        Absent => "absent",
        /// There is one, and it has not taken anything yet.
        NotYet => "not_yet",
        /// It takes them, and did last at this time.
        Takes(UtcMillis) => "takes",
        /// It has taken nothing since this time.
        TakesNothing(UtcMillis) => "takes_nothing",
    ]
}

client_type! {
    /// Some of the entries of the audit log that a member may read: their own, and those of the whole instance.
    AuditView {
        /// The entries, in the order the log took them, the last one first. One can be of an earlier time than the one
        /// after it: it had waited. There can be none, and more with `before`: they are looked for a while at a time.
        entries: Vec<AuditedAction>,
        /// What the entries before these are asked for with. Absent when there are none.
        before: Option<Id>,
        /// The hash of the last record of the whole log as this was read. It changes with each entry, also with those
        /// this member is not shown.
        head_hash: ByteString,
        /// Whether copies of the log go to another server.
        sink: SinkTaking,
    }
}

client_type! {
    /// A suspension of the security delays, as an adult is shown it: none of them ends before it is acknowledged.
    DelaysSuspended {
        /// What names it, for its acknowledgement.
        suspension: u64,
        /// Names the last time the clocks came in doubt, for the same.
        last_doubt: u64,
        /// Why.
        cause: SuspensionCause,
        /// When it began, on the clock that was in doubt.
        since: UtcMillis,
        /// What the clock of the server showed before it moved, or would show without that. Absent when the server saw
        /// no such time.
        before: Option<UtcMillis>,
        /// What it showed after.
        after: UtcMillis,
        /// Whether the difference of the two was measured. When it was not, how far the clock moved is not known.
        is_measured: bool,
        /// The delays that are held up, by what each is for.
        delays: Vec<DeadlineKind>,
        /// Whether one of them is for a change that the member themselves asked for.
        is_own: bool,
        /// Whether the member may acknowledge it. Somebody whose account is being recovered may not.
        may_acknowledge: bool,
    }
}

client_type! {
    /// Whether the server trusts its clock.
    ClockStatus {
        /// What the clock of the server shows.
        now: UtcMillis,
        /// The suspension that lasts.
        suspended: Option<DelaysSuspended>,
    }
}

client_type! {
    /// The suspension that an adult acknowledges, as they were shown it.
    ClockToAcknowledge {
        /// What names it.
        suspension: u64,
        /// The last time the clocks came in doubt, which came with it.
        last_doubt: u64,
    }
}

client_type! {
    /// What the kill switch stops.
    KillSwitchScope [
        /// Every assistant, every plugin, and what every member unlocked.
        Everything => "everything",
    ]
}

client_type! {
    /// The kill switch, while it holds.
    KillSwitchInForce {
        /// Names the last time it was triggered, for the one who lifts it.
        switch: Id,
        /// When that was. Absent when it is not stored.
        since: Option<UtcMillis>,
        /// Whether it is stored. If not, it holds until the server restarts, and no longer.
        is_kept: bool,
        /// Whether the member may lift it: an adult whose account is not being recovered.
        may_lift: bool,
    }
}

client_type! {
    /// Whether the kill switch holds.
    KillSwitchStatus {
        /// The one that holds.
        in_force: Option<KillSwitchInForce>,
    }
}

client_type! {
    /// The kill switch that an adult lifts, as they were shown it.
    KillSwitchToLift {
        /// Names the last time it was triggered.
        switch: Id,
    }
}

client_type! {
    /// Where the links of external content lead. Nothing in the frame of the content can be followed (D139).
    ExternalLinks {
        /// The links that go somewhere, in the order of the content.
        links: Vec<ExternalLink>,
        /// Whether the frame shows all of the text. It does not when the content is too long, or when something in it
        /// that is not shown takes the rest with it.
        is_whole: bool,
        /// Whether these are all the links there are in what the frame shows: no more than some are told.
        has_all_links: bool,
        /// What the frame is asked for with: good for a minute, once, for this content and this session. Absent where
        /// the Gateway serves no frame: a browser would have a page of its own there, and a client shows none.
        frame_ticket: Option<ByteString>,
    }
}

client_type! {
    /// A link of external content. Both of its parts are what a stranger wrote.
    ExternalLink {
        /// What the content shows for it, cut when it is long, without the characters that change the order of others
        /// or show nothing. It may be empty.
        shown: String,
        /// Where it leads, as a browser reads it: whole, and in ASCII, what is not being percent-encoded. It may be no
        /// address of a page, or none at all. Absent when it is too long to be shown.
        address: Option<String>,
    }
}

/// `text` in the one form that text of this API has.
pub fn normalized(text: &str) -> String {
    text.nfc().collect()
}

#[cfg(test)]
mod tests;
