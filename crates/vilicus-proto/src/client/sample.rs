//! A record that has every form of a value of the client API, whose own types do not have them all yet. The tests
//! make the vectors of it, and the fuzz target of the JSON reads it. No release has it.

use vilicus_types::{CallId, CertificateSource, Id, Language, RetryClass, UtcMillis};

use crate::client::json::MAX_SAFE_INTEGER;
use crate::client::{
    AdditionDelay, AdditionState, AdditionToSettle, AnotherPasskey, Call, CertificateFinding,
    ChosenLanguage, ChosenName, ClockToAcknowledge, DestinationToName, DestinationToRemove,
    DeviceProof, DeviceToPair, DeviceToRemove, KeptWaysIn, KillSwitchToLift, Login, MadePasskey,
    NewMember, NewName, NewPasskey, NewPassphrase, OwnDestination, OwnPasskey, PasskeyAlgorithm,
    PasskeyAssertion, PasskeyCheck, PasskeyToAdd, PasskeyToRemove, PassphraseChange,
    PendingAddition, PendingAdditions, Profile, PushDestination, ReachedName, ReadyCertificate,
    Reenrollment, ReenrollmentStep, ReenrollmentTest, RetypedGroups, SeenAlert, SeenAlerts,
    SessionProof, SetupCode, ShownSecret, SinkToRemove, SinkToSet, StepUp, TypedPassphrase,
    TypedReference, UnlockRequest,
};
use crate::session::{SESSION_SECRET_LEN, SessionSecret};
use crate::signed::{REQUEST_SIGNATURE_LEN, RequestSignature, SignedRequest};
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

/// A setup code of a sample.
pub fn setup_code() -> SetupCode {
    SetupCode {
        code: "0000-0000-0000-0000-0000-0000-0000".to_owned(),
    }
}

/// A name for the instance.
pub fn new_name() -> NewName {
    NewName {
        name: "home.example.org".to_owned(),
        certificate_source: CertificateSource::Files,
    }
}

/// The same name once it was chosen, with a certificate.
pub fn chosen_name() -> ChosenName {
    ChosenName {
        name: new_name().name,
        certificate_source: CertificateSource::Files,
        certificate: Some(CertificateFinding::Ready(ReadyCertificate {
            valid_until: UtcMillis::UNIX_EPOCH,
            has_own_authority: true,
        })),
        can_be_checked: true,
    }
}

/// What a browser brings from that name, by its form alone.
pub fn reached_name() -> ReachedName {
    ReachedName {
        name: new_name().name,
        mark: ByteString(vec![8; 32]),
    }
}

/// Groups of a secret, by their form alone.
pub fn retyped_groups() -> RetypedGroups {
    RetypedGroups {
        groups: ["K0000", "00001", "00002"].map(str::to_owned).to_vec(),
    }
}

/// Where to alert the administrator, by its form alone.
pub fn push_destination() -> PushDestination {
    PushDestination {
        host: "push.example.org".to_owned(),
        port: 443,
        topic: "a-topic".to_owned(),
        token: Some("tk_1".to_owned()),
        language: Language::English,
    }
}

/// What a test notification shows, by its form alone.
pub fn typed_reference() -> TypedReference {
    TypedReference {
        reference: "2222ABCD".to_owned(),
    }
}

/// A member to be enrolled.
pub fn new_member() -> NewMember {
    NewMember {
        name: "Ella".to_owned(),
        language: Language::French,
    }
}

/// A passphrase that nobody has.
pub fn new_passphrase() -> NewPassphrase {
    NewPassphrase {
        passphrase: "not a passphrase of anybody".to_owned(),
    }
}

/// Another passphrase in the place of one, by its form alone.
pub fn passphrase_change() -> PassphraseChange {
    PassphraseChange {
        current: "a passphrase".to_owned(),
        chosen: "another passphrase".to_owned(),
        with_keys: false,
    }
}

/// Another passkey.
pub fn passkey_to_add() -> PasskeyToAdd {
    PasskeyToAdd {
        registration: ByteString(vec![1; 16]),
        client_data: ByteString(b"{}".to_vec()),
        attestation_object: ByteString(vec![2; 8]),
    }
}

/// One to remove.
pub fn passkey_to_remove() -> PasskeyToRemove {
    PasskeyToRemove {
        credential: ByteString(vec![1; 16]),
    }
}

/// A language.
pub fn chosen_language() -> ChosenLanguage {
    ChosenLanguage {
        language: Language::French,
    }
}

/// An account.
pub fn profile() -> Profile {
    Profile {
        passkeys: vec![OwnPasskey {
            credential: ByteString(vec![1; 16]),
            registered_at: UtcMillis::UNIX_EPOCH,
            signed_in_at: None,
            is_synced: true,
        }],
        devices: 1,
        destination: Some(OwnDestination {
            host: "push.example.org".to_owned(),
            port: 443,
            language: Language::French,
            confirmed_at: UtcMillis::UNIX_EPOCH,
            is_failing: false,
        }),
    }
}

/// What another passkey is made for.
pub fn another_passkey() -> AnotherPasskey {
    AnotherPasskey {
        registration: ByteString(vec![1; 16]),
        challenge: ByteString(vec![2; 32]),
        rp_id: "home.example.org".to_owned(),
        user_handle: ByteString(vec![3; 32]),
        algorithms: vec![PasskeyAlgorithm::Es256],
        held: vec![ByteString(vec![4; 16])],
        timeout_seconds: 300,
    }
}

/// An unlock, by its form alone.
pub fn unlock_request() -> UnlockRequest {
    UnlockRequest {
        passphrase: new_passphrase().passphrase,
        minutes: 720,
    }
}

/// A secret to be written down, by its form alone.
pub fn shown_secret() -> ShownSecret {
    ShownSecret {
        secret: "K0000-00000-00000".to_owned(),
        groups: vec![1, 2, 3],
    }
}

/// What the first passkey is made for, by its form alone.
pub fn new_passkey() -> NewPasskey {
    NewPasskey {
        registration: made_passkey().registration,
        challenge: ByteString(vec![3; 32]),
        rp_id: new_name().name,
        user_handle: ByteString(vec![4; 32]),
        algorithms: vec![PasskeyAlgorithm::Es256, PasskeyAlgorithm::Rs256],
        device: id(),
        name: Some(new_member().name),
        seconds_left: Some(840),
        timeout_seconds: 300,
    }
}

/// The first passkey and the key of its browser, by their form alone.
pub fn made_passkey() -> MadePasskey {
    MadePasskey {
        registration: ByteString(vec![1; 16]),
        client_data: ByteString(b"{}".to_vec()),
        attestation_object: ByteString(vec![2; 200]),
        device_key: ByteString(vec![4; 65]),
        device_proof: ByteString(vec![9; 64]),
    }
}

/// A browser that is to be paired, by its form alone.
pub fn device_to_pair() -> DeviceToPair {
    let MadePasskey {
        device_key,
        device_proof,
        ..
    } = made_passkey();
    DeviceToPair {
        code: "012-3456".to_owned(),
        device_key,
        device_proof,
    }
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

/// A member.
pub fn member() -> vilicus_types::Id {
    let at = vilicus_types::UtcMillis::UNIX_EPOCH;
    vilicus_types::Id::new_v7(at, [0x6d; 10]).expect("in range")
}

/// What a passkey gives, by its form alone.
pub fn assertion() -> PasskeyAssertion {
    PasskeyAssertion {
        credential_id: ByteString(vec![1; 32]),
        client_data: ByteString(b"{}".to_vec()),
        authenticator_data: ByteString(vec![2; 37]),
        signature: ByteString(vec![3; 70]),
        user_handle: ByteString(vec![4; 32]),
    }
}

/// A login, by its form alone.
pub fn login() -> Login {
    Login {
        token: ByteString(vec![5; 24]),
        assertion: assertion(),
        device: DeviceProof {
            device: id(),
            token: ByteString(vec![8; 24]),
            signature: ByteString(vec![9; 64]),
        },
    }
}

/// What a member shows again, by its form alone.
pub fn session_proof() -> SessionProof {
    SessionProof {
        token: ByteString(vec![5; 24]),
        assertion: assertion(),
    }
}

/// A passkey that is checked, by its form alone.
pub fn passkey_check() -> PasskeyCheck {
    PasskeyCheck {
        token: ByteString(vec![5; 24]),
        assertion: assertion(),
    }
}

/// What came with a request of a session, by its form alone: of a request without a body, for `path`.
pub fn signed(path: &str) -> SignedRequest {
    SignedRequest {
        session: session(),
        counter: 1,
        signature: RequestSignature::from_bytes([0xf7; REQUEST_SIGNATURE_LEN]),
        method: b"GET".to_vec(),
        path: path.as_bytes().to_vec(),
        body: Vec::new(),
    }
}

/// A confirmation, by its form alone.
pub fn step_up() -> StepUp {
    StepUp {
        request_id: ByteString(vec![6; 16]),
        request_hash: ByteString(vec![7; 32]),
        assertion: assertion(),
    }
}

/// A private destination, by its form alone.
pub fn destination_to_name() -> DestinationToName {
    DestinationToName {
        host: "push.home.arpa".to_owned(),
        port: 8443,
        range: "10.0.0.0/24".to_owned(),
    }
}

/// A passphrase, as it is typed.
pub fn typed_passphrase() -> TypedPassphrase {
    TypedPassphrase {
        passphrase: new_passphrase().passphrase,
    }
}

/// Another destination to test.
pub fn reenrollment_test() -> ReenrollmentTest {
    ReenrollmentTest::Another(push_destination())
}

/// A re-enrollment that waits for `step`.
pub fn reenrollment(step: ReenrollmentStep) -> Reenrollment {
    let NewMember { name, language } = new_member();
    Reenrollment {
        name,
        language,
        seconds_left: 840,
        step,
    }
}

/// A passkey and a device that stay.
pub fn kept_ways_in() -> KeptWaysIn {
    KeptWaysIn {
        passkeys: vec![passkey_to_remove().credential],
        devices: vec![id()],
    }
}

/// A device, by its form alone.
pub fn device_to_remove() -> DeviceToRemove {
    DeviceToRemove { device: id() }
}

/// A private destination that is to be taken back.
pub fn destination_to_remove() -> DestinationToRemove {
    DestinationToRemove {
        host: "push.home.arpa".to_owned(),
        port: 8443,
    }
}

/// Adults who were added, in each of their states.
pub fn pending_additions() -> PendingAdditions {
    let delay = || AdditionDelay {
        ends_at: UtcMillis::UNIX_EPOCH,
    };
    let states = [
        AdditionState::Delay(delay()),
        AdditionState::Unreached(delay()),
        AdditionState::AdultSuspended(delay()),
        AdditionState::Suspended,
        AdditionState::Orphaned,
        AdditionState::Unchecked,
        AdditionState::Due,
    ];
    let one = |state| PendingAddition {
        member: member(),
        name: "No\u{e9}".to_owned(),
        added_by: matches!(state, AdditionState::Due).then(|| "Ella".to_owned()),
        is_own: false,
        may_refuse: true,
        enrolled_at: UtcMillis::UNIX_EPOCH,
        is_checked: !matches!(state, AdditionState::Unchecked),
        state,
    };
    PendingAdditions {
        additions: states.map(one).to_vec(),
    }
}

/// An adult of whom another one decides.
pub fn addition_to_settle() -> AdditionToSettle {
    AdditionToSettle { member: member() }
}

/// A remote audit sink, by its form alone.
pub fn sink_to_set() -> SinkToSet {
    SinkToSet {
        url: "https://sink.example.org/vilicus".to_owned(),
    }
}

/// The same, to be removed.
pub fn sink_to_remove() -> SinkToRemove {
    SinkToRemove {
        host: "sink.example.org".to_owned(),
        port: 443,
    }
}

/// The acknowledgement of a clock jump, by its form alone. Both numbers are past what JavaScript holds exactly.
pub fn clock_to_acknowledge() -> ClockToAcknowledge {
    ClockToAcknowledge {
        suspension: (1 << 53) + 1,
        last_doubt: (1 << 62) + 1,
    }
}

/// Alerts that were read, by their form alone.
pub fn seen_alerts() -> SeenAlerts {
    SeenAlerts {
        alerts: vec![SeenAlert {
            id: (1 << 53) + 1,
            times: 2,
        }],
    }
}

/// The kill switch that is to be lifted.
pub fn kill_switch_to_lift() -> KillSwitchToLift {
    KillSwitchToLift { switch: id() }
}

/// A call of a sample.
pub fn call() -> Call<Nested> {
    Call {
        call_id: call_id(),
        body: Nested { flag: true },
    }
}
