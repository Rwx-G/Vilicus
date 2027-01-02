//! Coverage-guided fuzz targets of `vilicus-proto` (Story 2.7), and the checks they run.
//!
//! Each [`Target`] is a check over raw bytes that panics when an input breaks the decoding
//! invariants of `doc/architecture-spine.md` AD-12 and AD-13: an accepted input encodes back to
//! exactly its bytes, and the decoded value stays within the profile bounds (nesting depth, item
//! bound of the socket kind). A decoder that panics, overflows the stack or allocates past the
//! memory limit fails the run on its own. The same checks run in two ways:
//!
//! - under libFuzzer, with the `libfuzzer` feature, on the nightly toolchain of the `fuzz` job,
//!   driven by `ci/fuzz.py`;
//! - on stable, without any fuzzing dependency, by the regression replay of `tests/` over the
//!   minimized inputs committed under `crates/vilicus-proto/tests/data/fuzz/`, and by each target
//!   built without the feature, which replays the files and directories it is given.
//!
//! No crate depends on this one (`ci/crate_graph.toml`, `[isolated.fuzz]`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde_json::Value;
use serde_json::value::RawValue;
use vilicus_proto::admin::{
    AdminReply, AdminRequest, AdminToken, AdminTokenState, AdminTokenStatus, AdministratorStatus,
    Adult, AdultsWhoAdd, AdultsWhoWait, AuditLoss, ClockState, Fingerprint, FoundMember,
    HostEnrollment, HostMember, MemberToSuspend, OpenStep, OpenedSinkRecord, PairedCounts,
    PasskeyStatus, PendingDelay, PendingPairing, PendingSetup, SetupPage, SetupStatus,
    SinkDifference, Suspension, TokenStatus, WrongCodes,
};
use vilicus_proto::audit::{
    AuditAdminReply, AuditAdminRequest, AuditCheckStep, AuditCompared, AuditDestination,
    AuditEntry, AuditFinding, AuditHash, AuditIdentifiers, AuditOpening, AuditOutcome, AuditPage,
    AuditPosition, AuditReading, AuditReceipt, AuditRecord, AuditReply, AuditRequest,
    ParametersHash,
};
use vilicus_proto::audit_sink::{SinkBackup, SinkNote, SinkRecord, is_sink_record};
use vilicus_proto::capability_token::CapabilityToken;
use vilicus_proto::changes::{HeldStream, OpenedStream, StreamId, StreamNews};
use vilicus_proto::client::sample::{self, Choice, Nested, Sample};
use vilicus_proto::client::{
    AboutAccountChange, AboutAcknowledgement, AboutAddedAdult, AboutAdmittedAdult, AboutClocks,
    AboutConsumer, AboutCutLog, AboutDeadLetter, AboutEnd, AboutEndedAddition, AboutEnrollment,
    AboutExposure, AboutExposureAsked, AboutFile, AboutKillSwitch, AboutMember, AboutMoment,
    AboutNamedServer, AboutNewMember, AboutOwnAccountChange, AboutPairedDevice, AboutRecipient,
    AboutReenrollment, AboutRefusedAdult, AboutRemovedServer, AboutReplacedLog, AboutServer,
    AboutSocket, AboutSpace, AboutSuspension, AboutTakenOverAddition, Account, AccountNotice,
    AdditionDelay, AdditionState, AdditionToSettle, AlertList, AlertSubject, AlertToAdministrator,
    AlertToAdults, AnotherPasskey, AuditView, AuditedAction, AuditedFor, AuditedOutcome,
    AuditedServer, Call, CertificateFinding, Changed, ChangedRecord, CheckNumber, ChosenLanguage,
    ChosenName, ClientType, ClockStatus, ClockToAcknowledge, DelaysSuspended, DestinationNext,
    DestinationStep, DestinationToName, DestinationToRemove, DeviceList, DeviceNonce, DeviceProof,
    DeviceToPair, DeviceToRemove, EnrollmentStep, ExternalLink, ExternalLinks, InstanceState,
    KeptWaysIn, KillSwitchInForce, KillSwitchScope, KillSwitchStatus, KillSwitchToLift,
    ListedDevice, ListedMember, LockScope, LoggedIn, Login, LoginChallenge, LogoutScope,
    MadePasskey, MemberAccount, MemberList, Method, NamedDestination, NamedDestinations,
    NamedMember, NewMember, NewName, NewPasskey, NewPassphrase, OwnDestination, OwnPasskey,
    PairedDevice, PairingState, PasskeyAlgorithm, PasskeyAssertion, PasskeyCheck, PasskeyToAdd,
    PasskeyToRemove, PassphraseChange, PassphraseNext, PendingAddition, PendingAdditions,
    PendingDevice, Profile, PushDestination, PushServer, ROUTES, ReachedName, ReadyCertificate,
    RecoveryStep, Reenrollment, ReenrollmentChoice, ReenrollmentDestination, ReenrollmentPasskey,
    ReenrollmentStep, ReenrollmentTest, RemovedDevice, RetypedGroups, SeenAlert, SeenAlerts,
    ServerStep, SessionId, SessionProof, SessionState, SetupCode, SetupEnd, SetupMark, SetupName,
    SetupState, SetupStep, ShownAccountChange, ShownActor, ShownAlert, ShownMember, ShownPartition,
    ShownSecret, SinkInForce, SinkStatus, SinkTaking, SinkToRemove, SinkToSet, StepUp,
    StepUpPrompt, StepUpResult, TypedPassphrase, TypedReference, UnlockRequest, UnseenAlerts,
    from_json, read_signed, to_json,
};
use vilicus_proto::egress::{
    Destination, EgressCaller, EgressRefusal, EgressRefusalReason, EgressReply, EgressRequest,
    EgressRules, HostBudget, PrivateDestination, TunnelBudget,
};
use vilicus_proto::exposure::{Exposure, ListenEnd, Listening, OverlayAddress};
use vilicus_proto::frame::{self, FrameError, LENGTH_PREFIX_LEN};
use vilicus_proto::gateway::{
    CertificateReport, ContentTicket, ExternalContent, GatewayReply, GatewayRequest,
    ListenerAddress, ListenerState, Naming, NewHostEnrollment, NewReenrollment, NewSession,
    NewSetupSession, SessionRequest, TemporaryCertificate, TicketedContent,
};
use vilicus_proto::health::{
    AdditionHealth, AdditionStage, CertificateHealth, ChainCheck, ChainResult, CoreDbState,
    CounterFinding, CounterFound, DeadLetterHealth, DeadLetters, EgressHealth, EntryState,
    FileHealth, FirstMember, GatewayHealth, InstanceHealth, KeptHealth, LogEnd, MemberHealth,
    PartitionKind, SinkHealth, SuspendedDelays, Unreached, WrappersState,
};
use vilicus_proto::mcp::{self, Arguments, McpAnswer, McpRequest};
use vilicus_proto::message::{
    self, Hello, HelloRefusal, HelloReply, Message, RequestBody, first_frame,
};
use vilicus_proto::one_time_token::OneTimeToken;
use vilicus_proto::pairing::{PairingCode, PairingNumber};
use vilicus_proto::plugin::{CallTool, PluginReply, PluginRequest, Returned};
use vilicus_proto::plugin_state::{StateName, StateReply, StateRequest, StateValue};
use vilicus_proto::profile::{self, LISTED_TAGS, MAX_DEPTH, Rejection};
use vilicus_proto::secret::{IncomingSecretHead, SecretHead};
use vilicus_proto::session::SessionSecret;
use vilicus_proto::signed::{RequestSignature, SignedRequest, read_counter};
use vilicus_proto::step_up::StepUpRequest;
use vilicus_proto::swap::AcceptedSwap;
use vilicus_proto::webauthn::{self, AuthenticatorData, KeyParameters};
use vilicus_proto::wire::{self, ByteString, DecodeError, Wire};
use vilicus_proto::{Cbor, SocketKind};
use vilicus_types::{
    ActionName, AuditFlaw, AvailabilityState, CallId, CertificateSource, ClientError, DataType,
    DeadlineKind, ErrorCode, ExceptionClass, Id, InstanceName, InterfaceName, Language, MessageKey,
    ModuleName, OperatorSetting, Principal, RetryClass, Source, SuspensionCause, Taint, Tier,
    UtcMillis,
};

/// Bytes per data item a decoded message may hold in memory, for the memory limit. Story 2.5
/// measured at most 215 with the `dcbor` value type, rounded up; the value type of
/// `vilicus_proto::value` was measured at 129 at worst (one-entry maps and one-element arrays
/// nested to the bound), so the limit keeps a margin.
const BYTES_PER_ITEM: u64 = 256;

/// Copies of the message bytes a decode holds at once: the frame, the decoded value, the
/// profile's round-trip re-encoding (Story 2.5) and the check's own re-encoding.
const MESSAGE_COPIES: u64 = 4;

/// Resident memory of a fuzzing process besides the decode of the input it runs, in MiB: the
/// libFuzzer and AddressSanitizer runtimes, the corpus, and the freed memory a long run keeps
/// mapped, which Story 2.7 measured on 10-minute runs of every target (Result).
const RUNTIME_MIB: u64 = 256;

/// How much more memory a decoded message may take under AddressSanitizer than its decode
/// budget, rounded up from Story 2.7's measure of the worst message of each socket kind (Result):
/// red zones around every allocation and the shadow memory.
const SANITIZER_FACTOR: u64 = 3;

const MIB: u64 = 1 << 20;

/// How a target reads its input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Input {
    /// The bytes of one message.
    Message,
    /// JSON of the client API.
    Json,
    /// A stream of frames, each a length prefix and a message.
    Frames,
    /// One frame whose message is described by a repetition, read by [`expand`], so that the
    /// fuzzer reaches messages of any size up to the frame maximum from a few bytes.
    Repeated,
}

impl Input {
    /// The name `ci/fuzz.py` reads.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Message => "message",
            Self::Json => "json",
            Self::Frames => "frames",
            Self::Repeated => "repeated",
        }
    }

    /// A message in the shape a target of this input reads: the message itself, one frame
    /// holding it, or a repetition making an array that holds it once.
    pub fn shape(self, message: &[u8]) -> Vec<u8> {
        let len = u32::try_from(message.len()).expect("a vector input fits a frame");
        match self {
            Self::Message | Self::Json => message.to_vec(),
            Self::Frames => [&len.to_be_bytes()[..], message].concat(),
            Self::Repeated => [&1u32.to_be_bytes()[..], &0u32.to_be_bytes(), message].concat(),
        }
    }
}

/// One fuzz target: the binary of `src/bin/` that bears its name runs [`Target::check`].
pub struct Target {
    /// The target's name, which is also the name of its binary and of its regression directory.
    pub name: &'static str,
    /// The socket kind whose frame maximum and item bound limit the target's inputs and memory.
    pub kind: SocketKind,
    /// How the target reads its input, which tells `ci/fuzz.py` how to shape its seeds.
    pub input: Input,
    /// The public decoding entry points of `vilicus-proto` the target reaches: functions as
    /// `module::function`, types decoded through their `Wire::from_cbor` by their name.
    pub decoders: &'static [&'static str],
    /// The check: returns when the input is refused or round-trips within bounds, panics
    /// otherwise.
    pub check: fn(&[u8]),
}

impl Target {
    /// Longest input libFuzzer generates: a whole frame of the target's socket kind, prefix
    /// included, so that a frame at the maximum can be reached.
    pub const fn max_len(&self) -> u64 {
        self.kind.max_message_len() as u64 + LENGTH_PREFIX_LEN as u64
    }

    /// Memory a decode may hold for one message of the socket kind, in bytes: every copy of the
    /// largest message, and the largest number of items at their measured cost.
    pub const fn decode_budget(&self) -> u64 {
        MESSAGE_COPIES * self.kind.max_message_len() as u64
            + BYTES_PER_ITEM * self.kind.max_items() as u64
    }

    /// The single allocation that fails the run, in MiB: twice the frame maximum, plus one. A
    /// buffer a decode needs holds one message, with the slack of a growing buffer: decoding a
    /// 16 MiB byte string makes allocations of 16 MiB. A larger one is
    /// reserved from what an input declares, or is a vector of items amplifying past the frame:
    /// the decoded array of Story 2.5's review, before the item bound, reserved 8 bytes per item,
    /// 128 MiB for a data frame.
    pub const fn malloc_limit_mib(&self) -> u64 {
        2 * self.kind.max_message_len() as u64 / MIB + 1
    }

    /// Peak resident memory of the fuzzing process that fails the run, in MiB: the runtimes, then
    /// the decode budget under AddressSanitizer. It catches an amplification made of many small
    /// allocations, which the single-allocation limit does not see.
    pub const fn rss_limit_mib(&self) -> u64 {
        RUNTIME_MIB + SANITIZER_FACTOR * self.decode_budget().div_ceil(MIB)
    }

    /// The seed corpus of the target: every vector input in the shape the target reads, or the JSON of the
    /// samples for one that reads JSON, then its committed failing inputs as they are.
    pub fn seeds(&self) -> Vec<Vec<u8>> {
        let inputs = match self.input {
            Input::Json => json_inputs(),
            Input::Message | Input::Frames | Input::Repeated => vector_inputs(),
        };
        let mut seeds: Vec<_> = inputs
            .iter()
            .map(|message| self.input.shape(message))
            .collect();
        if self.name == MCP_REQUEST {
            seeds.extend(MCP_SEEDS.iter().map(|seed| seed.as_bytes().to_vec()));
        }
        if self.name.starts_with(WEBAUTHN) {
            seeds.extend(webauthn_inputs());
        }
        if self.name == EXTERNAL_HTML {
            seeds.extend(external_html_seeds());
        }
        seeds.extend(regression_inputs(self));
        seeds
    }
}

/// Every fuzz target.
pub const TARGETS: &[Target] = &[
    Target {
        name: "frame_control",
        input: Input::Frames,
        kind: SocketKind::Control,
        decoders: FRAME_DECODERS,
        check: |data| {
            frames(SocketKind::Control, data);
            secret_head(data);
        },
    },
    Target {
        name: "frame_data",
        input: Input::Frames,
        kind: SocketKind::Data,
        decoders: FRAME_DECODERS,
        check: |data| frames(SocketKind::Data, data),
    },
    Target {
        name: "frame_control_repeated",
        input: Input::Repeated,
        kind: SocketKind::Control,
        decoders: FRAME_DECODERS,
        check: |data| repeated(SocketKind::Control, data),
    },
    Target {
        name: "frame_data_repeated",
        input: Input::Repeated,
        kind: SocketKind::Data,
        decoders: FRAME_DECODERS,
        check: |data| repeated(SocketKind::Data, data),
    },
    Target {
        name: "profile",
        input: Input::Message,
        kind: SocketKind::Control,
        decoders: &[
            "profile::decode",
            "profile::decode_with_max_items",
            "profile::scan_heads",
            "profile::require_round_trip",
            "audit_sink::from_bytes",
            "audit_sink::is_sink_record",
        ],
        check: |data| {
            profile_bytes(data);
            sink_note(data);
            sink_record(data);
        },
    },
    Target {
        name: "hello",
        input: Input::Message,
        kind: SocketKind::Data,
        decoders: &[
            "message::first_frame",
            "wire::decode",
            "wire::decode_with_max_items",
            "Hello",
        ],
        check: hello,
    },
    Target {
        name: "hello_reply",
        input: Input::Message,
        kind: SocketKind::Control,
        decoders: &["wire::decode_with_max_items", "HelloReply"],
        check: hello_reply,
    },
    Target {
        name: "closed_types",
        input: Input::Message,
        kind: SocketKind::Control,
        decoders: CLOSED_TYPES,
        check: closed_types,
    },
    Target {
        name: "client_json",
        input: Input::Json,
        kind: SocketKind::Control,
        // A signed request goes through `ask`, as one that comes to the Gateway does.
        decoders: &[
            "client::from_json",
            "client::route::ask",
            "client::route::ask_in_setup",
            "client::route::read_signed",
        ],
        check: client_json,
    },
    Target {
        name: MCP_REQUEST,
        input: Input::Message,
        kind: SocketKind::Control,
        decoders: &["mcp::read_request"],
        check: mcp_request,
    },
    Target {
        name: "webauthn_client_data",
        input: Input::Json,
        kind: SocketKind::Control,
        decoders: &["webauthn::read_client_data"],
        check: webauthn_client_data,
    },
    Target {
        name: "webauthn_authenticator",
        input: Input::Message,
        kind: SocketKind::Control,
        decoders: &[
            "webauthn::read_attestation_object",
            "webauthn::read_authenticator_data",
            "webauthn::read_credential_key",
        ],
        check: |data| {
            webauthn_attestation_object(data);
            webauthn_authenticator_data(data);
            webauthn_credential_key(data);
        },
    },
    // No decoder of vilicus-proto: the other parser of the product that reads bytes a stranger chose, the
    // egress proxy's reader of DNS answers (Story 5.5, D168). Its input is no longer than a frame.
    Target {
        name: "dns_answer",
        input: Input::Message,
        kind: SocketKind::Control,
        decoders: &[],
        check: vilicus_egress::read_answer,
    },
    // No decoder of vilicus-proto: the Gateway's reader of external HTML (Story 7.5, D182).
    Target {
        name: EXTERNAL_HTML,
        input: Input::Message,
        kind: SocketKind::Control,
        decoders: &[],
        check: external_html,
    },
];

const EXTERNAL_HTML: &str = "external_html";

/// The Core gives the Gateway text, so other bytes are made text first.
fn external_html(data: &[u8]) {
    vilicus_gateway::check_external_html(&String::from_utf8_lossy(data));
}

/// Every text of the vectors that the Gateway's own tests and the browser tests read.
fn external_html_seeds() -> Vec<Vec<u8>> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../web/browser/external-content");
    let mut seeds = Vec::new();
    for file in input_files(&directory) {
        let mut values =
            vec![serde_json::from_slice(&std::fs::read(file).expect("read")).expect("JSON")];
        while let Some(value) = values.pop() {
            match value {
                Value::String(text) => seeds.push(text.into_bytes()),
                Value::Array(items) => values.extend(items),
                Value::Object(members) => values.extend(members.into_iter().map(|(_, one)| one)),
                _ => {}
            }
        }
    }
    seeds
}

const MCP_REQUEST: &str = "mcp_request";

/// What the names of the targets of `vilicus_proto::webauthn` start with.
const WEBAUTHN: &str = "webauthn_";

/// The vectors are CBOR: these give the fuzzer the shape of each request (Story 10.1).
const MCP_SEEDS: &[&str] = &[
    r#"{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
    r#"{"jsonrpc":"2.0","id":"a","method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
    r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"a","version":"0"}},"name":"add","arguments":{"label":"milk","count":2}}}"#,
    r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"vilicus/capabilityToken":"0123456789abcdef0123456789abcdef"}}}"#,
];

/// The public functions of `vilicus-proto` that take bytes or a reader without decoding them,
/// each with the reason. `tests/coverage.rs` and `ci/check_fuzz_coverage.py` accept no other
/// byte-taking function without a target, and refuse an entry here that takes no bytes.
pub const NOT_DECODERS: &[(&str, &str)] = &[
    ("frame::write_frame", "writes the message bytes it is given"),
    (
        "changes::from_bytes",
        "wraps the bytes of the id of a stream, all of which are one",
    ),
    (
        "canonical::from_stored",
        "wraps stored bytes without decoding them",
    ),
    (
        "canonical::matches_hash",
        "hashes the stored bytes as they are",
    ),
    (
        "gateway::from_bytes",
        "wraps the bytes of a ticket, all of which are one",
    ),
    (
        "signed::from_bytes",
        "wraps the bytes of a signature: whether they are a good one is for its verification",
    ),
    (
        "signed::request_bytes",
        "writes what a device signs of the parts it is given",
    ),
    (
        "signed::possession_bytes",
        "writes what a device signs of the parts it is given",
    ),
    (
        "signed::session_bytes",
        "writes what a device signs of the parts it is given",
    ),
    (
        "pairing::number_bytes",
        "writes what the number of a key is made of, from a key that was verified",
    ),
    (
        "pairing::of",
        "takes a MAC that the Core computed, all of which are a number",
    ),
    (
        "capability_token::from_bytes",
        "wraps the bytes of a token, all of which are one",
    ),
    (
        "session::from_bytes",
        "wraps the bytes of a session, all of which are one",
    ),
    (
        "one_time_token::from_bytes",
        "wraps the bytes of a token, all of which are one",
    ),
    (
        "webauthn::has_challenge",
        "compares the text of the challenge that was sent",
    ),
    (
        "plugin_state::new",
        "wraps the bytes of a value, of which it looks at the length alone",
    ),
];

const FRAME_DECODERS: &[&str] = &[
    "frame::read_frame",
    "frame::read_message",
    "Message",
    "Request",
    "Response",
];

/// Reads the head of a secret from `data`: one that is accepted is the one its length has.
fn secret_head(data: &[u8]) {
    let mut head = IncomingSecretHead::new();
    let mut read = 0;
    while head.secret_len().is_none() {
        let space = head.space();
        let Some(next) = data.get(read..read + space.len()) else {
            return;
        };
        space.copy_from_slice(next);
        read += next.len();
        if head.advance(next.len()).is_err() {
            return;
        }
    }
    let len = head.secret_len().expect("whole");
    assert_eq!(SecretHead::new(len).as_bytes(), &data[..read]);
}

/// The target of that name.
///
/// # Panics
///
/// When no target bears the name, which is a binary of `src/bin/` without a target.
pub fn target(name: &str) -> &'static Target {
    TARGETS
        .iter()
        .find(|target| target.name == name)
        .unwrap_or_else(|| panic!("no fuzz target is named {name}"))
}

/// Declares the binary of one target, named after it: a libFuzzer entry point with the
/// `libfuzzer` feature, a replay of the files and directories given as arguments without it.
#[macro_export]
macro_rules! fuzz_target {
    () => {
        #[cfg(feature = "libfuzzer")]
        libfuzzer_sys::fuzz_target!(|data: &[u8]| {
            ($crate::target(env!("CARGO_BIN_NAME")).check)(data)
        });

        #[cfg(not(feature = "libfuzzer"))]
        fn main() -> std::process::ExitCode {
            $crate::replay_main(env!("CARGO_BIN_NAME"))
        }
    };
}

/// Runs the target's check on every file given as an argument, and on every file of every
/// directory given; a failing input panics, which names it in the message printed before.
pub fn replay_main(name: &str) -> ExitCode {
    let check = target(name).check;
    let paths: Vec<_> = std::env::args_os().skip(1).collect();
    if paths.is_empty() {
        eprintln!("usage: {name} <input file or directory>...");
        return ExitCode::FAILURE;
    }
    for path in paths {
        for file in input_files(Path::new(&path)) {
            let bytes = std::fs::read(&file)
                .unwrap_or_else(|error| panic!("cannot read {}: {error}", file.display()));
            println!("{name}: {}", file.display());
            check(&bytes);
        }
    }
    ExitCode::SUCCESS
}

/// The file itself, or the files of the directory, sorted.
///
/// # Panics
///
/// When the directory cannot be listed.
pub fn input_files(path: &Path) -> Vec<PathBuf> {
    if !path.is_dir() {
        return vec![path.to_path_buf()];
    }
    let mut files: Vec<_> = std::fs::read_dir(path)
        .unwrap_or_else(|error| panic!("cannot list {}: {error}", path.display()))
        .map(|entry| entry.expect("directory entry").path())
        .filter(|file| file.is_file())
        .collect();
    files.sort();
    files
}

/// The E19 vector files of `vilicus-proto` whose inputs seed every target (Story 2.7, AC3).
pub const VECTOR_FILES: &[&str] = &["corpus.json", "invalid.json", "fuzz.json"];

/// Where the E19 vectors are committed, read in place rather than copied.
pub fn vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../crates/vilicus-proto/tests/data/canonical-cbor")
}

/// Where the failing inputs of past runs are committed, one directory per target, replayed on
/// stable by `tests/regressions.rs` and added to the seeds of every run.
pub fn regressions_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../crates/vilicus-proto/tests/data/fuzz")
}

/// Every input of the vector files (each item's `hex`), once, in file order.
///
/// # Panics
///
/// When a vector file cannot be read or holds an item whose `hex` is not hexadecimal.
pub fn vector_inputs() -> Vec<Vec<u8>> {
    const HEX_FIELD: &str = "\"hex\":\"";
    let mut inputs = Vec::new();
    for name in VECTOR_FILES {
        let path = vectors_dir().join(name);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
        let (_, items) = text
            .split_once("\"items\":[")
            .unwrap_or_else(|| panic!("{} has no items", path.display()));
        for field in items.split(HEX_FIELD).skip(1) {
            let hex = &field[..field.find('"').expect("a hex string ends")];
            let input = decode_hex(hex)
                .unwrap_or_else(|| panic!("{} holds an item whose hex is {hex:?}", path.display()));
            if !inputs.contains(&input) {
                inputs.push(input);
            }
        }
    }
    inputs
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok())
        .collect()
}

/// The committed failing inputs of the target, sorted by file name; none when it has no
/// directory.
pub fn regression_inputs(target: &Target) -> Vec<Vec<u8>> {
    let directory = regressions_dir().join(target.name);
    if !directory.is_dir() {
        return Vec::new();
    }
    input_files(&directory)
        .iter()
        .map(|file| {
            std::fs::read(file)
                .unwrap_or_else(|error| panic!("cannot read {}: {error}", file.display()))
        })
        .collect()
}

/// Panics unless the value is nested at most [`MAX_DEPTH`] arrays or maps deep and holds
/// at most `max_items` data items, counted as the profile counts them. Iterative, so a value
/// that broke the depth bound cannot overflow the stack here.
pub fn assert_within_bounds(value: &Cbor, max_items: usize) {
    let mut pending = vec![(value, 0usize)];
    let mut items = 0usize;
    while let Some((item, enclosing)) = pending.pop() {
        items += 1;
        assert!(items <= max_items, "decoded more than {max_items} items");
        let depth = enclosing + 1;
        match item {
            Cbor::Array(elements) => {
                assert!(depth <= MAX_DEPTH, "decoded deeper than {MAX_DEPTH} levels");
                pending.extend(elements.iter().map(|element| (element, depth)));
            }
            Cbor::Map(map) => {
                assert!(depth <= MAX_DEPTH, "decoded deeper than {MAX_DEPTH} levels");
                for (key, entry) in map.iter() {
                    pending.push((key, depth));
                    pending.push((entry, depth));
                }
            }
            _ => {}
        }
    }
}

/// Panics unless `value`, accepted from `bytes`, encodes back to exactly `bytes`.
fn assert_round_trip<T: Wire + core::fmt::Debug>(value: &T, bytes: &[u8]) {
    let again = wire::encode(value).unwrap_or_else(|rejection| {
        panic!("an accepted {value:?} has no canonical encoding: {rejection}")
    });
    assert_eq!(again, bytes, "an accepted {value:?} encodes to other bytes");
}

/// A request body for the frame targets, standing in for the protocols later stories define: a
/// reading request and a writing one, so that both `call_id` rules are fuzzed.
#[derive(Debug, PartialEq, Eq)]
pub enum Body {
    /// A reading request without payload.
    Get,
    /// A writing request with a payload.
    Put(Source),
}

impl Wire for Body {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Get => Cbor::from("get"),
            Self::Put(source) => wire::tagged("put", source.to_cbor()),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "Body";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "get" => read.no_payload(TYPE).map(|()| Self::Get),
            "put" => Source::from_cbor(read.payload(TYPE)?).map(Self::Put),
            _ => Err(read.unknown(TYPE)),
        }
    }
}

impl RequestBody for Body {
    fn writes(&self) -> bool {
        matches!(self, Self::Put(_))
    }
}

/// The messages the frame targets read after the handshake.
pub type FuzzMessage = Message<Body, Source>;

/// Reads every frame of a stream, as a socket of `kind` would, each decoded as a [`FuzzMessage`].
/// A frame whose message is refused is skipped, so that one input exercises the frames after it.
fn frames(kind: SocketKind, data: &[u8]) {
    let mut rest = data;
    loop {
        let before = rest;
        let read = frame::read_message::<FuzzMessage>(&mut rest, kind);
        let consumed = &before[..before.len() - rest.len()];
        match read {
            Ok(message) => {
                let mut again = Vec::new();
                frame::write_message(&mut again, kind, &message).unwrap_or_else(|error| {
                    panic!("an accepted {message:?} cannot be written: {error}")
                });
                assert_eq!(
                    again, consumed,
                    "an accepted {message:?} frames to other bytes"
                );
                let value = profile::decode(&consumed[LENGTH_PREFIX_LEN..])
                    .expect("an accepted message is canonical");
                assert_within_bounds(&value, kind.max_items());
            }
            Err(FrameError::TooLarge { len, max }) => {
                assert!(
                    len > u64::from(max),
                    "a length of {len} refused below {max}"
                );
                assert_eq!(
                    consumed.len(),
                    LENGTH_PREFIX_LEN,
                    "message bytes read past a refused length"
                );
                return;
            }
            Err(FrameError::Io(_)) => return,
            Err(FrameError::Message(error)) => {
                let message = &consumed[LENGTH_PREFIX_LEN..];
                if passes_item_bound_first(message, kind.max_items()) {
                    assert_eq!(
                        error,
                        DecodeError::Profile(Rejection::TooManyItems(kind.max_items())),
                        "a message of more than {} items was decoded",
                        kind.max_items()
                    );
                }
            }
        }
    }
}

/// Whether the head walk of the profile meets item `max_items + 1` before anything else it
/// refuses: then the only verdict the item bound allows is `TooManyItems`, whatever a decode
/// without the bound would make of the message. Walks the heads without decoding and without
/// recursion, as the profile does, and stops at the first head the profile refuses earlier (a
/// malformed or truncated head, a string past the input, a tag outside [`LISTED_TAGS`], a float, nesting past
/// [`MAX_DEPTH`]), so its only allocation is the stack of open containers, at most
/// [`MAX_DEPTH`] deep.
pub fn passes_item_bound_first(bytes: &[u8], max_items: usize) -> bool {
    let mut expected: Vec<u64> = vec![1];
    let mut pos = 0usize;
    let mut items = 0usize;
    while let Some(&remaining) = expected.last() {
        if remaining == 0 {
            expected.pop();
            continue;
        }
        let top = expected.len() - 1;
        expected[top] = remaining - 1;
        items += 1;
        if items > max_items {
            return true;
        }
        let Some(&initial) = bytes.get(pos) else {
            return false;
        };
        let (major, additional) = (initial >> 5, initial & 0x1f);
        let width = match additional {
            0..=23 => 0,
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => return false,
        };
        let Some(argument_bytes) = bytes.get(pos + 1..pos + 1 + width) else {
            return false;
        };
        let argument = if width == 0 {
            u64::from(additional)
        } else {
            argument_bytes
                .iter()
                .fold(0, |acc, byte| (acc << 8) | u64::from(*byte))
        };
        pos += 1 + width;
        match major {
            2 | 3 => {
                match usize::try_from(argument)
                    .ok()
                    .and_then(|len| pos.checked_add(len))
                    .filter(|end| *end <= bytes.len())
                {
                    Some(end) => pos = end,
                    None => return false,
                }
            }
            4..=6 => {
                if major == 6 && !LISTED_TAGS.contains(&argument) {
                    return false;
                }
                if expected.len() > MAX_DEPTH {
                    return false;
                }
                let count = match major {
                    4 => Some(argument),
                    5 => argument.checked_mul(2),
                    _ => Some(1),
                };
                let Some(count) = count else {
                    return false;
                };
                expected.push(count);
            }
            7 if width >= 2 => return false,
            _ => {}
        }
    }
    false
}

/// Reads a repetition: a 4-byte big-endian count, a 4-byte big-endian prefix length, the prefix,
/// then a unit. The message is the prefix, then an array of the unit repeated `count` times, or
/// as many times as fit in `max` bytes, its head in the shortest form. An array of many small
/// items is how a frame amplifies in memory (Story 2.5's review): this way the fuzzer reaches one
/// from a few bytes, at any depth the prefix opens. `None` when the input is shorter than its
/// header and prefix, or the prefix leaves no room in `max`.
pub fn expand(data: &[u8], max: usize) -> Option<Vec<u8>> {
    const LONGEST_HEAD: usize = 9;
    let (header, rest) = data.split_first_chunk::<8>()?;
    let [c0, c1, c2, c3, p0, p1, p2, p3] = *header;
    let count = u64::from(u32::from_be_bytes([c0, c1, c2, c3]));
    let prefix_len = u32::from_be_bytes([p0, p1, p2, p3]) as usize;
    if prefix_len > rest.len() {
        return None;
    }
    let (prefix, unit) = rest.split_at(prefix_len);
    let room = max.checked_sub(prefix_len + LONGEST_HEAD)?;
    // An empty unit declares the count with no element after it, which the profile refuses.
    let repeats = match unit.len() {
        0 => count,
        unit_len => count.min((room / unit_len) as u64),
    };
    let body_len = unit.len() * repeats as usize;
    let mut message = Vec::with_capacity(prefix_len + LONGEST_HEAD + body_len);
    message.extend_from_slice(prefix);
    message.extend_from_slice(&array_head(repeats));
    if !unit.is_empty() {
        for _ in 0..repeats {
            message.extend_from_slice(unit);
        }
    }
    Some(message)
}

/// The shortest head of an array of `len` elements.
fn array_head(len: u64) -> Vec<u8> {
    const ARRAY: u8 = 4 << 5;
    match len {
        0..=23 => vec![ARRAY | len as u8],
        24..=0xff => vec![ARRAY | 24, len as u8],
        0x100..=0xffff => [&[ARRAY | 25][..], &(len as u16).to_be_bytes()].concat(),
        0x1_0000..=0xffff_ffff => [&[ARRAY | 26][..], &(len as u32).to_be_bytes()].concat(),
        _ => [&[ARRAY | 27][..], &len.to_be_bytes()].concat(),
    }
}

/// One frame of the socket kind holding the message [`expand`] reads from the input.
fn repeated(kind: SocketKind, data: &[u8]) {
    let max = kind.max_message_len() as usize;
    let Some(message) = expand(data, max) else {
        return;
    };
    let len = u32::try_from(message.len()).expect("at most the frame maximum");
    let mut stream = Vec::with_capacity(LENGTH_PREFIX_LEN + message.len());
    stream.extend_from_slice(&len.to_be_bytes());
    stream.extend_from_slice(&message);
    drop(message);
    frames(kind, &stream);
}

/// The D130 profile on raw bytes, under the control item bound: an accepted input is canonical,
/// within the bounds, and accepted by the unbounded decoder and the head walk too; the bound
/// holds exactly at the number of items. The unbounded decoder never runs on an input the bound
/// refused, whose decoding the bound exists to prevent.
fn profile_bytes(data: &[u8]) {
    let max_items = SocketKind::Control.max_items();
    match profile::decode_with_max_items(data, max_items) {
        Ok(value) => {
            assert_eq!(
                profile::scan_heads(data),
                Ok(()),
                "accepted, refused by the head walk"
            );
            assert_eq!(profile::check_value(&value), Ok(()));
            assert_eq!(profile::require_round_trip(&value, data), Ok(()));
            assert_eq!(
                profile::encode(&value).as_deref(),
                Ok(data),
                "accepted, encodes otherwise"
            );
            assert_within_bounds(&value, max_items);
            assert_eq!(profile::decode(data), Ok(value.clone()));
            let items = count_items(&value);
            assert!(profile::decode_with_max_items(data, items).is_ok());
            assert_eq!(
                profile::decode_with_max_items(data, items - 1),
                Err(Rejection::TooManyItems(items - 1))
            );
        }
        Err(Rejection::TooManyItems(_)) => {}
        Err(rejection) => {
            assert_eq!(
                profile::decode(data),
                Err(rejection),
                "the verdict depends on the bound"
            );
        }
    }
}

/// What a record for the remote audit sink says, once it is opened: it is no CBOR, and has one encoding.
fn sink_note(data: &[u8]) {
    if let Some(note) = SinkNote::from_bytes(data) {
        assert_eq!(note.to_bytes().as_slice(), data);
    }
}

/// What the comparison takes for a record has one encoding too.
fn sink_record(data: &[u8]) {
    if is_sink_record(data) {
        let record: SinkRecord = wire::decode(data).expect("a record");
        assert_eq!(wire::encode(&record).as_deref(), Ok(data));
    }
}

fn count_items(value: &Cbor) -> usize {
    let mut pending = vec![value];
    let mut items = 0;
    while let Some(item) = pending.pop() {
        items += 1;
        match item {
            Cbor::Array(elements) => pending.extend(elements),
            Cbor::Map(map) => pending.extend(map.iter().flat_map(|(key, entry)| [key, entry])),
            _ => {}
        }
    }
    items
}

/// The first frame of a connection, on both socket kinds, and the bare `Hello` decoder: an
/// accepted `Hello` round-trips and negotiates its own highest version. The unbounded decoder
/// runs only on an input the data item bound does not refuse.
fn hello(data: &[u8]) {
    let bare = match wire::decode_with_max_items::<Hello>(data, SocketKind::Data.max_items()) {
        Err(DecodeError::Profile(Rejection::TooManyItems(_))) => return,
        bounded => {
            assert_eq!(
                wire::decode::<Hello>(data),
                bounded,
                "the verdict depends on the bound"
            );
            bounded
        }
    };
    if let Ok(hello) = &bare {
        assert_round_trip(hello, data);
        let highest = *hello.versions.last().expect("versions are non-empty");
        assert_eq!(
            message::negotiate(hello, &hello.protocol, &hello.versions),
            HelloReply::Accepted(highest)
        );
    }
    for kind in [SocketKind::Control, SocketKind::Data] {
        match first_frame(data, kind) {
            Ok(hello) => {
                assert_eq!(bare.as_ref(), Ok(&hello), "first_frame and decode disagree");
                assert_within_bounds(&profile::decode(data).expect("canonical"), kind.max_items());
            }
            Err(refusal) => assert_eq!(refusal, HelloRefusal::NotHello),
        }
    }
}

/// The bare `HelloReply` decoder, under the control item bound.
fn hello_reply(data: &[u8]) {
    if let Ok(reply) =
        wire::decode_with_max_items::<HelloReply>(data, SocketKind::Control.max_items())
    {
        assert_round_trip(&reply, data);
    }
}

/// A request of MCP: one that is accepted has no field besides those that were read, as a reader that takes any
/// field sees it, and its answer repeats its id within a frame. That reader leaves the arguments as text, as the
/// decoder does: they can hold a number no type reads, which is for the tool's own type to refuse.
fn mcp_request(data: &[u8]) {
    type Fields = BTreeMap<String, Box<RawValue>>;
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Add {
        label: String,
        count: Option<u8>,
    }
    let Ok(incoming) = mcp::read_request(data) else {
        return;
    };
    let id = serde_json::to_value(&incoming.id).expect("an id");
    let answer = incoming.request.map(|request| {
        let message: Fields = serde_json::from_slice(data).expect("an object");
        assert!(message.keys().eq(["id", "jsonrpc", "method", "params"]));
        let params: Fields = serde_json::from_str(message["params"].get()).expect("an object");
        let meta: Fields = serde_json::from_str(params["_meta"].get()).expect("an object");
        let shown = meta.get("vilicus/capabilityToken");
        let shown = shown.map(|token| serde_json::from_str::<String>(token.get()).expect("text"));
        assert_eq!(shown, incoming.token.as_ref().map(CapabilityToken::to_text));
        let McpRequest::CallTool {
            call_id,
            name,
            arguments,
        } = request
        else {
            assert!(params.keys().eq(["_meta"]));
            return match request {
                McpRequest::Discover => McpAnswer::Discovered { build: "0.0.0" },
                _ => McpAnswer::Tools(Vec::new()),
            };
        };
        assert!(
            params
                .keys()
                .all(|key| ["_meta", "arguments", "name"].contains(&key.as_str()))
        );
        let shown = meta.get("vilicus/callId");
        let shown = shown.map(|id| serde_json::from_str::<String>(id.get()).expect("text"));
        assert_eq!(shown, call_id.map(|id| id.to_string()));
        let named: String = serde_json::from_str(params["name"].get()).expect("text");
        assert_eq!(named, name);
        if let Ok(add) = arguments.read::<Add>() {
            let given: Value = serde_json::from_str(params["arguments"].get()).expect("an object");
            assert_eq!(given["label"], add.label.as_str());
            let count = given.get("count").and_then(Value::as_u64);
            assert_eq!(count, add.count.map(u64::from));
        }
        if let Ok(fields) = arguments.fields() {
            let given: Fields = serde_json::from_str(arguments.as_json()).expect("an object");
            assert!(fields.keys().eq(given.keys()));
        }
        McpAnswer::Called(Ok(mcp::Object::new()))
    });
    let written = mcp::write_answer(&incoming.id, &answer);
    assert!(written.len() <= SocketKind::Control.max_message_len() as usize);
    let written: Value = serde_json::from_slice(&written).expect("JSON");
    assert_eq!(written["id"], id);
}

/// Decodes `value`, accepted from `data`, as `T`; an accepted `T` round-trips.
fn decode_as<T: Wire + core::fmt::Debug>(value: &Cbor, data: &[u8]) {
    if let Ok(decoded) = T::from_cbor(value) {
        assert_round_trip(&decoded, data);
    }
}

/// Reads the JSON a client sent as `T`: an accepted one has one text, which is read as the same value.
fn json_as<T: ClientType + PartialEq + core::fmt::Debug>(data: &[u8]) {
    if let Ok(read) = from_json::<T>(data) {
        let written = to_json(&read);
        assert_eq!(
            from_json(written.as_str().as_bytes()),
            Ok(read),
            "{written:?}"
        );
    }
}

/// The JSON of the samples, one input for each value: a record of many fields is read from nothing that a fuzzer
/// finds alone.
fn json_inputs() -> Vec<Vec<u8>> {
    let samples = sample::accepted();
    let choices = samples
        .iter()
        .flat_map(|sample| &sample.r#type)
        .map(to_json);
    let records = samples.iter().map(to_json);
    let state = to_json(&InstanceState {
        bootstrap_complete: true,
        is_proxy_silent: None,
        is_unconfirmed: Some(true),
    });
    records
        .chain(choices)
        .chain([to_json(&sample::call()), state])
        .chain([
            to_json(&call_of(sample::setup_code())),
            to_json(&call_of(sample::new_name())),
            to_json(&call_of(sample::reached_name())),
            to_json(&call_of(sample::made_passkey())),
            to_json(&call_of(sample::login())),
            to_json(&call_of(sample::step_up())),
            to_json(&call_of(LogoutScope::ThisSession)),
            to_json(&call_of(sample::destination_to_name())),
            to_json(&call_of(sample::destination_to_remove())),
            to_json(&call_of(sample::device_to_remove())),
            to_json(&call_of(sample::sink_to_set())),
            to_json(&call_of(sample::sink_to_remove())),
            to_json(&call_of(sample::clock_to_acknowledge())),
            to_json(&call_of(sample::addition_to_settle())),
            to_json(&call_of(sample::seen_alerts())),
            to_json(&call_of(sample::session_proof())),
            to_json(&call_of(sample::retyped_groups())),
            to_json(&call_of(sample::push_destination())),
            to_json(&call_of(sample::typed_reference())),
            to_json(&call_of(sample::new_member())),
            to_json(&call_of(sample::new_passphrase())),
            to_json(&call_of(sample::unlock_request())),
            to_json(&call_of(sample::chosen_language())),
            to_json(&call_of(sample::passkey_to_add())),
            to_json(&call_of(sample::passkey_to_remove())),
            to_json(&call_of(sample::passphrase_change())),
            to_json(&call_of(LockScope::OwnData)),
            to_json(&call_of(sample::kill_switch_to_lift())),
            to_json(&call_of(KillSwitchScope::Everything)),
        ])
        .map(vilicus_proto::client::ClientJson::into_bytes)
        .collect()
}

fn call_of<T>(body: T) -> Call<T> {
    Call {
        call_id: sample::call().call_id,
        body,
    }
}

/// `data` as the body and as the path of a request that a device signed: the Core reads both again.
fn signed_request(data: &[u8]) {
    for route in ROUTES.iter().filter(|route| route.needs_session) {
        let method = route.method.as_str().as_bytes();
        let path = match route.takes_id {
            true => format!("{}/{}", route.path, sample::id()),
            false => route.path.to_owned(),
        };
        if let Ok(read) = read_signed(method, path.as_bytes(), data) {
            assert_eq!(read.call_id.is_some(), route.changes_state);
            assert_eq!(data.is_empty(), !route.changes_state);
        }
    }
    if let Ok(read) = read_signed(Method::Get.as_str().as_bytes(), data, b"") {
        let is_of = |path: &str| data.starts_with(path.as_bytes());
        assert_eq!(read.is_by_itself, data.ends_with(b"?by-itself"));
        assert!(ROUTES.iter().any(|route| is_of(route.path)));
    }
}

/// The JSON of the client API: its types, and the sample, which has every form of a value. A session, a counter, a
/// signature and a ticket are no JSON, but as short a text of a client.
fn client_json(data: &[u8]) {
    json_as::<Call<SetupCode>>(data);
    json_as::<Call<NewName>>(data);
    json_as::<Call<ReachedName>>(data);
    json_as::<Call<MadePasskey>>(data);
    json_as::<Call<Login>>(data);
    json_as::<Call<StepUp>>(data);
    json_as::<Call<LogoutScope>>(data);
    json_as::<Call<DestinationToName>>(data);
    json_as::<Call<DestinationToRemove>>(data);
    json_as::<Call<DeviceToRemove>>(data);
    json_as::<Call<SinkToSet>>(data);
    json_as::<Call<SinkToRemove>>(data);
    json_as::<Call<ClockToAcknowledge>>(data);
    json_as::<Call<AdditionToSettle>>(data);
    json_as::<Call<SeenAlerts>>(data);
    json_as::<Call<KillSwitchToLift>>(data);
    json_as::<Call<KillSwitchScope>>(data);
    json_as::<Call<RetypedGroups>>(data);
    json_as::<Call<PushDestination>>(data);
    json_as::<Call<TypedReference>>(data);
    json_as::<Call<NewMember>>(data);
    json_as::<Call<NewPassphrase>>(data);
    json_as::<Call<UnlockRequest>>(data);
    json_as::<Call<ChosenLanguage>>(data);
    json_as::<Call<PasskeyToAdd>>(data);
    json_as::<Call<PasskeyToRemove>>(data);
    json_as::<Call<PassphraseChange>>(data);
    json_as::<Call<LockScope>>(data);
    if let Ok(text) = std::str::from_utf8(data)
        && let Some(session) = SessionSecret::from_text(text)
    {
        assert_eq!(session.to_text(), text);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        // However it was typed, it is the token of one text alone.
        if let Some(token) = OneTimeToken::from_text(text) {
            assert_eq!(OneTimeToken::from_text(&token.to_text()), Some(token));
        }
        if let Some(ticket) = ContentTicket::from_text(text) {
            assert_eq!(ticket.to_text(), text);
        }
        if let Some(counter) = read_counter(text) {
            assert_eq!(counter.to_string(), text);
        }
        if let Some(signature) = RequestSignature::from_text(text) {
            let written = to_json(&DeviceNonce {
                token: ByteString(Vec::new()),
                nonce: ByteString(signature.as_bytes().to_vec()),
            });
            assert!(written.as_str().contains(&format!("\"{text}\"")));
        }
    }
    signed_request(data);
    json_as::<Call<SessionProof>>(data);
    json_as::<InstanceState>(data);
    json_as::<ExternalLinks>(data);
    json_as::<Sample>(data);
    json_as::<Choice>(data);
    json_as::<Call<Nested>>(data);
}

/// What browsers and authenticators hand back in the test vectors of WebAuthn Level 3, and each part of it from
/// where a key or the authenticator data starts.
fn webauthn_inputs() -> Vec<Vec<u8>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../crates/vilicus-proto/tests/data/webauthn/level-3-vectors.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
    let vectors: Value = serde_json::from_str(&text).expect("JSON");
    let mut inputs = Vec::new();
    for case in vectors["cases"].as_array().expect("cases") {
        for ceremony in ["registration", "authentication"] {
            for (_, value) in case[ceremony].as_object().expect("a ceremony") {
                let input = decode_hex(value.as_str().expect("text")).expect("hexadecimal");
                // The hash of the vectors' relying party starts the authenticator data, and the type of a key a key.
                for start in [
                    &[0xbf, 0xab, 0xc3, 0x74][..],
                    &[0xa5, 1, 2, 3],
                    &[0xa4, 1, 3, 3],
                ] {
                    let found = input
                        .windows(start.len())
                        .position(|window| window == start);
                    inputs.extend(found.map(|at| input[at..].to_vec()));
                }
                inputs.push(input);
            }
        }
    }
    inputs
}

/// The client data of a passkey ceremony: what is accepted says the same to a reader that keeps every member.
fn webauthn_client_data(data: &[u8]) {
    let Ok(read) = webauthn::read_client_data(data) else {
        return;
    };
    assert!(data.len() <= webauthn::MAX_CLIENT_DATA_LEN);
    let text = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    // Such a reader has a bound on nesting that one passing over a member has not.
    let Ok(all) = serde_json::from_slice::<Value>(text) else {
        return;
    };
    assert_eq!(all["type"], read.ceremony);
    assert_eq!(all["challenge"], read.challenge);
    assert_eq!(all["origin"], read.origin);
    assert_eq!(
        all.get("crossOrigin"),
        (read.is_cross_origin || all.get("crossOrigin").is_some())
            .then_some(&Value::Bool(read.is_cross_origin))
    );
    assert_eq!(
        all.get("topOrigin").and_then(Value::as_str),
        read.top_origin.as_deref()
    );
}

fn webauthn_attestation_object(data: &[u8]) {
    let Ok(read) = webauthn::read_attestation_object(data) else {
        return;
    };
    assert!(data.len() <= webauthn::MAX_ATTESTATION_OBJECT_LEN);
    // Its last member, so that nothing follows what is signed.
    assert!(data.ends_with(&read.signed_data));
    authenticator_data_says(&read.signed_data, &read.data);
}

fn webauthn_authenticator_data(data: &[u8]) {
    let Ok(read) = webauthn::read_authenticator_data(data) else {
        return;
    };
    assert!(data.len() <= webauthn::MAX_AUTHENTICATOR_DATA_LEN);
    authenticator_data_says(data, &read);
}

/// What was read of `data` is what is at its place there.
fn authenticator_data_says(data: &[u8], read: &AuthenticatorData) {
    assert_eq!(data[..32], read.rp_id_hash);
    let flags = data[32];
    for (bit, is_set) in [
        (0, read.user_present),
        (2, read.user_verified),
        (3, read.backup_eligible),
        (4, read.backed_up),
        (6, read.credential.is_some()),
    ] {
        assert_eq!(flags >> bit & 1 == 1, is_set);
    }
    assert_eq!(data[33..37], read.sign_count.to_be_bytes());
    let Some(credential) = &read.credential else {
        assert!(data.len() == 37 || flags >> 7 == 1);
        return;
    };
    let allowed = webauthn::MIN_CREDENTIAL_ID_LEN..=webauthn::MAX_CREDENTIAL_ID_LEN;
    assert!(allowed.contains(&credential.id.len()));
    let after = data[55..].strip_prefix(credential.id.as_slice());
    let after = after
        .expect("the id")
        .strip_prefix(credential.key.as_cose());
    assert!(after.expect("the key").is_empty() || flags >> 7 == 1);
    webauthn_credential_key(credential.key.as_cose());
    assert_eq!(
        webauthn::read_credential_key(credential.key.as_cose()).as_ref(),
        Ok(&credential.key)
    );
}

fn webauthn_credential_key(data: &[u8]) {
    let Ok(key) = webauthn::read_credential_key(data) else {
        return;
    };
    assert_eq!(key.as_cose(), data);
    // A key has one encoding, so it is no longer than its numbers and what goes round them.
    let numbers = match key.parameters() {
        KeyParameters::Es256 { x, y } => x.len() + y.len(),
        KeyParameters::Rs256 { modulus } => modulus.len() + webauthn::RSA_EXPONENT.len(),
    };
    assert!((numbers + 1..numbers + 20).contains(&data.len()));
}

/// Declares the types of the `closed_types` target and its check from one list, so that the
/// names it reports are the types it decodes.
macro_rules! closed_types {
    ($($name:ident $(<$parameter:ty>)?),+ $(,)?) => {
        /// The types the `closed_types` target decodes, by name.
        pub const CLOSED_TYPES: &[&str] = &[$(stringify!($name)),+];

        /// The closed-type decoders on one profile-accepted value, under the control item bound.
        fn closed_types(data: &[u8]) {
            let Ok(value) = profile::decode_with_max_items(data, SocketKind::Control.max_items()) else {
                return;
            };
            $(decode_as::<$name $(<$parameter>)?>(&value, data);)+
        }
    };
}

closed_types!(
    CapabilityToken,
    Arguments,
    CallTool,
    Returned,
    PluginRequest,
    PluginReply,
    StateName,
    StateValue,
    StateRequest,
    StateReply,
    Source,
    Taint,
    Tier,
    Principal,
    DataType,
    ExceptionClass,
    RetryClass,
    OperatorSetting,
    ClientError,
    ErrorCode,
    ActionName,
    MessageKey,
    ModuleName,
    Id,
    CallId,
    UtcMillis,
    HelloRefusal,
    DeadlineKind,
    SuspensionCause,
    AdminRequest,
    AdminReply,
    AcceptedSwap,
    Exposure,
    OverlayAddress,
    ListenEnd,
    Listening,
    AdministratorStatus,
    AdminToken,
    AdminTokenState,
    AdminTokenStatus,
    HostEnrollment,
    AdultsWhoAdd,
    AdultsWhoWait,
    Adult,
    FoundMember,
    PendingPairing,
    PairedCounts,
    PairingCode,
    PairingNumber,
    HostMember,
    MemberToSuspend,
    WrongCodes,
    OpenStep,
    PasskeyStatus,
    ChainCheck,
    ChainResult,
    CoreDbState,
    WrappersState,
    FirstMember,
    LogEnd,
    CounterFinding,
    CounterFound,
    GatewayHealth,
    CertificateHealth,
    EgressHealth,
    EntryState,
    FileHealth,
    DeadLetters,
    DeadLetterHealth,
    InstanceHealth,
    KeptHealth,
    SinkHealth,
    AdditionHealth,
    AdditionStage,
    MemberHealth,
    PartitionKind,
    SuspendedDelays,
    Unreached,
    ClockState,
    Suspension,
    PendingDelay,
    AuditLoss,
    SinkDifference,
    OpenedSinkRecord,
    SetupStatus,
    PendingSetup,
    TokenStatus,
    SetupPage,
    Fingerprint,
    OneTimeToken,
    EgressRequest,
    EgressReply,
    EgressRefusal,
    EgressRefusalReason,
    EgressRules,
    EgressCaller,
    Destination,
    PrivateDestination,
    TunnelBudget,
    HostBudget,
    ParametersHash,
    AuditHash,
    AuditOutcome,
    AuditIdentifiers,
    AuditDestination,
    AuditEntry,
    AuditOpening,
    AuditRecord,
    AuditRequest,
    AuditPosition,
    AuditReading,
    AuditPage,
    AuditReceipt,
    AuditCompared,
    AuditReply,
    AuditAdminRequest,
    AuditAdminReply,
    AuditCheckStep,
    AuditFinding,
    AuditFlaw,
    AvailabilityState,
    SinkBackup,
    SinkNote,
    SinkRecord,
    GatewayRequest,
    SessionRequest,
    SignedRequest,
    RequestSignature,
    ContentTicket,
    TicketedContent,
    StreamId,
    HeldStream,
    OpenedStream,
    StreamNews,
    Changed,
    ChangedRecord,
    GatewayReply,
    ListenerAddress,
    ListenerState,
    TemporaryCertificate,
    InstanceState,
    SetupState,
    SetupCode,
    SetupName,
    NewName,
    ChosenName,
    CertificateSource,
    InstanceName,
    InterfaceName,
    CertificateFinding,
    ReadyCertificate,
    CertificateReport,
    SetupMark,
    ReachedName,
    NewSetupSession,
    NewHostEnrollment,
    NewReenrollment,
    Reenrollment,
    ReenrollmentStep,
    ReenrollmentDestination,
    ReenrollmentTest,
    ReenrollmentChoice,
    ReenrollmentPasskey,
    KeptWaysIn,
    TypedPassphrase,
    DeviceToPair,
    PendingDevice,
    PairingState,
    PairedDevice,
    NewPasskey,
    PasskeyAlgorithm,
    MadePasskey,
    SetupEnd,
    RecoveryStep,
    SetupStep,
    ServerStep,
    Account,
    MemberAccount,
    EnrollmentStep,
    DestinationStep,
    PushServer,
    NewMember,
    NamedMember,
    NewPassphrase,
    UnlockRequest,
    LockScope,
    ShownSecret,
    RetypedGroups,
    PushDestination,
    DestinationNext,
    TypedReference,
    Language,
    Naming,
    NewSession,
    SessionSecret,
    SessionId,
    SessionState,
    LoginChallenge,
    LoggedIn,
    DeviceNonce,
    DeviceProof,
    SessionProof,
    PasskeyAssertion,
    Login,
    PasskeyCheck,
    CheckNumber,
    LogoutScope,
    StepUpPrompt,
    StepUp,
    StepUpResult,
    StepUpRequest,
    DestinationToName,
    DestinationToRemove,
    NamedDestination,
    NamedDestinations,
    ListedMember,
    MemberList,
    ListedDevice,
    DeviceList,
    DeviceToRemove,
    RemovedDevice,
    SinkToSet,
    SinkToRemove,
    SinkInForce,
    SinkStatus,
    AdditionDelay,
    AdditionState,
    AdditionToSettle,
    PendingAddition,
    PendingAdditions,
    AuditedFor,
    AuditedOutcome,
    AuditedServer,
    AuditedAction,
    SinkTaking,
    AuditView,
    ClockToAcknowledge,
    DelaysSuspended,
    ClockStatus,
    AccountNotice,
    AnotherPasskey,
    ChosenLanguage,
    OwnDestination,
    OwnPasskey,
    PasskeyToAdd,
    PasskeyToRemove,
    PassphraseChange,
    PassphraseNext,
    Profile,
    AboutMember,
    AboutNamedServer,
    AboutDeadLetter,
    AboutReplacedLog,
    AboutAcknowledgement,
    AboutAddedAdult,
    AboutAdmittedAdult,
    AboutTakenOverAddition,
    AboutRefusedAdult,
    AboutClocks,
    AboutConsumer,
    AboutCutLog,
    AboutEnd,
    AboutEndedAddition,
    AboutEnrollment,
    AboutExposure,
    AboutExposureAsked,
    AboutFile,
    AboutMoment,
    AboutNewMember,
    AboutRecipient,
    AboutRemovedServer,
    AboutServer,
    AboutSocket,
    AboutSpace,
    AboutSuspension,
    AboutPairedDevice,
    AboutReenrollment,
    AboutKillSwitch,
    AboutAccountChange,
    AboutOwnAccountChange,
    ShownAccountChange,
    ShownActor,
    ShownMember,
    ShownPartition,
    AlertToAdults,
    AlertToAdministrator,
    AlertSubject,
    ShownAlert,
    AlertList,
    UnseenAlerts,
    SeenAlert,
    SeenAlerts,
    KillSwitchScope,
    KillSwitchInForce,
    KillSwitchStatus,
    KillSwitchToLift,
    ExternalContent,
    ExternalLinks,
    ExternalLink,
    Call<Nested>,
    ByteString,
    bool,
    u16,
    u32,
    u64,
    i64,
    String,
    Vec<Source>,
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_repetition_builds_an_array_of_its_unit_after_its_prefix() {
        let mut input = [3u32.to_be_bytes(), 2u32.to_be_bytes()].concat();
        input.extend_from_slice(&[0xa1, 0x00, 0x81, 0x00]);
        // The prefix {0: ...}, then an array of three [0].
        let message = expand(&input, 64).expect("expanded");
        assert_eq!(
            message,
            [0xa1, 0x00, 0x83, 0x81, 0x00, 0x81, 0x00, 0x81, 0x00]
        );
        assert!(profile::decode(&message).is_ok());
        assert_eq!(expand(&input[..7], 64), None, "shorter than its header");
        let long_prefix = [0u32.to_be_bytes(), 9u32.to_be_bytes()].concat();
        assert_eq!(expand(&long_prefix, 64), None, "shorter than its prefix");
    }

    #[test]
    fn a_repetition_never_passes_the_maximum() {
        let input = [u32::MAX.to_be_bytes(), 0u32.to_be_bytes(), [0x00; 4]].concat();
        for max in [9usize, 10, 1 << 20, 16 << 20] {
            let message = expand(&input, max).expect("expanded");
            assert!(
                message.len() <= max,
                "{} bytes for a maximum of {max}",
                message.len()
            );
        }
        let prefix_too_long =
            [1u32.to_be_bytes(), 8u32.to_be_bytes(), [0x00; 4], [0x00; 4]].concat();
        assert_eq!(expand(&prefix_too_long, 16), None);
    }

    #[test]
    fn array_heads_are_in_the_shortest_form() {
        for len in [0u32, 23, 24, 255, 256, 65_535, 65_536] {
            let mut message = array_head(u64::from(len));
            message.resize(message.len() + len as usize, 0x00);
            assert!(
                profile::decode(&message).is_ok(),
                "an array of {len} is canonical"
            );
        }
        assert_eq!(
            array_head(u64::from(u32::MAX)),
            [0x9a, 0xff, 0xff, 0xff, 0xff]
        );
    }

    #[test]
    fn the_item_bound_is_passed_first_only_before_any_other_refusal() {
        let zeros = |n: u8| [&[0x80 | n][..], &vec![0x00; n as usize]].concat();
        // [0, 0, 0]: four items.
        assert!(passes_item_bound_first(&zeros(3), 3));
        assert!(!passes_item_bound_first(&zeros(3), 4));
        // A float, a tag or a truncation before the fourth item is refused first.
        assert!(!passes_item_bound_first(
            &[0x83, 0xf9, 0x3c, 0x00, 0x00, 0x00],
            3
        ));
        assert!(!passes_item_bound_first(&[0x83, 0xc0, 0x00, 0x00, 0x00], 3));
        assert!(!passes_item_bound_first(&[0x83, 0x00], 3));
        // After the fourth item, what follows does not matter: the bound comes first.
        assert!(passes_item_bound_first(&[0x84, 0x00, 0x00, 0x00, 0xf9], 3));
        // A map entry counts its key and its value.
        assert!(passes_item_bound_first(&[0xa1, 0x00, 0x00], 2));
        let mut deep = vec![0x81; MAX_DEPTH + 1];
        deep.push(0x00);
        assert!(!passes_item_bound_first(&deep, usize::MAX));
        for (bytes, max) in [(zeros(3), 3usize), (vec![0xa1, 0x00, 0x00], 2)] {
            assert_eq!(
                profile::decode_with_max_items(&bytes, max),
                Err(Rejection::TooManyItems(max))
            );
        }
    }

    #[test]
    fn every_seed_shape_is_read_back_by_its_target() {
        let message = [0x82, 0x00, 0x01];
        assert_eq!(Input::Message.shape(&message), message);
        assert_eq!(
            Input::Frames.shape(&message),
            [0, 0, 0, 3, 0x82, 0x00, 0x01]
        );
        let repeated = Input::Repeated.shape(&message);
        assert_eq!(
            expand(&repeated, 64).expect("expanded"),
            [0x81, 0x82, 0x00, 0x01]
        );
    }

    /// A target whose seeds are all refused fuzzes the first check alone.
    #[test]
    fn the_seeds_of_the_json_are_read_as_each_of_its_types() {
        fn read<T: ClientType>(seeds: &[Vec<u8>]) -> Vec<bool> {
            seeds
                .iter()
                .map(|seed| from_json::<T>(seed).is_ok())
                .collect()
        }
        let seeds = json_inputs();
        let read = [
            read::<InstanceState>(&seeds),
            read::<Sample>(&seeds),
            read::<Choice>(&seeds),
            read::<Call<Nested>>(&seeds),
            read::<Call<SetupCode>>(&seeds),
            read::<Call<NewName>>(&seeds),
            read::<Call<ReachedName>>(&seeds),
            read::<Call<MadePasskey>>(&seeds),
            read::<Call<Login>>(&seeds),
            read::<Call<StepUp>>(&seeds),
            read::<Call<LogoutScope>>(&seeds),
            read::<Call<SessionProof>>(&seeds),
            read::<Call<DestinationToName>>(&seeds),
            read::<Call<DestinationToRemove>>(&seeds),
            read::<Call<DeviceToRemove>>(&seeds),
            read::<Call<SinkToSet>>(&seeds),
            read::<Call<SinkToRemove>>(&seeds),
            read::<Call<ClockToAcknowledge>>(&seeds),
            read::<Call<AdditionToSettle>>(&seeds),
            read::<Call<SeenAlerts>>(&seeds),
            read::<Call<KillSwitchToLift>>(&seeds),
            read::<Call<KillSwitchScope>>(&seeds),
            read::<Call<RetypedGroups>>(&seeds),
            read::<Call<PushDestination>>(&seeds),
            read::<Call<TypedReference>>(&seeds),
            read::<Call<NewMember>>(&seeds),
            read::<Call<NewPassphrase>>(&seeds),
            read::<Call<UnlockRequest>>(&seeds),
            read::<Call<ChosenLanguage>>(&seeds),
            read::<Call<PasskeyToAdd>>(&seeds),
            read::<Call<PasskeyToRemove>>(&seeds),
            read::<Call<PassphraseChange>>(&seeds),
            read::<Call<LockScope>>(&seeds),
        ];
        assert!(read.iter().all(|read| read.contains(&true)), "{read:?}");
        for (at, seed) in seeds.iter().enumerate() {
            let seed = String::from_utf8_lossy(seed);
            assert!(read.iter().any(|read| read[at]), "no type reads {seed}");
        }
        let samples = sample::accepted();
        assert!(samples.iter().any(|sample| sample.nested.is_some()));
        assert!(samples.iter().any(|sample| sample.nested.is_none()));
        assert!(target("client_json").seeds().starts_with(&seeds));
    }

    #[test]
    fn memory_limits_grow_with_the_frame_maximum_and_the_item_bound() {
        let control = target("frame_control");
        let data = target("frame_data");
        assert!(data.decode_budget() > control.decode_budget());
        for target in TARGETS {
            let kind = target.kind;
            assert!(target.decode_budget() >= MESSAGE_COPIES * u64::from(kind.max_message_len()));
            assert!(target.malloc_limit_mib() * MIB > 2 * u64::from(kind.max_message_len()));
            assert!(target.rss_limit_mib() * MIB > RUNTIME_MIB * MIB + target.decode_budget());
            assert_eq!(
                target.max_len(),
                u64::from(kind.max_message_len()) + LENGTH_PREFIX_LEN as u64
            );
        }
    }
}
