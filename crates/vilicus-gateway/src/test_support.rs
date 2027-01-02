//! What the tests of the Gateway share: certificates made at run time, a Core that answers what a test says,
//! and a client.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;

use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivateSec1KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, SignatureScheme, StreamOwned,
    SupportedProtocolVersion,
};
use vilicus_proto::SocketKind;
use vilicus_proto::changes::{OpenedStream, STREAM_ID_LEN, StreamId};
use vilicus_proto::client::{
    Account, AlertList, ApiError, AuditView, Changed, CheckNumber, ClockStatus, DestinationNext,
    DeviceList, DeviceNonce, InstanceState, KillSwitchStatus, LoggedIn, LoginChallenge, MemberList,
    NamedDestinations, NamedMember, NewMember, NewPasskey, PairingState, PasskeyAlgorithm,
    PendingAdditions, PendingDevice, Profile, RecoveryStep, ReenrollmentPasskey, ReenrollmentStep,
    RemovedDevice, SessionId, SessionState, SetupEnd, SetupMark, SetupState, SinkStatus,
    SinkTaking, StepUpResult, UnseenAlerts, sample,
};
use vilicus_proto::frame::{read_message, write_message};
use vilicus_proto::gateway::{
    CertificateReport, GatewayMessage, GatewayReply, GatewayRequest, ListenerState, Naming,
    NewHostEnrollment, NewReenrollment, NewSession, NewSetupSession, SessionRequest,
    TemporaryCertificate,
};
use vilicus_proto::message::{FIRST_VERSION, Hello, HelloReply, Message, Response};
use vilicus_proto::session::{SESSION_SECRET_LEN, SessionSecret};
use vilicus_proto::signed::{
    COUNTER_HEADER, REQUEST_SIGNATURE_LEN, RequestSignature, SESSION_ID_LEN, SIGNATURE_HEADER,
    SignedRequest,
};
use vilicus_proto::wire::ByteString;
use vilicus_types::{ClientError, ClientFacingError, Id, Language, UtcMillis};

use crate::certificate::Given;
use crate::listener::Kind;
use crate::server::{Asker, Pulse};
use crate::tls::Instance;

/// How long a test waits for what must come.
pub(crate) const SOON: Duration = Duration::from_secs(10);

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A new directory of this test process.
pub(crate) fn scratch() -> PathBuf {
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("gateway-{}-{number}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir(&path).expect("made");
    path
}

/// The pulse of two listeners, whose loops answer but for the one at `hanging`, whose questions nobody reads: they are
/// given back.
pub(crate) fn one_loop_hangs(hanging: usize) -> (Pulse, mpsc::Receiver<Asker>) {
    let loops = [Kind::Https, Kind::Content].map(|kind| (kind, mpsc::channel(1)));
    let (mut listeners, mut hangs) = (Vec::new(), None);
    for (place, (kind, (asks, asked))) in loops.into_iter().enumerate() {
        listeners.push((kind, asks));
        if place == hanging {
            hangs = Some(asked);
        } else {
            tokio::spawn(answers(asked));
        }
    }
    (Pulse::of(listeners), hangs.expect("one of the two"))
}

/// A loop that takes clients.
pub(crate) async fn answers(mut asked: mpsc::Receiver<Asker>) {
    while let Some(asker) = asked.recv().await {
        let _ = asker.send(true);
    }
}

/// A unit file of the package.
pub(crate) fn unit(name: &str) -> String {
    let units = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/systemd");
    fs::read_to_string(Path::new(units).join(name)).expect("a unit of the package")
}

/// Tries `check` until it holds.
pub(crate) fn wait_until(what: &str, mut check: impl FnMut() -> bool) {
    let start = std::time::Instant::now();
    while !check() {
        assert!(start.elapsed() < SOON, "never: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// One DER element.
fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let mut out = vec![tag];
    match u8::try_from(body.len()) {
        Ok(len) if len < 0x80 => out.push(len),
        Ok(len) => out.extend([0x81, len]),
        Err(_) => {
            let len = u16::try_from(body.len()).expect("short").to_be_bytes();
            out.push(0x82);
            out.extend(len);
        }
    }
    out.extend(body);
    out
}

const SEQUENCE: u8 = 0x30;

/// A certificate of P-256, and its key as RFC 5915 has it: by default one that vouches for itself, the shape of the
/// Core's temporary one.
#[derive(Clone)]
pub(crate) struct Certificate {
    pub(crate) der: Vec<u8>,
    pub(crate) key: Vec<u8>,
    subject: String,
}

/// What a certificate says.
pub(crate) struct Says<'a> {
    pub(crate) subject: &'a str,
    pub(crate) names: &'a [&'a str],
    pub(crate) addresses: &'a [IpAddr],
    /// Its first and its last moment, as `UTCTime` has them.
    pub(crate) valid: [&'a [u8; 13]; 2],
    pub(crate) is_authority: bool,
    /// Who gives it, or itself.
    pub(crate) by: Option<&'a Certificate>,
}

impl Default for Says<'_> {
    fn default() -> Self {
        Self {
            subject: "a test",
            names: &[],
            addresses: &[],
            valid: [b"200101000000Z", b"491231235959Z"],
            is_authority: false,
            by: None,
        }
    }
}

impl Certificate {
    /// One for `addresses`.
    pub(crate) fn for_addresses(addresses: &[IpAddr]) -> Self {
        Self::that(&Says {
            addresses,
            ..Says::default()
        })
    }

    pub(crate) fn that(says: &Says<'_>) -> Self {
        let provider = aws_lc_rs::default_provider();
        let mut scalar = [0; 32];
        provider.secure_random.fill(&mut scalar).expect("random");
        // Below the order of the curve, whatever the rest.
        scalar[0] &= 0x7f;
        let p256 = der(0x06, &[&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]]);
        let key = der(
            SEQUENCE,
            &[
                &der(0x02, &[&[1]]),
                &der(0x04, &[&scalar]),
                &der(0xa0, &[&p256]),
            ],
        );
        let signing_with = |key: &[u8]| {
            let key = PrivateSec1KeyDer::from(key.to_vec()).into();
            provider.key_provider.load_private_key(key).expect("a key")
        };
        let signing = signing_with(&key);
        let public_key = signing.public_key().expect("its public key");
        let ecdsa_sha256 = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
        let algorithm = der(SEQUENCE, &[&der(0x06, &[&ecdsa_sha256])]);
        let named = |name: &str| {
            let common_name = der(
                SEQUENCE,
                &[
                    &der(0x06, &[&[0x55, 0x04, 0x03]]),
                    &der(0x0c, &[name.as_bytes()]),
                ],
            );
            der(SEQUENCE, &[&der(0x31, &[&common_name])])
        };
        let subject = named(says.subject);
        let issuer = says.by.map_or(subject.clone(), |by| named(&by.subject));
        let dns = says.names.iter().map(|name| der(0x82, &[name.as_bytes()]));
        let names: Vec<Vec<u8>> = says
            .addresses
            .iter()
            .map(|address| match address {
                IpAddr::V4(address) => der(0x87, &[&address.octets()]),
                IpAddr::V6(address) => der(0x87, &[&address.octets()]),
            })
            .chain(dns)
            .collect();
        let alternative = der(
            SEQUENCE,
            &[
                &der(0x06, &[&[0x55, 0x1d, 0x11]]),
                &der(0x04, &[&der(SEQUENCE, &[&names.concat()])]),
            ],
        );
        // Critical, and an authority.
        let constraints = der(
            SEQUENCE,
            &[
                &der(0x06, &[&[0x55, 0x1d, 0x13]]),
                &der(0x01, &[&[0xff]]),
                &der(0x04, &[&der(SEQUENCE, &[&der(0x01, &[&[0xff]])])]),
            ],
        );
        let extensions = if says.is_authority {
            constraints
        } else {
            alternative
        };
        let body = der(
            SEQUENCE,
            &[
                &der(0xa0, &[&der(0x02, &[&[2]])]),
                &der(0x02, &[&[1]]),
                &algorithm,
                &issuer,
                &der(
                    SEQUENCE,
                    &[&der(0x17, &[says.valid[0]]), &der(0x17, &[says.valid[1]])],
                ),
                &subject,
                &public_key,
                &der(0xa3, &[&der(SEQUENCE, &[&extensions])]),
            ],
        );
        let signer = says
            .by
            .map_or(signing, |by| signing_with(&by.key))
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .expect("a signer");
        let signature = signer.sign(&body).expect("signed");
        let der = der(
            SEQUENCE,
            &[&body, &algorithm, &der(0x03, &[&[0], &signature])],
        );
        Self {
            der,
            key,
            subject: says.subject.to_owned(),
        }
    }

    /// One for the loopback addresses the tests listen on.
    pub(crate) fn of_loopback() -> Self {
        Self::for_addresses(&[[127, 0, 0, 1].into()])
    }

    /// Writes it as the two credentials of the unit in `directory`.
    pub(crate) fn install(&self, directory: &Path) {
        fs::write(
            directory.join(crate::tls::CERTIFICATE),
            pem("CERTIFICATE", &self.der),
        )
        .expect("written");
        fs::write(
            directory.join(crate::tls::PRIVATE_KEY),
            pem("EC PRIVATE KEY", &self.key),
        )
        .expect("written");
    }

    pub(crate) fn temporary(&self) -> TemporaryCertificate {
        TemporaryCertificate {
            certificate: self.der.clone(),
            private_key: self.key.clone(),
        }
    }

    /// It as the unit is given it.
    pub(crate) fn given(&self) -> Given {
        Given::Pair(Instance {
            chain: vec![self.der.clone().into()],
            tls: self.config(),
        })
    }

    /// TLS of a server that has it, as the Gateway makes it.
    pub(crate) fn config(&self) -> Arc<ServerConfig> {
        crate::tls::of_setup(self.temporary()).expect("a configuration")
    }
}

pub(crate) fn pem(label: &str, der: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = format!("-----BEGIN {label}-----\n");
    for (index, three) in der.chunks(3).enumerate() {
        if index % 16 == 0 && index > 0 {
            text.push('\n');
        }
        let mut bits = [0; 4];
        bits[1..=three.len()].copy_from_slice(three);
        let bits = u32::from_be_bytes(bits);
        for digit in 0..4 {
            let value = (bits >> (18 - 6 * digit)) & 0x3f;
            text.push(if digit <= three.len() {
                char::from(DIGITS[usize::try_from(value).expect("6 bits")])
            } else {
                '='
            });
        }
    }
    text + &format!("\n-----END {label}-----\n")
}

/// What the Core of a test answers.
pub(crate) type Answer = Result<GatewayReply, ClientError>;

/// The session of whoever logs in at [`FakeCore`].
pub(crate) fn secret() -> SessionSecret {
    SessionSecret::from_bytes([0xc9; SESSION_SECRET_LEN])
}

/// The cookie that shows it.
pub(crate) fn session_cookie() -> String {
    cookie_of(&secret())
}

fn cookie_of(secret: &SessionSecret) -> String {
    format!("__Host-vilicus-session={}", secret.to_text())
}

/// What a device sends with a request, by its form alone: no Core of these tests looks at it.
pub(crate) const SIGNED: [(&str, &str); 2] = [
    (COUNTER_HEADER, "7"),
    (
        SIGNATURE_HEADER,
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ),
];

/// The lines of the head that show the session, and that a request is signed.
pub(crate) fn session_lines() -> String {
    session_lines_of(&secret())
}

/// The same for another session.
pub(crate) fn session_lines_of(secret: &SessionSecret) -> String {
    let signed = SIGNED.map(|(name, value)| format!("\r\n{name}: {value}"));
    format!("Cookie: {}{}", cookie_of(secret), signed.concat())
}

/// `request` of the session, as the Gateway makes it of one with these parts.
pub(crate) fn in_session(
    request: SessionRequest,
    method: &str,
    path: &str,
    body: &str,
) -> GatewayRequest {
    let signed = SignedRequest {
        session: secret(),
        counter: 7,
        signature: RequestSignature::from_bytes([0; REQUEST_SIGNATURE_LEN]),
        method: method.into(),
        path: path.into(),
        body: body.into(),
    };
    GatewayRequest::InSession { signed, request }
}

/// What is told of the session.
pub(crate) fn state() -> SessionState {
    SessionState {
        member: member(),
        account: Account::Administrator,
        proof_minutes: 15,
        setup: None,
        enrollment: None,
        enrollment_seconds_left: None,
        notices: Vec::new(),
    }
}

/// Who that is.
pub(crate) fn member() -> Id {
    Id::new_v7(UtcMillis::UNIX_EPOCH, [0x6d; 10]).expect("in range")
}

/// What a member reads of an audit log that has nothing for them.
pub(crate) fn empty_audit_view() -> AuditView {
    AuditView {
        entries: Vec::new(),
        before: None,
        head_hash: ByteString(vec![1; 36]),
        sink: SinkTaking::Absent,
    }
}

pub(crate) fn new_passkey() -> NewPasskey {
    NewPasskey {
        registration: ByteString(vec![1; 16]),
        challenge: ByteString(vec![2; 32]),
        rp_id: "home.example.org".to_owned(),
        user_handle: ByteString(vec![3; 32]),
        algorithms: vec![PasskeyAlgorithm::Es256],
        device: member(),
        name: None,
        seconds_left: None,
        timeout_seconds: 300,
    }
}

fn new_session() -> NewSession {
    NewSession {
        secret: secret(),
        told: LoggedIn {
            session: ByteString(vec![4; SESSION_ID_LEN]),
            state: state(),
        },
    }
}

pub(crate) fn login_challenge() -> LoginChallenge {
    LoginChallenge {
        token: ByteString(vec![1; 24]),
        challenge: ByteString(vec![2; 32]),
        rp_id: "home.example.org".to_owned(),
        timeout_seconds: 300,
    }
}

/// A Core on a socket of its own, whose state the test changes.
pub(crate) struct FakeCore {
    pub(crate) socket: PathBuf,
    pub(crate) state: Arc<Mutex<ListenerState>>,
    pub(crate) asked: Arc<Mutex<Vec<GatewayRequest>>>,
    /// What came with each word that the Gateway is alive, which is in no list of what was asked.
    pub(crate) alive: Arc<Mutex<Vec<Option<CertificateReport>>>>,
    pub(crate) hellos: Arc<Mutex<Vec<Hello>>>,
}

impl FakeCore {
    /// One that answers with its state.
    pub(crate) fn new(state: ListenerState) -> Self {
        let state = Arc::new(Mutex::new(state));
        let held = Arc::clone(&state);
        let mut core = Self::answering(move |request| {
            let state = held.lock().expect("the state").clone();
            Some(Ok(match request {
                GatewayRequest::Listeners { .. } => GatewayReply::Listeners(state),
                GatewayRequest::Alive { .. } => GatewayReply::Heard,
                GatewayRequest::Instance => GatewayReply::Instance(InstanceState {
                    bootstrap_complete: state.bootstrap_complete,
                    is_proxy_silent: None,
                    is_unconfirmed: None,
                }),
                GatewayRequest::Setup(_) => GatewayReply::Setup(SetupState::CodeNeeded),
                GatewayRequest::ChooseName { .. } | GatewayRequest::ConfirmName { .. } => {
                    GatewayReply::Setup(SetupState::NameNeeded)
                }
                GatewayRequest::SetupMark(_) => GatewayReply::SetupMark(SetupMark {
                    mark: ByteString(vec![7; 32]),
                }),
                GatewayRequest::BeginAdministrator(_) => {
                    GatewayReply::AdministratorBegun(new_passkey())
                }
                GatewayRequest::BeginRecovery(_) => GatewayReply::RecoveryBegun(new_passkey()),
                GatewayRequest::MakeAdministrator { .. } => {
                    GatewayReply::AdministratorMade(SetupEnd::Ended)
                }
                GatewayRequest::OpenRecovery(_) => GatewayReply::RecoveryOpened(secret()),
                GatewayRequest::Recover { .. } => GatewayReply::Recovered(RecoveryStep::Recovered),
                GatewayRequest::OpenHostEnrollment(_) => {
                    GatewayReply::HostEnrollmentOpened(NewHostEnrollment {
                        secret: secret(),
                        named: NamedMember {
                            member: NewMember {
                                name: "Ella".to_owned(),
                                language: Language::French,
                            },
                            seconds_left: None,
                        },
                    })
                }
                GatewayRequest::BeginHostEnrollment(_) => {
                    GatewayReply::EnrollmentBegun(new_passkey())
                }
                GatewayRequest::EnrollFromHost { .. } => GatewayReply::LoggedIn(new_session()),
                GatewayRequest::OpenReenrollment(_) => {
                    GatewayReply::ReenrollmentOpened(NewReenrollment {
                        secret: secret(),
                        state: sample::reenrollment(ReenrollmentStep::Passphrase),
                    })
                }
                GatewayRequest::BeginReenrollmentPasskey(_) => {
                    GatewayReply::ReenrollmentPasskey(ReenrollmentPasskey {
                        asked: sample::another_passkey(),
                        device: new_passkey().device,
                    })
                }
                GatewayRequest::Reenrollment(_)
                | GatewayRequest::ProveReenrollment { .. }
                | GatewayRequest::TakeReenrollmentPasskey { .. }
                | GatewayRequest::TestReenrollmentDestination { .. }
                | GatewayRequest::ConfirmReenrollmentDestination { .. }
                | GatewayRequest::CompleteReenrollment { .. } => {
                    GatewayReply::Reenrollment(sample::reenrollment(ReenrollmentStep::Done))
                }
                GatewayRequest::OpenSetup(_) => GatewayReply::SetupOpened(NewSetupSession {
                    secret: secret(),
                    state: SetupState::NameNeeded,
                }),
                GatewayRequest::OpenPairing(_) => GatewayReply::PairingOpened(PendingDevice {
                    device: new_passkey().device,
                }),
                GatewayRequest::Pairing(_) => GatewayReply::Pairing(PairingState::Waiting),
                GatewayRequest::LoginChallenge => GatewayReply::LoginChallenge(login_challenge()),
                GatewayRequest::CheckChallenge => GatewayReply::CheckChallenge(login_challenge()),
                GatewayRequest::CheckPasskey(_) => GatewayReply::PasskeyChecked(CheckNumber {
                    number: "004217".to_owned(),
                }),
                GatewayRequest::Login(_) => GatewayReply::LoggedIn(new_session()),
                GatewayRequest::DeviceNonce(_) => GatewayReply::DeviceNonce(DeviceNonce {
                    token: ByteString(vec![1; 24]),
                    nonce: ByteString(vec![2; 32]),
                }),
                GatewayRequest::InSession { request, .. } => match request {
                    SessionRequest::State | SessionRequest::SetLanguage(_) => {
                        GatewayReply::Session(self::state())
                    }
                    SessionRequest::Profile => GatewayReply::Profile(Profile {
                        passkeys: Vec::new(),
                        devices: 1,
                        destination: None,
                    }),
                    SessionRequest::BeginMemberPasskey => {
                        GatewayReply::EnrollmentBegun(new_passkey())
                    }
                    SessionRequest::OpenEnrollment(_) => GatewayReply::LoggedIn(new_session()),
                    SessionRequest::SetPassphrase(_)
                    | SessionRequest::ConfirmRecoverySecret(_)
                    | SessionRequest::FinishEnrollment(_) => GatewayReply::Enrolling(self::state()),
                    SessionRequest::Unlock(_) => GatewayReply::Unlocked(self::state()),
                    SessionRequest::Lock(scope) => GatewayReply::Locked(scope.clone()),
                    SessionRequest::BeginBackupSecret | SessionRequest::BeginRecoverySecret => {
                        GatewayReply::SecretShown(vilicus_proto::client::ShownSecret {
                            secret: "K0000".to_owned(),
                            groups: vec![1],
                        })
                    }
                    SessionRequest::TestDestination(_)
                    | SessionRequest::TestDestinationAgain
                    | SessionRequest::TestMemberDestination(_) => {
                        GatewayReply::DestinationTaken(DestinationNext::Typed)
                    }
                    SessionRequest::ConfirmDestination(_) => {
                        GatewayReply::DestinationKept(self::state())
                    }
                    SessionRequest::ConfirmBackupSecret(_) => {
                        GatewayReply::BackupSecretKept(self::state())
                    }
                    SessionRequest::SessionId => GatewayReply::SessionId(SessionId {
                        session: ByteString(vec![5; SESSION_ID_LEN]),
                    }),
                    SessionRequest::ProofChallenge => {
                        GatewayReply::ProofChallenge(login_challenge())
                    }
                    SessionRequest::Prove(_) => GatewayReply::Proven(self::state()),
                    SessionRequest::Logout(scope) => GatewayReply::LoggedOut(scope.clone()),
                    SessionRequest::PrivateDestinations => {
                        GatewayReply::PrivateDestinations(NamedDestinations {
                            destinations: Vec::new(),
                        })
                    }
                    SessionRequest::PendingAdditions => {
                        GatewayReply::PendingAdditions(PendingAdditions {
                            additions: Vec::new(),
                        })
                    }
                    SessionRequest::Members => GatewayReply::Members(MemberList {
                        members: Vec::new(),
                    }),
                    SessionRequest::Devices => GatewayReply::Devices(DeviceList {
                        devices: Vec::new(),
                    }),
                    SessionRequest::RemoveDevice(_) => {
                        GatewayReply::DeviceRemoved(RemovedDevice { was_this: false })
                    }
                    SessionRequest::AuditSink => GatewayReply::AuditSink(SinkStatus { sink: None }),
                    SessionRequest::AuditLog(None) => GatewayReply::AuditLog(empty_audit_view()),
                    SessionRequest::Clock => GatewayReply::Clock(ClockStatus {
                        now: UtcMillis::UNIX_EPOCH,
                        suspended: None,
                    }),
                    SessionRequest::Alerts | SessionRequest::MarkAlertsSeen(_) => {
                        GatewayReply::Alerts(AlertList {
                            alerts: Vec::new(),
                            left_out: UnseenAlerts {
                                all: 0,
                                security: 0,
                            },
                            left_out_seen: 0,
                            is_waiting: false,
                            passkeys: 0,
                            devices: 0,
                        })
                    }
                    SessionRequest::UnseenAlerts => GatewayReply::UnseenAlerts(UnseenAlerts {
                        all: 0,
                        security: 0,
                    }),
                    SessionRequest::KillSwitch => {
                        GatewayReply::KillSwitch(KillSwitchStatus { in_force: None })
                    }
                    SessionRequest::TriggerKillSwitch(scope) => {
                        GatewayReply::KillSwitchTriggered(scope.clone())
                    }
                    SessionRequest::StepUp(_) => GatewayReply::StepUp(StepUpResult::Done),
                    SessionRequest::Changes => GatewayReply::StreamOpened(OpenedStream {
                        stream: StreamId::from_bytes([1; STREAM_ID_LEN]),
                        first: Changed {
                            everything: true,
                            records: Vec::new(),
                        },
                    }),
                    SessionRequest::ExternalContent(_)
                    | SessionRequest::BeginPasskey
                    | SessionRequest::AddPasskey(_)
                    | SessionRequest::RemovePasskey(_)
                    | SessionRequest::ChangePassphrase(_)
                    | SessionRequest::ConfirmNewRecoverySecret(_)
                    | SessionRequest::AuditLog(Some(_))
                    | SessionRequest::ReplaceRecoveryCode
                    | SessionRequest::BeginEnrollment(_)
                    | SessionRequest::NameDestination(_)
                    | SessionRequest::RemoveDestination(_)
                    | SessionRequest::SetAuditSink(_)
                    | SessionRequest::RemoveAuditSink(_)
                    | SessionRequest::RefuseAddition(_)
                    | SessionRequest::TakeOverAddition(_)
                    | SessionRequest::AcknowledgeClock(_)
                    | SessionRequest::Resume(_) => {
                        return Some(Err(ApiError::NotFound.to_client_error()));
                    }
                },
                GatewayRequest::Changes { .. } => {
                    std::thread::sleep(Duration::from_secs(1));
                    GatewayReply::Changes(Vec::new())
                }
                GatewayRequest::FramedContent { .. } => {
                    return Some(Err(ApiError::NotFound.to_client_error()));
                }
            }))
        });
        core.state = state;
        core
    }

    /// One that answers with `answer`, each request beside the others; `None` closes the connection.
    pub(crate) fn answering(
        answer: impl Fn(&GatewayRequest) -> Option<Answer> + Send + Sync + 'static,
    ) -> Self {
        let socket = scratch().join("core.sock");
        let listener = UnixListener::bind(&socket).expect("bound");
        let asked: Arc<Mutex<Vec<GatewayRequest>>> = Arc::default();
        let hellos: Arc<Mutex<Vec<Hello>>> = Arc::default();
        let alive: Arc<Mutex<Vec<Option<CertificateReport>>>> = Arc::default();
        let words = Arc::clone(&alive);
        let answer = move |request: &GatewayRequest| match request {
            GatewayRequest::Alive { certificate } => {
                words.lock().expect("the words").push(certificate.clone());
                Some(Ok(GatewayReply::Heard))
            }
            _ => answer(request),
        };
        let (all, greeted, answer) = (Arc::clone(&asked), Arc::clone(&hellos), Arc::new(answer));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (all, greeted) = (Arc::clone(&all), Arc::clone(&greeted));
                let answer = Arc::clone(&answer);
                std::thread::spawn(move || {
                    let stream = stream.expect("a connection");
                    serve(stream, &all, &greeted, &answer);
                });
            }
        });
        Self {
            socket,
            state: Arc::new(Mutex::new(NOT_SET_UP)),
            asked,
            alive,
            hellos,
        }
    }

    pub(crate) fn set(&self, state: ListenerState) {
        *self.state.lock().expect("the state") = state;
    }

    pub(crate) fn asked(&self) -> Vec<GatewayRequest> {
        self.asked.lock().expect("what was asked").clone()
    }
}

/// The state of an instance that nobody set up, before the Core made a certificate.
pub(crate) const NOT_SET_UP: ListenerState = ListenerState {
    bootstrap_complete: false,
    temporary: None,
    naming: Naming::Unnamed,
    chosen: None,
};

fn serve(
    mut stream: UnixStream,
    asked: &Mutex<Vec<GatewayRequest>>,
    hellos: &Mutex<Vec<Hello>>,
    answer: &Arc<impl Fn(&GatewayRequest) -> Option<Answer> + Send + Sync + 'static>,
) {
    let kind = SocketKind::Control;
    let hello: Hello = read_message(&mut stream, kind).expect("a hello");
    hellos.lock().expect("the hellos").push(hello);
    write_message(&mut stream, kind, &HelloReply::Accepted(FIRST_VERSION)).expect("greeted");
    let answers = Arc::new(Mutex::new(stream.try_clone().expect("cloned")));
    while let Ok(message) = read_message::<GatewayMessage>(&mut stream, kind) {
        let Message::Request(request) = message else {
            panic!("no request");
        };
        // It comes by itself, whatever a test is about.
        if !matches!(request.body, GatewayRequest::Alive { .. }) {
            let mut asked = asked.lock().expect("what was asked");
            asked.push(request.body.clone());
        }
        let (answer, answers) = (Arc::clone(answer), Arc::clone(&answers));
        std::thread::spawn(move || {
            let result = answer(&request.body);
            let mut stream = answers.lock().expect("the stream");
            let Some(result) = result else {
                let _ = stream.shutdown(Shutdown::Both);
                return;
            };
            let response = GatewayMessage::Response(Response {
                request_id: request.request_id,
                result,
            });
            // The Gateway may have left.
            let _ = write_message(&mut *stream, kind, &response);
        });
    }
}

/// A listener of a kernel's choice of port on loopback.
pub(crate) fn loopback() -> (TcpListener, SocketAddr) {
    let socket = TcpListener::bind("127.0.0.1:0").expect("bound");
    let address = socket.local_addr().expect("its address");
    (socket, address)
}

/// What a client offers.
pub(crate) struct Offer {
    pub(crate) groups: Vec<&'static dyn SupportedKxGroup>,
    pub(crate) versions: Vec<&'static SupportedProtocolVersion>,
    pub(crate) protocols: Vec<Vec<u8>>,
}

impl Default for Offer {
    /// What rustls offers with nothing said, in TLS 1.3.
    fn default() -> Self {
        Self {
            groups: aws_lc_rs::default_provider().kx_groups,
            versions: vec![&rustls::version::TLS13],
            protocols: Vec::new(),
        }
    }
}

pub(crate) type TlsStream = StreamOwned<ClientConnection, TcpStream>;

/// Connects to `server` with TLS, trusting `trusted` alone, and ends the handshake.
pub(crate) fn connect(
    server: SocketAddr,
    trusted: &Certificate,
    offer: Offer,
) -> io::Result<TlsStream> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(trusted.der.clone()))
        .expect("a certificate");
    let provider = CryptoProvider {
        kx_groups: offer.groups,
        ..aws_lc_rs::default_provider()
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&offer.versions)
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = offer.protocols;
    let name = ServerName::from(server.ip());
    let mut client = ClientConnection::new(Arc::new(config), name).expect("a client");
    let mut stream = TcpStream::connect(server)?;
    stream.set_read_timeout(Some(SOON))?;
    while client.is_handshaking() {
        client.complete_io(&mut stream)?;
    }
    Ok(StreamOwned::new(client, stream))
}

/// The answer to a request, as text: the head and the body.
#[derive(Debug)]
pub(crate) struct Got {
    pub(crate) head: String,
    pub(crate) body: String,
}

impl Got {
    pub(crate) fn status(&self) -> &str {
        self.head.split(' ').nth(1).unwrap_or_default()
    }
}

/// Asks for `path` and reads until the server closes.
pub(crate) fn get(stream: &mut (impl Read + Write), path: &str) -> io::Result<Got> {
    get_of("127.0.0.1", stream, path)
}

/// The same for this `host`.
pub(crate) fn get_of(host: &str, stream: &mut (impl Read + Write), path: &str) -> io::Result<Got> {
    let session = session_lines();
    exchange(
        stream,
        &format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n{session}\r\nConnection: close\r\n\r\n"),
    )
}

/// Writes `request` and reads until the server closes.
pub(crate) fn exchange(stream: &mut (impl Read + Write), request: &str) -> io::Result<Got> {
    stream.write_all(request.as_bytes())?;
    stream.flush()?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer)?;
    let (head, body) = answer
        .split_once("\r\n\r\n")
        .ok_or(io::ErrorKind::UnexpectedEof)?;
    Ok(Got {
        head: head.to_owned(),
        body: body.to_owned(),
    })
}

/// The key of `certificate` for rustls.
pub(crate) fn private_key(certificate: &Certificate) -> PrivateKeyDer<'static> {
    PrivateSec1KeyDer::from(certificate.key.clone()).into()
}
