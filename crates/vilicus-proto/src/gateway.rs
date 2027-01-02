//! What the Gateway asks of the Core over its peer socket, and what the Core answers (spine AD-14, AD-55;
//! Story 7.1). A story that adds a route to [`crate::client::ROUTES`] adds its request here.
//!
//! The Gateway decides nothing for the household: it learns here which connections it may take, and
//! relays the rest.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use vilicus_types::{Id, InstanceName, UtcMillis};

use crate::changes::{HeldStream, MAX_STREAMS, OpenedStream, StreamNews};
use crate::client::{
    AdditionToSettle, AlertList, AnotherPasskey, AuditView, CertificateFinding, CheckNumber,
    ChosenLanguage, ClockStatus, ClockToAcknowledge, DestinationNext, DestinationToName,
    DestinationToRemove, DeviceList, DeviceNonce, DeviceToPair, DeviceToRemove, InstanceState,
    KeptWaysIn, KillSwitchScope, KillSwitchStatus, KillSwitchToLift, LockScope, LoggedIn, Login,
    LoginChallenge, LogoutScope, MadePasskey, MemberList, NamedDestinations, NamedMember,
    NewMember, NewName, NewPasskey, NewPassphrase, PairingState, PasskeyCheck, PasskeyToAdd,
    PasskeyToRemove, PassphraseChange, PassphraseNext, PendingAdditions, PendingDevice, Profile,
    PushDestination, ReachedName, RecoveryStep, Reenrollment, ReenrollmentPasskey,
    ReenrollmentTest, RemovedDevice, RetypedGroups, SeenAlerts, SessionId, SessionProof,
    SessionState, SetupCode, SetupEnd, SetupMark, SetupState, ShownSecret, SinkStatus,
    SinkToRemove, SinkToSet, StepUp, StepUpPrompt, StepUpResult, TypedPassphrase, TypedReference,
    UnlockRequest, UnseenAlerts, base64url, from_base64url,
};
use crate::message::{Message, RequestBody};
use crate::session::SessionSecret;
use crate::signed::SignedRequest;
use crate::value::Cbor;
use crate::wire::{self, ByteString, DecodeError, Fields, Wire};

/// The most addresses the setup listener is served on, and so the most in
/// [`GatewayRequest::Listeners`]. `[ASSUMPTION]`: a host has fewer.
pub const MAX_SETUP_ADDRESSES: usize = 256;

/// Every message of the Gateway's peer socket after the handshake.
pub type GatewayMessage = Message<GatewayRequest, GatewayReply>;

/// What the Gateway asks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GatewayRequest {
    /// Whom it may serve, and with which certificate on the setup listener.
    Listeners {
        /// Where the setup listener is, at most [`MAX_SETUP_ADDRESSES`]: the temporary certificate names
        /// these addresses. None when it is closed.
        setup: Vec<ListenerAddress>,
        /// What the Gateway has for the name it was told last, chosen or given (Story 8.3); `None` before it was told
        /// one.
        certificate: Option<CertificateReport>,
    },
    /// Each listener of the Gateway takes its clients now (Story 11.1). It says so again and again, and says nothing
    /// while one of them does not.
    Alive {
        /// What it has for the name of the instance, as of now; `None` before it was told one.
        certificate: Option<CertificateReport>,
    },
    /// What a client may know of the instance before anybody signed in.
    Instance,
    /// How far the setup is for the browser that shows this session of the setup, or none. It is no use of the
    /// session.
    Setup(Option<SessionSecret>),
    /// A setup code, which opens a session of the setup (Story 8.2).
    OpenSetup(SetupCode),
    /// What the instance is to be called (Story 8.3).
    ChooseName {
        /// The session of the setup.
        session: SessionSecret,
        /// What was said.
        name: NewName,
    },
    /// What shows that a browser reached this name, which was chosen. The Gateway asks it for a client that is there,
    /// and for no other.
    SetupMark(InstanceName),
    /// What a browser was told there, which gives the instance its name.
    ConfirmName {
        /// The session of the setup.
        session: SessionSecret,
        /// What it brings.
        reached: ReachedName,
    },
    /// What the first passkey is made for, asked with the session of the setup (Story 8.4). The Core forgets it by
    /// itself.
    BeginAdministrator(SessionSecret),
    /// The first passkey and the key of its browser, which end the setup.
    MakeAdministrator {
        /// The session of the setup.
        session: SessionSecret,
        /// What the browser made.
        made: MadePasskey,
    },
    /// An admin token, which lets this browser alone make the administrator another passkey (Story 8.5).
    OpenRecovery(SetupCode),
    /// What that passkey is made for, asked with what the browser holds since. The Core forgets it by itself.
    BeginRecovery(SessionSecret),
    /// That passkey and the key of its browser, which take the place of all those the administrator had.
    Recover {
        /// What the browser holds.
        session: SessionSecret,
        /// What it made.
        made: MadePasskey,
    },
    /// An enrollment token, which lets this browser alone make the passkey of the first member (Story 9.2), or of one who
    /// is added (Story 9.5).
    OpenHostEnrollment(SetupCode),
    /// What that passkey is made for, asked with what the browser holds since. The Core forgets it by itself.
    BeginHostEnrollment(SessionSecret),
    /// That passkey and the key of its browser, which open the session of the enrollment.
    EnrollFromHost {
        /// What the browser holds.
        session: SessionSecret,
        /// What it made.
        made: MadePasskey,
    },
    /// The token of a re-enrollment, which lets this browser alone go on with it (Story 9.12).
    OpenReenrollment(SetupCode),
    /// How far it is, asked with what the browser holds since.
    Reenrollment(SessionSecret),
    /// The passphrase of its member.
    ProveReenrollment {
        /// What the browser holds.
        session: SessionSecret,
        /// It.
        typed: TypedPassphrase,
    },
    /// What their passkey is made for. The Core forgets it by itself.
    BeginReenrollmentPasskey(SessionSecret),
    /// That passkey and the key of its browser.
    TakeReenrollmentPasskey {
        /// What the browser holds.
        session: SessionSecret,
        /// What it made.
        made: MadePasskey,
    },
    /// A test of where the member is alerted.
    TestReenrollmentDestination {
        /// What the browser holds.
        session: SessionSecret,
        /// Where.
        asked: ReenrollmentTest,
    },
    /// What the test showed there.
    ConfirmReenrollmentDestination {
        /// What the browser holds.
        session: SessionSecret,
        /// It.
        typed: TypedReference,
    },
    /// What stays of what the member had. It ends the re-enrollment.
    CompleteReenrollment {
        /// What the browser holds.
        session: SessionSecret,
        /// It.
        kept: KeptWaysIn,
    },
    /// The key of a browser that is to be paired, with the pairing code (Story 9.7).
    OpenPairing(DeviceToPair),
    /// What became of the browser that was given this id for it.
    Pairing(Id),
    /// A challenge for a login. The Core keeps nothing of it.
    LoginChallenge,
    /// What the device of this id signs to have a session bound to it. The Core keeps nothing of it, and does not say
    /// whether it knows the device.
    DeviceNonce(Id),
    /// A login, which opens a session.
    Login(Login),
    /// A challenge for the check of the administrator's passkey. The Core keeps nothing of it.
    CheckChallenge,
    /// That passkey, which gives a number and no session (D196).
    CheckPasskey(PasskeyCheck),
    /// A request of a session. There is no other way to make one, so none is made without what its device signed.
    InSession {
        /// The request as it came.
        signed: SignedRequest,
        /// What the Gateway read in it, which the Core compares with its own reading.
        request: SessionRequest,
    },
    /// What there is to say on the change streams, asked for all of them at once. The Core answers when there is
    /// something, or with nothing after a while, or when it is asked again. A stream that was here and is not any
    /// more is forgotten, and one that the Core does not know is over.
    Changes {
        /// The streams that clients read, at most [`MAX_STREAMS`].
        open: Vec<HeldStream>,
    },
    /// The external content of the record `id` for its frame, whose request a browser makes: nothing can sign it. The
    /// ticket was given to a request that was signed (D184).
    FramedContent {
        /// The session of the client.
        session: SessionSecret,
        /// The record.
        id: Id,
        /// The ticket.
        ticket: ContentTicket,
    },
}

/// What is asked in a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionRequest {
    /// Who is logged in. It is no use of the session: its end does not move.
    State,
    /// The id that the device signs. It is no use of the session.
    SessionId,
    /// The change stream of the session, in the place of the one it had. It is no use of the session.
    Changes,
    /// A challenge for [`Self::Prove`]. The Core keeps nothing of it, and it is no use of the session either.
    ProofChallenge,
    /// That the member is still there.
    Prove(SessionProof),
    /// A logout.
    Logout(LogoutScope),
    /// The confirmation of a request of the session.
    StepUp(StepUp),
    /// A new backup secret, for the administrator, while the setup waits for it. Nothing is stored of it.
    BeginBackupSecret,
    /// That it was written down.
    ConfirmBackupSecret(RetypedGroups),
    /// Another admin recovery code in the place of the one there is, which waits for its confirmation then.
    ReplaceRecoveryCode,
    /// The passkey of the member whose enrollment the administrator confirmed.
    BeginMemberPasskey,
    /// A test notification to where the administrator wants to be alerted.
    TestDestination(PushDestination),
    /// One to where they are alerted already, after they came back.
    TestDestinationAgain,
    /// That it arrived.
    ConfirmDestination(TypedReference),
    /// The beginning of an enrollment, by the administrator.
    BeginEnrollment(NewMember),
    /// The passkey of the new member and the key of the browser, in the session that began.
    OpenEnrollment(MadePasskey),
    /// The passphrase of the new member. This and what follows is asked in the session of the enrollment.
    SetPassphrase(NewPassphrase),
    /// A new recovery secret for them. Nothing is stored of it.
    BeginRecoverySecret,
    /// That it was written down.
    ConfirmRecoverySecret(RetypedGroups),
    /// A test notification to where the new member wants to be alerted.
    TestMemberDestination(PushDestination),
    /// That it arrived, with which the member is stored.
    FinishEnrollment(TypedReference),
    /// The passphrase of the member, and for how long their data is unlocked from now on.
    Unlock(UnlockRequest),
    /// The end of that, at once.
    Lock(LockScope),
    /// The external content of a record, for a client that asks to see it. The id says which record, and never that
    /// the client may read it: that is for the Core to find out, by the session.
    ExternalContent(Id),
    /// The private destinations, for the instance admin.
    PrivateDestinations,
    /// The members and how their accounts stand, for the instance admin.
    Members,
    /// The devices of the member who asks.
    Devices,
    /// The removal of one of them, which is done at once.
    RemoveDevice(DeviceToRemove),
    /// The naming of a private destination, which waits for its confirmation then.
    NameDestination(DestinationToName),
    /// The removal of one, which waits in the same way.
    RemoveDestination(DestinationToRemove),
    /// The adults who were added and wait.
    PendingAdditions,
    /// The refusal of one, which waits for its confirmation then.
    RefuseAddition(AdditionToSettle),
    /// Taking one over whose adult is suspended, which waits in the same way.
    TakeOverAddition(AdditionToSettle),
    /// The remote audit sink, for the instance admin.
    AuditSink,
    /// The setting of one, which waits for its confirmation then.
    SetAuditSink(SinkToSet),
    /// The removal of it, which waits in the same way.
    RemoveAuditSink(SinkToRemove),
    /// What they see of their own account.
    Profile,
    /// The language they want to read.
    SetLanguage(ChosenLanguage),
    /// The beginning of another passkey.
    BeginPasskey,
    /// That passkey, which waits for its confirmation then.
    AddPasskey(PasskeyToAdd),
    /// The removal of one, which waits in the same way.
    RemovePasskey(PasskeyToRemove),
    /// Another passphrase in the place of the one there is.
    ChangePassphrase(PassphraseChange),
    /// That the recovery secret that comes with it was written down.
    ConfirmNewRecoverySecret(RetypedGroups),
    /// Entries of the audit log that the member may read: the last ones, or those before a page they were given.
    AuditLog(Option<Id>),
    /// Whether the clock is trusted, for an adult.
    Clock,
    /// Asks to confirm that a clock jump is acknowledged.
    AcknowledgeClock(ClockToAcknowledge),
    /// The alerts for the account of the session.
    Alerts,
    /// How many of them it did not mark as seen.
    UnseenAlerts,
    /// That it read some.
    MarkAlertsSeen(SeenAlerts),
    /// Whether the kill switch holds.
    KillSwitch,
    /// Stops what it stops, at once.
    TriggerKillSwitch(KillSwitchScope),
    /// Asks to confirm that the kill switch is lifted.
    Resume(KillSwitchToLift),
}

impl RequestBody for SessionRequest {
    fn writes(&self) -> bool {
        match self {
            Self::State
            | Self::SessionId
            | Self::Changes
            | Self::ProofChallenge
            | Self::BeginBackupSecret
            | Self::ReplaceRecoveryCode
            | Self::BeginMemberPasskey
            | Self::BeginRecoverySecret
            | Self::TestDestinationAgain
            | Self::ExternalContent(_)
            | Self::PrivateDestinations
            | Self::PendingAdditions
            | Self::Profile
            | Self::BeginPasskey
            | Self::Members
            | Self::Devices
            | Self::Clock
            | Self::Alerts
            | Self::UnseenAlerts
            | Self::KillSwitch
            | Self::AuditLog(_)
            | Self::AuditSink => false,
            Self::Prove(_)
            | Self::Logout(_)
            | Self::StepUp(_)
            | Self::NameDestination(_)
            | Self::RemoveDestination(_)
            | Self::RemoveDevice(_)
            | Self::RefuseAddition(_)
            | Self::TakeOverAddition(_)
            | Self::SetAuditSink(_)
            | Self::AcknowledgeClock(_)
            | Self::MarkAlertsSeen(_)
            | Self::TriggerKillSwitch(_)
            | Self::Resume(_)
            | Self::RemoveAuditSink(_)
            | Self::ConfirmBackupSecret(_)
            | Self::TestDestination(_)
            | Self::ConfirmDestination(_)
            | Self::BeginEnrollment(_)
            | Self::OpenEnrollment(_)
            | Self::SetPassphrase(_)
            | Self::ConfirmRecoverySecret(_)
            | Self::TestMemberDestination(_)
            | Self::FinishEnrollment(_)
            | Self::Unlock(_)
            | Self::SetLanguage(_)
            | Self::AddPasskey(_)
            | Self::RemovePasskey(_)
            | Self::ChangePassphrase(_)
            | Self::ConfirmNewRecoverySecret(_)
            | Self::Lock(_) => true,
        }
    }
}

impl Wire for SessionRequest {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::State => Cbor::from("state"),
            Self::SessionId => Cbor::from("session_id"),
            Self::Changes => Cbor::from("changes"),
            Self::ProofChallenge => Cbor::from("proof_challenge"),
            Self::Prove(proof) => wire::tagged("prove", proof.to_cbor()),
            Self::Logout(scope) => wire::tagged("logout", scope.to_cbor()),
            Self::StepUp(step_up) => wire::tagged("step_up", step_up.to_cbor()),
            Self::BeginBackupSecret => Cbor::from("begin_backup_secret"),
            Self::ReplaceRecoveryCode => Cbor::from("replace_recovery_code"),
            Self::BeginMemberPasskey => Cbor::from("begin_member_passkey"),
            Self::ConfirmBackupSecret(typed) => {
                wire::tagged("confirm_backup_secret", typed.to_cbor())
            }
            Self::TestDestination(given) => wire::tagged("test_destination", given.to_cbor()),
            Self::TestDestinationAgain => Cbor::from("test_destination_again"),
            Self::ConfirmDestination(typed) => wire::tagged("confirm_destination", typed.to_cbor()),
            Self::BeginEnrollment(member) => wire::tagged("begin_enrollment", member.to_cbor()),
            Self::OpenEnrollment(made) => wire::tagged("open_enrollment", made.to_cbor()),
            Self::SetPassphrase(chosen) => wire::tagged("set_passphrase", chosen.to_cbor()),
            Self::BeginRecoverySecret => Cbor::from("begin_recovery_secret"),
            Self::ConfirmRecoverySecret(typed) => {
                wire::tagged("confirm_recovery_secret", typed.to_cbor())
            }
            Self::TestMemberDestination(given) => {
                wire::tagged("test_member_destination", given.to_cbor())
            }
            Self::FinishEnrollment(typed) => wire::tagged("finish_enrollment", typed.to_cbor()),
            Self::Unlock(asked) => wire::tagged("unlock", asked.to_cbor()),
            Self::Lock(scope) => wire::tagged("lock", scope.to_cbor()),
            Self::ExternalContent(id) => wire::tagged("external_content", id.to_cbor()),
            Self::PrivateDestinations => Cbor::from("private_destinations"),
            Self::NameDestination(asked) => wire::tagged("name_destination", asked.to_cbor()),
            Self::RemoveDestination(asked) => wire::tagged("remove_destination", asked.to_cbor()),
            Self::PendingAdditions => Cbor::from("pending_additions"),
            Self::RefuseAddition(asked) => wire::tagged("refuse_addition", asked.to_cbor()),
            Self::TakeOverAddition(asked) => wire::tagged("take_over_addition", asked.to_cbor()),
            Self::Members => Cbor::from("members"),
            Self::Devices => Cbor::from("devices"),
            Self::RemoveDevice(asked) => wire::tagged("remove_device", asked.to_cbor()),
            Self::AuditSink => Cbor::from("audit_sink"),
            Self::SetAuditSink(asked) => wire::tagged("set_audit_sink", asked.to_cbor()),
            Self::RemoveAuditSink(asked) => wire::tagged("remove_audit_sink", asked.to_cbor()),
            Self::Profile => Cbor::from("profile"),
            Self::SetLanguage(chosen) => wire::tagged("set_language", chosen.to_cbor()),
            Self::BeginPasskey => Cbor::from("begin_passkey"),
            Self::AddPasskey(made) => wire::tagged("add_passkey", made.to_cbor()),
            Self::RemovePasskey(asked) => wire::tagged("remove_passkey", asked.to_cbor()),
            Self::ChangePassphrase(asked) => wire::tagged("change_passphrase", asked.to_cbor()),
            Self::ConfirmNewRecoverySecret(typed) => {
                wire::tagged("confirm_new_recovery_secret", typed.to_cbor())
            }
            Self::AuditLog(before) => {
                let before = before.iter().map(|before| ("before", before.to_cbor()));
                wire::tagged("audit_log", wire::record(before))
            }
            Self::Clock => Cbor::from("clock"),
            Self::AcknowledgeClock(asked) => wire::tagged("acknowledge_clock", asked.to_cbor()),
            Self::Alerts => Cbor::from("alerts"),
            Self::UnseenAlerts => Cbor::from("unseen_alerts"),
            Self::MarkAlertsSeen(seen) => wire::tagged("mark_alerts_seen", seen.to_cbor()),
            Self::KillSwitch => Cbor::from("kill_switch"),
            Self::TriggerKillSwitch(scope) => wire::tagged("trigger_kill_switch", scope.to_cbor()),
            Self::Resume(asked) => wire::tagged("resume", asked.to_cbor()),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "SessionRequest";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "state" => read.no_payload(TYPE).map(|()| Self::State),
            "session_id" => read.no_payload(TYPE).map(|()| Self::SessionId),
            "changes" => read.no_payload(TYPE).map(|()| Self::Changes),
            "proof_challenge" => read.no_payload(TYPE).map(|()| Self::ProofChallenge),
            "prove" => SessionProof::from_cbor(read.payload(TYPE)?).map(Self::Prove),
            "logout" => LogoutScope::from_cbor(read.payload(TYPE)?).map(Self::Logout),
            "step_up" => StepUp::from_cbor(read.payload(TYPE)?).map(Self::StepUp),
            "begin_backup_secret" => read.no_payload(TYPE).map(|()| Self::BeginBackupSecret),
            "replace_recovery_code" => read.no_payload(TYPE).map(|()| Self::ReplaceRecoveryCode),
            "begin_member_passkey" => read.no_payload(TYPE).map(|()| Self::BeginMemberPasskey),
            "confirm_backup_secret" => {
                RetypedGroups::from_cbor(read.payload(TYPE)?).map(Self::ConfirmBackupSecret)
            }
            "test_destination" => {
                PushDestination::from_cbor(read.payload(TYPE)?).map(Self::TestDestination)
            }
            "test_destination_again" => read.no_payload(TYPE).map(|()| Self::TestDestinationAgain),
            "confirm_destination" => {
                TypedReference::from_cbor(read.payload(TYPE)?).map(Self::ConfirmDestination)
            }
            "begin_enrollment" => {
                NewMember::from_cbor(read.payload(TYPE)?).map(Self::BeginEnrollment)
            }
            "open_enrollment" => {
                MadePasskey::from_cbor(read.payload(TYPE)?).map(Self::OpenEnrollment)
            }
            "set_passphrase" => {
                NewPassphrase::from_cbor(read.payload(TYPE)?).map(Self::SetPassphrase)
            }
            "begin_recovery_secret" => read.no_payload(TYPE).map(|()| Self::BeginRecoverySecret),
            "confirm_recovery_secret" => {
                RetypedGroups::from_cbor(read.payload(TYPE)?).map(Self::ConfirmRecoverySecret)
            }
            "test_member_destination" => {
                PushDestination::from_cbor(read.payload(TYPE)?).map(Self::TestMemberDestination)
            }
            "finish_enrollment" => {
                TypedReference::from_cbor(read.payload(TYPE)?).map(Self::FinishEnrollment)
            }
            "unlock" => UnlockRequest::from_cbor(read.payload(TYPE)?).map(Self::Unlock),
            "lock" => LockScope::from_cbor(read.payload(TYPE)?).map(Self::Lock),
            "external_content" => Id::from_cbor(read.payload(TYPE)?).map(Self::ExternalContent),
            "private_destinations" => read.no_payload(TYPE).map(|()| Self::PrivateDestinations),
            "name_destination" => {
                DestinationToName::from_cbor(read.payload(TYPE)?).map(Self::NameDestination)
            }
            "remove_destination" => {
                DestinationToRemove::from_cbor(read.payload(TYPE)?).map(Self::RemoveDestination)
            }
            "pending_additions" => read.no_payload(TYPE).map(|()| Self::PendingAdditions),
            "refuse_addition" => {
                AdditionToSettle::from_cbor(read.payload(TYPE)?).map(Self::RefuseAddition)
            }
            "take_over_addition" => {
                AdditionToSettle::from_cbor(read.payload(TYPE)?).map(Self::TakeOverAddition)
            }
            "members" => read.no_payload(TYPE).map(|()| Self::Members),
            "devices" => read.no_payload(TYPE).map(|()| Self::Devices),
            "remove_device" => {
                DeviceToRemove::from_cbor(read.payload(TYPE)?).map(Self::RemoveDevice)
            }
            "audit_sink" => read.no_payload(TYPE).map(|()| Self::AuditSink),
            "set_audit_sink" => SinkToSet::from_cbor(read.payload(TYPE)?).map(Self::SetAuditSink),
            "profile" => read.no_payload(TYPE).map(|()| Self::Profile),
            "set_language" => ChosenLanguage::from_cbor(read.payload(TYPE)?).map(Self::SetLanguage),
            "begin_passkey" => read.no_payload(TYPE).map(|()| Self::BeginPasskey),
            "add_passkey" => PasskeyToAdd::from_cbor(read.payload(TYPE)?).map(Self::AddPasskey),
            "remove_passkey" => {
                PasskeyToRemove::from_cbor(read.payload(TYPE)?).map(Self::RemovePasskey)
            }
            "change_passphrase" => {
                PassphraseChange::from_cbor(read.payload(TYPE)?).map(Self::ChangePassphrase)
            }
            "confirm_new_recovery_secret" => {
                RetypedGroups::from_cbor(read.payload(TYPE)?).map(Self::ConfirmNewRecoverySecret)
            }
            "audit_log" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let before = fields.optional("before")?;
                fields.finish()?;
                Ok(Self::AuditLog(before))
            }
            "clock" => read.no_payload(TYPE).map(|()| Self::Clock),
            "alerts" => read.no_payload(TYPE).map(|()| Self::Alerts),
            "unseen_alerts" => read.no_payload(TYPE).map(|()| Self::UnseenAlerts),
            "mark_alerts_seen" => {
                SeenAlerts::from_cbor(read.payload(TYPE)?).map(Self::MarkAlertsSeen)
            }
            "kill_switch" => read.no_payload(TYPE).map(|()| Self::KillSwitch),
            "trigger_kill_switch" => {
                KillSwitchScope::from_cbor(read.payload(TYPE)?).map(Self::TriggerKillSwitch)
            }
            "resume" => KillSwitchToLift::from_cbor(read.payload(TYPE)?).map(Self::Resume),
            "acknowledge_clock" => {
                ClockToAcknowledge::from_cbor(read.payload(TYPE)?).map(Self::AcknowledgeClock)
            }
            "remove_audit_sink" => {
                SinkToRemove::from_cbor(read.payload(TYPE)?).map(Self::RemoveAuditSink)
            }
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// Bytes of a [`ContentTicket`].
pub const CONTENT_TICKET_LEN: usize = 16;

/// What the frame of external content is asked for with. It is a secret until it is used, and good for nothing without
/// the cookie of its session.
#[derive(Clone, PartialEq, Eq)]
pub struct ContentTicket([u8; CONTENT_TICKET_LEN]);

impl ContentTicket {
    /// The one of these bytes, which the Core drew.
    pub const fn from_bytes(bytes: [u8; CONTENT_TICKET_LEN]) -> Self {
        Self(bytes)
    }

    /// Its bytes.
    pub const fn as_bytes(&self) -> &[u8; CONTENT_TICKET_LEN] {
        &self.0
    }

    /// Its text in the address of a frame: base64url without padding, the one text it has.
    pub fn to_text(&self) -> String {
        base64url(&self.0)
    }

    /// Reads the text of an address.
    pub fn from_text(text: &str) -> Option<Self> {
        if text.len() != (CONTENT_TICKET_LEN * 4).div_ceil(3) {
            return None;
        }
        from_base64url(text)?.try_into().ok().map(Self)
    }
}

impl fmt::Debug for ContentTicket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ContentTicket")
    }
}

impl Wire for ContentTicket {
    fn to_cbor(&self) -> Cbor {
        Cbor::Bytes(self.0.to_vec())
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        wire::fixed_bytes(value, "a ticket").map(Self)
    }
}

impl RequestBody for GatewayRequest {
    fn writes(&self) -> bool {
        match self {
            Self::Listeners { .. }
            | Self::Alive { .. }
            | Self::Instance
            | Self::Setup(_)
            | Self::SetupMark(_)
            | Self::BeginAdministrator(_)
            | Self::BeginRecovery(_)
            | Self::BeginHostEnrollment(_)
            | Self::Reenrollment(_)
            | Self::BeginReenrollmentPasskey(_)
            | Self::Pairing(_)
            | Self::LoginChallenge
            | Self::CheckChallenge
            | Self::DeviceNonce(_)
            | Self::Changes { .. }
            | Self::FramedContent { .. } => false,
            Self::OpenSetup(_)
            | Self::ChooseName { .. }
            | Self::ConfirmName { .. }
            | Self::MakeAdministrator { .. }
            | Self::OpenRecovery(_)
            | Self::Recover { .. }
            | Self::OpenHostEnrollment(_)
            | Self::EnrollFromHost { .. }
            | Self::OpenReenrollment(_)
            | Self::ProveReenrollment { .. }
            | Self::TakeReenrollmentPasskey { .. }
            | Self::TestReenrollmentDestination { .. }
            | Self::ConfirmReenrollmentDestination { .. }
            | Self::CompleteReenrollment { .. }
            | Self::OpenPairing(_)
            | Self::Login(_)
            | Self::CheckPasskey(_) => true,
            Self::InSession { request, .. } => request.writes(),
        }
    }
}

impl Wire for GatewayRequest {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Listeners { setup, certificate } => {
                let certificate = certificate.as_ref();
                let certificate = certificate.map(|report| ("certificate", report.to_cbor()));
                let fields = [("setup", setup.to_cbor())].into_iter().chain(certificate);
                wire::tagged("listeners", wire::record(fields))
            }
            Self::Alive { certificate } => {
                let certificate = certificate.as_ref();
                let certificate = certificate.map(|report| ("certificate", report.to_cbor()));
                wire::tagged("alive", wire::record(certificate))
            }
            Self::Changes { open } => {
                wire::tagged("changes", wire::record([("open", open.to_cbor())]))
            }
            Self::Instance => Cbor::from("instance"),
            Self::Setup(session) => {
                let session = session.as_ref().map(|shown| ("session", shown.to_cbor()));
                wire::tagged("setup", wire::record(session))
            }
            Self::OpenSetup(code) => wire::tagged("open_setup", code.to_cbor()),
            Self::ChooseName { session, name } => wire::tagged(
                "choose_name",
                wire::record([("session", session.to_cbor()), ("name", name.to_cbor())]),
            ),
            Self::SetupMark(name) => wire::tagged("setup_mark", name.to_cbor()),
            Self::ConfirmName { session, reached } => wire::tagged(
                "confirm_name",
                wire::record([
                    ("session", session.to_cbor()),
                    ("reached", reached.to_cbor()),
                ]),
            ),
            Self::BeginAdministrator(session) => {
                wire::tagged("begin_administrator", session.to_cbor())
            }
            Self::MakeAdministrator { session, made } => wire::tagged(
                "make_administrator",
                wire::record([("session", session.to_cbor()), ("made", made.to_cbor())]),
            ),
            Self::OpenRecovery(token) => wire::tagged("open_recovery", token.to_cbor()),
            Self::BeginRecovery(session) => wire::tagged("begin_recovery", session.to_cbor()),
            Self::Recover { session, made } => wire::tagged(
                "recover",
                wire::record([("session", session.to_cbor()), ("made", made.to_cbor())]),
            ),
            Self::OpenHostEnrollment(token) => {
                wire::tagged("open_host_enrollment", token.to_cbor())
            }
            Self::BeginHostEnrollment(session) => {
                wire::tagged("begin_host_enrollment", session.to_cbor())
            }
            Self::EnrollFromHost { session, made } => wire::tagged(
                "enroll_from_host",
                wire::record([("session", session.to_cbor()), ("made", made.to_cbor())]),
            ),
            Self::OpenReenrollment(token) => wire::tagged("open_reenrollment", token.to_cbor()),
            Self::Reenrollment(session) => wire::tagged("reenrollment", session.to_cbor()),
            Self::BeginReenrollmentPasskey(session) => {
                wire::tagged("begin_reenrollment_passkey", session.to_cbor())
            }
            Self::ProveReenrollment { session, typed } => wire::tagged(
                "prove_reenrollment",
                wire::record([("session", session.to_cbor()), ("typed", typed.to_cbor())]),
            ),
            Self::TakeReenrollmentPasskey { session, made } => wire::tagged(
                "take_reenrollment_passkey",
                wire::record([("session", session.to_cbor()), ("made", made.to_cbor())]),
            ),
            Self::TestReenrollmentDestination { session, asked } => wire::tagged(
                "test_reenrollment_destination",
                wire::record([("session", session.to_cbor()), ("asked", asked.to_cbor())]),
            ),
            Self::ConfirmReenrollmentDestination { session, typed } => wire::tagged(
                "confirm_reenrollment_destination",
                wire::record([("session", session.to_cbor()), ("typed", typed.to_cbor())]),
            ),
            Self::CompleteReenrollment { session, kept } => wire::tagged(
                "complete_reenrollment",
                wire::record([("session", session.to_cbor()), ("kept", kept.to_cbor())]),
            ),
            Self::OpenPairing(device) => wire::tagged("open_pairing", device.to_cbor()),
            Self::Pairing(device) => wire::tagged("pairing", device.to_cbor()),
            Self::LoginChallenge => Cbor::from("login_challenge"),
            Self::CheckChallenge => Cbor::from("check_challenge"),
            Self::CheckPasskey(check) => wire::tagged("check_passkey", check.to_cbor()),
            Self::Login(login) => wire::tagged("login", login.to_cbor()),
            Self::DeviceNonce(device) => wire::tagged("device_nonce", device.to_cbor()),
            Self::InSession { signed, request } => wire::tagged(
                "in_session",
                wire::record([("signed", signed.to_cbor()), ("request", request.to_cbor())]),
            ),
            Self::FramedContent {
                session,
                id,
                ticket,
            } => wire::tagged(
                "framed_content",
                wire::record([
                    ("id", id.to_cbor()),
                    ("session", session.to_cbor()),
                    ("ticket", ticket.to_cbor()),
                ]),
            ),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "GatewayRequest";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "listeners" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let setup: Vec<ListenerAddress> = fields.required("setup")?;
                let certificate = fields.optional("certificate")?;
                fields.finish()?;
                if setup.len() > MAX_SETUP_ADDRESSES {
                    return Err(DecodeError::Invalid {
                        type_name: TYPE,
                        reason: "too many addresses",
                    });
                }
                Ok(Self::Listeners { setup, certificate })
            }
            "alive" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let certificate = fields.optional("certificate")?;
                fields.finish().map(|()| Self::Alive { certificate })
            }
            "changes" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let open: Vec<HeldStream> = fields.required("open")?;
                fields.finish()?;
                if open.len() > MAX_STREAMS {
                    return Err(DecodeError::Invalid {
                        type_name: TYPE,
                        reason: "too many streams",
                    });
                }
                Ok(Self::Changes { open })
            }
            "instance" => read.no_payload(TYPE).map(|()| Self::Instance),
            "setup" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let session = fields.optional("session")?;
                fields.finish().map(|()| Self::Setup(session))
            }
            "open_setup" => SetupCode::from_cbor(read.payload(TYPE)?).map(Self::OpenSetup),
            "choose_name" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let request = Self::ChooseName {
                    session: fields.required("session")?,
                    name: fields.required("name")?,
                };
                fields.finish().map(|()| request)
            }
            "setup_mark" => InstanceName::from_cbor(read.payload(TYPE)?).map(Self::SetupMark),
            "confirm_name" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let request = Self::ConfirmName {
                    session: fields.required("session")?,
                    reached: fields.required("reached")?,
                };
                fields.finish().map(|()| request)
            }
            "begin_administrator" => {
                SessionSecret::from_cbor(read.payload(TYPE)?).map(Self::BeginAdministrator)
            }
            "make_administrator" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let request = Self::MakeAdministrator {
                    session: fields.required("session")?,
                    made: fields.required("made")?,
                };
                fields.finish().map(|()| request)
            }
            "open_recovery" => SetupCode::from_cbor(read.payload(TYPE)?).map(Self::OpenRecovery),
            "begin_recovery" => {
                SessionSecret::from_cbor(read.payload(TYPE)?).map(Self::BeginRecovery)
            }
            "recover" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let request = Self::Recover {
                    session: fields.required("session")?,
                    made: fields.required("made")?,
                };
                fields.finish().map(|()| request)
            }
            "open_host_enrollment" => {
                SetupCode::from_cbor(read.payload(TYPE)?).map(Self::OpenHostEnrollment)
            }
            "begin_host_enrollment" => {
                SessionSecret::from_cbor(read.payload(TYPE)?).map(Self::BeginHostEnrollment)
            }
            "enroll_from_host" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let request = Self::EnrollFromHost {
                    session: fields.required("session")?,
                    made: fields.required("made")?,
                };
                fields.finish().map(|()| request)
            }
            "open_reenrollment" => {
                SetupCode::from_cbor(read.payload(TYPE)?).map(Self::OpenReenrollment)
            }
            "reenrollment" => SessionSecret::from_cbor(read.payload(TYPE)?).map(Self::Reenrollment),
            "begin_reenrollment_passkey" => {
                SessionSecret::from_cbor(read.payload(TYPE)?).map(Self::BeginReenrollmentPasskey)
            }
            "prove_reenrollment" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let request = Self::ProveReenrollment {
                    session: fields.required("session")?,
                    typed: fields.required("typed")?,
                };
                fields.finish().map(|()| request)
            }
            "take_reenrollment_passkey" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let request = Self::TakeReenrollmentPasskey {
                    session: fields.required("session")?,
                    made: fields.required("made")?,
                };
                fields.finish().map(|()| request)
            }
            "test_reenrollment_destination" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let request = Self::TestReenrollmentDestination {
                    session: fields.required("session")?,
                    asked: fields.required("asked")?,
                };
                fields.finish().map(|()| request)
            }
            "confirm_reenrollment_destination" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let request = Self::ConfirmReenrollmentDestination {
                    session: fields.required("session")?,
                    typed: fields.required("typed")?,
                };
                fields.finish().map(|()| request)
            }
            "complete_reenrollment" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let request = Self::CompleteReenrollment {
                    session: fields.required("session")?,
                    kept: fields.required("kept")?,
                };
                fields.finish().map(|()| request)
            }
            "open_pairing" => DeviceToPair::from_cbor(read.payload(TYPE)?).map(Self::OpenPairing),
            "pairing" => Id::from_cbor(read.payload(TYPE)?).map(Self::Pairing),
            "login_challenge" => read.no_payload(TYPE).map(|()| Self::LoginChallenge),
            "check_challenge" => read.no_payload(TYPE).map(|()| Self::CheckChallenge),
            "check_passkey" => PasskeyCheck::from_cbor(read.payload(TYPE)?).map(Self::CheckPasskey),
            "login" => Login::from_cbor(read.payload(TYPE)?).map(Self::Login),
            "device_nonce" => Id::from_cbor(read.payload(TYPE)?).map(Self::DeviceNonce),
            "in_session" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let request = Self::InSession {
                    signed: fields.required("signed")?,
                    request: fields.required("request")?,
                };
                fields.finish().map(|()| request)
            }
            "framed_content" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let request = Self::FramedContent {
                    session: fields.required("session")?,
                    id: fields.required("id")?,
                    ticket: fields.required("ticket")?,
                };
                fields.finish().map(|()| request)
            }
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// What the Gateway has for a name of the instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateReport {
    /// The name.
    pub name: InstanceName,
    /// What it has.
    pub finding: CertificateFinding,
    /// The end of the certificate it was given for the name, also of one that is over. A proxy's is not known.
    pub ends: Option<UtcMillis>,
}

impl Wire for CertificateReport {
    fn to_cbor(&self) -> Cbor {
        let always = [
            ("name", self.name.to_cbor()),
            ("finding", self.finding.to_cbor()),
        ];
        let ends = self.ends.map(|ends| ("ends", ends.to_cbor()));
        wire::record(always.into_iter().chain(ends))
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "CertificateReport")?;
        let report = Self {
            name: fields.required("name")?,
            finding: fields.required("finding")?,
            ends: fields.optional("ends")?,
        };
        fields.finish()?;
        Ok(report)
    }
}

/// An address and a port of this host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ListenerAddress {
    /// The address.
    pub address: IpAddr,
    /// The port.
    pub port: u16,
}

impl ListenerAddress {
    /// What a browser opens there.
    pub fn to_url(&self) -> String {
        format!("https://{}/", SocketAddr::from((self.address, self.port)))
    }
}

impl Wire for ListenerAddress {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("address", Octets(self.address).to_cbor()),
            ("port", self.port.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "ListenerAddress";
        let mut fields = Fields::open(value, TYPE)?;
        let Octets(address) = fields.required("address")?;
        let port = fields.required("port")?;
        fields.finish()?;
        Ok(Self { address, port })
    }
}

/// An address as its octets: 4, or 16.
pub(crate) struct Octets(pub(crate) IpAddr);

impl Wire for Octets {
    fn to_cbor(&self) -> Cbor {
        match self.0 {
            IpAddr::V4(address) => Cbor::Bytes(address.octets().to_vec()),
            IpAddr::V6(address) => Cbor::Bytes(address.octets().to_vec()),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "an address";
        match value {
            Cbor::Bytes(bytes) if bytes.len() == 4 => {
                wire::fixed_bytes::<4>(value, TYPE).map(|octets| Self(octets.into()))
            }
            _ => wire::fixed_bytes::<16>(value, TYPE).map(|octets| Self(octets.into())),
        }
    }
}

/// What a [`GatewayRequest`] gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GatewayReply {
    /// To [`GatewayRequest::Listeners`].
    Listeners(ListenerState),
    /// To [`GatewayRequest::Alive`].
    Heard,
    /// To [`GatewayRequest::Instance`].
    Instance(InstanceState),
    /// To [`GatewayRequest::Setup`], [`GatewayRequest::ChooseName`] and [`GatewayRequest::ConfirmName`].
    Setup(SetupState),
    /// To [`GatewayRequest::SetupMark`].
    SetupMark(SetupMark),
    /// To [`GatewayRequest::OpenSetup`]: the setup is open for this browser.
    SetupOpened(NewSetupSession),
    /// To [`GatewayRequest::BeginAdministrator`].
    AdministratorBegun(NewPasskey),
    /// To [`GatewayRequest::MakeAdministrator`]: the setup is over.
    AdministratorMade(SetupEnd),
    /// To [`GatewayRequest::OpenRecovery`]: what the browser shows from now on, in the cookie of the setup.
    RecoveryOpened(SessionSecret),
    /// To [`GatewayRequest::BeginRecovery`].
    RecoveryBegun(NewPasskey),
    /// To [`GatewayRequest::Recover`]: the recovery is over.
    Recovered(RecoveryStep),
    /// To [`GatewayRequest::OpenHostEnrollment`].
    HostEnrollmentOpened(NewHostEnrollment),
    /// To [`GatewayRequest::OpenReenrollment`].
    ReenrollmentOpened(NewReenrollment),
    /// To [`GatewayRequest::Reenrollment`], and to each of its steps.
    Reenrollment(Reenrollment),
    /// To [`GatewayRequest::BeginReenrollmentPasskey`].
    ReenrollmentPasskey(ReenrollmentPasskey),
    /// To [`GatewayRequest::OpenPairing`]: the code was right.
    PairingOpened(PendingDevice),
    /// To [`GatewayRequest::Pairing`].
    Pairing(PairingState),
    /// To [`GatewayRequest::LoginChallenge`].
    LoginChallenge(LoginChallenge),
    /// To [`GatewayRequest::CheckChallenge`].
    CheckChallenge(LoginChallenge),
    /// To [`GatewayRequest::CheckPasskey`].
    PasskeyChecked(CheckNumber),
    /// To [`GatewayRequest::DeviceNonce`].
    DeviceNonce(DeviceNonce),
    /// To [`GatewayRequest::Login`]: the session is open. To [`SessionRequest::OpenEnrollment`] too, in the place of the
    /// session it was asked in, and to [`GatewayRequest::EnrollFromHost`].
    LoggedIn(NewSession),
    /// To [`SessionRequest::State`].
    Session(SessionState),
    /// To [`SessionRequest::SessionId`].
    SessionId(SessionId),
    /// To [`SessionRequest::Changes`].
    StreamOpened(OpenedStream),
    /// To [`GatewayRequest::Changes`]: what each stream that has something to say says.
    Changes(Vec<StreamNews>),
    /// To [`SessionRequest::ProofChallenge`].
    ProofChallenge(LoginChallenge),
    /// To [`SessionRequest::Prove`]: the session goes on.
    Proven(SessionState),
    /// To [`SessionRequest::Logout`]: the session it was asked in is no more.
    LoggedOut(LogoutScope),
    /// To [`SessionRequest::StepUp`].
    StepUp(StepUpResult),
    /// To [`SessionRequest::BeginBackupSecret`].
    SecretShown(ShownSecret),
    /// To [`SessionRequest::ConfirmBackupSecret`]: the key is kept, and this is how far the setup is.
    BackupSecretKept(SessionState),
    /// To [`SessionRequest::BeginMemberPasskey`] and [`GatewayRequest::BeginHostEnrollment`].
    EnrollmentBegun(NewPasskey),
    /// To what is asked in the session of an enrollment: how far it is, or who the member is once it is finished.
    Enrolling(SessionState),
    /// The data of the member is unlocked, and until when.
    Unlocked(SessionState),
    /// It is locked. The answer says nothing of the member, who may not have shown for a while that it is them.
    Locked(LockScope),
    /// To [`SessionRequest::TestDestination`] and [`SessionRequest::TestMemberDestination`].
    DestinationTaken(DestinationNext),
    /// To [`SessionRequest::ConfirmDestination`]: it is kept, and this is how far the setup is.
    DestinationKept(SessionState),
    /// To [`SessionRequest::Profile`].
    Profile(Profile),
    /// To [`SessionRequest::BeginPasskey`].
    PasskeyBegun(AnotherPasskey),
    /// To [`SessionRequest::ChangePassphrase`].
    PassphraseTaken(PassphraseNext),
    /// To [`SessionRequest::ExternalContent`].
    TicketedContent(TicketedContent),
    /// To [`GatewayRequest::FramedContent`].
    ExternalContent(ExternalContent),
    /// To [`SessionRequest::PrivateDestinations`].
    PrivateDestinations(NamedDestinations),
    /// To [`SessionRequest::PendingAdditions`].
    PendingAdditions(PendingAdditions),
    /// To [`SessionRequest::Members`].
    Members(MemberList),
    /// To [`SessionRequest::Devices`].
    Devices(DeviceList),
    /// To [`SessionRequest::RemoveDevice`].
    DeviceRemoved(RemovedDevice),
    /// To [`SessionRequest::AuditSink`].
    AuditSink(SinkStatus),
    /// To [`SessionRequest::AuditLog`].
    AuditLog(AuditView),
    /// To [`SessionRequest::Clock`].
    Clock(ClockStatus),
    /// To [`SessionRequest::Alerts`] and to [`SessionRequest::MarkAlertsSeen`].
    Alerts(AlertList),
    /// To [`SessionRequest::UnseenAlerts`].
    UnseenAlerts(UnseenAlerts),
    /// To [`SessionRequest::KillSwitch`].
    KillSwitch(KillSwitchStatus),
    /// To [`SessionRequest::TriggerKillSwitch`]: no assistant may do anything any more, and nobody has anything unlocked.
    KillSwitchTriggered(KillSwitchScope),
    /// To a [`SessionRequest`] that waits for its confirmation from now on.
    ToConfirm(StepUpPrompt),
}

/// A session that was just opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSession {
    /// What the browser shows from now on, in a cookie and nowhere else.
    pub secret: SessionSecret,
    /// What the client is told.
    pub told: LoggedIn,
}

impl Wire for NewSession {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("secret", self.secret.to_cbor()),
            ("told", self.told.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "NewSession")?;
        let session = Self {
            secret: fields.required("secret")?,
            told: fields.required("told")?,
        };
        fields.finish()?;
        Ok(session)
    }
}

/// A session of the setup that was just opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSetupSession {
    /// What the browser shows from now on, in a cookie of its own: it is no session of a member, and the Core takes
    /// neither for the other.
    pub secret: SessionSecret,
    /// How far the setup is.
    pub state: SetupState,
}

impl Wire for NewSetupSession {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("secret", self.secret.to_cbor()),
            ("state", self.state.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "NewSetupSession")?;
        let session = Self {
            secret: fields.required("secret")?,
            state: fields.required("state")?,
        };
        fields.finish()?;
        Ok(session)
    }
}

/// What the browser that brought an enrollment token has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewHostEnrollment {
    /// What it shows from now on, in the cookie of the setup.
    pub secret: SessionSecret,
    /// Whom it may make a passkey for.
    pub named: NamedMember,
}

impl Wire for NewHostEnrollment {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("secret", self.secret.to_cbor()),
            ("named", self.named.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "NewHostEnrollment")?;
        let opened = Self {
            secret: fields.required("secret")?,
            named: fields.required("named")?,
        };
        fields.finish()?;
        Ok(opened)
    }
}

/// What the browser that brought the token of a re-enrollment has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewReenrollment {
    /// What it shows from now on, in the cookie of the setup.
    pub secret: SessionSecret,
    /// How far it is.
    pub state: Reenrollment,
}

impl Wire for NewReenrollment {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("secret", self.secret.to_cbor()),
            ("state", self.state.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "NewReenrollment")?;
        let opened = Self {
            secret: fields.required("secret")?,
            state: fields.required("state")?,
        };
        fields.finish()?;
        Ok(opened)
    }
}

/// What an answer changes in the session the browser holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionChange<'a> {
    /// Nothing.
    None,
    /// The browser holds this one from now on.
    Opens(&'a SessionSecret),
    /// The browser holds this one of the setup from now on.
    OpensSetup(&'a SessionSecret),
    /// The browser holds none any more.
    Ends,
    /// The browser holds none of the setup any more.
    EndsSetup,
}

impl GatewayReply {
    /// What the browser that gets this holds from now on.
    pub const fn session_change(&self) -> SessionChange<'_> {
        match self {
            Self::LoggedIn(session) => SessionChange::Opens(&session.secret),
            Self::SetupOpened(session) => SessionChange::OpensSetup(&session.secret),
            Self::RecoveryOpened(secret) => SessionChange::OpensSetup(secret),
            Self::HostEnrollmentOpened(opened) => SessionChange::OpensSetup(&opened.secret),
            Self::ReenrollmentOpened(opened) => SessionChange::OpensSetup(&opened.secret),
            Self::LoggedOut(_) | Self::DeviceRemoved(RemovedDevice { was_this: true }) => {
                SessionChange::Ends
            }
            Self::AdministratorMade(_) => SessionChange::EndsSetup,
            // It is kept: a browser that lost this answer asks again with it, and it opens nothing else any more.
            Self::Recovered(_)
            | Self::Reenrollment(_)
            | Self::ReenrollmentPasskey(_)
            | Self::Listeners(_)
            | Self::Heard
            | Self::Instance(_)
            | Self::Setup(_)
            | Self::SetupMark(_)
            | Self::AdministratorBegun(_)
            | Self::RecoveryBegun(_)
            | Self::PairingOpened(_)
            | Self::Pairing(_)
            | Self::LoginChallenge(_)
            | Self::CheckChallenge(_)
            | Self::PasskeyChecked(_)
            | Self::DeviceNonce(_)
            | Self::Session(_)
            | Self::SessionId(_)
            | Self::StreamOpened(_)
            | Self::Changes(_)
            | Self::ProofChallenge(_)
            | Self::Proven(_)
            | Self::StepUp(_)
            | Self::SecretShown(_)
            | Self::BackupSecretKept(_)
            | Self::EnrollmentBegun(_)
            | Self::Enrolling(_)
            | Self::Unlocked(_)
            | Self::Locked(_)
            | Self::DestinationTaken(_)
            | Self::DestinationKept(_)
            | Self::Profile(_)
            | Self::PasskeyBegun(_)
            | Self::PassphraseTaken(_)
            | Self::PrivateDestinations(_)
            | Self::PendingAdditions(_)
            | Self::Members(_)
            | Self::Devices(_)
            | Self::DeviceRemoved(_)
            | Self::AuditSink(_)
            | Self::AuditLog(_)
            | Self::Clock(_)
            | Self::Alerts(_)
            | Self::UnseenAlerts(_)
            | Self::KillSwitch(_)
            | Self::KillSwitchTriggered(_)
            | Self::ToConfirm(_)
            | Self::TicketedContent(_)
            | Self::ExternalContent(_) => SessionChange::None,
        }
    }
}

impl Wire for GatewayReply {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Listeners(state) => wire::tagged("listeners", state.to_cbor()),
            Self::Heard => Cbor::from("heard"),
            Self::Instance(state) => wire::tagged("instance", state.to_cbor()),
            Self::Setup(state) => wire::tagged("setup", state.to_cbor()),
            Self::SetupMark(mark) => wire::tagged("setup_mark", mark.to_cbor()),
            Self::SetupOpened(session) => wire::tagged("setup_opened", session.to_cbor()),
            Self::AdministratorBegun(prompt) => {
                wire::tagged("administrator_begun", prompt.to_cbor())
            }
            Self::AdministratorMade(end) => wire::tagged("administrator_made", end.to_cbor()),
            Self::RecoveryOpened(secret) => wire::tagged("recovery_opened", secret.to_cbor()),
            Self::RecoveryBegun(prompt) => wire::tagged("recovery_begun", prompt.to_cbor()),
            Self::Recovered(step) => wire::tagged("recovered", step.to_cbor()),
            Self::HostEnrollmentOpened(opened) => {
                wire::tagged("host_enrollment_opened", opened.to_cbor())
            }
            Self::ReenrollmentOpened(opened) => {
                wire::tagged("reenrollment_opened", opened.to_cbor())
            }
            Self::Reenrollment(state) => wire::tagged("reenrollment", state.to_cbor()),
            Self::ReenrollmentPasskey(asked) => {
                wire::tagged("reenrollment_passkey", asked.to_cbor())
            }
            Self::PairingOpened(device) => wire::tagged("pairing_opened", device.to_cbor()),
            Self::Pairing(state) => wire::tagged("pairing", state.to_cbor()),
            Self::LoginChallenge(given) => wire::tagged("login_challenge", given.to_cbor()),
            Self::DeviceNonce(given) => wire::tagged("device_nonce", given.to_cbor()),
            Self::CheckChallenge(given) => wire::tagged("check_challenge", given.to_cbor()),
            Self::PasskeyChecked(number) => wire::tagged("passkey_checked", number.to_cbor()),
            Self::LoggedIn(session) => wire::tagged("logged_in", session.to_cbor()),
            Self::ProofChallenge(given) => wire::tagged("proof_challenge", given.to_cbor()),
            Self::Proven(state) => wire::tagged("proven", state.to_cbor()),
            Self::TicketedContent(content) => wire::tagged("ticketed_content", content.to_cbor()),
            Self::Session(state) => wire::tagged("session", state.to_cbor()),
            Self::SessionId(id) => wire::tagged("session_id", id.to_cbor()),
            Self::StreamOpened(opened) => wire::tagged("stream_opened", opened.to_cbor()),
            Self::Changes(news) => wire::tagged("changes", news.to_cbor()),
            Self::LoggedOut(scope) => wire::tagged("logged_out", scope.to_cbor()),
            Self::StepUp(result) => wire::tagged("step_up", result.to_cbor()),
            Self::SecretShown(shown) => wire::tagged("secret_shown", shown.to_cbor()),
            Self::BackupSecretKept(state) => wire::tagged("backup_secret_kept", state.to_cbor()),
            Self::EnrollmentBegun(prompt) => wire::tagged("enrollment_begun", prompt.to_cbor()),
            Self::Enrolling(state) => wire::tagged("enrolling", state.to_cbor()),
            Self::Unlocked(state) => wire::tagged("unlocked", state.to_cbor()),
            Self::Locked(scope) => wire::tagged("locked", scope.to_cbor()),
            Self::DestinationTaken(next) => wire::tagged("destination_taken", next.to_cbor()),
            Self::DestinationKept(state) => wire::tagged("destination_kept", state.to_cbor()),
            Self::Profile(profile) => wire::tagged("profile", profile.to_cbor()),
            Self::PasskeyBegun(begun) => wire::tagged("passkey_begun", begun.to_cbor()),
            Self::PassphraseTaken(next) => wire::tagged("passphrase_taken", next.to_cbor()),
            Self::ExternalContent(content) => wire::tagged("external_content", content.to_cbor()),
            Self::PendingAdditions(pending) => wire::tagged("pending_additions", pending.to_cbor()),
            Self::PrivateDestinations(named) => {
                wire::tagged("private_destinations", named.to_cbor())
            }
            Self::Members(list) => wire::tagged("members", list.to_cbor()),
            Self::Devices(list) => wire::tagged("devices", list.to_cbor()),
            Self::DeviceRemoved(removed) => wire::tagged("device_removed", removed.to_cbor()),
            Self::AuditSink(status) => wire::tagged("audit_sink", status.to_cbor()),
            Self::AuditLog(view) => wire::tagged("audit_log", view.to_cbor()),
            Self::Clock(status) => wire::tagged("clock", status.to_cbor()),
            Self::Alerts(list) => wire::tagged("alerts", list.to_cbor()),
            Self::UnseenAlerts(unseen) => wire::tagged("unseen_alerts", unseen.to_cbor()),
            Self::KillSwitch(status) => wire::tagged("kill_switch", status.to_cbor()),
            Self::KillSwitchTriggered(scope) => {
                wire::tagged("kill_switch_triggered", scope.to_cbor())
            }
            Self::ToConfirm(prompt) => wire::tagged("to_confirm", prompt.to_cbor()),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "GatewayReply";
        let read = wire::variant(value, TYPE)?;
        if read.name == "heard" {
            return read.no_payload(TYPE).map(|()| Self::Heard);
        }
        let payload = read.payload(TYPE)?;
        match read.name {
            "listeners" => ListenerState::from_cbor(payload).map(Self::Listeners),
            "instance" => InstanceState::from_cbor(payload).map(Self::Instance),
            "setup" => SetupState::from_cbor(payload).map(Self::Setup),
            "setup_mark" => SetupMark::from_cbor(payload).map(Self::SetupMark),
            "setup_opened" => NewSetupSession::from_cbor(payload).map(Self::SetupOpened),
            "administrator_begun" => NewPasskey::from_cbor(payload).map(Self::AdministratorBegun),
            "administrator_made" => SetupEnd::from_cbor(payload).map(Self::AdministratorMade),
            "recovery_opened" => SessionSecret::from_cbor(payload).map(Self::RecoveryOpened),
            "recovery_begun" => NewPasskey::from_cbor(payload).map(Self::RecoveryBegun),
            "recovered" => RecoveryStep::from_cbor(payload).map(Self::Recovered),
            "host_enrollment_opened" => {
                NewHostEnrollment::from_cbor(payload).map(Self::HostEnrollmentOpened)
            }
            "reenrollment_opened" => {
                NewReenrollment::from_cbor(payload).map(Self::ReenrollmentOpened)
            }
            "reenrollment" => Reenrollment::from_cbor(payload).map(Self::Reenrollment),
            "reenrollment_passkey" => {
                ReenrollmentPasskey::from_cbor(payload).map(Self::ReenrollmentPasskey)
            }
            "pairing_opened" => PendingDevice::from_cbor(payload).map(Self::PairingOpened),
            "pairing" => PairingState::from_cbor(payload).map(Self::Pairing),
            "login_challenge" => LoginChallenge::from_cbor(payload).map(Self::LoginChallenge),
            "device_nonce" => DeviceNonce::from_cbor(payload).map(Self::DeviceNonce),
            "check_challenge" => LoginChallenge::from_cbor(payload).map(Self::CheckChallenge),
            "passkey_checked" => CheckNumber::from_cbor(payload).map(Self::PasskeyChecked),
            "logged_in" => NewSession::from_cbor(payload).map(Self::LoggedIn),
            "proof_challenge" => LoginChallenge::from_cbor(payload).map(Self::ProofChallenge),
            "proven" => SessionState::from_cbor(payload).map(Self::Proven),
            "ticketed_content" => TicketedContent::from_cbor(payload).map(Self::TicketedContent),
            "session" => SessionState::from_cbor(payload).map(Self::Session),
            "session_id" => SessionId::from_cbor(payload).map(Self::SessionId),
            "stream_opened" => OpenedStream::from_cbor(payload).map(Self::StreamOpened),
            "changes" => Vec::from_cbor(payload).map(Self::Changes),
            "logged_out" => LogoutScope::from_cbor(payload).map(Self::LoggedOut),
            "step_up" => StepUpResult::from_cbor(payload).map(Self::StepUp),
            "secret_shown" => ShownSecret::from_cbor(payload).map(Self::SecretShown),
            "backup_secret_kept" => SessionState::from_cbor(payload).map(Self::BackupSecretKept),
            "enrollment_begun" => NewPasskey::from_cbor(payload).map(Self::EnrollmentBegun),
            "enrolling" => SessionState::from_cbor(payload).map(Self::Enrolling),
            "unlocked" => SessionState::from_cbor(payload).map(Self::Unlocked),
            "locked" => LockScope::from_cbor(payload).map(Self::Locked),
            "destination_taken" => DestinationNext::from_cbor(payload).map(Self::DestinationTaken),
            "destination_kept" => SessionState::from_cbor(payload).map(Self::DestinationKept),
            "profile" => Profile::from_cbor(payload).map(Self::Profile),
            "passkey_begun" => AnotherPasskey::from_cbor(payload).map(Self::PasskeyBegun),
            "passphrase_taken" => PassphraseNext::from_cbor(payload).map(Self::PassphraseTaken),
            "external_content" => ExternalContent::from_cbor(payload).map(Self::ExternalContent),
            "private_destinations" => {
                NamedDestinations::from_cbor(payload).map(Self::PrivateDestinations)
            }
            "pending_additions" => PendingAdditions::from_cbor(payload).map(Self::PendingAdditions),
            "members" => MemberList::from_cbor(payload).map(Self::Members),
            "devices" => DeviceList::from_cbor(payload).map(Self::Devices),
            "device_removed" => RemovedDevice::from_cbor(payload).map(Self::DeviceRemoved),
            "audit_sink" => SinkStatus::from_cbor(payload).map(Self::AuditSink),
            "audit_log" => AuditView::from_cbor(payload).map(Self::AuditLog),
            "clock" => ClockStatus::from_cbor(payload).map(Self::Clock),
            "alerts" => AlertList::from_cbor(payload).map(Self::Alerts),
            "unseen_alerts" => UnseenAlerts::from_cbor(payload).map(Self::UnseenAlerts),
            "kill_switch" => KillSwitchStatus::from_cbor(payload).map(Self::KillSwitch),
            "kill_switch_triggered" => {
                KillSwitchScope::from_cbor(payload).map(Self::KillSwitchTriggered)
            }
            "to_confirm" => StepUpPrompt::from_cbor(payload).map(Self::ToConfirm),
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// Content from outside the household as its record holds it, such as the body of a message: whoever wrote it may
/// mean harm. The Gateway alone reads it as HTML, since the Core reads none (D182).
#[derive(Clone, PartialEq, Eq)]
pub struct ExternalContent {
    /// The member whose session asked, for the Gateway to give each a share of what such answers take.
    pub member: Id,
    /// The HTML, as it came but for NFC, the form that every text of the protocol has.
    pub html: String,
    /// Whether the record had more, which the Core left out: no message holds more than some.
    pub is_cut: bool,
}

impl fmt::Debug for ExternalContent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExternalContent")
            .finish_non_exhaustive()
    }
}

impl Wire for ExternalContent {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("member", self.member.to_cbor()),
            ("html", self.html.to_cbor()),
            ("is_cut", self.is_cut.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "ExternalContent")?;
        let content = Self {
            member: fields.required("member")?,
            html: fields.required("html")?,
            is_cut: fields.required("is_cut")?,
        };
        fields.finish()?;
        Ok(content)
    }
}

/// External content, and the ticket by which its frame is asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketedContent {
    /// The content.
    pub content: ExternalContent,
    /// The ticket.
    pub ticket: ContentTicket,
}

impl Wire for TicketedContent {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("content", self.content.to_cbor()),
            ("ticket", self.ticket.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "TicketedContent")?;
        let ticketed = Self {
            content: fields.required("content")?,
            ticket: fields.required("ticket")?,
        };
        fields.finish()?;
        Ok(ticketed)
    }
}

/// Whom the Gateway may serve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListenerState {
    /// Whether the instance has its first administrator. Until then only private addresses are served
    /// (PRD FR-4).
    pub bootstrap_complete: bool,
    /// The certificate of the setup listener; `None` once the instance certificate is installed, and the
    /// listener then ends (D138).
    pub temporary: Option<TemporaryCertificate>,
    /// What the instance is called, which decides for what host a request may be (Story 7.6, AC10).
    pub naming: Naming,
    /// The name chosen for the instance, until a browser reached it so (Story 8.3): a request for it is one for the
    /// mark alone.
    pub chosen: Option<InstanceName>,
}

/// What an instance is called.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Naming {
    /// The Core cannot read it now. It is not to be taken for an instance without a name.
    Unread,
    /// It has no name yet.
    Unnamed,
    /// Its name.
    Named(InstanceName),
}

impl Wire for Naming {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Unread => Cbor::from("unread"),
            Self::Unnamed => Cbor::from("unnamed"),
            Self::Named(name) => wire::tagged("named", name.to_cbor()),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "Naming";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "unread" => read.no_payload(TYPE).map(|()| Self::Unread),
            "unnamed" => read.no_payload(TYPE).map(|()| Self::Unnamed),
            "named" => InstanceName::from_cbor(read.payload(TYPE)?).map(Self::Named),
            _ => Err(read.unknown(TYPE)),
        }
    }
}

impl Wire for ListenerState {
    fn to_cbor(&self) -> Cbor {
        let temporary = self.temporary.as_ref();
        wire::record(
            [
                ("bootstrap_complete", self.bootstrap_complete.to_cbor()),
                ("naming", self.naming.to_cbor()),
            ]
            .into_iter()
            .chain(temporary.map(|made| ("temporary", made.to_cbor())))
            .chain(self.chosen.as_ref().map(|name| ("chosen", name.to_cbor()))),
        )
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "ListenerState")?;
        let state = Self {
            naming: fields.required("naming")?,
            bootstrap_complete: fields.required("bootstrap_complete")?,
            temporary: fields.optional("temporary")?,
            chosen: fields.optional("chosen")?,
        };
        fields.finish()?;
        Ok(state)
    }
}

/// The temporary certificate and its private key, which `Debug` leaves out. It is the one message that
/// carries a private key: that of the setup page, for the process that ends its TLS.
#[derive(Clone, PartialEq, Eq)]
pub struct TemporaryCertificate {
    /// The certificate, in DER.
    pub certificate: Vec<u8>,
    /// Its private key, an RFC 5915 `ECPrivateKey` in DER.
    pub private_key: Vec<u8>,
}

impl fmt::Debug for TemporaryCertificate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TemporaryCertificate")
            .field("certificate", &self.certificate)
            .finish_non_exhaustive()
    }
}

impl Wire for TemporaryCertificate {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("certificate", Cbor::Bytes(self.certificate.clone())),
            ("private_key", Cbor::Bytes(self.private_key.clone())),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "TemporaryCertificate")?;
        let ByteString(certificate) = fields.required("certificate")?;
        let ByteString(private_key) = fields.required("private_key")?;
        fields.finish()?;
        Ok(Self {
            certificate,
            private_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::changes::{STREAM_ID_LEN, StreamId};
    use vilicus_types::{DeadlineKind, Principal, SuspensionCause, Tier};

    use crate::client::{
        AboutMember, Account, AccountNotice, AlertSubject, AlertToAdults, AuditedAction,
        AuditedFor, AuditedOutcome, AuditedServer, Changed, ChangedRecord, DelaysSuspended,
        DestinationStep, EnrollmentStep, KillSwitchInForce, ListedDevice, ListedMember,
        MemberAccount, NamedDestination, PairedDevice, PushServer, ReenrollmentChoice,
        ReenrollmentDestination, ReenrollmentStep, ServerStep, SetupName, SetupStep, ShownAlert,
        ShownMember, SinkInForce, SinkTaking, sample,
    };
    use crate::wire::{ByteString, decode, encode};
    use vilicus_types::Language;

    fn audited(whose: AuditedFor, outcome: AuditedOutcome) -> AuditedAction {
        AuditedAction {
            at: UtcMillis::UNIX_EPOCH,
            principal: Principal::Member,
            whose,
            name: "tasks.create".to_owned(),
            tier: Tier::HumanOnly,
            outcome,
            parameters_hash: Some(ByteString(vec![1; 32])),
            server: Some(AuditedServer {
                host: "push.home.arpa".to_owned(),
                port: 8443,
                range: Some("10.0.0.0/24".to_owned()),
            }),
        }
    }

    fn audit_view(sink: SinkTaking, entries: Vec<AuditedAction>) -> AuditView {
        AuditView {
            before: (!entries.is_empty()).then(sample::id),
            entries,
            head_hash: ByteString(vec![2; 36]),
            sink,
        }
    }

    fn addresses(count: usize) -> Vec<ListenerAddress> {
        (0..count)
            .map(|index| ListenerAddress {
                address: if index % 2 == 0 {
                    [10, 0, 0, 1].into()
                } else {
                    [0xfd00, 0, 0, 0, 0, 0, 0, 1].into()
                },
                port: 8444,
            })
            .collect()
    }

    fn secret() -> SessionSecret {
        SessionSecret::from_bytes([0xc9; crate::session::SESSION_SECRET_LEN])
    }

    fn findings() -> [CertificateFinding; 2] {
        let chosen = sample::chosen_name().certificate;
        [chosen.expect("a finding"), CertificateFinding::BehindProxy]
    }

    fn report(finding: CertificateFinding) -> CertificateReport {
        CertificateReport {
            name: InstanceName::new("home.example.org").expect("a name"),
            ends: match &finding {
                CertificateFinding::Ready(ready) => Some(ready.valid_until),
                _ => None,
            },
            finding,
        }
    }

    #[test]
    fn every_request_round_trips_and_says_whether_it_writes() {
        let listeners = [0, 1, 2, MAX_SETUP_ADDRESSES].map(|count| GatewayRequest::Listeners {
            setup: addresses(count),
            certificate: findings().into_iter().nth(count).map(report),
        });
        let [found, of_a_proxy] = findings();
        let others = [
            GatewayRequest::Alive { certificate: None },
            GatewayRequest::Alive {
                certificate: Some(report(found)),
            },
            GatewayRequest::Alive {
                certificate: Some(report(of_a_proxy)),
            },
            GatewayRequest::Instance,
            GatewayRequest::Setup(None),
            GatewayRequest::Setup(Some(secret())),
            GatewayRequest::OpenSetup(sample::setup_code()),
            GatewayRequest::ChooseName {
                session: secret(),
                name: sample::new_name(),
            },
            GatewayRequest::SetupMark(InstanceName::new("home.example.org").expect("a name")),
            GatewayRequest::ConfirmName {
                session: secret(),
                reached: sample::reached_name(),
            },
            GatewayRequest::BeginAdministrator(secret()),
            GatewayRequest::MakeAdministrator {
                session: secret(),
                made: sample::made_passkey(),
            },
            GatewayRequest::OpenRecovery(sample::setup_code()),
            GatewayRequest::BeginRecovery(secret()),
            GatewayRequest::Recover {
                session: secret(),
                made: sample::made_passkey(),
            },
            GatewayRequest::OpenHostEnrollment(sample::setup_code()),
            GatewayRequest::BeginHostEnrollment(secret()),
            GatewayRequest::EnrollFromHost {
                session: secret(),
                made: sample::made_passkey(),
            },
            GatewayRequest::OpenReenrollment(sample::setup_code()),
            GatewayRequest::Reenrollment(secret()),
            GatewayRequest::ProveReenrollment {
                session: secret(),
                typed: sample::typed_passphrase(),
            },
            GatewayRequest::BeginReenrollmentPasskey(secret()),
            GatewayRequest::TakeReenrollmentPasskey {
                session: secret(),
                made: sample::made_passkey(),
            },
            GatewayRequest::TestReenrollmentDestination {
                session: secret(),
                asked: sample::reenrollment_test(),
            },
            GatewayRequest::TestReenrollmentDestination {
                session: secret(),
                asked: ReenrollmentTest::Stored,
            },
            GatewayRequest::ConfirmReenrollmentDestination {
                session: secret(),
                typed: sample::typed_reference(),
            },
            GatewayRequest::CompleteReenrollment {
                session: secret(),
                kept: sample::kept_ways_in(),
            },
            GatewayRequest::OpenPairing(sample::device_to_pair()),
            GatewayRequest::Pairing(sample::id()),
            GatewayRequest::LoginChallenge,
            GatewayRequest::Login(sample::login()),
            GatewayRequest::CheckChallenge,
            GatewayRequest::CheckPasskey(sample::passkey_check()),
            GatewayRequest::DeviceNonce(sample::id()),
            GatewayRequest::Changes { open: Vec::new() },
            GatewayRequest::Changes {
                open: vec![HELD; MAX_STREAMS],
            },
            GatewayRequest::FramedContent {
                session: secret(),
                id: sample::id(),
                ticket: ContentTicket::from_bytes([3; CONTENT_TICKET_LEN]),
            },
        ];
        let in_session = [
            SessionRequest::State,
            SessionRequest::SessionId,
            SessionRequest::Changes,
            SessionRequest::ProofChallenge,
            SessionRequest::Prove(sample::session_proof()),
            SessionRequest::Logout(LogoutScope::ThisSession),
            SessionRequest::StepUp(sample::step_up()),
            SessionRequest::BeginBackupSecret,
            SessionRequest::ReplaceRecoveryCode,
            SessionRequest::BeginMemberPasskey,
            SessionRequest::ConfirmBackupSecret(sample::retyped_groups()),
            SessionRequest::TestDestination(sample::push_destination()),
            SessionRequest::TestDestinationAgain,
            SessionRequest::ConfirmDestination(sample::typed_reference()),
            SessionRequest::BeginEnrollment(sample::new_member()),
            SessionRequest::OpenEnrollment(sample::made_passkey()),
            SessionRequest::SetPassphrase(sample::new_passphrase()),
            SessionRequest::BeginRecoverySecret,
            SessionRequest::ConfirmRecoverySecret(sample::retyped_groups()),
            SessionRequest::TestMemberDestination(sample::push_destination()),
            SessionRequest::FinishEnrollment(sample::typed_reference()),
            SessionRequest::Unlock(sample::unlock_request()),
            SessionRequest::Lock(LockScope::OwnData),
            SessionRequest::ExternalContent(sample::id()),
            SessionRequest::PrivateDestinations,
            SessionRequest::Members,
            SessionRequest::Devices,
            SessionRequest::RemoveDevice(sample::device_to_remove()),
            SessionRequest::NameDestination(sample::destination_to_name()),
            SessionRequest::RemoveDestination(sample::destination_to_remove()),
            SessionRequest::PendingAdditions,
            SessionRequest::RefuseAddition(sample::addition_to_settle()),
            SessionRequest::TakeOverAddition(sample::addition_to_settle()),
            SessionRequest::AuditSink,
            SessionRequest::Profile,
            SessionRequest::SetLanguage(sample::chosen_language()),
            SessionRequest::BeginPasskey,
            SessionRequest::AddPasskey(sample::passkey_to_add()),
            SessionRequest::RemovePasskey(sample::passkey_to_remove()),
            SessionRequest::ChangePassphrase(sample::passphrase_change()),
            SessionRequest::ConfirmNewRecoverySecret(sample::retyped_groups()),
            SessionRequest::AuditLog(None),
            SessionRequest::AuditLog(Some(sample::id())),
            SessionRequest::Clock,
            SessionRequest::AcknowledgeClock(sample::clock_to_acknowledge()),
            SessionRequest::Alerts,
            SessionRequest::UnseenAlerts,
            SessionRequest::MarkAlertsSeen(sample::seen_alerts()),
            SessionRequest::KillSwitch,
            SessionRequest::TriggerKillSwitch(KillSwitchScope::Everything),
            SessionRequest::Resume(sample::kill_switch_to_lift()),
            SessionRequest::SetAuditSink(sample::sink_to_set()),
            SessionRequest::RemoveAuditSink(sample::sink_to_remove()),
        ]
        .map(|request| GatewayRequest::InSession {
            signed: SignedRequest {
                body: b"{}".to_vec(),
                ..sample::signed("/a?b")
            },
            request,
        });
        for request in listeners.into_iter().chain(others).chain(in_session) {
            let bytes = encode(&request).expect("in the profile");
            let writes = match request {
                GatewayRequest::Listeners { .. }
                | GatewayRequest::Alive { .. }
                | GatewayRequest::Instance
                | GatewayRequest::Setup(_)
                | GatewayRequest::SetupMark(_)
                | GatewayRequest::BeginAdministrator(_)
                | GatewayRequest::BeginRecovery(_)
                | GatewayRequest::BeginHostEnrollment(_)
                | GatewayRequest::Reenrollment(_)
                | GatewayRequest::BeginReenrollmentPasskey(_)
                | GatewayRequest::Pairing(_)
                | GatewayRequest::LoginChallenge
                | GatewayRequest::CheckChallenge
                | GatewayRequest::DeviceNonce(_)
                | GatewayRequest::Changes { .. }
                | GatewayRequest::FramedContent { .. } => false,
                GatewayRequest::OpenSetup(_)
                | GatewayRequest::ChooseName { .. }
                | GatewayRequest::ConfirmName { .. }
                | GatewayRequest::MakeAdministrator { .. }
                | GatewayRequest::OpenRecovery(_)
                | GatewayRequest::Recover { .. }
                | GatewayRequest::OpenHostEnrollment(_)
                | GatewayRequest::EnrollFromHost { .. }
                | GatewayRequest::OpenReenrollment(_)
                | GatewayRequest::ProveReenrollment { .. }
                | GatewayRequest::TakeReenrollmentPasskey { .. }
                | GatewayRequest::TestReenrollmentDestination { .. }
                | GatewayRequest::ConfirmReenrollmentDestination { .. }
                | GatewayRequest::CompleteReenrollment { .. }
                | GatewayRequest::OpenPairing(_)
                | GatewayRequest::Login(_)
                | GatewayRequest::CheckPasskey(_) => true,
                GatewayRequest::InSession { ref request, .. } => match request {
                    SessionRequest::State
                    | SessionRequest::SessionId
                    | SessionRequest::Changes
                    | SessionRequest::ProofChallenge
                    | SessionRequest::BeginBackupSecret
                    | SessionRequest::ReplaceRecoveryCode
                    | SessionRequest::BeginMemberPasskey
                    | SessionRequest::BeginRecoverySecret
                    | SessionRequest::TestDestinationAgain
                    | SessionRequest::ExternalContent(_)
                    | SessionRequest::PrivateDestinations
                    | SessionRequest::PendingAdditions
                    | SessionRequest::Profile
                    | SessionRequest::BeginPasskey
                    | SessionRequest::Members
                    | SessionRequest::Devices
                    | SessionRequest::Clock
                    | SessionRequest::Alerts
                    | SessionRequest::UnseenAlerts
                    | SessionRequest::KillSwitch
                    | SessionRequest::AuditLog(_)
                    | SessionRequest::AuditSink => false,
                    SessionRequest::Prove(_)
                    | SessionRequest::Logout(_)
                    | SessionRequest::ConfirmBackupSecret(_)
                    | SessionRequest::TestDestination(_)
                    | SessionRequest::ConfirmDestination(_)
                    | SessionRequest::BeginEnrollment(_)
                    | SessionRequest::OpenEnrollment(_)
                    | SessionRequest::SetPassphrase(_)
                    | SessionRequest::ConfirmRecoverySecret(_)
                    | SessionRequest::TestMemberDestination(_)
                    | SessionRequest::FinishEnrollment(_)
                    | SessionRequest::Unlock(_)
                    | SessionRequest::Lock(_)
                    | SessionRequest::SetLanguage(_)
                    | SessionRequest::AddPasskey(_)
                    | SessionRequest::RemovePasskey(_)
                    | SessionRequest::ChangePassphrase(_)
                    | SessionRequest::ConfirmNewRecoverySecret(_)
                    | SessionRequest::StepUp(_)
                    | SessionRequest::NameDestination(_)
                    | SessionRequest::RemoveDestination(_)
                    | SessionRequest::RemoveDevice(_)
                    | SessionRequest::RefuseAddition(_)
                    | SessionRequest::TakeOverAddition(_)
                    | SessionRequest::SetAuditSink(_)
                    | SessionRequest::AcknowledgeClock(_)
                    | SessionRequest::MarkAlertsSeen(_)
                    | SessionRequest::TriggerKillSwitch(_)
                    | SessionRequest::Resume(_)
                    | SessionRequest::RemoveAuditSink(_) => true,
                },
            };
            assert_eq!(request.writes(), writes);
            assert_eq!(decode::<GatewayRequest>(&bytes), Ok(request));
        }
    }

    /// Nothing of a session is asked for without what its device signed, nor external content for a frame without its
    /// session and its ticket: such a request is none.
    #[test]
    fn a_request_without_what_shows_who_asks_is_none() {
        let request = SessionRequest::State.to_cbor();
        let of_a_frame = |shown: &[&'static str]| {
            let all = [
                ("id", sample::id().to_cbor()),
                ("session", secret().to_cbor()),
                ("ticket", ContentTicket::from_bytes([3; 16]).to_cbor()),
            ];
            let shown = all.into_iter().filter(|(name, _)| shown.contains(name));
            wire::tagged("framed_content", wire::record(shown))
        };
        let whole = GatewayRequest::from_cbor(&of_a_frame(&["id", "session", "ticket"]));
        assert!(whole.is_ok());
        for request in [
            wire::tagged("in_session", wire::record([("request", request)])),
            of_a_frame(&["id", "session"]),
            of_a_frame(&["id", "ticket"]),
        ] {
            let refused = GatewayRequest::from_cbor(&request);
            assert!(
                matches!(refused, Err(DecodeError::MissingField { .. })),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn a_ticket_has_one_text_and_is_not_printed() {
        let ticket = ContentTicket::from_bytes(*b"\xfb\xff0123456789abcd");
        let text = ticket.to_text();
        assert_eq!(ContentTicket::from_text(&text), Some(ticket.clone()));
        for other in ["", &text[1..], &format!("{text}A"), &text.replace('-', "+")] {
            assert_eq!(ContentTicket::from_text(other), None, "{other}");
        }
        assert_eq!(format!("{ticket:?}"), "ContentTicket");
    }

    const STREAM: StreamId = StreamId::from_bytes([7; STREAM_ID_LEN]);

    const HELD: HeldStream = HeldStream {
        stream: STREAM,
        told: 3,
    };

    #[test]
    fn more_addresses_or_streams_than_the_bound_are_refused() {
        for request in [
            GatewayRequest::Listeners {
                setup: addresses(MAX_SETUP_ADDRESSES + 1),
                certificate: None,
            },
            GatewayRequest::Changes {
                open: vec![HELD; MAX_STREAMS + 1],
            },
        ] {
            let bytes = encode(&request).expect("in the profile");
            assert!(matches!(
                decode::<GatewayRequest>(&bytes),
                Err(DecodeError::Invalid { .. })
            ));
        }
    }

    #[test]
    fn an_address_has_four_octets_or_sixteen() {
        for len in 0..=17 {
            let value = wire::record([
                ("address", Cbor::Bytes(vec![1; len])),
                ("port", 443_u16.to_cbor()),
            ]);
            let read = ListenerAddress::from_cbor(&value);
            assert_eq!(read.is_ok(), [4, 16].contains(&len), "{len}");
        }
    }

    fn temporary() -> TemporaryCertificate {
        TemporaryCertificate {
            certificate: vec![0x30, 0x01],
            private_key: vec![0xc9, 0xaf],
        }
    }

    fn changed() -> Changed {
        Changed {
            everything: false,
            records: vec![ChangedRecord {
                id: sample::id(),
                version: u64::MAX,
            }],
        }
    }

    fn replies() -> Vec<GatewayReply> {
        let name = InstanceName::new("home.example.org").expect("a name");
        let chosen = Some(name.clone());
        let namings = [Naming::Unread, Naming::Unnamed, Naming::Named(name)];
        let mut replies: Vec<GatewayReply> = [None, Some(temporary())]
            .into_iter()
            .flat_map(|temporary| {
                namings.clone().map(|naming| ListenerState {
                    bootstrap_complete: naming == Naming::Unnamed,
                    temporary: temporary.clone(),
                    chosen: chosen.clone().filter(|_| naming == Naming::Unnamed),
                    naming,
                })
            })
            .map(GatewayReply::Listeners)
            .collect();
        let state = SessionState {
            member: sample::member(),
            account: Account::Administrator,
            proof_minutes: 15,
            setup: None,
            enrollment: None,
            enrollment_seconds_left: None,
            notices: Vec::new(),
        };
        let enrolling = |step| SessionState {
            account: Account::Member(MemberAccount {
                name: "Ella".to_owned(),
                language: Language::French,
                unlocked_minutes: Some(720),
                window_minutes: 720,
                has_household: false,
            }),
            enrollment: Some(step),
            enrollment_seconds_left: Some(840),
            ..state.clone()
        };
        let server = Some(PushServer {
            host: "push.example.org".to_owned(),
            port: 443,
        });
        let in_setup = |setup| SessionState {
            setup: Some(setup),
            ..state.clone()
        };
        let number = Some("004217".to_owned());
        replies.extend([
            GatewayReply::Heard,
            GatewayReply::Session(in_setup(SetupStep::Server(ServerStep {
                number: None,
                has_code: true,
            }))),
            GatewayReply::Session(in_setup(SetupStep::Server(ServerStep {
                number,
                has_code: false,
            }))),
            GatewayReply::Session(in_setup(SetupStep::Destination)),
            GatewayReply::Session(in_setup(SetupStep::BackupSecret)),
            GatewayReply::Session(in_setup(SetupStep::DestinationAgain)),
            GatewayReply::BackupSecretKept(in_setup(SetupStep::FirstMember)),
            GatewayReply::SecretShown(sample::shown_secret()),
            GatewayReply::DestinationKept(in_setup(SetupStep::BackupSecret)),
            GatewayReply::EnrollmentBegun(sample::new_passkey()),
            GatewayReply::Enrolling(enrolling(EnrollmentStep::Passphrase)),
            GatewayReply::Enrolling(enrolling(EnrollmentStep::RecoverySecret)),
            GatewayReply::Unlocked(enrolling(EnrollmentStep::Passphrase)),
            GatewayReply::Locked(LockScope::OwnData),
            GatewayReply::Enrolling(enrolling(EnrollmentStep::Destination(DestinationStep {
                server,
            }))),
            GatewayReply::DestinationTaken(DestinationNext::Typed),
            GatewayReply::Profile(sample::profile()),
            GatewayReply::Session(SessionState {
                notices: vec![AccountNotice::OnePasskey, AccountNotice::NoDestination],
                ..state.clone()
            }),
            GatewayReply::PasskeyBegun(sample::another_passkey()),
            GatewayReply::PassphraseTaken(PassphraseNext::RecoverySecret(sample::shown_secret())),
            GatewayReply::DestinationTaken(DestinationNext::Confirmed(StepUpPrompt {
                request_id: ByteString(vec![1; 16]),
                request: ByteString(vec![2; 40]),
                challenge: ByteString(vec![3; 32]),
                rp_id: "home.example.org".to_owned(),
                timeout_seconds: 300,
            })),
        ]);
        let content = |is_cut| ExternalContent {
            member: sample::member(),
            html: "<p>".to_owned(),
            is_cut,
        };
        let challenge = LoginChallenge {
            token: ByteString(vec![1; 24]),
            challenge: ByteString(vec![2; 32]),
            rp_id: "home.example.org".into(),
            timeout_seconds: 300,
        };
        replies.extend([
            GatewayReply::Instance(InstanceState {
                bootstrap_complete: true,
                is_proxy_silent: None,
                is_unconfirmed: None,
            }),
            GatewayReply::Setup(SetupState::CodeNeeded),
            GatewayReply::SetupOpened(NewSetupSession {
                secret: secret(),
                state: SetupState::NameNeeded,
            }),
            GatewayReply::Setup(SetupState::NameChosen(sample::chosen_name())),
            GatewayReply::Setup(SetupState::Named(SetupName {
                name: sample::new_name().name,
                is_swap_accepted: Some(true),
            })),
            GatewayReply::SetupMark(SetupMark {
                mark: sample::reached_name().mark,
            }),
            GatewayReply::AdministratorBegun(sample::new_passkey()),
            GatewayReply::AdministratorMade(SetupEnd::Ended),
            GatewayReply::RecoveryOpened(secret()),
            GatewayReply::RecoveryBegun(sample::new_passkey()),
            GatewayReply::Recovered(RecoveryStep::Recovered),
            GatewayReply::HostEnrollmentOpened(NewHostEnrollment {
                secret: secret(),
                named: NamedMember {
                    member: sample::new_member(),
                    seconds_left: None,
                },
            }),
            GatewayReply::HostEnrollmentOpened(NewHostEnrollment {
                secret: secret(),
                named: NamedMember {
                    member: sample::new_member(),
                    seconds_left: Some(840),
                },
            }),
            GatewayReply::ReenrollmentOpened(NewReenrollment {
                secret: secret(),
                state: sample::reenrollment(ReenrollmentStep::Passphrase),
            }),
            GatewayReply::Reenrollment(sample::reenrollment(ReenrollmentStep::Passkey)),
            GatewayReply::Reenrollment(sample::reenrollment(ReenrollmentStep::Destination(
                ReenrollmentDestination {
                    stored: sample::profile().destination,
                    server: None,
                },
            ))),
            GatewayReply::Reenrollment(sample::reenrollment(ReenrollmentStep::Keep(
                ReenrollmentChoice {
                    passkeys: sample::profile().passkeys,
                    devices: Vec::new(),
                },
            ))),
            GatewayReply::Reenrollment(sample::reenrollment(ReenrollmentStep::Done)),
            GatewayReply::ReenrollmentPasskey(ReenrollmentPasskey {
                asked: sample::another_passkey(),
                device: sample::id(),
            }),
            GatewayReply::PairingOpened(PendingDevice {
                device: sample::id(),
            }),
            GatewayReply::Pairing(PairingState::Waiting),
            GatewayReply::Pairing(PairingState::Paired(PairedDevice {
                user_handle: ByteString(vec![4; 32]),
            })),
            GatewayReply::Pairing(PairingState::Over),
            GatewayReply::LoginChallenge(challenge.clone()),
            GatewayReply::CheckChallenge(challenge.clone()),
            GatewayReply::PasskeyChecked(CheckNumber {
                number: "004217".to_owned(),
            }),
            GatewayReply::DeviceNonce(DeviceNonce {
                token: ByteString(vec![1; 24]),
                nonce: ByteString(vec![2; 32]),
            }),
            GatewayReply::LoggedIn(NewSession {
                secret: secret(),
                told: LoggedIn {
                    session: ByteString(vec![3; 16]),
                    state: state.clone(),
                },
            }),
            GatewayReply::Session(state.clone()),
            GatewayReply::SessionId(SessionId {
                session: ByteString(vec![5; 16]),
            }),
            GatewayReply::StreamOpened(OpenedStream {
                stream: STREAM,
                first: changed(),
            }),
            GatewayReply::Changes(vec![
                StreamNews {
                    stream: STREAM,
                    number: 4,
                    changed: Some(changed()),
                },
                StreamNews {
                    stream: STREAM,
                    number: 0,
                    changed: None,
                },
            ]),
            GatewayReply::ProofChallenge(challenge),
            GatewayReply::Proven(state),
            GatewayReply::TicketedContent(TicketedContent {
                content: content(false),
                ticket: ContentTicket::from_bytes([3; CONTENT_TICKET_LEN]),
            }),
            GatewayReply::LoggedOut(LogoutScope::ThisSession),
            GatewayReply::StepUp(StepUpResult::Done),
            GatewayReply::PendingAdditions(sample::pending_additions()),
            GatewayReply::PrivateDestinations(NamedDestinations {
                destinations: vec![NamedDestination {
                    host: "push.home.arpa".to_owned(),
                    port: 8443,
                    range: "10.0.0.0/24".to_owned(),
                    named_at: UtcMillis::UNIX_EPOCH,
                }],
            }),
            GatewayReply::Members(MemberList {
                members: vec![ListedMember {
                    name: "Ella".to_owned(),
                    is_unlocked: true,
                    is_suspended: false,
                    is_waiting: true,
                }],
            }),
            GatewayReply::Devices(DeviceList {
                devices: vec![
                    ListedDevice {
                        id: sample::id(),
                        paired_at: UtcMillis::UNIX_EPOCH,
                        signed_in_at: Some(UtcMillis::UNIX_EPOCH),
                        is_signed_in: true,
                        is_this: true,
                    },
                    ListedDevice {
                        id: sample::id(),
                        paired_at: UtcMillis::UNIX_EPOCH,
                        signed_in_at: None,
                        is_signed_in: false,
                        is_this: false,
                    },
                ],
            }),
            GatewayReply::DeviceRemoved(RemovedDevice { was_this: true }),
            GatewayReply::DeviceRemoved(RemovedDevice { was_this: false }),
            GatewayReply::AuditSink(SinkStatus { sink: None }),
            GatewayReply::KillSwitch(KillSwitchStatus { in_force: None }),
            GatewayReply::KillSwitch(KillSwitchStatus {
                in_force: Some(KillSwitchInForce {
                    switch: sample::id(),
                    since: Some(UtcMillis::UNIX_EPOCH),
                    is_kept: true,
                    may_lift: false,
                }),
            }),
            GatewayReply::KillSwitchTriggered(KillSwitchScope::Everything),
            GatewayReply::AuditLog(audit_view(SinkTaking::Absent, Vec::new())),
            GatewayReply::AuditLog(audit_view(
                SinkTaking::NotYet,
                vec![
                    audited(AuditedFor::Own, AuditedOutcome::Done),
                    audited(AuditedFor::AtHost, AuditedOutcome::Done),
                    audited(AuditedFor::SomebodyElse, AuditedOutcome::Done),
                    audited(AuditedFor::Itself, AuditedOutcome::Done),
                    audited(
                        AuditedFor::Nobody,
                        AuditedOutcome::Refused("a.b".to_owned()),
                    ),
                    audited(
                        AuditedFor::Administrator,
                        AuditedOutcome::Failed("a.b".to_owned()),
                    ),
                    AuditedAction {
                        parameters_hash: None,
                        server: None,
                        ..audited(AuditedFor::Own, AuditedOutcome::Unknown)
                    },
                ],
            )),
            GatewayReply::AuditLog(audit_view(
                SinkTaking::Takes(UtcMillis::UNIX_EPOCH),
                Vec::new(),
            )),
            GatewayReply::AuditLog(audit_view(
                SinkTaking::TakesNothing(UtcMillis::UNIX_EPOCH),
                Vec::new(),
            )),
            GatewayReply::Clock(ClockStatus {
                now: UtcMillis::UNIX_EPOCH,
                suspended: None,
            }),
            GatewayReply::Clock(ClockStatus {
                now: UtcMillis::UNIX_EPOCH,
                suspended: Some(DelaysSuspended {
                    suspension: 1,
                    last_doubt: 1 << 62,
                    cause: SuspensionCause::ClockJump,
                    since: UtcMillis::UNIX_EPOCH,
                    before: Some(UtcMillis::UNIX_EPOCH),
                    after: UtcMillis::UNIX_EPOCH,
                    is_measured: true,
                    delays: DeadlineKind::ALL.to_vec(),
                    is_own: true,
                    may_acknowledge: false,
                }),
            }),
            GatewayReply::AuditSink(SinkStatus {
                sink: Some(SinkInForce {
                    host: "sink.example.org".to_owned(),
                    port: 443,
                    set_at: UtcMillis::UNIX_EPOCH,
                    taken_at: Some(UtcMillis::UNIX_EPOCH),
                    failing_since: None,
                }),
            }),
            GatewayReply::UnseenAlerts(UnseenAlerts {
                all: 3,
                security: 1,
            }),
            GatewayReply::Alerts(AlertList {
                alerts: vec![ShownAlert {
                    id: 1,
                    subject: AlertSubject::Adults(AlertToAdults::PasskeyCounter(AboutMember {
                        member: ShownMember {
                            name: None,
                            is_you: false,
                        },
                    })),
                    is_security: true,
                    raised_at: UtcMillis::UNIX_EPOCH,
                    last_raised_at: UtcMillis::UNIX_EPOCH,
                    times: 1,
                    over_at: None,
                    is_seen: false,
                }],
                left_out: UnseenAlerts {
                    all: 0,
                    security: 0,
                },
                left_out_seen: 0,
                is_waiting: false,
                passkeys: 1,
                devices: 1,
            }),
            GatewayReply::ToConfirm(StepUpPrompt {
                request_id: ByteString(vec![6; 16]),
                request: ByteString(vec![0xa0]),
                challenge: ByteString(vec![2; 32]),
                rp_id: "home.example.org".into(),
                timeout_seconds: 300,
            }),
        ]);
        replies.extend([false, true].map(|is_cut| GatewayReply::ExternalContent(content(is_cut))));
        replies
    }

    #[test]
    fn every_reply_round_trips() {
        for reply in replies() {
            let bytes = encode(&reply).expect("in the profile");
            assert_eq!(decode::<GatewayReply>(&bytes), Ok(reply));
        }
    }

    /// The browser is given a session by a login alone and loses it by a logout alone. It is given that of the setup by
    /// the setup code or an admin token, and loses it by the first passkey it makes. The answer to the client has nothing of either.
    #[test]
    fn a_session_is_in_no_answer_to_a_client() {
        for reply in replies() {
            let expected = match reply {
                GatewayReply::LoggedIn(_) => SessionChange::Opens(&secret()),
                GatewayReply::SetupOpened(_) => SessionChange::OpensSetup(&secret()),
                GatewayReply::LoggedOut(_)
                | GatewayReply::DeviceRemoved(RemovedDevice { was_this: true }) => {
                    SessionChange::Ends
                }
                GatewayReply::RecoveryOpened(_)
                | GatewayReply::HostEnrollmentOpened(_)
                | GatewayReply::ReenrollmentOpened(_) => SessionChange::OpensSetup(&secret()),
                GatewayReply::AdministratorMade(_) => SessionChange::EndsSetup,
                _ => SessionChange::None,
            };
            assert_eq!(reply.session_change(), expected);
            let links_of = |given: &TicketedContent| crate::client::ExternalLinks {
                links: Vec::new(),
                is_whole: !given.content.is_cut,
                has_all_links: true,
                frame_ticket: Some(ByteString(given.ticket.as_bytes().to_vec())),
            };
            for route in crate::client::ROUTES {
                let told = (route.answer)(&reply, &links_of).map(|told| told.as_str().to_owned());
                assert!(!told.unwrap_or_default().contains(&secret().to_text()));
            }
        }
    }

    #[test]
    fn a_name_that_is_none_of_an_instance_is_refused() {
        for name in ["", "localhost", "10.0.0.10", "Home.example.org"] {
            let value = wire::tagged("named", Cbor::from(name));
            assert!(Naming::from_cbor(&value).is_err(), "{name}");
        }
    }

    #[test]
    fn the_private_key_is_not_in_the_debug_form() {
        let shown = format!("{:?}", temporary());
        assert!(shown.contains("certificate: [48, 1]"), "{shown}");
        assert!(!shown.contains("201") && !shown.contains("175"), "{shown}");
    }
}
