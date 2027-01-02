//! Story 6.2, AC2 to AC4 over a whole Core: one entry for each kind of thing it records, and no secret in
//! any entry or line of the log.

use std::sync::atomic::AtomicBool;

use vilicus_proto::admin::{AdminReply, AdminRequest};
use vilicus_proto::audit::{AuditEntry, AuditIdentifiers, AuditReceipt, ParametersHash};
use vilicus_proto::client::sample;
use vilicus_proto::egress::EgressRefusalReason;
use vilicus_proto::exposure::{Exposure, ListenEnd};
use vilicus_proto::pairing::PairingNumber;
use vilicus_proto::swap::AcceptedSwap;
use vilicus_storage::CommitError;
use vilicus_types::{ActionName, RecordLabels, TimeZoneName};

use super::super::writer::RECORDED_AT_ONCE;
use super::*;
use crate::alert::{Intruder, SocketName};
use crate::audit::{Audited, Authentication, Event as Recorded, Standing};
use crate::bootstrap::Bootstrap;
use crate::clock::testing::SetClocks;
use crate::core_db::tests::{end_of_a_log, new_paths};
use crate::core_db::{BesideNewCoreDb, create};
use crate::deadlines::StartDeadline;
use crate::keys::tests::secret_text;
use crate::log::tests::leaked;
use crate::record::RecordProvenance;
use crate::record::tests_call::{ai_task, noe, task};
use crate::recovery::RecoveryRefused;
use crate::sockets::admin::AdminService;
use crate::sockets::{Connection, Peer, PeerUnit};
use crate::tokens::{Ask, TokenRefused, Tokens};
use crate::unlock::UnlockRefused;

const ACCEPTED: AcceptedSwap = AcceptedSwap {
    hibernation: true,
    unbounded: false,
    devices: 1,
    files: 1,
};

/// Declares the kinds with the list of all of them.
macro_rules! kinds {
    ($($kind:ident),+ $(,)?) => {
        /// What the Core records, told apart by what makes it.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Kind { $($kind),+ }

        impl Kind {
            const ALL: &'static [Self] = &[$(Self::$kind),+];
        }
    };
}

kinds!(
    Action,
    Refusal,
    Reaction,
    ClockState,
    ClockAcknowledge,
    AuditCheck,
    AuditLossState,
    AuditLossAcknowledge,
    SinkRecords,
    SinkDiffers,
    SinkHolds,
    SinkAcknowledge,
    InstanceCreation,
    Unlock,
    UnlockFromHost,
    Extended,
    ExtendedFromHost,
    WindowEnded,
    Lock,
    Recovery,
    Login,
    Logout,
    StepUpRefusal,
    PasskeyAdded,
    Setup,
    Status,
    Health,
    EventReplay,
    Listen,
    ListenEnded,
    SwapAcknowledged,
    BootstrapToken,
    BootstrapRestart,
    FinishBegin,
    FinishNumber,
    FinishPassOver,
    FinishRefused,
    FinishSignedIn,
    FinishWithoutSignIn,
    FinishCopied,
    Recover,
    FindMember,
    UnlockAtHost,
    MayEnrollFirst,
    EnrollFirst,
    BeginPairing,
    ConfirmPairing,
    EndPairing,
    BeginReenrollment,
    Reenrollment,
    EndReenrollment,
    DeviceToCheck,
    PairedSignOut,
    PairedSignedIn,
    RemovePaired,
    FirstMemberSignOut,
    FirstMemberSignedIn,
    MayAddAdult,
    AddAdult,
    CancelAddition,
    MayRefuseAdult,
    RefuseAdult,
    AddedMemberSignOut,
    AddedMemberSignedIn,
    AuthorizedAddition,
    AuthorizedRefusal,
    Admitted,
    Members,
    SuspendMember,
    KillSwitch,
    KillSwitchFromHost,
    AdminRecovery,
    PasskeyCheck,
    SetupStep,
    RequestRefusal,
    SessionProof,
    PairingOpened,
    DeviceAdded,
    DeviceAddedFromHost,
    AuthorizedReenrollment,
    ReenrollmentOpened,
    Reenrolled,
    DeviceRemoved,
    Enrolled,
    EnrolledFromHost,
    EnrollmentOpened,
    PassphraseChanged,
    Confirmed,
    Intrusion,
    NotificationHeld,
    ChainCheck,
    EgressRefusal,
    TokenRefusal,
);

/// A new variant of an event, of a request of the CLI or of an authentication does not compile here until it
/// has its kind, and a new kind not until [`Core::cause`] makes it happen.
fn kind(event: &Recorded<'_>, request: Option<&AdminRequest>) -> Kind {
    match event {
        Recorded::Call { call, outcome, .. } => match (call.principal, outcome) {
            (Principal::Event, _) => Kind::Reaction,
            (_, AuditOutcome::Done) => Kind::Action,
            _ => Kind::Refusal,
        },
        Recorded::Command { .. } | Recorded::CommandAbout { .. } => match request {
            Some(AdminRequest::Status) => Kind::Status,
            Some(AdminRequest::Health { .. }) => Kind::Health,
            Some(AdminRequest::EventReplay { .. }) => Kind::EventReplay,
            Some(AdminRequest::Listen { .. }) => Kind::Listen,
            Some(AdminRequest::ListenEnded { .. }) => Kind::ListenEnded,
            Some(AdminRequest::SwapAcknowledged { .. }) => Kind::SwapAcknowledged,
            Some(AdminRequest::BootstrapToken) => Kind::BootstrapToken,
            Some(AdminRequest::BootstrapRestart) => Kind::BootstrapRestart,
            Some(AdminRequest::FinishBegin) => Kind::FinishBegin,
            Some(AdminRequest::FinishNumber { .. }) => Kind::FinishNumber,
            Some(AdminRequest::FinishPassOver) => Kind::FinishPassOver,
            Some(AdminRequest::FinishRefused) => Kind::FinishRefused,
            Some(AdminRequest::FinishSignedIn) => Kind::FinishSignedIn,
            Some(AdminRequest::FinishWithoutSignIn) => Kind::FinishWithoutSignIn,
            Some(AdminRequest::FinishCopied { .. }) => Kind::FinishCopied,
            Some(AdminRequest::Recover) => Kind::Recover,
            Some(AdminRequest::FindMember { .. }) => Kind::FindMember,
            Some(AdminRequest::Unlock { .. }) => Kind::UnlockAtHost,
            Some(AdminRequest::MayEnrollFirst) => Kind::MayEnrollFirst,
            Some(AdminRequest::EnrollFirst(_)) => Kind::EnrollFirst,
            Some(AdminRequest::BeginPairing { .. }) => Kind::BeginPairing,
            Some(AdminRequest::ConfirmPairing { .. }) => Kind::ConfirmPairing,
            Some(AdminRequest::EndPairing) => Kind::EndPairing,
            Some(AdminRequest::BeginReenrollment { .. }) => Kind::BeginReenrollment,
            Some(AdminRequest::Reenrollment) => Kind::Reenrollment,
            Some(AdminRequest::EndReenrollment) => Kind::EndReenrollment,
            Some(AdminRequest::DeviceToCheck) => Kind::DeviceToCheck,
            Some(AdminRequest::PairedSignOut { .. }) => Kind::PairedSignOut,
            Some(AdminRequest::PairedSignedIn { .. }) => Kind::PairedSignedIn,
            Some(AdminRequest::RemovePaired { .. }) => Kind::RemovePaired,
            Some(AdminRequest::FirstMemberSignOut) => Kind::FirstMemberSignOut,
            Some(AdminRequest::FirstMemberSignedIn) => Kind::FirstMemberSignedIn,
            Some(AdminRequest::MayAddAdult) => Kind::MayAddAdult,
            Some(AdminRequest::AddAdult { .. }) => Kind::AddAdult,
            Some(AdminRequest::CancelAddition) => Kind::CancelAddition,
            Some(AdminRequest::MayRefuseAdult) => Kind::MayRefuseAdult,
            Some(AdminRequest::RefuseAdult { .. }) => Kind::RefuseAdult,
            Some(AdminRequest::AddedMemberSignOut { .. }) => Kind::AddedMemberSignOut,
            Some(AdminRequest::AddedMemberSignedIn { .. }) => Kind::AddedMemberSignedIn,
            Some(AdminRequest::Members) => Kind::Members,
            Some(AdminRequest::SuspendMember(_)) => Kind::SuspendMember,
            Some(AdminRequest::KillSwitch) => Kind::KillSwitchFromHost,
            Some(AdminRequest::ClockState) => Kind::ClockState,
            Some(AdminRequest::ClockAcknowledge { .. }) => Kind::ClockAcknowledge,
            Some(AdminRequest::AuditChecked { .. }) => Kind::AuditCheck,
            Some(AdminRequest::AuditLossState) => Kind::AuditLossState,
            Some(AdminRequest::AuditLossAcknowledge { .. }) => Kind::AuditLossAcknowledge,
            Some(AdminRequest::OpenSinkRecords { .. }) => Kind::SinkRecords,
            Some(AdminRequest::AuditSinkDiffers { .. }) => Kind::SinkDiffers,
            Some(AdminRequest::AuditSinkHolds { .. }) => Kind::SinkHolds,
            Some(AdminRequest::AuditSinkAcknowledge { .. }) => Kind::SinkAcknowledge,
            None => Kind::InstanceCreation,
        },
        Recorded::Authentication { how, .. } => match how {
            Authentication::Unlock => Kind::Unlock,
            Authentication::UnlockAtHost => Kind::UnlockFromHost,
            Authentication::Extended => Kind::Extended,
            Authentication::ExtendedAtHost => Kind::ExtendedFromHost,
            Authentication::WindowEnded => Kind::WindowEnded,
            Authentication::Lock => Kind::Lock,
            Authentication::Recovery => Kind::Recovery,
            Authentication::Login => Kind::Login,
            Authentication::Logout => Kind::Logout,
            Authentication::StepUp => Kind::StepUpRefusal,
            Authentication::PasskeyAdded => Kind::PasskeyAdded,
            Authentication::Setup => Kind::Setup,
            Authentication::AdminRecovery => Kind::AdminRecovery,
            Authentication::PasskeyCheck => Kind::PasskeyCheck,
            Authentication::Request => Kind::RequestRefusal,
            Authentication::SessionProof => Kind::SessionProof,
            Authentication::PairingOpened => Kind::PairingOpened,
            Authentication::DeviceAdded => Kind::DeviceAdded,
            Authentication::DeviceAddedAtHost => Kind::DeviceAddedFromHost,
            Authentication::AuthorizedReenrollment => Kind::AuthorizedReenrollment,
            Authentication::ReenrollmentOpened => Kind::ReenrollmentOpened,
            Authentication::Reenrolled => Kind::Reenrolled,
            Authentication::DeviceRemoved => Kind::DeviceRemoved,
            Authentication::Enrolled => Kind::Enrolled,
            Authentication::EnrolledFromHost => Kind::EnrolledFromHost,
            Authentication::EnrollmentOpened => Kind::EnrollmentOpened,
            Authentication::PassphraseChanged => Kind::PassphraseChanged,
            Authentication::AuthorizedAddition => Kind::AuthorizedAddition,
            Authentication::AuthorizedRefusal => Kind::AuthorizedRefusal,
            Authentication::Admitted => Kind::Admitted,
        },
        Recorded::InSession { .. } => Kind::KillSwitch,
        Recorded::Confirmed { .. } => Kind::Confirmed,
        Recorded::SetupStep { .. } => Kind::SetupStep,
        Recorded::Intrusion { .. } => Kind::Intrusion,
        Recorded::NotificationHeld { .. } => Kind::NotificationHeld,
        Recorded::ChainChecked { .. } => Kind::ChainCheck,
        Recorded::EgressRefused { .. } => Kind::EgressRefusal,
        Recorded::TokenRefused { .. } => Kind::TokenRefusal,
    }
}

const _: fn(&Recorded<'_>, Option<&AdminRequest>) -> Kind = kind;

/// A Core with a household partition and `core.db`, all of whose entries go to one writer.
struct Core {
    writers: Arc<PartitionWriters>,
    clocks: Arc<SetClocks>,
    admin: AdminService,
    /// Dropped last: it waits for the threads the others keep.
    instance: Instance,
}

impl Core {
    fn new(label: &str) -> Self {
        let instance = Instance::new(label);
        let (writers, _) = instance.open();
        let paths = new_paths(&format!("{label}-core"));
        let clocks = Arc::new(SetClocks::at(noon()));
        let zone = TimeZoneName::parse("UTC").expect("a name");
        create(&paths, &zone, BesideNewCoreDb::NewWrappers, &*clocks).expect("created");
        let core_db = instance.execution.core_db_opening();
        let on = Arc::<SetClocks>::clone(&clocks);
        let alerts = Arc::new(Alerts::default());
        core_db
            .open(&paths, on, &alerts, &instance.execution.threads)
            .expect("opened");
        let trail = instance.execution.trail().clone();
        let on = Arc::<SetClocks>::clone(&clocks);
        let bootstrap = Bootstrap::new(Arc::clone(&core_db), trail.clone(), paths.data, on);
        let names = crate::bootstrap::name::tests::over(bootstrap, &trail);
        let admin = AdminService::new(core_db, trail, names);
        Self {
            instance,
            writers,
            clocks,
            admin,
        }
    }

    fn wait<T>(&self, future: impl Future<Output = T>) -> T {
        self.instance.runtime.block_on(future)
    }

    /// What the ceremonies of the passkeys record, whose own tests are beside them.
    fn authenticate(&self, how: Authentication, action: &'static str) -> &'static str {
        let trail = self.instance.execution.trail();
        self.wait(trail.authenticated(Some(ella()), how, AuditOutcome::Done));
        action
    }

    /// Makes `kind` happen once, and gives the action its entry is to name.
    fn cause(&self, kind: Kind) -> &'static str {
        let trail = self.instance.execution.trail();
        match kind {
            Kind::Action => {
                let acting = self.instance.act(&self.writers, "add", "an action");
                self.wait(acting).expect("done");
                "test.act"
            }
            Kind::Refusal => {
                let too_long = "long".repeat(100);
                let acting = self.instance.act(&self.writers, "add", &too_long);
                self.wait(acting).expect_err("refused");
                "test.act"
            }
            Kind::Reaction => {
                // Written before the partition opens again, which delivers it.
                let handlers = self.instance.execution.handlers();
                let announced = call(&self.writers, handlers, "notes", "announce", "an event");
                let announced = self.wait(announced).expect("ran").value.expect("done");
                assert!(matches!(announced, CallResult::Committed(_)));
                self.instance.close(LONG);
                self.instance.open();
                // The entry of the call that announced comes with it, and is not what is counted.
                self.instance.writer.wait_for(2);
                self.instance.writer.forget(audited().action().as_str());
                "tasks.react"
            }
            Kind::ClockState => {
                let asked = self.admin.answer(AdminRequest::ClockState);
                self.wait(asked).expect("answered");
                "clock.state"
            }
            Kind::ClockAcknowledge => {
                let core_db = self.instance.execution.core_db_opening();
                let veto = StartDeadline::AdultVeto {
                    change: ella(),
                    by: ella(),
                };
                let started = core_db.get().expect("open").start_deadline(veto);
                self.wait(started).expect("started");
                self.clocks.move_wall(48 * 60 * 60 * 1000);
                let state = self.wait(self.admin.answer(AdminRequest::ClockState));
                let Ok(AdminReply::ClockState(state)) = state else {
                    panic!("{state:?}")
                };
                self.instance.writer.forget("clock.state");
                let shown = state.suspension.expect("the clock jumped");
                let acknowledge = AdminRequest::ClockAcknowledge {
                    suspension: shown.id,
                    last_doubt: shown.last_doubt,
                };
                self.wait(self.admin.answer(acknowledge)).expect("done");
                "clock.acknowledge"
            }
            Kind::AuditCheck => {
                let checked = self
                    .admin
                    .answer(AdminRequest::AuditChecked { finding: None });
                self.wait(checked).expect("kept");
                "audit.verify"
            }
            Kind::AuditLossState => {
                let asked = self.admin.answer(AdminRequest::AuditLossState);
                self.wait(asked).expect("answered");
                "audit.loss"
            }
            Kind::AuditLossAcknowledge => {
                let core_db = self.instance.execution.core_db_opening();
                let core_db = core_db.get().expect("open");
                self.wait(core_db.note_audit_end(end_of_a_log(4), Some(9)))
                    .expect("kept");
                let losses = self.wait(core_db.show_audit_losses()).expect("read");
                let marks = losses.iter().map(|loss| loss.mark).collect();
                let acknowledge = AdminRequest::AuditLossAcknowledge { marks };
                self.wait(self.admin.answer(acknowledge)).expect("done");
                "audit.acknowledge"
            }
            Kind::SinkRecords => {
                let request = AdminRequest::OpenSinkRecords {
                    goes_on: false,
                    records: Vec::new(),
                };
                self.wait(self.admin.answer(request)).expect("answered");
                "audit.open_sink_records"
            }
            Kind::SinkDiffers => {
                let AuditReceipt { log, position } = end_of_a_log(4);
                let sequence = position.sequence;
                let told = AdminRequest::AuditSinkDiffers { log, sequence };
                self.wait(self.admin.answer(told)).expect("kept");
                "audit.compare_sink"
            }
            Kind::SinkHolds => {
                let end = end_of_a_log(4);
                let (first, last) = (1, 4);
                let told = AdminRequest::AuditSinkHolds { end, first, last };
                self.wait(self.admin.answer(told)).expect("kept");
                "audit.compare_sink"
            }
            Kind::SinkAcknowledge => {
                let AuditReceipt { log, position } = end_of_a_log(4);
                let sequence = position.sequence;
                self.wait(
                    self.admin
                        .answer(AdminRequest::AuditSinkDiffers { log, sequence }),
                )
                .expect("kept");
                let state = self.wait(self.admin.answer(AdminRequest::AuditLossState));
                let Ok(AdminReply::AuditLossState { not_as_sent, .. }) = state else {
                    panic!("{state:?}")
                };
                let difference = not_as_sent.expect("one");
                self.instance.writer.wait_for(2);
                self.instance.writer.forget("audit.compare_sink");
                self.instance.writer.forget("audit.loss");
                let known = AdminRequest::AuditSinkAcknowledge { difference };
                self.wait(self.admin.answer(known)).expect("done");
                "audit.acknowledge"
            }
            Kind::InstanceCreation => {
                self.instance.execution.send_core_entries();
                "instance.create"
            }
            Kind::Unlock => {
                let unlocked = self.wait(trail.unlocked(ella(), Ok(7)));
                assert!(matches!(unlocked, Ok(7)));
                "member.unlock"
            }
            Kind::Lock => {
                self.wait(trail.locked(ella()));
                "member.lock"
            }
            Kind::Recovery => {
                let refused = std::future::ready(Err::<(), _>(RecoveryRefused::WrongSecret));
                let recovered = self.wait(trail.recovered(ella(), refused));
                assert!(matches!(recovered, Ok(Err(RecoveryRefused::WrongSecret))));
                "member.recover"
            }
            Kind::Extended => self.authenticate(Authentication::Extended, "member.extend_unlock"),
            Kind::UnlockFromHost => {
                self.authenticate(Authentication::UnlockAtHost, "member.unlock_from_host")
            }
            Kind::ExtendedFromHost => {
                let how = Authentication::ExtendedAtHost;
                self.authenticate(how, "member.extend_unlock_from_host")
            }
            Kind::WindowEnded => {
                self.authenticate(Authentication::WindowEnded, "member.unlock_ended")
            }
            Kind::Login => self.authenticate(Authentication::Login, "member.login"),
            Kind::Logout => self.authenticate(Authentication::Logout, "member.logout"),
            Kind::StepUpRefusal => self.authenticate(Authentication::StepUp, "member.step_up"),
            Kind::PasskeyAdded => {
                self.authenticate(Authentication::PasskeyAdded, "member.add_passkey")
            }
            Kind::Setup => {
                let done = AuditOutcome::Done;
                self.wait(trail.authenticated(None, Authentication::Setup, done));
                "bootstrap.open"
            }
            Kind::AdminRecovery => {
                let (how, done) = (Authentication::AdminRecovery, AuditOutcome::Done);
                self.wait(trail.authenticated(None, how, done));
                "administrator.open_recovery"
            }
            Kind::PasskeyCheck => {
                self.authenticate(Authentication::PasskeyCheck, "administrator.check_passkey")
            }
            Kind::Recover => {
                let secret = Some(secret_text("x"));
                let asked = self.admin.answer_to(AdminRequest::Recover, secret);
                self.wait(asked).expect_err("no administrator");
                "administrator.recover"
            }
            Kind::FindMember => {
                let name = "Ella".to_owned();
                let asked = self.admin.answer(AdminRequest::FindMember { name });
                self.wait(asked).expect_err("no member");
                "member.find"
            }
            Kind::UnlockAtHost => {
                let (member, minutes) = (ella(), 60);
                let asked = AdminRequest::Unlock { member, minutes };
                let asked = self.admin.answer_to(asked, Some(secret_text("x")));
                self.wait(asked).expect_err("no member");
                "member.unlock_at_host"
            }
            Kind::MayEnrollFirst => {
                let asked = self.admin.answer(AdminRequest::MayEnrollFirst);
                self.wait(asked).expect_err("no administrator");
                "member.may_enroll_first"
            }
            Kind::EnrollFirst => {
                let new = AdminRequest::EnrollFirst(sample::new_member());
                let asked = self.admin.answer_to(new, Some(secret_text("x")));
                self.wait(asked).expect_err("no administrator");
                "member.enroll_first"
            }
            Kind::BeginPairing => {
                let asked = AdminRequest::BeginPairing { member: ella() };
                let asked = self.admin.answer_to(asked, Some(secret_text("x")));
                self.wait(asked).expect_err("no member");
                "device.pair"
            }
            Kind::ConfirmPairing => {
                let number = PairingNumber::of(&[0; 32]);
                let asked = self.admin.answer(AdminRequest::ConfirmPairing { number });
                self.wait(asked).expect_err("no pairing");
                "device.confirm_pairing"
            }
            Kind::EndPairing => {
                let asked = self.admin.answer(AdminRequest::EndPairing);
                self.wait(asked).expect("ended");
                "device.end_pairing"
            }
            Kind::BeginReenrollment => {
                let asked = AdminRequest::BeginReenrollment { member: ella() };
                let asked = self.admin.answer_to(asked, Some(secret_text("x")));
                self.wait(asked).expect_err("no member");
                "member.begin_reenrollment"
            }
            Kind::Reenrollment => {
                let asked = self.admin.answer(AdminRequest::Reenrollment);
                self.wait(asked).expect("none");
                "member.reenrollment"
            }
            Kind::EndReenrollment => {
                let asked = self.admin.answer(AdminRequest::EndReenrollment);
                self.wait(asked).expect("ended");
                "member.end_reenrollment"
            }
            Kind::DeviceToCheck => {
                let asked = self.admin.answer(AdminRequest::DeviceToCheck);
                self.wait(asked).expect("none");
                "device.to_check"
            }
            Kind::PairedSignOut => {
                let asked = self
                    .admin
                    .answer(AdminRequest::PairedSignOut { member: ella() });
                self.wait(asked).expect_err("none");
                "device.sign_paired_out"
            }
            Kind::PairedSignedIn => {
                let asked = self
                    .admin
                    .answer(AdminRequest::PairedSignedIn { member: ella() });
                self.wait(asked).expect_err("none");
                "device.paired_signed_in"
            }
            Kind::RemovePaired => {
                let asked = self
                    .admin
                    .answer(AdminRequest::RemovePaired { member: ella() });
                self.wait(asked).expect_err("none");
                "device.remove_paired"
            }
            Kind::FirstMemberSignOut => {
                let asked = self.admin.answer(AdminRequest::FirstMemberSignOut);
                self.wait(asked).expect_err("no member");
                "member.sign_first_out"
            }
            Kind::FirstMemberSignedIn => {
                let asked = self.admin.answer(AdminRequest::FirstMemberSignedIn);
                self.wait(asked).expect_err("no member");
                "member.first_signed_in"
            }
            Kind::MayAddAdult => {
                let asked = self.admin.answer(AdminRequest::MayAddAdult);
                self.wait(asked).expect_err("no member");
                "member.may_add_adult"
            }
            Kind::AddAdult => {
                let add = AdminRequest::AddAdult {
                    by: ella(),
                    new: sample::new_member(),
                };
                let asked = self.admin.answer_to(add, Some(secret_text("x")));
                self.wait(asked).expect_err("no member");
                "member.add_adult"
            }
            Kind::MayRefuseAdult => {
                let asked = self.admin.answer(AdminRequest::MayRefuseAdult);
                self.wait(asked).expect_err("nobody waits");
                "member.may_refuse_adult"
            }
            Kind::RefuseAdult => {
                let refuse = AdminRequest::RefuseAdult {
                    by: ella(),
                    member: ella(),
                };
                let asked = self.admin.answer_to(refuse, Some(secret_text("x")));
                self.wait(asked).expect_err("nobody waits");
                "member.refuse_adult"
            }
            Kind::CancelAddition => {
                let asked = self.admin.answer(AdminRequest::CancelAddition);
                self.wait(asked).expect_err("nobody is added");
                "member.cancel_addition"
            }
            Kind::AddedMemberSignOut => {
                let asked = self
                    .admin
                    .answer(AdminRequest::AddedMemberSignOut { member: ella() });
                self.wait(asked).expect_err("nobody was added");
                "member.sign_added_out"
            }
            Kind::AddedMemberSignedIn => {
                let asked = self
                    .admin
                    .answer(AdminRequest::AddedMemberSignedIn { member: ella() });
                self.wait(asked).expect_err("nobody was added");
                "member.added_signed_in"
            }
            Kind::AuthorizedAddition => self.authenticate(
                Authentication::AuthorizedAddition,
                "member.authorize_addition",
            ),
            Kind::AuthorizedRefusal => self.authenticate(
                Authentication::AuthorizedRefusal,
                "member.authorize_refusal",
            ),
            Kind::Admitted => self.authenticate(Authentication::Admitted, "member.admitted"),
            Kind::Members => {
                let asked = self.admin.answer(AdminRequest::Members);
                self.wait(asked).expect("answered");
                "member.list"
            }
            Kind::SuspendMember => {
                let asked = AdminRequest::SuspendMember(vilicus_proto::admin::MemberToSuspend {
                    member: ella(),
                    by: ella(),
                    leaves_nobody: true,
                });
                let asked = self
                    .admin
                    .answer_to(asked, Some(secret_text("no passphrase")));
                self.wait(asked).expect_err("no member");
                "member.suspend"
            }
            Kind::KillSwitch => {
                let action = ActionName::from_static("kill_switch.trigger");
                let scope = vilicus_proto::client::KillSwitchScope::Everything;
                let audited = Audited::new(action, Tier::HumanOnly, &scope).expect("hashed");
                let recorded = trail.record(Recorded::InSession {
                    member: ella(),
                    audited: &audited,
                    standing: Standing::Emergency,
                    outcome: AuditOutcome::Done,
                });
                self.wait(recorded).expect("recorded");
                "kill_switch.trigger"
            }
            Kind::KillSwitchFromHost => {
                let asked = self.admin.answer(AdminRequest::KillSwitch);
                self.wait(asked).expect("triggered");
                "kill_switch.trigger"
            }
            Kind::EnrollmentOpened => {
                let (how, done) = (Authentication::EnrollmentOpened, AuditOutcome::Done);
                self.wait(trail.authenticated(None, how, done));
                "member.open_enrollment"
            }
            Kind::PassphraseChanged => self.authenticate(
                Authentication::PassphraseChanged,
                "member.change_passphrase",
            ),
            Kind::EnrolledFromHost => {
                self.authenticate(Authentication::EnrolledFromHost, "member.enroll_from_host")
            }
            Kind::Status => {
                let asked = self.admin.answer(AdminRequest::Status);
                self.wait(asked).expect("answered");
                "instance.status"
            }
            Kind::Health => {
                let is_at_terminal = true;
                let asked = self.admin.answer(AdminRequest::Health { is_at_terminal });
                self.wait(asked).expect("answered");
                "instance.status"
            }
            Kind::EventReplay => {
                let dead_letter = ella();
                let asked = self.admin.answer(AdminRequest::EventReplay { dead_letter });
                self.wait(asked).expect_err("no file is known");
                "events.replay"
            }
            Kind::Listen => {
                let asked = self.admin.answer(AdminRequest::Listen {
                    exposure: Exposure {
                        addresses: Vec::new(),
                        overlay: None,
                    },
                    is_acknowledged: false,
                });
                self.wait(asked).expect("it may");
                "instance.listen"
            }
            Kind::ListenEnded => {
                let asked = self.admin.answer(AdminRequest::ListenEnded {
                    end: ListenEnd::Refused,
                    listening: None,
                });
                self.wait(asked).expect("kept");
                "instance.listen"
            }
            Kind::SwapAcknowledged => {
                let asked = self
                    .admin
                    .answer(AdminRequest::SwapAcknowledged { accepted: ACCEPTED });
                let kept = self.wait(asked).expect("kept");
                assert_eq!(kept, AdminReply::SwapAcknowledgementKept);
                "host.acknowledge_swap"
            }
            Kind::BootstrapToken => {
                let asked = self.admin.answer(AdminRequest::BootstrapToken);
                self.wait(asked).expect("made");
                "bootstrap.token"
            }
            Kind::BootstrapRestart => {
                let asked = self.admin.answer(AdminRequest::BootstrapRestart);
                self.wait(asked).expect("forgotten");
                "bootstrap.restart"
            }
            // One that is refused has an entry too. What each does is tested beside it.
            Kind::FinishBegin => {
                let asked = self.admin.answer(AdminRequest::FinishBegin);
                self.wait(asked).expect_err("no administrator");
                "bootstrap.finish"
            }
            Kind::FinishNumber => {
                let number = "004217".to_owned();
                let asked = self.admin.answer(AdminRequest::FinishNumber { number });
                self.wait(asked).expect_err("not begun");
                "administrator.code"
            }
            Kind::FinishPassOver => {
                let asked = self.admin.answer(AdminRequest::FinishPassOver);
                self.wait(asked).expect_err("not begun");
                "administrator.pass_over_check"
            }
            Kind::FinishRefused => {
                let asked = self.admin.answer(AdminRequest::FinishRefused);
                self.wait(asked).expect("noted");
                "administrator.check_refused"
            }
            Kind::FinishWithoutSignIn => {
                let asked = self.admin.answer(AdminRequest::FinishWithoutSignIn);
                self.wait(asked).expect_err("nothing waits");
                "administrator.pass_over_sign_in"
            }
            Kind::FinishSignedIn => {
                let asked = self.admin.answer(AdminRequest::FinishSignedIn);
                self.wait(asked).expect_err("not begun");
                "administrator.signed_in"
            }
            Kind::FinishCopied => {
                let groups = vilicus_proto::client::RetypedGroups { groups: Vec::new() };
                let asked = self.admin.answer(AdminRequest::FinishCopied { groups });
                self.wait(asked).expect_err("not begun");
                "administrator.code_kept"
            }
            Kind::SetupStep => {
                let audited = audited();
                let recorded = trail.record(Recorded::SetupStep {
                    member: None,
                    audited: &audited,
                    outcome: AuditOutcome::Done,
                });
                self.wait(recorded).expect("recorded");
                "test.act"
            }
            Kind::RequestRefusal => {
                self.authenticate(Authentication::Request, "member.use_session")
            }
            Kind::SessionProof => {
                self.authenticate(Authentication::SessionProof, "member.prove_session")
            }
            Kind::PairingOpened => {
                self.authenticate(Authentication::PairingOpened, "member.open_pairing")
            }
            Kind::DeviceAdded => {
                self.authenticate(Authentication::DeviceAdded, "member.add_device")
            }
            Kind::DeviceAddedFromHost => {
                let how = Authentication::DeviceAddedAtHost;
                self.authenticate(how, "member.add_device_from_host")
            }
            Kind::AuthorizedReenrollment => {
                let how = Authentication::AuthorizedReenrollment;
                self.authenticate(how, "member.authorize_reenrollment")
            }
            Kind::ReenrollmentOpened => {
                let how = Authentication::ReenrollmentOpened;
                self.authenticate(how, "member.open_reenrollment")
            }
            Kind::Reenrolled => self.authenticate(Authentication::Reenrolled, "member.reenroll"),
            Kind::DeviceRemoved => {
                self.authenticate(Authentication::DeviceRemoved, "member.remove_device")
            }
            Kind::Enrolled => self.authenticate(Authentication::Enrolled, "member.enroll"),
            Kind::Confirmed => {
                let audited = audited();
                let recorded = trail.record(Recorded::Confirmed {
                    member: ella(),
                    audited: &audited,
                    outcome: AuditOutcome::Done,
                });
                self.wait(recorded).expect("recorded");
                "test.act"
            }
            Kind::Intrusion => {
                trail.intruder_refused(&SocketName::Admin, Intruder::NotRoot, drop);
                "socket.connect"
            }
            Kind::NotificationHeld => {
                self.wait(trail.notification_held(Some(ella())));
                "notification.send"
            }
            Kind::ChainCheck => {
                let audited = audited();
                let recorded = trail.record(Recorded::ChainChecked {
                    audited: &audited,
                    outcome: AuditOutcome::Done,
                });
                self.wait(recorded).expect("recorded");
                "test.act"
            }
            Kind::EgressRefusal => {
                let unit = PeerUnit::parse("vilicus-plugin@a.service").expect("a unit");
                self.wait(trail.egress_refused(&unit, EgressRefusalReason::NotAllowed));
                "egress.connect"
            }
            Kind::TokenRefusal => {
                let instance = Arc::new(
                    crate::instances::Instance::plugin("a", crate::tokens::tests::id(90))
                        .expect("a plugin"),
                );
                let peer = Peer::Unit(instance.unit().clone());
                let connection = Arc::new(Connection::new(peer));
                let on = Arc::<SetClocks>::clone(&self.clocks);
                let tokens = Tokens::new(on, trail.clone());
                let admitted = self.wait(tokens.admit(&instance, &connection, None, Ask::Call));
                assert_eq!(admitted.err(), Some(TokenRefused::Missing));
                "tool.call"
            }
        }
    }
}

/// Whether the member whom [`Core::cause`] has do things may read the entry of `kind`, and whether any other may (Story
/// 11.10, D209). A new request of the CLI has a kind of its own, and does not compile here until it is said who reads of
/// it: one about a member has them in its entry, and is of them alone.
fn read_by(kind: Kind) -> (bool, bool) {
    const EVERYBODY: (bool, bool) = (true, true);
    const THEIR_OWN: (bool, bool) = (true, false);
    const NOBODY: (bool, bool) = (false, false);
    match kind {
        Kind::Status
        | Kind::Health
        | Kind::Listen
        | Kind::ListenEnded
        | Kind::BootstrapToken
        | Kind::BootstrapRestart
        | Kind::FinishBegin
        | Kind::FinishNumber
        | Kind::FinishPassOver
        | Kind::FinishRefused
        | Kind::FinishSignedIn
        | Kind::FinishWithoutSignIn
        | Kind::FinishCopied
        | Kind::Recover
        | Kind::ClockState
        | Kind::ClockAcknowledge
        | Kind::AuditCheck
        | Kind::AuditLossState
        | Kind::AuditLossAcknowledge
        | Kind::SinkRecords
        | Kind::SinkDiffers
        | Kind::SinkHolds
        | Kind::SinkAcknowledge
        | Kind::InstanceCreation
        | Kind::Setup
        | Kind::AdminRecovery
        | Kind::Intrusion
        // By a member: everybody reads that it was, and the member alone that it was them.
        | Kind::KillSwitch
        | Kind::KillSwitchFromHost => EVERYBODY,
        Kind::UnlockAtHost
        // Refused here. Of a done one reads whoever's passphrase it was, too.
        | Kind::SuspendMember
        // Refused here. Of a done check reads who added them, too.
        | Kind::AddedMemberSignOut
        | Kind::AddedMemberSignedIn
        // Of whose passphrase was typed.
        | Kind::AddAdult
        | Kind::AuthorizedAddition
        | Kind::RefuseAdult
        | Kind::AuthorizedRefusal
        // Of whoever was admitted.
        | Kind::Admitted
        | Kind::Action
        | Kind::Refusal
        | Kind::Unlock
        | Kind::UnlockFromHost
        | Kind::Extended
        | Kind::ExtendedFromHost
        | Kind::WindowEnded
        | Kind::Lock
        | Kind::Recovery
        | Kind::Login
        | Kind::Logout
        | Kind::StepUpRefusal
        | Kind::PasskeyAdded
        | Kind::PasskeyCheck
        | Kind::RequestRefusal
        | Kind::SessionProof
        | Kind::PairingOpened
        | Kind::DeviceAdded
        | Kind::DeviceAddedFromHost
        | Kind::AuthorizedReenrollment
        | Kind::ReenrollmentOpened
        | Kind::Reenrolled
        | Kind::DeviceRemoved
        // Whose browser it is, also when it is refused.
        | Kind::BeginPairing
        | Kind::BeginReenrollment
        | Kind::PairedSignOut
        | Kind::PairedSignedIn
        | Kind::RemovePaired
        | Kind::Enrolled
        | Kind::EnrolledFromHost
        | Kind::PassphraseChanged
        | Kind::Confirmed
        // In a partition of theirs.
        | Kind::Reaction
        | Kind::NotificationHeld => THEIR_OWN,
        // Every member, listed for root at the host.
        Kind::Members
        | Kind::MayAddAdult
        | Kind::MayRefuseAdult
        // The command is about somebody who is not there, or not yet.
        | Kind::FindMember
        | Kind::MayEnrollFirst
        | Kind::EnrollFirst
        | Kind::FirstMemberSignOut
        | Kind::FirstMemberSignedIn
        | Kind::EnrollmentOpened
        | Kind::CancelAddition
        // No pairing is under way here. Of one that is, its member reads.
        | Kind::ConfirmPairing
        | Kind::EndPairing
        | Kind::Reenrollment
        | Kind::EndReenrollment
        | Kind::DeviceToCheck
        // It may have been about the data of anybody.
        | Kind::EventReplay
        | Kind::ChainCheck
        | Kind::EgressRefusal
        | Kind::TokenRefusal
        // Of the host, and not said to the members yet.
        | Kind::SwapAcknowledged
        // Its action is one of the tests, which is of nobody that is known.
        | Kind::SetupStep => NOBODY,
    }
}

/// AC2, AC3: each kind of thing the Core records has one entry, with its principal.
#[test]
fn each_kind_of_event_has_one_entry() {
    for kind in Kind::ALL {
        let core = Core::new(&format!("kind-{kind:?}").to_lowercase());
        let action = core.cause(*kind);
        let writer = &core.instance.writer;
        let is_there = |entry: &AuditEntry| entry.action.as_str() == action;
        until(|| writer.entries().iter().any(is_there));
        // Time for a second one.
        std::thread::sleep(Duration::from_millis(50));
        let entries = writer.entries();
        assert_eq!(entries.len(), 1, "{kind:?}: {entries:?}");
        assert_eq!(entries[0].action.as_str(), action, "{kind:?}");
        let principal = match kind {
            Kind::Action
            | Kind::Refusal
            | Kind::Unlock
            | Kind::UnlockFromHost
            | Kind::Extended
            | Kind::ExtendedFromHost
            | Kind::WindowEnded
            | Kind::Lock
            | Kind::Recovery
            | Kind::Login
            | Kind::Logout
            | Kind::StepUpRefusal
            | Kind::PasskeyAdded
            | Kind::Setup
            | Kind::AdminRecovery
            | Kind::PasskeyCheck
            | Kind::SetupStep
            | Kind::RequestRefusal
            | Kind::SessionProof
            | Kind::PairingOpened
            | Kind::DeviceAdded
            | Kind::DeviceAddedFromHost
            | Kind::AuthorizedReenrollment
            | Kind::ReenrollmentOpened
            | Kind::Reenrolled
            | Kind::DeviceRemoved
            | Kind::Enrolled
            | Kind::EnrolledFromHost
            | Kind::EnrollmentOpened
            | Kind::PassphraseChanged
            | Kind::KillSwitch
            | Kind::AuthorizedAddition
            | Kind::AuthorizedRefusal
            | Kind::Admitted
            | Kind::Confirmed => Principal::Member,
            Kind::Reaction | Kind::NotificationHeld | Kind::ChainCheck => Principal::Event,
            Kind::EgressRefusal | Kind::TokenRefusal => Principal::Plugin,
            Kind::Status
            | Kind::Health
            | Kind::EventReplay
            | Kind::Listen
            | Kind::ListenEnded
            | Kind::SwapAcknowledged
            | Kind::BootstrapToken
            | Kind::BootstrapRestart
            | Kind::FinishBegin
            | Kind::FinishNumber
            | Kind::FinishPassOver
            | Kind::FinishRefused
            | Kind::FinishSignedIn
            | Kind::FinishWithoutSignIn
            | Kind::FinishCopied
            | Kind::Recover
            | Kind::FindMember
            | Kind::UnlockAtHost
            | Kind::MayEnrollFirst
            | Kind::EnrollFirst
            | Kind::BeginPairing
            | Kind::BeginReenrollment
            | Kind::Reenrollment
            | Kind::EndReenrollment
            | Kind::ConfirmPairing
            | Kind::EndPairing
            | Kind::DeviceToCheck
            | Kind::PairedSignOut
            | Kind::PairedSignedIn
            | Kind::RemovePaired
            | Kind::FirstMemberSignOut
            | Kind::FirstMemberSignedIn
            | Kind::MayAddAdult
            | Kind::AddAdult
            | Kind::CancelAddition
            | Kind::MayRefuseAdult
            | Kind::RefuseAdult
            | Kind::AddedMemberSignOut
            | Kind::AddedMemberSignedIn
            | Kind::Members
            | Kind::SuspendMember
            | Kind::KillSwitchFromHost
            | Kind::ClockState
            | Kind::ClockAcknowledge
            | Kind::AuditCheck
            | Kind::AuditLossState
            | Kind::AuditLossAcknowledge
            | Kind::SinkRecords
            | Kind::SinkDiffers
            | Kind::SinkHolds
            | Kind::SinkAcknowledge
            | Kind::InstanceCreation
            | Kind::Intrusion => Principal::Cli,
        };
        assert_eq!(entries[0].principal, principal, "{kind:?}");
        let (own, other) = (ella(), noe());
        let readers = (entries[0].concerns(own), entries[0].concerns(other));
        assert_eq!(readers, read_by(*kind), "{kind:?}");
        let accepted = (*kind == Kind::SwapAcknowledged).then_some(ACCEPTED);
        assert_eq!(entries[0].accepted_swap, accepted, "{kind:?}");
        assert_ne!(entries[0].parameters, ParametersHash::NONE, "{kind:?}");
    }
}

/// AC3: an unlock that failed says why, and the entry of a passphrase says nothing of it.
#[test]
fn an_unlock_is_recorded_with_its_outcome() {
    let core = Core::new("unlock-entries");
    let trail = core.instance.execution.trail();
    let wrong = Err::<(), _>(UnlockRefused::WrongPassphrase);
    let unlocked = core.wait(trail.unlocked(ella(), wrong));
    assert!(matches!(unlocked, Err(UnlockRefused::WrongPassphrase)));
    let done = core.wait(trail.unlocked(ella(), Ok(())));
    assert!(done.is_ok());
    let entries = core.instance.writer.wait_for(2);
    assert_eq!(entries[0].outcome, refused("unlock.wrong_passphrase"));
    assert_eq!(entries[1].outcome, AuditOutcome::Done);
    for entry in &entries {
        assert_eq!((entry.member, entry.tier), (Some(ella()), Tier::HumanOnly));
        assert_eq!(entry.parameters, hash_of_none(entry.id));
    }
}

/// A member unlocks while the writer is away: the unlock is neither refused nor held longer than the bound.
#[test]
fn an_unlock_goes_on_while_the_writer_is_away() {
    let files = new_files(&scratch_dir("unlock-away"), Partition::Household);
    let instance = Instance::with(4, files, Writer::new(), SHORT);
    instance.writer.set(Mode::Silent);
    let begun = Instant::now();
    let trail = instance.execution.trail();
    let unlocked = instance.runtime.block_on(trail.unlocked(ella(), Ok(7)));
    assert!(matches!(unlocked, Ok(7)));
    assert!(begun.elapsed() < LONG);
}

/// What cannot be undone and what only a person may do wait for the log before they begin (AD-17), the others for a
/// place for their entry: without a log these alone run, and without a spool either nothing does.
#[test]
fn no_tier_begins_without_a_place_for_its_entry() {
    let cases = Tier::ALL.iter().copied();
    for (tier, has_spool) in cases.flat_map(|tier| [(tier, true), (tier, false)]) {
        let label = format!("tier-{tier}-{has_spool}").to_lowercase();
        let instance = if has_spool {
            Instance::with_a_spool(&label)
        } else {
            Instance::new(&label)
        };
        let (writers, _) = instance.open();
        instance.writer.set(Mode::Refuses(AuditError::NoLog));
        let asked = Invocation {
            audited: Audited::new(audited().action().clone(), tier, &true).expect("hashed"),
            ..invocation()
        };
        let has_run = Arc::new(AtomicBool::new(false));
        let runs = Arc::clone(&has_run);
        let mut job = Some(asked_call(
            instance.execution.handlers(),
            "add",
            "by its tier",
        ));
        let answer = instance.runtime.block_on(instance.execution.act(
            ActionTimer::start(),
            &writers,
            &name("tasks"),
            (own_action(), asked),
            move |file: &OpenFile<'_>, call: &Call, invocation: &Invocation| {
                runs.store(true, Ordering::SeqCst);
                job.take().expect("once")(file, call, invocation)
            },
        ));
        let runs = has_spool && matches!(tier, Tier::Read | Tier::ReversibleWrite);
        assert_eq!(answer.is_ok(), runs, "{tier}, {has_spool}");
        assert_eq!(has_run.load(Ordering::SeqCst), runs, "{tier}, {has_spool}");
    }
}

/// The whole entry of what an assistant did on a task, in a session that read what a stranger wrote (P9).
#[test]
fn the_entry_of_a_tainted_call_of_an_assistant_says_all_of_it() {
    let instance = Instance::new("entry-tainted");
    let (writers, _) = instance.open();
    let task = task();
    let call = Call {
        implicit_inputs: vec![RecordProvenance {
            id: owed(42).entry().id,
            labels: RecordLabels::TRUSTED,
            author: Some(ella()),
            data_types: vec![DataType::Meals],
            free_text: Vec::new(),
        }],
        ..ai_task(Taint::External)
    };
    let action = ActionName::from_static("tasks.add");
    let parameters = "a parameter".to_owned();
    let asked = Invocation {
        audited: Audited::new(action.clone(), Tier::ReversibleWrite, &parameters).expect("hashed"),
        ..invocation()
    };
    let job = asked_call(instance.execution.handlers(), "add", "by an assistant");
    let tasks = name("tasks");
    let acting = instance
        .execution
        .act(ActionTimer::start(), &writers, &tasks, (call, asked), job);
    let (answer, _) = instance.runtime.block_on(acting).expect("done");
    let CallResult::Committed(done) = answer else {
        panic!("a new call")
    };
    let entry = instance.writer.wait_for(1).remove(0);
    let expected = AuditEntry {
        id: entry.id,
        at: entry.at,
        principal: Principal::AiTask,
        member: Some(ella()),
        assistant: None,
        task: Some(task),
        capability_token: None,
        action,
        tier: Tier::ReversibleWrite,
        identifiers: AuditIdentifiers::new(vec![done.changes[0].id]).expect("one"),
        parameters: hash_of(entry.id, &parameters),
        destination: None,
        own_delay: None,
        accepted_swap: None,
        taint: Taint::External,
        outcome: AuditOutcome::Done,
    };
    assert_eq!(entry, expected);
}

/// The entries the file of `tasks` holds, acknowledged or not.
fn rows(instance: &Instance, writers: &PartitionWriters) -> usize {
    let writer = writers.writer(&name("tasks")).expect("an open file");
    let read = writer.run(|file| file.handle.pending_audit_intents(0, 1000));
    let read = instance.runtime.block_on(read).expect("ran").value;
    read.expect("read").len()
}

/// Opens the partition, and returns once the opening read what the files owe. That read comes at any time after
/// the opening, and takes the entries with it that are acknowledged by then. The file has one to send, which is gone
/// when it was the last that was read.
fn open_and_read(instance: &Instance) -> Arc<PartitionWriters> {
    let (writers, _) = instance.open();
    instance.writer.set(Mode::Refuses(AuditError::Conflict));
    let act = instance.act(&writers, "add", "owed");
    instance.runtime.block_on(act).expect_err("not audited");
    drop(writers);
    instance.close(LONG);
    instance.writer.set(Mode::Records);
    let (writers, _) = instance.open();
    until(|| rows(instance, &writers) == 0);
    writers
}

/// A file that stays open does not keep the entries the log has: they go, many at once.
#[test]
fn acknowledged_entries_leave_a_file_that_stays_open() {
    let instance = Instance::new("entries-removed");
    let writers = open_and_read(&instance);
    let act = |number: usize| {
        let act = instance.act(&writers, "add", &format!("title {number}"));
        instance.runtime.block_on(act).expect("done");
    };
    (1..RECORDED_AT_ONCE).for_each(act);
    assert_eq!(rows(&instance, &writers), RECORDED_AT_ONCE - 1);
    act(RECORDED_AT_ONCE);
    assert_eq!(rows(&instance, &writers), 0);
}

/// Whenever the entries of a file go, and however often one of them is acknowledged: none goes that the log does not
/// have.
#[test]
fn an_entry_is_in_the_file_until_it_is_in_the_log() {
    let instance = Instance::new("entries-kept");
    let (writers, _) = instance.open();
    let writer = writers.writer(&name("tasks")).expect("an open file");
    let mut committed = Vec::new();
    for number in 0..2 * RECORDED_AT_ONCE {
        let is_refused = number % 8 == 3;
        instance.writer.set(if is_refused {
            Mode::Refuses(AuditError::Conflict)
        } else {
            Mode::Records
        });
        let sent = instance.writer.sent();
        let act = instance.act(&writers, "add", &format!("title {number}"));
        let (result, is_recorded) = match instance.runtime.block_on(act) {
            Ok((result, _)) => (result, true),
            Err(ActionError::Unaudited {
                outcome: Ok(result),
                ..
            }) => (result, false),
            other => panic!("{other:?}"),
        };
        assert_eq!(is_recorded, !is_refused);
        if is_refused {
            // By the action, and from the file, where it is refused as well.
            instance.writer.wait_sent(sent + 2);
        }
        let CallResult::Committed(done) = result else {
            panic!("a new call")
        };
        committed.push(done.entry.entry().id);
        // The file first: what leaves it after that is in the log already.
        let read = writer.run(|file| file.handle.pending_audit_intents(0, 1000));
        let read = instance.runtime.block_on(read).expect("ran").value;
        let in_file: Vec<_> = read.expect("read").iter().map(|row| row.id).collect();
        let entries = instance.writer.entries();
        let in_log: Vec<_> = entries.iter().map(|entry| entry.id).collect();
        for id in &committed {
            assert!(in_file.contains(id) || in_log.contains(id), "{number}");
        }
    }
}

/// Those that are left go as the file closes.
#[test]
fn acknowledged_entries_leave_a_file_that_closes() {
    let instance = Instance::new("entries-closed");
    let writers = open_and_read(&instance);
    let act = instance.act(&writers, "add", "the last");
    instance.runtime.block_on(act).expect("done");
    assert_eq!(rows(&instance, &writers), 1);
    drop(writers);
    instance.close(LONG);
    let tasks = instance.files.iter();
    let tasks = tasks
        .map(|scope| &scope.file)
        .find(|file| file.module() == &name("tasks"))
        .expect("a file");
    let handle = vilicus_storage::open::<vilicus_storage::Write>(tasks, &KEY).expect("opened");
    let left = handle.pending_audit_intents(0, 1000).expect("read");
    handle.close().expect("closed");
    assert!(left.is_empty(), "{left:?}");
}

/// Review L2: a job that commits, then gives an error, has the one entry of what it committed, and nobody is
/// told that it was refused.
#[test]
fn an_action_that_fails_after_it_committed_is_not_recorded_as_refused() {
    let instance = Instance::new("action-late-error");
    let (writers, _) = instance.open();
    let job = asked_call(instance.execution.handlers(), "add", "committed");
    let tasks = name("tasks");
    let acting = instance.execution.act(
        ActionTimer::start(),
        &writers,
        &tasks,
        (own_action(), invocation()),
        move |file: &OpenFile<'_>, call: &Call, invocation: &Invocation| {
            job(file, call, invocation)?;
            Err::<CallResult<()>, _>(HandlerError::UnknownHandler)
        },
    );
    let answer = instance.runtime.block_on(acting);
    assert!(matches!(answer, Err(ActionError::Unknown)), "{answer:?}");
    let entries = instance.writer.wait_for(1);
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(instance.writer.entries(), entries);
    assert_eq!(entries[0].outcome, AuditOutcome::Done);
}

/// Review N1: a `COMMIT` that fails and leaves nothing is a failure like another, with its entry. Here it leaves
/// its transaction open.
#[test]
fn an_action_whose_commit_is_refused_has_the_entry_of_its_failure() {
    let instance = Instance::new("commit-refused");
    let (writers, _) = instance.open();
    let file = instance.files.iter().map(|scope| &scope.file);
    let mut file = file.filter(|file| file.module() == &name("tasks"));
    crate::record::tests::raw_connection(file.next().expect("a file"))
        .execute_batch(
            "CREATE TABLE probe (id INTEGER PRIMARY KEY, \
                 other INTEGER REFERENCES probe (id) DEFERRABLE INITIALLY DEFERRED); \
             CREATE TRIGGER probed AFTER INSERT ON tasks \
                 BEGIN INSERT INTO probe (other) VALUES (-1); END;",
        )
        .expect("added");
    for _ in 0..2 {
        fails_at_its_commit(&instance, &writers);
    }
    assert_eq!(
        instance.runtime.block_on(titles(&writers, "tasks")),
        [""; 0]
    );
}

/// Acts once, whose `COMMIT` fails, and checks what is told and recorded of it.
fn fails_at_its_commit(instance: &Instance, writers: &Arc<PartitionWriters>) {
    let before = instance.writer.entries().len();
    let act = instance.act(writers, "add", "not committed");
    let answer = instance.runtime.block_on(act);
    assert!(
        matches!(
            answer,
            Err(ActionError::Refused(Refusal::Call(HandlerError::Refused(
                RecordError::Storage(_)
            ))))
        ),
        "{answer:?}"
    );
    let entries = instance.writer.entries();
    assert_eq!(entries.len(), before + 1);
    assert_eq!(
        entries[before].outcome,
        AuditOutcome::Failed(ErrorCode::from_static("storage.failed"))
    );
}

/// Tells the test below that it is the process whose files cannot grow.
const SMALL_FILES: &str = "VILICUS_TEST_SMALL_FILES";

/// The same where the write-ahead log can take no more, as past a quota: the limit of the size of a file makes
/// the kernel refuse the write of a `COMMIT`, in a process of its own.
#[test]
fn an_action_the_disk_has_no_room_for_has_the_entry_of_its_failure() {
    if std::env::var_os(SMALL_FILES).is_none() {
        let limited = "trap '' XFSZ; ulimit -f 2048; exec \"$0\" \"$@\"";
        let ran = std::process::Command::new("sh")
            .args(["-c", limited])
            .arg(std::env::current_exe().expect("this test"))
            .args(["--exact", "--nocapture"])
            .arg("execution::tests::audit::an_action_the_disk_has_no_room_for_has_the_entry_of_its_failure")
            .env(SMALL_FILES, "1")
            .output()
            .expect("ran");
        let said = String::from_utf8_lossy(&ran.stdout);
        assert!(
            ran.status.success(),
            "{said}{}",
            String::from_utf8_lossy(&ran.stderr)
        );
        assert!(said.contains("1 passed"), "{said}");
        return;
    }
    let instance = Instance::new("commit-no-room");
    let (writers, _) = instance.open();
    let (mut kept, title) = (0, "long ".repeat(30));
    let act = || instance.act(&writers, "add", &title);
    while instance.runtime.block_on(act()).is_ok() {
        kept += 1;
    }
    assert!(kept > 0);
    for _ in 0..4 {
        fails_at_its_commit(&instance, &writers);
    }
    let titles = instance.runtime.block_on(titles(&writers, "tasks"));
    assert_eq!(titles.len(), kept);
    // This process ends with the test: no thread may use the cryptography of the file by then.
    drop(writers);
    instance.close(LONG);
}

/// A `COMMIT` that may have left its transaction in the file is answered as unknown, and the log is told
/// neither of a refusal nor of a write.
#[test]
fn an_action_whose_commit_is_in_doubt_is_unknown() {
    let instance = Instance::new("commit-in-doubt");
    let (writers, _) = instance.open();
    let tasks = name("tasks");
    let acting = instance.execution.act(
        ActionTimer::start(),
        &writers,
        &tasks,
        (own_action(), invocation()),
        |_: &OpenFile<'_>, _: &Call, _: &Invocation| {
            let failed = CommitError {
                error: vilicus_storage::Error::NoTransaction,
                is_in_doubt: true,
            };
            commit_clock::record(Duration::ZERO, &Err(failed));
            Err::<CallResult<()>, _>(HandlerError::UnknownHandler)
        },
    );
    let answer = instance.runtime.block_on(acting);
    assert!(matches!(answer, Err(ActionError::Unknown)), "{answer:?}");
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(instance.writer.entries(), []);
}

/// Review L6: a call asked again is committed, also when the entry the first left cannot be read.
#[test]
fn a_repeated_call_whose_entry_is_unreadable_is_still_committed() {
    let instance = Instance::new("action-again-unreadable");
    let (writers, _) = instance.open();
    let asked = (own_action(), invocation());
    let act = || {
        let job = asked_call(instance.execution.handlers(), "add", "once");
        let (timer, tasks) = (ActionTimer::start(), name("tasks"));
        let asked = asked.clone();
        let acting = instance.execution.act(timer, &writers, &tasks, asked, job);
        instance.runtime.block_on(acting)
    };
    instance.writer.set(Mode::Refuses(AuditError::Conflict));
    act().expect_err("not audited");
    let file = instance.files.iter().map(|scope| &scope.file);
    let mut file = file.filter(|file| file.module() == &name("tasks"));
    crate::record::tests::raw_connection(file.next().expect("a file"))
        .execute_batch("UPDATE _outbox SET payload = x'00' WHERE kind = 'audit'")
        .expect("damaged");
    let answer = act();
    let Err(ActionError::Unaudited { outcome, error }) = answer else {
        panic!("{answer:?}")
    };
    assert!(matches!(outcome, Ok(CallResult::Deduplicated(_))));
    assert_eq!(error, Unrecorded::Unreadable);
}

/// AC4: what a client typed, a passphrase given at the wrong prompt among it, is in no entry and no line of
/// the log, whether its action was done, refused, answered without its entry or failed.
#[test]
fn no_seeded_secret_is_in_an_entry_or_a_line() {
    const SEEDS: [&str; 4] = [
        "seeded: correct horse battery staple",
        "SEED1-ABCDE-FGHJK-MNPQR",
        "vlc_seeded_token_0123456789",
        "seeded content of a record",
    ];
    let core = Core::new("seeded-entries");
    let (writer, trail) = (&core.instance.writer, core.instance.execution.trail());
    let act = |seed: &str, title: &str| {
        let parameters = seed.to_owned();
        let action = audited().action().clone();
        let asked = Audited::new(action, Tier::ReversibleWrite, &parameters).expect("hashed");
        let asked = Invocation {
            audited: asked,
            ..invocation()
        };
        core.wait(core.instance.execution.act(
            ActionTimer::start(),
            &core.writers,
            &name("tasks"),
            (own_action(), asked),
            asked_call(core.instance.execution.handlers(), "add", title),
        ))
    };
    for seed in SEEDS {
        act(seed, seed).expect("done");
        act(seed, &seed.repeat(20)).expect_err("too long");
        // The one thing that depends on what was typed, as D176 has it, for an action that was done and one
        // that was refused.
        for entry in writer.entries().iter().rev().take(2) {
            assert_eq!(entry.parameters, hash_of(entry.id, &seed.to_owned()));
        }
    }
    for seed in SEEDS {
        // With its entry in the spool.
        writer.set(Mode::Records);
        core.wait(trail.append(&owed(1), Standing::Ordinary))
            .expect("recorded");
        // What the last one left there is recorded, or the spool fills up.
        while core
            .wait(trail.ready(Tier::HumanOnly, Standing::Ordinary))
            .is_err()
        {
            std::thread::sleep(Duration::from_millis(1));
        }
        writer.set(Mode::Refuses(AuditError::NotRecorded));
        act(seed, seed).expect("spooled");
    }
    let entries = writer.entries();
    let lines = crate::log::captured::lines().concat();
    for seed in SEEDS {
        assert_eq!(leaked(&lines, seed.as_bytes()), None);
        for entry in &entries {
            let sent = vilicus_proto::CanonicalBytes::encode(entry).expect("encoded");
            assert!(
                !sent
                    .as_bytes()
                    .windows(seed.len())
                    .any(|part| part == seed.as_bytes())
            );
            assert_eq!(leaked(&format!("{entry:?}"), seed.as_bytes()), None);
        }
    }
}
