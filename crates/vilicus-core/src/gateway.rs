//! What the Core answers the Gateway (spine AD-14, AD-22, AD-55, D138; Story 7.1): whom it may serve, the
//! temporary certificate of the setup listener, and the requests it relays.
//!
//! # The setup of an instance
//!
//! Until the instance certificate is installed, the Gateway serves a listener of its own with a certificate
//! the Core makes ([`SetupCertificate`]). It names the addresses that listener has, so another one is made when
//! they change, and before it ends. Each is told in the Core's log with its fingerprint, which the operator
//! compares with what the browser shows. It is held in memory alone, for as long as [`Setup`] says, and
//! dropped by [`Setup::certificate_installed`]: nothing of it is stored, so nothing has to be erased.
//!
//! Who may set the instance up, and whether its bootstrap ended, is for [`crate::bootstrap`], and how it gets its name
//! and its certificate for [`crate::bootstrap::name`]. The Gateway says what it has for that name as it asks about its
//! listeners. The Core keeps what it said last, and tells it to the operator during the setup.
//!
//! Once the instance has its first administrator, the Gateway goes on to say until when its certificate is good, and the
//! Core looks with its own clock whether that is within the lead time of the operator's settings ([`Setup::watch`]). If
//! it is, the instance admin and every adult have one alert of that certificate, which says when it ends and not that it
//! did, so a clock that is wrong makes it early or late and never false. The queue in `core.db` says whether they have
//! it, so that a start brings no other. The next certificate ends it. A proxy's certificate is the operator's own to
//! watch, and the Gateway says no end of it.
//!
//! # Whether it serves
//!
//! The Gateway says every few seconds that it takes its clients, and what it has for the name of the instance at that
//! moment ([`GatewayRequest::Alive`]). `vilicus status` takes one that did not lately for silent ([`Setup::health`]),
//! whatever systemd has of it. That word needs nothing of `core.db`, which may be what does not answer.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use vilicus_crypto::{CryptoError, SetupCertificate};
use vilicus_proto::SocketKind;
use vilicus_proto::admin::{Fingerprint, SetupPage};
use vilicus_proto::client::{
    ApiError, CertificateFinding, InstanceState, KillSwitchScope, LogoutScope, StepUpResult,
};
use vilicus_proto::gateway::{
    CertificateReport, GatewayReply, GatewayRequest, ListenerAddress, ListenerState, Naming,
    SessionRequest, TemporaryCertificate,
};
use vilicus_proto::health::{CertificateHealth, GatewayHealth};
use vilicus_proto::message::{FIRST_VERSION, PEER_PROTOCOL, ProtocolVersion, Request};
use vilicus_types::{
    CallId, CertificateSource, ClientError, ClientFacingError, ErrorCode, Id, InstanceName,
    MessageKey, Partition, RetryClass, UtcMillis, is_private_address,
};

use crate::alert::queue::QueuedAlert;
use crate::alert::{Alerts, Over, of_certificate, shown};
use crate::audit::Trail;
use crate::audit::view::Reader;
use crate::bootstrap::name::NameSetup;
use crate::clock::{ClockReading, Clocks};
use crate::log;
use crate::passkeys::access::Admitted;
use crate::passkeys::access::kill_switch::{Triggered, TriggeredBy};
use crate::sockets::{Connection, Service};
use crate::{audit_sink, member_list, private_destinations, suspension};

mod external;

/// The Gateway's unit.
pub(crate) const UNIT: &str = "vilicus-gateway.service";

/// The least time between two temporary certificates: each one is a line in the log and a key drawn, and it is
/// the Gateway that asks. `[ASSUMPTION]`.
const ISSUE_AGAIN: Duration = Duration::from_secs(10);

/// How long after its last word that it takes its clients the Gateway counts as silent: some of the times between two of
/// them. `[ASSUMPTION]`.
pub(crate) const SILENT_AFTER: Duration = Duration::from_secs(20);

/// The most addresses told in the line about a temporary certificate: one is enough to find the setup page.
const PLACES_TOLD: usize = 8;

/// Why the Gateway got no answer. Nothing changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GatewayRefused {
    /// It says that the setup listener is at an address that is not private, where none ever is: the operator
    /// would read in the Core's log that the setup page is there.
    NotPrivate,
    /// The addresses changed again too soon after the last certificate.
    TooSoon,
    /// The key memory, or aws-lc-rs, gave no certificate.
    NoCertificate,
}

impl ClientFacingError for GatewayRefused {
    fn code(&self) -> ErrorCode {
        ErrorCode::from_static(match self {
            Self::NotPrivate => "gateway.not_private",
            Self::TooSoon => "gateway.too_soon",
            Self::NoCertificate => "gateway.no_certificate",
        })
    }

    fn message_key(&self) -> MessageKey {
        MessageKey::from_static(match self {
            Self::NotPrivate => "error.gateway.not_private",
            Self::TooSoon => "error.gateway.too_soon",
            Self::NoCertificate => "error.gateway.no_certificate",
        })
    }

    fn retry_class(&self) -> RetryClass {
        match self {
            Self::NotPrivate => RetryClass::NotRetryable,
            Self::TooSoon | Self::NoCertificate => RetryClass::Retryable,
        }
    }
}

/// The temporary certificate, until the instance has its own.
#[derive(Default)]
pub struct Setup {
    /// How long before the end of the instance certificate it is told.
    lead_time: Duration,
    state: Mutex<State>,
    /// Beside the state of the setup, which may begin again.
    life: Mutex<Life>,
}

/// What is known of the Gateway itself.
#[derive(Default)]
struct Life {
    /// The Core could make no socket for it.
    has_no_socket: bool,
    /// When it last said that it takes its clients, and what it had then for the name of the instance.
    heard: Option<(Instant, Option<CertificateReport>)>,
}

#[derive(Default)]
struct State {
    certificate_installed: bool,
    temporary: Option<Temporary>,
    /// What the Gateway said last that it has for the name it was told.
    report: Option<CertificateReport>,
    /// The end of the instance certificate, as it was looked at last.
    watched: Option<Watched>,
}

/// The certificate of the instance that this Core knows of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Watched {
    ends: UtcMillis,
    /// It took the place of another since the Core started, so what `core.db` has of it may be of an earlier time.
    is_another: bool,
    /// It was found near its end.
    is_told: bool,
}

/// What is new of the end of the instance certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EndSeen {
    ends: UtcMillis,
    /// This Core did not have it before.
    is_new: bool,
    /// It is near, and nobody was told.
    is_to_tell: bool,
}

struct Temporary {
    addresses: Vec<IpAddr>,
    /// Where the setup page is, for the operator.
    places: Vec<ListenerAddress>,
    issued: Duration,
    certificate: SetupCertificate,
}

impl Setup {
    /// One that tells the end of the instance certificate `lead_time` before.
    pub(crate) fn telling(lead_time: Duration) -> Self {
        Self {
            lead_time,
            ..Self::default()
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn life(&self) -> MutexGuard<'_, Life> {
        self.life.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the Core could make the socket of the Gateway.
    pub(crate) fn has_socket(&self, has_socket: bool) {
        self.life().has_no_socket = !has_socket;
    }

    /// The Gateway said at `now` that it takes its clients, with `certificate` for the name of the instance.
    fn heard(&self, certificate: Option<CertificateReport>, now: Instant) {
        self.life().heard = Some((now, certificate));
    }

    /// How the Gateway is at `now`, which `wall` is for the end of its certificate.
    pub(crate) fn health(&self, now: Instant, wall: UtcMillis) -> GatewayHealth {
        let life = self.life();
        if life.has_no_socket {
            return GatewayHealth::NoSocket;
        }
        match &life.heard {
            Some((at, certificate)) if now.saturating_duration_since(*at) < SILENT_AFTER => {
                let certificate = certificate.as_ref().map(|report| CertificateHealth {
                    finding: report.finding.clone(),
                    ends: report.ends,
                    is_near: report.ends.is_some_and(|ends| self.is_near(ends, wall)),
                });
                GatewayHealth::Alive { certificate }
            }
            _ => GatewayHealth::Silent,
        }
    }

    /// Whether `ends` is within the lead time at `now`, or was before.
    fn is_near(&self, ends: UtcMillis, now: UtcMillis) -> bool {
        let lead_time = i64::try_from(self.lead_time.as_millis()).unwrap_or(i64::MAX);
        ends.as_millis().saturating_sub(now.as_millis()) <= lead_time
    }

    /// The instance has its name and the certificate for it: the temporary one is dropped, its key wiped, and none
    /// is made any more. The Gateway ends the setup listener as it learns of it.
    pub fn certificate_installed(&self) {
        let mut state = self.state();
        state.certificate_installed = true;
        state.temporary = None;
    }

    /// The instance has no name any more, so its setup page at the address gets a certificate again.
    pub(crate) fn begin_again(&self) {
        *self.state() = State::default();
    }

    /// What the Gateway has for `name`, once it said it.
    pub(crate) fn finding(&self, name: &InstanceName) -> Option<CertificateFinding> {
        let state = self.state();
        let report = state.report.as_ref().filter(|report| report.name == *name);
        report.map(|report| report.finding.clone())
    }

    /// Looks at the end of the certificate the Gateway has for `name`: whether it is near at `now`, or was before, and
    /// nobody was told: not by this Core, nor by an earlier one, as `is_stored` says of a certificate from its end.
    fn watch(
        &self,
        name: &InstanceName,
        now: UtcMillis,
        is_stored: impl FnOnce(UtcMillis) -> bool,
    ) -> Option<EndSeen> {
        let mut state = self.state();
        let report = state.report.as_ref().filter(|report| report.name == *name);
        let ends = report.and_then(|report| report.ends)?;
        let same = state.watched.filter(|watched| watched.ends == ends);
        let watched = same.unwrap_or(Watched {
            ends,
            is_another: state.watched.is_some(),
            is_told: false,
        });
        let is_near = self.is_near(ends, now);
        state.watched = Some(Watched {
            is_told: watched.is_told || is_near,
            ..watched
        });
        Some(EndSeen {
            ends,
            is_new: same.is_none(),
            is_to_tell: is_near && !watched.is_told && (watched.is_another || !is_stored(ends)),
        })
    }

    /// Whether the Gateway has what it takes for a browser to reach the instance under `name`, whose certificate comes
    /// from `source`.
    pub(crate) fn serves(&self, name: &InstanceName, source: CertificateSource) -> bool {
        matches!(
            (source, self.finding(name)),
            (CertificateSource::Files, Some(CertificateFinding::Ready(_)))
                | (
                    CertificateSource::Proxy,
                    Some(CertificateFinding::BehindProxy)
                )
        )
    }

    /// Where the setup page is, and the fingerprint of its certificate, while there is one.
    pub(crate) fn page(&self) -> Option<SetupPage> {
        self.state().temporary.as_ref().map(|temporary| SetupPage {
            places: temporary.places.clone(),
            fingerprint: Fingerprint(temporary.certificate.fingerprint()),
        })
    }

    fn listeners(
        &self,
        setup: &[ListenerAddress],
        naming: Naming,
        bootstrap_complete: bool,
        now: ClockReading,
    ) -> Result<ListenerState, GatewayRefused> {
        if !setup
            .iter()
            .all(|listener| is_private_address(listener.address))
        {
            return Err(GatewayRefused::NotPrivate);
        }
        let mut state = self.state();
        // It may have its name before what says so was read again at a start.
        let is_over = state.certificate_installed || matches!(naming, Naming::Named(_));
        let temporary = if is_over || setup.is_empty() {
            None
        } else {
            Some(temporary(&mut state.temporary, setup, now)?)
        };
        Ok(ListenerState {
            bootstrap_complete,
            temporary,
            naming,
            chosen: None,
        })
    }
}

/// The certificate `held` has for the addresses of `setup`, or a new one that takes its place.
fn temporary(
    held: &mut Option<Temporary>,
    setup: &[ListenerAddress],
    now: ClockReading,
) -> Result<TemporaryCertificate, GatewayRefused> {
    let addresses = names(setup);
    let serves = |held: &Temporary| {
        held.addresses == addresses && held.certificate.is_valid_for_a_day(now.wall)
    };
    let made = match held.take() {
        Some(made) if serves(&made) => made,
        Some(made) if now.monotonic.saturating_sub(made.issued) < ISSUE_AGAIN => {
            *held = Some(made);
            return Err(GatewayRefused::TooSoon);
        }
        _ => {
            let certificate = SetupCertificate::issue(&addresses, now.wall).map_err(not_made)?;
            let places = places(setup);
            tell(&places, setup.len(), &certificate);
            Temporary {
                addresses,
                places,
                issued: now.monotonic,
                certificate,
            }
        }
    };
    let made = &held.insert(made).certificate;
    Ok(TemporaryCertificate {
        certificate: made.certificate().to_vec(),
        private_key: made.with_private_key(<[u8]>::to_vec).map_err(not_made)?,
    })
}

fn not_made(error: CryptoError) -> GatewayRefused {
    log::line(format_args!("no temporary certificate: {error}"));
    GatewayRefused::NoCertificate
}

/// What the certificate names: each address of the setup listener once, and the loopback ones whatever it
/// listens on (D138).
fn names(setup: &[ListenerAddress]) -> Vec<IpAddr> {
    let loopback = [
        IpAddr::from([127, 0, 0, 1]),
        [0, 0, 0, 0, 0, 0, 0, 1_u16].into(),
    ];
    let mut names: Vec<IpAddr> = setup
        .iter()
        .map(|listener| listener.address)
        .chain(loopback)
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// Where the operator is told that the setup page is, of all of `setup`. Another device reaches it at the addresses
/// that are not the loopback's, which come first.
fn places(setup: &[ListenerAddress]) -> Vec<ListenerAddress> {
    let (loopback, others): (Vec<ListenerAddress>, Vec<_>) = setup
        .iter()
        .partition(|listener| listener.address.is_loopback());
    others
        .into_iter()
        .chain(loopback)
        .take(PLACES_TOLD)
        .collect()
}

/// Tells the operator that the setup page is at `places`, of `all` it has, and how to know that it is this host's.
fn tell(places: &[ListenerAddress], all: usize, certificate: &SetupCertificate) {
    let places: Vec<String> = places.iter().map(ListenerAddress::to_url).collect();
    let more = match all.saturating_sub(PLACES_TOLD) {
        0 => String::new(),
        more => format!(" and {more} more addresses of this host"),
    };
    log::line(format_args!(
        "this instance has no certificate yet. Its setup page is at {}{more}, with a temporary certificate whose \
         SHA-256 fingerprint is {}. A browser warns of it: compare the fingerprint it shows before you go on",
        places.join(" "),
        Fingerprint(certificate.fingerprint())
    ));
}

/// The service of the Gateway's socket.
pub(crate) struct GatewayService {
    names: NameSetup,
    alerts: Arc<Alerts>,
    trail: Trail,
    clocks: Arc<dyn Clocks>,
    reader: Reader,
}

impl GatewayService {
    pub(crate) fn new(
        names: NameSetup,
        alerts: Arc<Alerts>,
        trail: Trail,
        clocks: Arc<dyn Clocks>,
        reader: Reader,
    ) -> Self {
        Self {
            names,
            alerts,
            trail,
            clocks,
            reader,
        }
    }

    /// What the Gateway is to serve, on the setup listener it has at `setup` too.
    async fn listeners(
        &self,
        setup: &[ListenerAddress],
        certificate: Option<CertificateReport>,
    ) -> Result<ListenerState, GatewayRefused> {
        let NameSetup {
            bootstrap,
            access,
            setup: page,
            ..
        } = &self.names;
        let naming = match access.instance_name().await {
            Ok(Some(name)) => Naming::Named(name),
            Ok(None) => Naming::Unnamed,
            Err(_) => Naming::Unread,
        };
        page.state().report = certificate;
        // Before that nobody has a way to be told, and whoever sets the instance up reads it in the page.
        if let Naming::Named(name) = &naming
            && bootstrap.is_complete()
        {
            self.watch_the_end(name).await;
        }
        let chosen = self.names.chosen().await;
        let state = page.listeners(setup, naming, bootstrap.is_complete(), self.clocks.read())?;
        Ok(ListenerState { chosen, ..state })
    }

    /// Tells the instance admin and every adult once that the certificate for `name` ends soon, and ends that alert once
    /// there is one that ends later.
    async fn watch_the_end(&self, name: &InstanceName) {
        let stored = match self.names.bootstrap.core_db() {
            // What cannot be read counts as not told: an alert too many is better than none.
            Some(core_db) => core_db.alerts().await.unwrap_or_default(),
            None => Vec::new(),
        };
        let is_stored = |ends| {
            of_certificate(ends).iter().all(|alert| {
                let is_open = |one: &QueuedAlert| one.alert == *alert && one.over_at.is_none();
                stored.iter().any(is_open)
            })
        };
        // Nothing waits from here on, so what is taken for told is told.
        let now = self.clocks.read().wall;
        let Some(seen) = self.names.setup.watch(name, now, is_stored) else {
            return;
        };
        if seen.is_new {
            self.alerts.end(Over::Certificates { before: seen.ends });
        }
        if seen.is_to_tell {
            self.alerts.certificate_expiring(seen.ends);
        }
    }

    /// Runs what a client asked to its end, and to its audit entry, also when the Gateway leaves.
    async fn to_its_end<T: Send + 'static>(
        &self,
        work: impl Future<Output = Result<T, ApiError>> + Send + 'static,
    ) -> Result<T, ClientError> {
        let running = self.trail.begin();
        let answering = tokio::spawn(async move {
            let _running = running;
            work.await
        });
        // It ends otherwise only with the runtime, or by a panic, which aborts (D131).
        let answer = answering.await.unwrap_or(Err(ApiError::NoAnswer));
        answer.map_err(|refused| refused.to_client_error())
    }
}

impl GatewayService {
    /// Answers a request of a session, which `by` let in.
    async fn in_session(
        &self,
        by: Admitted,
        request: SessionRequest,
        call_id: Option<CallId>,
    ) -> Result<GatewayReply, ClientError> {
        let access = self.names.access.clone();
        let is_of_the_session = match request {
            SessionRequest::State
            | SessionRequest::SessionId
            | SessionRequest::Changes
            | SessionRequest::ProofChallenge
            | SessionRequest::Prove(_)
            | SessionRequest::Logout(_)
            | SessionRequest::Lock(_)
            | SessionRequest::TriggerKillSwitch(_) => true,
            SessionRequest::StepUp(_)
            | SessionRequest::BeginBackupSecret
            | SessionRequest::ReplaceRecoveryCode
            | SessionRequest::BeginMemberPasskey
            | SessionRequest::ConfirmBackupSecret(_)
            | SessionRequest::TestDestination(_)
            | SessionRequest::TestDestinationAgain
            | SessionRequest::ConfirmDestination(_)
            | SessionRequest::BeginEnrollment(_)
            | SessionRequest::OpenEnrollment(_)
            | SessionRequest::SetPassphrase(_)
            | SessionRequest::BeginRecoverySecret
            | SessionRequest::ConfirmRecoverySecret(_)
            | SessionRequest::TestMemberDestination(_)
            | SessionRequest::FinishEnrollment(_)
            | SessionRequest::Unlock(_)
            | SessionRequest::Profile
            | SessionRequest::SetLanguage(_)
            | SessionRequest::BeginPasskey
            | SessionRequest::AddPasskey(_)
            | SessionRequest::RemovePasskey(_)
            | SessionRequest::ChangePassphrase(_)
            | SessionRequest::ConfirmNewRecoverySecret(_)
            | SessionRequest::PrivateDestinations
            | SessionRequest::PendingAdditions
            | SessionRequest::RefuseAddition(_)
            | SessionRequest::TakeOverAddition(_)
            | SessionRequest::Members
            | SessionRequest::Devices
            | SessionRequest::RemoveDevice(_)
            | SessionRequest::NameDestination(_)
            | SessionRequest::RemoveDestination(_)
            | SessionRequest::AuditSink
            | SessionRequest::SetAuditSink(_)
            | SessionRequest::RemoveAuditSink(_)
            | SessionRequest::AuditLog(_)
            | SessionRequest::Clock
            | SessionRequest::AcknowledgeClock(_)
            | SessionRequest::Alerts
            | SessionRequest::UnseenAlerts
            | SessionRequest::MarkAlertsSeen(_)
            | SessionRequest::KillSwitch
            | SessionRequest::Resume(_)
            | SessionRequest::ExternalContent(_) => false,
        };
        if !is_of_the_session {
            let is_checked = access.is_checked(&by).await;
            is_checked.map_err(|refused| refused.to_client_error())?;
        }
        match request {
            SessionRequest::State => access
                .session(&by)
                .await
                .map(GatewayReply::Session)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::SessionId => access
                .session_id(&by)
                .map(GatewayReply::SessionId)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::Changes => access
                .open_stream(&by)
                .map(GatewayReply::StreamOpened)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::ProofChallenge => access
                .begin_proof(&by)
                .await
                .map(GatewayReply::ProofChallenge)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::Prove(proof) => self
                .to_its_end(async move { access.prove(&by, &proof).await })
                .await
                .map(GatewayReply::Proven),
            SessionRequest::Logout(scope) => {
                let LogoutScope::ThisSession = scope;
                let logout = async move {
                    access.logout(&by).await;
                    Ok(())
                };
                self.to_its_end(logout).await?;
                Ok(GatewayReply::LoggedOut(scope))
            }
            SessionRequest::StepUp(step_up) => {
                // The envelope gives one to each request that writes.
                let call = call_id.ok_or_else(|| ApiError::Unsupported.to_client_error())?;
                self.to_its_end(async move { access.step_up(&by, &step_up, call).await })
                    .await?;
                Ok(GatewayReply::StepUp(StepUpResult::Done))
            }
            SessionRequest::ReplaceRecoveryCode => access
                .begin_to_replace_code(&by)
                .await
                .map(GatewayReply::ToConfirm)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::BeginBackupSecret => access
                .begin_backup_secret(&by)
                .await
                .map(GatewayReply::SecretShown)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::ConfirmBackupSecret(typed) => self
                .to_its_end(async move { access.keep_backup_secret(&by, &typed).await })
                .await
                .map(GatewayReply::BackupSecretKept),
            SessionRequest::PrivateDestinations => private_destinations::list(&access, &by)
                .await
                .map(GatewayReply::PrivateDestinations)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::NameDestination(asked) => {
                private_destinations::begin_naming(&access, &by, asked)
                    .await
                    .map(GatewayReply::ToConfirm)
                    .map_err(|refused| refused.to_client_error())
            }
            SessionRequest::RemoveDestination(asked) => {
                private_destinations::begin_removing(&access, &by, asked)
                    .await
                    .map(GatewayReply::ToConfirm)
                    .map_err(|refused| refused.to_client_error())
            }
            SessionRequest::PendingAdditions => access
                .pending_additions(&by)
                .await
                .map(GatewayReply::PendingAdditions)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::RefuseAddition(asked) => access
                .begin_refusal(&by, asked)
                .await
                .map(GatewayReply::ToConfirm)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::TakeOverAddition(asked) => access
                .begin_taking_over(&by, asked)
                .await
                .map(GatewayReply::ToConfirm)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::Members => member_list::list(&access, &by)
                .await
                .map(GatewayReply::Members)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::Devices => access
                .list_devices(&by)
                .await
                .map(GatewayReply::Devices)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::RemoveDevice(asked) => self
                .to_its_end(async move { access.remove_listed_device(&by, &asked).await })
                .await
                .map(GatewayReply::DeviceRemoved),
            SessionRequest::AuditSink => audit_sink::status(&access, &by)
                .await
                .map(GatewayReply::AuditSink)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::SetAuditSink(asked) => audit_sink::begin_setting(&access, &by, asked)
                .await
                .map(GatewayReply::ToConfirm)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::RemoveAuditSink(asked) => {
                audit_sink::begin_removing(&access, &by, asked)
                    .await
                    .map(GatewayReply::ToConfirm)
                    .map_err(|refused| refused.to_client_error())
            }
            SessionRequest::AuditLog(before) => self
                .reader
                .view(&access, &by, before)
                .await
                .map(GatewayReply::AuditLog)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::Clock => suspension::status(&access, &by)
                .await
                .map(GatewayReply::Clock)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::KillSwitch => access
                .kill_switch(&by)
                .await
                .map(GatewayReply::KillSwitch)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::TriggerKillSwitch(scope) => {
                let KillSwitchScope::Everything = scope;
                let trigger = async move {
                    let by = TriggeredBy::Member(by.member());
                    match access.trigger_kill_switch(by).await {
                        Triggered::Recorded | Triggered::Unrecorded => Ok(()),
                        Triggered::NotKept => Err(ApiError::KillSwitchNotKept),
                    }
                };
                self.to_its_end(trigger).await?;
                Ok(GatewayReply::KillSwitchTriggered(scope))
            }
            SessionRequest::Resume(asked) => access
                .begin_to_resume(&by, asked)
                .await
                .map(GatewayReply::ToConfirm)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::AcknowledgeClock(asked) => suspension::begin(&access, &by, asked)
                .await
                .map(GatewayReply::ToConfirm)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::Alerts => shown::list(&access, &by)
                .await
                .map(GatewayReply::Alerts)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::UnseenAlerts => shown::unseen(&access, &by)
                .await
                .map(GatewayReply::UnseenAlerts)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::MarkAlertsSeen(seen) => self
                .to_its_end(async move { shown::mark_seen(&access, &by, seen).await })
                .await
                .map(GatewayReply::Alerts),
            SessionRequest::TestDestination(given) => self
                .to_its_end(async move { access.test_destination(&by, given).await })
                .await
                .map(GatewayReply::DestinationTaken),
            SessionRequest::TestDestinationAgain => self
                .to_its_end(async move { access.test_destination_again(&by).await })
                .await
                .map(GatewayReply::DestinationTaken),
            SessionRequest::ConfirmDestination(typed) => self
                .to_its_end(async move { access.keep_destination(&by, &typed).await })
                .await
                .map(GatewayReply::DestinationKept),
            SessionRequest::BeginEnrollment(new) => access
                .begin_enrollment(&by, new)
                .await
                .map(GatewayReply::ToConfirm)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::BeginMemberPasskey => access
                .begin_member_passkey(&by)
                .await
                .map(GatewayReply::EnrollmentBegun)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::OpenEnrollment(made) => self
                .to_its_end(async move { access.open_enrollment(&by, made).await })
                .await
                .map(GatewayReply::LoggedIn),
            SessionRequest::SetPassphrase(chosen) => self
                .to_its_end(async move { access.set_passphrase(&by, chosen).await })
                .await
                .map(GatewayReply::Enrolling),
            SessionRequest::BeginRecoverySecret => access
                .begin_recovery_secret(&by)
                .await
                .map(GatewayReply::SecretShown)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::ConfirmRecoverySecret(typed) => self
                .to_its_end(async move { access.keep_recovery_secret(&by, &typed).await })
                .await
                .map(GatewayReply::Enrolling),
            SessionRequest::TestMemberDestination(given) => self
                .to_its_end(async move { access.test_member_destination(&by, &given).await })
                .await
                .map(GatewayReply::DestinationTaken),
            SessionRequest::FinishEnrollment(typed) => self
                .to_its_end(async move { access.finish_enrollment(&by, &typed).await })
                .await
                .map(GatewayReply::Enrolling),
            SessionRequest::Unlock(asked) => self
                .to_its_end(async move { access.unlock(&by, asked).await })
                .await
                .map(GatewayReply::Unlocked),
            SessionRequest::Profile => access
                .profile(&by)
                .await
                .map(GatewayReply::Profile)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::SetLanguage(chosen) => self
                .to_its_end(async move { access.set_language(&by, chosen.language).await })
                .await
                .map(GatewayReply::Session),
            SessionRequest::BeginPasskey => access
                .begin_passkey(&by)
                .await
                .map(GatewayReply::PasskeyBegun)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::AddPasskey(made) => access
                .begin_to_add_passkey(&by, &made)
                .await
                .map(GatewayReply::ToConfirm)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::RemovePasskey(asked) => access
                .begin_to_remove_passkey(&by, asked)
                .await
                .map(GatewayReply::ToConfirm)
                .map_err(|refused| refused.to_client_error()),
            SessionRequest::ChangePassphrase(asked) => self
                .to_its_end(async move { access.begin_to_change_passphrase(&by, asked).await })
                .await
                .map(GatewayReply::PassphraseTaken),
            SessionRequest::ConfirmNewRecoverySecret(typed) => self
                .to_its_end(async move { access.keep_new_recovery_secret(&by, &typed).await })
                .await
                .map(GatewayReply::ToConfirm),
            SessionRequest::Lock(scope) => {
                self.to_its_end(async move {
                    access.lock(&by, &scope);
                    Ok(GatewayReply::Locked(scope))
                })
                .await
            }
            SessionRequest::ExternalContent(id) => {
                let content = external::ticketed(&access, &by, id, no_content).await;
                content
                    .map(GatewayReply::TicketedContent)
                    .map_err(|refused| refused.to_client_error())
            }
        }
    }
}

impl Service for GatewayService {
    type Request = GatewayRequest;
    type Reply = GatewayReply;
    const PROTOCOL: &'static str = PEER_PROTOCOL;
    const VERSIONS: &'static [ProtocolVersion] = &[FIRST_VERSION];
    const KIND: SocketKind = SocketKind::Control;

    async fn handle(
        &self,
        _: &Arc<Connection>,
        request: Request<GatewayRequest>,
    ) -> Result<GatewayReply, ClientError> {
        let (names, call_id) = (self.names.clone(), request.call_id);
        let access = names.access.clone();
        match request.body {
            GatewayRequest::Listeners { setup, certificate } => self
                .listeners(&setup, certificate)
                .await
                .map(GatewayReply::Listeners)
                .map_err(|refused| refused.to_client_error()),
            GatewayRequest::Alive { certificate } => {
                names.setup.heard(certificate, Instant::now());
                Ok(GatewayReply::Heard)
            }
            GatewayRequest::Instance => match names.bootstrap.instance() {
                Ok(state) => Ok(GatewayReply::Instance(InstanceState {
                    is_unconfirmed: names.access.is_unconfirmed().await,
                    ..state
                })),
                Err(refused) => Err(refused.to_client_error()),
            },
            GatewayRequest::Setup(session) => names
                .state(session.as_ref())
                .await
                .map(GatewayReply::Setup)
                .map_err(|refused| refused.to_client_error()),
            GatewayRequest::OpenSetup(code) => self
                .to_its_end(async move { names.open(&code).await })
                .await
                .map(GatewayReply::SetupOpened),
            GatewayRequest::ChooseName { session, name } => self
                .to_its_end(async move { names.choose(&session, &name).await })
                .await
                .map(GatewayReply::Setup),
            GatewayRequest::SetupMark(name) => names
                .mark(&name)
                .await
                .map(GatewayReply::SetupMark)
                .map_err(|refused| refused.to_client_error()),
            GatewayRequest::ConfirmName { session, reached } => self
                .to_its_end(async move { names.confirm(&session, &reached).await })
                .await
                .map(GatewayReply::Setup),
            GatewayRequest::BeginAdministrator(session) => names
                .begin_administrator(&session)
                .await
                .map(GatewayReply::AdministratorBegun)
                .map_err(|refused| refused.to_client_error()),
            GatewayRequest::MakeAdministrator { session, made } => self
                .to_its_end(async move { names.make_administrator(&session, made).await })
                .await
                .map(GatewayReply::AdministratorMade),
            GatewayRequest::OpenRecovery(token) => self
                .to_its_end(async move { access.open_recovery(&token).await })
                .await
                .map(GatewayReply::RecoveryOpened),
            GatewayRequest::BeginRecovery(session) => access
                .begin_recovery(&session)
                .await
                .map(GatewayReply::RecoveryBegun)
                .map_err(|refused| refused.to_client_error()),
            GatewayRequest::Recover { session, made } => self
                .to_its_end(async move { access.finish_recovery(&session, made).await })
                .await
                .map(GatewayReply::Recovered),
            GatewayRequest::OpenHostEnrollment(token) => self
                .to_its_end(async move { access.open_host_enrollment(&token).await })
                .await
                .map(GatewayReply::HostEnrollmentOpened),
            GatewayRequest::BeginHostEnrollment(session) => access
                .begin_host_enrollment(&session)
                .await
                .map(GatewayReply::EnrollmentBegun)
                .map_err(|refused| refused.to_client_error()),
            GatewayRequest::EnrollFromHost { session, made } => self
                .to_its_end(async move { access.enroll_from_host(&session, made).await })
                .await
                .map(GatewayReply::LoggedIn),
            GatewayRequest::OpenReenrollment(token) => self
                .to_its_end(async move { access.open_reenrollment(&token).await })
                .await
                .map(GatewayReply::ReenrollmentOpened),
            GatewayRequest::Reenrollment(session) => access
                .reenrollment(&session)
                .await
                .map(GatewayReply::Reenrollment)
                .map_err(|refused| refused.to_client_error()),
            GatewayRequest::ProveReenrollment { session, typed } => self
                .to_its_end(async move { access.prove_reenrollment(&session, typed).await })
                .await
                .map(GatewayReply::Reenrollment),
            GatewayRequest::BeginReenrollmentPasskey(session) => access
                .begin_reenrollment_passkey(&session)
                .await
                .map(GatewayReply::ReenrollmentPasskey)
                .map_err(|refused| refused.to_client_error()),
            GatewayRequest::TakeReenrollmentPasskey { session, made } => self
                .to_its_end(async move { access.take_reenrollment_passkey(&session, made).await })
                .await
                .map(GatewayReply::Reenrollment),
            GatewayRequest::TestReenrollmentDestination { session, asked } => self
                .to_its_end(
                    async move { access.test_reenrollment_destination(&session, asked).await },
                )
                .await
                .map(GatewayReply::Reenrollment),
            GatewayRequest::ConfirmReenrollmentDestination { session, typed } => self
                .to_its_end(async move {
                    access
                        .confirm_reenrollment_destination(&session, &typed)
                        .await
                })
                .await
                .map(GatewayReply::Reenrollment),
            GatewayRequest::CompleteReenrollment { session, kept } => self
                .to_its_end(async move { access.complete_reenrollment(&session, kept).await })
                .await
                .map(GatewayReply::Reenrollment),
            GatewayRequest::LoginChallenge => access
                .begin_login()
                .await
                .map(GatewayReply::LoginChallenge)
                .map_err(|refused| refused.to_client_error()),
            GatewayRequest::OpenPairing(device) => self
                .to_its_end(async move { access.open_pairing(&device).await })
                .await
                .map(GatewayReply::PairingOpened),
            GatewayRequest::Pairing(device) => access
                .pairing(device)
                .await
                .map(GatewayReply::Pairing)
                .map_err(|refused| refused.to_client_error()),
            GatewayRequest::DeviceNonce(device) => access
                .begin_device_login(device)
                .map(GatewayReply::DeviceNonce)
                .map_err(|refused| refused.to_client_error()),
            GatewayRequest::Login(login) => self
                .to_its_end(async move { access.login(&login).await })
                .await
                .map(GatewayReply::LoggedIn),
            GatewayRequest::CheckChallenge => access
                .begin_check()
                .await
                .map(GatewayReply::CheckChallenge)
                .map_err(|refused| refused.to_client_error()),
            GatewayRequest::CheckPasskey(check) => self
                .to_its_end(async move { access.check_passkey(&check).await })
                .await
                .map(GatewayReply::PasskeyChecked),
            GatewayRequest::InSession { signed, request } => {
                let admitted = access.admit(&signed, &request, call_id);
                let by = admitted.map_err(|refused| refused.to_client_error())?;
                self.in_session(by, request, call_id).await
            }
            GatewayRequest::Changes { open } => {
                Ok(GatewayReply::Changes(access.changes(&open).await))
            }
            GatewayRequest::FramedContent {
                session,
                id,
                ticket,
            } => {
                let content = async {
                    let by = access.admit_frame(&session, id, &ticket)?;
                    external::content_of(&access, &by, id, no_content).await
                };
                content
                    .await
                    .map(GatewayReply::ExternalContent)
                    .map_err(|refused| refused.to_client_error())
            }
        }
    }
}

/// No module has a record with external content to show yet: the first one is looked for here.
async fn no_content(_: Partition, _: Id) -> Option<external::Found> {
    None
}

#[cfg(test)]
pub(crate) mod tests;
