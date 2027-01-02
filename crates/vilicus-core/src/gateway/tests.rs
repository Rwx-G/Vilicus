//! Story 7.1: the temporary certificate as the Gateway gets it (AC4, AC6), over the socket of its unit
//! alone (AC5).

use vilicus_proto::client::{ApiError, InstanceState, KillSwitchScope, LockScope, Method, ROUTES};
use vilicus_proto::message::{Message, Response};
use vilicus_proto::session::{SESSION_SECRET_LEN, SessionSecret};
use vilicus_types::{Id, UtcMillis, sha256_hex};

use super::*;
use crate::alert::Alert;
use crate::audit::view::Times;
use crate::passkeys::access::tests::Core as AccessCore;
use crate::record::tests_call::ella;
use crate::sockets::PeerUnit;
use crate::sockets::tests::{Core, LIMITS};

fn reading(seconds: u64) -> ClockReading {
    let millis = 1_798_106_400_000 + i64::try_from(seconds).expect("small") * 1000;
    ClockReading {
        wall: UtcMillis::from_millis(millis).expect("in range"),
        monotonic: Duration::from_secs(seconds),
    }
}

fn at(address: &str) -> ListenerAddress {
    ListenerAddress {
        address: address.parse().expect("an address"),
        port: 8444,
    }
}

fn setup() -> Setup {
    crate::keys::tests::key_memory();
    Setup::default()
}

/// One whose bootstrap is pending.
fn service_of(setup: Setup, core: &AccessCore) -> GatewayService {
    let clocks = Arc::new(crate::clock::HostClocks::default());
    let (access, trail) = (core.access.clone(), core.trail.clone());
    let bootstrap = crate::bootstrap::tests::pending(&trail);
    let names = NameSetup::new(bootstrap, access, Arc::new(setup));
    let reader = Reader::new(core.writer.socket.clone(), Times::CORE).expect("started");
    core.writer.serve_in_parallel();
    GatewayService::new(names, Arc::default(), trail, clocks, reader)
}

impl GatewayService {
    /// Has the Gateway say that its certificate for `name` ends at `ends`.
    pub(crate) async fn hears(&self, name: &InstanceName, ends: Option<UtcMillis>) {
        let certificate = CertificateReport {
            name: name.clone(),
            finding: CertificateFinding::BehindProxy,
            ends,
        };
        self.listeners(&[], Some(certificate))
            .await
            .expect("answered");
    }
}

impl Setup {
    /// Has the Gateway say `report`.
    pub(crate) fn say(&self, report: CertificateReport) {
        self.state().report = Some(report);
    }

    pub(crate) fn lead_time(&self) -> Duration {
        self.lead_time
    }

    /// Whether the setup listener `at` has a certificate.
    pub(crate) fn is_served_at(&self, at: ListenerAddress) -> bool {
        let state = self.listeners(&[at], Naming::Unnamed, false, reading(0));
        state.expect("answered").temporary.is_some()
    }
}

fn made(state: Result<ListenerState, GatewayRefused>) -> TemporaryCertificate {
    state.expect("answered").temporary.expect("a certificate")
}

/// Whether `certificate` has the address `octets` among its names.
fn has(certificate: &[u8], octets: &[u8]) -> bool {
    let name = [&[0x87, u8::try_from(octets.len()).expect("short")], octets].concat();
    certificate.windows(name.len()).any(|window| window == name)
}

#[test]
fn a_pending_instance_has_one_certificate_for_its_addresses() {
    let setup = setup();
    let listeners = [at("10.0.2.17"), at("fd00::17"), at("10.0.2.17")];
    let first = setup.listeners(&listeners, Naming::Unnamed, false, reading(0));
    assert!(!first.as_ref().expect("answered").bootstrap_complete);
    let first = made(first);
    for named in [
        &[10, 0, 2, 17][..],
        &[127, 0, 0, 1],
        &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    ] {
        assert!(has(&first.certificate, named), "{named:?}");
    }
    assert!(!has(&first.certificate, &[10, 0, 2, 18]));
    // Each once, a loopback address the listener has too included.
    let on_loopback = [listeners[0], listeners[2], at("127.0.0.1")];
    let expected = ["10.0.2.17", "127.0.0.1", "::1"].map(|address| at(address).address);
    assert_eq!(names(&on_loopback), expected);
    // The Gateway asks again, or was restarted: the fingerprint the operator noted stays.
    let mut reordered = listeners;
    reordered.reverse();
    assert_eq!(
        made(setup.listeners(&reordered, Naming::Unnamed, false, reading(3600))),
        first
    );
}

/// AC4: the fingerprint is that of the certificate handed to the Gateway, and is where the operator reads.
#[test]
fn the_log_has_the_fingerprint_and_the_place_and_no_key() {
    let setup = setup();
    let made = made(setup.listeners(
        &[at("10.0.2.18"), at("fd00::18")],
        Naming::Unnamed,
        false,
        reading(0),
    ));
    let lines = log::captured::lines();
    let line = lines
        .iter()
        .find(|line| line.contains("https://10.0.2.18:8444/ https://[fd00::18]:8444/"))
        .expect("told");
    let (_, rest) = line.split_once("fingerprint is ").expect("a fingerprint");
    let shown: String = rest[..95].split(':').collect();
    assert_eq!(
        vilicus_crypto::sha256(&made.certificate),
        sha256_hex(&shown.to_lowercase())
    );
    let key: String = made
        .private_key
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect();
    assert!(!line.replace(':', "").contains(&key[14..78]));
}

/// A Gateway that is not what it should be cannot have the operator sent to an address of its choice.
#[test]
fn an_address_that_is_not_private_is_refused_and_not_told() {
    let setup = setup();
    for elsewhere in ["192.0.2.66", "100.64.0.66", "2001:db8::66"] {
        let listeners = [at("10.0.2.21"), at(elsewhere)];
        let refused = setup.listeners(&listeners, Naming::Unnamed, false, reading(0));
        assert_eq!(refused, Err(GatewayRefused::NotPrivate), "{elsewhere}");
        assert!(setup.state().temporary.is_none());
        let place = format!(
            "https://{}/",
            std::net::SocketAddr::new(at(elsewhere).address, 8444)
        );
        assert!(
            !log::captured::lines()
                .iter()
                .any(|line| line.contains(&place))
        );
    }
    let refused = GatewayRefused::NotPrivate.to_client_error();
    assert_eq!(refused.retry_class, RetryClass::NotRetryable);
}

/// The line stays readable however many addresses the host has, those another device can open first.
#[test]
fn the_log_has_a_few_places_of_many() {
    let setup = setup();
    let listeners: Vec<ListenerAddress> = ["127.0.0.1".to_owned()]
        .into_iter()
        .chain((1..=PLACES_TOLD + 2).map(|last| format!("10.0.22.{last}")))
        .map(|address| at(&address))
        .collect();
    made(setup.listeners(&listeners, Naming::Unnamed, false, reading(0)));
    let lines = log::captured::lines();
    let mut told = lines.iter().filter(|line| line.contains("10.0.22."));
    let line = told.next().expect("told");
    assert!(told.next().is_none());
    assert_eq!(line.matches("https://10.0.22.").count(), PLACES_TOLD);
    assert!(
        line.contains(" and 3 more addresses of this host, with"),
        "{line}"
    );
}

#[test]
fn other_addresses_get_another_certificate_and_not_at_once() {
    let setup = setup();
    let first = made(setup.listeners(&[at("10.0.2.17")], Naming::Unnamed, false, reading(0)));
    let moved = [at("10.0.2.19")];
    assert_eq!(
        setup.listeners(&moved, Naming::Unnamed, false, reading(9)),
        Err(GatewayRefused::TooSoon)
    );
    // The refusal took nothing away.
    assert_eq!(
        made(setup.listeners(&[at("10.0.2.17")], Naming::Unnamed, false, reading(9))),
        first
    );
    let second = made(setup.listeners(&moved, Naming::Unnamed, false, reading(10)));
    assert_ne!(second, first);
    assert!(has(&second.certificate, &[10, 0, 2, 19]));
}

#[test]
fn a_certificate_about_to_end_is_replaced() {
    let setup = setup();
    let listeners = [at("10.0.2.17")];
    let first = made(setup.listeners(&listeners, Naming::Unnamed, false, reading(0)));
    let day = 24 * 60 * 60;
    assert_eq!(
        made(setup.listeners(&listeners, Naming::Unnamed, false, reading(29 * day - 1))),
        first
    );
    assert_ne!(
        made(setup.listeners(&listeners, Naming::Unnamed, false, reading(29 * day))),
        first
    );
}

/// AC6: once the instance certificate is installed there is no other, and none is made again.
#[test]
fn the_temporary_certificate_ends_with_the_instance_certificate() {
    let setup = setup();
    let listeners = [at("10.0.2.17")];
    made(setup.listeners(&listeners, Naming::Unnamed, false, reading(0)));
    setup.certificate_installed();
    assert!(setup.state().temporary.is_none());
    for bootstrap_complete in [false, true] {
        let state = setup
            .listeners(&listeners, Naming::Unnamed, bootstrap_complete, reading(60))
            .expect("answered");
        assert_eq!(
            state,
            ListenerState {
                bootstrap_complete,
                temporary: None,
                naming: Naming::Unnamed,
                chosen: None,
            }
        );
        assert!(setup.state().temporary.is_none());
    }
}

#[test]
fn a_closed_setup_listener_needs_no_certificate() {
    let setup = setup();
    let state = setup
        .listeners(&[], Naming::Unnamed, false, reading(0))
        .expect("answered");
    assert_eq!(state.temporary, None);
    assert!(setup.state().temporary.is_none());
}

/// AC5: the typed requests, over the socket the Core makes for the Gateway's unit and the check of who
/// connects.
#[test]
fn the_unit_of_the_gateway_is_answered_on_its_socket() {
    crate::keys::tests::key_memory();
    // Before the sockets, whose tasks keep it at work until they end.
    let access = AccessCore::unnamed("gateway-socket");
    let core = Core::new(LIMITS);
    let service = Arc::new(service_of(setup(), &access));
    let page = Arc::clone(&service.names.setup);
    let unit = PeerUnit::parse(UNIT).expect("a unit");
    let mut client = core.client_of(unit, service);
    client.greet(UNIT);
    let id = Id::new_v7(UtcMillis::UNIX_EPOCH, [7; 10]).expect("an id");
    let mut ask = |body: GatewayRequest| -> Result<GatewayReply, ClientError> {
        let request = Request::read(id, body).expect("a request that reads");
        client.send(&Message::<_, GatewayReply>::Request(request));
        match client.receive::<Message<GatewayRequest, GatewayReply>>() {
            Message::Response(Response { request_id, result }) if request_id == id => result,
            other => panic!("{other:?}"),
        }
    };
    let instance = GatewayReply::Instance(InstanceState {
        bootstrap_complete: false,
        is_proxy_silent: None,
        is_unconfirmed: None,
    });
    assert_eq!(ask(GatewayRequest::Instance), Ok(instance));
    let now = || page.health(Instant::now(), UtcMillis::UNIX_EPOCH);
    assert_eq!(now(), GatewayHealth::Silent, "to ask is no such word");
    let alive = GatewayRequest::Alive { certificate: None };
    assert_eq!(ask(alive), Ok(GatewayReply::Heard));
    assert_eq!(now(), GatewayHealth::Alive { certificate: None });
    let listeners = GatewayRequest::Listeners {
        setup: vec![at("10.0.2.17")],
        certificate: None,
    };
    let Ok(GatewayReply::Listeners(state)) = ask(listeners.clone()) else {
        panic!("not answered");
    };
    assert!(state.temporary.is_some());
    assert_eq!(state.naming, Naming::Unnamed);
    let moved = GatewayRequest::Listeners {
        setup: vec![at("10.0.2.20")],
        certificate: None,
    };
    let refused = ask(moved).expect_err("too soon");
    assert_eq!(refused.code.as_str(), "gateway.too_soon");
    assert_eq!(refused.retry_class, RetryClass::Retryable);
}

/// The Gateway takes public peers once it is told that the bootstrap ended, so it is told no earlier: not while that
/// cannot be read, nor while the setup goes on.
#[test]
fn the_gateway_is_told_of_the_end_of_the_bootstrap_and_no_earlier() {
    let core = AccessCore::pending("gateway-told-instance");
    // Dropped before the other, which waits for the writer of the file the service holds.
    let sockets = Core::new(LIMITS);
    let bootstrap = core.bootstrap("gateway-told");
    let mut service = service_of(setup(), &core);
    service.names.bootstrap = bootstrap.clone();
    let unit = PeerUnit::parse(UNIT).expect("a unit");
    let mut client = sockets.client_of(unit, Arc::new(service));
    client.greet(UNIT);
    let mut number = 0;
    let mut is_told = || {
        number += 1;
        let id = Id::new_v7(UtcMillis::UNIX_EPOCH, [number; 10]).expect("an id");
        let listeners = GatewayRequest::Listeners {
            setup: Vec::new(),
            certificate: None,
        };
        let request = Request::read(id, listeners).expect("a request that reads");
        client.send(&Message::<_, GatewayReply>::Request(request));
        match client.receive::<Message<GatewayRequest, GatewayReply>>() {
            Message::Response(Response {
                result: Ok(GatewayReply::Listeners(state)),
                ..
            }) => state.bootstrap_complete,
            other => panic!("{other:?}"),
        }
    };
    assert!(!is_told(), "not read yet");
    core.wait(bootstrap.look()).expect("read");
    assert!(!is_told());
    core.wait(bootstrap.end_in_core_db()).expect("ended");
    core.wait(bootstrap.look()).expect("read");
    assert!(is_told());
}

/// What [`kept`] reads, the temporary certificate by its addresses, its time and its bytes.
type Kept = (
    (
        bool,
        Option<(Vec<IpAddr>, Duration, Vec<u8>)>,
        Option<CertificateReport>,
        Option<Watched>,
    ),
    crate::bootstrap::tests::Kept,
    crate::passkeys::access::tests::Kept,
    (Vec<Alert>, bool),
);

/// All that the service of the Gateway can change. A field added to either type does not compile here until it
/// is among what is compared.
fn kept(service: &GatewayService) -> Kept {
    let GatewayService {
        names,
        alerts,
        trail: _,
        clocks: _,
        reader: _,
    } = service;
    let NameSetup {
        bootstrap,
        access,
        setup,
        ..
    } = names;
    let Setup {
        lead_time: _,
        state,
        // That the Gateway is alive, which only its own word for it says.
        life: _,
    } = &**setup;
    let state = state.lock().unwrap_or_else(PoisonError::into_inner);
    let State {
        certificate_installed,
        temporary,
        report,
        watched,
    } = &*state;
    let temporary = temporary.as_ref().map(|temporary| {
        let certificate = temporary.certificate.certificate().to_vec();
        (temporary.addresses.clone(), temporary.issued, certificate)
    });
    let setup = (*certificate_installed, temporary, report.clone(), *watched);
    let alerts = (alerts.raised(), alerts.is_waiting());
    (setup, bootstrap.kept(), access.kept(), alerts)
}

/// Story 7.2, AC4: every GET of the client API, called on the socket of the Gateway, leaves the service of the
/// Gateway as it was. It sees nothing else: a request that wrote to `core.db`, to a file or to another part of
/// the Core would pass. Each request of a session moves its counter, which is what it is for (Story 7.7). The service holds none of these today, and [`kept`] does not compile once it has a field
/// more; whoever adds one extends what is compared.
#[test]
fn no_get_of_the_client_api_changes_anything() {
    let (access, mut page) = AccessCore::with_a_page("gateway-gets");
    // Their list is for nobody else.
    access
        .wait(access.access.make_admin_for_tests(ella()))
        .expect("made");
    let core = Core::new(LIMITS);
    let service = Arc::new(service_of(setup(), &access));
    made(
        service
            .names
            .setup
            .listeners(&[at("10.0.2.23")], Naming::Unnamed, false, reading(0)),
    );
    let unit = PeerUnit::parse(UNIT).expect("a unit");
    let mut client = core.client_of(unit, Arc::clone(&service));
    client.greet(UNIT);
    let before = kept(&service);
    assert!(before.0.1.is_some(), "there is something to change");
    let [id, request_id] = [Id::new_v7(UtcMillis::UNIX_EPOCH, [8; 10]).expect("an id"); 2];
    let gets = ROUTES.iter().filter(|route| route.method == Method::Get);
    let mut called = 0;
    for route in gets {
        let id = route.takes_id.then_some(id);
        let path = id.map_or(route.path.to_owned(), |id| format!("{}/{id}", route.path));
        let signed = route.needs_session.then(|| page.get(&path));
        let ask = if route.of_setup {
            route.ask_in_setup(id, None, None)
        } else if route.by_token {
            route.ask_in_setup(
                id,
                None,
                Some(SessionSecret::from_bytes([7; SESSION_SECRET_LEN])),
            )
        } else if route.at_chosen_name {
            route.ask_at_chosen_name(&InstanceName::new("home.example.org").expect("a name"))
        } else {
            route.ask(id, None, signed)
        };
        let ask = ask.expect("it takes no body");
        let request = Request::read(request_id, ask.request).expect("a request that reads");
        client.send(&Message::<_, GatewayReply>::Request(request));
        let Message::Response(Response { result, .. }) =
            client.receive::<Message<GatewayRequest, GatewayReply>>()
        else {
            panic!("no response to {}", route.path);
        };
        // There is no record with external content yet, no name was chosen, and nobody is a member.
        let is_not_there = (route.takes_id && route.needs_session)
            || route.at_chosen_name
            || route.path.ends_with("/additions");
        match result {
            Err(refused) if is_not_there => {
                // Nor was a page of the audit log given.
                let expected = match route.name {
                    "auditLogBefore" => ApiError::AuditLogPageOver,
                    _ => ApiError::NotFound,
                };
                assert_eq!(refused, expected.to_client_error());
            }
            Err(refused) if route.by_token => {
                // No token waits either.
                assert_eq!(refused, ApiError::SetupSessionEnded.to_client_error());
            }
            result => {
                let reply = result.expect("answered");
                let answer = (route.answer)(&reply, &|_| panic!("the Core reads no HTML"));
                assert!(answer.is_some(), "{}", route.path);
            }
        }
        assert_eq!(kept(&service), before, "{} changed something", route.path);
        called += 1;
    }
    assert!(called > 0);
}

/// Every request of a session, by its form alone.
fn session_requests() -> Vec<SessionRequest> {
    use vilicus_proto::client::{
        DestinationToName, DestinationToRemove, PasskeyAssertion, RetypedGroups, SessionProof,
        StepUp, TypedReference, sample,
    };
    use vilicus_proto::wire::ByteString;
    let bytes = |len| ByteString(vec![1; len]);
    let assertion = || PasskeyAssertion {
        credential_id: bytes(32),
        client_data: bytes(2),
        authenticator_data: bytes(37),
        signature: bytes(70),
        user_handle: bytes(32),
    };
    let (host, port) = ("push.home.arpa".to_owned(), 8443);
    vec![
        SessionRequest::State,
        SessionRequest::SessionId,
        SessionRequest::Changes,
        SessionRequest::ProofChallenge,
        SessionRequest::Prove(SessionProof {
            token: bytes(24),
            assertion: assertion(),
        }),
        SessionRequest::StepUp(StepUp {
            request_id: bytes(16),
            request_hash: bytes(32),
            assertion: assertion(),
        }),
        SessionRequest::BeginBackupSecret,
        SessionRequest::ReplaceRecoveryCode,
        SessionRequest::BeginMemberPasskey,
        SessionRequest::ConfirmBackupSecret(RetypedGroups { groups: Vec::new() }),
        SessionRequest::TestDestination(sample::push_destination()),
        SessionRequest::TestDestinationAgain,
        SessionRequest::ConfirmDestination(TypedReference {
            reference: "AAAA".to_owned(),
        }),
        SessionRequest::BeginEnrollment(sample::new_member()),
        SessionRequest::OpenEnrollment(sample::made_passkey()),
        SessionRequest::SetPassphrase(sample::new_passphrase()),
        SessionRequest::Profile,
        SessionRequest::SetLanguage(sample::chosen_language()),
        SessionRequest::BeginPasskey,
        SessionRequest::AddPasskey(sample::passkey_to_add()),
        SessionRequest::RemovePasskey(sample::passkey_to_remove()),
        SessionRequest::ChangePassphrase(sample::passphrase_change()),
        SessionRequest::ConfirmNewRecoverySecret(sample::retyped_groups()),
        SessionRequest::BeginRecoverySecret,
        SessionRequest::ConfirmRecoverySecret(sample::retyped_groups()),
        SessionRequest::TestMemberDestination(sample::push_destination()),
        SessionRequest::FinishEnrollment(sample::typed_reference()),
        SessionRequest::Unlock(sample::unlock_request()),
        SessionRequest::Lock(LockScope::OwnData),
        SessionRequest::KillSwitch,
        SessionRequest::TriggerKillSwitch(KillSwitchScope::Everything),
        SessionRequest::Resume(sample::kill_switch_to_lift()),
        SessionRequest::PrivateDestinations,
        SessionRequest::Members,
        SessionRequest::Devices,
        SessionRequest::RemoveDevice(sample::device_to_remove()),
        SessionRequest::NameDestination(DestinationToName {
            host: host.clone(),
            port,
            range: "10.0.0.0/24".to_owned(),
        }),
        SessionRequest::RemoveDestination(DestinationToRemove { host, port }),
        SessionRequest::AuditLog(None),
        SessionRequest::AuditLog(Some(ella())),
        SessionRequest::ExternalContent(ella()),
        SessionRequest::Logout(LogoutScope::ThisSession),
    ]
}

/// Story 8.5, AC4: an administrator who came back is told who they are and what comes next, and nothing else, whatever
/// they ask: no request of a session shows them a record, a member or a setting before root checked them.
#[test]
fn an_administrator_who_came_back_reads_nothing_of_the_household() {
    let label = "gateway-came-back";
    let (access, secret, _) =
        crate::passkeys::access::tests::recovery::unchecked_administrator(label);
    let service = service_of(setup(), &access);
    let not_there = Err(ApiError::NotFound.to_client_error());
    let mut of_the_session = Vec::new();
    for request in session_requests() {
        let by = access.access.admitted_for_tests(&secret).expect("let in");
        let call = Some(CallId::from(ella()));
        let answer = access.wait(service.in_session(by, request.clone(), call));
        match answer {
            Ok(GatewayReply::Session(state)) => {
                assert_eq!(state.member, ella());
                assert!(state.setup.is_some());
                of_the_session.push("state");
            }
            Ok(GatewayReply::SessionId(_)) => of_the_session.push("id"),
            Ok(GatewayReply::StreamOpened(opened)) => {
                assert!(opened.first.records.is_empty());
                of_the_session.push("changes");
            }
            Ok(GatewayReply::ProofChallenge(_)) => of_the_session.push("proof"),
            Ok(GatewayReply::LoggedOut(_)) => of_the_session.push("logout"),
            // Of whoever has no data it locks nothing.
            Ok(GatewayReply::Locked(_)) => of_the_session.push("lock"),
            // Nor does it show anything, and it takes access away alone.
            Ok(GatewayReply::KillSwitchTriggered(_)) => of_the_session.push("kill switch"),
            // It is looked at, and is no proof.
            Err(_) if matches!(request, SessionRequest::Prove(_)) => of_the_session.push("prove"),
            answer => assert_eq!(answer, not_there, "{request:?}"),
        }
    }
    assert_eq!(
        of_the_session,
        [
            "state",
            "id",
            "changes",
            "proof",
            "prove",
            "lock",
            "kill switch",
            "logout"
        ]
    );
}

/// Story 7.2, AC3: what the Core answers a request it did not serve is declared in the client API.
#[test]
fn a_request_that_is_not_served_is_told_with_a_declared_error() {
    for refused in crate::sockets::not_served_errors() {
        let declared = ApiError::of_core(&refused, true);
        assert_eq!(declared.to_client_error(), refused);
    }
}

/// What a client asked goes on when the Gateway leaves, so that nothing is done without its entry.
#[test]
fn what_was_asked_goes_on_when_the_gateway_leaves() {
    let runtime = crate::sockets::tests::runtime();
    let access = AccessCore::unnamed("gateway-gone");
    let service = service_of(setup(), &access);
    let (release, held) = tokio::sync::oneshot::channel::<()>();
    let (done, is_done) = std::sync::mpsc::channel();
    runtime.block_on(async {
        let mut asked = Box::pin(service.to_its_end(async move {
            let _ = held.await;
            done.send(()).expect("awaited");
            Ok(())
        }));
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(asked.as_mut().poll(&mut context).is_pending());
        drop(asked);
    });
    release.send(()).expect("it still waits");
    is_done
        .recv_timeout(crate::audit::tests::LONG)
        .expect("ended");
}

/// A name that cannot be read is not told as none: the instance would answer for its address alone.
#[test]
fn a_name_that_cannot_be_read_is_not_told_as_none() {
    crate::keys::tests::key_memory();
    let access = AccessCore::unnamed("gateway-unread");
    let core = Core::new(LIMITS);
    let mut service = service_of(setup(), &access);
    service.names.access = access.without_core_db();
    let unit = PeerUnit::parse(UNIT).expect("a unit");
    let mut client = core.client_of(unit, Arc::new(service));
    client.greet(UNIT);
    let id = Id::new_v7(UtcMillis::UNIX_EPOCH, [7; 10]).expect("an id");
    let listeners = GatewayRequest::Listeners {
        setup: Vec::new(),
        certificate: None,
    };
    let request = Request::read(id, listeners).expect("a request that reads");
    client.send(&Message::<_, GatewayReply>::Request(request));
    let Message::Response(Response { result, .. }) =
        client.receive::<Message<GatewayRequest, GatewayReply>>()
    else {
        panic!("no response");
    };
    let Ok(GatewayReply::Listeners(state)) = result else {
        panic!("{result:?}");
    };
    assert_eq!(state.naming, Naming::Unread);
}

/// `vilicus status` shows where the page is and the fingerprint of the certificate that the Gateway has.
#[test]
fn the_page_is_that_of_the_certificate() {
    let setup = setup();
    assert_eq!(setup.page(), None);
    let listeners = [at("127.0.0.1"), at("10.0.2.17")];
    let certificate = made(setup.listeners(&listeners, Naming::Unnamed, false, reading(0)));
    let page = setup.page().expect("a page");
    assert_eq!(page.places, [at("10.0.2.17"), at("127.0.0.1")]);
    let digest = vilicus_crypto::sha256(&certificate.certificate);
    assert_eq!(page.fingerprint, Fingerprint(digest));
    setup.certificate_installed();
    assert_eq!(setup.page(), None);
}

/// D186: an instance that has its name has no setup page at the address, whatever was read of it so far.
#[test]
fn a_named_instance_gets_no_temporary_certificate() {
    let setup = setup();
    let name = InstanceName::new("home.example.org").expect("a name");
    let of = |naming| {
        let state = setup.listeners(&[at("10.0.2.17")], naming, false, reading(0));
        state.expect("answered").temporary.is_some()
    };
    assert!(!of(Naming::Named(name)));
    assert!(of(Naming::Unnamed));
}

/// AC4 of Story 8.3: the end of the instance certificate is to be told from the lead time on, once for each certificate,
/// also when it is over already. What the Gateway has for another name, or behind a proxy, is no end of it.
#[test]
fn the_end_of_the_instance_certificate_is_told_once_it_is_near() {
    const DAY: u64 = 24 * 60 * 60;
    let name = InstanceName::new("home.example.org").expect("a name");
    let setup = Setup::telling(Duration::from_secs(14 * DAY));
    let ends = reading(30 * DAY).wall;
    let say = |ends| {
        setup.say(CertificateReport {
            name: name.clone(),
            finding: CertificateFinding::BehindProxy,
            ends,
        });
    };
    let near = |seconds| {
        let seen = setup.watch(&name, reading(seconds).wall, |_| false);
        seen.filter(|seen| seen.is_to_tell).map(|seen| seen.ends)
    };
    assert_eq!(near(0), None);
    say(None);
    assert_eq!(near(40 * DAY), None);
    say(Some(ends));
    assert_eq!(near(16 * DAY - 1), None);
    let other = InstanceName::new("other.example.org").expect("a name");
    assert_eq!(setup.watch(&other, reading(16 * DAY).wall, |_| false), None);
    assert_eq!(near(16 * DAY), Some(ends));
    say(Some(ends));
    assert_eq!(near(17 * DAY), None);
    // A renewed one, whose end is far, and which then comes near without another start of the Core.
    let renewed = reading(120 * DAY).wall;
    say(Some(renewed));
    assert_eq!(near(30 * DAY), None);
    assert_eq!(near(121 * DAY), Some(renewed));
    // A clock that was wrong and is right again tells it no second time.
    assert_eq!(near(0), None);
    assert_eq!(near(121 * DAY), None);
}

/// Story 11.1: a Gateway is alive for a while after each word that it is, with what it said last of its certificate, and
/// silent before the first one and after that while. A Core without a socket for it hears nothing.
#[test]
fn a_gateway_that_says_nothing_is_silent() {
    const DAY: u64 = 24 * 60 * 60;
    let setup = Setup::telling(Duration::from_secs(14 * DAY));
    let start = Instant::now();
    let at = |seconds| reading(seconds).wall;
    assert_eq!(setup.health(start, at(0)), GatewayHealth::Silent);
    setup.heard(None, start);
    let alive = GatewayHealth::Alive { certificate: None };
    assert_eq!(setup.health(start, at(0)), alive);
    let last = start + SILENT_AFTER - Duration::from_millis(1);
    assert_eq!(setup.health(last, at(0)), alive);
    let later = start + SILENT_AFTER;
    assert_eq!(setup.health(later, at(0)), GatewayHealth::Silent);

    let ends = Some(at(30 * DAY));
    let report = CertificateReport {
        name: InstanceName::new("home.example.org").expect("a name"),
        finding: CertificateFinding::Expired,
        ends,
    };
    setup.heard(Some(report), later);
    let told = |is_near| GatewayHealth::Alive {
        certificate: Some(CertificateHealth {
            finding: CertificateFinding::Expired,
            ends,
            is_near,
        }),
    };
    assert_eq!(setup.health(later, at(16 * DAY - 1)), told(false));
    assert_eq!(setup.health(later, at(16 * DAY)), told(true));
    // The setup that begins again says nothing of the Gateway.
    setup.begin_again();
    assert_eq!(setup.health(later, at(0)), told(false));

    setup.has_socket(false);
    assert_eq!(setup.health(later, at(0)), GatewayHealth::NoSocket);
    setup.has_socket(true);
    assert_eq!(setup.health(later, at(0)), told(false));
}

/// What an earlier Core has told is not told again, until another certificate was there: the end of the alert may not be
/// in `core.db` yet as the former certificate comes back.
#[test]
fn what_is_stored_counts_for_the_first_certificate_alone() {
    let name = InstanceName::new("home.example.org").expect("a name");
    let setup = Setup::telling(Duration::from_secs(100));
    let is_to_tell = |ends| {
        setup.say(CertificateReport {
            name: name.clone(),
            finding: CertificateFinding::BehindProxy,
            ends: Some(reading(ends).wall),
        });
        let seen = setup.watch(&name, reading(0).wall, |_| true);
        seen.expect("it has an end").is_to_tell
    };
    assert!(!is_to_tell(50));
    assert!(!is_to_tell(5000));
    assert!(is_to_tell(50));
}
