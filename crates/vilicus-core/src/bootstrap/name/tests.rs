//! Story 8.3: the instance gets its name by a browser that reached it so (AC2, AC3, AC7, AC12), the setup page at the
//! address ends then and stays ended (AC6, AC9), and root has a way back.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use vilicus_proto::admin::TokenStatus;
use vilicus_proto::audit::AuditOutcome;
use vilicus_proto::client::{CertificateFinding, ReadyCertificate};
use vilicus_proto::gateway::{CertificateReport, ListenerAddress};
use vilicus_types::{
    CertificateSource, Principal, SESSION_IDLE, SESSION_LIFETIME, Tier, UtcMillis,
};

use super::*;
use crate::alert::of_certificate;
use crate::audit::Trail;
use crate::audit::tests::Mode;
use crate::audit::view::{Reader, Times};
use crate::bootstrap::TOKEN_COMMAND;
use crate::bootstrap::tests::{Host, MOMENT, is_there as has_file};
use crate::execution::BlockingPool;
use crate::gateway::GatewayService;
use crate::record::tests::noon;
use crate::sockets::tests::until;

const NAMED: &str = "home.example.org";
const OTHER: &str = "vilicus.home.arpa";

/// That of `bootstrap`, whose entries `trail` records.
pub(crate) fn over(bootstrap: Bootstrap, trail: &Trail) -> NameSetup {
    let (core_db, clocks) = (&bootstrap.0.core_db, &bootstrap.0.clocks);
    let access = Access::new(
        Arc::clone(core_db),
        trail.clone(),
        Arc::default(),
        Arc::clone(clocks),
        BlockingPool::for_tests(),
    );
    NameSetup::new(bootstrap, access, Arc::default())
}

fn name(text: &str) -> InstanceName {
    InstanceName::new(text).expect("a name")
}

fn ready() -> CertificateFinding {
    CertificateFinding::Ready(ReadyCertificate {
        valid_until: noon(),
        has_own_authority: false,
    })
}

fn named(text: &str) -> SetupState {
    SetupState::Named(SetupName {
        name: text.to_owned(),
        is_swap_accepted: None,
    })
}

impl Host {
    fn choose_from(
        &self,
        secret: &SessionSecret,
        text: &str,
        certificate_source: CertificateSource,
    ) -> Result<SetupState, ApiError> {
        let said = NewName {
            name: text.to_owned(),
            certificate_source,
        };
        self.wait(self.names().choose(secret, &said))
    }

    fn choose(&self, secret: &SessionSecret, text: &str) -> Result<SetupState, ApiError> {
        self.choose_from(secret, text, CertificateSource::Files)
    }

    /// The Gateway says that it has `finding` for the name `text`, and is told the chosen name.
    fn report(&self, text: &str, finding: CertificateFinding) -> Option<InstanceName> {
        let report = CertificateReport {
            name: name(text),
            finding,
            ends: None,
        };
        self.names().setup.say(report);
        self.wait(self.names().chosen())
    }

    /// What the Gateway is told for a browser that reached it under the chosen name.
    fn mark(&self) -> Result<Vec<u8>, ApiError> {
        match self.wait(self.names().chosen()) {
            Some(name) => self.mark_at(name.as_str()),
            None => self.mark_at(NAMED),
        }
    }

    fn mark_at(&self, text: &str) -> Result<Vec<u8>, ApiError> {
        let told = self.wait(self.names().mark(&name(text)));
        told.map(|told| told.mark.0)
    }

    fn confirm(
        &self,
        secret: &SessionSecret,
        text: &str,
        mark: &[u8],
    ) -> Result<SetupState, ApiError> {
        let reached = ReachedName {
            name: text.to_owned(),
            mark: ByteString(mark.to_vec()),
        };
        self.wait(self.names().confirm(secret, &reached))
    }

    fn state(&self, secret: &SessionSecret) -> Result<SetupState, ApiError> {
        self.wait(self.names().state(Some(secret)))
    }

    fn opened(&self) -> SessionSecret {
        self.open(&self.renew()).expect("opened")
    }

    /// Goes through all of it, to an instance that has its name.
    fn name_it(&self) -> SessionSecret {
        let secret = self.opened();
        self.choose(&secret, NAMED).expect("chosen");
        self.report(NAMED, ready());
        let mark = self.mark().expect("told");
        self.confirm(&secret, NAMED, &mark).expect("named");
        secret
    }

    /// Whether the setup page at the address has a certificate, so whether the Gateway serves it.
    fn has_the_page_at_the_address(&self) -> bool {
        crate::keys::tests::key_memory();
        let at = ListenerAddress {
            address: [10, 0, 2, 17].into(),
            port: 8444,
        };
        self.names().setup.is_served_at(at)
    }

    /// How many entries of a name `core.db` has that the audit log is not known to have.
    fn owed_names(&self) -> usize {
        let core_db = self.names().bootstrap.0.core_db.get().expect("open");
        let (owed, _) = self.wait(core_db.owed_entries()).expect("read");
        let is_name = |owed: &&OwedEntry| owed.entry().action == NAME;
        owed.iter().filter(is_name).count()
    }

    /// Has root begin the setup again, with an entry of a name.
    fn begin_again(&self) -> Result<(), NoToken> {
        let owed = self
            .wait(self.bootstrap().entry(NAME, &name(OTHER)))
            .expect("made");
        self.wait(self.names().restart(owed))
    }
}

/// AC1, AC2, AC3, AC9: the name is chosen, the Gateway has its certificate, a browser reaches it so, and the instance
/// has it.
#[test]
fn an_instance_has_its_name_once_a_browser_reached_it_so() {
    let host = Host::new("name-whole");
    let owed = host.owed();
    let code = SetupCode { code: host.token() };
    let opened = host.wait(host.names().open(&code)).expect("opened");
    assert_eq!(opened.state, SetupState::NameNeeded);
    let secret = opened.secret;
    assert_eq!(host.state(&secret), Ok(SetupState::NameNeeded));
    assert_eq!(host.wait(host.names().chosen()), None);
    assert_eq!(host.mark(), Err(ApiError::NotFound), "nothing is chosen");
    assert!(host.has_the_page_at_the_address());

    let chosen = |certificate, can_be_checked| {
        Ok(SetupState::NameChosen(ChosenName {
            name: NAMED.to_owned(),
            certificate_source: CertificateSource::Files,
            certificate,
            can_be_checked,
        }))
    };
    assert_eq!(host.choose(&secret, NAMED), chosen(None, false));
    assert_eq!(host.wait(host.names().access.instance_name()), Ok(None));
    let missing = CertificateFinding::Missing;
    assert_eq!(host.report(NAMED, missing.clone()), Some(name(NAMED)));
    assert_eq!(host.state(&secret), chosen(Some(missing), false));
    host.report(NAMED, ready());
    assert_eq!(host.state(&secret), chosen(Some(ready()), true));

    let mark = host.mark().expect("told");
    assert_eq!(host.confirm(&secret, NAMED, &mark), Ok(named(NAMED)));
    assert_eq!(host.state(&secret), Ok(named(NAMED)));
    let of_instance = host.wait(host.names().access.instance_name());
    assert_eq!(of_instance, Ok(Some(name(NAMED))));
    assert!(!host.has_the_page_at_the_address());
    let file = host.paths.data.join(SETUP_ENDED_FILE);
    let made = file.metadata().expect("made");
    assert_eq!((made.len(), made.permissions().mode() & 0o777), (0, 0o600));
    // It is one for passkeys now, and for no mark.
    assert_eq!(host.wait(host.names().chosen()), None);
    assert_eq!(host.mark(), Err(ApiError::NotFound));
    assert!(!host.is_closed(), "it has no administrator yet");

    let entries = host.writer.wait_for(3);
    let told: Vec<_> = entries.iter().map(|entry| entry.action.as_str()).collect();
    assert_eq!(told, ["bootstrap.open", "bootstrap.name", "instance.name"]);
    for entry in &entries {
        assert_eq!((entry.principal, entry.member), (Principal::Member, None));
        assert_eq!(entry.tier, Tier::HumanOnly);
        assert_eq!(entry.outcome, AuditOutcome::Done);
    }
    assert_eq!(host.owed(), owed);
}

/// Behind a proxy there is no certificate here. What the Gateway has is what was chosen, or nothing is checked.
#[test]
fn the_gateway_has_what_was_chosen() {
    let host = Host::new("name-source");
    let secret = host.opened();
    for (source, finding, is_reached) in [
        (
            CertificateSource::Files,
            CertificateFinding::BehindProxy,
            false,
        ),
        (CertificateSource::Proxy, ready(), false),
        (CertificateSource::Files, CertificateFinding::Expired, false),
        (
            CertificateSource::Proxy,
            CertificateFinding::BehindProxy,
            true,
        ),
    ] {
        host.choose_from(&secret, NAMED, source).expect("chosen");
        host.report(NAMED, finding);
        let mark = host.mark().expect("told");
        let expected = if is_reached {
            Ok(named(NAMED))
        } else {
            Err(ApiError::SetupNameNotReached)
        };
        assert_eq!(host.confirm(&secret, NAMED, &mark), expected, "{source:?}");
    }
}

/// AC7: an address and what is no whole name are refused, each with why, and nothing is stored of it. Nothing is
/// corrected: a name is what a header is made of.
/// Story 11.4, AC4: whoever has the setup is told what root acknowledged of the swap, and nobody else is.
#[test]
fn the_setup_tells_of_swap_that_was_accepted() {
    let host = Host::new("name-swap");
    let secret = host.name_it();
    let mut names = host.names().clone();
    names.swap_accepted = host.paths.data.join("swap-accepted");
    assert_eq!(host.wait(names.state(Some(&secret))), Ok(named(NAMED)));
    std::fs::write(&names.swap_accepted, "").expect("written");
    let told = SetupState::Named(SetupName {
        name: NAMED.to_owned(),
        is_swap_accepted: Some(true),
    });
    assert_eq!(host.wait(names.state(Some(&secret))), Ok(told));
    assert_eq!(host.wait(names.state(None)), Ok(SetupState::CodeNeeded));
}

#[test]
fn an_address_is_no_name() {
    let host = Host::new("name-refused");
    let secret = host.opened();
    for address in ["192.0.2.10", "[2001:db8::10]", "2001:db8::10"] {
        let refused = host.choose(&secret, address);
        assert_eq!(refused, Err(ApiError::SetupNameIsAddress), "{address}");
    }
    for text in [
        "",
        "home",
        "localhost",
        "Home.example.org",
        "home.example.org.",
        "home.example.org; script-src *",
        "home.example.org\r\nX: y",
    ] {
        let refused = host.choose(&secret, text);
        assert_eq!(refused, Err(ApiError::SetupNameRefused), "{text:?}");
    }
    assert_eq!(host.state(&secret), Ok(SetupState::NameNeeded));
}

/// AC2: what shows that the name was reached is of this setup and of the name chosen last, and is good once.
#[test]
fn a_mark_is_of_one_session_and_one_choice_and_good_once() {
    let not_reached = Err(ApiError::SetupNameNotReached);
    let host = Host::new("name-mark");
    let secret = host.opened();
    host.choose(&secret, NAMED).expect("chosen");
    host.report(NAMED, ready());

    // A guess spends the one that was told.
    let told = host.mark().expect("told");
    assert_eq!(host.mark(), Ok(told.clone()), "to read it changes nothing");
    assert_eq!(host.confirm(&secret, NAMED, &[0; 32]), not_reached);
    assert_eq!(host.confirm(&secret, NAMED, &told), not_reached);

    // It was told for another name.
    let told = host.mark().expect("told");
    host.choose(&secret, OTHER).expect("chosen");
    host.report(OTHER, ready());
    assert_eq!(host.confirm(&secret, OTHER, &told), not_reached);
    // A Gateway that has the name before still is told nothing for it.
    assert_eq!(host.mark_at(NAMED), Err(ApiError::NotFound));
    let told = host.mark().expect("told");
    assert_eq!(host.confirm(&secret, NAMED, &told), not_reached);

    // What was chosen from another source is another choice, and the same one again is none.
    let told = host.mark().expect("told");
    host.choose(&secret, OTHER).expect("the same");
    assert_eq!(host.mark(), Ok(told));

    // It was told to the browser before.
    let told = host.mark().expect("told");
    let next = host.opened();
    let ended = Err(ApiError::SetupSessionEnded);
    assert_eq!(host.confirm(&secret, OTHER, &told), ended);
    assert_eq!(host.confirm(&next, OTHER, &told), not_reached);
    let told = host.mark().expect("told");
    assert_eq!(host.confirm(&next, OTHER, &told), Ok(named(OTHER)));
}

/// The answer may be lost on the way: the same again is answered the same, and changes nothing.
#[test]
fn a_named_instance_keeps_its_name() {
    let host = Host::new("name-again");
    let secret = host.name_it();
    assert_eq!(host.confirm(&secret, NAMED, &[]), Ok(named(NAMED)));
    let not_reached = Err(ApiError::SetupNameNotReached);
    assert_eq!(host.confirm(&secret, OTHER, &[]), not_reached);
    let owed = host.owed();
    let entries = host.writer.wait_for(3).len();
    assert_eq!(host.choose(&secret, OTHER), Ok(named(NAMED)));
    let choice = host.wait(host.names().choice()).expect("read");
    assert_eq!(choice.map(|choice| choice.name), Some(name(NAMED)));
    assert_eq!(
        (host.owed(), host.writer.wait_for(3).len()),
        (owed, entries)
    );
    // A browser at the name, with a code of its own.
    let code = SetupCode { code: host.renew() };
    let opened = host.wait(host.names().open(&code)).expect("opened");
    assert_eq!(opened.state, named(NAMED));
}

/// AC2: what the Gateway has for one name shows nothing of another, and neither does a mark: the name that is confirmed
/// is the one that was chosen, for which the Gateway has a certificate.
#[test]
fn a_name_is_confirmed_by_what_there_is_for_it_alone() {
    let not_reached = Err(ApiError::SetupNameNotReached);
    let host = Host::new("name-crossed");
    let secret = host.opened();
    for (chosen, confirmed) in [(OTHER, OTHER), (OTHER, NAMED), (NAMED, OTHER)] {
        host.choose(&secret, chosen).expect("chosen");
        host.report(NAMED, ready());
        let mark = host.mark().expect("told");
        let answer = host.confirm(&secret, confirmed, &mark);
        assert_eq!(
            answer, not_reached,
            "{chosen} chosen, {confirmed} confirmed"
        );
    }
    assert_eq!(host.wait(host.names().access.instance_name()), Ok(None));
}

/// D186, point 8: the entry of a step is stored with it, so `core.db` has it while the audit writer did not take it yet.
#[test]
fn a_step_is_stored_with_its_entry() {
    let host = Host::new("name-entry");
    let secret = host.opened();
    host.choose(&secret, NAMED).expect("chosen");
    host.report(NAMED, ready());
    let mark = host.mark().expect("told");
    assert_eq!(host.owed_names(), 0);
    // It answers that there is room, and is slow to take an entry.
    host.writer.set(Mode::Slow(Duration::from_secs(60)));
    let names = host.names().clone();
    let step = host.runtime.spawn(async move {
        let (name, mark) = (NAMED.to_owned(), ByteString(mark));
        names.confirm(&secret, &ReachedName { name, mark }).await
    });
    until(|| host.owed_names() == 1);
    let of_instance = host.wait(host.names().access.instance_name());
    assert_eq!(of_instance, Ok(Some(name(NAMED))));
    step.abort();

    // That of a new beginning is recorded by who asked for it, afterwards.
    let host = Host::new("name-entry-of-root");
    host.name_it();
    assert_eq!(host.owed_names(), 0);
    host.begin_again().expect("begun again");
    assert_eq!(host.owed_names(), 1);
}

/// AC4: once the instance has its first administrator, the instance admin and every adult have one alert of a
/// certificate that ends soon, whatever starts again and however often the Gateway says it. One that ends later ends it.
#[test]
fn a_certificate_that_ends_soon_has_one_alert() {
    const DAY: Duration = Duration::from_secs(24 * 60 * 60);
    let mut host = Host::new("name-certificate-ends");
    let service = |host: &Host| {
        let names = NameSetup {
            setup: Arc::new(Setup::telling(DAY * 14)),
            ..host.names().clone()
        };
        let trail = names.bootstrap.0.trail.clone();
        let (alerts, clocks) = (Arc::clone(host.alerts()), Arc::clone(&host.clocks));
        // Nobody reads the audit log.
        let reader = Reader::new("nowhere".into(), Times::CORE).expect("started");
        GatewayService::new(names, alerts, trail, clocks, reader)
    };
    // Each alert: when the certificate ends, how often it was raised, and whether it is over.
    let queue = |host: &Host| {
        until(|| !host.alerts().is_waiting());
        let core_db = host.bootstrap().core_db().expect("open");
        let stored = host.wait(core_db.alerts()).expect("read").into_iter();
        let told = stored.map(|one| (one.alert, one.times, one.over_at.is_some()));
        told.collect::<Vec<_>>()
    };
    let both = |ends, times, is_over| of_certificate(ends).map(|alert| (alert, times, is_over));
    let after = |days: u32| {
        let millis = i64::try_from((DAY * days).as_millis()).expect("small");
        UtcMillis::from_millis(noon().as_millis() + millis).expect("in range")
    };
    let (soon, later) = (after(10), after(90));
    let named = name(NAMED);

    host.name_it();
    let gateway = service(&host);
    host.wait(gateway.hears(&named, Some(soon)));
    assert_eq!(queue(&host), [], "nobody could have it yet");
    host.end();
    host.wait(gateway.hears(&named, None));
    assert_eq!(queue(&host), [], "a proxy's is the operator's");
    host.wait(gateway.hears(&named, Some(soon)));
    let told = both(soon, 1, false);
    assert_eq!(queue(&host), told);
    host.clocks.pass(DAY);
    host.wait(gateway.hears(&named, Some(soon)));
    assert_eq!(queue(&host), told, "a day later");
    drop(gateway);
    host.restart(|_| {});
    // It is over by now.
    host.clocks.pass(DAY * 10);
    let gateway = service(&host);
    host.wait(gateway.hears(&named, Some(soon)));
    assert_eq!(queue(&host), told, "after a start of the Core");

    drop(gateway);
    host.restart(|_| {});
    let gateway = service(&host);
    host.wait(gateway.hears(&named, Some(later)));
    let ended = both(soon, 1, true);
    assert_eq!(queue(&host), ended, "renewed while the Core was away");
    drop(gateway);
    host.restart(|_| {});
    let gateway = service(&host);
    // The former one again, by mistake: it is told anew, since it was over.
    host.wait(gateway.hears(&named, Some(soon)));
    assert_eq!(queue(&host), both(soon, 2, false));
    host.wait(gateway.hears(&named, Some(later)));
    assert_eq!(queue(&host), both(soon, 2, true), "renewed while it runs");
}

/// AC12: a step gives the session its time again, to look gives none, and no step goes past its whole time.
#[test]
fn a_step_prolongs_the_setup_and_a_look_does_not() {
    let host = Host::new("name-time");
    let secret = host.opened();
    let half = SESSION_IDLE / 2;
    host.clocks.pass(half);
    host.choose(&secret, NAMED).expect("chosen");
    host.clocks.pass(half);
    host.state(&secret).expect("read");
    host.clocks.pass(half - MOMENT);
    assert!(host.has_the_setup(&secret));
    host.clocks.pass(MOMENT * 2);
    assert_eq!(host.state(&secret), Ok(SetupState::CodeNeeded));
    let ended = Err(ApiError::SetupSessionEnded);
    assert_eq!(host.choose(&secret, OTHER), ended);

    let secret = host.opened();
    let mut passed = Duration::ZERO;
    while passed + half < SESSION_LIFETIME {
        host.clocks.pass(half);
        passed += half;
        host.choose(&secret, NAMED).expect("it goes on");
    }
    host.clocks.pass(SESSION_LIFETIME - passed);
    assert_eq!(host.choose(&secret, NAMED), ended);
}

/// Root takes the setup back while a step is on its way: the step is refused, and nothing is stored of it.
#[test]
fn a_step_of_a_setup_that_was_taken_back_stores_nothing() {
    for is_confirmed in [false, true] {
        let host = Host::new(&format!("name-taken-{is_confirmed}"));
        let secret = host.opened();
        host.choose(&secret, NAMED).expect("chosen");
        host.report(NAMED, ready());
        let mark = host.mark().expect("told");
        let owed = host.owed();
        let core_db = host.names().bootstrap.0.core_db.get().expect("open");
        // The step finds at its beginning that its browser has the setup, and waits for its job.
        let before_the_look = core_db.hold();
        let names = host.names().clone();
        let step = host.runtime.spawn(async move {
            if is_confirmed {
                let (name, mark) = (NAMED.to_owned(), ByteString(mark));
                names.confirm(&secret, &ReachedName { name, mark }).await
            } else {
                let said = NewName {
                    name: OTHER.to_owned(),
                    certificate_source: CertificateSource::Files,
                };
                names.choose(&secret, &said).await
            }
        });
        until(|| core_db.queued_jobs() > 0);
        let before_the_job = std::thread::scope(|scope| {
            let held = scope.spawn(|| core_db.hold());
            until(|| core_db.queued_jobs() > 1);
            drop(before_the_look);
            held.join().expect("held")
        });
        until(|| core_db.queued_jobs() > 0);
        host.bootstrap().take_back().expect("taken");
        drop(before_the_job);
        let ended = host.wait(step).expect("ran");
        assert_eq!(ended, Err(ApiError::SetupSessionEnded));
        assert_eq!(host.wait(host.names().chosen()), Some(name(NAMED)));
        assert_eq!(host.owed(), owed);
    }
}

/// Without a record no step is done.
#[test]
fn no_step_is_done_without_a_record() {
    let mut host = Host::new("name-unrecorded");
    host.wait_no_longer();
    let secret = host.opened();
    host.choose(&secret, NAMED).expect("chosen");
    host.report(NAMED, ready());
    host.writer.set(Mode::Leaves);
    let not_recorded = Err(ApiError::NotRecorded);
    assert_eq!(host.choose(&secret, OTHER), not_recorded);
    let mark = host.mark().expect("told");
    assert_eq!(host.confirm(&secret, NAMED, &mark), not_recorded);
    assert_eq!(host.wait(host.names().access.instance_name()), Ok(None));
    host.writer.set(Mode::Records);
    let mark = host.mark().expect("told");
    assert_eq!(host.confirm(&secret, NAMED, &mark), Ok(named(NAMED)));
}

/// AC9: the page at the address stays closed after a restart, and before `core.db` is open; what says so is made again.
/// A choice alone survives as well, and closes nothing.
#[test]
fn a_restart_leaves_the_setup_where_it_was() {
    let mut host = Host::new("name-restart");
    let secret = host.opened();
    host.choose(&secret, NAMED).expect("chosen");
    host.restart(|paths| assert!(!has_file(paths, SETUP_ENDED_FILE)));
    assert!(host.has_the_page_at_the_address());
    assert_eq!(host.wait(host.names().chosen()), Some(name(NAMED)));

    host.name_it();
    host.restart(|paths| {
        fs::remove_file(paths.data.join(SETUP_ENDED_FILE)).expect("removed");
    });
    assert!(has_file(&host.paths, SETUP_ENDED_FILE), "made again");
    assert!(!host.has_the_page_at_the_address());

    // Before anything is read of core.db.
    let unread = crate::bootstrap::Bootstrap::new(
        Arc::default(),
        host.bootstrap().0.trail.clone(),
        host.paths.data.clone(),
        Arc::clone(&host.bootstrap().0.clocks),
    );
    let trail = unread.0.trail.clone();
    let setup = over(unread, &trail).setup;
    assert!(!setup.is_served_at(ListenerAddress {
        address: [10, 0, 2, 17].into(),
        port: 8444,
    }));
}

/// AC9: the end of the bootstrap closes the page at the address too, of an instance that got its name in another way.
#[test]
fn the_end_of_the_bootstrap_closes_the_page_at_the_address() {
    let mut host = Host::new("name-bootstrap-ended");
    host.end_unseen();
    host.restart(|paths| assert!(!has_file(paths, SETUP_ENDED_FILE)));
    assert!(has_file(&host.paths, SETUP_ENDED_FILE));
    assert!(!host.has_the_page_at_the_address());
}

/// D186: a name keeps an instance from having a code by itself, which its log would have and which anybody who reaches
/// the name could try. Root makes one, and the setup begun again has its own as before.
#[test]
fn an_instance_with_a_name_has_a_code_only_once_root_makes_one() {
    let mut host = Host::new("name-no-code");
    host.name_it();
    host.restart(|_| {});
    assert_eq!(host.bootstrap().status(), Ok(Some(TokenStatus::None)));
    let lines = crate::log::captured::lines().concat();
    assert!(lines.contains(TOKEN_COMMAND), "{lines}");
    host.opened();
    host.begin_again().expect("begun again");
    host.restart(|_| {});
    host.token();
}

/// The way back: before the first administrator is there, root has the setup begin again, and the instance forgets its
/// name. So it does when `core.db` was put back from before the name, which the log says at the start.
#[test]
fn root_has_the_setup_begin_again() {
    let mut host = Host::new("name-back");
    let secret = host.name_it();
    host.begin_again().expect("begun again");
    assert_eq!(host.wait(host.names().access.instance_name()), Ok(None));
    assert_eq!(host.wait(host.names().chosen()), None);
    assert!(!has_file(&host.paths, SETUP_ENDED_FILE));
    assert_eq!(host.state(&secret), Ok(SetupState::CodeNeeded));
    assert!(host.has_the_page_at_the_address());
    host.restart(|_| {});
    assert!(host.has_the_page_at_the_address());
    let secret = host.opened();
    assert_eq!(host.choose(&secret, OTHER).map(drop), Ok(()));

    host.restart(|paths| fs::write(paths.data.join(SETUP_ENDED_FILE), b"").expect("written"));
    assert!(!host.has_the_page_at_the_address(), "it stays closed");
    let lines = crate::log::captured::lines().concat();
    assert!(lines.contains(RESTART_COMMAND), "{lines}");
    host.begin_again().expect("begun again");
    assert!(host.has_the_page_at_the_address());
}

/// Once the instance has its first administrator its name is bound to a passkey, and nothing takes it back here.
#[test]
fn the_setup_of_an_instance_with_an_administrator_does_not_begin_again() {
    let host = Host::new("name-no-way-back");
    host.name_it();
    host.end_unseen();
    let owed = host.owed();
    assert_eq!(host.begin_again(), Err(NoToken::Ended));
    let of_instance = host.wait(host.names().access.instance_name());
    assert_eq!(of_instance, Ok(Some(name(NAMED))));
    assert!(has_file(&host.paths, SETUP_ENDED_FILE));
    assert_eq!(host.owed(), owed);
}
