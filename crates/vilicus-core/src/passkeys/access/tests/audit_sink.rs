//! Story 11.6, AC1: the instance admin sets the remote audit sink and removes it, each with a step-up.

use vilicus_proto::audit::AuditDestination;
use vilicus_proto::client::{SinkInForce, SinkToRemove, SinkToSet};
use vilicus_proto::step_up::StepUpRequest;

use super::first::First;
use super::private_destinations::Household;
use super::recovery::unchecked_administrator;
use super::*;
use crate::alert::{Alert, queue};
use crate::audit_sink::{begin_removing, begin_setting, status};

const HOST: &str = "sink.example.org";

fn to_set(url: &str) -> SinkToSet {
    SinkToSet {
        url: url.to_owned(),
    }
}

fn set_alert(port: u16) -> Alert {
    let host = InstanceName::new(HOST).expect("a name");
    let at = noon();
    AdultsAlert::AuditSinkSet { host, port, at }.into()
}

/// What an entry says of the sink at [`HOST`].
fn audited() -> Option<AuditDestination> {
    Some(AuditDestination {
        host: InstanceName::new(HOST).expect("a name"),
        port: 443,
        range: None,
    })
}

impl Household {
    fn set(&self, by: &SessionSecret, url: &str) -> Result<StepUpPrompt, ApiError> {
        let by = self.core.admitted(by)?;
        self.core
            .wait(begin_setting(&self.core.access, &by, to_set(url)))
    }

    fn remove(&self, by: &SessionSecret, port: u16) -> Result<StepUpPrompt, ApiError> {
        let by = self.core.admitted(by)?;
        let host = HOST.to_owned();
        let asked = SinkToRemove { host, port };
        self.core
            .wait(begin_removing(&self.core.access, &by, asked))
    }

    fn sink(&self, by: &SessionSecret) -> Result<Option<SinkInForce>, ApiError> {
        let by = self.core.admitted(by)?;
        let status = self.core.wait(status(&self.core.access, &by))?;
        Ok(status.sink)
    }

    /// The port of the sink in force.
    fn port(&self) -> Option<u16> {
        self.sink(&self.admin).expect("told").map(|sink| sink.port)
    }
}

/// Nothing happens before the confirmation, which is of the whole address, and then all of it.
#[test]
fn a_sink_is_set_with_a_step_up() {
    const SET: &str = "instance.set_audit_sink";
    let home = Household::new("sink-set");
    let asked = "https://sink.example.org/a-secret-path";
    let prompt = home.set(&home.admin, asked).expect("asked");
    let request: StepUpRequest = wire::decode(&prompt.request.0).expect("a request");
    assert_eq!(request.action.as_str(), SET);
    assert_eq!(wire::decode(&request.parameters), Ok(to_set(asked)));
    assert_eq!((home.port(), home.alerts()), (None, vec![]));

    home.confirm(&prompt).expect("done");
    let sink = home.sink(&home.admin).expect("told").expect("one");
    assert_eq!((sink.host.as_str(), sink.port), (HOST, 443));
    assert_eq!((sink.taken_at, sink.failing_since), (None, None));
    assert_eq!(home.alerts(), [set_alert(443)]);
    let entries = home.entries_of(SET);
    let [entry] = entries.as_slice() else {
        panic!("one: {entries:?}");
    };
    assert_eq!(entry.outcome, AuditOutcome::Done);
    assert_eq!((entry.member, entry.tier), (Some(ella()), Tier::HumanOnly));
    // The path is told to nobody else.
    assert_eq!(entry.destination, audited());

    // Another one takes its place.
    let other = home.set(&home.admin, "https://sink.example.org:8443/");
    home.confirm(&other.expect("asked")).expect("done");
    assert_eq!(home.port(), Some(8443));
    assert_eq!(home.alerts(), [set_alert(443), set_alert(8443)]);
}

/// Once the sink that takes nothing is replaced or removed, nobody is told of it any more.
#[test]
fn the_alert_of_a_sink_ends_with_it() {
    let url = "https://sink.example.org/a";
    for is_removed in [false, true] {
        let home = Household::new("sink-alert");
        home.confirm(&home.set(&home.admin, url).expect("asked"))
            .expect("done");
        let core_db = home.core.core_db.get().expect("open");
        let raised = core_db.transaction(|tables, now| {
            let host = InstanceName::new(HOST).expect("a name");
            let unreached = AdultsAlert::AuditSinkUnreached { host, port: 443 };
            queue::raise(tables, &unreached.into(), 1, now)
        });
        home.core.wait(raised).expect("raised");
        let is_over = || {
            let queued = home.core.wait(core_db.alerts()).expect("read");
            let mut of_it = queued.iter().filter(|one| {
                matches!(
                    one.alert,
                    Alert::EveryAdult(AdultsAlert::AuditSinkUnreached { .. })
                )
            });
            of_it.next().expect("one").over_at.is_some()
        };
        assert!(!is_over());
        let prompt = match is_removed {
            true => home.remove(&home.admin, 443),
            false => home.set(&home.admin, url),
        };
        home.confirm(&prompt.expect("asked")).expect("done");
        assert!(is_over(), "removed: {is_removed}");
    }
}

/// The adults hear at once that the sink is sent nothing any more, when the server it is on is taken back.
#[test]
fn a_server_taken_back_names_the_sink_that_is_on_it() {
    for (sink, has_sink) in [
        (None, false),
        (Some("https://push.home.arpa:8443/a"), true),
        (Some("https://push.home.arpa/a"), false),
        (Some("https://other.home.arpa:8443/a"), false),
    ] {
        let home = Household::new("sink-taken-back");
        home.name_push_server();
        if let Some(url) = sink {
            home.confirm(&home.set(&home.admin, url).expect("asked"))
                .expect("done");
        }
        home.take_push_server_back();
        let last = home.alerts().pop().expect("one");
        let Alert::EveryAdult(AdultsAlert::PrivateDestinationRemoved { has_sink: told, .. }) = last
        else {
            panic!("{last:?}");
        };
        assert_eq!(told, has_sink, "{sink:?}");
        assert_eq!(
            last.to_string()
                .contains("the remote audit sink, which is there"),
            has_sink
        );
    }
}

/// What was signed for one address sets no other.
#[test]
fn a_confirmation_is_for_the_address_that_was_shown() {
    let home = Household::new("sink-bound");
    let ask = |url: &str| home.set(&home.admin, url).expect("asked");
    let shown = ask("https://sink.example.org/a");
    let other = ask("https://sink.example.org/b");
    let mut signed = confirm(&shown, &home.soft);
    signed.request_id = other.request_id.clone();
    signed.request_hash = ByteString(sha256(&other.request.0).to_vec());
    let refused = home.core.step_up(&home.admin, &signed);
    assert_eq!(refused, Err(ApiError::StepUpRefused));
    assert_eq!((home.port(), home.alerts()), (None, vec![]));
}

#[test]
fn a_sink_is_for_the_instance_admin_alone() {
    let home = Household::new("sink-admin");
    let of_noe = home.core.login(&home.of_noe);
    let url = "https://sink.example.org/a";
    home.confirm(&home.set(&home.admin, url).expect("asked"))
        .expect("done");
    let refused = ApiError::InstanceAdminOnly;
    assert_eq!(home.sink(&of_noe).map(drop), Err(refused));
    assert_eq!(home.set(&of_noe, url).map(drop), Err(refused));
    assert_eq!(home.remove(&of_noe, 443).map(drop), Err(refused));
    let bad = home.set(&home.admin, "http://sink.example.org/a");
    assert_eq!(bad.map(drop), Err(ApiError::SinkUrlRefused));
}

/// Neither the one of the setup nor one who came back with their recovery code, before root looked at who they are.
#[test]
fn an_unconfirmed_administrator_sets_no_sink() {
    let first = First::new("sink-unconfirmed");
    let (soft, device) = first.set_up(ella(), 1);
    let secret = first.core.login_on(&device, &soft);
    let came_back = unchecked_administrator("sink-came-back");
    for (core, secret) in [(&first.core, &secret), (&came_back.0, &came_back.1)] {
        let by = core.admitted(secret).expect("lasts");
        let refused = Err(ApiError::NotFound);
        assert_eq!(core.wait(status(&core.access, &by)).map(drop), refused);
        let set = begin_setting(&core.access, &by, to_set("https://sink.example.org/a"));
        assert_eq!(core.wait(set).map(drop), refused);
        let removed = SinkToRemove {
            host: HOST.to_owned(),
            port: 443,
        };
        let removed = begin_removing(&core.access, &by, removed);
        assert_eq!(core.wait(removed).map(drop), refused);
    }
}

#[test]
fn a_sink_is_removed_with_a_step_up() {
    let home = Household::new("sink-remove");
    let unknown = Err(ApiError::SinkUnknown);
    assert_eq!(home.remove(&home.admin, 443).map(drop), unknown);
    let url = "https://sink.example.org/a";
    home.confirm(&home.set(&home.admin, url).expect("asked"))
        .expect("done");
    assert_eq!(home.remove(&home.admin, 8443).map(drop), unknown);
    let remove = home.remove(&home.admin, 443).expect("asked");
    let twice = home.remove(&home.admin, 443).expect("asked");
    assert_eq!(home.port(), Some(443));
    home.confirm(&remove).expect("done");
    assert_eq!(home.port(), None);
    let host = InstanceName::new(HOST).expect("a name");
    let removed = AdultsAlert::AuditSinkRemoved {
        host,
        port: 443,
        at: noon(),
    }
    .into();
    assert_eq!(home.alerts(), [set_alert(443), removed]);
    let entries = home.entries_of("instance.remove_audit_sink");
    let named: Vec<_> = entries.into_iter().map(|entry| entry.destination).collect();
    assert_eq!(named, [audited()]);
    // What is gone already is not removed twice, and nobody is told that it was.
    assert_eq!(home.confirm(&twice), Err(ApiError::StepUpFailed));
    assert_eq!(home.alerts().len(), 2);
}
