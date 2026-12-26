//! Story 11.7, AC1: the instance admin names a private destination and takes it back, each with a step-up.

use vilicus_proto::audit::AuditDestination;
use vilicus_proto::client::{DestinationToName, DestinationToRemove, NamedDestinations};
use vilicus_proto::step_up::StepUpRequest;

use super::first::First;
use super::*;
use crate::alert::Alert;
use crate::private_destinations::{
    PRIVATE_DESTINATIONS_MAX, PrivateRange, begin_naming, begin_removing, list,
};

const HOST: &str = "push.home.arpa";

fn to_name(host: &str, range: &str) -> DestinationToName {
    DestinationToName {
        host: host.to_owned(),
        port: 8443,
        range: range.to_owned(),
    }
}

fn to_remove(host: &str) -> DestinationToRemove {
    DestinationToRemove {
        host: host.to_owned(),
        port: 8443,
    }
}

fn named_alert(range_text: &str, replaced: Option<&str>) -> Alert {
    let range = |text| PrivateRange::parse(text).expect("a range");
    AdultsAlert::PrivateDestinationNamed {
        host: InstanceName::new(HOST).expect("a name"),
        port: 8443,
        range: range(range_text),
        replaced: replaced.map(range),
        at: noon(),
    }
    .into()
}

/// What an entry says of [`HOST`].
fn audited(range: Option<(&str, u8)>) -> Option<AuditDestination> {
    Some(AuditDestination {
        host: InstanceName::new(HOST).expect("a name"),
        port: 8443,
        range: range.map(|(first, length)| (first.parse().expect("an address"), length)),
    })
}

/// A Core whose instance admin is ella, beside noe, with the passkey of each.
pub(super) struct Household {
    pub(super) core: Core,
    pub(super) soft: SoftPasskey,
    pub(super) admin: SessionSecret,
    pub(super) of_noe: SoftPasskey,
}

impl Household {
    pub(super) fn new(label: &str) -> Self {
        let core = Core::new(label);
        let (soft, of_noe) = (core.register(ella(), 1), core.register(noe(), 2));
        core.wait(core.access.make_admin_for_tests(ella()))
            .expect("made");
        let admin = core.login(&soft);
        Self {
            core,
            soft,
            admin,
            of_noe,
        }
    }

    fn ask(
        &self,
        secret: &SessionSecret,
        asked: DestinationToName,
    ) -> Result<StepUpPrompt, ApiError> {
        let by = self.core.admitted(secret)?;
        self.core.wait(begin_naming(&self.core.access, &by, asked))
    }

    fn ask_back(&self, secret: &SessionSecret, host: &str) -> Result<StepUpPrompt, ApiError> {
        let by = self.core.admitted(secret)?;
        let begun = begin_removing(&self.core.access, &by, to_remove(host));
        self.core.wait(begun)
    }

    fn list(&self, secret: &SessionSecret) -> Result<NamedDestinations, ApiError> {
        let by = self.core.admitted(secret)?;
        self.core.wait(list(&self.core.access, &by))
    }

    pub(super) fn confirm(&self, prompt: &StepUpPrompt) -> Result<(), ApiError> {
        self.core.step_up(&self.admin, &confirm(prompt, &self.soft))
    }

    pub(super) fn name_push_server(&self) {
        let prompt = self.ask(&self.admin, to_name(HOST, "10.0.0.0/24"));
        self.confirm(&prompt.expect("asked")).expect("done");
    }

    pub(super) fn take_push_server_back(&self) {
        let prompt = self.ask_back(&self.admin, HOST);
        self.confirm(&prompt.expect("asked")).expect("done");
    }

    /// Host and range of what is in force.
    fn in_force(&self) -> Vec<(String, String)> {
        let told = self.list(&self.admin).expect("told").destinations;
        told.into_iter().map(|one| (one.host, one.range)).collect()
    }

    /// The alerts of the queue.
    pub(super) fn alerts(&self) -> Vec<Alert> {
        let core_db = self.core.core_db.get().expect("open");
        let queued = self.core.wait(core_db.alerts()).expect("read");
        queued.into_iter().map(|one| one.alert).collect()
    }

    pub(super) fn entries_of(&self, action: &str) -> Vec<AuditEntry> {
        let mut entries = self.core.writer.entries();
        entries.retain(|entry| entry.action.as_str() == action);
        entries
    }
}

/// Before root confirmed that the administrator is the operator, they name nothing, and what they asked for before is
/// not done either (D190).
#[test]
fn an_unconfirmed_administrator_names_nothing() {
    let first = First::new("private-unconfirmed");
    let (soft, device) = first.set_up(ella(), 1);
    let core = &first.core;
    let secret = core.login_on(&device, &soft);
    let by = core.admitted(&secret).expect("lasts");
    let named = core.wait(begin_naming(
        &core.access,
        &by,
        to_name(HOST, "192.168.1.0/24"),
    ));
    assert_eq!(named.map(drop), Err(ApiError::NotFound));
    let removed = core.wait(begin_removing(&core.access, &by, to_remove(HOST)));
    assert_eq!(removed.map(drop), Err(ApiError::NotFound));
    let listed = core.wait(list(&core.access, &by));
    assert_eq!(listed.map(drop), Err(ApiError::NotFound));
}

/// Nothing happens before the confirmation, and then all of it: stored, told to the adults, in the audit log under the
/// very parameters that were signed.
#[test]
fn a_private_destination_is_named_with_a_step_up() {
    const NAME: &str = "instance.name_private_destination";
    let home = Household::new("private-name");
    let asked = to_name(HOST, "10.0.0.0/24");
    let prompt = home.ask(&home.admin, asked.clone()).expect("asked");
    let request: StepUpRequest = wire::decode(&prompt.request.0).expect("a request");
    assert_eq!(request.action.as_str(), NAME);
    assert_eq!(wire::decode(&request.parameters), Ok(asked.clone()));
    assert_eq!((home.in_force(), home.alerts()), (vec![], vec![]));

    home.confirm(&prompt).expect("done");
    let told = home.list(&home.admin).expect("told").destinations;
    let [one] = told.as_slice() else {
        panic!("one: {}", told.len());
    };
    assert_eq!(
        (one.host.as_str(), one.port, one.range.as_str()),
        (HOST, 8443, "10.0.0.0/24")
    );
    assert_eq!(home.alerts(), [named_alert("10.0.0.0/24", None)]);
    let entries = home.entries_of(NAME);
    let [entry] = entries.as_slice() else {
        panic!("one: {entries:?}");
    };
    assert_eq!(entry.outcome, AuditOutcome::Done);
    assert_eq!((entry.member, entry.tier), (Some(ella()), Tier::HumanOnly));
    assert_eq!(entry.destination, audited(Some(("10.0.0.0", 24))));

    // Another range takes its place, and is told as something else.
    let moved = home
        .ask(&home.admin, to_name(HOST, "10.0.1.0/24"))
        .expect("asked");
    home.confirm(&moved).expect("done");
    let moved = (HOST.to_owned(), "10.0.1.0/24".to_owned());
    assert_eq!(home.in_force(), [moved]);
    let replaced = named_alert("10.0.1.0/24", Some("10.0.0.0/24"));
    assert_eq!(home.alerts(), [named_alert("10.0.0.0/24", None), replaced]);
}

/// What was signed for one destination names no other.
#[test]
fn a_confirmation_is_for_the_destination_that_was_shown() {
    let home = Household::new("private-bound");
    let ask = |range: &str| home.ask(&home.admin, to_name(HOST, range)).expect("asked");
    let (shown, other) = (ask("10.0.0.0/24"), ask("10.0.0.0/8"));
    let mut signed = confirm(&shown, &home.soft);
    signed.request_id = other.request_id.clone();
    let altered = home.core.step_up(&home.admin, &signed);
    assert_eq!(altered, Err(ApiError::StepUpAltered));
    signed.request_hash = ByteString(sha256(&other.request.0).to_vec());
    let refused = home.core.step_up(&home.admin, &signed);
    assert_eq!(refused, Err(ApiError::StepUpRefused));
    assert_eq!((home.in_force(), home.alerts()), (vec![], vec![]));
}

/// Another adult neither names nor takes back, nor learns what there is.
#[test]
fn private_destinations_are_for_the_instance_admin_alone() {
    let home = Household::new("private-admin");
    let prompt = home
        .ask(&home.admin, to_name(HOST, "10.0.0.0/24"))
        .expect("asked");
    home.confirm(&prompt).expect("done");
    let of_noe = home.core.login(&home.of_noe);
    let refused = ApiError::InstanceAdminOnly;
    assert_eq!(home.list(&of_noe).map(drop), Err(refused));
    let named = home.ask(&of_noe, to_name("b.home.arpa", "10.0.0.0/24"));
    assert_eq!(named.map(drop), Err(refused));
    assert_eq!(home.ask_back(&of_noe, HOST).map(drop), Err(refused));
}

#[test]
fn a_private_destination_is_taken_back_with_a_step_up() {
    let home = Household::new("private-back");
    let unknown = home.ask_back(&home.admin, HOST).map(drop);
    assert_eq!(unknown, Err(ApiError::DestinationUnknown));
    let prompt = home
        .ask(&home.admin, to_name(HOST, "10.0.0.0/24"))
        .expect("asked");
    home.confirm(&prompt).expect("done");
    let back = home.ask_back(&home.admin, HOST).expect("asked");
    let twice = home.ask_back(&home.admin, HOST).expect("asked");
    assert_eq!(home.in_force().len(), 1);
    home.confirm(&back).expect("done");
    assert!(home.in_force().is_empty());
    let removed = AdultsAlert::PrivateDestinationRemoved {
        host: InstanceName::new(HOST).expect("a name"),
        port: 8443,
        has_sink: false,
        at: noon(),
    };
    let named = named_alert("10.0.0.0/24", None);
    assert_eq!(home.alerts(), [named, removed.into()]);
    // What is gone already is not taken back twice, and nobody is told that it was.
    assert_eq!(home.confirm(&twice), Err(ApiError::StepUpFailed));
    assert_eq!(home.alerts().len(), 2);
    let entries = home.entries_of("instance.remove_private_destination");
    assert!(
        entries
            .iter()
            .all(|entry| entry.destination == audited(None))
    );
    let outcomes: Vec<bool> = entries
        .iter()
        .map(|entry| entry.outcome == AuditOutcome::Done)
        .collect();
    assert_eq!(outcomes, [true, false]);
}

/// Named, taken back and named again are three things to tell: the last one is not held back as a repeat of the first.
#[test]
fn a_destination_named_again_is_another_alert() {
    let home = Household::new("private-thrice");
    let name = || {
        let prompt = home.ask(&home.admin, to_name(HOST, "10.0.0.0/24"));
        home.confirm(&prompt.expect("asked")).expect("done");
    };
    name();
    home.core.clocks.pass(Duration::from_secs(1));
    home.confirm(&home.ask_back(&home.admin, HOST).expect("asked"))
        .expect("done");
    home.core.clocks.pass(Duration::from_secs(1));
    name();
    home.core.clocks.pass(Duration::from_secs(1));
    name();
    let core_db = home.core.core_db.get().expect("open");
    let queued = home.core.wait(core_db.alerts()).expect("read");
    let times: Vec<u32> = queued.iter().map(|one| one.times).collect();
    assert_eq!(times, [1, 1, 1, 1]);
    // The same range takes the place of no other.
    let replaces_nothing = |alert: &Alert| {
        matches!(
            alert,
            Alert::EveryAdult(AdultsAlert::PrivateDestinationNamed { replaced: None, .. })
        )
    };
    assert!(replaces_nothing(&queued[3].alert), "{:?}", queued[3].alert);
}

/// The number is bounded as they are asked, and again as they are done.
#[test]
fn there_are_so_many_private_destinations() {
    let home = Household::new("private-many");
    let ask = |number: usize| {
        let host = format!("h{number}.home.arpa");
        home.ask(&home.admin, to_name(&host, "10.0.0.0/24"))
    };
    for number in 1..PRIVATE_DESTINATIONS_MAX {
        home.confirm(&ask(number).expect("asked")).expect("done");
    }
    let (last, late) = (ask(0).expect("asked"), ask(99).expect("asked"));
    home.confirm(&last).expect("done");
    assert_eq!(home.confirm(&late), Err(ApiError::StepUpFailed));
    assert_eq!(ask(99).map(drop), Err(ApiError::DestinationsFull));
    assert_eq!(home.in_force().len(), PRIVATE_DESTINATIONS_MAX);
    // One that is there may be given another range.
    let again = home.ask(&home.admin, to_name("h1.home.arpa", "fd00::/8"));
    home.confirm(&again.expect("asked")).expect("done");
}

/// Whoever registers the first passkey is the instance admin, and nobody after them.
#[test]
fn the_first_passkey_makes_the_instance_admin() {
    let first = First::new("first-is-admin");
    let (soft, device) = first.set_up(ella(), 1);
    let of_admin = first.core.login_on(&device, &soft);
    let of_noe = first.core.register(noe(), 2);
    let of_noe = first.core.login(&of_noe);
    let listed = |secret: &SessionSecret| {
        let by = first.core.admitted(secret).expect("in");
        first.core.wait(list(&first.core.access, &by)).map(drop)
    };
    // They may once root confirmed that they are the operator.
    assert_eq!(listed(&of_admin), Err(ApiError::NotFound));
    let core_db = first.core.core_db.get().expect("open");
    let at = first.core.clocks.read().wall;
    let confirmed = core_db.passkeys(move |tables| tables.set_recovery_code(b"of a test", at));
    first.core.wait(confirmed).expect("stored");
    assert_eq!(listed(&of_admin), Ok(()));
    assert_eq!(listed(&of_noe), Err(ApiError::InstanceAdminOnly));
    let recipient = |secret: &SessionSecret| {
        let by = first.core.admitted(secret).expect("in");
        first.core.wait(first.core.access.recipient(&by))
    };
    assert_eq!(recipient(&of_admin), Ok(AlertRecipient::InstanceAdmin));
    assert_eq!(recipient(&of_noe), Ok(AlertRecipient::Member(noe())));
}
