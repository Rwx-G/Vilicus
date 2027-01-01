//! Story 8.1: which alerts a push tells of, what is lost when things go wrong (nothing), and what goes out.

use std::sync::atomic::{AtomicU32, Ordering};
use std::task::Poll;

use tokio::runtime::Runtime;
use vilicus_storage::{AlertDeliveryRow, CoreStore, DeviceRow, PasskeyRow, WipedText, create_core};
use vilicus_types::{Id, Language, TimeZoneName};

use super::destinations::{Destinations, NewDestination};
use super::*;
use crate::alert::{AdultsAlert, Alert};
use crate::audit::tests::{LONG, PATIENT, Writer, trail_to};
use crate::clock::testing::SetClocks;
use crate::core_db::tests::{new_paths, seal, utc};
use crate::core_db::{BesideNewCoreDb, CorePaths, create, store_of};
use crate::execution::threads::tests::Joined;
use crate::record::tests::{KEY, noon, scratch_dir};
use crate::record::tests_call::{ella, noe};
use crate::sockets::tests::runtime;

const ADMIN: AlertRecipient = AlertRecipient::InstanceAdmin;
const MINUTE: i64 = 60_000;

fn minute(number: i64) -> UtcMillis {
    UtcMillis::from_millis(noon().as_millis() + number * MINUTE).expect("a time")
}

/// A moment before which the Core had not run.
pub(crate) const fn at_once(wall: UtcMillis) -> Moment {
    Moment { wall, uptime: 0 }
}

pub(crate) fn destination(recipient: AlertRecipient, is_second: bool) -> PushDestinationRow {
    PushDestinationRow {
        recipient,
        is_second,
        host: if is_second { "two" } else { "one" }.to_owned() + ".example.org",
        port: 443,
        topic: "a-topic".to_owned(),
        token: Some(WipedText::new("a-token".to_owned())),
        language: Language::English,
        confirmed_at: noon(),
        failing_since: None,
    }
}

pub(crate) fn private_destination(host: &str) -> PrivateDestinationRow {
    PrivateDestinationRow {
        host: host.to_owned(),
        port: 443,
        range: "10.0.0.0/24".to_owned(),
        named_at: noon(),
    }
}

pub(crate) fn passkey(member: Id) -> PasskeyRow {
    PasskeyRow {
        member,
        user_handle: [1; 32],
        credential_id: member.to_bytes().to_vec(),
        public_key: vec![1],
        sign_count: 0,
        backup_eligible: false,
        backed_up: false,
        registered_at: at_once(noon()),
        signed_in_at: None,
    }
}

/// An alert about security to the adults, one for each number.
fn security(number: u8) -> Alert {
    let member = Id::new_v7(noon(), [number; 10]).expect("an id");
    AdultsAlert::PasskeyCounter { member }.into()
}

const ORDINARY: InstanceAdminAlert = InstanceAdminAlert::EgressProxyAway;
const OF_SECURITY: InstanceAdminAlert = InstanceAdminAlert::AuditSpoolAltered;

fn store(label: &str) -> CoreStore {
    let zone = TimeZoneName::parse("UTC").expect("a name");
    create_core(&scratch_dir(label), &KEY, seal(), &zone, None, noon()).expect("created")
}

fn within<T>(store: &mut CoreStore, work: impl FnOnce(&CoreTables<'_>) -> Result<T>) -> T {
    store.transaction(work).expect("committed")
}

fn raise(store: &mut CoreStore, alert: impl Into<Alert>, at: UtcMillis) {
    let alert = alert.into();
    within(store, |tables| queue::raise(tables, &alert, 1, at));
}

fn due(store: &mut CoreStore, at: UtcMillis) -> Due {
    within(store, |tables| begin(tables, &[], at))
}

fn ended(store: &mut CoreStore, push: &Push, tried: &[Sent], at: UtcMillis) {
    within(store, |tables| finish(tables, push, tried, at));
}

/// The one push that is due at `at`, taken by the server.
fn told(store: &mut CoreStore, at: UtcMillis) -> Push {
    let mut due = due(store, at);
    assert_eq!(due.pushes.len(), 1, "{due:?}");
    let push = due.pushes.remove(0);
    ended(store, &push, &[Sent::Taken], at);
    push
}

fn is_quiet(store: &mut CoreStore, at: UtcMillis) -> bool {
    let due = due(store, at);
    due.pushes.is_empty() && due.held.is_empty()
}

/// AC2: every alert that waits is told of, to whom it is for, by one push of the highest severity.
#[test]
fn one_push_tells_of_all_that_waits_for_its_recipient() {
    let mut store = store("push-all");
    let member = AlertRecipient::Member(ella());
    within(&mut store, |tables| {
        for one in [ADMIN, member] {
            tables.set_push_destination(&destination(one, false))?;
        }
        tables.insert_passkey(&passkey(ella()))
    });
    raise(&mut store, ORDINARY, noon());
    raise(&mut store, OF_SECURITY, noon());
    raise(&mut store, security(1), noon());
    let pushes = due(&mut store, noon()).pushes;
    let of = |recipient| {
        let push = pushes.iter().find(|one| one.recipient == recipient);
        let push = push.expect("a push");
        (push.alerts.len(), push.severity)
    };
    assert_eq!(pushes.len(), 2);
    assert_eq!(of(ADMIN), (2, Severity::Security));
    assert_eq!(of(member), (1, Severity::Security));
    for push in &pushes {
        ended(&mut store, push, &[Sent::Taken], noon());
    }
    assert!(is_quiet(&mut store, minute(600)));
}

/// AC2, AC8: a member sees the alerts that are theirs, how often each was raised, and how many ways in they have.
#[test]
fn a_member_sees_their_alerts_and_their_ways_in() {
    let mut store = store("push-list");
    let device = |number: u8, member| DeviceRow {
        id: Id::new_v7(noon(), [number; 10]).expect("an id"),
        member,
        public_key: [number; 65],
        registered_at: noon(),
        signed_in_at: None,
    };
    within(&mut store, |tables| {
        tables.insert_passkey(&passkey(ella()))?;
        tables.insert_passkey(&passkey(noe()))?;
        tables.insert_device(&device(1, ella()))?;
        tables.insert_device(&device(2, ella()))?;
        tables.insert_device(&device(3, noe()))
    });
    raise(&mut store, security(1), noon());
    raise(&mut store, OF_SECURITY, noon());
    raise(&mut store, security(2), minute(1));
    raise(&mut store, security(1), minute(2));
    assert!(is_quiet(&mut store, minute(2)), "they are addressed");
    let listed = within(&mut store, |tables| queue::of_account(tables, ella()));
    let seen: Vec<_> = listed
        .into_iter()
        .map(|one| (one.queued.alert, one.queued.times))
        .collect();
    assert_eq!(seen, [(security(1), 2), (security(2), 1)]);
    let list = within(&mut store, |tables| {
        crate::alert::shown::of_account(tables, ella())
    });
    assert_eq!((list.passkeys, list.devices), (1, 2));
}

/// An alert for the adults waits for the first of them, and one without a destination stays to be sent.
#[test]
fn an_alert_waits_for_somebody_and_for_a_destination() {
    let mut store = store("push-nobody");
    raise(&mut store, security(1), noon());
    assert!(is_quiet(&mut store, noon()));
    within(&mut store, |tables| {
        tables.insert_passkey(&passkey(ella()))?;
        tables.insert_passkey(&passkey(noe()))
    });
    assert!(is_quiet(&mut store, noon()));
    for member in [ella(), noe()] {
        let recipient = AlertRecipient::Member(member);
        within(&mut store, |tables| {
            tables.set_push_destination(&destination(recipient, false))
        });
        assert_eq!(told(&mut store, noon()).recipient, recipient);
    }
}

fn for_admin(label: &str) -> CoreStore {
    let mut store = store(label);
    within(&mut store, |tables| {
        tables.set_push_destination(&destination(ADMIN, false))
    });
    store
}

/// One alert raised without end is pushed at once, then each hour with what was raised meanwhile.
#[test]
fn an_alert_raised_again_is_pushed_once_an_hour() {
    let mut store = for_admin("push-again");
    let mut pushed = Vec::new();
    for number in 0..=125 {
        raise(&mut store, ORDINARY, minute(number));
        let due = due(&mut store, minute(number));
        assert!(due.held.is_empty(), "it is no place of the cap");
        for push in &due.pushes {
            ended(&mut store, push, &[Sent::Taken], minute(number));
            pushed.push(number);
        }
    }
    assert_eq!(pushed, [0, 60, 120]);
}

/// A clock that is put back or forward keeps no repeat in.
#[test]
fn a_clock_that_jumps_holds_nothing_back() {
    for jump in [-600_000, 600_000] {
        let mut store = for_admin(&format!("push-jump-{jump}"));
        for _ in 0..2 {
            raise(&mut store, OF_SECURITY, noon());
            told(&mut store, noon());
            raise(&mut store, OF_SECURITY, noon());
            assert!(is_quiet(&mut store, minute(1)));
            told(&mut store, minute(jump));
            raise(&mut store, OF_SECURITY, minute(jump));
            assert!(is_quiet(&mut store, minute(jump + 1)));
        }
    }
}

/// A flood of alerts that are not about security uses up its own places alone.
#[test]
fn a_flood_does_not_hide_an_alert_about_security() {
    let mut store = for_admin("push-flood");
    let faulted = |number: i64| InstanceAdminAlert::NotificationsHeld {
        member: Id::new_v7(minute(number), [1; 10]).ok(),
    };
    for number in 0..10 {
        raise(&mut store, faulted(number), minute(number));
        let due = due(&mut store, minute(number));
        let is_held = number >= 3;
        assert_eq!(
            (due.pushes.len(), due.held.len()),
            (usize::from(!is_held), usize::from(is_held))
        );
        for push in &due.pushes {
            ended(&mut store, push, &[Sent::Taken], minute(number));
        }
    }
    raise(&mut store, OF_SECURITY, minute(10));
    let push = told(&mut store, minute(10));
    assert_eq!(push.severity, Severity::Security);
    assert_eq!(push.alerts.len(), 8, "it tells of what was held too");
    assert!(is_quiet(&mut store, minute(100)));
}

/// One cause has one alert, which takes one place an hour, however often it is raised: another cause goes at once.
#[test]
fn a_flood_of_one_cause_does_not_keep_out_another() {
    let mut store = for_admin("push-one-cause");
    for number in 0..=30 {
        for _ in 0..20 {
            raise(&mut store, OF_SECURITY, minute(number));
        }
        for push in due(&mut store, minute(number)).pushes {
            assert_eq!(number, 0, "the first only");
            ended(&mut store, &push, &[Sent::Taken], minute(number));
        }
    }
    let another = InstanceAdminAlert::CertificateExpiring {
        not_after: minute(9000),
    };
    raise(&mut store, another, minute(30));
    assert_eq!(told(&mut store, minute(30)).severity, Severity::Security);
}

/// AC5: what a server refused is sent again, and takes no place of the cap; since when it fails is kept.
#[test]
fn a_push_that_fails_is_sent_again() {
    let mut store = for_admin("push-fails");
    raise(&mut store, OF_SECURITY, noon());
    for number in 0..20 {
        let mut due = due(&mut store, minute(number));
        let push = due.pushes.pop().expect("sent again");
        let since = push.destinations[0].failing_since;
        assert_eq!(since, (number > 0).then(|| at_once(noon())));
        ended(&mut store, &push, &[Sent::Refused], minute(number));
    }
    told(&mut store, minute(20));
    let kept = within(&mut store, |tables| tables.push_destinations());
    assert_eq!(kept[0].failing_since, None);
    assert!(is_quiet(&mut store, minute(21)));
}

/// A push without an answer is sent again, as one that may have arrived: it has its place under the cap. That a push
/// does not go then is no flood.
#[test]
fn a_push_without_an_answer_keeps_its_place() {
    let mut store = for_admin("push-unknown");
    raise(&mut store, OF_SECURITY, noon());
    for number in 0..2 {
        let push = due(&mut store, minute(number)).pushes.remove(0);
        ended(&mut store, &push, &[Sent::Unknown], minute(number));
        let queued = within(&mut store, queue::all);
        let state = queued[0].deliveries[0].state;
        assert_eq!(state, AlertDeliveryState::Interrupted);
    }
    assert!(is_quiet(&mut store, minute(2)));
    told(&mut store, minute(11));
}

/// A server that takes each push and never says so may show each: three times, and then once an hour, one alert is
/// sent there, until it answers. Another cause goes at once.
#[test]
fn an_alert_without_an_answer_is_not_sent_without_end() {
    // The third one about security waits for its place.
    for (alert, third) in [(ORDINARY, 2), (OF_SECURITY, 11)] {
        let mut store = for_admin("push-no-answer");
        raise(&mut store, alert, noon());
        let mut sent = Vec::new();
        for number in 0..=240 {
            for push in due(&mut store, minute(number)).pushes {
                ended(&mut store, &push, &[Sent::Unknown], minute(number));
                sent.push(number);
            }
        }
        let hourly = (1..).map(|hour| third + 60 * hour);
        let hourly = hourly.take_while(|number| *number <= 240);
        let expected: Vec<i64> = [0, 1, third].into_iter().chain(hourly).collect();
        assert_eq!(sent, expected);
        raise(
            &mut store,
            InstanceAdminAlert::CertificateExpiring { not_after: noon() },
            minute(241),
        );
        assert_eq!(told(&mut store, minute(241)).alerts.len(), 1);
        // It was not answered, and still goes in its turn; an answer ends it.
        told(&mut store, minute(third + 240));
        assert!(is_quiet(&mut store, minute(1000)));
    }
}

/// A Core that ends during each push, and starts again, has sent it as often as one that has no answer.
#[test]
fn a_push_that_a_crash_ended_counts_as_one_without_an_answer() {
    let mut store = for_admin("push-crashes");
    raise(&mut store, ORDINARY, noon());
    let mut sent = Vec::new();
    for number in 0..=70 {
        if due(&mut store, minute(number)).pushes.pop().is_some() {
            sent.push(number);
        }
        within(&mut store, |tables| {
            queue::interrupt(tables, minute(number))
        });
    }
    assert_eq!(sent, [0, 1, 2, 62]);
}

/// An alert that is out when a member joins is theirs as soon as it is raised again, whether the others have it or not;
/// and whoever left keeps nobody waiting.
#[test]
fn an_alert_raised_again_is_for_the_adults_there_are_then() {
    let mut store = store("push-joins");
    let member = |id| AlertRecipient::Member(id);
    let joins = |store: &mut CoreStore, id| {
        within(store, |tables| tables.insert_passkey(&passkey(id)));
    };
    joins(&mut store, ella());
    raise(&mut store, security(1), noon());
    assert!(is_quiet(&mut store, noon()), "ella has no destination");
    joins(&mut store, noe());
    within(&mut store, |tables| {
        tables.set_push_destination(&destination(member(noe()), false))
    });
    assert!(is_quiet(&mut store, minute(1)), "it was before them");
    raise(&mut store, security(1), minute(2));
    assert_eq!(told(&mut store, minute(2)).recipient, member(noe()));
    let listed = within(&mut store, |tables| queue::of_account(tables, noe()));
    assert_eq!(listed.len(), 1);

    let deliveries = |store: &mut CoreStore| {
        let queued = within(store, queue::all);
        let states = queued[0].deliveries.iter();
        states
            .map(|one| (one.recipient, one.state))
            .collect::<Vec<_>>()
    };
    assert_eq!(deliveries(&mut store).len(), 2);
    let gone = |number| member(Id::new_v7(noon(), [number; 10]).expect("an id"));
    let (left, had_it) = (gone(8), gone(9));
    for (recipient, state) in [
        (left, AlertDeliveryState::Pending),
        (had_it, AlertDeliveryState::Delivered),
    ] {
        within(&mut store, |tables| {
            let row = &tables.alerts()?[0];
            let theirs = AlertDeliveryRow {
                recipient,
                state,
                ..row.deliveries[0]
            };
            tables.put_delivery(row.id, &theirs)
        });
    }
    assert!(is_quiet(&mut store, minute(3)));
    let kept = deliveries(&mut store);
    assert_eq!(kept.len(), 3, "nobody waits for who left");
    assert!(kept.contains(&(had_it, AlertDeliveryState::Delivered)));
}

/// AC5: the second destination is there for the first, and says so of it.
#[test]
fn a_push_that_the_second_destination_took_arrived() {
    let mut store = for_admin("push-second");
    within(&mut store, |tables| {
        tables.set_push_destination(&destination(ADMIN, true))
    });
    raise(&mut store, OF_SECURITY, noon());
    let push = due(&mut store, noon()).pushes.remove(0);
    let places: Vec<bool> = push.destinations.iter().map(|one| one.is_second).collect();
    assert_eq!(places, [false, true]);
    ended(&mut store, &push, &[Sent::Unknown, Sent::Taken], noon());
    assert!(is_quiet(&mut store, minute(100)));
    let kept = within(&mut store, |tables| tables.push_destinations());
    let failing = |is_second| {
        let row = kept.iter().find(|one| one.is_second == is_second);
        row.expect("kept").failing_since
    };
    assert_eq!(
        (failing(false), failing(true)),
        (Some(at_once(noon())), None)
    );
    assert_eq!(DestinationState::of(&kept), DestinationState::Working);
}

/// What became of a push says nothing of a destination that was set meanwhile.
#[test]
fn a_destination_set_during_a_push_is_not_what_failed() {
    let mut store = for_admin("push-changed");
    raise(&mut store, OF_SECURITY, noon());
    let push = due(&mut store, noon()).pushes.remove(0);
    let new = PushDestinationRow {
        topic: "another".to_owned(),
        ..destination(ADMIN, false)
    };
    within(&mut store, |tables| tables.set_push_destination(&new));
    ended(&mut store, &push, &[Sent::Refused], minute(1));
    let kept = within(&mut store, |tables| tables.push_destinations());
    assert_eq!(kept, [new]);
}

/// AC7: an adult without a working destination has a day.
#[test]
fn a_day_without_a_working_destination_is_too_long() {
    /// After `wall` minutes of the wall clock, and `uptime` of the Core.
    fn of(wall: i64, uptime: i64) -> Moment {
        let uptime = u64::try_from(uptime * MINUTE).expect("no debt");
        let wall = minute(wall);
        Moment { wall, uptime }
    }
    let state = |failing: &[Option<i64>]| {
        let rows: Vec<PushDestinationRow> = failing
            .iter()
            .map(|since| PushDestinationRow {
                failing_since: since.map(|since| of(since, since)),
                ..destination(ADMIN, false)
            })
            .collect();
        DestinationState::of(&rows)
    };
    let day = 24 * 60;
    let lasts_at = |state: DestinationState, now| state.lasts_too_long(of(0, 0), now);
    let lasts = |state, now| lasts_at(state, of(now, now));
    assert_eq!(state(&[]), DestinationState::Missing);
    assert!(!lasts(state(&[]), day - 1));
    assert!(lasts(state(&[]), day));
    let failing = state(&[Some(5), Some(9)]);
    assert_eq!(failing, DestinationState::Failing { since: of(9, 9) });
    assert!(!lasts(failing, day + 8));
    assert!(lasts(failing, day + 9));
    assert!(
        lasts_at(failing, of(8, 10)),
        "a clock that was put back shortens nothing"
    );
    // Story 11.9: nor does one that was put back to a time after the first failure.
    assert!(!lasts_at(failing, of(10, day + 8)));
    assert!(lasts_at(failing, of(10, day + 9)));
    assert!(!lasts_at(state(&[]), of(10, day - 1)));
    assert!(lasts_at(state(&[]), of(10, day)));
    // Time the Core did not run is of the wall clock alone.
    assert!(lasts_at(failing, of(day + 9, 10)));
    assert!(!lasts(state(&[Some(5), None]), 100 * day));
}

#[test]
fn the_state_of_each_destination_is_told() {
    let mut store = for_admin("push-states");
    within(&mut store, |tables| {
        tables.insert_passkey(&passkey(ella()))?;
        tables.insert_passkey(&passkey(noe()))?;
        let of_noe = destination(AlertRecipient::Member(noe()), false);
        tables.set_push_destination(&of_noe)
    });
    let told = within(&mut store, |tables| reached(tables, minute(24 * 60)));
    let of = |recipient, state, is_too_long| Reached {
        recipient,
        state,
        is_too_long,
    };
    let member = AlertRecipient::Member;
    let expected = [
        of(ADMIN, DestinationState::Working, false),
        of(member(ella()), DestinationState::Missing, true),
        of(member(noe()), DestinationState::Working, false),
    ];
    assert_eq!(told, expected);
}

/// Story 11.9: which of several moments came first or last is said by the uptime, since the wall clock may have been put
/// back between them.
#[test]
fn moments_are_ordered_by_the_uptime() {
    let of = |wall, uptime| Moment {
        wall: minute(wall),
        uptime,
    };
    let (ahead, put_back) = (of(100, 1), of(0, 2));
    let failing = [ahead, put_back].map(|since| PushDestinationRow {
        failing_since: Some(since),
        ..destination(ADMIN, false)
    });
    assert_eq!(
        DestinationState::of(&failing),
        DestinationState::Failing { since: put_back }
    );

    let mut store = for_admin("push-joined");
    within(&mut store, |tables| {
        for (number, registered_at) in [(1, ahead), (2, put_back)] {
            tables.insert_passkey(&PasskeyRow {
                credential_id: vec![number],
                registered_at,
                ..passkey(ella())
            })?;
        }
        Ok(())
    });
    let mut is_too_long = |now| {
        let told = within(&mut store, |tables| reached(tables, minute(now)));
        told[1].is_too_long
    };
    assert!(!is_too_long(24 * 60 + 99));
    assert!(is_too_long(24 * 60 + 100));
}

/// AC1: a public topic that can be guessed is refused, and so is what is no name, topic or token.
#[test]
fn a_destination_is_checked() {
    let fine = destination(ADMIN, false);
    let topic = |topic: &str, token: Option<&str>| PushDestinationRow {
        topic: topic.to_owned(),
        token: token.map(|token| WipedText::new(token.to_owned())),
        ..fine.clone()
    };
    for good in [&fine, &topic(&"a".repeat(22), None)] {
        assert_eq!(check(good, &[]), Ok(()));
    }
    // On the household's own network a short topic is enough, for the very port that was named.
    let (short, named) = (topic("short", None), private_destination(&fine.host));
    assert_eq!(check(&short, std::slice::from_ref(&named)), Ok(()));
    let elsewhere = PrivateDestinationRow { port: 444, ..named };
    let guessable = Err(DestinationRefused::Guessable);
    assert_eq!(check(&short, &[elsewhere]), guessable);
    let host = |host: &str| PushDestinationRow {
        host: host.to_owned(),
        ..fine.clone()
    };
    for (bad, why) in [
        (topic(&"a".repeat(21), None), DestinationRefused::Guessable),
        (topic("", Some("t")), DestinationRefused::Topic),
        (topic(&"a".repeat(65), Some("t")), DestinationRefused::Topic),
        (topic("a/b", Some("t")), DestinationRefused::Topic),
        (topic("a", Some("")), DestinationRefused::Token),
        (topic("a", Some("t\r\nX: y")), DestinationRefused::Token),
        (host("192.0.2.10"), DestinationRefused::Host),
        (
            PushDestinationRow {
                port: 0,
                ..fine.clone()
            },
            DestinationRefused::Port,
        ),
        (host("a.example.org/x"), DestinationRefused::Host),
    ] {
        assert_eq!(check(&bad, &[]), Err(why), "{} {}", bad.host, bad.topic);
    }
}

#[test]
fn the_wait_after_a_failure_doubles_up_to_the_longest() {
    let waits = [1, 2, 3, 5, 6, 40, u32::MAX].map(|failures| Pace::CORE.wait(failures).as_secs());
    assert_eq!(waits, [30, 60, 120, 480, 600, 600, 600]);
}

/// Servers that answer as they are told, and keep what they took.
#[derive(Clone, Default)]
struct Servers(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    /// How each host answers, when it takes nothing.
    ill: HashMap<String, Sent>,
    /// Hosts that do not answer for as long as they are here.
    stuck: Vec<String>,
    /// The hosts that were last allowed.
    allowed: Vec<String>,
    /// Those that were last named as private.
    named: Vec<String>,
    /// How often some were: once for each look of the stage, and for each test.
    looks: u32,
    /// How many answers were given.
    answers: u32,
    /// Host and body.
    asked: Vec<(String, String)>,
}

impl Servers {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().expect("no test panicked")
    }

    fn set(&self, host: &str, sent: Sent) {
        self.state().ill.insert(host.to_owned(), sent);
    }

    /// Waits until the stage looked at the queue some more times.
    fn wait_looks(&self) {
        let before = self.state().looks;
        until(|| self.state().looks > before + 4);
    }

    fn asked(&self, host: &str) -> Vec<String> {
        let state = self.state();
        let of_host = state.asked.iter().filter(|(at, _)| at == host);
        of_host.map(|(_, body)| body.clone()).collect()
    }
}

impl Transport for Servers {
    async fn allow(
        &self,
        destinations: &[PushDestinationRow],
        named: &[PrivateDestinationRow],
    ) -> bool {
        let hosts = destinations.iter().map(|one| one.host.clone());
        let mut state = self.state();
        state.allowed = hosts.collect();
        state.named = named.iter().map(|one| one.host.clone()).collect();
        state.looks += 1;
        true
    }

    async fn send(&self, destination: &PushDestinationRow, body: &str) -> Sent {
        let host = &destination.host;
        {
            let mut state = self.state();
            assert!(state.allowed.contains(host), "it is allowed");
            state.asked.push((host.clone(), body.to_owned()));
        }
        while self.state().stuck.contains(host) {
            sleep(Duration::from_millis(2)).await;
        }
        let mut state = self.state();
        state.answers += 1;
        state.ill.get(host).copied().unwrap_or(Sent::Taken)
    }
}

const FAST: Pace = Pace {
    every: Duration::from_millis(5),
    again: Duration::from_millis(10),
    latest: Duration::from_millis(20),
};

/// A Core with its stage, on files that outlive it.
struct Core {
    runtime: Runtime,
    /// Dropped before the threads, whose end waits for whoever has `core.db`.
    stage: Arc<Stage<Servers>>,
    core_db: Arc<Opening>,
    writer: Writer,
    alerts: Arc<Alerts>,
    threads: Joined,
    stop: Stop,
}

static NEXT: AtomicU32 = AtomicU32::new(0);

fn files(destinations: &[PushDestinationRow]) -> CorePaths {
    let paths = new_paths(&format!(
        "push-core-{}",
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let clocks = SetClocks::at(noon());
    create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &clocks).expect("created");
    let mut store = store_of(&paths);
    within(&mut store, |tables| {
        for one in destinations {
            tables.set_push_destination(one)?;
            if let AlertRecipient::Member(member) = one.recipient {
                tables.insert_passkey(&passkey(member))?;
            }
        }
        Ok(())
    });
    store.close().expect("closed");
    paths
}

impl Core {
    fn start(paths: &CorePaths, servers: &Servers) -> Self {
        Self::start_at(paths, servers, FAST)
    }

    fn start_at(paths: &CorePaths, servers: &Servers, pace: Pace) -> Self {
        let runtime = runtime();
        let writer = Writer::new();
        let core_db = Arc::new(Opening::patient(crate::core_db::tests::SMALL));
        let (trail, alerts) = trail_to(runtime.handle(), &writer, Arc::clone(&core_db), PATIENT);
        let threads = Joined::new();
        let clocks = Arc::new(SetClocks::at(noon()));
        core_db
            .open(paths, clocks, &alerts, &threads)
            .expect("opened");
        let of_db = Arc::clone(&core_db);
        let stop = Stop::default();
        let of_alerts = Arc::clone(&alerts);
        let stage = Stage::new(servers.clone(), of_db, of_alerts, trail, pace, stop.clone());
        let stage = Arc::new(stage);
        runtime.spawn(Arc::clone(&stage).run());
        Self {
            runtime,
            core_db,
            writer,
            alerts,
            threads,
            stop,
            stage,
        }
    }

    fn raise(&self, alert: impl Into<Alert>) {
        self.alerts.raise(alert);
        self.core_db.get().expect("open").tick();
    }

    fn states(&self) -> Vec<AlertDeliveryState> {
        let alerts = self.core_db.get().expect("open").alerts();
        let queued = self.runtime.block_on(alerts).expect("read");
        let deliveries = queued.into_iter().flat_map(|one| one.deliveries);
        deliveries.map(|one| one.state).collect()
    }

    /// As a crash of the process.
    fn end(self) {
        self.runtime.shutdown_background();
        self.core_db.stop();
        let deadline = Instant::now() + LONG;
        runtime().block_on(self.threads.ended(deadline));
        assert_eq!(self.threads.left(), 0, "it is closed");
        drop(self.stage);
        until(|| Arc::strong_count(&self.core_db) == 1);
    }
}

fn until(is_so: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + LONG;
    while !is_so() {
        assert!(std::time::Instant::now() < deadline, "in time");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Story 11.7: the instance admin has an account of their own, which receives nothing of what is for the adults.
#[test]
fn the_instance_admin_is_no_adult() {
    let mut store = store("push-admin-account");
    within(&mut store, |tables| {
        for member in [ella(), noe()] {
            tables.insert_passkey(&passkey(member))?;
        }
        let admin = vilicus_storage::AdministratorRow::new(ella(), noon());
        assert!(tables.insert_administrator(&admin)?);
        assert_eq!(queue::adults(tables)?, [noe()]);
        Ok(())
    });
}

/// Story 9.10: a suspended member is told on, and counts for nothing else. While no other adult is left, the instance admin
/// is told beside them, and has in their list what is raised then.
#[test]
fn a_suspended_adult_is_told_and_counts_for_nothing_else() {
    let mut store = for_admin("push-suspended");
    let admin = Id::new_v7(noon(), [9; 10]).expect("an id");
    within(&mut store, |tables| {
        let row = vilicus_storage::AdministratorRow::new(admin, noon());
        assert!(tables.insert_administrator(&row)?);
        for member in [ella(), noe()] {
            tables.insert_passkey(&passkey(member))?;
            tables.insert_member(&vilicus_storage::MemberRow {
                id: member,
                name: member.to_string(),
                language: Language::English,
                enrolled_at: noon(),
            })?;
            tables.set_push_destination(&destination(AlertRecipient::Member(member), false))?;
        }
        assert!(tables.suspend_member(ella(), noon())?);
        assert_eq!(queue::adults(tables)?, [ella(), noe()]);
        assert_eq!(queue::active_adults(tables)?, [noe()]);
        Ok(())
    });
    let to = |store: &mut CoreStore, at| {
        let pushes = due(store, at).pushes;
        for push in &pushes {
            ended(store, push, &[Sent::Taken], at);
        }
        let recipients = pushes.iter().map(|push| push.recipient);
        recipients.collect::<Vec<_>>()
    };
    let members = [ella(), noe()].map(AlertRecipient::Member);
    raise(&mut store, security(1), noon());
    let told = to(&mut store, noon());
    assert!(told.len() == 2 && members.iter().all(|one| told.contains(one)));
    let reached = within(&mut store, |tables| reached(tables, minute(1)));
    let counted: Vec<_> = reached.iter().map(|one| one.recipient).collect();
    assert_eq!(counted, [ADMIN, members[1]]);

    within(&mut store, |tables| {
        assert!(tables.suspend_member(noe(), minute(2))?);
        assert_eq!(queue::active_adults(tables)?, []);
        Ok(())
    });
    raise(&mut store, security(2), minute(100));
    let told = to(&mut store, minute(100));
    let expected = [members[0], members[1], ADMIN];
    assert!(
        told.len() == 3 && expected.iter().all(|one| told.contains(one)),
        "{told:?}"
    );
    let listed = within(&mut store, |tables| queue::of_account(tables, admin));
    assert!(listed.iter().any(|one| one.queued.alert == security(2)));
}

/// D189: while there is no adult, what is for the adults is told to the instance admin, whose account has it in its list.
/// The first adults have what is open then, and alone what is raised from then on.
#[test]
fn the_instance_admin_stands_in_for_the_first_adults() {
    let mut store = for_admin("push-no-adult");
    within(&mut store, |tables| {
        tables.insert_passkey(&passkey(ella()))?;
        let admin = vilicus_storage::AdministratorRow::new(ella(), noon());
        tables.insert_administrator(&admin).map(drop)
    });
    let listed = |store: &mut CoreStore, account| {
        let list = within(store, |tables| queue::of_account(tables, account));
        let alerts = list.into_iter().map(|one| one.queued.alert);
        alerts.collect::<Vec<Alert>>()
    };
    let over: Alert = AdultsAlert::CertificateExpiring { not_after: noon() }.into();
    raise(&mut store, security(1), noon());
    raise(&mut store, over.clone(), noon());
    raise(&mut store, OF_SECURITY, noon());
    let push = told(&mut store, noon());
    assert_eq!((push.recipient, push.alerts.len()), (ADMIN, 3));
    assert_eq!(listed(&mut store, ella()).len(), 3);
    let renewed = crate::alert::Over::Certificates { before: minute(1) };
    within(&mut store, |tables| queue::end(tables, renewed, minute(1)));

    let adult = AlertRecipient::Member(noe());
    within(&mut store, |tables| {
        tables.insert_passkey(&passkey(noe()))?;
        tables.set_push_destination(&destination(adult, false))
    });
    // The instance admin has it already.
    let push = told(&mut store, minute(2));
    assert_eq!((push.recipient, push.alerts.len()), (adult, 1));
    assert_eq!(listed(&mut store, noe()), [security(1)]);
    assert!(is_quiet(&mut store, minute(3)));

    raise(&mut store, security(2), minute(100));
    assert_eq!(told(&mut store, minute(100)).recipient, adult);
    assert!(is_quiet(&mut store, minute(101)));
    assert_eq!(listed(&mut store, noe()), [security(2), security(1)]);
    assert!(!listed(&mut store, ella()).contains(&security(2)));
}

/// Story 11.7: what is named is in force from the next look on, a push server there or not.
#[test]
fn what_is_named_is_let_through() {
    let servers = Servers::default();
    let core = Core::start(&files(&[]), &servers);
    let named = private_destination("push.home.arpa");
    let core_db = core.core_db.get().expect("open");
    let store = core_db.transaction(move |tables, _| tables.set_private_destination(&named));
    core.runtime.block_on(store).expect("stored");
    until(|| servers.state().named == ["push.home.arpa"]);
}

/// AC1, AC9: a push is the text of its severity and a reference that no other push has.
#[test]
fn a_push_says_nothing_of_its_alert() {
    let servers = Servers::default();
    let core = Core::start(&files(&[destination(ADMIN, false)]), &servers);
    let of_one = |number: usize| {
        until(|| servers.asked("one.example.org").len() == number);
        until(|| core.states() == vec![AlertDeliveryState::Delivered; number]);
        servers.asked("one.example.org")[number - 1].clone()
    };
    core.raise(ORDINARY);
    let ordinary = of_one(1);
    core.raise(OF_SECURITY);
    let security = of_one(2);
    let reference = |body: &str, text: &str| {
        let rest = body.strip_prefix(text).expect("the text").to_owned();
        let reference = rest
            .strip_prefix(" (")
            .and_then(|rest| rest.strip_suffix(')'));
        let reference = reference.expect("a reference").to_owned();
        assert_eq!(reference.len(), text::REFERENCE_LEN);
        reference
    };
    let first = reference(&ordinary, "Vilicus: something needs your attention.");
    let second = reference(&security, "Vilicus: security alert, open the application.");
    assert_ne!(first, second);
}

/// A person who mistyped a host begins again before the first server is given up: that it failed ends its own test.
#[test]
fn a_test_that_fails_late_does_not_end_the_next_one() {
    let servers = Servers::default();
    let core = Core::start(&files(&[]), &servers);
    let wrong = destination(ADMIN, false);
    let right = PushDestinationRow {
        host: "right.example.org".to_owned(),
        ..wrong.clone()
    };
    servers.set(&wrong.host, Sent::Refused);
    servers.state().stuck.push(wrong.host.clone());
    let stage = Arc::clone(&core.stage);
    let first = core.runtime.spawn(async move { stage.test(wrong).await });
    until(|| servers.asked("one.example.org").len() == 1);
    assert_eq!(core.runtime.block_on(core.stage.test(right)), Ok(()));
    servers.state().stuck.clear();
    let first = core.runtime.block_on(first).expect("no panic");
    assert_eq!(first, Err(NotConfirmed::NotSent));
    let body = servers.asked("right.example.org").remove(0);
    let reference = body.split(['(', ')']).nth(1).expect("a reference");
    let confirmed = core.stage.confirm(ADMIN, false, reference);
    assert_eq!(core.runtime.block_on(confirmed), Ok(()));
}

/// AC5: a server that is down is tried until it is back, the second destination meanwhile.
#[test]
fn a_server_that_is_down_is_tried_again() {
    let servers = Servers::default();
    servers.set("one.example.org", Sent::Refused);
    let core = Core::start(&files(&[destination(ADMIN, false)]), &servers);
    core.raise(OF_SECURITY);
    until(|| servers.asked("one.example.org").len() > 3);
    assert_ne!(core.states(), [AlertDeliveryState::Delivered]);
    servers.state().ill.clear();
    until(|| core.states() == [AlertDeliveryState::Delivered]);
}

#[test]
fn the_second_destination_is_tried_when_the_first_fails_only() {
    let servers = Servers::default();
    let both = [destination(ADMIN, false), destination(ADMIN, true)];
    let core = Core::start(&files(&both), &servers);
    core.raise(ORDINARY);
    until(|| core.states() == [AlertDeliveryState::Delivered]);
    assert!(servers.asked("two.example.org").is_empty());
    servers.set("one.example.org", Sent::Unknown);
    core.raise(OF_SECURITY);
    until(|| core.states() == [AlertDeliveryState::Delivered; 2]);
    assert_eq!(servers.asked("two.example.org").len(), 1);
}

/// A server that never answers holds back nobody else, and the alert it had is told again after a restart.
#[test]
fn a_server_that_hangs_holds_back_its_recipient_alone() {
    let member = AlertRecipient::Member(ella());
    let of_member = PushDestinationRow {
        host: "member.example.org".to_owned(),
        ..destination(member, false)
    };
    let paths = files(&[destination(ADMIN, false), of_member]);
    let servers = Servers::default();
    servers.state().stuck.push("one.example.org".to_owned());
    let core = Core::start(&paths, &servers);
    core.raise(OF_SECURITY);
    until(|| servers.asked("one.example.org").len() == 1);
    core.raise(security(1));
    until(|| servers.asked("member.example.org").len() == 1);
    until(|| {
        let mut states = core.states();
        states.sort_by_key(|state| state.as_str());
        states == [AlertDeliveryState::Delivered, AlertDeliveryState::Sending]
    });
    core.end();

    servers.state().stuck.clear();
    let core = Core::start(&paths, &servers);
    until(|| core.states() == [AlertDeliveryState::Delivered; 2]);
    assert_eq!(servers.asked("one.example.org").len(), 2);
    assert_eq!(servers.asked("member.example.org").len(), 1, "once told");
}

/// AC6: what the cap holds is told to the instance admin and recorded, once.
#[test]
fn what_the_cap_holds_is_told_and_recorded_once() {
    let servers = Servers::default();
    let member = AlertRecipient::Member(ella());
    let core = Core::start(&files(&[destination(member, false)]), &servers);
    for number in 1..=3 {
        core.raise(security(number));
        let told = usize::from(number.min(2));
        until(|| servers.asked("one.example.org").len() == told);
        until(|| {
            let states = core.states();
            let delivered = states
                .iter()
                .filter(|one| **one == AlertDeliveryState::Delivered);
            states.len() == usize::from(number) && delivered.count() == told
        });
    }
    let is_held =
        |entry: &&vilicus_proto::audit::AuditEntry| entry.action.as_str() == "notification.send";
    let recorded = || core.writer.entries().iter().filter(is_held).count();
    until(|| recorded() == 1);
    core.core_db.get().expect("open").tick();
    // Many looks later.
    std::thread::sleep(20 * FAST.every);
    assert_eq!(recorded(), 1);
    assert_eq!(servers.asked("one.example.org").len(), 2);
    let queued = core
        .runtime
        .block_on(core.core_db.get().expect("open").alerts());
    let expected = InstanceAdminAlert::NotificationsHeld {
        member: Some(ella()),
    };
    let queued = queued.expect("read");
    let held = queued
        .iter()
        .find(|one| one.alert == expected.clone().into());
    assert_eq!(held.expect("told").times, 1);
}

/// AC4: a destination is kept once the reference of its test was typed, and what waited goes there.
#[test]
fn a_destination_is_kept_once_its_test_was_seen() {
    let servers = Servers::default();
    let core = Core::start(&files(&[]), &servers);
    core.raise(OF_SECURITY);
    let new = destination(ADMIN, false);
    let was_failing = PushDestinationRow {
        failing_since: Some(at_once(noon())),
        ..new.clone()
    };
    let test = |of: &PushDestinationRow| core.runtime.block_on(core.stage.test(of.clone()));
    let confirm = |typed: &str| {
        core.runtime
            .block_on(core.stage.confirm(ADMIN, false, typed))
    };

    servers.set("one.example.org", Sent::Refused);
    assert_eq!(test(&new), Err(NotConfirmed::NotSent));
    assert_eq!(confirm("22222222"), Err(NotConfirmed::NoTest));
    let bad = PushDestinationRow {
        port: 0,
        ..new.clone()
    };
    let refused = NotConfirmed::Destination(DestinationRefused::Port);
    assert_eq!(test(&bad), Err(refused));

    servers.state().ill.clear();
    assert_eq!(test(&was_failing), Ok(()));
    let asked = servers.asked("one.example.org");
    assert_eq!(
        asked.len(),
        2,
        "the tests, and no alert before one was seen"
    );
    let (text, rest) = asked[1].split_once(" (").expect("a reference");
    assert_eq!(text, "Vilicus: something needs your attention.");
    let reference = rest.strip_suffix(')').expect("a reference");
    let wrong = if reference == "22222222" {
        "33333333"
    } else {
        "22222222"
    };
    assert_eq!(confirm(wrong), Err(NotConfirmed::WrongReference));
    let stored = || {
        let reach = core.core_db.get().expect("open").reach();
        core.runtime.block_on(reach).expect("read").0
    };
    assert!(stored().is_empty());
    assert_eq!(confirm(&reference.to_lowercase()), Ok(()));
    assert_eq!(stored(), [new]);
    until(|| core.states() == [AlertDeliveryState::Delivered]);
    assert_eq!(confirm(reference), Err(NotConfirmed::NoTest));
}

fn topics(store: &mut CoreStore) -> Vec<String> {
    let rows = within(store, |tables| former::still_told(tables, noon()));
    rows.into_iter().map(|row| row.topic).collect()
}

/// D207: the places that were replaced wait to be told, as many as there is room for, the earliest first: whoever changes it
/// again and again does not keep the place of its owner from hearing of it.
#[test]
fn a_place_that_was_replaced_is_told_of_it() {
    let mut store = store("push-former");
    let of = |topic: &str| PushDestinationRow {
        topic: topic.to_owned(),
        ..destination(ADMIN, false)
    };
    let change = |store: &mut CoreStore, new: PushDestinationRow| {
        within(store, |tables| {
            former::replaced(tables, &new, noon())?;
            tables.set_push_destination(&new)
        });
    };
    change(&mut store, of("own"));
    assert!(topics(&mut store).is_empty(), "it replaces nothing");
    let other_token = PushDestinationRow {
        token: Some(WipedText::new("b-token".to_owned())),
        ..of("own")
    };
    change(&mut store, other_token);
    assert!(topics(&mut store).is_empty(), "it is the same place");
    for number in 0..former::OF_ONE_RECIPIENT + 3 {
        change(&mut store, of(&format!("other-{number}")));
    }
    let waiting = topics(&mut store);
    assert_eq!(waiting.len(), former::OF_ONE_RECIPIENT);
    assert_eq!(waiting[0], "own");

    // Nobody waits longer than for a day, and somebody else has places of their own.
    let member = destination(AlertRecipient::Member(ella()), false);
    let next = PushDestinationRow {
        topic: "of-ella".to_owned(),
        ..member.clone()
    };
    change(&mut store, member);
    change(&mut store, next);
    assert_eq!(topics(&mut store).len(), waiting.len() + 1);
    let day = i64::try_from(former::TOLD_WITHIN.as_millis()).expect("short");
    let after = UtcMillis::from_millis(noon().as_millis() + day).expect("a time");
    let left = within(&mut store, |tables| former::still_told(tables, after));
    assert!(left.is_empty());
}

/// AC5: the place before gets the text of any alert about security, until its server takes it, and once. What is pushed to
/// the next one waits for nothing.
#[test]
fn the_place_before_is_told_until_its_server_takes_it() {
    let servers = Servers::default();
    let old = destination(ADMIN, false);
    let new = PushDestinationRow {
        host: "three.example.org".to_owned(),
        ..old.clone()
    };
    let core = Core::start(&files(std::slice::from_ref(&old)), &servers);
    servers.set("one.example.org", Sent::Refused);
    assert_eq!(core.runtime.block_on(core.stage.test(new)), Ok(()));
    let asked = servers.asked("three.example.org");
    let (_, rest) = asked[0].split_once('(').expect("a reference");
    let typed = rest.trim_end_matches(')').to_owned();
    assert!(servers.asked("one.example.org").is_empty());
    let confirmed = core.stage.confirm(ADMIN, false, &typed);
    assert_eq!(core.runtime.block_on(confirmed), Ok(()));

    until(|| servers.asked("one.example.org").len() > 2);
    for body in servers.asked("one.example.org") {
        let (text, _) = body.split_once(" (").expect("a reference");
        let expected = text::body(
            Severity::Security,
            Language::English,
            reference().expect("one"),
        );
        assert_eq!(Some(text), expected.split_once(" (").map(|(text, _)| text));
    }
    servers.state().ill.clear();
    let waiting = || {
        let former = core.core_db.get().expect("open").former_destinations();
        core.runtime.block_on(former).expect("read").len()
    };
    until(|| waiting() == 0);
    servers.wait_looks();
    let told = servers.asked("one.example.org").len();
    servers.wait_looks();
    assert_eq!(
        servers.asked("one.example.org").len(),
        told,
        "once it was taken"
    );
}

/// While a push is on its way, nothing else goes to its recipient: the next one tells of what came meanwhile.
#[test]
fn one_push_at_a_time_goes_to_a_recipient() {
    let servers = Servers::default();
    servers.state().stuck.push("one.example.org".to_owned());
    let core = Core::start(&files(&[destination(ADMIN, false)]), &servers);
    core.raise(ORDINARY);
    until(|| servers.asked("one.example.org").len() == 1);
    core.raise(OF_SECURITY);
    // Both alerts are addressed, and the second one could go.
    until(|| core.states().len() == 2);
    servers.wait_looks();
    assert_eq!(servers.asked("one.example.org").len(), 1);
    servers.state().stuck.clear();
    until(|| core.states() == [AlertDeliveryState::Delivered; 2]);
    assert_eq!(servers.asked("one.example.org").len(), 2);
}

/// After a failure the next push waits. A destination that was confirmed since does not.
#[test]
fn a_push_waits_after_a_failure_and_not_for_a_new_destination() {
    let servers = Servers::default();
    servers.set("one.example.org", Sent::Refused);
    let late = Pace {
        again: LONG * 10,
        latest: LONG * 10,
        ..FAST
    };
    let core = Core::start_at(&files(&[destination(ADMIN, false)]), &servers, late);
    core.raise(OF_SECURITY);
    until(|| servers.state().answers == 1);
    until(|| core.states() == [AlertDeliveryState::Pending]);
    servers.wait_looks();
    assert_eq!(servers.asked("one.example.org").len(), 1);

    let new = PushDestinationRow {
        host: "new.example.org".to_owned(),
        ..destination(ADMIN, false)
    };
    assert_eq!(core.runtime.block_on(core.stage.test(new)), Ok(()));
    let body = servers.asked("new.example.org").remove(0);
    let reference = body.split(['(', ')']).nth(1).expect("a reference");
    let confirmed = core.stage.confirm(ADMIN, false, reference);
    assert_eq!(core.runtime.block_on(confirmed), Ok(()));
    until(|| core.states() == [AlertDeliveryState::Delivered]);
}

/// What became of a push is stored as soon as `core.db` can be written: its alerts are not lost as being sent.
#[test]
fn the_end_of_a_push_is_stored_once_it_can_be() {
    let servers = Servers::default();
    servers.state().stuck.push("one.example.org".to_owned());
    let paths = files(&[destination(ADMIN, false)]);
    let mut other = store_of(&paths);
    let core = Core::start(&paths, &servers);
    core.raise(OF_SECURITY);
    until(|| servers.asked("one.example.org").len() == 1);
    // The stage writes at each of its looks, so the lock may take some tries.
    while other
        .transaction(|_| {
            servers.state().stuck.clear();
            until(|| servers.state().answers == 1);
            // Each waits for the lock and gives up, after the end of the push did.
            for _ in 0..3 {
                let turn = core.core_db.get().expect("open").clock_state();
                assert!(core.runtime.block_on(turn).is_err(), "locked");
            }
            Ok::<_, vilicus_storage::Error>(())
        })
        .is_err()
    {}
    drop(other);
    until(|| core.states() == [AlertDeliveryState::Delivered]);
    assert_eq!(servers.asked("one.example.org").len(), 1);
}

/// A destination that is confirmed while the stage gathers what may be reached is among it, as a test or as stored.
#[test]
fn a_destination_that_is_confirmed_stays_allowed() {
    let servers = Servers::default();
    let once = Pace {
        every: LONG * 10,
        ..FAST
    };
    let core = Core::start_at(&files(&[]), &servers, once);
    until(|| servers.state().looks == 1);
    let new = destination(ADMIN, false);
    core.runtime.block_on(async {
        assert_eq!(core.stage.test(new.clone()).await, Ok(()));
        let core_db = core.core_db.get().expect("open");
        let mut allowing = std::pin::pin!(core.stage.allow(core_db));
        let polled = std::future::poll_fn(|context| Poll::Ready(allowing.as_mut().poll(context)));
        // `core.db` may have answered already.
        let is_pending = polled.await.is_pending();
        // As `Stage::confirm` does it, after what the other asked of `core.db`.
        let confirmed = core_db
            .confirm_push_destination(new.clone(), Box::new(|_| Ok(())))
            .await;
        confirmed.expect("stored");
        core.stage.tests().end(ADMIN, false);
        if is_pending {
            allowing.await;
        }
    });
    assert_eq!(servers.state().allowed, ["one.example.org"]);
}

/// Whoever serves the requests of a member has the stage once it runs, and is told so until then.
#[test]
fn a_destination_is_given_by_whoever_serves_a_member() {
    let servers = Servers::default();
    let core = Core::start(&files(&[]), &servers);
    let destinations = Destinations::default();
    let served = destinations.clone();
    let new = |is_second| NewDestination {
        recipient: ADMIN,
        is_second,
        host: "two.example.org".to_owned(),
        port: 8443,
        topic: "a-topic".to_owned(),
        token: Some(WipedText::new("a-token".to_owned())),
        language: Language::French,
    };
    let test = || core.runtime.block_on(served.test(new(true)));
    let confirm = |typed: &str| core.runtime.block_on(served.confirm(ADMIN, true, typed));
    assert_eq!(test(), Err(NotConfirmed::NotSent));
    assert_eq!(confirm("22222222"), Err(NotConfirmed::NoTest));

    destinations.are_of(&core.stage);
    assert_eq!(test(), Ok(()));
    let body = servers.asked("two.example.org").remove(0);
    let reference = body.split(['(', ')']).nth(1).expect("a reference");
    assert_eq!(confirm(reference), Ok(()));
    let core_db = core.core_db.get().expect("open");
    let (stored, _) = core.runtime.block_on(core_db.reach()).expect("read");
    let expected = PushDestinationRow {
        port: 8443,
        language: Language::French,
        confirmed_at: noon(),
        ..destination(ADMIN, true)
    };
    assert_eq!(stored, [expected]);
}

/// A stage that was told to stop begins nothing more.
#[test]
fn a_stage_that_stops_pushes_nothing_more() {
    let servers = Servers::default();
    let core = Core::start(&files(&[destination(ADMIN, false)]), &servers);
    core.stop.begin();
    // Its last look is over.
    std::thread::sleep(20 * FAST.every);
    core.raise(OF_SECURITY);
    std::thread::sleep(20 * FAST.every);
    assert!(servers.asked("one.example.org").is_empty());
}
