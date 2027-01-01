//! Story 9.16: what an account is given of the alerts that are for it.

use vilicus_proto::client::to_json;
use vilicus_storage::{AdministratorRow, AlertRecipient, CoreStore, DeviceRow, MemberRow};
use vilicus_types::{InstanceName, Language};

use super::super::queue::ALERT_QUEUE_MAX;
use super::super::tests::{
    ADMIN, all, deliver, faulted, filled, find, member, new_store, not_served, raise, refused,
    samples, within,
};
use super::*;
use crate::push::tests::passkey;
use crate::record::tests::noon;
use crate::record::tests_call::{ella, noe};

/// A name that would be markup, were it shown as such.
const NAME: &str = "<img src=x>\u{202e}";

fn settle(store: &mut CoreStore, adults: &[Id], admin: Option<Id>) {
    within(store, |tables| {
        for id in adults {
            tables.insert_passkey(&passkey(*id))?;
            tables.insert_member(&MemberRow {
                id: *id,
                name: NAME.to_owned(),
                language: Language::French,
                enrolled_at: noon(),
            })?;
        }
        if let Some(admin) = admin {
            tables.insert_passkey(&passkey(admin))?;
            tables.insert_administrator(&AdministratorRow::new(admin, noon()))?;
        }
        Ok(())
    });
}

fn listed(store: &mut CoreStore, account: Id) -> AlertList {
    within(store, |tables| of_account(tables, account))
}

fn kinds(list: &AlertList) -> Vec<String> {
    let kind = |one: &ShownAlert| kind_of(&one.subject);
    list.alerts.iter().map(kind).collect()
}

fn json_of(subject: &AlertSubject) -> String {
    to_json(subject).as_str().to_owned()
}

/// `<audience>.<kind>`, as the client reads it.
fn kind_of(subject: &AlertSubject) -> String {
    let json = json_of(subject);
    let kinds = json.split("\"kind\":\"").skip(1).take(2);
    let kinds = kinds.filter_map(|rest| rest.split('"').next());
    kinds.collect::<Vec<_>>().join(".")
}

/// AC3: a client has each kind under the name that the queue stores it under, and apart from the other audience.
#[test]
fn every_kind_has_its_form_under_its_own_name() {
    let names = Names {
        reader: ella(),
        names: HashMap::new(),
    };
    for alert in samples() {
        let audience = match alert {
            Alert::EveryAdult(_) => "adults",
            Alert::InstanceAdmin(_) => "administrator",
        };
        let expected = format!("{audience}.{}", alert.stored_form().kind);
        assert_eq!(kind_of(&names.subject(&alert)), expected);
    }
}

/// AC2: a name is given as it was typed, in a field of its own, and nobody is named by their id. Nothing of the sentences
/// of the log is sent.
#[test]
fn what_somebody_typed_is_a_field_and_no_id_is_sent() {
    let host = "call.the.bank.example";
    let names = Names {
        reader: noe(),
        names: HashMap::from([(ella(), NAME.to_owned())]),
    };
    let named = names.subject(&refused(ella()));
    let AlertSubject::Adults(AlertToAdults::MemberKeyRefused(about)) = &named else {
        panic!("another kind");
    };
    assert_eq!(about.member.name.as_deref(), Some(NAME));
    assert!(!about.member.is_you);
    let set = AdultsAlert::AuditSinkUnreached {
        host: InstanceName::new(host).expect("a name"),
        port: 443,
    };
    let AlertSubject::Adults(AlertToAdults::AuditSinkUnreached(about)) = names.subject(&set.into())
    else {
        panic!("another kind");
    };
    assert_eq!((about.host.as_str(), about.port), (host, 443));
    for alert in samples() {
        let json = json_of(&names.subject(&alert));
        let sentence = alert.to_string();
        assert!(!json.contains(&sentence), "{json}");
        for id in [ella(), noe()] {
            // The number of a dead letter is an id too, and names nobody.
            let is_named = json.contains(&format!("\"dead_letter\":\"{id}\""));
            assert!(is_named || !json.contains(&id.to_string()), "{json}");
        }
    }
    let gone = names.member(member(7));
    assert_eq!((gone.name, gone.is_you), (None, false));
    assert!(names.member(noe()).is_you);
}

/// AC1: an alert is for the account of its audience alone, before anything was sent of it and after.
#[test]
fn each_account_has_its_own() {
    let (_, mut store) = new_store("shown-own");
    let admin = member(9);
    settle(&mut store, &[ella(), noe()], Some(admin));
    raise(&mut store, &refused(ella()));
    raise(&mut store, &faulted("tasks"));
    for _ in 0..2 {
        for adult in [ella(), noe()] {
            let list = listed(&mut store, adult);
            assert_eq!(kinds(&list), ["adults.member_key_refused"]);
        }
        let of_admin = listed(&mut store, admin);
        assert_eq!(kinds(&of_admin), ["administrator.module_faulted"]);
        // Nobody's account, and one that has no passkey.
        assert_eq!(listed(&mut store, member(3)).alerts, []);
        let ids: Vec<_> = all(&mut store).iter().map(|one| one.id).collect();
        if all(&mut store)[0].deliveries.is_empty() {
            let adults = [ella(), noe()].map(AlertRecipient::Member);
            within(&mut store, |tables| {
                queue::address(tables, ids[0], &adults, noon())
            })
            .expect("addressed");
            deliver(&mut store, ids[1], ADMIN);
        }
    }
}

/// An adult who came later is not shown what was for those before them.
#[test]
fn an_older_alert_is_not_shown_to_who_came_after_it() {
    let (_, mut store) = new_store("shown-later");
    settle(&mut store, &[ella()], Some(member(9)));
    raise(&mut store, &refused(ella()));
    let id = all(&mut store)[0].id;
    deliver(&mut store, id, AlertRecipient::Member(ella()));
    settle(&mut store, &[noe()], None);
    assert_eq!(listed(&mut store, noe()).alerts, []);
    assert_eq!(listed(&mut store, ella()).alerts.len(), 1);

    // Nor do they leave a mark on it.
    let number = queue::number_of(id);
    for (adult, kept) in [(noe(), vec![]), (ella(), vec![(id, 1)])] {
        let of_them = within(&mut store, |tables| {
            queue::mark_seen(tables, adult, [(number, 1)].into_iter())?;
            tables.alerts_seen(AlertRecipient::Member(adult))
        });
        assert_eq!(of_them, kept);
    }
}

/// D189: while there is no adult the administrator has what is for them, and the first adult has it at once, unless it is
/// over.
#[test]
fn the_administrator_stands_in_until_there_is_an_adult() {
    let (_, mut store) = new_store("shown-stands-in");
    let admin = member(9);
    settle(&mut store, &[], Some(admin));
    raise(&mut store, &refused(ella()));
    assert_eq!(listed(&mut store, admin).alerts.len(), 1);
    let id = all(&mut store)[0].id;
    deliver(&mut store, id, ADMIN);
    settle(&mut store, &[noe()], None);
    assert_eq!(listed(&mut store, noe()).alerts.len(), 1);
    assert_eq!(listed(&mut store, admin).alerts.len(), 1, "they have it");
    within(&mut store, |tables| tables.end_alert(id, noon()));
    assert_eq!(listed(&mut store, noe()).alerts, []);
}

fn later(number: i64) -> UtcMillis {
    UtcMillis::from_millis(noon().as_millis() + number).expect("a time")
}

/// AC1 and AC8: the last raised comes first, and with too many for an answer what is not seen has its place, about
/// security first. What is left out is counted, and comes once the others are seen.
#[test]
fn an_answer_leaves_out_no_security_alert_without_saying_so() {
    let (_, mut store) = new_store("shown-many");
    let admin = member(9);
    settle(&mut store, &[], Some(admin));
    let security = ALERT_LIST_MAX as u64 + 5;
    within(&mut store, |tables| {
        for number in 0..security {
            let at = later(i64::try_from(number).expect("small"));
            queue::raise(tables, &refused(member(100 + number)), 1, at)?;
        }
        // They are newer than all those.
        for number in 0..3 {
            queue::raise(tables, &not_served(number), 1, later(1_000_000))?;
        }
        Ok(())
    });
    let first = listed(&mut store, admin);
    assert_eq!(first.alerts.len(), ALERT_LIST_MAX);
    assert!(first.alerts.iter().all(|one| one.is_security));
    let raised: Vec<_> = first.alerts.iter().map(|one| one.last_raised_at).collect();
    assert!(raised.is_sorted_by(|one, next| one > next));
    let newest = i64::try_from(security).expect("small") - 1;
    assert_eq!(raised[0], later(newest), "the oldest are left out");
    let left = |all, security| UnseenAlerts { all, security };
    assert_eq!((first.left_out, first.left_out_seen), (left(8, 5), 0));

    let seen: Vec<_> = first.alerts.iter().map(|one| (one.id, one.times)).collect();
    within(&mut store, |tables| {
        queue::mark_seen(tables, admin, seen.iter().copied())
    });
    let next = listed(&mut store, admin);
    let unseen = next.alerts.iter().filter(|one| !one.is_seen).count();
    assert_eq!(unseen, 8);
    assert!(!next.alerts[0].is_security, "the newest of all");
    assert_eq!((next.left_out, next.left_out_seen), (left(0, 0), 8));
}

/// AC8: an alert about security leaves a full queue once each recipient with an account saw it as it is, and not before.
#[test]
fn a_security_alert_stays_until_everybody_saw_it() {
    let mut store = filled("shown-room", |number| match number {
        0 => refused(ella()),
        _ => refused(member(number)),
    });
    settle(&mut store, &[ella(), noe()], None);
    let (id, gone) = (all(&mut store)[0].id, member(5000));
    let send = |store: &mut CoreStore| {
        within(store, |tables| {
            let adults = [ella(), noe(), gone].map(AlertRecipient::Member);
            queue::address(tables, id, &adults, noon())?.expect("addressed");
            for adult in adults {
                queue::begin(tables, id, adult, noon())?.expect("begun");
                let outcome = queue::AttemptOutcome::Delivered;
                queue::finish(tables, id, adult, outcome, noon())?.expect("ended");
            }
            Ok(())
        });
    };
    send(&mut store);
    let number = queue::number_of(id);
    let mut more = 6000;
    let mut stays = |store: &mut CoreStore| {
        more += 1;
        raise(store, &refused(member(more)));
        find(&all(store), &refused(ella())).is_some()
    };
    assert!(stays(&mut store), "sent, and not seen");
    let mark = |store: &mut CoreStore, adult, times| {
        within(store, |tables| {
            queue::mark_seen(tables, adult, [(number, times)].into_iter())
        });
    };
    mark(&mut store, ella(), 1);
    assert!(stays(&mut store), "noe did not see it");
    raise(&mut store, &refused(ella()));
    send(&mut store);
    mark(&mut store, noe(), 2);
    assert!(stays(&mut store), "ella saw it as it was before");
    mark(&mut store, ella(), 2);
    assert!(!stays(&mut store));
    assert!(all(&mut store).len() as u64 > ALERT_QUEUE_MAX);
}

/// AC8: one that was sent to the administrator stays until they saw it, as they have no row among the members.
#[test]
fn a_security_alert_stays_until_the_administrator_saw_it() {
    let mut store = filled("shown-room-admin", |number| refused(member(number)));
    let admin = member(5000);
    settle(&mut store, &[], Some(admin));
    let id = all(&mut store)[0].id;
    deliver(&mut store, id, ADMIN);
    raise(&mut store, &refused(member(6001)));
    assert!(find(&all(&mut store), &refused(member(0))).is_some());
    within(&mut store, |tables| {
        queue::mark_seen(tables, admin, [(queue::number_of(id), 1)].into_iter())
    });
    raise(&mut store, &refused(member(6002)));
    assert!(find(&all(&mut store), &refused(member(0))).is_none());
}

/// AC9: each account has its own numbers.
#[test]
fn the_list_has_the_ways_in_of_its_account() {
    let (_, mut store) = new_store("shown-ways-in");
    settle(&mut store, &[ella()], None);
    let of_noe = DeviceRow {
        id: member(7),
        member: noe(),
        public_key: [4; 65],
        registered_at: noon(),
    };
    within(&mut store, |tables| tables.insert_device(&of_noe));
    let own = listed(&mut store, ella());
    assert_eq!((own.passkeys, own.devices), (1, 0));
    let other = listed(&mut store, noe());
    assert_eq!((other.passkeys, other.devices), (0, 1));
}
