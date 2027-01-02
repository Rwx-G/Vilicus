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

/// D208: while every adult is suspended the administrator has what is raised for them, before anything was sent of it too.
#[test]
fn the_administrator_has_it_while_every_adult_is_suspended() {
    let (_, mut store) = new_store("shown-suspended");
    let admin = member(9);
    settle(&mut store, &[ella(), noe()], Some(admin));
    let mut suspend = |adult| {
        within(&mut store, |tables| tables.suspend_member(adult, noon()));
        raise(&mut store, &refused(adult));
        listed(&mut store, admin).alerts.len()
    };
    assert_eq!(suspend(ella()), 0, "noe is there");
    assert_eq!(suspend(noe()), 2);
    assert_eq!(listed(&mut store, ella()).alerts.len(), 2);
}

/// D204: whoever reads of an addition has the names of both, and is told that whoever was not added is no member.
#[test]
fn an_addition_names_both() {
    let (_, mut store) = new_store("shown-addition");
    settle(&mut store, &[ella(), noe()], None);
    let of_ella = |store: &mut CoreStore| listed(store, ella()).alerts.remove(0).subject;
    let added = AdultsAlert::AdultAdded {
        member: noe(),
        by: ella(),
        passkeys: 1,
        devices: 1,
    };
    raise(&mut store, &added.into());
    let AlertSubject::Adults(AlertToAdults::AdultAdded(about)) = of_ella(&mut store) else {
        panic!("another kind");
    };
    assert_eq!(about.member.name.as_deref(), Some(NAME));
    assert!(!about.member.is_you && about.in_name_of.is_you);
    let ended = AdultsAlert::AdditionEnded {
        member: member(7),
        by: ella(),
    };
    raise(&mut store, &ended.into());
    let AlertSubject::Adults(AlertToAdults::AdditionEnded(about)) = of_ella(&mut store) else {
        panic!("another kind");
    };
    assert_eq!((about.member.name, about.in_name_of.is_you), (None, true));
}

/// D213: what was raised, or raised again, while somebody waited stays unseen by them, also when nobody was sent it before
/// they were admitted.
#[test]
fn what_was_raised_before_an_admission_stays_unseen_when_nobody_had_it_yet() {
    let (_, mut store) = new_store("shown-unaddressed");
    settle(&mut store, &[ella()], None);
    raise(&mut store, &AdultsAlert::WrappersMissing.into());
    settle(&mut store, &[noe()], None);
    within(&mut store, |tables| {
        assert!(tables.insert_addition(noe(), ella(), noon())?);
        Ok(())
    });
    raise(&mut store, &AdultsAlert::WrappersMissing.into());
    raise(&mut store, &refused(ella()));
    within(&mut store, |tables| tables.remove_addition(noe()));
    assert_eq!(listed(&mut store, noe()).alerts, []);
    assert_eq!(listed(&mut store, ella()).alerts.len(), 2);
}

/// D213: who waits to be admitted holds no alert in the queue, also not the one about them, which they are shown.
#[test]
fn whoever_waits_holds_no_alert_about_themselves() {
    let (_, mut store) = new_store("shown-own-hold");
    settle(&mut store, &[ella(), noe()], None);
    within(&mut store, |tables| {
        assert!(tables.insert_addition(noe(), ella(), noon())?);
        Ok(())
    });
    raise(&mut store, &refused(noe()));
    let id = all(&mut store)[0].id;
    within(&mut store, |tables| {
        let adults = [ella(), noe()].map(AlertRecipient::Member);
        queue::address(tables, id, &adults, noon())?.expect("addressed");
        for adult in adults {
            queue::begin(tables, id, adult, noon())?.expect("begun");
            let outcome = queue::AttemptOutcome::Delivered;
            queue::finish(tables, id, adult, outcome, noon())?.expect("ended");
        }
        queue::mark_seen(tables, ella(), [(queue::number_of(id), 1)].into_iter())
    });
    assert_eq!(listed(&mut store, noe()).alerts.len(), 1);
    let given = within(&mut store, |tables| tables.oldest_delivered_alert());
    assert_eq!(given, Some(id));
}

/// Story 10.9: who triggered the kill switch is a member, the instance admin or root, and never told as another. Whoever
/// waits to be admitted is told of it when it was done from their session, and of a browser that is theirs.
#[test]
fn the_kill_switch_names_who_did_it_and_a_new_browser_whose_it_is() {
    let (_, mut store) = new_store("shown-kill-switch");
    settle(&mut store, &[ella(), noe()], None);
    let triggered = |member, from_host| -> Alert {
        AdultsAlert::KillSwitchTriggered {
            member,
            from_host,
            at: noon(),
        }
        .into()
    };
    for (member, from_host) in [(Some(ella()), false), (None, false), (None, true)] {
        raise(&mut store, &triggered(member, from_host));
        let subject = listed(&mut store, noe()).alerts.remove(0).subject;
        let AlertSubject::Adults(AlertToAdults::KillSwitchTriggered(about)) = subject else {
            panic!("another kind");
        };
        assert!(match about.by {
            ShownActor::Member(by) => member.is_some() && !by.is_you,
            ShownActor::Administrator => member.is_none() && !from_host,
            ShownActor::Host => from_host,
        });
    }

    let paired = |member| -> Alert {
        AdultsAlert::DevicePaired {
            member,
            passkeys: 1,
            devices: 2,
            at: noon(),
        }
        .into()
    };
    let lifted = AdultsAlert::KillSwitchLifted {
        by: ella(),
        at: noon(),
    };
    for (alert, is_told) in [
        (triggered(Some(noe()), false), true),
        (triggered(Some(ella()), false), false),
        (triggered(None, false), false),
        (triggered(None, true), false),
        (lifted.into(), false),
        (paired(noe()), true),
        (paired(ella()), false),
    ] {
        assert_eq!(alert.is_about(noe()), is_told, "{alert:?}");
    }
}

/// Story 9.9 and D213, point 2: whose account it is that changed is a member or the instance admin, and each change is told
/// as what it is. Whoever waits to be admitted is told of a change of their own, and of no other.
#[test]
fn a_change_of_an_account_names_whose_it_is() {
    let (_, mut store) = new_store("shown-account");
    settle(&mut store, &[ella(), noe()], None);
    let changed = |member, change| -> Alert {
        AdultsAlert::AccountChanged {
            change,
            member,
            passkeys: 2,
            devices: 1,
            at: noon(),
        }
        .into()
    };
    for change in AccountChange::ALL {
        for member in [Some(ella()), None] {
            let alert = changed(member, change);
            let stored = alert.stored_form().parameters;
            raise(&mut store, &alert);
            let subject = listed(&mut store, noe()).alerts.remove(0).subject;
            let AlertSubject::Adults(AlertToAdults::AccountChanged(about)) = &subject else {
                panic!("another kind");
            };
            assert!(match &about.whose {
                ShownActor::Member(whose) => member.is_some() && !whose.is_you,
                ShownActor::Administrator => member.is_none(),
                ShownActor::Host => false,
            });
            assert_eq!((about.passkeys_then, about.devices_then), (2, 1));
            let told = to_json(&about.change).as_str().to_owned();
            let told = told.split('"').nth(3).expect("a kind").to_owned();
            assert!(
                stored.contains(&format!("change={told};")),
                "{told}: {stored}"
            );
        }
        assert!(changed(Some(noe()), change).is_about(noe()));
        assert!(!changed(Some(ella()), change).is_about(noe()));
        assert!(!changed(None, change).is_about(noe()));
    }
}

/// D213 and R234: whoever is added reads what is about themselves until they are admitted, and nothing else of what was
/// told meanwhile after it either. What is raised from then on they have as the others do.
#[test]
fn whoever_is_not_admitted_has_what_is_about_them_alone() {
    let (_, mut store) = new_store("shown-waiting");
    settle(&mut store, &[ella()], Some(member(9)));
    // It waits to be addressed as they are added, and the next one comes after.
    raise(&mut store, &AdultsAlert::WrappersMissing.into());
    settle(&mut store, &[noe()], None);
    within(&mut store, |tables| {
        assert!(tables.insert_addition(noe(), ella(), noon())?);
        Ok(())
    });
    raise(&mut store, &refused(ella()));
    let added = AdultsAlert::AdultAdded {
        member: noe(),
        by: ella(),
        passkeys: 1,
        devices: 1,
    };
    raise(&mut store, &added.into());
    let changed = |member| AdultsAlert::AccountChanged {
        change: AccountChange::PasskeyAdded,
        member: Some(member),
        passkeys: 2,
        devices: 1,
        at: noon(),
    };
    raise(&mut store, &changed(ella()).into());
    raise(&mut store, &changed(noe()).into());
    // It is about them, and says that an adult was suspended (D212).
    let taken_over = AdultsAlert::AdditionTakenOver {
        member: noe(),
        by: ella(),
    };
    raise(&mut store, &taken_over.into());
    let about_them = ["adults.account_changed", "adults.adult_added"];
    for is_addressed in [false, true] {
        if is_addressed {
            within(&mut store, |tables| {
                let adults = [ella(), noe()].map(AlertRecipient::Member);
                for one in queue::all(tables)? {
                    queue::address(tables, one.id, &adults, noon())?.expect("addressed");
                }
                Ok(())
            });
        }
        let list = listed(&mut store, noe());
        assert_eq!(kinds(&list), about_them, "addressed: {is_addressed}");
        assert!(list.is_waiting && list.left_out.all == 0);
        let of_ella = listed(&mut store, ella());
        assert!(of_ella.alerts.len() == 6 && !of_ella.is_waiting);
    }
    // They cannot mark what they are not shown.
    let ids: Vec<_> = all(&mut store).iter().map(|one| one.id).collect();
    let marked = within(&mut store, |tables| {
        let seen = ids.iter().map(|id| (queue::number_of(*id), 1));
        queue::mark_seen(tables, noe(), seen)?;
        tables.alerts_seen(AlertRecipient::Member(noe()))
    });
    assert_eq!(marked.len(), 2);

    within(&mut store, |tables| tables.remove_addition(noe()));
    let admitted = listed(&mut store, noe());
    assert!(!admitted.is_waiting);
    assert_eq!(kinds(&admitted), about_them, "nothing of before");
    raise(&mut store, &refused(ella()));
    assert_eq!(listed(&mut store, noe()).alerts.len(), 3);
    let welcome = AdultsAlert::AdultAdmitted {
        member: noe(),
        by: ella(),
    };
    raise(&mut store, &welcome.into());
    assert_eq!(listed(&mut store, noe()).alerts.len(), 4);
}

/// Story 9.6: what ends an addition is about the one who was added. Who refused them is named as who did it only where a
/// passkey says so: a passphrase at the host is typed by nobody knows whom.
#[test]
fn a_refusal_names_who_did_it_only_where_a_passkey_says_so() {
    let (_, mut store) = new_store("shown-refused");
    settle(&mut store, &[ella(), noe()], None);
    let admitted = AdultsAlert::AdultAdmitted {
        member: noe(),
        by: ella(),
    };
    assert!(Alert::from(admitted).is_about(noe()));
    for from_host in [false, true] {
        let alert: Alert = AdultsAlert::AdultRefused {
            member: member(7),
            by: ella(),
            is_own: true,
            from_host,
        }
        .into();
        assert!(alert.is_about(member(7)) && !alert.is_about(ella()));
        raise(&mut store, &alert);
        let subject = listed(&mut store, noe()).alerts.remove(0).subject;
        let AlertSubject::Adults(AlertToAdults::AdultRefused(about)) = subject else {
            panic!("another kind");
        };
        assert!(about.is_own);
        assert_eq!(about.by.is_some(), !from_host);
        assert_eq!(about.in_name_of.is_some(), from_host);
        assert_eq!(alert.to_string().contains("passphrase"), from_host);
    }
}

/// D213: whoever cannot come in, and whoever is not admitted, holds no alert back from leaving a full queue. That nobody
/// can come in does not let one go that nobody saw.
#[test]
fn only_who_can_come_in_holds_a_security_alert() {
    let mut store = filled("shown-hold", |number| refused(member(number)));
    let lou = member(5000);
    settle(&mut store, &[ella(), noe(), lou], None);
    let oldest: Vec<_> = all(&mut store)[..2].iter().map(|one| one.id).collect();
    within(&mut store, |tables| {
        assert!(tables.insert_addition(lou, ella(), noon())?);
        for id in &oldest {
            let adults = [ella(), noe(), lou].map(AlertRecipient::Member);
            queue::address(tables, *id, &adults, noon())?.expect("addressed");
            for adult in adults {
                queue::begin(tables, *id, adult, noon())?.expect("begun");
                let outcome = queue::AttemptOutcome::Delivered;
                queue::finish(tables, *id, adult, outcome, noon())?.expect("ended");
            }
        }
        Ok(())
    });
    let given = |store: &mut CoreStore| within(store, |tables| tables.oldest_delivered_alert());
    let mark = |store: &mut CoreStore, adult, id| {
        within(store, |tables| {
            queue::mark_seen(tables, adult, [(queue::number_of(id), 1)].into_iter())
        });
    };
    mark(&mut store, ella(), oldest[1]);
    assert_eq!(given(&mut store), None, "noe can come in");
    within(&mut store, |tables| tables.suspend_member(noe(), noon()));
    assert_eq!(given(&mut store), Some(oldest[1]));
    // Once Lou is admitted, what was withheld from them stays so, and they cannot mark it.
    within(&mut store, |tables| tables.remove_addition(lou));
    mark(&mut store, lou, oldest[1]);
    assert_eq!(given(&mut store), Some(oldest[1]));
    // Nobody saw the other one, and nobody can now.
    within(&mut store, |tables| {
        tables.suspend_member(ella(), noon())?;
        tables.remove_alert(oldest[1])
    });
    assert_eq!(given(&mut store), None);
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
        signed_in_at: None,
    };
    within(&mut store, |tables| tables.insert_device(&of_noe));
    let own = listed(&mut store, ella());
    assert_eq!((own.passkeys, own.devices), (1, 0));
    let other = listed(&mut store, noe());
    assert_eq!((other.passkeys, other.devices), (0, 1));
}
