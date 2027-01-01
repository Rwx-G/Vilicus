//! Story 9.9: a member adds and removes passkeys (AC1, AC3, AC4), changes their language (AC6), and learns what is wrong
//! with their account (AC5, AC7).

use vilicus_proto::client::{PasskeyToAdd, PasskeyToRemove, TypedReference};
use vilicus_proto::step_up::StepUpRequest;
use vilicus_types::Language;

use super::finishing::{Made, alone};
use super::unlocking::Home;
use super::*;
use crate::alert::{AccountChange, Alert, InstanceAdminAlert};

use crate::passkeys::soft_authenticator::BACKED_UP;

/// What was told to the adults of the accounts: whose, what, and the passkeys and the devices there are.
type Told = (Option<Id>, AccountChange, u32, u32);

impl Core {
    /// The passkey `soft`, made in the session `secret`, as it is asked to be confirmed.
    pub(super) fn asks_to_add(
        &self,
        secret: &SessionSecret,
        soft: &mut SoftPasskey,
    ) -> Result<StepUpPrompt, ApiError> {
        let made = self.makes(secret, soft)?;
        self.brings(secret, &made)
    }

    fn makes(
        &self,
        secret: &SessionSecret,
        soft: &mut SoftPasskey,
    ) -> Result<PasskeyToAdd, ApiError> {
        let by = self.admitted(secret)?;
        let asked = self.wait(self.access.begin_passkey(&by))?;
        assert_eq!(asked.rp_id, INSTANCE);
        soft.user_handle = asked.user_handle.0.as_slice().try_into().expect("a handle");
        let created = soft.create(&challenge_in(&asked.challenge));
        Ok(PasskeyToAdd {
            registration: asked.registration,
            client_data: ByteString(created.client_data),
            attestation_object: ByteString(created.attestation_object),
        })
    }

    fn brings(
        &self,
        secret: &SessionSecret,
        made: &PasskeyToAdd,
    ) -> Result<StepUpPrompt, ApiError> {
        let by = self.admitted(secret)?;
        self.wait(self.access.begin_to_add_passkey(&by, made))
    }

    pub(super) fn asks_to_remove(
        &self,
        secret: &SessionSecret,
        soft: &SoftPasskey,
    ) -> Result<StepUpPrompt, ApiError> {
        let by = self.admitted(secret)?;
        let asked = PasskeyToRemove {
            credential: ByteString(soft.credential_id.clone()),
        };
        self.wait(self.access.begin_to_remove_passkey(&by, asked))
    }

    /// Adds `number` for whoever is in `secret`, who confirms it with `held`.
    fn adds(&self, secret: &SessionSecret, held: &SoftPasskey, number: u8) -> SoftPasskey {
        let mut soft = SoftPasskey::new(INSTANCE, number);
        let prompt = self.asks_to_add(secret, &mut soft).expect("asked");
        self.step_up(secret, &confirm(&prompt, held))
            .expect("added");
        let owner = self.owners.lock().expect("the owners")[&held.credential_id];
        self.is_of(&soft, owner);
        soft
    }

    /// The credentials that are stored for `member`.
    fn held_by(&self, member: Id) -> Vec<Vec<u8>> {
        let core_db = self.core_db.get().expect("open");
        let rows = self.wait(core_db.passkeys(|tables| tables.passkeys()));
        let rows = rows.expect("read").into_iter();
        rows.filter(|row| row.member == member)
            .map(|row| row.credential_id)
            .collect()
    }

    pub(super) fn told_of_accounts(&self) -> Vec<Told> {
        let core_db = self.core_db.get().expect("open");
        let queued = self.wait(core_db.alerts()).expect("read");
        let of = |alert| match alert {
            Alert::EveryAdult(AdultsAlert::AccountChanged {
                change,
                member,
                passkeys,
                devices,
                ..
            }) => Some((member, change, passkeys, devices)),
            _ => None,
        };
        queued.into_iter().filter_map(|one| of(one.alert)).collect()
    }

    fn notices(&self, secret: &SessionSecret) -> Vec<AccountNotice> {
        self.session(secret).expect("lasts").notices
    }

    /// What `prompt` has its member confirm.
    pub(super) fn action_of(prompt: &StepUpPrompt) -> String {
        let shown: StepUpRequest = wire::decode(&prompt.request.0).expect("a request");
        shown.action.as_str().to_owned()
    }
}

/// AC1, AC3 and AC7: a second passkey is confirmed with the first, signs in then, and the first may go. Each is told with the
/// numbers there are, and is in the audit log.
#[test]
fn a_member_changes_the_passkey_they_have() {
    let core = Core::new("account-passkeys");
    let first = core.register(ella(), 1);
    let secret = core.login(&first);
    assert!(core.notices(&secret).contains(&AccountNotice::OnePasskey));

    let mut second = SoftPasskey::new(INSTANCE, 2);
    let prompt = core.asks_to_add(&secret, &mut second).expect("asked");
    assert_eq!(Core::action_of(&prompt), "member.add_passkey");
    // Nothing is stored before it is confirmed, and that one opens nothing.
    assert_eq!(core.held_by(ella()), [&*first.credential_id]);
    core.is_of(&second, ella());
    let login = core.wait(core.access.login(&core.login_of(&second)));
    assert_eq!(login.map(drop), Err(ApiError::LoginRefused));
    core.step_up(&secret, &confirm(&prompt, &first))
        .expect("added");
    assert_eq!(core.held_by(ella()).len(), 2);
    assert!(!core.notices(&secret).contains(&AccountNotice::OnePasskey));

    let by_second = core.login(&second);
    let prompt = core.asks_to_remove(&by_second, &first).expect("asked");
    assert_eq!(Core::action_of(&prompt), "member.remove_passkey");
    assert_eq!(core.held_by(ella()).len(), 2);
    core.step_up(&by_second, &confirm(&prompt, &second))
        .expect("removed");
    assert_eq!(core.held_by(ella()), [&*second.credential_id]);
    let login = core.wait(core.access.login(&core.login_of(&first)));
    assert_eq!(login.map(drop), Err(ApiError::LoginRefused));
    core.login(&second);

    let told = core.told_of_accounts();
    let of = |change, passkeys| (Some(ella()), change, passkeys, 1);
    assert_eq!(
        told,
        [
            of(AccountChange::PasskeyAdded, 2),
            of(AccountChange::PasskeyRemoved, 1)
        ]
    );
    let done = |action: &str| {
        let deadline = std::time::Instant::now() + LONG;
        let is_it = |entry: &AuditEntry| {
            entry.action.as_str() == action
                && entry.member == Some(ella())
                && entry.outcome == AuditOutcome::Done
        };
        while !core.writer.entries().iter().any(is_it) {
            assert!(std::time::Instant::now() < deadline, "{action}");
            std::thread::sleep(MOMENT);
        }
    };
    done("member.remove_passkey");
    done("member.add_passkey");
}

/// AC1: the last passkey stays, whatever was asked while there were two.
#[test]
fn the_last_passkey_is_not_removed() {
    let core = Core::new("account-last");
    let first = core.register(ella(), 1);
    let other = core.register(noe(), 9);
    let secret = core.login(&first);
    let refused = |soft| core.asks_to_remove(&secret, soft).map(drop);
    assert_eq!(refused(&first), Err(ApiError::PasskeyLast));
    // That of somebody else is none of theirs, and is no spare one either.
    assert_eq!(refused(&other), Err(ApiError::NotFound));

    let second = core.adds(&secret, &first, 2);
    assert_eq!(refused(&other), Err(ApiError::NotFound));
    let one = core.asks_to_remove(&secret, &first).expect("asked");
    core.step_up(&secret, &confirm(&one, &second))
        .expect("removed");
    // Two that were confirmed at once, each with the other one.
    let by = core.admitted(&secret).expect("let in");
    let asked = PasskeyToRemove {
        credential: ByteString(second.credential_id.clone()),
    };
    let last = core.access.remove_passkey(by.handle, ella(), asked);
    assert_eq!(core.wait(last), Err(ApiError::PasskeyLast));
    assert_eq!(core.held_by(ella()), [&*second.credential_id]);
    assert_eq!(core.held_by(noe()), [other.credential_id]);
    assert_eq!(
        core.told_of_accounts().len(),
        2,
        "nobody is told of what was not done"
    );
}

/// AC1: a passkey that is refused at every use is a row like the others. The one that stays has just confirmed the removal,
/// and so works: the one that goes does not confirm it.
#[test]
fn a_passkey_does_not_confirm_its_own_removal() {
    let core = Core::new("account-itself");
    let first = core.register(ella(), 1);
    let secret = core.login(&first);
    let second = core.adds(&secret, &first, 2);
    let prompt = core.asks_to_remove(&secret, &first).expect("asked");
    let itself = core.step_up(&secret, &confirm(&prompt, &first));
    assert_eq!(itself, Err(ApiError::PasskeyConfirmsItself));
    assert_eq!(core.held_by(ella()).len(), 2);
    let prompt = core.asks_to_remove(&secret, &first).expect("asked");
    core.step_up(&secret, &confirm(&prompt, &second))
        .expect("removed");
    assert_eq!(core.held_by(ella()), [&*second.credential_id]);
}

/// A removal that was confirmed in a session that ended before it was made is not made: whoever ended it threw somebody out.
#[test]
fn a_session_that_ended_removes_nothing() {
    let core = Core::new("account-thrown-out");
    let first = core.register(ella(), 1);
    let secret = core.login(&first);
    let second = core.adds(&secret, &first, 2);
    let by = core.admitted(&secret).expect("let in");
    core.logout(&secret);
    let asked = PasskeyToRemove {
        credential: ByteString(second.credential_id),
    };
    let removed = core.access.remove_passkey(by.handle, ella(), asked);
    assert_eq!(core.wait(removed), Err(ApiError::SessionEnded));
    assert_eq!(core.held_by(ella()).len(), 2);
}

/// AC4: a code in the place of the assertion, or an assertion for something else, changes nothing.
#[test]
fn nothing_but_the_passkey_confirms_a_change() {
    let core = Core::new("account-code");
    let first = core.register(ella(), 1);
    let secret = core.login(&first);
    let second = core.adds(&secret, &first, 2);
    let mut third = SoftPasskey::new(INSTANCE, 3);
    let prompts = [
        core.asks_to_remove(&secret, &second).expect("asked"),
        core.asks_to_add(&secret, &mut third).expect("asked"),
    ];
    for prompt in &prompts {
        let mut code = confirm(prompt, &first);
        code.assertion.signature = ByteString(b"492039".to_vec());
        assert_eq!(core.step_up(&secret, &code), Err(ApiError::StepUpRefused));
    }
    // What was signed for an amount removes no passkey.
    let paid = confirm(&core.pay(&secret, 1).expect("asked"), &first);
    let removal = core.asks_to_remove(&secret, &second).expect("asked");
    let swapped = StepUp {
        assertion: paid.assertion,
        ..confirm(&removal, &first)
    };
    assert_eq!(
        core.step_up(&secret, &swapped),
        Err(ApiError::StepUpRefused)
    );
    assert_eq!(core.held_by(ella()).len(), 2);
}

/// What is brought as a passkey is one that was asked for, in time, by that member, and once.
#[test]
fn a_passkey_that_was_not_asked_for_is_refused() {
    let core = Core::new("account-brought");
    let first = core.register(ella(), 1);
    let noes = core.register(noe(), 9);
    let (secret, of_noe) = (core.login(&first), core.login(&noes));
    let over = Err(ApiError::RegistrationExpired);

    let made = core
        .makes(&secret, &mut SoftPasskey::new(INSTANCE, 2))
        .expect("made");
    assert_eq!(core.brings(&of_noe, &made).map(drop), over);
    core.brings(&secret, &made).expect("asked");
    assert_eq!(core.brings(&secret, &made).map(drop), over);

    let mut late = SoftPasskey::new(INSTANCE, 3);
    let made = core.makes(&secret, &mut late).expect("made");
    core.clocks.pass(CEREMONY_LIFETIME);
    assert_eq!(core.brings(&secret, &made).map(drop), over);

    // One whose owner was not verified, and one that there is.
    let mut weak = SoftPasskey::new(INSTANCE, 4);
    weak.flags &= !USER_VERIFIED;
    let refused = Err(ApiError::RegistrationRefused);
    assert_eq!(core.asks_to_add(&secret, &mut weak).map(drop), refused);
    let mut same = SoftPasskey::new(INSTANCE, 9);
    same.credential_id.clone_from(&noes.credential_id);
    assert_eq!(core.asks_to_add(&secret, &mut same).map(drop), refused);
    assert_eq!(core.held_by(ella()), [first.credential_id]);
}

/// Two that are asked for at once with one credential: the second is not stored as it is confirmed.
#[test]
fn a_passkey_is_added_once() {
    let core = Core::new("account-twice");
    let first = core.register(ella(), 1);
    let secret = core.login(&first);
    let prompts = [(); 2].map(|()| {
        let mut soft = SoftPasskey::new(INSTANCE, 2);
        core.asks_to_add(&secret, &mut soft).expect("asked")
    });
    let [one, two] = prompts.map(|prompt| core.step_up(&secret, &confirm(&prompt, &first)));
    assert_eq!((one, two), (Ok(()), Err(ApiError::StepUpFailed)));
    assert_eq!(core.held_by(ella()).len(), 2);
}

/// D207: whoever removes a passkey may have lost it. Every other session of the member ends, with a passkey that was begun
/// there; the one that confirmed goes on, and so does everybody else. Another passkey ends nothing.
#[test]
fn a_removal_ends_the_other_sessions_of_the_member() {
    let core = Core::new("account-sessions");
    let first = core.register(ella(), 1);
    let noes = core.register(noe(), 9);
    let secret = core.login(&first);
    let elsewhere = core.login_on(&core.pair(ella()).expect("paired"), &first);
    let of_noe = core.login(&noes);
    let second = core.adds(&secret, &first, 2);
    assert!(core.session(&elsewhere).is_ok());
    let tokens = core.access.tokens();
    let _acting = [ella(), noe()].map(|member| acting_for(tokens, member));
    core.makes(&elsewhere, &mut SoftPasskey::new(INSTANCE, 3))
        .expect("begun");

    let prompt = core.asks_to_remove(&secret, &first).expect("asked");
    core.step_up(&secret, &confirm(&prompt, &second))
        .expect("removed");
    let ended = core.session(&elsewhere).map(drop);
    assert_eq!(ended, Err(ApiError::SessionEnded));
    assert!(core.access.state().registering.is_empty());
    assert!(core.session(&secret).is_ok());
    assert!(core.session(&of_noe).is_ok());
    // What acted for them was begun by whoever had the passkey, perhaps.
    assert_eq!(tokens.revoke_all_of(ella()), 0);
    assert_eq!(tokens.revoke_all_of(noe()), 1);
}

/// D208: whoever is suspended while they ask changes nothing, whatever their session says still.
#[test]
fn a_suspended_member_changes_nothing_of_their_account() {
    let _alone = alone();
    let home = Home::locked("account-suspended");
    let (core, made, member) = (home.core(), &home.wizard.made, home.ella.member);
    let soft = &home.ella.soft;
    let mut second = SoftPasskey::new(INSTANCE, 7);
    let added = core.asks_to_add(&home.session, &mut second).expect("asked");
    core.step_up(&home.session, &confirm(&added, soft))
        .expect("added");
    let mut third = SoftPasskey::new(INSTANCE, 8);
    let adding = core.asks_to_add(&home.session, &mut third).expect("asked");
    let Ok(vilicus_proto::client::DestinationNext::Confirmed(prompt)) =
        made.test(&home.session, "b-topic")
    else {
        panic!("it is confirmed first");
    };
    core.step_up(&home.session, &confirm(&prompt, soft))
        .expect("sent");
    let stored = || {
        home.wizard.read(move |tables| {
            let topics = tables.push_destinations()?.into_iter().map(|row| row.topic);
            let languages = tables.members()?.into_iter().map(|row| row.language);
            Ok((
                tables.passkeys()?.len(),
                topics.collect::<Vec<_>>(),
                languages.collect::<Vec<_>>(),
            ))
        })
    };
    let before = stored();
    let by = core.admitted(&home.session).expect("let in");
    let core_db = core.core_db.get().expect("open");
    let now = core.clocks.read().wall;
    let suspended = core_db.passkeys(move |tables| tables.suspend_member(member, now));
    assert!(core.wait(suspended).expect("stored"));

    let ended = Err(ApiError::SessionEnded);
    let asked = PasskeyToRemove {
        credential: ByteString(second.credential_id.clone()),
    };
    let removed = core.access.remove_passkey(by.handle, member, asked);
    assert_eq!(core.wait(removed), ended);
    let spoken = core.access.set_language(&by, Language::English);
    assert_eq!(core.wait(spoken).map(drop), ended);
    let typed = TypedReference {
        reference: made.reference(),
    };
    assert!(
        core.wait(core.access.keep_destination(&by, &typed))
            .is_err()
    );
    assert!(
        core.step_up(&home.session, &confirm(&adding, soft))
            .is_err()
    );
    assert_eq!(stored(), before);
}

/// What is confirmed is recorded before it is done, or it is not done.
#[test]
fn a_change_without_its_entry_is_not_made() {
    let core = Core::new("account-unrecorded");
    let first = core.register(ella(), 1);
    let secret = core.login(&first);
    let second = core.adds(&secret, &first, 2);
    let prompt = core.asks_to_remove(&secret, &second).expect("asked");
    core.fill_the_spool(&first);

    let refused = core.step_up(&secret, &confirm(&prompt, &first));
    assert_eq!(refused, Err(ApiError::NotRecorded));
    assert_eq!(core.held_by(ella()).len(), 2);
}

/// FR-10: the profile has the passkeys and the devices of its member, and of nobody else.
#[test]
fn a_profile_is_of_its_member() {
    let core = Core::new("account-profile");
    let mut soft = SoftPasskey::new(INSTANCE, 1);
    soft.flags |= BACKUP_ELIGIBLE | BACKED_UP;
    core.register_it(ella(), &mut soft).expect("registered");
    core.register(noe(), 9);
    let secret = core.login(&soft);
    core.pair(ella()).expect("paired");
    let by = core.admitted(&secret).expect("let in");
    let profile = core.wait(core.access.profile(&by)).expect("read");
    let [own] = &*profile.passkeys else {
        panic!("{} passkeys", profile.passkeys.len());
    };
    assert_eq!(own.credential.0, soft.credential_id);
    assert!(own.is_synced && own.signed_in_at.is_some());
    assert_eq!(profile.devices, 2);
    assert!(profile.destination.is_none());
}

/// The passkey of the administrator is the one that root is about to check: it stays as it is until then.
#[test]
fn the_administrator_changes_no_passkey_while_root_looks() {
    let _alone = alone();
    let made = Made::new("account-admin");
    let (secret, _) = made.finish();
    let core = made.core();
    core.is_of(&made.soft, ella());
    let second = core.adds(&secret, &made.soft, 2);
    let told = core.told_of_accounts();
    // The test pairs a browser with whoever it signs in, beside the one of the setup.
    assert_eq!(told, [(None, AccountChange::PasskeyAdded, 2, 2)]);
    // There is no adult yet, and nobody is told the same twice.
    let core_db = core.core_db.get().expect("open");
    let queued = core.wait(core_db.alerts()).expect("read");
    let is_double = |alert: &Alert| {
        matches!(
            alert,
            Alert::InstanceAdmin(InstanceAdminAlert::AccountChanged { .. })
        )
    };
    assert!(!queued.iter().any(|one| is_double(&one.alert)));

    let mut third = SoftPasskey::new(INSTANCE, 3);
    let prompts = [
        core.asks_to_remove(&secret, &second).expect("asked"),
        core.asks_to_add(&secret, &mut third).expect("asked"),
    ];
    let at = made.row().made_at;
    let looks = core_db.passkeys(move |tables| tables.replace_recovery_code(at));
    core.wait(looks).expect("stored");
    *core.wait(core.access.0.known.lock()) = None;
    for prompt in &prompts {
        let refused = core.step_up(&secret, &confirm(prompt, &made.soft));
        assert_eq!(refused, Err(ApiError::StepUpFailed));
    }
    let is_checked = Err(ApiError::AccountBeingChecked);
    assert_eq!(core.asks_to_remove(&secret, &second).map(drop), is_checked);
    assert_eq!(core.asks_to_add(&secret, &mut third).map(drop), is_checked);
    assert_eq!(core.held_by(ella()).len(), 2);
}

/// AC6: the language is that of the member from the next answer on, on every device, and that of what is pushed to them.
#[test]
fn a_member_changes_their_language() {
    let _alone = alone();
    let home = Home::locked("account-language");
    let core = home.core();
    let elsewhere = home.sign_in_on(&core.pair(home.ella.member).expect("paired"));
    let spoken = |secret: &SessionSecret| match core.session(secret).expect("lasts").account {
        Account::Member(own) => own.language,
        Account::Administrator => panic!("the administrator"),
    };
    assert_eq!(spoken(&elsewhere), Language::French);
    let by = core.admitted(&home.session).expect("let in");
    let said = core.wait(core.access.set_language(&by, Language::English));
    let Account::Member(own) = said.expect("changed").account else {
        panic!("the administrator");
    };
    assert_eq!(own.language, Language::English);
    assert_eq!(spoken(&elsewhere), Language::English);
    let member = home.ella.member;
    let stored = home.wizard.read(move |tables| {
        let rows = tables.push_destinations()?.into_iter();
        let own = rows.filter(|row| row.recipient == AlertRecipient::Member(member));
        let own: Vec<Language> = own.map(|row| row.language).collect();
        let members = tables.members()?.into_iter().map(|row| row.language);
        Ok((own, members.collect::<Vec<_>>()))
    });
    assert_eq!(stored, (vec![Language::English], vec![Language::English]));

    // The administrator has none: their account speaks as the browser does.
    let admin = home.wizard.made.login();
    let by = core.admitted(&admin).expect("let in");
    let refused = core.wait(core.access.set_language(&by, Language::English));
    assert_eq!(refused.map(drop), Err(ApiError::NotFound));
}

/// AC5, FR-56: whoever has a destination changes it as the administrator does, with an action of their own; the place before
/// it is told, and each adult.
#[test]
fn a_member_changes_where_they_are_alerted() {
    let _alone = alone();
    let home = Home::locked("account-destination");
    let (core, made, member) = (home.core(), &home.wizard.made, home.ella.member);
    let sent = made.phone().pushed().len();
    let Ok(vilicus_proto::client::DestinationNext::Confirmed(prompt)) =
        made.test(&home.session, "b-topic")
    else {
        panic!("it is confirmed first");
    };
    assert_eq!(Core::action_of(&prompt), "member.change_destination");
    assert_eq!(made.phone().pushed().len(), sent);
    core.step_up(&home.session, &confirm(&prompt, &home.ella.soft))
        .expect("confirmed");
    let of_theirs = || {
        home.wizard.read(move |tables| {
            let own = AlertRecipient::Member(member);
            let topics = tables.push_destinations()?.into_iter();
            let topics = topics.filter(|row| row.recipient == own);
            let former = tables.former_destinations()?.into_iter();
            Ok((
                topics.map(|row| row.topic).collect::<Vec<_>>(),
                former.map(|row| row.topic).collect::<Vec<_>>(),
            ))
        })
    };
    let before = (vec!["of-ella".to_owned()], Vec::new());
    assert_eq!(of_theirs(), before);
    let reference = made.reference();
    let wrong = if reference == "22222222" {
        "33333333"
    } else {
        "22222222"
    };
    let refused = made.type_reference(&home.session, wrong).map(drop);
    assert_eq!(refused, Err(ApiError::PushReferenceRefused));
    assert_eq!(of_theirs(), before);
    made.type_reference(&home.session, &reference)
        .expect("kept");
    assert_eq!(
        of_theirs(),
        (vec!["b-topic".to_owned()], vec!["of-ella".to_owned()])
    );
    let told = core.told_of_accounts();
    assert_eq!(told, [(Some(member), AccountChange::Destination, 1, 1)]);
    let of_destination = |action: &str| action.contains("destination");
    let entries = home.wizard.entries_like(member, of_destination, 2);
    assert!(entries.iter().any(|action| action == "member.destination"));
    // What the administrator has is theirs.
    assert_eq!(
        made.topics()
            .iter()
            .filter(|topic| *topic == "a-topic")
            .count(),
        1
    );
}

/// AC5 for the administrator: the place before is told, and so is whoever stands in for the adults.
#[test]
fn the_place_before_of_the_administrator_is_told() {
    let _alone = alone();
    let made = Made::new("account-admin-destination");
    let (secret, _) = made.finish();
    made.confirm_destination(&secret);
    let core = made.core();
    let former = || {
        let core_db = core.core_db.get().expect("open");
        let rows = core.wait(core_db.passkeys(|tables| tables.former_destinations()));
        let rows = rows.expect("read").into_iter();
        rows.map(|row| (row.recipient, row.topic))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        (former(), core.told_of_accounts()),
        (Vec::new(), Vec::new())
    );
    let Ok(vilicus_proto::client::DestinationNext::Confirmed(prompt)) =
        made.test(&secret, "b-topic")
    else {
        panic!("it is confirmed first");
    };
    core.step_up(&secret, &confirm(&prompt, &made.soft))
        .expect("confirmed");
    assert_eq!(
        (former(), core.told_of_accounts()),
        (Vec::new(), Vec::new())
    );
    made.type_reference(&secret, &made.reference())
        .expect("kept");
    assert_eq!(
        former(),
        [(AlertRecipient::InstanceAdmin, "a-topic".to_owned())]
    );
    let told = core.told_of_accounts();
    assert_eq!(told, [(None, AccountChange::Destination, 1, 1)]);
}

/// FR-56: an adult without a working destination for a day hears of it on every page, and before anything else.
#[test]
fn a_member_whom_no_alert_reaches_is_told() {
    let _alone = alone();
    let home = Home::locked("account-unreached");
    let (core, member) = (home.core(), home.ella.member);
    let one_passkey = [AccountNotice::OnePasskey];
    assert_eq!(core.notices(&home.session), one_passkey);
    let fails = core.core_db.get().expect("open").passkeys(move |tables| {
        let own = AlertRecipient::Member(member);
        let mut rows = tables.push_destinations()?.into_iter();
        let row = rows.find(|row| row.recipient == own).expect("one");
        let since = Some(tables.moment(noon())?);
        tables.set_push_destination(&vilicus_storage::PushDestinationRow {
            failing_since: since,
            ..row
        })
    });
    core.wait(fails).expect("stored");
    assert_eq!(
        core.notices(&home.session),
        one_passkey,
        "not for a day yet"
    );
    core.clocks.pass(Duration::from_secs(25 * 60 * 60));
    let session = home.sign_in_on(&home.ella.device);
    let expected = [AccountNotice::NoDestination, AccountNotice::OnePasskey];
    assert_eq!(core.notices(&session), expected);
}
