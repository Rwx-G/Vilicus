//! Story 9.7: a further browser is paired from the host, through the service of the administration socket and what the
//! page of that browser asks.

use vilicus_proto::admin::{AdminReply, AdminRequest, MemberToSuspend, PairedCounts};
use vilicus_proto::client::{
    DestinationNext, DeviceToPair, DeviceToRemove, PairingState, RemovedDevice,
};
use vilicus_proto::pairing::{PairingCode, PairingNumber, SentCode, number_bytes};
use vilicus_types::{ErrorCode, PAIRING_CODE_LIFETIME, PAIRING_NUMBER_WAIT, UtcMillis};

use super::at_host::NOES;
use super::*;
use crate::alert::queue;
use crate::keys::tests::secret_text;
use crate::passkeys::access::kill_switch::Triggered;
use crate::passkeys::access::pairing::CannotPair;
use crate::passkeys::access::unlocking::TOLD_FROM;
use crate::push::tests::at_once;
use crate::sockets::admin::AdminRefused;

/// What a code is refused with, whatever is wrong with it.
const REFUSED: ApiError = ApiError::PairingCodeRefused;

/// What `device` sends with `code`.
fn brought(device: &SoftDevice, code: &PairingCode) -> DeviceToPair {
    let key = device.public_key();
    DeviceToPair {
        code: code.sent().to_text(),
        device_key: ByteString(key.to_vec()),
        device_proof: ByteString(device.sign(&possession_bytes(code.sent().digits(), key))),
    }
}

/// The number a page shows for the key of `device`.
fn number_of(device: &SoftDevice, code: &PairingCode) -> PairingNumber {
    let bytes = number_bytes(device.public_key());
    PairingNumber::of(&vilicus_crypto::pairing_mac(code.digits(), &bytes))
}

/// `code` with another secret, or with another handle.
fn beside(code: &PairingCode, place: usize) -> PairingCode {
    let mut digits = *code.digits();
    digits[place] = if digits[place] == b'9' {
        b'0'
    } else {
        digits[place] + 1
    };
    PairingCode::from_text(str::from_utf8(&digits).expect("digits")).expect("a code")
}

impl Home {
    pub(super) fn root(
        &self,
        asked: AdminRequest,
        typed: Option<&str>,
    ) -> Result<AdminReply, AdminRefused> {
        let service = self.wizard.admin_service();
        let answered = service.answer_to(asked, typed.map(secret_text));
        self.core().wait(answered)
    }

    fn code_for(&self, member: Id, passphrase: &str) -> Result<PairingCode, AdminRefused> {
        let begun = self.root(AdminRequest::BeginPairing { member }, Some(passphrase));
        begun.map(|reply| match reply {
            AdminReply::PairingBegun(pending) => {
                assert_eq!(pending.seconds_left, PAIRING_CODE_LIFETIME.as_secs());
                pending.code
            }
            other => panic!("{other:?}"),
        })
    }

    fn code(&self) -> PairingCode {
        self.code_for(self.ella.member, PASSPHRASE).expect("theirs")
    }

    fn bring(&self, device: &SoftDevice, code: &PairingCode) -> Result<Id, ApiError> {
        let access = &self.core().access;
        let opened = self
            .core()
            .wait(access.open_pairing(&brought(device, code)));
        opened.map(|pending| pending.device)
    }

    pub(super) fn types(&self, number: PairingNumber) -> Result<PairedCounts, AdminRefused> {
        let confirmed = self.root(AdminRequest::ConfirmPairing { number }, None);
        confirmed.map(|reply| match reply {
            AdminReply::DevicePaired(counts) => counts,
            other => panic!("{other:?}"),
        })
    }

    /// What the check at the end asks of the Core: whether what was paired has a session.
    pub(super) fn is_seen(&self) -> Result<bool, AdminRefused> {
        let member = self.ella.member;
        let seen = self.root(AdminRequest::PairedSignedIn { member }, None);
        seen.map(|reply| match reply {
            AdminReply::SignedIn(is_seen) => is_seen,
            other => panic!("{other:?}"),
        })
    }

    /// Root had the Gateway started again, and the sessions of what was paired end.
    pub(super) fn is_signed_out(&self) {
        let member = self.ella.member;
        let signed_out = self.root(AdminRequest::PairedSignOut { member }, None);
        assert_eq!(signed_out, Ok(AdminReply::PairedSignedOut));
        self.core().clocks.pass(MOMENT);
    }

    /// A sign-in on `device`, with the challenge `asked`.
    pub(super) fn signs_in_with(
        &self,
        asked: &LoginChallenge,
        device: &SoftDevice,
    ) -> Result<SessionSecret, ApiError> {
        let core = self.core();
        let login = login_for(asked, &self.ella.soft, core.proof_of(device));
        let opened = core.wait(core.access.login(&login));
        opened.map(|opened| opened.secret)
    }

    pub(super) fn to_check(&self) -> Option<Id> {
        match self.root(AdminRequest::DeviceToCheck, None) {
            Ok(AdminReply::DeviceToCheck { member }) => member.map(|found| {
                assert_eq!(found.name, "Ella");
                found.id
            }),
            other => panic!("{other:?}"),
        }
    }

    fn state(&self, device: Id) -> PairingState {
        let access = &self.core().access;
        self.core().wait(access.pairing(device)).expect("told")
    }

    /// Those of the members: the administrator has one too.
    pub(super) fn devices(&self) -> Vec<DeviceRow> {
        let admin = self.wizard.made.row().member;
        let mut devices = self.wizard.read(|tables| tables.devices());
        devices.retain(|row| row.member != admin);
        devices
    }

    pub(super) fn suspends_themselves(&self) {
        let asked = AdminRequest::SuspendMember(MemberToSuspend {
            member: self.ella.member,
            by: self.ella.member,
            leaves_nobody: true,
        });
        let suspended = self.root(asked, Some(PASSPHRASE));
        assert_eq!(suspended, Ok(AdminReply::MemberSuspended));
    }

    /// A browser that brought a code, up to where its number is typed.
    pub(super) fn claimed(&self) -> (SoftDevice, PairingNumber) {
        let (code, device) = (self.code(), SoftDevice::new());
        let id = self.bring(&device, &code).expect("brought");
        let number = number_of(&device, &code);
        (SoftDevice { id, ..device }, number)
    }
}

/// AC1, AC2 and AC4: the passphrase, the code and the number pair a browser, in which the member signs in with the passkey
/// they have. Nothing is unlocked by it. The log and every adult are told, with how many ways in there are.
#[test]
fn a_member_pairs_a_further_browser() {
    let _alone = alone();
    let home = Home::locked("pair-whole");
    let member = home.ella.member;
    let before = home.core().writer.entries().len();
    let code = home.code();
    assert_eq!(home.minutes(), None);
    assert_eq!(home.wizard.rooms.are_open(member), [false, false]);

    let device = SoftDevice::new();
    let id = home.bring(&device, &code).expect("brought");
    let device = SoftDevice { id, ..device };
    // It is a device of nobody yet.
    assert_eq!(home.state(id), PairingState::Waiting);
    assert_eq!(home.devices().len(), 1);
    let nonce = home.core().access.begin_device_login(id).expect("a nonce");
    let asked = home.core().begin_login();
    let login = login_for(&asked, &home.ella.soft, device.proof(&nonce));
    let refused = home.core().wait(home.core().access.login(&login));
    assert_eq!(refused.map(drop), Err(ApiError::DeviceNotPaired));

    let counts = home.types(number_of(&device, &code)).expect("paired");
    let (passkeys, devices) = (1, 2);
    assert_eq!(counts, PairedCounts { passkeys, devices });
    let paired = |home: &Home| match home.state(id) {
        PairingState::Paired(own) => assert_eq!(own.user_handle.0, home.ella.soft.user_handle),
        other => panic!("{other:?}"),
    };
    paired(&home);
    home.is_signed_out();
    home.sign_in_on(&device);
    assert_eq!(home.is_seen(), Ok(true));

    let entries = home.core().writer.wait_for(before + 6).split_off(before);
    let of = |action: &str| -> Vec<_> {
        let is_it = |entry: &&AuditEntry| entry.action.as_str() == action;
        let found = entries.iter().filter(is_it);
        found
            .map(|entry| (entry.member, entry.outcome.clone()))
            .collect()
    };
    let done = AuditOutcome::Done;
    for (action, member) in [
        ("device.pair", Some(member)),
        ("member.open_pairing", Some(member)),
        ("device.confirm_pairing", Some(member)),
        ("member.add_device_from_host", Some(member)),
    ] {
        assert_eq!(of(action), [(member, done.clone())], "{action}");
    }
    let row = home.devices().into_iter().find(|row| row.id == id);
    let at = row.expect("stored").registered_at;
    let told = AdultsAlert::DevicePaired {
        member,
        passkeys,
        devices,
        at,
    };
    let queued = home.wizard.read(queue::all);
    let alerts = queued.iter().filter(|one| one.alert == told.clone().into());
    assert_eq!(alerts.count(), 1);

    // It is good once, and what became of it is known after a restart.
    assert_eq!(home.bring(&device, &code), Err(REFUSED));
    let again = home.types(number_of(&device, &code));
    assert_eq!(again, Err(AdminRefused::NoPairing));
    let mut home = home;
    home.starts_again();
    paired(&home);
    home.sign_in_on(&device);
}

/// With Story 10.9: the kill switch stops what acts for the members and not the members. While it holds, and when it is
/// triggered once more in between, they pair a browser and sign in there after the check. What it locked stays locked, and
/// it goes on to hold.
#[test]
fn a_browser_is_paired_while_the_kill_switch_holds() {
    let _alone = alone();
    let home = Home::locked("pair-stopped");
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    assert_eq!(home.triggers(), Triggered::Recorded);
    let (device, number) = home.claimed();
    assert_eq!(home.triggers(), Triggered::Recorded);
    home.types(number).expect("paired");

    // The check ends the sessions of that browser alone, and the one that the member has beside it goes on, locked.
    home.is_signed_out();
    home.sign_in_on(&device);
    assert_eq!(home.is_seen(), Ok(true));
    assert_eq!(home.minutes(), None);
    home.wizard.has_partitions(home.ella.member, false);
    assert!(home.core().access.tokens().stopped().is_some());
    assert_eq!(home.unlock(PASSPHRASE, HOUR), Ok(Some(HOUR)));
}

/// AC1, and the passphrase of another adult (D77): each pairs for themselves alone.
#[test]
fn only_their_own_passphrase_gives_a_code() {
    let _alone = alone();
    let mut home = Home::locked("pair-other-adult");
    home.has_noe();
    let ella = home.ella.member;
    let wrong = Err(AdminRefused::WrongPassphrase);
    let pass = |home: &Home| {
        let access = &home.core().access;
        access.pass_delays_for_tests(PASSPHRASE_BACKOFF_MAX);
    };
    for (member, passphrase) in [(ella, NOES), (noe(), PASSPHRASE), (ella, WRONG), (ella, "")] {
        assert_eq!(home.code_for(member, passphrase), wrong);
        pass(&home);
    }
    let nobody = home.code_for(new_id(), PASSPHRASE);
    assert_eq!(nobody, Err(AdminRefused::NoSuchMember));
    // The administrator is no member, and has none.
    let admin = home.wizard.made.row().member;
    let refused = home.code_for(admin, PASSPHRASE);
    assert_eq!(refused, Err(AdminRefused::NoSuchMember));
    let refused = home.root(AdminRequest::BeginPairing { member: ella }, None);
    assert_eq!(refused, Err(AdminRefused::NoSecret));
    assert!(home.core().access.state().pairing.is_none_for_tests());
    // What was wrong is an entry of the member it was typed for.
    let is_one = |action: &str| action == "member.add_device_from_host";
    let count = home.wizard.entries_like(noe(), is_one, 1).len();
    assert_eq!(count, 1);

    let code = home.code_for(noe(), NOES).expect("theirs");
    let device = SoftDevice::new();
    let id = home.bring(&device, &code).expect("brought");
    let counts = home.types(number_of(&device, &code)).expect("paired");
    assert_eq!((counts.passkeys, counts.devices), (0, 1));
    let row = home.devices().into_iter().find(|row| row.id == id);
    assert_eq!(row.expect("stored").member, noe());
}

/// A wrong passphrase has the next one at the host wait, the right one too.
#[test]
fn a_wrong_passphrase_has_the_next_one_wait() {
    let _alone = alone();
    let home = Home::locked("pair-delay");
    let member = home.ella.member;
    let wrong = home.code_for(member, WRONG);
    assert_eq!(wrong, Err(AdminRefused::WrongPassphrase));
    home.holds_the_delays();
    let early = home.code_for(member, PASSPHRASE);
    assert_eq!(early, Err(AdminRefused::PassphraseTooSoon));
    home.core().access.pass_delays_for_tests(LONG * 61);
    home.code();
}

/// D206, point 3: a `wrappers.db` that was put back answers for no passphrase, not even the one that opens it.
#[test]
fn keys_that_were_put_back_give_no_code() {
    let _alone = alone();
    let home = Home::locked("pair-older");
    let member = home.ella.member;
    let core_db = home.core().core_db.get().expect("open");
    let raised = core_db.raise_confirmed_version(member, 2);
    home.core().wait(raised).expect("raised");
    let refused = home.code_for(member, PASSPHRASE);
    assert_eq!(refused, Err(AdminRefused::KeysRefused));
    assert!(home.core().access.state().pairing.is_none_for_tests());
}

/// AC2: the number is that of the key the Core was sent. Whoever brings their own with a code they saw has another one, and
/// after a few numbers no browser is paired.
#[test]
fn a_key_with_another_number_is_not_paired() {
    let _alone = alone();
    let home = Home::locked("pair-number");
    let number = PairingNumber::of(&[0; 32]);
    assert_eq!(home.types(number), Err(AdminRefused::NoPairing));
    let code = home.code();
    let (theirs, own) = (SoftDevice::new(), SoftDevice::new());
    for _ in 0..5 {
        assert_eq!(home.types(number), Err(AdminRefused::NoBrowser));
    }
    let id = home.bring(&theirs, &code).expect("brought");
    // The one in front of the member comes too late, and says so.
    assert_eq!(home.bring(&own, &code), Err(REFUSED));
    let shown = number_of(&own, &code);
    let other = Err(AdminRefused::OtherPairingNumber);
    assert_eq!(home.types(shown), other);
    assert_eq!(home.types(shown), other);
    let last = home.types(shown);
    assert_eq!(last, Err(AdminRefused::PairingNumbersUsed));
    let late = home.types(number_of(&theirs, &code));
    assert_eq!(late, Err(AdminRefused::NoPairing));
    assert_eq!(home.state(id), PairingState::Over);
    assert_eq!(home.devices().len(), 1);
}

/// AC2: what the browser sends says nothing of the digits it keeps, and the number is of all of them: who holds up the
/// request, and knows the key and what was sent, does not know the number that the page shows.
#[test]
fn the_digits_that_are_not_sent_change_the_number() {
    let _alone = alone();
    let home = Home::locked("pair-kept");
    let (code, device) = (home.code(), SoftDevice::new());
    let others: Vec<_> = (7..11).map(|place| beside(&code, place)).collect();
    let signed = possession_bytes(code.sent().digits(), device.public_key());
    for other in &others {
        assert_eq!(other.sent(), code.sent());
        let same = possession_bytes(other.sent().digits(), device.public_key());
        assert_eq!(same, signed);
    }
    let sent = SentCode::from_text(&brought(&device, &code).code);
    assert_eq!(sent, Some(code.sent()));
    home.bring(&device, &code).expect("brought");
    for (at, other) in others[..3].iter().enumerate() {
        let refused = match at {
            2 => AdminRefused::PairingNumbersUsed,
            _ => AdminRefused::OtherPairingNumber,
        };
        assert_eq!(home.types(number_of(&device, other)), Err(refused));
    }
}

/// AC2, after a false page: what was paired is a device of somebody else. It is not checked before it has a session, no
/// other browser is paired until then, and it is taken away with its sessions when its member cannot sign in.
#[test]
fn what_was_paired_waits_to_be_checked_or_is_taken_away() {
    let _alone = alone();
    let mut home = Home::locked("pair-check");
    let member = home.ella.member;
    let none = Err(AdminRefused::NothingToCheck);
    assert_eq!(home.to_check(), None);
    assert_eq!(home.is_seen(), none);
    for asked in [
        AdminRequest::PairedSignOut { member },
        AdminRequest::RemovePaired { member },
    ] {
        assert_eq!(home.root(asked, None), Err(AdminRefused::NothingToCheck));
    }

    let (stranger, number) = home.claimed();
    home.types(number).expect("paired");
    home.is_signed_out();
    // The member signed in on the false page, which passed it on.
    let taken = home.sign_in_on(&stranger);
    // It waits as a browser of theirs, and a command about somebody else says and ends nothing of it.
    let other = noe();
    for asked in [
        AdminRequest::PairedSignOut { member: other },
        AdminRequest::PairedSignedIn { member: other },
        AdminRequest::RemovePaired { member: other },
    ] {
        assert_eq!(home.root(asked, None), Err(AdminRefused::NothingToCheck));
    }
    home.core().session(&taken).expect("lasts");
    home.is_signed_out();
    assert!(home.core().session(&taken).is_err());
    // A browser they had goes on, and it is not the one that is checked.
    home.core().session(&home.session).expect("lasts");
    assert_eq!(home.is_seen(), Ok(false));
    home.sign_in();
    assert_eq!(home.is_seen(), Ok(false));

    home.starts_again();
    assert_eq!(home.to_check(), Some(member));
    let refused = home.code_for(member, PASSPHRASE);
    assert_eq!(refused, Err(AdminRefused::DeviceUnchecked));
    home.is_signed_out();
    let taken = home.sign_in_on(&stranger);
    let tokens = home.core().access.tokens();
    let _acting = [member, other].map(|one| acting_for(tokens, one));
    let removed = home.root(AdminRequest::RemovePaired { member }, None);
    assert_eq!(removed, Ok(AdminReply::PairedRemoved));
    assert!(home.core().session(&taken).is_err());
    // Whoever was there may have begun what acts for the member (D220).
    assert_eq!(tokens.revoke_all_of(member), 0);
    assert_eq!(tokens.revoke_all_of(other), 1);
    assert!(!home.devices().iter().any(|row| row.id == stranger.id));
    assert_eq!(home.state(stranger.id), PairingState::Over);
    assert_eq!(home.to_check(), None);

    let (own, number) = home.claimed();
    home.types(number).expect("paired");
    home.is_signed_out();
    home.sign_in_on(&own);
    let before = home.core().writer.entries().len();
    assert_eq!(home.is_seen(), Ok(true));
    let entries = home.core().writer.wait_for(before + 1).split_off(before);
    let is_it = |entry: &AuditEntry| entry.action.as_str() == "device.paired_signed_in";
    assert!(
        entries
            .iter()
            .any(|entry| is_it(entry) && entry.outcome == AuditOutcome::Done)
    );
    assert_eq!(home.is_seen(), none);
    assert!(home.devices().iter().any(|row| row.id == own.id));
    home.code();
}

/// D207, point 9: a passkey that is added or removed in a browser root has yet to see would stay so as root takes the
/// browser away. The other browsers of the member are not held up, and this one is not once root saw it.
#[test]
fn a_browser_that_nobody_checked_changes_no_passkey() {
    let _alone = alone();
    let home = Home::locked("pair-passkeys");
    let (device, number) = home.claimed();
    home.types(number).expect("paired");
    home.is_signed_out();
    let there = home.sign_in_on(&device);
    let begun = |home: &Home, session: &SessionSecret| {
        let core = home.core();
        let by = core.admitted(session).expect("let in");
        core.wait(core.access.begin_passkey(&by)).map(drop)
    };
    let being_checked = Err(ApiError::AccountBeingChecked);
    assert_eq!(begun(&home, &there), being_checked);
    let removed = home.core().asks_to_remove(&there, &home.ella.soft);
    assert_eq!(removed.map(drop), being_checked);
    assert_eq!(begun(&home, &home.session), Ok(()));
    assert_eq!(home.is_seen(), Ok(true));
    assert_eq!(begun(&home, &there), Ok(()));
}

/// D207, point 9: nor do their alerts go elsewhere, or their passphrase change, in a browser that root has yet to see. It
/// is looked at as each begins, and again where it is stored.
#[test]
fn a_browser_that_nobody_checked_changes_nothing_that_stays() {
    let _alone = alone();
    let mut home = Home::locked("pair-account");
    let (device, number) = home.claimed();
    home.types(number).expect("paired");
    home.is_signed_out();
    home.session = home.sign_in_on(&device);
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    let (core, made, member) = (home.core(), &home.wizard.made, home.ella.member);
    let being_checked = ApiError::AccountBeingChecked;
    let refused = made.test(&home.session, "b-topic").map(drop);
    assert_eq!(refused, Err(being_checked));
    assert_eq!(home.asks_with_keys_refused(), being_checked);

    assert_eq!(home.is_seen(), Ok(true));
    let Ok(DestinationNext::Confirmed(prompt)) = made.test(&home.session, "b-topic") else {
        panic!("it is confirmed first");
    };
    core.step_up(&home.session, &confirm(&prompt, &home.ella.soft))
        .expect("sent");
    let prompt = home.asks_plainly();
    let is_unchecked = |is_unchecked| {
        home.wizard
            .read(move |tables| tables.set_device_unchecked(device.id, is_unchecked));
    };
    let topics = || {
        home.wizard.read(move |tables| {
            let rows = tables.push_destinations()?.into_iter();
            let own = rows.filter(|row| row.recipient == AlertRecipient::Member(member));
            Ok(own.map(|row| row.topic).collect::<Vec<_>>())
        })
    };
    is_unchecked(true);
    let typed = made.type_reference(&home.session, &made.reference());
    assert_eq!(typed.map(drop), Err(being_checked));
    assert_eq!(topics(), ["of-ella"]);
    home.confirms(&prompt).expect_err("not checked");
    is_unchecked(false);
    made.type_reference(&home.session, &made.reference())
        .expect("kept");
    assert_eq!(topics(), ["b-topic"]);
    assert!(home.opens(PASSPHRASE));
}

/// D220: nor does a browser that root has yet to see remove another one of the member, which would stay away after the no of
/// root. The others remove it meanwhile.
#[test]
fn a_browser_that_nobody_checked_removes_no_other() {
    let _alone = alone();
    let home = Home::locked("pair-removes");
    let (core, own) = (home.core(), home.ella.device.id);
    let (device, number) = home.claimed();
    home.types(number).expect("paired");
    home.is_signed_out();
    let there = home.sign_in_on(&device);
    let removes = |session: &SessionSecret, device| {
        let by = core.admitted(session).expect("let in");
        let asked = DeviceToRemove { device };
        core.wait(core.access.remove_listed_device(&by, &asked))
    };
    assert_eq!(removes(&there, own), Err(ApiError::AccountBeingChecked));
    assert!(home.devices().iter().any(|row| row.id == own));
    assert!(core.session(&home.session).is_ok());
    assert_eq!(home.is_seen(), Ok(true));
    let removed = RemovedDevice { was_this: false };
    assert_eq!(removes(&there, own), Ok(removed));
}

/// Story 11.10: whose browser it is reads in the audit log what root did for it, done or refused, and nobody else does. That
/// it was taken away is not said to be their doing.
#[test]
fn what_root_does_to_pair_is_read_by_whose_browser_it_is() {
    let _alone = alone();
    let home = Home::locked("pair-entries");
    let member = home.ella.member;
    let stranger = new_id();
    // Whether the member reads the last entry of `action`. Nobody else ever does.
    let is_read = |action: &str| {
        let entries = home.core().writer.entries();
        let last = entries.iter().rfind(|one| one.action.as_str() == action);
        let last = last.expect("recorded");
        assert!(!last.concerns(stranger), "{action}");
        last.concerns(member)
    };
    let refused = |asked, action: &str| {
        assert!(home.root(asked, None).is_err(), "{action}");
        is_read(action)
    };
    let number = PairingNumber::of(&[0; 32]);
    let of_theirs = |is_refused: bool| {
        for (asked, action) in [
            (
                AdminRequest::PairedSignOut { member },
                "device.sign_paired_out",
            ),
            (
                AdminRequest::PairedSignedIn { member },
                "device.paired_signed_in",
            ),
            (
                AdminRequest::RemovePaired { member },
                "device.remove_paired",
            ),
        ] {
            let answered = home.root(asked, None);
            assert_eq!(answered.is_err(), is_refused, "{action}");
            assert!(is_read(action), "{action}");
        }
    };
    // None is under way, and none waits: nothing says whose it would be, but for a command that names them.
    let typed = AdminRequest::ConfirmPairing { number };
    assert!(!refused(typed.clone(), "device.confirm_pairing"));
    assert!(home.root(AdminRequest::EndPairing, None).is_ok());
    assert!(!is_read("device.end_pairing"));
    assert_eq!(home.to_check(), None);
    assert!(!is_read("device.to_check"));
    of_theirs(true);

    assert!(home.code_for(member, WRONG).is_err());
    assert!(is_read("device.pair") && is_read("member.add_device_from_host"));
    home.core()
        .access
        .pass_delays_for_tests(PASSPHRASE_BACKOFF_MAX);
    home.code();
    assert!(is_read("device.pair"));
    assert!(refused(typed, "device.confirm_pairing"), "no browser yet");
    assert!(home.root(AdminRequest::EndPairing, None).is_ok());
    assert!(is_read("device.end_pairing"));

    let (_, number) = home.claimed();
    home.types(number).expect("paired");
    for action in [
        "member.open_pairing",
        "device.confirm_pairing",
        "member.add_device_from_host",
    ] {
        assert!(is_read(action), "{action}");
    }
    assert_eq!(home.to_check(), Some(member));
    assert!(is_read("device.to_check"));
    of_theirs(false);
    let entries = home.core().writer.entries();
    assert!(
        !entries
            .iter()
            .any(|one| one.action.as_str() == "member.remove_device")
    );
}

/// Story 9.8: the member sees a browser that waits for its check in their list, and may remove it from another one. The
/// command finds nothing to check then, and another browser can be paired.
#[test]
fn a_browser_that_waits_for_its_check_is_removed_by_its_member() {
    let _alone = alone();
    let home = Home::locked("pair-removed-meanwhile");
    let (core, member) = (home.core(), home.ella.member);
    let (device, number) = home.claimed();
    home.types(number).expect("paired");
    home.is_signed_out();
    let by = core.admitted(&home.session).expect("let in");
    let list = core.wait(core.access.list_devices(&by)).expect("told");
    let waits = list.devices.iter().find(|one| one.id == device.id);
    assert_eq!(waits.expect("listed").signed_in_at, None);
    let asked = DeviceToRemove { device: device.id };
    let removed = core.wait(core.access.remove_listed_device(&by, &asked));
    assert_eq!(removed, Ok(RemovedDevice { was_this: false }));
    let refused = home.signs_in_with(&core.begin_login(), &device);
    assert_eq!(refused.map(drop), Err(ApiError::DeviceNotPaired));
    let none = Err(AdminRefused::NothingToCheck);
    assert_eq!(home.is_seen(), none);
    let taken = home.root(AdminRequest::RemovePaired { member }, None);
    assert_eq!(taken.map(drop), none.map(drop));
    assert_eq!(home.to_check(), None);
    home.code();
}

/// Section 17: a browser is taken away while the audit writer is, and its entry waits.
#[test]
fn a_browser_is_taken_away_without_the_audit_writer() {
    let _alone = alone();
    let home = Home::locked("pair-no-writer");
    let member = home.ella.member;
    let (stranger, number) = home.claimed();
    home.types(number).expect("paired");
    home.core().writer.set(Mode::Leaves);
    let removed = home.root(AdminRequest::RemovePaired { member }, None);
    assert_eq!(removed, Ok(AdminReply::PairedRemoved));
    assert!(!home.devices().iter().any(|row| row.id == stranger.id));
}

/// What became of a pairing is told for a day, to the page that waits for it. An id is no way to ask whose a device is.
#[test]
fn a_device_that_was_paired_long_ago_is_not_told_of() {
    const DAY: Duration = Duration::from_secs(24 * 60 * 60);
    let _alone = alone();
    let home = Home::locked("pair-told");
    let (device, number) = home.claimed();
    home.types(number).expect("paired");
    home.core().clocks.pass(DAY - MOMENT);
    assert!(matches!(home.state(device.id), PairingState::Paired(_)));
    home.core().clocks.pass(MOMENT);
    assert_eq!(home.state(device.id), PairingState::Over);
}

/// AC6: a code is good for a few tries, and every refusal of one reads the same.
#[test]
fn a_code_ends_with_its_tries() {
    let _alone = alone();
    let home = Home::locked("pair-tries");
    let device = SoftDevice::new();
    let nothing = PairingCode::of(1).expect("a code");
    assert_eq!(home.bring(&device, &nothing), Err(REFUSED));
    let code = home.code();
    // One for another pairing takes none of its tries.
    for _ in 0..5 {
        assert_eq!(home.bring(&device, &beside(&code, 0)), Err(REFUSED));
    }
    assert_eq!(home.bring(&device, &beside(&code, 6)), Err(REFUSED));
    assert_eq!(home.bring(&device, &beside(&code, 3)), Err(REFUSED));
    // Nor does one that is none, or a key that nobody holds.
    let mut mistyped = brought(&device, &code);
    mistyped.code.push('1');
    // Nor is one that is sent whole.
    let mut whole = brought(&device, &code);
    whole.code = code.to_text();
    let mut unproven = brought(&device, &beside(&code, 6));
    unproven.device_proof = brought(&SoftDevice::new(), &code).device_proof;
    for (sent, told) in [
        (mistyped, ApiError::PairingCodeMistyped),
        (whole, ApiError::PairingCodeMistyped),
        (unproven, ApiError::DeviceRefused),
    ] {
        let opened = home.core().wait(home.core().access.open_pairing(&sent));
        assert_eq!(opened, Err(told));
    }
    let id = home.bring(&device, &code).expect("still good");
    // The answer may be lost: the same key has the same id. Wrong ones end nothing now.
    for _ in 0..5 {
        assert_eq!(home.bring(&device, &beside(&code, 6)), Err(REFUSED));
    }
    assert_eq!(home.bring(&device, &code), Ok(id));

    let code = home.code();
    assert_eq!(home.state(id), PairingState::Over);
    for _ in 0..3 {
        assert_eq!(home.bring(&device, &beside(&code, 6)), Err(REFUSED));
    }
    assert_eq!(home.bring(&device, &code), Err(REFUSED));
    let number = number_of(&device, &code);
    assert_eq!(home.types(number), Err(AdminRefused::NoPairing));
}

/// AC6: the code waits for its time and no longer, and so does the number.
#[test]
fn a_pairing_ends_with_its_time() {
    let _alone = alone();
    let home = Home::locked("pair-time");
    let device = SoftDevice::new();
    let pass = |time| home.core().clocks.pass(time);
    let code = home.code();
    pass(PAIRING_CODE_LIFETIME);
    assert_eq!(home.bring(&device, &code), Err(REFUSED));

    let code = home.code();
    pass(PAIRING_CODE_LIFETIME - MOMENT);
    let id = home.bring(&device, &code).expect("in time");
    pass(PAIRING_NUMBER_WAIT - MOMENT);
    assert_eq!(home.state(id), PairingState::Waiting);
    // To ask again does not prolong it.
    assert_eq!(home.bring(&device, &code), Ok(id));
    pass(MOMENT);
    assert_eq!(home.state(id), PairingState::Over);
    let number = number_of(&device, &code);
    assert_eq!(home.types(number), Err(AdminRefused::NoPairing));
    assert_eq!(home.devices().len(), 1);
}

/// N1 of the review: nobody signs in on what was paired before the check had its sessions end, in this run of the Core, nor
/// after it with a signature from before. Root is told that it waits, and the other browsers of the member go on.
#[test]
fn nobody_signs_in_on_what_was_paired_before_its_check() {
    let _alone = alone();
    let mut home = Home::locked("pair-unchecked");
    let waits = |home: &Home| {
        let health = home.wizard.status(true);
        let members = health.kept.expect("read").members;
        members.iter().any(|one| one.has_unchecked_browser)
    };
    assert!(!waits(&home));
    let (device, number) = home.claimed();
    home.types(number).expect("paired");
    let signs_in = |home: &Home| home.signs_in_with(&home.core().begin_login(), &device);
    let unchecked = Err(ApiError::LoginUnchecked);
    assert_eq!(signs_in(&home).map(drop), unchecked);
    // The passkey did not sign in, and the log says for whom it was tried.
    let is_it = |entry: &AuditEntry| {
        entry.member == Some(home.ella.member) && entry.outcome == refused("login.unchecked")
    };
    let deadline = std::time::Instant::now() + LONG;
    while !home.core().writer.entries().iter().any(is_it) {
        assert!(std::time::Instant::now() < deadline, "no entry of it");
        std::thread::sleep(MOMENT);
    }
    assert!(waits(&home));
    home.sign_in();

    let early = home.core().begin_login();
    home.is_signed_out();
    let late = home.signs_in_with(&early, &device);
    assert_eq!(late.map(drop), Err(ApiError::LoginExpired));
    signs_in(&home).expect("signed in");

    // Another run of the Core knows of no check.
    home.starts_again();
    assert!(waits(&home));
    assert_eq!(signs_in(&home).map(drop), unchecked);
    home.is_signed_out();
    signs_in(&home).expect("signed in");
    assert_eq!(home.is_seen(), Ok(true));
    assert!(!waits(&home));
    home.starts_again();
    signs_in(&home).expect("signed in");
}

/// A member who was not checked, on a browser that was not: both checks come first, each for its own. Neither says
/// anything of another one, and what ends the sessions of the member has theirs begin anew.
#[test]
fn who_waits_for_two_checks_needs_both() {
    let _alone = alone();
    for is_added in [false, true] {
        needs_both(is_added);
    }
}

/// One check is of the paired browser, the other of the first member, or of an adult who was added.
fn needs_both(is_added: bool) {
    let mut home = Home::locked("pair-both");
    let ella = home.ella.member;
    let (device, number) = home.claimed();
    home.types(number).expect("paired");
    home.wizard.read(move |tables| {
        if is_added {
            assert!(tables.insert_addition(ella, noe(), noon())?);
            tables.set_addition_enrolled(ella, at_once(noon()), at_once(noon()))
        } else {
            tables.set_unchecked_member(Some(ella))
        }
    });
    home.crashes();
    let sign_in = |home: &Home, device: &SoftDevice| {
        let asked = home.core().begin_login();
        home.signs_in_with(&asked, device).map(drop)
    };
    let member_signs_out = |home: &Home| {
        let access = &home.core().access;
        if is_added {
            let signed_out = home.core().wait(access.sign_added_member_out(ella));
            assert_eq!(signed_out, Ok(()));
        } else {
            assert_eq!(home.core().wait(access.sign_first_member_out()), Ok(true));
        }
        home.core().clocks.pass(MOMENT);
    };
    let unchecked = Err(ApiError::LoginUnchecked);
    home.is_signed_out();
    assert_eq!(sign_in(&home, &device), unchecked);
    assert_eq!(sign_in(&home, &home.ella.device), unchecked);
    member_signs_out(&home);
    assert_eq!(sign_in(&home, &device), Ok(()));
    assert_eq!(sign_in(&home, &home.ella.device), Ok(()));
    // The one of somebody else ends nothing of it.
    home.core().access.end_sessions_of(noe());
    assert_eq!(sign_in(&home, &device), Ok(()));
    home.core().access.end_sessions_of(ella);
    assert_eq!(sign_in(&home, &device), unchecked);

    home.crashes();
    member_signs_out(&home);
    assert_eq!(sign_in(&home, &device), unchecked);
    assert_eq!(sign_in(&home, &home.ella.device), Ok(()));
}

/// A check that ended well lets nobody in who waits for another one later, in the same run of the Core.
#[test]
fn a_check_is_good_for_itself_alone() {
    let _alone = alone();
    let mut home = Home::locked("pair-later-check");
    let ella = home.ella.member;
    let (device, number) = home.claimed();
    home.types(number).expect("paired");
    home.wizard
        .read(move |tables| tables.set_unchecked_member(Some(ella)));
    home.crashes();
    let sign_in = || {
        let asked = home.core().begin_login();
        home.signs_in_with(&asked, &device).map(drop)
    };
    let access = &home.core().access;
    assert_eq!(home.core().wait(access.sign_first_member_out()), Ok(true));
    home.is_signed_out();
    assert_eq!(sign_in(), Ok(()));
    let checked = access.first_member_is_checked(home.wizard.made.entry());
    assert_eq!(home.core().wait(checked), Ok(true));
    assert_eq!(home.is_seen(), Ok(true));
    assert_eq!(sign_in(), Ok(()));
    let unchecked = Err(ApiError::LoginUnchecked);
    home.wizard
        .read(move |tables| tables.set_unchecked_member(Some(ella)));
    assert_eq!(sign_in(), unchecked);
    let id = device.id;
    home.wizard.read(move |tables| {
        tables.set_unchecked_member(None)?;
        tables.set_device_unchecked(id, true)
    });
    assert_eq!(sign_in(), unchecked);
}

/// A challenge of the very moment of the check may be from before it.
#[test]
fn a_challenge_of_the_moment_of_the_check_is_not_good() {
    let _alone = alone();
    let home = Home::locked("pair-moment");
    let (device, number) = home.claimed();
    home.types(number).expect("paired");
    let asked = home.core().begin_login();
    let member = home.ella.member;
    let signed_out = home.root(AdminRequest::PairedSignOut { member }, None);
    assert_eq!(signed_out, Ok(AdminReply::PairedSignedOut));
    let refused = home.signs_in_with(&asked, &device);
    assert_eq!(refused.map(drop), Err(ApiError::LoginExpired));
}

type End = fn(&mut Home);

/// What takes the ways in of the member away takes the pairing with it, and so do the end of the command and a restart.
#[test]
fn a_pairing_ends_with_what_it_is_of() {
    let _alone = alone();
    let mut home = Home::locked("pair-ended");
    let ends: [(&str, End); 3] = [
        ("signed out everywhere", |home| {
            let member = home.ella.member;
            home.core().access.end_sessions_of(member);
        }),
        ("stopped", |home| {
            let ended = home.root(AdminRequest::EndPairing, None);
            assert_eq!(ended, Ok(AdminReply::PairingEnded));
        }),
        ("restarted", Home::starts_again),
    ];
    for (what, end) in ends {
        let (device, number) = home.claimed();
        end(&mut home);
        assert_eq!(home.state(device.id), PairingState::Over, "{what}");
        let refused = home.types(number);
        assert_eq!(refused, Err(AdminRefused::NoPairing), "{what}");
    }
    // Those of another member end nothing of it.
    let (device, number) = home.claimed();
    home.core().access.end_sessions_of(noe());
    assert_eq!(home.state(device.id), PairingState::Waiting);
    home.types(number).expect("paired");
    assert_eq!(home.devices().len(), 2);
}

/// The sessions of the member end after the number was right and before the device is stored: it is not.
#[test]
fn a_device_is_not_stored_past_the_end_of_its_member() {
    let _alone = alone();
    let home = Home::locked("pair-race");
    let core = home.core();
    let before = home.wizard.read(queue::all).len();
    let (device, number) = home.claimed();
    let owed = home.wizard.made.entry();
    // Whatever is asked of core.db next waits behind this.
    let (release, held) = std::sync::mpsc::channel::<()>();
    let core_db = Arc::clone(&core.core_db);
    let holding = begun(&home.wizard.rooms.runtime, async move {
        let held = core_db.get().expect("open").passkeys(move |_| {
            held.recv().expect("released");
            Ok(())
        });
        held.await
    });
    let access = core.access.clone();
    let confirmed = begun(&home.wizard.rooms.runtime, async move {
        access.confirm_pairing(number, owed).await
    });
    let deadline = std::time::Instant::now() + LONG;
    while !core.access.state().pairing.is_none_for_tests() {
        assert!(std::time::Instant::now() < deadline, "never looked at");
        std::thread::sleep(MOMENT);
    }
    core.access.end_sessions_of(home.ella.member);
    release.send(()).expect("held");
    let runtime = &home.wizard.rooms.runtime;
    runtime.block_on(holding).expect("let go");
    let refused = runtime.block_on(confirmed);
    assert_eq!(refused, Err(CannotPair::NotBegun));
    assert_eq!(home.devices().len(), 1);
    assert_eq!(home.wizard.read(queue::all).len(), before);
    assert_eq!(home.state(device.id), PairingState::Over);
}

/// AC4: the entries are stored with the device. `core.db` has them while the audit writer did not take them.
#[test]
fn a_device_is_stored_with_its_entries() {
    let _alone = alone();
    let home = Home::locked("pair-with-entries");
    let core = home.core();
    let (device, number) = home.claimed();
    let command = home.wizard.made.entry();
    let of_command = command.entry().id;
    let owed = || -> Vec<AuditEntry> {
        let core_db = core.core_db.get().expect("open");
        let (owed, _) = core.wait(core_db.owed_entries()).expect("read");
        owed.iter().map(|owed| owed.entry().clone()).collect()
    };
    let before: Vec<_> = owed().iter().map(|entry| entry.id).collect();
    // It answers that there is room, and takes no entry.
    core.writer.set(Mode::Holds);
    let access = core.access.clone();
    let confirmed = home.wizard.rooms.runtime.spawn(async move {
        let _ = access.confirm_pairing(number, command).await;
    });
    let deadline = std::time::Instant::now() + LONG;
    while !home.devices().iter().any(|row| row.id == device.id) {
        assert!(std::time::Instant::now() < deadline, "it is not stored");
        std::thread::sleep(MOMENT);
    }
    let is_command = |entry: &AuditEntry| entry.id == of_command;
    let is_device = |entry: &AuditEntry| {
        entry.action.as_str() == "member.add_device_from_host" && !before.contains(&entry.id)
    };
    let owed = owed();
    assert_eq!(owed.iter().filter(|entry| is_command(entry)).count(), 1);
    assert_eq!(owed.iter().filter(|entry| is_device(entry)).count(), 1);
    confirmed.abort();
    core.writer.set(Mode::Records);
}

/// The sessions of the member end while their passphrase is looked at: no code comes of it.
#[test]
fn a_passphrase_from_before_the_end_gives_no_code() {
    let _alone = alone();
    let home = Home::locked("pair-late");
    let core = home.core();
    let member = home.ella.member;
    let access = core.access.clone();
    let asked = begun(&home.wizard.rooms.runtime, async move {
        let passphrase = secret_text(PASSPHRASE);
        access.begin_pairing(member, passphrase).await
    });
    core.access.end_sessions_of(member);
    let refused = home.wizard.rooms.runtime.block_on(asked);
    assert_eq!(refused, Err(ApiError::LockedMeanwhile.into()));
    assert!(core.access.state().pairing.is_none_for_tests());
}

/// Story 9.10: a suspended member pairs nothing. A code that waits ends with the suspension, whoever looks at it, and so
/// does a browser that was not checked yet.
#[test]
fn a_suspended_member_pairs_nothing() {
    let _alone = alone();
    let home = Home::locked("pair-suspended");
    let member = home.ella.member;
    let (_, number) = home.claimed();
    home.types(number).expect("paired");
    assert_eq!(home.to_check(), Some(member));
    home.suspends_themselves();
    assert_eq!(home.to_check(), None);
    assert_eq!(home.devices(), []);
    let refused = home.code_for(member, PASSPHRASE);
    assert_eq!(refused, Err(AdminRefused::MemberSuspended));

    for is_ended in [true, false] {
        let home = Home::locked("pair-suspended-meanwhile");
        let (member, (_, number)) = (home.ella.member, home.claimed());
        let before = home.devices();
        if is_ended {
            home.suspends_themselves();
            assert!(home.core().access.state().pairing.is_none_for_tests());
        } else {
            // Nothing in memory says so, and `core.db` does.
            let at = UtcMillis::UNIX_EPOCH;
            home.wizard
                .read(move |tables| tables.suspend_member(member, at));
        }
        assert_eq!(home.types(number), Err(AdminRefused::NoPairing));
        assert!(home.devices().len() <= before.len());
        assert_eq!(home.to_check(), None);
    }
}

/// Wrong passphrases count with those of an unlock at the host: the adults are told of as many in a row, whichever
/// command asked for them, and those that were not looked at take no entry from the ones that were.
#[test]
fn guesses_for_a_code_are_told_as_those_of_an_unlock() {
    let _alone = alone();
    let home = Home::locked("pair-guesses");
    let member = home.ella.member;
    let alert = AdultsAlert::WrongPassphrasesAtHost { member }.into();
    let told = || home.core().alerts.times_of(&alert);
    let pass = || {
        let access = &home.core().access;
        access.pass_delays_for_tests(PASSPHRASE_BACKOFF_MAX);
    };
    for _ in 1..TOLD_FROM {
        pass();
        let wrong = home.code_for(member, WRONG);
        assert_eq!(wrong, Err(AdminRefused::WrongPassphrase));
    }
    assert_eq!(told(), 0);
    home.holds_the_delays();
    for _ in 0..ENTRIES_AT_ONCE {
        let early = home.code_for(member, WRONG);
        assert_eq!(early, Err(AdminRefused::PassphraseTooSoon));
    }
    assert_eq!(told(), 0);
    home.core()
        .access
        .pass_delays_for_tests(LONG * 60 + PASSPHRASE_BACKOFF_MAX);
    home.at_host(WRONG, HOUR).expect_err("wrong");
    assert_eq!(told(), 1);
    pass();
    home.code_for(member, WRONG).expect_err("wrong");
    assert_eq!(told(), 2);
    let wrong = AuditOutcome::Refused(ErrorCode::from_static("unlock.wrong_passphrase"));
    let looked_at = || {
        let entries = home.core().writer.entries();
        let is_one = |entry: &&AuditEntry| {
            entry.action.as_str() == "member.add_device_from_host" && entry.outcome == wrong
        };
        entries.iter().filter(is_one).count()
    };
    let deadline = std::time::Instant::now() + LONG;
    while looked_at() < TOLD_FROM as usize {
        assert!(std::time::Instant::now() < deadline, "no entry");
        std::thread::sleep(MOMENT);
    }
}
