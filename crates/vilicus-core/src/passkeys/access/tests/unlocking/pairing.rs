//! Story 9.7: a further browser is paired from the host, through the service of the administration socket and what the
//! page of that browser asks.

use vilicus_proto::admin::{AdminReply, AdminRequest, PairedCounts};
use vilicus_proto::client::{DeviceToPair, PairingState};
use vilicus_proto::pairing::{PairingCode, PairingNumber, number_bytes};
use vilicus_storage::{MemberRow, WrapperChange};
use vilicus_types::{PAIRING_CODE_LIFETIME, PAIRING_NUMBER_WAIT, UtcMillis};

use super::*;
use crate::alert::queue;
use crate::keys::tests::secret_text;
use crate::member_keys::{
    HeldEnrollment, LastConfirmedVersion, add_member, admit_member, enroll, receive_household_key,
};
use crate::passkeys::access::pairing::CannotPair;
use crate::sockets::admin::AdminRefused;
use crate::strength::check_passphrase_strength;
use crate::unlock::{FirstFactor, UnlockGate, current_cost, passphrase_wrapper_change, prepare};

const NOES: &str = "walnut harbour seventeen velvet compass";

/// What a code is refused with, whatever is wrong with it.
const REFUSED: ApiError = ApiError::PairingCodeRefused;

/// What `device` sends with `code`.
fn brought(device: &SoftDevice, code: &PairingCode) -> DeviceToPair {
    let key = device.public_key();
    DeviceToPair {
        code: code.to_text(),
        device_key: ByteString(key.to_vec()),
        device_proof: ByteString(device.sign(&possession_bytes(code.digits(), key))),
    }
}

/// The number a page shows for the key of `device`.
fn number_of(device: &SoftDevice, code: &PairingCode) -> PairingNumber {
    PairingNumber::of(&sha256(&number_bytes(code, device.public_key())))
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
    fn root(&self, asked: AdminRequest, typed: Option<&str>) -> Result<AdminReply, AdminRefused> {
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

    fn types(&self, number: PairingNumber) -> Result<PairedCounts, AdminRefused> {
        let confirmed = self.root(AdminRequest::ConfirmPairing { number }, None);
        confirmed.map(|reply| match reply {
            AdminReply::DevicePaired(counts) => counts,
            other => panic!("{other:?}"),
        })
    }

    fn state(&self, device: Id) -> PairingState {
        let access = &self.core().access;
        self.core().wait(access.pairing(device)).expect("told")
    }

    /// Those of the members: the administrator has one too.
    fn devices(&self) -> Vec<DeviceRow> {
        let admin = self.wizard.made.row().member;
        let mut devices = self.wizard.read(|tables| tables.devices());
        devices.retain(|row| row.member != admin);
        devices
    }

    /// A browser that brought a code, up to where its number is typed.
    fn claimed(&self) -> (SoftDevice, PairingNumber) {
        let (code, device) = (self.code(), SoftDevice::new());
        let id = self.bring(&device, &code).expect("brought");
        let number = number_of(&device, &code);
        (SoftDevice { id, ..device }, number)
    }

    /// Wraps the key of a new member under [`NOES`], and has them in the household with the key of the first member.
    fn has_noe(&mut self) {
        let core = self.core();
        let mut wrappers = Wrappers::open(&core.data).expect("opened");
        let (at, gate) = (core.access.0.clocks.read().wall, UnlockGate::new());
        let ella = self.ella.member;
        let factor = Some(FirstFactor::at_host(ella));
        let now = std::time::Instant::now();
        let prepared = prepare(&gate, ella, factor, PASSPHRASE, &wrappers, now).expect("theirs");
        let permit = core.wait(async { prepared.admission(tokio::time::sleep).await });
        let opened = prepared.unlock(permit.expect("a slot")).expect("opened");
        let last = LastConfirmedVersion::CoreDbLost;
        let received = receive_household_key(&wrappers, None, last, opened.opened());
        let (household_key, _) = received.expect("received");

        let mut held = HeldEnrollment::default();
        let added = add_member(&mut wrappers, &mut held, &household_key, None, noe(), at);
        let token = added.expect("added").token;
        let own = vilicus_crypto::MemberDek::generate(noe(), 1).expect("a key");
        let checked = check_passphrase_strength(NOES.to_owned()).expect("strong");
        let cost = current_cost().expect("cost");
        let permit = core.wait(async { admit_derivation(&cost, tokio::time::sleep).await });
        let wrapped: WrapperChange =
            passphrase_wrapper_change(permit.expect("a slot"), &own, &checked, at, new_id())
                .expect("wrapped");
        let wrapped = vec![wrapped];
        enroll(&mut wrappers, &mut held, None, token, &own, wrapped, at).expect("enrolled");
        admit_member(&mut wrappers, &household_key, None, noe(), at).expect("admitted");
        let row = MemberRow {
            id: noe(),
            name: "No\u{e9}".to_owned(),
            language: Language::French,
            enrolled_at: UtcMillis::UNIX_EPOCH,
        };
        assert!(self.wizard.read(move |tables| tables.insert_member(&row)));
        self.starts_again();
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
    home.sign_in_on(&device);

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
        ("device.pair", None),
        ("member.open_pairing", Some(member)),
        ("device.confirm_pairing", None),
        ("member.add_device", Some(member)),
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
    let is_one = |action: &str| action == "member.add_device";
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
    assert_eq!(home.bring(&device, &beside(&code, 10)), Err(REFUSED));
    assert_eq!(home.bring(&device, &beside(&code, 3)), Err(REFUSED));
    // Nor does one that is none, or a key that nobody holds.
    let mut mistyped = brought(&device, &code);
    mistyped.code.push('1');
    let mut unproven = brought(&device, &beside(&code, 10));
    unproven.device_proof = brought(&SoftDevice::new(), &code).device_proof;
    for (sent, told) in [
        (mistyped, ApiError::PairingCodeMistyped),
        (unproven, ApiError::DeviceRefused),
    ] {
        let opened = home.core().wait(home.core().access.open_pairing(&sent));
        assert_eq!(opened, Err(told));
    }
    let id = home.bring(&device, &code).expect("still good");
    // The answer may be lost: the same key has the same id. Wrong ones end nothing now.
    for _ in 0..5 {
        assert_eq!(home.bring(&device, &beside(&code, 10)), Err(REFUSED));
    }
    assert_eq!(home.bring(&device, &code), Ok(id));

    let code = home.code();
    assert_eq!(home.state(id), PairingState::Over);
    for _ in 0..3 {
        assert_eq!(home.bring(&device, &beside(&code, 10)), Err(REFUSED));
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
        entry.action.as_str() == "member.add_device" && !before.contains(&entry.id)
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
    assert_eq!(refused, Err(ApiError::LockedMeanwhile));
    assert!(core.access.state().pairing.is_none_for_tests());
}

/// Whom root means is the member of that very name, and the log says nothing of what was typed.
#[test]
fn only_the_name_of_a_member_finds_them() {
    let _alone = alone();
    let mut home = Home::locked("pair-name");
    home.has_noe();
    let find = |home: &Home, name: &str| {
        let name = name.to_owned();
        let found = home.root(AdminRequest::FindMember { name }, None);
        found.map(|reply| match reply {
            AdminReply::MemberFound(found) => found.id,
            other => panic!("{other:?}"),
        })
    };
    for typed in ["No\u{e9}", "Noe\u{301}", " No\u{e9} "] {
        assert_eq!(find(&home, typed), Ok(noe()), "{typed:?}");
    }
    for typed in ["", "ella", "El", PASSPHRASE] {
        let nobody = Err(AdminRefused::NoSuchMember);
        assert_eq!(find(&home, typed), nobody, "{typed:?}");
    }
    let entries = home.core().writer.entries();
    let searches = entries
        .iter()
        .filter(|entry| entry.action.as_str() == "member.find");
    for entry in searches {
        assert_eq!(entry.parameters, hash_of(entry.id, &AdminRequest::Status));
    }
    let second = MemberRow {
        id: new_id(),
        name: "Ella".to_owned(),
        language: Language::French,
        enrolled_at: UtcMillis::UNIX_EPOCH,
    };
    assert!(
        home.wizard
            .read(move |tables| tables.insert_member(&second))
    );
    home.starts_again();
    assert_eq!(find(&home, "Ella"), Err(AdminRefused::SeveralMembers));
}
