//! Story 4.7: the household key's path to a member over a real `wrappers.db`. The attacker writes the
//! file without the household key. Most attacks here are made twice: as such a writer leaves the
//! file, where the MAC of the set sees them, and with the set sealed again under the genuine key, so
//! that the check the attack is about is the one that fails.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use vilicus_crypto::{Kdf, KekDerivation, SymmetricKey, testing};
use vilicus_storage::{KekKind, WRAPPERS_FILE_NAME};

use super::*;
use crate::core_db::BesideNewCoreDb;
use crate::core_db::tests::Core;

fn key_memory() {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        vilicus_crypto::harden_process().expect("hardened");
        match vilicus_crypto::lock_key_memory() {
            Ok(()) | Err(vilicus_crypto::KeyMemoryError::AlreadyLocked) => {}
            Err(error) => panic!("the key pool of the tests: {error}"),
        }
    });
}

fn at() -> UtcMillis {
    UtcMillis::from_millis(1_793_577_600_000).expect("time")
}

const FIRST: u8 = 1;
const SECOND: u8 = 2;
const THIRD: u8 = 3;

fn member(last: u8) -> Id {
    let mut bytes = *b"\x01\x7f\x22\xe2\x79\xb0\x7c\xc3\x98\xc4\xdc\x0c\x0c\x07\x39\x00";
    bytes[15] = last;
    Id::from_bytes(bytes).expect("a UUIDv7")
}

fn dek(last: u8) -> MemberDek {
    MemberDek::generate(member(last), 1).expect("dek")
}

/// The first DEK wrappers of `dek`, under a KEK nothing here opens them with.
fn dek_wrappers(dek: &MemberDek) -> Vec<WrapperChange> {
    let kek = SymmetricKey::generate().expect("kek");
    let id = Id::new_v7(at(), [7; 10]).expect("id");
    let change = Wrappers::dek_wrapper_change(
        dek,
        KekKind::Passphrase,
        &kek,
        Kdf::None,
        KekDerivation::Direct,
        Vec::new(),
        at(),
        id,
    );
    vec![change.expect("wrapper change")]
}

fn bytes_of(key: &HouseholdKey) -> [u8; 32] {
    testing::with_key(key, |bytes| *bytes).expect("read")
}

/// A household: its files, what `core.db` keeps, the enrollment held, and the key and DEK of its first
/// member.
struct House {
    dir: PathBuf,
    wrappers: Wrappers,
    held: HeldEnrollment,
    core_copy: Option<u64>,
    last_confirmed: LastConfirmedVersion,
    household_key: HouseholdKey,
    first: MemberDek,
}

impl House {
    fn found(label: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        key_memory();
        let dir = std::env::temp_dir().join(format!(
            "vilicus-core-member-keys-{}-{}-{label}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("scratch directory");
        let mut wrappers = Wrappers::create(&dir).expect("create");
        let first = dek(FIRST);
        let founded = found_household(&mut wrappers, Some(0), &first, dek_wrappers(&first), at())
            .expect("founded");
        Self {
            dir,
            wrappers,
            held: HeldEnrollment::default(),
            core_copy: Some(founded.written.counter),
            last_confirmed: LastConfirmedVersion::Known(founded.household_key.version()),
            household_key: founded.household_key,
            first,
        }
    }

    fn try_add(&mut self, last: u8) -> Result<EnrollmentToken> {
        let added = add_member(
            &mut self.wrappers,
            &mut self.held,
            &self.household_key,
            self.core_copy,
            member(last),
            at(),
        )?;
        self.core_copy = Some(added.written.counter);
        Ok(added.token)
    }

    fn add(&mut self, last: u8) -> EnrollmentToken {
        self.try_add(last).expect("added")
    }

    fn try_enroll(&mut self, token: EnrollmentToken, dek: &MemberDek) -> Result<()> {
        let written = enroll(
            &mut self.wrappers,
            &mut self.held,
            self.core_copy,
            token,
            dek,
            dek_wrappers(dek),
            at(),
        )?;
        self.core_copy = Some(written.counter);
        Ok(())
    }

    fn cancel(&mut self, last: u8) -> Result<()> {
        let written = cancel_enrollment(
            &mut self.wrappers,
            &mut self.held,
            &self.household_key,
            self.core_copy,
            member(last),
        )?;
        self.core_copy = Some(written.counter);
        Ok(())
    }

    /// Adds and enrolls a member, who then waits for an adult.
    fn enrolled(&mut self, last: u8) -> MemberDek {
        let token = self.add(last);
        let dek = dek(last);
        self.try_enroll(token, &dek).expect("enrolled");
        dek
    }

    fn admit(&mut self, last: u8) -> Result<()> {
        let written = admit_member(
            &mut self.wrappers,
            &self.household_key,
            self.core_copy,
            member(last),
            at(),
        )?;
        self.core_copy = Some(written.counter);
        Ok(())
    }

    fn rewrap(&mut self, last: u8) -> Result<()> {
        let written = rewrap_household_key(
            &mut self.wrappers,
            &self.household_key,
            self.core_copy,
            member(last),
            at(),
        )?;
        self.core_copy = Some(written.counter);
        Ok(())
    }

    /// The row `dek` is opened from at an unlock.
    fn dek_row(&self, dek: &MemberDek) -> DekWrapperRow {
        let row = self
            .wrappers
            .own_dek_wrapper(dek.member(), KekKind::Passphrase)
            .expect("read");
        row.unwrap_or(DekWrapperRow {
            member: dek.member(),
            kek: KekKind::Passphrase,
            dek_version: dek.version(),
            wrapper: Vec::new(),
        })
    }

    /// The member's unlock.
    fn receive(&self, dek: &MemberDek) -> Result<HouseholdKey> {
        let member = dek.member();
        let own = self
            .wrappers
            .own_household_records(member)
            .map_err(Refusals { member }.set())?;
        receive(
            &self.wrappers,
            self.core_copy,
            self.last_confirmed,
            dek,
            &self.dek_row(dek),
            &own,
        )
        .map(|(household_key, _)| household_key)
    }

    /// The set as a step of an adult reads it.
    fn set(&self) -> Verified {
        let set_key = self.household_key.wrapper_set_key().expect("set key");
        verified(&self.wrappers, &set_key, None, member(FIRST)).expect("set")
    }

    /// Writes `changes` prepared from `read`, as every step does.
    fn write(&mut self, read: &Verified, changes: &[WrapperChange]) -> Result<()> {
        let set_key = self.household_key.wrapper_set_key().expect("set key");
        let written = write(&mut self.wrappers, read, &set_key, member(SECOND), changes)?;
        self.core_copy = Some(written.counter);
        Ok(())
    }

    /// Runs `sql` on the file, as whoever writes the disk can; `X1`, `X2`, `X3` are the members' ids.
    fn tamper(&self, sql: &str) {
        let sql = [FIRST, SECOND, THIRD]
            .iter()
            .fold(sql.to_owned(), |sql, last| {
                let id: String = member(*last)
                    .to_bytes()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                sql.replace(&format!("X{last}"), &format!("x'{id}'"))
            });
        crate::record::tests::open_bare(self.dir.join(WRAPPERS_FILE_NAME))
            .execute_batch(&sql)
            .expect("tamper");
    }

    /// Seals the set as it stands under `household_key`, at the counter it states.
    fn seal_under(&self, household_key: &HouseholdKey) {
        let store = vilicus_storage::open_wrappers(&self.dir).expect("open");
        let set = store.snapshot().expect("snapshot").set;
        let mac = household_key
            .wrapper_set_key()
            .and_then(|key| key.seal(set.counter, &set.record_slices()))
            .expect("seal");
        drop(store);
        crate::record::tests::open_bare(self.dir.join(WRAPPERS_FILE_NAME))
            .execute("UPDATE wrapper_set SET mac = ?1", [mac.to_bytes().to_vec()])
            .expect("store the MAC");
    }

    fn file(&self) -> Vec<u8> {
        // Each write leaves the WAL empty, so the file alone is the set.
        fs::read(self.dir.join(WRAPPERS_FILE_NAME)).expect("read")
    }

    /// Puts `file` back in place of `wrappers.db`.
    fn restore(&mut self, file: &[u8]) {
        let placeholder = std::env::temp_dir().join(format!(
            "{}-placeholder-{}",
            self.dir.file_name().expect("a name").to_string_lossy(),
            self.core_copy.unwrap_or(0)
        ));
        fs::create_dir_all(&placeholder).expect("directory");
        let other = Wrappers::create(&placeholder)
            .or_else(|_| Wrappers::open(&placeholder))
            .expect("placeholder");
        std::mem::replace(&mut self.wrappers, other)
            .close()
            .expect("close");
        fs::write(self.dir.join(WRAPPERS_FILE_NAME), file).expect("restore");
        self.wrappers = Wrappers::open(&self.dir).expect("open");
    }

    fn access(&self, last: u8) -> Option<HouseholdAccess> {
        self.wrappers
            .own_household_records(member(last))
            .expect("own rows")
            .access
    }

    fn public_keys(&self, last: u8) -> MemberPublicKeys {
        stored_public_keys(&self.set(), member(last)).expect("public keys")
    }
}

/// `outcome` is refused with the alert that `check` failed for `last`.
fn assert_alert<T>(outcome: Result<T>, last: u8, check: MemberKeyCheck, what: &str) {
    let refused = outcome.err().unwrap_or_else(|| panic!("{what}: accepted"));
    assert_eq!(
        refused.alert(),
        Some(&AdultsAlert::MemberKeyRefused {
            member: member(last),
            check
        }),
        "{what}: {refused:?}"
    );
}

/// AC1, AC2, AC3, AC5, AC7: the first member founds the household and unlocks it again; two later
/// members enroll, are committed to the household key from then on, receive nothing before they are
/// admitted, and hold the one household key at every unlock after. No unlock writes.
#[test]
fn every_member_comes_to_hold_the_one_household_key() {
    let mut house = House::found("flow");
    let original = bytes_of(&house.household_key);
    let first = std::mem::replace(&mut house.first, dek(FIRST));
    let opened = OpenedDek::new(first, house.dek_row(&house.first));
    let (key, counter) = receive_household_key(
        &house.wrappers,
        house.core_copy,
        LastConfirmedVersion::Known(1),
        &opened,
    )
    .expect("the first member unlocks");
    assert_eq!(bytes_of(&key), original);
    assert_eq!(counter, CounterCheck::Matches);

    let mut deks = Vec::new();
    for last in [SECOND, THIRD] {
        let token = house.add(last);
        assert!(matches!(
            house.access(last),
            Some(HouseholdAccess::AwaitingEnrollment { .. })
        ));
        assert_eq!(house.held.member(), Some(member(last)));
        let dek = dek(last);
        let not_yet = |house: &House| {
            matches!(
                house.receive(&dek),
                Err(MemberKeyRefused::HouseholdKeyNotWrapped)
            )
        };
        house.try_enroll(token, &dek).expect("enrolled");
        assert_eq!(house.held.member(), None);
        assert!(not_yet(&house));
        deks.push(dek);
    }
    assert_eq!(
        house.set().awaiting_household_key().collect::<Vec<_>>(),
        [member(SECOND), member(THIRD)]
    );
    for (last, dek) in [SECOND, THIRD].into_iter().zip(&deks) {
        let Some(HouseholdAccess::AwaitingHouseholdKey { commitment, .. }) = house.access(last)
        else {
            panic!("enrolled")
        };
        house.admit(last).expect("admitted");
        assert!(matches!(
            house.access(last),
            Some(HouseholdAccess::Active { commitment: kept, .. }) if kept == commitment
        ));
        let before = house.file();
        for _ in ["the first unlock", "a later one"] {
            assert_eq!(bytes_of(&house.receive(dek).expect("unlocks")), original);
        }
        assert_eq!(house.file(), before);
    }
    let stranger = MemberDek::generate(member(9), 1).expect("dek");
    assert!(matches!(
        house.receive(&stranger),
        Err(MemberKeyRefused::NoHouseholdAccess)
    ));
}

/// AC2, AC6: a wrong token, or one shown for another member, writes nothing and is no alert; the
/// member's own token still works, once.
#[test]
fn a_token_works_once_and_for_its_member() {
    let mut house = House::found("token");
    let mine = house.add(SECOND);
    let another = house
        .household_key
        .prepare_enrollment(member(THIRD), at())
        .expect("prepared")
        .token;
    let dek = dek(SECOND);
    let before = house.file();
    let wrong = EnrollmentToken::read(&mut [0x5a; 16]).expect("token");
    for token in [wrong, another] {
        let refused = house.try_enroll(token, &dek).expect_err("refused");
        assert!(matches!(refused, MemberKeyRefused::TokenRefused));
        assert!(refused.alert().is_none());
    }
    assert_eq!(house.file(), before);
    let mut typed = mine.show(|bytes| *bytes).expect("shown");
    house.try_enroll(mine, &dek).expect("enrolled");
    let again = EnrollmentToken::read(&mut typed).expect("token");
    let other_dek = MemberDek::generate(member(SECOND), 1).expect("dek");
    assert!(matches!(
        house.try_enroll(again, &other_dek),
        Err(MemberKeyRefused::OtherEnrollment)
    ));
}

/// The enrollment the Core holds is the only one it spends: of this member, made with the stored row,
/// one at a time, and gone at a restart, a lock or a cancellation. Every other is refused with nothing
/// written, and no alert.
#[test]
fn an_enrollment_is_spent_through_the_one_held_for_it() {
    let refused = |outcome: Result<()>| {
        let refused = outcome.expect_err("refused");
        assert!(refused.alert().is_none());
        matches!(refused, MemberKeyRefused::OtherEnrollment)
    };
    let mut house = House::found("held");
    let first_token = house.add(SECOND);
    assert!(matches!(
        house.try_add(THIRD),
        Err(MemberKeyRefused::EnrollmentUnderWay)
    ));
    let mut typed = first_token.show(|bytes| *bytes).expect("shown");
    let before = house.file();
    assert!(refused(house.try_enroll(first_token, &dek(THIRD))));

    // A second enrollment of the same member, while the first is still held somewhere.
    let first_held = std::mem::take(&mut house.held);
    let read = |typed: &[u8; 16]| EnrollmentToken::read(&mut typed.clone()).expect("token");
    assert!(
        refused(house.try_enroll(read(&typed), &dek(SECOND))),
        "a restart"
    );
    assert_eq!(house.file(), before);
    house
        .cancel(SECOND)
        .expect("the next adult's unlock cancels it");
    let second_token = house.add(SECOND);
    let second_held = std::mem::replace(&mut house.held, first_held);
    let before = house.file();
    assert!(
        refused(house.try_enroll(read(&typed), &dek(SECOND))),
        "another row"
    );
    assert_eq!(house.file(), before);
    typed.fill(0);
    house.held = second_held;
    house
        .try_enroll(second_token, &dek(SECOND))
        .expect("the one the row was made with");
}

/// An enrollment held from before a rotation cannot write over the set of the next household key: the
/// version its MAC states is one a writer of the disk can edit too, so this is an alert (the rotation
/// drops what is held).
#[test]
fn an_enrollment_held_from_another_household_key_version_is_refused() {
    let mut house = House::found("held-version");
    let token = house.add(SECOND);
    house.seal_under(&testing::household_key(2).expect("the next household key"));
    assert_alert(
        house.try_enroll(token, &dek(SECOND)),
        SECOND,
        MemberKeyCheck::RecordSet,
        "another version",
    );
}

/// The times an enrollment is given bound it too: one older than a token lives, or prepared after the
/// time it is spent at, is refused.
#[test]
fn an_expired_enrollment_is_refused() {
    let mut house = House::found("expired");
    let typed = house.add(SECOND).show(|bytes| *bytes).expect("shown");
    let dek = dek(SECOND);
    let spend = |house: &mut House, millis: i64| {
        enroll(
            &mut house.wrappers,
            &mut house.held,
            house.core_copy,
            EnrollmentToken::read(&mut typed.clone()).expect("token"),
            &dek,
            dek_wrappers(&dek),
            UtcMillis::from_millis(at().as_millis() + millis).expect("time"),
        )
    };
    let check = |house: &House, millis: i64| {
        house.held.check_token(
            &EnrollmentToken::read(&mut typed.clone()).expect("token"),
            UtcMillis::from_millis(at().as_millis() + millis).expect("time"),
        )
    };
    for millis in [-1, ENROLLMENT_LIFETIME_MILLIS + 1] {
        assert!(matches!(
            check(&house, millis),
            Err(MemberKeyRefused::TokenExpired)
        ));
        assert!(matches!(
            spend(&mut house, millis),
            Err(MemberKeyRefused::TokenExpired)
        ));
    }
    check(&house, ENROLLMENT_LIFETIME_MILLIS).expect("the last instant");
    spend(&mut house, ENROLLMENT_LIFETIME_MILLIS).expect("the last instant");
}

/// Story 4.7, second review, L2: a token is checked against the enrollment held before anything is
/// derived, as often as the caller allows, with nothing spent or written; with none held, no token
/// passes.
#[test]
fn a_token_is_checked_without_being_spent() {
    let mut house = House::found("check-token");
    let token = house.add(SECOND);
    let before = house.file();
    let wrong = EnrollmentToken::read(&mut [0x5a; 16]).expect("token");
    for _ in ["once", "again"] {
        let refused = house.held.check_token(&wrong, at()).expect_err("refused");
        assert!(matches!(refused, MemberKeyRefused::TokenRefused));
        house
            .held
            .check_token(&token, at())
            .expect("the token shown");
    }
    assert_eq!(house.file(), before);
    let held = std::mem::take(&mut house.held);
    assert!(matches!(
        house.held.check_token(&token, at()),
        Err(MemberKeyRefused::OtherEnrollment)
    ));
    house.held = held;
    house.try_enroll(token, &dek(SECOND)).expect("not spent");
}

/// Story 4.7, second review, L1: the version stored in `core.db` before an enrollment commits is the
/// one the member is committed to. A crash right after the commit, `core.db`'s counter one behind,
/// leaves a member who unlocks; one left by an enrollment that never committed is replaced by the
/// next, made here under a later household key; and it must be replaced, since the one enrollment
/// that counts could be at a lower version than a value left behind.
#[test]
fn the_version_stored_before_an_enrollment_commits_is_the_members() {
    let mut house = House::found("version-first");
    assert_eq!(house.household_key.version(), FIRST_HOUSEHOLD_KEY_VERSION);
    assert_eq!(house.held.household_key_version(), None);
    let _ = house.add(SECOND);
    let left_behind = house.held.household_key_version().expect("held");
    assert_eq!(left_behind, house.household_key.version());
    house.cancel(SECOND).expect("never enrolled");

    let next = testing::household_key(left_behind + 1).expect("the next household key");
    house.seal_under(&next);
    house.household_key = next;
    let token = house.add(SECOND);
    let stored = house.held.household_key_version().expect("held");
    assert_eq!(stored, left_behind + 1);
    let dek = dek(SECOND);
    let counter_before = house.core_copy;
    house.try_enroll(token, &dek).expect("enrolled");
    house.core_copy = counter_before;
    house
        .admit(SECOND)
        .expect("admitted, the counter one ahead");
    for version in [stored, left_behind] {
        house.last_confirmed = LastConfirmedVersion::Known(version);
        house.receive(&dek).expect("unlocks");
    }
    house.last_confirmed = LastConfirmedVersion::Known(stored + 1);
    assert_alert(
        house.receive(&dek),
        SECOND,
        MemberKeyCheck::HouseholdKeyVersion,
        "a higher value left behind",
    );
}

/// Story 5.2 review, M5: a higher version left in `core.db` by an enrollment that did not commit does not
/// lock out the member the next one enrolls, and their unlocks then only raise it.
#[test]
fn a_version_an_uncommitted_enrollment_left_locks_nobody_out() {
    let core = Core::new("member-keys-version", BesideNewCoreDb::NewWrappers);
    let second = member(SECOND);
    let stored = || {
        core.wait(core.db.last_confirmed_version(second))
            .expect("read")
    };
    core.wait(core.db.replace_confirmed_version(second, 9))
        .expect("stored");

    let mut house = House::found("left-version");
    let token = house.add(SECOND);
    let version = house.held.household_key_version().expect("held");
    core.wait(core.db.replace_confirmed_version(second, version))
        .expect("stored");
    let dek = dek(SECOND);
    house.try_enroll(token, &dek).expect("enrolled");
    house.admit(SECOND).expect("admitted");
    house.last_confirmed = stored();
    let received = house.receive(&dek).expect("the member unlocks");
    core.wait(core.db.raise_confirmed_version(second, received.version()))
        .expect("stored");
    assert_eq!(stored(), LastConfirmedVersion::Known(version));

    house.last_confirmed = LastConfirmedVersion::Known(9);
    assert_alert(
        house.receive(&dek),
        SECOND,
        MemberKeyCheck::HouseholdKeyVersion,
        "what the version left behind would have done",
    );
}

/// An expired enrollment is cancelled with what is held alone: its row goes, and so does what was held,
/// also when the write is refused.
#[test]
fn an_expired_enrollment_is_cancelled_with_what_is_held() {
    let mut house = House::found("cancel-held");
    let cancel = |house: &mut House| {
        cancel_held_enrollment(&mut house.wrappers, &mut house.held, house.core_copy)
    };
    assert!(matches!(
        cancel(&mut house),
        Err(MemberKeyRefused::OtherEnrollment)
    ));
    let _ = house.add(SECOND);
    let written = cancel(&mut house).expect("cancelled");
    house.core_copy = Some(written.counter);
    assert_eq!(house.held.member(), None);
    assert!(!house.set().holds_member(member(SECOND)));

    let _ = house.add(SECOND);
    house.tamper("DELETE FROM member_public_keys WHERE member_id = X1;");
    assert_alert(
        cancel(&mut house),
        SECOND,
        MemberKeyCheck::RecordSet,
        "a changed set",
    );
    assert_eq!(house.held.member(), None);
}

/// Each step is refused, with nothing written, from every state but the one it follows.
#[test]
fn a_step_out_of_order_is_refused() {
    let mut house = House::found("order");
    let refused = |outcome: Result<()>| matches!(outcome, Err(MemberKeyRefused::NotAwaited));
    let not_added = |house: &mut House, last| {
        matches!(house.try_add(last), Err(MemberKeyRefused::MemberExists))
    };
    let before = house.file();
    assert!(refused(house.admit(SECOND)), "no enrollment");
    assert!(refused(house.admit(FIRST)), "an active member");
    assert!(not_added(&mut house, FIRST));
    assert!(matches!(
        house.rewrap(SECOND),
        Err(MemberKeyRefused::NoHouseholdAccess)
    ));
    assert!(refused(house.cancel(FIRST)), "an active member to cancel");
    let again = dek(THIRD);
    assert!(matches!(
        found_household(
            &mut house.wrappers,
            house.core_copy,
            &again,
            dek_wrappers(&again),
            at()
        ),
        Err(MemberKeyRefused::HouseholdExists)
    ));
    assert_eq!(house.file(), before);

    let token = house.add(SECOND);
    assert!(refused(house.admit(SECOND)), "not enrolled yet");
    let held = std::mem::take(&mut house.held);
    assert!(not_added(&mut house, SECOND));
    house.held = held;
    house.try_enroll(token, &dek(SECOND)).expect("enrolled");
    assert!(not_added(&mut house, SECOND));
    assert!(matches!(
        house.rewrap(SECOND),
        Err(MemberKeyRefused::HouseholdKeyNotWrapped)
    ));
    house.admit(SECOND).expect("admitted");
    assert!(refused(house.admit(SECOND)), "already admitted");
}

/// An enrollment writes at least one wrapper of the DEK it wraps the member's keys under, and no
/// other change: without one, the member could never unlock.
#[test]
fn an_enrollment_needs_the_members_own_dek_wrappers() {
    let mut house = House::found("dek-wrappers");
    let mine = dek(SECOND);
    let next = MemberDek::generate(member(SECOND), 2).expect("dek");
    let removal = WrapperChange::RemoveDekWrapper {
        member: member(FIRST),
        kek: KekKind::Passphrase,
    };
    for changes in [
        vec![],
        dek_wrappers(&dek(THIRD)),
        dek_wrappers(&next),
        [dek_wrappers(&mine), vec![removal]].concat(),
    ] {
        assert!(matches!(
            first_dek_wrappers(&mine, changes),
            Err(MemberKeyRefused::DekWrappers)
        ));
    }
    let mut token = house.add(SECOND);
    let typed = token.show(|bytes| *bytes).expect("shown");
    let outcome = enroll(
        &mut house.wrappers,
        &mut house.held,
        house.core_copy,
        token,
        &mine,
        vec![],
        at(),
    );
    assert!(matches!(outcome, Err(MemberKeyRefused::DekWrappers)));
    token = EnrollmentToken::read(&mut typed.clone()).expect("token");
    house
        .try_enroll(token, &mine)
        .expect("the token is unspent");
    let empty = house.dir.join("empty");
    fs::create_dir_all(&empty).expect("directory");
    let mut empty = Wrappers::create(&empty).expect("create");
    assert!(matches!(
        found_household(&mut empty, None, &mine, vec![], at()),
        Err(MemberKeyRefused::DekWrappers)
    ));
}

/// D155: an empty `wrappers.db` put in the place of a household `core.db` knows founds no other.
#[test]
fn no_household_is_founded_over_one_core_db_knows() {
    let house = House::found("refound");
    let empty = house.dir.join("empty");
    fs::create_dir_all(&empty).expect("directory");
    let mut empty = Wrappers::create(&empty).expect("create");
    let dek = dek(FIRST);
    let outcome = found_household(&mut empty, house.core_copy, &dek, dek_wrappers(&dek), at());
    assert_alert(outcome, FIRST, MemberKeyCheck::RecordSet, "an empty file");
    assert!(empty.is_fresh().expect("read"));
}

/// AC3, AC4, AC6: what a writer without the household key does to a waiting enrollment is refused at
/// the adult's unlock with its alert, by the set MAC as it stands and by the check of its own once
/// the set is sealed again; the household key is wrapped to nobody, and another member is admitted
/// all the same.
#[test]
fn a_tampered_enrollment_is_refused_and_alerted() {
    // The attacker's own household, where the same member enrolled with a token it knows: its keys and
    // its tag are right under a guessed enrollment key.
    let mut attacker = House::found("attacker");
    let _ = attacker.enrolled(SECOND);
    let attach = format!(
        "ATTACH '{}' AS attacker; ",
        attacker.dir.join(WRAPPERS_FILE_NAME).display()
    );
    let take = |kinds: &str| {
        format!(
            "{attach} UPDATE member_public_keys SET public_key = \
             (SELECT public_key FROM attacker.member_public_keys theirs \
              WHERE theirs.member_id = X2 AND theirs.key_kind = member_public_keys.key_kind) \
             WHERE member_id = X2 AND key_kind IN ({kinds});"
        )
    };
    let take_tag = "UPDATE member_household_access SET enrollment_tag = \
         (SELECT enrollment_tag FROM attacker.member_household_access WHERE member_id = X2) \
         WHERE member_id = X2;";
    let edit = |column: &str| {
        format!(
            "UPDATE member_household_access SET {column} = \
             CAST(substr({column}, 1, length({column}) - 1) || \
             CASE substr({column}, -1) WHEN x'00' THEN x'01' ELSE x'00' END AS BLOB) WHERE member_id = X2;"
        )
    };
    let attacks = [
        ("member key", take("1"), MemberKeyCheck::PublicKeys),
        ("inbox key", take("2"), MemberKeyCheck::PublicKeys),
        (
            "both keys and a tag under a guessed key",
            take("1, 2") + take_tag,
            MemberKeyCheck::PublicKeys,
        ),
        ("tag", edit("enrollment_tag"), MemberKeyCheck::PublicKeys),
        (
            "enrollment key",
            edit("enrollment_key"),
            MemberKeyCheck::EnrollmentKey,
        ),
        (
            "another member's enrollment key and tag",
            "UPDATE member_household_access SET (enrollment_key, enrollment_tag) = \
             (SELECT enrollment_key, enrollment_tag FROM member_household_access \
              WHERE member_id = X3) WHERE member_id = X2;"
                .to_owned(),
            MemberKeyCheck::EnrollmentKey,
        ),
        (
            "a missing public key",
            "DELETE FROM member_public_keys WHERE member_id = X2 AND key_kind = 2;".to_owned(),
            MemberKeyCheck::PublicKeys,
        ),
    ];
    for (what, sql, check) in attacks {
        let mut house = House::found("tampered-enrollment");
        let _ = house.enrolled(SECOND);
        let _ = house.enrolled(THIRD);
        house.tamper(&sql);
        let access = house.access(SECOND);
        assert_alert(house.admit(SECOND), SECOND, MemberKeyCheck::RecordSet, what);
        house.seal_under(&house.household_key);
        assert_alert(house.admit(SECOND), SECOND, check, what);
        assert_eq!(house.access(SECOND), access, "{what}: nothing was written");
        house.admit(THIRD).expect("another member is admitted");
    }
}

/// AC3, AC6: after the first wrap, a changed public key, an edited permanent MAC or another member's is
/// refused at the next wrap with its alert; an honest wrap is a new one that the member opens.
#[test]
fn a_later_wrap_checks_the_permanent_mac_first() {
    let mut house = House::found("rewrap");
    let dek = house.enrolled(SECOND);
    house.admit(SECOND).expect("admitted");
    let before = house.access(SECOND);
    house.rewrap(SECOND).expect("wrapped again");
    assert_ne!(house.access(SECOND), before);
    let key = house.receive(&dek).expect("unlocks");
    assert_eq!(bytes_of(&key), bytes_of(&house.household_key));

    let intact = house.file();
    for (what, sql) in [
        (
            "a substituted member key",
            "UPDATE member_public_keys SET public_key = (SELECT public_key FROM member_public_keys \
             WHERE member_id = X1 AND key_kind = 1) WHERE member_id = X2 AND key_kind = 1;",
        ),
        (
            "a substituted inbox key",
            "UPDATE member_public_keys SET public_key = (SELECT public_key FROM member_public_keys \
             WHERE member_id = X1 AND key_kind = 2) WHERE member_id = X2 AND key_kind = 2;",
        ),
        (
            "an edited permanent MAC",
            "UPDATE member_household_access SET permanent_mac = \
             CAST(substr(permanent_mac, 1, 8) || zeroblob(32) AS BLOB) WHERE member_id = X2;",
        ),
        (
            "another member's permanent MAC",
            "UPDATE member_household_access SET permanent_mac = (SELECT permanent_mac \
             FROM member_household_access WHERE member_id = X1) WHERE member_id = X2;",
        ),
    ] {
        house.restore(&intact);
        house.tamper(sql);
        assert_alert(
            house.rewrap(SECOND),
            SECOND,
            MemberKeyCheck::RecordSet,
            what,
        );
        house.seal_under(&house.household_key);
        let tampered = house.access(SECOND);
        assert_alert(
            house.rewrap(SECOND),
            SECOND,
            MemberKeyCheck::PermanentMac,
            what,
        );
        assert_eq!(
            house.access(SECOND),
            tampered,
            "{what}: nothing was written"
        );
    }
}

/// AC6, D119: what was made under an older household key version is stale, which is no alert: a waiting
/// enrollment, and the permanent MAC of an admitted member.
#[test]
fn another_household_key_version_is_stale_and_no_alert() {
    let mut house = House::found("stale");
    let _ = house.enrolled(SECOND);
    let next = testing::household_key(2).expect("the next household key");
    house.seal_under(&next);
    house.household_key = next;
    for outcome in [house.admit(SECOND), house.rewrap(FIRST)] {
        let refused = outcome.expect_err("refused");
        assert!(
            matches!(
                refused,
                MemberKeyRefused::Stale {
                    made_under: 1,
                    held: 2
                }
            ),
            "{refused:?}"
        );
        assert!(refused.alert().is_none());
    }
}

/// What whoever writes the disk puts in place of the household key of `last`: a key of its choice,
/// at `version`, wrapped to the stored public keys next to the permanent MAC under that key, and the
/// whole set sealed under it. Every check but the member's own commitment then holds.
fn substitute_household_key(house: &House, last: u8, version: u32) -> HouseholdKey {
    let chosen = testing::household_key(version).expect("the attacker's key");
    let (permanent_mac, wrapper) =
        testing::wrapped_by_the_holder_of(&chosen, &house.public_keys(last), at()).expect("wrap");
    let connection = crate::record::tests::open_bare(house.dir.join(WRAPPERS_FILE_NAME));
    connection
        .execute(
            "UPDATE member_household_access SET permanent_mac = ?1, household_key = ?2 \
             WHERE member_id = ?3",
            rusqlite::params![
                permanent_mac.to_bytes(),
                wrapper.to_bytes(),
                member(last).to_bytes()
            ],
        )
        .expect("substitute");
    drop(connection);
    house.seal_under(&chosen);
    chosen
}

/// AC7 (D121, T68): a household key the disk writer chose, sealed to the member with everything around
/// it made consistent under that key, is refused with an alert at the first unlock, at a later one, for
/// the first member too, and when it states another version.
#[test]
fn a_substituted_household_key_is_refused_at_every_unlock() {
    for version in [1, 2] {
        let mut house = House::found("substituted");
        let dek = house.enrolled(SECOND);
        house.admit(SECOND).expect("admitted");
        let admitted = house.file();
        for unlocked in [false, true] {
            house.restore(&admitted);
            if unlocked {
                house.receive(&dek).expect("unlocks");
            }
            substitute_household_key(&house, SECOND, version);
            assert_alert(
                house.receive(&dek),
                SECOND,
                MemberKeyCheck::Commitment,
                "a household key of the writer's choice",
            );
        }

        let mut house = House::found("substituted-first");
        substitute_household_key(&house, FIRST, version);
        let first = std::mem::replace(&mut house.first, self::dek(FIRST));
        assert_alert(
            house.receive(&first),
            FIRST,
            MemberKeyCheck::Commitment,
            "the first member",
        );
    }
}

/// AC7 (T68; story 4.7 review, F1): a writer of the disk who also knows the member's used token, and
/// keeps every older file, still hands them no household key. The attacker runs the member's enrollment
/// again with that token in a household of its own, takes any stage of its row, any commitment of the
/// older files or one under a DEK of its own, wraps its household key to the member's stored keys and
/// seals the whole set under it, at a counter above `core.db`'s copy.
#[test]
fn a_known_token_and_the_older_files_hand_over_no_household_key() {
    let mut house = House::found("known-token");
    let token = house.add(SECOND);
    let known = token.show(|bytes| *bytes).expect("shown");
    let dek = dek(SECOND);
    let mut older = vec![house.file()];
    house.try_enroll(token, &dek).expect("enrolled");
    let public_keys = house.public_keys(SECOND);
    older.push(house.file());
    house.admit(SECOND).expect("admitted");
    older.push(house.file());
    house.receive(&dek).expect("unlocks");
    house.rewrap(SECOND).expect("a later write");
    older.push(house.file());

    let chosen = testing::household_key(1).expect("the attacker's key");
    let (permanent_mac, wrapper) =
        testing::wrapped_by_the_holder_of(&chosen, &public_keys, at()).expect("wrap");
    let typed = || EnrollmentToken::read(&mut known.clone()).expect("token");
    let prepared = testing::prepare_enrollment_with(&chosen, typed(), member(SECOND), at())
        .expect("the token prepares it again");
    let own_dek = self::dek(SECOND);
    let own_keys = MemberKeyPairs::generate(member(SECOND)).expect("key pairs");
    let redeemed = prepared
        .pending
        .redeem(typed(), &own_keys, &own_dek)
        .expect("redeemed");
    let raw = |house: &House, sql: &str, value: Option<&[u8]>| {
        crate::record::tests::open_bare(house.dir.join(WRAPPERS_FILE_NAME))
            .execute(sql, rusqlite::params![value, member(SECOND).to_bytes()])
            .expect("attack");
    };
    for (index, file) in older.iter().enumerate() {
        for forged in [None, Some(redeemed.commitment.to_bytes())] {
            house.restore(file);
            let commitment = match (&forged, house.access(SECOND).expect("a row")) {
                (Some(forged), _) => forged.clone(),
                (
                    None,
                    HouseholdAccess::AwaitingHouseholdKey { commitment, .. }
                    | HouseholdAccess::Active { commitment, .. },
                ) => commitment,
                // Before the enrollment there is no commitment, no key pair and no DEK to attack.
                (None, HouseholdAccess::AwaitingEnrollment { .. }) => continue,
            };
            raw(
                &house,
                "DELETE FROM member_household_access WHERE ?1 IS NULL AND member_id = ?2",
                None,
            );
            crate::record::tests::open_bare(house.dir.join(WRAPPERS_FILE_NAME))
                .execute(
                    "INSERT INTO member_household_access \
                     (member_id, stage, permanent_mac, household_key, commitment) \
                     VALUES (?1, 3, ?2, ?3, ?4)",
                    rusqlite::params![
                        member(SECOND).to_bytes(),
                        permanent_mac.to_bytes(),
                        wrapper.to_bytes(),
                        commitment
                    ],
                )
                .expect("the attacker's row");
            house.tamper("UPDATE wrapper_set SET counter = 1000;");
            house.seal_under(&chosen);
            // The row of stage 1 comes with no private key of the member: nothing to receive with.
            let check = if index == 0 {
                MemberKeyCheck::PrivateKeys
            } else {
                MemberKeyCheck::Commitment
            };
            assert_alert(house.receive(&dek), SECOND, check, &format!("file {index}"));
        }
    }
}

/// AC7: no unlock accepts a household key, the genuine one included, without a commitment that holds
/// for it: with none, in whatever stage the row states, one of another member, one edited, or one of
/// another DEK, each with the set sealed again under the genuine key.
#[test]
fn no_household_key_is_accepted_without_a_matching_commitment() {
    let mut house = House::found("commitment");
    let dek = house.enrolled(SECOND);
    house.admit(SECOND).expect("admitted");
    let intact = house.file();
    let other_dek = self::dek(SECOND)
        .commit_household_key(&house.household_key)
        .expect("commitment")
        .to_bytes();
    let other_dek: String = other_dek.iter().map(|byte| format!("{byte:02x}")).collect();
    let update = |set: &str| {
        format!(
            "PRAGMA ignore_check_constraints = ON; \
             UPDATE member_household_access SET {set} WHERE member_id = X2;"
        )
    };
    let malformed = MemberKeyCheck::RecordSet;
    let refused = MemberKeyCheck::Commitment;
    for (sql, check) in [
        (update("commitment = NULL"), malformed),
        (update("commitment = NULL, stage = 1"), malformed),
        (update("commitment = NULL, stage = 2"), malformed),
        (update("stage = 4"), malformed),
        (update("commitment = x''"), refused),
        (
            update(
                "commitment = (SELECT commitment FROM member_household_access \
                 WHERE member_id = X1)",
            ),
            refused,
        ),
        (update("commitment = permanent_mac"), refused),
        (update(&format!("commitment = x'{other_dek}'")), refused),
    ] {
        house.restore(&intact);
        house.tamper(&sql);
        if check == refused {
            house.seal_under(&house.household_key);
        }
        assert_alert(house.receive(&dek), SECOND, check, &sql);
    }
    house.restore(&intact);
    house
        .receive(&dek)
        .expect("the commitment as it was written");

    // The member's row as `member add` left it, before any commitment.
    let mut house = House::found("commitment-stage-1");
    let token = house.add(SECOND);
    let added = house_access(&house.file(), SECOND);
    house.try_enroll(token, &dek).expect("enrolled");
    house.admit(SECOND).expect("admitted");
    let HouseholdAccess::AwaitingEnrollment {
        token_check,
        enrollment_key,
    } = added
    else {
        panic!("not enrolled")
    };
    house.tamper("DELETE FROM member_household_access WHERE member_id = X2;");
    crate::record::tests::open_bare(house.dir.join(WRAPPERS_FILE_NAME))
        .execute(
            "INSERT INTO member_household_access (member_id, stage, token_check, enrollment_key) \
             VALUES (?1, 1, ?2, ?3)",
            rusqlite::params![member(SECOND).to_bytes(), token_check, enrollment_key],
        )
        .expect("the older row");
    house.seal_under(&house.household_key);
    assert_alert(house.receive(&dek), SECOND, refused, "stage 1");
}

/// Story 4.7 review, F7: once `core.db` keeps a later version as the last one a member confirmed, a
/// removed member who kept the older household key, and seals the set of an older file under it, hands
/// it to nobody. Without `core.db`, which the caller states, the older key would pass.
#[test]
fn a_household_key_older_than_the_last_confirmed_is_refused() {
    let mut house = House::found("floor");
    let dek = house.enrolled(SECOND);
    house.admit(SECOND).expect("admitted");
    house.tamper("UPDATE wrapper_set SET counter = 1000;");
    house.seal_under(&house.household_key);
    house.last_confirmed = LastConfirmedVersion::Known(2);
    assert_alert(
        house.receive(&dek),
        SECOND,
        MemberKeyCheck::HouseholdKeyVersion,
        "an older household key",
    );
    for accepted in [
        LastConfirmedVersion::Known(1),
        LastConfirmedVersion::CoreDbLost,
    ] {
        house.last_confirmed = accepted;
        house.receive(&dek).expect("its commitment holds");
    }
    // The wrap or the commitment, each alone in stating the older version.
    house.last_confirmed = LastConfirmedVersion::Known(2);
    let older = house.file();
    for column in ["permanent_mac", "commitment"] {
        house.restore(&older);
        house.tamper(&format!(
            "UPDATE member_household_access SET {column} = \
             CAST(substr({column}, 1, 4) || x'00000002' || substr({column}, 9) AS BLOB) \
             WHERE member_id = X2;"
        ));
        assert_alert(
            house.receive(&dek),
            SECOND,
            MemberKeyCheck::HouseholdKeyVersion,
            column,
        );
    }
}

/// D155 at the member's unlock: rows of two members mixed, an edited key of the member's own, a changed
/// row of anyone else and an older file are each refused with an alert, and nothing is written.
#[test]
fn a_members_unlock_checks_their_rows_and_the_whole_set() {
    let mut house = House::found("unlock");
    let dek = house.enrolled(SECOND);
    house.admit(SECOND).expect("admitted");
    let older = house.file();
    house.rewrap(SECOND).expect("a later write");
    let intact = house.file();
    let from_first = |table: &str, column: &str, kind: &str| {
        format!(
            "UPDATE {table} SET {column} = (SELECT {column} FROM {table} WHERE member_id = X1 {kind}) \
             WHERE member_id = X2 {kind};"
        )
    };
    let access = "member_household_access";
    let cases = [
        (
            "another member's private key",
            from_first("member_private_keys", "wrapper", "AND key_kind = 1"),
            MemberKeyCheck::PrivateKeys,
        ),
        (
            "the inbox private key in the member key's place",
            "UPDATE member_private_keys SET wrapper = (SELECT wrapper FROM member_private_keys \
             WHERE member_id = X2 AND key_kind = 2) WHERE member_id = X2 AND key_kind = 1;"
                .to_owned(),
            MemberKeyCheck::PrivateKeys,
        ),
        (
            "a missing private key",
            "DELETE FROM member_private_keys WHERE member_id = X2 AND key_kind = 2;".to_owned(),
            MemberKeyCheck::PrivateKeys,
        ),
        (
            "another member's household key wrap",
            from_first(access, "household_key", ""),
            MemberKeyCheck::HouseholdKeyWrap,
        ),
        (
            "another member's permanent MAC",
            from_first(access, "permanent_mac", ""),
            MemberKeyCheck::HouseholdKeyWrap,
        ),
        (
            "another member's commitment",
            from_first(access, "commitment", ""),
            MemberKeyCheck::Commitment,
        ),
        (
            "a substituted member public key",
            from_first("member_public_keys", "public_key", "AND key_kind = 1"),
            MemberKeyCheck::PublicKeys,
        ),
        (
            "a substituted inbox public key",
            from_first("member_public_keys", "public_key", "AND key_kind = 2"),
            MemberKeyCheck::PublicKeys,
        ),
    ];
    for (what, sql, check) in cases {
        house.restore(&intact);
        house.tamper(&sql);
        house.seal_under(&house.household_key);
        let tampered = house.file();
        assert_alert(house.receive(&dek), SECOND, check, what);
        assert_eq!(house.file(), tampered, "{what}: nothing was written");
    }
    house.restore(&intact);
    house.tamper("DELETE FROM member_household_access WHERE member_id = X1;");
    assert_alert(
        house.receive(&dek),
        SECOND,
        MemberKeyCheck::RecordSet,
        "another member's row removed",
    );
    house.restore(&older);
    assert_alert(
        house.receive(&dek),
        SECOND,
        MemberKeyCheck::RecordSet,
        "an older file",
    );
}

/// A member's rows read before the set is verified are the verified ones: one changed for the first
/// read and put back before the second is refused, whichever row it is, the DEK wrapper included.
#[test]
fn a_row_changed_between_the_two_reads_is_refused() {
    let mut house = House::found("two-reads");
    let dek = house.enrolled(SECOND);
    let intact = house.file();
    let rows = |house: &House| {
        let own = house
            .wrappers
            .own_household_records(member(SECOND))
            .expect("own rows");
        (own, house.dek_row(&dek))
    };
    for sql in [
        "UPDATE member_household_access SET commitment = x'00' WHERE member_id = X2;",
        "DELETE FROM member_household_access WHERE member_id = X2;",
        "UPDATE member_private_keys SET wrapper = x'00' WHERE member_id = X2 AND key_kind = 2;",
        "UPDATE member_dek_wrappers SET wrapper = x'00' WHERE member_id = X2;",
    ] {
        house.tamper(sql);
        let (own, dek_row) = rows(&house);
        house.restore(&intact);
        let set = house.set();
        assert_alert(
            held_to_the_set(&set, member(SECOND), &own, &dek_row),
            SECOND,
            MemberKeyCheck::RecordSet,
            sql,
        );
        let (own, dek_row) = rows(&house);
        held_to_the_set(&set, member(SECOND), &own, &dek_row).expect("the same rows");
    }
}

/// Story 4.7 review: the unlock itself holds what it read first to the set. The rows read before a new
/// wrap, whose old wrap still opens beside the same permanent MAC and commitment, are refused; so is a
/// DEK wrapper the member replaced since, put back for the time of the unlock (F4).
#[test]
fn an_unlock_holds_what_it_read_first_to_the_verified_set() {
    let mut house = House::found("held-to-the-set");
    let dek = house.enrolled(SECOND);
    house.admit(SECOND).expect("admitted");
    let read = |house: &House| {
        let own = house
            .wrappers
            .own_household_records(member(SECOND))
            .expect("own rows");
        (own, house.dek_row(&dek))
    };
    let unlock = |house: &House, own: &OwnHouseholdRecords, dek_row: &DekWrapperRow| {
        receive(
            &house.wrappers,
            house.core_copy,
            house.last_confirmed,
            &dek,
            dek_row,
            own,
        )
        .map(|(household_key, _)| household_key)
    };
    let (own, dek_row) = read(&house);
    unlock(&house, &own, &dek_row).expect("unlocks");
    house.rewrap(SECOND).expect("wrapped again");
    assert_alert(
        unlock(&house, &own, &dek_row),
        SECOND,
        MemberKeyCheck::RecordSet,
        "the row of an older wrap",
    );
    let set = house.set();
    house
        .write(&set, &dek_wrappers(&dek))
        .expect("a passphrase change");
    let (own, new_row) = read(&house);
    assert_alert(
        unlock(&house, &own, &dek_row),
        SECOND,
        MemberKeyCheck::RecordSet,
        "the replaced DEK wrapper",
    );
    unlock(&house, &own, &new_row).expect("the stored one");
}

/// Story 4.7 review, F2: a write seals only the set its changes were prepared from. An older genuine
/// file, an emptied one and another genuine set at the same counter, each put back between the read
/// and the write, are refused with an alert and left as they are; a later write of the Core itself is
/// superseded, and no alert.
#[test]
fn a_file_put_back_between_the_read_and_the_write_is_refused() {
    let mut house = House::found("replaced");
    let _ = house.enrolled(SECOND);
    let _ = house.enrolled(THIRD);
    let both_waiting = house.file();
    let core_copy = house.core_copy;
    let row = || WrapperChange::RemoveHouseholdAccess {
        member: member(THIRD),
        from: house_access(&both_waiting, THIRD),
    };
    house.cancel(SECOND).expect("vetoed");
    let vetoed = house.file();

    // The set at the counter of the veto, reached from the older file by another write.
    house.restore(&both_waiting);
    house.core_copy = core_copy;
    house.admit(SECOND).expect("another write");
    let forked = house.file();
    house.restore(&vetoed);
    let read = house.set();

    let empty = house.dir.join("empty");
    fs::create_dir_all(&empty).expect("directory");
    Wrappers::create(&empty)
        .expect("create")
        .close()
        .expect("close");
    let emptied = fs::read(empty.join(WRAPPERS_FILE_NAME)).expect("read");
    for (what, file) in [
        ("an older file", &both_waiting),
        ("an emptied file", &emptied),
        ("another set at the same counter", &forked),
    ] {
        house.restore(file);
        assert_alert(
            house.write(&read, &[row()]),
            SECOND,
            MemberKeyCheck::RecordSet,
            what,
        );
        assert_eq!(&house.file(), file, "{what}: nothing was written");
    }
    house.restore(&vetoed);
    house.admit(THIRD).expect("a later write of the Core");
    let refused = house.write(&read, &[row()]).expect_err("superseded");
    assert!(refused.alert().is_none(), "{refused:?}");
    house.restore(&vetoed);
    house.write(&read, &[row()]).expect("the set that was read");
}

/// The household access `file` holds for `last`.
fn house_access(file: &[u8], last: u8) -> HouseholdAccess {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "vilicus-core-member-keys-access-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).expect("directory");
    fs::write(dir.join(WRAPPERS_FILE_NAME), file).expect("copy");
    Wrappers::open(&dir)
        .and_then(|wrappers| wrappers.own_household_records(member(last)))
        .expect("own rows")
        .access
        .expect("a row")
}

/// Story 4.7 review, F3: what a writer of the disk breaks in the file is an alert and not a failure of
/// SQLite: the row of the set deleted, for an unlock and for a step; a corrupt page; and a file that
/// is no database, or has another schema, when it is opened, which is no member's step. A missing file
/// is an error of the host.
#[test]
fn a_broken_file_is_an_alert() {
    let mut house = House::found("broken");
    let dek = house.enrolled(SECOND);
    house.admit(SECOND).expect("admitted");
    let intact = house.file();
    house.tamper("DELETE FROM wrapper_set;");
    let check = MemberKeyCheck::RecordSet;
    assert_alert(house.receive(&dek), SECOND, check, "an unlock");
    assert_alert(house.rewrap(SECOND), SECOND, check, "a step");

    let page_size = usize::from(u16::from_be_bytes([intact[16], intact[17]]));
    let mut corrupt = intact.clone();
    for page in corrupt.chunks_mut(page_size).skip(1) {
        page[..64].fill(0xff);
    }
    house.restore(&intact);
    let path = house.dir.join(WRAPPERS_FILE_NAME);
    house.wrappers = {
        let reopened = House::found("placeholder").wrappers;
        std::mem::replace(&mut house.wrappers, reopened)
            .close()
            .expect("close");
        fs::write(&path, &corrupt).expect("corrupt");
        let refused = Wrappers::open(&house.dir).expect_err("a corrupt file");
        assert_eq!(
            refused.alert(),
            Some(AdultsAlert::WrappersRefused),
            "{refused:?}"
        );
        fs::write(&path, &intact).expect("restore");
        Wrappers::open(&house.dir).expect("open")
    };
    fs::write(&path, &corrupt).expect("corrupt under the open connection");
    let refused = house.rewrap(SECOND).expect_err("refused");
    assert!(refused.alert().is_some(), "{refused:?}");

    for (what, bytes) in [
        ("no database", vec![0x5a; 8192]),
        ("another schema", intact),
    ] {
        let other = std::env::temp_dir().join(format!(
            "vilicus-core-member-keys-open-{}-{}",
            std::process::id(),
            bytes.len()
        ));
        fs::create_dir_all(&other).expect("directory");
        let path = other.join(WRAPPERS_FILE_NAME);
        fs::write(&path, bytes).expect("file");
        if what == "another schema" {
            crate::record::tests::open_bare(&path)
                .execute_batch("CREATE TABLE planted (id INTEGER);")
                .expect("plant");
        }
        let refused = Wrappers::open(&other).expect_err(what);
        assert_eq!(
            refused.alert(),
            Some(AdultsAlert::WrappersRefused),
            "{what}"
        );
    }
    let missing = Wrappers::open(&house.dir.join("missing")).expect_err("no file");
    assert_eq!(missing.alert(), None);
}

/// The permanent MAC is checked at a member's unlock beside the wrap it is bound to: made by the
/// genuine household key over other public keys, it opens the wrap made next to it, the member's
/// commitment holds, and the check of the MAC itself refuses it.
#[test]
fn a_members_unlock_checks_their_own_permanent_mac() {
    let mut house = House::found("own-mac");
    let dek = house.enrolled(SECOND);
    house.admit(SECOND).expect("admitted");
    let other_keys = MemberPublicKeys {
        inbox_key: house.public_keys(FIRST).inbox_key,
        ..house.public_keys(SECOND)
    };
    let (mac, wrapper) =
        testing::wrapped_by_the_holder_of(&house.household_key, &other_keys, at()).expect("wrap");
    crate::record::tests::open_bare(house.dir.join(WRAPPERS_FILE_NAME))
        .execute(
            "UPDATE member_household_access SET permanent_mac = ?1, household_key = ?2 \
             WHERE member_id = ?3",
            rusqlite::params![
                mac.to_bytes(),
                wrapper.to_bytes(),
                member(SECOND).to_bytes()
            ],
        )
        .expect("substitute");
    house.seal_under(&house.household_key);
    assert_alert(
        house.receive(&dek),
        SECOND,
        MemberKeyCheck::PermanentMac,
        "a MAC over other keys",
    );
}

/// A cancelled enrollment leaves no row of the member, before or after they spent their token, and the
/// same id can be added again; an admitted member is not one to cancel.
#[test]
fn a_cancelled_enrollment_leaves_nothing_to_admit() {
    let mut house = House::found("cancel");
    for enrolled in [false, true] {
        let token = house.add(SECOND);
        if enrolled {
            house.try_enroll(token, &dek(SECOND)).expect("enrolled");
        }
        house.cancel(SECOND).expect("cancelled");
        assert_eq!(house.held.member(), None);
        assert!(!house.set().holds_member(member(SECOND)));
        assert!(matches!(
            house.admit(SECOND),
            Err(MemberKeyRefused::NotAwaited)
        ));
    }
    let _ = house.enrolled(SECOND);
    house.admit(SECOND).expect("admitted");
    assert!(matches!(
        house.cancel(SECOND),
        Err(MemberKeyRefused::NotAwaited)
    ));
}

/// D121; story 4.7 review, F5: a new DEK takes over the member's private keys and commitment in the one
/// write that replaces its wrappers, before and after the admission; the old DEK opens nothing any
/// more, a commitment that does not hold is never made again under the new one, and a write that
/// changes the DEK wrappers without the rest, or leaves two versions, is refused.
#[test]
fn a_new_dek_keeps_the_member_to_the_household_key() {
    for admitted in [false, true] {
        let mut house = House::found("dek-rotation");
        let old = house.enrolled(SECOND);
        if admitted {
            house.admit(SECOND).expect("admitted");
        }
        let next = MemberDek::generate(member(SECOND), 2).expect("dek");
        let set = house.set();
        let same_version = MemberDek::generate(member(SECOND), 1).expect("dek");
        assert!(matches!(
            dek_rotation_changes(&set, &house.household_key, &old, &same_version, at()),
            Err(MemberKeyRefused::DekVersion)
        ));
        let moved =
            dek_rotation_changes(&set, &house.household_key, &old, &next, at()).expect("changes");
        let before = house.file();
        let mut second_version = dek_wrappers(&next);
        for change in &mut second_version {
            let WrapperChange::PutDekWrapper(row) = change else {
                panic!("a wrapper")
            };
            row.kek = KekKind::Recovery;
        }
        let partial = [
            dek_wrappers(&next),
            [dek_wrappers(&next), moved[..2].to_vec()].concat(),
            [dek_wrappers(&next), moved[1..].to_vec()].concat(),
            [second_version, moved.clone()].concat(),
        ];
        for changes in partial {
            let refused = house.write(&set, &changes).expect_err("refused");
            assert!(
                matches!(
                    refused,
                    MemberKeyRefused::Keys(KeyError::PartialDekChange { member: of })
                        if of == member(SECOND)
                ),
                "{refused:?}"
            );
        }
        assert_eq!(house.file(), before);
        house
            .write(&set, &[dek_wrappers(&next), moved].concat())
            .expect("written");
        if !admitted {
            house.admit(SECOND).expect("admitted under the new DEK");
        }
        assert_alert(
            house.receive(&old),
            SECOND,
            MemberKeyCheck::PrivateKeys,
            "the old DEK",
        );
        let key = house.receive(&next).expect("unlocks");
        assert_eq!(bytes_of(&key), bytes_of(&house.household_key));

        let chosen = testing::household_key(1).expect("the attacker's key");
        let after = MemberDek::generate(member(SECOND), 3).expect("dek");
        assert_alert(
            dek_rotation_changes(&house.set(), &chosen, &next, &after, at()),
            SECOND,
            MemberKeyCheck::Commitment,
            "another household key",
        );
    }
}

/// An alert is raised for what a writer of the disk causes, never for a failure of the Core itself or
/// a write another step superseded.
#[test]
fn a_failure_of_the_core_is_no_alert() {
    use vilicus_storage::Error;
    let refusals = Refusals {
        member: member(SECOND),
    };
    let check = MemberKeyCheck::Commitment;
    for error in [CryptoError::Random, CryptoError::Seal, CryptoError::Derive] {
        assert!(refusals.crypto(check)(error).alert().is_none());
        assert!(refusals.receipt(check)(error).alert().is_none());
        assert!(refusals.set()(KeyError::SetMac(error)).alert().is_none());
    }
    for error in [Error::WrapperSuperseded, Error::KeyUnavailable] {
        assert!(refusals.set()(KeyError::Storage(error)).alert().is_none());
    }
    let sqlite = |code| {
        KeyError::Storage(Error::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(code),
            None,
        )))
    };
    for code in [rusqlite::ffi::SQLITE_BUSY, rusqlite::ffi::SQLITE_FULL] {
        assert!(refusals.set()(sqlite(code)).alert().is_none());
    }
    assert!(
        refusals.set()(sqlite(rusqlite::ffi::SQLITE_CORRUPT))
            .alert()
            .is_some()
    );
    for error in [Error::WrappersSchemaChanged, Error::MalformedWrapperRow] {
        assert!(refusals.set()(KeyError::Storage(error)).alert().is_some());
    }
}
