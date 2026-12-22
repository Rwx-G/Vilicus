//! Story 4.7: the household key's path to a member over a real `wrappers.db`. The attacker writes the
//! file without the household key. Most attacks here are made twice: as such a writer leaves the
//! file, where the MAC of the set sees them, and with the set sealed again under the genuine key, so
//! that the check the attack is about is the one that fails.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use rusqlite::Connection;
use vilicus_crypto::{Kdf, KekDerivation, SymmetricKey, testing};
use vilicus_storage::{KekKind, WRAPPERS_FILE_NAME};

use super::*;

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

/// A household: its files, `core.db`'s copy of the counter, and the key and DEK of its first member.
struct House {
    dir: PathBuf,
    wrappers: Wrappers,
    core_copy: Option<u64>,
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
            core_copy: Some(founded.written.counter),
            household_key: founded.household_key,
            first,
        }
    }

    fn add(&mut self, last: u8) -> EnrollmentToken {
        let added = add_member(
            &mut self.wrappers,
            &self.household_key,
            self.core_copy,
            member(last),
            at(),
        )
        .expect("added");
        self.core_copy = Some(added.written.counter);
        added.token
    }

    fn try_enroll(&mut self, token: EnrollmentToken, dek: &MemberDek) -> Result<()> {
        let written = enroll(
            &mut self.wrappers,
            &self.household_key,
            self.core_copy,
            token,
            dek,
            dek_wrappers(dek),
            at(),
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

    /// The member's unlock, and whether it was a first receipt.
    fn receive(&mut self, dek: &MemberDek) -> Result<(HouseholdKey, bool)> {
        let (key, received) = receive_household_key(&mut self.wrappers, self.core_copy, dek)?;
        let first = received.written.is_some();
        if let Some(written) = received.written {
            self.core_copy = Some(written.counter);
        }
        Ok((key, first))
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
        Connection::open(self.dir.join(WRAPPERS_FILE_NAME))
            .expect("open with no key")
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
        Connection::open(self.dir.join(WRAPPERS_FILE_NAME))
            .expect("open with no key")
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
        let set = verified(&self.wrappers, &self.household_key, None, member(last)).expect("set");
        stored_public_keys(&set, member(last)).expect("public keys")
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

/// AC1, AC2, AC3, AC5, AC7: the first member founds the household and unlocks it again with no first
/// receipt; two later members enroll, are admitted, confirm the household key at their first unlock
/// and hold to it at the next. Each step erases what the next no longer needs.
#[test]
fn every_member_comes_to_hold_the_one_household_key() {
    let mut house = House::found("flow");
    let original = bytes_of(&house.household_key);
    let first = dek(FIRST);
    let first = std::mem::replace(&mut house.first, first);
    let (key, first_receipt) = house.receive(&first).expect("the first member unlocks");
    assert_eq!((bytes_of(&key), first_receipt), (original, false));

    let mut deks = Vec::new();
    for last in [SECOND, THIRD] {
        let token = house.add(last);
        assert!(matches!(
            house.access(last),
            Some(HouseholdAccess::AwaitingEnrollment { .. })
        ));
        let dek = dek(last);
        assert!(matches!(
            house.receive(&dek),
            Err(MemberKeyRefused::HouseholdKeyNotWrapped)
        ));
        house.try_enroll(token, &dek).expect("enrolled");
        assert!(matches!(
            house.receive(&dek),
            Err(MemberKeyRefused::HouseholdKeyNotWrapped)
        ));
        deks.push(dek);
    }
    let set = verified(&house.wrappers, &house.household_key, None, member(FIRST)).expect("set");
    assert_eq!(
        set.awaiting_household_key().collect::<Vec<_>>(),
        [member(SECOND), member(THIRD)]
    );
    for (last, dek) in [SECOND, THIRD].into_iter().zip(&deks) {
        house.admit(last).expect("admitted");
        assert!(matches!(
            house.access(last),
            Some(HouseholdAccess::AwaitingFirstReceipt { .. })
        ));
        for expected in [true, false, false] {
            let (key, first_receipt) = house.receive(dek).expect("unlocks");
            assert_eq!((bytes_of(&key), first_receipt), (original, expected));
            assert!(matches!(
                house.access(last),
                Some(HouseholdAccess::Active { .. })
            ));
        }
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
    let another = house.add(THIRD);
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
        Err(MemberKeyRefused::NotAwaited)
    ));
}

/// Each step is refused, with nothing written, from every state but the one it follows.
#[test]
fn a_step_out_of_order_is_refused() {
    let mut house = House::found("order");
    let refused = |outcome: Result<()>| matches!(outcome, Err(MemberKeyRefused::NotAwaited));
    let not_added = |house: &mut House, last| {
        matches!(
            add_member(
                &mut house.wrappers,
                &house.household_key,
                house.core_copy,
                member(last),
                at()
            ),
            Err(MemberKeyRefused::MemberExists)
        )
    };
    let before = house.file();
    assert!(refused(house.admit(SECOND)), "no enrollment");
    assert!(refused(house.admit(FIRST)), "an active member");
    assert!(not_added(&mut house, FIRST));
    assert!(matches!(
        house.rewrap(SECOND),
        Err(MemberKeyRefused::NoHouseholdAccess)
    ));
    assert!(matches!(
        cancel_enrollment(
            &mut house.wrappers,
            &house.household_key,
            house.core_copy,
            member(FIRST)
        ),
        Err(MemberKeyRefused::NotAwaited)
    ));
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
    assert!(not_added(&mut house, SECOND));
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
        &house.household_key,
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
    house
        .rewrap(SECOND)
        .expect("wrapped again before the receipt");
    assert!(house.receive(&dek).expect("first receipt").1);
    let before = house.access(SECOND);
    house.rewrap(SECOND).expect("wrapped again");
    assert_ne!(house.access(SECOND), before);
    let key = house.receive(&dek).expect("unlocks").0;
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
/// whole set sealed under it. Every check but the member's own confirmation then holds.
fn substitute_household_key(house: &House, last: u8, version: u32) -> HouseholdKey {
    let chosen = testing::household_key(version).expect("the attacker's key");
    let (permanent_mac, wrapper) =
        testing::wrapped_by_the_holder_of(&chosen, &house.public_keys(last), at()).expect("wrap");
    let connection = Connection::open(house.dir.join(WRAPPERS_FILE_NAME)).expect("open");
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
/// it made consistent under that key, is refused with an alert at the first receipt, at a later
/// unlock, for the first member too, and when it states another version.
#[test]
fn a_substituted_household_key_is_refused_at_every_unlock() {
    for version in [1, 2] {
        let mut house = House::found("substituted");
        let dek = house.enrolled(SECOND);
        house.admit(SECOND).expect("admitted");
        let waiting = house.file();
        substitute_household_key(&house, SECOND, version);
        assert_alert(
            house.receive(&dek),
            SECOND,
            MemberKeyCheck::Confirmation,
            "first receipt",
        );
        assert!(matches!(
            house.access(SECOND),
            Some(HouseholdAccess::AwaitingFirstReceipt { .. })
        ));
        house.restore(&waiting);
        assert!(house.receive(&dek).expect("first receipt").1);
        substitute_household_key(&house, SECOND, version);
        assert_alert(
            house.receive(&dek),
            SECOND,
            MemberKeyCheck::Commitment,
            "a later unlock",
        );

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

/// AC7: the values of a first receipt, put back once the member has confirmed, bring nothing: with the
/// key the member confirmed, the set MAC sees the older row; with a key of the writer's choice, the
/// confirmation refuses it. A row that states neither a confirmation nor a commitment is no row.
#[test]
fn a_replayed_first_receipt_is_refused() {
    let mut house = House::found("replay");
    let dek = house.enrolled(SECOND);
    house.admit(SECOND).expect("admitted");
    house
        .tamper("CREATE TABLE kept AS SELECT * FROM member_household_access WHERE member_id = X2;");
    let kept = Connection::open(house.dir.join(WRAPPERS_FILE_NAME)).expect("open");
    let row: (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) = kept
        .query_row(
            "SELECT confirmation_key, confirmation_tag, permanent_mac, household_key FROM kept",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .expect("the row");
    kept.execute_batch("DROP TABLE kept").expect("drop");
    drop(kept);
    assert!(house.receive(&dek).expect("first receipt").1);
    let replay = |house: &House| {
        Connection::open(house.dir.join(WRAPPERS_FILE_NAME))
            .expect("open")
            .execute(
                "UPDATE member_household_access SET stage = 3, commitment = NULL, \
                 confirmation_key = ?1, confirmation_tag = ?2, permanent_mac = ?3, \
                 household_key = ?4 WHERE member_id = ?5",
                rusqlite::params![row.0, row.1, row.2, row.3, member(SECOND).to_bytes()],
            )
            .expect("replay");
    };
    let confirmed = house.file();
    replay(&house);
    assert_alert(
        house.receive(&dek),
        SECOND,
        MemberKeyCheck::RecordSet,
        "the household key itself",
    );
    house.restore(&confirmed);
    let public_keys = house.public_keys(SECOND);
    replay(&house);
    let chosen = testing::household_key(1).expect("the attacker's key");
    let (mac, wrapper) =
        testing::wrapped_by_the_holder_of(&chosen, &public_keys, at()).expect("wrap");
    Connection::open(house.dir.join(WRAPPERS_FILE_NAME))
        .expect("open")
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
    house.seal_under(&chosen);
    assert_alert(
        house.receive(&dek),
        SECOND,
        MemberKeyCheck::Confirmation,
        "a key of the writer's choice",
    );
    house.restore(&confirmed);
    house.tamper(
        "PRAGMA ignore_check_constraints = ON; \
         UPDATE member_household_access SET commitment = NULL WHERE member_id = X2;",
    );
    assert_alert(
        house.receive(&dek),
        SECOND,
        MemberKeyCheck::RecordSet,
        "no confirmation and no commitment",
    );
}

/// D155 at the member's unlock: rows of two members mixed, an edited key of the member's own, a changed
/// row of anyone else and an older file are each refused with an alert, and nothing is written.
#[test]
fn a_members_unlock_checks_their_rows_and_the_whole_set() {
    let mut house = House::found("unlock");
    let dek = house.enrolled(SECOND);
    house.admit(SECOND).expect("admitted");
    let older = house.file();
    assert!(house.receive(&dek).expect("first receipt").1);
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
/// read and put back before the second is refused, whichever row it is.
#[test]
fn a_row_changed_between_the_two_reads_is_refused() {
    let mut house = House::found("two-reads");
    let _ = house.enrolled(SECOND);
    let intact = house.file();
    for sql in [
        "UPDATE member_household_access SET confirmation_key = x'00' WHERE member_id = X2;",
        "DELETE FROM member_household_access WHERE member_id = X2;",
        "UPDATE member_private_keys SET wrapper = x'00' WHERE member_id = X2 AND key_kind = 2;",
    ] {
        house.tamper(sql);
        let own = house
            .wrappers
            .own_household_records(member(SECOND))
            .expect("own rows");
        house.restore(&intact);
        let set =
            verified(&house.wrappers, &house.household_key, None, member(SECOND)).expect("set");
        assert_alert(
            held_to_the_set(&set, member(SECOND), &own),
            SECOND,
            MemberKeyCheck::RecordSet,
            sql,
        );
        let own = house
            .wrappers
            .own_household_records(member(SECOND))
            .expect("own rows");
        held_to_the_set(&set, member(SECOND), &own).expect("the same rows");
    }
}

/// The permanent MAC is checked at a member's unlock beside the wrap it is bound to: made by the
/// genuine household key over other public keys, it opens the wrap made next to it, the member's
/// commitment holds, and the check of the MAC itself refuses it.
#[test]
fn a_members_unlock_checks_their_own_permanent_mac() {
    let mut house = House::found("own-mac");
    let dek = house.enrolled(SECOND);
    house.admit(SECOND).expect("admitted");
    assert!(house.receive(&dek).expect("first receipt").1);
    let other_keys = MemberPublicKeys {
        inbox_key: house.public_keys(FIRST).inbox_key,
        ..house.public_keys(SECOND)
    };
    let (mac, wrapper) =
        testing::wrapped_by_the_holder_of(&house.household_key, &other_keys, at()).expect("wrap");
    Connection::open(house.dir.join(WRAPPERS_FILE_NAME))
        .expect("open")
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
    let cancel = |house: &mut House| {
        cancel_enrollment(
            &mut house.wrappers,
            &house.household_key,
            house.core_copy,
            member(SECOND),
        )
        .map(|written| house.core_copy = Some(written.counter))
    };
    for enrolled in [false, true] {
        let token = house.add(SECOND);
        if enrolled {
            house.try_enroll(token, &dek(SECOND)).expect("enrolled");
        }
        cancel(&mut house).expect("cancelled");
        let set =
            verified(&house.wrappers, &house.household_key, None, member(SECOND)).expect("set");
        assert!(!set.holds_member(member(SECOND)));
        assert!(matches!(
            house.admit(SECOND),
            Err(MemberKeyRefused::NotAwaited)
        ));
    }
    let _ = house.enrolled(SECOND);
    house.admit(SECOND).expect("admitted");
    assert!(matches!(
        cancel(&mut house),
        Err(MemberKeyRefused::NotAwaited)
    ));
}

/// D121: a new DEK takes over the member's private keys and what confirms the household key to them, in
/// one write, before and after the first receipt; the old DEK opens nothing any more, and a
/// commitment that does not hold is never made again under the new one.
#[test]
fn a_new_dek_keeps_the_member_to_the_household_key() {
    for received in [false, true] {
        let mut house = House::found("dek-rotation");
        let old = house.enrolled(SECOND);
        house.admit(SECOND).expect("admitted");
        if received {
            assert!(house.receive(&old).expect("first receipt").1);
        }
        let next = MemberDek::generate(member(SECOND), 2).expect("dek");
        let set =
            verified(&house.wrappers, &house.household_key, None, member(SECOND)).expect("set");
        let changes =
            dek_rotation_changes(&set, &house.household_key, &old, &next, at()).expect("changes");
        let written = write(
            &mut house.wrappers,
            &house.household_key,
            member(SECOND),
            &changes,
        )
        .expect("written");
        house.core_copy = Some(written.counter);
        assert_alert(
            house.receive(&old),
            SECOND,
            MemberKeyCheck::PrivateKeys,
            "the old DEK",
        );
        let (key, first_receipt) = house.receive(&next).expect("unlocks");
        assert_eq!(bytes_of(&key), bytes_of(&house.household_key));
        assert_eq!(first_receipt, !received);

        let chosen = testing::household_key(1).expect("the attacker's key");
        let set =
            verified(&house.wrappers, &house.household_key, None, member(SECOND)).expect("set");
        let after = MemberDek::generate(member(SECOND), 3).expect("dek");
        assert_alert(
            dek_rotation_changes(&set, &chosen, &next, &after, at()),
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
    for error in [Error::WrappersSchemaChanged, Error::MalformedWrapperRow] {
        assert!(refusals.set()(KeyError::Storage(error)).alert().is_some());
    }
}
