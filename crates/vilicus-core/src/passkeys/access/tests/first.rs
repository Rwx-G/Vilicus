//! Stories 8.2 and 8.4: the first passkey, of whoever has the setup, and what is stored with it.

use vilicus_proto::client::NewAdministrator;

use super::*;

/// A Core with a name that nobody set up, and its bootstrap.
pub(super) struct First {
    /// Dropped before the Core, which waits for the writer of the file this holds.
    pub(super) bootstrap: Bootstrap,
    pub(super) core: Core,
}

impl First {
    pub(super) fn new(label: &str) -> Self {
        let core = Core::pending(label);
        core.wait(core.access.name_instance(instance_name()))
            .expect("named");
        let bootstrap = core.bootstrap(label);
        core.wait(bootstrap.look()).expect("read");
        Self { bootstrap, core }
    }

    /// Has root make a token, and opens the setup with it.
    fn open(&self) -> SessionSecret {
        let token = draw().expect("drawn");
        let code = SetupCode {
            code: token.to_text(),
        };
        self.core
            .wait(self.bootstrap.wait_for(token))
            .expect("pending");
        self.core.wait(self.bootstrap.open(&code)).expect("opened")
    }

    /// Has the browser of the operator make the administrator `member` with the passkey `number`.
    pub(super) fn set_up(&self, member: Id, number: u8) -> (SoftPasskey, SoftDevice) {
        let secret = self.open();
        let (prompt, id) = self.begin_on(&secret, member).expect("begun");
        let (soft, device) = (soft_for(&prompt, number), SoftDevice::new());
        self.finish_with(&secret, made(&prompt, &soft, &device))
            .expect("stored");
        (soft, SoftDevice { id, ..device })
    }

    fn begin(&self, secret: &SessionSecret, member: Id) -> Result<RegistrationPrompt, ApiError> {
        self.begin_on(secret, member).map(|(prompt, _)| prompt)
    }

    /// The same, with the id of the device that its browser will be.
    fn begin_on(
        &self,
        secret: &SessionSecret,
        member: Id,
    ) -> Result<(RegistrationPrompt, Id), ApiError> {
        let access = &self.core.access;
        self.core
            .wait(access.begin_first_registration(&self.bootstrap, secret, member))
    }

    fn finish(
        &self,
        secret: &SessionSecret,
        prompt: &RegistrationPrompt,
        soft: &SoftPasskey,
    ) -> Result<(), ApiError> {
        self.finish_with(secret, made(prompt, soft, &SoftDevice::new()))
    }

    fn finish_with(&self, secret: &SessionSecret, made: NewAdministrator) -> Result<(), ApiError> {
        let access = &self.core.access;
        self.core
            .wait(access.finish_first_registration(&self.bootstrap, secret, made))
    }

    /// The same after the setup was looked at, which `hold` is of.
    fn finish_held(&self, hold: Hold, made: NewAdministrator) -> Result<(), ApiError> {
        let id = made.registration.0.as_slice().try_into().expect("an id");
        let first = super::First {
            by: super::By::Setup(hold),
            device_key: made.device_key.0,
            device_proof: made.device_proof.0,
        };
        let (client_data, object) = (made.client_data.0, made.attestation_object.0);
        let access = &self.core.access;
        self.core
            .wait(access.finish(&id, Some(first), &client_data, &object))
    }

    /// How many passkeys, devices, administrators and ends of a bootstrap there are.
    fn stored(&self) -> [usize; 4] {
        let core_db = self.core.core_db.get().expect("open");
        let stored = core_db.passkeys(|tables| {
            Ok([
                tables.passkeys()?.len(),
                tables.devices()?.len(),
                usize::from(tables.administrator()?.is_some()),
                usize::from(tables.has_bootstrap_ended()?),
            ])
        });
        self.core.wait(stored).expect("read")
    }

    fn passkeys(&self) -> usize {
        let core_db = self.core.core_db.get().expect("open");
        let count = core_db.passkeys(|tables| Ok(tables.passkeys()?.len()));
        self.core.wait(count).expect("read")
    }

    fn has_the_setup(&self, secret: &SessionSecret) -> bool {
        self.bootstrap.has_the_setup(Some(secret)) == Ok(true)
    }
}

/// What the browser of `device` brings with `soft`, made for `prompt`.
pub(super) fn made(
    prompt: &RegistrationPrompt,
    soft: &SoftPasskey,
    device: &SoftDevice,
) -> NewAdministrator {
    let created = soft.create(prompt.challenge.as_bytes());
    let key = device.public_key().to_vec();
    NewAdministrator {
        registration: ByteString(prompt.id.to_vec()),
        client_data: ByteString(created.client_data),
        attestation_object: ByteString(created.attestation_object),
        device_proof: ByteString(device.sign(&possession_bytes(&prompt.id, &key))),
        device_key: ByteString(key),
    }
}

/// The passkey `number` for what `prompt` asks.
pub(super) fn soft_for(prompt: &RegistrationPrompt, number: u8) -> SoftPasskey {
    let mut soft = SoftPasskey::new(INSTANCE, number);
    soft.user_handle = prompt.user_handle;
    soft
}

/// AC2 of Story 8.4: a passkey that is stored ends the bootstrap and the setup, with nobody to look at it, and one
/// that is refused ends neither.
#[test]
fn the_first_passkey_ends_the_bootstrap() {
    let first = First::new("ends-bootstrap");
    let secret = first.open();
    let prompt = first.begin(&secret, ella()).expect("begun");
    let elsewhere = SoftPasskey::new("elsewhere.example.org", 1);
    let refused = first.finish(&secret, &prompt, &elsewhere);
    assert_eq!(refused, Err(ApiError::RegistrationRefused));
    assert!(first.has_the_setup(&secret));

    let prompt = first.begin(&secret, ella()).expect("begun");
    let soft = soft_for(&prompt, 2);
    first.finish(&secret, &prompt, &soft).expect("stored");
    assert!(first.bootstrap.is_complete());
    let setup = first.bootstrap.has_the_setup(Some(&secret));
    assert_eq!(setup, Err(ApiError::NotFound));
    let again = first.core.bootstrap("ends-bootstrap-again");
    first.core.wait(again.look()).expect("read");
    assert!(again.is_complete(), "core.db says it");
}

/// AC12 of Story 8.4: the browser that made the passkey signs in at once, on the device it was told it would be, and
/// nothing else pairs it. The stored passkey says when.
#[test]
fn the_browser_of_the_first_passkey_signs_in_with_it() {
    let first = First::new("first-signs-in");
    let secret = first.open();
    let (prompt, id) = first.begin_on(&secret, ella()).expect("begun");
    let (soft, device) = (soft_for(&prompt, 1), SoftDevice::new());
    first
        .finish_with(&secret, made(&prompt, &soft, &device))
        .expect("stored");
    assert_eq!(first.stored(), [1; 4]);
    let signed_in_at = || {
        let core_db = first.core.core_db.get().expect("open");
        let rows = first
            .core
            .wait(core_db.passkeys(|tables| tables.passkeys()));
        rows.expect("read")[0].signed_in_at
    };
    assert_eq!(signed_in_at(), None);
    let other = SoftDevice {
        id,
        ..SoftDevice::new()
    };
    let login = login_for(
        &first.core.begin_login(),
        &soft,
        first.core.proof_of(&other),
    );
    let refused = first.core.wait(first.core.access.login(&login));
    assert_eq!(refused.map(drop), Err(ApiError::DeviceRefused));
    assert_eq!(signed_in_at(), None);
    let device = SoftDevice { id, ..device };
    first.core.login_on(&device, &soft);
    assert_eq!(signed_in_at(), Some(first.core.clocks.read().wall));
}

/// AC12: a key whose browser does not show that it holds it, for this registration, refuses the passkey with it, and
/// the setup goes on.
#[test]
fn a_device_key_that_is_refused_refuses_the_passkey() {
    let first = First::new("first-device-refused");
    let secret = first.open();
    let device = SoftDevice::new();
    type Change = fn(&mut NewAdministrator, &SoftDevice);
    let changes: [(&str, Change); 5] = [
        ("no proof", |made, _| made.device_proof.0.clear()),
        ("a proof of another key", |made, _| {
            made.device_key.0 = SoftDevice::new().public_key().to_vec();
        }),
        ("a proof for another registration", |made, device| {
            let bytes = possession_bytes(&[0; 16], device.public_key());
            made.device_proof = ByteString(device.sign(&bytes));
        }),
        ("a proof for the whole answer", |made, device| {
            made.device_proof = ByteString(device.sign(&made.attestation_object.0));
        }),
        ("no key", |made, _| made.device_key.0.clear()),
    ];
    for (what, change) in changes {
        let prompt = first.begin(&secret, ella()).expect("begun");
        let mut brought = made(&prompt, &soft_for(&prompt, 1), &device);
        change(&mut brought, &device);
        let refused = first.finish_with(&secret, brought);
        assert_eq!(refused, Err(ApiError::DeviceRefused), "{what}");
        assert_eq!(first.stored(), [0; 4], "{what}");
        assert!(first.has_the_setup(&secret), "{what}");
    }
    let prompt = first.begin(&secret, ella()).expect("begun");
    let brought = made(&prompt, &soft_for(&prompt, 1), &device);
    first.finish_with(&secret, brought).expect("stored");
    assert_eq!(first.stored(), [1; 4]);
}

/// What a file has that should have nothing refuses the first passkey whole: whoever put it there would be beside the
/// administrator.
#[test]
fn a_first_passkey_comes_into_an_empty_instance_alone() {
    let first = First::new("first-not-empty");
    let secret = first.open();
    first.core.pair(noe()).expect("paired");
    let prompt = first.begin(&secret, ella()).expect("begun");
    let refused = first.finish(&secret, &prompt, &soft_for(&prompt, 1));
    assert_eq!(refused, Err(ApiError::RegistrationRefused));
    assert_eq!(first.stored(), [0, 1, 0, 0]);
}

/// D186: the entry is stored with the administrator, so `core.db` has it while the audit writer did not take it. Without
/// room for it nothing is stored, and the operator is not asked for a passkey at all.
#[test]
fn the_administrator_is_stored_with_the_entry() {
    let mut first = First::new("first-entry");
    let secret = first.open();
    let prompt = first.begin(&secret, ella()).expect("begun");
    let brought = made(&prompt, &soft_for(&prompt, 1), &SoftDevice::new());
    // It answers that there is room, and is slow to take an entry.
    first.core.writer.set(Mode::Slow(LONG));
    let (access, bootstrap) = (first.core.access.clone(), first.bootstrap.clone());
    let step = first.core.runtime.spawn(async move {
        access
            .finish_first_registration(&bootstrap, &secret, brought)
            .await
    });
    let owed = || {
        let core_db = first.core.core_db.get().expect("open");
        let (owed, _) = first.core.wait(core_db.owed_entries()).expect("read");
        let of_administrator = |owed: &OwedEntry| owed.entry().action == MAKE_ADMINISTRATOR;
        owed.iter().filter(|owed| of_administrator(owed)).count()
    };
    while first.stored() == [0; 4] {
        std::thread::sleep(MOMENT);
    }
    assert_eq!((first.stored(), owed()), ([1; 4], 1));
    step.abort();

    first = First::new("first-no-room");
    let secret = first.open();
    let prompt = first.begin(&secret, ella()).expect("begun");
    let soft = soft_for(&prompt, 1);
    first.core.writer.set(Mode::Leaves);
    first.core.writer.hang_up();
    let refused = first.finish(&secret, &prompt, &soft);
    assert_eq!(refused, Err(ApiError::NotRecorded));
    let begun = first.begin(&secret, ella());
    assert_eq!(begun.map(drop), Err(ApiError::NotRecorded));
    assert_eq!(first.stored(), [0; 4]);
}

/// Who took the setup first and lost it to root stores no passkey, whenever they began it. Nor does another browser
/// end a registration that is not its own.
#[test]
fn a_first_passkey_is_of_the_setup_it_was_begun_in() {
    let first = First::new("first-of-its-setup");
    let stranger = first.open();
    let theirs = first.begin(&stranger, ella()).expect("begun");
    let operator = first.open();
    let (ended, expired) = (
        Err(ApiError::SetupSessionEnded),
        Err(ApiError::RegistrationExpired),
    );
    let soft = soft_for(&theirs, 1);
    assert_eq!(first.finish(&stranger, &theirs, &soft), ended);
    assert_eq!(first.finish(&operator, &theirs, &soft), expired);
    let begun = first.begin(&stranger, ella());
    assert_eq!(begun.map(drop), ended);
    assert_eq!(first.passkeys(), 0);
    assert!(first.has_the_setup(&operator));

    let own = first.begin(&operator, ella()).expect("begun");
    // Nor is it one for the call of the other passkeys.
    let soft = soft_for(&own, 2);
    assert_eq!(first.core.finish(&own, &soft), expired);
    first.finish(&operator, &own, &soft).expect("stored");
    assert_eq!(first.passkeys(), 1);
}

/// Root takes the setup back after the step was let in and before its passkey is stored.
#[test]
fn a_setup_is_checked_as_its_passkey_is_stored() {
    let first = First::new("first-at-last");
    let secret = first.open();
    let prompt = first.begin(&secret, ella()).expect("begun");
    let hold = first.core.wait(first.bootstrap.hold(&secret));
    let hold = hold.expect("read").expect("it has the setup");
    first.open();
    let finished = first.finish_held(
        hold,
        made(&prompt, &soft_for(&prompt, 1), &SoftDevice::new()),
    );
    assert_eq!(finished, Err(ApiError::SetupSessionEnded));
    assert_eq!(first.stored(), [0; 4]);
    assert!(!first.bootstrap.is_complete());
}

/// Whatever the order of the two, either root has a token that waits and no passkey is stored, or the passkey is and
/// there is no token.
#[test]
fn root_takes_a_setup_back_whole_or_not_at_all() {
    for round in 0..10 {
        let first = First::new(&format!("first-race-{round}"));
        let secret = first.open();
        let prompt = first.begin(&secret, ella()).expect("begun");
        let brought = made(&prompt, &soft_for(&prompt, 1), &SoftDevice::new());
        let bootstrap = first.bootstrap.clone();
        let (finished, waits) = first.core.wait(async {
            let waits = tokio::spawn(async move {
                // Each round lets the other one go further before.
                for _ in 0..round {
                    tokio::task::yield_now().await;
                }
                bootstrap.wait_for(draw().expect("drawn")).await
            });
            let finished =
                first
                    .core
                    .access
                    .finish_first_registration(&first.bootstrap, &secret, brought);
            (finished.await, waits.await.expect("ran"))
        });
        match waits {
            Ok(()) => assert_eq!(finished, Err(ApiError::SetupSessionEnded)),
            Err(NoToken::Ended) => assert_eq!(finished, Ok(())),
            Err(other) => panic!("{other:?}"),
        }
        assert_eq!(first.stored(), [usize::from(finished.is_ok()); 4]);
        assert_eq!(first.bootstrap.is_complete(), finished.is_ok());
    }
}

/// AC12: a browser that began again has the key of its later try. The passkey of the earlier one, which arrives late,
/// is not stored with a key nobody has any more.
#[test]
fn a_browser_that_began_again_signs_in_with_its_later_try() {
    let first = First::new("first-of-two");
    let secret = first.open();
    let one = first.begin(&secret, ella()).expect("begun");
    let two = first.begin(&secret, noe()).expect("begun");
    let hold = first.core.wait(first.bootstrap.hold(&secret));
    let hold = hold.expect("read").expect("it has the setup");
    let late = first.finish(&secret, &one, &soft_for(&one, 1));
    assert_eq!(late, Err(ApiError::RegistrationExpired));
    assert_eq!(first.stored(), [0; 4]);
    let (soft, device) = (soft_for(&two, 2), SoftDevice::new());
    first
        .finish_with(&secret, made(&two, &soft, &device))
        .expect("stored");
    // Let in before that one was stored.
    let late = first.finish_held(hold, made(&one, &soft_for(&one, 1), &SoftDevice::new()));
    assert_eq!(late, Err(ApiError::RegistrationExpired));
    assert_eq!(first.stored(), [1; 4]);
}

/// The same when the earlier try is stored as the browser begins again: either it is over, or the browser is told that
/// the setup is, and keeps the key it has.
#[test]
fn a_try_is_not_begun_beside_one_that_is_stored() {
    for round in 0..10 {
        let first = First::new(&format!("first-again-{round}"));
        let secret = first.open();
        let prompt = first.begin(&secret, ella()).expect("begun");
        let brought = made(&prompt, &soft_for(&prompt, 1), &SoftDevice::new());
        let (access, bootstrap) = (first.core.access.clone(), first.bootstrap.clone());
        let begins_with = secret.clone();
        let (finished, begun) = first.core.wait(async {
            let begins = tokio::spawn(async move {
                for _ in 0..round {
                    tokio::task::yield_now().await;
                }
                let begun = access.begin_first_registration(&bootstrap, &begins_with, ella());
                begun.await.map(drop)
            });
            let access = &first.core.access;
            let finished = access.finish_first_registration(&first.bootstrap, &secret, brought);
            (finished.await, begins.await.expect("ran"))
        });
        let expected = match begun {
            Ok(()) => Err(ApiError::RegistrationExpired),
            Err(ApiError::NotFound | ApiError::SetupSessionEnded) => Ok(()),
            Err(other) => panic!("{other:?}"),
        };
        assert_eq!(finished, expected);
    }
}

/// Another passkey comes after the first: the call for it opens no way around the setup.
#[test]
fn no_other_passkey_comes_before_the_first() {
    let first = First::new("first-before-others");
    let mut soft = SoftPasskey::new(INSTANCE, 1);
    let registered = first.core.register_it(ella(), &mut soft);
    assert_eq!(registered, Err(ApiError::RegistrationRefused));
    assert_eq!(first.passkeys(), 0);
}

/// Whoever asked is gone while the passkey is stored: the setup ends all the same.
#[test]
fn the_setup_ends_although_nobody_waits_for_it() {
    let first = First::new("first-alone");
    let secret = first.open();
    let (prompt, id) = first.begin_on(&secret, ella()).expect("begun");
    let (soft, device) = (soft_for(&prompt, 1), SoftDevice::new());
    let brought = made(&prompt, &soft, &device);
    first.core.wait(async {
        let mut finish = Box::pin(first.core.access.finish_first_registration(
            &first.bootstrap,
            &secret,
            brought,
        ));
        while first.core.access.kept().1[4] > 0 {
            let _ = tokio::time::timeout(Duration::ZERO, &mut finish).await;
            tokio::task::yield_now().await;
        }
        drop(finish);
        let ended = async {
            while !first.bootstrap.is_complete() {
                tokio::time::sleep(MOMENT).await;
            }
        };
        tokio::time::timeout(LONG, ended).await.expect("it ends");
    });
    assert_eq!(first.stored(), [1; 4]);
    first.core.login_on(&SoftDevice { id, ..device }, &soft);
}
