//! Story 7.7, AC1, AC7 and AC8: how a device is paired, and that a login is bound to one.

use vilicus_types::DEVICE_NONCE_LIFETIME;

use super::*;
use crate::audit::Unrecorded;
use crate::sockets::tests::until;

/// AC8: a key is registered by whoever shows, in this pairing, that they hold its private half.
#[test]
fn a_device_is_registered_with_a_proof_that_it_holds_its_key() {
    let core = Core::new("device-proof");
    let (device, other) = (SoftDevice::new(), SoftDevice::new());
    let key = device.public_key().to_vec();
    let good = device.sign(&possession_bytes(CONTEXT, &key));
    let der = {
        let signing = &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING;
        let pair = EcdsaKeyPair::generate(signing).expect("a key");
        let bytes = possession_bytes(CONTEXT, pair.public_key().as_ref());
        let proof = pair.sign(&SystemRandom::new(), &bytes).expect("signed");
        (pair.public_key().as_ref().to_vec(), proof.as_ref().to_vec())
    };
    let mut off_the_curve = key.clone();
    off_the_curve[64] ^= 1;
    let wrongs = [
        ("no proof", key.clone(), Vec::new()),
        ("zeros", key.clone(), vec![0; 64]),
        (
            "by another key",
            key.clone(),
            other.sign(&possession_bytes(CONTEXT, &key)),
        ),
        ("for another key", other.public_key().to_vec(), good.clone()),
        (
            "in another pairing",
            key.clone(),
            device.sign(&possession_bytes(b"another", &key)),
        ),
        (
            "without a domain",
            key.clone(),
            device.sign(&[CONTEXT, &key].concat()),
        ),
        ("in DER", der.0, der.1),
        ("of no key", off_the_curve, good.clone()),
        ("of an empty key", Vec::new(), good.clone()),
    ];
    let count = wrongs.len();
    let register = |key: &[u8], proof: &[u8]| {
        core.wait(core.access.register_device(ella(), CONTEXT, key, proof))
    };
    for (what, key, proof) in wrongs {
        assert_eq!(
            register(&key, &proof),
            Err(ApiError::DeviceRefused),
            "{what}"
        );
    }
    let id = register(&key, &good).expect("registered");
    // A key is one device of one member.
    assert_eq!(register(&key, &good), Err(ApiError::DeviceRefused));
    let entries = core.writer.wait_for(count + 2);
    let done: Vec<_> = entries
        .iter()
        .filter(|entry| entry.outcome == AuditOutcome::Done)
        .collect();
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].member, Some(ella()));
    assert!(
        entries
            .iter()
            .all(|entry| entry.action.as_str() == "member.add_device")
    );
    assert!(
        core.access.state().sessions.is_empty(),
        "it opens no session"
    );
    let known = core
        .wait(core.access.known())
        .expect("read")
        .devices
        .clone();
    assert_eq!(known.iter().map(|one| one.id).collect::<Vec<_>>(), [id]);
}

/// AC7, AC8: what is wrong with the device of a login, whose passkey is good, refuses it.
#[test]
fn a_login_is_bound_to_a_device_that_signs_for_it() {
    let core = Core::new("device-login");
    let soft = core.register(ella(), 1);
    let own = core.device_of(&soft);
    let second = core.pair(ella()).expect("paired");
    let stranger = SoftDevice::new();
    let nonce_for = |id| core.access.begin_device_login(id).expect("a nonce");
    let refused = ApiError::DeviceRefused;
    let wrongs: Vec<(&str, DeviceProof, ApiError)> = vec![
        (
            "no device of the instance",
            stranger.proof(&nonce_for(stranger.id)),
            ApiError::DeviceNotPaired,
        ),
        (
            "the key of another",
            SoftDevice {
                id: own.id,
                ..stranger.clone()
            }
            .proof(&nonce_for(own.id)),
            refused,
        ),
        (
            "the nonce of another",
            own.proof(&nonce_for(second.id)),
            refused,
        ),
        (
            "no signature",
            DeviceProof {
                signature: ByteString(vec![0; 64]),
                ..core.proof_of(&own)
            },
            refused,
        ),
        (
            "another moment",
            {
                let mut proof = core.proof_of(&own);
                proof.token.0[TOKEN_LEN - 1] ^= 1;
                proof
            },
            refused,
        ),
        (
            "no token",
            DeviceProof {
                token: ByteString(Vec::new()),
                ..core.proof_of(&own)
            },
            ApiError::LoginExpired,
        ),
    ];
    let count = wrongs.len();
    for (what, device, expected) in wrongs {
        let login = Login {
            device,
            ..core.login_of(&soft)
        };
        let answer = core.wait(core.access.login(&login));
        assert_eq!(answer.map(drop), Err(expected), "{what}");
    }
    assert!(core.access.state().sessions.is_empty());
    let entries = core.entries(count);
    assert!(
        entries
            .iter()
            .all(|entry| entry.action.as_str() == "member.login")
    );
    // Each device of the member does, and so does the honest one after all that.
    for device in [&second, &own] {
        let login = Login {
            device: core.proof_of(device),
            ..core.login_of(&soft)
        };
        assert!(core.wait(core.access.login(&login)).is_ok());
    }
}

/// AC8: a nonce is good once and for a minute.
#[test]
fn the_nonce_of_a_device_is_good_once_and_for_a_time() {
    let core = Core::new("device-nonce");
    let soft = core.register(ella(), 1);
    let own = core.device_of(&soft);
    let expired = Err(ApiError::LoginExpired);
    let with = |device: &DeviceProof| {
        let login = Login {
            device: device.clone(),
            ..core.login_of(&soft)
        };
        core.wait(core.access.login(&login)).map(drop)
    };
    let proof = core.proof_of(&own);
    assert_eq!(with(&proof), Ok(()));
    assert_eq!(with(&proof), expired);
    // Used up as well by a login whose passkey was refused.
    let proof = core.proof_of(&own);
    let mut wrong = Login {
        device: proof.clone(),
        ..core.login_of(&soft)
    };
    wrong.assertion.signature.0[10] ^= 1;
    assert!(core.wait(core.access.login(&wrong)).is_err());
    assert_eq!(with(&proof), expired);

    let [in_time, late] = [(); 2].map(|()| core.proof_of(&own));
    core.clocks.pass(DEVICE_NONCE_LIFETIME - MOMENT);
    assert_eq!(with(&in_time), Ok(()));
    core.clocks.pass(MOMENT);
    assert_eq!(with(&late), expired);
    assert_eq!(with(&in_time), expired);
}

/// Whoever has the key of a device fills no memory by it, and keeps nobody else out.
#[test]
fn one_device_begins_so_many_logins_at_once() {
    let core = Core::new("device-flood");
    let soft = core.register(ella(), 1);
    let of_noe = core.register(noe(), 2);
    let own = core.device_of(&soft);
    let with = |soft: &SoftPasskey, device: DeviceProof| {
        let login = Login {
            device,
            ..core.login_of(soft)
        };
        core.wait(core.access.login(&login)).map(drop)
    };
    let signs = |device: &SoftDevice| {
        device.proof(&core.access.begin_device_login(device.id).expect("a nonce"))
    };
    let proofs: Vec<_> = (0..=LOGINS_OF_ONE_DEVICE).map(|_| signs(&own)).collect();
    core.access.state().signed.clear();
    for proof in &proofs[..LOGINS_OF_ONE_DEVICE] {
        assert_eq!(with(&soft, proof.clone()), Ok(()));
    }
    assert_eq!(core.access.state().signed.len(), LOGINS_OF_ONE_DEVICE);
    let login = Login {
        device: proofs[LOGINS_OF_ONE_DEVICE].clone(),
        ..login_for(&core.begin_login(), &soft, signs(&own))
    };
    let answer = core.wait(core.access.login(&login)).map(drop);
    assert_eq!(answer, Err(ApiError::Busy));
    let login = login_for(
        &core.begin_login(),
        &of_noe,
        signs(&core.device_of(&of_noe)),
    );
    assert!(core.wait(core.access.login(&login)).is_ok());
    core.clocks.pass(DEVICE_NONCE_LIFETIME);
    assert_eq!(with(&soft, signs(&own)), Ok(()));
}

/// A device is of one member: the passkey of another logs nobody in there, and its counter is not stored for it.
#[test]
fn a_member_does_not_log_in_on_the_device_of_another() {
    let core = Core::new("device-other");
    let of_ella = core.register(ella(), 1);
    let mut of_noe = core.register(noe(), 2);
    of_noe.sign_count = 9;
    let login = Login {
        device: core.proof_of(&core.device_of(&of_ella)),
        ..core.login_of(&of_noe)
    };
    let answer = core.wait(core.access.login(&login)).map(drop);
    assert_eq!(answer, Err(ApiError::DeviceOtherMember));
    let entry = core.entries(1).pop().expect("an entry");
    assert_eq!(entry.member, Some(noe()));
    assert_eq!(entry.outcome, refused("passkey.other_member"));
    // The same counter is good where it should be.
    core.login(&of_noe);
    // Whoever cannot sign with it learns nothing of it.
    let mut wrong = core.login_of(&of_noe);
    wrong.device = core.proof_of(&core.device_of(&of_ella));
    wrong.assertion.signature.0[10] ^= 1;
    let answer = core.wait(core.access.login(&wrong)).map(drop);
    assert_eq!(answer, Err(ApiError::LoginRefused));
}

/// AC1, AC8: a device that is removed signs nothing any more: not in its sessions, not in a login that is under way,
/// not after a restart. The others of its member stay.
#[test]
fn a_device_that_is_removed_is_out() {
    let mut core = Core::new("device-removed");
    let soft = core.register(ella(), 1);
    let own = core.device_of(&soft);
    let second = core.pair(ella()).expect("paired");
    let of_own = core.login(&soft);
    let login = Login {
        device: core.proof_of(&second),
        ..core.login_of(&soft)
    };
    let of_second = core
        .wait(core.access.login(&login))
        .expect("logged in")
        .secret;
    core.pay(&of_own, 1).expect("asked");
    // It signed, its passkey waits for the writer, and the removal comes first.
    let under_way = core.login_of(&soft);
    let release = core.hold_the_writer();
    let access = core.access.clone();
    let mut login = Box::pin(async move { access.login(&under_way).await });
    let access = core.access.clone();
    let mut removal = Box::pin(async move { access.remove_device(ella(), own.id).await });
    {
        let _runtime = core.runtime.enter();
        assert!(is_waiting(login.as_mut()));
        assert!(is_waiting(removal.as_mut()));
    }
    drop(release);
    assert_eq!(core.wait(removal), Ok(true));
    let answer = core.wait(login).map(drop);
    assert_eq!(answer, Err(ApiError::LoginExpired));

    assert!(core.session(&of_own).is_err());
    assert!(core.session(&of_second).is_ok());
    assert_eq!(core.access.state().requests.len(), 0);
    let removed = core.device_of(&soft);
    assert_eq!(
        core.wait(core.access.remove_device(ella(), removed.id)),
        Ok(false)
    );
    let refused = |core: &Core| {
        let login = Login {
            device: core.proof_of(&removed),
            ..core.login_of(&soft)
        };
        let answer = core.wait(core.access.login(&login)).map(drop);
        assert_eq!(answer, Err(ApiError::DeviceNotPaired));
    };
    refused(&core);
    let entries = core.entries(5);
    let removal = entries
        .iter()
        .find(|entry| entry.action.as_str() == "member.remove_device");
    assert_eq!(removal.expect("recorded").member, Some(ella()));
    core.again(PATIENT);
    refused(&core);
    let login = Login {
        device: core.proof_of(&second),
        ..core.login_of(&soft)
    };
    assert!(core.wait(core.access.login(&login)).is_ok());
}

/// Story 9.8, AC3: a device is removed while the audit writer is away and its spool is full for all else. The entry takes a
/// place of the reserve. Once the reserve is gone too it waits in `core.db` alone. Either way it reaches the log once, when
/// the writer is back.
#[test]
fn a_device_is_removed_while_the_audit_log_takes_nothing() {
    let mut core = Core::new("device-removed-away");
    let soft = core.register(ella(), 1);
    core.again(SPOOLING);
    let own = core.login(&soft);
    let device = core.device_of(&soft).id;
    let others: Vec<_> = (0..SMALL.reserve)
        .map(|_| core.pair(ella()).expect("paired").id)
        .collect();
    core.writer.set(Mode::Leaves);
    core.writer.hang_up();
    let trail = &core.access.0.trail;
    let ordinary = || {
        let entry = trail.made(Event::Authentication {
            member: Some(noe()),
            how: Authentication::PasskeyAdded,
            outcome: AuditOutcome::Done,
        });
        core.wait(trail.append(&entry.expect("made"), Standing::Ordinary))
    };
    while ordinary() != Err(Unrecorded::SpoolFull) {}

    let removes = |device| core.wait(core.access.remove_device(ella(), device));
    let owed = || {
        let core_db = core.core_db.get().expect("open");
        let owed = core.wait(core_db.passkeys(|tables| tables.audit_entries()));
        let action = b"member.remove_device";
        let is_removal = |bytes: &[u8]| bytes.windows(action.len()).any(|text| text == action);
        let owed = owed.expect("read");
        owed.iter().filter(|(_, bytes)| is_removal(bytes)).count()
    };
    assert_eq!(removes(device), Ok(true));
    assert!(core.session(&own).is_err());
    assert_eq!(owed(), 0, "the reserve has it");
    for other in &others {
        assert_eq!(removes(*other), Ok(true));
    }
    assert_eq!(owed(), 1, "the last one found no place");

    let recorded = || {
        let entries = core.writer.entries();
        let removals = entries
            .iter()
            .filter(|entry| entry.action.as_str() == "member.remove_device");
        removals.map(|entry| entry.member).collect::<Vec<_>>()
    };
    assert_eq!(recorded(), []);
    core.writer.set(Mode::Records);
    // The Core runs this from its start.
    core.runtime.spawn(trail.clone().send_core_entries());
    until(|| recorded().len() > others.len() && owed() == 0);
    assert_eq!(recorded(), vec![Some(ella()); others.len() + 1]);
}

/// Whoever is thrown out while they pair a device leaves none behind, and none is paired without its entry.
#[test]
fn a_device_is_not_paired_for_who_is_thrown_out_nor_without_its_entry() {
    let mut core = Core::new("device-ended");
    let soft = core.register(ella(), 1);
    let device = SoftDevice::new();
    let proof = device.sign(&possession_bytes(CONTEXT, device.public_key()));
    let release = core.hold_the_writer();
    let (access, key) = (core.access.clone(), device.public_key().to_vec());
    let pairing = core
        .runtime
        .spawn(async move { access.register_device(ella(), CONTEXT, &key, &proof).await });
    let deadline = std::time::Instant::now() + crate::audit::tests::LONG;
    while core.access.0.known.try_lock().is_ok() {
        assert!(
            std::time::Instant::now() < deadline,
            "it never came to the writer"
        );
        std::thread::sleep(MOMENT);
    }
    core.access.end_sessions_of(ella());
    drop(release);
    let answer = core.wait(pairing).expect("ran");
    assert_eq!(answer, Err(ApiError::RegistrationExpired));

    core.again(SPOOLING);
    core.fill_the_spool(&soft);
    let known = || core.wait(core.access.known()).expect("read").devices.len();
    let before = known();
    assert_eq!(core.pair(ella()).map(|_| ()), Err(ApiError::NotRecorded));
    assert_eq!(known(), before);
}
