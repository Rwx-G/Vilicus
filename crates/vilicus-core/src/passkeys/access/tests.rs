//! Story 7.6: a member logs in with a passkey (AC1), each ceremony is good once and for a time (AC8), and an
//! action runs when its member confirmed that very action, and never otherwise (AC2, AC3, AC6).

use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
mod account;
mod alerts;
mod audit_sink;
mod audit_view;
mod checking;
mod clock;
mod devices;
mod enrolling;
mod finishing;
mod first;
mod kill_switch;
mod passphrase;
mod private_destinations;
pub(crate) mod recovery;
mod requests;
mod streams;
mod unlocking;

use tokio::runtime::Runtime;
use vilicus_crypto::sha256;
use vilicus_proto::audit::{AuditEntry, AuditError};
use vilicus_proto::client::{Account, AccountNotice, MemberAccount, SetupCode};
use vilicus_proto::signed::{possession_bytes, session_bytes};
use vilicus_proto::{CanonicalBytes, wire};
use vilicus_types::{ActionName, Language, Principal, SESSION_IDLE};

use super::*;
use crate::audit::Bounds;
use crate::audit::tests::{LONG, Mode, PATIENT, SPOOLING, Writer, hash_of, hash_of_none, trail_to};
use crate::bootstrap::{NoToken, draw};
use crate::clock::testing::SetClocks;
use crate::core_db::tests::{SMALL, new_paths, utc};
use crate::core_db::{BesideNewCoreDb, create};
use crate::execution::threads::tests::Joined;
use crate::passkeys::ceremony::CHALLENGE_LEN;
use crate::passkeys::soft_authenticator::{Asserted, BACKUP_ELIGIBLE, SoftPasskey, USER_VERIFIED};
use crate::passkeys::step_up::{Done, NotDone};
use crate::record::tests::{noon, scratch_dir};
use crate::record::tests_call::{ella, noe};
use crate::sockets::tests::runtime;
use crate::tokens::tests::acting_for;

const INSTANCE: &str = "home.example.org";
const MOMENT: Duration = Duration::from_millis(1);

/// What the pairings of the tests are known by.
const CONTEXT: &[u8] = b"a pairing";

fn instance_name() -> InstanceName {
    InstanceName::new(INSTANCE).expect("a name")
}

/// Polls `unlock` until the one of `member` is in flight, past all that is looked at before the passphrase: what the
/// test does next comes during the derivation, as long as the slots of the limiter are held.
fn in_flight<F: Future>(runtime: &Runtime, access: &Access, member: Id, unlock: F) -> Pin<Box<F>> {
    let mut unlock = Box::pin(unlock);
    while !access.0.unlocks.is_in_flight_for_tests(member) {
        let waits = async { tokio::time::timeout(MOMENT, &mut unlock).await.is_err() };
        assert!(runtime.block_on(waits), "it ended");
    }
    unlock
}

/// What ran, in order.
type Ran = Arc<Mutex<Vec<(Id, u64)>>>;

/// An action of the tests, which notes that it ran.
#[derive(Debug)]
struct Pay(u64);

impl vilicus_proto::Wire for Pay {
    fn to_cbor(&self) -> vilicus_proto::Cbor {
        self.0.to_cbor()
    }

    fn from_cbor(value: &vilicus_proto::Cbor) -> Result<Self, vilicus_proto::DecodeError> {
        u64::from_cbor(value).map(Self)
    }
}

/// The amount [`Pay`] cannot do.
const TOO_MUCH: u64 = 1_000_000;

impl StepUpAction for Pay {
    const NAME: ActionName = ActionName::from_static("test.pay");
    type Context = Ran;

    fn run(self, member: Id, ran: Ran) -> Done<'static> {
        Box::pin(async move {
            if self.0 == TOO_MUCH {
                return Err(NotDone);
            }
            ran.lock().expect("what ran").push((member, self.0));
            Ok(())
        })
    }
}

/// A Core with a name, whose clocks move as the test says.
pub(crate) struct Core {
    pub(crate) runtime: Runtime,
    pub(crate) clocks: Arc<SetClocks>,
    pub(crate) core_db: Arc<Opening>,
    pub(crate) data: std::path::PathBuf,
    pub(crate) writer: Writer,
    pub(crate) access: Access,
    pub(crate) trail: Trail,
    alerts: Arc<Alerts>,
    ran: Ran,
    /// One for each member who has a passkey.
    devices: Mutex<Vec<(Id, SoftDevice)>>,
    /// Whose each passkey is, by its credential id.
    owners: Mutex<HashMap<Vec<u8>, Id>>,
    /// The writer's of `core_db`. Dropped last.
    _threads: Joined,
}

/// The key pair of a browser that is paired, and its id.
#[derive(Clone)]
pub(crate) struct SoftDevice {
    pub(crate) id: Id,
    key: Arc<EcdsaKeyPair>,
}

impl SoftDevice {
    /// One that nobody registered.
    fn new() -> Self {
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).expect("a key");
        Self {
            id: new_id(),
            key: Arc::new(key),
        }
    }

    fn public_key(&self) -> &[u8] {
        self.key.public_key().as_ref()
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature = self.key.sign(&SystemRandom::new(), message);
        signature.expect("a signature").as_ref().to_vec()
    }

    /// What it signs of `nonce`.
    fn proof(&self, nonce: &DeviceNonce) -> DeviceProof {
        DeviceProof {
            device: self.id,
            token: nonce.token.clone(),
            signature: ByteString(self.sign(&session_bytes(self.id, &nonce.nonce.0))),
        }
    }
}

impl Core {
    /// One without a name, whose first administrator has a passkey elsewhere: members register theirs.
    pub(crate) fn unnamed(label: &str) -> Self {
        let core = Self::pending(label);
        core.wait(core.bootstrap(label).end_in_core_db())
            .expect("ended");
        core
    }

    /// One that nobody set up.
    pub(crate) fn pending(label: &str) -> Self {
        let paths = new_paths(&format!("access-{label}"));
        let clocks = Arc::new(SetClocks::at(noon()));
        create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &*clocks).expect("created");
        let (core_db, threads) = (Arc::new(Opening::default()), Joined::new());
        let on: Arc<dyn Clocks> = Arc::<SetClocks>::clone(&clocks);
        core_db
            .open(&paths, Arc::clone(&on), &Arc::default(), &threads)
            .expect("opened");
        let (runtime, writer) = (runtime(), Writer::new());
        let (trail, alerts) = trail_to(runtime.handle(), &writer, Arc::clone(&core_db), PATIENT);
        let access = Access::new(
            Arc::clone(&core_db),
            trail.clone(),
            Arc::clone(&alerts),
            on,
            BlockingPool::for_tests(),
        );
        Self {
            runtime,
            clocks,
            core_db,
            data: paths.data,
            writer,
            access,
            trail,
            alerts,
            ran: Ran::default(),
            devices: Mutex::default(),
            owners: Mutex::default(),
            _threads: threads,
        }
    }

    /// The bootstrap of this Core, which was not looked at yet.
    pub(crate) fn bootstrap(&self, label: &str) -> Bootstrap {
        let on: Arc<dyn Clocks> = Arc::<SetClocks>::clone(&self.clocks);
        let data = scratch_dir(&format!("access-{label}-data"));
        Bootstrap::new(Arc::clone(&self.core_db), self.trail.clone(), data, on)
    }

    /// The service of a Core whose `core.db` is not open.
    pub(crate) fn without_core_db(&self) -> Access {
        let on: Arc<dyn Clocks> = Arc::<SetClocks>::clone(&self.clocks);
        Access::new(
            Arc::default(),
            self.trail.clone(),
            Arc::clone(&self.alerts),
            on,
            BlockingPool::for_tests(),
        )
    }

    /// One with a member who is logged in.
    pub(crate) fn with_a_session(label: &str) -> (Self, SessionSecret) {
        let core = Self::new(label);
        let soft = core.register(ella(), 1);
        let secret = core.login(&soft);
        (core, secret)
    }

    /// The same, with what signs the requests of the session.
    pub(crate) fn with_a_page(label: &str) -> (Self, requests::Page) {
        let core = Self::new(label);
        let soft = core.register(ella(), 1);
        let page = core.page(&soft);
        (core, page)
    }

    fn new(label: &str) -> Self {
        let core = Self::unnamed(label);
        core.wait(core.access.name_instance(instance_name()))
            .expect("named");
        core
    }

    pub(crate) fn wait<T>(&self, work: impl Future<Output = T>) -> T {
        self.runtime.block_on(work)
    }

    /// Waits until the entries under way are recorded. What was run on another runtime than that of this Core records
    /// its entries there: a task that still waits for the trail as this is dropped would keep `core.db` open for ever.
    pub(crate) fn records_all(&self) {
        let deadline = tokio::time::Instant::now() + LONG;
        assert!(
            self.wait(self.trail.actions().none(deadline)),
            "an entry is not recorded"
        );
    }

    /// The service of another run of the Core, or of one whose trail waits as `bounds` says.
    pub(crate) fn again(&mut self, bounds: Bounds) {
        let core_db = Arc::clone(&self.core_db);
        let (trail, alerts) = trail_to(self.runtime.handle(), &self.writer, core_db, bounds);
        let on: Arc<dyn Clocks> = Arc::<SetClocks>::clone(&self.clocks);
        self.access = Access::new(
            Arc::clone(&self.core_db),
            trail.clone(),
            Arc::clone(&alerts),
            on,
            BlockingPool::for_tests(),
        );
        // The one before ends with its last holder: the writer of the tests serves one connection at a time.
        self.trail = trail;
        self.alerts = alerts;
    }

    /// Registers the passkey `number` for `member`.
    fn register(&self, member: Id, number: u8) -> SoftPasskey {
        let mut soft = SoftPasskey::new(INSTANCE, number);
        self.register_it(member, &mut soft).expect("registered");
        soft
    }

    fn register_it(&self, member: Id, soft: &mut SoftPasskey) -> Result<(), ApiError> {
        let prompt = self.wait(self.access.begin_registration(member))?;
        soft.user_handle = prompt.user_handle;
        self.finish(&prompt, soft)?;
        self.is_of(soft, member);
        Ok(())
    }

    /// Notes that `soft` is of `member`, and pairs a device with them if they have none.
    fn is_of(&self, soft: &SoftPasskey, member: Id) {
        let mut owners = self.owners.lock().expect("the owners");
        owners.insert(soft.credential_id.clone(), member);
        let mut devices = self.devices.lock().expect("the devices");
        if devices.iter().all(|(of, _)| *of != member) {
            devices.push((member, self.pair(member).expect("paired")));
        }
    }

    /// Pairs a new device with `member`.
    fn pair(&self, member: Id) -> Result<SoftDevice, ApiError> {
        let mut device = SoftDevice::new();
        let key = device.public_key();
        let proof = device.sign(&possession_bytes(CONTEXT, key));
        let paired = self.access.register_device(member, CONTEXT, key, &proof);
        device.id = self.wait(paired)?;
        Ok(device)
    }

    /// The device of whoever `soft` is of, or any for a passkey nobody registered.
    fn device_of(&self, soft: &SoftPasskey) -> SoftDevice {
        let owners = self.owners.lock().expect("the owners");
        let owner = owners.get(&soft.credential_id);
        let devices = self.devices.lock().expect("the devices");
        let own = devices.iter().find(|(member, _)| Some(member) == owner);
        let (_, device) = own.or(devices.first()).expect("a device");
        device.clone()
    }

    /// What `device` signs now.
    fn proof_of(&self, device: &SoftDevice) -> DeviceProof {
        // A test logs in more often than anybody.
        let mut state = self.access.state();
        if state.signed.len() >= LOGINS_OF_ONE_DEVICE {
            state.signed.clear();
        }
        drop(state);
        let nonce = self.access.begin_device_login(device.id);
        device.proof(&nonce.expect("a nonce"))
    }

    /// Tries `login`, for which its device signs again.
    fn try_login(&self, login: &Login) -> Result<NewSession, ApiError> {
        let mut login = login.clone();
        let devices = self.devices.lock().expect("the devices").clone();
        let own = devices
            .iter()
            .find(|(_, one)| one.id == login.device.device);
        login.device = self.proof_of(&own.expect("a device of the test").1);
        self.wait(self.access.login(&login))
    }

    fn admitted(&self, secret: &SessionSecret) -> Result<Admitted, ApiError> {
        self.access.admitted_for_tests(secret)
    }

    pub(crate) fn session(&self, secret: &SessionSecret) -> Result<SessionState, ApiError> {
        self.wait(self.access.session(&self.admitted(secret)?))
    }

    pub(crate) fn logout(&self, secret: &SessionSecret) {
        if let Ok(by) = self.admitted(secret) {
            self.wait(self.access.logout(&by));
        }
    }

    fn finish(&self, prompt: &RegistrationPrompt, soft: &SoftPasskey) -> Result<(), ApiError> {
        let created = soft.create(prompt.challenge.as_bytes());
        self.wait(self.access.finish_registration(
            &prompt.id,
            &created.client_data,
            &created.attestation_object,
        ))
    }

    fn begin_login(&self) -> LoginChallenge {
        self.wait(self.access.begin_login()).expect("a challenge")
    }

    /// The login `soft` makes for a challenge asked now.
    fn login_of(&self, soft: &SoftPasskey) -> Login {
        login_for(
            &self.begin_login(),
            soft,
            self.proof_of(&self.device_of(soft)),
        )
    }

    fn login(&self, soft: &SoftPasskey) -> SessionSecret {
        let login = self.login_of(soft);
        let opened = self.wait(self.access.login(&login));
        opened.expect("logged in").secret
    }

    /// The same in another browser of the member. One browser has one session.
    fn login_on(&self, device: &SoftDevice, soft: &SoftPasskey) -> SessionSecret {
        let login = login_for(&self.begin_login(), soft, self.proof_of(device));
        let opened = self.wait(self.access.login(&login));
        opened.expect("logged in").secret
    }

    fn pay(&self, secret: &SessionSecret, amount: u64) -> Result<StepUpPrompt, ApiError> {
        let ran = Arc::clone(&self.ran);
        let by = self.admitted(secret)?;
        self.wait(self.access.begin_step_up(&by, Pay(amount), ran))
    }

    fn step_up(&self, secret: &SessionSecret, step_up: &StepUp) -> Result<(), ApiError> {
        self.step_up_by(secret, step_up, call())
    }

    fn step_up_by(
        &self,
        secret: &SessionSecret,
        step_up: &StepUp,
        call: CallId,
    ) -> Result<(), ApiError> {
        let by = self.admitted(secret)?;
        self.wait(self.access.step_up(&by, step_up, call))
    }

    fn ran(&self) -> Vec<(Id, u64)> {
        self.ran.lock().expect("what ran").clone()
    }

    /// The last entries, once there are `count` past those of the registrations and the pairings.
    fn entries(&self, count: usize) -> Vec<AuditEntry> {
        self.writer.forget("member.add_passkey");
        self.writer.forget("member.add_device");
        self.writer.wait_for(count)
    }

    /// Has the audit writer gone, and the spool full but for its reserve. The sessions there are stay.
    fn fill_the_spool(&self, soft: &SoftPasskey) {
        let owner = self.owners.lock().expect("the owners")[&soft.credential_id];
        let device = self.pair(owner).expect("paired");
        self.writer.set(Mode::Leaves);
        self.writer.hang_up();
        // Each takes a place of the spool, until only its reserve is left.
        for _ in 0..SMALL.entries {
            self.logout(&self.login_on(&device, soft));
        }
    }

    /// Keeps the writer of `core.db` busy until what it gives is dropped or sent to.
    fn hold_the_writer(&self) -> std::sync::mpsc::Sender<()> {
        let (release, held) = std::sync::mpsc::channel();
        let core_db = Arc::clone(&self.core_db);
        let (busy, is_busy) = std::sync::mpsc::channel();
        self.runtime.spawn(async move {
            let core_db = core_db.get().expect("open");
            let hold = core_db.passkeys(move |_| {
                busy.send(()).expect("awaited");
                let _ = held.recv();
                Ok(())
            });
            hold.await.expect("held");
        });
        is_busy.recv().expect("held");
        release
    }
}

/// What [`Access::kept`] reads.
pub(crate) type Kept = (Vec<(SessionHandle, Duration)>, [usize; 6], Option<u8>);

impl Access {
    /// All that a request can change here but the entries of failures and the counter of its session, which each
    /// signed one moves.
    pub(crate) fn kept(&self) -> Kept {
        let state = self.state();
        let State {
            key: _,
            spent,
            signed,
            sessions,
            endings: _,
            requests,
            tickets,
            // Opening one is a GET, and changes nothing that anybody else sees.
            streams: _,
            // The number of a session is drawn as it is asked for.
            finishing: _,
            // An admin token and the wrong codes are of the tests of a recovery.
            redemption: _,
            wrong_codes: _,
            registering,
            entries: _,
            counters_told: _,
            enrolling,
            changing,
            // Nor is an enrollment token of these.
            from_host: _,
            // Nor is a pairing.
            pairing: _,
            // Nor is a re-enrollment.
            reenrolling: _,
            // Only root changes it.
            signed_out: _,
            // Who is added is of the tests of an addition.
            adding: _,
            clock_news: _,
            alert_marks: _,
        } = &*state;
        (
            sessions.times(),
            [
                spent.len(),
                signed.len(),
                requests.len(),
                tickets.len(),
                registering.len(),
                changing.len(),
            ],
            enrolling.step_for_tests(),
        )
    }
}

pub(in crate::passkeys) fn new_id() -> Id {
    let mut random = [0; 10];
    os_random(&mut random).expect("random");
    Id::new_v7(noon(), random).expect("in range")
}

/// What a member without a row reads of themselves, who was registered by the tests alone.
fn state_of(member: Id) -> SessionState {
    SessionState {
        member,
        account: Account::Member(MemberAccount {
            name: member.to_string(),
            language: Language::English,
            unlocked_minutes: None,
            window_minutes: 720,
            has_household: true,
        }),
        proof_minutes: super::finishing::proof_minutes(),
        setup: None,
        enrollment: None,
        enrollment_seconds_left: None,
        // Each has one passkey.
        notices: vec![AccountNotice::OnePasskey],
    }
}

fn call() -> CallId {
    new_id().into()
}

fn of(asserted: Asserted) -> PasskeyAssertion {
    PasskeyAssertion {
        credential_id: ByteString(asserted.credential_id),
        client_data: ByteString(asserted.client_data),
        authenticator_data: ByteString(asserted.authenticator_data),
        signature: ByteString(asserted.signature),
        user_handle: ByteString(asserted.user_handle),
    }
}

fn challenge_in(bytes: &ByteString) -> [u8; CHALLENGE_LEN] {
    bytes.0.as_slice().try_into().expect("a challenge")
}

fn login_for(begun: &LoginChallenge, soft: &SoftPasskey, device: DeviceProof) -> Login {
    Login {
        token: begun.token.clone(),
        assertion: of(soft.assert(&challenge_in(&begun.challenge))),
        device,
    }
}

/// What `soft` confirms of `prompt`.
fn confirm(prompt: &StepUpPrompt, soft: &SoftPasskey) -> StepUp {
    StepUp {
        request_id: prompt.request_id.clone(),
        request_hash: ByteString(sha256(&prompt.request.0).to_vec()),
        assertion: of(soft.assert(&challenge_in(&prompt.challenge))),
    }
}

fn refused(code: &'static str) -> AuditOutcome {
    AuditOutcome::Refused(vilicus_types::ErrorCode::from_static(code))
}

/// AC9: every ceremony is for the name of the instance, so none begins or ends before it has one.
#[test]
fn an_instance_without_a_name_has_no_ceremony() {
    let core = Core::unnamed("unnamed");
    let none = Err(ApiError::NoInstanceName);
    assert_eq!(core.wait(core.access.instance_name()), Ok(None));
    assert_eq!(core.wait(core.access.begin_login()), none);
    let registration = core.wait(core.access.begin_registration(ella()));
    assert_eq!(registration.map(drop), Err(ApiError::NoInstanceName));
    let soft = SoftPasskey::new(INSTANCE, 1);
    let given = LoginChallenge {
        token: ByteString(vec![0; TOKEN_LEN]),
        challenge: ByteString(vec![0; CHALLENGE_LEN]),
        rp_id: INSTANCE.into(),
        timeout_seconds: 1,
    };
    let device = SoftDevice::new();
    let nonce = core.access.begin_device_login(device.id).expect("a nonce");
    let login = login_for(&given, &soft, device.proof(&nonce));
    let login = core.wait(core.access.login(&login));
    assert_eq!(login.map(drop), Err(ApiError::NoInstanceName));

    core.wait(core.access.name_instance(instance_name()))
        .expect("named");
    let begun = core.begin_login();
    assert_eq!(begun.rp_id, INSTANCE);
    assert_eq!(
        Duration::from_secs(begun.timeout_seconds.into()),
        PASSKEY_PROMPT_TIMEOUT
    );
    let name = core.wait(core.access.instance_name());
    assert_eq!(name, Ok(Some(instance_name())));
}

/// AC1: the login succeeds, and the audit log has it, with nothing of the session.
#[test]
fn a_member_logs_in_with_their_passkey_and_the_log_has_it() {
    let core = Core::new("login");
    let [of_ella, of_noe] = [(ella(), 1), (noe(), 2)].map(|(who, id)| core.register(who, id));
    for (member, soft) in [(ella(), &of_ella), (noe(), &of_noe)] {
        let secret = core.login(soft);
        assert_eq!(core.session(&secret), Ok(state_of(member)));
    }
    let entries = core.entries(2);
    for (entry, member) in entries.iter().zip([ella(), noe()]) {
        assert_eq!(entry.action.as_str(), "member.login");
        assert_eq!(entry.principal, Principal::Member);
        assert_eq!(entry.member, Some(member));
        assert_eq!(entry.outcome, AuditOutcome::Done);
        assert_eq!(entry.parameters, hash_of_none(entry.id));
    }
}

/// AC1, AC8: whatever is wrong with a passkey, its login opens nothing, the client reads one answer, and the
/// audit log has the reason, and the member when the passkey is known.
#[test]
fn every_login_that_is_wrong_reads_the_same_and_is_recorded() {
    let core = Core::new("login-refused");
    let mut soft = core.register(ella(), 1);
    type Wrong = fn(&mut SoftPasskey, &mut Login);
    let wrongs: [(Wrong, &'static str, Option<Id>); 6] = [
        (
            |_, login| login.assertion.credential_id.0[0] ^= 1,
            "passkey.unknown_credential",
            None,
        ),
        (
            |_, login| {
                let last = login.assertion.signature.0.len() - 1;
                login.assertion.signature.0[last] ^= 1;
            },
            "passkey.signature",
            Some(ella()),
        ),
        (
            |_, login| login.token.0[0] ^= 1,
            "passkey.challenge",
            Some(ella()),
        ),
        (
            |_, login| login.assertion.user_handle.0[0] ^= 1,
            "passkey.user_handle",
            Some(ella()),
        ),
        (
            |soft, _| soft.flags &= !USER_VERIFIED,
            "passkey.user_verification",
            Some(ella()),
        ),
        (
            |soft, _| soft.origin = "https://other.example.org".into(),
            "passkey.origin",
            Some(ella()),
        ),
    ];
    let count = wrongs.len();
    for (wrong, _, _) in wrongs {
        let (flags, origin) = (soft.flags, soft.origin.clone());
        // Once for what it does to the passkey, once for what it does to the login.
        wrong(
            &mut soft,
            &mut core.login_of(&SoftPasskey::new(INSTANCE, 9)),
        );
        let mut login = core.login_of(&soft);
        (soft.flags, soft.origin) = (flags, origin);
        wrong(&mut SoftPasskey::new(INSTANCE, 9), &mut login);
        let answer = core.try_login(&login);
        assert_eq!(answer.map(drop), Err(ApiError::LoginRefused));
    }
    assert!(core.access.state().sessions.is_empty());
    let mut entries: Vec<_> = core
        .entries(count)
        .into_iter()
        .map(|entry| {
            assert_eq!(entry.action.as_str(), "member.login");
            (entry.outcome, entry.member)
        })
        .collect();
    for (_, code, member) in wrongs {
        let expected = (refused(code), member);
        let place = entries.iter().position(|entry| *entry == expected);
        entries.remove(place.unwrap_or_else(|| panic!("{code} not in {entries:?}")));
    }
    assert!(entries.is_empty(), "{entries:?}");
    // None of it kept the member out.
    core.login(&soft);
}

#[test]
fn a_login_is_good_once_and_for_a_time() {
    let core = Core::new("login-once");
    let soft = core.register(ella(), 1);
    let login = core.login_of(&soft);
    assert!(core.try_login(&login).is_ok());
    let expired = |login: &Login| {
        let answer = core.try_login(login);
        assert_eq!(answer.map(drop), Err(ApiError::LoginExpired));
    };
    expired(&login);

    let [in_time, late] = [0, 1].map(|_| core.login_of(&soft));
    core.clocks.pass(CEREMONY_LIFETIME - MOMENT);
    assert!(core.try_login(&in_time).is_ok());
    core.clocks.pass(MOMENT);
    expired(&late);
    // Neither is remembered any more, and neither is good again.
    expired(&login);
    expired(&in_time);
    assert!(core.try_login(&core.login_of(&soft)).is_ok());
    assert_eq!(core.access.state().spent.len(), 1);

    // A token of another form, or of a moment to come.
    for len in [0, TOKEN_LEN - 1, TOKEN_LEN + 1] {
        let mut login = core.login_of(&soft);
        login.token.0.resize(len, 0);
        expired(&login);
    }
    let mut to_come = core.login_of(&soft);
    let at = millis(core.access.now()) + 1;
    to_come.token.0[LOGIN_NONCE_LEN..].copy_from_slice(&at.to_be_bytes());
    expired(&to_come);
}

/// The challenge is of its token: neither its moment nor its number can be another.
#[test]
fn the_time_of_a_login_is_not_the_clients_to_say() {
    let core = Core::new("login-time");
    let soft = core.register(ella(), 1);
    let mut login = core.login_of(&soft);
    core.clocks.pass(CEREMONY_LIFETIME);
    let now = millis(core.access.now());
    login.token.0[LOGIN_NONCE_LEN..].copy_from_slice(&now.to_be_bytes());
    let answer = core.try_login(&login);
    assert_eq!(answer.map(drop), Err(ApiError::LoginRefused));
}

/// Two logins of one challenge at once: a passkey without a counter leaves the single use to the Core alone.
#[test]
fn one_of_two_logins_at_once_with_one_challenge_succeeds() {
    let core = Core::new("login-race");
    let soft = core.register(ella(), 1);
    let login = core.login_of(&soft);
    let release = core.hold_the_writer();
    let mut both = [0, 1].map(|_| {
        let mut login = login.clone();
        login.device = core.proof_of(&core.device_of(&soft));
        let access = core.access.clone();
        Box::pin(async move { access.login(&login).await })
    });
    // Each is past its first look at what was used, and waits for the writer.
    let _runtime = core.runtime.enter();
    for login in &mut both {
        assert!(is_waiting(login.as_mut()));
    }
    release.send(()).expect("held");
    let answers = both.map(|login| core.runtime.block_on(login).map(drop));
    assert_eq!(answers.iter().filter(|answer| answer.is_ok()).count(), 1);
    assert!(answers.contains(&Err(ApiError::LoginExpired)));
}

/// Whoever sends passkeys the Core does not know keeps its writer from nobody: they are refused while it is held.
#[test]
fn a_passkey_nobody_registered_is_refused_without_the_writer() {
    let core = Core::new("login-unknown");
    let known = core.register(ella(), 1);
    let stranger = SoftPasskey::new(INSTANCE, 2);
    let login = |soft: &SoftPasskey| {
        let (access, login) = (core.access.clone(), core.login_of(soft));
        Box::pin(async move { access.login(&login).await.map(drop) })
    };
    let (mut of_stranger, mut of_known) = (login(&stranger), login(&known));
    let release = core.hold_the_writer();
    let _runtime = core.runtime.enter();
    let answer = of_stranger
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()));
    assert_eq!(answer, Poll::Ready(Err(ApiError::LoginRefused)));
    assert!(is_waiting(of_known.as_mut()));
    drop(release);
    assert_eq!(core.runtime.block_on(of_known), Ok(()));
}

fn is_waiting(work: Pin<&mut impl Future>) -> bool {
    let polled = work.poll(&mut Context::from_waker(Waker::noop()));
    matches!(polled, Poll::Pending)
}

/// AC8: the counter must go up from the last one seen, in whichever ceremony that was, and one that is refused
/// is not stored.
#[test]
fn the_counter_goes_up_across_every_ceremony() {
    let core = Core::new("counter");
    let mut soft = core.register(ella(), 1);
    soft.sign_count = 5;
    let secret = core.login(&soft);
    let prompt = core.pay(&secret, 1).expect("asked");
    let same = core.step_up(&secret, &confirm(&prompt, &soft));
    assert_eq!(same, Err(ApiError::StepUpRefused));
    let prompt = core.pay(&secret, 2).expect("asked");
    soft.sign_count = 6;
    assert_eq!(core.step_up(&secret, &confirm(&prompt, &soft)), Ok(()));
    for used in [6, 5, 0] {
        soft.sign_count = used;
        let login = core.login_of(&soft);
        let answer = core.try_login(&login);
        assert_eq!(answer.map(drop), Err(ApiError::LoginRefused), "{used}");
    }
    // A refused assertion of a far higher counter leaves the stored one.
    soft.sign_count = 1000;
    let mut login = core.login_of(&soft);
    login.assertion.signature.0.pop();
    assert!(core.try_login(&login).is_err());
    soft.sign_count = 7;
    core.login(&soft);
    let counters: Vec<_> = core
        .entries(8)
        .into_iter()
        .filter(|entry| entry.outcome == refused("passkey.counter"))
        .collect();
    assert_eq!(counters.len(), 4);
}

/// A counter that does not go up may be that of a copy: the adults are told whose passkey it is, in a sign-in as in
/// a step-up, and whoever does it over and over does not fill the alerts.
#[test]
fn a_counter_that_does_not_go_up_is_told_to_the_adults() {
    let core = Core::new("counter-alert");
    let mut soft = core.register(ella(), 1);
    let mut of_noe = core.register(noe(), 2);
    (soft.sign_count, of_noe.sign_count) = (5, 5);
    let secret = core.login(&soft);
    let of_noe_secret = core.login(&of_noe);
    let told = |member| {
        let alert = AdultsAlert::PasskeyCounter { member }.into();
        core.alerts.times_of(&alert)
    };
    // What is wrong otherwise is no sign of a copy.
    let mut login = core.login_of(&soft);
    login.assertion.signature.0.pop();
    assert!(core.try_login(&login).is_err());
    assert_eq!((told(ella()), told(noe())), (0, 0));

    let again = || {
        let login = core.login_of(&soft);
        assert!(core.try_login(&login).is_err());
    };
    again();
    again();
    assert_eq!((told(ella()), told(noe())), (1, 0));
    core.clocks.pass(ENTRY_EVERY);
    let prompt = core.pay(&secret, 1).expect("asked");
    assert!(core.step_up(&secret, &confirm(&prompt, &soft)).is_err());
    assert_eq!((told(ella()), told(noe())), (2, 0));
    let prompt = core.pay(&of_noe_secret, 1).expect("asked");
    assert!(
        core.step_up(&of_noe_secret, &confirm(&prompt, &of_noe))
            .is_err()
    );
    assert_eq!((told(ella()), told(noe())), (2, 1));
}

/// A passkey that changed in what never changes is told apart from every other refusal, to whoever holds it alone:
/// its member has to register it again, and would try for ever otherwise.
#[test]
fn a_passkey_that_changed_is_told_to_its_holder() {
    let core = Core::new("changed");
    let mut soft = core.register(ella(), 1);
    let secret = core.login(&soft);
    soft.flags |= BACKUP_ELIGIBLE;
    let mut login = core.login_of(&soft);
    let answer = core.try_login(&login).map(drop);
    assert_eq!(answer, Err(ApiError::PasskeyChanged));
    let prompt = core.pay(&secret, 1).expect("asked");
    let answer = core.step_up(&secret, &confirm(&prompt, &soft));
    assert_eq!(answer, Err(ApiError::PasskeyChanged));
    assert!(core.ran().is_empty());
    login.assertion.signature.0[10] ^= 1;
    let answer = core.try_login(&login).map(drop);
    assert_eq!(answer, Err(ApiError::LoginRefused));
}

/// The very challenge of a member's request, signed by another member's passkey: nothing runs, and the audit log
/// has whose session it was and why.
#[test]
fn a_member_does_not_confirm_for_another() {
    let core = Core::new("other-member");
    let [of_ella, of_noe] = [(ella(), 1), (noe(), 2)].map(|(who, id)| core.register(who, id));
    let secret = core.login(&of_ella);
    let prompt = core.pay(&secret, 1).expect("asked");
    let answer = core.step_up(&secret, &confirm(&prompt, &of_noe));
    assert_eq!(answer, Err(ApiError::StepUpRefused));
    assert!(core.ran().is_empty());
    let entries = core.entries(2);
    assert_eq!(entries[1].outcome, refused("passkey.other_member"));
    assert_eq!(entries[1].member, Some(ella()));
}

/// AC8: two assertions of one counter, for two challenges, at once.
#[test]
fn one_of_two_assertions_with_one_counter_is_accepted() {
    let core = Core::new("counter-race");
    let mut soft = core.register(ella(), 1);
    soft.sign_count = 1;
    let logins = [0, 1].map(|_| core.login_of(&soft));
    let release = core.hold_the_writer();
    let running = logins.map(|login| {
        let access = core.access.clone();
        core.runtime
            .spawn(async move { access.login(&login).await.map(drop) })
    });
    drop(release);
    let answers = running.map(|login| core.wait(login).expect("ran"));
    assert_eq!(answers.iter().filter(|answer| answer.is_ok()).count(), 1);
    assert!(answers.contains(&Err(ApiError::LoginRefused)));
}

/// The end of a login is looked at once more when its turn at the writer came.
#[test]
fn a_login_the_writer_held_up_past_its_end_opens_no_session() {
    let core = Core::new("login-held-up");
    let soft = core.register(ella(), 1);
    let login = core.login_of(&soft);
    let release = core.hold_the_writer();
    let access = core.access.clone();
    let mut running = Box::pin(async move { access.login(&login).await });
    {
        let _runtime = core.runtime.enter();
        assert!(is_waiting(running.as_mut()));
    }
    core.clocks.pass(CEREMONY_LIFETIME);
    drop(release);
    let answer = core.wait(running).map(drop);
    assert_eq!(answer, Err(ApiError::LoginExpired));
    assert!(core.access.state().sessions.is_empty());
}

/// The second review, M4: whoever holds the session of a member and is thrown out leaves no passkey behind, at
/// whichever point of its registration that is.
#[test]
fn a_registration_ends_with_the_sessions_of_its_member() {
    let core = Core::new("registration-ended");
    core.register(ella(), 1);
    let expired = Err(ApiError::RegistrationExpired);
    let begin = |member| {
        let prompt = core
            .wait(core.access.begin_registration(member))
            .expect("begun");
        let mut soft = SoftPasskey::new(INSTANCE, if member == ella() { 2 } else { 3 });
        soft.user_handle = prompt.user_handle;
        (prompt, soft)
    };
    let is_refused = |soft: &SoftPasskey| {
        let answer = core.try_login(&core.login_of(soft));
        assert_eq!(answer.map(drop), Err(ApiError::LoginRefused));
    };

    // Begun, and that of another member, which lasts.
    let ((prompt, soft), (of_noe, soft_of_noe)) = (begin(ella()), begin(noe()));
    core.access.end_sessions_of(ella());
    assert_eq!(core.finish(&prompt, &soft), expired);
    is_refused(&soft);
    assert_eq!(core.finish(&of_noe, &soft_of_noe), Ok(()));

    // Verified, and waiting for the writer.
    let (prompt, soft) = begin(ella());
    let created = soft.create(prompt.challenge.as_bytes());
    let release = core.hold_the_writer();
    let access = core.access.clone();
    let running = core.runtime.spawn(async move {
        let (data, object) = (&created.client_data, &created.attestation_object);
        access.finish_registration(&prompt.id, data, object).await
    });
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
    assert_eq!(core.wait(running).expect("ran"), expired);
    is_refused(&soft);

    // About to begin.
    let release = core.hold_the_writer();
    let access = core.access.clone();
    let mut beginning = Box::pin(async move { access.begin_registration(ella()).await });
    {
        let _runtime = core.runtime.enter();
        assert!(is_waiting(beginning.as_mut()));
    }
    core.access.end_sessions_of(ella());
    drop(release);
    assert_eq!(core.wait(beginning).map(drop), expired);
    assert!(core.access.state().registering.is_empty());
}

/// Whoever is stopped is stopped: a login that was under way when their sessions were ended opens none.
#[test]
fn a_login_under_way_when_the_sessions_of_its_member_end_opens_none() {
    let core = Core::new("login-ended");
    let soft = core.register(ella(), 1);
    let login = core.login_of(&soft);
    let release = core.hold_the_writer();
    let access = core.access.clone();
    let mut running = Box::pin(async move { access.login(&login).await });
    {
        let _runtime = core.runtime.enter();
        assert!(is_waiting(running.as_mut()));
    }
    core.access.end_sessions_of(ella());
    drop(release);
    let answer = core.wait(running).map(drop);
    assert_eq!(answer, Err(ApiError::LoginExpired));
    assert!(core.access.state().sessions.is_empty());
    core.login(&soft);
}

/// A logout ends its session and no other, takes the requests that waited in it, and has one entry however often
/// it is asked.
#[test]
fn a_logout_ends_the_session_and_what_waited_in_it() {
    let core = Core::new("logout");
    let soft = core.register(ella(), 1);
    let elsewhere = core.pair(ella()).expect("paired");
    let [secret, other] = [core.login(&soft), core.login_on(&elsewhere, &soft)];
    let prompt = core.pay(&secret, 1).expect("asked");
    core.pay(&other, 2).expect("asked");
    for _ in 0..2 {
        core.logout(&secret);
    }
    let ended = Err(ApiError::SessionEnded);
    assert_eq!(core.session(&secret).map(drop), ended);
    assert_eq!(core.step_up(&secret, &confirm(&prompt, &soft)), ended);
    assert!(core.session(&other).is_ok());
    assert_eq!(core.access.state().requests.len(), 1);
    let entries = core.entries(3);
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[2].action.as_str(), "member.logout");
    assert_eq!(entries[2].member, Some(ella()));
    assert_eq!(entries[2].outcome, AuditOutcome::Done);
    assert!(core.ran().is_empty());
}

#[test]
fn the_sessions_of_a_member_end_together_with_their_requests() {
    let core = Core::new("end-all");
    let [of_ella, of_noe] = [(ella(), 1), (noe(), 2)].map(|(who, id)| core.register(who, id));
    let elsewhere = core.pair(ella()).expect("paired");
    let ended = [core.login(&of_ella), core.login_on(&elsewhere, &of_ella)];
    let lasts = core.login(&of_noe);
    for secret in ended.iter().chain([&lasts]) {
        core.pay(secret, 1).expect("asked");
    }
    let tokens = core.access.tokens();
    let _acting = [ella(), noe()].map(|member| acting_for(tokens, member));
    assert_eq!(core.access.end_sessions_of(ella()), 2);
    // Those that act for them end as well (Story 10.2, AC6).
    assert_eq!(tokens.revoke_all_of(ella()), 0);
    assert_eq!(tokens.revoke_all_of(noe()), 1);
    for secret in &ended {
        assert!(core.session(secret).is_err());
    }
    assert!(core.session(&lasts).is_ok());
    assert_eq!(core.access.state().requests.len(), 1);
}

/// A restart of the Core ends every session, and the passkeys stay.
#[test]
fn another_run_of_the_core_knows_the_passkeys_and_no_session() {
    let mut core = Core::new("restart");
    let soft = core.register(ella(), 1);
    let secret = core.login(&soft);
    let begun = core.login_of(&soft);
    core.again(PATIENT);
    assert!(core.session(&secret).is_err());
    // Its challenge was made under the key of the other run.
    let answer = core.try_login(&begun);
    assert_eq!(answer.map(drop), Err(ApiError::LoginRefused));
    core.login(&soft);
}

/// Attempts that fail fill neither the audit log nor the way of the member who comes in meanwhile.
#[test]
fn many_failed_logins_lock_nobody_out_and_have_few_entries() {
    let core = Core::new("flood");
    let soft = core.register(ella(), 1);
    let mut wrong = core.login_of(&soft);
    wrong.assertion.credential_id.0[0] ^= 1;
    for _ in 0..4 * ENTRIES_AT_ONCE {
        let answer = core.try_login(&wrong);
        assert_eq!(answer.map(drop), Err(ApiError::LoginRefused));
    }
    core.login(&soft);
    let most = ENTRIES_AT_ONCE as usize + 1;
    assert_eq!(core.entries(most).len(), most);
    let done = |entry: &&AuditEntry| entry.outcome == AuditOutcome::Done;
    assert_eq!(core.entries(most).iter().filter(done).count(), 1);
}

/// Nor does it keep what a member could not confirm out of the log (the second review, L9): whoever holds the session
/// of one is not hidden by strangers, nor by another member.
#[test]
fn many_failed_logins_hide_no_failure_of_a_member() {
    let core = Core::new("flood-step-up");
    let sessions = [(ella(), 1), (noe(), 2)].map(|(member, number)| {
        let mut soft = core.register(member, number);
        soft.sign_count = 5;
        let secret = core.login(&soft);
        (member, soft, secret)
    });
    let mut wrong = core.login_of(&sessions[0].1);
    wrong.assertion.signature.0[8] ^= 1;
    for _ in 0..=ENTRIES_AT_ONCE {
        assert!(core.try_login(&wrong).is_err());
    }
    // The counter of each does not go up.
    let fail = |(_, soft, secret): &(Id, SoftPasskey, SessionSecret)| {
        let prompt = core.pay(secret, 1).expect("asked");
        let answer = core.step_up(secret, &confirm(&prompt, soft));
        assert_eq!(answer, Err(ApiError::StepUpRefused));
    };
    let most = ENTRIES_AT_ONCE as usize;
    for _ in 0..=most {
        fail(&sessions[0]);
    }
    fail(&sessions[1]);
    let entries = core.entries(sessions.len() + 2 * most + 1);
    let of = |member| {
        let is_of = |entry: &&AuditEntry| {
            entry.action.as_str() == "member.step_up" && entry.member == Some(member)
        };
        entries.iter().filter(is_of).count()
    };
    assert_eq!(
        sessions.each_ref().map(|(member, ..)| of(*member)),
        [most, 1]
    );
}

/// Of the entries of failures: so many at once, then one each time, and how many had none.
#[test]
fn the_entries_of_failures_are_spaced() {
    let start = Duration::from_secs(10);
    let mut entries = Entries::new(Duration::ZERO);
    let recorded = |without| Entry::Recorded { without };
    for _ in 0..ENTRIES_AT_ONCE {
        assert_eq!(entries.next(start), recorded(0));
    }
    assert_eq!(entries.next(start), Entry::FirstWithout);
    assert_eq!(entries.next(start + ENTRY_EVERY - MOMENT), Entry::Without);
    assert_eq!(entries.next(start + ENTRY_EVERY), recorded(2));
    assert_eq!(entries.next(start + ENTRY_EVERY), Entry::FirstWithout);
    assert_eq!(entries.next(start + 3 * ENTRY_EVERY), recorded(1));
    assert_eq!(entries.next(start + 3 * ENTRY_EVERY), recorded(0));
    // After a quiet time there are as many as at first, and no more.
    let later = start + 10 * ENTRIES_AT_ONCE * ENTRY_EVERY;
    for _ in 0..ENTRIES_AT_ONCE {
        assert_eq!(entries.next(later), recorded(0));
    }
    assert_eq!(entries.next(later), Entry::FirstWithout);
}

/// AC2, AC6: what runs is what the bytes of the request say, for the member of the session, and the log has it.
#[test]
fn a_confirmed_request_runs_once_as_its_bytes_say() {
    let core = Core::new("step-up");
    let soft = core.register(ella(), 1);
    let secret = core.login(&soft);
    let prompt = core.pay(&secret, 42).expect("asked");
    assert!(core.ran().is_empty(), "nothing runs before it is confirmed");
    let shown: vilicus_proto::step_up::StepUpRequest =
        wire::decode(&prompt.request.0).expect("canonical");
    assert_eq!(shown.id.as_slice(), prompt.request_id.0);
    assert_eq!(shown.member, ella());
    assert_eq!(shown.action, Pay::NAME);
    let parameters = CanonicalBytes::encode(&Pay(42)).expect("encoded");
    assert_eq!(shown.parameters, parameters.as_bytes());
    assert_eq!(prompt.rp_id, INSTANCE);

    let step_up = confirm(&prompt, &soft);
    let made = call();
    let confirmed = |by| core.step_up_by(&secret, &step_up, by);
    assert_eq!(confirmed(made), Ok(()));
    assert_eq!(core.ran(), [(ella(), 42)]);
    // The same call again, whose answer was lost, and another.
    assert_eq!(confirmed(made), Ok(()));
    assert_eq!(confirmed(call()), Err(ApiError::StepUpUsed));
    assert_eq!(core.ran(), [(ella(), 42)]);

    let entries = core.entries(3);
    let [_, done, used] = &entries[..] else {
        panic!("{entries:?}")
    };
    assert_eq!(done.action, Pay::NAME);
    assert_eq!(done.principal, Principal::Member);
    assert_eq!(done.member, Some(ella()));
    assert_eq!(done.tier, Tier::HumanOnly);
    assert_eq!(done.outcome, AuditOutcome::Done);
    assert_eq!(done.parameters, hash_of(done.id, &Pay(42)));
    assert_eq!(used.action.as_str(), "member.step_up");
    assert_eq!(used.outcome, refused("step_up.used"));
}

/// AC3, AC6: each thing that is wrong with a confirmation, alone, and that nothing runs for it. The last column
/// says whether the honest confirmation is still good afterwards.
#[test]
fn each_check_of_a_confirmation_refuses() {
    let core = Core::new("step-up-refused");
    let [of_ella, of_noe] = [(ella(), 1), (noe(), 2)].map(|(who, id)| core.register(who, id));
    let elsewhere = core.pair(ella()).expect("paired");
    let sessions = [
        core.login(&of_ella),
        core.login_on(&elsewhere, &of_ella),
        core.login(&of_noe),
    ];
    let [secret, second, other] = [0, 1, 2];
    type Confirm<'a> = Box<dyn Fn(&StepUpPrompt) -> (usize, StepUp) + 'a>;
    let changed = |change: fn(&mut StepUp)| -> Confirm<'_> {
        let of_ella = &of_ella;
        Box::new(move |prompt| {
            let mut step_up = confirm(prompt, of_ella);
            change(&mut step_up);
            (secret, step_up)
        })
    };
    let wrongs: Vec<(&str, Confirm<'_>, ApiError, bool)> = vec![
        (
            "another session of the member",
            Box::new(|prompt| (second, confirm(prompt, &of_ella))),
            ApiError::StepUpUnknown,
            true,
        ),
        (
            "the session of another",
            Box::new(|prompt| (other, confirm(prompt, &of_noe))),
            ApiError::StepUpUnknown,
            true,
        ),
        (
            "another id",
            changed(|step_up| step_up.request_id.0[0] ^= 1),
            ApiError::StepUpUnknown,
            true,
        ),
        (
            "another hash",
            changed(|step_up| step_up.request_hash.0[0] ^= 1),
            ApiError::StepUpAltered,
            true,
        ),
        (
            "a part of the hash",
            changed(|step_up| step_up.request_hash.0.truncate(16)),
            ApiError::StepUpAltered,
            true,
        ),
        (
            "the assertion of a login",
            Box::new(|prompt| {
                let mut step_up = confirm(prompt, &of_ella);
                step_up.assertion = core.login_of(&of_ella).assertion;
                (secret, step_up)
            }),
            ApiError::StepUpRefused,
            false,
        ),
        (
            "the passkey of another",
            Box::new(|prompt| (secret, confirm(prompt, &of_noe))),
            ApiError::StepUpRefused,
            false,
        ),
        (
            "another signature",
            changed(|step_up| {
                step_up.assertion.signature.0.pop();
            }),
            ApiError::StepUpRefused,
            false,
        ),
    ];
    for (amount, (what, wrong, expected, is_still_good)) in (1..).zip(wrongs) {
        let prompt = core.pay(&sessions[secret], amount).expect("asked");
        let (session, step_up) = wrong(&prompt);
        let answer = core.step_up(&sessions[session], &step_up);
        assert_eq!(answer, Err(expected), "{what}");
        assert!(core.ran().is_empty(), "{what}");
        let honest = core.step_up(&sessions[secret], &confirm(&prompt, &of_ella));
        if is_still_good {
            assert_eq!(honest, Ok(()), "{what}");
            assert_eq!(core.ran(), [(ella(), amount)]);
            core.ran.lock().expect("what ran").clear();
        } else {
            assert_eq!(honest, Err(ApiError::StepUpUsed), "{what}");
        }
        // It is spent now, which another session does not learn.
        let elsewhere = core.step_up(&sessions[other], &confirm(&prompt, &of_noe));
        assert_eq!(elsewhere, Err(ApiError::StepUpUnknown), "{what}");
    }
}

/// AC3: a request ends, and says so for as long again.
#[test]
fn a_request_is_confirmed_in_time_or_not_at_all() {
    let core = Core::new("step-up-late");
    let soft = core.register(ella(), 1);
    let secret = core.login(&soft);
    let [in_time, late] = [1, 2].map(|amount| core.pay(&secret, amount).expect("asked"));
    core.clocks.pass(CEREMONY_LIFETIME - MOMENT);
    assert_eq!(core.step_up(&secret, &confirm(&in_time, &soft)), Ok(()));
    core.clocks.pass(MOMENT);
    let late = confirm(&late, &soft);
    assert_eq!(core.step_up(&secret, &late), Err(ApiError::StepUpExpired));
    core.clocks.pass(CEREMONY_LIFETIME);
    assert_eq!(core.step_up(&secret, &late), Err(ApiError::StepUpUnknown));
    assert_eq!(core.ran(), [(ella(), 1)]);
}

/// AC3: a stored challenge that is not the one its bytes and its session give is refused, however it was signed.
#[test]
fn a_challenge_that_is_not_derived_from_the_request_is_refused() {
    let core = Core::new("step-up-derived");
    let soft = core.register(ella(), 1);
    let secret = core.login(&soft);
    let mut prompt = core.pay(&secret, 1).expect("asked");
    let id = prompt.request_id.0.as_slice().try_into().expect("an id");
    core.access.state().requests.alter_challenge(&id);
    prompt.challenge.0[0] ^= 1;
    let answer = core.step_up(&secret, &confirm(&prompt, &soft));
    assert_eq!(answer, Err(ApiError::StepUpUnknown));
    assert!(core.ran().is_empty());
}

/// Nothing runs without room for its entry, and the request is not spent for that.
#[test]
fn an_action_that_cannot_be_recorded_does_not_run_and_can_be_confirmed_later() {
    let mut core = Core::new("step-up-unrecorded");
    let soft = core.register(ella(), 1);
    core.again(SPOOLING);
    let secret = core.login(&soft);
    let prompt = core.pay(&secret, 1).expect("asked");
    core.fill_the_spool(&soft);
    let step_up = confirm(&prompt, &soft);
    assert_eq!(core.step_up(&secret, &step_up), Err(ApiError::NotRecorded));
    assert!(core.ran().is_empty());
    core.writer.set(Mode::Records);
    let deadline = std::time::Instant::now() + crate::audit::tests::LONG;
    let mut answer = core.step_up(&secret, &step_up);
    while answer == Err(ApiError::NotRecorded) {
        assert!(std::time::Instant::now() < deadline, "the spool stays full");
        std::thread::sleep(Duration::from_millis(10));
        answer = core.step_up(&secret, &step_up);
    }
    assert_eq!(answer, Ok(()));
    assert_eq!(core.ran(), [(ella(), 1)]);
}

/// An action that ran and whose entry the log refused is not told as one that went well.
#[test]
fn an_action_that_ran_without_its_entry_is_told_as_such() {
    let core = Core::new("step-up-entry-refused");
    let soft = core.register(ella(), 1);
    let secret = core.login(&soft);
    let prompt = core.pay(&secret, 1).expect("asked");
    core.writer.set(Mode::Refuses(AuditError::Conflict));
    let (step_up, made) = (confirm(&prompt, &soft), call());
    for _ in 0..2 {
        let answer = core.step_up_by(&secret, &step_up, made);
        assert_eq!(answer, Err(ApiError::StepUpUnrecorded));
        assert_eq!(core.ran(), [(ella(), 1)]);
    }
}

#[test]
fn an_action_that_fails_is_told_and_recorded_as_such() {
    let core = Core::new("step-up-fails");
    let soft = core.register(ella(), 1);
    let secret = core.login(&soft);
    let prompt = core.pay(&secret, TOO_MUCH).expect("asked");
    let (step_up, made) = (confirm(&prompt, &soft), call());
    for _ in 0..2 {
        let answer = core.step_up_by(&secret, &step_up, made);
        assert_eq!(answer, Err(ApiError::StepUpFailed));
    }
    let entries = core.entries(2);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].action, Pay::NAME);
    let failed = vilicus_types::ErrorCode::from_static("step_up.failed");
    assert_eq!(entries[1].outcome, AuditOutcome::Failed(failed));
}

/// A session that ends while its confirmation is looked at runs nothing; the same call made meanwhile is told that
/// nobody knows yet, and another that the request is spent.
#[test]
fn a_session_that_ends_during_a_step_up_runs_nothing() {
    let core = Core::new("step-up-ended");
    let soft = core.register(ella(), 1);
    let secret = core.login(&soft);
    let prompt = core.pay(&secret, 1).expect("asked");
    let (step_up, made) = (confirm(&prompt, &soft), call());
    let release = core.hold_the_writer();
    let own = core.admitted(&secret).expect("lasts");
    let (access, given) = (core.access.clone(), step_up.clone());
    let running = core
        .runtime
        .spawn(async move { access.step_up(&own, &given, made).await });
    while !core.access.state().requests.is_spent(&prompt.request_id.0) {
        std::thread::sleep(MOMENT);
    }
    let again = |by| core.step_up_by(&secret, &step_up, by);
    assert_eq!(again(made), Err(ApiError::StepUpInDoubt));
    assert_eq!(again(call()), Err(ApiError::StepUpUsed));
    core.access.end_sessions_of(ella());
    drop(release);
    let answer = core.wait(running).expect("ran");
    assert_eq!(answer, Err(ApiError::SessionEnded));
    assert!(core.ran().is_empty());
}

/// AC3 (FR-10): whatever is presented, in whatever order, a request runs when its own session confirmed its own
/// bytes with a signature of its own challenge, for the first time and in time; then it does, and otherwise never.
#[test]
fn a_property_of_every_sequence_of_confirmations() {
    let core = Core::new("step-up-property");
    let [of_ella, of_noe] = [(ella(), 1), (noe(), 2)].map(|(who, id)| core.register(who, id));
    let mut random = 0x9e37_79b9_7f4a_7c15_u64;
    let mut draw = |below: usize| {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        usize::try_from(random % below as u64).expect("small")
    };
    struct Asked {
        session: usize,
        prompt: StepUpPrompt,
        amount: u64,
        at: Duration,
        is_spent: bool,
    }
    let elsewhere = core.pair(ella()).expect("paired");
    let (mut runs, mut refusals, mut amount) = (0, 0, 0);
    for _ in 0..60 {
        let sessions = [
            (core.login(&of_ella), &of_ella, ella()),
            (core.login_on(&elsewhere, &of_ella), &of_ella, ella()),
            (core.login(&of_noe), &of_noe, noe()),
        ];
        let mut asked: Vec<Asked> = Vec::new();
        for _ in 0..3 {
            for (session, (secret, _, _)) in sessions.iter().enumerate() {
                amount += 1;
                asked.push(Asked {
                    session,
                    prompt: core.pay(secret, amount).expect("asked"),
                    amount,
                    at: core.access.now(),
                    is_spent: false,
                });
            }
        }
        for _ in 0..20 {
            // Mostly the right one, so that both ends are reached.
            let target = draw(asked.len());
            let or_other = |chosen: usize, other: usize, right| match chosen {
                0 => other,
                _ => right,
            };
            let hash_of = or_other(draw(5), draw(asked.len()), target);
            let signed = or_other(draw(5), draw(asked.len()), target);
            let session = or_other(draw(5), draw(sessions.len()), asked[target].session);
            if draw(12) == 0 {
                core.clocks.pass(CEREMONY_LIFETIME / 2);
            }
            let (secret, soft, _) = &sessions[session];
            // Worked out here from what was shown, as whoever checks the log later does.
            let handle = sha256(&[&b"vilicus/v1/session-handle"[..], secret.as_bytes()].concat());
            let request = sha256(&asked[signed].prompt.request.0);
            let challenge = sha256(&[&b"vilicus/v1/step-up"[..], &handle, &request].concat());
            let step_up = StepUp {
                request_id: asked[target].prompt.request_id.clone(),
                request_hash: ByteString(sha256(&asked[hash_of].prompt.request.0).to_vec()),
                assertion: of(soft.assert(&challenge)),
            };
            let before = core.ran().len();
            let lasts = core.session(secret).is_ok();
            let in_time = core.access.now() - asked[target].at < CEREMONY_LIFETIME;
            let answer = core.step_up(secret, &step_up);
            let one = &mut asked[target];
            let is_taken =
                lasts && session == one.session && hash_of == target && !one.is_spent && in_time;
            let is_good = is_taken && signed == target;
            assert_eq!(answer.is_ok(), is_good, "{answer:?}");
            one.is_spent |= is_taken;
            let ran = core.ran();
            if is_good {
                assert_eq!(ran.len(), before + 1);
                assert_eq!(ran[before], (sessions[session].2, one.amount));
                runs += 1;
            } else {
                assert_eq!(ran.len(), before);
                refusals += 1;
            }
        }
    }
    assert!(runs > 100 && refusals > 100, "{runs} and {refusals}");
}

#[test]
fn a_registration_is_good_once_and_for_a_time() {
    let core = Core::new("registration");
    let prompt = core
        .wait(core.access.begin_registration(ella()))
        .expect("begun");
    assert!(prompt.held.is_empty());
    let read: Vec<i64> = Algorithm::ALL.iter().map(|one| one.cose_id()).collect();
    assert_eq!(prompt.algorithms, read);
    let mut soft = SoftPasskey::new(INSTANCE, 1);
    soft.user_handle = prompt.user_handle;
    assert_eq!(core.finish(&prompt, &soft), Ok(()));
    let expired = Err(ApiError::RegistrationExpired);
    assert_eq!(core.finish(&prompt, &soft), expired);

    // The next one has the same user handle, and says which passkeys there are.
    let next = core
        .wait(core.access.begin_registration(ella()))
        .expect("begun");
    assert_eq!(next.user_handle, prompt.user_handle);
    assert_eq!(next.held, std::slice::from_ref(&soft.credential_id));
    assert_ne!(next.challenge, prompt.challenge);
    core.clocks.pass(CEREMONY_LIFETIME);
    let mut second = SoftPasskey::new(INSTANCE, 2);
    second.user_handle = next.user_handle;
    assert_eq!(core.finish(&next, &second), expired);
    core.register_it(ella(), &mut second).expect("registered");
    core.is_of(&soft, ella());
    // Both are of the member.
    for soft in [&soft, &second] {
        let secret = core.login(soft);
        assert_eq!(core.session(&secret).expect("lasts").member, ella());
    }
    let entries = core.writer.wait_for(5);
    let outcomes: Vec<_> = entries
        .iter()
        .filter(|entry| entry.action.as_str() == "member.add_passkey")
        .map(|entry| (entry.member, entry.outcome.clone()))
        .collect();
    let member = Some(ella());
    assert_eq!(
        outcomes,
        [
            (member, AuditOutcome::Done),
            (member, refused("registration.expired")),
            (member, AuditOutcome::Done),
        ]
    );
}

/// No passkey is added without room for its entry.
#[test]
fn a_passkey_that_cannot_be_recorded_is_not_added() {
    let mut core = Core::new("registration-unrecorded");
    let soft = core.register(ella(), 1);
    core.again(SPOOLING);
    let prompt = core.wait(core.access.begin_registration(ella()));
    let prompt = prompt.expect("begun");
    let mut second = SoftPasskey::new(INSTANCE, 2);
    second.user_handle = prompt.user_handle;
    core.fill_the_spool(&soft);
    assert_eq!(core.finish(&prompt, &second), Err(ApiError::NotRecorded));
    let answer = core.try_login(&core.login_of(&second));
    assert_eq!(answer.map(drop), Err(ApiError::LoginRefused));
}

/// A passkey is of one member, and a member has one user handle.
#[test]
fn a_registration_that_does_not_fit_what_is_stored_is_refused() {
    let core = Core::new("registration-refused");
    core.register(ella(), 1);
    let refused = Err(ApiError::RegistrationRefused);
    // The credential id of another passkey, for its member and for another.
    for member in [ella(), noe()] {
        let mut soft = SoftPasskey::new(INSTANCE, 1);
        assert_eq!(core.register_it(member, &mut soft), refused);
    }
    // One that its authenticator made without asking for the member.
    let mut soft = SoftPasskey::new(INSTANCE, 3);
    soft.flags &= !USER_VERIFIED;
    assert_eq!(core.register_it(noe(), &mut soft), refused);
    // Two first ones at once drew two handles: the second would be a member with two.
    let begin = || {
        let begun = core.wait(core.access.begin_registration(noe()));
        begun.expect("begun")
    };
    let first = begin();
    // Another one takes its place. It is as if its end was looked at already.
    let waits = core.access.state().registering.pop_back();
    let second = begin();
    let waits = waits.expect("it waits");
    core.access.state().registering.push_back(waits);
    assert_ne!(first.user_handle, second.user_handle);
    for (prompt, number, expected) in [(first, 4, Ok(())), (second, 5, refused)] {
        let mut soft = SoftPasskey::new(INSTANCE, number);
        soft.user_handle = prompt.user_handle;
        assert_eq!(core.finish(&prompt, &soft), expected);
    }
}

#[test]
fn so_many_registrations_wait_and_the_oldest_goes_first() {
    let core = Core::new("registrations");
    let begin = |member| {
        core.wait(core.access.begin_registration(member))
            .expect("begun")
    };
    let mut prompts: Vec<_> = (1..REGISTRATIONS_AT_ONCE)
        .map(|_| begin(new_id()))
        .collect();
    // Whoever begins again and again has one that waits, and takes the place of nobody.
    for _ in 0..REGISTRATIONS_AT_ONCE {
        begin(ella());
    }
    assert_eq!(core.access.state().registering.len(), REGISTRATIONS_AT_ONCE);
    prompts.push(begin(noe()));
    let answers = [&prompts[0], &prompts[1]].map(|prompt| {
        let mut soft = SoftPasskey::new(INSTANCE, 1);
        soft.user_handle = prompt.user_handle;
        core.finish(prompt, &soft)
    });
    assert_eq!(answers, [Err(ApiError::RegistrationExpired), Ok(())]);
}

/// While the file of the Core cannot be read, nobody logs in, and the client may try again.
#[test]
fn without_core_db_every_ceremony_says_so() {
    let (runtime, writer) = (runtime(), Writer::new());
    let core_db = Arc::<Opening>::default();
    let (trail, alerts) = trail_to(runtime.handle(), &writer, Arc::clone(&core_db), PATIENT);
    let access = Access::new(
        core_db,
        trail,
        alerts,
        Arc::new(SetClocks::at(noon())),
        BlockingPool::for_tests(),
    );
    let unavailable = ApiError::StorageUnavailable;
    let answer = runtime.block_on(access.begin_login());
    assert_eq!(answer.map(drop), Err(unavailable));
    let answer = runtime.block_on(access.begin_registration(ella()));
    assert_eq!(answer.map(drop), Err(unavailable));
    let answer = runtime.block_on(access.instance_name());
    assert_eq!(answer, Err(unavailable));
}

/// Nothing of a session, of a challenge or of a key is in the form of the types that a log would write.
#[test]
fn the_secret_of_a_session_is_in_no_debug_form() {
    let secret = SessionSecret::from_bytes([0xab; 16]);
    let session = NewSession {
        secret: secret.clone(),
        told: LoggedIn {
            session: ByteString(vec![1; SESSION_ID_LEN]),
            state: state_of(ella()),
        },
    };
    let shown = format!("{session:?}{secret:?}").to_lowercase();
    assert!(
        !shown.contains("171") && !shown.contains("ab, ab"),
        "{shown}"
    );
    assert!(!shown.contains("abab") && !shown.contains(&secret.to_text().to_lowercase()));
}
