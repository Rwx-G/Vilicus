//! Story 7.7: what a request of a session must bring (AC2, AC4), how long one goes on without its member (AC6), and
//! what the frame of external content is asked for with.

use vilicus_proto::client::{
    Call, KillSwitchScope, LockScope, Method, ROUTES, Route, SessionProof, read_signed, sample,
    to_json,
};
use vilicus_proto::gateway::{CONTENT_TICKET_LEN, ContentTicket, SessionRequest};
use vilicus_proto::signed::{
    REQUEST_SIGNATURE_LEN, RequestSignature, SignedRequest, request_bytes,
};
use vilicus_types::{CONTENT_TICKET_LIFETIME, SESSION_LIFETIME, SESSION_PROOF, SHA256_LEN};

use super::*;
use crate::passkeys::sessions::{Need, NotTaken, Numbered};
use crate::passkeys::tickets::TICKETS_OF_ONE_SESSION;

/// A page of the browser that logged in: what it keeps to sign its requests.
pub(crate) struct Page {
    pub(super) device: SoftDevice,
    secret: SessionSecret,
    id: [u8; SESSION_ID_LEN],
    counter: u64,
}

impl Core {
    /// The page of whoever logs in with `soft`.
    pub(super) fn page(&self, soft: &SoftPasskey) -> Page {
        self.page_on(self.device_of(soft), soft)
    }

    /// The same in another browser of ella's.
    pub(super) fn page_elsewhere(&self, soft: &SoftPasskey) -> Page {
        self.page_on(self.pair(ella()).expect("paired"), soft)
    }

    pub(super) fn page_on(&self, device: SoftDevice, soft: &SoftPasskey) -> Page {
        let login = login_for(&self.begin_login(), soft, self.proof_of(&device));
        let opened = self.wait(self.access.login(&login));
        Page::of(device, opened.expect("logged in"))
    }

    /// Whether `signed` is let in, as the Gateway reads it.
    pub(super) fn admit(&self, signed: &SignedRequest) -> Result<Admitted, ApiError> {
        let read = read_signed(&signed.method, &signed.path, &signed.body);
        let read = read.expect("a request of a session");
        self.admit_as(signed, &read.request, read.call_id)
    }

    /// The same, whatever the Gateway says that it read.
    fn admit_as(
        &self,
        signed: &SignedRequest,
        request: &SessionRequest,
        call_id: Option<CallId>,
    ) -> Result<Admitted, ApiError> {
        let _runtime = self.runtime.enter();
        self.access.admit(signed, request, call_id)
    }

    /// Whose frame is let in.
    fn frame(&self, page: &Page, id: Id, ticket: &ContentTicket) -> Result<Id, ApiError> {
        let _runtime = self.runtime.enter();
        let by = self.access.admit_frame(&page.secret, id, ticket)?;
        Ok(by.member())
    }

    /// What `soft` gives to show that its member is still there.
    pub(super) fn proof_by(&self, page: &mut Page, soft: &SoftPasskey) -> SessionProof {
        let by = self.admit(&page.get(CHALLENGE)).expect("asked");
        let begun = self.wait(self.access.begin_proof(&by)).expect("begun");
        proof_for(&begun, soft)
    }

    /// The member goes on for `time`, up to its last moment, without a passkey.
    pub(super) fn go_on(&self, page: &mut Page, time: Duration) {
        let mut left = time;
        while left > Duration::ZERO {
            let step = left.min(SESSION_IDLE / 2);
            self.clocks.pass(step);
            left -= step;
            assert!(
                self.admit(&page.get(RECORD)).is_ok(),
                "{left:?} before the end"
            );
        }
    }

    pub(super) fn prove(&self, page: &mut Page, proof: &SessionProof) -> Result<(), ApiError> {
        let by = self.admit(&page.post("/api/v1/session/proof", proof));
        let proven = self.wait(self.access.prove(&by?, proof));
        proven.map(|state| {
            assert_eq!(state.member, ella());
            self.renew(page);
        })
    }

    /// The page asks for the id that its session has now, with the one it knew.
    fn renew(&self, page: &mut Page) {
        let by = self.admit(&page.get(ID)).expect("let in");
        let told = self.access.session_id(&by).expect("told");
        page.id = told.session.0.try_into().expect("an id");
        page.counter = 0;
    }
}

pub(super) fn proof_for(begun: &LoginChallenge, soft: &SoftPasskey) -> SessionProof {
    SessionProof {
        token: begun.token.clone(),
        assertion: of(soft.assert(&challenge_in(&begun.challenge))),
    }
}

pub(super) const STATE: &str = "/api/v1/session";
pub(super) const CLOCK: &str = "/api/v1/clock";
const ID: &str = "/api/v1/session/id";
const CHALLENGE: &str = "/api/v1/session/proof/challenge";
/// This one too.
const BACKUP_SECRET: &str = "/api/v1/admin/setup/backup-secret";
const REPLACE_CODE: &str = "/api/v1/admin/recovery-code/replace";
const TEST_AGAIN: &str = "/api/v1/admin/destination/again";
pub(super) const RECORD: &str = "/api/v1/external-content/017f22e2-79b0-7cc3-98c4-dc0c0c07398f";

const NO_TICKET: ContentTicket = ContentTicket::from_bytes([0; CONTENT_TICKET_LEN]);

/// The one of [`RECORD`].
fn record() -> Id {
    let id = RECORD.rsplit('/').next().and_then(|id| Id::parse(id).ok());
    id.expect("an id")
}

impl Page {
    /// That of the browser of `device`, which was answered `opened`.
    pub(super) fn of(device: SoftDevice, opened: NewSession) -> Self {
        let NewSession { secret, told } = opened;
        Self {
            device,
            secret,
            id: told.session.0.try_into().expect("an id"),
            counter: 0,
        }
    }

    /// Its next request for `route`, whatever a session may ask. A new route panics here until it has one.
    pub(super) fn asks(
        &mut self,
        route: &Route,
        proof: &SessionProof,
        step_up: &StepUp,
    ) -> SignedRequest {
        let path = route.path;
        match (route.method, route.name) {
            (Method::Get, _) if route.takes_id => self.get(&format!("{path}/{}", record())),
            (Method::Get, _) => self.get(path),
            (
                Method::Post,
                "proofChallenge"
                | "beginBackupSecret"
                | "replaceRecoveryCode"
                | "beginMemberPasskey"
                | "testDestinationAgain"
                | "beginPasskey"
                | "beginRecoverySecret",
            ) => self.next("POST", path, b""),
            (Method::Post, "logout") => self.logout(),
            (Method::Post, "stepUp") => self.post(path, step_up),
            (Method::Post, "prove") => self.post(path, proof),
            (Method::Post, "namePrivateDestination") => {
                self.post(path, &sample::destination_to_name())
            }
            (Method::Post, "removePrivateDestination") => {
                self.post(path, &sample::destination_to_remove())
            }
            (Method::Post, "setAuditSink") => self.post(path, &sample::sink_to_set()),
            (Method::Post, "removeAuditSink") => self.post(path, &sample::sink_to_remove()),
            (Method::Post, "acknowledgeClock") => self.post(path, &sample::clock_to_acknowledge()),
            (Method::Post, "markAlertsSeen") => self.post(path, &sample::seen_alerts()),
            (Method::Post, "testDestination" | "testMemberDestination") => {
                self.post(path, &sample::push_destination())
            }
            (Method::Post, "confirmDestination" | "finishEnrollment") => {
                self.post(path, &sample::typed_reference())
            }
            (
                Method::Post,
                "confirmBackupSecret" | "confirmRecoverySecret" | "confirmNewRecoverySecret",
            ) => self.post(path, &sample::retyped_groups()),
            (Method::Post, "setLanguage") => self.post(path, &sample::chosen_language()),
            (Method::Post, "addPasskey") => self.post(path, &sample::passkey_to_add()),
            (Method::Post, "removePasskey") => self.post(path, &sample::passkey_to_remove()),
            (Method::Post, "removeDevice") => self.post(path, &sample::device_to_remove()),
            (Method::Post, "changePassphrase") => self.post(path, &sample::passphrase_change()),
            (Method::Post, "beginEnrollment") => self.post(path, &sample::new_member()),
            (Method::Post, "openEnrollment") => self.post(path, &sample::made_passkey()),
            (Method::Post, "setPassphrase") => self.post(path, &sample::new_passphrase()),
            (Method::Post, "unlock") => self.post(path, &sample::unlock_request()),
            (Method::Post, "lock") => self.post(path, &LockScope::OwnData),
            (Method::Post, "triggerKillSwitch") => self.post(path, &KillSwitchScope::Everything),
            (Method::Post, "resume") => self.post(path, &sample::kill_switch_to_lift()),
            (Method::Post, "refuseAddition" | "takeOverAddition") => {
                self.post(path, &sample::addition_to_settle())
            }
            (Method::Post, name) => panic!("a request of this test for {name}"),
        }
    }

    /// `request` with the signature that goes with what it says.
    fn sign(&self, mut request: SignedRequest) -> SignedRequest {
        let hash = sha256(&request.body);
        let (method, path) = (&request.method, &request.path);
        let bytes = request_bytes(&self.id, request.counter, method, path, &hash);
        let signature = self.device.sign(&bytes).try_into().expect("64 bytes");
        request.signature = RequestSignature::from_bytes(signature);
        request
    }

    fn next(&mut self, method: &str, path: &str, body: &[u8]) -> SignedRequest {
        self.counter += 1;
        self.sign(SignedRequest {
            session: self.secret.clone(),
            counter: self.counter,
            signature: RequestSignature::from_bytes([0; REQUEST_SIGNATURE_LEN]),
            method: method.as_bytes().to_vec(),
            path: path.as_bytes().to_vec(),
            body: body.to_vec(),
        })
    }

    /// Its next request for `path`, which has no body.
    pub(crate) fn get(&mut self, path: &str) -> SignedRequest {
        let method = if [CHALLENGE, BACKUP_SECRET, REPLACE_CODE, TEST_AGAIN].contains(&path) {
            "POST"
        } else {
            "GET"
        };
        self.next(method, path, b"")
    }

    fn post<T: vilicus_proto::client::ClientType + Clone>(
        &mut self,
        path: &str,
        body: &T,
    ) -> SignedRequest
    where
        Call<T>: vilicus_proto::client::ClientType,
    {
        let call = Call {
            call_id: call(),
            body: body.clone(),
        };
        self.next("POST", path, to_json(&call).as_str().as_bytes())
    }

    pub(super) fn logout(&mut self) -> SignedRequest {
        self.post(
            "/api/v1/logout",
            &vilicus_proto::client::LogoutScope::ThisSession,
        )
    }
}

/// `request` with the other signature that is as valid: the second number taken from the order of the curve.
fn other_form(request: &SignedRequest) -> SignedRequest {
    let order = vilicus_types::sha256_hex(
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    );
    let mut signature = *request.signature.as_bytes();
    let mut borrowed = 0;
    for index in (0..32).rev() {
        let of = i16::from(order[index]) - i16::from(signature[32 + index]) - borrowed;
        borrowed = i16::from(of < 0);
        signature[32 + index] = u8::try_from(of.rem_euclid(256)).expect("a byte");
    }
    SignedRequest {
        signature: RequestSignature::from_bytes(signature),
        ..request.clone()
    }
}

pub(super) fn signed_in(label: &str) -> (Core, SoftPasskey, Page) {
    let core = Core::new(label);
    let soft = core.register(ella(), 1);
    let page = core.page(&soft);
    (core, soft, page)
}

/// AC2: the requests of a page, one after the other. Some may be missing: one that never came.
#[test]
fn a_signed_request_is_let_in_for_the_member_of_its_session() {
    let (core, _, mut page) = signed_in("requests");
    for path in [STATE, RECORD, CHALLENGE] {
        assert_eq!(core.admit(&page.get(path)).expect(path).member(), ella());
    }
    page.counter += 1000;
    assert!(core.admit(&page.get(STATE)).is_ok());
    page.counter = u64::MAX - 1;
    assert!(core.admit(&page.get(STATE)).is_ok());
}

/// AC2, AC4: anything else than what was signed is refused, leaves the counter where it is, and is recorded.
#[test]
fn a_request_that_its_device_did_not_sign_so_is_refused() {
    let (core, soft, mut page) = signed_in("requests-altered");
    let mut other = core.page_elsewhere(&soft);
    let stranger = SoftDevice::new();
    let honest = page.logout();
    let altered = |alter: &dyn Fn(&mut SignedRequest)| {
        let mut request = honest.clone();
        alter(&mut request);
        request
    };
    let mut wrongs = vec![
        (
            "no signature",
            altered(&|one| one.signature = RequestSignature::from_bytes([0; 64])),
        ),
        ("a counter", altered(&|one| one.counter += 1)),
        (
            "another path",
            altered(&|one| one.path = b"/api/v1/session/proof".to_vec()),
        ),
        ("a query", altered(&|one| one.path.push(b'?'))),
        (
            "another method",
            altered(&|one| one.method = b"PUT".to_vec()),
        ),
        ("a body", altered(&|one| one.body.push(b' '))),
        ("no body", altered(&|one| one.body.clear())),
        // Another session of the member.
        (
            "another session",
            altered(&|one| one.session = other.secret.clone()),
        ),
        ("the signature of another session", {
            let of_other = other.logout();
            altered(&|one| one.signature = of_other.signature)
        }),
    ];
    let by_stranger = Page {
        device: stranger,
        secret: page.secret.clone(),
        ..page
    };
    wrongs.push(("another key", by_stranger.sign(honest.clone())));
    for bit in (0..REQUEST_SIGNATURE_LEN * 8).step_by(37) {
        let mut signature = *honest.signature.as_bytes();
        signature[bit / 8] ^= 1 << (bit % 8);
        let signature = RequestSignature::from_bytes(signature);
        wrongs.push(("a bit", altered(&|one| one.signature = signature)));
    }
    let count = wrongs.len();
    let read = read_signed(&honest.method, &honest.path, &honest.body).expect("a request");
    let (request, call_id) = (read.request, read.call_id);
    for (what, wrong) in wrongs {
        let answer = core.admit_as(&wrong, &request, call_id);
        assert_eq!(answer.map(drop), Err(ApiError::RequestRefused), "{what}");
    }
    // What did not come from the device made nothing of it old.
    assert!(core.admit(&honest).is_ok());
    let entries = core.entries(2 + count);
    let of_requests: Vec<_> = entries
        .iter()
        .filter(|entry| entry.action.as_str() == "member.use_session")
        .collect();
    assert_eq!(of_requests.len(), count);
    for entry in of_requests {
        assert_eq!(entry.member, Some(ella()));
        assert_eq!(entry.outcome, refused("request.signature"));
    }
}

/// AC2: the Core executes what was signed, and not what the Gateway says that it was.
#[test]
fn what_the_gateway_read_is_what_was_signed_or_nothing() {
    let (core, _, mut page) = signed_in("requests-mismatch");
    let signed = page.logout();
    let read = read_signed(&signed.method, &signed.path, &signed.body).expect("one");
    let (request, call_id) = (read.request, read.call_id);
    for (request, call_id) in [
        (SessionRequest::State, None),
        (SessionRequest::State, call_id),
        (request.clone(), None),
        (request.clone(), Some(call())),
    ] {
        let answer = core.admit_as(&signed, &request, call_id);
        assert_eq!(answer.map(drop), Err(ApiError::RequestRefused));
    }
    // What is signed and is no request of a session, whatever is made of it.
    for (method, path) in [("GET", "/api/v1/instance"), ("POST", STATE), ("GET", "/")] {
        let signed = page.next(method, path, b"");
        let answer = core.admit_as(&signed, &SessionRequest::State, None);
        assert_eq!(answer.map(drop), Err(ApiError::RequestRefused), "{path}");
    }
    assert!(core.admit_as(&signed, &request, call_id).is_ok());
    let entry = core.entries(2).pop().expect("an entry");
    assert_eq!(entry.outcome, refused("request.mismatch"));
}

/// AC2: a request is good once, also with the second form of its signature, and those of a page come in order: two
/// sent at once that come the other way round lose the first, which is why a client sends one at a time.
#[test]
fn a_request_is_good_once_and_in_its_order() {
    let (core, soft, mut page) = signed_in("requests-order");
    let replayed = |request: &SignedRequest| {
        let answer = core.admit(request).map(drop);
        assert_eq!(answer, Err(ApiError::RequestReplayed));
    };
    let [first, second, third] = [(); 3].map(|()| page.get(STATE));
    assert!(core.admit(&second).is_ok());
    replayed(&first);
    replayed(&second);
    replayed(&other_form(&second));
    // Of the third one or the other form, whichever comes first.
    assert!(core.admit(&other_form(&third)).is_ok());
    replayed(&third);
    // There is no request number zero.
    let mut fresh = core.page(&soft);
    let request = fresh.get(STATE);
    replayed(&fresh.sign(SignedRequest {
        counter: 0,
        ..request
    }));
}

/// AC2: of many copies of one request at once, one is let in.
#[test]
fn one_of_many_copies_at_once_is_let_in() {
    let (core, _, mut page) = signed_in("requests-race");
    for _ in 0..20 {
        let request = page.get(STATE);
        let gate = std::sync::Barrier::new(4);
        let admitted = std::thread::scope(|scope| {
            let copies = [(); 4].map(|()| {
                scope.spawn(|| {
                    gate.wait();
                    core.admit(&request).is_ok()
                })
            });
            let admitted = copies.map(|copy| copy.join().expect("ran"));
            admitted.iter().filter(|is_let_in| **is_let_in).count()
        });
        assert_eq!(admitted, 1);
    }
}

/// AC4: with the cookie alone, each route of a session is refused, whatever is tried, and the member stays logged in.
#[test]
fn a_stolen_cookie_alone_opens_no_route() {
    let (core, _, mut page) = signed_in("requests-cookie");
    let mut tried = 0;
    for route in ROUTES.iter().filter(|route| route.needs_session) {
        let id = record();
        let path = match route.takes_id {
            true => format!("{}/{id}", route.path),
            false => route.path.to_owned(),
        };
        let thief = SoftDevice::new();
        let by_thief = Page {
            device: thief,
            secret: page.secret.clone(),
            id: [0; SESSION_ID_LEN],
            counter: 1 << 40,
        };
        let request = by_thief.sign(SignedRequest {
            session: page.secret.clone(),
            counter: 1 << 40,
            signature: RequestSignature::from_bytes([0; 64]),
            method: route.method.as_str().as_bytes().to_vec(),
            path: path.into_bytes(),
            body: Vec::new(),
        });
        let answer = core.admit_as(&request, &SessionRequest::State, None);
        assert_eq!(
            answer.map(drop),
            Err(ApiError::RequestRefused),
            "{}",
            route.path
        );
        tried += 1;
    }
    assert!(tried > 0);
    let frame = core.frame(&page, record(), &NO_TICKET);
    assert_eq!(frame, Err(ApiError::RequestRefused));
    assert!(core.admit(&page.get(STATE)).is_ok());
}

/// Whoever has a stolen cookie does not hide what the member fails at.
#[test]
fn many_refused_requests_hide_no_failure_of_the_member() {
    let (core, _, mut page) = signed_in("requests-flood");
    let mut wrong = page.get(STATE);
    wrong.counter += 1;
    for _ in 0..2 * ENTRIES_AT_ONCE {
        assert!(core.admit(&wrong).is_err());
    }
    let proof = SessionProof {
        token: ByteString(vec![0; TOKEN_LEN]),
        assertion: of(SoftPasskey::new(INSTANCE, 9).assert(&[0; CHALLENGE_LEN])),
    };
    assert_eq!(core.prove(&mut page, &proof), Err(ApiError::LoginExpired));
    let most = 1 + ENTRIES_AT_ONCE as usize + 1;
    let entries = core.entries(most);
    assert_eq!(entries.len(), most);
    // Each is written by a task of its own, in no order.
    let of_proof = entries
        .iter()
        .filter(|entry| entry.action.as_str() == "member.prove_session");
    assert_eq!(of_proof.count(), 1);
}

/// AC3: an idle session ends, and what the page asks by itself does not keep it.
#[test]
fn a_session_lasts_by_what_its_member_does() {
    let (core, _, mut page) = signed_in("requests-idle");
    core.clocks.pass(SESSION_IDLE / 2);
    assert!(core.admit(&page.get(RECORD)).is_ok());
    core.clocks.pass(SESSION_IDLE / 2 - MOMENT);
    assert!(core.admit(&page.get(STATE)).is_ok());
    assert!(core.admit(&page.get(CHALLENGE)).is_ok());
    core.clocks.pass(SESSION_IDLE / 2);
    assert!(core.admit(&page.get(CHALLENGE)).is_ok());
    core.clocks.pass(MOMENT);
    let answer = core.admit(&page.get(CHALLENGE)).map(drop);
    assert_eq!(answer, Err(ApiError::SessionEnded));
}

/// AC3: a passkey that is refused is nothing a member does, and one that is accepted is.
#[test]
fn a_session_does_not_last_by_passkeys_that_are_refused() {
    let (core, soft, mut page) = signed_in("requests-idle-refused");
    core.clocks.pass(SESSION_IDLE / 2);
    let mut wrong = core.proof_by(&mut page, &soft);
    wrong.assertion.signature.0[10] ^= 1;
    let refused = Err(ApiError::LoginRefused);
    assert_eq!(core.prove(&mut page, &wrong), refused);
    let step_up = StepUp {
        request_id: ByteString(vec![0; 16]),
        request_hash: ByteString(vec![0; SHA256_LEN]),
        assertion: wrong.assertion,
    };
    let by = core.admit(&page.post("/api/v1/step-up", &step_up));
    let by = by.expect("let in");
    let answer = core.wait(core.access.step_up(&by, &step_up, call()));
    assert_eq!(answer, Err(ApiError::StepUpUnknown));
    let asked = core.pay(&page.secret, 1).expect("asked");
    let mut step_up = confirm(&asked, &soft);
    step_up.assertion.signature.0[10] ^= 1;
    let answer = core.step_up(&page.secret, &step_up);
    assert_eq!(answer, Err(ApiError::StepUpRefused));
    core.clocks.pass(SESSION_IDLE / 2);
    let answer = core.admit(&page.get(STATE)).map(drop);
    assert_eq!(answer, Err(ApiError::SessionEnded));

    let mut page = core.page(&soft);
    core.clocks.pass(SESSION_IDLE - MOMENT);
    let good = core.proof_by(&mut page, &soft);
    assert_eq!(core.prove(&mut page, &good), Ok(()));
    core.clocks.pass(SESSION_IDLE - MOMENT);
    assert!(core.admit(&page.get(STATE)).is_ok());
    core.clocks.pass(MOMENT);
    let answer = core.admit(&page.get(STATE)).map(drop);
    assert_eq!(answer, Err(ApiError::SessionEnded));
}

/// D184: to ask for the id of the session, as a client does by itself, is nothing a member does.
#[test]
fn a_session_does_not_last_by_questions_for_its_id() {
    let (core, _, mut page) = signed_in("requests-idle-id");
    core.clocks.pass(SESSION_IDLE - MOMENT);
    assert!(core.admit(&page.get(ID)).is_ok());
    core.clocks.pass(MOMENT);
    let answer = core.admit(&page.get(ID)).map(drop);
    assert_eq!(answer, Err(ApiError::SessionEnded));
}

/// D184: two passkeys may be used while the signature of a request is looked at. Its id is then neither that of the
/// session nor the one before.
#[test]
fn a_request_for_an_id_of_long_ago_is_not_taken() {
    let (core, soft, mut page) = signed_in("requests-long-ago");
    let first = page.id;
    for _ in 0..2 {
        let proof = core.proof_by(&mut page, &soft);
        assert_eq!(core.prove(&mut page, &proof), Ok(()));
    }
    let proof = core.proof_by(&mut page, &soft);
    let by = core.admit(&page.post("/api/v1/session/proof", &proof));
    let by = by.expect("let in");
    assert!(core.wait(core.access.prove(&by, &proof)).is_ok());
    let late = Numbered {
        id: first,
        counter: u64::MAX,
        is_for_id: true,
        need: Need::Nothing,
        is_use: false,
    };
    let now = core.access.now();
    let taken = core.access.state().sessions.advance(by.handle, late, now);
    assert_eq!(taken, Err(NotTaken::Renewed));
}

/// AC2: a request that is refused for want of a proof is no use of its number, and one whose number is used is told so
/// first.
#[test]
fn a_request_refused_as_unproven_keeps_its_number() {
    let (core, soft, mut page) = signed_in("requests-unproven");
    core.go_on(&mut page, SESSION_PROOF - MOMENT);
    let used = page.get(STATE);
    assert!(core.admit(&used).is_ok());
    core.clocks.pass(MOMENT);
    let answer = core.admit(&used).map(drop);
    assert_eq!(answer, Err(ApiError::RequestReplayed));
    page.counter += 10;
    let waits = page.get(STATE);
    let answer = core.admit(&waits).map(drop);
    assert_eq!(answer, Err(ApiError::SessionUnproven));
    page.counter -= 11;
    let proof = core.proof_by(&mut page, &soft);
    assert_eq!(core.prove(&mut page, &proof), Ok(()));
}

/// D184: what was signed ahead is worth nothing once the member used a passkey, whichever it was for.
#[test]
fn a_request_signed_ahead_ends_with_the_next_passkey() {
    let (core, soft, mut page) = signed_in("requests-ahead");
    for is_step_up in [false, true] {
        let first = page.counter;
        page.counter = 1_000_000;
        let ahead = [page.get(RECORD), page.get(STATE), page.logout()];
        page.counter = first;
        if is_step_up {
            let asked = core.pay(&page.secret, 1).expect("asked");
            assert_eq!(core.step_up(&page.secret, &confirm(&asked, &soft)), Ok(()));
        } else {
            let proof = core.proof_by(&mut page, &soft);
            let by = core.admit(&page.post("/api/v1/session/proof", &proof));
            let proven = core.wait(core.access.prove(&by.expect("let in"), &proof));
            assert!(proven.is_ok());
        }
        let refused = |told| {
            for request in &ahead {
                assert_eq!(core.admit(request).map(drop), Err(told));
            }
        };
        refused(ApiError::SessionRenewed);
        core.renew(&mut page);
        refused(ApiError::SessionRenewed);
        // The page used its new id: the one before is good for nothing any more.
        assert!(core.admit(&page.get(RECORD)).is_ok());
        refused(ApiError::RequestRefused);
    }
}

/// D184: a client whose answer was lost asks for the id with the one before, in the order of its own numbers, and goes
/// on.
#[test]
fn a_lost_answer_shuts_nobody_out() {
    let (core, soft, mut page) = signed_in("requests-lost");
    let proof = core.proof_by(&mut page, &soft);
    let sent = page.post("/api/v1/session/proof", &proof);
    let by = core.admit(&sent).expect("let in");
    assert!(core.wait(core.access.prove(&by, &proof)).is_ok());
    // The browser sends it again by itself.
    let told = |request: &SignedRequest| core.admit(request).map(drop);
    assert_eq!(told(&sent), Err(ApiError::RequestReplayed));
    assert_eq!(told(&page.get(STATE)), Err(ApiError::SessionRenewed));
    let asks = page.get(ID);
    assert!(core.admit(&asks).is_ok());
    assert_eq!(told(&asks), Err(ApiError::RequestReplayed));
    // That answer was lost too, and a passkey fell due meanwhile.
    core.access.end_proofs_for_tests();
    core.renew(&mut page);
    assert_eq!(told(&page.get(STATE)), Err(ApiError::SessionUnproven));
    let proof = core.proof_by(&mut page, &soft);
    assert_eq!(core.prove(&mut page, &proof), Ok(()));
    assert!(core.admit(&page.get(STATE)).is_ok());
    // Who has not the key gets no id.
    let mut asks = page.get(ID);
    asks.signature = RequestSignature::from_bytes([1; REQUEST_SIGNATURE_LEN]);
    assert_eq!(told(&asks), Err(ApiError::RequestRefused));
    // A client that did not know the new id is no alarm. The last refusal has the last entry.
    let entries = core.entries(6);
    let of_requests = entries
        .iter()
        .filter(|entry| entry.action.as_str() == "member.use_session")
        .map(|entry| entry.outcome.clone());
    assert_eq!(
        of_requests.collect::<Vec<_>>(),
        ["request.replayed", "request.replayed", "request.signature"].map(refused)
    );
}

/// AC3: whatever its member does and proves, a session ends in the end.
#[test]
fn a_session_that_is_proven_ends_at_its_time() {
    let (core, soft, mut page) = signed_in("requests-lifetime");
    let step = SESSION_IDLE / 2;
    let mut passed = Duration::ZERO;
    while passed + step < SESSION_LIFETIME {
        core.clocks.pass(step);
        passed += step;
        let proof = core.proof_by(&mut page, &soft);
        assert_eq!(core.prove(&mut page, &proof), Ok(()));
    }
    core.clocks.pass(SESSION_LIFETIME - passed);
    let answer = core.admit(&page.get(STATE)).map(drop);
    assert_eq!(answer, Err(ApiError::SessionEnded));
}

/// AC6: after so long nothing goes on without a passkey but what asks for one, brings one or ends the session, and a
/// request that was refused for it is not good later.
#[test]
fn a_member_shows_again_that_it_is_them() {
    let (core, soft, mut page) = signed_in("requests-proof");
    core.go_on(&mut page, SESSION_PROOF - MOMENT);
    core.clocks.pass(MOMENT);
    let refused = [STATE, RECORD].map(|path| page.get(path));
    for request in &refused {
        let answer = core.admit(request).map(drop);
        assert_eq!(answer, Err(ApiError::SessionUnproven));
    }
    let given = core.frame(&page, record(), &NO_TICKET);
    assert_eq!(given, Err(ApiError::SessionUnproven));
    let proof = core.proof_by(&mut page, &soft);
    assert_eq!(core.prove(&mut page, &proof), Ok(()));
    assert!(core.admit(&page.get(STATE)).is_ok());
    for request in &refused {
        let answer = core.admit(request).map(drop);
        assert_eq!(answer, Err(ApiError::RequestRefused));
    }
    let entries = core.entries(4);
    assert_eq!(entries[1].action.as_str(), "member.prove_session");
    assert_eq!(entries[1].outcome, AuditOutcome::Done);
    // A logout needs none.
    core.go_on(&mut page, SESSION_PROOF - MOMENT);
    core.clocks.pass(MOMENT);
    assert!(core.admit(&page.get(STATE)).is_err());
    assert!(core.admit(&page.logout()).is_ok());
}

/// Story 9.8: who sits down at a session that waits for a passkey neither reads the list of the devices nor removes one.
#[test]
fn a_session_that_waits_for_a_passkey_removes_no_device() {
    let (core, _, mut page) = signed_in("requests-devices");
    let asked = sample::device_to_remove();
    let requests = |page: &mut Page| {
        [
            page.get("/api/v1/devices"),
            page.post("/api/v1/devices/remove", &asked),
        ]
    };
    for request in requests(&mut page) {
        assert!(core.admit(&request).is_ok());
    }
    core.access.end_proofs_for_tests();
    for request in requests(&mut page) {
        let answer = core.admit(&request).map(drop);
        assert_eq!(answer, Err(ApiError::SessionUnproven));
    }
}

/// AC6, AC7: a proof is of a passkey of the member, for this session, once and in time.
#[test]
fn a_proof_is_of_the_member_for_this_session_and_good_once() {
    let (core, soft, mut page) = signed_in("requests-proof-refused");
    let of_noe = core.register(noe(), 2);
    let mut other = core.page_elsewhere(&soft);
    let refused = Err(ApiError::LoginRefused);
    let proof = core.proof_by(&mut page, &of_noe);
    assert_eq!(core.prove(&mut page, &proof), refused);
    let of_other = core.proof_by(&mut other, &soft);
    assert_eq!(core.prove(&mut page, &of_other), refused);
    let of_login = proof_for(&core.begin_login(), &soft);
    assert_eq!(core.prove(&mut page, &of_login), refused);
    let mut altered = core.proof_by(&mut page, &soft);
    altered.assertion.signature.0[10] ^= 1;
    assert_eq!(core.prove(&mut page, &altered), refused);
    // Nor is a proof a login.
    let of_proof = core.proof_by(&mut page, &soft);
    let login = Login {
        token: of_proof.token,
        assertion: of_proof.assertion,
        device: core.proof_of(&page.device),
    };
    let answer = core.wait(core.access.login(&login)).map(drop);
    assert_eq!(answer, refused);

    let expired = Err(ApiError::LoginExpired);
    let good = core.proof_by(&mut page, &soft);
    assert_eq!(core.prove(&mut page, &good), Ok(()));
    assert_eq!(core.prove(&mut page, &good), expired);
    let late = core.proof_by(&mut page, &soft);
    core.clocks.pass(CEREMONY_LIFETIME);
    assert_eq!(core.prove(&mut page, &late), expired);
}

/// A member who was thrown out while they showed their passkey is told so, and not that they go on.
#[test]
fn a_session_that_ends_while_it_is_proven_is_over() {
    let (core, soft, mut page) = signed_in("requests-proof-ended");
    let proof = core.proof_by(&mut page, &soft);
    let by = core.admit(&page.post("/api/v1/session/proof", &proof));
    assert_eq!(core.access.end_sessions_of(ella()), 1);
    let answer = core.wait(core.access.prove(&by.expect("let in"), &proof));
    assert_eq!(answer.map(drop), Err(ApiError::SessionEnded));
}

/// The passkey of a step-up shows as well that the member is there, and one that is refused does not.
#[test]
fn a_step_up_proves_the_session() {
    let (core, soft, mut page) = signed_in("requests-step-up");
    core.clocks.pass(SESSION_IDLE / 2);
    assert!(core.admit(&page.get(RECORD)).is_ok());
    let [wrong, good] = [1, 2].map(|amount| core.pay(&page.secret, amount).expect("asked"));
    core.clocks.pass(CEREMONY_LIFETIME - MOMENT);
    let mut wrong = confirm(&wrong, &soft);
    wrong.assertion.signature.0[10] ^= 1;
    assert!(core.step_up(&page.secret, &wrong).is_err());
    assert_eq!(core.step_up(&page.secret, &confirm(&good, &soft)), Ok(()));
    core.renew(&mut page);
    let since = SESSION_IDLE / 2 + CEREMONY_LIFETIME - MOMENT;
    assert!(core.admit(&page.get(RECORD)).is_ok());
    core.go_on(&mut page, SESSION_PROOF - since);
    assert!(
        core.admit(&page.get(RECORD)).is_ok(),
        "the step-up proved it"
    );
}

/// AC7: neither the key of the device nor the cookie goes on with a session that is over.
#[test]
fn a_session_that_is_over_is_not_opened_again_by_its_device() {
    let (mut core, soft, mut page) = signed_in("requests-over");
    let ended = Err(ApiError::SessionEnded);
    let by = core.admit(&page.logout()).expect("let in");
    core.wait(core.access.logout(&by));
    assert_eq!(core.admit(&page.get(STATE)).map(drop), ended);
    let mut page = core.page(&soft);
    assert!(core.admit(&page.get(STATE)).is_ok());
    core.again(PATIENT);
    assert_eq!(core.admit(&page.get(STATE)).map(drop), ended);
}

/// The frame of external content: a ticket is good once, for its record, in its session, and for a time.
#[test]
fn a_ticket_is_good_once_for_its_record_and_its_session() {
    let (core, soft, mut page) = signed_in("requests-tickets");
    let other = core.page_elsewhere(&soft);
    let id = record();
    let give = |page: &mut Page| {
        let by = core.admit(&page.get(RECORD)).expect("let in");
        core.access.ticket(&by, id).expect("a ticket")
    };
    let frame = |page: &Page, id, ticket: &ContentTicket| core.frame(page, id, ticket);
    let refused = Err(ApiError::RequestRefused);
    let ticket = give(&mut page);
    assert_eq!(frame(&other, id, &ticket), refused);
    assert_eq!(frame(&page, new_id(), &ticket), refused);
    // None of that used it up.
    assert_eq!(frame(&page, id, &ticket), Ok(ella()));
    assert_eq!(frame(&page, id, &ticket), refused);

    let [in_time, late] = [(); 2].map(|()| give(&mut page));
    core.clocks.pass(CONTENT_TICKET_LIFETIME - MOMENT);
    assert_eq!(frame(&page, id, &in_time), Ok(ella()));
    core.clocks.pass(MOMENT);
    assert_eq!(frame(&page, id, &late), refused);

    // So many of one session, and those of another stay.
    let mut other = other;
    let of_other = give(&mut other);
    let tickets: Vec<_> = (0..=TICKETS_OF_ONE_SESSION)
        .map(|_| give(&mut page))
        .collect();
    assert_eq!(frame(&page, id, &tickets[0]), refused);
    assert_eq!(frame(&page, id, &tickets[1]), Ok(ella()));
    assert_eq!(frame(&other, id, &of_other), Ok(ella()));
    // A logout takes them along, and no other's.
    core.logout(&page.secret);
    assert_eq!(core.access.state().tickets.len(), 1);
    let ended = Err(ApiError::SessionEnded);
    assert_eq!(frame(&page, id, &tickets[2]), ended);
}

/// A browser asks for a frame that it had when its member goes back, or reloads: that is refused and is no entry. A
/// ticket that the session never had for the record is one.
#[test]
fn a_ticket_that_is_over_is_no_sign_of_an_attack() {
    let (core, _, mut page) = signed_in("requests-tickets-over");
    let refused = Err(ApiError::RequestRefused);
    let [used, late] = [(); 2].map(|()| {
        let by = core.admit(&page.get(RECORD)).expect("let in");
        core.access.ticket(&by, record()).expect("a ticket")
    });
    assert_eq!(core.frame(&page, record(), &used), Ok(ella()));
    assert_eq!(core.frame(&page, record(), &used), refused);
    core.clocks.pass(CONTENT_TICKET_LIFETIME);
    for ticket in [&used, &late] {
        assert_eq!(core.frame(&page, record(), ticket), refused);
    }
    assert_eq!(core.frame(&page, record(), &NO_TICKET), refused);
    let entries = core.entries(2);
    assert_eq!(entries.len(), 2, "the login, and the one that is unknown");
    assert_eq!(entries[1].outcome, super::refused("request.ticket"));
    assert_eq!(entries[1].member, Some(ella()));
}

/// Whoever made a page use its last counter, or a page that lost it, leaves no session behind that nobody can end: the
/// next login of the browser takes its place, with what waited in it.
#[test]
fn a_login_ends_the_session_that_its_device_had() {
    let (core, soft, mut page) = signed_in("requests-one-session");
    let mut elsewhere = core.page_elsewhere(&soft);
    core.pay(&page.secret, 1).expect("asked");
    page.counter = u64::MAX - 1;
    assert!(core.admit(&page.get(STATE)).is_ok());
    page.counter = 0;
    let answer = core.admit(&page.logout()).map(drop);
    assert_eq!(answer, Err(ApiError::RequestReplayed));
    let mut next = core.page(&soft);
    assert!(core.admit(&next.get(STATE)).is_ok());
    let answer = core.admit(&page.get(STATE)).map(drop);
    assert_eq!(answer, Err(ApiError::SessionEnded));
    assert_eq!(core.access.state().requests.len(), 0);
    assert!(core.admit(&elsewhere.get(STATE)).is_ok());
}

/// Every route of a session says here what it needs: a new one that only looks must be told apart.
#[test]
fn only_what_brings_or_asks_for_a_passkey_goes_on_unproven() {
    let (core, _, mut page) = signed_in("requests-terms");
    core.go_on(&mut page, SESSION_PROOF - MOMENT);
    core.clocks.pass(MOMENT);
    let assertion = of(SoftPasskey::new(INSTANCE, 9).assert(&[0; CHALLENGE_LEN]));
    let proof = SessionProof {
        token: ByteString(Vec::new()),
        assertion: assertion.clone(),
    };
    let step_up = StepUp {
        request_id: ByteString(Vec::new()),
        request_hash: ByteString(Vec::new()),
        assertion,
    };
    let mut taken = Vec::new();
    for route in ROUTES.iter().filter(|route| route.needs_session) {
        let request = page.asks(route, &proof, &step_up);
        if core.admit(&request).is_ok() {
            taken.push(route.name);
        }
    }
    let free = [
        "sessionId",
        "proofChallenge",
        "prove",
        "lock",
        "logout",
        "stepUp",
        // Story 10.9: whoever is in a hurry is asked for nothing.
        "triggerKillSwitch",
    ];
    assert_eq!(taken, free);
}
