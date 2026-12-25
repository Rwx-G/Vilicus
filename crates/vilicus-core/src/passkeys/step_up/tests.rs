//! Story 7.6, AC2, AC6: how a request and its challenge are made. What they let run is tested where they are used,
//! in [`super::super::access`].

use vilicus_proto::session::SessionSecret;
use vilicus_types::sha256_hex;

use super::*;
use crate::passkeys::device::{Bound, Device};
use crate::passkeys::sessions::Sessions;
use crate::record::tests_call::{ella, noe};

const NOW: Duration = Duration::from_secs(100);

/// An action that does nothing.
struct Nothing;

impl Wire for Nothing {
    fn to_cbor(&self) -> vilicus_proto::Cbor {
        true.to_cbor()
    }

    fn from_cbor(value: &vilicus_proto::Cbor) -> Result<Self, vilicus_proto::DecodeError> {
        bool::from_cbor(value).map(|_| Self)
    }
}

impl StepUpAction for Nothing {
    const NAME: ActionName = ActionName::from_static("test.nothing");
    type Context = ();

    fn run(self, _: Id, (): ()) -> Done<'static> {
        Box::pin(std::future::ready(Ok(())))
    }
}

fn session() -> Session {
    let mut sessions = Sessions::default();
    let bound = Bound::for_tests(Device::for_tests(ella()));
    let opened = sessions.open(&bound, Stored::for_tests(), NOW);
    let (secret, _) = opened.expect("opened");
    sessions
        .look(SessionHandle::of(&secret), NOW)
        .expect("lasts")
}

/// D124: pinned against SHA-256 computed with Python's `hashlib`, over the domain, the handle of the session and
/// the hash of the request with nothing between.
#[test]
fn the_challenge_matches_a_known_answer() {
    let secret = SessionSecret::from_bytes(core::array::from_fn(|index| index as u8));
    let handle = SessionHandle::of(&secret);
    assert_eq!(
        *Challenge::<Confirming>::of(handle.as_bytes(), b"request").as_bytes(),
        sha256_hex("0cbc6509f574504e6c844610555d21642d3540733c30629084573c72645ead61")
    );
}

/// AC2: two requests for one action are two, with a challenge each.
#[test]
fn no_two_requests_have_one_challenge() {
    let (mut requests, session) = (Requests::default(), session());
    let [first, second] = [0, 1].map(|_| {
        let made = requests.make(&session, Nothing, (), NOW);
        made.expect("made")
    });
    assert_ne!(first.id, second.id);
    assert_ne!(first.request, second.request);
    assert_ne!(first.challenge, second.challenge);
    for prompt in [first, second] {
        let derived = Challenge::<Confirming>::of(session.handle.as_bytes(), &prompt.request);
        assert_eq!(prompt.challenge, derived);
    }
}

/// What is confirmed names its member, and the session that confirms it has to be theirs, whatever its handle.
#[test]
fn a_request_is_taken_for_the_member_its_bytes_name() {
    let (mut requests, own) = (Requests::default(), session());
    let prompt = requests.make(&own, Nothing, (), NOW).expect("made");
    let mut take = |session: &Session| {
        let (hash, call) = (sha256(&prompt.request), CallId::from_bytes([0x87; 16]));
        let taken = requests.take(session, &prompt.id, &hash, call.expect("an id"), NOW);
        taken.map(drop)
    };
    let mut of_another = own;
    of_another.member = noe();
    assert_eq!(take(&of_another), Err(ApiError::StepUpUnknown.into()));
    assert_eq!(take(&own), Ok(()));
}

/// Whoever asks over and over fills no memory, and takes no other session its requests.
#[test]
fn a_session_has_so_many_requests_and_the_oldest_goes() {
    let mut requests = Requests::default();
    let [own, other] = [0, 1].map(|_| session());
    let mut make = |session: &Session| {
        let made = requests.make(session, Nothing, (), NOW);
        made.expect("made").id
    };
    let of_other = make(&other);
    let ids: Vec<RequestId> = (0..=REQUESTS_OF_ONE_SESSION).map(|_| make(&own)).collect();
    let held: Vec<RequestId> = requests.0.iter().map(|pending| pending.id).collect();
    assert!(held.contains(&of_other) && !held.contains(&ids[0]));
    assert_eq!(held.len(), REQUESTS_OF_ONE_SESSION + 1);
    // Those that are long over go with the next one.
    let later = NOW + 2 * CEREMONY_LIFETIME;
    requests.make(&own, Nothing, (), later).expect("made");
    assert_eq!(requests.0.len(), 1);
}
