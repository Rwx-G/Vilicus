//! The routes of the client API: all that is served under its prefix, in one table for the Gateway, the Core,
//! the clients and the tests.

use vilicus_types::{CallId, Id};

#[cfg(test)]
use crate::client::shape::{Shape, Shaped};
use crate::client::{
    ApiError, Call, ClientJson, ExternalLinks, InstanceState, Login, LoginChallenge, LogoutScope,
    SessionState, SetupCode, SetupState, StepUp, StepUpResult, to_json,
};
use crate::gateway::{ExternalContent, GatewayReply, GatewayRequest, NewSession, NewSetupSession};
use crate::session::SessionSecret;

/// The method of a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// It reads.
    Get,
    /// It may change something.
    Post,
}

impl Method {
    /// Its name in HTTP.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}

/// What the Core is asked for a client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ask {
    /// The request.
    pub request: GatewayRequest,
    /// The id of the call, for a request that may change something and for no other (AD-28).
    pub call_id: Option<CallId>,
}

impl Ask {
    /// One that changes nothing.
    pub const fn read(request: GatewayRequest) -> Self {
        Self {
            request,
            call_id: None,
        }
    }
}

/// One request a client can make.
#[derive(Debug)]
pub struct Route {
    /// How the clients call it.
    pub name: &'static str,
    /// Its method.
    pub method: Method,
    /// Its path, with the prefix of the version. For a route that takes an id, what comes before it.
    pub path: &'static str,
    /// Whether the path goes on with `/` and the id of what is asked for.
    pub takes_id: bool,
    /// Whether it may change anything, which is whether it takes a [`Call`](super::Call). A route of
    /// [`Method::Get`] that does, does not compile.
    pub changes_state: bool,
    /// Whether it is for who is logged in alone. The others are given no session, and so cannot use one.
    pub needs_session: bool,
    /// Whether it is of the setup of the instance: the Gateway has it on the setup listener alone, and the session it
    /// is given is that of the setup, never that of a member.
    pub of_setup: bool,
    /// Whether its answer is made of external content, and so may be large.
    pub reads_content: bool,
    /// What the Core is asked for a request with the id of its path, for a route that takes one, this body, or none,
    /// and this session, or none.
    pub ask: AskOf,
    /// What the client gets of the reply; `None` for the reply to another request.
    pub answer: fn(&GatewayReply, LinksOf<'_>) -> Option<ClientJson>,
    #[cfg(test)]
    pub(super) doc: &'static [&'static str],
    /// The shape of the call, for a route that takes one.
    #[cfg(test)]
    pub(super) call: Option<&'static Shape>,
    /// A call that a client may send, for a route that takes one.
    #[cfg(test)]
    pub(super) sample: Option<fn() -> ClientJson>,
    /// The shape of the answer.
    #[cfg(test)]
    pub(super) shape: &'static Shape,
}

/// Makes what the Core is asked, of the id of a path, a body and a session.
pub type AskOf = fn(Option<Id>, Option<&[u8]>, Option<SessionSecret>) -> Result<Ask, ApiError>;

/// The links of external HTML, which the Gateway reads: it alone has a reader of HTML (D182).
pub type LinksOf<'a> = &'a dyn Fn(&ExternalContent) -> ExternalLinks;

impl Route {
    /// Whether `path` is one of this route, and with which id.
    pub fn of(&self, path: &str) -> Option<Option<Id>> {
        if !self.takes_id {
            return (path == self.path).then_some(None);
        }
        let id = path.strip_prefix(self.path)?.strip_prefix('/')?;
        Id::parse(id).ok().map(Some)
    }
}

/// What differs between a route that `reads` and one that `changes`, each for anybody, `in_session` or `in_setup`.
macro_rules! of_route {
    (of_setup in_setup $($rest:tt)*) => {
        true
    };
    (of_setup $($rest:tt)*) => {
        false
    };
    (ask in_setup reads $request:expr) => {
        |_, body, session| match body {
            None => Ok(Ask::read(($request)(session))),
            Some(_) => Err(ApiError::BodyRefused),
        }
    };
    ($what:ident in_setup $($rest:tt)*) => {
        of_route!($what $($rest)*)
    };
    (needs_session in_session $($rest:tt)*) => {
        true
    };
    (needs_session $($rest:tt)*) => {
        false
    };
    (ask in_session reads $request:expr) => {
        |_, body, session| match (body, session) {
            (Some(_), _) => Err(ApiError::BodyRefused),
            (None, None) => Err(ApiError::SessionEnded),
            (None, Some(session)) => Ok(Ask::read(($request)(session))),
        }
    };
    (ask in_session reads_by_id $request:expr) => {
        |id, body, session| match (id, body, session) {
            (_, Some(_), _) => Err(ApiError::BodyRefused),
            // Who shows no session is told nothing of the record, not even whether there is one.
            (_, None, None) => Err(ApiError::SessionEnded),
            (None, None, Some(_)) => Err(ApiError::NotFound),
            (Some(id), None, Some(session)) => Ok(Ask::read(($request)(session, id))),
        }
    };
    (ask in_session changes $body:ty => $request:expr) => {
        |_, body, session| {
            let call = body.and_then(|body| $crate::client::from_json::<Call<$body>>(body).ok());
            let Call { call_id, body } = call.ok_or(ApiError::BodyInvalid)?;
            let session = session.ok_or(ApiError::SessionEnded)?;
            Ok(Ask {
                request: ($request)(session, body),
                call_id: Some(call_id),
            })
        }
    };
    ($what:ident in_session $($rest:tt)*) => {
        of_route!($what $($rest)*)
    };
    (changes_state reads $request:expr) => {
        false
    };
    (changes_state reads_by_id $request:expr) => {
        false
    };
    (changes_state changes $body:ty => $request:expr) => {
        true
    };
    (takes_id reads_by_id $request:expr) => {
        true
    };
    (takes_id $($other:tt)*) => {
        false
    };
    (ask reads $request:expr) => {
        |_, body, _| match body {
            None => Ok(Ask::read($request)),
            Some(_) => Err(ApiError::BodyRefused),
        }
    };
    (ask changes $body:ty => $request:expr) => {
        |_, body, _| {
            let call = body.and_then(|body| $crate::client::from_json::<Call<$body>>(body).ok());
            let Call { call_id, body } = call.ok_or(ApiError::BodyInvalid)?;
            Ok(Ask {
                request: ($request)(body),
                call_id: Some(call_id),
            })
        }
    };
    (call reads $request:expr) => {
        None
    };
    (call reads_by_id $request:expr) => {
        None
    };
    (call changes $body:ty => $request:expr) => {
        Some(&<Call<$body>>::SHAPE)
    };
    (sample reads $request:expr) => {
        None
    };
    (sample reads_by_id $request:expr) => {
        None
    };
    (sample changes $body:ty => $sample:expr) => {
        Some(|| {
            let call_id = $crate::client::sample::call_id();
            to_json::<Call<$body>>(&Call {
                call_id,
                body: $sample,
            })
        })
    };
}

/// Whether an answer is made of external content.
macro_rules! reads_content {
    (by links) => {
        true
    };
    ($($other:tt)*) => {
        false
    };
}

/// What the client gets of a reply: what it holds as it is, the links of the external HTML in it, or the `$part` of
/// it that is for a client.
macro_rules! of_reply {
    ($of:ident, $links_of:ident, $variant:ident($answer:ty)) => {
        match $of {
            GatewayReply::$variant(answer) => Some(to_json::<$answer>(answer)),
            _ => None,
        }
    };
    ($of:ident, $links_of:ident, $variant:ident($answer:ty) by links) => {
        match $of {
            GatewayReply::$variant(content) => Some(to_json::<$answer>(&$links_of(content))),
            _ => None,
        }
    };
    ($of:ident, $links_of:ident, $variant:ident($answer:ty) of $part:expr) => {
        match $of {
            GatewayReply::$variant(answer) => {
                let part: fn(&_) -> &$answer = $part;
                Some(to_json::<$answer>(part(answer)))
            }
            _ => None,
        }
    };
}

/// Declares a table. Each path is given without the prefix, which is added to all. A route `reads:` a request of
/// the Core, `reads_by_id:` one made of the id its path ends with too, or `changes:` something with a body, given as
/// its type and what makes the request of it: it is then sent as a [`Call`](super::Call). With the scope `in_session`,
/// who is not logged in is refused, and the request is made of the session too; a record is read in a session alone.
/// With `in_setup` it is of the setup of the instance, and one that reads is made of the setup session, or of none.
/// A route that changes something also has a `sample:` of its body, which the tests alone compile:
/// they make its request, and look whether it writes.
macro_rules! client_routes {
    ($(#[$attribute:meta])* $table:ident: $(
        $(#[doc = $doc:literal])*
        $name:ident {
            method: $method:ident,
            path: $path:literal,
            $(scope: $scope:ident,)?
            $(reads: $read:expr,)?
            $(reads_by_id: $read_by_id:expr,)?
            $(changes: $body:ty => $change:expr, sample: $sample:expr,)?
            answer: $reply:ident($answer:ty) $(by $by:ident)? $(of $part:expr)?,
        }
    )+) => {
        $(#[$attribute])*
        pub const $table: &[Route] = &[$(
            Route {
                name: stringify!($name),
                method: Method::$method,
                path: concat!("/api/v1/", $path),
                takes_id: of_route!(
                    takes_id $($scope)? $(reads $read)? $(reads_by_id $read_by_id)? $(changes $body => $change)?
                ),
                changes_state: of_route!(
                    changes_state $($scope)? $(reads $read)? $(reads_by_id $read_by_id)? $(changes $body => $change)?
                ),
                needs_session: of_route!(needs_session $($scope)?),
                of_setup: of_route!(of_setup $($scope)?),
                reads_content: reads_content!($(by $by)?),
                ask: of_route!(
                    ask $($scope)? $(reads $read)? $(reads_by_id $read_by_id)? $(changes $body => $change)?
                ),
                answer: |reply, _links_of| {
                    of_reply!(reply, _links_of, $reply($answer) $(by $by)? $(of $part)?)
                },
                #[cfg(test)]
                doc: &[$($doc),*],
                #[cfg(test)]
                call: of_route!(
                    call $($scope)? $(reads $read)? $(reads_by_id $read_by_id)? $(changes $body => $change)?
                ),
                #[cfg(test)]
                sample: of_route!(
                    sample $($scope)? $(reads $read)? $(reads_by_id $read_by_id)? $(changes $body => $sample)?
                ),
                #[cfg(test)]
                shape: &<$answer>::SHAPE,
            }
        ),+];

        const _: () = assert!(every_get_only_reads($table), "a GET route changes something");
    };
}

client_routes! {
    /// Every route of the client API.
    ROUTES:

    /// What anybody who reaches the instance may know of it, before a sign-in.
    instance {
        method: Get,
        path: "instance",
        reads: GatewayRequest::Instance,
        answer: Instance(InstanceState),
    }

    /// How far the setup of the instance is. It is there until the instance has its first administrator.
    setup {
        method: Get,
        path: "setup",
        scope: in_setup,
        reads: GatewayRequest::Setup,
        answer: Setup(SetupState),
    }

    /// Gives the setup code, and opens the setup for this browser alone. The session is in a cookie no script reads.
    openSetup {
        method: Post,
        path: "setup/open",
        scope: in_setup,
        changes: SetupCode => GatewayRequest::OpenSetup,
        sample: crate::client::sample::setup_code(),
        answer: SetupOpened(SetupState) of |session: &NewSetupSession| &session.state,
    }

    /// Begins a login. The server keeps nothing of it.
    loginChallenge {
        method: Post,
        path: "login/challenge",
        reads: GatewayRequest::LoginChallenge,
        answer: LoginChallenge(LoginChallenge),
    }

    /// Logs a member in. The session is in a cookie no script reads.
    login {
        method: Post,
        path: "login",
        changes: Login => GatewayRequest::Login,
        sample: crate::client::sample::login(),
        answer: LoggedIn(SessionState) of |session: &NewSession| &session.state,
    }

    /// Who is logged in. It does not make the session last longer.
    session {
        method: Get,
        path: "session",
        scope: in_session,
        reads: GatewayRequest::Session,
        answer: Session(SessionState),
    }

    /// Logs out.
    logout {
        method: Post,
        path: "logout",
        scope: in_session,
        changes: LogoutScope => |session, scope| GatewayRequest::Logout { session, scope },
        sample: LogoutScope::ThisSession,
        answer: LoggedOut(LogoutScope),
    }

    /// Confirms a request that waits for it, which the server then executes.
    stepUp {
        method: Post,
        path: "step-up",
        scope: in_session,
        changes: StepUp => |session, step_up| GatewayRequest::StepUp { session, step_up },
        sample: crate::client::sample::step_up(),
        answer: StepUp(StepUpResult),
    }

    /// Where the links of external content lead, which a client shows beside the frame of the content.
    externalLinks {
        method: Get,
        path: "external-content",
        scope: in_session,
        reads_by_id: |session, id| GatewayRequest::ExternalContent { session, id },
        answer: ExternalContent(ExternalLinks) by links,
    }
}

/// Whether each route that changes something has a method that may (Story 7.2, AC4).
const fn every_get_only_reads(routes: &[Route]) -> bool {
    let mut index = 0;
    while index < routes.len() {
        if matches!(routes[index].method, Method::Get) && routes[index].changes_state {
            return false;
        }
        index += 1;
    }
    true
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    use crate::client::sample::Nested;
    use crate::message::RequestBody;

    // The Core takes nothing that changes something yet, so the request of the second is none.
    client_routes! {
        /// A table with a route of each kind.
        SAMPLE_ROUTES:

        /// It reads.
        look {
            method: Get,
            path: "sample",
            reads: GatewayRequest::Instance,
            answer: Instance(InstanceState),
        }

        /// It changes something.
        change {
            method: Post,
            path: "sample",
            changes: Nested => |_| GatewayRequest::Instance,
            sample: Nested { flag: true },
            answer: Instance(InstanceState),
        }
    }

    const CALL: &str = r#"{"call_id":"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a","body":{"flag":true}}"#;

    #[test]
    fn a_get_that_changes_something_is_found() {
        let route = |method, changes_state| Route {
            method,
            changes_state,
            ..ROUTES[0]
        };
        assert!(every_get_only_reads(&[]));
        let sound = [
            route(Method::Get, false),
            route(Method::Post, true),
            route(Method::Post, false),
        ];
        assert!(every_get_only_reads(&sound));
        assert!(!every_get_only_reads(&[
            route(Method::Post, true),
            route(Method::Get, true)
        ]));
    }

    /// AD-28: a route that may change something takes a call and nothing else, and passes on its id; one that
    /// reads takes no body.
    #[test]
    fn a_call_id_is_asked_of_what_changes_something_and_of_nothing_else() {
        let [look, change] = SAMPLE_ROUTES else {
            panic!("two routes");
        };
        assert_eq!(
            (look.ask)(None, None, None),
            Ok(Ask::read(GatewayRequest::Instance))
        );
        for body in ["", CALL] {
            assert_eq!(
                (look.ask)(None, Some(body.as_bytes()), None),
                Err(ApiError::BodyRefused)
            );
        }
        let ask = (change.ask)(None, Some(CALL.as_bytes()), None).expect("a call");
        let id = CallId::parse("5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a").expect("a call id");
        assert_eq!(ask.call_id, Some(id));
        assert_eq!((change.ask)(None, None, None), Err(ApiError::BodyInvalid));
        for body in ["", r#"{"flag":true}"#, r#"{"body":{"flag":true}}"#] {
            let refused = (change.ask)(None, Some(body.as_bytes()), None);
            assert_eq!(refused, Err(ApiError::BodyInvalid), "{body}");
        }
    }

    /// AC1 of Story 7.6, D182: a route for who is logged in asks nothing of the Core without a session, whatever record
    /// it is for, and the others say that they need none.
    #[test]
    fn a_route_of_a_session_is_refused_without_one() {
        let mut of_session = 0;
        for route in ROUTES {
            let sample = route.sample.map(|sample| sample());
            let body = sample.as_ref().map(|call| call.as_str().as_bytes());
            let id = route.takes_id.then(crate::client::sample::id);
            let asked = (route.ask)(id, body, None);
            if route.needs_session {
                of_session += 1;
                assert_eq!(asked, Err(ApiError::SessionEnded), "{}", route.path);
            } else {
                assert!(asked.is_ok(), "{}", route.path);
            }
        }
        assert!(of_session > 0);
        assert!(
            ROUTES
                .iter()
                .all(|route| route.needs_session || !route.takes_id)
        );
    }

    /// AC4 of Story 8.2: a route of the setup leads to no ceremony of the passkeys, and asks for no member. One added to
    /// the table is refused here until it is known not to.
    #[test]
    fn no_route_of_the_setup_leads_to_a_ceremony() {
        let mut of_setup = 0;
        for route in ROUTES.iter().filter(|route| route.of_setup) {
            of_setup += 1;
            assert!(!route.needs_session, "{}", route.path);
            let sample = route.sample.map(|sample| sample());
            let body = sample.as_ref().map(|call| call.as_str().as_bytes());
            let ask = (route.ask)(None, body, None).expect("a request");
            let is_known = matches!(
                ask.request,
                GatewayRequest::Setup(_) | GatewayRequest::OpenSetup(_)
            );
            assert!(is_known, "{}", route.path);
        }
        assert!(of_setup > 0);
    }

    /// AC5 of Story 7.6 (FR-50, D117): nothing in the table is of a TOTP factor, in its names or in what it takes.
    #[test]
    fn no_route_enrols_a_totp_factor() {
        for route in ROUTES {
            let sample = route.sample.map(|sample| sample());
            let sample = sample.as_ref().map_or("", |call| call.as_str());
            for text in [route.name, route.path, sample, &route.doc.concat()] {
                let text = text.to_lowercase();
                assert!(
                    !text.contains("totp") && !text.contains("otpauth"),
                    "{text}"
                );
            }
        }
    }

    /// Whether the request of `route` writes as the route says. The Gateway sends no other to the Core.
    fn is_true_of_its_request(route: &Route) -> bool {
        let sample = route.sample.map(|sample| sample());
        let id = route.takes_id.then(crate::client::sample::id);
        let body = sample.as_ref().map(|call| call.as_str().as_bytes());
        let ask = (route.ask)(id, body, Some(crate::client::sample::session()));
        ask.expect("its own sample").request.writes() == route.changes_state
    }

    /// What a route says of itself is what its request does, and nobody takes the place of another.
    #[test]
    fn a_route_says_what_its_request_does() {
        let of_samples: Vec<bool> = SAMPLE_ROUTES.iter().map(is_true_of_its_request).collect();
        // The request of the second one reads, though the route says that it changes something.
        assert_eq!(of_samples, [true, false]);
        for route in ROUTES {
            assert!(is_true_of_its_request(route), "{}", route.path);
            let same = |other: &&Route| {
                other.name == route.name
                    || (other.path == route.path && other.method == route.method)
            };
            assert_eq!(ROUTES.iter().filter(same).count(), 1, "{}", route.path);
        }
    }
}
