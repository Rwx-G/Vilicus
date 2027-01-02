//! The routes of the client API: all that is served under its prefix, in one table for the Gateway, the Core,
//! the clients and the tests.

use vilicus_types::{CallId, Id, InstanceName};

use crate::changes::OpenedStream;
#[cfg(test)]
use crate::client::shape::{Shape, Shaped};
use crate::client::{
    AdditionToSettle, AlertList, AnotherPasskey, ApiError, AuditView, Call, Changed, CheckNumber,
    ChosenLanguage, ClientJson, ClockStatus, ClockToAcknowledge, DestinationNext,
    DestinationToName, DestinationToRemove, DeviceList, DeviceNonce, DeviceToPair, DeviceToRemove,
    ExternalLinks, InstanceState, KeptWaysIn, KillSwitchScope, KillSwitchStatus, KillSwitchToLift,
    LockScope, LoggedIn, Login, LoginChallenge, LogoutScope, MadePasskey, MemberList,
    NamedDestinations, NamedMember, NewMember, NewName, NewPasskey, NewPassphrase, PairingState,
    PasskeyCheck, PasskeyToAdd, PasskeyToRemove, PassphraseChange, PassphraseNext,
    PendingAdditions, PendingDevice, Profile, PushDestination, ReachedName, RecoveryStep,
    Reenrollment, ReenrollmentPasskey, ReenrollmentTest, RemovedDevice, RetypedGroups, SeenAlerts,
    SessionId, SessionProof, SessionState, SetupCode, SetupEnd, SetupMark, SetupState, ShownSecret,
    SinkStatus, SinkToRemove, SinkToSet, StepUp, StepUpPrompt, StepUpResult, TypedPassphrase,
    TypedReference, UnlockRequest, UnseenAlerts, to_json,
};
use crate::gateway::{
    GatewayReply, GatewayRequest, NewHostEnrollment, NewReenrollment, NewSession, NewSetupSession,
    SessionRequest, TicketedContent,
};
use crate::session::SessionSecret;
use crate::signed::SignedRequest;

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

/// What a request of a client is made into, by its route alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Asked {
    /// One that anybody makes.
    OfAnybody(GatewayRequest),
    /// One of a session, which goes to the Core with what its device signed.
    InSession(SessionRequest),
    /// One of the setup of the instance, which goes there with the session of the setup, if the browser has one.
    InSetup(SetupRequest),
    /// One of whoever brings a token that root was given at the host, which goes there with what their browser holds
    /// since.
    ByToken(TokenRequest),
    /// One that is made under the name that was chosen for the instance, which goes to the Core with that name.
    AtChosenName(NameRequest),
}

/// A request under the name that was chosen for the instance and not checked yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameRequest {
    /// What shows that a browser reached it.
    Mark,
}

/// A request of the setup of the instance. Nobody is a member yet, and no device is paired: none is signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetupRequest {
    /// How far it is.
    State,
    /// A setup code.
    Open(SetupCode),
    /// What the instance is to be called.
    ChooseName(NewName),
    /// That a browser reached it under that name.
    ConfirmName(ReachedName),
    /// What the first passkey is made for.
    BeginAdministrator,
    /// That passkey, which ends the setup.
    MakeAdministrator(MadePasskey),
}

impl SetupRequest {
    /// What the Core is asked for a browser that shows `session`, or none, which then does not have the setup.
    fn of(self, session: Option<SessionSecret>) -> Result<GatewayRequest, ApiError> {
        let of_step = |session: Option<SessionSecret>| session.ok_or(ApiError::SetupSessionEnded);
        Ok(match self {
            Self::State => GatewayRequest::Setup(session),
            Self::Open(code) => GatewayRequest::OpenSetup(code),
            Self::ChooseName(name) => GatewayRequest::ChooseName {
                session: of_step(session)?,
                name,
            },
            Self::ConfirmName(reached) => GatewayRequest::ConfirmName {
                session: of_step(session)?,
                reached,
            },
            Self::BeginAdministrator => GatewayRequest::BeginAdministrator(of_step(session)?),
            Self::MakeAdministrator(made) => GatewayRequest::MakeAdministrator {
                session: of_step(session)?,
                made,
            },
        })
    }
}

/// A request of whoever has a token that root was given at the host: an administrator or a member who has no passkey any
/// more, or somebody who is enrolled. No session and no device of theirs is there to sign it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenRequest {
    /// An admin token.
    OpenRecovery(SetupCode),
    /// What the next passkey of the administrator is made for.
    BeginRecovery,
    /// That passkey.
    Recover(MadePasskey),
    /// An enrollment token.
    OpenEnrollment(SetupCode),
    /// What the passkey of the first member is made for.
    BeginEnrollment,
    /// That passkey.
    Enroll(MadePasskey),
    /// The token of a re-enrollment.
    OpenReenrollment(SetupCode),
    /// How far it is.
    Reenrollment,
    /// The passphrase of its member.
    ProveReenrollment(TypedPassphrase),
    /// What their passkey is made for.
    BeginReenrollmentPasskey,
    /// That passkey.
    TakeReenrollmentPasskey(MadePasskey),
    /// Where they want to be alerted.
    TestReenrollmentDestination(ReenrollmentTest),
    /// What was read there.
    ConfirmReenrollmentDestination(TypedReference),
    /// What stays. It ends the re-enrollment.
    CompleteReenrollment(KeptWaysIn),
}

impl TokenRequest {
    /// What the Core is asked for a browser that shows `session`, or none, which then may not do it.
    fn of(self, session: Option<SessionSecret>) -> Result<GatewayRequest, ApiError> {
        let session = session.ok_or(ApiError::SetupSessionEnded);
        Ok(match self {
            Self::OpenRecovery(token) => GatewayRequest::OpenRecovery(token),
            Self::BeginRecovery => GatewayRequest::BeginRecovery(session?),
            Self::Recover(made) => GatewayRequest::Recover {
                session: session?,
                made,
            },
            Self::OpenEnrollment(token) => GatewayRequest::OpenHostEnrollment(token),
            Self::BeginEnrollment => GatewayRequest::BeginHostEnrollment(session?),
            Self::Enroll(made) => GatewayRequest::EnrollFromHost {
                session: session?,
                made,
            },
            Self::OpenReenrollment(token) => GatewayRequest::OpenReenrollment(token),
            Self::Reenrollment => GatewayRequest::Reenrollment(session?),
            Self::ProveReenrollment(typed) => GatewayRequest::ProveReenrollment {
                session: session?,
                typed,
            },
            Self::BeginReenrollmentPasskey => GatewayRequest::BeginReenrollmentPasskey(session?),
            Self::TakeReenrollmentPasskey(made) => GatewayRequest::TakeReenrollmentPasskey {
                session: session?,
                made,
            },
            Self::TestReenrollmentDestination(asked) => {
                GatewayRequest::TestReenrollmentDestination {
                    session: session?,
                    asked,
                }
            }
            Self::ConfirmReenrollmentDestination(typed) => {
                GatewayRequest::ConfirmReenrollmentDestination {
                    session: session?,
                    typed,
                }
            }
            Self::CompleteReenrollment(kept) => GatewayRequest::CompleteReenrollment {
                session: session?,
                kept,
            },
        })
    }
}

/// The same, with the id of the call, for a request that may change something and for no other (AD-28).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Made {
    /// What is asked.
    pub asked: Asked,
    /// The id of the call.
    pub call_id: Option<CallId>,
}

impl Made {
    /// One that changes nothing.
    pub const fn read(asked: Asked) -> Self {
        Self {
            asked,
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
    /// Whether it is for who is logged in alone, and so signed by their device. The others cannot use a session.
    pub needs_session: bool,
    /// Whether it is of the setup of the instance: the Gateway has it on the setup listener alone, and the session it
    /// is given is that of the setup, never that of a member. Once the instance has its name, it has it there instead.
    /// No device signs it.
    pub of_setup: bool,
    /// Whether it is of whoever brings a token that root was given for the admin recovery code. The Gateway has it
    /// wherever the instance is served and is not set up any more, whether such a token waits or not. No device signs it.
    pub by_token: bool,
    /// Whether it is served under the name that was chosen for the instance and not checked yet, and there alone: the
    /// setup page asks it from its own address, which is another origin.
    pub at_chosen_name: bool,
    /// What a request with the id of its path, for a route that takes one, and this body, or none, is made into.
    pub make: MadeOf,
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

/// Makes a request of the id of a path and a body.
pub type MadeOf = fn(Option<Id>, Option<&[u8]>) -> Result<Made, ApiError>;

/// The links of external HTML, which the Gateway reads: it alone has a reader of HTML (D182).
pub type LinksOf<'a> = &'a dyn Fn(&TicketedContent) -> ExternalLinks;

/// The one query there is: the page asks by itself, and not because its member did something. Such a request does not
/// make the session last (D187). It is signed with the path, so nobody on the way adds it or takes it away. A request
/// that may change something has none.
pub const BY_ITSELF: &str = "by-itself";

/// What [`read_signed`] finds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadRequest {
    /// What is asked.
    pub request: SessionRequest,
    /// The id of the call.
    pub call_id: Option<CallId>,
    /// Whether the page asks by itself ([`BY_ITSELF`]).
    pub is_by_itself: bool,
}

/// Reads a request of a session as it came: the Core does, to compare it with what the Gateway made of it. It is the
/// reading the Gateway does, by the same table, so a request it would refuse is refused here.
pub fn read_signed(method: &[u8], path: &[u8], body: &[u8]) -> Result<ReadRequest, ApiError> {
    let path = str::from_utf8(path).map_err(|_| ApiError::NotFound)?;
    let (path, query) = match path.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (path, None),
    };
    let of_path = |route: &&Route| route.method.as_str().as_bytes() == method;
    let found = ROUTES
        .iter()
        .filter(of_path)
        .find_map(|route| Some((route, route.of(path)?)));
    let (route, id) = found.ok_or(ApiError::NotFound)?;
    let is_by_itself = route.is_by_itself(query)?;
    let made = (route.make)(id, (!body.is_empty()).then_some(body))?;
    match made.asked {
        Asked::InSession(request) => Ok(ReadRequest {
            request,
            call_id: made.call_id,
            is_by_itself,
        }),
        Asked::OfAnybody(_) | Asked::InSetup(_) | Asked::ByToken(_) | Asked::AtChosenName(_) => {
            Err(ApiError::NotFound)
        }
    }
}

impl Route {
    /// Whether a request with this query is one that the page makes by itself. Any other query is refused, and each on
    /// a route that is no reading of a session.
    pub fn is_by_itself(&self, query: Option<&str>) -> Result<bool, ApiError> {
        match query {
            None => Ok(false),
            Some(BY_ITSELF) if self.needs_session && self.method == Method::Get => Ok(true),
            Some(_) => Err(ApiError::QueryRefused),
        }
    }

    /// Whether `path` is one of this route, and with which id.
    pub fn of(&self, path: &str) -> Option<Option<Id>> {
        if !self.takes_id {
            return (path == self.path).then_some(None);
        }
        let id = path.strip_prefix(self.path)?.strip_prefix('/')?;
        Id::parse(id).ok().map(Some)
    }

    /// What the Core is asked for a request with the id of its path, for a route that takes one, this body, or none,
    /// and what the device of its session signed, or nothing.
    pub fn ask(
        &self,
        id: Option<Id>,
        body: Option<&[u8]>,
        signed: Option<SignedRequest>,
    ) -> Result<Ask, ApiError> {
        // Who shows no session is told nothing of a record, not even whether there is one.
        if self.needs_session && signed.is_none() {
            return Err(ApiError::SessionEnded);
        }
        let Made { asked, call_id } = (self.make)(id, body)?;
        let request = match asked {
            Asked::OfAnybody(request) => request,
            Asked::InSession(request) => GatewayRequest::InSession {
                signed: signed.ok_or(ApiError::SessionEnded)?,
                request,
            },
            Asked::InSetup(request) => request.of(None)?,
            Asked::ByToken(request) => request.of(None)?,
            Asked::AtChosenName(_) => return Err(ApiError::NotFound),
        };
        Ok(Ask { request, call_id })
    }

    /// The same for a route of the setup or of a recovery, of a browser that shows `session` for it, or none. A route
    /// of another kind is not found.
    pub fn ask_in_setup(
        &self,
        id: Option<Id>,
        body: Option<&[u8]>,
        session: Option<SessionSecret>,
    ) -> Result<Ask, ApiError> {
        let Made { asked, call_id } = (self.make)(id, body)?;
        match asked {
            Asked::InSetup(request) => Ok(Ask {
                request: request.of(session)?,
                call_id,
            }),
            Asked::ByToken(request) => Ok(Ask {
                request: request.of(session)?,
                call_id,
            }),
            Asked::OfAnybody(_) | Asked::InSession(_) | Asked::AtChosenName(_) => {
                Err(ApiError::NotFound)
            }
        }
    }

    /// The same for a route that is served under the name chosen for the instance, of a client that asked it under
    /// `name`. A route of another kind is not found.
    pub fn ask_at_chosen_name(&self, name: &InstanceName) -> Result<Ask, ApiError> {
        match (self.make)(None, None)?.asked {
            Asked::AtChosenName(NameRequest::Mark) => {
                Ok(Ask::read(GatewayRequest::SetupMark(name.clone())))
            }
            Asked::OfAnybody(_) | Asked::InSession(_) | Asked::InSetup(_) | Asked::ByToken(_) => {
                Err(ApiError::NotFound)
            }
        }
    }
}

/// What differs between a route that `reads` and one that `changes`, each for anybody, `in_session`, `in_setup` or
/// `by_token`.
macro_rules! of_route {
    (of_setup in_setup $($rest:tt)*) => {
        true
    };
    (of_setup $($rest:tt)*) => {
        false
    };
    (by_token by_token $($rest:tt)*) => {
        true
    };
    (by_token $($rest:tt)*) => {
        false
    };
    (make by_token $($rest:tt)*) => {
        of_route!(made ByToken $($rest)*)
    };
    (at_chosen_name at_chosen_name $($rest:tt)*) => {
        true
    };
    (at_chosen_name $($rest:tt)*) => {
        false
    };
    (make at_chosen_name $($rest:tt)*) => {
        of_route!(made AtChosenName $($rest)*)
    };
    ($what:ident at_chosen_name $($rest:tt)*) => {
        of_route!($what $($rest)*)
    };
    (make in_setup $($rest:tt)*) => {
        of_route!(made InSetup $($rest)*)
    };
    ($what:ident by_token $($rest:tt)*) => {
        of_route!($what $($rest)*)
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
    (make in_session $($rest:tt)*) => {
        of_route!(made InSession $($rest)*)
    };
    (make $($rest:tt)*) => {
        of_route!(made OfAnybody $($rest)*)
    };
    (made $whose:ident reads $request:expr) => {
        |_, body| match body {
            None => Ok(Made::read(Asked::$whose($request))),
            Some(_) => Err(ApiError::BodyRefused),
        }
    };
    (made $whose:ident reads_by_id $request:expr) => {
        |id, body| match (id, body) {
            (_, Some(_)) => Err(ApiError::BodyRefused),
            (None, None) => Err(ApiError::NotFound),
            (Some(id), None) => Ok(Made::read(Asked::$whose(($request)(id)))),
        }
    };
    (made $whose:ident changes $body:ty => $request:expr) => {
        |_, body| {
            let call = body.and_then(|body| $crate::client::from_json::<Call<$body>>(body).ok());
            let Call { call_id, body } = call.ok_or(ApiError::BodyInvalid)?;
            Ok(Made {
                asked: Asked::$whose(($request)(body)),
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
/// who is not logged in is refused, and what is made is a [`SessionRequest`]; a record is read in a session alone.
/// With `in_setup` it is of the setup of the instance, and what is made is a [`SetupRequest`]. With `by_token` it
/// is of whoever brings a token from the host, and what is made is a [`TokenRequest`]. With `at_chosen_name` it reads, for
/// anybody, and what is made is a [`NameRequest`].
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
                by_token: of_route!(by_token $($scope)?),
                at_chosen_name: of_route!(at_chosen_name $($scope)?),
                make: of_route!(
                    make $($scope)? $(reads $read)? $(reads_by_id $read_by_id)? $(changes $body => $change)?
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
        reads: SetupRequest::State,
        answer: Setup(SetupState),
    }

    /// Gives the setup code, and opens the setup for this browser alone. The session is in a cookie no script reads.
    openSetup {
        method: Post,
        path: "setup/open",
        scope: in_setup,
        changes: SetupCode => SetupRequest::Open,
        sample: crate::client::sample::setup_code(),
        answer: SetupOpened(SetupState) of |session: &NewSetupSession| &session.state,
    }

    /// Says what the instance is to be called. It is called so only once a browser reached it under that name, and
    /// another one can be said until then.
    chooseName {
        method: Post,
        path: "setup/name",
        scope: in_setup,
        changes: NewName => SetupRequest::ChooseName,
        sample: crate::client::sample::new_name(),
        answer: Setup(SetupState),
    }

    /// What shows that a browser reached the instance under the name chosen for it. It is asked there, by the setup
    /// page at the address, whose browser has to take the certificate of the name for that.
    setupMark {
        method: Get,
        path: "setup/mark",
        scope: at_chosen_name,
        reads: NameRequest::Mark,
        answer: SetupMark(SetupMark),
    }

    /// Gives the instance its name, and its certificate for good. The setup page at the address ends with it.
    confirmName {
        method: Post,
        path: "setup/name/confirm",
        scope: in_setup,
        changes: ReachedName => SetupRequest::ConfirmName,
        sample: crate::client::sample::reached_name(),
        answer: Setup(SetupState),
    }

    /// Begins the registration of the first passkey, for this browser alone.
    beginAdministrator {
        method: Post,
        path: "setup/administrator/challenge",
        scope: in_setup,
        reads: SetupRequest::BeginAdministrator,
        answer: AdministratorBegun(NewPasskey),
    }

    /// Stores that passkey with the key of this browser, and ends the setup. Both are stored, or neither is, and then
    /// the setup goes on.
    makeAdministrator {
        method: Post,
        path: "setup/administrator",
        scope: in_setup,
        changes: MadePasskey => SetupRequest::MakeAdministrator,
        sample: crate::client::sample::made_passkey(),
        answer: AdministratorMade(SetupEnd),
    }

    /// Gives the admin token, which root is given for the admin recovery code, and lets this browser alone make the
    /// administrator another passkey. The recovery code itself is taken by no route.
    openRecovery {
        method: Post,
        path: "admin/recovery/open",
        scope: by_token,
        changes: SetupCode => TokenRequest::OpenRecovery,
        sample: crate::client::sample::setup_code(),
        answer: RecoveryOpened(RecoveryStep) of |_: &SessionSecret| &RecoveryStep::PasskeyNext,
    }

    /// Begins the registration of that passkey, for this browser alone.
    beginRecovery {
        method: Post,
        path: "admin/recovery/challenge",
        scope: by_token,
        reads: TokenRequest::BeginRecovery,
        answer: RecoveryBegun(NewPasskey),
    }

    /// Stores that passkey with the key of this browser, in the place of every passkey and device of the administrator,
    /// whose sessions end. All of it is done, or nothing is.
    recover {
        method: Post,
        path: "admin/recovery",
        scope: by_token,
        changes: MadePasskey => TokenRequest::Recover,
        sample: crate::client::sample::made_passkey(),
        answer: Recovered(RecoveryStep),
    }

    /// Gives the enrollment token, which root is given for the admin recovery code or for the passphrase of an adult, and
    /// lets this browser alone make the passkey of the first member, or of the one who is added. It is told whom root
    /// named. The token is looked at before anything is asked of that person.
    openHostEnrollment {
        method: Post,
        path: "enrollment/host/open",
        scope: by_token,
        changes: SetupCode => TokenRequest::OpenEnrollment,
        sample: crate::client::sample::setup_code(),
        answer: HostEnrollmentOpened(NamedMember) of |opened: &NewHostEnrollment| &opened.named,
    }

    /// Has this browser make that passkey. It can be asked again when none was made.
    beginHostEnrollment {
        method: Post,
        path: "enrollment/host/challenge",
        scope: by_token,
        reads: TokenRequest::BeginEnrollment,
        answer: EnrollmentBegun(NewPasskey),
    }

    /// Brings that passkey and the key this browser has for the new member. A session of theirs opens, which does nothing
    /// but this enrollment until it is finished. Nothing is stored yet.
    enrollFromHost {
        method: Post,
        path: "enrollment/host",
        scope: by_token,
        changes: MadePasskey => TokenRequest::Enroll,
        sample: crate::client::sample::made_passkey(),
        answer: LoggedIn(LoggedIn) of |session: &NewSession| &session.told,
    }

    /// Gives the token of a re-enrollment, which root is given for the passphrase of the member, and lets this browser alone
    /// go on with it. The passphrase is asked for here too, and nothing of theirs changes before the last step.
    openReenrollment {
        method: Post,
        path: "reenrollment/open",
        scope: by_token,
        changes: SetupCode => TokenRequest::OpenReenrollment,
        sample: crate::client::sample::setup_code(),
        answer: ReenrollmentOpened(Reenrollment) of |opened: &NewReenrollment| &opened.state,
    }

    /// How far the re-enrollment of this browser is.
    reenrollment {
        method: Get,
        path: "reenrollment",
        scope: by_token,
        reads: TokenRequest::Reenrollment,
        answer: Reenrollment(Reenrollment),
    }

    /// Shows with the passphrase of the member that they are there. A few wrong ones end the re-enrollment.
    proveReenrollment {
        method: Post,
        path: "reenrollment/passphrase",
        scope: by_token,
        changes: TypedPassphrase => TokenRequest::ProveReenrollment,
        sample: crate::client::sample::typed_passphrase(),
        answer: Reenrollment(Reenrollment),
    }

    /// Begins the passkey of the re-enrollment. It can be asked again until all is done, and the one before is over.
    beginReenrollmentPasskey {
        method: Post,
        path: "reenrollment/challenge",
        scope: by_token,
        reads: TokenRequest::BeginReenrollmentPasskey,
        answer: ReenrollmentPasskey(ReenrollmentPasskey),
    }

    /// Brings that passkey and the key this browser has for the member. Nothing is stored yet.
    takeReenrollmentPasskey {
        method: Post,
        path: "reenrollment/passkey",
        scope: by_token,
        changes: MadePasskey => TokenRequest::TakeReenrollmentPasskey,
        sample: crate::client::sample::made_passkey(),
        answer: Reenrollment(Reenrollment),
    }

    /// Has a test sent to where the member is alerted, or to where they want to be.
    testReenrollmentDestination {
        method: Post,
        path: "reenrollment/destination/test",
        scope: by_token,
        changes: ReenrollmentTest => TokenRequest::TestReenrollmentDestination,
        sample: crate::client::sample::reenrollment_test(),
        answer: Reenrollment(Reenrollment),
    }

    /// Types what the test showed there.
    confirmReenrollmentDestination {
        method: Post,
        path: "reenrollment/destination",
        scope: by_token,
        changes: TypedReference => TokenRequest::ConfirmReenrollmentDestination,
        sample: crate::client::sample::typed_reference(),
        answer: Reenrollment(Reenrollment),
    }

    /// Ends the re-enrollment: the passkey and this browser are stored, every other passkey and device goes but for those
    /// that are named here, and every session of the member ends. All of it is done, or nothing is.
    completeReenrollment {
        method: Post,
        path: "reenrollment/complete",
        scope: by_token,
        changes: KeptWaysIn => TokenRequest::CompleteReenrollment,
        sample: crate::client::sample::kept_ways_in(),
        answer: Reenrollment(Reenrollment),
    }

    /// Brings the key of a browser that is to be paired, with the pairing code that root was given at the host. The
    /// same code and key again are answered as before. Any other code is refused in the same words.
    openPairing {
        method: Post,
        path: "pairing/open",
        changes: DeviceToPair => GatewayRequest::OpenPairing,
        sample: crate::client::sample::device_to_pair(),
        answer: PairingOpened(PendingDevice),
    }

    /// Whether the number of that browser was typed at the host, by the id it was given.
    pairing {
        method: Get,
        path: "pairing",
        reads_by_id: GatewayRequest::Pairing,
        answer: Pairing(PairingState),
    }

    /// Begins a login. The server keeps nothing of it.
    loginChallenge {
        method: Post,
        path: "login/challenge",
        reads: GatewayRequest::LoginChallenge,
        answer: LoginChallenge(LoginChallenge),
    }

    /// Gives a paired device, by its id, what it signs to log its member in.
    deviceNonce {
        method: Get,
        path: "login/device",
        reads_by_id: GatewayRequest::DeviceNonce,
        answer: DeviceNonce(DeviceNonce),
    }

    /// Logs a member in, on a device that is paired with them. The session is in a cookie no script reads.
    login {
        method: Post,
        path: "login",
        changes: Login => GatewayRequest::Login,
        sample: crate::client::sample::login(),
        answer: LoggedIn(LoggedIn) of |session: &NewSession| &session.told,
    }

    /// Begins the check of the passkey of the administrator, which opens no session. The server keeps nothing of it.
    checkChallenge {
        method: Post,
        path: "check/challenge",
        reads: GatewayRequest::CheckChallenge,
        answer: CheckChallenge(LoginChallenge),
    }

    /// Gives the number that the command at the host asks for, to whoever has that passkey. To anybody else it says the
    /// same whether the command runs or not.
    checkPasskey {
        method: Post,
        path: "check",
        changes: PasskeyCheck => GatewayRequest::CheckPasskey,
        sample: crate::client::sample::passkey_check(),
        answer: PasskeyChecked(CheckNumber),
    }

    /// Who is logged in. It does not make the session last longer.
    session {
        method: Get,
        path: "session",
        scope: in_session,
        reads: SessionRequest::State,
        answer: Session(SessionState),
    }

    /// The id that the device signs in each request of the session. It is another after each passkey the member uses in
    /// it, and the one before is good for this question alone, until the new one is used.
    sessionId {
        method: Get,
        path: "session/id",
        scope: in_session,
        reads: SessionRequest::SessionId,
        answer: SessionId(SessionId),
    }

    /// Opens the stream of the changes that the member may read, as server-sent events: the data of each is one
    /// answer. It is the one stream of the session, and does not make the session last longer.
    changes {
        method: Get,
        path: "changes",
        scope: in_session,
        reads: SessionRequest::Changes,
        answer: StreamOpened(Changed) of |opened: &OpenedStream| &opened.first,
    }

    /// Begins the proof that the member of the session is still there. The server keeps nothing of it.
    proofChallenge {
        method: Post,
        path: "session/proof/challenge",
        scope: in_session,
        reads: SessionRequest::ProofChallenge,
        answer: ProofChallenge(LoginChallenge),
    }

    /// Proves it, and the session goes on.
    prove {
        method: Post,
        path: "session/proof",
        scope: in_session,
        changes: SessionProof => SessionRequest::Prove,
        sample: crate::client::sample::session_proof(),
        answer: Proven(SessionState),
    }

    /// Has a test notification sent to where whoever is logged in wants to be alerted. It is asked for again as often as
    /// it takes, and nothing is kept before its reference came back.
    testDestination {
        method: Post,
        path: "destination",
        scope: in_session,
        changes: PushDestination => SessionRequest::TestDestination,
        sample: crate::client::sample::push_destination(),
        answer: DestinationTaken(DestinationNext),
    }

    /// Has one sent to where the administrator is alerted already, once they came back and have to say whether that is
    /// still theirs. Nothing is confirmed first, since nothing would change.
    testDestinationAgain {
        method: Post,
        path: "admin/destination/again",
        scope: in_session,
        reads: SessionRequest::TestDestinationAgain,
        answer: DestinationTaken(DestinationNext),
    }

    /// Shows that the test notification arrived: from then on they are alerted there, and nowhere else.
    confirmDestination {
        method: Post,
        path: "destination/confirm",
        scope: in_session,
        changes: TypedReference => SessionRequest::ConfirmDestination,
        sample: crate::client::sample::typed_reference(),
        answer: DestinationKept(SessionState),
    }

    /// Makes the secret that opens the backups, for the administrator, once the setup waits for it. One that was shown
    /// before and not confirmed is over.
    beginBackupSecret {
        method: Post,
        path: "admin/setup/backup-secret",
        scope: in_session,
        reads: SessionRequest::BeginBackupSecret,
        answer: SecretShown(ShownSecret),
    }

    /// Shows that it was written down. Only then backups are made for it.
    confirmBackupSecret {
        method: Post,
        path: "admin/setup/backup-secret/confirm",
        scope: in_session,
        changes: RetypedGroups => SessionRequest::ConfirmBackupSecret,
        sample: crate::client::sample::retyped_groups(),
        answer: BackupSecretKept(SessionState),
    }

    /// Asks to have the admin recovery code replaced, which was lost or read by somebody else. Nothing changes before
    /// the administrator confirmed it, and the code there is works until the server has made the next one.
    replaceRecoveryCode {
        method: Post,
        path: "admin/recovery-code/replace",
        scope: in_session,
        reads: SessionRequest::ReplaceRecoveryCode,
        answer: ToConfirm(StepUpPrompt),
    }

    /// Asks to enroll the first member, for the administrator, once the setup waits for it. Nothing begins before they
    /// confirmed whose name it is. One that was begun before and not finished is over then, and leaves nothing.
    beginEnrollment {
        method: Post,
        path: "enrollment",
        scope: in_session,
        changes: NewMember => SessionRequest::BeginEnrollment,
        sample: crate::client::sample::new_member(),
        answer: ToConfirm(StepUpPrompt),
    }

    /// Has this browser make the passkey of the member whose enrollment the administrator confirmed in this session. It
    /// can be asked again when none was made.
    beginMemberPasskey {
        method: Post,
        path: "enrollment/passkey/begin",
        scope: in_session,
        reads: SessionRequest::BeginMemberPasskey,
        answer: EnrollmentBegun(NewPasskey),
    }

    /// Brings the passkey of the new member and the key this browser has for them. The session of the administrator ends,
    /// and one of the new member opens, which does nothing but this enrollment until it is finished. Nothing is stored yet.
    openEnrollment {
        method: Post,
        path: "enrollment/passkey",
        scope: in_session,
        changes: MadePasskey => SessionRequest::OpenEnrollment,
        sample: crate::client::sample::made_passkey(),
        answer: LoggedIn(LoggedIn) of |session: &NewSession| &session.told,
    }

    /// Chooses the passphrase of the new member.
    setPassphrase {
        method: Post,
        path: "enrollment/passphrase",
        scope: in_session,
        changes: NewPassphrase => SessionRequest::SetPassphrase,
        sample: crate::client::sample::new_passphrase(),
        answer: Enrolling(SessionState),
    }

    /// Makes the recovery secret of the new member. One that was shown before and not confirmed is over.
    beginRecoverySecret {
        method: Post,
        path: "enrollment/recovery-secret",
        scope: in_session,
        reads: SessionRequest::BeginRecoverySecret,
        answer: SecretShown(ShownSecret),
    }

    /// Shows that it was written down.
    confirmRecoverySecret {
        method: Post,
        path: "enrollment/recovery-secret/confirm",
        scope: in_session,
        changes: RetypedGroups => SessionRequest::ConfirmRecoverySecret,
        sample: crate::client::sample::retyped_groups(),
        answer: Enrolling(SessionState),
    }

    /// Has a test notification sent to where the new member wants to be alerted.
    testMemberDestination {
        method: Post,
        path: "enrollment/destination",
        scope: in_session,
        changes: PushDestination => SessionRequest::TestMemberDestination,
        sample: crate::client::sample::push_destination(),
        answer: DestinationTaken(DestinationNext),
    }

    /// Shows that it arrived, which finishes the enrollment: the member is stored whole, signed in and unlocked.
    finishEnrollment {
        method: Post,
        path: "enrollment/finish",
        scope: in_session,
        changes: TypedReference => SessionRequest::FinishEnrollment,
        sample: crate::client::sample::typed_reference(),
        answer: Enrolling(SessionState),
    }

    /// Unlocks the data of the member with their passphrase, or has it stay unlocked until another time.
    unlock {
        method: Post,
        path: "unlock",
        scope: in_session,
        changes: UnlockRequest => SessionRequest::Unlock,
        sample: crate::client::sample::unlock_request(),
        answer: Unlocked(SessionState),
    }

    /// Locks it at once, wherever it was unlocked.
    lock {
        method: Post,
        path: "lock",
        scope: in_session,
        changes: LockScope => SessionRequest::Lock,
        sample: LockScope::OwnData,
        answer: Locked(LockScope),
    }

    /// What somebody sees of their own account: their passkeys, their devices and where they are alerted.
    profile {
        method: Get,
        path: "profile",
        scope: in_session,
        reads: SessionRequest::Profile,
        answer: Profile(Profile),
    }

    /// Changes the language of the member, on every device of theirs. Nothing is confirmed for it.
    setLanguage {
        method: Post,
        path: "profile/language",
        scope: in_session,
        changes: ChosenLanguage => SessionRequest::SetLanguage,
        sample: crate::client::sample::chosen_language(),
        answer: Session(SessionState),
    }

    /// Begins another passkey for whoever is logged in.
    beginPasskey {
        method: Post,
        path: "profile/passkeys/begin",
        scope: in_session,
        reads: SessionRequest::BeginPasskey,
        answer: PasskeyBegun(AnotherPasskey),
    }

    /// Brings it. It is theirs once they confirmed it with one that they have.
    addPasskey {
        method: Post,
        path: "profile/passkeys/add",
        scope: in_session,
        changes: PasskeyToAdd => SessionRequest::AddPasskey,
        sample: crate::client::sample::passkey_to_add(),
        answer: ToConfirm(StepUpPrompt),
    }

    /// Asks to remove a passkey. The last one is not removed.
    removePasskey {
        method: Post,
        path: "profile/passkeys/remove",
        scope: in_session,
        changes: PasskeyToRemove => SessionRequest::RemovePasskey,
        sample: crate::client::sample::passkey_to_remove(),
        answer: ToConfirm(StepUpPrompt),
    }

    /// Asks for another passphrase in the place of the one there is, of a member whose data is unlocked.
    changePassphrase {
        method: Post,
        path: "profile/passphrase",
        scope: in_session,
        changes: PassphraseChange => SessionRequest::ChangePassphrase,
        sample: crate::client::sample::passphrase_change(),
        answer: PassphraseTaken(PassphraseNext),
    }

    /// Shows that the next recovery secret was written down, where the keys of the member change too.
    confirmNewRecoverySecret {
        method: Post,
        path: "profile/passphrase/recovery-secret",
        scope: in_session,
        changes: RetypedGroups => SessionRequest::ConfirmNewRecoverySecret,
        sample: crate::client::sample::retyped_groups(),
        answer: ToConfirm(StepUpPrompt),
    }

    /// Logs out.
    logout {
        method: Post,
        path: "logout",
        scope: in_session,
        changes: LogoutScope => SessionRequest::Logout,
        sample: LogoutScope::ThisSession,
        answer: LoggedOut(LogoutScope),
    }

    /// Confirms a request that waits for it, which the server then executes.
    stepUp {
        method: Post,
        path: "step-up",
        scope: in_session,
        changes: StepUp => SessionRequest::StepUp,
        sample: crate::client::sample::step_up(),
        answer: StepUp(StepUpResult),
    }

    /// The private destinations, for the instance admin.
    privateDestinations {
        method: Get,
        path: "private-destinations",
        scope: in_session,
        reads: SessionRequest::PrivateDestinations,
        answer: PrivateDestinations(NamedDestinations),
    }

    /// Asks to name a private destination, in the place of the one of that host and port. Nothing is changed before
    /// the instance admin confirmed it.
    namePrivateDestination {
        method: Post,
        path: "private-destinations/name",
        scope: in_session,
        changes: DestinationToName => SessionRequest::NameDestination,
        sample: crate::client::sample::destination_to_name(),
        answer: ToConfirm(StepUpPrompt),
    }

    /// Asks to take a private destination back. Nothing is changed before the instance admin confirmed it.
    removePrivateDestination {
        method: Post,
        path: "private-destinations/remove",
        scope: in_session,
        changes: DestinationToRemove => SessionRequest::RemoveDestination,
        sample: crate::client::sample::destination_to_remove(),
        answer: ToConfirm(StepUpPrompt),
    }

    /// The adults who were added and wait, for the adults of the household and for who waits.
    pendingAdditions {
        method: Get,
        path: "additions",
        scope: in_session,
        reads: SessionRequest::PendingAdditions,
        answer: PendingAdditions(PendingAdditions),
    }

    /// Asks to refuse an adult who was added. Nothing is changed before the adult who asks confirmed it.
    refuseAddition {
        method: Post,
        path: "additions/refuse",
        scope: in_session,
        changes: AdditionToSettle => SessionRequest::RefuseAddition,
        sample: crate::client::sample::addition_to_settle(),
        answer: ToConfirm(StepUpPrompt),
    }

    /// Asks to take over an addition whose adult is suspended. Nothing is changed before the adult who asks confirmed it.
    takeOverAddition {
        method: Post,
        path: "additions/take-over",
        scope: in_session,
        changes: AdditionToSettle => SessionRequest::TakeOverAddition,
        sample: crate::client::sample::addition_to_settle(),
        answer: ToConfirm(StepUpPrompt),
    }

    /// The members, for the instance admin.
    members {
        method: Get,
        path: "members",
        scope: in_session,
        reads: SessionRequest::Members,
        answer: Members(MemberList),
    }

    /// The browsers and other devices that are paired with the member who asks.
    devices {
        method: Get,
        path: "devices",
        scope: in_session,
        reads: SessionRequest::Devices,
        answer: Devices(DeviceList),
    }

    /// Removes one of them, with its sessions. It is done at once: it takes access away alone.
    removeDevice {
        method: Post,
        path: "devices/remove",
        scope: in_session,
        changes: DeviceToRemove => SessionRequest::RemoveDevice,
        sample: crate::client::sample::device_to_remove(),
        answer: DeviceRemoved(RemovedDevice),
    }

    /// The remote audit sink, for the instance admin.
    auditSink {
        method: Get,
        path: "audit-sink",
        scope: in_session,
        reads: SessionRequest::AuditSink,
        answer: AuditSink(SinkStatus),
    }

    /// Asks to set the remote audit sink, in the place of the one there is. Nothing is changed before the instance
    /// admin confirmed it.
    setAuditSink {
        method: Post,
        path: "audit-sink/set",
        scope: in_session,
        changes: SinkToSet => SessionRequest::SetAuditSink,
        sample: crate::client::sample::sink_to_set(),
        answer: ToConfirm(StepUpPrompt),
    }

    /// Asks to remove the remote audit sink. Nothing is changed before the instance admin confirmed it.
    removeAuditSink {
        method: Post,
        path: "audit-sink/remove",
        scope: in_session,
        changes: SinkToRemove => SessionRequest::RemoveAuditSink,
        sample: crate::client::sample::sink_to_remove(),
        answer: ToConfirm(StepUpPrompt),
    }

    /// The last entries of the audit log that the member may read, and what says how the whole log stands.
    auditLog {
        method: Get,
        path: "audit-log",
        scope: in_session,
        reads: SessionRequest::AuditLog(None),
        answer: AuditLog(AuditView),
    }

    /// Those before, for the `before` of a page that this member was given.
    auditLogBefore {
        method: Get,
        path: "audit-log/before",
        scope: in_session,
        reads_by_id: |before| SessionRequest::AuditLog(Some(before)),
        answer: AuditLog(AuditView),
    }

    /// Whether the server trusts its clock, or an adult has to look at it.
    clock {
        method: Get,
        path: "clock",
        scope: in_session,
        reads: SessionRequest::Clock,
        answer: Clock(ClockStatus),
    }

    /// Asks to acknowledge that the clock jumped. Nothing is changed before the adult confirmed it.
    acknowledgeClock {
        method: Post,
        path: "clock/acknowledge",
        scope: in_session,
        changes: ClockToAcknowledge => SessionRequest::AcknowledgeClock,
        sample: crate::client::sample::clock_to_acknowledge(),
        answer: ToConfirm(StepUpPrompt),
    }

    /// The alerts for the account of the session.
    alerts {
        method: Get,
        path: "alerts",
        scope: in_session,
        reads: SessionRequest::Alerts,
        answer: Alerts(AlertList),
    }

    /// How many of them it did not mark as seen.
    unseenAlerts {
        method: Get,
        path: "alerts/unseen",
        scope: in_session,
        reads: SessionRequest::UnseenAlerts,
        answer: UnseenAlerts(UnseenAlerts),
    }

    /// Marks alerts as seen, for this account alone. It acknowledges nothing of what they are about.
    markAlertsSeen {
        method: Post,
        path: "alerts/seen",
        scope: in_session,
        changes: SeenAlerts => SessionRequest::MarkAlertsSeen,
        sample: crate::client::sample::seen_alerts(),
        answer: Alerts(AlertList),
    }

    /// Whether the kill switch holds.
    killSwitch {
        method: Get,
        path: "kill-switch",
        scope: in_session,
        reads: SessionRequest::KillSwitch,
        answer: KillSwitch(KillSwitchStatus),
    }

    /// Triggers the kill switch, at once and without a confirmation by the server.
    triggerKillSwitch {
        method: Post,
        path: "kill-switch/trigger",
        scope: in_session,
        changes: KillSwitchScope => SessionRequest::TriggerKillSwitch,
        sample: KillSwitchScope::Everything,
        answer: KillSwitchTriggered(KillSwitchScope),
    }

    /// Asks to resume after the kill switch. Nothing is changed before the adult confirmed it.
    resume {
        method: Post,
        path: "kill-switch/resume",
        scope: in_session,
        changes: KillSwitchToLift => SessionRequest::Resume,
        sample: crate::client::sample::kill_switch_to_lift(),
        answer: ToConfirm(StepUpPrompt),
    }

    /// Where the links of external content lead, which a client shows beside the frame of the content, and what the
    /// frame is asked for with.
    externalLinks {
        method: Get,
        path: "external-content",
        scope: in_session,
        reads_by_id: SessionRequest::ExternalContent,
        answer: TicketedContent(ExternalLinks) by links,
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

    use crate::admin::AdminRequest;
    use crate::client::sample::Nested;
    use crate::exposure::{Exposure, ListenEnd, OverlayAddress};
    use crate::message::RequestBody;
    use crate::{Cbor, Wire};
    use vilicus_types::InterfaceName;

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
            look.ask(None, None, None),
            Ok(Ask::read(GatewayRequest::Instance))
        );
        for body in ["", CALL] {
            assert_eq!(
                look.ask(None, Some(body.as_bytes()), None),
                Err(ApiError::BodyRefused)
            );
        }
        let ask = change
            .ask(None, Some(CALL.as_bytes()), None)
            .expect("a call");
        let id = CallId::parse("5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a").expect("a call id");
        assert_eq!(ask.call_id, Some(id));
        assert_eq!(change.ask(None, None, None), Err(ApiError::BodyInvalid));
        for body in ["", r#"{"flag":true}"#, r#"{"body":{"flag":true}}"#] {
            let refused = change.ask(None, Some(body.as_bytes()), None);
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
            let asked = route.ask(id, body, None);
            if route.needs_session {
                of_session += 1;
                assert_eq!(asked, Err(ApiError::SessionEnded), "{}", route.path);
            } else {
                let without = match asked {
                    Err(ApiError::SetupSessionEnded) => route.of_setup || route.by_token,
                    Err(ApiError::NotFound) => route.at_chosen_name,
                    asked => asked.is_ok(),
                };
                assert!(without, "{}", route.path);
            }
        }
        assert!(of_session > 0);
    }

    /// AC4 of Story 10.13 (D102): no client has anything that installs a plugin. Those of Vilicus are in its package.
    #[test]
    fn no_route_is_of_plugins() {
        for route in ROUTES {
            for text in [route.name, route.path] {
                let text = text.to_ascii_lowercase();
                assert!(
                    !text.contains("plugin") && !text.contains("install"),
                    "{text}"
                );
            }
        }
    }

    /// What a client sends for `route`, by its form alone.
    fn sent(route: &Route) -> (String, Vec<u8>) {
        let id = route
            .takes_id
            .then(|| format!("/{}", crate::client::sample::id()));
        let body = route
            .sample
            .map(|sample| sample().as_str().as_bytes().to_vec());
        let path = format!("{}{}", route.path, id.unwrap_or_default());
        (path, body.unwrap_or_default())
    }

    /// AC2 of Story 7.7: what came is read as the Gateway reads it, for each route of a session, and for no other.
    #[test]
    fn a_signed_request_is_read_as_its_route_makes_it() {
        for route in ROUTES {
            let (path, body) = sent(route);
            let method = route.method.as_str().as_bytes();
            let read = read_signed(method, path.as_bytes(), &body);
            let made = (route.make)(
                route.of(&path).expect("its path"),
                Some(&*body).filter(|body| !body.is_empty()),
            );
            match made.expect("its own sample") {
                Made {
                    asked: Asked::InSession(request),
                    call_id,
                } => {
                    assert!(route.needs_session, "{}", route.path);
                    let read_as = |is_by_itself| ReadRequest {
                        request: request.clone(),
                        call_id,
                        is_by_itself,
                    };
                    assert_eq!(read, Ok(read_as(false)));
                    // Nothing that changes something passes for what a page asks by itself.
                    let marked = format!("{path}?{BY_ITSELF}");
                    let expected = match route.method {
                        Method::Post => Err(ApiError::QueryRefused),
                        Method::Get => {
                            assert!(!route.changes_state, "{}", route.path);
                            Ok(read_as(true))
                        }
                    };
                    assert_eq!(read_signed(method, marked.as_bytes(), &body), expected);
                }
                Made {
                    asked:
                        Asked::OfAnybody(_)
                        | Asked::InSetup(_)
                        | Asked::ByToken(_)
                        | Asked::AtChosenName(_),
                    ..
                } => {
                    assert!(!route.needs_session, "{}", route.path);
                    assert_eq!(read, Err(ApiError::NotFound));
                    let marked = route.is_by_itself(Some(BY_ITSELF));
                    assert_eq!(marked, Err(ApiError::QueryRefused), "{}", route.path);
                }
            }
            for (method, path) in [
                (&b"PUT"[..], path.clone()),
                (method, format!("{path}/")),
                (method, path.replacen("/api", "/API", 1)),
            ] {
                let refused = read_signed(method, path.as_bytes(), &body);
                assert_eq!(refused, Err(ApiError::NotFound), "{path}");
            }
            for query in [
                "",
                "by-itself=",
                "by-itself&a",
                "by-itself?",
                "By-itself",
                "a",
            ] {
                let path = format!("{path}?{query}");
                let refused = read_signed(method, path.as_bytes(), &body);
                assert_eq!(refused, Err(ApiError::QueryRefused), "{path}");
            }
            assert_eq!(read_signed(method, b"\xff", &body), Err(ApiError::NotFound));
        }
    }

    /// AC4 of Story 8.2, AC9 of Story 8.4: a route of the setup leads to no other ceremony than that of the first
    /// passkey, and without the session of the setup to none. One added to the table is refused here until it is known.
    #[test]
    fn a_route_of_the_setup_leads_to_no_ceremony_but_the_first() {
        let (mut of_setup, mut of_ceremony) = (0, Vec::new());
        for route in ROUTES.iter().filter(|route| route.of_setup) {
            of_setup += 1;
            assert!(!route.needs_session, "{}", route.path);
            let sample = route.sample.map(|sample| sample());
            let body = sample.as_ref().map(|call| call.as_str().as_bytes());
            let session = Some(crate::client::sample::session());
            let ask = route.ask_in_setup(None, body, session).expect("a request");
            let is_known = matches!(
                ask.request,
                GatewayRequest::Setup(_)
                    | GatewayRequest::OpenSetup(_)
                    | GatewayRequest::ChooseName { .. }
                    | GatewayRequest::ConfirmName { .. }
            );
            let is_ceremony = matches!(
                ask.request,
                GatewayRequest::BeginAdministrator(_) | GatewayRequest::MakeAdministrator { .. }
            );
            assert!(is_known || is_ceremony, "{}", route.path);
            if is_ceremony {
                of_ceremony.push(route.name);
                let without = route.ask_in_setup(None, body, None);
                assert_eq!(without, Err(ApiError::SetupSessionEnded), "{}", route.path);
            }
        }
        assert_eq!(of_ceremony, ["beginAdministrator", "makeAdministrator"]);
        assert!(of_setup > 0);
    }

    /// Story 8.5, AC3; Story 9.2, AC2: a route by a token takes one, and without what a browser holds since it brought
    /// it the others do nothing.
    #[test]
    fn a_route_by_a_token_takes_what_its_browser_holds() {
        let by_token = ROUTES.iter().filter(|route| route.by_token);
        let mut without_it = Vec::new();
        for route in by_token {
            let sample = route.sample.map(|sample| sample());
            let body = sample.as_ref().map(|call| call.as_str().as_bytes());
            let session = crate::client::sample::session();
            let asked = |session| route.ask_in_setup(None, body, session);
            assert!(asked(Some(session)).is_ok(), "{}", route.path);
            without_it.push((route.name, asked(None).map(|ask| ask.request)));
        }
        let refused = Err(ApiError::SetupSessionEnded);
        let code = crate::client::sample::setup_code();
        let expected = [
            (
                "openRecovery",
                Ok(GatewayRequest::OpenRecovery(code.clone())),
            ),
            ("beginRecovery", refused.clone()),
            ("recover", refused.clone()),
            (
                "openHostEnrollment",
                Ok(GatewayRequest::OpenHostEnrollment(code.clone())),
            ),
            ("beginHostEnrollment", refused.clone()),
            ("enrollFromHost", refused.clone()),
            (
                "openReenrollment",
                Ok(GatewayRequest::OpenReenrollment(code)),
            ),
            ("reenrollment", refused.clone()),
            ("proveReenrollment", refused.clone()),
            ("beginReenrollmentPasskey", refused.clone()),
            ("takeReenrollmentPasskey", refused.clone()),
            ("testReenrollmentDestination", refused.clone()),
            ("confirmReenrollmentDestination", refused.clone()),
            ("completeReenrollment", refused),
        ];
        assert_eq!(without_it, expected);
    }

    /// Which routes are of each kind. Those of a session are signed by its device ([`GatewayRequest::InSession`]), all
    /// of them; a route that is not is named here, with why it cannot be.
    #[test]
    fn a_route_that_no_device_signs_is_named_here() {
        // Nobody is logged in yet, or there is no member at all.
        // Whoever pairs a browser has no device there yet: the code is all they show.
        const OF_ANYBODY: [&str; 8] = [
            "instance",
            "openPairing",
            "pairing",
            "loginChallenge",
            "deviceNonce",
            "login",
            "checkChallenge",
            "checkPasskey",
        ];
        // For anybody too, under a name that is not that of the instance yet.
        const AT_CHOSEN_NAME: [&str; 1] = ["setupMark"];
        const IN_SETUP: [&str; 6] = [
            "setup",
            "openSetup",
            "chooseName",
            "confirmName",
            "beginAdministrator",
            "makeAdministrator",
        ];
        // Whoever comes back has no passkey and no device, and neither has the first member.
        const BY_TOKEN: [&str; 14] = [
            "openRecovery",
            "beginRecovery",
            "recover",
            "openHostEnrollment",
            "beginHostEnrollment",
            "enrollFromHost",
            "openReenrollment",
            "reenrollment",
            "proveReenrollment",
            "beginReenrollmentPasskey",
            "takeReenrollmentPasskey",
            "testReenrollmentDestination",
            "confirmReenrollmentDestination",
            "completeReenrollment",
        ];
        let (mut of_anybody, mut in_setup) = (Vec::new(), Vec::new());
        let mut by_token = Vec::new();
        let mut at_chosen_name = Vec::new();
        for route in ROUTES {
            let (path, body) = sent(route);
            let id = route.of(&path).expect("its path");
            let body = Some(&*body).filter(|body| !body.is_empty());
            let made = (route.make)(id, body).expect("its own sample").asked;
            let (name, scope) = (route.name, (route.needs_session, route.of_setup));
            let is_by_token = matches!(made, Asked::ByToken(_));
            assert_eq!(route.by_token, is_by_token, "{name}");
            let signed = crate::client::sample::signed(route.path);
            let asked = route.ask(id, body, Some(signed)).map(|asked| asked.request);
            let is_signed = matches!(asked, Ok(GatewayRequest::InSession { .. }));
            match made {
                Asked::OfAnybody(_) => {
                    assert_eq!(scope, (false, false), "{name}");
                    of_anybody.push(name);
                }
                Asked::InSetup(_) => {
                    assert_eq!(scope, (false, true), "{name}");
                    in_setup.push(name);
                }
                Asked::ByToken(_) => {
                    assert_eq!(scope, (false, false), "{name}");
                    by_token.push(name);
                }
                Asked::InSession(_) => assert_eq!(scope, (true, false), "{name}"),
                Asked::AtChosenName(_) => {
                    assert_eq!(scope, (false, false), "{name}");
                    assert_eq!(asked, Err(ApiError::NotFound), "{name}");
                    at_chosen_name.push(name);
                }
            }
            let chosen = InstanceName::new("home.example.org").expect("a name");
            let is_asked = route.ask_at_chosen_name(&chosen).is_ok();
            assert_eq!(is_asked, route.at_chosen_name, "{name}");
            assert_eq!(is_signed, route.needs_session, "{name}");
            // The setup session opens nothing of a member.
            let session = Some(crate::client::sample::session());
            let of_setup = route.ask_in_setup(id, body, session);
            let is_taken = route.of_setup || route.by_token;
            assert_eq!(of_setup.is_ok(), is_taken, "{name}");
        }
        assert_eq!(of_anybody, OF_ANYBODY);
        assert_eq!(in_setup, IN_SETUP);
        assert_eq!(by_token, BY_TOKEN);
        assert_eq!(at_chosen_name, AT_CHOSEN_NAME);
    }

    /// Story 8.3: a step of the setup is asked in its session, and what is asked at the chosen name in none, since a
    /// page of another origin asks it. That one reads.
    #[test]
    fn a_step_of_the_setup_takes_its_session_and_the_mark_none() {
        let called = |name| ROUTES.iter().find(|route| route.name == name).expect(name);
        for name in ["chooseName", "confirmName"] {
            let route = called(name);
            let sample = route.sample.expect("a sample")();
            let refused = route.ask_in_setup(None, Some(sample.as_str().as_bytes()), None);
            assert_eq!(refused, Err(ApiError::SetupSessionEnded), "{name}");
        }
        let at_chosen_name: Vec<&Route> =
            ROUTES.iter().filter(|route| route.at_chosen_name).collect();
        let [mark] = at_chosen_name[..] else {
            panic!("one route");
        };
        assert_eq!(mark.name, "setupMark");
        assert!(!mark.of_setup && !mark.needs_session && !mark.changes_state);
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

    /// What the Gateway sends the Core for the sample of `route`.
    fn request_of(route: &Route) -> GatewayRequest {
        let sample = route.sample.map(|sample| sample());
        let id = route.takes_id.then(crate::client::sample::id);
        let body = sample.as_ref().map(|call| call.as_str().as_bytes());
        let ask = if route.of_setup || route.by_token {
            route.ask_in_setup(id, body, Some(crate::client::sample::session()))
        } else if route.at_chosen_name {
            route.ask_at_chosen_name(&InstanceName::new("home.example.org").expect("a name"))
        } else {
            route.ask(id, body, Some(crate::client::sample::signed(route.path)))
        };
        ask.expect("its own sample").request
    }

    /// Whether the request of `route` writes as the route says. The Gateway sends no other to the Core.
    fn is_true_of_its_request(route: &Route) -> bool {
        request_of(route).writes() == route.changes_state
    }

    /// Every name in `value`: the keys of its maps, and its texts, of which some are the names of variants.
    fn names_in(value: &Cbor, names: &mut Vec<String>) {
        match value {
            Cbor::Text(text) => names.push(text.clone()),
            Cbor::Array(items) => items.iter().for_each(|item| names_in(item, names)),
            Cbor::Map(map) => {
                for (key, value) in map.iter() {
                    names_in(key, names);
                    names_in(value, names);
                }
            }
            _ => {}
        }
    }

    /// Story 11.2, AC3 (FR-6, D101): no route changes where the instance listens. What the Core is asked for each has
    /// nothing of what root asks it on another socket, nor has a route a name or a path for it, and the Core does not take
    /// that request from the Gateway.
    #[test]
    fn no_route_changes_where_the_instance_listens() {
        let interface = InterfaceName::new("overlay0").expect("a name");
        let overlay = OverlayAddress::new(interface, [100, 64, 0, 7].into()).expect("one");
        let listen = AdminRequest::Listen {
            exposure: Exposure {
                addresses: vec![[10, 0, 0, 10].into()],
                overlay: Some(overlay),
            },
            is_acknowledged: true,
        };
        let mut of_root = Vec::new();
        names_in(&listen.to_cbor(), &mut of_root);
        assert!(of_root.contains(&"exposure".to_owned()), "{of_root:?}");
        for route in ROUTES {
            let mut asked = Vec::new();
            names_in(&request_of(route).to_cbor(), &mut asked);
            assert!(!asked.is_empty(), "{}", route.path);
            for name in &of_root {
                assert!(!asked.contains(name), "{}: {name}", route.path);
            }
            for text in [route.name, route.path] {
                let text = text.to_lowercase();
                for word in ["listen", "expos", "interface", "address"] {
                    assert!(!text.contains(word), "{text}");
                }
            }
        }
        let refused =
            [listen]
                .into_iter()
                .chain(ListenEnd::ALL.map(|end| AdminRequest::ListenEnded {
                    end,
                    listening: None,
                }));
        for request in refused {
            assert!(GatewayRequest::from_cbor(&request.to_cbor()).is_err());
        }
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
