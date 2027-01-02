//! The client API (spine AD-14): JSON over HTTP on one side, one typed request to the Core on the other.
//!
//! [`ROUTES`] is all the Gateway answers beside the files of the web client (`pages`). A route names the request it
//! becomes and how the answer is written, so the Gateway has no other way to the Core, and none of its paths leads
//! to the MCP server, which has a socket of its own that this unit cannot reach. What the service gives hyper is a
//! [`ClientJson`], a declared type or a declared error, which only `vilicus-proto` makes. What hyper refuses itself
//! has a status and no body, or no answer at all.

use std::future::poll_fn;
use std::net::IpAddr;
use std::pin::Pin;
use std::time::{Duration, Instant};

use hyper::body::{Body, Bytes};
use hyper::header::{
    ACCESS_CONTROL_ALLOW_ORIGIN, ALLOW, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE,
    HeaderMap, HeaderName, HeaderValue, ORIGIN, SET_COOKIE, VARY, X_CONTENT_TYPE_OPTIONS,
};
use hyper::http::request::Parts;
use hyper::http::uri::Authority;
use hyper::{Method, Response, StatusCode, Uri};
use tokio::time::timeout;
use vilicus_proto::changes::StreamId;
use vilicus_proto::client::{ApiError, ClientJson, ROUTES, Route};
use vilicus_proto::gateway::{GatewayReply, GatewayRequest, SessionRequest, TicketedContent};
use vilicus_proto::one_time_token::OneTimeToken;
use vilicus_proto::pairing::SentCode;
use vilicus_types::{ClientFacingError, Id, InstanceName};

use crate::changes::{self, Begun};
use crate::client::{AskError, Core, LargePlace};
use crate::host::Entrance;
use crate::{cookie, external, host, signature};

const JSON: &str = "application/json";

/// The status that goes with an error. A client reads the error.
pub(crate) const fn status(error: ApiError) -> StatusCode {
    match error {
        ApiError::BadHost
        | ApiError::QueryRefused
        | ApiError::BodyInvalid
        | ApiError::SetupCodeMistyped
        | ApiError::PairingCodeMistyped
        | ApiError::SecretNotCopied
        | ApiError::PushHostRefused
        | ApiError::PushTopicRefused
        | ApiError::PushTokenRefused
        | ApiError::PushTopicGuessable
        | ApiError::PushReferenceRefused
        | ApiError::DestinationHostRefused
        | ApiError::DestinationPortRefused
        | ApiError::DestinationRangeRefused
        | ApiError::SinkUrlRefused
        | ApiError::SetupNameRefused
        | ApiError::SetupNameIsAddress
        | ApiError::MemberNameRefused
        | ApiError::PassphraseTooShort
        | ApiError::PassphraseTooLong
        | ApiError::PassphraseCharacter
        | ApiError::PassphraseGuessable
        | ApiError::PassphraseUnchanged
        | ApiError::UnlockWindowRefused => StatusCode::BAD_REQUEST,
        // Not 401, which names a scheme of HTTP to sign in with: there is none here.
        ApiError::CrossSite
        | ApiError::SessionEnded
        | ApiError::SetupCodeRefused
        | ApiError::PairingCodeRefused
        | ApiError::FromOutside
        | ApiError::SetupSessionEnded
        | ApiError::SessionUnproven
        | ApiError::RequestUnsigned
        | ApiError::RequestRefused
        | ApiError::DeviceNotPaired
        | ApiError::LoginUnchecked
        | ApiError::DeviceOtherMember
        | ApiError::DeviceRefused
        | ApiError::CheckOfMember
        | ApiError::LoginRefused
        | ApiError::PasskeyChanged
        | ApiError::RegistrationRefused
        | ApiError::InstanceAdminOnly
        | ApiError::PassphraseRefused
        | ApiError::PassphraseTriesUsed
        | ApiError::KeysRefused
        | ApiError::ClockNotTheirs
        | ApiError::KillSwitchNotTheirs
        | ApiError::AuditLogLocked
        | ApiError::StepUpRefused => StatusCode::FORBIDDEN,
        ApiError::NotFound
        | ApiError::StepUpUnknown
        | ApiError::DestinationUnknown
        | ApiError::AdditionOver
        | ApiError::AdditionAdmitted
        | ApiError::SinkUnknown => StatusCode::NOT_FOUND,
        ApiError::NoInstanceName
        | ApiError::SetupCodeExpired
        | ApiError::SetupCodeUsed
        | ApiError::SetupNameNotReached
        | ApiError::SecretOver
        | ApiError::PushTestOver
        | ApiError::LoginExpired
        | ApiError::CheckNotAwaited
        | ApiError::CheckPasskeyCopied
        | ApiError::RequestReplayed
        | ApiError::SessionRenewed
        | ApiError::RegistrationExpired
        | ApiError::StepUpAltered
        | ApiError::StepUpUsed
        | ApiError::StepUpExpired
        | ApiError::StepUpFailed
        | ApiError::ClockNotSuspended
        | ApiError::ClockMovedAgain
        | ApiError::KillSwitchChanged
        | ApiError::DestinationsFull
        | ApiError::OtherHousehold
        | ApiError::PasskeyLast
        | ApiError::AccountBeingChecked
        | ApiError::PasskeyConfirmsItself
        | ApiError::NoRoomForKeys
        | ApiError::NotAdmitted
        | ApiError::OwnDataLocked
        | ApiError::AuditLogPageOver
        | ApiError::LockedMeanwhile => StatusCode::CONFLICT,
        ApiError::SetupTooManyTries
        | ApiError::PushTooMany
        | ApiError::UnlockTooSoon
        | ApiError::AuditLogInFlight
        | ApiError::UnlockInFlight => StatusCode::TOO_MANY_REQUESTS,
        ApiError::OtherHost => StatusCode::MISDIRECTED_REQUEST,
        ApiError::BodyNotJson => StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ApiError::BodyTooSlow => StatusCode::REQUEST_TIMEOUT,
        ApiError::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
        ApiError::BodyRefused | ApiError::BodyTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        ApiError::Unsupported => StatusCode::UNPROCESSABLE_ENTITY,
        ApiError::UnexpectedReply | ApiError::StepUpUnrecorded => StatusCode::BAD_GATEWAY,
        ApiError::CoreUnavailable
        | ApiError::Stopping
        | ApiError::Busy
        | ApiError::StorageUnavailable
        | ApiError::KillSwitchNotKept
        | ApiError::PushNotSent
        | ApiError::AuditLogUnread
        | ApiError::NotRecorded => StatusCode::SERVICE_UNAVAILABLE,
        ApiError::OutcomeUnknown
        | ApiError::NoAnswer
        | ApiError::Unsendable
        | ApiError::StepUpInDoubt => StatusCode::GATEWAY_TIMEOUT,
    }
}

/// A route, and the id in the path of a request for it.
type Found = (&'static Route, Option<Id>);

/// The route of `uri` for `method`, or the answer that there is none. The setup is where the entrance `has_setup`
/// alone, and what a token of root opens everywhere else.
fn route(has_setup: bool, method: &Method, uri: &Uri) -> Result<Found, Box<Response<ClientJson>>> {
    let of_path = |route: &'static Route| route.of(uri.path()).map(|id| (route, id));
    let is_here = |route: &&Route| {
        let is_open = if has_setup {
            !route.by_token
        } else {
            !route.of_setup
        };
        is_open && !route.at_chosen_name
    };
    let here = ROUTES.iter().filter(is_here);
    let on_path: Vec<Found> = here.filter_map(of_path).collect();
    if on_path.is_empty() {
        return Err(Box::new(refusal(ApiError::NotFound)));
    }
    let Some(found) = on_path
        .iter()
        .find(|(route, _)| route.method.as_str() == method.as_str())
    else {
        let allowed = on_path.iter().map(|(route, _)| route.method.as_str());
        let allowed: Vec<&str> = allowed.collect();
        return Err(Box::new(refusal_of(
            ApiError::MethodNotAllowed,
            &allowed.join(", "),
        )));
    };
    // What the query says is for the Core, which reads it where it is signed.
    found
        .0
        .is_by_itself(uri.query())
        .map_err(|refused| Box::new(refusal(refused)))?;
    Ok(*found)
}

/// The body of an answer.
pub(crate) enum Answered {
    Json(ClientJson),
    Events(Begun),
}

/// Answers a request with this `head`, for `host`, that came in at `entrance` from a client at the address `from`
/// ([`Core::ask`]). `body` is what hyper reads of it, and comes within `time`, or does not count.
pub(crate) async fn answer(
    core: &Core,
    from: Option<IpAddr>,
    entrance: Entrance,
    host: &Authority,
    head: &Parts,
    body: impl Body<Data = Bytes> + Unpin,
    time: Duration,
) -> Response<Answered> {
    let (route, id) = match route(entrance.has_setup, &head.method, &head.uri) {
        Ok(found) => found,
        Err(refusal) => return refusal.map(Answered::Json),
    };
    if !host::is_own_page(&head.method, &head.headers, host) {
        return refusal(ApiError::CrossSite).map(Answered::Json);
    }
    let found = (route, id);
    match answer_of(core, from, entrance, found, head, body, time).await {
        Ok(told) => {
            let mut response = written(StatusCode::OK, told.json).map(Answered::Json);
            if let Some((stream, place)) = told.stream {
                Begun::describe(response.headers_mut());
                response = response.map(|body| match body {
                    Answered::Json(first) => {
                        Answered::Events(core.streams.begin(stream, first, place))
                    }
                    events => events,
                });
            }
            if let Some(cookie) = told.cookie {
                response.headers_mut().insert(SET_COOKIE, cookie);
            }
            if let Some(place) = told.place {
                response.extensions_mut().insert(place);
            }
            response
        }
        Err(error) => refusal(error).map(Answered::Json),
    }
}

/// Answers a request for the mark, which the page of the setup at one of `pages`, its origins, asks the instance under
/// `name`, which was chosen for it. Any other request there gets `None`: until it is shown that a browser reaches it,
/// that name is no host of this instance.
///
/// That page is of another origin, so it reads the answer because it is named in it. It shows no session here, and no
/// other origin is answered. A client that is `turned_away` learns why instead.
pub(crate) async fn mark(
    core: &Core,
    from: Option<IpAddr>,
    name: &InstanceName,
    pages: &[String],
    head: &Parts,
    turned_away: Option<ApiError>,
) -> Option<Response<ClientJson>> {
    let is_asked = |route: &&Route| {
        route.at_chosen_name
            && route.path == head.uri.path()
            && head.uri.query().is_none()
            && route.method.as_str() == head.method.as_str()
    };
    let route = ROUTES.iter().find(is_asked)?;
    let mut origins = head.headers.get_all(ORIGIN).iter();
    let (Some(origin), None) = (origins.next(), origins.next()) else {
        return Some(refusal(ApiError::CrossSite));
    };
    if !pages
        .iter()
        .any(|page| page.as_bytes() == origin.as_bytes())
    {
        return Some(refusal(ApiError::CrossSite));
    }
    let answer = async {
        turned_away.map_or(Ok(()), Err)?;
        let ask = route.ask_at_chosen_name(name)?;
        let reply = core.ask(from, ask).await;
        let reply = reply.map_err(|error| told(core, &error, route.path, route.changes_state))?;
        let json = (route.answer)(&reply, &|given| external::links_of(given, false));
        json.ok_or(ApiError::UnexpectedReply)
    };
    let mut response = match answer.await {
        Ok(json) => written(StatusCode::OK, json),
        Err(error) => refusal(error),
    };
    let headers = response.headers_mut();
    headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
    headers.insert(VARY, HeaderValue::from_name(ORIGIN));
    Some(response)
}

/// The most bytes of a body. `[ASSUMPTION]`: the longest of the API is a confirmation, of a few thousand.
const BODY_LEN: usize = 32 * 1024;

/// Reads the body of a request to `route`, if it has one. None is read for a route that takes none.
async fn body_of(
    route: &Route,
    headers: &HeaderMap,
    mut body: impl Body<Data = Bytes> + Unpin,
    time: Duration,
) -> Result<Option<Vec<u8>>, ApiError> {
    if body.is_end_stream() {
        return Ok(None);
    }
    if !route.changes_state {
        return Err(ApiError::BodyRefused);
    }
    if !is_json(headers) {
        return Err(ApiError::BodyNotJson);
    }
    // Before a byte is read, when the client says how long it is.
    if usize::try_from(body.size_hint().lower()).map_or(true, |len| len > BODY_LEN) {
        return Err(ApiError::BodyTooLarge);
    }
    let read = async {
        let mut bytes = Vec::new();
        while let Some(frame) = poll_fn(|context| Pin::new(&mut body).poll_frame(context)).await {
            // It broke off, or is none of HTTP.
            let frame = frame.map_err(|_| ApiError::BodyInvalid)?;
            let data = frame.into_data().unwrap_or_default();
            if bytes.len() + data.len() > BODY_LEN {
                return Err(ApiError::BodyTooLarge);
            }
            bytes.extend_from_slice(&data);
        }
        Ok(bytes)
    };
    let read = timeout(time, read).await;
    read.unwrap_or(Err(ApiError::BodyTooSlow)).map(Some)
}

/// Whether the body says that it is JSON. A form of a page of another site cannot say so.
fn is_json(headers: &HeaderMap) -> bool {
    let mut types = headers.get_all(CONTENT_TYPE).iter();
    let (Some(one), None) = (types.next(), types.next()) else {
        return false;
    };
    let named = one.to_str().ok().and_then(|text| text.split(';').next());
    named.is_some_and(|named| named.trim().eq_ignore_ascii_case(JSON))
}

/// What a client is told.
struct Told {
    json: ClientJson,
    /// What its browser holds from now on, if that changes.
    cookie: Option<HeaderValue>,
    /// The place of an answer that may be large.
    place: Option<LargePlace>,
    /// The stream whose first event it is, and its place.
    stream: Option<(StreamId, changes::Place)>,
}

/// The answer to a request for a route.
async fn answer_of(
    core: &Core,
    from: Option<IpAddr>,
    entrance: Entrance,
    (route, id): (&Route, Option<Id>),
    head: &Parts,
    body: impl Body<Data = Bytes> + Unpin,
    time: Duration,
) -> Result<Told, ApiError> {
    // What is for who is logged in reads no body of another.
    let shown = match route.needs_session {
        true => Some(signature::shown(&head.headers)?),
        false => None,
    };
    let body = body_of(route, &head.headers, body, time).await?;
    let ask = if route.of_setup {
        let ask = route.ask_in_setup(id, body.as_deref(), cookie::setup(&head.headers))?;
        if route.changes_state {
            // What cannot be a code takes no try: behind a proxy everybody has one address, and the operator with them.
            if let GatewayRequest::OpenSetup(code) = &ask.request
                && OneTimeToken::from_text(&code.code).is_none()
            {
                return Err(ApiError::SetupCodeMistyped);
            }
            if !core.setup_tries.take(entrance.peer, Instant::now()) {
                return Err(ApiError::SetupTooManyTries);
            }
        }
        ask
    } else if route.by_token {
        let ask = route.ask_in_setup(id, body.as_deref(), cookie::setup(&head.headers))?;
        if let GatewayRequest::OpenRecovery(token)
        | GatewayRequest::OpenHostEnrollment(token)
        | GatewayRequest::OpenReenrollment(token) = &ask.request
        {
            // The admin recovery code is none either: it is typed at the host, and goes no further than this if somebody
            // has it sent here.
            if OneTimeToken::from_text(&token.code).is_none() {
                return Err(ApiError::SetupCodeMistyped);
            }
            if !core.token_tries.take(entrance.peer, Instant::now()) {
                return Err(ApiError::SetupTooManyTries);
            }
        }
        ask
    } else {
        let signed = shown.map(|shown| shown.of(head, body.as_deref()));
        let ask = route.ask(id, body.as_deref(), signed)?;
        if let GatewayRequest::OpenPairing(device) = &ask.request {
            if SentCode::from_text(&device.code).is_none() {
                return Err(ApiError::PairingCodeMistyped);
            }
            if !core.token_tries.take(entrance.peer, Instant::now()) {
                return Err(ApiError::SetupTooManyTries);
            }
        }
        ask
    };
    let links_of = |given: &TicketedContent| external::links_of(given, entrance.has_frame);
    // Before the Core has another stream.
    let mut of_stream = match ask.request {
        GatewayRequest::InSession {
            request: SessionRequest::Changes,
            ..
        } => Some(core.streams.place(from).ok_or(ApiError::Busy)?),
        _ => None,
    };
    let answered = core.ask(from, ask).await;
    if route.of_setup && route.changes_state {
        core.setup_changed.notify_one();
    }
    match answered {
        Ok(mut reply) => {
            if let GatewayReply::Instance(instance) = &mut reply {
                instance.is_proxy_silent = entrance.is_proxy_silent.then_some(true);
            }
            let place = match &reply {
                GatewayReply::TicketedContent(given) => {
                    let place = core.place_of_large(from, given.content.member);
                    Some(place.ok_or(ApiError::Busy)?)
                }
                _ => None,
            };
            let json = (route.answer)(&reply, &links_of).ok_or_else(|| {
                core.other_answers.line(format_args!(
                    "the Core gave another answer than that to {}",
                    route.path
                ));
                if route.changes_state {
                    ApiError::OutcomeUnknown
                } else {
                    ApiError::UnexpectedReply
                }
            })?;
            Ok(Told {
                json,
                cookie: cookie::told(reply.session_change()),
                place,
                stream: match &reply {
                    GatewayReply::StreamOpened(opened) => {
                        of_stream.take().map(|place| (opened.stream, place))
                    }
                    _ => None,
                },
            })
        }
        Err(error) => Err(told(core, &error, route.path, route.changes_state)),
    }
}

/// What a client is told of a request for `path`, which may have changed something, that the Core did not serve. What
/// would fail again is not told as worth another try, and the operator hears of it.
pub(crate) fn told(core: &Core, error: &AskError, path: &str, changes_state: bool) -> ApiError {
    match error {
        AskError::Refused(refused) => {
            // One that is declared stays what it is, for a request that may have had an effect.
            if ApiError::of_core(refused, true).to_client_error() != *refused {
                core.undeclared_refusals.line(format_args!(
                    "the Core refused with {}, which the client API does not declare",
                    refused.code
                ));
            }
            if *refused == ApiError::Unsendable.to_client_error() {
                core.lasting_faults.line(format_args!(
                    "the Core has an answer to {path} that it cannot send"
                ));
            }
            ApiError::of_core(refused, changes_state)
        }
        AskError::OtherVersion | AskError::Unaskable(_) => {
            core.lasting_faults
                .line(format_args!("no answer to {path}: {error}"));
            ApiError::UnexpectedReply
        }
        AskError::TooLarge => ApiError::BodyTooLarge,
        AskError::NotSent(_) => ApiError::CoreUnavailable,
        AskError::Away(_) | AskError::Late => ApiError::in_doubt(changes_state),
    }
}

pub(crate) fn refusal(error: ApiError) -> Response<ClientJson> {
    written(status(error), error.to_json())
}

/// The refusal of a request for something that `allowed` methods read. The answer that another is not allowed names
/// them (RFC 9110, 15.5.6).
pub(crate) fn refusal_of(error: ApiError, allowed: &str) -> Response<ClientJson> {
    let mut response = refusal(error);
    if let (ApiError::MethodNotAllowed, Ok(allowed)) = (error, HeaderValue::from_str(allowed)) {
        response.headers_mut().insert(ALLOW, allowed);
    }
    response
}

/// An answer that is JSON, that no browser keeps, and that no page of another origin reads, embeds or shows.
fn written(status: StatusCode, body: ClientJson) -> Response<ClientJson> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    let headers = response.headers_mut();
    for (name, value) in [
        (CONTENT_TYPE, JSON),
        (CACHE_CONTROL, "no-store"),
        (X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (
            CONTENT_SECURITY_POLICY,
            "default-src 'none'; frame-ancestors 'none'",
        ),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

#[cfg(test)]
mod tests;
