//! The client API (spine AD-14): JSON over HTTP on one side, one typed request to the Core on the other.
//!
//! [`ROUTES`] is all the Gateway answers beside the files of the web client (`pages`). A route names the request it
//! becomes and how the answer is written, so the Gateway has no other way to the Core, and none of its paths leads
//! to the MCP server, which has a socket of its own that this unit cannot reach. What the service gives hyper is a
//! [`ClientJson`], a declared type or a declared error, which only `vilicus-proto` makes. What hyper refuses itself
//! has a status and no body, or no answer at all.

use std::net::IpAddr;

use hyper::header::{
    ALLOW, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HeaderMap, HeaderName,
    HeaderValue, X_CONTENT_TYPE_OPTIONS,
};
use hyper::{Method, Response, StatusCode, Uri};
use vilicus_proto::client::{ApiError, ClientJson, ROUTES, Route};
use vilicus_proto::gateway::ExternalContent;
use vilicus_types::{ClientFacingError, Id};

use crate::client::{AskError, Core, LargePlace};
use crate::cookie;
use crate::external;

/// The status that goes with an error. A client reads the error.
pub(crate) const fn status(error: ApiError) -> StatusCode {
    match error {
        ApiError::BadHost | ApiError::QueryRefused | ApiError::BodyInvalid => {
            StatusCode::BAD_REQUEST
        }
        ApiError::NotFound => StatusCode::NOT_FOUND,
        ApiError::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
        ApiError::BodyRefused | ApiError::BodyTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        ApiError::Unsupported => StatusCode::UNPROCESSABLE_ENTITY,
        ApiError::UnexpectedReply => StatusCode::BAD_GATEWAY,
        ApiError::CoreUnavailable | ApiError::Stopping | ApiError::Busy => {
            StatusCode::SERVICE_UNAVAILABLE
        }
        ApiError::OutcomeUnknown | ApiError::NoAnswer | ApiError::Unsendable => {
            StatusCode::GATEWAY_TIMEOUT
        }
    }
}

/// A route, and the id in the path of a request for it.
type Found = (&'static Route, Option<Id>);

/// The route of `uri` for `method`, or the answer that there is none. No route has a query yet.
fn route(method: &Method, uri: &Uri) -> Result<Found, Box<Response<ClientJson>>> {
    let of_path = |route: &'static Route| route.of(uri.path()).map(|id| (route, id));
    let on_path: Vec<Found> = ROUTES.iter().filter_map(of_path).collect();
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
    if uri.query().is_some() {
        return Err(Box::new(refusal(ApiError::QueryRefused)));
    }
    Ok(*found)
}

/// Answers the request for `uri` with `method`, of a client at the address `from` ([`Core::ask`]) that `has_frame`
/// for external content or not.
pub(crate) async fn answer(
    core: &Core,
    from: Option<IpAddr>,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    has_body: bool,
    has_frame: bool,
) -> Response<ClientJson> {
    match route(method, uri) {
        Ok(found) => match answer_of(core, from, found, headers, has_body, has_frame).await {
            Ok((answer, place)) => {
                let mut response = written(StatusCode::OK, answer);
                if let Some(place) = place {
                    response.extensions_mut().insert(place);
                }
                response
            }
            Err(error) => refusal(error),
        },
        Err(refusal) => *refusal,
    }
}

/// The answer to a request for a route, and its place if it may be large.
async fn answer_of(
    core: &Core,
    from: Option<IpAddr>,
    (route, id): (&Route, Option<Id>),
    headers: &HeaderMap,
    has_body: bool,
    has_frame: bool,
) -> Result<(ClientJson, Option<LargePlace>), ApiError> {
    // No body is read yet, since no route takes one: any is empty here, which one that takes a call refuses.
    let session = cookie::session(headers);
    let ask = (route.ask)(id, has_body.then_some(&[]), session.clone())?;
    let links_of = |content: &ExternalContent| external::links_of(content, has_frame);
    match core.ask(from, ask).await {
        Ok(reply) => {
            let place = match session.filter(|_| route.reads_content) {
                Some(session) => Some(core.place_of_large(from, &session).ok_or(ApiError::Busy)?),
                None => None,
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
            Ok((json, place))
        }
        Err(error) => Err(told(core, &error, route.path, route.changes_state)),
    }
}

/// What a client is told of a request for `path`, which may have changed something, that the Core did not serve. What would fail again is not told as worth another
/// try, and the operator hears of it.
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
        (CONTENT_TYPE, "application/json"),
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
