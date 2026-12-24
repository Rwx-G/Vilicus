//! The client API (spine AD-14): JSON over HTTP on one side, one typed request to the Core on the other.
//!
//! [`ROUTES`] is all the Gateway answers. A route names the request it becomes and how the answer is written,
//! so the Gateway has no other way to the Core, and none of its paths leads to the MCP server, which has a
//! socket of its own that this unit cannot reach. What a client gets is a [`ClientJson`], which only
//! `vilicus-proto` makes: this crate has no way to write another body.

use hyper::body::Bytes;
use hyper::header::{ALLOW, CACHE_CONTROL, CONTENT_TYPE, HeaderValue, X_CONTENT_TYPE_OPTIONS};
use hyper::{Method, Response, StatusCode};
use vilicus_proto::client::{ApiError, ClientJson, ROUTES, Route};
use vilicus_types::ClientFacingError;

use crate::client::{AskError, Core};
use crate::log;

/// The status that goes with an error. A client reads the error.
const fn status(error: ApiError) -> StatusCode {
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

/// The route of `path` for `method`, or the answer that there is none.
fn route(method: &Method, path: &str) -> Result<&'static Route, Box<Response<Bytes>>> {
    let on_path: Vec<&'static Route> = ROUTES.iter().filter(|route| route.path == path).collect();
    if on_path.is_empty() {
        return Err(Box::new(refusal(ApiError::NotFound)));
    }
    let Some(route) = on_path
        .iter()
        .find(|route| route.method.as_str() == method.as_str())
    else {
        let allowed: Vec<&str> = on_path.iter().map(|route| route.method.as_str()).collect();
        let mut response = refusal(ApiError::MethodNotAllowed);
        if let Ok(allowed) = HeaderValue::from_str(&allowed.join(", ")) {
            response.headers_mut().insert(ALLOW, allowed);
        }
        return Err(Box::new(response));
    };
    Ok(route)
}

/// Answers the request for `path` with `method`.
pub(crate) async fn answer(
    core: &Core,
    method: &Method,
    path: &str,
    has_body: bool,
) -> Response<Bytes> {
    let route = match route(method, path) {
        Ok(route) => route,
        Err(refusal) => return *refusal,
    };
    // No body is read yet, since no route takes one: any is empty here, which one that takes a call refuses.
    let ask = match (route.ask)(has_body.then_some(&[])) {
        Ok(ask) => ask,
        Err(error) => return refusal(error),
    };
    match core.ask(ask.request).await {
        Ok(reply) => match (route.answer)(&reply) {
            Some(answer) => written(StatusCode::OK, answer),
            None => {
                log::line(format_args!(
                    "the Core gave another answer than that to {path}"
                ));
                refusal(if route.changes_state {
                    ApiError::OutcomeUnknown
                } else {
                    ApiError::UnexpectedReply
                })
            }
        },
        Err(error) => refusal(told(&error, route.changes_state)),
    }
}

/// What a client is told of a request the Core did not serve.
fn told(error: &AskError, changes_state: bool) -> ApiError {
    match error {
        AskError::Refused(refused) => {
            let told = ApiError::of_core(refused, changes_state);
            if ApiError::of_core(refused, true).to_client_error() != *refused {
                log::line(format_args!(
                    "the Core refused with {}, which the client API does not declare",
                    refused.code
                ));
            }
            told
        }
        AskError::OtherVersion => ApiError::UnexpectedReply,
        // The request may have reached the Core before the connection ended.
        AskError::Away(_) | AskError::Late if changes_state => ApiError::OutcomeUnknown,
        AskError::Away(_) | AskError::Late => ApiError::CoreUnavailable,
    }
}

pub(crate) fn refusal(error: ApiError) -> Response<Bytes> {
    written(status(error), error.to_json())
}

fn written(status: StatusCode, body: ClientJson) -> Response<Bytes> {
    let mut response = Response::new(Bytes::from(body.into_bytes()));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    for (name, value) in [
        (CONTENT_TYPE, "application/json"),
        (CACHE_CONTROL, "no-store"),
        (X_CONTENT_TYPE_OPTIONS, "nosniff"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

#[cfg(test)]
mod tests;
