//! The client API (spine AD-14): JSON over HTTP on one side, one typed request to the Core on the other.
//!
//! [`ROUTES`] is all the Gateway answers. A route names the request it becomes and how the answer is written,
//! so the Gateway has no other way to the Core, and none of its paths leads to the MCP server, which has a
//! socket of its own that this unit cannot reach.

use std::net::IpAddr;

use hyper::body::Bytes;
use hyper::header::{ALLOW, CACHE_CONTROL, CONTENT_TYPE, HeaderValue, X_CONTENT_TYPE_OPTIONS};
use hyper::{Method, Response, StatusCode};
use serde_json::{Value, json};
use vilicus_proto::gateway::{GatewayReply, GatewayRequest};
use vilicus_types::{ClientError, ClientFacingError, ErrorCode, MessageKey, RetryClass};

use crate::client::{AskError, Core};
use crate::log;

/// What the paths of version 1 of the API begin with.
#[cfg(test)]
const PREFIX: &str = "/api/v1/";

/// One path of the API.
struct Route {
    method: Method,
    path: &'static str,
    /// What the Core is asked.
    request: fn() -> GatewayRequest,
    /// What the client gets of the answer; `None` for the answer to another request.
    reply: fn(&GatewayReply) -> Option<Value>,
}

const ROUTES: &[Route] = &[Route {
    method: Method::GET,
    path: "/api/v1/instance",
    request: || GatewayRequest::Instance,
    reply: |reply| match reply {
        GatewayReply::Instance(state) => {
            Some(json!({ "bootstrap_complete": state.bootstrap_complete }))
        }
        GatewayReply::Listeners(_) => None,
    },
}];

/// Why a request got no answer of the Core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// It names no host, several, or something that is none.
    Host,
    /// No route has this path.
    NotFound,
    /// The path has routes, for other methods.
    Method,
    /// It has a body, which no route takes yet.
    Body,
    /// The Core does not run, or did not answer.
    CoreAway,
    /// The Core gave the answer to something else, or speaks another version: a fault of the installation.
    Unexpected,
}

impl Refused {
    const fn status(self) -> StatusCode {
        match self {
            Self::Host => StatusCode::BAD_REQUEST,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Method => StatusCode::METHOD_NOT_ALLOWED,
            Self::Body => StatusCode::PAYLOAD_TOO_LARGE,
            Self::CoreAway => StatusCode::SERVICE_UNAVAILABLE,
            Self::Unexpected => StatusCode::BAD_GATEWAY,
        }
    }
}

impl ClientFacingError for Refused {
    fn code(&self) -> ErrorCode {
        ErrorCode::from_static(match self {
            Self::Host => "gateway.bad_host",
            Self::NotFound => "gateway.not_found",
            Self::Method => "gateway.method_not_allowed",
            Self::Body => "gateway.body_refused",
            Self::CoreAway => "gateway.core_unavailable",
            Self::Unexpected => "gateway.unexpected_reply",
        })
    }

    fn message_key(&self) -> MessageKey {
        MessageKey::from_static(match self {
            Self::Host => "error.gateway.bad_host",
            Self::NotFound => "error.gateway.not_found",
            Self::Method => "error.gateway.method_not_allowed",
            Self::Body => "error.gateway.body_refused",
            Self::CoreAway => "error.gateway.core_unavailable",
            Self::Unexpected => "error.gateway.unexpected_reply",
        })
    }

    fn retry_class(&self) -> RetryClass {
        match self {
            Self::CoreAway => RetryClass::Retryable,
            Self::Host | Self::NotFound | Self::Method | Self::Body | Self::Unexpected => {
                RetryClass::NotRetryable
            }
        }
    }
}

/// The route of `path` for `method`, or the answer that there is none.
fn route(
    method: &Method,
    path: &str,
    has_body: bool,
) -> Result<&'static Route, Box<Response<Bytes>>> {
    let on_path: Vec<&'static Route> = ROUTES.iter().filter(|route| route.path == path).collect();
    if on_path.is_empty() {
        return Err(Box::new(refusal(Refused::NotFound)));
    }
    let Some(route) = on_path.iter().find(|route| route.method == method) else {
        let allowed: Vec<&str> = on_path.iter().map(|route| route.method.as_str()).collect();
        let mut response = refusal(Refused::Method);
        if let Ok(allowed) = HeaderValue::from_str(&allowed.join(", ")) {
            response.headers_mut().insert(ALLOW, allowed);
        }
        return Err(Box::new(response));
    };
    if has_body {
        return Err(Box::new(refusal(Refused::Body)));
    }
    Ok(route)
}

/// Answers the request for `path` with `method`, of a client at the address `from` ([`Core::ask`]).
pub(crate) async fn answer(
    core: &Core,
    from: Option<IpAddr>,
    method: &Method,
    path: &str,
    has_body: bool,
) -> Response<Bytes> {
    let route = match route(method, path, has_body) {
        Ok(route) => route,
        Err(refusal) => return *refusal,
    };
    match core.ask(from, (route.request)()).await {
        Ok(reply) => match (route.reply)(&reply) {
            Some(value) => written(StatusCode::OK, serde_json::to_vec(&value)),
            None => {
                log::line(format_args!(
                    "the Core gave another answer than that to {path}"
                ));
                refusal(Refused::Unexpected)
            }
        },
        Err(AskError::Refused(refused)) => refused_by_the_core(&refused),
        Err(AskError::OtherVersion) => refusal(Refused::Unexpected),
        Err(AskError::Away(_) | AskError::Late) => refusal(Refused::CoreAway),
    }
}

pub(crate) fn refusal(refused: Refused) -> Response<Bytes> {
    written(
        refused.status(),
        serde_json::to_vec(&refused.to_client_error()),
    )
}

/// An error of the Core, as it is: it has no detail to take out.
fn refused_by_the_core(refused: &ClientError) -> Response<Bytes> {
    let status = match refused.retry_class {
        RetryClass::Retryable => StatusCode::SERVICE_UNAVAILABLE,
        RetryClass::NotRetryable => StatusCode::UNPROCESSABLE_ENTITY,
        RetryClass::UnknownOutcome => StatusCode::GATEWAY_TIMEOUT,
    };
    written(status, serde_json::to_vec(refused))
}

fn written(status: StatusCode, body: serde_json::Result<Vec<u8>>) -> Response<Bytes> {
    // What is written here has no map with keys of another kind than text, the one thing that fails.
    let mut response = Response::new(Bytes::from(body.unwrap_or_default()));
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
