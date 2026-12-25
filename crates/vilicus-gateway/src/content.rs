//! The origin of external content: the instance's name on [`CONTENT_PORT`] (spine AD-19; D139, D182).
//!
//! A listener of this origin serves the content of a record and nothing else: no file of the client and no route of
//! the API is there, and no other listener has a path of here. The client shows it in a frame that is sandboxed; the
//! policy says so too, so that content opened in any other way has no more rights.
//!
//! What is served is made of constants, of the name of the instance and of what [`external`] wrote. No header of the
//! request or of the Core is in the answer, so none can set a cookie or loosen the policy. An id is no proof of a
//! right: who shows no session is refused here, and whether the session lasts and its member may read the record is
//! for the Core to find out (Story 7.6). A browser asks for a frame by itself, so its request is signed by no device:
//! its address ends with a ticket, which the client got by a request that was, and which the Core takes once (D184).

use std::net::IpAddr;

use hyper::Response;
use hyper::body::Bytes;
use hyper::header::{
    ALLOW, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HeaderName, HeaderValue,
    REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS, X_DNS_PREFETCH_CONTROL,
};
use hyper::http::request::Parts;
use hyper::http::uri::Authority;
use vilicus_proto::client::{ApiError, Ask, CONTENT_PATH, CONTENT_PORT};
use vilicus_proto::gateway::{ContentTicket, GatewayReply, GatewayRequest, Naming};
use vilicus_types::Id;

use crate::api::{status, told};
use crate::client::{Core, LargePlace};
use crate::cookie;
use crate::external::{self, Shown};
use crate::host::{self, Entrance};
use crate::pages::{ALLOWED, is_read, name_of};

/// The body of an answer: a document made here.
#[derive(Debug)]
pub(crate) struct Document(Bytes);

/// All of a document but its body. It has no address and no style. It says what is needed for a browser to read the
/// rest as it was written, that it is HTML of today in UTF-8, and has the browsers of phones make no link of what
/// looks like a number or a date.
macro_rules! document {
    ($body:literal) => {
        concat!(
            "<!doctype html><html><head><meta charset=\"utf-8\">",
            "<meta name=\"format-detection\" content=\"telephone=no, date=no, address=no, email=no\">",
            "</head><body>",
            $body,
            "</body></html>\n"
        )
    };
}

impl Document {
    /// The document around what was read.
    fn of(shown: &Shown) -> Self {
        Self(format!(document!("{}"), shown.html).into())
    }

    /// The one that goes with a refusal. The client says what happened, beside the frame.
    fn empty() -> Self {
        Self(Bytes::from_static(document!("").as_bytes()))
    }

    pub(crate) fn into_bytes(self) -> Bytes {
        self.0
    }
}

/// Every directive that fetches, by name beside the one they fall back to: a browser that knows one more, or falls
/// back in another way, is told all the same. No directive reports, since the browser itself would send what content
/// had it say. `frame-ancestors` is added for the name of the instance.
const POLICY: &str = "default-src 'none'; script-src 'none'; script-src-elem 'none'; script-src-attr 'none'; \
     style-src 'none'; style-src-elem 'none'; style-src-attr 'none'; img-src 'none'; font-src 'none'; \
     media-src 'none'; connect-src 'none'; object-src 'none'; frame-src 'none'; child-src 'none'; \
     worker-src 'none'; manifest-src 'none'; prefetch-src 'none'; form-action 'none'; base-uri 'none'; sandbox";

/// A document that nothing may frame, for who has no name of the instance.
const NO_ANCESTOR: &str = "'none'";

/// The answer to a request with this `head`, of a client at the address `from` that came in at `entrance`, for the
/// record its target names on the origin `host` of an instance with this `naming`.
pub(crate) async fn answer(
    core: &Core,
    from: Option<IpAddr>,
    naming: &Naming,
    entrance: Entrance,
    host: Option<&Authority>,
    head: &Parts,
    has_body: bool,
) -> Response<Document> {
    // The port as well: a proxy that leaves it out, or has the client's here, is told at the first request and not
    // when one origin shows what is the other's.
    let host = host.filter(|host| host.port_u16() == Some(CONTENT_PORT));
    let Some((host, name)) = host.and_then(|host| Some((host, name_of(host)?))) else {
        return refusal(ApiError::BadHost, NO_ANCESTOR);
    };
    if let Err(error) = host::admit(naming, entrance, host) {
        return refusal(error, NO_ANCESTOR);
    }
    let ancestor = format!("https://{name}");
    match html_of(core, from, head, has_body).await {
        Ok((html, place)) => {
            let mut response = written(Document::of(&external::read(&html)), &ancestor);
            response.extensions_mut().insert(place);
            response
        }
        Err(error) => refusal(error, &ancestor),
    }
}

/// The external HTML of the record that the target of `head` names, and the place of the answer.
async fn html_of(
    core: &Core,
    from: Option<IpAddr>,
    head: &Parts,
    has_body: bool,
) -> Result<(String, LargePlace), ApiError> {
    let place = head.uri.path().strip_prefix(CONTENT_PATH);
    let place = place.and_then(|rest| rest.strip_prefix('/')?.split_once('/'));
    let place = place
        .and_then(|(id, ticket)| Some((Id::parse(id).ok()?, ContentTicket::from_text(ticket)?)));
    let (id, ticket) = place.ok_or(ApiError::NotFound)?;
    if !is_read(&head.method) {
        return Err(ApiError::MethodNotAllowed);
    }
    if head.uri.query().is_some() {
        return Err(ApiError::QueryRefused);
    }
    if has_body {
        return Err(ApiError::BodyRefused);
    }
    let session = cookie::session(&head.headers).ok_or(ApiError::SessionEnded)?;
    let ask = Ask::read(GatewayRequest::FramedContent {
        session,
        id,
        ticket,
    });
    match core.ask(from, ask).await {
        Ok(GatewayReply::ExternalContent(content)) => {
            let place = core.place_of_large(from, content.member);
            Ok((content.html, place.ok_or(ApiError::Busy)?))
        }
        Ok(_) => {
            core.other_answers.line(format_args!(
                "the Core gave another answer than that to {CONTENT_PATH}"
            ));
            Err(ApiError::UnexpectedReply)
        }
        Err(error) => Err(told(core, &error, CONTENT_PATH, false)),
    }
}

fn refusal(error: ApiError, ancestor: &str) -> Response<Document> {
    let mut response = written(Document::empty(), ancestor);
    *response.status_mut() = status(error);
    if error == ApiError::MethodNotAllowed {
        let headers = response.headers_mut();
        headers.insert(ALLOW, HeaderValue::from_static(ALLOWED));
    }
    response
}

fn written(document: Document, ancestor: &str) -> Response<Document> {
    let mut response = Response::new(document);
    let headers = response.headers_mut();
    for (name, value) in [
        (CONTENT_TYPE, "text/html; charset=utf-8"),
        (CACHE_CONTROL, "no-store"),
        (X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (REFERRER_POLICY, "no-referrer"),
        (X_DNS_PREFETCH_CONTROL, "off"),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    let policy = format!("{POLICY}; frame-ancestors {ancestor}");
    // Never without a policy, whatever a name could hold.
    let policy = HeaderValue::from_str(&policy)
        .unwrap_or(HeaderValue::from_static("default-src 'none'; sandbox"));
    headers.insert(CONTENT_SECURITY_POLICY, policy);
    response
}

#[cfg(test)]
mod tests;
