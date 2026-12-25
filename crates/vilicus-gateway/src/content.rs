//! The origin of external content: the instance's name on [`CONTENT_PORT`] (spine AD-19; D139, D182).
//!
//! A listener of this origin serves the content of a record and nothing else: no file of the client and no route of
//! the API is there, and no other listener has a path of here. The client shows it in a frame that is sandboxed; the
//! policy says so too, so that content opened in any other way has no more rights.
//!
//! What is served is made of constants, of the name of the instance and of what [`external`] wrote. No header of the
//! request or of the Core is in the answer, so none can set a cookie or loosen the policy. An id is no proof of a
//! right: who shows no session is refused here, and whether the session may read the record is for the Core to find
//! out, which refuses every record until there are sessions (Story 7.6).

use std::net::IpAddr;

use hyper::body::Bytes;
use hyper::header::{
    ALLOW, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HeaderMap, HeaderName,
    HeaderValue, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS, X_DNS_PREFETCH_CONTROL,
};
use hyper::http::uri::Authority;
use hyper::{Method, Response, Uri};
use vilicus_proto::client::{ApiError, Ask, CONTENT_PATH, CONTENT_PORT};
use vilicus_proto::gateway::{GatewayReply, GatewayRequest};
use vilicus_types::Id;

use crate::api::{status, told};
use crate::client::{Core, LargePlace};
use crate::cookie;
use crate::external::{self, Shown};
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

/// The answer to a request, of a client at the address `from`, for the record that `uri` names on the origin `host`.
pub(crate) async fn answer(
    core: &Core,
    from: Option<IpAddr>,
    host: Option<&Authority>,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    has_body: bool,
) -> Response<Document> {
    // The port as well: a proxy that leaves it out, or has the client's here, is told at the first request and not
    // when one origin shows what is the other's.
    let host = host.filter(|host| host.port_u16() == Some(CONTENT_PORT));
    let Some(name) = host.and_then(name_of) else {
        return refusal(ApiError::BadHost, NO_ANCESTOR);
    };
    let ancestor = format!("https://{name}");
    match html_of(core, from, method, uri, headers, has_body).await {
        Ok((html, place)) => {
            let mut response = written(Document::of(&external::read(&html)), &ancestor);
            response.extensions_mut().insert(place);
            response
        }
        Err(error) => refusal(error, &ancestor),
    }
}

/// The external HTML of the record that `uri` names, and the place of the answer.
async fn html_of(
    core: &Core,
    from: Option<IpAddr>,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    has_body: bool,
) -> Result<(String, LargePlace), ApiError> {
    let id = uri.path().strip_prefix(CONTENT_PATH);
    let id = id.and_then(|rest| rest.strip_prefix('/'));
    let id = id.and_then(|id| Id::parse(id).ok());
    let id = id.ok_or(ApiError::NotFound)?;
    if !is_read(method) {
        return Err(ApiError::MethodNotAllowed);
    }
    if uri.query().is_some() {
        return Err(ApiError::QueryRefused);
    }
    if has_body {
        return Err(ApiError::BodyRefused);
    }
    let session = cookie::session(headers).ok_or(ApiError::NotFound)?;
    let ask = Ask::read(GatewayRequest::ExternalContent {
        session: session.clone(),
        id,
    });
    match core.ask(from, ask).await {
        Ok(GatewayReply::ExternalContent(content)) => {
            let place = core.place_of_large(from, &session).ok_or(ApiError::Busy)?;
            Ok((content.html, place))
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
