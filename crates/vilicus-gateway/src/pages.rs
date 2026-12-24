//! The web client: its document and what that asks for, embedded in the program (spine AD-19; D180).
//!
//! `web/build.mjs` writes the files and the table of them. A request is compared with the paths of that table and
//! is never made a path of a file system. Each document has a policy of its own, with a nonce of its own, so no
//! browser may keep one; the name of each other file changes with what it holds, so a browser may keep it for good.
//! An open page never gets the files of another version: their names are not those it asks for.

use hyper::body::Bytes;
use hyper::header::{
    ACCEPT, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HeaderMap, HeaderName,
    HeaderValue, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS,
};
use hyper::http::uri::Authority;
use hyper::{Method, Response, StatusCode, Uri};
use rustls::crypto::aws_lc_rs;
use vilicus_proto::client::ApiError;

use crate::listener::Kind;

include!("../client/files.rs");

/// A file the document asks for.
pub(crate) struct Asset {
    pub(crate) path: &'static str,
    content_type: &'static str,
    bytes: &'static [u8],
}

/// The body of an answer: something embedded, and nothing else, since it is made here alone.
#[derive(Debug)]
pub(crate) struct Content(Bytes);

impl Content {
    pub(crate) fn into_bytes(self) -> Bytes {
        self.0
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
}

/// What the paths of the API and of the embedded files begin with. No page is there, whoever asks.
const NOT_PAGES: [&str; 2] = ["/api/", "/assets/"];

/// Port of the origin of external content, on the name of the instance (D139). Story 7.5 opens it.
const CONTENT_PORT: u16 = 8443;

const DOCUMENT_TYPE: &str = "text/html; charset=utf-8";

/// Of every file of the client. The policies on other origins keep a page of one from reading, embedding or holding
/// a window of the client.
const HEADERS: [(HeaderName, &str); 4] = [
    (X_CONTENT_TYPE_OPTIONS, "nosniff"),
    (REFERRER_POLICY, "no-referrer"),
    (
        HeaderName::from_static("cross-origin-opener-policy"),
        "same-origin",
    ),
    (
        HeaderName::from_static("cross-origin-resource-policy"),
        "same-origin",
    ),
];

/// For what is no document, should a browser open it as one.
const ASSET_POLICY: &str = "default-src 'none'; frame-ancestors 'none'; sandbox";

/// The answer to a request of a browser for the client, on a listener of `kind` that it called `host`; `None` when
/// it is for something else. A browser that asks for a page there is none of gets the document, which says so. To a
/// HEAD it is that to a GET, whose body hyper leaves out. A page is told by its path alone, as the client does it:
/// a query is nothing to it, and other programs add one to a link.
pub(crate) fn answer(
    kind: Kind,
    host: &Authority,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    has_body: bool,
) -> Option<Response<Content>> {
    if !is_read(method) || has_body {
        return None;
    }
    let target = uri.path_and_query()?.as_str();
    if let Some(asset) = ASSETS.iter().find(|asset| asset.path == target) {
        return Some(file(asset));
    }
    if PAGES.contains(&uri.path()) {
        return Some(document(StatusCode::OK, kind, host));
    }
    let is_page = !NOT_PAGES.iter().any(|start| target.starts_with(start));
    (is_page && wants_page(headers)).then(|| document(StatusCode::NOT_FOUND, kind, host))
}

/// Why a request for a page or a file of the client, which [`answer`] has nothing for, is refused.
pub(crate) fn refusal(method: &Method, uri: &Uri, has_body: bool) -> Option<ApiError> {
    let path = uri.path();
    let is_there = PAGES.contains(&path) || ASSETS.iter().any(|asset| asset.path == path);
    if is_there && !is_read(method) {
        Some(ApiError::MethodNotAllowed)
    } else {
        (is_there && has_body).then_some(ApiError::BodyRefused)
    }
}

/// The methods of [`is_read`], for who used another.
pub(crate) const ALLOWED: &str = "GET, HEAD";

fn is_read(method: &Method) -> bool {
    ALLOWED
        .split(", ")
        .any(|allowed| allowed == method.as_str())
}

/// Whether it is a person who follows an address, and not a program: a browser names HTML then, and then alone.
fn wants_page(headers: &HeaderMap) -> bool {
    let mut accepted = headers.get_all(ACCEPT).iter();
    accepted.any(|value| {
        value
            .to_str()
            .is_ok_and(|value| value.contains("text/html"))
    })
}

fn file(asset: &Asset) -> Response<Content> {
    written(
        StatusCode::OK,
        asset.content_type,
        "public, max-age=31536000, immutable",
        HeaderValue::from_static(ASSET_POLICY),
        Bytes::from_static(asset.bytes),
    )
}

fn document(status: StatusCode, kind: Kind, host: &Authority) -> Response<Content> {
    let content = content_origin(kind, host);
    let made = nonce().and_then(|nonce| {
        let policy = HeaderValue::from_str(&policy(&nonce, content.as_deref())).ok()?;
        Some((policy, Bytes::from_static(DOCUMENT.as_bytes())))
    });
    // Never the document without its policy.
    let (status, (policy, body)) = match made {
        Some(made) => (status, made),
        None => (
            StatusCode::INTERNAL_SERVER_ERROR,
            (HeaderValue::from_static(ASSET_POLICY), Bytes::new()),
        ),
    };
    written(status, DOCUMENT_TYPE, "no-store", policy, body)
}

/// The policy of a document (AD-19): scripts, styles, images and requests of its own origin alone, one Trusted
/// Types policy, that of Lit, and frames of `content` alone.
///
/// The document does not have the nonce, so that it allows nothing: its one script is allowed by its origin. A
/// script that has the nonce hands it to what it imports as it runs, and a module of any origin is allowed then,
/// which Trusted Types do not see (`web/browser/probes.ts`).
fn policy(nonce: &str, content: Option<&str>) -> String {
    let frames = content.unwrap_or("'none'");
    format!(
        "default-src 'none'; script-src 'self' 'nonce-{nonce}'; style-src 'self'; img-src 'self'; \
         connect-src 'self'; frame-src {frames}; form-action 'none'; base-uri 'none'; frame-ancestors 'none'; \
         trusted-types lit-html; require-trusted-types-for 'script'"
    )
}

/// The origin of external content, for a browser that reached the client as `host`: that name on another port. A
/// new instance, at an address, has no name and no such content (D138, D139), and a policy can hold no IPv6 address.
/// The lengths are those of the DNS (RFC 1035, 2.3.4). A last label of digits, or of `0x` and more, is an address
/// in one of the forms browsers know (WHATWG URL, "ends in a number").
fn content_origin(kind: Kind, host: &Authority) -> Option<String> {
    let name = host.host();
    let is_label = |label: &str| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    let last = name.rsplit('.').next().unwrap_or_default();
    let is_number = last.bytes().all(|byte| byte.is_ascii_digit())
        || last
            .get(..2)
            .is_some_and(|start| start.eq_ignore_ascii_case("0x"));
    let is_name = name.len() <= 253 && name.split('.').all(is_label) && !is_number;
    (kind != Kind::Setup && is_name).then(|| format!("https://{name}:{CONTENT_PORT}"))
}

/// 128 bits nobody can foresee, as text that needs no escape in HTML or in a header.
fn nonce() -> Option<String> {
    let mut bytes = [0; 16];
    let random = aws_lc_rs::default_provider().secure_random;
    random.fill(&mut bytes).ok()?;
    Some(format!("{:032x}", u128::from_be_bytes(bytes)))
}

fn written(
    status: StatusCode,
    content_type: &'static str,
    kept: &'static str,
    policy: HeaderValue,
    body: Bytes,
) -> Response<Content> {
    let mut response = Response::new(Content(body));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    for (name, value) in HEADERS {
        headers.insert(name, HeaderValue::from_static(value));
    }
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static(kept));
    headers.insert(CONTENT_SECURITY_POLICY, policy);
    response
}

#[cfg(test)]
mod tests;
