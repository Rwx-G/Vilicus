//! The web client: its document and what that asks for, embedded in the program (spine AD-19; D180).
//!
//! `web/build.mjs` writes the files and the table of them. A request is compared with the paths of that table and
//! is never made a path of a file system. A document names the files of one version, under a policy that follows from
//! the request, so no browser may keep one; the name of each other file changes with what it holds, so a browser may keep it for good.
//! An open page never gets the files of another version: their names are not those it asks for.

use hyper::body::Bytes;
use hyper::header::{
    ACCEPT, ACCEPT_LANGUAGE, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HeaderMap,
    HeaderName, HeaderValue, REFERRER_POLICY, VARY, X_CONTENT_TYPE_OPTIONS,
};
use hyper::http::uri::Authority;
use hyper::{Method, Response, StatusCode, Uri};
use vilicus_proto::client::{ApiError, CONTENT_PORT};
use vilicus_types::InstanceName;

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
}

/// The service worker that this instance has: one that ends. The client has none, so a browser that asks for one was given
/// it by somebody else who had this origin, as a Gateway that was taken over (D190). Such a worker answers for the honest
/// Gateway, for good, and only the question for its script goes past it. When the browser asks, this one takes its place,
/// forgets what it kept, goes, and has its pages come from here. A worker whose script the HTTP cache keeps is not reached:
/// the browser may ask nobody for up to a day (R157).
const ENDING_WORKER: &str = r#"self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => {
  event.waitUntil((async () => {
    for (const name of await caches.keys()) await caches.delete(name);
    const pages = await self.clients.matchAll({ type: "window" });
    await self.registration.unregister();
    for (const page of pages) page.navigate(page.url).catch(() => {});
  })());
});
"#;

/// The policy of [`ENDING_WORKER`]. That of a file has `sandbox`, with which Chrome gives a worker an origin of its own,
/// where it can neither end nor reach a page.
const WORKER_POLICY: &str = "default-src 'none'";

/// Whether a browser asks for the script of a service worker, as it says by itself and no page can (Service Workers,
/// "Service-Worker").
fn wants_worker(headers: &HeaderMap) -> bool {
    headers
        .get("service-worker")
        .is_some_and(|value| value == "script")
}

/// [`ENDING_WORKER`], whatever its path was, for as many pages as the one before had.
fn ending_worker() -> Response<Content> {
    let mut response = written(
        StatusCode::OK,
        "text/javascript; charset=utf-8",
        "no-store",
        HeaderValue::from_static(WORKER_POLICY),
        Bytes::from_static(ENDING_WORKER.as_bytes()),
    );
    let headers = response.headers_mut();
    let scope = HeaderName::from_static("service-worker-allowed");
    headers.insert(scope, HeaderValue::from_static("/"));
    response
}

/// What the paths of the API and of the embedded files begin with. No page is there, whoever asks.
const NOT_PAGES: [&str; 2] = ["/api/", "/assets/"];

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
/// a query is nothing to it, and other programs add one to a link. The script of a service worker is [`ENDING_WORKER`]
/// at each path. The page of the setup may ask the instance under the name `chosen` for it as well.
pub(crate) fn answer(
    kind: Kind,
    host: &Authority,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    has_body: bool,
    chosen: Option<&InstanceName>,
) -> Option<Response<Content>> {
    if !is_read(method) || has_body {
        return None;
    }
    if wants_worker(headers) {
        return Some(ending_worker());
    }
    let target = uri.path_and_query()?.as_str();
    if let Some(asset) = ASSETS.iter().find(|asset| asset.path == target) {
        return Some(file(asset));
    }
    let chosen = chosen.filter(|_| kind == Kind::Setup);
    let document = |status| document(status, kind, host, headers, chosen);
    if PAGES.contains(&uri.path()) {
        return Some(document(StatusCode::OK));
    }
    let is_page = !NOT_PAGES.iter().any(|start| target.starts_with(start));
    (is_page && wants_page(headers)).then(|| document(StatusCode::NOT_FOUND))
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

pub(crate) fn is_read(method: &Method) -> bool {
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

/// The document in the language the browser prefers of those there are (RFC 9110, 12.5.4), whatever the country, and
/// in the first of them when it names none (Story 7.4, AC2). A `*` is each language the browser does not name. What
/// cannot be read is no preference.
fn preferred_document(headers: &HeaderMap) -> &'static str {
    let values = headers.get_all(ACCEPT_LANGUAGE).iter();
    let ranges: Vec<_> = values
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|range| {
            let (tag, weight) = range.split_once(';').unwrap_or((range, "q=1"));
            let language = tag.trim().split('-').next()?;
            Some((language, weight_of(weight.trim())?))
        })
        .collect();
    let document_in = |language: &str| {
        DOCUMENTS
            .iter()
            .find(|(each, _)| each.eq_ignore_ascii_case(language))
    };
    let unnamed = DOCUMENTS.iter().find(|(each, _)| {
        ranges
            .iter()
            .all(|(language, _)| !each.eq_ignore_ascii_case(language))
    });
    let (_, mut preferred) = DOCUMENTS[0];
    let mut most = 0.0;
    for (language, weight) in &ranges {
        let document = match *language {
            "*" => unnamed,
            language => document_in(language),
        };
        if let Some((_, document)) = document
            && *weight > most
        {
            (most, preferred) = (*weight, document);
        }
    }
    preferred
}

/// The weight that `parameter` gives, `q=` and a number from 0 to 1 with no sign or exponent (RFC 9110, 12.4.2).
fn weight_of(parameter: &str) -> Option<f32> {
    let number = parameter.strip_prefix(['q', 'Q'])?.strip_prefix('=')?;
    let is_plain = number.starts_with(['0', '1'])
        && number
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.');
    let weight = number.parse().ok()?;
    (is_plain && weight <= 1.0).then_some(weight)
}

fn document(
    status: StatusCode,
    kind: Kind,
    host: &Authority,
    headers: &HeaderMap,
    chosen: Option<&InstanceName>,
) -> Response<Content> {
    let content = content_origin(kind, host);
    // Never without a policy: that of a file allows nothing at all.
    let policy = HeaderValue::from_str(&policy(content.as_deref(), chosen))
        .unwrap_or(HeaderValue::from_static(ASSET_POLICY));
    let body = Bytes::from_static(preferred_document(headers).as_bytes());
    let mut response = written(status, DOCUMENT_TYPE, "no-store", policy, body);
    // For a proxy that is set to keep what it was told not to.
    let headers = response.headers_mut();
    headers.insert(VARY, HeaderValue::from_name(ACCEPT_LANGUAGE));
    response
}

/// The policy of a document (AD-19): scripts, styles, images and requests of its own origin alone, one Trusted
/// Types policy, that of Lit, and frames of `content` alone. No worker, since one would outlive the page. The page of
/// the setup asks the instance under the name `chosen` for it too, whether this browser reaches it so. That name is as
/// the Core stored it, never as it was typed.
///
/// It has no nonce. The one script of the document is allowed by its origin, and the browser tells a page its own
/// policy, so any script could take the nonce and load a module of another origin, which Trusted Types do not see
/// (`web/browser/probes.ts`).
fn policy(content: Option<&str>, chosen: Option<&InstanceName>) -> String {
    let frames = content.unwrap_or("'none'");
    let chosen = chosen.map_or(String::new(), |name| format!(" {}", name.origin()));
    format!(
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
         connect-src 'self'{chosen}; worker-src 'none'; frame-src {frames}; form-action 'none'; base-uri 'none'; \
         frame-ancestors 'none'; trusted-types lit-html; require-trusted-types-for 'script'"
    )
}

/// The origin of external content, for a browser that reached the client as `host`: that name on another port. A
/// new instance, at an address, has no name and no such content (D138, D139), and a policy can hold no IPv6 address.
fn content_origin(kind: Kind, host: &Authority) -> Option<String> {
    let name = name_of(host).filter(|_| kind != Kind::Setup)?;
    Some(format!("https://{name}:{CONTENT_PORT}"))
}

/// The name in `host`, if it is one and no address, in a form that a policy can hold.
/// The lengths are those of the DNS (RFC 1035, 2.3.4). A last label of digits, or of `0x` and more, is an address
/// in one of the forms browsers know (WHATWG URL, "ends in a number").
pub(crate) fn name_of(host: &Authority) -> Option<&str> {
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
    is_name.then_some(name)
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
