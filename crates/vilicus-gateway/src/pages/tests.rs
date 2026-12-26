//! Story 7.3: what the client is served as, and that nothing else is served.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::*;

const NAMED: &str = "vilicus.example.org";

fn asked(
    kind: Kind,
    host: &str,
    target: &str,
    accept: Option<&'static str>,
) -> Option<Response<Content>> {
    let accept = accept.map(|accept| (ACCEPT, accept));
    asked_with(kind, host, target, accept)
}

fn asked_with(
    kind: Kind,
    host: &str,
    target: &str,
    given: impl IntoIterator<Item = (HeaderName, &'static str)>,
) -> Option<Response<Content>> {
    let mut headers = HeaderMap::new();
    for (name, value) in given {
        headers.append(name, HeaderValue::from_static(value));
    }
    let host = host.parse().expect("a host");
    let uri = target.parse().expect("a target");
    answer(kind, &host, &Method::GET, &uri, &headers, false, None)
}

/// As a browser asks for a page.
const BROWSER: Option<&str> =
    Some("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8");

fn page(kind: Kind, host: &str, target: &str) -> Response<Content> {
    asked(kind, host, target, BROWSER).expect("a page")
}

fn header<'a>(response: &'a Response<Content>, name: &str) -> &'a str {
    let mut values = response.headers().get_all(name).iter();
    let value = values.next().expect("there").to_str().expect("text");
    assert!(values.next().is_none(), "{name} is given twice");
    value
}

/// The directives of the policy of `response`, by their names.
fn directives(response: &Response<Content>) -> BTreeMap<&str, Vec<&str>> {
    let mut directives = BTreeMap::new();
    for directive in header(response, "content-security-policy").split("; ") {
        let mut words = directive.split(' ');
        let name = words.next().expect("a name");
        // Browsers take the first of two and say nothing.
        assert!(directives.insert(name, words.collect()).is_none(), "{name}");
    }
    directives
}

fn text(response: Response<Content>) -> String {
    String::from_utf8(response.into_body().into_bytes().to_vec()).expect("text")
}

/// AC2 and AC7: the whole policy, written out by hand here, on each kind of listener. No browser keeps the page.
#[test]
fn a_page_has_the_policy_of_the_client() {
    for kind in [Kind::Https, Kind::Overlay, Kind::Proxy, Kind::Setup] {
        for path in PAGES {
            let response = page(kind, NAMED, path);
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(header(&response, "cache-control"), "no-store");
            let frames = if kind == Kind::Setup {
                "'none'"
            } else {
                "https://vilicus.example.org:8443"
            };
            let expected = BTreeMap::from([
                ("default-src", vec!["'none'"]),
                ("script-src", vec!["'self'"]),
                ("style-src", vec!["'self'"]),
                ("img-src", vec!["'self'"]),
                ("connect-src", vec!["'self'"]),
                ("worker-src", vec!["'none'"]),
                ("frame-src", vec![frames]),
                ("form-action", vec!["'none'"]),
                ("base-uri", vec!["'none'"]),
                ("frame-ancestors", vec!["'none'"]),
                ("trusted-types", vec!["lit-html"]),
                ("require-trusted-types-for", vec!["'script'"]),
            ]);
            assert_eq!(directives(&response), expected, "{kind:?}");
        }
    }
}

/// Story 8.4 (D190): whoever had this origin before may have left a worker that answers for it. Its script is the one that
/// ends, wherever it was, and nothing else is given to a browser that asks for one.
#[test]
fn the_script_of_a_worker_is_the_one_that_ends() {
    let worker = HeaderName::from_static("service-worker");
    let asset = ASSETS[0].path;
    for kind in [Kind::Https, Kind::Overlay, Kind::Proxy, Kind::Setup] {
        for target in ["/", "/sw.js", "/a/b.js?1", "/api/v1/session", asset] {
            let response = asked_with(kind, NAMED, target, [(worker.clone(), "script")]);
            let response = response.expect("an answer");
            assert_eq!(response.status(), StatusCode::OK);
            let type_of = "text/javascript; charset=utf-8";
            assert_eq!(header(&response, "content-type"), type_of);
            assert_eq!(header(&response, "cache-control"), "no-store");
            assert_eq!(header(&response, "service-worker-allowed"), "/");
            let policy = header(&response, "content-security-policy");
            assert!(!policy.contains("sandbox"), "{policy}");
            assert_eq!(text(response), ENDING_WORKER);
        }
    }
    assert!(ENDING_WORKER.contains("self.registration.unregister()"));
    // A page that asks for the same address gets what is there.
    assert!(asked(Kind::Https, NAMED, "/sw.js", None).is_none());
    let other = asked_with(Kind::Https, NAMED, "/sw.js", [(worker, "other")]);
    assert!(other.is_none());
}

/// AC7: frames of the name the browser uses, on the one other port, whatever port it uses itself. An address has
/// no external content, and nothing a request says can add to the policy.
#[test]
fn frames_come_from_the_content_origin_alone() {
    let named = "https://vilicus.example.org:8443";
    for (host, frames) in [
        (NAMED, named),
        ("vilicus.example.org:9443", named),
        ("Vilicus", "https://Vilicus:8443"),
        ("192.0.2.10", "'none'"),
        ("192.0.2.10:443", "'none'"),
        ("[2001:db8::1]:443", "'none'"),
        ("under_score.example.org", "'none'"),
        ("vilicus.example.org.", "'none'"),
        ("*.example.org", "'none'"),
        ("a;script-src", "'none'"),
        ("a,b", "'none'"),
        ("127.1", "'none'"),
        ("0x7f.1", "'none'"),
        ("2130706433", "'none'"),
        ("0x7f000001", "'none'"),
        ("192.0.2.0Xa", "'none'"),
        ("-", "'none'"),
        ("-a.example.org", "'none'"),
        ("a-.example.org", "'none'"),
        ("1.example.org", "https://1.example.org:8443"),
        ("a-1.0xample", "'none'"),
    ] {
        let response = page(Kind::Https, host, "/");
        assert_eq!(directives(&response)["frame-src"], [frames], "{host}");
    }
}

/// A name is as long as the DNS has room for, and no longer.
#[test]
fn a_name_has_the_lengths_of_the_dns() {
    let label = "a".repeat(63);
    let name = format!("{label}.{label}.{label}.{}", &label[..61]);
    assert_eq!(name.len(), 253);
    for (host, is_name) in [
        (label.clone(), true),
        (format!("{label}a"), false),
        (name.clone(), true),
        (format!("{name}a"), false),
    ] {
        let response = page(Kind::Https, &host, "/");
        let frames = directives(&response)["frame-src"].clone();
        assert_eq!(frames != ["'none'"], is_name, "{}", host.len());
    }
}

/// Story 7.4, AC2: the page is in the language the browser prefers before the client runs, on each listener and where
/// there is no page too. The client takes it from there, so this is the one place that compares the preferences.
#[test]
fn a_page_is_in_the_language_the_browser_prefers() {
    let language = |kind, target, preferred: &[&'static str]| {
        let given = preferred.iter().map(|value| (ACCEPT_LANGUAGE, *value));
        let given = given.chain([(ACCEPT, BROWSER.expect("a value"))]);
        let document = text(asked_with(kind, NAMED, target, given).expect("a page"));
        let (_, rest) = document.split_once("<html lang=\"").expect("a language");
        rest.split_once('"').expect("an end").0.to_owned()
    };
    for (preferred, expected) in [
        (&[][..], "en"),
        (&["fr"], "fr"),
        (&["fr-FR,fr;q=0.9,en-US;q=0.8,en;q=0.7"], "fr"),
        (&["fr-CA"], "fr"),
        (&["FR-be"], "fr"),
        (&["en-GB,en;q=0.9,fr;q=0.8"], "en"),
        (&["en;q=0.7, fr;q=0.8"], "fr"),
        (&["en;q=0.7 , fr ; q=0.8"], "fr"),
        // Neither comes first, so the one that is preferred to the other.
        (&["de-DE,de;q=0.9,fr;q=0.5,en;q=0.3"], "fr"),
        (&["de", "fr;q=0.5"], "fr"),
        (&["de-DE,de;q=0.9"], "en"),
        (&["*"], "en"),
        (&["fr;q=0"], "en"),
        (&["fr;q=0, en;q=0"], "en"),
        (&["fr, en"], "fr"),
        (&["fr;Q=0.9,en;q=0.1"], "fr"),
        // `*` is the languages the browser does not name.
        (&["en;q=0,*"], "fr"),
        (&["en;q=0", "*;q=0.1"], "fr"),
        (&["de,*;q=0.5"], "en"),
        (&["fr,*;q=0.5"], "fr"),
        (&["fr;q=0.5,*;q=0.8"], "en"),
        (&["en;q=0.5,*;q=0"], "en"),
        // As many letters, or more, are another language.
        (&["fro"], "en"),
        (&["frr-DE"], "en"),
        // What nobody can read is no preference, and does no harm to the others.
        (&["fr;q=2"], "en"),
        (&["fr;q=NaN"], "en"),
        (&["fr;q=-1"], "en"),
        (&["fr;q="], "en"),
        (&["fr;level=1"], "en"),
        (&["fr;q=1e0"], "en"),
        (&["fr;q=+1"], "en"),
        (&["fr;q=.5"], "en"),
        (&["fr;q=0.5.5"], "en"),
        (&["", ";;,,q=1", "fr;q=0.1"], "fr"),
    ] {
        for kind in [Kind::Https, Kind::Overlay, Kind::Proxy, Kind::Setup] {
            for target in ["/", "/nothing"] {
                assert_eq!(language(kind, target, preferred), expected, "{preferred:?}");
            }
        }
    }
    let first = language(Kind::Https, "/", &[]);
    assert_eq!(first, DOCUMENTS[0].0);
}

/// Each document says its own language, and they ask for the same files.
#[test]
fn the_documents_differ_in_their_language_alone() {
    let files = |document: &str| {
        let parts = document.split('"').filter(|part| part.starts_with('/'));
        parts.map(str::to_owned).collect::<Vec<_>>()
    };
    assert!(DOCUMENTS.len() > 1);
    for (language, document) in DOCUMENTS {
        assert!(document.contains(&format!("<html lang=\"{language}\">")));
        assert_eq!(files(document), files(DOCUMENTS[0].1), "{language}");
    }
}

/// AC1: what the document asks for is embedded, under a type a browser takes it as, and kept for good under a name
/// that changes with it.
#[test]
fn what_the_document_asks_for_is_served() {
    let document = text(page(Kind::Https, NAMED, "/"));
    let mut found = 0;
    for part in document.split('"').filter(|part| part.starts_with('/')) {
        assert!(ASSETS.iter().any(|asset| asset.path == part), "{part}");
        found += 1;
    }
    assert_eq!(found, 3, "an icon, a style sheet and a script: {document}");
    for asset in ASSETS {
        let response = asked(Kind::Https, NAMED, asset.path, Some("*/*")).expect("served");
        assert_eq!(response.status(), StatusCode::OK);
        let expected = match asset.path.rsplit_once('.').expect("a kind").1 {
            "js" => "text/javascript; charset=utf-8",
            "css" => "text/css; charset=utf-8",
            "svg" => "image/svg+xml",
            other => panic!("{other}"),
        };
        assert_eq!(header(&response, "content-type"), expected);
        assert_eq!(
            header(&response, "cache-control"),
            "public, max-age=31536000, immutable"
        );
        assert_eq!(
            header(&response, "content-security-policy"),
            "default-src 'none'; frame-ancestors 'none'; sandbox"
        );
        let len = response.body().0.len();
        let bytes = response.into_body().into_bytes();
        assert_eq!(bytes, asset.bytes);
        assert_eq!(bytes.len(), len);
        assert!(!bytes.is_empty());
    }
}

#[test]
fn every_file_of_the_client_has_the_same_guards() {
    let assets = ASSETS.iter().map(|asset| asset.path);
    for target in assets.chain(["/", "/nothing"]) {
        let response = page(Kind::Https, NAMED, target);
        for (name, value) in [
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "no-referrer"),
            ("cross-origin-opener-policy", "same-origin"),
            ("cross-origin-resource-policy", "same-origin"),
        ] {
            assert_eq!(header(&response, name), value, "{target}");
        }
        assert_eq!(
            header(&response, "content-type") == "text/html; charset=utf-8",
            !target.starts_with("/assets/"),
            "{target}"
        );
        let varies = response.headers().get("vary").map(HeaderValue::as_bytes);
        let expected = (!target.starts_with("/assets/")).then_some(&b"accept-language"[..]);
        assert_eq!(varies, expected, "{target}");
    }
}

/// The document of an unknown address says that nothing is there, to a browser alone: a program gets the declared
/// error of the API, and so does whoever asks for an API route or a file of another version.
#[test]
fn an_unknown_address_is_a_page_for_a_browser_alone() {
    let missing = page(Kind::Https, NAMED, "/nothing");
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    assert_eq!(header(&missing, "cache-control"), "no-store");
    for accept in [
        None,
        Some("*/*"),
        Some("application/json, text/event-stream"),
    ] {
        assert!(asked(Kind::Https, NAMED, "/nothing", accept).is_none());
    }
    for target in [
        "/api/",
        "/api/v1/instance",
        "/api/v2/x",
        "/assets/client.js",
    ] {
        let answer = asked(Kind::Https, NAMED, target, BROWSER);
        assert!(answer.is_none(), "{target}");
    }
}

/// A page and a file are read, whole. A page is that of its path, as the client itself has it; the name of a file
/// has no query.
#[test]
fn nothing_but_a_plain_read_is_for_the_client() {
    let (host, headers) = (NAMED.parse().expect("a host"), HeaderMap::new());
    for target in ["/", ASSETS[0].path] {
        let uri: Uri = target.parse().expect("a target");
        let is_taken = |method: &Method, has_body| {
            answer(Kind::Https, &host, method, &uri, &headers, has_body, None).is_some()
        };
        for method in [Method::GET, Method::HEAD] {
            assert!(is_taken(&method, false), "{method}");
            assert!(!is_taken(&method, true), "{method}");
        }
        for method in [Method::POST, Method::PUT, Method::DELETE, Method::OPTIONS] {
            assert!(!is_taken(&method, false), "{method}");
        }
        for query in ["?", "?a=1"] {
            let with_query = format!("{target}{query}");
            let status = asked(Kind::Https, NAMED, &with_query, None).map(|got| got.status());
            let expected = (target == "/").then_some(StatusCode::OK);
            assert_eq!(status, expected, "{with_query}");
        }
    }
}

/// No path of a request reaches a file: each way to write one that leads elsewhere is no path of the table.
#[test]
fn a_path_is_looked_up_and_never_opened() {
    let asset = ASSETS[0].path;
    let name = asset.strip_prefix("/assets/").expect("an asset");
    for target in [
        "/index.html".to_owned(),
        "/files.rs".to_owned(),
        "/assets/../files.rs".to_owned(),
        "/assets/%2e%2e/files.rs".to_owned(),
        "/assets//usr/lib/os-release".to_owned(),
        "/assets/".to_owned(),
        format!("/{asset}"),
        format!("{asset}/"),
        format!("/assets/./{name}"),
        format!("/assets/%{:02x}{}", name.as_bytes()[0], &name[1..]),
        asset.to_ascii_uppercase(),
    ] {
        let answer = asked(Kind::Https, NAMED, &target, None);
        assert!(answer.is_none(), "{target}");
    }
}

/// AC1: the table has each file of `client/`, and nothing else is there. `web/check.sh` holds the files to their
/// sources.
#[test]
fn every_built_file_is_embedded() {
    fn files(directory: &Path, found: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(directory).expect("a directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                files(&path, found);
            } else {
                found.push(path);
            }
        }
    }
    let dist = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/client"));
    let mut found = Vec::new();
    files(dist, &mut found);
    let mut found: Vec<String> = found
        .iter()
        .map(|path| format!("/{}", path.strip_prefix(dist).expect("below").display()))
        .collect();
    found.sort();
    let assets = ASSETS.iter().map(|asset| asset.path.to_owned());
    let documents = DOCUMENTS
        .iter()
        .map(|(language, _)| format!("/index.{language}.html"));
    let mut expected: Vec<String> = assets.chain(documents).collect();
    expected.push("/files.rs".to_owned());
    expected.sort();
    assert_eq!(found, expected);
}
