use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};
use vilicus_proto::client::ExternalLink;

use super::check::check;
use super::tags::Element;
use super::{MAX_HTML_LEN, read};

fn file(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

fn text_of(path: &str) -> String {
    let text = fs::read_to_string(file(path)).expect("readable");
    text.replace("\r\n", "\n")
}

fn shown(html: &str) -> String {
    read(html).html
}

fn links(html: &str) -> Vec<ExternalLink> {
    read(html).links
}

fn addresses(html: &str) -> Vec<String> {
    let links = links(html).into_iter();
    links.filter_map(|link| link.address).collect()
}

const FIXTURES: &str = "web/browser/external-content/fixtures.json";
const MARKUP: &str = "web/browser/external-content/markup.json";

/// `html` with what the placeholders of `name` stand for.
fn filled(html: &str, name: &str, mark: &str) -> String {
    html.replace("{MARK}", mark)
        .replace(
            "{A}",
            &format!("https://r1-{name}.attacker.example/v/{name}"),
        )
        .replace("{H}", &format!("r1-{name}.attacker.example"))
        .replace("{P}", &format!("https://example.com/api/{name}"))
        .replace("{APP}", "https://example.com")
        .replace("{RUN}", "r1")
        .replace("{V}", name)
}

/// Every vector there is, by its name: those of the spike (E26), and those that aim at the reader.
fn vectors() -> Vec<(String, String)> {
    let fixtures: Value = serde_json::from_str(&text_of(FIXTURES)).expect("JSON");
    let markup: Value = serde_json::from_str(&text_of(MARKUP)).expect("JSON");
    let mark = fixtures["mark"].as_str().expect("text");
    let part = |vector: &Value, part: &str| {
        let name = vector["name"].as_str().expect("a name");
        (
            name.to_owned(),
            filled(vector[part].as_str().unwrap_or_default(), name, mark),
        )
    };
    let mut all = Vec::new();
    for list in ["passive", "singles"] {
        for vector in fixtures[list].as_array().expect("a list") {
            let (name, head) = part(vector, "head");
            all.push((name, format!("{head}\n{}", part(vector, "body").1)));
        }
    }
    let together: Vec<&str> = all.iter().map(|(_, html)| html.as_str()).collect();
    let together = together.join("\n");
    all.push(("all of the spike".to_owned(), together));
    for vector in markup["vectors"].as_array().expect("a list") {
        all.push(part(vector, "html"));
    }
    all
}

/// The elements are those that E26 was tried with.
#[test]
fn the_elements_are_those_of_the_spike() {
    let source = text_of("spikes/separate-origin/src/sanitize.rs");
    let (_, after) = source.split_once("pub const KEPT_ELEMENTS").expect("there");
    let (_, after) = after.split_once("= &[").expect("a list");
    let (list, _) = after.split_once("];").expect("its end");
    let kept: Vec<&str> = list
        .split(',')
        .map(|name| name.trim().trim_matches('"'))
        .filter(|name| !name.is_empty())
        .collect();
    let written: Vec<&str> = Element::ALL.iter().map(|element| element.name()).collect();
    assert_eq!(written, kept);
}

/// The file of vectors, which the browser tests read too, has each one of the spike as it is there.
#[test]
fn the_vectors_are_those_of_the_spike() {
    let source = text_of("spikes/separate-origin/src/fixtures.rs").replace(
        r#"concat!("<script>", "{MARK}", "</script>")"#,
        r#""<script>{MARK}</script>""#,
    );
    let fixtures: Value = serde_json::from_str(&text_of(FIXTURES)).expect("JSON");
    assert!(source.contains(fixtures["mark"].as_str().expect("text")));
    for (list, call) in [("passive", "\n    v("), ("singles", "\n    s(")] {
        let vectors = fixtures[list].as_array().expect("a list");
        // Its functions are called once for each, and nowhere else at this depth.
        assert_eq!(source.matches(call).count(), vectors.len(), "{list}");
        let mut names = Vec::new();
        for vector in vectors {
            let text = |part: &str| vector[part].as_str().expect("text");
            let name = text("name");
            assert!(!names.contains(&name), "{name} twice");
            names.push(name);
            assert!(source.contains(&format!("\"{name}\"")), "{name}");
            for part in ["head", "body"] {
                assert!(source.contains(text(part)), "{name}: {part}");
            }
        }
    }
}

/// AC5: nothing of any vector can ask for something, run or lead anywhere, and reading what came out changes
/// nothing.
#[test]
fn every_vector_comes_out_inert_and_stays_as_it_is() {
    let all = vectors();
    for (name, html) in &all {
        check(html);
        assert!(
            name.starts_with("all") || !shown(html).contains("attacker.example") || is_text(name),
            "{name}: {}",
            shown(html)
        );
    }
}

/// The vectors whose markup a browser too shows as text.
fn is_text(name: &str) -> bool {
    ["textarea-rcdata", "plaintext"].contains(&name)
}

/// Each vector that aims at the reader becomes what is written beside it.
#[test]
fn each_vector_of_markup_becomes_what_is_expected() {
    let mut markup: Value = serde_json::from_str(&text_of(MARKUP)).expect("JSON");
    let is_written = std::env::var_os("VILICUS_WRITE_GENERATED").is_some_and(|value| value == "1");
    let mut wrong = String::new();
    for vector in markup["vectors"].as_array_mut().expect("a list") {
        let name = vector["name"].as_str().expect("a name").to_owned();
        let html = vector["html"].as_str().expect("text");
        let found = shown(html);
        if vector["shown"] != json!(found) {
            let _ = writeln!(wrong, "{name}\n  of {html:?}\n  is {found:?}");
            vector["shown"] = json!(found);
        }
    }
    if is_written {
        let written = serde_json::to_string_pretty(&markup).expect("JSON");
        // In ASCII: some of the characters are seen by nobody, or turn the line around.
        let mut plain = String::new();
        for character in written.chars() {
            if character.is_ascii() {
                plain.push(character);
            } else {
                for unit in character.encode_utf16(&mut [0; 2]) {
                    let _ = write!(plain, "\\u{unit:04x}");
                }
            }
        }
        fs::write(file(MARKUP), plain + "\n").expect("written");
    }
    assert!(wrong.is_empty() || is_written, "{wrong}");
}

/// What the spike recorded of the sanitizer it used.
#[test]
fn it_does_as_the_sanitizer_of_the_spike_did() {
    let source = text_of("spikes/separate-origin/src/sanitize.rs");
    let source = source.replace("\\\n             ", "");
    for (html, expected) in [
        (
            r#"<p lang="fr">Bonjour <b>x</b> <a href="https://example.com/" title="t">lien</a></p><table><tr><td colspan="2" style="color:red">c</td></tr></table>"#,
            r#"<p lang="fr">Bonjour <b>x</b> <a>lien</a></p><table><tbody><tr><td colspan="2">c</td></tr></tbody></table>"#,
        ),
        ("<script>alert(1)</script><style>p{}</style>ok", "ok"),
    ] {
        assert!(source.contains(&html.replace('"', "\\\"")), "{html}");
        assert!(
            source.contains(&expected.replace('"', "\\\"")),
            "{expected}"
        );
        assert_eq!(shown(html), expected);
    }
}

/// Every element in every other, every end after them, and text between: whatever holds what, it is read back as it
/// was written.
#[test]
fn any_three_tags_are_written_as_they_are_read() {
    let names: Vec<&str> = Element::ALL.iter().map(|element| element.name()).collect();
    for first in &names {
        for second in &names {
            check(&format!(
                "a<{first}>\nb<{second}>\nc</{first}>d</{second}>e"
            ));
            for third in [
                "a", "p", "b", "li", "td", "table", "pre", "h1", "caption", "dd", "div",
            ] {
                check(&format!(
                    "<{first}><{second}><{third}> x</{first}>y<{second}></{third}>z"
                ));
                check(&format!(
                    "<table><td><{first}>a<{second}>b</{third}>c</table>d<{third}>e"
                ));
            }
        }
    }
}

/// Tags in an order that no one thought of. The seed is fixed, so that a failure comes back.
#[test]
fn tags_in_any_order_are_written_as_they_are_read() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state >> 33).expect("31 bits") % below
    };
    let odd = [
        "<svg>",
        "</svg>",
        "<math>",
        "</math>",
        "<style>",
        "</style>",
        "<title>",
        "</title>",
        "<textarea>",
        "</textarea>",
        "<template>",
        "</template>",
        "<!--",
        "-->",
        "<![CDATA[",
        "]]>",
        "<script>",
        "</script>",
        "<xmp>",
        "</xmp>",
        "<img src=x>",
        "<select>",
        "<",
        "&",
        "&#10;",
        "\n",
        " ",
        "x",
        "\u{e9}",
        "\0",
        "\"",
        "'",
        ">",
        "/>",
        "=",
    ];
    for _ in 0..20_000 {
        let mut html = String::new();
        for _ in 0..next(24) {
            let element = Element::ALL[next(Element::ALL.len())].name();
            match next(4) {
                0 | 1 => html.push_str(&format!("<{element}>")),
                2 => html.push_str(&format!("</{element}>")),
                _ => html.push_str(odd[next(odd.len())]),
            }
        }
        check(&html);
    }
}

/// The end of the text, wherever it falls, is no fault: a cut is one of them.
#[test]
fn every_beginning_of_a_vector_is_read() {
    for (name, html) in vectors() {
        for (end, _) in html.char_indices().filter(|_| !name.starts_with("all")) {
            check(&html[..end]);
        }
    }
}

#[test]
fn nesting_has_a_limit_and_the_text_beyond_it_is_shown() {
    for tag in [
        "<div>",
        "<b>",
        "<ul><li>",
        "<blockquote>",
        "<table><tr><td>",
        "<table>",
        "<i><p>",
    ] {
        let html = format!("{}deep", tag.repeat(20_000));
        check(&html);
        assert!(shown(&html).contains("deep"), "{tag}");
    }
    let ends = format!("<p>a{}", "</div></table></b>".repeat(20_000));
    assert_eq!(shown(&ends), "<p>a</p>");
}

/// What is too long is cut, on a character, with every element ended, and the client is told.
#[test]
fn what_is_too_long_is_cut_and_told() {
    for (what, unit) in [
        ("characters of two bytes", "\u{e9}"),
        ("escapes", "\""),
        ("elements", "<table><td>"),
        ("tags", "<b></b>"),
        ("a tag", "<b title='"),
    ] {
        let html = format!("a<p>{}", unit.repeat(MAX_HTML_LEN / unit.len() + 1));
        let read = read(&html);
        assert!(!read.is_whole, "{what}");
        assert!(read.html.len() <= super::tree::MAX_LEN, "{what}");
        check(&html);
    }
    let fits = "a".repeat(MAX_HTML_LEN);
    let read = read(&fits);
    assert!(read.is_whole);
    assert_eq!(read.html, fits);
}

#[test]
fn the_links_are_told_and_not_written() {
    let html = r##"<a href="https://example.com/a?b=1&amp;c=2"> The <b>bank</b>
        page </a><p><a href="mailto:user@example.com">write</a><a>nothing</a><a href="">none</a><a href="#top">top</a>"##;
    assert_eq!(
        links(html),
        [
            ExternalLink {
                shown: "The bank page".to_owned(),
                address: Some("https://example.com/a?b=1&c=2".to_owned()),
            },
            ExternalLink {
                shown: "write".to_owned(),
                address: Some("mailto:user@example.com".to_owned()),
            },
        ]
    );
    assert!(!shown(html).contains("example.com"));
}

/// An address is told as a browser would follow it, whatever hides in it.
#[test]
fn an_address_is_told_as_a_browser_reads_it() {
    for (href, expected) in [
        ("&#1; java\tscr\nipt:alert(1) ", "javascript:alert(1)"),
        (
            "https://user:pass@example.com/",
            "https://user:pass@example.com/",
        ),
        (
            "https://example.com\\@attacker.example",
            "https://example.com\\@attacker.example",
        ),
        // The first letter is Cyrillic.
        ("https://\u{430}pple.com/", "https://%D0%B0pple.com/"),
        (
            "https://example.com/\u{202e}gnp.exe",
            "https://example.com/%E2%80%AEgnp.exe",
        ),
        (
            "https://example.com/a b\u{0}",
            "https://example.com/a%20b%EF%BF%BD",
        ),
        ("//example.com/&copy;", "//example.com/%C2%A9"),
    ] {
        let html = format!("<a href=\"{href}\">x</a>");
        assert_eq!(addresses(&html), [expected], "{href:?}");
    }
}

/// A browser keeps the first of an attribute that is given twice, however it is written.
#[test]
fn of_two_addresses_of_a_link_the_first_is_told() {
    for html in [
        "<a href=\"https://evil.example/\" href=\"https://good.example/\">x</a>",
        "<a href=https://evil.example/ HREF='https://good.example/'>x</a>",
    ] {
        assert_eq!(addresses(html), ["https://evil.example/"], "{html}");
    }
}

#[test]
fn an_address_that_is_too_long_is_told_as_such() {
    let long = |len: usize| {
        let html = format!("<a href=\"https://example.com/{}\">x</a>", "a".repeat(len));
        links(&html)
    };
    assert!(long(4000)[0].address.is_some());
    assert_eq!(long(5000)[0].address, None);
    assert_eq!(long(5000)[0].shown, "x");
}

/// The text of a link stands in a page of the client: it is short, and says nothing that is not seen.
#[test]
fn the_text_of_a_link_is_short_and_plain() {
    let text = |inside: &str| {
        let links = links(&format!("<a href=\"https://example.com/\">{inside}</a>"));
        links[0].shown.clone()
    };
    assert_eq!(text("a\u{202e}b\u{200b}c\u{ad}d\u{2066}e&#1;f"), "abcdef");
    assert_eq!(text("e\u{301}"), "\u{e9}");
    for nothing in [
        "<img src=x alt=y>",
        " &#x3164; ",
        "\u{115f}\u{1160}\u{ffa0}\u{2800}\u{34f}\u{fe0f}\u{e0041}",
    ] {
        assert_eq!(text(nothing), "", "{nothing:?}");
    }
    let long = text(&"ab ".repeat(100));
    assert!(
        long.ends_with('\u{2026}') && long.chars().count() <= 101,
        "{long}"
    );
}

/// What is missing of the list is not what is missing of the text. A link that says nothing and leads where another does
/// takes no place: a stranger could else have the links that matter left out.
#[test]
fn links_beyond_the_limit_are_told_as_missing() {
    let link = "<a href=\"https://example.com/\">x</a>";
    let some = read(&link.repeat(500));
    assert!(some.is_whole && some.has_all_links && some.links.len() == 500);
    let more = read(&link.repeat(501));
    assert!(more.is_whole && !more.has_all_links && more.links.len() == 500);
    let empty = "<a href=\"https://example.com/\"> <img src=x>\u{200b}</a><area href=\"https://example.com/\">";
    let after = "<a href=\"https://last.example/\">last</a>";
    let read = read(&format!("{}{after}", empty.repeat(5000)));
    assert!(read.is_whole && read.has_all_links);
    let shown: Vec<&str> = read.links.iter().map(|link| link.shown.as_str()).collect();
    assert_eq!(shown, ["", "last"]);
}

/// An address that is too long to tell may be any, so it is never one that was told.
#[test]
fn links_without_text_to_addresses_that_are_not_told_are_each_told() {
    let long = format!("<a href=\"https://example.com/{}\"></a>", "a".repeat(5000));
    assert_eq!(links(&long.repeat(3)).len(), 3);
    let two = r#"<a href="https://a.example/"></a><a href="https://b.example/"></a>"#;
    assert_eq!(links(two).len(), 2);
}

/// Text is that of the innermost link that holds it: in a cell a link begins anew, and the one around the table goes
/// on after it.
#[test]
fn each_text_goes_to_the_link_that_holds_it() {
    let html = r#"<a href="https://one.example/">a<table><tr><td>b<a href="https://two.example/">c</a>d</table>e</a>f"#;
    let texts: Vec<String> = links(html).into_iter().map(|link| link.shown).collect();
    assert_eq!(texts, ["abde", "c"]);
}

/// Where no more elements fit, the text of a link is still told for that link: around it is another, with an address
/// that looks better.
#[test]
fn a_link_too_deep_to_be_written_has_its_own_text() {
    let around = format!("{}<a href=\"https://good.example/\">g", "<div>".repeat(95));
    let inside = "<table><tr><td><a href=\"https://evil.example/\">click me";
    let told = |html: &str| -> Vec<(String, String)> {
        let links = links(html).into_iter();
        links
            .map(|link| (link.address.expect("told"), link.shown))
            .collect()
    };
    let own = |address: &str, shown: &str| (address.to_owned(), shown.to_owned());
    let (good, evil) = ("https://good.example/", "https://evil.example/");
    for (after, expected) in [
        ("", vec![own(good, "g"), own(evil, "click me")]),
        (
            "</a> x</table>y",
            vec![own(good, "g xy"), own(evil, "click me")],
        ),
        ("</table>y", vec![own(good, "gy"), own(evil, "click me")]),
        (
            "<a href=\"https://evil.example/2\">2",
            vec![
                own(good, "g"),
                own(evil, "click me"),
                own("https://evil.example/2", "2"),
            ],
        ),
        (
            "<a href=\"#\">2",
            vec![own(good, "g"), own(evil, "click me")],
        ),
    ] {
        let html = format!("{around}{inside}{after}");
        check(&html);
        assert_eq!(told(&html), expected, "{after}");
    }
}

/// What takes the rest of the content away with it is told as a cut, and what a browser shows after it is kept.
#[test]
fn what_an_unclosed_element_takes_away_is_told() {
    for (html, expected, is_whole) in [
        ("a<svg><path d=x>b</path>", "a", false),
        ("a<svg><desc>b<p>c", "a", false),
        ("a<math><mi>b<p>c", "a", false),
        ("a<template>b", "a", false),
        ("a<style>b", "a", false),
        ("a<title>b", "a", false),
        ("a<svg>b<p>c", "a<p>c</p>", true),
        ("a<svg>b</svg>c", "ac", true),
        ("a<noscript>b", "ab", true),
        ("a<template>b</template>c", "ac", true),
    ] {
        let read = read(html);
        assert_eq!(
            (read.html.as_str(), read.is_whole),
            (expected, is_whole),
            "{html}"
        );
    }
    let html = concat!(
        "Dear member, your invoice:<svg><p>IMPORTANT TEXT ",
        r#"<a href="https://evil.example/">pay</a> rest"#
    );
    assert_eq!(
        shown(html),
        "Dear member, your invoice:<p>IMPORTANT TEXT <a>pay</a> rest</p>"
    );
    assert_eq!(addresses(html), ["https://evil.example/"]);
}

/// Where a browser would show text that goes with an element of another language, or could, it is told as a cut; and
/// where it is known not to, nothing is.
#[test]
fn what_goes_with_another_language_is_told_where_a_browser_shows_it() {
    for (html, is_whole) in [
        // Where the HTML around ends it is known, unless elements that are not written stand between, or a browser
        // may have others open.
        ("<div><svg></div>a</svg>b", true),
        ("<table><tr><td><svg></td><td>a</svg></table>", true),
        ("<svg></div>a</svg>b", true),
        ("<svg><g></g><a>a</a></svg>b", true),
        ("<noscript><svg></noscript>a</svg>b", false),
        ("<section><div><svg></section>a</svg>b", false),
        ("<b><section><svg></b>a</svg>b", false),
        ("<section></section><b><svg></b>a</svg>b", true),
        ("<section><svg><desc></section>a</svg>b", false),
        ("<p><b>x</p><svg></b>a</svg>b", false),
        ("<b><div><p><svg></b>a</svg>b", true),
        ("<b><div></b><svg></b>a</svg>b", false),
        (
            "<b><div><div><div><div><div><div><div><div><svg></b>a</svg>b",
            false,
        ),
        ("<q><div><svg></q>a</svg>b", true),
        ("<b><ul></b><svg></ul>a</svg>b", false),
        ("<ul><li><dl><svg></li>a</svg></ul>b", true),
        (
            "<applet><section></applet></section><svg></x-y>a</svg>b",
            false,
        ),
        ("<q><section></q></section><svg></q>a</svg>b", false),
        ("<q><section></q><i></section><svg></q>a</svg>b", false),
        ("<a><div><a><svg></div>a</svg>b", false),
        ("<p><span><section></section><svg></span>a</svg>b", false),
        ("<table>x<svg></td>a</svg></table>b", false),
        ("<table><colgroup><svg></colgroup>a</svg></table>b", false),
        // What HTML in it holds is lost, and may end it elsewhere.
        ("<svg><desc>a</desc></svg>b", true),
        ("<svg><desc><p>a</desc></svg>b", false),
        ("<svg><desc><g><p>a</desc></svg>b", false),
        ("<svg><desc><svg><p>a</svg></desc></svg>b", false),
        // Text that a picture or a formula shows.
        ("<svg><title>a</title><g>b</g></svg>c", true),
        ("<svg><text>a</text></svg>b", false),
        ("<svg><text> </text></svg>b", true),
        ("<svg><text><title>a</title></text></svg>b", true),
        ("<svg><foreignObject>a</foreignObject></svg>b", false),
        ("<math><mi>a</mi></math>b", false),
        ("<math><annotation>a</annotation></math>b", true),
        // Elements of it in `template`, and in `select`, of which browsers make different things.
        (
            "<template><svg><template/></svg></template>a</template>b",
            false,
        ),
        ("<select><svg></select>a</svg>b", false),
        ("<select><style></select>a</style>b", false),
        ("<select></select><style>a</style>b", true),
    ] {
        check(html);
        assert_eq!(read(html).is_whole, is_whole, "{html}");
    }
    // What is around is known no longer once too much of it is open.
    for (around, is_whole) in [
        ("<div>", 90, true),
        ("<div>", 110, false),
        ("<section>", 110, false),
    ]
    .map(|(tag, count, is_whole)| (tag.repeat(count), is_whole))
    {
        let html = format!("{around}<svg></p-x>a</svg>b");
        assert_eq!(read(&html).is_whole, is_whole, "{html}");
    }
}

/// An area of an image leads somewhere as a link does.
#[test]
fn an_area_is_told_as_a_link() {
    let html = concat!(
        r##"a<map><area href="https://area.example/" alt="x"><area><area href="#here"></map>b"##,
        r#"<area href="https://area.example/">"#
    );
    assert_eq!(shown(html), "ab");
    let links = links(html);
    let told: Vec<_> = links
        .iter()
        .map(|link| (link.address.as_deref(), link.shown.as_str()))
        .collect();
    assert_eq!(told, [(Some("https://area.example/"), "")]);
}

#[test]
fn the_tag_of_a_language_is_no_longer_than_one_may_be() {
    let longest = "abcdefgh-abcdefgh-abcdefgh-abcdefgh";
    assert_eq!(longest.len(), 35);
    let html = format!("<p lang={longest}>x</p>");
    assert_eq!(
        shown(&html),
        html.replace(longest, &format!("\"{longest}\""))
    );
    for wrong in [format!("{longest}-a"), "abcdefghi".to_owned()] {
        assert_eq!(shown(&format!("<p lang={wrong}>x</p>")), "<p>x</p>");
    }
}

/// Elements of other languages cost no more than others, however deep.
#[test]
fn svg_goes_no_deeper_than_it_may() {
    let html = format!(
        "{}{}after",
        "<svg>".repeat(50_000),
        "</desc>".repeat(50_000)
    );
    let read = read(&html);
    assert_eq!((read.html.as_str(), read.is_whole), ("", false));
    check(&"<svg><desc>".repeat(40_000));
}
