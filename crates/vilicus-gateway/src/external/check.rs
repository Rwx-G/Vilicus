//! What holds of every text the reader writes, for the tests and for the fuzz target: neither trusts the reader.

use super::tags::{Element, Kind};
use super::tree::MAX_DEPTH;
use super::{MAX_HTML_LEN, read};

/// Reads `html` as external HTML is read. Panics when what is written holds anything but the tags and characters that
/// may be, or becomes something else when it is read again.
pub fn check(html: &str) {
    let first = read(html).html;
    if let Some(fault) = fault_of(&first) {
        panic!("{fault}\nof {html}\nin {first}");
    }
    // A longer text would be cut.
    if first.len() <= MAX_HTML_LEN {
        let again = read(&first);
        assert_eq!(again.html, first, "read again, from {html}");
        assert!(again.links.links.is_empty(), "{first}");
    }
}

/// Says what in `html` is not a tag or a character that may be written, reading it with no help from the reader: a
/// tag is one of the closed list with attributes of the closed list, each element ends in its own order, and all
/// else is text without a character of markup.
fn fault_of(html: &str) -> Option<String> {
    let mut open = Vec::new();
    let mut rest = html;
    let mut deepest = 0;
    while let Some(at) = rest.find('<') {
        if let Some(fault) = fault_of_text(&rest[..at]) {
            return Some(fault);
        }
        let Some(end) = rest.find('>') else {
            return Some("a tag that does not end".to_owned());
        };
        let tag = &rest[at + 1..end];
        rest = &rest[end + 1..];
        if let Some(name) = tag.strip_prefix('/') {
            if open.pop() != Some(name) {
                return Some(format!("</{name}> ends another element"));
            }
            continue;
        }
        let (name, mut attributes) = tag.split_once(' ').unwrap_or((tag, ""));
        let Some(element) = Element::ALL.iter().find(|element| element.name() == name) else {
            return Some(format!("<{tag}>"));
        };
        while !attributes.is_empty() {
            let Some((attribute, after)) = attributes.split_once("=\"") else {
                return Some(format!("<{tag}>"));
            };
            let Some((value, after)) = after.split_once('"') else {
                return Some(format!("<{tag}>"));
            };
            let is_cell = matches!(name, "td" | "th");
            let is_right = match attribute {
                "lang" => value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
                "dir" => ["ltr", "rtl", "auto"].contains(&value),
                "colspan" | "rowspan" => is_cell && value.parse::<u8>().is_ok_and(|n| n > 1),
                "scope" => name == "th" && ["row", "col", "rowgroup", "colgroup"].contains(&value),
                _ => false,
            };
            if !is_right {
                return Some(format!("<{tag}>"));
            }
            attributes = after.strip_prefix(' ').unwrap_or(after);
        }
        if !matches!(element.kind(), Kind::Void | Kind::Rule | Kind::Column) {
            open.push(name);
            deepest = deepest.max(open.len());
        }
    }
    if deepest > MAX_DEPTH + 3 {
        return Some(format!("{deepest} elements deep"));
    }
    if !open.is_empty() {
        return Some(format!("{open:?} never end"));
    }
    fault_of_text(rest)
}

fn fault_of_text(text: &str) -> Option<String> {
    let is_wrong = |character: char| {
        matches!(character, '>' | '"') || (character.is_control() && !"\t\n".contains(character))
    };
    if let Some(character) = text.chars().find(|character| is_wrong(*character)) {
        return Some(format!("{character:?} in text"));
    }
    let known = ["&amp;", "&lt;", "&gt;", "&quot;"];
    let mut references = text.match_indices('&');
    let unknown =
        references.find(|(at, _)| !known.iter().any(|known| text[*at..].starts_with(known)));
    unknown.map(|(at, _)| format!("a bare & at {at}"))
}
